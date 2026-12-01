//! Lantern: forensic and audit analytics (plan §11, bet A4; bead fa-nlu).
//!
//! A procedure is a registered (`registries/procedures.toml`), deterministic
//! computation over a pinned snapshot of the trunk journal as known at one
//! commit sequence. It runs under no clock, entropy, network or filesystem
//! capability: every input is declared (a date is an input, never "today"),
//! the snapshot is read once through the entry-stream reader the register
//! folds use, and the same inputs yield the same findings bit-for-bit,
//! which [`witness::determinism`] checks by re-running over a permuted
//! stream. Findings cite entries, legs, accounts, periods, documents,
//! principals and approvals by typed handle — a free-text citation has no
//! encoding — and carry a statistic with its population. A finding is
//! statistical evidence (plan §11.9): a reproducible observation, never an
//! accusation or a legal conclusion.
//!
//! This slice journals nothing: projections and findings are derived values,
//! rebuildable from the journal and never more authoritative than it
//! (FA-INV-04). The CLI surface is `fa procedure` (`list` and `run`), and
//! journaled `Finding` vertices with `CITES` edges are tracked in follow-on
//! slices of fa-nlu.

#![forbid(unsafe_code)]
// 128-bit arithmetic only: clippy.toml exempts the narrower integers. It also
// disallows the clock, filesystem, network, environment, process and thread
// APIs a procedure must never reach (doctrine 3, fa-1tvm).
#![deny(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]

pub mod aging;
mod amount;
pub mod assertion_drift;
pub mod bank_reconciliation;
pub mod catalog;
pub mod conformal;
pub mod cutoff;
pub mod digits;
pub mod duplicates;
pub mod graph;
pub mod jet;
pub mod kiting;
pub mod numbers;
pub mod projection;
pub mod sample;
pub mod snapshot;
pub mod solvency;
pub mod trace;
pub mod witness;

use core::fmt;
use std::collections::BTreeMap;

use fa_journal::KernelError;
use fa_journal::genesis::BookContext;
use fa_journal::rows::leg_vid;
use fa_model::symbols::label;
use fa_model::{DecodeError, EncodeError, Id128, Oid, Reader, Writer, period_vid};
use fa_money::AmountError;
use fa_registers::RegisterError;
use fa_registry::RegistryError;
use fa_registry::procedures::{Claim, Procedure as Row, Procedures};
use fa_time::DateDay;
use fgdb::Database;
use fgdb_crypto::Hasher;
use fgdb_types::context::QueryCx;
use fgdb_types::{CommitSeq, VId};

pub use conformal::{
    DetectorThresholdCard, LabeledDetectorMetrics, SplitConformalBound,
    ThresholdCandidateEvaluation, WilsonIntervalBps, calibrate_detector_threshold,
    calibrate_split_conformal, wilson_interval_95_bps,
};
pub use snapshot::{Snapshot, SnapshotEntry, Transition};

pub const FINDINGS_DIGEST_DOMAIN: &[u8] = b"fa:lantern-findings:v1";
pub const PARAMETERS_DIGEST_DOMAIN: &[u8] = b"fa:lantern-parameters:v1";

/// The longest narrative a finding may carry; longer text is a defect in the
/// procedure, not data.
pub const MAX_NARRATIVE_BYTES: usize = 1024;
/// The most citations one finding may carry.
pub const MAX_CITES: usize = 4096;

#[derive(Debug)]
pub enum LanternError {
    Kernel(KernelError),
    Register(RegisterError),
    Registry(RegistryError),
    Read(fgdb::ReadError),
    Encoding(EncodeError),
    Decoding(DecodeError),
    Money(AmountError),
    /// The procedure's code names an id the registry does not carry.
    Unregistered {
        procedure: String,
    },
    /// The code and the registry disagree on the procedure's version.
    Version {
        procedure: String,
        code: u16,
        registry: u16,
    },
    /// A parameter the registry does not declare, or a value outside its range.
    Parameter {
        procedure: String,
        name: String,
        message: String,
    },
    /// A sum or statistic exceeded its declared bound.
    Overflow(&'static str),
    /// A procedure exceeded its declared work budget.
    BudgetExhausted {
        procedure: String,
        used: u64,
        budget: u64,
        fix: String,
    },
    /// The caller's context was cancelled while the procedure ran; `used`
    /// work units were counted when the meter observed it.
    Cancelled {
        procedure: String,
        used: u64,
    },
    /// The procedure draws its population from an account role that no
    /// account holds at the snapshot (bead fa-kxc4): an empty population
    /// would read as "nothing found", so the run is refused instead.
    RoleUnassigned {
        procedure: String,
        role: String,
    },
}

/// The account role each role-selected procedure draws its population from
/// (bead fa-kxc4). `registries/account_roles.toml` names the same pairs as
/// its roles' `consumers`; a test holds the two together.
pub const ROLE_POPULATIONS: &[(&str, &str)] = &[
    ("jet.suspense_aging", "suspense"),
    ("jet.intercompany_unmatched", "intercompany"),
    ("recon.intercompany", "intercompany"),
    ("recon.intercompany", "intercompany_activity"),
    ("recon.lapping", "receivable"),
    ("recon.lapping", "payable"),
    ("expense.capitalization", "fixed_asset"),
    ("expense.capitalization", "accrued_expense"),
    ("aging.inventory", "inventory"),
    ("payroll.ghost", "payroll"),
    ("confirm.coverage", "cash"),
    ("confirm.coverage", "receivable"),
    ("solvency.cash_flow_test", "cash"),
    ("lookback.preferences", "cash"),
    ("ponzi.net_investment", "cash"),
    ("ponzi.net_investment", "investor_capital"),
    ("ponzi.net_investment", "investor_transfer"),
    ("graph.ponzi_motif", "cash"),
    ("graph.ponzi_motif", "investor_capital"),
    ("graph.kiting", "cash"),
    ("distribution.rising_tide", "cash"),
    ("distribution.rising_tide", "investor_capital"),
    ("distribution.pro_rata", "cash"),
    ("distribution.pro_rata", "investor_capital"),
];

impl LanternError {
    /// Actionable fix hint for CLI and MCP surfaces (plan §15.3).
    #[must_use]
    pub fn fix_hint(&self) -> Option<String> {
        match self {
            Self::Unregistered { .. } => {
                Some("fa procedure list --json names every registered procedure id".into())
            }
            Self::Parameter { .. } => Some(
                "fa procedure list --json shows each procedure's registered parameters and inputs"
                    .into(),
            ),
            // Every procedure reads its snapshot at --known-at; only the
            // historical folds also honor --effective-through.
            Self::Overflow(_) => Some(
                "narrow the snapshot with --known-at <an earlier seq> (--effective-through YYYY-MM-DD applies only where fa procedure list shows effective_through optional or required)"
                    .into(),
            ),
            Self::BudgetExhausted { fix, .. } => Some(fix.clone()),
            Self::RoleUnassigned { procedure, role }
                if procedure == cutoff::ReconIntercompany::ID
                    && role == "intercompany or intercompany_activity" =>
            {
                Some(
                    "assign due-from/due-to accounts with fa chart role <account> intercompany, or revenue/expense accounts with fa chart role <account> intercompany_activity; native intercompany_pairs declarations on posting intents also supply the population"
                        .into(),
                )
            }
            Self::RoleUnassigned { role, .. } => Some(format!(
                "fa chart role <account> {role} assigns the role to each account it describes (fa chart roles lists what is assigned)"
            )),
            _ => None,
        }
    }
}

impl fmt::Display for LanternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kernel(e) => write!(f, "{e}"),
            Self::Register(e) => write!(f, "{e}"),
            Self::Registry(e) => write!(f, "{e}"),
            Self::Read(e) => write!(f, "substrate read: {e:?}"),
            Self::Encoding(e) => write!(f, "lantern encoding: {e}"),
            Self::Decoding(e) => write!(f, "lantern decoding: {e:?}"),
            Self::Money(e) => write!(f, "lantern arithmetic: {e:?}"),
            Self::Unregistered { procedure } => {
                write!(
                    f,
                    "procedure `{procedure}` is not registered in procedures.toml"
                )
            }
            Self::Version {
                procedure,
                code,
                registry,
            } => write!(
                f,
                "procedure `{procedure}` is version {code} in code but {registry} in procedures.toml"
            ),
            Self::Parameter {
                procedure,
                name,
                message,
            } => write!(f, "procedure `{procedure}` parameter `{name}`: {message}"),
            Self::Overflow(what) => write!(f, "lantern bound exceeded: {what}"),
            Self::BudgetExhausted {
                procedure,
                used,
                budget,
                fix,
            } => write!(
                f,
                "procedure `{procedure}` exhausted its work budget ({used} > {budget} work units); fix: {fix}"
            ),
            Self::Cancelled { procedure, used } => write!(
                f,
                "procedure `{procedure}` was cancelled after {used} work units; nothing was reported"
            ),
            Self::RoleUnassigned { procedure, role } => write!(
                f,
                "procedure `{procedure}` selects the accounts holding role `{role}`, and no account holds it; nothing was tested"
            ),
        }
    }
}

impl core::error::Error for LanternError {}

/// The registered decimal places of `unit`: a statistic that is an amount
/// carries its unit's scale, never a bare mantissa at scale 0.
pub(crate) fn unit_scale(
    book: &fa_journal::genesis::BookContext,
    unit: u32,
) -> Result<u8, LanternError> {
    book.units
        .get(fa_money::UnitId(unit))
        .map(|u| u.scale)
        .ok_or_else(|| KernelError::Corrupt("a leg names an unregistered unit".into()).into())
}

impl From<KernelError> for LanternError {
    fn from(e: KernelError) -> Self {
        Self::Kernel(e)
    }
}
impl From<RegisterError> for LanternError {
    fn from(e: RegisterError) -> Self {
        Self::Register(e)
    }
}
impl From<RegistryError> for LanternError {
    fn from(e: RegistryError) -> Self {
        Self::Registry(e)
    }
}
impl From<fgdb::ReadError> for LanternError {
    fn from(e: fgdb::ReadError) -> Self {
        Self::Read(e)
    }
}
impl From<EncodeError> for LanternError {
    fn from(e: EncodeError) -> Self {
        Self::Encoding(e)
    }
}
impl From<DecodeError> for LanternError {
    fn from(e: DecodeError) -> Self {
        Self::Decoding(e)
    }
}
impl From<AmountError> for LanternError {
    fn from(e: AmountError) -> Self {
        Self::Money(e)
    }
}

/// The pinned coordinate a run reads (plan §11.1): the trunk of `book_id`
/// as known at `known_at` and, for the historical folds, through
/// `effective_through`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coordinate {
    pub book_id: Id128,
    pub known_at: CommitSeq,
    /// The inclusive effective date of the historical folds a run reads
    /// (aging); `None` when the run declares none.
    pub effective_through: Option<DateDay>,
}

impl Coordinate {
    pub fn encode(&self, w: &mut Writer) {
        w.fixed(&self.book_id.0).u64(self.known_at.0).opt(
            self.effective_through.as_ref(),
            |w, d| {
                w.i32(d.0);
            },
        );
    }
}

/// A finding's severity: a band of its statistic, never a legal conclusion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    #[must_use]
    pub fn tag(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }

    #[must_use]
    pub fn from_tag(t: u8) -> Option<Self> {
        Some(match t {
            0 => Self::Info,
            1 => Self::Low,
            2 => Self::Medium,
            3 => Self::High,
            4 => Self::Critical,
            _ => return None,
        })
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

/// A typed citation (plan §11.8): a handle that resolves in the book. There
/// is no text variant, so a free-text citation cannot be encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cite {
    Entry(VId),
    Leg {
        entry: VId,
        ordinal: u16,
    },
    Account(VId),
    Period(String),
    Document(Oid),
    Principal(VId),
    Approval(VId),
    /// An immutable native Attestation, including an exact statement close.
    Attestation(VId),
}

impl Cite {
    pub fn encode(&self, w: &mut Writer) {
        match self {
            Self::Entry(v) => {
                w.u8(1).u128(v.0);
            }
            Self::Leg { entry, ordinal } => {
                w.u8(2).u128(entry.0).u16(*ordinal);
            }
            Self::Account(v) => {
                w.u8(3).u128(v.0);
            }
            Self::Period(code) => {
                w.u8(4).str(code);
            }
            Self::Document(oid) => {
                w.u8(5).fixed(&oid.0);
            }
            Self::Principal(v) => {
                w.u8(6).u128(v.0);
            }
            Self::Approval(v) => {
                w.u8(7).u128(v.0);
            }
            Self::Attestation(v) => {
                w.u8(8).u128(v.0);
            }
        }
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let tag = r.u8("cite.tag")?;
        Ok(match tag {
            1 => Self::Entry(VId(r.u128("cite.entry")?)),
            2 => Self::Leg {
                entry: VId(r.u128("cite.leg.entry")?),
                ordinal: r.u16("cite.leg.ordinal")?,
            },
            3 => Self::Account(VId(r.u128("cite.account")?)),
            4 => Self::Period(r.str(64, "cite.period")?.to_string()),
            5 => Self::Document(Oid(r.fixed::<32>("cite.document")?)),
            6 => Self::Principal(VId(r.u128("cite.principal")?)),
            7 => Self::Approval(VId(r.u128("cite.approval")?)),
            8 => Self::Attestation(VId(r.u128("cite.attestation")?)),
            other => return Err(r.bad_tag("cite.tag", other)),
        })
    }

    /// The canonical bytes of one citation: the sort key of a ranking.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.finish()
    }

    /// Whether the handle resolves in the book as known at `seq`.
    pub fn resolves<V: asupersync::fs::Vfs + Clone>(
        &self,
        db: &Database<V>,
        book: &BookContext,
        seq: CommitSeq,
    ) -> Result<bool, LanternError> {
        let labelled =
            |vid: VId, wanted: Option<fgdb_delta_types::LabelId>| -> Result<bool, LanternError> {
                Ok(db
                    .vertex_at(vid, seq)?
                    .is_some_and(|row| wanted.is_none_or(|l| row.labels.contains(&l))))
            };
        match self {
            Self::Entry(v) => labelled(*v, Some(label::ENTRY)),
            Self::Leg { entry, ordinal } => labelled(leg_vid(*entry, *ordinal), Some(label::LEG)),
            Self::Account(v) => labelled(*v, Some(label::ACCOUNT)),
            Self::Period(code) => {
                labelled(period_vid(&book.calendar.id, code), Some(label::PERIOD))
            }
            Self::Document(oid) => labelled(
                fa_journal::evidence::document_vid(oid),
                Some(label::DOCUMENT),
            ),
            Self::Principal(v) => labelled(*v, None),
            Self::Approval(v) => labelled(*v, Some(label::APPROVAL)),
            Self::Attestation(v) => labelled(*v, Some(label::ATTESTATION)),
        }
    }
}

/// The test statistic a finding rests on, in fixed point, with the size of
/// the population it was computed over (plan §11.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statistic {
    pub name: String,
    pub value: i128,
    /// Decimal places of `value`.
    pub scale: u8,
    pub population: u64,
}

impl Statistic {
    #[must_use]
    pub fn count(name: &str, value: u64, population: u64) -> Self {
        Self {
            name: name.to_string(),
            value: i128::from(value),
            scale: 0,
            population,
        }
    }

    pub fn encode(&self, w: &mut Writer) {
        w.str(&self.name)
            .i128(self.value)
            .u8(self.scale)
            .u64(self.population);
    }
}

/// One finding (plan §11.8): the procedure that produced it, its severity
/// band, its statistic, its typed citations and a narrative built only from
/// resolved handles and numbers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub procedure: String,
    pub version: u16,
    pub severity: Severity,
    pub statistic: Statistic,
    pub cites: Vec<Cite>,
    pub narrative: String,
}

impl Finding {
    pub fn encode(&self, w: &mut Writer) {
        w.str(&self.procedure)
            .u16(self.version)
            .u8(self.severity.tag());
        self.statistic.encode(w);
        w.list(&self.cites, |w, c| c.encode(w));
        w.str(&self.narrative);
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.finish()
    }

    fn check(&self, procedure: &str, version: u16) -> Result<(), LanternError> {
        if self.procedure != procedure || self.version != version {
            return Err(LanternError::Parameter {
                procedure: procedure.to_string(),
                name: "finding".into(),
                message: "a finding names another procedure or version".into(),
            });
        }
        if self.narrative.len() > MAX_NARRATIVE_BYTES || self.cites.len() > MAX_CITES {
            return Err(LanternError::Overflow(
                "finding narrative or citation count",
            ));
        }
        Ok(())
    }
}

/// A procedure's parameters: the registry's pinned defaults, overridable by
/// registered name only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Params {
    procedure: String,
    values: BTreeMap<String, i128>,
}

impl Params {
    /// The registered defaults of `procedure`.
    pub fn defaults(procedure: &str) -> Result<Self, LanternError> {
        let row = bind(procedure)?;
        Ok(Self {
            procedure: row.id.clone(),
            values: row
                .parameters
                .iter()
                .map(|p| (p.name.clone(), p.default))
                .collect(),
        })
    }

    /// Set a registered parameter; an unregistered name is refused.
    pub fn set(mut self, name: &str, value: i128) -> Result<Self, LanternError> {
        if !self.values.contains_key(name) {
            return Err(LanternError::Parameter {
                procedure: self.procedure.clone(),
                name: name.to_string(),
                message: "not a registered parameter".into(),
            });
        }
        self.values.insert(name.to_string(), value);
        Ok(self)
    }

    /// A registered parameter's value.
    pub fn get(&self, name: &str) -> Result<i128, LanternError> {
        self.values
            .get(name)
            .copied()
            .ok_or_else(|| LanternError::Parameter {
                procedure: self.procedure.clone(),
                name: name.to_string(),
                message: "not a registered parameter".into(),
            })
    }

    /// A registered parameter as a small non-negative count.
    pub fn get_u32(&self, name: &str) -> Result<u32, LanternError> {
        let v = self.get(name)?;
        u32::try_from(v).map_err(|_| LanternError::Parameter {
            procedure: self.procedure.clone(),
            name: name.to_string(),
            message: format!("{v} is not in 0..=4294967295"),
        })
    }

    #[must_use]
    pub fn values(&self) -> Vec<(String, i128)> {
        self.values.iter().map(|(k, v)| (k.clone(), *v)).collect()
    }
}

/// Work counted while a procedure runs: the complexity witness the tests
/// check against the registry's declared bound. A procedure counts it
/// through its [`Meter`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Work {
    pub entries: u64,
    pub legs: u64,
    pub comparisons: u64,
}

/// How often, in work units, a metered run consults its cancellation source.
pub const CANCELLATION_INTERVAL: u64 = 1024;

/// The fix a budget refusal names.
const BUDGET_FIX: &str = "narrow the snapshot with --known-at <an earlier seq> (--effective-through YYYY-MM-DD applies only where fa procedure list shows effective_through optional or required) or increase the work budget";

/// Where a metered run observes cancellation (fa-1tvm): the caller's query
/// context. A procedure never holds it; its [`Meter`] consults it as work is
/// charged.
pub trait Cancellation {
    /// `true` once the run's context is cancelled or its runtime budget is
    /// spent: the run stops at its next checkpoint.
    fn cancelled(&self) -> bool;
}

impl Cancellation for fgdb_types::context::QueryCx {
    fn cancelled(&self) -> bool {
        self.checkpoint().is_err()
    }
}

/// What a procedure runs under (doctrine 3; fa-1tvm): a work meter, never a
/// `Cx`. It grants no clock, entropy, network or filesystem capability. It
/// counts the procedure's work, refuses the charge that passes the run's
/// budget, and consults the caller's cancellation every
/// [`CANCELLATION_INTERVAL`] work units, starting with the first charge.
/// The runner also checks cancellation before entering the procedure and
/// before returning its result, even when no work was charged. A
/// refused charge ends the run: its error propagates and no finding is
/// returned.
pub struct Meter<'a> {
    procedure: &'static str,
    work: Work,
    budget: Option<u64>,
    cancellation: Option<&'a dyn Cancellation>,
    next_check: u64,
    /// The first refused charge. The run returns it even if the procedure
    /// discarded the error, so a stopped run never yields findings.
    stopped: Option<Stop>,
}

#[derive(Clone, Copy)]
enum Stop {
    Budget { used: u64, budget: u64 },
    Cancelled { used: u64 },
}

impl<'a> Meter<'a> {
    #[must_use]
    pub fn new(
        procedure: &'static str,
        budget: Option<u64>,
        cancellation: Option<&'a dyn Cancellation>,
    ) -> Self {
        Self {
            procedure,
            work: Work::default(),
            budget,
            cancellation,
            next_check: 0,
            stopped: None,
        }
    }

    /// One entry visited.
    pub fn entry(&mut self) -> Result<(), LanternError> {
        self.work.entries = self.work.entries.saturating_add(1);
        self.charge()
    }

    /// One leg visited.
    pub fn leg(&mut self) -> Result<(), LanternError> {
        self.work.legs = self.work.legs.saturating_add(1);
        self.charge()
    }

    /// `n` comparisons made.
    pub fn compare(&mut self, n: u64) -> Result<(), LanternError> {
        self.work.comparisons = self.work.comparisons.saturating_add(n);
        self.charge()
    }

    /// The work counted so far.
    #[must_use]
    pub fn work(&self) -> Work {
        self.work
    }

    fn charge(&mut self) -> Result<(), LanternError> {
        if let Some(stop) = self.stopped {
            return Err(self.refusal(stop));
        }
        let used = self.work.total();
        if let Some(budget) = self.budget
            && used > budget
        {
            return Err(self.stop(Stop::Budget { used, budget }));
        }
        if used >= self.next_check {
            self.next_check = used.saturating_add(CANCELLATION_INTERVAL);
            self.checkpoint()?;
        }
        Ok(())
    }

    /// Run boundaries must observe cancellation even with no charge, or
    /// after fewer than one interval's remaining steps. Preserve the first
    /// stopped charge if a procedure swallowed it before returning.
    fn checkpoint(&mut self) -> Result<(), LanternError> {
        if let Some(stop) = self.stopped {
            return Err(self.refusal(stop));
        }
        if self.cancellation.is_some_and(|source| source.cancelled()) {
            return Err(self.stop(Stop::Cancelled {
                used: self.work.total(),
            }));
        }
        Ok(())
    }

    fn stop(&mut self, stop: Stop) -> LanternError {
        self.stopped = Some(stop);
        self.refusal(stop)
    }

    fn refusal(&self, stop: Stop) -> LanternError {
        let procedure = self.procedure.to_string();
        match stop {
            Stop::Budget { used, budget } => LanternError::BudgetExhausted {
                procedure,
                used,
                budget,
                fix: BUDGET_FIX.into(),
            },
            Stop::Cancelled { used } => LanternError::Cancelled { procedure, used },
        }
    }
}

impl Work {
    /// Total work units counted (`entries + legs + comparisons`).
    #[must_use]
    pub fn total(&self) -> u64 {
        self.entries
            .saturating_add(self.legs)
            .saturating_add(self.comparisons)
    }

    /// Deterministic work-counter bounds derived from a procedure's registered
    /// complexity class in `registries/procedures.toml` over `snapshot`.
    #[must_use]
    pub fn registered_bounds(complexity: &str, snapshot: &Snapshot) -> Option<Self> {
        let entries = snapshot.entries.len() as u64;
        let legs: u64 = snapshot
            .entries
            .iter()
            .map(|e| e.entry.proposal.legs.len() as u64)
            .sum();
        let ids: u64 = snapshot
            .entries
            .iter()
            .map(|e| e.entry.proposal.external_ids.len() as u64)
            .sum();
        let transitions: u64 = snapshot.transitions.values().map(|v| v.len() as u64).sum();
        let approvals: u64 = snapshot
            .entries
            .iter()
            .map(|e| e.approvals.len() as u64 + 1)
            .sum();
        let open_items: u64 = snapshot
            .open_items_as_of
            .as_ref()
            .map_or(0, |s| s.items.len() as u64);
        let rea_nodes: u64 = (snapshot.rea.parties.len()
            + snapshot.rea.relationships.len()
            + snapshot.rea.instruments.len()
            + snapshot.attestations.len()) as u64;
        let n = legs.max(entries).max(ids).max(rea_nodes).max(1);
        let n_log_n = n
            .saturating_mul(u64::from((n + 1).ilog2().max(1)))
            .saturating_mul(4);
        match complexity {
            "O((entries + transfers) log (transfers + 1) + max_search_steps)" => {
                let transfers = snapshot.bank_transfers.as_ref()?.len() as u64;
                let lookup = u64::from(transfers.saturating_add(1).ilog2().max(1)) + 1;
                let preparation = transfers.saturating_mul(lookup).saturating_mul(32);
                Some(Self {
                    entries,
                    legs: transfers.saturating_mul(2),
                    comparisons: preparation
                        .saturating_add(entries.saturating_mul(lookup))
                        .saturating_add(10_000_000_u64.saturating_mul(32)),
                })
            }
            // recon.lapping v4 indexes credit positions, visits each outer
            // movement and searches at most once per later candidate. Each
            // binary search takes at most floor(log2(legs)) + 1 comparisons,
            // plus the j visit and a possible selected-credit comparison.
            // The separate ordering term covers stream/party preparation.
            "O((legs + parties) log (legs + parties) + legs^2 log legs)" => Some(Self {
                entries,
                legs,
                comparisons: n_log_n
                    .saturating_add(legs.saturating_mul(2))
                    .saturating_add(
                        legs.saturating_mul(legs)
                            .saturating_mul(u64::from(legs.max(1).ilog2()) + 3),
                    ),
            }),
            "O((reconciliations + references) log (reconciliations + references))" => {
                let states = snapshot.bank_reconciliations.as_ref()?;
                let closes = states.len() as u64;
                let references = states.iter().fold(0_u64, |count, state| {
                    count
                        .saturating_add(state.changed_entries.len() as u64)
                        .saturating_add(state.citing_entries.len() as u64)
                        .saturating_add(state.active_matches.len() as u64)
                        .saturating_add(state.recorded.claim.matches.len() as u64)
                        .saturating_add(state.recorded.claim.manifest.line_oids.len() as u64)
                });
                let n = closes
                    .saturating_add(references)
                    .saturating_add(snapshot.attestations.len() as u64)
                    .max(1);
                Some(Self {
                    entries: closes,
                    legs: 0,
                    comparisons: n
                        .saturating_mul(u64::from(n.saturating_add(1).ilog2().max(1)))
                        .saturating_mul(8),
                })
            }
            // RegisterEquals v2 indexes gross cell prefixes once, then visits
            // the matching contributions of each discrepant claim to cite.
            // Assertion drift additionally indexes recorded frontiers, with
            // a literal VID/leg fallback when gross bounds cannot prove that
            // prefix reassociation preserves checked-i128 intermediate sums.
            // Its bound includes both one-time sorts, tree construction,
            // bounded citation ordering and the conservative literal path.
            // Damages additionally folds live/original lineages; reconciliation
            // indexes live units once, then visits bounded unit runs and cited
            // entries for each mirrored Instrument.
            "O(legs log legs + attestations × legs)"
            | "O(legs log legs + (attestations + instruments) × legs)" => {
                let attestations = snapshot.attestations.len() as u64;
                let instruments = if complexity.contains("instruments") {
                    snapshot.rea.instruments.len() as u64
                } else {
                    0
                };
                let instrument_cites = entries.min((MAX_CITES - 1) as u64);
                // At most C mismatching runs and C+1 matching runs are visited
                // to emit C citations, plus one preparation and one query
                // charge per instrument. Counts still include all mismatches.
                let instrument_comparisons = instruments
                    .saturating_mul(instrument_cites.saturating_mul(3).saturating_add(3));
                let claim_cites = entries.min(MAX_CITES as u64);
                let claim_cite_sort =
                    claim_cites.saturating_mul(u64::from(claim_cites.max(1).ilog2()) + 1);
                Some(Self {
                    entries: entries.saturating_mul(instruments.saturating_add(3)),
                    legs: legs.saturating_mul(instruments.saturating_add(3)),
                    comparisons: n_log_n
                        .saturating_add(legs.saturating_mul(8))
                        .saturating_add(
                            attestations.saturating_mul(
                                legs.saturating_mul(4)
                                    .saturating_add(3)
                                    .saturating_add(claim_cite_sort),
                            ),
                        )
                        .saturating_add(instrument_comparisons),
                })
            }
            // jet.self_sourced_evidence: one comparison per attestation it
            // indexes, then at most one per document an entry cites or is
            // supplemented with.
            "O(entries + documents + attestations)" => {
                let documents = snapshot
                    .entries
                    .iter()
                    .map(|e| e.entry.proposal.evidence.len() as u64)
                    .chain(
                        snapshot
                            .supplements
                            .values()
                            .flatten()
                            .map(|s| s.documents.len() as u64),
                    )
                    .fold(0_u64, u64::saturating_add);
                Some(Self {
                    entries,
                    legs: 0,
                    comparisons: documents.saturating_add(snapshot.attestations.len() as u64),
                })
            }
            // duplicates.near: the sort, then at most MAX_NEAR_CANDIDATES
            // comparisons per entry inside its window.
            "O(legs log legs + entries × candidates)" => Some(Self {
                entries,
                legs,
                comparisons: n_log_n
                    .saturating_add(entries.saturating_mul(crate::duplicates::MAX_NEAR_CANDIDATES)),
            }),
            // jet.unusual_accounts: each entry expands its debit/credit
            // account pairs once to count them and once to select a finding.
            // Raw side counts bound the deduplicated candidates without
            // materializing them or allowing unrelated entries to multiply
            // each other's work. This is not a blanket whole-snapshot n² bound.
            "O(legs log legs + account_pairs log account_pairs)" => {
                let pairs = snapshot.entries.iter().fold(0_u64, |total, entry| {
                    let mut debits = 0_u64;
                    let mut credits = 0_u64;
                    for leg in &entry.entry.proposal.legs {
                        match leg.side {
                            fa_money::Side::Debit => debits = debits.saturating_add(1),
                            fa_money::Side::Credit => credits = credits.saturating_add(1),
                        }
                    }
                    total.saturating_add(debits.saturating_mul(credits))
                });
                Some(Self {
                    entries,
                    legs,
                    comparisons: n_log_n
                        .saturating_add(entries)
                        .saturating_add(pairs.saturating_mul(2)),
                })
            }
            // events.subsequent indexes entries and sorts closed boundaries,
            // then may inspect every period for each material posting. Period
            // history is independent of the selected posting population and
            // must remain part of its default budget even for sparse books.
            "O(entries log entries + legs + periods log periods + entries × periods)" => {
                let periods = snapshot.periods.len() as u64;
                let ordering = |count: u64| {
                    count
                        .saturating_mul(u64::from(count.saturating_add(1).ilog2().max(1)))
                        .saturating_mul(4)
                };
                Some(Self {
                    entries,
                    legs,
                    comparisons: ordering(entries)
                        .saturating_add(ordering(periods))
                        .saturating_add(entries.saturating_mul(periods)),
                })
            }
            "O(entries)" => Some(Self {
                entries,
                legs: 0,
                comparisons: 0,
            }),
            "O(legs)" => Some(Self {
                entries,
                legs,
                comparisons: 0,
            }),
            "O(entries + transitions)" => Some(Self {
                entries,
                legs: 0,
                comparisons: transitions,
            }),
            "O(entries + approvals)" => Some(Self {
                entries,
                legs: 0,
                comparisons: approvals,
            }),
            "O(open items)" => Some(Self {
                entries: 0,
                legs: open_items,
                comparisons: 0,
            }),
            // jet.suspense_aging v3 reuses the immutable open-item fold:
            // input entries/legs/applications, then the residual legs. The
            // conservative ordering charge also covers memoized lineage and
            // the date-selection validation; no budget is borrowed from a
            // cached fold prepared for a different snapshot.
            "O((entries + legs + applications) log (entries + legs + applications))" => {
                let applications = snapshot
                    .entries
                    .iter()
                    .flat_map(|e| &e.entry.proposal.legs)
                    .fold(0_u64, |n, leg| n.saturating_add(leg.settles.len() as u64));
                let input_size = entries.saturating_add(legs).saturating_add(applications);
                Some(Self {
                    entries,
                    legs: legs.saturating_mul(2),
                    comparisons: input_size
                        .saturating_mul(u64::from(input_size.max(1).ilog2()) + 1)
                        .saturating_mul(8)
                        .saturating_add(applications)
                        .saturating_add(legs),
                })
            }
            "O(legs log legs)"
            | "O(ids log ids)"
            | "O(flow legs log flow legs)"
            | "O(movements log movements)"
            | "O(posting_legs log entities + movements log movements)" => Some(Self {
                entries: entries.max(rea_nodes),
                legs: legs.max(entries).max(rea_nodes).saturating_mul(2),
                comparisons: n_log_n.saturating_add(rea_nodes.saturating_mul(rea_nodes).max(16)),
            }),
            // graph.party_communities (fa-b6xs): PAID allocation, then at
            // most 8 levels of at most 16 passes, each examining every node
            // once plus each of its neighbouring communities.
            // graph.ultimate_beneficiary (fa-b6xs): PAID allocation, then for
            // at most 64 sources at most 64 augmenting searches, each
            // scanning every residual arc once, plus one hop search each.
            "O(posting_legs log posting_legs + allocation_cells log debit_legs + max_sources * max_augmentations * paid_edges)" => {
                Some(Self {
                    entries: entries.saturating_mul(2),
                    legs: legs.max(entries).saturating_mul(4),
                    comparisons: n_log_n.saturating_add(n.saturating_mul(64 * 66 * 8)),
                })
            }
            "O(posting_legs log posting_legs + allocation_cells log debit_legs + max_levels * max_passes * paid_edges)" => {
                Some(Self {
                    entries: entries.saturating_mul(2),
                    legs: legs.max(entries).saturating_mul(4),
                    comparisons: n_log_n.saturating_add(n.saturating_mul(8 * 16 * 4)),
                })
            }
            "O(posting_legs log posting_legs + allocation_cells log debit_legs + flow_legs log flow_legs)"
            | "O(posting_legs log posting_legs + allocation_cells log debit_legs + flow_legs log flow_legs + max_search_steps * max_hops)"
            | "O(input_legs log input_legs + max_steps log max_transfers + max_fragments * max_hops)" => {
                Some(Self {
                    entries: entries.saturating_mul(2),
                    legs: legs.max(entries).saturating_mul(4),
                    comparisons: n_log_n.saturating_add(n.saturating_mul(300)),
                })
            }
            _ => None,
        }
    }

    /// Total work budget derived from a procedure's registered complexity class
    /// in `registries/procedures.toml` over `snapshot`.
    #[must_use]
    pub fn registered_budget(complexity: &str, snapshot: &Snapshot) -> Option<u64> {
        Self::registered_bounds(complexity, snapshot).map(|bounds| bounds.total())
    }

    /// Whether the recorded operation counts satisfy the procedure's
    /// registered complexity class from `registries/procedures.toml` over
    /// `snapshot` (never a quadratic `n²` fallback).
    #[must_use]
    pub fn within_registered_bound(&self, complexity: &str, snapshot: &Snapshot) -> bool {
        let Some(bounds) = Self::registered_bounds(complexity, snapshot) else {
            return false;
        };
        self.entries <= bounds.entries
            && self.legs <= bounds.legs
            && self.comparisons <= bounds.comparisons
    }
}

/// A registered procedure (plan §11.1).
pub trait Procedure {
    /// The registry id (`family.name`).
    fn id(&self) -> &'static str;
    /// The version this code implements; current or explicitly retained.
    fn version(&self) -> u16;
    fn params(&self) -> &Params;
    /// Declared inputs beyond the parameters (a date, a period, an account),
    /// as canonical strings.
    fn inputs(&self) -> Vec<(String, String)> {
        Vec::new()
    }
    /// Emit findings over the snapshot. Order is irrelevant: the run sorts
    /// them canonically. Every unit of work is charged to `work` with `?`,
    /// so a run past its budget or cancelled stops at that charge.
    fn run(
        &self,
        snapshot: &Snapshot,
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError>;
}

/// The certified result of one run: what was computed, over what, with what,
/// and a digest an opposing expert can reproduce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcedureRun {
    pub procedure: String,
    pub version: u16,
    pub claim: Claim,
    pub evidence: String,
    pub coordinate: Coordinate,
    pub parameters: Vec<(String, i128)>,
    pub inputs: Vec<(String, String)>,
    pub parameters_digest: [u8; 32],
    /// The snapshot's digest: every entry's vid, digest and recorded commit.
    pub inputs_digest: [u8; 32],
    /// Entries in the snapshot.
    pub population: u64,
    pub work: Work,
    /// Sorted: severity descending, statistic descending, citations ascending.
    pub findings: Vec<Finding>,
    pub findings_digest: [u8; 32],
    pub decision_card: fa_policy::DecisionCard,
    pub decision_card_digest: [u8; 32],
}

impl ProcedureRun {
    /// Structured summary line logging population size, parameters digest,
    /// and findings count for audit and test transcripts.
    #[must_use]
    pub fn log_line(&self) -> String {
        let mut hex = String::with_capacity(64);
        for b in &self.parameters_digest {
            use core::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        format!(
            "lantern_run procedure={} population={} parameters_digest={hex} findings={}",
            self.procedure,
            self.population,
            self.findings.len()
        )
    }
}

/// The registry row of `id`, or `Unregistered`.
pub fn bind(id: &str) -> Result<Row, LanternError> {
    Procedures::embedded()?
        .get(id)
        .cloned()
        .ok_or_else(|| LanternError::Unregistered {
            procedure: id.to_string(),
        })
}

/// Resolve the current registry row or an explicitly retained durable version.
pub fn bind_version(id: &str, version: u16) -> Result<Row, LanternError> {
    let mut row = bind(id)?;
    if row.version == version {
        return Ok(row);
    }
    if version == 1
        && row.version == 2
        && matches!(id, jet::RoundAmounts::ID | jet::PeriodEndTiming::ID)
    {
        row.version = 1;
        row.effective_through = fa_registry::procedures::EffectiveThrough::NotTaken;
        return Ok(row);
    }
    if version == 2
        && row.version == 3
        && matches!(id, graph::Layering::ID | graph::PartyLayering::ID)
    {
        row.version = 2;
        return Ok(row);
    }
    if matches!(
        (id, version, row.version),
        (cutoff::LookbackPreferences::ID, 3, 4) | (cutoff::LookbackFraudulentTransfer::ID, 1, 2)
    ) {
        row.version = version;
        return Ok(row);
    }
    if id == cutoff::ReconIntercompany::ID && version == 2 && row.version == 3 {
        row.version = 2;
        row.effective_through = fa_registry::procedures::EffectiveThrough::NotTaken;
        row.tie_break = fa_registry::procedures::TieBreak::AccountVid;
        return Ok(row);
    }
    if id == cutoff::ReconLapping::ID && matches!(version, 2 | 3) && row.version == 4 {
        row.version = version;
        row.complexity = "O(legs log legs)".into();
        return Ok(row);
    }
    if id == cutoff::SolvencyCashFlowTest::ID && version == 5 && row.version == 6 {
        row.version = 5;
        return Ok(row);
    }
    Err(LanternError::Version {
        procedure: row.id,
        code: version,
        registry: row.version,
    })
}

/// Deterministic work budget for `procedure` over `snapshot`, derived from the
/// procedure's registered `complexity` bound in `registries/procedures.toml`.
pub fn default_budget(procedure: &str, snapshot: &Snapshot) -> Result<u64, LanternError> {
    let row = bind(procedure)?;
    Work::registered_budget(&row.complexity, snapshot).ok_or_else(|| LanternError::Parameter {
        procedure: row.id,
        name: "complexity".into(),
        message: format!(
            "cannot derive registered work budget for complexity `{}` over current snapshot",
            row.complexity
        ),
    })
}

fn digest(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(domain);
    h.update(bytes);
    h.finalize().0
}

/// Run `procedure` over the trunk of `book` as known at `known_at` (the head
/// when `None`), with the historical folds read through `effective_through`
/// when one is declared. The query context checkpoints snapshot acquisition
/// and supplies the procedure meter's cancellation source; procedures receive
/// only the meter, not the storage context.
pub fn run<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    known_at: Option<CommitSeq>,
    effective_through: Option<DateDay>,
    procedure: &dyn Procedure,
) -> Result<ProcedureRun, LanternError> {
    let snapshot = Snapshot::read(db, cx, book, known_at, effective_through)?;
    run_over_metered(&snapshot, book, procedure, None, Some(cx))
}

/// Run `procedure` over an already-read snapshot (the witness re-runs over a
/// permuted one), with no budget and no cancellation source.
pub fn run_over(
    snapshot: &Snapshot,
    book: &BookContext,
    procedure: &dyn Procedure,
) -> Result<ProcedureRun, LanternError> {
    run_over_metered(snapshot, book, procedure, None, None)
}

/// Run `procedure` over an already-read snapshot under a [`Meter`]: the run
/// stops at the first charge past `budget` (`BudgetExhausted`) or after
/// `cancellation` reports cancelled (`Cancelled`), and returns no finding.
pub fn run_over_metered(
    snapshot: &Snapshot,
    book: &BookContext,
    procedure: &dyn Procedure,
    budget: Option<u64>,
    cancellation: Option<&dyn Cancellation>,
) -> Result<ProcedureRun, LanternError> {
    let mut meter = Meter::new(procedure.id(), budget, cancellation);
    meter.checkpoint()?;
    let row = bind_version(procedure.id(), procedure.version())?;
    let params = procedure.params();
    if params.procedure != row.id {
        return Err(LanternError::Parameter {
            procedure: row.id,
            name: "params".into(),
            message: format!("parameters belong to `{}`", params.procedure),
        });
    }
    let inputs = procedure.inputs();
    for (name, _) in &inputs {
        if !row.inputs.iter().any(|i| &i.name == name) {
            return Err(LanternError::Parameter {
                procedure: row.id,
                name: name.clone(),
                message: "not a registered input".into(),
            });
        }
    }
    let parameters = params.values();
    let parameters_digest = {
        let mut w = Writer::new();
        w.str(&row.id).u16(row.version);
        w.list(&parameters, |w, (k, v)| {
            w.str(k).i128(*v);
        });
        w.list(&inputs, |w, (k, v)| {
            w.str(k).str(v);
        });
        digest(PARAMETERS_DIGEST_DOMAIN, &w.finish()?)
    };
    let mut findings = procedure.run(snapshot, book, &mut meter)?;
    meter.checkpoint()?;
    let inputs_digest = if procedure.id() == kiting::Kiting::ID {
        kiting::inputs_digest(snapshot, &mut meter)?
    } else {
        snapshot.inputs_digest
    };
    let work = meter.work();
    for f in &findings {
        f.check(&row.id, row.version)?;
    }
    let mut keyed = Vec::with_capacity(findings.len());
    for f in findings.drain(..) {
        let mut cites = Vec::with_capacity(f.cites.len());
        for c in &f.cites {
            cites.push(c.canonical_bytes()?);
        }
        keyed.push((cites, f));
    }
    keyed.sort_by(|(ca, a), (cb, b)| {
        b.severity
            .cmp(&a.severity)
            .then(b.statistic.value.cmp(&a.statistic.value))
            .then_with(|| ca.cmp(cb))
            .then_with(|| a.narrative.cmp(&b.narrative))
            .then_with(|| a.statistic.name.cmp(&b.statistic.name))
            .then(a.statistic.scale.cmp(&b.statistic.scale))
            .then(a.statistic.population.cmp(&b.statistic.population))
    });
    let findings: Vec<Finding> = keyed.into_iter().map(|(_, f)| f).collect();
    let findings_digest = {
        let mut w = Writer::new();
        w.str(&row.id)
            .u16(row.version)
            .fixed(&parameters_digest)
            .fixed(&inputs_digest);
        snapshot.coordinate.encode(&mut w);
        w.list(&findings, |w, f| f.encode(w));
        digest(FINDINGS_DIGEST_DOMAIN, &w.finish()?)
    };
    let population = snapshot.entries.len() as u64;
    let policy_oid = fa_policy::Steward::embedded()?.policy_oid;
    let decision_card = fa_policy::decide_lantern_threshold(
        Some(policy_oid),
        policy_oid,
        &row.id,
        row.version,
        &parameters,
        population,
    );
    let decision_card_digest = decision_card.digest()?;
    meter.checkpoint()?;
    Ok(ProcedureRun {
        procedure: row.id,
        version: row.version,
        claim: row.claim,
        evidence: row.evidence,
        coordinate: snapshot.coordinate,
        parameters,
        inputs,
        parameters_digest,
        inputs_digest,
        population,
        work,
        findings,
        findings_digest,
        decision_card,
        decision_card_digest,
    })
}

/// A finding's canonical bytes, for callers that want to store or compare it.
pub fn finding_bytes(f: &Finding) -> Result<Vec<u8>, LanternError> {
    Ok(f.canonical_bytes()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn citations_round_trip_and_refuse_an_unknown_tag() {
        let cites = vec![
            Cite::Entry(VId(5)),
            Cite::Leg {
                entry: VId(5),
                ordinal: 2,
            },
            Cite::Account(VId(9)),
            Cite::Period("FY2026-P03".into()),
            Cite::Document(Oid([3; 32])),
            Cite::Principal(VId(7)),
            Cite::Approval(VId(11)),
            Cite::Attestation(VId(13)),
        ];
        for c in &cites {
            let bytes = c.canonical_bytes().unwrap();
            let mut r = Reader::new(&bytes);
            assert_eq!(&Cite::decode(&mut r).unwrap(), c);
        }
        // A planted free-text citation kind: there is no tag for it, so it
        // cannot be decoded into a finding.
        let mut w = Writer::new();
        w.u8(9).str("the vendor told me so");
        let bytes = w.finish().unwrap();
        let mut r = Reader::new(&bytes);
        assert!(Cite::decode(&mut r).is_err());
    }

    #[test]
    fn parameters_start_from_the_registry_and_refuse_unknown_names() {
        let p = Params::defaults("jet.round_amounts").unwrap();
        assert_eq!(p.get("round_power").unwrap(), 3);
        let p = p.set("round_power", 2).unwrap();
        assert_eq!(p.get("round_power").unwrap(), 2);
        assert!(matches!(
            p.clone().set("fudge", 1),
            Err(LanternError::Parameter { name, .. }) if name == "fudge"
        ));
        assert!(matches!(
            Params::defaults("graph.unregistered_test"),
            Err(LanternError::Unregistered { .. })
        ));
    }

    #[test]
    fn severity_tags_are_stable() {
        for s in [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert_eq!(Severity::from_tag(s.tag()), Some(s));
        }
        assert_eq!(Severity::from_tag(5), None);
        assert!(Severity::Critical > Severity::Info);
    }

    /// Doctrine 3: no procedure reads a clock, entropy, the network or the
    /// filesystem. The crate's sources name none of those facilities.
    #[test]
    fn the_crate_names_no_clock_entropy_network_or_filesystem() {
        let sources = [
            include_str!("lib.rs"),
            include_str!("snapshot.rs"),
            include_str!("projection.rs"),
            include_str!("projection/entity.rs"),
            include_str!("projection/transport.rs"),
            include_str!("jet.rs"),
            include_str!("duplicates.rs"),
            include_str!("numbers.rs"),
            include_str!("digits.rs"),
            include_str!("cutoff.rs"),
            include_str!("cutoff/attribution.rs"),
            include_str!("cutoff/intercompany.rs"),
            include_str!("cutoff/investor_transfers.rs"),
            include_str!("cutoff/reconciliation_arithmetic.rs"),
            include_str!("cutoff/register_claim.rs"),
            include_str!("aging.rs"),
            include_str!("amount.rs"),
            include_str!("assertion_drift.rs"),
            include_str!("bank_reconciliation.rs"),
            include_str!("kiting.rs"),
            include_str!("kiting/search.rs"),
            include_str!("witness.rs"),
            include_str!("graph.rs"),
            include_str!("graph/cycles.rs"),
            include_str!("graph/louvain.rs"),
            include_str!("graph/maxflow.rs"),
            include_str!("trace.rs"),
            include_str!("trace/tests.rs"),
            include_str!("catalog.rs"),
            include_str!("catalog/network.rs"),
            include_str!("catalog/network/engine.rs"),
            include_str!("conformal.rs"),
            include_str!("sample.rs"),
            include_str!("solvency.rs"),
        ];
        let forbidden = [
            "std::time",
            "SystemTime",
            "Instant::now",
            "std::fs",
            "std::net",
            "rand",
            "getrandom",
            "std::env",
        ];
        for src in sources {
            // Only code lines count: this test names the facilities in its
            // own string literals and doc comments.
            for line in src.lines().filter(|l| {
                let t = l.trim_start();
                !t.starts_with("//") && !t.starts_with('"') && !t.contains("forbidden")
            }) {
                for f in forbidden {
                    assert!(
                        !line.contains(f),
                        "{f} appears in a lantern source line: {line}"
                    );
                }
            }
        }
    }

    fn empty_snapshot_and_book() -> (Snapshot, BookContext) {
        let units = fa_money::UnitRegistry::with_defaults();
        let calendar = fa_time::FiscalCalendar::monthly("cal", 1, 1).unwrap();
        let book_id = Id128([0x4c; 16]);
        let book = BookContext {
            book_id,
            calendar,
            units,
            seal_key: fa_model::SealKey([0x33; 32]),
            symbols: fa_model::SymbolTable::compiled(),
        };
        let snapshot = Snapshot {
            coordinate: Coordinate {
                book_id,
                known_at: CommitSeq(1),
                effective_through: Some(DateDay::from_ymd(2026, 4, 30).unwrap()),
            },
            entries: Vec::new(),
            accounts: std::collections::BTreeMap::new(),
            roles: fa_journal::AccountRoles::default(),
            periods: std::collections::BTreeMap::new(),
            transitions: std::collections::BTreeMap::new(),
            open_items_as_of: None,
            rea: fa_journal::rea::ReaSnapshot {
                known_at: CommitSeq(1),
                parties: std::collections::BTreeMap::new(),
                instruments: std::collections::BTreeMap::new(),
                legal_entities: std::collections::BTreeMap::new(),
                external_ids: std::collections::BTreeMap::new(),
                relationships: Vec::new(),
                events: std::collections::BTreeMap::new(),
                deposit_profiles: Vec::new(),
            },
            declared_entities: std::collections::BTreeMap::new(),
            attestations: std::collections::BTreeMap::new(),
            documents: std::collections::BTreeMap::new(),
            supplements: std::collections::BTreeMap::new(),
            bank_reconciliations: Some(Vec::new()),
            bank_transfers: Some(Vec::new()),
            inputs_digest: [0x11; 32],
        };
        (snapshot, book)
    }

    struct StepLoop<'a> {
        params: Params,
        steps: u64,
        taken: &'a std::cell::Cell<u64>,
        cancel_after: Option<(u64, &'a std::cell::Cell<bool>)>,
        discard: bool,
    }

    impl<'a> StepLoop<'a> {
        fn new(steps: u64, taken: &'a std::cell::Cell<u64>) -> Self {
            Self {
                params: Params::defaults("jet.weekend").unwrap(),
                steps,
                taken,
                cancel_after: None,
                discard: false,
            }
        }
    }

    impl Procedure for StepLoop<'_> {
        fn id(&self) -> &'static str {
            "jet.weekend"
        }
        fn version(&self) -> u16 {
            1
        }
        fn params(&self) -> &Params {
            &self.params
        }
        fn run(
            &self,
            _snapshot: &Snapshot,
            _book: &BookContext,
            work: &mut Meter<'_>,
        ) -> Result<Vec<Finding>, LanternError> {
            for step in 0..self.steps {
                if let Some((after, cancel)) = self.cancel_after
                    && step == after
                {
                    cancel.set(true);
                }
                self.taken.set(self.taken.get() + 1);
                if self.discard {
                    let _ = work.compare(1);
                } else {
                    work.compare(1)?;
                }
            }
            Ok(vec![Finding {
                procedure: "jet.weekend".into(),
                version: 1,
                severity: Severity::Low,
                statistic: Statistic::count("steps", self.steps, self.steps.max(1)),
                cites: vec![Cite::Entry(VId(1))],
                narrative: "ran every step".into(),
            }])
        }
    }

    struct CancelFlag<'a>(&'a std::cell::Cell<bool>);

    impl Cancellation for CancelFlag<'_> {
        fn cancelled(&self) -> bool {
            self.0.get()
        }
    }

    #[test]
    fn procedures_run_under_stripped_cx() {
        the_crate_names_no_clock_entropy_network_or_filesystem();
        let clippy_cfg = include_str!("../clippy.toml");
        for banned in [
            "std::time::SystemTime",
            "std::time::Instant",
            "std::fs::File",
            "std::net::TcpStream",
        ] {
            assert!(clippy_cfg.contains(banned), "missing clippy ban: {banned}");
        }

        let (snapshot, book) = empty_snapshot_and_book();
        let registry = Procedures::embedded().unwrap();
        assert!(!registry.rows.is_empty());
        for row in &registry.rows {
            let budget = default_budget(&row.id, &snapshot).expect("registered complexity budget");
            let bounds =
                Work::registered_bounds(&row.complexity, &snapshot).expect("registered bounds");
            assert_eq!(budget, bounds.total(), "{}", row.id);
        }

        let weekend = crate::jet::Weekend::new().unwrap();
        let budget = default_budget(crate::jet::Weekend::ID, &snapshot).unwrap();
        let run = run_over_metered(&snapshot, &book, &weekend, Some(budget), None).unwrap();
        assert!(run.findings.is_empty());
        assert_eq!(run.work, Work::default());
    }

    #[test]
    fn budget_exhaustion_refuses_mid_run() {
        let (snapshot, book) = empty_snapshot_and_book();
        let taken = std::cell::Cell::new(0);
        let err = run_over_metered(
            &snapshot,
            &book,
            &StepLoop::new(1_000_000, &taken),
            Some(100),
            None,
        )
        .expect_err("a run past its budget is refused mid-run");
        assert!(
            matches!(
                &err,
                LanternError::BudgetExhausted {
                    procedure,
                    used: 101,
                    budget: 100,
                    ..
                } if procedure == "jet.weekend"
            ),
            "{err:?}"
        );
        assert_eq!(taken.get(), 101);
        assert!(err.fix_hint().is_some_and(|f| f.contains("work budget")));

        let taken = std::cell::Cell::new(0);
        let mut discard_proc = StepLoop::new(1_000, &taken);
        discard_proc.discard = true;
        let err = run_over_metered(&snapshot, &book, &discard_proc, Some(10), None)
            .expect_err("discarded refusal still refuses the run");
        assert!(matches!(
            err,
            LanternError::BudgetExhausted {
                used: 11,
                budget: 10,
                ..
            }
        ));

        let taken = std::cell::Cell::new(0);
        let run = run_over_metered(
            &snapshot,
            &book,
            &StepLoop::new(100, &taken),
            Some(100),
            None,
        )
        .expect("a run within its budget completes");
        assert_eq!(run.findings.len(), 1);
        assert_eq!(run.work.comparisons, 100);
    }

    #[test]
    fn cancellation_is_observed_inside_run() {
        let (snapshot, book) = empty_snapshot_and_book();

        let cancel = std::cell::Cell::new(true);
        let taken = std::cell::Cell::new(0);
        let err = run_over_metered(
            &snapshot,
            &book,
            &StepLoop::new(1_000_000, &taken),
            None,
            Some(&CancelFlag(&cancel)),
        )
        .expect_err("a cancelled caller stops the run before entering");
        assert!(
            matches!(
                &err,
                LanternError::Cancelled { procedure, used: 0 } if procedure == "jet.weekend"
            ),
            "{err:?}"
        );
        assert_eq!(taken.get(), 0);

        let cancel = std::cell::Cell::new(false);
        let taken = std::cell::Cell::new(0);
        let mut procedure = StepLoop::new(1_000_000, &taken);
        procedure.cancel_after = Some((5_000, &cancel));
        let err = run_over_metered(
            &snapshot,
            &book,
            &procedure,
            None,
            Some(&CancelFlag(&cancel)),
        )
        .expect_err("cancellation arriving mid-run stops it within one interval");
        let LanternError::Cancelled { used, .. } = err else {
            panic!("{err:?}");
        };
        assert!(
            used > 5_000 && used <= 5_000 + CANCELLATION_INTERVAL,
            "observed at {used}"
        );
        assert_eq!(taken.get(), used);
    }

    #[test]
    fn i128_min_legs_refuse_with_overflow_and_payroll_dedups_nonadjacent_principals() {
        use fa_journal::AccountRoleSpec;
        use fa_journal::genesis::UnitPolicy;
        use fa_journal::rea::PartyRow;
        use fa_journal::rows::AccountRow;
        use fa_model::{
            ControlPayload, EntryClass, EntryOrigin, EntryPayload, Erasable, LegPayload,
            PARTY_DIMENSION, PartyKind, account_vid,
        };
        use fa_money::{Amount, Side};

        let (mut snapshot, book) = empty_snapshot_and_book();
        let usd = book.units.lookup("USD").unwrap();
        let inv_vid = account_vid(book.book_id, "1300");
        let pay_vid = account_vid(book.book_id, "5100");
        let cash_vid = account_vid(book.book_id, "1000");

        for (vid, code, name, account_type, normal_balance) in [
            (cash_vid, "1000", "Cash", 1u8, 0u8),
            (inv_vid, "1300", "Inventory", 1u8, 0u8),
            (pay_vid, "5100", "Payroll", 5u8, 0u8),
        ] {
            snapshot.accounts.insert(
                vid,
                AccountRow {
                    vid,
                    code: code.into(),
                    name: name.into(),
                    account_type,
                    normal_balance,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    created_at: CommitSeq(1),
                    limit: None,
                },
            );
        }

        let make_role = |vid: VId, account: VId, role: &str, key: &[u8]| SnapshotEntry {
            vid,
            entry: EntryPayload {
                schema_minor: 0,
                book_id: book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::SCHEMA_CONTROL,
                effective_date: DateDay::from_ymd(2026, 1, 1).unwrap(),
                document_date: None,
                description: Erasable::seal(
                    &role.to_string(),
                    None,
                    &book.seal_key,
                    [1; 32],
                    [1; 24],
                ),
                effective_period: None,
                unit_totals: Vec::new(),
                legs: Vec::new(),
                control: Some(ControlPayload::SchemaChange {
                    kind: fa_journal::account_role::SCHEMA_CHANGE_ACCOUNT_ROLE,
                    canonical_bytes: AccountRoleSpec {
                        account,
                        role: role.into(),
                        assigned: true,
                    }
                    .encode()
                    .unwrap(),
                }),
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Control {
                    control_kind: fa_model::ControlKind::CHART_INSTALL,
                    spec_body_digest: [1; 32],
                },
                principal_ref: VId(7),
                session_ref: None,
                evidence: Vec::new(),
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            }
            .seal(Vec::new(), None)
            .unwrap(),
            recorded_at: CommitSeq(1),
            period: String::new(),
            approvals: Vec::new(),
        };

        let make_posting =
            |vid: VId, acct: VId, amount: i128, party: Option<VId>, key: &[u8]| {
                let mut debit = LegPayload::simple(Side::Debit, acct, Amount::new(usd, 100));
                if let Some(p) = party {
                    debit.dimension_set.push((PARTY_DIMENSION, p));
                }
                let credit = LegPayload::simple(Side::Credit, cash_vid, Amount::new(usd, 100));
                let legs = vec![debit, credit];
                let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
                let mut sealed = EntryPayload {
                    schema_minor: 0,
                    book_id: book.book_id,
                    branch_id: Id128::TRUNK,
                    class: EntryClass::ORIGINAL,
                    effective_date: DateDay::from_ymd(2026, 1, 15).unwrap(),
                    document_date: None,
                    description: Erasable::seal(
                        &"posting".to_string(),
                        None,
                        &book.seal_key,
                        [2; 32],
                        [2; 24],
                    ),
                    effective_period: None,
                    unit_totals,
                    legs,
                    control: None,
                    base_totals: None,
                    idempotency_key: key.to_vec(),
                    origin: EntryOrigin::Intent {
                        intent_oid: Oid([2; 32]),
                        intent_kind: 1,
                    },
                    principal_ref: VId(7),
                    session_ref: None,
                    evidence: Vec::new(),
                    supersession: Vec::new(),
                    pending: None,
                    external_ids: Vec::new(),
                    extensions: Vec::new(),
                    tags: Vec::new(),
                }
                .seal(Vec::new(), None)
                .unwrap();
                for leg in &mut sealed.proposal.legs {
                    leg.amount.mantissa = amount;
                }
                SnapshotEntry {
                    vid,
                    entry: sealed,
                    recorded_at: CommitSeq(2),
                    period: "FY2026-P01".into(),
                    approvals: Vec::new(),
                }
            };

        snapshot.entries.push(make_role(VId(1), inv_vid, "inventory", b"r-inv"));
        snapshot.entries.push(make_role(VId(2), pay_vid, "payroll", b"r-pay"));
        snapshot.fold_roles().unwrap();

        // 1. i128::MIN leg refuses with Overflow rather than wrapping to negative.
        let mut min_snap = snapshot.clone();
        min_snap.entries.push(make_posting(
            VId(10),
            inv_vid,
            i128::MIN,
            None,
            b"min-inv",
        ));
        assert!(matches!(
            run_over(&min_snap, &book, &aging::InventoryAging::new().unwrap()),
            Err(LanternError::Overflow(_))
        ));
        assert!(matches!(
            run_over(&min_snap, &book, &cutoff::SubsequentEvents::new().unwrap()),
            Err(LanternError::Overflow(_))
        ));

        // 2. PayrollGhost deduplicates alternating non-adjacent principals (A, B, A).
        let party_a = VId(101);
        let party_b = VId(102);
        for (vid, code) in [(party_a, "EMP-A"), (party_b, "EMP-B")] {
            snapshot.rea.parties.insert(
                vid,
                PartyRow {
                    vid,
                    dimension_value_vid: vid,
                    code: code.into(),
                    kind: PartyKind::Employee,
                    name: Erasable::seal(
                        &code.to_string(),
                        None,
                        &book.seal_key,
                        [3; 32],
                        [3; 24],
                    ),
                    identifiers: Vec::new(),
                    external_ids: Vec::new(),
                    created_at: CommitSeq(1),
                },
            );
        }
        snapshot
            .entries
            .push(make_posting(VId(20), pay_vid, 50_000, Some(party_a), b"p1"));
        snapshot
            .entries
            .push(make_posting(VId(21), pay_vid, 50_000, Some(party_b), b"p2"));
        snapshot
            .entries
            .push(make_posting(VId(22), pay_vid, 50_000, Some(party_a), b"p3"));

        let run = run_over(&snapshot, &book, &cutoff::PayrollGhost::new().unwrap()).unwrap();
        assert_eq!(run.findings.len(), 1);
        let principal_cites: Vec<VId> = run.findings[0]
            .cites
            .iter()
            .filter_map(|c| match c {
                Cite::Principal(v) => Some(*v),
                _ => None,
            })
            .collect();
        assert_eq!(principal_cites, vec![party_a, party_b]);
    }
}
