//! Migration runs (plan §8.6, Appendix A `MigrationRun`, bead fa-xo0).
//!
//! A run is a lifecycle object, `Open → Finalized | Abandoned`, whose
//! history is exactly its `MigrationControl` records (class 22): `Open`
//! journals the run's immutable body — the legacy trial balance as typed
//! lines, sorted `(account_code, unit, signed mantissa)`, with the trial
//! balance document cited as its evidence — and every later record moves the
//! run's `state` projection by compare-and-set in the same transaction.
//!
//! **Staging is in the same engine and invisible until activation.** While
//! the run is `Open`, `Migration` entries (`post`, with origin
//! `Migration { run_ref }`) commit durably into the run's Opening period,
//! one chunk per entry, and [`visible_at`] — the FA-INV-07 migration
//! predicate, implemented once here — hides them from every fold at every
//! known-at. `Finalize` is one control record: it refolds the run's chunks
//! at the head it commits on (the §5.10 aggregate guard), refuses unless
//! the fold equals the declared lines exactly, binds the ordered chunk list
//! in its `tie_out_digest`, and needs two Human approvals of that proposal
//! (the interim `MigrationAttestation`, ruling 3236 R4). From its commit
//! on, the run's entries are visible at every known-at at or after it; at an
//! earlier known-at they never were. `Abandon` makes them permanently
//! invisible; nothing is deleted, and a retry is a new run under a new key
//! whose entry identities include the new run.
//!
//! **Modes** (plan §8.6). `OpeningOnly`: the opening balances, in the
//! Opening period. `PeriodBalances` (the mid-year go-live): the opening
//! balances at the fiscal-year start, then one or more chunks in each
//! elapsed period before the book's opening date — those periods are born
//! `Historical` (genesis) — and the body declares, per period, the legacy
//! trial balance as of its end. Finalize ties out cumulatively: the opening
//! chunks to the opening lines, and the opening plus every period through
//! `p` to `p`'s lines. Both modes' chunks count in trunk folds once the run
//! is Finalized. `FullDetail` (ruling 3675): legacy journal entries as
//! detail chunks in a contiguous run of declared Historical periods ending
//! at the book's opening date, anchored by `detail_base` (the trial balance
//! at the start of the first declared period); one cumulative chain ties
//! out `detail_base + Σ detail through p` to each `p`'s lines. Not sole
//! source: the Opening chunks tie to `lines`, `lines` must equal the chain
//! at the run's opening date, and a detail chunk counts in folds iff it is
//! dated on or after the run's opening date (earlier detail is summarized by
//! the Opening chunks and stays journaled for drill-down). Sole source: no
//! Opening chunk, no `lines`, no `detail_base`; every detail chunk counts.
//! The legacy system's own timestamps ride `EntryOrigin::Migration` as
//! provenance and are never read as recorded time (doctrine 6).
//!
//! Run controls share the book/principal idempotency namespace with posting
//! and batches. Their successful claims publish atomically with the control;
//! exact legacy controls remain immutable retry anchors without backfilling.

use std::collections::{BTreeMap, BTreeSet};

use fa_model::symbols::{label, property, relation};
use fa_model::{
    ApprovalRef, ControlKind, ControlPayload, DecodeError, Entry, EntryClass, EntryOrigin,
    EntryPayload, Erasable, EvidenceRef, Id128, Oid, Reader, Writer, account_vid, domain_digest,
    entry_mirrors, entry_vid, migration_run_vid,
};
use fa_money::UnitId;
use fa_policy::{Capability, Intent, Party};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteBatch, WriteMismatchPolicy, WriteTxn, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::evidence::{evidenced_by, resolve_documents};
use crate::genesis::BookContext;
use crate::object::{self, ObjectKind};
use crate::policy::{
    authorize_approvals, capability_witness, epoch_witness, refusal as denial, steward,
};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{ScalarReads, bytes, edge_id, prop, scalar_bytes, scalar_text};

mod visibility;
pub use visibility::verify_run_visibility_at;
mod source;
pub use fa_model::migration_source::{SourceChunk, SourceManifest};
pub(crate) use source::witness_source_member;
pub use source::{
    SOURCE_TIE_OUT_DOMAIN, SourceCoverage, bind_source, read_source_manifest_at,
    source_binding_proposal,
};

/// Canonical bytes of a run body: `u16 version ‖ book_id[16] ‖ str run_key
/// ‖ str source_system ‖ u8 mode ‖ trial_balance oid[32] ‖ i32 opening_date
/// ‖ list(str account_code ‖ u32 unit ‖ i128 mantissa)`, then for
/// `PeriodBalances` and `FullDetail` `list(str period_code ‖ trial_balance
/// oid[32] ‖ list(lines))`, then for `FullDetail` only `list(detail_base
/// lines) ‖ u8 sole_opening_source`.
pub const RUN_BODY_VERSION: u16 = 1;
/// The run body's digest: the `_fa_digest` mirror and the `Open` record's
/// `tie_out_digest`.
pub const RUN_BODY_DOMAIN: &[u8] = b"fa:migration-run-body:v1";
/// `H(domain ‖ body_digest ‖ list(chunk vid ‖ proposal_digest))`: the
/// ordered chunk set a `Finalize` (or `Abandon`) binds.
pub const TIE_OUT_DOMAIN: &[u8] = b"fa:migration-tie-out:v1";
pub const MAX_RUN_KEY_BYTES: usize = 64;
pub const MAX_ACCOUNT_CODE_BYTES: usize = 64;
pub const MAX_TRIAL_BALANCE_LINES: usize = fa_model::limits::MAX_LEGS_PER_ENTRY;
/// The elapsed periods one `PeriodBalances` run may declare.
pub const MAX_RUN_PERIODS: usize = 256;
pub const MAX_PERIOD_CODE_BYTES: usize = 64;
/// The complete canonical body, matching the independent migration proof
/// decoder's bound. Storage fragments never enlarge this semantic limit.
pub const MAX_RUN_BODY_BYTES: usize = 8 * 1024 * 1024;

/// `ControlPayload::MigrationControl.kind` (plan Appendix A).
pub mod kind {
    pub const OPEN: u8 = 0;
    pub const FINALIZE: u8 = 1;
    pub const ABANDON: u8 = 2;
    pub const BIND_SOURCE: u8 = 3;
}

pub use fa_palimpsest::{PeriodBalance, RunMode, RunState, TrialBalanceLine};

/// A run's immutable body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunBody {
    pub book_id: Id128,
    pub run_key: String,
    pub source_system: String,
    pub mode: RunMode,
    /// The legacy trial balance document; the `Open` record cites it.
    pub trial_balance: Oid,
    /// The first day of a fiscal year: the Opening period's one day.
    pub opening_date: DateDay,
    /// Strictly ascending by `(account_code, unit)`.
    pub lines: Vec<TrialBalanceLine>,
    /// `PeriodBalances`: every elapsed period from the opening date to the
    /// book's opening date. `FullDetail`: a contiguous run of Historical
    /// periods ending at the book's opening date. In calendar order; empty
    /// for `OpeningOnly`.
    pub periods: Vec<PeriodBalance>,
    /// `FullDetail` only (empty otherwise): the legacy trial balance at the
    /// start of the first declared period; empty for an import from legacy
    /// inception.
    pub detail_base: Vec<TrialBalanceLine>,
    /// `FullDetail` only: the detail is the sole source of the opening
    /// balances (no Opening chunk, no `lines`, no `detail_base`).
    pub sole_opening_source: bool,
}

fn encode_lines(w: &mut Writer, lines: &[TrialBalanceLine]) {
    w.list(lines, |w, l| {
        w.str(&l.account_code).u32(l.unit.0).i128(l.mantissa);
    });
}

fn decode_lines(
    r: &mut Reader<'_>,
    field: &'static str,
) -> Result<Vec<TrialBalanceLine>, DecodeError> {
    r.list(MAX_TRIAL_BALANCE_LINES, field, |r| {
        Ok(TrialBalanceLine {
            account_code: r
                .str(MAX_ACCOUNT_CODE_BYTES, "run.line.account")?
                .to_string(),
            unit: UnitId(r.u32("run.line.unit")?),
            mantissa: r.i128("run.line.mantissa")?,
        })
    })
}

impl RunBody {
    #[must_use]
    pub fn vid(&self) -> VId {
        migration_run_vid(self.book_id, &self.run_key)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::new();
        w.u16(RUN_BODY_VERSION)
            .fixed(&self.book_id.0)
            .str(&self.run_key)
            .str(&self.source_system)
            .u8(self.mode.tag())
            .fixed(&self.trial_balance.0)
            .i32(self.opening_date.0);
        encode_lines(&mut w, &self.lines);
        if self.mode != RunMode::OpeningOnly {
            w.list(&self.periods, |w, p| {
                w.str(&p.period_code).fixed(&p.trial_balance.0);
                encode_lines(w, &p.lines);
            });
        }
        if self.mode == RunMode::FullDetail {
            encode_lines(&mut w, &self.detail_base);
            w.u8(u8::from(self.sole_opening_source));
        }
        w.finish().map_err(|e| KernelError::Model(e.into()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, KernelError> {
        if bytes.len() > MAX_RUN_BODY_BYTES {
            return Err(KernelError::Corrupt(format!(
                "migration run body exceeds {MAX_RUN_BODY_BYTES} bytes"
            )));
        }
        let mut r = Reader::new(bytes);
        let body = (|| -> Result<Self, DecodeError> {
            if r.u16("run.version")? != RUN_BODY_VERSION {
                return Err(r.invalid("run.version"));
            }
            let book_id = Id128(r.fixed("run.book_id")?);
            let run_key = r.str(MAX_RUN_KEY_BYTES, "run.key")?.to_string();
            let source_system = r
                .str(fa_model::limits::MAX_SYSTEM_BYTES, "run.source_system")?
                .to_string();
            let mode = match r.u8("run.mode")? {
                0 => RunMode::OpeningOnly,
                1 => RunMode::PeriodBalances,
                2 => RunMode::FullDetail,
                t => return Err(r.bad_tag("run.mode", t)),
            };
            let trial_balance = Oid(r.fixed("run.trial_balance")?);
            let opening_date = DateDay(r.i32("run.opening_date")?);
            let lines = decode_lines(&mut r, "run.lines")?;
            let periods = if mode != RunMode::OpeningOnly {
                r.list(MAX_RUN_PERIODS, "run.periods", |r| {
                    Ok(PeriodBalance {
                        period_code: r.str(MAX_PERIOD_CODE_BYTES, "run.period.code")?.to_string(),
                        trial_balance: Oid(r.fixed("run.period.trial_balance")?),
                        lines: decode_lines(r, "run.period.lines")?,
                    })
                })?
            } else {
                Vec::new()
            };
            let (detail_base, sole_opening_source) = if mode == RunMode::FullDetail {
                let base = decode_lines(&mut r, "run.detail_base")?;
                let sole = match r.u8("run.sole_opening_source")? {
                    0 => false,
                    1 => true,
                    t => return Err(r.bad_tag("run.sole_opening_source", t)),
                };
                (base, sole)
            } else {
                (Vec::new(), false)
            };
            r.finish()?;
            Ok(Self {
                book_id,
                run_key,
                source_system,
                mode,
                trial_balance,
                opening_date,
                lines,
                periods,
                detail_base,
                sole_opening_source,
            })
        })()
        .map_err(|e| KernelError::Model(e.into()))?;
        Ok(body)
    }

    pub fn digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(domain_digest(RUN_BODY_DOMAIN, &[&self.canonical_bytes()?]))
    }

    /// The structural law of a body, decided from the body alone: key and
    /// codes within bounds, lines strictly ascending and non-zero, and the
    /// declared balance balanced in every unit.
    fn check(&self, book: &BookContext) -> Result<(), Refusal> {
        let structure = |what: String| {
            Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                what,
                "plan §8.6, Appendix A MigrationRun",
                "fix the named field of the run body and open again",
            )
        };
        if self.book_id != book.book_id {
            return Err(Refusal::new(
                code::COORDINATE,
                exit::USAGE,
                "the run body names another book",
                "plan §2.2 (an object belongs to exactly one book)",
                "set the body's book_id to this book's id",
            ));
        }
        if self.run_key.is_empty() || self.run_key.len() > MAX_RUN_KEY_BYTES {
            return Err(structure(format!(
                "run_key must be 1..={MAX_RUN_KEY_BYTES} bytes"
            )));
        }
        if self.source_system.len() > fa_model::limits::MAX_SYSTEM_BYTES {
            return Err(structure("source_system exceeds max_system_bytes".into()));
        }
        let sole = self.mode == RunMode::FullDetail && self.sole_opening_source;
        if sole {
            if !self.lines.is_empty() || !self.detail_base.is_empty() {
                return Err(structure(
                    "a sole-source FullDetail run declares no opening lines and no detail_base: its detail, from legacy inception, is the opening balances".into(),
                ));
            }
        } else {
            check_lines(book, &self.lines, "the opening trial balance", false)?;
        }
        if self.mode != RunMode::FullDetail
            && (!self.detail_base.is_empty() || self.sole_opening_source)
        {
            return Err(structure(
                "only a FullDetail run declares detail_base or sole_opening_source".into(),
            ));
        }
        match self.mode {
            RunMode::OpeningOnly if !self.periods.is_empty() => {
                return Err(structure("an OpeningOnly run declares no periods".into()));
            }
            RunMode::OpeningOnly => {}
            RunMode::PeriodBalances | RunMode::FullDetail => {
                if self.periods.is_empty() || self.periods.len() > MAX_RUN_PERIODS {
                    return Err(structure(format!(
                        "a PeriodBalances run declares 1..={MAX_RUN_PERIODS} elapsed periods"
                    )));
                }
                let mut seen = std::collections::BTreeSet::new();
                for p in &self.periods {
                    if p.period_code.is_empty() || p.period_code.len() > MAX_PERIOD_CODE_BYTES {
                        return Err(structure(format!(
                            "a period code must be 1..={MAX_PERIOD_CODE_BYTES} bytes"
                        )));
                    }
                    if !seen.insert(p.period_code.as_str()) {
                        return Err(structure(format!(
                            "period `{}` is declared twice",
                            p.period_code
                        )));
                    }
                    // A FullDetail cumulative balance may net to nothing.
                    check_lines(
                        book,
                        &p.lines,
                        &format!("the trial balance at the end of `{}`", p.period_code),
                        self.mode == RunMode::FullDetail,
                    )?;
                }
                if self.mode == RunMode::FullDetail {
                    check_lines(book, &self.detail_base, "detail_base", true)?;
                }
            }
        }
        let fy_start = book
            .calendar
            .fiscal_year_of(self.opening_date)
            .and_then(|fy| book.calendar.year_bounds(fy))
            .map(|(start, _)| start);
        if fy_start.ok() != Some(self.opening_date) {
            return Err(structure(format!(
                "opening_date {} is not the first day of a fiscal year (its Opening period)",
                self.opening_date.render()
            )));
        }
        Ok(())
    }

    /// Whether this run declares `period_code` as one of its elapsed periods.
    #[must_use]
    pub fn declares(&self, period_code: &str) -> bool {
        self.periods.iter().any(|p| p.period_code == period_code)
    }

    /// Every trial balance document the body names, ascending and unique.
    #[must_use]
    pub fn documents(&self) -> Vec<Oid> {
        let mut out: Vec<Oid> = std::iter::once(self.trial_balance)
            .chain(self.periods.iter().map(|p| p.trial_balance))
            .collect();
        out.sort_by_key(|o| o.0);
        out.dedup();
        out
    }
}

/// The law of one declared trial balance, decided from its lines alone:
/// 1..=max lines, codes within bounds, strictly ascending by
/// `(account_code, unit)`, never zero, and balanced in every unit.
fn check_lines(
    book: &BookContext,
    lines: &[TrialBalanceLine],
    what: &str,
    allow_empty: bool,
) -> Result<(), Refusal> {
    let structure = |why: String| {
        Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!("{what}: {why}"),
            "plan §8.6, Appendix A MigrationRun",
            "fix the named field of the run body and open again",
        )
    };
    if (lines.is_empty() && !allow_empty) || lines.len() > MAX_TRIAL_BALANCE_LINES {
        return Err(structure(format!(
            "a trial balance declares 1..={MAX_TRIAL_BALANCE_LINES} lines"
        )));
    }
    for (i, l) in lines.iter().enumerate() {
        if l.account_code.is_empty() || l.account_code.len() > MAX_ACCOUNT_CODE_BYTES {
            return Err(structure(format!(
                "line {i}: account_code must be 1..={MAX_ACCOUNT_CODE_BYTES} bytes"
            )));
        }
        if l.mantissa == 0 {
            return Err(structure(format!(
                "line {i} (`{}`): a declared line is never zero; omit it",
                l.account_code
            )));
        }
    }
    // The stored order: account code, then the unit's place in this book's
    // registry, which a person writing the run never sees. `fa migrate open`
    // puts declared lines in this order itself (fa-4kch); this answers a body
    // built any other way, naming the lines by the codes people type.
    fn key(l: &TrialBalanceLine) -> (&str, UnitId) {
        (l.account_code.as_str(), l.unit)
    }
    if let Some(i) = lines.windows(2).position(|w| key(&w[0]) >= key(&w[1])) {
        let (earlier, later) = (&lines[i], &lines[i + 1]);
        let named = |n: usize, l: &TrialBalanceLine| {
            format!(
                "line {n} (`{}` {})",
                l.account_code,
                unit_name(book, l.unit)
            )
        };
        let (why, fix) = if key(earlier) == key(later) {
            (
                format!(
                    "{} repeats {}: an account declares one line in each unit",
                    named(i + 1, later),
                    named(i, earlier)
                ),
                format!(
                    "declare `{}` in {} once, at the balance the legacy trial balance states",
                    later.account_code,
                    unit_name(book, later.unit)
                ),
            )
        } else {
            (
                format!(
                    "{} stands after {}: lines are in ascending order of account code, then of the unit's registration in this book",
                    named(i + 1, later),
                    named(i, earlier)
                ),
                format!(
                    "put line {} before line {i}, or declare the lines through `fa migrate open`, which orders them",
                    i + 1
                ),
            )
        };
        return Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!("{what}: {why}"),
            "plan §8.6, Appendix A MigrationRun",
            fix,
        )
        .at("line", i + 1));
    }
    let mut per_unit: BTreeMap<UnitId, i128> = BTreeMap::new();
    for l in lines {
        let slot = per_unit.entry(l.unit).or_insert(0);
        *slot = slot
            .checked_add(l.mantissa)
            .ok_or_else(|| structure(format!("unit {}: the declared lines overflow", l.unit.0)))?;
    }
    if let Some((unit, net)) = per_unit.iter().find(|(_, net)| **net != 0) {
        return Err(Refusal::new(
            code::TIE_OUT_MISMATCH,
            exit::REFUSAL,
            format!(
                "{what} does not balance in {}: its lines net to {}",
                unit_name(book, *unit),
                show(book, *unit, *net)
            ),
            "plan §8.6 (opening balances post as balanced entries), FA-INV-01",
            "declare the legacy trial balance exactly as the document states it; a legacy suspense balance is a line of its own",
        ));
    }
    Ok(())
}

fn unit_name(book: &BookContext, unit: UnitId) -> String {
    book.units
        .get(unit)
        .map_or_else(|| format!("unit {}", unit.0), |u| u.code.clone())
}

fn show(book: &BookContext, unit: UnitId, mantissa: i128) -> String {
    if book.units.get(unit).is_some() {
        fa_money::Amount::new(unit, mantissa).render(&book.units)
    } else {
        format!("{mantissa} (mantissa of unregistered unit {})", unit.0)
    }
}

/// A run as recorded: its body, its current state, and when it opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub vid: VId,
    pub body: RunBody,
    pub state: RunState,
    pub opened_at: CommitSeq,
}

fn body_from_row<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    at: CommitSeq,
) -> Result<(RunBody, CommitSeq), KernelError> {
    if !row.labels.contains(&label::MIGRATION_RUN) {
        return Err(KernelError::Corrupt(format!(
            "{:032x} is not a MigrationRun",
            row.vid.0
        )));
    }
    if row.created_at > at || row.retired_at.is_some_and(|retired| retired <= at) {
        return Err(KernelError::Corrupt(
            "migration run is not live at the selected prefix".into(),
        ));
    }
    // STATE is a mutable projection. Its update gives the root a new native
    // version timestamp, while every body fragment must retain the Open birth.
    // Check each retained version's immutable fields while finding that birth;
    // even restoration of altered bytes cannot impersonate the original body.
    let mut birth = row.clone();
    while let Some(before) = birth.created_at.0.checked_sub(1) {
        let Some(earlier) = db.vertex_at(row.vid, CommitSeq(before))? else {
            break;
        };
        if earlier.birth_ordinal != row.birth_ordinal {
            return Err(KernelError::Corrupt(
                "migration run has a different native birth".into(),
            ));
        }
        if earlier.labels != row.labels
            || [
                property::FA_PAYLOAD,
                property::FA_DIGEST,
                property::BOOK_ID,
                property::CODE,
            ]
            .iter()
            .any(|key| prop(&earlier, *key) != prop(row, *key))
        {
            return Err(KernelError::Corrupt(
                "migration run immutable body was rewritten".into(),
            ));
        }
        birth = earlier;
    }
    let book_bytes: [u8; 16] = bytes(row, property::BOOK_ID, "run.book_id")?
        .try_into()
        .map_err(|_| {
            KernelError::Corrupt("migration run book mirror has the wrong length".into())
        })?;
    let raw = object::read_bounded(
        db,
        Id128(book_bytes),
        &birth,
        label::MIGRATION_RUN_FRAGMENT,
        ObjectKind::MigrationRun,
        at,
        MAX_RUN_BODY_BYTES,
    )?;
    let body = RunBody::decode(&raw)?;
    if body.vid() != row.vid
        || body.book_id.0 != book_bytes
        || bytes(row, property::FA_DIGEST, "run._fa_digest")? != body.digest()?
        || crate::rows::text(row, property::CODE, "run.code")? != body.run_key
    {
        return Err(KernelError::Corrupt(format!(
            "run {:032x} does not carry the identity and digest its body derives",
            row.vid.0
        )));
    }
    Ok((body, birth.created_at))
}

/// Load only the immutable body at a retained prefix. Proof producers must
/// derive lifecycle state from journaled controls, not trust the STATE mirror.
/// Historical inline bodies and authenticated fragmented bodies share one
/// canonical codec and the same Open-bound digest.
pub fn read_run_body_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    at: CommitSeq,
) -> Result<Option<RunBody>, KernelError> {
    if at > db.frontier()? {
        return Err(KernelError::Corrupt(
            "migration body prefix is beyond the current head".into(),
        ));
    }
    db.vertex_at(vid, at)?
        .map(|row| body_from_row(db, &row, at).map(|(body, _)| body))
        .transpose()
}

fn run_from_row<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    at: CommitSeq,
) -> Result<Run, KernelError> {
    let (body, opened_at) = body_from_row(db, row, at)?;
    let state = RunState::from_scalar(prop(row, property::STATE))
        .ok_or_else(|| KernelError::Corrupt(format!("run {:032x} state mirror", row.vid.0)))?;
    Ok(Run {
        vid: row.vid,
        body,
        state,
        opened_at,
    })
}

/// The run at `vid` as of `at` (head when `None`).
pub fn read_run<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    at: Option<CommitSeq>,
) -> Result<Option<Run>, KernelError> {
    let head = db.frontier()?;
    let at = at.unwrap_or(head);
    if at > head {
        return Err(KernelError::Corrupt(
            "migration run prefix is beyond the current head".into(),
        ));
    }
    let row = db.vertex_at(vid, at)?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(run_from_row(db, &row, at)?))
}

/// Every entry linked by edge into `run_vid` as of `at` (head when `None`),
/// ascending by `(recorded_at, vid)` (`fa-yyl3`).
///
/// New books write [`relation::IN_MIGRATION_RUN`] (`Entry → MigrationRun`) so
/// [`relation::CONTROLS`] stays reserved for `Subledger → Account` and
/// entity/party control. To read older books without rewriting append-only
/// history, this versioned reader also accepts legacy [`relation::CONTROLS`]
/// edges whose target is a `MigrationRun` and whose source is an `Entry`
/// carrying migration provenance or a `MigrationControl` payload for `run_vid`.
pub fn run_entries<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    run_vid: VId,
    at: Option<CommitSeq>,
) -> Result<Vec<VId>, KernelError> {
    let seq = match at {
        Some(s) => s,
        None => db.frontier()?,
    };
    let mut found: Vec<(CommitSeq, VId)> = Vec::new();
    for edge in crate::op_witness::edges_at(db, seq)? {
        let e = &edge.entry;
        if e.dst != run_vid || !edge.props.is_empty() {
            continue;
        }
        let valid_rel = (e.relation == relation::IN_MIGRATION_RUN
            && e.eid == edge_id(relation::IN_MIGRATION_RUN, e.src, run_vid))
            || (e.relation == relation::CONTROLS
                && e.eid == edge_id(relation::CONTROLS, e.src, run_vid));
        if !valid_rel {
            continue;
        }
        let Some(row) = db.vertex_at(e.src, seq)? else {
            continue;
        };
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, &row, seq)?;
        let belongs = matches!(
            (&entry.proposal.origin, &entry.proposal.control),
            (EntryOrigin::Migration { run_ref, .. }, _)
                | (_, Some(ControlPayload::MigrationControl { run_ref, .. }))
                if *run_ref == run_vid
        );
        if belongs && !found.iter().any(|(_, v)| *v == e.src) {
            found.push((row.created_at, e.src));
        }
    }
    found.sort_by_key(|(seq, vid)| (*seq, vid.0));
    Ok(found.into_iter().map(|(_, vid)| vid).collect())
}

/// What [`visible_at`] needs of one run at one sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunVisibility {
    state: RunState,
    /// A non-sole `FullDetail` run counts only chunks dated on or after this
    /// day (its opening date, ruling 3675); `None`: every chunk counts.
    counts_from: Option<DateDay>,
}

impl RunVisibility {
    /// Whether finalizing the run can still make its chunks count. A
    /// finalized or abandoned run never changes again (plan §8.6).
    #[must_use]
    pub fn is_open(self) -> bool {
        self.state == RunState::Open
    }

    fn counts(self, effective: DateDay) -> bool {
        self.state == RunState::Finalized && self.counts_from.is_none_or(|day| effective >= day)
    }
}

/// The FA-INV-07 migration predicate: an entry whose origin names a run is
/// selected at `at` iff that run is `Finalized` at `at` and, for a non-sole
/// `FullDetail` run, the entry is dated on or after the run's opening date
/// (earlier detail is summarized by the Opening chunks; it stays journaled
/// for drill-down). Every other entry is unaffected. `cache` memoizes runs
/// for one scan at one `at`.
pub fn visible_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    entry: &Entry,
    at: CommitSeq,
    cache: &mut BTreeMap<VId, RunVisibility>,
) -> Result<bool, KernelError> {
    let EntryOrigin::Migration { run_ref, .. } = &entry.proposal.origin else {
        return Ok(true);
    };
    let run = match cache.get(run_ref) {
        Some(v) => *v,
        None => {
            let row = db.vertex_at(*run_ref, at)?.ok_or_else(|| {
                KernelError::Corrupt(format!(
                    "a Migration entry names run {:032x}, which does not exist at {}",
                    run_ref.0, at.0
                ))
            })?;
            let run = run_from_row(db, &row, at)?;
            let v = RunVisibility {
                state: run.state,
                counts_from: counts_from(&run.body),
            };
            cache.insert(*run_ref, v);
            v
        }
    };
    Ok(run.counts(entry.proposal.effective_date))
}

/// The day from which a run's chunks count (ruling 3675 F3): a non-sole
/// `FullDetail` run's opening date; `None` for every other run (all its
/// chunks count).
fn counts_from(body: &RunBody) -> Option<DateDay> {
    (body.mode == RunMode::FullDetail && !body.sole_opening_source).then_some(body.opening_date)
}

/// The same visibility law over a staged transaction, including a Finalize
/// whose state compare-and-set has not yet been published.
pub(crate) fn visible_in<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    entry: &Entry,
    cache: &mut BTreeMap<VId, RunVisibility>,
) -> Result<bool, KernelError> {
    let EntryOrigin::Migration { run_ref, .. } = &entry.proposal.origin else {
        return Ok(true);
    };
    let visibility = match cache.get(run_ref) {
        Some(v) => *v,
        None => {
            let row = txn
                .vertex(db, *run_ref)?
                .ok_or_else(|| KernelError::Corrupt("migration run is missing".into()))?;
            let run = run_from_row(db, &row, txn.basis())?;
            let state =
                RunState::from_scalar(txn.vertex_scalar(db, *run_ref, property::STATE)?.as_ref())
                    .ok_or_else(|| KernelError::Corrupt("migration run state is missing".into()))?;
            let visibility = RunVisibility {
                state,
                counts_from: counts_from(&run.body),
            };
            cache.insert(*run_ref, visibility);
            visibility
        }
    };
    Ok(visibility.counts(entry.proposal.effective_date))
}

/// A migrated leg as a settlement target (ruling 3733 C1): it is an open
/// item iff its run is `Finalized` and its chunk counts, exactly the
/// [`visible_at`] predicate at the head. The run's state is read inside
/// `txn` (a property-granular point read), so an `Abandon` that commits
/// first is a first-committer-wins conflict. `entry` is the witnessed
/// target at `target`; any other origin passes.
pub(crate) fn witness_open_item<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    target: VId,
    entry: &Entry,
    leg: usize,
) -> Outcome<()> {
    let EntryOrigin::Migration { run_ref, .. } = &entry.proposal.origin else {
        return Ok(Ok(()));
    };
    let row = txn.vertex(db, *run_ref)?.ok_or_else(|| {
        KernelError::Corrupt(format!(
            "a Migration entry names run {:032x}, which does not exist",
            run_ref.0
        ))
    })?;
    let run = run_from_row(db, &row, txn.basis())?;
    let state =
        RunState::from_scalar(txn.vertex_scalar(db, *run_ref, property::STATE)?.as_ref())
            .ok_or_else(|| KernelError::Corrupt(format!("run {:032x} state mirror", run_ref.0)))?;
    if state != RunState::Finalized {
        return Ok(Err(Refusal::new(
            code::SETTLE_TARGET,
            exit::REFUSAL,
            format!(
                "leg {leg}: entry {:032x} is a chunk of migration run `{}`, which is {}: nothing of it is open",
                target.0,
                run.body.run_key,
                state.name()
            ),
            "plan §8.6 (a migrated leg is an open item once its run is Finalized), ruling 3733",
            "finalize the run first; an abandoned run's chunks never open",
        )));
    }
    if let Some(day) = counts_from(&run.body)
        && entry.proposal.effective_date < day
    {
        return Ok(Err(Refusal::new(
            code::SETTLE_TARGET,
            exit::REFUSAL,
            format!(
                "leg {leg}: entry {:032x} is legacy detail dated {}, before run `{}`'s opening date {}: it is summarized by the run's opening balances",
                target.0,
                entry.proposal.effective_date.render(),
                run.body.run_key,
                day.render()
            ),
            "plan §8.6 (FullDetail detail before the run's opening date does not count), ruling 3733",
            "settle the Opening leg that carries this balance",
        )));
    }
    Ok(Ok(()))
}

/// An imported entry as the target of a correction (plan §8.2, §8.6;
/// fa-ir9f): it can be reversed, replaced or reclassified once it counts,
/// exactly the [`visible_at`] predicate at the head. The run's state is read
/// inside `txn` like [`witness_open_item`]'s, so an `Abandon` that commits
/// first is a first-committer-wins conflict. `entry` is the witnessed target
/// at `target`; an entry of any other origin passes.
pub(crate) fn witness_correctable<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    target: VId,
    entry: &EntryPayload,
) -> Outcome<()> {
    let EntryOrigin::Migration { run_ref, .. } = &entry.origin else {
        return Ok(Ok(()));
    };
    let row = txn.vertex(db, *run_ref)?.ok_or_else(|| {
        KernelError::Corrupt(format!(
            "a Migration entry names run {:032x}, which does not exist",
            run_ref.0
        ))
    })?;
    let run = run_from_row(db, &row, txn.basis())?;
    let state =
        RunState::from_scalar(txn.vertex_scalar(db, *run_ref, property::STATE)?.as_ref())
            .ok_or_else(|| KernelError::Corrupt(format!("run {:032x} state mirror", run_ref.0)))?;
    let key = &run.body.run_key;
    // A command names the run by its key, or by its identity where the key
    // is not one plain word.
    let named = if crate::refusal::command_word(key) == key {
        key.clone()
    } else {
        format!("{:032x}", run_ref.0)
    };
    let (message, fix) = match (state, counts_from(&run.body)) {
        (RunState::Open, _) => (
            format!(
                "entry {:032x} belongs to import `{key}`, which is not finalized: it counts in no balance or report yet, so there is nothing to correct",
                target.0
            ),
            format!(
                "give this import up with `fa migrate abandon {named}` and import the corrected entries in a new run; once an import is finalized, a wrong entry of it is corrected with `fa reverse` or `fa replace`"
            ),
        ),
        (RunState::Abandoned, _) => (
            format!(
                "entry {:032x} belongs to import `{key}`, which was abandoned: it counts in no balance or report, so there is nothing to correct",
                target.0
            ),
            format!(
                "nothing is left to undo: `fa migrate show {named}` shows the abandoned import; an entry that does count belongs to another import"
            ),
        ),
        (RunState::Finalized, Some(day)) if entry.effective_date < day => (
            format!(
                "entry {:032x} is imported detail of {}, before {}, the opening date of import `{key}`: the opening entries of that import already contain it, so by itself it counts in no balance or report",
                target.0,
                entry.effective_date.render(),
                day.render()
            ),
            format!(
                "correct the opening entry that carries the amount: it is dated {}; `fa migrate show {named} --json` lists the entries of the import, and `fa entry show <vid>` shows each one",
                day.render()
            ),
        ),
        (RunState::Finalized, _) => return Ok(Ok(())),
    };
    Ok(Err(Refusal::new(
        code::REVERSAL_TARGET,
        exit::REFUSAL,
        message,
        "plan §8.6 (an imported entry counts once its run is Finalized; detail before the run's opening date is summarized by the opening entries)",
        fix,
    )
    .at("entry", format!("{:032x}", target.0))
    .at("run", named)))
}

/// An imported entry in a Closing period is not reversed, although it counts
/// (fa-ir9f). An import keeps no class of the old books, so nobody can say
/// whether the entry closed the year or adjusted it. Its reversal takes that
/// question into a live month: an income statement leaves a close out and
/// counts an adjustment, so it would refuse that month from then on.
/// `period` is the one `entry` stands in.
pub(crate) fn refuse_imported_close(
    target: VId,
    entry: &EntryPayload,
    period: &fa_time::PeriodDef,
) -> Result<(), Refusal> {
    if entry.class != EntryClass::MIGRATION || period.kind != fa_time::PeriodKind::Closing {
        return Ok(());
    }
    Err(Refusal::new(
        code::REVERSAL_TARGET,
        exit::REFUSAL,
        format!(
            "entry {:032x} was imported into the Closing period `{}`: an import does not say whether the old books closed the year with it or adjusted it, so no income statement could place its reversal",
            target.0, period.code
        ),
        "plan §8.6 (an imported entry keeps no class of the old books; an income statement leaves out what closes a year)",
        "leave it as it is and post the difference as an entry of its own on a day of an open month: `fa post --intent <difference.json>`, with the document that shows the error in its evidence. That does not give foreign money a value it lacks: for this, import the old books again into a new book, with their rates",
    )
    .at("entry", format!("{:032x}", target.0))
    .at("period", period.code.clone()))
}

/// One staged chunk of a run: a committed `Migration` entry naming it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunChunk {
    pub vid: VId,
    pub proposal_digest: [u8; 32],
    pub recorded_at: CommitSeq,
}

/// A line where the run's fold and its declared trial balance differ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TieOutLine {
    /// `None`: the opening trial balance. `Some(code)`: the cumulative trial
    /// balance at the end of that declared period.
    pub period: Option<String>,
    pub account_code: String,
    pub unit: UnitId,
    pub declared: i128,
    pub folded: i128,
}

/// The run's chunks at one sequence, their fold against the declared lines,
/// and the digest a `Finalize` binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TieOut {
    pub at: CommitSeq,
    /// Ascending by `(recorded_at, vid)`.
    pub chunks: Vec<RunChunk>,
    pub mismatches: Vec<TieOutLine>,
    pub digest: [u8; 32],
    /// Present only for an explicitly bound native source population.
    pub source: Option<SourceCoverage>,
}

type Fold = BTreeMap<(VId, UnitId), i128>;

/// Fold the run's chunks as known at `at` (every chunk, visible or not: the
/// tie-out is what Finalize would activate) and compare the folds with the
/// declared lines exactly: the chunks outside the declared periods (the
/// Opening period's) with the opening lines, and, for each declared period
/// `p` in order, the opening plus every declared period through `p` with
/// `p`'s cumulative lines.
pub fn tie_out<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    run: &Run,
    at: CommitSeq,
) -> Result<TieOut, KernelError> {
    let mut chunks = Vec::new();
    // The fold of the run's own Opening period (its opening chunks), and of
    // every other period by code.
    let own_opening = own_opening_code(book, run)?;
    let mut by_period: BTreeMap<String, Fold> = BTreeMap::new();
    let mut opening: Fold = BTreeMap::new();
    for row in crate::op_witness::vertices_at(db, at)? {
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, &row, at)?;
        let EntryOrigin::Migration { run_ref, .. } = &entry.proposal.origin else {
            continue;
        };
        if *run_ref != run.vid {
            continue;
        }
        let folded = match &entry.proposal.effective_period {
            Some(p) if p.code != own_opening => by_period.entry(p.code.clone()).or_default(),
            _ => &mut opening,
        };
        for leg in &entry.proposal.legs {
            let signed = match leg.side {
                fa_money::Side::Debit => leg.amount.mantissa,
                fa_money::Side::Credit => leg.amount.mantissa.checked_neg().ok_or_else(|| {
                    KernelError::Corrupt("a migration leg's mantissa has no negation".into())
                })?,
            };
            let slot = folded
                .entry((leg.account_ref, leg.amount.unit))
                .or_insert(0);
            *slot = slot
                .checked_add(signed)
                .ok_or_else(|| KernelError::Corrupt("a run's fold overflowed i128".into()))?;
        }
        chunks.push(RunChunk {
            vid: row.vid,
            proposal_digest: entry.proposal_digest,
            recorded_at: row.created_at,
        });
    }
    chunks.sort_by_key(|c| (c.recorded_at, c.vid.0));
    let mut mismatches = compare(db, book, at, None, &run.body.lines, &opening)?;
    if run.body.mode == RunMode::FullDetail {
        mismatches.extend(full_detail_chain(db, book, at, run, &by_period)?);
        return finish_tie_out(db, book, run, at, chunks, mismatches);
    }
    let mut cumulative = opening;
    for p in &run.body.periods {
        if let Some(fold) = by_period.get(&p.period_code) {
            for (key, v) in fold {
                let slot = cumulative.entry(*key).or_insert(0);
                *slot = slot
                    .checked_add(*v)
                    .ok_or_else(|| KernelError::Corrupt("a run's fold overflowed i128".into()))?;
            }
        }
        mismatches.extend(compare(
            db,
            book,
            at,
            Some(p.period_code.as_str()),
            &p.lines,
            &cumulative,
        )?);
    }
    finish_tie_out(db, book, run, at, chunks, mismatches)
}

fn finish_tie_out<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    run: &Run,
    at: CommitSeq,
    chunks: Vec<RunChunk>,
    mismatches: Vec<TieOutLine>,
) -> Result<TieOut, KernelError> {
    let mut w = Writer::new();
    w.list(&chunks, |w, c| {
        w.u128(c.vid.0).fixed(&c.proposal_digest);
    });
    let list = w.finish().map_err(|e| KernelError::Model(e.into()))?;
    let source = read_source_manifest_at(db, book.book_id, run.vid, at)?
        .map(|manifest| source::source_coverage(&manifest, &chunks))
        .transpose()?;
    let digest = match &source {
        Some(source) => domain_digest(
            SOURCE_TIE_OUT_DOMAIN,
            &[&run.body.digest()?, &source.manifest_digest, &list],
        ),
        None => domain_digest(TIE_OUT_DOMAIN, &[&run.body.digest()?, &list]),
    };
    Ok(TieOut {
        at,
        chunks,
        mismatches,
        digest,
        source,
    })
}

/// The code of the run's own Opening period: the Opening period of the
/// fiscal year that starts on the run's opening date.
fn own_opening_code(book: &BookContext, run: &Run) -> Result<String, KernelError> {
    book.calendar
        .periods_for_year(book.calendar.fiscal_year_of(run.body.opening_date)?)?
        .into_iter()
        .find(|p| p.kind == fa_time::PeriodKind::Opening)
        .map(|p| p.code)
        .ok_or_else(|| KernelError::Corrupt("the run's fiscal year has no Opening period".into()))
}

/// The fiscal calendar's period order within a year (ruling 3685): the
/// Opening period, the Normal periods, the adjustment periods, then the
/// Closing period.
fn calendar_rank(kind: fa_time::PeriodKind) -> u8 {
    match kind {
        fa_time::PeriodKind::Opening => 0,
        fa_time::PeriodKind::Normal | fa_time::PeriodKind::Historical => 1,
        fa_time::PeriodKind::Adjustment => 2,
        fa_time::PeriodKind::Closing => 3,
    }
}

/// A declared period's immutable start or end mirror, read inside `txn`.
fn period_bound<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    code: &str,
    key: fgdb_delta_types::PropertyKeyId,
) -> Result<DateDay, KernelError> {
    match txn.vertex_scalar(db, fa_model::period_vid(&book.calendar.id, code), key)? {
        Some(CanonicalScalar::Int(d)) => i32::try_from(d)
            .map(DateDay)
            .map_err(|_| KernelError::Corrupt(format!("period `{code}` date mirror"))),
        other => Err(KernelError::Corrupt(format!(
            "declared period `{code}` date mirror: {other:?}"
        ))),
    }
}

/// Whether `period` lies inside a FullDetail run's declared run of periods,
/// between the first declared period's start and the last one's end (the
/// book's opening date): where legacy Opening, Adjustment and Closing
/// detail lands (ruling 3685). Read inside the posting transaction.
pub(crate) fn within_declared<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    body: &RunBody,
    period: &fa_time::PeriodDef,
) -> Result<bool, KernelError> {
    let (Some(first), Some(last)) = (body.periods.first(), body.periods.last()) else {
        return Ok(false);
    };
    let from = period_bound(txn, db, book, &first.period_code, property::PERIOD_START)?;
    let to = period_bound(txn, db, book, &last.period_code, property::PERIOD_END)?;
    Ok(period.start >= from && period.end <= to)
}

/// The FullDetail chain (ruling 3675 F2, 3685): from `detail_base`, every
/// period between the first declared period's start and the last one's end
/// in calendar order (special periods included, undeclared), each declared
/// `p` compared with its lines; unless the run is the sole source, the
/// Opening lines against the chain at the run's opening date (mismatches
/// name the Opening period).
fn full_detail_chain<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
    run: &Run,
    by_period: &BTreeMap<String, Fold>,
) -> Result<Vec<TieOutLine>, KernelError> {
    let (Some(first), Some(last)) = (run.body.periods.first(), run.body.periods.last()) else {
        return Ok(Vec::new());
    };
    let row_of = |code: &str| -> Result<crate::rows::PeriodRow, KernelError> {
        let row = db
            .vertex_at(fa_model::period_vid(&book.calendar.id, code), at)?
            .ok_or_else(|| KernelError::Corrupt(format!("declared period `{code}` is missing")))?;
        crate::rows::PeriodRow::decode(&row)
    };
    let from = row_of(&first.period_code)?.start;
    let to = row_of(&last.period_code)?.end;
    let own_opening = own_opening_code(book, run)?;
    let mut order = Vec::new();
    for fy in book.calendar.fiscal_year_of(from)?..=book.calendar.fiscal_year_of(to)? {
        for p in book.calendar.periods_for_year(fy)? {
            if p.start >= from && p.end <= to && p.code != own_opening {
                order.push(p);
            }
        }
    }
    order.sort_by_key(|p| (p.start, calendar_rank(p.kind)));
    let mut chain: Fold = BTreeMap::new();
    for l in &run.body.detail_base {
        chain.insert(
            (account_vid(book.book_id, &l.account_code), l.unit),
            l.mantissa,
        );
    }
    let mut out = Vec::new();
    let mut opening_checked = run.body.sole_opening_source;
    for q in &order {
        if !opening_checked && q.start >= run.body.opening_date {
            out.extend(compare(
                db,
                book,
                at,
                Some(own_opening.as_str()),
                &run.body.lines,
                &chain,
            )?);
            opening_checked = true;
        }
        if let Some(fold) = by_period.get(&q.code) {
            for (key, v) in fold {
                let slot = chain.entry(*key).or_insert(0);
                *slot = slot
                    .checked_add(*v)
                    .ok_or_else(|| KernelError::Corrupt("a run's fold overflowed i128".into()))?;
            }
        }
        if let Some(p) = run.body.periods.iter().find(|p| p.period_code == q.code) {
            out.extend(compare(
                db,
                book,
                at,
                Some(q.code.as_str()),
                &p.lines,
                &chain,
            )?);
        }
    }
    if !opening_checked {
        out.extend(compare(
            db,
            book,
            at,
            Some(own_opening.as_str()),
            &run.body.lines,
            &chain,
        )?);
    }
    Ok(out)
}

/// The lines where `folded` differs from the `declared` trial balance,
/// ascending by `(account_code, unit)`.
fn compare<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
    period: Option<&str>,
    lines: &[TrialBalanceLine],
    folded: &Fold,
) -> Result<Vec<TieOutLine>, KernelError> {
    let mut declared: BTreeMap<(VId, UnitId), (String, i128)> = BTreeMap::new();
    for l in lines {
        declared.insert(
            (account_vid(book.book_id, &l.account_code), l.unit),
            (l.account_code.clone(), l.mantissa),
        );
    }
    let mut out = Vec::new();
    for ((account, unit), (code, want)) in &declared {
        let got = folded.get(&(*account, *unit)).copied().unwrap_or(0);
        if got != *want {
            out.push(TieOutLine {
                period: period.map(str::to_string),
                account_code: code.clone(),
                unit: *unit,
                declared: *want,
                folded: got,
            });
        }
    }
    for ((account, unit), got) in folded {
        if *got != 0 && !declared.contains_key(&(*account, *unit)) {
            let code = match db.vertex_at(*account, at)? {
                Some(row) => crate::rows::text(&row, property::CODE, "account.code")?,
                None => format!("{:032x}", account.0),
            };
            out.push(TieOutLine {
                period: period.map(str::to_string),
                account_code: code,
                unit: *unit,
                declared: 0,
                folded: *got,
            });
        }
    }
    out.sort_by(|a, b| (&a.account_code, a.unit).cmp(&(&b.account_code, b.unit)));
    Ok(out)
}

fn mismatch_refusal(book: &BookContext, lines: &[TieOutLine]) -> Refusal {
    let named: Vec<String> = lines
        .iter()
        .map(|l| {
            format!(
                "`{}` {} {}: declared {}, folded {}",
                l.account_code,
                unit_name(book, l.unit),
                l.period.as_ref().map_or_else(
                    || "at the opening date".to_string(),
                    |p| format!("through `{p}`")
                ),
                show(book, l.unit, l.declared),
                show(book, l.unit, l.folded)
            )
        })
        .collect();
    Refusal::new(
        code::TIE_OUT_MISMATCH,
        exit::REFUSAL,
        format!(
            "the run's chunks do not fold to its declared trial balance ({} line(s), in debit sign): {}",
            lines.len(),
            named.join("; ")
        ),
        "plan §8.6 (Finalize activates the run only when its fold equals the legacy trial balance)",
        "post the missing chunks (or abandon the run and retry under a new run key) until every line ties out",
    )
}

/// A `MigrationControl` proposal (class 22, book-scoped, legs = []).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn control_proposal(
    book: &BookContext,
    principal: VId,
    run: VId,
    body_digest: [u8; 32],
    control_kind: u8,
    tie_out_digest: [u8; 32],
    effective_date: DateDay,
    idempotency_key: &[u8],
    description: Erasable<String>,
    evidence: Vec<EvidenceRef>,
) -> EntryPayload {
    EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::MIGRATION_CONTROL,
        effective_date,
        document_date: None,
        description,
        effective_period: None,
        legs: Vec::new(),
        control: Some(ControlPayload::MigrationControl {
            run_ref: run,
            kind: control_kind,
            tie_out_digest,
        }),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: idempotency_key.to_vec(),
        origin: EntryOrigin::Control {
            control_kind: ControlKind::MIGRATION_RUN,
            spec_body_digest: body_digest,
        },
        principal_ref: principal,
        session_ref: None,
        evidence,
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    }
}

/// The `Open` proposal for `body`: dated on its opening date, citing every
/// trial balance document the body names (`citations`, put in canonical
/// order here).
pub fn open_proposal(
    book: &BookContext,
    principal: VId,
    body: &RunBody,
    mut citations: Vec<EvidenceRef>,
    idempotency_key: &[u8],
    description: Erasable<String>,
) -> Result<EntryPayload, KernelError> {
    citations.sort_by(|a, b| {
        (a.document_oid.0, a.doc_commit, a.role).cmp(&(b.document_oid.0, b.doc_commit, b.role))
    });
    let digest = body.digest()?;
    Ok(control_proposal(
        book,
        principal,
        body.vid(),
        digest,
        kind::OPEN,
        digest,
        body.opening_date,
        idempotency_key,
        description,
        citations,
    ))
}

/// The `Finalize` (or `Abandon`) proposal for the run at `run_vid`, planned
/// against the head: its `tie_out_digest` binds the chunks committed so
/// far. Approvers approve its `proposal_digest()`. A run that is not Open,
/// or (for Finalize) whose fold does not tie out, is refused here already.
pub fn plan_run_transition<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    run_vid: VId,
    control_kind: u8,
    principal: VId,
    idempotency_key: &[u8],
    description: Erasable<String>,
) -> Outcome<EntryPayload> {
    let Some(run) = read_run(db, run_vid, None)? else {
        return Ok(Err(unknown_run(run_vid)));
    };
    if run.state != RunState::Open {
        return Ok(Err(not_open(&run)));
    }
    let tie = tie_out(db, book, &run, db.frontier()?)?;
    if control_kind == kind::FINALIZE
        && let Some(source) = &tie.source
        && !source.complete()
    {
        return Ok(Err(source::completeness_refusal(&run, source)));
    }
    if control_kind == kind::FINALIZE && !tie.mismatches.is_empty() {
        return Ok(Err(mismatch_refusal(book, &tie.mismatches)));
    }
    Ok(Ok(control_proposal(
        book,
        principal,
        run.vid,
        run.body.digest()?,
        control_kind,
        tie.digest,
        run.body.opening_date,
        idempotency_key,
        description,
        Vec::new(),
    )))
}

/// Rehearse one chunk nobody has approved yet: every law its commit checks
/// before the approvals, the run and the period's state among them, read at
/// the head. A chunk refused here would be refused after its approvers signed
/// it; a missing approval is no refusal here. Nothing is published.
pub async fn rehearse_chunk<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    proposal: EntryPayload,
    capability: Capability,
    carried: Option<&mut crate::post::CarriedHistory>,
) -> Outcome<()> {
    let req = crate::post::PostRequest {
        proposal,
        approvals: Vec::new(),
        capability,
        plan_certificate: None,
    };
    if let Err(refusal) =
        crate::post::authorize_request(db, book, &req, crate::post::Admission::Plan)?
    {
        return Ok(Err(refusal));
    }
    ctx.query()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    match crate::post::prepare_plan(db, ctx, book, req, carried, false, None)? {
        Ok(crate::post::PostPreparation::Ready(prepared)) => prepared.abort(),
        // A repeated chunk: its commit answers with the recorded entry.
        Ok(crate::post::PostPreparation::AlreadyRecorded(_)) => {}
        Err(refusal) if refusal.code == code::APPROVALS => {}
        Err(refusal) => return Ok(Err(refusal)),
    }
    Ok(Ok(()))
}

pub(crate) fn unknown_run(run: VId) -> Refusal {
    Refusal::new(
        code::MIGRATION_OUTSIDE_RUN,
        exit::REFUSAL,
        format!("no migration run {:032x} in this book", run.0),
        "plan §8.6 (Migration entries and run controls name an opened MigrationRun)",
        "open the run first with `fa migrate open --intent <run.json>`, then name it by its run_key",
    )
}

pub(crate) fn not_open(run: &Run) -> Refusal {
    Refusal::new(
        code::RUN_NOT_OPEN,
        exit::REFUSAL,
        format!(
            "migration run `{}` is {}; only an Open run takes chunks, a Finalize, or an Abandon",
            run.body.run_key,
            run.state.name()
        ),
        "plan §8.6 (a MigrationRun is Open → Finalized | Abandoned)",
        match run.state {
            RunState::Finalized => {
                "the run is already active; correct a migrated balance with an admissible class in its period, never by reopening the run"
            }
            _ => {
                "open a new run under a new run key; the abandoned run's entries stay journaled and invisible"
            }
        },
    )
}

/// Witness the run's state inside `txn` (a property-granular point read):
/// a Finalize or Abandon that commits first makes this transaction a
/// first-committer-wins conflict, never a chunk staged into a closed run.
pub(crate) fn witness_open<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    run_vid: VId,
) -> Outcome<Run> {
    let Some(row) = txn.vertex(db, run_vid)? else {
        return Ok(Err(unknown_run(run_vid)));
    };
    let mut run = run_from_row(db, &row, txn.basis())?;
    let state = RunState::from_scalar(txn.vertex_scalar(db, run_vid, property::STATE)?.as_ref())
        .ok_or_else(|| KernelError::Corrupt(format!("run {:032x} state mirror", run_vid.0)))?;
    run.state = state;
    if state != RunState::Open {
        return Ok(Err(not_open(&run)));
    }
    Ok(Ok(run))
}

/// A run control request: the proposal (from [`open_proposal`] or
/// [`plan_run_transition`]), the preparer's capability, and the approvals its
/// SoD row requires.
#[derive(Clone, Debug)]
pub struct RunControlRequest {
    pub proposal: EntryPayload,
    pub capability: Capability,
    pub approvals: Vec<ApprovalRef>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunControlled {
    pub run: VId,
    pub kind: u8,
    pub from: Option<RunState>,
    pub to: RunState,
    pub recorded_at: CommitSeq,
    pub control_entry: VId,
    /// The same control was already recorded (FA-INV-09): nothing was written.
    pub already_recorded: bool,
    /// For Finalize and Abandon: the chunks bound by `tie_out_digest`.
    pub chunks: Vec<RunChunk>,
}

/// Open a run: one commit journaling the `Open` record, the run vertex with
/// its immutable body and `state = Open`, the `IN_MIGRATION_RUN` edge, and the
/// record's citation of the trial balance document.
pub async fn open_run<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    body: &RunBody,
    req: RunControlRequest,
) -> Outcome<RunControlled> {
    let proposal = &req.proposal;
    let run_vid = body.vid();
    if let Err(r) = check_control(proposal, book, kind::OPEN, run_vid) {
        return Ok(Err(r));
    }
    if let Err(r) = body.check(book) {
        return Ok(Err(r));
    }
    let body_bytes = body.canonical_bytes()?;
    if body_bytes.len() > MAX_RUN_BODY_BYTES {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!("migration run body exceeds {MAX_RUN_BODY_BYTES} bytes"),
            "plan §8.6 (bounded canonical migration bodies and independent proof decoding)",
            "divide the source history into independently declared migration runs",
        )));
    }
    let body_digest = domain_digest(RUN_BODY_DOMAIN, &[&body_bytes]);
    if !matches!(
        proposal.control,
        Some(ControlPayload::MigrationControl { tie_out_digest, .. }) if tie_out_digest == body_digest
    ) || !matches!(
        proposal.origin,
        EntryOrigin::Control { spec_body_digest, .. } if spec_body_digest == body_digest
    ) || proposal.effective_date != body.opening_date
        || !body
            .documents()
            .iter()
            .all(|d| proposal.evidence.iter().any(|e| e.document_oid == *d))
    {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "an Open record binds its body's digest, is dated on the opening date, and cites every trial balance document the body names",
            "plan §8.6, Appendix A ControlPayload::MigrationControl",
            "build the proposal with fa_journal::migration::open_proposal",
        )));
    }
    if let Err(r) = admit_control(db, book, &req, "Open")? {
        return Ok(Err(r));
    }
    if let Err(refusal) = crate::policy::capability_admitted(db, book, &req.capability)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let proposal_digest = proposal.proposal_digest()?;
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    // The capability is not revoked (plan §14.2): the first read.
    if let Err(r) = capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    let evid = control_vid(book, proposal);
    if let Err(refusal) = witness_control_key(&txn, db, proposal, evid)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Some(row) = txn.vertex(db, evid)? {
        txn.abort();
        return recorded_or_conflict(db, book, &row, &req, &proposal_digest, run_vid);
    }
    if let Err(refusal) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(proposal),
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Some(existing) = txn.vertex(db, run_vid)? {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            format!(
                "run key `{}` is already a run (opened at {}); a retry is a new run under a new key",
                body.run_key, existing.created_at.0
            ),
            "plan §8.6 (a retry is a new run whose entry vids include the run id)",
            "open the retry under a new run key",
        )));
    }
    if let Err(r) = authorize(&txn, db, book, &req, &proposal_digest, "Open")? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Err(r) = check_history(&txn, db, book, body)? {
        txn.abort();
        return Ok(Err(r));
    }
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let documents = match resolve_documents(&txn, db, &policy, &proposal.evidence)? {
        Ok(d) => d,
        Err(r) => {
            txn.abort();
            return Ok(Err(r));
        }
    };
    let entry = proposal.clone().seal(req.approvals.clone(), None)?;
    let mut props = vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes(
                "run._fa_payload",
                object::payload(ObjectKind::MigrationRun, &body_bytes)?,
            )?,
        ),
        (
            property::FA_DIGEST,
            scalar_bytes("run._fa_digest", body_digest.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        ),
        (property::CODE, scalar_text("run.code", &body.run_key)?),
        (property::STATE, RunState::Open.scalar()),
    ];
    props.sort_by_key(|(k, _)| k.0);
    let mut in_run = WriteBatch::new(relation::IN_MIGRATION_RUN);
    object::stage(
        &ctx.query(),
        &mut in_run,
        book.book_id,
        run_vid,
        label::MIGRATION_RUN_FRAGMENT,
        ObjectKind::MigrationRun,
        &body_bytes,
    )?;
    in_run.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut in_run, &entry, evid)?;
    in_run.create_vertex(run_vid, vec![label::MIGRATION_RUN], props);
    in_run.add_edge(
        edge_id(relation::IN_MIGRATION_RUN, evid, run_vid),
        evid,
        run_vid,
        vec![],
    );
    let mut batches = vec![in_run];
    let cited: Vec<VId> = documents.iter().map(|d| d.vid).collect();
    if let Some(edges) = evidenced_by(evid, &cited) {
        batches.push(edges);
    }
    txn.write_ordered(db, batches)?;
    finish(
        db,
        ctx,
        book,
        txn,
        &req,
        &proposal_digest,
        RunControlled {
            run: run_vid,
            kind: kind::OPEN,
            from: None,
            to: RunState::Open,
            recorded_at: CommitSeq(0),
            control_entry: evid,
            already_recorded: false,
            chunks: Vec::new(),
        },
    )
    .await
}

/// Finalize or abandon the run the proposal names: one commit journaling
/// the record and moving `state` from the witnessed `Open` by compare-and-set.
/// The chunk set is refolded at the head this transaction commits on (the
/// §5.10 aggregate guard under the exclusive handle) and must be exactly the
/// one the proposal's `tie_out_digest` binds; a Finalize also needs the fold
/// to equal the declared lines and two Human approvals of the proposal.
pub async fn transition_run<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: RunControlRequest,
) -> Outcome<RunControlled> {
    let proposal = &req.proposal;
    let (run_vid, control_kind, bound) = match &proposal.control {
        Some(ControlPayload::MigrationControl {
            run_ref,
            kind: k,
            tie_out_digest,
        }) if *k == kind::FINALIZE || *k == kind::ABANDON => (*run_ref, *k, *tie_out_digest),
        _ => {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                "a run transition carries MigrationControl { kind: Finalize | Abandon }",
                "plan Appendix A ControlPayload::MigrationControl",
                "build the proposal with fa_journal::migration::plan_run_transition",
            )));
        }
    };
    if let Err(r) = check_control(proposal, book, control_kind, run_vid) {
        return Ok(Err(r));
    }
    let transition = if control_kind == kind::FINALIZE {
        "Finalize"
    } else {
        "Abandon"
    };
    if let Err(r) = admit_control(db, book, &req, transition)? {
        return Ok(Err(r));
    }
    if let Err(refusal) = crate::policy::capability_admitted(db, book, &req.capability)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let proposal_digest = proposal.proposal_digest()?;
    // The aggregate basis (plan §5.10): the head this exclusive handle sees;
    // nothing can publish between this fold and the commit below.
    let basis = db.frontier()?;
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    // The capability is not revoked (plan §14.2): the first read.
    if let Err(r) = capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    let evid = control_vid(book, proposal);
    if let Err(refusal) = witness_control_key(&txn, db, proposal, evid)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Some(row) = txn.vertex(db, evid)? {
        txn.abort();
        return recorded_or_conflict(db, book, &row, &req, &proposal_digest, run_vid);
    }
    if let Err(refusal) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(proposal),
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let run = match witness_open(&txn, db, run_vid)? {
        Ok(run) => run,
        Err(r) => {
            txn.abort();
            return Ok(Err(r));
        }
    };
    let body_digest = run.body.digest()?;
    if proposal.effective_date != run.body.opening_date
        || !matches!(
            proposal.origin,
            EntryOrigin::Control { spec_body_digest, .. } if spec_body_digest == body_digest
        )
    {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "a run transition is dated on the run's opening date and names its body digest",
            "plan §8.6, Appendix A ControlPayload::MigrationControl",
            "build the proposal with fa_journal::migration::plan_run_transition",
        )));
    }
    let tie = tie_out(db, book, &run, basis)?;
    if control_kind == kind::FINALIZE
        && let Some(source) = &tie.source
        && !source.complete()
    {
        txn.abort();
        return Ok(Err(source::completeness_refusal(&run, source)));
    }
    if control_kind == kind::FINALIZE && !tie.mismatches.is_empty() {
        txn.abort();
        return Ok(Err(mismatch_refusal(book, &tie.mismatches)));
    }
    if tie.digest != bound {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::CONFLICT,
            exit::CONFLICT,
            format!(
                "run `{}` now has {} chunk(s), not the set this {transition} was planned and approved over",
                run.body.run_key,
                tie.chunks.len()
            ),
            "plan §5.10 (an aggregate plan is valid only at its basis), §8.6",
            format!(
                "plan it again with `fa migrate {} {:032x} --plan-out <new-file>` and approve the new plan",
                transition.to_ascii_lowercase(),
                run.vid.0
            ),
        )));
    }
    if let Err(r) = authorize(&txn, db, book, &req, &proposal_digest, transition)? {
        txn.abort();
        return Ok(Err(r));
    }
    // Finalize makes previously invisible chunks count. Checking only the
    // chunk's original posting would let a later statement close be bypassed.
    // Summarized legacy detail remains invisible under the same migration
    // predicate as ordinary folds and cannot establish a spurious touch.
    let mut activated_accounts: BTreeMap<(VId, UnitId), DateDay> = BTreeMap::new();
    let mut activation = crate::limit::MigrationActivation::default();
    if control_kind == kind::FINALIZE {
        for chunk in &tie.chunks {
            ctx.query()
                .checkpoint()
                .map_err(WriteTxnError::Interrupted)?;
            let row = txn.vertex(db, chunk.vid)?.ok_or_else(|| {
                KernelError::Corrupt("a migration activation lost a counted chunk".into())
            })?;
            let entry = crate::entry_storage::decode_staged(&txn, db, &row)?;
            if entry.proposal_digest != chunk.proposal_digest
                || !matches!(entry.proposal.origin, EntryOrigin::Migration { run_ref, .. } if run_ref == run_vid)
            {
                txn.abort();
                return Err(KernelError::Corrupt(
                    "a migration activation chunk differs from its admitted tie-out".into(),
                ));
            }
            let effective = entry.proposal.effective_date;
            if counts_from(&run.body).is_some_and(|from| effective < from) {
                continue;
            }
            if let Err(refusal) = activation.add(&txn, db, book, &entry.proposal)? {
                txn.abort();
                return Ok(Err(refusal));
            }
            for leg in &entry.proposal.legs {
                activated_accounts
                    .entry((leg.account_ref, leg.amount.unit))
                    .and_modify(|first| *first = (*first).min(effective))
                    .or_insert(effective);
            }
        }
    }
    let reconciliation = match crate::post::reconciliation_citations_for_accounts(
        &txn,
        db,
        ctx,
        book,
        &req.capability,
        &activated_accounts,
        &mut None,
    )? {
        Ok(citations) => citations,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };
    // Activation is one monetary movement. Judge the full counted run
    // against current posted amounts and reservations, not its individual
    // staging prefixes. The same transaction witnesses and moves every
    // affected cell, so a concurrent post or hold invalidates this plan.
    let limit_moves = match activation.judge(&txn, db, book)? {
        Ok(moves) => moves,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };
    let to = if control_kind == kind::FINALIZE {
        RunState::Finalized
    } else {
        RunState::Abandoned
    };
    let entry = proposal.clone().seal(req.approvals.clone(), None)?;
    let mirrors = entry_mirrors(&entry)?;
    let mut tracker = crate::batch::TemplateByteTracker::default();
    let mut in_run = WriteBatch::new(relation::IN_MIGRATION_RUN);
    tracker.create_vertex(relation::IN_MIGRATION_RUN, evid, 1, &mirrors);
    in_run.create_vertex(evid, vec![label::ENTRY], mirrors);
    crate::outcome::stage_control_tracked(
        &mut in_run,
        &mut tracker,
        relation::IN_MIGRATION_RUN,
        &entry,
        evid,
    )?;
    tracker.set_vertex_property(
        relation::IN_MIGRATION_RUN,
        run_vid,
        property::STATE,
        Some(RunState::Open.scalar()),
        Some(to.scalar()),
    );
    in_run.compare_and_set_vertex_property(
        run_vid,
        property::STATE,
        Some(RunState::Open.scalar()),
        to.scalar(),
        WriteMismatchPolicy::AbortWrite,
    );
    tracker.add_edge(relation::IN_MIGRATION_RUN, &[]);
    in_run.add_edge(
        edge_id(relation::IN_MIGRATION_RUN, evid, run_vid),
        evid,
        run_vid,
        vec![],
    );
    let mut batches = vec![in_run];
    if !limit_moves.is_empty() {
        let mut cells = WriteBatch::new(relation::HAS_LEG);
        for movement in &limit_moves {
            tracker.record_limit_cell_move(
                relation::HAS_LEG,
                movement.cell,
                &movement.before,
                &movement.after,
            )?;
            movement
                .before
                .stage(&movement.after, movement.cell, &mut cells)?;
        }
        batches.push(cells);
    }
    let mut affected = WriteBatch::new(relation::CITES);
    for account in activated_accounts
        .keys()
        .map(|(account, _)| *account)
        .collect::<BTreeSet<_>>()
    {
        // Every activation touches each affected account's endpoint even
        // when no close exists yet. A concurrently prepared close therefore
        // observes the same native conflict as an ordinary monetary posting.
        tracker.add_edge(relation::CITES, &[]);
        affected.add_edge(
            edge_id(relation::CITES, evid, account),
            evid,
            account,
            vec![],
        );
    }
    if !affected.is_empty() {
        batches.push(affected);
    }
    for _ in 0..reconciliation.len() {
        tracker.add_edge(relation::CITES, &[]);
    }
    if tracker.total_bytes() > fa_model::limits::MAX_BATCH_TEMPLATE_BYTES {
        txn.abort();
        return Ok(Err(crate::batch::batch_byte_budget_refusal(
            tracker.total_bytes(),
            None,
            tie.chunks.len(),
        )));
    }
    batches.extend(crate::post::reconciliation_edges(evid, &reconciliation));
    txn.write_ordered(db, batches)?;
    if control_kind == kind::FINALIZE {
        let accounts = activated_accounts
            .keys()
            .map(|(account, _)| *account)
            .collect();
        if let Err(refusal) =
            crate::register_capacity::admit(&txn, db, ctx, book.book_id, &accounts, [evid])?
        {
            txn.abort();
            return Ok(Err(refusal));
        }
    }
    let dependency = fa_registry::IntentDependencies::embedded()
        .and_then(|registry| {
            registry.get(
                if control_kind == kind::FINALIZE {
                    "FinalizeMigration"
                } else {
                    "AbandonMigration"
                },
                None,
            )
        })
        .map_err(|e| KernelError::Corrupt(e.to_string()))?;
    if dependency == fa_registry::DependencyClass::Aggregate
        && let Err(refusal) = crate::post::check_aggregate_basis(basis, db.frontier()?)
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    finish(
        db,
        ctx,
        book,
        txn,
        &req,
        &proposal_digest,
        RunControlled {
            run: run_vid,
            kind: control_kind,
            from: Some(RunState::Open),
            to,
            recorded_at: CommitSeq(0),
            control_entry: evid,
            already_recorded: false,
            chunks: tie.chunks,
        },
    )
    .await
}

/// Decided from the proposal alone: a valid `MigrationControl` record of
/// this kind on this book's trunk, naming `run`.
fn check_control(
    proposal: &EntryPayload,
    book: &BookContext,
    control_kind: u8,
    run: VId,
) -> Result<(), Refusal> {
    let structure = |why: String| {
        Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            why,
            "plan Appendix A ControlPayload::MigrationControl (book-scoped: no effective_period)",
            "build the proposal with fa_journal::migration::open_proposal or plan_run_transition",
        )
    };
    if let Err(e) = proposal.validate() {
        return Err(structure(e.to_string()));
    }
    if proposal.base_totals.is_some() {
        return Err(structure(
            "a migration control carries base_totals but has no legs to value".into(),
        ));
    }
    let shaped = proposal.class == EntryClass::MIGRATION_CONTROL
        && matches!(
            proposal.origin,
            EntryOrigin::Control {
                control_kind: ControlKind::MIGRATION_RUN,
                ..
            }
        )
        && matches!(
            proposal.control,
            Some(ControlPayload::MigrationControl { run_ref, kind: k, .. })
                if run_ref == run && k == control_kind
        )
        && proposal.effective_period.is_none();
    if !shaped {
        return Err(structure(format!(
            "not a book-scoped MigrationControl record of kind {control_kind} naming run {:032x}",
            run.0
        )));
    }
    if proposal.book_id != book.book_id || proposal.branch_id != Id128::TRUNK {
        return Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            "the run control names another book or a branch",
            "plan §2.2",
            "control runs on this book's trunk",
        ));
    }
    Ok(())
}

/// Authorization precedes observation (doctrine 8): the capability is the
/// preparer's, holds the SoD row's preparer op, and is current at the
/// admission point — decided before any read.
fn admit_control<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    req: &RunControlRequest,
    transition: &str,
) -> Outcome<()> {
    let steward = steward()?;
    let key = fa_policy::sod::control_key("MigrationControl", None, transition);
    let op = steward.preparer_op(&key).ok_or_else(|| {
        KernelError::Corrupt(format!(
            "sod_policy.toml has no MigrationControl {transition} rule"
        ))
    })?;
    if let Err(d) = fa_policy::admit_class(
        &req.capability,
        &Intent {
            principal: req.proposal.principal_ref,
            trunk: true,
            op,
            book: book.book_id,
            legs: &[],
        },
        EntryClass::MIGRATION_CONTROL,
    ) {
        return Ok(Err(denial(&d)));
    }
    if let Err(r) = crate::policy::current_at(db, book, &req.capability)? {
        return Ok(Err(r));
    }
    Ok(Ok(()))
}

/// SoD for the transition over the witnessed approvals, under the epoch
/// witnessed in the same transaction (`sod_policy.toml` MigrationControl rows).
fn authorize<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    req: &RunControlRequest,
    proposal_digest: &[u8; 32],
    transition: &str,
) -> Outcome<()> {
    let epoch = epoch_witness(txn, db)?;
    authorize_approvals(
        txn,
        db,
        book,
        &req.approvals,
        proposal_digest,
        epoch,
        &fa_policy::sod::control_key("MigrationControl", None, transition),
        0,
        Party::for_capability(req.proposal.principal_ref, &req.capability),
    )
}

/// A run's declared periods are exactly a contiguous run of the book's
/// Historical periods (plan §8.6, §7.2), in calendar order, each already
/// created and born `Historical`, ending at the book's opening date:
/// `PeriodBalances` from the run's opening date; `FullDetail` from its
/// first declared period, which for a non-sole run starts on or before the
/// run's opening date (the chain must have a value there to tie the Opening
/// chunks to, ruling 3675). Read inside the opening transaction; the book
/// spec and a period's kind and dates are immutable.
fn check_history<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    body: &RunBody,
) -> Outcome<()> {
    if body.mode == RunMode::OpeningOnly {
        return Ok(Ok(()));
    }
    let structure = |what: String, fix: &str| {
        Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            what,
            "plan §8.6 (PeriodBalances: one entry per elapsed period), §7.2 (Historical periods precede the book's opening date)",
            fix,
        )
    };
    let root = txn
        .vertex(db, crate::rows::book_root())?
        .ok_or_else(|| KernelError::Corrupt("a run needs a book: no genesis row".into()))?;
    let spec =
        crate::genesis::BookSpec::decode(&bytes(&root, property::FA_PAYLOAD, "book._fa_payload")?)?;
    let Some(go_live) = spec.opening_date else {
        return Ok(Err(structure(
            "the book declares no opening date, so no period is Historical".into(),
            "declare the book's opening date at genesis, or open an OpeningOnly run",
        )));
    };
    let start = if body.mode == RunMode::PeriodBalances {
        body.opening_date
    } else {
        let first = body.periods.first().ok_or_else(|| {
            KernelError::Corrupt("a checked FullDetail body declares periods".into())
        })?;
        match txn.vertex(
            db,
            fa_model::period_vid(&book.calendar.id, &first.period_code),
        )? {
            Some(row) => crate::rows::PeriodRow::decode(&row)?.start,
            None => {
                return Ok(Err(structure(
                    format!("period `{}` does not exist yet", first.period_code),
                    "create the fiscal year's periods first (they are born Historical before the opening date)",
                )));
            }
        }
    };
    if body.mode == RunMode::FullDetail && !body.sole_opening_source && start > body.opening_date {
        return Ok(Err(structure(
            format!(
                "the declared periods start on {}, after the run's opening date {}: the Opening chunks are tied to the detail chain at that date",
                start.render(),
                body.opening_date.render()
            ),
            "declare the periods from on or before the run's opening date, or declare the run the sole source",
        )));
    }
    let mut expected = Vec::new();
    let first = book.calendar.fiscal_year_of(start)?;
    let last = book.calendar.fiscal_year_of(go_live)?;
    for fy in first..=last {
        for p in book.calendar.periods_for_year(fy)? {
            if p.kind == fa_time::PeriodKind::Normal && p.start >= start && p.end <= go_live {
                expected.push(p.code);
            }
        }
    }
    let named: Vec<&str> = body
        .periods
        .iter()
        .map(|p| p.period_code.as_str())
        .collect();
    if named != expected.iter().map(String::as_str).collect::<Vec<_>>() {
        return Ok(Err(structure(
            format!(
                "the run must declare exactly the elapsed periods from {} to the book's opening date {}: [{}], in order; it declares [{}]",
                start.render(),
                go_live.render(),
                expected.join(", "),
                named.join(", ")
            ),
            "list every elapsed period once, in calendar order, each with its trial balance as of its end",
        )));
    }
    for code in &expected {
        let pvid = fa_model::period_vid(&book.calendar.id, code);
        let born = match txn.vertex(db, pvid)? {
            Some(row) => crate::rows::PeriodRow::decode(&row)?.kind,
            None => {
                return Ok(Err(structure(
                    format!("period `{code}` does not exist yet"),
                    "create the fiscal year's periods first (they are born Historical before the opening date)",
                )));
            }
        };
        if born != fa_time::PeriodKind::Historical {
            return Err(KernelError::Corrupt(format!(
                "period `{code}` precedes the book's opening date but was born {born:?}"
            )));
        }
    }
    Ok(Ok(()))
}

fn control_vid(book: &BookContext, proposal: &EntryPayload) -> VId {
    entry_vid(
        book.book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    )
}

/// Called only after current control admission. A batch or target-derived
/// posting can occupy this key without occupying the normal Entry identity.
fn witness_control_key<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    proposal: &EntryPayload,
    evid: VId,
) -> Outcome<()> {
    Ok(crate::outcome::witness_named_key(
        txn,
        db,
        proposal.book_id,
        proposal.principal_ref,
        &proposal.idempotency_key,
        evid,
    )?
    .map(|_| ()))
}

async fn finish<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    mut txn: WriteTxn,
    req: &RunControlRequest,
    proposal_digest: &[u8; 32],
    mut done: RunControlled,
) -> Outcome<RunControlled> {
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => {
            done.recorded_at = seq;
            Ok(Ok(done))
        }
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!(
                    "a concurrent commit invalidated a witness this run control read: {detail}"
                ),
                "FG-LAW-FCW-01 (first committer wins)",
                "re-read the run, re-plan, and retry",
            )))
        }
        Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                "the run's state moved under this control",
                "plan §8.6 (a run moves Open → Finalized | Abandoned exactly once)",
                "re-read the run; a run that already moved is final",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => match db.vertex(done.control_entry)? {
            Some(row) => recorded_or_conflict(db, book, &row, req, proposal_digest, done.run),
            None if db
                .vertex(crate::outcome::entry_outcome_vid(&req.proposal))?
                .is_some() =>
            {
                Ok(Err(crate::outcome::key_conflict()))
            }
            None => Err(KernelError::Corrupt(
                "identity spent but no live row".into(),
            )),
        },
        Err(e) => Err(e.into()),
    }
}

/// An existing record at the control's identity: the recorded outcome when
/// the proposal is the same (byte for byte, or semantically under the book
/// key), a conflict otherwise.
fn recorded_or_conflict<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &VertexRow,
    req: &RunControlRequest,
    proposal_digest: &[u8; 32],
    run: VId,
) -> Outcome<RunControlled> {
    let proposal = &req.proposal;
    if !crate::entry_storage::has_class_mirror(row, proposal.class) {
        return Ok(Err(crate::outcome::key_conflict()));
    }
    let stored = crate::entry_storage::decode_at(db, row, db.frontier()?)?;
    if stored.approvals != req.approvals
        || !crate::outcome::verify_control_recorded(db, row, &stored)?
    {
        return Ok(Err(crate::outcome::key_conflict()));
    }
    let conflict = Refusal::new(
        code::IDEMPOTENCY_CONFLICT,
        exit::CONFLICT,
        format!(
            "idempotency key reused with different content; the recorded entry is {:032x}",
            row.vid.0
        ),
        "plan §4.9 (identity is derived from the key; content is bound by proposal_digest)",
        "resubmit the identical control to get the recorded outcome, or use a new idempotency key",
    );
    let same = if &stored.proposal_digest == proposal_digest {
        true
    } else {
        match (
            stored.proposal.semantic_digest(&book.seal_key),
            proposal.semantic_digest(&book.seal_key),
        ) {
            (Ok(a), Ok(b)) => a == b,
            (Err(fa_model::EntryError::Sealed(_)), _)
            | (_, Err(fa_model::EntryError::Sealed(_))) => {
                return Ok(Err(Refusal::new(
                    code::EQUIVALENCE_UNVERIFIABLE,
                    exit::CONFLICT,
                    format!(
                        "a run control with this identity exists ({:032x}) but a sealed field cannot be opened, so equivalence cannot be verified",
                        row.vid.0
                    ),
                    "plan §8.5 (no plaintext equivalence over destroyed secrets)",
                    "resubmit the exact prepared bytes to get the recorded outcome, or use a new idempotency key",
                )));
            }
            (Err(e), _) | (_, Err(e)) => return Err(e.into()),
        }
    };
    let Some(ControlPayload::MigrationControl {
        kind: k,
        tie_out_digest,
        ..
    }) = stored.proposal.control
    else {
        return Ok(Err(conflict));
    };
    if !same || stored.proposal.class != EntryClass::MIGRATION_CONTROL {
        return Ok(Err(conflict));
    }
    let to = match k {
        kind::OPEN | kind::BIND_SOURCE => RunState::Open,
        kind::FINALIZE => RunState::Finalized,
        kind::ABANDON => RunState::Abandoned,
        t => {
            return Err(KernelError::Corrupt(format!(
                "MigrationControl kind {t} is not registered"
            )));
        }
    };
    // Finalize and Abandon return the exact population they bound, including
    // on retry. Read the original publication prefix: later history must not
    // change that outcome, and a rewritten control cannot choose a new prefix.
    let chunks = if matches!(k, kind::FINALIZE | kind::ABANDON) {
        let retained = read_run(db, run, Some(row.created_at))?
            .ok_or_else(|| KernelError::Corrupt("recorded run control has no run".into()))?;
        let tie = tie_out(db, book, &retained, row.created_at)?;
        if tie.digest != tie_out_digest {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        tie.chunks
    } else {
        Vec::new()
    };
    Ok(Ok(RunControlled {
        run,
        kind: k,
        from: (k != kind::OPEN).then_some(RunState::Open),
        to,
        recorded_at: row.created_at,
        control_entry: row.vid,
        already_recorded: true,
        chunks,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refusal::Locus;

    fn body() -> RunBody {
        RunBody {
            book_id: Id128([1; 16]),
            run_key: "go-live".into(),
            source_system: "legacy-gl".into(),
            mode: RunMode::OpeningOnly,
            trial_balance: Oid([9; 32]),
            opening_date: DateDay::from_ymd(2026, 1, 1).unwrap(),
            lines: vec![
                TrialBalanceLine {
                    account_code: "1000".into(),
                    unit: UnitId(1),
                    mantissa: 500,
                },
                TrialBalanceLine {
                    account_code: "3000".into(),
                    unit: UnitId(1),
                    mantissa: -500,
                },
            ],
            periods: Vec::new(),
            detail_base: Vec::new(),
            sole_opening_source: false,
        }
    }

    /// fa-4kch: a body whose lines are out of the stored order is refused
    /// naming the first pair out of order by line, account code and unit
    /// code, never by the registry index; `where` carries the later line. A
    /// repeated line is named with the line it repeats.
    #[test]
    fn check_lines_names_the_first_pair_out_of_order_by_account_and_unit_code() {
        let units = fa_money::UnitRegistry::with_defaults();
        let usd = units.lookup("USD").expect("USD");
        let eur = units.lookup("EUR").expect("EUR");
        assert!(usd < eur, "the defaults register USD before EUR");
        let book = BookContext {
            book_id: Id128([1; 16]),
            calendar: fa_time::FiscalCalendar::monthly("cal", 1, 1).expect("calendar"),
            units,
            seal_key: fa_model::SealKey([0x65; 32]),
            symbols: fa_model::SymbolTable::compiled(),
        };
        let line = |account_code: &str, unit: UnitId, mantissa: i128| TrialBalanceLine {
            account_code: account_code.into(),
            unit,
            mantissa,
        };
        let at = |refusal: &Refusal| refusal.detail.as_ref().map(|d| d.at.clone());
        let mut b = body();
        // In unit-code order, as a person sorts them: EUR before USD on 3000.
        b.lines = vec![
            line("1000", usd, 4_000),
            line("1200", eur, 50_000),
            line("3000", eur, -50_000),
            line("3000", usd, -4_000),
        ];
        let refused = b.check(&book).expect_err("EUR before USD on one account");
        assert_eq!((refused.code, refused.exit), (code::STRUCTURE, exit::USAGE));
        assert!(
            refused
                .message
                .contains("line 3 (`3000` USD) stands after line 2 (`3000` EUR)"),
            "{}",
            refused.message
        );
        assert!(
            refused.fix.contains("put line 3 before line 2"),
            "{}",
            refused.fix
        );
        assert_eq!(at(&refused), Some(vec![("line", Locus::Index(3))]));

        // The stored order is admitted.
        b.lines.swap(2, 3);
        b.check(&book).expect("lines in the stored order");

        // A repeated line names both lines; the first pair out of order is
        // the one named, not a later one.
        b.lines = vec![
            line("1000", usd, 4_000),
            line("3000", usd, -2_000),
            line("3000", usd, -2_000),
            line("2000", usd, 1),
        ];
        let repeated = b.check(&book).expect_err("a repeated line");
        assert!(
            repeated
                .message
                .contains("line 2 (`3000` USD) repeats line 1 (`3000` USD)"),
            "{}",
            repeated.message
        );
        assert!(
            repeated.fix.contains("declare `3000` in USD once"),
            "{}",
            repeated.fix
        );
        assert_eq!(at(&repeated), Some(vec![("line", Locus::Index(2))]));
    }

    #[test]
    fn a_run_body_round_trips_and_binds_its_identity() {
        let b = body();
        let bytes = b.canonical_bytes().unwrap();
        assert_eq!(RunBody::decode(&bytes).unwrap(), b);
        assert_eq!(b.vid(), migration_run_vid(b.book_id, "go-live"));
        let mut other = b.clone();
        other.lines[0].mantissa = 501;
        other.lines[1].mantissa = -501;
        assert_ne!(other.digest().unwrap(), b.digest().unwrap());
        // Trailing bytes and an unknown mode are refused, never skipped.
        let mut long = bytes.clone();
        long.push(0);
        assert!(RunBody::decode(&long).is_err());
        let mode_at = 2 + 16 + 4 + b.run_key.len() + 4 + b.source_system.len();
        let mut bad = bytes;
        bad[mode_at] = 7;
        assert!(RunBody::decode(&bad).is_err());
        assert!(matches!(
            RunBody::decode(&vec![0; MAX_RUN_BODY_BYTES + 1]),
            Err(KernelError::Corrupt(message)) if message.contains("exceeds")
        ));
    }

    #[test]
    fn run_states_round_trip_through_their_scalar() {
        for s in [RunState::Open, RunState::Finalized, RunState::Abandoned] {
            assert_eq!(RunState::from_scalar(Some(&s.scalar())), Some(s));
        }
        assert_eq!(RunState::from_scalar(None), None);
        assert_eq!(RunState::from_scalar(Some(&CanonicalScalar::Int(3))), None);
    }
}
