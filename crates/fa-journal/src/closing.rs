//! Mechanical fiscal-year close and incremental reclose (plan §7.5).
//!
//! The intrinsic YearEndClose computation closes Revenue/Expense leaves, and
//! former leaves that became summaries and still have amounts, to their
//! journaled Equity destinations. Version 1 retains its native
//! base-currency format; version 2 transfers the exact native and functional
//! carrying amounts of committed source valuations. Version 3 additionally
//! preserves each source Fund value, including offsetting fund balances.
//! Version 4 retains version 3's carrying and Fund rules and additionally
//! closes Party-tagged nominal legs with their account (carrying no party on
//! closing legs, matching analytic dimensions; `fa-r8zg.31`). Version 5 keeps
//! those rules for the money of the year and leaves out what has no amount in
//! the book's currency: hours, shares and other quantities, which it lists, and
//! an entry in foreign money without its value whose exact reversal lies in the
//! same year (`fa-r8zg.32`).
//! This is not the larger CloseRun task DAG and does not execute generic
//! Canon rules.
//!
//! Every public Closing path must reproduce extension 12 from both its
//! saved observation and the current preparation snapshot. The original
//! prepared posting retains a complete-frontier guard until publication;
//! newly appended activity cannot escape an aggregate dependency check.
//! A Locked-period reclose is rehearsed as a dedicated scenario, then posted
//! as the sole monetary member of an approved correction case. It closes only
//! corrections already committed before its reviewed source observation.

use std::collections::btree_map::Entry as MapEntry;
use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_model::closing::{
    YEAR_END_CLOSE_CARRYING_VERSION, YEAR_END_CLOSE_FUND_VERSION, YEAR_END_CLOSE_MONEY_VERSION,
    YEAR_END_CLOSE_PARTY_VERSION, YEAR_END_CLOSE_VERSION,
};
use fa_model::entry::{EXTENSIONS_MINOR, YEAR_END_CLOSE_EXTENSION};
use fa_model::symbols::{label, property};
use fa_model::{
    AccountType, BaseTotals, ControlPayload, Entry, EntryClass, EntryOrigin, EntryPayload,
    EntryRef, Id128, LEGAL_ENTITY_DIMENSION, LegPayload, PARTY_DIMENSION, PARTY_DIMENSION_CODE,
    Writer, YearEndCloseBasis, dimension_kind_of, dimension_value_vid, entity_value_vid,
    period_vid,
};
use fa_money::{Amount, Side, UnitId};
use fa_policy::{Capability, Op, Reach};
use fa_time::{DateDay, PeriodKind, PeriodState};
use fgdb::{Database, WriteTxn};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::chart::{ChartSnapshot, closing_routes_at};
use crate::genesis::{BookContext, BookSpec, UnitPolicy};
use crate::limit::{
    Breach, LimitCell, LimitScope, Movement, apply, cell_vid, decode_cell_limit_state,
    refusal as limit_refusal,
};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{AccountRow, PeriodRow, bytes, prop};
use crate::unvalued::{
    FunctionalUnitRole, UnvaluedPairs, UnvaluedReading, has_unvalued_foreign_money,
    unit_functional_role, unvalued_refusal,
};

const FUND_DIMENSION: u32 = 7;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YearEndCloseRequest {
    pub fiscal_year: i32,
    pub closing_period: String,
}

/// A remaining debit-minus-credit balance, before the proposed close.
/// Zero balances are retained so inspection does not hide reviewed accounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosingResidual {
    pub account: VId,
    pub account_code: String,
    pub closes_to: VId,
    pub unit: UnitId,
    pub entity: Option<VId>,
    /// The exact original fund, never inferred from a route or another leg.
    pub fund: Option<VId>,
    pub net: i128,
    /// Unit of `base_net`: `spec.base_unit` for valued functional closes, and
    /// `unit` for unvalued native closes (so precision versions such as
    /// `USD@v1` are never mislabeled in `USD@v0` on review output).
    pub base_unit: UnitId,
    /// Retained functional debit-minus-credit amount, in [`Self::base_unit`].
    pub base_net: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosingRecord {
    pub entry_ref: EntryRef,
    pub recorded_at: CommitSeq,
}

/// A read-only computation. A caller seals its own PostEntry description
/// before producing a proposal; the ordinary plan/approval path publishes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedYearEndClose {
    request: YearEndCloseRequest,
    basis: YearEndCloseBasis,
    review_basis: [u8; 32],
    unit: UnitId,
    residuals: Vec<ClosingResidual>,
    excluded_quantity_units: BTreeMap<String, u64>,
    legs: Vec<LegPayload>,
    base_totals: Option<BaseTotals>,
    latest_close: Option<ClosingRecord>,
}

impl PreparedYearEndClose {
    pub fn request(&self) -> &YearEndCloseRequest {
        &self.request
    }

    pub fn basis(&self) -> &YearEndCloseBasis {
        &self.basis
    }

    pub fn closing_date(&self) -> DateDay {
        self.basis.closing_date
    }

    pub fn known_at(&self) -> CommitSeq {
        self.basis.observed_at
    }

    pub fn source_digest(&self) -> [u8; 32] {
        self.basis.source_digest
    }

    pub fn routes_digest(&self) -> [u8; 32] {
        self.basis.routes_digest
    }

    pub fn routes_entry(&self) -> VId {
        self.basis.routes_entry
    }

    pub fn unit(&self) -> UnitId {
        self.unit
    }

    pub fn residuals(&self) -> &[ClosingResidual] {
        &self.residuals
    }

    /// The hours, shares and other quantities on the year's income and expense
    /// accounts, which have no amount to close: the number of legs per unit.
    pub fn excluded_quantity_units(&self) -> &BTreeMap<String, u64> {
        &self.excluded_quantity_units
    }

    pub fn legs(&self) -> &[LegPayload] {
        &self.legs
    }

    pub fn latest_close(&self) -> Option<&ClosingRecord> {
        self.latest_close.as_ref()
    }

    pub fn is_noop(&self) -> bool {
        self.legs.is_empty()
    }

    /// Fill only the computed fields of an empty Closing PostEntry template.
    /// A zero-delta close is an explicit no-op, never an empty monetary entry.
    pub fn proposal(&self, mut template: EntryPayload) -> Result<EntryPayload, Refusal> {
        if template.class != EntryClass::CLOSING
            || !matches!(&template.origin, EntryOrigin::Intent { intent_kind: 1, .. })
            || !template.legs.is_empty()
            || !template.unit_totals.is_empty()
            || !template.extensions.is_empty()
            || template.control.is_some()
            || template.base_totals.is_some()
            || template.pending.is_some()
            || !template.supersession.is_empty()
        {
            return Err(unsupported(
                "use an empty Closing PostEntry template without other computation or lifecycle effects",
            ));
        }
        if self.is_noop() {
            return Err(unsupported(
                "the fiscal year has no nominal residual; no Closing entry is needed",
            ));
        }
        if template.effective_date != self.closing_date()
            || template.effective_period.as_ref().map(|p| p.code.as_str())
                != Some(self.request.closing_period.as_str())
        {
            return Err(unsupported(
                "the Closing template must name the selected fiscal-year-end date and Closing period",
            ));
        }
        template.schema_minor = EXTENSIONS_MINOR;
        template.legs = self.legs.clone();
        template.unit_totals =
            EntryPayload::fold_unit_totals(&template.legs).map_err(unsupported)?;
        template.base_totals = self.base_totals.clone();
        template.extensions = vec![(
            YEAR_END_CLOSE_EXTENSION,
            self.basis.canonical_bytes().map_err(unsupported)?,
        )];
        template.validate().map_err(unsupported)?;
        Ok(template)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YearEndCloseVerification {
    pub fiscal_year: i32,
    pub base_unit: UnitId,
    pub known_at: CommitSeq,
    pub latest_close: Option<ClosingRecord>,
    /// Evaluated at the latest Closing entry's own committed snapshot.
    pub nominal_zero_at_close: Option<bool>,
    /// Evaluated at the requested snapshot, including activity after that close.
    pub residuals: Vec<ClosingResidual>,
    /// The quantities left on the year's income and expense accounts at that
    /// snapshot: the number of legs per unit.
    pub excluded_quantity_units: BTreeMap<String, u64>,
    pub needs_reclose: bool,
}

impl YearEndCloseVerification {
    /// The latest Closing reproduces and left the nominal balances at zero. A
    /// year without a Closing is green only while it has nothing to close: the
    /// close itself publishes no entry for such a year (`closing_noop`).
    pub fn is_green(&self) -> bool {
        self.nominal_zero_at_close.unwrap_or(!self.needs_reclose)
    }
}

/// A current, complete fiscal-year closing basis. Only a successful native
/// verification creates this value; a prior valid close alone is insufficient.
/// Zero-valued inspection rows remain in YearEndCloseVerification, but no
/// native or functional residual may remain in an admitted checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YearEndCloseCheckpoint {
    fiscal_year: i32,
    base_unit: UnitId,
    known_at: CommitSeq,
    latest_close: Option<ClosingRecord>,
    source_digest: [u8; 32],
    review_basis: [u8; 32],
}

impl YearEndCloseCheckpoint {
    pub fn fiscal_year(&self) -> i32 {
        self.fiscal_year
    }

    pub fn base_unit(&self) -> UnitId {
        self.base_unit
    }

    pub fn known_at(&self) -> CommitSeq {
        self.known_at
    }

    /// `None` when the year never had a nominal balance to close.
    pub fn latest_close(&self) -> Option<&ClosingRecord> {
        self.latest_close.as_ref()
    }

    /// The native subject of a completed verification: the latest Closing, or
    /// the authentic Book when the year needed none. No Entry is invented.
    pub(crate) fn effect(&self) -> VId {
        self.latest_close
            .as_ref()
            .map_or_else(crate::rows::book_root, |close| close.entry_ref.vid)
    }

    /// Commits source entry identities, routes, chart and closing-period
    /// state. Advancing only an approval or certificate does not change it.
    pub fn source_digest(&self) -> &[u8; 32] {
        &self.source_digest
    }

    /// Same authenticated fiscal-year content and contribution order, without
    /// monetary publication sequence numbers. A hypothetical scratch suffix
    /// may shift after harmless metadata publication; its identities, content,
    /// routes, chart and period state must still agree exactly for review.
    /// Native task receipts always bind `source_digest`, including sequences.
    pub fn review_basis(&self) -> &[u8; 32] {
        &self.review_basis
    }
}

/// Two commitments over one fold. The existing source protocol remains byte
/// for byte unchanged. Only the separately domain-bound review commitment
/// omits monetary sequence coordinates translated by a scratch rehearsal.
struct ClosingSource {
    exact: fgdb_crypto::Hasher,
    review: fgdb_crypto::Hasher,
}

impl ClosingSource {
    fn new() -> Self {
        let mut review = fgdb_crypto::Hasher::new();
        review.update(b"fa:year-end-close-review-basis:v1");
        Self {
            exact: fgdb_crypto::Hasher::new(),
            review,
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        self.exact.update(bytes);
        self.review.update(bytes);
    }

    fn contribution_at(&mut self, at: CommitSeq) {
        self.exact.update(&at.0.to_le_bytes());
    }

    fn finish(self) -> ([u8; 32], [u8; 32]) {
        (self.exact.finalize().0, self.review.finalize().0)
    }
}

fn unsupported(message: impl core::fmt::Display) -> Refusal {
    Refusal::new(
        code::CLASS_NOT_IMPLEMENTED,
        exit::REFUSAL,
        format!("year-end close: {message}"),
        "plan §5.2 / §7.5; FA-INV-03.nominal-zero; intrinsic YearEndClose",
        "use reviewed Revenue/Expense-to-Equity routes accepting the source currencies, retained functional valuations and supported legal-entity, fund, analytic and party dimensions; prepare and review fa close year-end --fiscal-year <year> --period FY<year>-CLOSE --key <new-key> --review-only (plan §7.5 / fa-4o0 / fa-r8zg.31)",
    )
}

/// A refusal whose way out is a new closing map. A map version replaces the one
/// before it as a whole, so the command spells out all of it: the routes in
/// force whose accounts the close still reaches, and every account in
/// `wanted`. A destination nobody has decided yet is proposed only where one
/// Equity account stands out, and the text says so.
fn map_refusal<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    chart: &ChartSnapshot,
    fiscal_year: i32,
    routes: &BTreeMap<VId, VId>,
    wanted: BTreeSet<VId>,
    message: String,
) -> Result<Refusal, KernelError> {
    let (_, end) = book.calendar.year_bounds(fiscal_year)?;
    let at = chart.known_at();
    let usable = |account: VId| {
        chart.accounts().get(&account).filter(|row| {
            let kind = AccountType(row.account_type);
            (row.is_leaf || (kind.is_flow() && chart.is_promoted(account)))
                && chart
                    .account_effectivity(account)
                    .unwrap_or_default()
                    .closes_at(kind, end)
        })
    };
    let mut map: BTreeMap<&str, (UnitPolicy, Option<&str>)> = BTreeMap::new();
    for account in routes.keys().copied().chain(wanted) {
        if let Some(row) = usable(account) {
            let destination = routes.get(&account).and_then(|target| usable(*target));
            map.insert(
                &row.code,
                (row.unit_policy, destination.map(|to| to.code.as_str())),
            );
        }
    }
    if map.is_empty() {
        return Ok(unsupported(message));
    }
    let retained: Vec<&AccountRow> = crate::account_role::account_roles_at(db, book, at)?
        .accounts_with("retained_earnings")
        .into_iter()
        .filter_map(usable)
        .filter(|row| AccountType(row.account_type) == AccountType::EQUITY)
        .collect();
    let accepts = |to: UnitPolicy, from: UnitPolicy| match (to, from) {
        (UnitPolicy::Single(to), UnitPolicy::Single(from)) => {
            same_unit_family(&book.units, to, from)
        }
        (to, _) => !matches!(to, UnitPolicy::Single(_)),
    };
    // Where every other account in the same unit closes to, or else the only
    // retained earnings account.
    let propose = |unit: UnitPolicy| {
        let mut known: BTreeSet<&str> = map
            .values()
            .filter(|(other, _)| *other == unit)
            .filter_map(|(_, to)| *to)
            .collect();
        if known.is_empty() {
            known = retained
                .iter()
                .filter(|row| accepts(row.unit_policy, unit))
                .map(|row| row.code.as_str())
                .collect();
        }
        known.pop_first().filter(|_| known.is_empty())
    };
    let mut command = String::from("fa close map");
    let mut proposed = Vec::new();
    let mut undecided = false;
    for (code, (unit, destination)) in &map {
        let to = match *destination {
            Some(to) => to,
            None => match propose(*unit) {
                Some(to) => {
                    proposed.push(*code);
                    to
                }
                None => {
                    undecided = true;
                    "<equity-code>"
                }
            },
        };
        command.push_str(&format!(" --route {code}:{to}"));
    }
    let mut fix = format!(
        "record the complete closing map for the year, then prepare the close again: `{command} --effective-from {end} --key closing-map-FY{fiscal_year}-{}`",
        at.0
    );
    if !proposed.is_empty() {
        fix.push_str(&format!(
            ". The destination of {} is a proposal: change it if another Equity account is right",
            proposed.join(", ")
        ));
    }
    if undecided {
        fix.push_str(
            ". Put the code of an open Equity posting account in place of each <equity-code>",
        );
    }
    Ok(Refusal {
        fix,
        ..unsupported(message)
    })
}

fn changed(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::PLAN_INVALIDATED,
        exit::CONFLICT,
        message,
        "plan §5.10 / §7.5 / §10.4 (the complete fiscal-year aggregate and reviewed closing routes)",
        "prepare and review the complete fiscal-year close again; an old review never silently acquires new activity or routes",
    )
}

/// Close preparation observes the entire nominal population. Scope cannot
/// be widened implicitly by asking the kernel to calculate missing legs.
pub fn authorize<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    closing: bool,
) -> Outcome<()> {
    let mut admission = fa_policy::admit_read(capability, capability.holder(), book.book_id)
        .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(closing), None));
    if closing {
        admission = admission
            .and_then(|()| fa_policy::require(capability, Op::Post, "posting a year-end close"))
            .and_then(|()| fa_policy::require(capability, Op::Close, "closing a fiscal year"));
    }
    if let Err(denial) = admission {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    Ok(crate::policy::current_at(db, book, capability)?.map(|_| ()))
}

/// Admit a read-only intrinsic close preparation for an owned draft. An
/// Agent may hold Read and Post, but never acquires Close or trunk authority.
/// The private singleton-draft admission repeats this check for its planner;
/// publication separately witnesses the Human promoter's Close authority.
pub fn authorize_draft_preparation<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<()> {
    if let Err(denial) = fa_policy::admit_read(capability, capability.holder(), book.book_id)
        .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(true), None))
        .and_then(|()| fa_policy::require(capability, Op::Post, "preparing a year-end close draft"))
    {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    Ok(crate::policy::current_at(db, book, capability)?.map(|_| ()))
}

/// Case preparation observes the complete fiscal year under Read/Post/Restate.
/// It grants no right to post a standalone Closing into a Locked period.
pub fn authorize_case_preparation<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<()> {
    if let Err(denial) = fa_policy::admit_read(capability, capability.holder(), book.book_id)
        .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(true), None))
        .and_then(|()| fa_policy::require(capability, Op::Post, "preparing a case reclose"))
        .and_then(|()| fa_policy::require(capability, Op::Restate, "reclosing a Locked period"))
    {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    Ok(crate::policy::current_at(db, book, capability)?.map(|_| ()))
}

pub(crate) fn case_scope_refusal() -> Refusal {
    unsupported(
        "a Locked-period reclose requires one intrinsic Closing in a dedicated scenario and approved case; post corrections first, then review their exact remaining nominal balances",
    )
}

#[derive(Clone, Copy)]
enum CloseMode {
    Inspect,
    /// Reproduce arithmetic already recorded in either trunk or an isolated
    /// case rehearsal. This grants no admission or publication authority.
    Recorded,
    Ordinary,
    Case,
    /// Derived reclose inside an `open-for-scenario` scratch branch (`fa-r8zg.39`).
    /// Treats any non-Future closing period ending on or after `from` as open
    /// on the branch only; trunk periods never change.
    OpenScenario {
        from: DateDay,
    },
}

/// A Closing draft is one complete intrinsic computation. No other member
/// may change its aggregate source or acquire delegated closing authority.
pub(crate) fn draft_scope_refusal() -> Refusal {
    unsupported(
        "a closing draft must contain exactly one intrinsic YearEndClose; mixed or dependent closing batches are not implemented",
    )
}

/// The close someone is about to review and post, from the current sources.
fn prepare<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    request: &YearEndCloseRequest,
    mode: CloseMode,
) -> Outcome<PreparedYearEndClose> {
    let at = db.frontier()?;
    if let Err(refusal) = validate_sources(db, cx, book, at)? {
        return Ok(Err(refusal));
    }
    let prepared = match observe(db, cx, book, request, at, mode, None)? {
        Ok(prepared) => prepared,
        Err(refusal) => return Ok(Err(refusal)),
    };
    Ok(judge_limits(db, book, &prepared)?.map(|()| prepared))
}

pub fn prepare_year_end_close<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: &YearEndCloseRequest,
) -> Outcome<PreparedYearEndClose> {
    let query = cx.query();
    query
        .checkpoint()
        .map_err(fgdb::WriteTxnError::Interrupted)?;
    query.with_restriction(|| {
        if let Err(refusal) = authorize(db, book, capability, true)? {
            return Ok(Err(refusal));
        }
        prepare(db, cx, book, request, CloseMode::Ordinary)
    })
}

/// Derive a reviewed close for a dedicated draft under current Read and Post.
/// This writes nothing. Native planning and posting still require Close;
/// only the private singleton workflow can delegate publication to a closer.
pub fn prepare_year_end_close_for_draft<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: &YearEndCloseRequest,
) -> Outcome<PreparedYearEndClose> {
    let query = cx.query();
    query
        .checkpoint()
        .map_err(fgdb::WriteTxnError::Interrupted)?;
    query.with_restriction(|| {
        if let Err(refusal) = authorize_draft_preparation(db, book, capability)? {
            return Ok(Err(refusal));
        }
        prepare(db, cx, book, request, CloseMode::Ordinary)
    })
}

/// Derive a complete, read-only reclose for an approved-case workflow. The
/// period must already be Locked. Rehearsal and the case's atomic Post repeat
/// this calculation; neither may append a correction beside the close.
pub fn prepare_year_end_close_for_case<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: &YearEndCloseRequest,
) -> Outcome<PreparedYearEndClose> {
    let query = cx.query();
    query
        .checkpoint()
        .map_err(fgdb::WriteTxnError::Interrupted)?;
    query.with_restriction(|| {
        if let Err(refusal) = authorize_case_preparation(db, book, capability)? {
            return Ok(Err(refusal));
        }
        prepare(db, cx, book, request, CloseMode::Case)
    })
}

/// Derive a branch-local reclose on a materialized `open-for-scenario` scratch
/// database (`fa-r8zg.39` item 5). Treats any non-Future closing period ending
/// on or after `open_periods_from` as open inside the scenario replay only;
/// trunk periods and balances are untouched.
pub fn prepare_year_end_close_for_open_scenario<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: &YearEndCloseRequest,
    open_periods_from: DateDay,
) -> Outcome<PreparedYearEndClose> {
    let query = cx.query();
    query
        .checkpoint()
        .map_err(fgdb::WriteTxnError::Interrupted)?;
    query.with_restriction(|| {
        if let Err(refusal) = authorize_draft_preparation(db, book, capability)? {
            return Ok(Err(refusal));
        }
        prepare(
            db,
            cx,
            book,
            request,
            CloseMode::OpenScenario {
                from: open_periods_from,
            },
        )
    })
}

fn selected_period<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    request: &YearEndCloseRequest,
    at: CommitSeq,
    mode: CloseMode,
) -> Outcome<PeriodRow> {
    let (_, end) = book.calendar.year_bounds(request.fiscal_year)?;
    let periods = book.calendar.periods_for_year(request.fiscal_year)?;
    let Some(definition) = periods.iter().find(|p| p.code == request.closing_period) else {
        return Ok(Err(unsupported(
            "unknown Closing period in the selected fiscal year",
        )));
    };
    if definition.kind != PeriodKind::Closing || definition.start != end {
        return Ok(Err(unsupported(
            "year-end close requires the fiscal year's explicit Closing period",
        )));
    }
    let Some(row) = db.vertex_at(period_vid(&book.calendar.id, &definition.code), at)? else {
        return Ok(Err(Refusal {
            fix: format!(
                "create the year's periods with `fa period create --fiscal-year {}`, open the closing period with `fa period open {}`, then prepare the close again",
                request.fiscal_year, definition.code
            ),
            ..unsupported(format!(
                "closing period {} does not exist yet",
                definition.code
            ))
        }));
    };
    let period = PeriodRow::decode(&row)?;
    if !row.labels.contains(&label::PERIOD)
        || period.fiscal_year != request.fiscal_year
        || period.kind != PeriodKind::Closing
        || period.start != definition.start
        || period.end != definition.end
    {
        return Err(KernelError::Corrupt(
            "closing period differs from its calendar definition".into(),
        ));
    }
    match mode {
        CloseMode::Ordinary if period.state == PeriodState::Future => {
            return Ok(Err(Refusal {
                fix: format!(
                    "open it with `fa period open {}`, then prepare the close again",
                    period.code
                ),
                ..unsupported(format!("closing period {} is not open yet", period.code))
            }));
        }
        CloseMode::Ordinary
            if !matches!(
                period.state,
                PeriodState::Open | PeriodState::SoftClosed | PeriodState::Closed
            ) =>
        {
            return Ok(Err(unsupported(
                "standalone Closing requires Open, SoftClosed or Closed; a Locked period requires a dedicated, rehearsed and approved reclose case",
            )));
        }
        CloseMode::Case if period.state != PeriodState::Locked => {
            return Ok(Err(case_scope_refusal()));
        }
        CloseMode::OpenScenario { from } => {
            if period.state == PeriodState::Future {
                return Ok(Err(unsupported(
                    "a scenario reclose cannot run on a Future period",
                )));
            }
            // `end` is the day after the period's last.
            if period.end <= from {
                return Ok(Err(unsupported(format!(
                    "closing period {} ends before {from}, where the scenario starts to treat periods as open",
                    period.code
                ))));
            }
        }
        CloseMode::Recorded if period.state == PeriodState::Future => {
            return Ok(Err(unsupported(
                "a recorded Closing cannot precede period opening",
            )));
        }
        _ => {}
    }
    Ok(Ok(period))
}

fn unsupported_nominal_dimension(
    leg: &LegPayload,
    preserves_fund: bool,
    closes_party: bool,
) -> Option<(u32, VId)> {
    use fa_model::ids::DimensionClosingTreatment;
    leg.dimension_set.iter().copied().find(|(dimension, _)| {
        match fa_model::ids::dimension_closing_treatment(*dimension) {
            Some(DimensionClosingTreatment::BalancingScope) => false,
            Some(DimensionClosingTreatment::ClosesWithAccount) => false,
            Some(DimensionClosingTreatment::PreservedFromVersion3) => !preserves_fund,
            Some(DimensionClosingTreatment::ClosesWithAccountFromVersion4) => !closes_party,
            None => true,
        }
    })
}

enum NominalDimensionProblem {
    Unsupported { dim_id: u32, value_vid: VId },
    UndeclaredLegalEntity { value_vid: VId },
    MissingLegalEntity,
}

fn nominal_dimension_problem(
    spec: &BookSpec,
    leg: &LegPayload,
    preserves_fund: bool,
    closes_party: bool,
) -> Option<NominalDimensionProblem> {
    if let Some((dim_id, value_vid)) =
        unsupported_nominal_dimension(leg, preserves_fund, closes_party)
    {
        return Some(NominalDimensionProblem::Unsupported { dim_id, value_vid });
    }
    match leg
        .dimension_set
        .iter()
        .find(|(dimension, _)| *dimension == LEGAL_ENTITY_DIMENSION)
        .map(|(_, value)| *value)
    {
        Some(value_vid) if spec.entity_of(value_vid).is_none() => {
            Some(NominalDimensionProblem::UndeclaredLegalEntity { value_vid })
        }
        None if spec.entities.len() > 1 => Some(NominalDimensionProblem::MissingLegalEntity),
        _ => None,
    }
}

fn closing_dimension_name(id: u32) -> String {
    match id {
        LEGAL_ENTITY_DIMENSION => "legal_entity".to_string(),
        FUND_DIMENSION => "fund".to_string(),
        PARTY_DIMENSION => PARTY_DIMENSION_CODE.to_string(),
        other => dimension_kind_of(other)
            .map(|kind| kind.code.to_string())
            .unwrap_or_else(|| format!("dimension_{other}")),
    }
}

fn closing_dimension_value_label<V: Vfs + Clone>(
    db: &Database<V>,
    value_vid: VId,
    at: CommitSeq,
) -> Result<String, KernelError> {
    if let Some(row) = db.vertex_at(value_vid, at)?
        && let Some(CanonicalScalar::Text(code)) = prop(&row, property::CODE)
        && let Ok(text) = core::str::from_utf8(code.as_bytes())
    {
        return Ok(text.to_string());
    }
    Ok(format!("{:032x}", value_vid.0))
}

fn closing_entity(
    spec: &BookSpec,
    leg: &LegPayload,
    preserves_fund: bool,
    closes_party: bool,
) -> Result<Option<VId>, Refusal> {
    // An analytic value (a cost center, department, project, product,
    // region, grant, segment, site, cell, route, contract or vintage) closes
    // with its account: the close moves the account's net per unit and entity
    // and carries none (fa-ficc). Version 3 separately preserves funds.
    // Version 4 additionally closes party with its nominal account (fa-r8zg.31).
    if unsupported_nominal_dimension(leg, preserves_fund, closes_party).is_some() {
        return Err(unsupported(
            "a nominal contribution uses a dimension without an implemented closing treatment",
        ));
    }
    match leg
        .dimension_set
        .iter()
        .find(|(dimension, _)| *dimension == LEGAL_ENTITY_DIMENSION)
        .map(|(_, value)| *value)
    {
        Some(value) if spec.entity_of(value).is_some() => Ok(Some(value)),
        Some(_) => Err(unsupported(
            "a nominal contribution names an undeclared legal entity",
        )),
        None if spec.entities.len() > 1 => Err(unsupported(
            "a nominal contribution omits its required legal entity",
        )),
        None => Ok(spec
            .entities
            .first()
            .map(|entity| entity_value_vid(spec.book_id, &entity.code))),
    }
}

fn same_unit_family(units: &fa_money::UnitRegistry, a: UnitId, b: UnitId) -> bool {
    a == b
        || matches!(
            (units.get(a), units.get(b)),
            (Some(ua), Some(ub)) if ua.code == ub.code && ua.kind == ub.kind
        )
}

fn route_account<'a>(
    chart: &'a ChartSnapshot,
    units: &fa_money::UnitRegistry,
    account: VId,
    nominal: bool,
    unit: Option<UnitId>,
    day: DateDay,
    require_posting: bool,
) -> Result<&'a AccountRow, Refusal> {
    let row = chart
        .accounts()
        .get(&account)
        .ok_or_else(|| unsupported("a closing route names an unknown account"))?;
    let kind = AccountType(row.account_type);
    // An income or expense account that became a summary, or whose end has
    // passed, still gives up the balance of the entries it keeps. Nothing new
    // goes to an Equity one.
    let posting = row.is_leaf || (nominal && chart.is_promoted(account));
    if (require_posting && !posting)
        || (nominal && !kind.is_flow())
        || (!nominal && kind != AccountType::EQUITY)
    {
        return Err(unsupported(
            "closing routes must map Revenue/Expense leaves to Equity leaves",
        ));
    }
    if unit.is_some_and(|unit| {
        matches!(row.unit_policy, UnitPolicy::Single(fixed) if !same_unit_family(units, fixed, unit))
    }) {
        return Err(unsupported(
            "a closing route account does not accept the source currency",
        ));
    }
    if require_posting
        && !chart
            .account_effectivity(account)
            .unwrap_or_default()
            .closes_at(kind, day)
    {
        return Err(unsupported(
            "a closing route account is not effective at the fiscal-year-end date",
        ));
    }
    Ok(row)
}

/// A balance limit holds for the close as for any other entry (plan §5.5), and
/// the close cannot move less than the whole balance. Judge it on the stored
/// cells before anyone signs a review; posting judges them again.
fn judge_limits<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    prepared: &PreparedYearEndClose,
) -> Outcome<()> {
    let at = prepared.known_at();
    let mut moves: BTreeMap<VId, (AccountRow, Movement)> = BTreeMap::new();
    for leg in &prepared.legs {
        let (account, movement) = match moves.entry(leg.account_ref) {
            MapEntry::Occupied(entry) => entry.into_mut(),
            MapEntry::Vacant(slot) => {
                let row = db.vertex_at(leg.account_ref, at)?.ok_or_else(|| {
                    KernelError::Corrupt("a closing leg names a missing account".into())
                })?;
                slot.insert((AccountRow::decode(&row)?, Movement::default()))
            }
        };
        if account.limit.is_some()
            && !matches!(account.unit_policy, UnitPolicy::Single(unit) if unit == leg.amount.unit)
        {
            return Ok(Err(unsupported(format!(
                "account `{}` has a balance limit and a balance in another version of its unit",
                account.code
            ))));
        }
        movement.post(leg.side, leg.amount.mantissa)?;
    }
    for (account, movement) in moves.values() {
        let (Some(limit), UnitPolicy::Single(unit)) = (account.limit, account.unit_policy) else {
            continue;
        };
        let period = match limit.scope {
            LimitScope::Lifetime => None,
            LimitScope::Period => Some(prepared.request.closing_period.as_str()),
        };
        let row = db
            .vertex_at(cell_vid(account.vid, period), at)?
            .filter(|row| row.labels.contains(&label::LIMIT_CELL))
            .ok_or_else(|| {
                KernelError::Corrupt(format!(
                    "limited account `{}` has no limit cell; `fa verify availability` names it",
                    account.code
                ))
            })?;
        let Some(bounds) = decode_cell_limit_state(&row, limit)?.effective_limit() else {
            continue;
        };
        let normal = if account.normal_balance == 0 {
            Side::Debit
        } else {
            Side::Credit
        };
        let cell = LimitCell::decode_bound(&row, account.vid, period)?;
        if let Err(breach) = apply(&cell, normal, &bounds, movement)? {
            let mut refusal = limit_refusal(&breach, &account.code, period, unit, &book.units);
            refusal.message = format!("year-end close: {}", refusal.message);
            if !matches!(breach, Breach::Ceiling) {
                refusal.fix = format!(
                    "a close can move no other amount, so the limit has to give way first: `fa chart limit clear {} --reason year-end-close --review-out year-end-limit.review` prepares that change and names the approval it needs and the command that records it; then prepare the close again. Set the limit again afterwards, with --allow-existing-breach if the balance is still outside it",
                    account.code
                );
            }
            return Ok(Err(refusal));
        }
    }
    Ok(Ok(()))
}

/// Keep dormant account declarations in the source commitment even when
/// they emit no Closing leg. The existing route binding bytes are unchanged.
fn bind_account(
    source: &mut ClosingSource,
    chart: &ChartSnapshot,
    row: &AccountRow,
) -> Result<(), KernelError> {
    let mut encoded = Writer::new();
    encoded
        .u128(row.vid.0)
        .str(&row.code)
        .str(&row.name)
        .u8(row.account_type)
        .u8(row.normal_balance)
        .bool(row.is_leaf)
        .u64(row.created_at.0);
    match row.unit_policy {
        UnitPolicy::Single(unit) => {
            encoded.u8(0).u32(unit.0);
        }
        UnitPolicy::AnyCurrency => {
            encoded.u8(1);
        }
        UnitPolicy::AnyUnit => {
            encoded.u8(2);
        }
    }
    encoded.bytes(
        &chart
            .account_effectivity(row.vid)
            .unwrap_or_default()
            .encode_payload()?
            .unwrap_or_default(),
    );
    source.update(&encoded.finish()?);
    Ok(())
}

/// A signed native/functional vector. Carrying buckets use the reduced exact
/// quotient of the two *recorded* positive amounts, never a new quoted rate.
#[derive(Clone, Copy, Debug, Default)]
struct CarryingBalance {
    native: i128,
    base: i128,
}

impl CarryingBalance {
    fn add(&mut self, side: Side, native: i128, base: i128) -> Result<(), Refusal> {
        let signed = |total: i128, value: i128| match side {
            Side::Debit => total.checked_add(value),
            Side::Credit => total.checked_sub(value),
        };
        self.native = signed(self.native, native)
            .ok_or_else(|| unsupported("the nominal native fold exceeds exact i128 range"))?;
        self.base = signed(self.base, base)
            .ok_or_else(|| unsupported("the nominal functional fold exceeds exact i128 range"))?;
        Ok(())
    }

    fn is_zero(self) -> bool {
        self.native == 0 && self.base == 0
    }
}

#[derive(Default)]
struct CarryingCell {
    total: CarryingBalance,
    buckets: BTreeMap<(u128, u128), CarryingBalance>,
}

fn carrying_quotient(native: i128, base: i128) -> Result<(u128, u128), Refusal> {
    let native = u128::try_from(native)
        .ok()
        .filter(|amount| *amount > 0)
        .ok_or_else(|| unsupported("a source native amount must be strictly positive"))?;
    let base = u128::try_from(base)
        .map_err(|_| unsupported("a source functional carrying amount must be nonnegative"))?;
    let (mut a, mut b) = (native, base);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    Ok((base / a, native / a))
}

/// The authenticated journal and its original valuation laws are checked at
/// public boundaries. The fold itself stays pure so FX history verification
/// can reproduce every retained Closing without recursively verifying itself.
fn validate_sources<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    at: CommitSeq,
) -> Outcome<()> {
    if at.0 == 0 || at > db.frontier()? {
        return Ok(Err(changed(
            "the closing observation is outside this book's recorded history",
        )));
    }
    crate::entry_history::verify_entry_history(db, cx, book, Some(at))?;
    // Native v1 closes have no FX claim, but their source-bound provenance is
    // just as authoritative. A bad older native close must not be laundered
    // into a later carrying close merely because its numerical entry balances.
    for row in crate::op_witness::vertices_at(db, at)? {
        cx.query()
            .checkpoint()
            .map_err(fgdb::WriteTxnError::Interrupted)?;
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, &row, at)?;
        if entry.proposal.class != EntryClass::CLOSING {
            continue;
        }
        let basis = match admit(&entry.proposal) {
            Ok(Some(basis)) => basis,
            _ => {
                return Ok(Err(unsupported(
                    "a retained Closing has no valid intrinsic source basis",
                )));
            }
        };
        if basis.version == YEAR_END_CLOSE_VERSION
            && !verify_record(
                db,
                cx,
                book,
                &YearEndCloseRequest {
                    fiscal_year: basis.fiscal_year,
                    closing_period: basis.closing_period,
                },
                &ClosingRecord {
                    entry_ref: entry.entry_ref(row.vid),
                    recorded_at: row.created_at,
                },
            )?
        {
            return Ok(Err(unsupported(
                "a retained native Closing does not reproduce its source basis",
            )));
        }
    }
    let verified = crate::fx::verify_fx_conversions(db, cx, book, at)?;
    if let Some(drift) = verified.drift.first() {
        return Ok(Err(unsupported(format!(
            "source valuation of entry {:032x} does not verify under {}: {}",
            drift.entry.0, drift.law, drift.problem,
        ))));
    }
    Ok(Ok(()))
}

#[allow(clippy::too_many_arguments)]
fn append_pair(
    legs: &mut Vec<LegPayload>,
    chart: &ChartSnapshot,
    units: &fa_money::UnitRegistry,
    end: DateDay,
    account: VId,
    closes_to: VId,
    unit: UnitId,
    base_unit: UnitId,
    entity: Option<VId>,
    fund: Option<VId>,
    balance: CarryingBalance,
    valued: bool,
) -> Result<(), Refusal> {
    if balance.is_zero() {
        return Ok(());
    }
    if balance.native == 0
        || (balance.base != 0 && balance.native.signum() != balance.base.signum())
    {
        return Err(unsupported(
            "a retained carrying bucket does not preserve its source signs",
        ));
    }
    let magnitude = balance
        .native
        .checked_abs()
        .ok_or_else(|| unsupported("a closing native leg magnitude exceeds exact i128 range"))?;
    let base = balance
        .base
        .checked_abs()
        .ok_or_else(|| unsupported("a closing functional magnitude exceeds exact i128 range"))?;
    let (nominal_side, equity_side) = if balance.native > 0 {
        (Side::Credit, Side::Debit)
    } else {
        (Side::Debit, Side::Credit)
    };
    for (target, side, nominal) in [
        (account, nominal_side, true),
        (closes_to, equity_side, false),
    ] {
        route_account(chart, units, target, nominal, Some(unit), end, true)?;
        let mut leg = LegPayload::simple(side, target, Amount::new(unit, magnitude));
        if valued {
            leg.base_amount = Some(Amount::new(base_unit, base));
        }
        if let Some(entity) = entity {
            leg.dimension_set = vec![(LEGAL_ENTITY_DIMENSION, entity)];
        }
        if let Some(fund) = fund {
            leg.dimension_set.push((FUND_DIMENSION, fund));
        }
        legs.push(leg);
    }
    if legs.len() > fa_model::limits::MAX_LEGS_PER_ENTRY {
        return Err(unsupported(
            "the complete close exceeds the atomic entry leg bound; no partial close was prepared",
        ));
    }
    Ok(())
}

fn carrying_totals(legs: &[LegPayload], base_unit: UnitId) -> Result<BaseTotals, Refusal> {
    let (mut debits, mut credits) = (0_i128, 0_i128);
    for leg in legs {
        let base = leg
            .base_amount
            .filter(|amount| amount.unit == base_unit && amount.mantissa >= 0)
            .ok_or_else(|| {
                unsupported("every carrying-close leg requires its retained base amount")
            })?;
        let total = match leg.side {
            Side::Debit => &mut debits,
            Side::Credit => &mut credits,
        };
        *total = total
            .checked_add(base.mantissa)
            .ok_or_else(|| unsupported("closing functional totals exceed exact i128 range"))?;
    }
    if debits != credits {
        return Err(unsupported(
            "retained closing functional debits and credits differ",
        ));
    }
    Ok(BaseTotals {
        unit_id: base_unit.0,
        debits,
        credits,
        fx_law_oid: crate::fx::FxLawId::YearEndCloseCarrying.oid(),
        rate_doc_oids: Vec::new(),
        residual: None,
    })
}

enum FundControlBody {
    Declare(crate::dimension::DimensionValueSpec),
    Close(crate::dimension::DimensionCloseSpec),
}

struct FundControl {
    vid: VId,
    recorded_at: CommitSeq,
    digest: [u8; 32],
    body: FundControlBody,
}

fn fund_control(
    vid: VId,
    recorded_at: CommitSeq,
    entry: &Entry,
) -> Result<Option<FundControl>, KernelError> {
    let Some(ControlPayload::SchemaChange {
        kind,
        canonical_bytes,
    }) = &entry.proposal.control
    else {
        return Ok(None);
    };
    let body = match *kind {
        crate::dimension::SCHEMA_CHANGE_DIMENSION_VALUE => {
            let spec = crate::dimension::DimensionValueSpec::decode(canonical_bytes)?;
            if spec.dimension != "fund" {
                return Ok(None);
            }
            FundControlBody::Declare(spec)
        }
        crate::dimension::SCHEMA_CHANGE_DIMENSION_CLOSE => {
            let spec = crate::dimension::DimensionCloseSpec::decode(canonical_bytes)?;
            if spec.dimension != "fund" {
                return Ok(None);
            }
            FundControlBody::Close(spec)
        }
        _ => return Ok(None),
    };
    Ok(Some(FundControl {
        vid,
        recorded_at,
        digest: entry.entry_digest,
        body,
    }))
}

/// Reconstruct fund identity and valid-time history from immutable controls.
/// A later close of a fund does not erase its prior nominal balance: Closing
/// carries the original value under the existing law-dictated dimension rule.
/// The complete fund-control prefix is bound, so a new declaration or close
/// requires fresh review even if its net amount is unchanged.
fn bind_funds<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
    controls: &[FundControl],
    source: &mut ClosingSource,
) -> Result<BTreeMap<VId, CommitSeq>, KernelError> {
    let corrupt = |message: &str| KernelError::Corrupt(format!("closing funds: {message}"));
    let mut funds: BTreeMap<VId, (crate::dimension::DimensionValueSpec, CommitSeq)> =
        BTreeMap::new();
    source.update(b"fa:year-end-close-fund-controls:v1");
    source.update(&(controls.len() as u64).to_le_bytes());
    for control in controls {
        source.update(&control.vid.0.to_le_bytes());
        source.update(&control.recorded_at.0.to_le_bytes());
        source.update(&control.digest);
        match &control.body {
            FundControlBody::Declare(spec) => {
                if spec.parent.as_ref().is_some_and(|parent| {
                    !funds.contains_key(&dimension_value_vid(book.book_id, "fund", parent))
                }) {
                    return Err(corrupt("a parent fund was not previously declared"));
                }
                let vid = dimension_value_vid(book.book_id, "fund", &spec.code);
                if funds
                    .insert(vid, (spec.clone(), control.recorded_at))
                    .is_some()
                {
                    return Err(corrupt("a fund was declared more than once"));
                }
            }
            FundControlBody::Close(close) => {
                let vid = dimension_value_vid(book.book_id, "fund", &close.code);
                let Some((spec, _)) = funds.get_mut(&vid) else {
                    return Err(corrupt("a fund close precedes its declaration"));
                };
                if spec.valid_from.is_some_and(|from| close.closed_on <= from)
                    || spec.valid_to.is_some_and(|to| close.closed_on > to)
                {
                    return Err(corrupt(
                        "a fund close empties or extends its validity window",
                    ));
                }
                spec.valid_to = Some(close.closed_on);
            }
        }
    }
    let mut declared = BTreeMap::new();
    for (vid, (spec, recorded_at)) in funds {
        let row = db
            .vertex_at(vid, at)?
            .ok_or_else(|| corrupt("a declared fund projection is missing"))?;
        let value = crate::dimension::DimensionValueRow::decode(&row)?
            .ok_or_else(|| corrupt("a declared fund projection is relabeled"))?;
        if value.dimension_id != FUND_DIMENSION
            || value.spec != spec
            || bytes(&row, property::BOOK_ID, "fund.book_id")? != book.book_id.0
        {
            return Err(corrupt(
                "a fund projection differs from its immutable controls",
            ));
        }
        declared.insert(vid, recorded_at);
    }
    Ok(declared)
}

/// Why a leg on an income or expense account has no amount in the book's
/// currency for version 5 to close.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LeftOut {
    /// Hours, shares or another quantity.
    Quantity,
    /// Foreign money without its value, taken back exactly in the same year.
    CancelledPair,
}

fn observe<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    request: &YearEndCloseRequest,
    at: CommitSeq,
    mode: CloseMode,
    version: Option<u16>,
) -> Outcome<PreparedYearEndClose> {
    if at.0 == 0 || at > db.frontier()? {
        return Ok(Err(changed(
            "the closing observation is outside this book's recorded history",
        )));
    }
    let period = match selected_period(db, book, request, at, mode)? {
        Ok(period) => period,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let (start, end) = book.calendar.year_bounds(request.fiscal_year)?;
    let spec = crate::fx::book_spec_at(db, book, at)?;
    if !book
        .units
        .get(spec.base_unit)
        .is_some_and(|unit| matches!(unit.kind, fa_money::UnitKind::Currency { .. }))
    {
        return Ok(Err(unsupported(
            "year-end close requires a registered base currency",
        )));
    }
    let chart = crate::chart::read_at(db, book, at)?;
    let Some(routes) = closing_routes_at(db, book, end, at)? else {
        let nominal = chart
            .accounts()
            .values()
            .filter(|row| AccountType(row.account_type).is_flow())
            .map(|row| row.vid)
            .collect();
        return Ok(Err(map_refusal(
            db,
            book,
            &chart,
            request.fiscal_year,
            &BTreeMap::new(),
            nominal,
            "no journaled closing route map applies at the fiscal-year-end date".into(),
        )?));
    };
    let mut entries = Vec::new();
    // Those of the whole book that hold foreign money without its value.
    let mut unvalued_entries = Vec::new();
    let mut dimension_controls = Vec::new();
    let mut runs = BTreeMap::new();
    for row in crate::op_witness::vertices_at(db, at)? {
        cx.query()
            .checkpoint()
            .map_err(fgdb::WriteTxnError::Interrupted)?;
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, &row, at)?;
        if entry.proposal.book_id != book.book_id || entry.proposal.branch_id != Id128::TRUNK {
            return Err(KernelError::Corrupt(
                "closing source belongs to another book or branch".into(),
            ));
        }
        if matches!(
            &entry.proposal.control,
            Some(ControlPayload::SchemaChange {
                kind: crate::dimension::SCHEMA_CHANGE_DIMENSION_VALUE
                    | crate::dimension::SCHEMA_CHANGE_DIMENSION_CLOSE,
                ..
            })
        ) {
            dimension_controls.push((row.vid, entry, row.created_at));
            continue;
        }
        if entry.proposal.class == EntryClass::PENDING || entry.proposal.class.is_control() {
            continue;
        }
        let in_year = (start..=end).contains(&entry.proposal.effective_date);
        let unvalued = has_unvalued_foreign_money(&spec, &book.units, &entry);
        if !(in_year || unvalued) || !crate::migration::visible_at(db, &entry, at, &mut runs)? {
            continue;
        }
        if unvalued {
            unvalued_entries.push((row.vid, entry.clone(), row.created_at));
        }
        if in_year {
            entries.push((row.vid, entry, row.created_at));
        }
    }
    entries.sort_by_key(|(vid, _, recorded_at)| (*recorded_at, *vid));
    unvalued_entries.sort_by_key(|(vid, _, recorded_at)| (*recorded_at, *vid));
    let covered: Vec<(VId, &Entry)> = entries
        .iter()
        .map(|(vid, entry, _)| (*vid, entry))
        .collect();
    let unvalued = UnvaluedPairs::of(&spec, &book.units, &covered, &unvalued_entries);
    let left_out = |vid: VId, leg: &LegPayload| {
        if leg.base_amount.is_some() || leg.amount.unit == spec.base_unit {
            return None;
        }
        match unit_functional_role(book.units.get(leg.amount.unit)?.kind) {
            FunctionalUnitRole::Quantity => Some(LeftOut::Quantity),
            FunctionalUnitRole::Monetary => unvalued.cancels(vid).then_some(LeftOut::CancelledPair),
        }
    };
    let without_quantities = || {
        if entries.iter().any(|(_, entry, _)| {
            entry.proposal.legs.iter().any(|leg| {
                chart
                    .accounts()
                    .get(&leg.account_ref)
                    .is_some_and(|row| AccountType(row.account_type).is_flow())
                    && leg
                        .dimension_set
                        .iter()
                        .any(|(id, _)| *id == PARTY_DIMENSION)
            })
        }) {
            return YEAR_END_CLOSE_PARTY_VERSION;
        }
        if entries.iter().any(|(_, entry, _)| {
            entry.proposal.legs.iter().any(|leg| {
                chart
                    .accounts()
                    .get(&leg.account_ref)
                    .is_some_and(|row| AccountType(row.account_type).is_flow())
                    && leg
                        .dimension_set
                        .iter()
                        .any(|(id, _)| *id == FUND_DIMENSION)
            })
        }) {
            return YEAR_END_CLOSE_FUND_VERSION;
        }
        let foreign_route = routes.routes.iter().any(|(account, destination)| {
            [account, destination].into_iter().any(|vid| {
                chart.accounts().get(vid).is_some_and(|row| {
                    matches!(row.unit_policy, UnitPolicy::Single(unit) if !same_unit_family(&book.units, unit, spec.base_unit))
                })
            })
        });
        if foreign_route
            || entries.iter().any(|(_, entry, _)| {
                entry.proposal.legs.iter().any(|leg| {
                    chart
                        .accounts()
                        .get(&leg.account_ref)
                        .is_some_and(|row| AccountType(row.account_type).is_flow())
                        && (!same_unit_family(&book.units, leg.amount.unit, spec.base_unit)
                            || leg.base_amount.is_some())
                })
            })
        {
            YEAR_END_CLOSE_CARRYING_VERSION
        } else {
            YEAR_END_CLOSE_VERSION
        }
    };
    // A year of nothing but the book's own currency, in whatever version of the
    // unit, keeps its native computation: that one counts every leg.
    let version = version.unwrap_or_else(|| match without_quantities() {
        YEAR_END_CLOSE_VERSION => YEAR_END_CLOSE_VERSION,
        _ if entries.iter().any(|(vid, entry, _)| {
            entry.proposal.legs.iter().any(|leg| {
                chart
                    .accounts()
                    .get(&leg.account_ref)
                    .is_some_and(|row| AccountType(row.account_type).is_flow())
                    && left_out(*vid, leg).is_some()
            })
        }) =>
        {
            YEAR_END_CLOSE_MONEY_VERSION
        }
        valued => valued,
    });
    let valued = match version {
        YEAR_END_CLOSE_VERSION => false,
        YEAR_END_CLOSE_CARRYING_VERSION
        | YEAR_END_CLOSE_FUND_VERSION
        | YEAR_END_CLOSE_PARTY_VERSION
        | YEAR_END_CLOSE_MONEY_VERSION => true,
        _ => {
            return Ok(Err(unsupported(
                "unknown year-end closing computation version",
            )));
        }
    };
    let preserves_fund = matches!(
        version,
        YEAR_END_CLOSE_FUND_VERSION | YEAR_END_CLOSE_PARTY_VERSION | YEAR_END_CLOSE_MONEY_VERSION
    );
    let closes_party = matches!(
        version,
        YEAR_END_CLOSE_PARTY_VERSION | YEAR_END_CLOSE_MONEY_VERSION
    );
    let mut source = ClosingSource::new();
    source.update(match version {
        YEAR_END_CLOSE_MONEY_VERSION => b"fa:year-end-close-source:v5",
        YEAR_END_CLOSE_PARTY_VERSION => b"fa:year-end-close-source:v4",
        YEAR_END_CLOSE_FUND_VERSION => b"fa:year-end-close-source:v3",
        YEAR_END_CLOSE_CARRYING_VERSION => b"fa:year-end-close-source:v2",
        _ => b"fa:year-end-close-source:v1",
    });
    source.update(&book.book_id.0);
    source.update(&request.fiscal_year.to_le_bytes());
    source.update(&start.0.to_le_bytes());
    source.update(&end.0.to_le_bytes());
    source.update(&[period.state as u8]);
    source.update(&routes.control_entry.0.to_le_bytes());
    source.update(&routes.digest);
    if valued {
        source.update(&spec.canonical_bytes()?);
        let units = fa_model::unit::unit_table_digest(&book.units)
            .map_err(|error| KernelError::Corrupt(format!("closing unit definitions: {error}")))?;
        let root = db
            .vertex_at(crate::rows::book_root(), at)?
            .ok_or_else(|| KernelError::Corrupt("closing source has no Book root".into()))?;
        if bytes(&root, property::UNIT_TABLE_DIGEST, "closing unit table")? != units {
            return Err(KernelError::Corrupt(
                "closing unit definitions differ from the selected historical book".into(),
            ));
        }
        source.update(&units);
        source.update(&crate::fx::FxLawId::YearEndCloseCarrying.oid().0);
    }
    let funds = if preserves_fund {
        let mut fund_controls = Vec::new();
        for (vid, entry, recorded_at) in dimension_controls {
            if let Some(control) = fund_control(vid, recorded_at, &entry)? {
                fund_controls.push(control);
            }
        }
        fund_controls.sort_by_key(|control| (control.recorded_at, control.vid));
        bind_funds(db, book, at, &fund_controls, &mut source)?
    } else {
        BTreeMap::new()
    };
    // Dormant routes remain bound. Carrying versions check currency acceptance for
    // each actual source unit instead of requiring every route to accept base.
    for (account, destination) in &routes.routes {
        for (vid, nominal) in [(*account, true), (*destination, false)] {
            let row = match route_account(
                &chart,
                &book.units,
                vid,
                nominal,
                if valued { None } else { Some(spec.base_unit) },
                end,
                false,
            ) {
                Ok(row) => row,
                Err(refusal) => return Ok(Err(refusal)),
            };
            bind_account(&mut source, &chart, row)?;
        }
    }
    // Pre-scan nominal legs for any dimension refusal (unsupported dimension,
    // undeclared legal entity, or missing required legal entity in a group
    // book) so the refusal names the first entry, account code, dimension kind
    // and value, and how many other entries have the same problem (fa-r8zg.31).
    let mut first_bad_dim: Option<(VId, String, NominalDimensionProblem)> = None;
    let mut bad_dim_entries: BTreeSet<VId> = BTreeSet::new();
    for (vid, entry, _) in &entries {
        for leg in &entry.proposal.legs {
            let Some(account) = chart.accounts().get(&leg.account_ref) else {
                continue;
            };
            if !AccountType(account.account_type).is_flow() {
                continue;
            }
            if let Some(problem) =
                nominal_dimension_problem(&spec, leg, preserves_fund, closes_party)
            {
                if first_bad_dim.is_none() {
                    first_bad_dim = Some((*vid, account.code.clone(), problem));
                }
                bad_dim_entries.insert(*vid);
            }
        }
    }
    if let Some((entry_vid, account_code, problem)) = first_bad_dim {
        let other_entries = bad_dim_entries.len().saturating_sub(1);
        let value_label = match problem {
            NominalDimensionProblem::Unsupported { value_vid, .. }
            | NominalDimensionProblem::UndeclaredLegalEntity { value_vid } => {
                Some(closing_dimension_value_label(db, value_vid, at)?)
            }
            NominalDimensionProblem::MissingLegalEntity => None,
        };
        return Ok(Err(format_nominal_dimension_refusal(
            entry_vid,
            &account_code,
            problem,
            value_label.as_deref(),
            &spec,
            version,
            other_entries,
        )));
    }
    let mut balances: BTreeMap<(VId, UnitId, Option<VId>, Option<VId>), CarryingCell> =
        BTreeMap::new();
    let mut excluded_quantity_units: BTreeMap<String, u64> = BTreeMap::new();
    let mut latest_close = None;
    for (vid, entry, recorded_at) in &entries {
        let (vid, recorded_at) = (*vid, *recorded_at);
        if entry.proposal.class == EntryClass::CLOSING {
            latest_close = Some(ClosingRecord {
                entry_ref: entry.entry_ref(vid),
                recorded_at,
            });
        }
        for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
            let Some(account) = chart.accounts().get(&leg.account_ref) else {
                return Err(KernelError::Corrupt(
                    "closing source leg names an unknown account".into(),
                ));
            };
            if !AccountType(account.account_type).is_flow() {
                continue;
            }
            if !valued
                && (!same_unit_family(&book.units, leg.amount.unit, spec.base_unit)
                    || leg.base_amount.is_some())
            {
                return Ok(Err(unsupported(
                    "version 1 closes only unvalued native base-currency sources",
                )));
            }
            let left_out = (version == YEAR_END_CLOSE_MONEY_VERSION)
                .then(|| left_out(vid, leg))
                .flatten();
            let Some(unit) = book.units.get(leg.amount.unit).filter(|unit| {
                left_out.is_some() || matches!(unit.kind, fa_money::UnitKind::Currency { .. })
            }) else {
                return Ok(Err(unsupported(
                    "a nominal source uses an unsupported noncurrency unit",
                )));
            };
            let base = match leg.base_amount {
                _ if left_out.is_some() => None,
                Some(base)
                    if base.unit == spec.base_unit
                        && base.mantissa >= 0
                        && (leg.amount.unit != spec.base_unit || base == leg.amount) =>
                {
                    Some(base.mantissa)
                }
                None if (!valued
                    && same_unit_family(&book.units, leg.amount.unit, spec.base_unit))
                    || leg.amount.unit == spec.base_unit =>
                {
                    Some(leg.amount.mantissa)
                }
                None => {
                    return Ok(Err(unvalued_refusal(
                        UnvaluedReading::YearEndClose {
                            fiscal_year: request.fiscal_year,
                        },
                        (vid, entry),
                        (ordinal, unit),
                        (spec.base_unit, &book.units),
                        unvalued.opposite(vid),
                    )));
                }
                Some(_) => {
                    return Ok(Err(unsupported(
                        "a nominal source has an invalid functional carrying amount",
                    )));
                }
            };
            let entity = match closing_entity(&spec, leg, preserves_fund, closes_party) {
                Ok(entity) => entity,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let fund = leg
                .dimension_set
                .iter()
                .find(|(dimension, _)| *dimension == FUND_DIMENSION)
                .map(|(_, value)| *value);
            if let Some(fund) = fund
                && funds
                    .get(&fund)
                    .is_none_or(|declared| *declared > recorded_at)
            {
                return Ok(Err(unsupported(
                    "a nominal source fund has no preceding authenticated declaration",
                )));
            }
            source.update(&vid.0.to_le_bytes());
            source.contribution_at(recorded_at);
            source.update(&entry.entry_digest);
            source.update(&(ordinal as u64).to_le_bytes());
            let Some(base) = base else {
                if left_out == Some(LeftOut::Quantity) {
                    *excluded_quantity_units.entry(unit.spelling()).or_default() += 1;
                }
                continue;
            };
            let quotient = match carrying_quotient(leg.amount.mantissa, base) {
                Ok(quotient) => quotient,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let cell = balances
                .entry((leg.account_ref, leg.amount.unit, entity, fund))
                .or_default();
            if let Err(refusal) = cell
                .total
                .add(leg.side, leg.amount.mantissa, base)
                .and_then(|()| {
                    cell.buckets.entry(quotient).or_default().add(
                        leg.side,
                        leg.amount.mantissa,
                        base,
                    )
                })
            {
                return Ok(Err(refusal));
            }
        }
    }
    let mut residuals = Vec::new();
    let mut legs = Vec::new();
    let mut bound_unrouted = BTreeSet::new();
    let effective_at_end = |account: VId| {
        chart
            .account_effectivity(account)
            .unwrap_or_default()
            .is_effective_at(end)
    };
    let inactive = |account: VId| !chart.accounts()[&account].is_leaf || !effective_at_end(account);
    // Every account the map has to name, not only the first one found.
    let unrouted = || -> BTreeSet<VId> {
        balances
            .iter()
            .filter(|((account, ..), cell)| {
                !routes.routes.contains_key(account)
                    && !(inactive(*account) && cell.total.is_zero())
            })
            .map(|((account, ..), _)| *account)
            .collect()
    };
    for (&(account, unit, entity, fund), cell) in &balances {
        let row = &chart.accounts()[&account];
        // An account that became a summary, or whose end has passed, closes the
        // balance it kept.
        let closable = chart
            .account_effectivity(account)
            .unwrap_or_default()
            .closes_at(AccountType(row.account_type), end)
            && (row.is_leaf || chart.is_promoted(account));
        if !closable && !cell.total.is_zero() {
            return Ok(Err(unsupported(format!(
                "nominal account {} has a nonzero fiscal-year balance at carrying value but was never a posting leaf by fiscal-year end",
                row.code,
            ))));
        }
        let closes_to = match routes.routes.get(&account) {
            Some(destination) => *destination,
            None if inactive(account) && cell.total.is_zero() => {
                let row =
                    match route_account(&chart, &book.units, account, true, Some(unit), end, false)
                    {
                        Ok(row) => row,
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                if bound_unrouted.insert(account) {
                    source.update(b"fa:year-end-close-unrouted-zero:v1");
                    bind_account(&mut source, &chart, row)?;
                }
                continue;
            }
            None => {
                let missing = unrouted();
                let mut codes: Vec<&str> = missing
                    .iter()
                    .map(|account| chart.accounts()[account].code.as_str())
                    .collect();
                codes.sort_unstable();
                let message = format!(
                    "nominal {} with activity but no reviewed closing destination: {}",
                    if codes.len() == 1 {
                        "account"
                    } else {
                        "accounts"
                    },
                    codes.join(", "),
                );
                return Ok(Err(map_refusal(
                    db,
                    book,
                    &chart,
                    request.fiscal_year,
                    &routes.routes,
                    missing,
                    message,
                )?));
            }
        };
        residuals.push(ClosingResidual {
            account,
            account_code: row.code.clone(),
            closes_to,
            unit,
            entity,
            fund,
            net: cell.total.native,
            base_unit: if valued { spec.base_unit } else { unit },
            base_net: cell.total.base,
        });
        // Opposing valuation cohorts can cancel both measures. Such an
        // account is already closed and must not create economic-zero turnover.
        if cell.total.is_zero() {
            continue;
        }
        let target = &chart.accounts()[&closes_to];
        if !target.is_leaf || !effective_at_end(closes_to) {
            let mut sources: Vec<&str> = balances
                .iter()
                .filter(|((account, ..), cell)| {
                    !cell.total.is_zero() && routes.routes.get(account) == Some(&closes_to)
                })
                .map(|((account, ..), _)| chart.accounts()[account].code.as_str())
                .collect();
            sources.sort_unstable();
            sources.dedup();
            let message = format!(
                "account {}, where {} {} to, {}",
                target.code,
                sources.join(", "),
                if sources.len() == 1 {
                    "closes"
                } else {
                    "close"
                },
                if target.is_leaf {
                    format!("is not open on {end}")
                } else {
                    "is a summary account and takes no postings".to_string()
                },
            );
            return Ok(Err(map_refusal(
                db,
                book,
                &chart,
                request.fiscal_year,
                &routes.routes,
                unrouted(),
                message,
            )?));
        }
        if valued {
            for balance in cell.buckets.values().copied() {
                if let Err(refusal) = append_pair(
                    &mut legs,
                    &chart,
                    &book.units,
                    end,
                    account,
                    closes_to,
                    unit,
                    spec.base_unit,
                    entity,
                    fund,
                    balance,
                    true,
                ) {
                    return Ok(Err(refusal));
                }
            }
        } else if let Err(refusal) = append_pair(
            &mut legs,
            &chart,
            &book.units,
            end,
            account,
            closes_to,
            unit,
            spec.base_unit,
            entity,
            fund,
            cell.total,
            false,
        ) {
            return Ok(Err(refusal));
        }
    }
    let base_totals = if valued {
        match carrying_totals(&legs, spec.base_unit) {
            Ok(totals) => Some(totals),
            Err(refusal) => return Ok(Err(refusal)),
        }
    } else {
        None
    };
    let (source_digest, review_basis) = source.finish();
    Ok(Ok(PreparedYearEndClose {
        request: request.clone(),
        basis: YearEndCloseBasis {
            version,
            fiscal_year: request.fiscal_year,
            closing_period: request.closing_period.clone(),
            closing_date: end,
            observed_at: at,
            routes_entry: routes.control_entry,
            routes_digest: routes.digest,
            source_digest,
        },
        review_basis,
        unit: spec.base_unit,
        residuals,
        excluded_quantity_units,
        legs,
        base_totals,
        latest_close,
    }))
}

/// Mandatory structural gate, including on exact retries. No unrelated
/// entry class can smuggle a closing computation through an opaque extension.
pub(crate) fn admit(proposal: &EntryPayload) -> Result<Option<YearEndCloseBasis>, Refusal> {
    let record = proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == YEAR_END_CLOSE_EXTENSION);
    if proposal.class != EntryClass::CLOSING {
        return if record.is_some() {
            Err(unsupported(
                "closing provenance belongs only on Closing entries",
            ))
        } else {
            Ok(None)
        };
    }
    let Some((_, bytes)) = record else {
        return Err(unsupported(
            "arbitrary balanced Closing legs are not admitted; the intrinsic computation basis is required",
        ));
    };
    if proposal.schema_minor != EXTENSIONS_MINOR
        || proposal.extensions.iter().any(|(tag, _)| {
            !matches!(
                *tag,
                YEAR_END_CLOSE_EXTENSION | fa_model::entry::CASE_MEMBER_EXTENSION
            )
        })
        || !matches!(&proposal.origin, EntryOrigin::Intent { intent_kind: 1, .. })
        || proposal.control.is_some()
        || proposal.pending.is_some()
        || !proposal.supersession.is_empty()
        || proposal.legs.iter().any(|leg| !leg.settles.is_empty())
    {
        return Err(unsupported(
            "Closing requires only its registered computation and monetary effects",
        ));
    }
    let basis = YearEndCloseBasis::decode(bytes).map_err(unsupported)?;
    match basis.version {
        YEAR_END_CLOSE_VERSION => {
            if proposal.base_totals.is_some()
                || proposal.legs.iter().any(|leg| leg.base_amount.is_some())
            {
                return Err(unsupported(
                    "version 1 closes only unvalued native base amounts",
                ));
            }
        }
        YEAR_END_CLOSE_CARRYING_VERSION
        | YEAR_END_CLOSE_FUND_VERSION
        | YEAR_END_CLOSE_PARTY_VERSION
        | YEAR_END_CLOSE_MONEY_VERSION => {
            let totals = proposal.base_totals.as_ref().ok_or_else(|| {
                unsupported(format!(
                    "version {} requires its source-bound retained carrying law",
                    basis.version,
                ))
            })?;
            let expected = carrying_totals(&proposal.legs, UnitId(totals.unit_id))?;
            if *totals != expected {
                return Err(unsupported(format!(
                    "version {} preserves exact carrying totals without new Rate documents or a residual plug",
                    basis.version,
                )));
            }
        }
        _ => return Err(unsupported("unknown year-end closing computation version")),
    }
    if proposal.effective_date != basis.closing_date
        || proposal
            .effective_period
            .as_ref()
            .map(|period| period.code.as_str())
            != Some(basis.closing_period.as_str())
    {
        return Err(unsupported(
            "the entry date or period differs from its reviewed closing basis",
        ));
    }
    Ok(Some(basis))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_post<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    basis: &YearEndCloseBasis,
    in_case: bool,
    open_scenario_from: Option<DateDay>,
) -> Outcome<()> {
    if proposal
        .effective_period
        .as_ref()
        .is_none_or(|period| period.calendar != book.calendar.id)
        || basis.observed_at > txn.basis()
    {
        return Ok(Err(changed(
            "the closing basis does not belong to this period or snapshot",
        )));
    }
    let request = YearEndCloseRequest {
        fiscal_year: basis.fiscal_year,
        closing_period: basis.closing_period.clone(),
    };
    let mut snapshots = BTreeSet::new();
    snapshots.extend([basis.observed_at, txn.basis()]);
    for at in snapshots {
        if let Err(refusal) = validate_sources(db, cx, book, at)? {
            return Ok(Err(refusal));
        }
        let mode = if let Some(from) = open_scenario_from {
            CloseMode::OpenScenario { from }
        } else if in_case {
            CloseMode::Case
        } else {
            CloseMode::Ordinary
        };
        let observed = match observe(db, cx, book, &request, at, mode, Some(basis.version))? {
            Ok(observed) => observed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if observed.basis.routes_entry != basis.routes_entry
            || observed.basis.routes_digest != basis.routes_digest
            || observed.basis.source_digest != basis.source_digest
            || observed.basis.closing_date != basis.closing_date
            || observed.legs != proposal.legs
            || observed.base_totals != proposal.base_totals
            || observed.is_noop()
        {
            return Ok(Err(changed(
                "the Closing entry does not reproduce its complete fiscal-year source and routing basis",
            )));
        }
    }
    Ok(Ok(()))
}

pub fn verify_year_end_close<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    fiscal_year: i32,
    known_at: Option<CommitSeq>,
) -> Outcome<YearEndCloseVerification> {
    let query = cx.query();
    query
        .checkpoint()
        .map_err(fgdb::WriteTxnError::Interrupted)?;
    query.with_restriction(|| {
        let at = match verification_prefix(db, book, capability, known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(
            verification_at(db, cx, book, fiscal_year, at)?
                .map(|(verification, _, _)| verification),
        )
    })
}

/// Require both a valid original close and no currently unclosed nominal
/// amounts. This is the native predicate used by a close-DAG verification
/// task and its scratch rehearsal; no completion is recorded by this read.
pub fn verify_year_end_close_checkpoint<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    fiscal_year: i32,
    known_at: Option<CommitSeq>,
) -> Outcome<YearEndCloseCheckpoint> {
    let query = cx.query();
    query
        .checkpoint()
        .map_err(fgdb::WriteTxnError::Interrupted)?;
    query.with_restriction(|| {
        let at = match verification_prefix(db, book, capability, known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        year_end_close_checkpoint_at(db, cx, book, fiscal_year, at)
    })
}

fn verification_prefix<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Outcome<CommitSeq> {
    // A historical source never restores expired or revoked authority.
    if let Err(refusal) = crate::policy::admit_reads(db, book, capability.holder(), capability)? {
        return Ok(Err(refusal));
    }
    if let Err(denial) = fa_policy::reach(
        capability,
        &Reach {
            branch: Some(Id128::TRUNK),
            observes: known_at.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
            periods: None,
            through: None,
            accounts: None,
        },
        None,
    ) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    Ok(Ok(known_at.unwrap_or(db.frontier()?)))
}

fn verification_at<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    fiscal_year: i32,
    at: CommitSeq,
) -> Outcome<(YearEndCloseVerification, YearEndCloseBasis, [u8; 32])> {
    if let Err(refusal) = validate_sources(db, cx, book, at)? {
        return Ok(Err(refusal));
    }
    let Some(period) = book
        .calendar
        .periods_for_year(fiscal_year)?
        .into_iter()
        .find(|period| period.kind == PeriodKind::Closing)
    else {
        return Ok(Err(unsupported("the fiscal year has no Closing period")));
    };
    let request = YearEndCloseRequest {
        fiscal_year,
        closing_period: period.code,
    };
    let current = match observe(db, cx, book, &request, at, CloseMode::Inspect, None)? {
        Ok(current) => current,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let nominal_zero_at_close = if let Some(record) = &current.latest_close {
        Some(verify_record(db, cx, book, &request, record)?)
    } else {
        None
    };
    Ok(Ok((
        YearEndCloseVerification {
            fiscal_year,
            base_unit: current.unit,
            known_at: at,
            latest_close: current.latest_close.clone(),
            nominal_zero_at_close,
            needs_reclose: !current.is_noop(),
            residuals: current.residuals,
            excluded_quantity_units: current.excluded_quantity_units,
        },
        current.basis,
        current.review_basis,
    )))
}

/// Internal callers have admitted their full native read before selecting a
/// retained source. Recovered receipts use their original prefix, never HEAD.
pub(crate) fn year_end_close_checkpoint_at<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    fiscal_year: i32,
    at: CommitSeq,
) -> Outcome<YearEndCloseCheckpoint> {
    let (verification, basis, review_basis) = match verification_at(db, cx, book, fiscal_year, at)?
    {
        Ok(verification) => verification,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if !verification.is_green()
        || verification.needs_reclose
        || verification
            .residuals
            .iter()
            .any(|cell| cell.net != 0 || cell.base_net != 0)
    {
        return Ok(Err(unsupported(
            "the fiscal year needs a verified Closing or reclose before its close task can complete",
        )));
    }
    Ok(Ok(YearEndCloseCheckpoint {
        fiscal_year,
        base_unit: verification.base_unit,
        known_at: at,
        latest_close: verification.latest_close,
        source_digest: basis.source_digest,
        review_basis,
    }))
}

/// A numerically zero balance is insufficient: historical verification
/// also reproduces the close's retained provenance and exact routing at
/// the original review and immediately before its native publication.
fn verify_record<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    request: &YearEndCloseRequest,
    record: &ClosingRecord,
) -> Result<bool, KernelError> {
    let Some((entry, recorded_at)) =
        crate::post::read_entry_at(db, record.entry_ref.vid, record.recorded_at)?
    else {
        return Err(KernelError::Corrupt(
            "the selected Closing entry is absent".into(),
        ));
    };
    if recorded_at != record.recorded_at
        || entry.entry_ref(record.entry_ref.vid) != record.entry_ref
    {
        return Err(KernelError::Corrupt(
            "the selected Closing entry reference differs".into(),
        ));
    }
    let Ok(Some(basis)) = admit(&entry.proposal) else {
        return Ok(false);
    };
    if basis.fiscal_year != request.fiscal_year
        || basis.closing_period != request.closing_period
        || basis.observed_at.0 == 0
        || basis.observed_at >= record.recorded_at
        || entry
            .proposal
            .effective_period
            .as_ref()
            .is_none_or(|period| period.calendar != book.calendar.id)
    {
        return Ok(false);
    }
    let mut snapshots = BTreeSet::new();
    snapshots.extend([basis.observed_at, CommitSeq(record.recorded_at.0 - 1)]);
    for at in snapshots {
        let mode = if entry
            .proposal
            .extensions
            .iter()
            .any(|(tag, _)| *tag == fa_model::entry::CASE_MEMBER_EXTENSION)
        {
            CloseMode::Case
        } else {
            // The isolated scenario rehearses the exact unclaimed intent;
            // CaseMember and its approved Post exist only on trunk. Arithmetic
            // verification must remain usable inside that scratch book too.
            CloseMode::Recorded
        };
        let observed = match observe(db, cx, book, request, at, mode, Some(basis.version))? {
            Ok(observed) => observed,
            Err(_) => return Ok(false),
        };
        if observed.basis.routes_entry != basis.routes_entry
            || observed.basis.routes_digest != basis.routes_digest
            || observed.basis.source_digest != basis.source_digest
            || observed.basis.closing_date != basis.closing_date
            || observed.legs != entry.proposal.legs
            || observed.base_totals != entry.proposal.base_totals
            || observed.is_noop()
        {
            return Ok(false);
        }
    }
    Ok(
        match observe(
            db,
            cx,
            book,
            request,
            record.recorded_at,
            CloseMode::Inspect,
            Some(basis.version),
        )? {
            Ok(closed) => closed.is_noop(),
            Err(_) => false,
        },
    )
}

/// Reproduce a retained carrying close for the global FX verifier. This is a
/// pure source/basis replay; the caller verifies every original valuation and
/// the complete immutable Entry history independently, avoiding recursion.
pub(crate) fn verify_recorded_carrying<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    entry_ref: EntryRef,
    recorded_at: CommitSeq,
) -> Result<bool, KernelError> {
    let Some((entry, actual_at)) = crate::post::read_entry_at(db, entry_ref.vid, recorded_at)?
    else {
        return Ok(false);
    };
    if entry.entry_ref(entry_ref.vid) != entry_ref || actual_at != recorded_at {
        return Ok(false);
    }
    let Ok(Some(basis)) = admit(&entry.proposal) else {
        return Ok(false);
    };
    if !matches!(
        basis.version,
        YEAR_END_CLOSE_CARRYING_VERSION
            | YEAR_END_CLOSE_FUND_VERSION
            | YEAR_END_CLOSE_PARTY_VERSION
            | YEAR_END_CLOSE_MONEY_VERSION
    ) {
        return Ok(false);
    }
    verify_record(
        db,
        cx,
        book,
        &YearEndCloseRequest {
            fiscal_year: basis.fiscal_year,
            closing_period: basis.closing_period,
        },
        &ClosingRecord {
            entry_ref,
            recorded_at,
        },
    )
}

fn format_nominal_dimension_refusal(
    entry_vid: VId,
    account_code: &str,
    problem: NominalDimensionProblem,
    value_label: Option<&str>,
    spec: &BookSpec,
    version: u16,
    other_entries: usize,
) -> Refusal {
    let (reason, dimension_field, fix) = match problem {
        NominalDimensionProblem::Unsupported { dim_id, .. } => {
            let kind_name = closing_dimension_name(dim_id);
            let value_label = value_label.unwrap_or("<unknown>");
            let fix = if dim_id == PARTY_DIMENSION {
                "prepare a YearEndClose close of version 4 or later (auto-selected when nominal legs carry party); versions 1..=3 keep their historical refusal of party dimensions".to_string()
            } else if dim_id == FUND_DIMENSION {
                "prepare a YearEndClose close of version 3 or later (auto-selected when nominal legs carry fund); versions 1..=2 keep their historical refusal of fund dimensions".to_string()
            } else {
                format!(
                    "dimension `{kind_name}` (id {dim_id}) has no implemented closing treatment; reverse entry {:032x} (and {other_entries} other offending entry(ies)) or use a supported dimension",
                    entry_vid.0
                )
            };
            (
                format!(
                    "year-end close: entry {:032x} on account `{account_code}` uses dimension `{kind_name}` (id {dim_id}, value `{value_label}`) without an implemented closing treatment in YearEndClose v{version} ({other_entries} other offending entry(ies))",
                    entry_vid.0
                ),
                format!("{kind_name}={value_label}"),
                fix,
            )
        }
        NominalDimensionProblem::UndeclaredLegalEntity { .. } => {
            let value_label = value_label.unwrap_or("<unknown>");
            let declared: Vec<&str> = spec.entities.iter().map(|e| e.code.as_str()).collect();
            (
                format!(
                    "year-end close: entry {:032x} on account `{account_code}` uses dimension `legal_entity` (value `{value_label}`), which is not a declared legal entity of this book ({other_entries} other offending entry(ies))",
                    entry_vid.0
                ),
                format!("legal_entity={value_label}"),
                format!(
                    "reverse entry {:032x} (and {other_entries} other offending entry(ies)) and repost with a declared legal_entity ({})",
                    entry_vid.0,
                    declared.join(", ")
                ),
            )
        }
        NominalDimensionProblem::MissingLegalEntity => {
            let declared: Vec<&str> = spec.entities.iter().map(|e| e.code.as_str()).collect();
            (
                format!(
                    "year-end close: entry {:032x} on account `{account_code}` omits required dimension `legal_entity` (value `<missing>`) in a multi-entity book ({other_entries} other offending entry(ies))",
                    entry_vid.0
                ),
                "legal_entity=<missing>".to_string(),
                format!(
                    "reverse entry {:032x} (and {other_entries} other offending entry(ies)) and repost each nominal leg with a declared legal_entity ({})",
                    entry_vid.0,
                    declared.join(", ")
                ),
            )
        }
    };
    Refusal::new(
        code::CLASS_NOT_IMPLEMENTED,
        exit::REFUSAL,
        reason,
        "plan §7.5; FA-INV-03.nominal-zero; intrinsic YearEndClose (fa-r8zg.31)",
        fix,
    )
    .at("entry", format!("{:032x}", entry_vid.0))
    .at("account", account_code)
    .at("dimension", dimension_field)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::genesis::{BookSpec, LegalEntitySpec};
    use fa_money::{Amount, Side};
    use fa_time::FiscalCalendar;

    fn group_spec() -> BookSpec {
        let book_id = Id128([4; 16]);
        BookSpec {
            book_id,
            name: "Group Co".into(),
            base_unit: UnitId(0),
            calendar: FiscalCalendar::monthly("cal", 1, 1).unwrap(),
            time_zone_policy: None,
            opening_date: None,
            entities: vec![
                LegalEntitySpec {
                    code: "E1".into(),
                    name: "Entity One".into(),
                    functional_unit: UnitId(0),
                },
                LegalEntitySpec {
                    code: "E2".into(),
                    name: "Entity Two".into(),
                    functional_unit: UnitId(0),
                },
            ],
        }
    }

    fn leg_with(dims: Vec<(u32, VId)>) -> LegPayload {
        LegPayload {
            side: Side::Credit,
            account_ref: VId(4000),
            amount: Amount {
                unit: UnitId(0),
                mantissa: 100,
            },
            base_amount: None,
            dimension_set: dims,
            memo: None,
            settles: vec![],
        }
    }

    #[test]
    fn a_refused_close_names_the_first_entry_its_account_and_the_dimension() {
        let spec = group_spec();
        let entry = VId(0x1234_5678_9abc_def0);
        let ghost = entity_value_vid(spec.book_id, "GHOST");

        // 1. Missing legal_entity in a multi-entity group book.
        let missing = nominal_dimension_problem(&spec, &leg_with(vec![]), true, true)
            .expect("missing legal_entity must be detected");
        assert!(matches!(
            missing,
            NominalDimensionProblem::MissingLegalEntity
        ));
        let r_missing = format_nominal_dimension_refusal(entry, "4000", missing, None, &spec, 4, 2);
        assert!(r_missing.message.contains(&format!("{:032x}", entry.0)));
        assert!(r_missing.message.contains("4000"));
        assert!(r_missing.message.contains("legal_entity"));
        assert!(r_missing.message.contains("<missing>"));
        assert!(r_missing.message.contains("2 other offending entry"));

        // 2. Undeclared legal_entity in a multi-entity group book.
        let undeclared = nominal_dimension_problem(
            &spec,
            &leg_with(vec![(LEGAL_ENTITY_DIMENSION, ghost)]),
            true,
            true,
        )
        .expect("undeclared legal_entity must be detected");
        assert!(matches!(
            undeclared,
            NominalDimensionProblem::UndeclaredLegalEntity { value_vid } if value_vid == ghost
        ));
        let r_undecl =
            format_nominal_dimension_refusal(entry, "4000", undeclared, Some("GHOST"), &spec, 4, 1);
        assert!(r_undecl.message.contains(&format!("{:032x}", entry.0)));
        assert!(r_undecl.message.contains("4000"));
        assert!(r_undecl.message.contains("legal_entity"));
        assert!(r_undecl.message.contains("GHOST"));
        assert!(r_undecl.message.contains("1 other offending entry"));

        // 3. Party dimension refused under v3 but accepted under v4.
        let e1 = entity_value_vid(spec.book_id, "E1");
        let party_leg = leg_with(vec![
            (LEGAL_ENTITY_DIMENSION, e1),
            (PARTY_DIMENSION, VId(77)),
        ]);
        let bad_v3 = nominal_dimension_problem(&spec, &party_leg, true, false)
            .expect("party must be refused under v3");
        assert!(matches!(
            bad_v3,
            NominalDimensionProblem::Unsupported { dim_id, .. } if dim_id == PARTY_DIMENSION
        ));
        assert!(nominal_dimension_problem(&spec, &party_leg, true, true).is_none());
    }
}
