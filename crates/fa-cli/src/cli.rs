//! The `fa` command set (plan §15.3, Appendix D), shared by the `fa` binary
//! and the `fad` daemon.
//!
//! Contract: stdout is data, stderr is diagnostics; `--json` turns every
//! result into one JSON object per line with an `event` discriminator; the
//! exit code is the verdict (0 ok · 2 usage · 3 accounting-law refusal ·
//! 4 environment · 5 foundation · 6 conflict · 7 safety · 8 verification;
//! 1 is never emitted); empty results exit 0; bare `fa` prints triage and
//! exits; there is no TUI.
//!
//! Every verb, subcommand, alias, flag, usage line, and event schema comes
//! from the verb registry (`registries/verbs.toml`, [`crate::verbs`]);
//! `HANDLERS` is the only list of verbs in this crate, and the parity tests
//! fail when the two disagree.
//!
//! One dispatcher, two hosts. The `fa` binary runs a command against the book
//! directory it names, opening it for that command under the writer lease
//! ([`Books::Dir`]); `fad` runs the same command against the book it holds
//! ([`Books::Held`]). Output goes to a [`Sink`]: the process's stdio, or a
//! capture the daemon returns in its response frame. Refusals are therefore
//! byte-identical across the two hosts by construction.

use core::cell::RefCell;
use std::borrow::Cow;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use fa::book::{Book, BookError, BookKeys, Entropy};
use fa::{
    AdjustmentCategory, AdjustmentSign, AllocationMethod, AllocationPosting, AllocationRequest,
    AllocationReview, AllocationTarget, BalanceAllocationRequest, BalanceAllocationReview,
    CashFlowActivity, CashFlowAssignment, CashFlowDefinition, IndirectCashFlowAdjustment,
    IndirectCashFlowDefinition, MAX_ALLOCATION_REVIEW_BYTES, MAX_BALANCE_ALLOCATION_REVIEW_BYTES,
    MAX_PLAN_BYTES, MAX_REPLACEMENT_REVIEW_BYTES, MAX_SETTLEMENT_GROUP_REVIEW_BYTES,
    MAX_SETTLEMENT_REVIEW_BYTES, PostBatch, PostIntent, PostPlan, ReplacementPlan,
    ReplacementReview, ReportOutput, ReportSelection, RollForwardRequest, SettlementGroupRequest,
    SettlementGroupReview, SettlementLegSelection, SettlementPostRequest, SettlementReview,
    Statement, StatementDefinition, StatementDiffRequest, StatementEntryEvent, StatementSelection,
    StatementTraceRequest, SummaryRequest, SummaryScope, TrialBalanceSelection,
};
use fa_journal::BookContext;
use fa_journal::{
    AccountSpec, BalanceLimit, BookSpec, Capability, PostRequest, Posted, Refusal, UnitPolicy, exit,
};
use fa_model::{
    AccountType, EntryClass, EntryOrigin, EntryPayload, Id128, LegPayload, Oid, PeriodRef,
    account_vid, principal_vid,
};
use fa_model::{ControlPayload, Disposition, Pending};
use fa_money::{Amount, Side};
use fa_registry::reason_codes::{Reason, ReasonCodes};
use fa_time::{DateDay, FiscalCalendar, PeriodState, PeriodTransition};
use fgdb_types::{CommitSeq, VId};

use crate::args::{self, Args, UsageError, nearest};
use crate::authority::{LaunchAuthority, owner_envelope};
use crate::document;
use crate::json::{self, Json, obj, s};
use crate::notary;
use crate::templates;
use crate::verbs::{self, Condition, Dangerous, Registry, Verb};

mod batch_plan;
pub(crate) use batch_plan::emit as emit_batch_plan;
mod calendar;
use calendar::{calendar_cmd, kind_name};
mod correction_review;
mod events_search;
pub(crate) use events_search::find_event;
use events_search::{event_cmd, search_cmd, verify_retention, verify_search};
mod explain;
pub(crate) use explain::{explain_cmd, render_balance_explanation, untrusted_text_json};
mod gl;
pub(crate) use gl::render_due_date_aging;
use gl::{gl_cmd, plain_gl_prefix_read};
mod migrate;
use migrate::migrate_cmd;
mod outcome_recovery;
mod procedure;
use procedure::{benford_cmd, jet_cmd, trace_cmd};
pub(crate) use procedure::{
    finding_json, finding_text, procedure_cmd, procedure_selector, refuse_untaken_date,
};
mod scenario_batch;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Plan Appendix D FA-REF-007: an operation that cannot be undone in
/// practice was not confirmed (`--yes`, or a `--plan` file), exit 7.
pub(crate) const CONFIRMATION_REQUIRED: &str = "FA-REF-007";

type Handler = fn(&mut Ctx<'_>, &Args) -> Result<(), Fail>;

/// One handler per registered verb, keyed by the registry's verb name.
const HANDLERS: &[(&str, Handler)] = &[
    ("book", book_cmd),
    ("chart", chart_cmd),
    ("access", crate::access::access_cmd),
    ("law", crate::laws::law_cmd),
    ("unit", crate::laws::unit_cmd),
    ("period", period_cmd),
    ("calendar", calendar_cmd),
    ("close", crate::closing::close_cmd),
    ("approve", approve_cmd),
    ("capability", capability_cmd),
    ("principal", crate::principal::principal_cmd),
    ("draft", draft_cmd),
    ("scenario", crate::scenario::scenario_cmd),
    ("branch", crate::scenario::branch_cmd),
    ("case", crate::case::case_cmd),
    ("post", post_cmd),
    ("invoice", crate::typed::invoice_cmd),
    ("bill", crate::typed::bill_cmd),
    ("receipt", crate::typed::receipt_cmd),
    ("payment", crate::typed::payment_cmd),
    ("accrue", crate::typed::accrue_cmd),
    ("defer", crate::typed::defer_cmd),
    ("batch", crate::typed::batch_cmd),
    ("post-reserve", crate::typed::post_reserve_cmd),
    ("void-reserve", crate::typed::void_reserve_cmd),
    ("replace", crate::typed::replace_cmd),
    ("commit", commit_cmd),
    ("reclass", reclass_cmd),
    ("reverse", reverse_cmd),
    ("reserve", reserve_cmd),
    ("resolve", resolve_cmd),
    ("allocate", allocate_cmd),
    ("settle", settle_cmd),
    ("document", document::document_cmd),
    ("assert-balance", document::assert_balance_cmd),
    ("event", event_cmd),
    ("migrate", migrate_cmd),
    ("tb", tb_cmd),
    ("statement", statement_cmd),
    ("replay", notary::replay_cmd),
    ("certificate", notary::certificate_cmd),
    ("open-items", open_items_cmd),
    ("gl", gl_cmd),
    ("explain", explain_cmd),
    ("search", search_cmd),
    ("diff", crate::diff::diff_cmd),
    ("consolidate", crate::consolidate::consolidate_cmd),
    ("query", crate::query::query_cmd),
    ("rule", crate::rule::rule_cmd),
    ("procedure", procedure_cmd),
    ("jet", jet_cmd),
    ("benford", benford_cmd),
    ("trace", trace_cmd),
    ("sample", crate::sample::sample_cmd),
    ("engagement", crate::engagement::engagement_cmd),
    ("adjustment", crate::engagement::adjustment_cmd),
    ("checkpoint", notary::checkpoint_cmd),
    ("proof", crate::proof::proof_cmd),
    ("bundle", crate::proof::bundle_cmd),
    ("production", crate::production::production_cmd),
    ("produce", crate::production::produce_cmd),
    ("exhibit", crate::production::exhibit_cmd),
    ("subledger", crate::subledger::subledger_cmd),
    ("party", crate::rea::party_cmd),
    ("instrument", crate::rea::instrument_cmd),
    ("entity", crate::rea::entity_cmd),
    ("dimension", crate::dimension::dimension_cmd),
    ("finding", crate::finding::finding_cmd),
    ("fx", crate::fx::fx_cmd),
    ("bank", crate::bank::bank_cmd),
    ("match", crate::matching::match_cmd),
    ("export", crate::export::export_cmd),
    ("verify", verify_cmd),
    ("registers", registers_cmd),
    ("recover", recover_cmd),
    ("entry", entry_cmd),
    ("doctor", crate::triage::doctor_cmd),
    ("triage", crate::triage::triage_cmd),
    ("next", crate::triage::next_cmd),
    ("capabilities", capabilities_cmd),
    ("robot-docs", robot_docs_cmd),
    ("help", help_cmd),
    ("demo", demo_cmd),
    ("schedule", crate::recurring::schedule_cmd),
    ("dispose", crate::disposal::dispose_cmd),
    ("depreciate", crate::asset::depreciate),
    ("amortize", crate::asset::amortize),
    ("cash-policy", crate::cash_policy::command),
    ("recon", crate::consolidate::recon_cmd),
];

/// The registered verbs this build can dispatch (the parity tests compare
/// it with `registries/verbs.toml`).
#[must_use]
pub fn handled_verbs() -> Vec<&'static str> {
    HANDLERS.iter().map(|(name, _)| *name).collect()
}

/// What a command can end with besides success.
pub(crate) enum Fail {
    Usage(UsageError),
    Refusal(Refusal),
    /// A catalog refusal whose error event carries a structured `detail`
    /// (a stale plan's fresh plan, fa-we7). Boxed: `Fail` stays small.
    RefusalDetail(Box<(Refusal, Json)>),
    Book(BookError),
    Verification {
        message: String,
        detail: Json,
        cite: Option<String>,
        fix: Option<String>,
    },
    /// The registry and this binary disagree (a parity defect), or the
    /// embedded registry is unreadable: a foundation failure, exit 5.
    Internal(String),
    /// A command's artifact input/output failed: a foundation I/O failure, exit 5.
    Io(String),
    /// The environment cannot serve the command (no daemon where one was
    /// asked for): exit 4.
    Environment(String),
}

impl From<UsageError> for Fail {
    fn from(e: UsageError) -> Self {
        Self::Usage(e)
    }
}
impl From<BookError> for Fail {
    fn from(e: BookError) -> Self {
        Self::Book(e)
    }
}
impl From<Refusal> for Fail {
    fn from(r: Refusal) -> Self {
        Self::Refusal(r)
    }
}

pub(crate) fn usage(message: impl Into<String>, fix: impl Into<String>) -> Fail {
    Fail::Usage(UsageError {
        message: message.into(),
        fix: fix.into(),
    })
}

/// Report amounts come from stored entries and cells. A unit absent from
/// the book's registry is corruption, not user input or printable money.
fn amount_corruption(error: fa_money::AmountError) -> Fail {
    Fail::Book(BookError::Kernel(fa_journal::KernelError::Corrupt(
        format!(
            "cannot render stored amount: {error}; preserve the book and use its creating registry; unit reconciliation is required (fa-nnm)"
        ),
    )))
}

pub(crate) fn render_amount(
    amount: Amount,
    units: &fa_money::UnitRegistry,
) -> Result<String, Fail> {
    amount.try_render(units).map_err(amount_corruption)
}

pub(crate) fn registered_unit_code(
    unit: fa_money::UnitId,
    units: &fa_money::UnitRegistry,
) -> Result<String, Fail> {
    units
        .get(unit)
        .map(|unit| unit.code.clone())
        .ok_or_else(|| amount_corruption(fa_money::AmountError::UnknownUnit(unit.to_string())))
}

/// Where a command's output goes.
#[derive(Debug)]
pub enum Sink {
    /// The process's own stdout and stderr (the `fa` binary).
    Stdio,
    /// Kept, in order, for a daemon response frame.
    Capture(RefCell<Captured>),
}

/// A command's captured stdout and stderr, byte for byte.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Captured {
    pub stdout: String,
    pub stderr: String,
}

/// Human-mode styling (plan §15.3, Appendix D determinism), resolved once
/// per command: off under `--no-color`, `NO_COLOR` (non-empty), `CI` (set,
/// and not `false`/`0`), `TERM=dumb`, a stdout that is not a terminal, a
/// daemon capture, or robot mode. Styling never changes a byte of data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Style {
    color: bool,
}

impl Style {
    /// No styling at all.
    pub const PLAIN: Self = Self { color: false };

    #[must_use]
    pub fn resolve(
        json: bool,
        no_color: bool,
        capture: bool,
        stdout_is_terminal: bool,
        env: impl Fn(&str) -> Option<String>,
    ) -> Self {
        let set = |name: &str| env(name).filter(|v| !v.is_empty());
        let off = json
            || no_color
            || capture
            || !stdout_is_terminal
            || set("NO_COLOR").is_some()
            || set("CI").is_some_and(|v| v != "false" && v != "0")
            || set("TERM").is_some_and(|v| v == "dumb");
        Self { color: !off }
    }

    /// A human table's header line.
    #[must_use]
    pub fn header(self, text: &str) -> String {
        if self.color {
            format!("\x1b[1m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
}

/// What a command's envelope says beyond its event (plan Appendix D): the
/// book and coordinate it describes and the warnings it raised. Shared by
/// the command's [`Out`] and its book source, so opening a book sets it.
#[derive(Debug, Default)]
struct Said {
    at: Option<At>,
    warnings: Vec<String>,
    time_selection: Option<fa::InstantSelection>,
    authority: Option<Json>,
    /// Explicit issuer-token disclosure only; never a launch-bound session.
    issuer_authority: Option<Json>,
    /// The launch template is Agent: trunk plans are rehearsals (FA-REF-013).
    agent: bool,
    /// An issued Human operator can confirm without releasing any binding.
    can_confirm: bool,
    owner_principal: Option<String>,
    /// The branch a `--branch` read selected (`scenario:<name>`); trunk
    /// when absent.
    branch: Option<String>,
}

/// Where a robot line sits (plan §4.8): the book's id, and the branch
/// (`trunk`, or `scenario:<name>` for a read of a scenario's
/// materialization), recorded sequence and effective selector it
/// describes. A scenario read's `known_at` is its materialization's own
/// sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct At {
    pub book: String,
    pub branch: String,
    pub known_at: CommitSeq,
    pub effective: String,
}

/// One robot-mode line (plan Appendix D): `{v, event, book, coordinate,
/// data, certificate, authority, warnings, next_actions}` with the event's fields under
/// `data`; `book` and `coordinate` from `at` (null when no book backs the
/// line); and the registry's next actions for the event. This ordinary
/// constructor leaves `certificate` null; certified reports bind their
/// retained replay certificate per event. A daemon wire frame is its own
/// flat object, never a robot line.
#[must_use]
pub fn robot_line(event: &str, data: Json, at: Option<&At>, warnings: &[String]) -> Json {
    robot_line_with_actions(
        event,
        data,
        at,
        warnings,
        &[],
        RobotMetadata {
            certificate: None,
            time_selection: None,
            authority: owner_envelope(None),
        },
    )
}

struct RobotMetadata<'a> {
    certificate: Option<&'a str>,
    time_selection: Option<&'a fa::InstantSelection>,
    authority: Json,
}

fn robot_line_with_actions(
    event: &str,
    data: Json,
    at: Option<&At>,
    warnings: &[String],
    actions: &[(String, String)],
    metadata: RobotMetadata<'_>,
) -> Json {
    let mut next_actions: Vec<Json> = verbs::registry().map_or_else(
        |_| Vec::new(),
        |r| {
            r.next_actions_for(event)
                .map(|n| obj(vec![("command", s(&n.command)), ("why", s(&n.why))]))
                .collect()
        },
    );
    next_actions.extend(
        actions
            .iter()
            .map(|(command, why)| obj(vec![("command", s(command)), ("why", s(why))])),
    );
    obj(vec![
        ("v", Json::Int(verbs::ENVELOPE_VERSION)),
        ("event", s(event)),
        ("book", at.map_or(Json::Null, |a| s(&a.book))),
        (
            "coordinate",
            at.map_or(Json::Null, |a| {
                obj(vec![
                    ("branch", s(&a.branch)),
                    ("known_at", Json::Int(i128::from(a.known_at.0))),
                    ("effective", s(&a.effective)),
                    (
                        "time_evidence",
                        metadata
                            .time_selection
                            .map_or(Json::Null, time_selection_json),
                    ),
                ])
            }),
        ),
        (verbs::PAYLOAD, data),
        ("certificate", metadata.certificate.map_or(Json::Null, s)),
        ("authority", metadata.authority),
        ("warnings", Json::Arr(warnings.iter().map(s).collect())),
        ("next_actions", Json::Arr(next_actions)),
    ])
}

/// Point `said`'s coordinate at `book`'s head now, keeping a narrowed
/// effective selector (`all` otherwise).
fn stamp(said: &RefCell<Said>, book: &Book) -> Result<(), Fail> {
    let head = book.head()?;
    said.borrow_mut().time_selection = None;
    stamp_at(said, book, head);
    Ok(())
}

fn stamp_at(said: &RefCell<Said>, book: &Book, known_at: CommitSeq) {
    let mut said = said.borrow_mut();
    let effective = said
        .at
        .as_ref()
        .map_or_else(|| "all".to_string(), |a| a.effective.clone());
    let branch = said.branch.clone().unwrap_or_else(|| "trunk".to_string());
    said.at = Some(At {
        book: book.context().book_id.to_hex(),
        branch,
        known_at,
        effective,
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutputFormat {
    Human,
    Json,
    Toon,
}

impl OutputFormat {
    pub(crate) const fn is_robot(self) -> bool {
        matches!(self, Self::Json | Self::Toon)
    }
}

pub(crate) struct Out {
    /// True in robot mode (`--json`, `--format json`, or `--format toon`).
    json: bool,
    format: OutputFormat,
    style: Style,
    sink: Sink,
    said: Rc<RefCell<Said>>,
}

impl Out {
    #[cfg(test)]
    fn new(json: bool, capture: bool) -> Self {
        Self::new_format(
            if json {
                OutputFormat::Json
            } else {
                OutputFormat::Human
            },
            capture,
        )
    }

    fn new_format(format: OutputFormat, capture: bool) -> Self {
        Self::styled_format(format, capture, Style::PLAIN)
    }

    fn with_authority(self, authority: Option<&LaunchAuthority>) -> Self {
        {
            let mut said = self.said.borrow_mut();
            said.authority = authority.map(LaunchAuthority::envelope_json);
            said.agent =
                authority.is_some_and(|a| a.profile() == crate::authority::LaunchProfile::Agent);
            said.can_confirm = authority.is_some_and(LaunchAuthority::can_confirm);
        }
        self
    }

    fn is_bound(&self) -> bool {
        self.said.borrow().authority.is_some()
    }

    fn can_confirm(&self) -> bool {
        let said = self.said.borrow();
        said.authority.is_none() || said.can_confirm
    }

    fn authority_posture(&self) -> &'static str {
        let said = self.said.borrow();
        match said
            .authority
            .as_ref()
            .and_then(|authority| authority.get("posture"))
            .and_then(Json::as_str)
        {
            Some("issued-token") => "issued-token",
            Some(_) => "mcp-launch-config",
            None => "embedded-owner",
        }
    }

    /// The launch-bound Agent template, whose trunk plans commit for no one.
    fn is_bound_agent(&self) -> bool {
        self.said.borrow().agent
    }

    fn styled_format(format: OutputFormat, capture: bool, style: Style) -> Self {
        Self {
            json: format.is_robot(),
            format,
            style,
            sink: if capture {
                Sink::Capture(RefCell::new(Captured::default()))
            } else {
                Sink::Stdio
            },
            said: Rc::new(RefCell::new(Said::default())),
        }
    }

    /// The command's resolved human styling.
    pub(crate) fn style(&self) -> Style {
        self.style
    }

    /// Point the envelope coordinate at `book`'s head now, keeping a
    /// narrowed effective selector (`all` otherwise). Every book a command
    /// opens passes through here, and every write calls it again so the
    /// coordinate names the head the write produced.
    pub(crate) fn at_book(&self, book: &Book) -> Result<(), Fail> {
        stamp(&self.said, book)
    }

    /// Publish an admitted report coordinate and preserve its TimeEvidence.
    pub(crate) fn at_prefix(&self, book: &Book, known_at: CommitSeq) {
        stamp_at(&self.said, book, known_at);
    }

    /// Narrow the coordinate's effective selector (`period:<code>`, …).
    pub(crate) fn effective(&self, selector: String) {
        if let Some(a) = self.said.borrow_mut().at.as_mut() {
            a.effective = selector;
        }
    }

    /// Pin the coordinate's recorded sequence (an `--as-known-at` read).
    pub(crate) fn known_at(&self, seq: CommitSeq) {
        let mut said = self.said.borrow_mut();
        if let Some(a) = said.at.as_mut() {
            a.known_at = seq;
        }
        if said
            .time_selection
            .as_ref()
            .is_some_and(|time| time.resolution.resolved_seq != seq.0)
        {
            said.time_selection = None;
        }
    }

    /// Bind an instant-selected coordinate to the retained tick resolution.
    pub(crate) fn time_selection(&self, time: Option<&fa::InstantSelection>) {
        let mut said = self.said.borrow_mut();
        if let (Some(a), Some(time)) = (said.at.as_mut(), time) {
            a.known_at = CommitSeq(time.resolution.resolved_seq);
        }
        said.time_selection = time.cloned();
    }

    /// Something the command noticed but did not refuse: robot mode carries
    /// it in the envelope's `warnings`, human mode on stderr.
    pub(crate) fn warn(&self, text: impl Into<String>) {
        let text = text.into();
        if !self.json {
            self.diag(format!("warning: {text}"));
        }
        self.said.borrow_mut().warnings.push(text);
    }

    /// One line of data on stdout.
    pub(crate) fn line(&self, text: impl AsRef<str>) {
        match &self.sink {
            Sink::Stdio => println!("{}", text.as_ref()),
            Sink::Capture(c) => {
                let mut c = c.borrow_mut();
                c.stdout.push_str(text.as_ref());
                c.stdout.push('\n');
            }
        }
    }

    /// One line of diagnostics on stderr.
    pub(crate) fn diag(&self, text: impl AsRef<str>) {
        match &self.sink {
            Sink::Stdio => eprintln!("{}", text.as_ref()),
            Sink::Capture(c) => {
                let mut c = c.borrow_mut();
                c.stderr.push_str(text.as_ref());
                c.stderr.push('\n');
            }
        }
    }

    /// One event: in robot mode the Appendix D line with `fields` as its
    /// `data`, otherwise the human text (nothing when it is empty).
    pub(crate) fn event(&self, name: &str, fields: Vec<(&str, Json)>, human: &str) {
        self.event_with_actions(name, fields, human, &[]);
    }

    pub(crate) fn event_with_actions(
        &self,
        name: &str,
        fields: Vec<(&str, Json)>,
        human: &str,
        actions: &[(String, String)],
    ) {
        self.emit_event(name, fields, human, actions, None);
    }

    /// Bind a successful report line to its replay certificate. The binding
    /// is per event, so a later failure cannot inherit a success certificate.
    pub(crate) fn event_with_certificate(
        &self,
        name: &str,
        fields: Vec<(&str, Json)>,
        human: &str,
        certificate: Option<&str>,
    ) {
        self.emit_event(name, fields, human, &[], certificate);
    }

    fn emit_event(
        &self,
        name: &str,
        fields: Vec<(&str, Json)>,
        human: &str,
        actions: &[(String, String)],
        certificate: Option<&str>,
    ) {
        if self.json {
            let said = self.said.borrow();
            let line = robot_line_with_actions(
                name,
                obj(fields),
                said.at.as_ref(),
                &said.warnings,
                actions,
                RobotMetadata {
                    certificate,
                    time_selection: said.time_selection.as_ref(),
                    authority: said
                        .authority
                        .clone()
                        .or_else(|| said.issuer_authority.clone())
                        .unwrap_or_else(|| owner_envelope(said.owner_principal.as_deref())),
                },
            );
            match self.format {
                OutputFormat::Toon => self.line(line.render_toon()),
                OutputFormat::Json | OutputFormat::Human => self.line(line.render()),
            }
        } else if !human.is_empty() {
            self.line(human);
        }
    }

    fn into_captured(self) -> Captured {
        match self.sink {
            Sink::Stdio => Captured::default(),
            Sink::Capture(c) => c.into_inner(),
        }
    }
}

/// Where a command's book comes from.
pub enum Books<'a> {
    /// The directory `--book` (or `FA_BOOK`) names, opened for this one
    /// command while the command holds the book's writer lease.
    Dir,
    /// The same directory, with its writer lease taken only when a handler
    /// first opens the book: after the command's authority admission, so a
    /// refused launch-bound command never touches the book (fa-23r,
    /// authorization precedes observation). The lease is then held until the
    /// command ends.
    LeasedOnOpen {
        /// The registry's lease file name.
        lease: String,
        /// The holder note written into the lease.
        note: String,
        held: Option<crate::lease::Lease>,
    },
    /// The book a daemon holds open under its writer lease.
    Held { book: &'a mut Book, dir: PathBuf },
}

/// An open book: owned for one command, or lent by the daemon.
pub(crate) enum BookRef<'a> {
    Owned(Box<Book>),
    Held(&'a mut Book),
    /// Authorize against current trunk while reports read the materialized
    /// draft or scenario.
    Replay {
        source: Box<BookRef<'a>>,
        replay: Box<Book>,
    },
}

impl core::ops::Deref for BookRef<'_> {
    type Target = Book;
    fn deref(&self) -> &Book {
        match self {
            Self::Owned(b) => b,
            Self::Held(b) => b,
            Self::Replay { replay, .. } => replay,
        }
    }
}

impl core::ops::DerefMut for BookRef<'_> {
    fn deref_mut(&mut self) -> &mut Book {
        match self {
            Self::Owned(b) => b,
            Self::Held(b) => b,
            Self::Replay { replay, .. } => replay,
        }
    }
}

impl BookRef<'_> {
    /// The original token is checked against current trunk policy. It is
    /// never reissued, unbound or installed in the historical scratch book.
    pub(crate) fn read_scope(
        &self,
        principal: VId,
        capability: &Capability,
    ) -> fa::Outcome<fa::ReadScope<'_>> {
        match self {
            Self::Replay { source, replay } => {
                source.read_scope_for_replay(replay, principal, capability)
            }
            _ => Book::read_scope(self, principal, capability),
        }
    }

    /// Ordinary disk books may need history hydration. A materialized branch
    /// already has its complete source in memory;
    /// only its current authority and selected frontier need admission here.
    pub(crate) fn prepare_report_history(
        &mut self,
        principal: VId,
        capability: &Capability,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<()> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(principal, capability)? {
                Ok(scope) => Ok(scope.admit_whole_book(known_at)?.map(|_| ())),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::prepare_report_history(self, principal, capability, known_at)
    }

    fn prepare_head_reads(&mut self, principal: VId, capability: &Capability) -> fa::Outcome<()> {
        if matches!(self, Self::Replay { .. }) {
            return self.prepare_report_history(principal, capability, None);
        }
        Book::prepare_head_reads(self, principal, capability)
    }

    fn prepare_as_of_head_read(
        &mut self,
        principal: VId,
        capability: &Capability,
        day: DateDay,
    ) -> fa::Outcome<()> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(principal, capability)? {
                Ok(scope) => Ok(scope.admit_as_of(day, None)?.map(|_| ())),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::prepare_as_of_head_read(self, principal, capability, day)
    }

    pub(crate) fn prepare_native_certificate_history(
        &mut self,
        capability: &Capability,
        known_at: Option<CommitSeq>,
    ) -> Result<(), Fail> {
        if matches!(self, Self::Replay { .. }) {
            self.prepare_report_history(capability.holder(), capability, known_at)??;
            return Ok(());
        }
        prepare_native_certificate_history(self, capability, known_at)
    }

    pub(crate) fn functional_trial_balance(
        &mut self,
        capability: &Capability,
        selection: TrialBalanceSelection,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<fa::FunctionalTrialBalance> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.functional_trial_balance(&selection, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::functional_trial_balance(self, capability, selection, known_at)
    }

    pub(crate) fn consolidation(
        &self,
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &Capability,
    ) -> fa::Outcome<fa::consolidation::Consolidation> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.consolidation(period, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::consolidation(self, period, known_at, capability)
    }

    pub(crate) fn functional_consolidation(
        &mut self,
        principal: VId,
        capability: &Capability,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<fa::FunctionalConsolidation> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(principal, capability)? {
                Ok(scope) => scope.functional_consolidation(period, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::functional_consolidation(self, principal, capability, period, known_at)
    }

    fn functional_statement(
        &mut self,
        principal: VId,
        capability: &Capability,
        selection: StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<Statement> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(principal, capability)? {
                Ok(scope) => scope.functional_statement(&selection, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::functional_statement(self, principal, capability, selection, known_at)
    }

    pub(crate) fn active_statement_definition(
        &self,
        capability: &Capability,
        name: &str,
        day: DateDay,
        known_at: CommitSeq,
    ) -> fa::Outcome<Option<fa::statement_definition::ActivatedStatementDefinition>> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.active_statement_definition(name, day, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::active_statement_definition(self, capability, name, day, known_at)
    }

    pub(crate) fn custom_statement(
        &self,
        capability: &Capability,
        selection: fa::CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<fa::CustomStatementReport> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.custom_statement(&selection, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::custom_statement(self, capability, selection, known_at)
    }

    pub(crate) fn functional_custom_statement(
        &mut self,
        capability: &Capability,
        mut selection: fa::CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<fa::CustomStatementReport> {
        if matches!(self, Self::Replay { .. }) {
            selection.functional = true;
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.custom_statement(&selection, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::functional_custom_statement(self, capability, selection, known_at)
    }

    fn summary_trial_balance(
        &self,
        principal: VId,
        capability: &Capability,
        request: &SummaryRequest,
    ) -> fa::Outcome<fa::SummaryTrialBalance> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(principal, capability)? {
                Ok(scope) => scope.summary_trial_balance(request),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::summary_trial_balance(self, principal, capability, request)
    }

    fn roll_forward(
        &self,
        principal: VId,
        capability: &Capability,
        request: &RollForwardRequest,
    ) -> fa::Outcome<fa::RollForward> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(principal, capability)? {
                Ok(scope) => scope.roll_forward(request),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::roll_forward(self, principal, capability, request)
    }

    fn general_ledger(
        &self,
        principal: VId,
        capability: &Capability,
        request: &RollForwardRequest,
    ) -> fa::Outcome<fa::GeneralLedger> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(principal, capability)? {
                Ok(scope) => scope.general_ledger(request),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::general_ledger(self, principal, capability, request)
    }
}

/// Helpers that resolve a report's defaults must keep the authorization
/// source attached instead of coercing a replay handle to its scratch Book.
pub(crate) trait ReadSource {
    fn book(&self) -> &Book;
    fn read_scope(&self, principal: VId, capability: &Capability)
    -> fa::Outcome<fa::ReadScope<'_>>;

    fn report_accounts_at(
        &self,
        known_at: CommitSeq,
        capability: &Capability,
    ) -> Result<Vec<fa_journal::AccountRow>, Fail> {
        let scope = self.read_scope(capability.holder(), capability)??;
        Ok(scope.accounts_at(known_at)??)
    }
}

impl ReadSource for Book {
    fn book(&self) -> &Book {
        self
    }

    fn read_scope(
        &self,
        principal: VId,
        capability: &Capability,
    ) -> fa::Outcome<fa::ReadScope<'_>> {
        Book::read_scope(self, principal, capability)
    }
}

impl ReadSource for BookRef<'_> {
    fn book(&self) -> &Book {
        self
    }

    fn read_scope(
        &self,
        principal: VId,
        capability: &Capability,
    ) -> fa::Outcome<fa::ReadScope<'_>> {
        BookRef::read_scope(self, principal, capability)
    }
}

impl Books<'_> {
    /// Open the book `args` names, its path (and `--keys`) resolved against
    /// the caller's working directory `cwd` ([`Files::cwd`]): a daemon
    /// compares the client's book, not a path in its own directory, with
    /// the one it holds.
    pub(crate) fn open(&mut self, args: &Args, cwd: Option<&Path>) -> Result<BookRef<'_>, Fail> {
        let dir = self.dir_for(args, cwd)?;
        match self {
            Self::Dir => {
                let keys = BookKeys::load(&keys_path(args, &dir, cwd))?;
                Ok(BookRef::Owned(Box::new(Book::open_dir(
                    &dir,
                    keys,
                    Entropy::production(),
                )?)))
            }
            Self::LeasedOnOpen { lease, note, held } => {
                if held.is_none() {
                    // Lease admission comes first and writes nothing. A lease
                    // another writer holds (a fad, a direct command, a genesis
                    // in progress) is a conflict, exit 6, ahead of every check
                    // that reads the book: the precedence the front door
                    // gives a held book (its key pre-check runs only when
                    // nobody holds the lease).
                    if let Some(holder) = crate::lease::Lease::holder(&dir, lease) {
                        let error = crate::lease::LeaseError::Held {
                            path: dir.join(lease.as_str()),
                            holder,
                        };
                        return Err(Fail::Refusal(leased_on_open_held(&error, &dir)));
                    }
                    // Fail closed: a directory that is not a book (missing,
                    // empty, populated, or reached through a symlink) is never
                    // opened without its lease, and no lease file is written
                    // into it.
                    if !crate::lease::Lease::is_book_dir(&dir) {
                        return Err(Fail::Environment(format!(
                            "cannot take the book's writer lease: {} is not a FrankenAccounting book directory",
                            dir.display()
                        )));
                    }
                }
                // A key file that fails its 0600/owner check is refused
                // (FA-REF-155) before the lease note is rewritten.
                let keys = BookKeys::load(&keys_path(args, &dir, cwd))?;
                if held.is_none() {
                    match crate::lease::Lease::acquire(&dir, lease, note) {
                        Ok(acquired) => *held = Some(acquired),
                        Err(error @ crate::lease::LeaseError::Held { .. }) => {
                            return Err(Fail::Refusal(leased_on_open_held(&error, &dir)));
                        }
                        Err(error @ crate::lease::LeaseError::Io { .. }) => {
                            return Err(Fail::Environment(format!(
                                "cannot acquire the configured book's writer lease: {error}"
                            )));
                        }
                    }
                }
                Ok(BookRef::Owned(Box::new(Book::open_dir(
                    &dir,
                    keys,
                    Entropy::production(),
                )?)))
            }
            Self::Held { book, dir: held } => {
                if !same_dir(&dir, held) {
                    return Err(usage(
                        format!("this fad serves {}, not {}", held.display(), dir.display()),
                        format!(
                            "--book {} (or run the command directly against its own book)",
                            held.display()
                        ),
                    ));
                }
                Ok(BookRef::Held(book))
            }
        }
    }

    /// The book a command names: `--book` (or `FA_BOOK`). A daemon serves
    /// exactly the book it holds, so a held request without `--book` names
    /// that book, never one the daemon's own `FA_BOOK` would.
    fn dir_for(&self, args: &Args, cwd: Option<&Path>) -> Result<PathBuf, Fail> {
        match self {
            Self::Held { dir, .. } if args.flag("--book").is_none() => Ok(dir.clone()),
            _ => book_dir(args, cwd),
        }
    }

    fn is_held(&self) -> bool {
        matches!(self, Self::Held { .. })
    }

    /// Genesis: once `book create` has validated every argument, prepare
    /// `dir` and take its writer lease before any key or store byte is
    /// written, so a refused create leaves no directory, lease note or key.
    /// `Dir` already holds the lease (the front door took it for an existing
    /// directory) and a daemon's `Held` book never reaches genesis.
    fn lease_for_genesis(&mut self, dir: &Path) -> Result<(), Fail> {
        let Self::LeasedOnOpen { lease, note, held } = self else {
            return Ok(());
        };
        if held.is_some() {
            return Ok(());
        }
        if dir.exists()
            && !crate::lease::Lease::is_book_dir(dir)
            && !crate::lease::Lease::is_empty_or_lease_only(dir, lease)
        {
            return Err(Fail::Environment(format!(
                "cannot prepare book directory {} for its writer lease: directory is not a book and is not empty",
                dir.display()
            )));
        }
        std::fs::create_dir_all(dir).map_err(|error| {
            Fail::Environment(format!(
                "cannot prepare book directory {} for its writer lease: {error}",
                dir.display()
            ))
        })?;
        match crate::lease::Lease::acquire(dir, lease, note) {
            Ok(acquired) => {
                *held = Some(acquired);
                Ok(())
            }
            Err(error @ crate::lease::LeaseError::Held { .. }) => {
                Err(Fail::Refusal(error.refusal(dir)))
            }
            Err(error @ crate::lease::LeaseError::Io { .. }) => Err(Fail::Environment(format!(
                "cannot acquire the book's writer lease: {error}"
            ))),
        }
    }
}

/// FA-REF-018 for a lease held while [`Books::LeasedOnOpen`] admits a
/// command: a launch-config binding has no token to present to the fad
/// (a token-bound session is routed to it before this point, fa-r3q), so
/// the fix names the operator's remedies.
fn leased_on_open_held(error: &crate::lease::LeaseError, dir: &Path) -> Refusal {
    let mut refusal = error.refusal(dir);
    refusal
        .message
        .push_str("; a launch-config session has no issued token to present to the book's fad");
    refusal.fix = "ask the operator to release the book's writer lease, or to launch this session with an issued token (fa capability issue …, then --token <file>), which fad binds per request".into();
    refusal
}

/// A command's book source: its [`Books`], stamping the envelope coordinate
/// on every book it opens (plan Appendix D), so no handler can emit a book
/// event without one.
/// `--branch scenario:<name>` (plan §15.2, bead fa-k07b): the command reads
/// the scenario's materialization (a scratch replay of the trunk prefix at
/// its fork plus its intents) instead of trunk. `--branch draft:<name>`
/// (plan §15.2, bead fa-s7x) reads the draft's rehearsal: trunk at the head
/// with every planned intent posted together, exactly as promotion would.
/// Both materializations require the reader's current whole-book read
/// authority (`bound`, else the embedded owner's read) before looking up the
/// named branch. A report's narrower selection does not narrow the complete
/// source history replayed here. Only read verbs register `--branch`, so no write
/// reaches a replay. A branch read is not yet certified, and trunk known-at
/// selectors do not apply to it. Record access after admitting that reach and
/// before replaying the branch.
fn select_branch<'b>(
    args: &Args,
    mut book: BookRef<'b>,
    said: &RefCell<Said>,
    bound: Option<&Capability>,
    access: Option<fa::access_log::AccessRecord>,
) -> Result<BookRef<'b>, Fail> {
    let selector = match args.flag("--branch") {
        None | Some("trunk") => {
            BookSource::record_bound_access(&mut book, access, bound)?;
            return Ok(book);
        }
        Some(selector) => selector,
    };
    let unknown = || {
        usage(
            format!("--branch `{selector}` is neither trunk, scenario:<name> nor draft:<name>"),
            "--branch scenario:<name> (fa scenario list --json) or draft:<name> (fa draft list --json), or omit --branch to read trunk",
        )
    };
    let scenario = selector
        .strip_prefix("scenario:")
        .filter(|name| !name.is_empty());
    let draft = selector
        .strip_prefix("draft:")
        .filter(|name| !name.is_empty());
    if scenario.is_none() && draft.is_none() {
        return Err(unknown());
    }
    let trunk_selector = ["--as-known-at", "--known-at", "--before", "--after"]
        .iter()
        .any(|flag| args.flag(flag).is_some());
    if trunk_selector
        || args.switch("--certify")
        || args.flag("--certificate-out").is_some()
        || crate::issuance::view_flag(args).is_some()
    {
        return Err(usage(
            "a branch read (a scenario or a draft) is not certified yet, and trunk known-at selectors do not apply to its replay",
            "drop --certify, --certificate-out, --as-originally-reported, --as-issued-to, --as-reported-in, --as-currently-stated and any known-at, --before or --after selector, or read trunk without --branch",
        ));
    }
    let reader = match bound {
        Some(capability) => capability.clone(),
        None => {
            let mut ops = vec!["read"];
            ops.extend(args.flag_all("--grant"));
            Capability::embedded(principal(args), &ops).map_err(|e| {
                usage(
                    e.to_string(),
                    "--grant takes a registered op name; `fa capabilities --json` lists them",
                )
            })?
        }
    };
    admit_whole_book_read(&book, &reader, &[], "materializing a branch for reading")?;
    BookSource::record_bound_access(&mut book, access, bound)?;
    let replay = if let Some(name) = draft {
        let head = book.head()?;
        book.rehearse_draft_at(reader.holder(), &reader, name, head)??
            .0
    } else if let Some(name) = scenario {
        book.materialize_scenario(&reader, name)??.book
    } else {
        return Err(unknown());
    };
    said.borrow_mut().branch = Some(selector.to_string());
    Ok(BookRef::Replay {
        source: Box::new(book),
        replay: Box::new(replay),
    })
}

pub(crate) struct BookSource<'a> {
    books: Books<'a>,
    said: Rc<RefCell<Said>>,
    /// The command's [`Files::cwd`], which its book path is relative to.
    cwd: Option<PathBuf>,
    /// The launch-bound session's capability: every book it opens admits
    /// it as current authority before anything is read or stamped.
    bound: Option<Capability>,
    /// The AccessEvent a bound session's read or plan delivery owes (plan §9.7,
    /// fa-7dw): committed on the first open, after admission and before the
    /// handler observes anything.
    access: Option<fa::access_log::AccessRecord>,
}

impl BookSource<'_> {
    /// Publication advances the frontier. A token valid during admission can
    /// reach its expiry at that publication, before the handler reads or
    /// stamps any protected data.
    fn record_bound_access(
        book: &mut Book,
        access: Option<fa::access_log::AccessRecord>,
        bound: Option<&Capability>,
    ) -> Result<(), Fail> {
        if let Some(record) = access {
            book.record_access(&record)??;
            if let Some(capability) = bound {
                book.admit_current(capability)??;
            }
        }
        Ok(())
    }

    /// The book directory and key file `args` name, resolved as `open`
    /// resolves them, without opening anything.
    pub(crate) fn locate(&self, args: &Args) -> Result<(PathBuf, PathBuf), Fail> {
        let dir = self.books.dir_for(args, self.cwd.as_deref())?;
        if let Books::Held { dir: held, .. } = &self.books {
            if !same_dir(&dir, held) {
                return Err(usage(
                    format!("this fad serves {}, not {}", held.display(), dir.display()),
                    format!(
                        "--book {} (or run the command directly against its own book)",
                        held.display()
                    ),
                ));
            }
            return Ok((held.clone(), held.join("book.keys")));
        }
        let keys = keys_path(args, &dir, self.cwd.as_deref());
        Ok((dir, keys))
    }

    pub(crate) fn open(&mut self, args: &Args) -> Result<BookRef<'_>, Fail> {
        let book = self.books.open(args, self.cwd.as_deref())?;
        // A bound session's token is current (not expired, not revoked, its
        // `books` caveat admits this book) before the book is read, its
        // coordinate stamped, or a scenario materialized (doctrine 8). The
        // command's own ops and scope are judged where it reads or writes.
        if let Some(capability) = &self.bound {
            book.admit_current(capability)??;
        }
        let book = select_branch(
            args,
            book,
            &self.said,
            self.bound.as_ref(),
            self.access.take(),
        )?;
        stamp(&self.said, &book)?;
        Ok(book)
    }

    /// Admit a bound token before reading process stdin or permitted input paths.
    /// A daemon's existing handle is checked without resolving a book path;
    /// a cold open uses only the trusted launch book and emits no coordinate.
    /// The handler still admits its concrete operation and scope afterward.
    pub(crate) fn admit_current_before_input(
        &mut self,
        args: &Args,
        capability: &Capability,
    ) -> Result<(), Fail> {
        if let Books::Held { book, .. } = &self.books {
            book.admit_current(capability)??;
            return Ok(());
        }
        let book = self.books.open(args, self.cwd.as_deref())?;
        book.admit_current(capability)??;
        Ok(())
    }

    /// Admit a complete-prefix read before even checking a host input's
    /// existence. Keep the pending AccessEvent for the admitted handler open.
    fn admit_prefix_before_input(
        &mut self,
        args: &Args,
        capability: &Capability,
        out: &Out,
    ) -> Result<(), Fail> {
        let book = self.books.open(args, self.cwd.as_deref())?;
        book.read_scope(capability.holder(), capability)??;
        let (known_at, _) = known_at_read_flag(args, &book, out, capability)?;
        let mut reach = fa_policy::Reach::whole_book(true);
        if let Some(at) = known_at {
            reach.observes = fa_policy::Observes::At(at);
        }
        fa_policy::reach(capability, &reach, None)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        Ok(())
    }

    /// Open for native admission without first disclosing the book or its
    /// frontier in an error envelope. Only admitted reads receive a coordinate.
    pub(crate) fn open_admitted(
        &mut self,
        args: &Args,
        admit: impl FnOnce(&mut Book) -> Result<(), Fail>,
    ) -> Result<BookRef<'_>, Fail> {
        self.open_admitted_inner(args, admit, true)
    }

    /// Leave the envelope unstamped until the command admits its selected prefix.
    pub(crate) fn open_admitted_unstamped(
        &mut self,
        args: &Args,
        admit: impl FnOnce(&mut Book) -> Result<(), Fail>,
    ) -> Result<BookRef<'_>, Fail> {
        self.open_admitted_inner(args, admit, false)
    }

    fn open_admitted_inner(
        &mut self,
        args: &Args,
        admit: impl FnOnce(&mut Book) -> Result<(), Fail>,
        stamp_head: bool,
    ) -> Result<BookRef<'_>, Fail> {
        let mut book = self.books.open(args, self.cwd.as_deref())?;
        // Authority is admitted on trunk, never on a scenario's replay: a
        // fork never resurrects revoked authority.
        admit(&mut book)?;
        let book = select_branch(
            args,
            book,
            &self.said,
            self.bound.as_ref(),
            self.access.take(),
        )?;
        if stamp_head {
            stamp(&self.said, &book)?;
        }
        Ok(book)
    }

    /// Admit a trunk report at the requested prefix before access recording or
    /// coordinate stamping. Carry the authorized instant resolution across the
    /// stamp, which resets timing evidence for a freshly opened book.
    pub(crate) fn open_whole_book_at(
        &mut self,
        args: &Args,
        out: &Out,
        capability: &Capability,
    ) -> Result<(BookRef<'_>, CommitSeq), Fail> {
        let mut selected = None;
        let book = self.open_admitted(args, |book| {
            let scope = book.read_scope(capability.holder(), capability)??;
            let (requested, _) = known_at_read_flag(args, book, out, capability)?;
            let time = out.said.borrow_mut().time_selection.take();
            let at = scope.admit_whole_book(requested)??;
            selected = Some((at, time));
            Ok(())
        })?;
        let (at, time) =
            selected.ok_or_else(|| Fail::Internal("missing admitted whole-book prefix".into()))?;
        out.time_selection(time.as_ref());
        out.known_at(at);
        Ok((book, at))
    }

    pub(crate) fn prepare_create(&mut self, dir: &Path) -> Result<(), Fail> {
        match &mut self.books {
            Books::Dir => {
                std::fs::create_dir_all(dir).map_err(|e| BookError::Io(dir.to_path_buf(), e))?;
                Ok(())
            }
            Books::LeasedOnOpen { lease, note, held } => {
                if dir.exists()
                    && !crate::lease::Lease::is_book_dir(dir)
                    && !crate::lease::Lease::is_empty_or_lease_only(dir, lease)
                {
                    return Err(Fail::Environment(format!(
                        "cannot prepare book directory {} for its writer lease: directory is not a book and is not empty",
                        dir.display()
                    )));
                }
                if let Err(error) = std::fs::create_dir_all(dir) {
                    return Err(Fail::Environment(format!(
                        "cannot prepare book directory {} for its writer lease: {error}",
                        dir.display()
                    )));
                }
                if held.is_none() {
                    match crate::lease::Lease::acquire(dir, lease, note) {
                        Ok(acquired) => *held = Some(acquired),
                        Err(error @ crate::lease::LeaseError::Held { .. }) => {
                            return Err(Fail::Refusal(error.refusal(dir)));
                        }
                        Err(error @ crate::lease::LeaseError::Io { .. }) => {
                            return Err(Fail::Environment(format!(
                                "cannot acquire the book's writer lease: {error}"
                            )));
                        }
                    }
                }
                Ok(())
            }
            Books::Held { .. } => Err(usage(
                "`fa book create` makes a new book directory; a daemon serves an existing one",
                "run `fa book create --book <new dir> --name \"My Co\"` without a daemon for that directory",
            )),
        }
    }

    pub(crate) fn is_held(&self) -> bool {
        self.books.is_held()
    }

    pub(crate) fn lease_for_genesis(&mut self, dir: &Path) -> Result<(), Fail> {
        self.books.lease_for_genesis(dir)
    }
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// How a command reads the files and stdin its arguments name, and finds
/// the book (`--book`, `FA_BOOK`) and keys file (`--keys`) it opens:
/// relative to the caller's working directory, which for a daemon request
/// is the client's, never the daemon's.
#[derive(Clone, Debug, Default)]
pub struct Files {
    /// `None`: the process's own working directory.
    pub cwd: Option<PathBuf>,
    pub stdin: Stdin,
}

/// Where an argument `-` reads from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Stdin {
    /// This process's stdin (the `fa` binary).
    #[default]
    Process,
    /// The client's stdin, forwarded in a daemon request.
    Forwarded(Vec<u8>),
    /// A daemon request that forwarded none: a daemon never reads its own
    /// stdin on a client's behalf.
    Missing,
}

/// `path` relative to the caller's working directory `cwd` (`None`: this
/// process's own); an absolute path stays itself. Lexical, reading nothing
/// on disk, so a directory `fa book create` has yet to make resolves like
/// any other. The one resolver for a command's files, book and keys.
fn resolve_in(cwd: Option<&Path>, path: &str) -> PathBuf {
    match cwd {
        Some(cwd) => cwd.join(path),
        None => PathBuf::from(path),
    }
}

impl Files {
    pub(crate) fn resolve(&self, path: &str) -> PathBuf {
        resolve_in(self.cwd.as_deref(), path)
    }

    /// The bytes of `path`, or of stdin when `path` is `-`.
    pub(crate) fn read_bytes(&self, path: &str) -> Result<Vec<u8>, Fail> {
        if path == "-" {
            return match &self.stdin {
                Stdin::Forwarded(bytes) => Ok(bytes.clone()),
                Stdin::Missing => Err(usage(
                    "`-` names stdin, but no stdin reached the daemon",
                    "pipe the document into `fa` (stdin was a terminal), or pass a file path",
                )),
                Stdin::Process => {
                    let mut buf = Vec::new();
                    std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf)
                        .map_err(|e| usage(format!("stdin: {e}"), "pipe the document to stdin"))?;
                    Ok(buf)
                }
            };
        }
        std::fs::read(self.resolve(path)).map_err(|e| {
            usage(
                format!("{path}: {e}"),
                "pass a readable file, or `-` for stdin",
            )
        })
    }

    pub(crate) fn read_text(&self, path: &str) -> Result<String, Fail> {
        String::from_utf8(self.read_bytes(path)?).map_err(|_| {
            usage(
                format!("{path}: not UTF-8 text"),
                "pass a UTF-8 JSON document",
            )
        })
    }
}

#[derive(Clone, Debug)]
struct DaemonFiles {
    book_dir: PathBuf,
    files_root: Option<PathBuf>,
}

/// Everything a command runs against.
pub(crate) struct Ctx<'a> {
    pub(crate) out: Out,
    pub(crate) books: BookSource<'a>,
    pub(crate) files: Files,
    authority: Option<LaunchAuthority>,
    daemon_files: Option<DaemonFiles>,
}

impl Ctx<'_> {
    pub(crate) fn principal(&self, args: &Args) -> VId {
        self.authority
            .as_ref()
            .map_or_else(|| principal(args), LaunchAuthority::principal_vid)
    }

    pub(crate) fn authority(&self) -> Option<&LaunchAuthority> {
        self.authority.as_ref()
    }

    /// This command runs inside `fad`, on a client's behalf. A principal's
    /// signing key is the client's and is never read here (plan §14.5).
    pub(crate) fn routed_through_daemon(&self) -> bool {
        self.daemon_files.is_some()
    }

    /// A bound host reuses the launch capability verbatim. The handler's
    /// implied ops exist only on the explicit embedded-owner route.
    pub(crate) fn capability(&self, args: &Args, implied: &[&str]) -> Result<Capability, Fail> {
        if let Some(authority) = &self.authority {
            return Ok(authority.capability().clone());
        }
        let mut ops = implied.to_vec();
        ops.extend(args.flag_all("--grant"));
        Capability::embedded(self.principal(args), &ops).map_err(|e| {
            usage(
                e.to_string(),
                "--grant takes a registered op name; `fa capabilities --json` lists them",
            )
        })
    }
}

/// Run one `fa` command line. `capture` keeps the output for a response
/// frame instead of writing it to stdio. Returns the exit code and, when
/// captured, the output.
pub fn run(argv: &[String], books: Books<'_>, files: Files, capture: bool) -> (u8, Captured) {
    run_scoped(argv, books, files, None, None, capture)
}

/// Run one `fa` command line on a `fad` daemon holding `book` at `dir` (`fa-udti`).
///
/// The client's `client_cwd` is never used to resolve host file reads or writes
/// on the daemon; host file paths require an explicit `--files-root` (`files_root`)
/// and are confined to it.
pub fn run_for_daemon(
    argv: &[String],
    book: &mut Book,
    dir: PathBuf,
    files_root: Option<PathBuf>,
    client_cwd: Option<PathBuf>,
    stdin: Stdin,
    capture: bool,
) -> (u8, Captured) {
    let daemon_files = DaemonFiles {
        book_dir: dir.clone(),
        files_root: files_root.clone(),
    };
    let files = Files {
        cwd: client_cwd,
        stdin,
    };
    run_scoped(
        argv,
        Books::Held { book, dir },
        files,
        None,
        Some(daemon_files),
        capture,
    )
}

/// [`run_for_daemon`] for a request the daemon bound to a holder's issued
/// token (fa-r3q): the session's principal and journaled capability, never
/// the embedded-owner posture or any `--as`/`--grant` in `argv`.
#[allow(clippy::too_many_arguments)]
pub fn run_for_daemon_bound(
    argv: &[String],
    book: &mut Book,
    dir: PathBuf,
    files_root: Option<PathBuf>,
    client_cwd: Option<PathBuf>,
    stdin: Stdin,
    authority: &LaunchAuthority,
    capture: bool,
) -> (u8, Captured) {
    let daemon_files = DaemonFiles {
        book_dir: dir.clone(),
        files_root,
    };
    let files = Files {
        cwd: client_cwd,
        stdin,
    };
    run_scoped(
        argv,
        Books::Held { book, dir },
        files,
        Some(authority),
        Some(daemon_files),
        capture,
    )
}

/// Admit a daemon command through the same parser, authority, confirmation and
/// file-containment checks as execution, without invoking its handler. The
/// returned flag requests a fresh TimeEvidence observation before a critical
/// publication. Help, previews and ordinary reads never request one.
///
/// This is a preflight, not a permission token: execution repeats admission at
/// the new frontier after the daemon's tick, including current revocations and
/// capability expiry. No request supplies the daemon's clock or System authority.
pub fn preflight_for_daemon(
    argv: &[String],
    book: &mut Book,
    dir: PathBuf,
    files_root: Option<PathBuf>,
    client_cwd: Option<PathBuf>,
    authority: Option<&LaunchAuthority>,
) -> Result<bool, (u8, Captured)> {
    let daemon_files = DaemonFiles {
        book_dir: dir.clone(),
        files_root,
    };
    let mut needs_tick = false;
    let result = run_scoped_with(
        argv,
        Books::Held { book, dir },
        Files {
            cwd: client_cwd,
            stdin: Stdin::Missing,
        },
        authority,
        Some(daemon_files),
        true,
        |ctx, reg, args| {
            dispatch_with(ctx, reg, args, |ctx, verb, args, _handler| {
                if verb.name == "close" {
                    crate::closing::validate_timed_close_arguments(args)?;
                }
                if !needs_command_time_evidence(&verb.name, args) {
                    return Ok(());
                }
                if let Some(authority) = &ctx.authority {
                    ctx.books
                        .admit_current_before_input(args, authority.capability())?;
                }
                // Checkpoint creation has no implicit owner grant. Preserve
                // that check before the daemon journals anything on its behalf.
                if verb.name == "checkpoint" {
                    let capability = ctx.capability(args, &[])?;
                    fa_policy::require(
                        &capability,
                        fa_policy::Op::Witness,
                        "creating a checkpoint",
                    )
                    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                }
                needs_tick = true;
                Ok(())
            })
        },
    );
    if result.0 == 0 {
        Ok(needs_tick)
    } else {
        Err(result)
    }
}

/// Only committed operations, after aliases and registered defaults resolve.
/// A tick must precede planning the final publication, so a read-only preview
/// never advances the very frontier it is meant to inspect.
fn needs_command_time_evidence(verb: &str, args: &Args) -> bool {
    let sub = args.positional.get(1).map(String::as_str);
    match (verb, sub) {
        ("checkpoint", Some("create")) => true,
        ("period", Some("soft-close" | "close" | "lock")) => {
            !args.switch("--dry-run") && args.flag("--plan-out").is_none()
        }
        ("close", Some("year-end")) => {
            !post_plan_only(verb, args)
                && !closing_draft_only(verb, args)
                && args.flag("--plan-out").is_none()
        }
        ("close", Some("step")) => !close_task_plan_only(verb, args),
        ("close", Some("run")) => true,
        ("statement", Some("issue")) => !args.switch("--dry-run") && args.flag("--plan").is_some(),
        ("schedule", Some("sweep")) => !args.switch("--dry-run"),
        _ => false,
    }
}

/// Run under the immutable authority supplied by the host. Hosts opening
/// a directory should use [`crate::entry::fa_with_authority`] for the
/// writer lease as well. This route never self-issues an owner capability.
pub fn run_with_authority(
    argv: &[String],
    books: Books<'_>,
    files: Files,
    authority: &LaunchAuthority,
    capture: bool,
) -> (u8, Captured) {
    run_scoped(argv, books, files, Some(authority), None, capture)
}

fn output_format_from_raw_argv(argv: &[String]) -> OutputFormat {
    let mut format = OutputFormat::Human;
    let mut i = 0;
    while i < argv.len() {
        let arg = argv[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--json" || arg == "--format=json" {
            return OutputFormat::Json;
        }
        if arg == "--format=toon" {
            format = OutputFormat::Toon;
        } else if arg == "--format" {
            match argv.get(i + 1).map(String::as_str) {
                Some("json") => return OutputFormat::Json,
                Some("toon") => format = OutputFormat::Toon,
                _ => {}
            }
            i += 1;
        }
        i += 1;
    }
    format
}

fn resolve_output_format(args: &Args) -> Result<OutputFormat, Fail> {
    let formats = args.flag_all("--format");
    if formats.len() > 1 {
        return Err(usage(
            "--format may be supplied at most once",
            "--format json|toon|text (or --json)",
        ));
    }
    let json_switch = args.switch("--json");
    match (json_switch, formats.first().copied()) {
        (false, None) | (false, Some("text" | "human")) => Ok(OutputFormat::Human),
        (true, None) | (false, Some("json")) | (true, Some("json")) => Ok(OutputFormat::Json),
        (false, Some("toon")) => Ok(OutputFormat::Toon),
        (true, Some("toon" | "text" | "human")) => Err(usage(
            "--json and --format disagree",
            "pass one of --json, --format json, --format toon, or --format text",
        )),
        (_, Some(other)) => Err(usage(
            format!("unknown output format `{other}`"),
            "--format json|toon|text (or --json)",
        )),
    }
}

/// The command line with each registered flag alias (`--robot`,
/// `--for-period`, …) spelled as its flag, before anything parses it.
fn apply_flag_aliases(argv: &[String], reg: &Registry) -> Vec<String> {
    let mut out = Vec::with_capacity(argv.len());
    let mut rest = argv.iter();
    for a in rest.by_ref() {
        if a == "--" {
            out.push(a.clone());
            break;
        }
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if a.starts_with("--") => (n, Some(v)),
            _ => (a.as_str(), None),
        };
        match reg.flag_alias(name) {
            Some(flag) => {
                out.push(inline.map_or_else(|| flag.to_string(), |v| format!("{flag}={v}")))
            }
            None => out.push(a.clone()),
        }
    }
    out.extend(rest.cloned());
    out
}

/// Plan §15.3 intent inference: a flag within the correction distance of a
/// registered one is corrected when the command only reads (its bound route
/// needs nothing but read or verify), and the run carries a warning naming
/// the correction. A writing command is never corrected: it fails as usage,
/// naming the fix.
fn correct_read_flags(argv: &[String], reg: &Registry) -> (Vec<String>, Vec<String>) {
    let known: Vec<&str> = reg
        .value_flags()
        .into_iter()
        .chain(reg.switches())
        .collect();
    let mut corrected = Vec::with_capacity(argv.len());
    let mut warnings = Vec::new();
    let mut rest = argv.iter();
    for a in rest.by_ref() {
        if a == "--" {
            corrected.push(a.clone());
            break;
        }
        let Some(body) = a.strip_prefix("--") else {
            corrected.push(a.clone());
            continue;
        };
        let (name, inline) = match body.split_once('=') {
            Some((n, v)) => (format!("--{n}"), Some(v)),
            None => (a.clone(), None),
        };
        match (known.contains(&name.as_str()), nearest(&name, &known)) {
            (false, Some(fix)) => {
                warnings.push(format!("`{name}` is not a flag; ran as `{fix}`"));
                corrected.push(inline.map_or_else(|| fix.to_string(), |v| format!("{fix}={v}")));
            }
            _ => corrected.push(a.clone()),
        }
    }
    corrected.extend(rest.cloned());
    if warnings.is_empty() {
        return (corrected, warnings);
    }
    // Read-class is what the command's bound route requires: nothing but
    // read or verify (a certifying `tb --certificate-out` needs produce).
    let reads = args::parse(&corrected, &reg.value_flags(), &reg.switches())
        .ok()
        .and_then(|mut parsed| {
            parsed.positional = reg.expand_alias(&parsed.positional);
            let verb = reg.verb(parsed.positional.first()?)?;
            if let Some(default) = &verb.default_subcommand
                && parsed.positional.len() == 1
            {
                parsed.positional.push(default.clone());
            }
            let (ops, _) = bound_command_rule(&verb.name, &parsed)?;
            Some(
                ops.iter()
                    .all(|op| matches!(op, fa_policy::Op::Read | fa_policy::Op::Verify)),
            )
        })
        .unwrap_or(false);
    if reads {
        (corrected, warnings)
    } else {
        (argv.to_vec(), Vec::new())
    }
}

fn run_scoped(
    argv: &[String],
    books: Books<'_>,
    files: Files,
    authority: Option<&LaunchAuthority>,
    daemon_files: Option<DaemonFiles>,
    capture: bool,
) -> (u8, Captured) {
    run_scoped_with(
        argv,
        books,
        files,
        authority,
        daemon_files,
        capture,
        dispatch,
    )
}

fn run_scoped_with(
    argv: &[String],
    books: Books<'_>,
    mut files: Files,
    authority: Option<&LaunchAuthority>,
    daemon_files: Option<DaemonFiles>,
    capture: bool,
    dispatch: impl FnOnce(&mut Ctx<'_>, &Registry, &Args) -> Result<(), Fail>,
) -> (u8, Captured) {
    let reg = match registry() {
        Ok(r) => r,
        Err(fail) => {
            return finish_into(
                Out::new_format(output_format_from_raw_argv(argv), capture)
                    .with_authority(authority),
                Err(fail),
            );
        }
    };
    let aliased = apply_flag_aliases(argv, reg);
    let (argv, corrections) = correct_read_flags(&aliased, reg);
    let argv = argv.as_slice();
    let raw_format = output_format_from_raw_argv(argv);
    let mut args = match args::parse(argv, &reg.value_flags(), &reg.switches()) {
        Ok(a) => a,
        Err(e) => {
            return finish_into(
                Out::new_format(raw_format, capture).with_authority(authority),
                Err(Fail::Usage(e)),
            );
        }
    };
    if let Some(authority) = authority {
        for flag in [
            "--as",
            "--grant",
            "--yes",
            "--book",
            "--keys",
            "--via",
            "--token",
            "--issuer-token",
        ] {
            if flag == "--yes" && authority.can_confirm() {
                continue;
            }
            if args.flags.contains_key(flag) || args.switch(flag) {
                return usage_error_with_authority(
                    argv,
                    format!("{flag} cannot override launch-bound authority"),
                    "identity, authority, book, keys and transport are fixed when the server starts; ask the operator to start a server with the profile you need",
                    authority,
                    capture,
                );
            }
        }
        // Bind parsed fields, not appended argv: a caller's `--` terminator
        // or duplicate flag cannot turn the trusted paths into positionals.
        args.flags.insert(
            "--book".into(),
            vec![authority.book().to_string_lossy().into_owned()],
        );
        if let Some(keys) = authority.keys() {
            args.flags
                .insert("--keys".into(), vec![keys.to_string_lossy().into_owned()]);
        }
    }
    let format = match resolve_output_format(&args) {
        Ok(f) => f,
        Err(fail) => {
            return finish_into(
                Out::new_format(raw_format, capture).with_authority(authority),
                Err(fail),
            );
        }
    };
    let style = Style::resolve(
        format.is_robot(),
        args.switch("--no-color"),
        capture,
        std::io::stdout().is_terminal(),
        |name| std::env::var(name).ok(),
    );
    let out = Out::styled_format(format, capture, style).with_authority(authority);
    for correction in corrections {
        out.warn(correction);
    }
    if authority.is_none() {
        if daemon_files.is_some() {
            // The owner can still revoke through the serving daemon
            // (fa-b295): revocation only removes authority, and while fad
            // holds the writer lease no other route can perform it, since
            // a launch token never carries issue_capability.
            let grants = args.flag_all("--grant");
            let revocation = args.positional.first().map(String::as_str) == Some("capability")
                && args.positional.get(1).map(String::as_str) == Some("revoke")
                && !grants.is_empty()
                && grants.iter().all(|op| *op == "issue_capability");
            let override_flag = ["--as", "--grant"].into_iter().find(|flag| {
                (args.flags.contains_key(*flag) || args.switch(flag))
                    && !(*flag == "--grant" && revocation)
            });
            if let Some(flag) = override_flag {
                let message = match flag {
                    "--as" => {
                        "`--as` is not admitted on the daemon path: fad authenticates callers by capability token, never by unverified `--as` flag"
                    }
                    "--grant" => {
                        "`--grant` is not admitted on the daemon path: fad binds caller authority from a capability token, never from unverified per-request grants"
                    }
                    _ => unreachable!("the daemon override list is closed"),
                };
                return finish_into(
                    out,
                    Err(Fail::Refusal(Refusal::new(
                        fa_journal::refusal::code::CAPABILITY,
                        fa_journal::exit::SAFETY,
                        message,
                        "plan §14.2, §15.3 (daemon caller authentication; fa-r3q)",
                        "present a token: fa capability issue --holder <principal> --out <file> … then fa --token <file> …",
                    ))),
                );
            }
        }
        out.said.borrow_mut().owner_principal =
            Some(args.flag("--as").unwrap_or("operator").to_string());
    }
    let access = match authority.map(|authority| access_record(authority, &args)) {
        Some(Err(fail)) => return finish_into(out, Err(fail)),
        Some(Ok(record)) => record,
        None => None,
    };
    let books = BookSource {
        books,
        said: Rc::clone(&out.said),
        cwd: files.cwd.clone(),
        bound: authority.map(|authority| authority.capability().clone()),
        access,
    };
    if let Some(daemon) = &daemon_files {
        // The daemon never trusts a client working directory outside --files-root;
        // relative paths resolve only under --files-root (or a validated subdirectory
        // within it) (fa-udti).
        // The file resolver refuses a directory leaf, so the client's
        // directory is judged here: canonical, inside the root and outside
        // the book directory. Each path is still checked on its own below.
        files.cwd = match (&daemon.files_root, &files.cwd) {
            (Some(root), Some(client_cwd)) => {
                let book = std::fs::canonicalize(&daemon.book_dir)
                    .unwrap_or_else(|_| daemon.book_dir.clone());
                std::fs::canonicalize(client_cwd)
                    .ok()
                    .filter(|cwd| cwd.is_dir() && cwd.starts_with(root) && !cwd.starts_with(&book))
                    .or_else(|| Some(root.clone()))
            }
            (Some(root), None) => Some(root.clone()),
            (None, _) => None,
        };
    }
    if let Some(root) = authority.and_then(LaunchAuthority::files) {
        files.cwd = Some(root.to_path_buf());
    }
    let mut ctx = Ctx {
        out,
        books,
        files,
        authority: authority.cloned(),
        daemon_files,
    };
    let result = dispatch(&mut ctx, reg, &args);
    finish_into(ctx.out, result)
}

fn finish_into(out: Out, result: Result<(), Fail>) -> (u8, Captured) {
    let code = finish(&out, result);
    (code, out.into_captured())
}

/// A refusal, rendered exactly as a command's would be: for hosts (the
/// front door, the daemon) that must refuse before any command runs.
#[must_use]
pub fn refuse(argv: &[String], refusal: Refusal, capture: bool) -> (u8, Captured) {
    host_failure(argv, Fail::Refusal(refusal), capture)
}

/// A host refusal that retains the launch binding before a book is opened.
#[must_use]
pub fn refuse_with_authority(
    argv: &[String],
    refusal: Refusal,
    authority: &LaunchAuthority,
    capture: bool,
) -> (u8, Captured) {
    host_failure_with_authority(argv, Fail::Refusal(refusal), authority, capture)
}

/// A bound host's usage error, including parsing and forbidden overrides.
#[must_use]
pub fn usage_error_with_authority(
    argv: &[String],
    message: impl Into<String>,
    fix: impl Into<String>,
    authority: &LaunchAuthority,
    capture: bool,
) -> (u8, Captured) {
    host_failure_with_authority(argv, usage(message, fix), authority, capture)
}

/// A bound host's environment error; it never falls back to owner execution.
#[must_use]
pub fn environment_error_with_authority(
    argv: &[String],
    message: String,
    authority: &LaunchAuthority,
    capture: bool,
) -> (u8, Captured) {
    host_failure_with_authority(argv, Fail::Environment(message), authority, capture)
}

fn host_failure_with_authority(
    argv: &[String],
    fail: Fail,
    authority: &LaunchAuthority,
    capture: bool,
) -> (u8, Captured) {
    let format = output_format_from_raw_argv(argv);
    finish_into(
        Out::new_format(format, capture).with_authority(Some(authority)),
        Err(fail),
    )
}

/// A usage error (exit 2) raised by a host before any command runs.
#[must_use]
pub fn usage_error(
    argv: &[String],
    message: impl Into<String>,
    fix: impl Into<String>,
    capture: bool,
) -> (u8, Captured) {
    host_failure(argv, usage(message, fix), capture)
}

/// An environment error (exit 4) raised by a host before any command runs.
#[must_use]
pub fn environment_error(argv: &[String], message: String, capture: bool) -> (u8, Captured) {
    host_failure(argv, Fail::Environment(message), capture)
}

/// A book that could not be opened (its exit class: 4 environment or 5
/// foundation), reported by a host before any command runs.
#[must_use]
pub fn book_error(argv: &[String], error: BookError, capture: bool) -> (u8, Captured) {
    host_failure(argv, Fail::Book(error), capture)
}

/// A host-side book failure with the session binding preserved in the envelope.
#[must_use]
pub fn book_error_with_authority(
    argv: &[String],
    error: BookError,
    authority: &LaunchAuthority,
    capture: bool,
) -> (u8, Captured) {
    host_failure_with_authority(argv, Fail::Book(error), authority, capture)
}

/// A foundation failure (exit 5) raised by a host before any command runs.
#[must_use]
pub fn foundation_error(argv: &[String], message: String, capture: bool) -> (u8, Captured) {
    host_failure(argv, Fail::Internal(message), capture)
}

pub(crate) fn host_failure(argv: &[String], fail: Fail, capture: bool) -> (u8, Captured) {
    let format = output_format_from_raw_argv(argv);
    finish_into(Out::new_format(format, capture), Err(fail))
}

fn registry() -> Result<&'static Registry, Fail> {
    verbs::registry().map_err(|e| Fail::Internal(format!("the embedded verb registry: {e}")))
}

/// An exit code's class: its name in exit_codes.toml (`usage`, `refusal`,
/// `environment`, `foundation`, `conflict`, `safety`, `verification`). An
/// exit the registry lacks is spelled `exit-<n>`, never a guessed class.
fn exit_class(exit: u8) -> String {
    fa_registry::ExitCodes::embedded()
        .ok()
        .and_then(|codes| {
            codes
                .rows
                .into_iter()
                .find(|row| row.code == exit)
                .map(|row| row.name)
        })
        .unwrap_or_else(|| format!("exit-{exit}"))
}

/// The AccessEvent a bound session's read or plan delivery owes (plan §9.7,
/// §14.4; fa-7dw). A capability's ability to write never exempts its reads:
/// Agent, Preparer, Auditor-with-Witness and Investigator-with-Hold all leave
/// a receipt. The existing authority registry identifies ordinary reads,
/// including exports and streams. Protected document/finding reads and bank
/// readers also carry narrower operations; those are recorded as well.
///
/// The conservative internal policy records every admitted read, without
/// sampling. A plan-only delivery records before acquiring its guarded basis;
/// committing a saved plan does not insert a publication that invalidates it.
/// The request digest covers the command's positional words, flags and
/// switches, never the host's book or key paths. A session that cannot state
/// its record is refused, never served unrecorded.
fn access_record(
    authority: &LaunchAuthority,
    args: &Args,
) -> Result<Option<fa::access_log::AccessRecord>, Fail> {
    let capability = authority.capability();
    let read_only = capability.profile() == fa_policy::Profile::Human
        && capability.ops().iter().all(|op| {
            matches!(
                op,
                fa_policy::Op::Read | fa_policy::Op::Produce | fa_policy::Op::Verify
            )
        });
    let Some(verb) = args.positional.first() else {
        return Ok(None);
    };
    let operations = bound_command_ops(verb, args).unwrap_or_default();
    let ordinary_read = operations.contains(&fa_policy::Op::Read)
        && operations.iter().all(|op| {
            matches!(
                op,
                fa_policy::Op::Read | fa_policy::Op::Produce | fa_policy::Op::Verify
            )
        });
    let protected_read = matches!(verb.as_str(), "document" | "finding")
        && operations.contains(&fa_policy::Op::Read);
    let reconciliation_read = operations.contains(&fa_policy::Op::Read)
        && (verb == "procedure"
            || verb == "query"
            || verb == "match"
            || (verb == "bank"
                && matches!(
                    args.positional.get(1).map(String::as_str),
                    Some("match" | "status" | "history" | "reconciliation")
                ))
            || (verb == "close"
                && args
                    .positional
                    .get(1)
                    .is_some_and(|sub| matches!(sub.as_str(), "bank-coverage" | "fx-rates"))));
    let plan_delivery = period_plan_only(verb, args)
        || close_task_plan_only(verb, args)
        || post_plan_only(verb, args);
    if !(read_only || ordinary_read || protected_read || reconciliation_read || plan_delivery) {
        return Ok(None);
    }
    let commitment = capability
        .commitment()
        .map_err(|e| Fail::Internal(format!("the session capability has no commitment: {e}")))?;
    let mut ops: Vec<String> = capability
        .ops()
        .iter()
        .map(|op| op.name().to_string())
        .collect();
    ops.sort();
    ops.dedup();
    let command = match (registry()?.verb(verb), args.positional.get(1)) {
        (Some(v), Some(sub)) if v.subcommands.contains(sub) => format!("{verb} {sub}"),
        _ => verb.clone(),
    };
    let mut request: Vec<String> = args.positional.clone();
    for (flag, values) in &args.flags {
        if flag == "--book" || flag == "--keys" {
            continue;
        }
        for value in values {
            request.push(flag.clone());
            request.push(value.clone());
        }
    }
    let mut switches = args.switches.clone();
    switches.sort();
    request.extend(switches);
    Ok(Some(fa::access_log::AccessRecord {
        principal: authority.principal_vid(),
        principal_name: authority.principal().to_string(),
        capability_commitment: commitment,
        ops,
        command,
        request_digest: fa::access_log::request_digest(&request),
    }))
}

/// The verdict of a command: success, or exactly one `error` event (plan
/// Appendix D: `class`, `exit`, `refusal_id`) on stdout in robot mode and
/// one diagnostic on stderr.
fn finish(out: &Out, result: Result<(), Fail>) -> u8 {
    struct Failure {
        exit: u8,
        refusal_id: Option<&'static str>,
        message: String,
        cite: Option<String>,
        fix: Option<String>,
        detail: Json,
        diag: String,
        /// The Appendix D refusal object, for a catalog refusal.
        refusal: Json,
    }
    // A catalog refusal's Appendix D object, bound to the coordinate the
    // command reached (null before a book opened).
    let appendix_d = |r: &Refusal| -> Json {
        let Ok(reg) = registry() else {
            return Json::Null;
        };
        let said = out.said.borrow();
        let issued = crate::refusal_object::Issued {
            book: said.at.as_ref().map(|a| a.book.as_str()),
            known_at: said.at.as_ref().map(|a| a.known_at.0),
        };
        crate::refusal_object::render(reg, r, &issued)
    };
    let refused = |mut r: Refusal, detail: Json| {
        if out.is_bound() && r.fix.contains("--grant") {
            r.fix = "identity and authority are fixed when the server starts; ask the operator to start a server with the profile and operations you need".to_string();
        }
        // Operator tokens may confirm with --yes, but no bound caller can
        // add operations. MCP tokens cannot confirm at all.
        if out.is_bound()
            && (!out.can_confirm()
                || r.rerun_args()
                    .iter()
                    .any(|arg| arg == "--grant" || arg.starts_with("--grant=")))
            && !r.rerun_args().is_empty()
        {
            r = r.rerun_with(Vec::new());
        }
        Failure {
            exit: r.exit,
            refusal_id: Some(r.code),
            diag: format!("refused {r}"),
            refusal: appendix_d(&r),
            message: r.message,
            cite: Some(r.cite),
            fix: Some(r.fix),
            detail,
        }
    };
    let failure = match result {
        Ok(()) => return exit::SUCCESS,
        Err(Fail::Usage(e)) => Failure {
            exit: exit::USAGE,
            refusal_id: None,
            diag: format!("usage: {}\n  fix: {}", e.message, e.fix),
            message: e.message,
            cite: None,
            fix: Some(e.fix),
            detail: Json::Null,
            refusal: Json::Null,
        },
        Err(Fail::Refusal(r)) => refused(r, Json::Null),
        Err(Fail::RefusalDetail(boxed)) => {
            let (r, detail) = *boxed;
            refused(r, detail)
        }
        Err(Fail::Book(e)) => {
            if let Some(r) = e.refusal() {
                Failure {
                    exit: r.exit,
                    refusal_id: Some(r.code),
                    diag: format!("refused {r}"),
                    refusal: appendix_d(&r),
                    message: r.message,
                    cite: Some(r.cite),
                    fix: Some(r.fix),
                    detail: Json::Null,
                }
            } else {
                let code = e.exit();
                let fix = match &e {
                    BookError::Lantern(le) => le.fix_hint(),
                    _ => None,
                };
                Failure {
                    exit: code,
                    refusal_id: None,
                    diag: format!("error (exit {code}): {e}"),
                    message: e.to_string(),
                    cite: None,
                    fix,
                    detail: Json::Null,
                    refusal: Json::Null,
                }
            }
        }
        Err(Fail::Verification {
            message,
            detail,
            cite,
            fix,
        }) => Failure {
            exit: exit::VERIFICATION,
            refusal_id: None,
            diag: format!(
                "verification failed (exit {}): {message}{}",
                exit::VERIFICATION,
                fix.as_ref()
                    .map_or_else(String::new, |hint| format!("\n  fix: {hint}"))
            ),
            message,
            cite,
            fix,
            detail,
            refusal: Json::Null,
        },
        Err(Fail::Internal(message) | Fail::Io(message)) => Failure {
            exit: exit::FOUNDATION,
            refusal_id: None,
            diag: format!("error (exit {}): {message}", exit::FOUNDATION),
            message,
            cite: None,
            fix: None,
            detail: Json::Null,
            refusal: Json::Null,
        },
        Err(Fail::Environment(message)) => Failure {
            exit: exit::ENVIRONMENT,
            refusal_id: None,
            diag: format!("error (exit {}): {message}", exit::ENVIRONMENT),
            message,
            cite: None,
            fix: None,
            detail: Json::Null,
            refusal: Json::Null,
        },
    };
    out.event(
        "error",
        vec![
            ("class", s(exit_class(failure.exit))),
            ("exit", Json::Int(i128::from(failure.exit))),
            ("refusal_id", failure.refusal_id.map_or(Json::Null, s)),
            ("message", s(&failure.message)),
            ("cite", failure.cite.map_or(Json::Null, s)),
            ("fix", failure.fix.map_or(Json::Null, s)),
            ("detail", failure.detail),
            ("refusal", failure.refusal),
        ],
        "",
    );
    out.diag(failure.diag);
    failure.exit
}

/// Format a human-readable version banner including `franken-stack.lock`
/// foundation revisions and the binary's embedded registry epochs (`fa-eqk`).
#[must_use]
pub fn version_text(binary: &str) -> String {
    match fa_registry::FoundationStack::embedded() {
        Ok(stack) => format!(
            "{binary} {VERSION} (foundations: {}; registries: schema_v={}, epochs={})",
            stack.foundations_summary(),
            stack.schema_version,
            stack.registry_epochs.len()
        ),
        Err(_) => format!("{binary} {VERSION}"),
    }
}

/// Structured JSON version metadata with `franken-stack.lock` foundation
/// revisions and canonical registry epoch digests (`fa-eqk`).
#[must_use]
pub fn version_metadata_json(binary: &str) -> Json {
    match fa_registry::FoundationStack::embedded() {
        Ok(stack) => {
            let foundations = Json::Arr(
                stack
                    .foundations
                    .iter()
                    .map(|f| {
                        obj(vec![
                            ("name", s(&f.name)),
                            ("source", s(&f.source)),
                            ("rev", f.rev.as_deref().map_or(Json::Null, s)),
                            ("version", s(&f.version)),
                            ("checksum", f.checksum.as_deref().map_or(Json::Null, s)),
                            ("role", s(&f.role)),
                        ])
                    })
                    .collect(),
            );
            let registry_epochs = Json::Arr(
                stack
                    .registry_epochs
                    .iter()
                    .map(|e| {
                        let digest = fa_model::domain_digest(
                            b"fa:registry-canonical-digest:v1",
                            &[&e.canonical_bytes],
                        );
                        obj(vec![
                            ("name", s(e.name)),
                            ("schema_version", Json::Int(e.schema_version)),
                            ("canonical_digest", s(hex(&digest))),
                        ])
                    })
                    .collect(),
            );
            obj(vec![
                ("binary", s(binary)),
                ("version", s(VERSION)),
                ("stack_schema_version", Json::Int(stack.schema_version)),
                ("stack_taken_on", s(&stack.taken_on)),
                ("foundations", foundations),
                ("registry_epochs", registry_epochs),
            ])
        }
        Err(_) => obj(vec![("binary", s(binary)), ("version", s(VERSION))]),
    }
}

fn dispatch(ctx: &mut Ctx<'_>, reg: &Registry, args: &Args) -> Result<(), Fail> {
    dispatch_with(ctx, reg, args, |ctx, _verb, args, handler| {
        handler(ctx, args)
    })
}

fn expand_command(args: &mut Args, reg: &Registry) -> Result<(), UsageError> {
    let words = reg.expand_alias(&args.positional);
    // A bare format alias has no source. Its expanded selector would otherwise
    // look like a filename in the original "bank import FILE --bank-format ..." form.
    if !args.switch("--help")
        && args.positional.len() == 2
        && matches!(words.as_slice(), [verb, sub, _] if verb == "bank" && sub == "import")
    {
        return Err(UsageError {
            message: "bank import requires a statement file or - for stdin".into(),
            fix: format!(
                "fa {} <statement|-> --account <cash-account-code>; see fa bank --help",
                args.positional.join(" ")
            ),
        });
    }
    args.positional = words;
    Ok(())
}

fn dispatch_with(
    ctx: &mut Ctx<'_>,
    reg: &Registry,
    args: &Args,
    execute: impl FnOnce(&mut Ctx<'_>, &Verb, &Args, Handler) -> Result<(), Fail>,
) -> Result<(), Fail> {
    let out = &ctx.out;
    if args.switch("--version") {
        let text = version_text("fa");
        out.event("version", vec![("version", s(VERSION))], &text);
        return Ok(());
    }
    // An alias expands in the verb position (plan §15.3: the spellings agents
    // try first). It is a registered synonym, never a guessed correction.
    let mut expanded = args.clone();
    expand_command(&mut expanded, reg)?;
    let args = &expanded;
    let Some(word) = args.positional.first() else {
        check_flags(reg, None, args)?;
        if args.switch("--help") {
            return emit_help(out, reg, None);
        }
        let here = here(args, ctx.files.cwd.as_deref(), reg);
        let text = format!("{}{}", here.text(), triage_text());
        out.event(
            "triage",
            vec![
                ("version", s(VERSION)),
                ("text", s(&text)),
                (
                    "book",
                    here.book
                        .as_ref()
                        .map_or(Json::Null, |dir| s(dir.display().to_string())),
                ),
                ("daemon", here.daemon.map_or(Json::Null, s)),
            ],
            text.trim_end(),
        );
        return Ok(());
    };
    let Some(verb) = reg.verb(word) else {
        let mut known: Vec<&str> = reg.verbs.iter().map(|v| v.name.as_str()).collect();
        known.extend(reg.aliases.iter().map(|a| a.name.as_str()));
        return Err(usage(
            format!("unknown command `{word}`"),
            match nearest(word, &known) {
                Some(n) => format!("did you mean `fa {n}`?"),
                None => "run `fa --help`".to_string(),
            },
        ));
    };
    // A bare verb with a registered default subcommand runs it (plan §15.3:
    // `fa gl` is `fa gl detail`).
    let defaulted;
    let args = match &verb.default_subcommand {
        Some(default) if args.positional.len() == 1 && !args.switch("--help") => {
            let mut a = args.clone();
            a.positional.push(default.clone());
            defaulted = a;
            &defaulted
        }
        _ => args,
    };
    check_flags(reg, Some(verb), args)?;
    if args.flag("--issuer-token").is_some()
        && (verb.name != "capability"
            || args.positional.get(1).map(String::as_str) != Some("issue"))
    {
        return Err(usage(
            "--issuer-token is only valid for capability issue",
            "fa capability issue --issuer-token <existing-token-file> --holder <principal> --profile agent|human --op <op>... --out <new-file>",
        ));
    }
    if args.switch("--help") {
        return emit_help(out, reg, Some(verb));
    }
    if verb.name == "query" {
        // Parse and validate a standalone procedure selector before bound
        // admission or host-path preflight can open the book. The same pure
        // translation supplies its direct procedure authority below.
        crate::query::procedure_invocation(args)?;
    }
    if !verb.subcommands.is_empty() {
        let joined = verb.subcommands.join("|");
        match args.positional.get(1) {
            Some(sub) if verb.subcommands.contains(sub) => {}
            Some(sub) if verb.name == "bundle" && sub == "show" => {
                return Err(usage(
                    "The standalone fa-verify recipient displays the evidence bundle's manifest and checks its proofs against your trusted checkpoint public key.",
                    "fa-verify bundle <file.fab> --key <trusted-checkpoint-public-key> [--receipt <receipt-file>] --json",
                ));
            }
            Some(sub) => {
                return Err(usage(
                    format!("`fa {}` has no subcommand `{sub}`", verb.name),
                    match nearest(
                        sub,
                        &verb
                            .subcommands
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>(),
                    ) {
                        Some(n) => format!("did you mean `fa {} {n}`?", verb.name),
                        None => format!("fa {} {joined}", verb.name),
                    },
                ));
            }
            None => {
                return Err(usage(
                    format!("`fa {}` needs a subcommand: {joined}", verb.name),
                    format!("fa {} {joined} (see `fa {} --help`)", verb.name, verb.name),
                ));
            }
        }
    }
    // Authority before confirmation: a bound command the surface admits but
    // this capability cannot run (a missing operation, a scope caveat) is
    // refused for that, never asked to confirm what it could not do. A
    // command the surface does not admit keeps the confirmation refusal,
    // which names how to prepare it instead.
    // Period commit rows also serve Human operator tokens. They do not make
    // independent confirmation available to MCP: retain its existing
    // confirmation refusal and safe planning alternative before dispatch.
    let restricted_period_commit = verb.name == "period"
        && matches!(
            args.positional.get(1).map(String::as_str),
            Some("open" | "soft-close" | "close" | "lock" | "reopen")
        )
        && !period_plan_only(&verb.name, args)
        && ctx
            .authority
            .as_ref()
            .is_some_and(|authority| !authority.can_confirm());
    let admitted = ctx.authority.is_none()
        || (bound_command_rule(&verb.name, args).is_some() && !restricted_period_commit);
    if admitted {
        admit_bound_command(ctx, verb, args)?;
    }
    gate_from_argv(out, reg, verb, args, ctx.authority.as_ref())?;
    if !admitted {
        admit_bound_command(ctx, verb, args)?;
    }
    if !host_path_arguments(&verb.name, args).is_empty()
        && let Some(authority) = &ctx.authority
        // Without a files root, the next check rejects the request from its
        // arguments alone. Opening a cold book solely for that refusal would
        // observe keys or take a lease for a path that can never be admitted.
        // An already-held book still checks revocation before this refusal.
        && (authority.files().is_some() || ctx.books.is_held())
    {
        if verb.name == "gl" && plain_gl_prefix_read(args) {
            ctx.books
                .admit_prefix_before_input(args, authority.capability(), out)?;
        } else {
            ctx.books
                .admit_current_before_input(args, authority.capability())?;
        }
    }
    admit_bound_files(ctx, verb, args)?;
    admit_daemon_files(ctx, verb, args)?;
    let handler = HANDLERS
        .iter()
        .find(|(name, _)| *name == verb.name)
        .map(|(_, h)| *h)
        .ok_or_else(|| {
            Fail::Internal(format!(
                "registered verb `{}` has no handler in this build",
                verb.name
            ))
        })?;
    execute(ctx, verb, args, handler)
}

/// The current period planner returns before every publication. Only this
/// concrete handler path may bypass dangerous-commit gating; an arbitrary
/// `--plan` or `--plan-out` argument is never an MCP confirmation.
fn period_plan_only(verb: &str, args: &Args) -> bool {
    verb == "period"
        && matches!(
            args.positional.get(1).map(String::as_str),
            Some("open" | "soft-close" | "close" | "lock" | "reopen")
        )
        && (args.flag("--plan-out").is_some() || args.switch("--dry-run"))
        && args.flag("--plan").is_none()
        && args.flag_all("--approval").is_empty()
}

/// Only the concrete close-task period planner can bypass publication
/// confirmation. It returns its exact native plan before any task executes.
fn close_task_plan_only(verb: &str, args: &Args) -> bool {
    verb == "close"
        && args.positional.get(1).map(String::as_str) == Some("step")
        && (args.flag("--plan-out").is_some() || args.switch("--dry-run"))
        && args.flag("--plan").is_none()
        && args.flag_all("--approval").is_empty()
}

/// These concrete handlers prepare and abort the real posting transaction.
/// No other verb may use a dry-run flag to bypass its confirmation gate.
fn post_plan_only(verb: &str, args: &Args) -> bool {
    (matches!(
        verb,
        "post"
            | "dispose"
            | "allocate"
            | "settle"
            | "reverse"
            | "reclass"
            | "reserve"
            | "resolve"
            | "invoice"
            | "bill"
            | "receipt"
            | "payment"
            | "accrue"
            | "defer"
            | "batch"
            | "post-reserve"
            | "void-reserve"
            | "replace"
    ) || (verb == "close" && args.positional.get(1).map(String::as_str) == Some("year-end"))
        || (verb == "fx" && args.positional.get(1).map(String::as_str) == Some("revalue"))
        || (verb == "recon" && args.positional.get(1).map(String::as_str) == Some("post"))
        || (verb == "rule"
            && args.positional.get(1).map(String::as_str) == Some("derive")
            && args.flag_all("--rule").len() <= 1
            && args.switch("--dry-run")
            && args.flag("--plan").is_none()
            && args.flag_all("--approval").is_empty()))
        && (args.switch("--dry-run")
            || args.switch("--review-only")
            || args.flag("--review-out").is_some())
}

/// A dedicated correction draft appends only its retained intent-log control.
/// Both monetary members remain unpublished until independent promotion. The
/// handler validates all mode conflicts before observing inputs or appending.
fn correction_draft_only(verb: &str, args: &Args) -> bool {
    args.flag("--draft").is_some()
        && (verb == "replace"
            || (verb == "reverse"
                && (args.flag("--replace-with").is_some() || args.flag("--review").is_some())))
}

/// A restored intrinsic close can append a retained intent to its owner's
/// otherwise empty draft or case scenario. This control-only append does not
/// publish the close; promotion or approved case Post independently admits it.
/// The handler validates the review, digest and incompatible modes before it
/// plans anything, and the kernel admits only a complete singleton close.
fn closing_draft_only(verb: &str, args: &Args) -> bool {
    verb == "close"
        && args.positional.get(1).map(String::as_str) == Some("year-end")
        && (args.flag("--draft").is_some() || args.flag("--scenario").is_some())
        && args.flag("--review").is_some()
        && args.flag("--digest").is_some()
}

/// A retained FX review can only append to a dedicated owned singleton draft.
/// This exception reaches the typed handler, which rejects selector overrides
/// and native plan/confirmation modes before reading the review. It never
/// supplies permission to publish the revaluation itself.
fn revaluation_draft_only(verb: &str, args: &Args) -> bool {
    verb == "fx"
        && args.positional.get(1).map(String::as_str) == Some("revalue")
        && args.flag("--draft").is_some()
        && args.flag("--review").is_some()
        && args.flag("--digest").is_some()
}

/// Restoring an allocation with a draft target appends only a Plan control.
fn allocation_draft_only(verb: &str, args: &Args) -> bool {
    verb == "allocate"
        && args.positional.len() == 1
        && !args.switch("--approve")
        && args.flag("--draft").is_some()
        && args.flag("--review").is_some()
        && args.flag("--digest").is_some()
}

/// `fa recover <target> --dry-run` derives and releases its prepared changes
/// without publishing; only publication needs confirmation.
fn recovery_preview_only(verb: &str, args: &Args) -> bool {
    verb == "recover" && args.switch("--dry-run")
}

/// The capability operations a launch-bound session (MCP, `fa --token`, fad
/// tokens) must hold to run this command: the first `[[bound]]` rule of
/// `registries/verbs.toml` that decides it (plan §15.1: one verb registry
/// drives every surface; fa-mg2j). `None`: no rule does, so the command is
/// not admitted on the bound route.
#[must_use]
pub fn bound_command_ops(verb: &str, args: &Args) -> Option<&'static [fa_policy::Op]> {
    bound_command_rule(verb, args).map(|(ops, _)| ops)
}

/// The deciding `[[bound]]` rule's ops, and whether the command judges the
/// session's scope caveats against what it reaches (`reach = "judged"`).
pub(crate) fn bound_command_rule(
    verb: &str,
    args: &Args,
) -> Option<(&'static [fa_policy::Op], bool)> {
    if verb == "query"
        && let Ok(Some(invocation)) = crate::query::procedure_invocation(args)
    {
        return bound_command_rule(invocation.positional.first()?.as_str(), &invocation);
    }
    let reg = crate::verbs::registry().ok()?;
    let present = |flag: &str| args.switch(flag) || !args.flag_all(flag).is_empty();
    let value = |flag: &str| args.flag(flag).map(str::to_string);
    let subcommand = args.positional.get(1).map(String::as_str);
    let argument = args.positional.get(2).map(String::as_str).map(|argument| {
        if matches!(
            (verb, subcommand),
            ("procedure", Some("run")) | ("finding", Some("record"))
        ) {
            // Authority belongs to the procedure across all retained versions.
            // Match before access logging opens the book; the handler still
            // validates the complete selector and refuses malformed versions.
            argument.split_once('@').map_or(argument, |(id, _)| id)
        } else {
            argument
        }
    });
    let (index, rule) = reg.bound_rule(verb, subcommand, argument, &present, &value)?;
    Some((bound_rule_ops().get(index)?.as_deref()?, rule.judged))
}

/// A bound command that reads a book and does not judge its own reach
/// reaches the whole book (doctrine 8, fa-0x0). Admission uses HEAD unless
/// a native read selects an explicit recorded sequence. Coordinate caveats
/// and any known payload class are judged before opening the book.
fn bound_scope_refusal(
    capability: &Capability,
    ops: &[fa_policy::Op],
    judged: bool,
    class: Option<EntryClass>,
    command: &str,
    args: &Args,
) -> Result<(), Refusal> {
    if ops.is_empty() {
        return Ok(());
    }
    if judged {
        // Confined `branch = Draft(id)` readers inspect only their own draft
        // container; unbranched scoped tokens still reach the whole book on
        // `draft list` and `draft show` and are refused before opening the book.
        let unbranched_draft_read = matches!(command, "draft list" | "draft show")
            && (capability.branch().is_none()
                || capability.branch() == Some(fa_model::Id128::TRUNK)
                || capability.known_at_pin().is_some());
        let invalid_draft_promote = command == "draft promote"
            && (capability
                .branch()
                .is_some_and(|b| b != fa_model::Id128::TRUNK)
                || capability.known_at_pin().is_some());
        // Account-subtree capabilities judge their own scoped period-activity
        // certificate reach inside `notary::replay`; tokens without an
        // `accounts` caveat still reach whole-book HEAD and refuse pre-open.
        let non_account_replay = args.positional.first().map(String::as_str) == Some("replay")
            && capability.accounts().is_none();
        if !unbranched_draft_read && !invalid_draft_promote && !non_account_replay {
            return Ok(());
        }
    }
    let mut reach = fa_policy::Reach::whole_book(true);
    if capability.known_at_pin().is_some() {
        reach.observes = if matches!(args.positional.as_slice(), [verb, subcommand]
            if verb == "verify" && subcommand == "registers")
            && args.switch("--functional")
            && let [value] = args.flag_all("--as-known-at").as_slice()
            && value.bytes().all(|byte| byte.is_ascii_digit())
            && let Ok(sequence) = value.parse::<u64>()
        {
            // Functional verification binds a recorded snapshot. Instants
            // still reach HEAD when resolving their TimeEvidence.
            fa_policy::Observes::At(CommitSeq(sequence))
        } else {
            crate::query::bound_observation(args)
        };
    }
    let admission = match class {
        Some(class) => fa_policy::reach_class(capability, &reach, None, class),
        None => fa_policy::reach(capability, &reach, None),
    };
    admission.map_err(|denial| {
        let known_class_refusal = class.is_some() && matches!(
            &denial,
            fa_policy::Denial::OutOfScope { caveat: "classes", .. }
        );
        let mut refusal = fa_journal::policy::refusal(&denial);
        let judging: std::collections::BTreeSet<&str> = crate::verbs::registry()
            .map(|reg| {
                reg.bound
                    .iter()
                    .filter(|rule| rule.judged)
                    .flat_map(|rule| rule.verbs.iter().map(String::as_str))
                    .collect()
            })
            .unwrap_or_default();
        let frontier = match reach.observes {
            fa_policy::Observes::Head => "its head".to_string(),
            fa_policy::Observes::At(seq) => format!("recorded sequence {}", seq.0),
        };
        refusal.message = format!("`{command}` reaches the whole book at {frontier}: {}", refusal.message);
        if !known_class_refusal && reach.observes == fa_policy::Observes::Head {
            refusal.fix = format!(
                "a scoped capability runs only the commands that judge their own reach (fa {}); ask the book's steward for a capability without scope caveats to run `{command}`",
                judging.into_iter().collect::<Vec<_>>().join(", fa ")
            );
        }
        refusal
    })
}

/// These handlers always construct their registered control payload. Naming its class
/// narrows no other coordinate: the front door still judges whole-book reach
/// before the handler reads the book to derive defaults or validate state.
fn bound_payload_class(verb: &str, args: &Args) -> Option<EntryClass> {
    let sub = args.positional.get(1).map(String::as_str);
    let sub2 = args.positional.get(2).map(String::as_str);
    match (verb, sub) {
        ("period", Some("open" | "soft-close" | "close" | "lock" | "reopen")) => {
            Some(EntryClass::PERIOD_CONTROL)
        }
        ("period", Some("add")) => Some(EntryClass::SCHEMA_CONTROL),
        ("chart", Some("import" | "open" | "close" | "promote" | "role")) => {
            Some(EntryClass::SCHEMA_CONTROL)
        }
        ("chart", Some("lot-policy")) if sub2 == Some("set") => Some(EntryClass::SCHEMA_CONTROL),
        ("rule", Some("propose")) => Some(EntryClass::SCHEMA_CONTROL),
        ("cash-policy", Some("define" | "activate"))
        | ("rule", Some("activate"))
        | ("statement", Some("define" | "activate"))
        | ("capability", Some("issue" | "revoke"))
        | ("close", Some("map")) => Some(EntryClass::POLICY_CONTROL),
        ("document", Some("retention")) if sub2 == Some("activate") => {
            Some(EntryClass::POLICY_CONTROL)
        }
        ("principal", Some("key")) if matches!(sub2, Some("add" | "retire")) => {
            Some(EntryClass::POLICY_CONTROL)
        }
        ("statement", Some("issue")) => Some(EntryClass::ISSUANCE_CONTROL),
        ("hold", Some("place" | "release")) => Some(EntryClass::HOLD_CONTROL),
        (
            "case",
            Some("open" | "determine" | "rehearse" | "approve" | "post" | "disclose" | "close"),
        ) => Some(EntryClass::CASE_CONTROL),
        ("schedule", Some("cancel")) => Some(EntryClass::SCHEDULE_CONTROL),
        ("schedule", Some("recurring")) if matches!(sub2, Some("create" | "cancel")) => {
            Some(EntryClass::SCHEDULE_CONTROL)
        }
        ("schedule", Some("asset")) if sub2 == Some("create") => Some(EntryClass::SCHEMA_CONTROL),
        ("scenario", Some("open" | "discard")) => Some(EntryClass::SCENARIO_CONTROL),
        ("engagement", Some("open" | "file" | "complete" | "carry-forward")) => {
            Some(EntryClass::ENGAGEMENT_CONTROL)
        }
        ("close", Some("start" | "step" | "run")) => Some(EntryClass::CLOSE_CONTROL),
        _ => None,
    }
}

/// Each `[[bound]]` rule's ops as `fa_policy::Op`s, resolved once. A rule
/// naming an op this build lacks resolves to `None`: its command is refused,
/// never admitted on a partial set.
fn bound_rule_ops() -> &'static [Option<Vec<fa_policy::Op>>] {
    static OPS: std::sync::OnceLock<Vec<Option<Vec<fa_policy::Op>>>> = std::sync::OnceLock::new();
    OPS.get_or_init(|| {
        crate::verbs::registry().map_or_else(
            |_| Vec::new(),
            |reg| {
                reg.bound
                    .iter()
                    .map(|rule| {
                        rule.ops
                            .iter()
                            .map(|name| fa_policy::Op::from_name(name))
                            .collect()
                    })
                    .collect()
            },
        )
    })
}

/// Whether a concrete command is admissible under `authority` on the
/// launch-bound surface (including dangerous-operation confirmation gating and
/// Agent trunk-monetary restrictions).
pub fn bound_command_admissible(
    reg: &Registry,
    verb: &str,
    args: &Args,
    authority: &LaunchAuthority,
) -> Result<&'static [fa_policy::Op], String> {
    let sub = reg
        .verb(verb)
        .filter(|v| !v.subcommands.is_empty())
        .and_then(|_| args.positional.get(1).map(String::as_str));
    if !period_plan_only(verb, args)
        && !close_task_plan_only(verb, args)
        && !post_plan_only(verb, args)
        && !correction_draft_only(verb, args)
        && !closing_draft_only(verb, args)
        && !revaluation_draft_only(verb, args)
        && !allocation_draft_only(verb, args)
        && !recovery_preview_only(verb, args)
        && !(authority.can_confirm() && confirmed(args))
    {
        for d in reg.dangerous_for(verb, sub) {
            let applies = match &d.condition {
                Condition::Always => true,
                Condition::Grant(op) => {
                    fa_policy::Op::from_name(op).is_some_and(|op| authority.capability().holds(op))
                }
                Condition::Voids | Condition::ExistingCells => false,
            };
            if applies {
                return Err(if authority.can_confirm() {
                    format!(
                        "`{}` requires confirmation with --yes or its reviewed --plan (FA-REF-007)",
                        command_name(verb, sub)
                    )
                } else {
                    format!(
                        "`{}` requires independent confirmation unavailable over MCP (FA-REF-007)",
                        command_name(verb, sub)
                    )
                });
            }
        }
    }
    let Some((required, judged)) = bound_command_rule(verb, args) else {
        return Err(format!(
            "`{}` is not admitted by the launch-bound MCP command surface",
            command_name(verb, sub)
        ));
    };
    for op in required {
        if !authority.capability().holds(*op) {
            return Err(format!(
                "`{}` requires `{op}`, which the launch capability does not hold",
                command_name(verb, sub)
            ));
        }
    }
    if let Err(refusal) = bound_scope_refusal(
        authority.capability(),
        required,
        judged,
        bound_payload_class(verb, args),
        &command_name(verb, sub),
        args,
    ) {
        return Err(format!("{} ({})", refusal.message, refusal.code));
    }
    // The typed documents (fa invoice, bill, receipt, payment) post through
    // fa post's own path, so they are trunk posts like it. So does a
    // reclassification or an external-feed summary.
    let external_feed = verb == "subledger" && sub == Some("feed");
    let is_monetary_trunk_post = matches!(
        verb,
        "post"
            | "dispose"
            | "commit"
            | "reverse"
            | "reclass"
            | "reserve"
            | "resolve"
            | "invoice"
            | "bill"
            | "receipt"
            | "payment"
            | "accrue"
            | "defer"
            | "batch"
            | "post-reserve"
            | "void-reserve"
            | "replace"
    ) || external_feed
        || (matches!(verb, "allocate" | "settle")
            && sub != Some("approve")
            && !args.switch("--approve"));
    // An Agent may rehearse a trunk post (plan §15.3): the kernel admits the
    // dry run and its plan binds the Agent's capability, so no one can commit
    // it. Allocation and settlement plans keep their own planners and
    // remain refused.
    // It may also plan the post into its draft (plan §15.2): a draft record
    // is not a trunk entry, and only a Human holding `approve` promotes it.
    // Or run it in a scenario, which never posts to trunk at all.
    let agent_rehearsal = (matches!(
        verb,
        "post"
            | "reverse"
            | "reclass"
            | "reserve"
            | "resolve"
            | "invoice"
            | "bill"
            | "receipt"
            | "payment"
            | "accrue"
            | "defer"
            | "batch"
            | "post-reserve"
            | "void-reserve"
            | "replace"
    ) || external_feed)
        && (args.switch("--dry-run")
            || args.flag("--draft").is_some()
            || args.flag("--scenario").is_some());
    let agent_correction_review = (verb == "replace"
        || (verb == "reverse" && args.flag("--replace-with").is_some()))
        && (args.switch("--review-only") || args.flag("--review-out").is_some());
    // This mode derives a proposal only after the handler resolves the
    // capability's own open draft. It cannot restore or publish a review.
    let agent_disposal_review = verb == "dispose"
        && authority.capability().branch().is_some()
        && (args.switch("--review-only") || args.flag("--review-out").is_some())
        && args.flag("--review").is_none()
        && args.flag("--digest").is_none()
        && !args.switch("--dry-run")
        && args.flag("--plan-out").is_none();
    if authority.profile() == crate::authority::LaunchProfile::Agent
        && is_monetary_trunk_post
        && !agent_rehearsal
        && !allocation_draft_only(verb, args)
        && !agent_correction_review
        && !agent_disposal_review
    {
        return Err(format!(
            "`{}` writes or plans monetary entries on trunk, which the Agent profile cannot perform (FA-REF-013)",
            command_name(verb, sub)
        ));
    }
    Ok(required)
}

/// Admit the concrete operation before handlers read input files or the
/// book. Legacy facade mutations without a caller capability remain owner
/// operations. Report certificates and derived register caches are metadata,
/// not accounting entries; their actual dangerous rewrites are gated too.
fn admit_bound_command(ctx: &Ctx<'_>, verb: &Verb, args: &Args) -> Result<(), Fail> {
    let Some(authority) = &ctx.authority else {
        return Ok(());
    };
    let sub = args.positional.get(1).map(String::as_str);
    let translated = if verb.name == "query" {
        crate::query::procedure_invocation(args)?
    } else {
        None
    };
    let admission_args = translated.as_ref().unwrap_or(args);
    let Some((required, judged)) = bound_command_rule(&verb.name, args) else {
        return Err(Refusal::new(
            fa_journal::refusal::code::CAPABILITY,
            exit::SAFETY,
            format!(
                "`{}` is not admitted by the launch-bound MCP command surface",
                command_name(&verb.name, sub)
            ),
            "plan §14.2–§14.4; fa-23r (authority before observation)",
            "ask the operator to perform this owner operation; document intake derives provenance grade from the launch capability (fa-vwf), and period lock/reopen can be prepared with --plan-out",
        )
        .into());
    };
    for op in required {
        fa_policy::require(authority.capability(), *op, &command_name(&verb.name, sub))
            .map_err(|denial| {
                let mut refusal = fa_journal::policy::refusal(&denial);
                refusal.fix = "identity and authority are fixed when the server starts; ask the operator to start a server with the profile and operations you need".into();
                Fail::Refusal(refusal)
            })?;
    }
    // A timed daemon uses this admission before recording a command tick.
    // CloseControl publishes only through the direct-write admission path.
    if verb.name == "close"
        && matches!(sub, Some("step" | "run"))
        && !close_task_plan_only(&verb.name, args)
    {
        fa_policy::admit_direct_write(authority.capability())
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    // Certifying these reports retains an immutable certificate. Refuse an
    // unsupported rehearsal prerequisite before opening the book, including
    // the AccessEvent a bound read would otherwise publish on its first open.
    if required.contains(&fa_policy::Op::Produce)
        && (admission_args.switch("--certify")
            || admission_args.flag("--certificate-out").is_some())
    {
        fa_policy::admit_direct_write(authority.capability())
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    let preview_or_branch = admission_args.switch("--dry-run")
        || admission_args.switch("--review-only")
        || admission_args.flag("--review-out").is_some()
        || admission_args.flag("--draft").is_some()
        || admission_args.flag("--scenario").is_some();
    let sub2 = args.positional.get(2).map(String::as_str);
    let direct_trunk_review_or_write = !preview_or_branch
        && ((verb.name == "post" && admission_args.flag("--review").is_some())
            || (verb.name == "close" && matches!(sub, Some("map" | "year-end")))
            || matches!(
                verb.name.as_str(),
                "allocate" | "settle" | "approve" | "dispose" | "depreciate" | "amortize"
            )
            || (verb.name == "fx"
                && (sub == Some("revalue") || (sub == Some("routes") && sub2 == Some("set"))))
            || (verb.name == "chart" && sub == Some("lot-policy") && sub2 == Some("set"))
            || (verb.name == "schedule"
                && matches!(sub, Some("asset" | "recurring"))
                && sub2 == Some("create"))
            || (matches!(verb.name.as_str(), "reverse" | "replace")
                && admission_args.flag("--review").is_some())
            || (verb.name == "event" && sub == Some("record")));
    if direct_trunk_review_or_write {
        fa_policy::admit_direct_write(authority.capability())
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        if !matches!(verb.name.as_str(), "reverse" | "replace")
            && authority.capability().profile() == fa_policy::Profile::Agent
        {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
    }
    if admission_args.flag("--draft").is_some()
        && (matches!(verb.name.as_str(), "depreciate" | "amortize")
            || (verb.name == "fx" && matches!(sub, Some("revalue" | "purchase")))
            || (verb.name == "close" && matches!(sub, Some("stage-fx" | "stage-assets"))))
    {
        fa_policy::admit_direct_write(authority.capability())
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    if verb.name == "finding" && matches!(sub, Some("record" | "review")) {
        fa_policy::admit_direct_write(authority.capability())
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    if verb.name == "commit" && authority.capability().profile() == fa_policy::Profile::Agent {
        return Err(Fail::Refusal(fa_journal::policy::refusal(
            &fa_policy::Denial::AgentOnTrunk,
        )));
    }
    bound_scope_refusal(
        authority.capability(),
        required,
        judged,
        bound_payload_class(&verb.name, args),
        &command_name(&verb.name, sub),
        args,
    )?;
    Ok(())
}

/// What a command does with a host path one of its arguments names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostPath {
    /// A new file the command writes; its leaf may not exist yet.
    Output,
    /// Content a flag reads from the file (`--intent`, `--plan`, `--policy`,
    /// `--audited`, `--file`, `--replace-with`, `--issuer-token`,
    /// `--privilege`).
    Content,
    /// A review event read from the file.
    Review,
    /// An input file of `fa document import run`.
    ImportRun,
    /// An input file: a positional chart, account, party, instrument, entity,
    /// statement, document, certificate, rule or export, a saved-certificate source flag
    /// (`--before-certificate`, `--after-certificate`, `--from-diff`,
    /// `--from-source`, `--aging-certificate`, `--control-certificate`), or a
    /// rule's golden corpus (`--golden`, a file or directory).
    Input,
    /// One of the fixed files read by `verify export ads`.
    AdsMember,
}

/// Every host path a command line names, in argument order within each kind.
/// Both containment checks (a launch-bound session's `--files` root and
/// fad's `--files-root`) walk this one list, so a file argument cannot be
/// confined on one route and read unconfined on the other. Stdin (`-`), a
/// review given as inline hex and a retained `C:<oid>` are not paths and are
/// left out; an output flag is listed whatever its value.
fn host_path_arguments<'a>(
    verb: &str,
    args: &'a Args,
) -> Vec<(&'static str, Cow<'a, str>, HostPath)> {
    let mut paths = Vec::new();
    if verb == "close"
        && let Some(value) = args.flag("--tasks")
        && value != "-"
        && !crate::closing::inline_task_input(value)
    {
        paths.push(("--tasks", value.into(), HostPath::Content));
    }
    for flag in [
        "--plan-out",
        "--certificate-out",
        "--request-out",
        "--out",
        "--output",
        "--workpaper-out",
        "--review-out",
        "--receipt-out",
        "--csv-out",
        "--applications-csv-out",
    ] {
        if let Some(value) = args.flag(flag) {
            paths.push((flag, value.into(), HostPath::Output));
        }
    }
    for flag in [
        "--intent",
        "--from-json",
        "--plan",
        "--policy",
        "--audited",
        "--file",
        "--replace-with",
        "--issuer-token",
        "--privilege",
        "--equity-request",
    ] {
        for value in args.flag_all(flag) {
            if value != "-" {
                paths.push((flag, value.into(), HostPath::Content));
            }
        }
    }
    for flag in [
        "--before-certificate",
        "--after-certificate",
        "--from-diff",
        "--from-source",
        "--aging-certificate",
        "--control-certificate",
        "--golden",
    ] {
        for value in args.flag_all(flag) {
            let digits = value.strip_prefix("C:").unwrap_or(value);
            let retained = digits.len() == 64 && digits.bytes().all(|b| b.is_ascii_hexdigit());
            if value != "-" && !retained {
                paths.push((flag, value.into(), HostPath::Input));
            }
        }
    }
    for value in args.flag_all("--review") {
        let is_hex = !value.is_empty()
            && value.len() % 2 == 0
            && value.bytes().all(|b| b.is_ascii_hexdigit());
        if value != "-" && !is_hex {
            paths.push(("--review", value.into(), HostPath::Review));
        }
    }
    let sub = args.positional.get(1).map(String::as_str);
    let detail = args.positional.get(2).map(String::as_str);
    // Flags that read a host file only under one verb (elsewhere the same
    // spelling names something else, e.g. `capability issue --template`).
    let scoped: &[&'static str] = match (verb, sub, detail) {
        ("subledger", Some("detail" | "feed" | "manifest"), _) => &["--input"],
        ("schedule", Some("recurring"), Some("create")) => &["--template"],
        ("case", Some("rehearse"), _) => &["--certificate"],
        ("checkpoint", Some("witness"), _) => &["--key", "--previous", "--onto"],
        _ => &[],
    };
    for &flag in scoped {
        for value in args.flag_all(flag) {
            if value != "-" {
                paths.push((flag, value.into(), HostPath::Input));
            }
        }
    }
    // A custom calendar's period list (`fa case` uses --periods for period
    // codes, so only book create reads it as a file).
    if verb == "book"
        && sub == Some("create")
        && let Some(value) = args.flag("--periods")
        && value != "-"
    {
        paths.push(("--periods", value.into(), HostPath::Content));
    }
    if (verb, sub, detail) == ("document", Some("import"), Some("run")) {
        for p in args.positional.iter().skip(3) {
            if p != "-" {
                paths.push(("file", p.as_str().into(), HostPath::ImportRun));
            }
        }
    }
    let input = match (verb, sub) {
        ("bank", Some("import")) if args.positional.len() == 4 => args.positional.get(3),
        ("chart" | "bank", Some("import"))
        | ("document", Some("add"))
        | ("chart", Some("open"))
        | ("party" | "instrument" | "entity", Some("add"))
        | ("entity", Some("acquisition-allocation"))
        | ("certificate", Some("status"))
        | ("finding", Some("replay"))
        // A Canon rule's source (fa-c34).
        | ("rule", Some("check" | "propose" | "eval" | "backtest" | "test")) => {
            args.positional.get(2)
        }
        ("replay", _) => args.positional.get(1),
        ("verify", Some("export")) => args.positional.get(3),
        _ => None,
    };
    if let Some(input) = input {
        let digits = input.strip_prefix("C:").unwrap_or(input);
        let retained = matches!(verb, "replay" | "certificate")
            && digits.len() == 64
            && digits.bytes().all(|byte| byte.is_ascii_hexdigit());
        if input != "-" && !retained {
            if (verb, sub, detail) == ("verify", Some("export"), Some("ads")) {
                for name in crate::export::ADS_FILES {
                    paths.push((
                        "ADS package file",
                        format!("{input}/{name}").into(),
                        HostPath::AdsMember,
                    ));
                }
            } else {
                paths.push(("file", input.as_str().into(), HostPath::Input));
            }
        }
    }
    paths
}

/// Bound hosts receive content through forwarded stdin unless launched with an
/// explicit `--files <dir>` containment root. Caller paths outside `--files`
/// never become host reads or writes; the configured book and keys are
/// separate, trusted launch inputs.
fn admit_bound_files(ctx: &Ctx<'_>, verb: &Verb, args: &Args) -> Result<(), Fail> {
    let Some(authority) = &ctx.authority else {
        return Ok(());
    };
    let check_path = |argument: &str, value: &str, allow_missing_leaf: bool, fix: &str| {
        if authority.files().is_none() {
            return Err(usage(
                format!("{argument} cannot name a host filesystem path in a launch-bound request"),
                fix,
            ));
        }
        authority
            .resolve_in_files_root(value, allow_missing_leaf)
            .map(|_| ())
            .map_err(|reason| {
                usage(
                    format!("{argument} path `{value}` is outside the launch --files root: {reason}"),
                    "paths must stay within the launch --files root without `..`, symlinks, or absolute paths (fa-yha)",
                )
            })
    };
    for (argument, value, kind) in host_path_arguments(&verb.name, args) {
        let fix = match kind {
            HostPath::Output => {
                "use --dry-run for inline plan bytes, --review-only for inline review bytes, or --certify for a retained certificate; MCP accepts no output paths (fa-yha)"
            }
            HostPath::Content => {
                "forward the complete content on stdin with -; MCP takes the inline intent, plan, or policy property, never a file path (fa-yha)"
            }
            HostPath::Review => {
                "pass the review event's complete bytes hex string in review, or forward it on stdin with -; MCP accepts no host file paths (fa-yha)"
            }
            HostPath::ImportRun => {
                "forward the complete input on stdin with -; MCP accepts no host file paths (fa-yha)"
            }
            HostPath::Input => {
                "forward the complete input on stdin with -; report replay also accepts a retained C:<oid>. MCP uses inline chart, text, or certificate properties (fa-yha)"
            }
            HostPath::AdsMember => "place the ADS package under a configured --files root (fa-yha)",
        };
        check_path(argument, &value, kind == HostPath::Output, fix)?;
    }
    Ok(())
}

/// Commands routed through `fad` may only read or write host files inside the
/// daemon's configured `--files-root <dir>` containment directory (excluding
/// the book directory itself), or use forwarded stdin (`-`) / inline bytes (`fa-udti`).
fn admit_daemon_files(ctx: &Ctx<'_>, verb: &Verb, args: &Args) -> Result<(), Fail> {
    let Some(daemon_files) = &ctx.daemon_files else {
        return Ok(());
    };
    if args.flag("--keys").is_some() {
        return Err(usage(
            "--keys is set when fad starts; a command routed through fad cannot replace the daemon's key material",
            "restart fad with --keys <file>, or run with --via direct",
        ));
    }
    let check_path = |argument: &str, value: &str, allow_missing_leaf: bool, fix: &str| {
        let Some(root) = &daemon_files.files_root else {
            return Err(usage(
                format!(
                    "{argument} cannot name a host filesystem path (`{value}`) when fad serves without --files-root"
                ),
                format!(
                    "{fix}; or start the daemon with `fad serve --book <dir> --files-root <dir>` (fa-udti)"
                ),
            ));
        };
        let path_obj = Path::new(value);
        let has_parent_dir = path_obj
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir));
        let candidate = if path_obj.is_relative() && !has_parent_dir {
            ctx.files.cwd.as_ref().map_or_else(
                || value.to_string(),
                |base| base.join(path_obj).to_string_lossy().into_owned(),
            )
        } else {
            value.to_string()
        };
        crate::authority::resolve_in_daemon_files_root(
            root,
            &daemon_files.book_dir,
            &candidate,
            allow_missing_leaf,
        )
        .map(|_| ())
        .map_err(|reason| {
            usage(
                format!("{argument} path `{value}` is outside the daemon --files-root: {reason}"),
                "paths over fad must stay within the daemon --files-root without `..`, symlinks, or book-directory access (fa-udti)",
            )
        })
    };
    for (argument, value, kind) in host_path_arguments(&verb.name, args) {
        // An empty output value or `-` asks for the bytes inline on stdout.
        if kind == HostPath::Output && (value.is_empty() || value == "-") {
            continue;
        }
        let fix = match kind {
            HostPath::Output => {
                "omit the output path to receive inline bytes on stdout, or run with --via direct"
            }
            HostPath::Content => "forward the complete content on stdin with -",
            HostPath::Review => {
                "pass the review event's complete bytes hex string in --review, or forward it on stdin with -"
            }
            HostPath::ImportRun => "forward the complete input on stdin with -",
            HostPath::Input => {
                "forward the complete input on stdin with -; report replay also accepts a retained C:<oid>"
            }
            HostPath::AdsMember => "place the ADS package under the daemon's configured files root",
        };
        check_path(argument, &value, kind == HostPath::Output, fix)?;
    }
    Ok(())
}

/// Whether the command line confirms an operation that cannot be undone in
/// practice: `--yes`, or a `--plan` file (whose exact proposal the kernel
/// checks at commit).
pub(crate) fn confirmed(args: &Args) -> bool {
    args.switch("--yes") || args.flag("--plan").is_some()
}

fn quoted_argument(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// The token file is deliberately absent from bound argv and daemon frames.
/// A literal placeholder fails closed until the holder supplies that same file;
/// omitting --token could silently fall back to embedded-owner authority.
fn operator_command(args: &Args, command: &str) -> String {
    let mut command = format!("fa --token '<same-token-file>' {command}");
    for flag in ["--book", "--keys"] {
        if let Some(value) = args.flag(flag) {
            command.push_str(&format!(" {flag} {}", quoted_argument(value)));
        }
    }
    command.push_str(" --json");
    command
}

/// The `--grant` arguments with which `fa commit`, which always holds `post`,
/// rebuilds the capability a plan was admitted under. A plan binds that
/// capability's commitment, so the suggested commit names exactly the planned
/// operations: one missing or one extra is refused as a different capability.
fn commit_grants(planned: &Capability) -> String {
    planned
        .ops()
        .iter()
        .filter(|op| **op != fa::Op::Post)
        .map(|op| format!(" --grant {}", quoted_argument(op.name())))
        .collect()
}

const OPERATOR_PLAN_GUIDANCE: &str = "replace <same-token-file> with the original token file; reuse the same holder capability and forward data.bytes on stdin when --plan is -; attach the required independent approvals";

fn command_name(verb: &str, subcommand: Option<&str>) -> String {
    match subcommand {
        Some(sub) => format!("fa {verb} {sub}"),
        None => format!("fa {verb}"),
    }
}

/// The FA-REF-007 refusal for an unconfirmed dangerous operation: what it
/// is, that nothing was written, and its safe alternative (verbs.toml).
/// A dangerous row's safe-alternative template with this command's target
/// in place of `<code>` / `<name>` (the period, draft or register named on
/// the command line), so the refusal names a command that can be run.
fn safe_for(template: &str, args: &Args) -> String {
    let target = args
        .flag("--period")
        .or_else(|| args.positional.get(2).map(String::as_str));
    match target {
        Some(t) => template.replace("<code>", t).replace("<name>", t),
        None => template.to_string(),
    }
}

fn unconfirmed(d: &Dangerous, args: &Args) -> Fail {
    let when = match &d.condition {
        Condition::Always => String::new(),
        Condition::Grant(op) => format!(" with --grant {op}"),
        Condition::Voids => " voiding a hold".to_string(),
        Condition::ExistingCells => " over cells already materialized".to_string(),
    };
    Fail::Refusal(Refusal::new(
        CONFIRMATION_REQUIRED,
        exit::SAFETY,
        format!(
            "`{}`{when} cannot be undone in practice and was not confirmed; nothing was written",
            command_name(&d.verb, d.subcommand.as_deref())
        ),
        "plan §15.3 (dangerous operations are gated and name a safe alternative) · Appendix D FA-REF-007",
        format!(
            "{}; or, when this is intended, rerun the same command with --yes",
            safe_for(&d.safe, args)
        ),
    )
    .rerun_with(vec!["--yes".to_string()]))
}

fn unconfirmed_bound(d: &Dangerous, args: &Args) -> Fail {
    let alternative = if d.verb == "period"
        && matches!(d.subcommand.as_deref(), Some("lock" | "reopen" | "close"))
    {
        safe_for(
            &format!(
                "prepare the operation with `fa period {} <code> --dry-run`; an independent operator must review and commit it",
                d.subcommand.as_deref().unwrap_or("lock")
            ),
            args,
        )
    } else {
        safe_for(&d.safe, args)
    };
    Refusal::new(
        CONFIRMATION_REQUIRED,
        exit::SAFETY,
        format!("`{}` requires independent confirmation; MCP cannot commit this dangerous operation until confirm_plan is implemented", command_name(&d.verb, d.subcommand.as_deref())),
        "plan §15.3; fa-23r; fa-we7 (typed confirmation plans)",
        alternative,
    ).into()
}

/// The dangerous operations the command line alone shows (verbs.toml
/// `[[dangerous]]`: `always`, `grant:<op>`) are refused unless confirmed,
/// before the handler opens the book. A confirmation on a command with no
/// dangerous row is a warning, never a silent no-op.
fn gate_from_argv(
    out: &Out,
    reg: &Registry,
    verb: &Verb,
    args: &Args,
    authority: Option<&LaunchAuthority>,
) -> Result<(), Fail> {
    let sub = if verb.subcommands.is_empty() {
        None
    } else {
        args.positional.get(1).map(String::as_str)
    };
    let mut rows = reg.dangerous_for(&verb.name, sub).peekable();
    // Planning commits nothing: the commit from the plan is what confirms.
    if period_plan_only(&verb.name, args)
        || close_task_plan_only(&verb.name, args)
        || post_plan_only(&verb.name, args)
        || correction_draft_only(&verb.name, args)
        || closing_draft_only(&verb.name, args)
        || revaluation_draft_only(&verb.name, args)
        || allocation_draft_only(&verb.name, args)
        || recovery_preview_only(&verb.name, args)
    {
        return Ok(());
    }
    if out.can_confirm() && confirmed(args) {
        // `--plan` is a file argument wherever it appears; only a bare
        // `--yes` can confirm nothing.
        if rows.peek().is_none() && args.switch("--yes") {
            out.warn(format!(
                "--yes confirms nothing here: `{}` is not an operation that needs confirmation",
                command_name(&verb.name, sub)
            ));
        }
        return Ok(());
    }
    for d in rows {
        let applies = match &d.condition {
            Condition::Always => true,
            Condition::Grant(op) => match authority {
                Some(authority) => {
                    fa_policy::Op::from_name(op).is_some_and(|op| authority.capability().holds(op))
                }
                None => args.flag_all("--grant").contains(&op.as_str()),
            },
            Condition::Voids | Condition::ExistingCells => false,
        };
        if applies {
            return Err(if out.can_confirm() {
                unconfirmed(d, args)
            } else {
                unconfirmed_bound(d, args)
            });
        }
    }
    Ok(())
}

/// A handler-decided dangerous operation (`disposition:voids`,
/// `existing-cells`) that applies: refused unless confirmed, before any
/// write. A handler gating an operation verbs.toml does not list is a
/// parity defect.
pub(crate) fn gate(
    out: &Out,
    args: &Args,
    verb: &str,
    subcommand: Option<&str>,
    condition: &Condition,
) -> Result<(), Fail> {
    if (out.can_confirm() && confirmed(args)) || post_plan_only(verb, args) {
        return Ok(());
    }
    let reg = registry()?;
    match reg
        .dangerous_for(verb, subcommand)
        .find(|d| d.condition == *condition)
    {
        Some(d) => Err(if out.can_confirm() {
            unconfirmed(d, args)
        } else {
            unconfirmed_bound(d, args)
        }),
        None => Err(Fail::Internal(format!(
            "`{}` gates `{}`, which verbs.toml [[dangerous]] does not list",
            command_name(verb, subcommand),
            condition.text()
        ))),
    }
}

/// Every supplied flag must be global or belong to the verb (verbs.toml).
fn check_flags(reg: &Registry, verb: Option<&Verb>, args: &Args) -> Result<(), Fail> {
    let supplied = args.flags.keys().chain(args.switches.iter());
    for flag in supplied {
        let global = reg.global.flags.contains(flag) || reg.global.switches.contains(flag);
        if global || verb.is_some_and(|v| v.accepts(flag)) {
            continue;
        }
        return Err(match verb {
            None => usage(
                format!("{flag} needs a command"),
                "fa --help lists the commands; e.g. fa tb --period FY2026-P03 --book <dir>",
            ),
            Some(v) => usage(
                format!("{flag} is not a flag of `fa {}`", v.name),
                if v.flags.is_empty() && v.switches.is_empty() {
                    format!(
                        "`fa {}` takes only the global flags; see `fa {} --help`",
                        v.name, v.name
                    )
                } else {
                    format!(
                        "flags of `fa {}`: {}; see `fa {} --help`",
                        v.name,
                        v.flags
                            .iter()
                            .chain(&v.switches)
                            .map(String::as_str)
                            .collect::<Vec<_>>()
                            .join(", "),
                        v.name
                    )
                },
            ),
        });
    }
    Ok(())
}

/// A subcommand the registry admitted but this handler does not implement:
/// a parity defect between verbs.toml and the binary, never a usage error.
pub(crate) fn unhandled(verb: &str, sub: Option<&str>) -> Fail {
    Fail::Internal(format!(
        "registered subcommand `{verb} {}` has no handler in this build",
        sub.unwrap_or("")
    ))
}

// ---------------------------------------------------------------------------
// Docs
// ---------------------------------------------------------------------------

/// Where bare `fa` stands (plan §15.3): the book this invocation would use
/// (`--book`, else FA_BOOK, else the working directory when it is a book)
/// and whether a fad serves it. Nothing is opened and no lease is taken: the
/// book is a directory probe, the daemon its lease file and one status call.
struct Here {
    /// The named directory, or the working directory when it is a book.
    book: Option<PathBuf>,
    /// serving | absent | not answering; null when `book` is not a book
    /// directory (genesis created no store there).
    daemon: Option<&'static str>,
}

fn here(args: &Args, cwd: Option<&Path>, reg: &Registry) -> Here {
    use crate::lease::Lease;
    // `cwd` is the client's directory over fad; `None` is this process's.
    let here_dir = cwd
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok());
    let book = named_book(args, cwd).or_else(|| here_dir.filter(|dir| Lease::is_book_dir(dir)));
    let daemon = book
        .as_deref()
        .filter(|dir| Lease::is_book_dir(dir))
        .map(|dir| {
            if Lease::holder(dir, &reg.daemon.lease).is_none() {
                return "absent";
            }
            let status = crate::wire::Request {
                op: crate::wire::Op::Status,
                argv: vec!["--json".to_string()],
                cwd: None,
                stdin: None,
                token: None,
            };
            match crate::client::call(&dir.join(&reg.daemon.socket), &status, &reg.daemon) {
                Ok(_) => "serving",
                Err(_) => "not answering",
            }
        });
    Here { book, daemon }
}

impl Here {
    fn text(&self) -> String {
        match (&self.book, self.daemon) {
            (Some(dir), Some(daemon)) => {
                let dir = dir.display();
                let fad = match daemon {
                    "serving" => "a fad serves it: commands route through it".to_string(),
                    "absent" => "no fad serves it: commands open it directly".to_string(),
                    _ => format!(
                        "its fad lease is held but no fad answers: fad status --book {dir} --json"
                    ),
                };
                format!(
                    "here\n  book {dir} ({fad})\n  \
                     fa triage --book {dir} --json   (state and what needs attention)\n  \
                     fa next --book {dir} --json   (the most urgent step)\n  \
                     fa doctor --book {dir} --json   (every health check and its fix)\n  \
                     fa period list --book {dir} --json\n  \
                     fa capabilities --json\n\n"
                )
            }
            (Some(dir), None) => format!(
                "here\n  {} is not a book: fa book create --book <dir> --name \"My Co\" makes one\n\n",
                dir.display()
            ),
            (None, _) => "here\n  no book: pass --book <dir> or set FA_BOOK (the working directory is not a book)\n\n"
                .to_string(),
        }
    }
}

fn triage_text() -> String {
    format!(
        "fa {VERSION} — FrankenAccounting\n\
         A double-entry, evidence-native ledger on FrankenGraphDB. Agents: add --json to any command.\n\n\
         start here\n  \
         fa book create --book <dir> --name \"My Co\" [--base-unit USD]\n  \
         fa chart import <chart.json> --book <dir>\n  \
         fa period create --fiscal-year 2026 --book <dir>; fa period open FY2026-P03 --book <dir>\n  \
         fa post --intent entry.json --book <dir> --json\n  \
         fa reserve --intent hold.json --book <dir> --json; fa resolve --intent res.json --book <dir> --json\n  \
         fa tb --period FY2026-P03 --book <dir> --json\n  \
         fa explain balance 1000 --period FY2026-P03 --book <dir> --json\n  \
         fa verify registers --period FY2026-P03 --book <dir>\n\n\
         discover\n  \
         fa capabilities --json · fa robot-docs guide|exit-codes|examples|schema · fa --help · fa <command> --help\n\n\
         exit codes: 0 ok · 2 usage · 3 accounting-law refusal · 4 environment · 5 foundation · 6 conflict · 7 safety · 8 verification (never 1)\n"
    )
}

/// The command list (`verb` = None) or one verb's usage, from verbs.toml.
fn help_text(reg: &Registry, verb: Option<&Verb>) -> String {
    let mut text = String::new();
    match verb {
        None => {
            text.push_str(&triage_text());
            text.push_str("\ncommands\n");
            for v in &reg.verbs {
                for line in &v.usage {
                    text.push_str(&format!("  {line}\n"));
                }
            }
            if !reg.aliases.is_empty() {
                text.push_str("\naliases\n");
                for a in &reg.aliases {
                    text.push_str(&format!("  {} = {}\n", a.name, a.expands.join(" ")));
                }
            }
        }
        Some(v) => {
            text.push_str(&format!("fa {} — {}\n\nusage\n", v.name, v.summary));
            for line in &v.usage {
                text.push_str(&format!("  fa {line}\n"));
            }
            if !v.flags.is_empty() || !v.switches.is_empty() {
                text.push_str(&format!(
                    "\nflags\n  {}\n",
                    v.flags
                        .iter()
                        .chain(&v.switches)
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(" · ")
                ));
            }
            let exits: Vec<String> = v.exits.iter().map(u8::to_string).collect();
            text.push_str(&format!(
                "\nevents (--json)\n  {}\nexits\n  {}\nexample\n  {}\n",
                v.events.join(" · "),
                exits.join(" · "),
                v.example
            ));
        }
    }
    text.push_str(&format!("\nglobal flags\n  {}\n", reg.global.usage));
    text
}

fn emit_help(out: &Out, reg: &Registry, verb: Option<&Verb>) -> Result<(), Fail> {
    let text = help_text(reg, verb);
    out.event(
        "help",
        vec![
            ("verb", verb.map_or(Json::Null, |v| s(&v.name))),
            ("text", s(&text)),
        ],
        text.trim_end(),
    );
    Ok(())
}

fn help_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let reg = registry()?;
    match args.positional.get(1) {
        None => emit_help(out, reg, None),
        Some(word) => {
            let words = reg.expand_alias(args.positional.get(1..).unwrap_or_default());
            let name = words.first().unwrap_or(word);
            match reg.verb(name) {
                Some(v) => emit_help(out, reg, Some(v)),
                None => Err(usage(
                    format!("no command `{word}`"),
                    match nearest(
                        word,
                        &reg.verbs
                            .iter()
                            .map(|v| v.name.as_str())
                            .collect::<Vec<_>>(),
                    ) {
                        Some(n) => format!("fa help {n}"),
                        None => "fa help".to_string(),
                    },
                )),
            }
        }
    }
}

fn capabilities_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let reg = registry()?;
    let bound_cap = ctx.capability(args, &[])?;
    let commitment = bound_cap
        .commitment()
        .map_err(|e| Fail::Internal(format!("capability commitment: {e}")))?;
    let exits = fa_registry::ExitCodes::embedded().map_err(BookError::Registry)?;
    let codes: Vec<Json> = exits
        .rows
        .iter()
        .map(|r| {
            obj(vec![
                ("code", Json::Int(i128::from(r.code))),
                ("name", s(&r.name)),
                ("meaning", s(&r.meaning)),
            ])
        })
        .collect();
    let classes = fa_registry::EntryClasses::embedded().map_err(BookError::Registry)?;
    let class_names: Vec<Json> = classes.rows.iter().map(|c| s(&c.name)).collect();
    let invariants =
        fa_registry::invariants::Invariants::embedded().map_err(BookError::Registry)?;
    let op_costs = fa_registry::g0::OperationCosts::embedded().map_err(BookError::Registry)?;
    let slo = fa_registry::g0::SloRegistry::embedded(&op_costs).map_err(BookError::Registry)?;
    let fields = vec![
        ("version", s(VERSION)),
        (
            "verbs",
            Json::Arr(reg.verbs.iter().map(|v| s(&v.name)).collect()),
        ),
        (
            "aliases",
            Json::Arr(
                reg.aliases
                    .iter()
                    .map(|a| {
                        obj(vec![
                            ("name", s(&a.name)),
                            ("expands", s(a.expands.join(" "))),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("exit_codes", Json::Arr(codes)),
        ("entry_classes", Json::Arr(class_names)),
        (
            "robot_mode",
            obj(vec![
                ("flag", s("--json")),
                ("envelope", s(&reg.envelope.description)),
                ("schema", s("fa robot-docs schema [<event>] --json")),
            ]),
        ),
        ("stdout", s("data")),
        ("stderr", s("diagnostics")),
        ("tui", Json::Bool(false)),
        (
            "capability",
            capability_model(ctx.authority.as_ref(), &commitment)?,
        ),
        (
            "dangerous",
            Json::Arr(
                reg.dangerous
                    .iter()
                    .map(|d| {
                        obj(vec![
                            ("verb", s(&d.verb)),
                            ("subcommand", d.subcommand.as_ref().map_or(Json::Null, s)),
                            ("condition", s(d.condition.text())),
                            ("safe", s(&d.safe)),
                        ])
                    })
                    .collect(),
            ),
        ),
        // The invariant clauses this build enforces (fa-37f, MaroonSquirrel
        // 3229): `live` have a running checker; `gate_g1` is Gate G1's set.
        (
            "invariants",
            obj(vec![
                (
                    "live",
                    Json::Arr(invariants.live_clause_ids().iter().map(s).collect()),
                ),
                (
                    "gate_g1",
                    Json::Arr(invariants.gate_g1.iter().map(s).collect()),
                ),
            ]),
        ),
        (
            "slo_manifests",
            Json::Arr(slo.activated_manifest_ids().iter().map(s).collect()),
        ),
        // Every registered Lantern procedure with the claim class of its
        // output (doctrine 12, fa-vpk); `fa procedure list` has the full rows.
        (
            "procedures",
            Json::Arr(
                fa_lantern::catalog::registered()
                    .map_err(|e| Fail::Internal(format!("procedure registry: {e}")))?
                    .iter()
                    .map(|row| {
                        obj(vec![
                            ("id", s(&row.id)),
                            ("version", Json::Int(i128::from(row.version))),
                            ("claim", s(row.claim.name())),
                            ("summary", s(&row.summary)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ];

    if out.json {
        out.event("capabilities", fields, "");
    } else {
        out.line(obj(fields).render());
    }
    Ok(())
}

/// The capability model this build enforces (plan §14.2, §14.4; fa-policy):
/// the closed op vocabulary, the profiles and the ops each can never hold,
/// the caveats' semantics, and the embedded posture's binding.
fn capability_model(
    authority: Option<&LaunchAuthority>,
    commitment: &[u8; 32],
) -> Result<Json, Fail> {
    let steward = fa_journal::policy::steward().map_err(BookError::Kernel)?;
    let names = |ops: &[fa_policy::Op]| Json::Arr(ops.iter().map(|o| s(o.name())).collect());
    Ok(obj(vec![
        ("ops", names(&fa_policy::Op::ALL)),
        (
            "profiles",
            Json::Arr(
                fa_policy::Profile::ALL
                    .iter()
                    .map(|p| {
                        obj(vec![
                            ("name", s(p.name())),
                            ("forbidden_ops", names(p.forbidden_ops())),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "ceilings",
            s(
                "amount <= A bounds every leg's mantissa in its unit; a ceiling-bearing capability admits only the units it bounds (FA-REF-015)",
            ),
        ),
        (
            "expiry",
            s(
                "a declared CommitSeq bound: admitted iff the book head at admission is below expires_at (FA-REF-014)",
            ),
        ),
        (
            "agent_trunk",
            s(
                "an Agent-profile capability never writes trunk (FA-REF-013); it may rehearse post, reverse, reserve and resolve with --dry-run (plan §15.3), and that plan commits for no one; drafts land with the branch slice",
            ),
        ),
        (
            "binding",
            obj(vec![
                ("commitment", s(hex(commitment))),
                (
                    "flags",
                    Json::Arr(if authority.is_some() {
                        Vec::new()
                    } else {
                        vec![s("--as <principal>"), s("--grant <op>")]
                    }),
                ),
                (
                    "posture",
                    s(match authority {
                        Some(authority) if authority.issued().is_some() => "issued-token",
                        Some(_) => "mcp-launch-config",
                        None => "embedded-owner",
                    }),
                ),
                (
                    "profile",
                    s(authority
                        .map_or(fa_policy::Profile::Human, |a| a.capability().profile())
                        .name()),
                ),
                (
                    "ceilings",
                    Json::Arr(authority.map_or_else(Vec::new, |authority| {
                        authority
                            .capability()
                            .ceilings()
                            .iter()
                            .map(|(unit, max)| s(format!("unit_id={}, max_mantissa={max}", unit.0)))
                            .collect()
                    })),
                ),
                (
                    "expires_at",
                    authority
                        .and_then(|authority| authority.capability().expires_at())
                        .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
                ),
                (
                    "trust_boundary",
                    s(if authority.is_some_and(LaunchAuthority::can_confirm) {
                        "The presented Human operator token fixes the principal, exact operations and caveats. The kernel checks current issuance, revocation and expiry. --yes or a reviewed --plan can confirm an admitted command, but cannot add rights or replace identity, book, keys or file containment. MCP rejects this operator token; tokens within its ceiling retain the restricted MCP posture on every route."
                    } else if authority.is_some() {
                        "MCP binds one capability from trusted operator launch configuration: fixed principal, profile, operations, book and key path. Requests cannot choose identity, grants, confirmation or daemon routing. Launch configuration does not authenticate the operator; issued tokens and authenticated daemon sessions remain fa-v62/fa-r3q. The envelope lists this session's actual launch template and ops."
                    } else {
                        "embedded-owner posture: the calling process supplies --as and self-issues Human-profile operations per command with --grant, without ceilings or expiry. The fad argv route has the same owner posture for a same-uid peer; a request carrying an issued token (fa --token) is bound to that token's principal and journaled capability instead. MCP uses a separate launch binding: a launch-config session refuses the daemon route, a --token session presents its token to fad. The kernel evaluates supplied authority; it does not authenticate the operator."
                    }),
                ),
            ]),
        ),
        ("policy_oid", s(hex(&steward.policy_oid))),
    ]))
}

fn robot_docs_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let topic = args.positional.get(1);
    let text = match topic.map(String::as_str) {
        Some("exit-codes") => {
            let exits = fa_registry::ExitCodes::embedded().map_err(BookError::Registry)?;
            exits
                .rows
                .iter()
                .map(|r| format!("{} {:<13} {}\n", r.code, r.name, r.meaning))
                .collect()
        }
        Some("guide") => GUIDE.to_string(),
        Some("examples") => EXAMPLES.to_string(),
        Some("schema") => return robot_schema(out, registry()?, args.positional.get(2)),
        _ => return Err(unhandled("robot-docs", topic.map(String::as_str))),
    };
    let text = match &ctx.authority {
        Some(authority) if authority.can_confirm() => format!(
            "This command is bound to Human operator `{}` under its issued token, with exact ops [{}]. Identity and grants cannot be overridden. --yes or a reviewed --plan confirms an admitted operation; scope, current issuance, expiry, revocation and independent approvals still apply. Direct and daemon commands use the same token, and file paths remain confined. MCP cannot bind this operator token.\n\n{}",
            authority.principal(),
            authority
                .capability()
                .ops()
                .iter()
                .map(|op| op.name())
                .collect::<Vec<_>>()
                .join(", "),
            text
        ),
        Some(authority) => format!(
            "This MCP server is bound at launch to principal `{}` under the `{}` template, with ops [{}]. Tool requests cannot override identity, grants, confirmation, book or keys. Dangerous commits require independent operator review until confirm_plan is available. The current daemon route cannot carry this authority and is refused. Launch configuration trusts the operator; it is not operator authentication. CLI --as/--grant/--yes examples below describe the operator's embedded-owner command line.\n\n{}",
            authority.principal(),
            authority.profile().name(),
            authority
                .capability()
                .ops()
                .iter()
                .map(|op| op.name())
                .collect::<Vec<_>>()
                .join(", "),
            text
        ),
        None => text,
    };
    out.event(
        "robot_docs",
        vec![
            ("topic", s(topic.map_or("", String::as_str))),
            ("text", s(&text)),
        ],
        text.trim_end(),
    );
    Ok(())
}

fn field_docs(fields: &[verbs::Field]) -> Json {
    Json::Arr(
        fields
            .iter()
            .map(|f| obj(vec![("name", s(&f.name)), ("type", s(&f.type_text))]))
            .collect(),
    )
}

/// `fa robot-docs schema [<name>]`: the envelope and every event (with the
/// shapes they reference), or one event or shape — printed from verbs.toml.
fn robot_schema(out: &Out, reg: &Registry, name: Option<&String>) -> Result<(), Fail> {
    let (events, shapes): (Vec<&verbs::Schema>, Vec<&verbs::Schema>) = match name {
        None => (reg.events.iter().collect(), reg.shapes.iter().collect()),
        Some(n) => match (reg.event(n), reg.shape(n)) {
            (Some(e), _) => (vec![e], reg.closure(&[e])),
            (None, Some(sh)) => {
                let mut shapes = vec![sh];
                shapes.extend(reg.closure(&[sh]));
                (Vec::new(), shapes)
            }
            (None, None) => {
                let mut known: Vec<&str> = reg.events.iter().map(|e| e.name.as_str()).collect();
                known.extend(reg.shapes.iter().map(|s| s.name.as_str()));
                return Err(usage(
                    format!("no event or shape `{n}` in the robot schema"),
                    match nearest(n, &known) {
                        Some(k) => format!("fa robot-docs schema {k}"),
                        None => "fa robot-docs schema (lists every event)".to_string(),
                    },
                ));
            }
        },
    };
    if out.json {
        out.event(
            "robot_schema",
            vec![
                (
                    "envelope",
                    obj(vec![
                        ("discriminator", s(&reg.envelope.discriminator)),
                        ("version", Json::Int(reg.envelope.version)),
                        ("fields", field_docs(&reg.envelope.fields)),
                        (
                            "frames",
                            Json::Arr(reg.envelope.frames.iter().map(s).collect()),
                        ),
                        ("description", s(&reg.envelope.description)),
                        (
                            "types",
                            Json::Arr(verbs::TYPES.iter().map(|t| s(*t)).collect()),
                        ),
                    ]),
                ),
                (
                    "events",
                    Json::Arr(
                        events
                            .iter()
                            .map(|e| {
                                obj(vec![
                                    ("name", s(&e.name)),
                                    ("doc", s(&e.doc)),
                                    ("book", Json::Bool(e.book)),
                                    (
                                        "verbs",
                                        Json::Arr(
                                            reg.emitters(&e.name).into_iter().map(s).collect(),
                                        ),
                                    ),
                                    ("fields", field_docs(&e.fields)),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "shapes",
                    Json::Arr(
                        shapes
                            .iter()
                            .map(|sh| {
                                obj(vec![
                                    ("name", s(&sh.name)),
                                    ("doc", s(&sh.doc)),
                                    ("fields", field_docs(&sh.fields)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ],
            "",
        );
        return Ok(());
    }
    if name.is_none() {
        out.line(format!(
            "envelope\n  {}\n  discriminator: `{}`\n  types: {}\n",
            reg.envelope.description,
            reg.envelope.discriminator,
            verbs::TYPES.join(" · ")
        ));
    }
    for e in &events {
        let emitters = reg.emitters(&e.name);
        out.line(format!(
            "event {} ({}) — {}",
            e.name,
            if emitters.is_empty() {
                "any command".to_string()
            } else {
                emitters.join(", ")
            },
            e.doc
        ));
        for f in &e.fields {
            out.line(format!("  {}: {}", f.name, f.type_text));
        }
    }
    for sh in &shapes {
        out.line(format!("shape {} — {}", sh.name, sh.doc));
        for f in &sh.fields {
            out.line(format!("  {}: {}", f.name, f.type_text));
        }
    }
    Ok(())
}

const GUIDE: &str = "fa robot-docs guide\n\
\n\
1. Every command accepts --json (or --format json|toon|text). Parse --json stdout line by line; each line is one JSON object {v, event, book, coordinate, data, certificate, authority, warnings, next_actions}: `event` names the schema of `data`; `book` and `coordinate` say which book and (branch, known_at, effective) the line describes; `authority` declares the actual execution binding; `next_actions` are the commands usually run next (add the same --book in the owner's CLI). Prefer `--format toon` on tabular read verbs (`tb`, `open-items`, `gl`, `chart list`, `period list`, `explain balance`, `statement`) when feeding large register, open-item, or trial-balance tables into an agent context window: TOON v3.0 encodes uniform object arrays as compact `rows[N]{f1,f2,...}:` tables while keeping every amount an exact string with its unit.\n\
2. Read the exit code before the output: 0 success (empty results are 0), 2 usage, 3 accounting-law refusal, 4 environment, 5 foundation/I-O, 6 conflict (retry with a fresh read), 7 safety block (period law, capability, an unconfirmed dangerous operation), 8 verification failure. 1 is never emitted.\n\
3. Every non-zero exit is exactly one `error` line: data {class, exit, refusal_id, message, cite, fix, detail, refusal}. `refusal_id` (FA-REF-nnn) is the refusal catalog code when one applies, and `refusal` is then its Appendix D object: `where` (leg, account, period …), `why` (law, policy or matrix cell), `fix.argv` (a command that parses against the registry, when the fix names one), `fix.or_field_change` (the field and the values it admits). Do the `fix`; do not invent a leg, a date, or an approval. FA-REF-007 means the operation cannot be undone in practice: its fix names the safe alternative; add --yes only when the operation is intended (`fa capabilities --json` lists them under `dangerous`).\n\
4. Amounts are strings with the unit: \"1500.00 USD\". Never floats. Dates are civil YYYY-MM-DD; recorded time is assigned by the journal, never supplied.\n\
5. Corrections are new entries that cite the original; nothing is edited in place. Reversal is live. A corrected Replacement posts only as a pair with its Reversal (`fa reverse <vid> --reason <name> --replace-with <file>`); a standalone Replacement is FA-REF-160. A Reclassification moves part of an entry to another account (`fa reclass <vid> --from <account> --to <account> --amount \"<amount>\" --reason <name>`; FA-REF-185 when it moves more than the target's legs have left). A PriorPeriodAdjustment, a Revision or a Restatement posts only as an approved restatement case's entry (`fa case post <case>`), FA-REF-178 otherwise; a Revision or Restatement case plans each entry in its scenario with `revises` or `restates` naming the posting it corrects and the delta legs. A Restatement's two approvers share no session lineage: neither's capability was issued, directly or further up the chain, by the other or by a preparer of the case.\n\
6. Idempotency: every intent carries idempotency_key; resubmitting returns the recorded outcome (event \"recorded\"), never a duplicate.\n\
7. Posting into a non-Open period is decided by the admissibility matrix; the refusal cites the (class, state) cell and names the admissible class or capability.\n\
8. Two-phase: `fa reserve` posts a Pending (amounts in the pending columns, never posted); `fa resolve` names it with `resolves` and either posts a sub-vector (`legs`, each drawn from one hold leg — same account and side, at most the reserved amount; add `source_ordinal` when the hold has several such legs) or voids it (`disposition: \"voids\"`). The rest of the hold is released either way. One resolution per hold: a second is exit 6 (FA-REF-062); resolving a non-hold is FA-REF-060.\n\
9. Explain before you trust: `fa explain balance <account> --period <code> --json` returns the account's register cells, the fold digest they belong to, every contributing leg with its entry and recorded_at, and the cells' known-at history; the legs re-add to the cells exactly. Add --as-known-at <seq> to see what was known then.\n\
10. Schemas: `fa robot-docs schema --json` lists every event and its fields (generated from registries/verbs.toml); `fa robot-docs schema <event>` prints one. `fa <command> --help` prints that command's usage, flags, events and exits.\n\
11. Application: a leg may carry `settles: [{entry, ordinal, amount}]` to apply itself to an open item — the opposite side on the same account and unit, at most the item's open amount (FA-REF-072 names what is open). `fa open-items --account <code>` lists items with their applications. Reversing a receipt reopens the invoice (its applications are undone, never re-entered); an invoice with live applications cannot be reversed until its receipts are (FA-REF-073).\n\
12. Corrections require a registered reason: `fa reverse <vid> --reason WrongAccount --json` derives the opposite legs and retains the target's date by default; --effective selects an explicit same-or-later admissible period. A Reversal passed to `fa post` likewise carries `reason`, for example \"WrongAmount\". `fa entry show <reversal vid> --json` reports the immutable supersession and its reason. Other requires a description; no reason code proves the explanation true.\n\
13. Retain a report for replay: `fa tb --period FY2026-P03 --certify --json`, `fa explain balance 1000 --period FY2026-P03 --certify --json`, and `fa open-items --account 1000 --certify --json` retain the report's certificate in the book. Each emits its original report event followed by report_certificate, binding the selector, known-at, historical account metadata and native history. `fa replay C:<oid> --json` reproduces the original report, and `fa certificate status C:<oid> --json` names later relevant entries without changing it. --certificate-out report.cert also writes a new external copy, never overwriting one. File and complete inline hex remain accepted; MCP accepts the returned oid or bytes as certificate. Certification writes metadata, never accounting entries; uncertified reads do not write. Scope is fa-fold-over-prefix with embedded-owner authority.\n\
14. Rehearse an entry before writing: add --dry-run to post, reverse, reserve or resolve. The actual posting laws run, their staged transaction is aborted, and one plan event returns the exact sealed proposal, native effects digest, snapshot and complete canonical bytes. --plan-out <new-file> saves a private binary copy without replacing a file. Review it, then `fa commit --plan <file|-> --json` with the same owner --as and --grant; stdin accepts the bytes hex string. MCP uses fa_post_commit_plan with plan set to that string and keeps its launch-bound capability unchanged: ordinary Preparer plans can commit, Agent trunk posting still refuses, and dangerous void commits remain unavailable until separate confirmation exists. A first commit atomically retains its graph Certificate and CITES edge; an exact retry returns plan_committed with already_recorded=true. Any intervening book publication invalidates this first same-snapshot plan and requires another dry run. --balancing works with --dry-run, --draft and --scenario: the request is retained and the preview shows its exact admitted amount; drafts retain the reviewed effects and refuse changed amounts on promotion. Planning collects no new approvals. A dry-run void releases nothing; the owner explicitly confirms its exact artifact, while MCP must ask the operator to separately prepare and confirm a release. Public plan digests are data fields, never native object-store OIDs in the envelope.\n\
15. An Agent (or anyone) works on a draft (plan §15.2): `fa draft new <name>`, then the same post, reverse, reserve or resolve command with --draft <name> (or `fa draft plan <name> --intent <file|->`). Every append rehearses the whole ordered draft, so later intents can use earlier members' effects. The exact reviewed entries are retained; later members and --balancing requests see the staged availability. Nothing reaches trunk. `fa draft show <name> --json` lists the planned intents and the entries a promotion will create. A principal holding approve who is not the draft's owner runs `fa draft promote <name> --yes`: every intent is admitted again against current trunk (period law, ceilings, revocation, evidence) and its resolved entry must still match the retained review. All post in one batch, or none do; the planner stays each entry's principal. `fa draft discard <name>` closes a draft without posting. Over MCP the fa.draft cluster is on demand (`fa-mcp --cluster fa.draft`); promotion is host-only.\n\
16. Correct an entry in one step: `fa reverse <vid> --reason WrongAmount --replace-with corrected.json --json` posts the exact reversal and the corrected entry together, both or neither, citing the target under one reason (event corrected). corrected.json is an ordinary entry intent (legs, optional effective_date and description); its date and period default to the target's.\n\
17. Export for an auditor or another ledger: `fa export ads|saft|csv-gl|beancount|hledger|ndjson --period FY2026-P03 [--out <new path>] --json` writes what the trial balance folds (pending holds excluded) with its export coordinate certificate; ads writes four tables into a new directory. It needs read and produce. Over MCP the fa.io cluster is on demand.\n\
18. Maintain the chart and the REA graph: `fa chart open <account.json> --opened <day>`, `fa chart close <code> --on <day>`, `fa chart promote <code> --on <day>`; `fa party add <party.json>`, `fa party relate <from> <to> --kind owns --basis equity_voting --valid-from <day> --pct 51/100`, `fa instrument add <instrument.json>`, `fa entity add <entity.json>` (a legal entity's jurisdiction, functional unit and life span; a code declared at book creation is lifted), `fa party bind <code> --external-id qbo:55`, `fa party identifiers <code> --identifier bank_account=<value>... --key <change-id>` (replaces the party's identifier set under a named change; values sealed, never echoed; host-only over MCP). Each is a journaled schema change (schema_change authority) and no date defaults to today. Events then name parties with --participant and instruments with --resource <label>:<amount>:<instrument>.\n\
19. Read a period as it was first reported: `fa tb --period FY2026-P03 --as-originally-reported --json` pins known-at to the certificate its first StatementIssuance issued, else to its first Lock (never its first Close, never HEAD); a period neither issued nor locked is refused with FA-REF-161. `--as-issued-to <audience>` reads it as issued to that audience (FA-REF-173 when it never was) and `--as-reported-in C:<oid>` as reported in that retained statement certificate (FA-REF-174 when the certificate does not report the period). Record an issuance with `fa statement issue`.\n\
20. Typed documents: `fa invoice --party C-17 --number 10442 --date 2026-03-14 --receivable 1200 --revenue 4000 --line 'qty=10 unit_price=\"125.00 USD\" item=SKU-9' --evidence <oid> --dry-run --json` (and `fa bill ... --payable 2000 --expense 6000`) builds the entry from its lines and posts through fa post's path (--dry-run, --plan-out, --draft, --scenario); `fa receipt --party C-17 --number WIRE-IN-1 --date 2026-03-20 --cash 1000 --receivable 1200 --amount \"1290.00 USD\" --applies <invoice vid>` (and `fa payment`) settles it, its number becoming the cash leg's memo that fa bank match compares with a statement line's reference. You name every account. Invoice and bill lines may pair tax_amount=\"<positive amount> <UNIT>\" with tax_account=<code> to retain an exact source-declared tax separately from the net line amount; the same-unit tax increases the gross party balance. No tax rate, jurisdiction or treatment is inferred. An intent leg may name `entity` and `party` codes; in a multi-entity book every leg names its entity. `fa document list [--kind BankStatement]` lists held documents as metadata.\n\
21. Ask what-if or but-for (plan §15.2, §15.6.5): `fa scenario fork but-for-breach --from 2025-07-01 [--at HEAD|<seq>] --evidence <assumption oid>` forks a counterfactual over the trunk prefix at that sequence; `fa scenario run but-for-breach --intent receipt.json` (or fa post, invoice, bill, receipt or payment with --scenario but-for-breach) rehearses each intent on the scenario and journals it there, never on trunk; `fa scenario diff but-for-breach --period FY2025-P12 --json` is the exact change per account and unit against trunk as known at the fork (the damages schedule). Each run and diff replays the trunk prefix into a scratch book and posts every intent again under every posting law. `fa tb|statement|explain|open-items|gl|query ... --branch scenario:but-for-breach` runs the same read on the scenario's replay, and `--branch draft:<name>` on a draft's rehearsal (trunk with its planned intents posted, as promotion would), both uncertified with the branch in the coordinate. `fa scenario diff ... --certify` retains the diff as a certificate bound to trunk at the fork and the intents it covers: `fa replay C:<oid>` reproduces it byte for byte, and `fa certificate status C:<oid>` names the intents run since.\n\
22. Ask the graph anything (plan §15.5): `fa query \"MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN u.code, l.side, SUM(l.amount) AS total FOR PERIOD 'FY2026-P03' AS KNOWN AT 120\" --json` runs native GQL over entries, legs, accounts, units, periods, parties and documents at one recorded sequence (query_rows: the native statement it ran, columns, rows, result_digest). Select with AS KNOWN AT <seq>|HEAD|'<instant>', FOR PERIOD '<code>' (the period an entry posted to), EFFECTIVE BETWEEN '<date>' AND '<date>' and AT BRANCH trunk | 'scenario:<name>' (a scenario's replay, as --branch reads it). Amounts aggregate only per unit and compare only within one pinned unit (FA-REF-189); other clauses are refused naming the admissible form (FA-REF-188). Rows are the graph as recorded, pending holds included: a balance is `fa query \"CALL fa.trial_balance FOR PERIOD 'FY2026-P03'\"`, which is `fa tb` itself. Add --certify to retain the result's certificate (read and produce): `fa replay C:<oid>` replays the native read and reproduces the rows byte for byte, and `fa certificate status C:<oid>` says whether the statement still answers the same at HEAD.\n";

const EXAMPLES: &str = "fa robot-docs examples\n\
\n\
# chart.json\n\
{\"accounts\":[{\"code\":\"1000\",\"name\":\"Cash\",\"type\":\"Asset\",\"leaf\":true,\"unit\":\"USD\"},\n\
              {\"code\":\"6000\",\"name\":\"Rent\",\"type\":\"Expense\",\"leaf\":true,\"unit\":\"USD\"}]}\n\
\n\
# entry.json\n\
{\"class\":\"Original\",\"effective_date\":\"2026-03-15\",\"description\":\"March rent\",\"idempotency_key\":\"inv-1001\",\n\
 \"legs\":[{\"side\":\"debit\",\"account\":\"6000\",\"amount\":\"1500.00 USD\"},\n\
          {\"side\":\"credit\",\"account\":\"1000\",\"amount\":\"1500.00 USD\"}]}\n\
\n\
fa book create --book ./books/myco --name \"My Co\" --json\n\
fa chart import chart.json --book ./books/myco --json\n\
fa period create --fiscal-year 2026 --book ./books/myco --json\n\
fa period open FY2026-P03 --book ./books/myco --json\n\
fa post --intent entry.json --book ./books/myco --json      # exit 0, event posted\n\
fa post --intent entry.json --book ./books/myco --json      # exit 0, event recorded (same idempotency_key)\n\
fa tb --period FY2026-P03 --book ./books/myco --json\n\
fa tb --as-of 2026-03-15 --as-known-at HEAD --book ./books/myco --json\n\
fa tb --period FY2026-P03 --activity --book ./books/myco --json\n\
fa registers materialize --period FY2026-P03 --book ./books/myco\n\
fa verify registers --period FY2026-P03 --book ./books/myco  # exit 8 on drift\n\
\n\
# intercompany.json (a book created with --entity A:Alpha --entity B:Beta)\n\
# Both complete entity entries publish atomically; pair ordinals are zero-based.\n\
# Its chart includes 1000 Cash, 1200 Receivable, 4000 Revenue and 6000 Expense.\n\
{\"effective_date\":\"2026-03-15\",\"idempotency_key\":\"internal-sale-1\",\n\
 \"intercompany_pairs\":[{\"pair_key\":\"sale-A-B-1\",\"left_leg\":1,\"right_leg\":2}],\n\
 \"legs\":[{\"side\":\"debit\",\"account\":\"1200\",\"amount\":\"100.00 USD\",\"entity\":\"A\"},\n\
         {\"side\":\"credit\",\"account\":\"4000\",\"amount\":\"100.00 USD\",\"entity\":\"A\"},\n\
         {\"side\":\"debit\",\"account\":\"6000\",\"amount\":\"100.00 USD\",\"entity\":\"B\"},\n\
         {\"side\":\"credit\",\"account\":\"1000\",\"amount\":\"100.00 USD\",\"entity\":\"B\"}]}\n\
fa post --intent intercompany.json --evidence <source-oid> --book ./books/group --json\n\
# Fresh pair declarations require whole-book authority. Exact authorized retries and reversals retain their target scope.\n\
# Keys are unique within this book and remain spent after exact reversal.\n\
# This native profile requires the book's base unit; cross-book and FX matching refuse.\n\
fa verify projections --book ./books/group --json\n\
\n\
# hold.json (a Pending: 80.00 reserved, nothing posted)\n\
{\"effective_date\":\"2026-03-10\",\"description\":\"PO 77 hold\",\"idempotency_key\":\"hold-77\",\n\
 \"legs\":[{\"side\":\"debit\",\"account\":\"6000\",\"amount\":\"80.00 USD\"},{\"side\":\"credit\",\"account\":\"1000\",\"amount\":\"80.00 USD\"}]}\n\
# res.json (posts 60.00 of the hold; the other 20.00 is released)\n\
{\"resolves\":\"<vid from the reserve event>\",\"effective_date\":\"2026-03-20\",\"idempotency_key\":\"res-77\",\n\
 \"legs\":[{\"side\":\"debit\",\"account\":\"6000\",\"amount\":\"60.00 USD\"},{\"side\":\"credit\",\"account\":\"1000\",\"amount\":\"60.00 USD\"}]}\n\
# void.json (releases the whole hold)\n\
{\"resolves\":\"<vid>\",\"disposition\":\"voids\",\"effective_date\":\"2026-03-21\",\"idempotency_key\":\"void-77\"}\n\
fa reserve --intent hold.json --book ./books/myco --json      # exit 0, event posted, class Pending\n\
fa resolve --intent res.json --book ./books/myco --json       # exit 0, event posted, class Resolution\n\
fa resolve --intent void.json --book ./books/myco --json      # exit 6, FA-REF-062: the hold is already resolved\n\
\n\
# invoice.json / receipt.json (the receipt's credit leg settles the invoice's debit leg 0)\n\
{\"effective_date\":\"2026-03-05\",\"idempotency_key\":\"inv-9\",\"legs\":[{\"side\":\"debit\",\"account\":\"1200\",\"amount\":\"500.00 USD\"},{\"side\":\"credit\",\"account\":\"4000\",\"amount\":\"500.00 USD\"}]}\n\
{\"effective_date\":\"2026-03-20\",\"idempotency_key\":\"rcpt-9\",\"legs\":[{\"side\":\"debit\",\"account\":\"1000\",\"amount\":\"300.00 USD\"},\n\
  {\"side\":\"credit\",\"account\":\"1200\",\"amount\":\"300.00 USD\",\"settles\":[{\"entry\":\"<invoice vid>\",\"ordinal\":0,\"amount\":\"300.00 USD\"}]}]}\n\
fa open-items --account 1200 --book ./books/myco --json       # open 200.00 on the invoice's leg 0\n\
fa verify open-items --book ./books/myco                      # exit 8 if an applied mirror drifts from the fold\n\
\n\
fa explain balance 1000 --period FY2026-P03 --book ./books/myco --json   # cells, fold digest, every leg, history\n\
fa explain balance 1000 --period FY2026-P03 --as-known-at 12 --book ./books/myco --json\n\
fa robot-docs schema balance_explained --json\n\
\n\
# fa query: GQL over the book's graph in the FrankenAccounting profile (fa robot-docs schema query_rows)\n\
fa query \"MATCH (l:Leg)-[:POSTS_TO]->(a:Account) RETURN a.code AS account, COUNT(*) AS legs ORDER BY account FOR PERIOD 'FY2026-P03'\" --book ./books/myco --json\n\
fa query \"MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN u.code AS unit, l.side AS side, SUM(l.amount) AS total ORDER BY unit, side EFFECTIVE AT '2026-03-31'\" --book ./books/myco --json\n\
fa query \"MATCH (a:Account) RETURN a.code AS KNOWN AT HEAD\" --book ./books/myco --json   # or AS KNOWN AT <seq>: the chart as recorded then\n\
fa query \"CALL fa.trial_balance FOR PERIOD 'FY2026-P03'\" --book ./books/myco --json   # is fa tb --period FY2026-P03\n\
fa query \"CALL fa.statement('income-statement') FOR PERIOD 'FY2026-P03'\" --book ./books/myco --json\n\
fa query \"CALL fa.jet('round_amounts')\" --book ./books/myco --json   # is fa procedure run jet.round_amounts\n\
fa query \"EXPLAIN (CERTIFICATE) MATCH (a:Account) RETURN a.code\" --book ./books/myco --json   # retains a certificate; fa replay C:<oid> reproduces it\n";

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// The book directory `--book` (else `FA_BOOK`) names, resolved against the
/// caller's working directory `cwd` (fa-40l). The front door leases and
/// routes by this path, and a command opens it, so every spelling of one
/// directory reaches the same book.
pub(crate) fn named_book(args: &Args, cwd: Option<&Path>) -> Option<PathBuf> {
    if let Some(d) = args.flag("--book") {
        return Some(resolve_in(cwd, d));
    }
    std::env::var("FA_BOOK")
        .ok()
        .filter(|d| !d.is_empty())
        .map(|d| resolve_in(cwd, &d))
}

fn book_dir(args: &Args, cwd: Option<&Path>) -> Result<PathBuf, Fail> {
    named_book(args, cwd).ok_or_else(|| {
        usage(
            "no book directory",
            "--book <dir> (or export FA_BOOK=<dir>)",
        )
    })
}

/// `--keys`, resolved against `cwd` like the book; else `<dir>/book.keys`.
pub(crate) fn keys_path(args: &Args, dir: &Path, cwd: Option<&Path>) -> PathBuf {
    args.flag("--keys")
        .map_or_else(|| dir.join("book.keys"), |k| resolve_in(cwd, k))
}

pub(crate) fn principal(args: &Args) -> VId {
    principal_vid(args.flag("--as").unwrap_or("operator"))
}

pub(crate) fn date_flag(args: &Args, default: DateDay) -> Result<DateDay, Fail> {
    match args.flag("--date") {
        None => Ok(default),
        Some(d) => DateDay::parse(d)
            .map_err(|e| usage(format!("--date `{d}`: {e:?}"), "--date YYYY-MM-DD")),
    }
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn parse_json(path: &str, text: &str) -> Result<Json, Fail> {
    json::parse(text).map_err(|e| usage(format!("{path}: {e}"), "fa robot-docs examples"))
}

fn req_str<'a>(doc: &'a Json, key: &str, what: &str) -> Result<&'a str, Fail> {
    doc.get(key).and_then(Json::as_str).ok_or_else(|| {
        usage(
            format!("{what}: `{key}` must be a string"),
            "fa robot-docs examples",
        )
    })
}

// ---------------------------------------------------------------------------
// book
// ---------------------------------------------------------------------------

fn parse_cli_weekday(text: &str) -> Option<fa_time::Weekday> {
    use fa_time::Weekday as W;
    match text.to_ascii_lowercase().as_str() {
        "monday" | "mon" => Some(W::Monday),
        "tuesday" | "tue" => Some(W::Tuesday),
        "wednesday" | "wed" => Some(W::Wednesday),
        "thursday" | "thu" => Some(W::Thursday),
        "friday" | "fri" => Some(W::Friday),
        "saturday" | "sat" => Some(W::Saturday),
        "sunday" | "sun" => Some(W::Sunday),
        _ => None,
    }
}

fn parse_cli_calendar(
    kind_arg: &str,
    ysm_arg: Option<&str>,
    adj: u8,
) -> Result<FiscalCalendar, Fail> {
    use fa_time::{WeekPattern, Weekday, YearEndRule};
    const FIX: &str = "--calendar monthly|4-4-5|4-5-4|5-4-4|52-53[:last|nearest:<weekday>[:<month>]] --year-start-month 1..=12 --adjustment-periods 0..=4";
    let ysm: Option<u8> = match ysm_arg {
        None => None,
        Some(raw) => {
            let m: u8 = raw
                .parse()
                .map_err(|_| usage("--year-start-month must be 1..=12", "--year-start-month 1"))?;
            if !(1..=12).contains(&m) {
                return Err(usage(
                    "--year-start-month must be 1..=12",
                    "--year-start-month 1",
                ));
            }
            Some(m)
        }
    };
    let parts: Vec<&str> = kind_arg.split(':').collect();
    let head = parts[0];
    if head == "monthly" {
        if parts.len() > 1 {
            return Err(usage(
                "monthly calendar uses --year-start-month 1..=12, not a weekday year-end rule",
                "--calendar monthly --year-start-month 1",
            ));
        }
        return FiscalCalendar::monthly("fiscal", ysm.unwrap_or(1), adj)
            .map_err(|e| usage(format!("calendar: {e}"), FIX));
    }
    let default_end_month = match ysm.unwrap_or(1) {
        1 => 12,
        m => m - 1,
    };
    let end_rule = match parts.as_slice() {
        [_] => YearEndRule::WeekdayNearestEnd {
            weekday: Weekday::Saturday,
            month: default_end_month,
        },
        [_, rule_name, weekday_name] | [_, rule_name, weekday_name, _] => {
            let weekday = parse_cli_weekday(weekday_name).ok_or_else(|| {
                usage(
                    format!("unknown weekday `{weekday_name}` in --calendar `{kind_arg}`"),
                    FIX,
                )
            })?;
            let month = if let Some(month_str) = parts.get(3) {
                if ysm.is_some() {
                    return Err(usage(
                        "pass either --year-start-month or an explicit month in --calendar, not both",
                        FIX,
                    ));
                }
                let m: u8 = month_str
                    .parse()
                    .map_err(|_| usage("calendar end month must be 1..=12", FIX))?;
                if !(1..=12).contains(&m) {
                    return Err(usage("calendar end month must be 1..=12", FIX));
                }
                m
            } else {
                default_end_month
            };
            match *rule_name {
                "last" => YearEndRule::LastWeekdayOfMonth { weekday, month },
                "nearest" => YearEndRule::WeekdayNearestEnd { weekday, month },
                _ => {
                    return Err(usage(
                        format!(
                            "unknown year-end rule `{rule_name}` in --calendar `{kind_arg}`; expected `last` or `nearest`"
                        ),
                        FIX,
                    ));
                }
            }
        }
        _ => {
            return Err(usage(format!("malformed --calendar `{kind_arg}`"), FIX));
        }
    };
    let calendar = match head {
        "4-4-5" | "445" => FiscalCalendar::weeks("fiscal", WeekPattern::W445, end_rule, adj),
        "4-5-4" | "454" => FiscalCalendar::weeks("fiscal", WeekPattern::W454, end_rule, adj),
        "5-4-4" | "544" => FiscalCalendar::weeks("fiscal", WeekPattern::W544, end_rule, adj),
        "52-53" | "52/53" | "13x4" => FiscalCalendar::week_52_53("fiscal", end_rule, adj),
        _ => {
            return Err(usage(format!("unknown calendar `{kind_arg}`"), FIX));
        }
    };
    calendar.map_err(|e| usage(format!("calendar: {e}"), FIX))
}

const CUSTOM_CALENDAR_EXAMPLE: &str = "fa book create --name \"My Co\" --calendar custom --periods periods.json   (periods.json: {\"years\":[{\"fiscal_year\":2026,\"periods\":[{\"start\":\"2026-01-04\",\"end\":\"2026-01-31\"},...]}]})";

/// A custom calendar (plan §7.2 `Custom`, fa-94qd) from `--periods`: each
/// declared fiscal year's normal periods as inclusive `start`/`end` days,
/// each period starting the day after the one before it ends.
fn custom_calendar(path: &str, text: &str, adj: u8) -> Result<FiscalCalendar, Fail> {
    let bad = |why: String| usage(format!("--periods {path}: {why}"), CUSTOM_CALENDAR_EXAMPLE);
    let doc = parse_json(path, text)?;
    let years = doc
        .get("years")
        .and_then(Json::as_arr)
        .ok_or_else(|| bad("needs a `years` array".into()))?;
    let mut declared = Vec::with_capacity(years.len());
    for (i, year) in years.iter().enumerate() {
        let fiscal_year = match year.get("fiscal_year") {
            Some(Json::Int(n)) => i32::try_from(*n)
                .map_err(|_| bad(format!("years[{i}].fiscal_year {n} is not a year")))?,
            _ => return Err(bad(format!("years[{i}] needs an integer `fiscal_year`"))),
        };
        let periods = year
            .get("periods")
            .and_then(Json::as_arr)
            .ok_or_else(|| bad(format!("fiscal year {fiscal_year} needs a `periods` array")))?;
        let mut spans = Vec::with_capacity(periods.len());
        for (p, period) in periods.iter().enumerate() {
            let day = |field: &str| -> Result<DateDay, Fail> {
                let text = period.get(field).and_then(Json::as_str).ok_or_else(|| {
                    bad(format!(
                        "fiscal year {fiscal_year} period {} needs `{field}` as YYYY-MM-DD",
                        p + 1
                    ))
                })?;
                DateDay::parse(text).map_err(|e| {
                    bad(format!(
                        "fiscal year {fiscal_year} period {} {field} `{text}`: {e:?}",
                        p + 1
                    ))
                })
            };
            spans.push((day("start")?, day("end")?));
        }
        declared.push(
            fa_time::CustomYear::from_periods(fiscal_year, &spans)
                .map_err(|e| bad(e.to_string()))?,
        );
    }
    FiscalCalendar::custom("custom", declared, adj).map_err(|e| bad(e.to_string()))
}

fn book_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    if args.flag("--time-zone").is_some()
        && args.positional.get(1).map(String::as_str) != Some("create")
    {
        return Err(usage(
            "--time-zone declares the policy of a new book; it belongs to book create",
            "fa book create --name \"My Co\" --time-zone UTC",
        ));
    }
    if args.flag("--opening-date").is_some()
        && args.positional.get(1).map(String::as_str) != Some("create")
    {
        return Err(usage(
            "--opening-date declares the opening date of a new book; it belongs to book create",
            "fa book create --name \"My Co\" --opening-date YYYY-MM-DD",
        ));
    }
    if args.flag("--entity").is_some()
        && args.positional.get(1).map(String::as_str) != Some("create")
    {
        return Err(usage(
            "--entity declares legal entities of a new book; it belongs to book create",
            "fa book create --name \"My Co\" --entity HOLDCO",
        ));
    }
    match args.positional.get(1).map(String::as_str) {
        Some("create") => {
            if args.flag_all("--time-zone").len() > 1 {
                return Err(usage(
                    "--time-zone may be supplied only once",
                    "--time-zone UTC",
                ));
            }
            if args.flag_all("--opening-date").len() > 1 {
                return Err(usage(
                    "--opening-date may be supplied only once",
                    "--opening-date YYYY-MM-DD",
                ));
            }
            let time_zone_policy = match args.flag("--time-zone") {
                None => None,
                Some("UTC") => Some(fa_journal::TimeZonePolicy::Utc),
                Some(zone) => {
                    let policy = zone
                        .strip_prefix("UTC")
                        .and_then(|offset| fa_time::instant::parse_utc_offset_minutes(offset).ok())
                        .and_then(fa_journal::TimeZonePolicy::fixed_offset_minutes)
                        .ok_or_else(|| {
                            usage(
                                format!("time zone `{zone}` is not supported"),
                                "use --time-zone UTC or --time-zone UTC-05:00, or omit the flag to leave the policy undeclared",
                            )
                        })?;
                    Some(policy)
                }
            };
            let opening_date = match args.flag("--opening-date") {
                None => None,
                Some(d) => Some(DateDay::parse(d).map_err(|e| {
                    usage(
                        format!("--opening-date `{d}`: {e:?}"),
                        "--opening-date YYYY-MM-DD",
                    )
                })?),
            };
            if ctx.books.is_held() {
                return Err(usage(
                    "`fa book create` makes a new book directory; a daemon serves an existing one",
                    "run `fa book create --book <new dir> --name \"My Co\"` without a daemon for that directory",
                ));
            }
            let dir = book_dir(args, ctx.files.cwd.as_deref())?;
            let name = args.require("--name", "\"My Co\"")?;
            let units = fa_money::UnitRegistry::embedded().map_err(BookError::Registry)?;
            let base = args.flag("--base-unit").unwrap_or("USD");
            let base_unit = units.lookup(base).ok_or_else(|| {
                usage(
                    format!("unknown base unit `{base}`"),
                    "--base-unit USD|EUR|GBP|JPY|CHF|CAD|AUD|KWD",
                )
            })?;
            let mut entities = Vec::new();
            for raw in args.flag_all("--entity") {
                let parts: Vec<&str> = raw.splitn(3, ':').collect();
                let (code, ent_name, functional_unit) = match parts.as_slice() {
                    [code] => (*code, *code, base_unit),
                    [code, second] => {
                        if let Some(u) = units.lookup(second) {
                            (*code, *code, u)
                        } else {
                            (*code, *second, base_unit)
                        }
                    }
                    [code, ent_name, unit_code] => {
                        let u = units.lookup(unit_code).ok_or_else(|| {
                            usage(
                                format!("unknown entity functional unit `{unit_code}`"),
                                "--entity <code>[:<name>][:<functional_unit>]",
                            )
                        })?;
                        (*code, *ent_name, u)
                    }
                    _ => unreachable!(),
                };
                if code.trim().is_empty() || ent_name.trim().is_empty() {
                    return Err(usage(
                        format!("invalid --entity `{raw}`: code and name must be non-empty"),
                        "--entity <code>[:<name>][:<functional_unit>]",
                    ));
                }
                entities.push(fa_journal::LegalEntitySpec {
                    code: code.to_string(),
                    name: ent_name.to_string(),
                    functional_unit,
                });
            }
            let kind = args.flag("--calendar").unwrap_or("monthly");
            let adj: u8 = args
                .flag("--adjustment-periods")
                .unwrap_or("1")
                .parse()
                .map_err(|_| {
                    usage(
                        "--adjustment-periods must be 0..=4",
                        "--adjustment-periods 1",
                    )
                })?;
            let calendar = if kind == "custom" {
                if args.flag("--year-start-month").is_some() {
                    return Err(usage(
                        "a custom calendar's years and periods come from --periods; --year-start-month belongs to monthly calendars",
                        CUSTOM_CALENDAR_EXAMPLE,
                    ));
                }
                let path = args.require("--periods", "<periods.json> (or - for stdin)")?;
                custom_calendar(path, &ctx.files.read_text(path)?, adj)?
            } else {
                if args.flag("--periods").is_some() {
                    return Err(usage(
                        "--periods lists a custom calendar's periods; pass it with --calendar custom",
                        CUSTOM_CALENDAR_EXAMPLE,
                    ));
                }
                parse_cli_calendar(kind, args.flag("--year-start-month"), adj)?
            };
            let entropy = Entropy::production();
            let keys = BookKeys::generate(&entropy)?;
            let mut id = [0u8; 16];
            entropy.fill(&mut id).map_err(BookError::Entropy)?;
            let book_id = Id128(id);
            let spec = BookSpec {
                book_id,
                name: name.to_string(),
                base_unit,
                calendar,
                time_zone_policy,
                entities,
                opening_date,
            };
            spec.validate_functional_units(&units)
                .map_err(Fail::Refusal)?;
            spec.validate()
                .map_err(|m| usage(m, "fa book create --book <dir> --name \"My Co\""))?;
            let keys_file = keys_path(args, &dir, ctx.files.cwd.as_deref());
            // Every argument is valid: only now prepare the directory and
            // take its writer lease, before any key or store byte.
            ctx.books.lease_for_genesis(&dir)?;
            std::fs::create_dir_all(&dir).map_err(|e| BookError::Io(dir.clone(), e))?;
            keys.save(&keys_file)?;
            let book = Book::create_dir(&dir, keys, spec, entropy)?;
            out.at_book(&book)?;
            out.event(
                "book_created",
                vec![
                    ("book_id", s(book_id.to_hex())),
                    ("dir", s(dir.display().to_string())),
                    ("keys", s(keys_file.display().to_string())),
                    ("name", s(name)),
                    ("base_unit", s(base)),
                    ("calendar", s(&book.context().calendar.id)),
                ],
                &format!(
                    "created book {} in {} (keys: {}; keep them, they are never regenerated)",
                    book_id.to_hex(),
                    dir.display(),
                    keys_file.display()
                ),
            );
            Ok(())
        }
        Some("info") => {
            let book = ctx.books.open(args)?;
            let spec = book.spec()?;
            let base_unit = spec.base_unit;
            let entities: Vec<Json> = spec.entities.iter().map(|e| s(&e.code)).collect();
            let ctx = book.context();
            let periods = book.periods()?;
            let mut by_state: Vec<(String, i128)> = Vec::new();
            for p in &periods {
                match by_state.iter_mut().find(|(n, _)| *n == p.state.name()) {
                    Some((_, n)) => *n += 1,
                    None => by_state.push((p.state.name().to_string(), 1)),
                }
            }
            // The base unit journaled at genesis, not a guess.
            let unit = ctx
                .units
                .get(base_unit)
                .map(|u| u.code.clone())
                .unwrap_or_default();
            out.event(
                "book",
                vec![
                    ("book_id", s(ctx.book_id.to_hex())),
                    ("base_unit", s(&unit)),
                    ("calendar", s(&ctx.calendar.id)),
                    ("periods", Json::Int(periods.len() as i128)),
                    (
                        "periods_by_state",
                        Json::Obj(
                            by_state
                                .into_iter()
                                .map(|(k, v)| (k, Json::Int(v)))
                                .collect(),
                        ),
                    ),
                    ("accounts", Json::Int(book.accounts()?.len() as i128)),
                    (
                        "units_registered",
                        Json::Int(ctx.units.iter().count() as i128),
                    ),
                    ("entities", Json::Arr(entities)),
                ],
                &format!(
                    "book {} · calendar {} · {} periods · {} accounts · base unit {}",
                    ctx.book_id.to_hex(),
                    ctx.calendar.id,
                    periods.len(),
                    book.accounts()?.len(),
                    unit
                ),
            );
            Ok(())
        }
        Some("fork") => crate::scenario::fork_receivership(ctx, args),
        other => Err(unhandled("book", other)),
    }
}

/// The demo scenarios `fa_demo::Scenario::parse` accepts, as `a|b|c`: the
/// usage text and every fix name exactly these, so they cannot drift.
fn demo_scenarios() -> String {
    fa_demo::SCENARIO_NAMES.join("|")
}

fn demo_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    match args.positional.get(1).map(String::as_str) {
        Some("init") => {
            if args.flag_all("--scenario").len() > 1 {
                return Err(usage(
                    "--scenario may be supplied only once",
                    format!("--scenario {}", demo_scenarios()),
                ));
            }
            if args.flag_all("--seed").len() > 1 {
                return Err(usage("--seed may be supplied only once", "--seed 7"));
            }
            let scenario_name = args.require("--scenario", &demo_scenarios())?;
            let scenario = fa_demo::Scenario::parse(scenario_name).ok_or_else(|| {
                usage(
                    format!("unknown demo scenario `{scenario_name}`"),
                    format!("--scenario {}", demo_scenarios()),
                )
            })?;
            let seed_raw = args.flag("--seed").unwrap_or("7");
            let seed: u64 = seed_raw.parse().map_err(|_| {
                usage(
                    format!("--seed `{seed_raw}` must be an unsigned integer"),
                    "--seed 7",
                )
            })?;
            if ctx.books.is_held() {
                return Err(usage(
                    "`fa demo init` initializes a new demo book directory; a daemon serves an existing one",
                    "run `fa demo init --scenario retail --seed 7 --book <new dir>` without a daemon for that directory",
                ));
            }
            let dir = book_dir(args, ctx.files.cwd.as_deref())?;
            let keys_file = keys_path(args, &dir, ctx.files.cwd.as_deref());
            ctx.books.prepare_create(&dir)?;
            let initialized =
                fa_demo::init_dir(&dir, &keys_file, scenario, seed).map_err(|e| match e {
                    fa_demo::DemoError::Book(b) => Fail::Book(b),
                    fa_demo::DemoError::Refusal(r) => Fail::Refusal(r),
                    fa_demo::DemoError::Verification(m) => Fail::Internal(m),
                })?;
            let book = ctx.books.open(args)?;
            out.at_book(&book)?;
            let planted_facts: Vec<Json> = initialized
                .planted_facts
                .iter()
                .map(|f| {
                    Json::Obj(vec![
                        ("id".into(), s(&f.id)),
                        ("kind".into(), s(&f.kind)),
                        ("period".into(), s(&f.period)),
                        (
                            "entry_vids".into(),
                            Json::Arr(
                                f.entry_vids
                                    .iter()
                                    .map(|v| s(format!("{:032x}", v.0)))
                                    .collect(),
                            ),
                        ),
                        ("summary".into(), s(&f.summary)),
                    ])
                })
                .collect();
            out.event(
                "demo_initialized",
                vec![
                    ("book_id", s(initialized.book_id.to_hex())),
                    ("dir", s(dir.display().to_string())),
                    ("keys", s(keys_file.display().to_string())),
                    ("readme", s(initialized.readme.display().to_string())),
                    ("name", s(&initialized.name)),
                    ("scenario", s(initialized.scenario.as_str())),
                    ("seed", Json::Int(i128::from(initialized.seed))),
                    ("base_unit", s(&initialized.base_unit)),
                    ("calendar", s(&initialized.calendar)),
                    ("chart_template", s(&initialized.chart_template)),
                    ("accounts", Json::Int(initialized.accounts as i128)),
                    ("periods", Json::Int(initialized.periods as i128)),
                    ("documents", Json::Int(initialized.documents as i128)),
                    ("entries", Json::Int(initialized.entries as i128)),
                    (
                        "migration_run_vid",
                        s(format!("{:032x}", initialized.migration_run_vid.0)),
                    ),
                    ("checkpoint_oid", s(hex(&initialized.checkpoint_oid.0))),
                    ("journal_digest", s(hex(&initialized.journal_digest))),
                    ("head_seq", Json::Int(i128::from(initialized.head_seq.0))),
                    ("planted_facts", Json::Arr(planted_facts)),
                ],
                &format!(
                    "initialized demo book {} ({}, seed {}) in {} · {} accounts · {} periods · {} entries · head #{}",
                    initialized.book_id.to_hex(),
                    initialized.scenario.as_str(),
                    initialized.seed,
                    dir.display(),
                    initialized.accounts,
                    initialized.periods,
                    initialized.entries,
                    initialized.head_seq.0
                ),
            );
            Ok(())
        }
        other => Err(unhandled("demo", other)),
    }
}

// ---------------------------------------------------------------------------
// chart
// ---------------------------------------------------------------------------

/// Parse a CLI invocation (`argv`) against the embedded verb registry,
/// expanding aliases, checking verb/subcommand/flag membership, and validating
/// pure flag syntax (`--calendar`, `--date`, `--opening-date`, `--fiscal-year`,
/// `--reason`, `--to`) without touching the filesystem or opening a book.
pub fn parse_cli_invocation(argv: &[String]) -> Result<Args, UsageError> {
    let reg = verbs::registry().map_err(|e| UsageError {
        message: format!("the embedded verb registry: {e}"),
        fix: "run `fa --help`".to_string(),
    })?;
    let aliased = apply_flag_aliases(argv, reg);
    let mut args = args::parse(&aliased, &reg.value_flags(), &reg.switches())?;
    if args.switch("--version") {
        return Ok(args);
    }
    expand_command(&mut args, reg)?;
    let to_usage = |f: Fail| match f {
        Fail::Usage(u) => u,
        other => UsageError {
            message: match other {
                Fail::Internal(m) | Fail::Io(m) | Fail::Environment(m) => m,
                Fail::Refusal(r) => r.message,
                Fail::RefusalDetail(boxed) => boxed.0.message,
                Fail::Book(b) => b.to_string(),
                Fail::Verification { message, .. } => message,
                Fail::Usage(u) => u.message,
            },
            fix: "run `fa --help`".to_string(),
        },
    };
    let Some(word) = args.positional.first().cloned() else {
        check_flags(reg, None, &args).map_err(to_usage)?;
        return Ok(args);
    };
    let Some(verb) = reg.verb(&word) else {
        let mut known: Vec<&str> = reg.verbs.iter().map(|v| v.name.as_str()).collect();
        known.extend(reg.aliases.iter().map(|a| a.name.as_str()));
        return Err(UsageError {
            message: format!("unknown command `{word}`"),
            fix: match nearest(&word, &known) {
                Some(n) => format!("did you mean `fa {n}`?"),
                None => "run `fa --help`".to_string(),
            },
        });
    };
    if let Some(default) = &verb.default_subcommand
        && args.positional.len() == 1
        && !args.switch("--help")
    {
        args.positional.push(default.clone());
    }
    check_flags(reg, Some(verb), &args).map_err(to_usage)?;
    if args.switch("--help") {
        return Ok(args);
    }
    if !verb.subcommands.is_empty() {
        let joined = verb.subcommands.join("|");
        match args.positional.get(1) {
            Some(sub) if verb.subcommands.contains(sub) => {}
            Some(sub) => {
                return Err(UsageError {
                    message: format!("`fa {}` has no subcommand `{sub}`", verb.name),
                    fix: match nearest(
                        sub,
                        &verb
                            .subcommands
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>(),
                    ) {
                        Some(n) => format!("did you mean `fa {} {n}`?", verb.name),
                        None => format!("fa {} {joined}", verb.name),
                    },
                });
            }
            None => {
                return Err(UsageError {
                    message: format!("`fa {}` needs a subcommand: {joined}", verb.name),
                    fix: format!("fa {} {joined} (see `fa {} --help`)", verb.name, verb.name),
                });
            }
        }
    }
    let _ = date_flag(&args, DateDay(0)).map_err(&to_usage)?;
    if let Some(d) = args.flag("--opening-date") {
        DateDay::parse(d).map_err(|e| UsageError {
            message: format!("--opening-date `{d}`: {e:?}"),
            fix: "--opening-date YYYY-MM-DD".to_string(),
        })?;
    }
    if args.flag("--calendar").is_some()
        || args.flag("--year-start-month").is_some()
        || args.flag("--adjustment-periods").is_some()
    {
        let kind = args.flag("--calendar").unwrap_or("monthly");
        let adj: u8 = args
            .flag("--adjustment-periods")
            .unwrap_or("1")
            .parse()
            .map_err(|_| UsageError {
                message: "--adjustment-periods must be 0..=4".to_string(),
                fix: "--adjustment-periods 1".to_string(),
            })?;
        // A custom calendar's syntax is its --periods file, read by book create.
        if kind != "custom" {
            parse_cli_calendar(kind, args.flag("--year-start-month"), adj).map_err(&to_usage)?;
        }
    }
    if let Some(fy) = args.flag("--fiscal-year") {
        fy.parse::<i32>().map_err(|_| UsageError {
            message: "--fiscal-year must be a year".to_string(),
            fix: "--fiscal-year 2026".to_string(),
        })?;
    }
    if let Some(sc) = args.flag("--scenario") {
        fa_demo::Scenario::parse(sc).ok_or_else(|| UsageError {
            message: format!("unknown demo scenario `{sc}`"),
            fix: format!("--scenario {}", demo_scenarios()),
        })?;
    }
    if let Some(sd) = args.flag("--seed") {
        sd.parse::<u64>().map_err(|_| UsageError {
            message: format!("--seed `{sd}` must be an unsigned integer"),
            fix: "--seed 7".to_string(),
        })?;
    }
    Ok(args)
}

/// Parse a chart JSON document into [`AccountSpec`] rows against `base_unit`
/// and `units` without opening a book or touching disk.
/// `fa chart open|close|promote` (plan §4.3, §5.6): an account's life cycle
/// after the chart is installed, each step one journaled `SchemaChange`
/// under `schema_change` authority. `open` takes one account object in the
/// chart format and its first effective day. `close` ends an account
/// (`[opened, closed)`: nothing posts on or after the day). `promote` makes a
/// leaf a summary account from that day. No date defaults to today: the CLI
/// never reads a clock.
fn chart_lifecycle(ctx: &mut Ctx<'_>, args: &Args, action: &str) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa chart open <account.json|-> --opened YYYY-MM-DD [--closed YYYY-MM-DD] | fa chart close <code> --on YYYY-MM-DD | fa chart promote <code> --on YYYY-MM-DD   [--key K]";
    if args.positional.len() != 3 {
        return Err(usage(
            match action {
                "open" => "chart open needs one account file (or - for stdin)",
                _ => "chart close and promote need one account code",
            },
            EXAMPLE,
        ));
    }
    for flag in ["--opened", "--closed", "--on", "--key", "--date"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("chart {action} takes only one {flag}"),
                EXAMPLE,
            ));
        }
    }
    let applicable: &[&str] = match action {
        "open" => &["--opened", "--closed"],
        _ => &["--on"],
    };
    for flag in ["--opened", "--closed", "--on", "--template"] {
        if args.flag(flag).is_some() && !applicable.contains(&flag) {
            return Err(usage(
                format!("{flag} does not apply to chart {action}"),
                EXAMPLE,
            ));
        }
    }
    let day = |flag: &str| -> Result<Option<DateDay>, Fail> {
        args.flag(flag)
            .map(|text| {
                DateDay::parse(text)
                    .map_err(|e| usage(format!("{flag} `{text}`: {e:?}"), "YYYY-MM-DD"))
            })
            .transpose()
    };
    let required_day = |flag: &str| -> Result<DateDay, Fail> {
        day(flag)?.ok_or_else(|| {
            usage(
                format!("chart {action} needs {flag} YYYY-MM-DD (no date defaults to today)"),
                EXAMPLE,
            )
        })
    };
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["schema_change"])?;
    let out = &ctx.out;
    let target = args.positional[2].as_str();
    let date = date_flag(args, DateDay(0))?;
    let recorded = match action {
        "open" => {
            let opened = required_day("--opened")?;
            let closed = day("--closed")?;
            let text = ctx.files.read_text(target)?;
            let account = parse_json(target, &text)?;
            if !matches!(account, Json::Obj(_)) || account.get("accounts").is_some() {
                return Err(usage(
                    "chart open takes one account object, not a chart",
                    "{\"code\":\"6100\",\"name\":\"Office supplies\",\"type\":\"Expense\",\"unit\":\"USD\"}; fa chart import installs a whole chart",
                ));
            }
            let mut book = ctx.books.open(args)?;
            let base_unit = book.spec()?.base_unit;
            let wrapped = obj(vec![("accounts", Json::Arr(vec![account]))]).render();
            let specs = parse_chart_specs_fail(target, &wrapped, base_unit, &book.context().units)?;
            let [spec] = specs.as_slice() else {
                return Err(Fail::Internal(
                    "one account object parsed to several specs".into(),
                ));
            };
            let roles = crate::chart_role::chart_roles(target, &wrapped, &specs)?;
            let key = args
                .flag("--key")
                .map_or_else(|| format!("account-open:{}", spec.code), str::to_string);
            let recorded =
                book.open_account(spec, opened, closed, who, date, key.as_bytes(), &capability)??;
            // fa-kxc4: the opened account's roles, each its own control keyed
            // under the open's key, so a retried open completes them.
            let mut role_items = Vec::with_capacity(roles.len());
            for (code, role) in &roles {
                let role_spec = fa::account_role::AccountRoleSpec {
                    account: fa_model::account_vid(book.context().book_id, code),
                    role: role.clone(),
                    assigned: true,
                };
                let role_key = crate::chart_role::seeded_role_key(
                    format!("{key}:role:{role}").into_bytes(),
                    key.as_bytes(),
                    code,
                    role,
                );
                let held = book.record_account_role(&role_spec, who, &role_key, &capability)??;
                role_items.push(crate::chart_role::account_role_json(&held.control, code));
            }
            out.at_book(&book)?;
            (spec.code.clone(), recorded, role_items)
        }
        _ => {
            let on = required_day("--on")?;
            let mut book = ctx.books.open(args)?;
            if !book.accounts()?.iter().any(|a| a.code == target) {
                return Err(usage(
                    format!("no account `{target}` in this book"),
                    "fa chart list --json names the accounts",
                ));
            }
            let key = args.flag("--key").map_or_else(
                || format!("account-{action}:{target}:{}", on.render()),
                str::to_string,
            );
            let recorded = if action == "close" {
                book.close_account(target, on, who, date, key.as_bytes(), &capability)??
            } else {
                book.promote_to_summary(target, on, who, date, key.as_bytes(), &capability)??
            };
            out.at_book(&book)?;
            (target.to_string(), recorded, Vec::new())
        }
    };
    let (code, recorded, role_items) = recorded;
    out.event(
        "account_lifecycle",
        vec![
            ("action", s(action)),
            ("code", s(&code)),
            ("account", s(format!("{:032x}", recorded.account_vid.0))),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
            ("roles", Json::Arr(role_items)),
        ],
        &format!(
            "{} account {code} (control entry {:032x}, recorded at {}){}",
            match action {
                "open" => "opened",
                "close" => "closed",
                _ => "promoted to summary",
            },
            recorded.control_entry.0,
            recorded.recorded_at.0,
            if recorded.already_recorded {
                "; already recorded, nothing new was written"
            } else {
                ""
            },
        ),
    );
    Ok(())
}

pub fn parse_chart_specs(
    path: &str,
    text: &str,
    base_unit: fa_money::UnitId,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<AccountSpec>, UsageError> {
    parse_chart_specs_fail(path, text, base_unit, units).map_err(|f| match f {
        Fail::Usage(u) => u,
        _ => UsageError {
            message: "chart parse failure".to_string(),
            fix: "fa robot-docs examples".to_string(),
        },
    })
}

fn parse_chart_specs_fail(
    path: &str,
    text: &str,
    base_unit: fa_money::UnitId,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<AccountSpec>, Fail> {
    let doc = parse_json(path, text)?;
    let rows = doc.get("accounts").and_then(Json::as_arr).ok_or_else(|| {
        usage(
            "chart: `accounts` must be an array",
            "fa robot-docs examples",
        )
    })?;
    let mut accounts = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let what = format!("accounts[{i}]");
        let code = req_str(row, "code", &what)?;
        let name = row.get("name").and_then(Json::as_str).unwrap_or(code);
        let type_name = req_str(row, "type", &what)?;
        let account_type = AccountType::ALL
            .iter()
            .find(|(_, n, ..)| n.eq_ignore_ascii_case(type_name))
            .map(|(t, ..)| *t)
            .ok_or_else(|| {
                usage(
                    format!("{what}: unknown type `{type_name}`"),
                    "type: Asset|Liability|Equity|Revenue|Expense|Memo|Statistical|OffBalance",
                )
            })?;
        // A contra account (accumulated depreciation, treasury stock) states
        // the side opposite its type's; otherwise the type's side holds.
        let normal_balance = match row.get("normal_balance") {
            None | Some(Json::Null) => AccountType(account_type).normal_balance().unwrap_or(0),
            Some(Json::Str(side)) if side == "debit" => 0,
            Some(Json::Str(side)) if side == "credit" => 1,
            Some(_) => {
                return Err(usage(
                    format!("{what}: `normal_balance` must be \"debit\" or \"credit\""),
                    "normal_balance: \"credit\" (a contra account; omit it for the type's own side)",
                ));
            }
        };
        let is_leaf = row.get("leaf").and_then(Json::as_bool).unwrap_or(true);
        let unit_policy = match row.get("unit").and_then(Json::as_str) {
            None | Some("any") => UnitPolicy::AnyUnit,
            Some("any-currency") => UnitPolicy::AnyCurrency,
            Some("base") => UnitPolicy::Single(base_unit),
            Some(u) => UnitPolicy::Single(units.lookup(u).ok_or_else(|| {
                usage(
                    format!("{what}: unknown unit `{u}`"),
                    "unit: USD|EUR|…|base|any|any-currency",
                )
            })?),
        };
        let parent_code = row.get("parent").and_then(Json::as_str).map(str::to_string);
        // Balance bounds (plan §5.4–5.5): exact decimals in the
        // account's single unit and its normal-balance sign.
        let bound = |key: &str| -> Result<Option<i128>, Fail> {
            let text = match row.get(key) {
                None | Some(Json::Null) => return Ok(None),
                Some(Json::Str(text)) => text,
                Some(_) => {
                    return Err(usage(
                        format!("{what}: `{key}` must be a decimal string"),
                        format!("{key}: \"0.00\" (exact, in the account's unit)"),
                    ));
                }
            };
            let UnitPolicy::Single(unit) = unit_policy else {
                return Err(usage(
                    format!("{what}: `{key}` needs the account's single unit"),
                    "unit: \"USD\" (a balance bound is stated in one registered unit)",
                ));
            };
            let code = units.get(unit).map(|u| u.code.clone()).unwrap_or_default();
            Amount::parse(&format!("{text} {code}"), units)
                .map(|a| Some(a.mantissa))
                .map_err(|e| {
                    usage(
                        format!("{what}: {key} `{text}`: {e:?}"),
                        format!("{key}: \"0.00\" (exact, at the unit's scale)"),
                    )
                })
        };
        let (lower, upper) = (bound("lower_bound")?, bound("upper_bound")?);
        // A lifetime limit bounds the account's whole history; a
        // period limit (a budget cap) bounds each fiscal period.
        let scope = match row.get("limit_scope") {
            None | Some(Json::Null) => fa_journal::LimitScope::Lifetime,
            Some(Json::Str(s)) if s == "lifetime" => fa_journal::LimitScope::Lifetime,
            Some(Json::Str(s)) if s == "period" => fa_journal::LimitScope::Period,
            Some(other) => {
                return Err(usage(
                    format!("{what}: limit_scope {} is not a scope", other.render()),
                    "limit_scope: \"lifetime\" (default) or \"period\" (a budget cap per fiscal period)",
                ));
            }
        };
        if row.get("limit_scope").is_some_and(|v| *v != Json::Null)
            && lower.is_none()
            && upper.is_none()
        {
            return Err(usage(
                format!("{what}: limit_scope names no bound to scope"),
                "add lower_bound and/or upper_bound, or drop limit_scope",
            ));
        }
        let limit = (lower.is_some() || upper.is_some()).then_some(BalanceLimit {
            lower,
            upper,
            scope,
        });
        accounts.push(AccountSpec {
            code: code.to_string(),
            name: name.to_string(),
            account_type,
            normal_balance,
            is_leaf,
            unit_policy,
            parent_code,
            limit,
        });
    }
    Ok(accounts)
}

fn chart_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let sub = args.positional.get(1).map(String::as_str);
    if args.switch("--remove") && sub != Some("role") {
        return Err(usage(
            "--remove is an input to chart role only",
            "fa chart role <account> <role> --remove",
        ));
    }
    if args.flag("--as-known-at").is_some()
        && !matches!(
            (sub, args.positional.get(2).map(String::as_str)),
            (Some("roles"), _) | (Some("lot-policy"), Some("show"))
        )
    {
        return Err(usage(
            "--as-known-at is an input to chart roles and chart lot-policy show",
            "fa chart roles --as-known-at <seq> | fa chart lot-policy show --account <code> --as-known-at <seq>",
        ));
    }
    match sub {
        Some("role") => return crate::chart_role::role(ctx, args),
        Some("roles") => return crate::chart_role::roles(ctx, args),
        _ => {}
    }
    let who = ctx.principal(args);
    let out = &ctx.out;
    match sub {
        Some("import") => {
            // A chart comes from a file (or `-`), or from an embedded
            // template (plan §4.3, fa-48m): exactly one of the two.
            let capability = ctx.capability(args, &["schema_change"])?;
            let template = match args.flag("--template") {
                None => None,
                Some(name) => Some(templates::find(name).ok_or_else(|| {
                    let known: Vec<&str> = templates::TEMPLATES.iter().map(|t| t.name).collect();
                    usage(
                        format!("unknown chart template `{name}`"),
                        format!("fa chart templates --json lists them: {}", known.join(", ")),
                    )
                })?),
            };
            let (path, text) = match (template, args.positional.get(2)) {
                (Some(_), Some(file)) => {
                    return Err(usage(
                        format!("chart import takes a file or --template, not both (got `{file}`)"),
                        "fa chart import --template us-gaap-smb --book <dir>",
                    ));
                }
                (Some(t), None) => (format!("template:{}", t.name), t.text.to_string()),
                (None, Some(file)) => (file.clone(), ctx.files.read_text(file)?),
                (None, None) => {
                    return Err(usage(
                        "chart import needs a file or --template <name>",
                        "fa chart import chart.json --book <dir>  (or --template us-gaap-smb)",
                    ));
                }
            };
            let path = &path;
            let _ = parse_json(path, &text)?;
            let mut book = ctx.books.open(args)?;
            // `"unit": "base"` is the book's own base unit, journaled at
            // genesis, so one chart document serves a book in any currency.
            let base_unit = book.spec()?.base_unit;
            let units = &book.context().units;
            let accounts = parse_chart_specs_fail(path, &text, base_unit, units)?;
            let roles = crate::chart_role::chart_roles(path, &text, &accounts)?;
            let date = date_flag(args, DateDay(0))?;
            let key = match args.flag("--key") {
                Some(k) => k.as_bytes().to_vec(),
                None => templates::chart_key(&text).into_bytes(),
            };
            let installed = book.install_chart(&accounts, who, date, &key, &capability)??;
            // Each account role is its own control, keyed under the chart's
            // key, so a retried import completes them without duplicates.
            let mut role_items = Vec::with_capacity(roles.len());
            for (code, role) in &roles {
                let spec = fa::account_role::AccountRoleSpec {
                    account: fa_model::account_vid(book.context().book_id, code),
                    role: role.clone(),
                    assigned: true,
                };
                let role_key = crate::chart_role::seeded_role_key(
                    [key.as_slice(), format!(":role:{code}:{role}").as_bytes()].concat(),
                    &key,
                    code,
                    role,
                );
                let recorded = book.record_account_role(&spec, who, &role_key, &capability)??;
                role_items.push(crate::chart_role::account_role_json(
                    &recorded.control,
                    code,
                ));
            }
            out.at_book(&book)?;
            out.event(
                "chart_installed",
                vec![
                    ("accounts", Json::Int(installed.accounts as i128)),
                    (
                        "control_entry",
                        s(format!("{:032x}", installed.control_entry.0)),
                    ),
                    (
                        "recorded_at",
                        Json::Int(i128::from(installed.recorded_at.0)),
                    ),
                    ("template", template.map_or(Json::Null, |t| s(t.name))),
                    ("roles", Json::Arr(role_items)),
                ],
                &format!(
                    "installed {} accounts{} (control entry {:032x}, recorded at {}){}",
                    installed.accounts,
                    template.map_or_else(String::new, |t| format!(" from template {}", t.name)),
                    installed.control_entry.0,
                    installed.recorded_at.0,
                    if roles.is_empty() {
                        String::new()
                    } else {
                        format!("; {} account role(s) assigned", roles.len())
                    },
                ),
            );
            Ok(())
        }
        Some("lot-policy") => crate::disposal::policy_cmd(ctx, args),
        Some(action @ ("open" | "close" | "promote")) => chart_lifecycle(ctx, args, action),
        Some("templates") => {
            if let Some(extra) = args.positional.get(2) {
                return Err(usage(
                    format!("unexpected argument `{extra}`"),
                    "fa chart templates --json",
                ));
            }
            let mut items = Vec::with_capacity(templates::TEMPLATES.len());
            let mut human = Vec::with_capacity(templates::TEMPLATES.len());
            for template in templates::TEMPLATES {
                let listed = templates::listing(template).map_err(Fail::Internal)?;
                human.push(format!(
                    "{:<22} v{}  {:>3} accounts ({} leaves)  {}",
                    listed.name, listed.version, listed.accounts, listed.leaves, listed.description
                ));
                items.push(obj(vec![
                    ("name", s(listed.name)),
                    ("version", Json::Int(listed.version)),
                    ("description", s(&listed.description)),
                    ("accounts", Json::Int(listed.accounts as i128)),
                    ("leaves", Json::Int(listed.leaves as i128)),
                    ("key", s(&listed.key)),
                ]));
            }
            out.event(
                "chart_templates",
                vec![("templates", Json::Arr(items))],
                &human.join("\n"),
            );
            Ok(())
        }
        Some("list") => {
            let book = ctx.books.open(args)?;
            let rows = book.accounts()?;
            let units = &book.context().units;
            let items: Vec<Json> = rows
                .iter()
                .map(|a| Ok(obj(account_fields(a, units)?)))
                .collect::<Result<_, Fail>>()?;
            if out.json {
                out.event("accounts", vec![("accounts", Json::Arr(items))], "");
            } else {
                for a in &rows {
                    out.line(format!(
                        "{:<12} {:<32} {:<12} {}",
                        a.code,
                        a.name,
                        AccountType(a.account_type).name().unwrap_or("?"),
                        if a.is_leaf { "leaf" } else { "summary" }
                    ));
                }
            }
            Ok(())
        }
        Some("show") => {
            const EXAMPLE: &str = "fa chart show 1000 --book <dir> --json";
            let code = match args.positional.get(2) {
                Some(code) if args.positional.len() == 3 => code,
                _ => return Err(usage("chart show needs exactly one account code", EXAMPLE)),
            };
            let capability = ctx.capability(args, &["read"])?;
            let book = ctx.books.open_admitted(args, |book| {
                fa_policy::admit_read(&capability, capability.holder(), book.context().book_id)
                    .and_then(|()| {
                        fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
                    })
                    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                book.admit_current(&capability)??;
                Ok(())
            })?;
            let chart = book.chart_at(book.head()?, &capability)??;
            let units = &book.context().units;
            let accounts = chart.accounts();
            let Some(account) = accounts.values().find(|a| &a.code == code) else {
                let codes: Vec<&str> = accounts.values().map(|a| a.code.as_str()).collect();
                return Err(usage(
                    format!("no account `{code}` in the chart"),
                    nearest(code, &codes).map_or_else(
                        || "fa chart list --json lists every code".to_string(),
                        |n| format!("did you mean `fa chart show {n}`? (fa chart list --json lists every code)"),
                    ),
                ));
            };
            let code_of = |vid: &VId| accounts.get(vid).map(|a| a.code.clone());
            let parent = chart.parents().get(&account.vid).and_then(code_of);
            let mut children: Vec<String> = chart
                .children()
                .get(&account.vid)
                .map(|c| c.iter().filter_map(code_of).collect())
                .unwrap_or_default();
            children.sort();
            let effectivity = chart.account_effectivity(account.vid).unwrap_or_default();
            let day = |d: Option<DateDay>| d.map_or(Json::Null, |d| s(d.render()));
            let side = if account.normal_balance == 0 {
                "debit"
            } else {
                "credit"
            };
            let mut fields = account_fields(account, units)?;
            fields.extend([
                ("normal_side", s(side)),
                ("parent", parent.as_ref().map_or(Json::Null, s)),
                ("children", Json::Arr(children.iter().map(s).collect())),
                ("opened", day(effectivity.opened)),
                ("closed", day(effectivity.closed)),
                ("promoted_on", day(effectivity.promoted_on)),
                ("created_at", Json::Int(i128::from(account.created_at.0))),
            ]);
            let human = format!(
                "{} {} ({}, {}, {}-normal){}{}{}",
                account.code,
                account.name,
                AccountType(account.account_type).name().unwrap_or("?"),
                if account.is_leaf { "leaf" } else { "summary" },
                side,
                parent.map_or_else(String::new, |p| format!("\n  parent: {p}")),
                if children.is_empty() {
                    String::new()
                } else {
                    format!("\n  children: {}", children.join(", "))
                },
                effectivity
                    .closed
                    .map_or_else(String::new, |d| format!("\n  closed on {}", d.render())),
            );
            out.event("chart_account", vec![("account", obj(fields))], &human);
            Ok(())
        }
        other => Err(unhandled("chart", other)),
    }
}

/// One chart row as `chart list` and `chart show` print it (shape `account`).
fn account_fields(
    a: &fa_journal::AccountRow,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<(&'static str, Json)>, Fail> {
    let bound = |a: &fa_journal::AccountRow, m: Option<i128>| -> Result<Json, Fail> {
        match (a.unit_policy, m) {
            (UnitPolicy::Single(u), Some(m)) => Ok(s(render_amount(Amount::new(u, m), units)?)),
            _ => Ok(Json::Null),
        }
    };
    Ok(vec![
        ("lower_bound", bound(a, a.limit.and_then(|l| l.lower))?),
        ("upper_bound", bound(a, a.limit.and_then(|l| l.upper))?),
        (
            "limit_scope",
            a.limit.map_or(Json::Null, |l| {
                s(match l.scope {
                    fa_journal::LimitScope::Lifetime => "lifetime",
                    fa_journal::LimitScope::Period => "period",
                })
            }),
        ),
        ("code", s(&a.code)),
        ("name", s(&a.name)),
        ("type", s(AccountType(a.account_type).name().unwrap_or("?"))),
        ("leaf", Json::Bool(a.is_leaf)),
        (
            "unit",
            s(match a.unit_policy {
                UnitPolicy::Single(u) => registered_unit_code(u, units)?,
                UnitPolicy::AnyCurrency => "any-currency".into(),
                UnitPolicy::AnyUnit => "any".into(),
            }),
        ),
    ])
}

// ---------------------------------------------------------------------------
// period
// ---------------------------------------------------------------------------

struct OpeningPreview {
    scheduled: Vec<Json>,
    blocked: Vec<Json>,
    tick: Option<VId>,
}

/// Render the actual prepared opening effects. The kernel has already run
/// the same admission, availability and execution-budget checks as commit;
/// this list is never inferred from merely due schedule candidates.
fn opening_preview(book: &Book, plan: &fa_journal::TransitionPlan) -> Result<OpeningPreview, Fail> {
    let Some(effects) = &plan.opening_effects else {
        return Ok(OpeningPreview {
            scheduled: Vec::new(),
            blocked: Vec::new(),
            tick: None,
        });
    };
    let mut scheduled = Vec::with_capacity(effects.minted.len());
    for (target, reversal) in &effects.minted {
        let Some((entry, _)) = book.read_entry(target.vid)? else {
            return Err(Fail::Internal("prepared reversal target is missing".into()));
        };
        if entry.entry_digest != target.entry_digest {
            return Err(Fail::Internal(
                "prepared reversal target digest changed".into(),
            ));
        }
        let (reverse_on, _) = fa_journal::schedule::auto_reverse(&entry.proposal)
            .map_err(Fail::Internal)?
            .ok_or_else(|| Fail::Internal("prepared reversal target has no schedule".into()))?;
        scheduled.push(obj(vec![
            (
                "schedule",
                s(format!(
                    "{:032x}",
                    fa_journal::rows::schedule_vid(target.vid).0
                )),
            ),
            ("target", s(format!("{:032x}", target.vid.0))),
            ("target_digest", s(hex(&target.entry_digest))),
            ("reverse_on", s(reverse_on.render())),
            ("reversal", s(format!("{:032x}", reversal.vid.0))),
            ("reversal_digest", s(hex(&reversal.entry_digest))),
        ]));
    }
    let blocked = effects
        .blocked
        .iter()
        .map(|(target, reason)| {
            obj(vec![
                ("target", s(format!("{:032x}", target.vid.0))),
                ("target_digest", s(hex(&target.entry_digest))),
                ("reason", s(reason)),
            ])
        })
        .collect();
    Ok(OpeningPreview {
        scheduled,
        blocked,
        tick: effects.tick,
    })
}

fn period_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let sub = args.positional.get(1).map(String::as_str);
    if args.switch("--dry-run") {
        if !matches!(
            sub,
            Some("open" | "soft-close" | "close" | "lock" | "reopen")
        ) {
            return Err(usage(
                "--dry-run prepares a period transition only",
                "fa period <transition> <code> --dry-run --json",
            ));
        }
        if args.flag("--plan-out").is_some()
            || args.flag("--plan").is_some()
            || !args.flag_all("--approval").is_empty()
        {
            return Err(usage(
                "--dry-run returns a proposal inline and cannot be combined with --plan-out, --plan, or --approval",
                "prepare with --dry-run first; an authorized owner commits the exact returned bytes separately",
            ));
        }
    }
    match sub {
        Some("create") => {
            let fy: i32 = args
                .require("--fiscal-year", "2026")?
                .parse()
                .map_err(|_| usage("--fiscal-year must be a year", "--fiscal-year 2026"))?;
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["schema_change"])?;
            let mut book = ctx.books.open(args)?;
            let (seq, periods) = book.create_periods(fy, principal, &capability)??;
            out.at_book(&book)?;
            let codes: Vec<Json> = periods.iter().map(|p| s(&p.code)).collect();
            out.event("periods_created", vec![("fiscal_year", Json::Int(i128::from(fy))), ("periods", Json::Arr(codes)), ("recorded_at", Json::Int(i128::from(seq.0)))], &format!("recorded {} periods for FY{fy}; inspect birth states with `fa period list` and open current periods with `fa period open <code>`", periods.len()));
            Ok(())
        }
        Some("list") => {
            let book = ctx.books.open(args)?;
            let rows = book.periods()?;
            let items: Vec<Json> = rows
                .iter()
                .map(|p| {
                    obj(vec![
                        ("code", s(&p.code)),
                        ("state", s(p.state.name())),
                        ("kind", s(kind_name(p.kind))),
                        ("start", s(p.start.render())),
                        ("end", s(p.end.render())),
                        ("fiscal_year", Json::Int(i128::from(p.fiscal_year))),
                    ])
                })
                .collect();
            if out.json {
                out.event("periods", vec![("periods", Json::Arr(items))], "");
            } else {
                for p in &rows {
                    out.line(format!(
                        "{:<14} {:<10} {:<11} {} .. {}",
                        p.code,
                        p.state.name(),
                        kind_name(p.kind),
                        p.start.render(),
                        p.end.render()
                    ));
                }
            }
            Ok(())
        }
        Some(t @ ("open" | "soft-close" | "close" | "lock" | "reopen")) => {
            let code = args.positional.get(2).ok_or_else(|| {
                usage(
                    format!("period {t} needs a period code"),
                    format!("fa period {t} FY2026-P03 --book <dir>"),
                )
            })?;
            let transition = match t {
                "open" => PeriodTransition::Open,
                "soft-close" => PeriodTransition::SoftClose,
                "close" => PeriodTransition::Close,
                "lock" => PeriodTransition::Lock,
                _ => PeriodTransition::Reopen {
                    to: match args.flag("--to").unwrap_or("open") {
                        "open" => PeriodState::Open,
                        "soft-closed" => PeriodState::SoftClosed,
                        other => {
                            return Err(usage(format!("--to `{other}`"), "--to open|soft-closed"));
                        }
                    },
                },
            };
            // Every transition is journaled with its reason (plan §7.3,
            // fa-cvg): a registered name or code of the transition's scope.
            // A routine open or soft close defaults to Scheduled; close, lock
            // and reopen say why. The kernel refuses an unregistered code. A
            // plan carries the reason its approvals bind.
            let scope = fa_journal::period::reason_scope(transition);
            let reasons = ReasonCodes::embedded()
                .map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;
            let reason: Option<u16> = match args.flag("--reason") {
                Some(_) if args.flag("--plan").is_some() => {
                    return Err(usage(
                        "--reason does not apply to --plan: the plan carries the reason its approvals bind",
                        format!("fa period {t} {code} --plan <file> [--approval <vid>]..."),
                    ));
                }
                None if args.flag("--plan").is_some() => None,
                Some(given) => Some(match given.parse::<u16>() {
                    Ok(number) => number,
                    Err(_) => reasons
                        .rows
                        .iter()
                        .find(|r| r.scope == scope && r.name == given)
                        .map(|r| r.code)
                        .ok_or_else(|| {
                            usage(
                                format!("--reason `{given}` is not a registered {scope} reason"),
                                format!("--reason <name>, one of: {}", reasons.listing(scope)),
                            )
                        })?,
                }),
                None if matches!(
                    transition,
                    PeriodTransition::Open | PeriodTransition::SoftClose
                ) =>
                {
                    Some(
                        reasons
                            .rows
                            .iter()
                            .find(|r| r.scope == scope && r.name == "Scheduled")
                            .map(|r| r.code)
                            .ok_or_else(|| {
                                Fail::Internal(format!(
                                    "reason_codes.toml has no {scope} Scheduled"
                                ))
                            })?,
                    )
                }
                None => {
                    return Err(usage(
                        format!("period {t} needs --reason: the journal records why"),
                        format!(
                            "fa period {t} {code} --reason <name>, one of: {}",
                            reasons.listing(scope)
                        ),
                    ));
                }
            };
            let who = ctx.principal(args);
            let op = fa_journal::policy::steward()
                .map_err(BookError::Kernel)?
                .transition_op("PeriodControl", fa_journal::transition_name(transition))
                .ok_or_else(|| {
                    Fail::Internal(format!("no PeriodControl {t} rule in sod_policy.toml"))
                })?;
            // Opening may publish due scheduled reversals atomically with the
            // period transition. The embedded owner authorizes both effects;
            // a launch-bound capability remains unchanged in `capability`.
            let implied_ops = if matches!(transition, PeriodTransition::Open) {
                vec![op.name(), "post", "read"]
            } else {
                vec![op.name()]
            };
            let capability = ctx.capability(args, &implied_ops)?;
            // The default key observes the period's current version below.
            // Class admission must precede that observation too.
            fa_policy::require_class(&capability, Some(EntryClass::PERIOD_CONTROL))
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            let plan_only = period_plan_only("period", args);
            let read_only_bound_preview =
                ctx.authority().is_some() && plan_only && !capability.holds(op);
            let mut book = ctx.books.open(args)?;
            let transition_key = |book: &Book| -> Result<Vec<u8>, Fail> {
                if let Some(key) = args.flag("--key") {
                    return Ok(key.as_bytes().to_vec());
                }
                // The visible period row's version starts at its state
                // transition. Reopening can return to the same state name,
                // while unrelated approvals do not change this version.
                let version = if read_only_bound_preview {
                    book.read_scope(who, &capability)??
                        .period_at(code, None)??
                        .map(|period| period.created_at)
                } else {
                    book.period_transition_version(code, transition, who, &capability, plan_only)??
                }
                .map_or(0, |seq| seq.0);
                let digest = fa_model::domain_digest(
                    b"fa:period-transition-key:v1",
                    &[code.as_bytes(), t.as_bytes(), &version.to_le_bytes()],
                );
                Ok(hex(&digest).into_bytes())
            };
            let approval_flags = args.flag_all("--approval");
            // Every branch but the plan commit has a reason of its own.
            let given_reason = || {
                reason.ok_or_else(|| Fail::Internal("only a period plan carries its reason".into()))
            };
            let operator_plan_actions = |path: &str| {
                if !out.is_bound() || !out.can_confirm() {
                    return Vec::new();
                }
                let mut command = format!(
                    "period {t} {} --plan {}",
                    quoted_argument(code),
                    quoted_argument(path)
                );
                if t == "reopen"
                    && let Some(to) = args.flag("--to")
                {
                    command.push_str(&format!(" --to {}", quoted_argument(to)));
                }
                vec![(
                    operator_command(args, &command),
                    OPERATOR_PLAN_GUIDANCE.into(),
                )]
            };
            // A plan seals the description once (R4), so an approval
            // recorded by another principal, in another process, binds the
            // proposal the commit rebuilds from the plan's inputs. Plan files
            // resolve against the caller's working directory, as every file
            // argument does (a daemon writes and reads the client's).
            if args.switch("--dry-run") {
                let key = transition_key(&book)?;
                // Read-only sessions may inspect the state-machine proposal.
                // Select that limited scope before execution; never turn an
                // actual rehearsal refusal into a successful fallback.
                let plan = if matches!(transition, PeriodTransition::Open)
                    && capability.holds(op)
                    && capability.holds(fa_policy::Op::Post)
                {
                    book.plan_open_transition(code, who, given_reason()?, &key, &capability)??
                } else {
                    book.plan_transition(code, transition, who, given_reason()?, &key)??
                };
                let digest = book.plan_digest(&plan)??;
                let bytes = plan
                    .encode()
                    .map_err(|e| Fail::Internal(format!("plan encoding: {e}")))?;
                let encoded = hex(&bytes);
                let OpeningPreview {
                    scheduled,
                    blocked,
                    tick: reversal_tick,
                } = opening_preview(&book, &plan)?;
                let scope = if plan.opening_effects.is_some() {
                    "period-opening-effects"
                } else {
                    "period-transition-proposal"
                };
                let proposal_only_open =
                    matches!(transition, PeriodTransition::Open) && plan.opening_effects.is_none();
                let mints = if proposal_only_open {
                    " Scheduled reversals have not been rehearsed; an authorized operator must prepare a full opening plan before publication.".to_owned()
                } else if plan.opening_effects.is_none() {
                    String::new()
                } else {
                    format!(
                        " The authenticated opening prepares {} scheduled reversal(s) and {} blocked outcome(s); any change to these outcomes requires a new plan.",
                        scheduled.len(),
                        blocked.len(),
                    )
                };
                let actions = if proposal_only_open {
                    Vec::new()
                } else {
                    operator_plan_actions("-")
                };
                let guidance = actions
                    .first()
                    .map_or_else(String::new, |(command, why)| format!("\n{why}: {command}"));
                out.event_with_actions(
                    "period_plan",
                    vec![
                        ("period", s(&plan.period_code)),
                        ("from", s(plan.from.name())),
                        ("to", s(plan.to.name())),
                        ("principal", s(format!("{:032x}", plan.principal_ref.0))),
                        ("proposal_digest", s(hex(&digest))),
                        ("bytes", s(&encoded)),
                        ("scope", s(scope)),
                        ("scheduled_reversals", Json::Arr(scheduled)),
                        ("blocked_reversals", Json::Arr(blocked)),
                        (
                            "reversal_tick",
                            reversal_tick.map_or(Json::Null, |t| s(format!("{:032x}", t.0))),
                        ),
                    ],
                    &format!("{}: planned {} → {}; nothing was written.{mints} Approvals bind proposal {}. Commit authority and required approvals are checked separately.{guidance}\nCanonical period plan bytes (hex):\n{encoded}", plan.period_code, plan.from.name(), plan.to.name(), hex(&digest)),
                    &actions,
                );
                return Ok(());
            }
            if let Some(path) = args.flag("--plan-out") {
                if args.flag("--plan").is_some() || !approval_flags.is_empty() {
                    return Err(usage(
                        "--plan-out writes a plan and commits nothing",
                        format!(
                            "commit it with `fa period {t} {code} --plan <file> [--approval <vid>]...`"
                        ),
                    ));
                }
                if path.is_empty() || path == "-" {
                    return Err(usage(
                        "--plan-out names a new file; - is not an output file",
                        "use --dry-run to receive the complete plan bytes as hex on stdout",
                    ));
                }
                let key = transition_key(&book)?;
                let plan = if matches!(transition, PeriodTransition::Open) {
                    book.plan_open_transition(code, who, given_reason()?, &key, &capability)??
                } else {
                    book.plan_transition(code, transition, who, given_reason()?, &key)??
                };
                let digest = book.plan_digest(&plan)??;
                let bytes = plan
                    .encode()
                    .map_err(|e| Fail::Internal(format!("plan encoding: {e}")))?;
                let OpeningPreview {
                    scheduled,
                    blocked,
                    tick: reversal_tick,
                } = opening_preview(&book, &plan)?;
                write_post_plan(&ctx.files, path, &bytes)?;
                let actions = operator_plan_actions(path);
                let guidance = actions
                    .first()
                    .map_or_else(String::new, |(command, why)| format!("\n{why}: {command}"));
                out.event_with_actions(
                    "period_planned",
                    vec![
                        ("period", s(&plan.period_code)),
                        ("from", s(plan.from.name())),
                        ("to", s(plan.to.name())),
                        ("proposal_digest", s(hex(&digest))),
                        ("plan", s(path)),
                        ("scope", s(if plan.opening_effects.is_some() { "period-opening-effects" } else { "period-transition-proposal" })),
                        ("scheduled_reversals", Json::Arr(scheduled)),
                        ("blocked_reversals", Json::Arr(blocked)),
                        ("reversal_tick", reversal_tick.map_or(Json::Null, |tick| s(format!("{:032x}", tick.0)))),
                    ],
                    &format!(
                        "{}: planned {} → {}; approvals bind proposal {}; commit with --plan {path}{guidance}",
                        plan.period_code,
                        plan.from.name(),
                        plan.to.name(),
                        hex(&digest)
                    ),
                    &actions,
                );
                return Ok(());
            }
            let tr = match args.flag("--plan") {
                Some(path) => {
                    let bytes =
                        read_plan_bytes(&ctx.files, path, b"fa:period-plan", "period transition")?;
                    let plan = fa_journal::TransitionPlan::decode(&bytes).map_err(|e| {
                        usage(
                            format!("{path} is not a period plan: {e}"),
                            format!("write one with `fa period {t} {code} --plan-out <file>`"),
                        )
                    })?;
                    if plan.period_code != *code || !plan.is_for(transition) {
                        return Err(usage(
                            format!(
                                "{path} plans `{}` {} → {}, not `{t} {code}`",
                                plan.period_code,
                                plan.from.name(),
                                plan.to.name()
                            ),
                            "commit a plan with the subcommand and period it was made for",
                        ));
                    }
                    let digest = book.plan_digest(&plan)??;
                    let approvals = approval_flags
                        .iter()
                        .map(|v| {
                            Ok(fa_model::ApprovalRef {
                                approval_vid: parse_vid(v, "--approval")?,
                                approved_digest: digest,
                            })
                        })
                        .collect::<Result<Vec<_>, Fail>>()?;
                    book.transition_planned(&plan, transition, &capability, &approvals)??
                }
                None if !approval_flags.is_empty() => {
                    return Err(usage(
                        "--approval binds a planned proposal",
                        format!(
                            "plan first with `fa period {t} {code} --plan-out <file>`, approve its proposal_digest with `fa approve --proposal`, then commit with `--plan <file> --approval <vid>`"
                        ),
                    ));
                }
                None => {
                    let key = transition_key(&book)?;
                    book.transition_period(
                        code,
                        transition,
                        who,
                        given_reason()?,
                        &key,
                        &capability,
                    )??
                }
            };
            out.at_book(&book)?;
            out.effective(format!("period:{}", tr.period));
            if tr.already_recorded {
                // An identical retry (fa-l93 D13): the request's recorded
                // control entry, nothing new written.
                let Some((entry, recorded_at)) = book.read_entry(tr.control_entry)? else {
                    return Err(Fail::Book(BookError::Kernel(
                        fa_journal::KernelError::Corrupt(
                            "a recorded period control entry is absent".into(),
                        ),
                    )));
                };
                out.event(
                    "recorded",
                    vec![
                        ("vid", s(format!("{:032x}", tr.control_entry.0))),
                        ("entry_digest", s(hex(&entry.entry_digest))),
                        ("recorded_at", Json::Int(i128::from(recorded_at.0))),
                        ("requested", Json::Null),
                        ("moved", Json::Null),
                    ],
                    &format!(
                        "{}: {} → {} already recorded as {:032x} at {} (same idempotency key); nothing new was written",
                        tr.period,
                        tr.from.name(),
                        tr.to.name(),
                        tr.control_entry.0,
                        recorded_at.0
                    ),
                );
                return Ok(());
            }
            out.event(
                "period_transitioned",
                vec![
                    ("period", s(&tr.period)),
                    ("from", s(tr.from.name())),
                    ("to", s(tr.to.name())),
                    ("control_entry", s(format!("{:032x}", tr.control_entry.0))),
                    ("recorded_at", Json::Int(i128::from(tr.recorded_at.0))),
                ],
                &format!(
                    "{}: {} → {} (recorded at {})",
                    tr.period,
                    tr.from.name(),
                    tr.to.name(),
                    tr.recorded_at.0
                ),
            );
            Ok(())
        }
        other => Err(unhandled("period", other)),
    }
}

// ---------------------------------------------------------------------------
// approve
// ---------------------------------------------------------------------------

/// `fa approve --proposal <digest>` (R4) or `fa approve --review <file|-|hex> --digest <64-hex>`:
/// record an Approval binding a planned proposal's digest or a portable entry,
/// allocation or settlement review under the caller's capability.
fn approve_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if crate::principal::detached_approval(ctx, args)? {
        return Ok(());
    }
    if let Some(input) = args.flag("--proposals") {
        if args.positional.len() != 1
            || args.flag_all("--proposals").len() != 1
            || ["--proposal", "--review", "--digest"]
                .iter()
                .any(|flag| args.flag(flag).is_some())
        {
            return Err(usage(
                "--proposals occurs once, takes no positional arguments, and cannot be combined with --proposal, --review or --digest",
                APPROVAL_GROUP_EXAMPLE,
            ));
        }
        let capability = ctx.capability(args, &["approve"])?;
        let routed_through_daemon = ctx.routed_through_daemon();
        let files = &ctx.files;
        let mut parsed_digests = None;
        let mut key = None;
        let mut book = ctx.books.open_admitted(args, |book| {
            fa_policy::admit_base(
                &capability,
                &fa_policy::Intent {
                    principal: capability.holder(),
                    trunk: true,
                    op: fa_policy::Op::Approve,
                    book: book.context().book_id,
                    legs: &[],
                },
            )
            .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
            .and_then(|()| fa_policy::require_class(&capability, None))
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            book.admit_current(&capability)??;
            // Admit current launch authority before observing group input or the
            // client key. Validate the complete selection and load the key before
            // stamping HEAD, committing an AccessEvent, or publishing approvals.
            parsed_digests = Some(read_approval_group(files, input)?);
            key = crate::principal::load_principal_key_from_files(
                files,
                routed_through_daemon,
                args,
                "--sign-key",
            )?;
            Ok(())
        })?;
        let digests = parsed_digests
            .ok_or_else(|| Fail::Internal("approval group digests are missing".into()))?;
        for digest in digests {
            // Each native transaction rechecks current authority, revocation,
            // policy epoch and signing key before its idempotency lookup.
            let approved = match &key {
                Some(key) => book.approve_signed(capability.clone(), digest, key)??,
                None => book.approve(capability.clone(), digest)??,
            };
            emit_approved(&ctx.out, &book, approved)?;
        }
        return Ok(());
    }
    if let Some(review_arg) = args.flag("--review") {
        if args.flag("--proposal").is_some() {
            return Err(usage(
                "supply either --proposal <digest> or --review <file|-|hex> --digest <64-hex>, not both",
                "fa approve --review <file|-|hex> --digest <review_digest>",
            ));
        }
        let digest_text = args.require("--digest", "<64-hex review_digest>")?;
        let digest = parse_digest(digest_text, "--digest")?;
        let preflight_cap = ctx.capability(args, &["read", "approve"])?;
        for op in [fa_policy::Op::Read, fa_policy::Op::Approve] {
            fa_policy::require(&preflight_cap, op, "approving a saved review")
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        if preflight_cap.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        fa_policy::admit_direct_write(&preflight_cap)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        ctx.books.admit_current_before_input(args, &preflight_cap)?;
        let bytes = read_review_bytes(&ctx.files, review_arg, ctx.out.is_bound())?;
        return approve_any_review_bytes(ctx, args, &bytes, digest);
    }
    if args.flag("--digest").is_some() {
        return Err(usage(
            "--digest requires --review",
            "fa approve --review <file|-|hex> --digest <review_digest>, or fa approve --proposal <proposal_digest>",
        ));
    }
    let text = args.flag("--proposal").ok_or_else(|| {
        usage(
            "approve needs --proposal <digest> (or --review <file|-|hex> --digest <review_digest>)",
            "fa approve --proposal <proposal_digest> (64 hex, printed by `fa period <t> <code> --plan-out <file>`)",
        )
    })?;
    let digest = parse_digest(text, "--proposal")?;
    let capability = ctx.capability(args, &["approve"])?;
    let routed_through_daemon = ctx.routed_through_daemon();
    let files = &ctx.files;
    let mut key = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_base(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Approve,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
        .and_then(|()| fa_policy::require_class(&capability, None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        key = crate::principal::load_principal_key_from_files(
            files,
            routed_through_daemon,
            args,
            "--sign-key",
        )?;
        Ok(())
    })?;
    let approved = match &key {
        Some(key) => book.approve_signed(capability, digest, key)??,
        None => book.approve(capability, digest)??,
    };
    emit_approved(&ctx.out, &book, approved)
}

const APPROVAL_GROUP_EXAMPLE: &str = "fa approve --proposals '<JSON array of 64-hex digests>' --as <approver>, or --proposals - for stdin; at most 4096 unique digests and 1 MiB";
const MAX_APPROVAL_GROUP_BYTES: usize = 1024 * 1024;
const MAX_APPROVAL_GROUP_MEMBERS: usize = 4096;

fn read_approval_group(files: &Files, input: &str) -> Result<Vec<[u8; 32]>, Fail> {
    let oversized = || usage("approval group exceeds 1 MiB", APPROVAL_GROUP_EXAMPLE);
    let bytes = if input == "-" {
        match &files.stdin {
            Stdin::Forwarded(bytes) => {
                if bytes.len() > MAX_APPROVAL_GROUP_BYTES {
                    return Err(oversized());
                }
                bytes.clone()
            }
            Stdin::Missing => {
                return Err(usage(
                    "--proposals - needs forwarded stdin",
                    APPROVAL_GROUP_EXAMPLE,
                ));
            }
            Stdin::Process => {
                let mut bytes = Vec::new();
                std::io::stdin()
                    .lock()
                    .take(MAX_APPROVAL_GROUP_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|error| {
                        usage(
                            format!("approval group stdin: {error}"),
                            APPROVAL_GROUP_EXAMPLE,
                        )
                    })?;
                bytes
            }
        }
    } else {
        if input.len() > MAX_APPROVAL_GROUP_BYTES {
            return Err(oversized());
        }
        input.as_bytes().to_vec()
    };
    if bytes.len() > MAX_APPROVAL_GROUP_BYTES {
        return Err(oversized());
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| usage("approval group must be UTF-8 JSON", APPROVAL_GROUP_EXAMPLE))?;
    let Json::Arr(values) = json::parse(text).map_err(|error| {
        usage(
            format!("invalid approval group JSON: {error}"),
            APPROVAL_GROUP_EXAMPLE,
        )
    })?
    else {
        return Err(usage(
            "approval group must be a JSON array",
            APPROVAL_GROUP_EXAMPLE,
        ));
    };
    if values.is_empty() || values.len() > MAX_APPROVAL_GROUP_MEMBERS {
        return Err(usage(
            "approval group needs 1 to 4096 digests",
            APPROVAL_GROUP_EXAMPLE,
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let text = value.as_str().ok_or_else(|| {
                usage(
                    format!("approval group member {index} must be a digest string"),
                    APPROVAL_GROUP_EXAMPLE,
                )
            })?;
            let digest = parse_digest(text, &format!("approval group member {index}"))?;
            if !seen.insert(digest) {
                return Err(usage(
                    format!("duplicate approval group digest at member {index}"),
                    APPROVAL_GROUP_EXAMPLE,
                ));
            }
            Ok(digest)
        })
        .collect()
}

pub(crate) fn emit_approved(
    out: &Out,
    book: &Book,
    approved: fa_journal::Approved,
) -> Result<(), Fail> {
    out.at_book(book)?;
    let approval = approved.approval();
    let recorded_at = approved.recorded_at();
    let (epoch, already) = match approved {
        fa_journal::Approved::Recorded {
            security_policy_epoch,
            ..
        } => (Json::Int(i128::from(security_policy_epoch)), false),
        fa_journal::Approved::AlreadyRecorded { .. } => (Json::Null, true),
    };
    out.event(
        "approved",
        vec![
            (
                "approval_vid",
                s(format!("{:032x}", approval.approval_vid.0)),
            ),
            ("approved_digest", s(hex(&approval.approved_digest))),
            ("security_policy_epoch", epoch),
            ("recorded_at", Json::Int(i128::from(recorded_at.0))),
            ("already_recorded", Json::Bool(already)),
        ],
        &format!(
            "approval {:032x} of proposal {} ({})",
            approval.approval_vid.0,
            hex(&approval.approved_digest),
            if already {
                "already recorded"
            } else {
                "recorded"
            }
        ),
    );
    Ok(())
}

/// Admit complete current authority before a command observes book metadata.
pub(crate) fn admit_whole_book_read(
    book: &Book,
    capability: &Capability,
    ops: &[fa_policy::Op],
    purpose: &str,
) -> Result<(), Fail> {
    admit_whole_book_read_class(book, capability, ops, purpose, None)
}

pub(crate) fn admit_whole_book_read_class(
    book: &Book,
    capability: &Capability,
    ops: &[fa_policy::Op],
    purpose: &str,
    class: Option<EntryClass>,
) -> Result<(), Fail> {
    fa_policy::admit_read(capability, capability.holder(), book.context().book_id)
        .and_then(|()| match class {
            Some(class) => {
                fa_policy::reach_class(capability, &fa_policy::Reach::whole_book(true), None, class)
            }
            None => fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None),
        })
        .and_then(|()| {
            for op in ops {
                fa_policy::require(capability, *op, purpose)?;
            }
            Ok(())
        })
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.read_scope(capability.holder(), capability)??;
    Ok(())
}

/// Issue, inspect or revoke a retained capability under current authority.
fn capability_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(1).map(String::as_str) {
        Some("revoke") => {
            let commitment_text = args.require("--commitment", "<64-hex>")?;
            let revoked_commitment = parse_digest(commitment_text, "--commitment")?;
            let capability = ctx.capability(args, &["read"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                if capability.profile() == fa_policy::Profile::Agent {
                    return Err(Fail::Refusal(fa_journal::policy::refusal(
                        &fa_policy::Denial::AgentOnTrunk,
                    )));
                }
                fa_policy::admit_direct_write(&capability)
                    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                admit_whole_book_read_class(
                    book,
                    &capability,
                    &[fa_policy::Op::IssueCapability],
                    "revoking a capability",
                    Some(EntryClass::POLICY_CONTROL),
                )
            })?;
            let default_date = book
                .spec()?
                .opening_date
                .or_else(|| book.periods().ok()?.first().map(|p| p.start))
                .unwrap_or(DateDay(0));
            let date = date_flag(args, default_date)?;
            // Issuance's default key is the commitment itself. Capability events
            // share (book, principal, key) outcome claims (2dde2be2b), so the
            // revocation needs its own default or the issuer could never revoke.
            let key = args
                .flag("--key")
                .map(|k| k.as_bytes().to_vec())
                .unwrap_or_else(|| {
                    [b"capability-revoke:".as_slice(), &revoked_commitment].concat()
                });
            let default_desc = format!("capability revoke {}", hex(&revoked_commitment));
            let description = args.flag("--description").unwrap_or(&default_desc);
            let revoked =
                book.revoke_capability(capability, revoked_commitment, date, &key, description)??;
            ctx.out.at_book(&book)?;
            ctx.out.event(
                "capability_revoked",
                vec![
                    (
                        "control_entry",
                        s(format!("{:032x}", revoked.control_entry.0)),
                    ),
                    ("recorded_at", Json::Int(i128::from(revoked.recorded_at.0))),
                    ("already_recorded", Json::Bool(revoked.already_recorded)),
                ],
                &format!(
                    "revoked capability {} at {} ({})",
                    hex(&revoked_commitment),
                    revoked.recorded_at.0,
                    if revoked.already_recorded {
                        "already recorded"
                    } else {
                        "recorded"
                    }
                ),
            );
            Ok(())
        }
        Some("issue") => capability_issue(ctx, args),
        Some("list") => {
            let capability = ctx.capability(args, &["read"])?;
            let book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(book, &capability, &[], "listing issued capabilities")
            })?;
            let issued = book.issued_capabilities()?;
            ctx.out.at_book(&book)?;
            let rows: Vec<Json> = issued.iter().map(issued_json).collect();
            let human = if issued.is_empty() {
                "no capability has been issued in this book".to_string()
            } else {
                issued
                    .iter()
                    .map(|i| {
                        format!(
                            "{} holder {:032x} {} ops [{}] issued at {}{}",
                            hex(&i.commitment),
                            i.capability.holder().0,
                            i.capability.profile().name(),
                            i.capability
                                .ops()
                                .iter()
                                .map(|op| op.name())
                                .collect::<Vec<_>>()
                                .join(","),
                            i.issued_at.0,
                            i.revoked_at
                                .map(|at| format!(", revoked at {}", at.0))
                                .unwrap_or_default()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            ctx.out.event(
                "capabilities_issued",
                vec![("capabilities", Json::Arr(rows))],
                &human,
            );
            Ok(())
        }
        Some("show") => {
            let commitment =
                parse_digest(args.require("--commitment", "<64-hex>")?, "--commitment")?;
            let capability = ctx.capability(args, &["read"])?;
            let book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(book, &capability, &[], "showing an issued capability")
            })?;
            let Some(issued) = book.issued_capability(&commitment)? else {
                return Err(Refusal::new(
                    fa_journal::refusal::code::CAPABILITY_NOT_ISSUED,
                    exit::SAFETY,
                    format!(
                        "no capability with commitment {} was issued in this book",
                        hex(&commitment)
                    ),
                    "plan §14.2 (issuance is a journaled control entry; bead fa-v62)",
                    "list the book's issued capabilities with `fa capability list --json`",
                )
                .into());
            };
            ctx.out.at_book(&book)?;
            let row = issued_json(&issued);
            ctx.out.event(
                "capability_issued_detail",
                vec![("capability", row)],
                &format!(
                    "capability {} issued at {} to holder {:032x}",
                    hex(&issued.commitment),
                    issued.issued_at.0,
                    issued.capability.holder().0
                ),
            );
            Ok(())
        }
        other => Err(unhandled("capability", other)),
    }
}

/// One journaled issuance as robot data (plan §14.2, fa-v62).
fn issued_json(i: &fa_journal::IssuedCapability) -> Json {
    let cap = &i.capability;
    obj(vec![
        ("commitment", s(hex(&i.commitment))),
        ("control_entry", s(format!("{:032x}", i.control_entry.0))),
        ("holder", s(format!("{:032x}", cap.holder().0))),
        ("issuer", s(format!("{:032x}", cap.issuer().0))),
        ("profile", s(cap.profile().name())),
        (
            "ops",
            Json::Arr(cap.ops().iter().map(|op| s(op.name())).collect()),
        ),
        (
            "ceilings",
            Json::Arr(
                cap.ceilings()
                    .iter()
                    .map(|(unit, max)| {
                        obj(vec![
                            ("unit_id", Json::Int(i128::from(unit.0))),
                            ("max_mantissa", Json::Int(*max)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "daily_totals",
            Json::Arr(
                cap.daily_totals()
                    .iter()
                    .map(|(unit, max)| {
                        obj(vec![
                            ("unit_id", Json::Int(i128::from(unit.0))),
                            ("max_mantissa", Json::Int(*max)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "daily_root",
            cap.daily_root().map_or(Json::Null, |root| s(hex(&root))),
        ),
        (
            "expires_at",
            cap.expires_at()
                .map_or(Json::Null, |at| Json::Int(i128::from(at.0))),
        ),
        (
            "books",
            cap.books().map_or(Json::Null, |books| {
                Json::Arr(books.iter().map(|book| s(book.to_hex())).collect())
            }),
        ),
        (
            "accounts",
            cap.accounts()
                .map_or(Json::Null, |roots| Json::Arr(roots.iter().map(s).collect())),
        ),
        (
            "periods",
            cap.periods().map_or(Json::Null, |periods| {
                Json::Arr(periods.iter().map(s).collect())
            }),
        ),
        (
            "effective_through",
            cap.effective_bound()
                .map_or(Json::Null, |day| s(day.render())),
        ),
        (
            "known_at_most",
            cap.known_at_pin()
                .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
        ),
        (
            "branch",
            cap.branch().map_or(Json::Null, |branch| s(branch.to_hex())),
        ),
        (
            "redaction",
            cap.redaction()
                .map_or(Json::Null, |contract| Json::Int(i128::from(contract))),
        ),
        ("issued_at", Json::Int(i128::from(i.issued_at.0))),
        (
            "revoked_at",
            i.revoked_at
                .map_or(Json::Null, |at| Json::Int(i128::from(at.0))),
        ),
    ])
}

/// An explicitly selected issuer token supplies exactly its retained
/// capability. It does not create a launch session or add embedded grants;
/// native current admission and issuance still judge every caveat.
fn capability_issuer(ctx: &Ctx<'_>, args: &Args) -> Result<Capability, Fail> {
    const FIX: &str = "fa capability issue --issuer-token <file> --holder <principal> --op <op>... --out <new-file> (drop --as and --grant; the issuer token supplies authority)";
    let paths = args.flag_all("--issuer-token");
    if paths.is_empty() {
        return ctx.capability(args, &["read"]);
    }
    if ctx.authority.is_some() {
        return Err(usage(
            "--issuer-token cannot replace a launch-bound capability",
            "invoke capability issue directly with the issuer token, outside a token-bound session",
        ));
    }
    for flag in ["--as", "--grant"] {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!(
                    "{flag} cannot be combined with --issuer-token: the token fixes the issuer and its operations"
                ),
                FIX,
            ));
        }
    }
    let path = match paths.as_slice() {
        [path] if !path.is_empty() && *path != "-" => *path,
        _ => {
            return Err(usage(
                "--issuer-token names exactly one nonempty token file; stdin is not accepted",
                FIX,
            ));
        }
    };
    let file = std::fs::File::open(ctx.files.resolve(path)).map_err(|e| {
        usage(
            format!("--issuer-token {path}: cannot read the token file: {e}"),
            FIX,
        )
    })?;
    // Files::read_bytes also accepts stdin and reads without a byte bound.
    // Credential input must stop at its canonical token limit before decode.
    let mut bytes = Vec::new();
    file.take((fa_policy::capability::MAX_TOKEN_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            usage(
                format!("--issuer-token {path}: cannot read the token file: {e}"),
                FIX,
            )
        })?;
    if bytes.len() > fa_policy::capability::MAX_TOKEN_BYTES {
        return Err(usage("--issuer-token exceeds the 64 KiB token limit", FIX));
    }
    // Decode verifies the principal derives this holder, the secret proves
    // possession, and the complete capability bytes are canonical. Only the
    // capability leaves this helper; the issuer's secret is never retained.
    let token = fa_policy::CapabilityToken::decode(&bytes)
        .map_err(|e| usage(format!("--issuer-token {path}: {e}"), FIX))?;
    ctx.out.said.borrow_mut().owner_principal = Some(token.principal().to_string());
    ctx.out.said.borrow_mut().issuer_authority = Some(obj(vec![
        ("posture", s("issued-token")),
        ("principal", s(token.principal())),
        ("profile", s(token.capability().profile().name())),
        (
            "ops",
            Json::Arr(
                token
                    .capability()
                    .ops()
                    .iter()
                    .map(|op| s(op.name()))
                    .collect(),
            ),
        ),
    ]));
    Ok(token.capability().clone())
}

/// `fa capability issue` (plan §14.2, bead fa-v62): journal a holder-bound
/// capability for `--holder` under the caller's capability, then write the
/// holder's token (principal, capability, secret) to a new 0600 file. The
/// file is written only after the issuance commits, so a refused issuance
/// leaves no file; the secret is never journaled or printed.
fn capability_issue(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const FIX: &str = "fa capability issue --holder <principal> --profile agent|preparer|approver|controller|auditor|regulator|investigator|receiver|production|witness|human [--op <op>]... [--ceiling \"1000.00 USD\"]... [--daily-total \"1000.00 USD\"]... [--expires-at <seq>] [--period <code>]... [--effective-through YYYY-MM-DD] [--known-at-most <seq>] [--redaction <contract>] [--account <code>]... [--branch <32-hex>] [--class <EntryClass>]... [--operator-kind human|agent] [--requires-dry-run] [--book-scope] --out <new-file> (--issuer-token <file> or --as <issuer> --grant issue_capability --grant <each issued op>)";
    let holder = args.require("--holder", "<principal>")?.to_string();
    if holder.is_empty() || holder.len() > fa_policy::capability::MAX_TOKEN_PRINCIPAL_BYTES {
        return Err(usage("--holder is a 1..=256-byte principal name", FIX));
    }
    let raw_profile = args.flag("--profile").unwrap_or("agent");
    let (profile, selected_template) = if raw_profile.eq_ignore_ascii_case("human") {
        (fa_policy::Profile::Human, None)
    } else if let Some(template) = fa_policy::ProfileTemplate::from_name(raw_profile) {
        (template.base_profile(), Some(template))
    } else {
        return Err(usage(
            format!("--profile `{raw_profile}` is not an issuable profile or §14.4 template"),
            "--profile agent|preparer|approver|controller|auditor|regulator|investigator|receiver|production|witness|human",
        ));
    };
    let op_names = args.flag_all("--op");
    let ops = if op_names.is_empty() {
        match selected_template {
            Some(template) => template.default_ops().to_vec(),
            None => {
                return Err(usage("an issued capability names at least one --op", FIX));
            }
        }
    } else {
        let mut ops = Vec::with_capacity(op_names.len());
        for name in &op_names {
            ops.push(fa_policy::Op::from_name(name).ok_or_else(|| {
                usage(
                    format!("--op `{name}` is not a registered op"),
                    "`fa capabilities --json` lists the registered ops",
                )
            })?);
        }
        ops
    };
    let out_path = args.require("--out", "<new token file>")?.to_string();
    if out_path == "-" {
        return Err(usage(
            "--out names a new token file; the secret is never written to stdout",
            FIX,
        ));
    }
    let issuer = capability_issuer(ctx, args)?;
    // This command's --branch value is the capability caveat parsed below.
    // Open the issuing book itself; treating the 32-hex caveat as a replay
    // selector would reject every confined capability before it was issued.
    let mut opening = args.clone();
    opening.flags.remove("--branch");
    let mut book = ctx.books.open_admitted(&opening, |book| {
        if issuer.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        fa_policy::admit_direct_write(&issuer)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        admit_whole_book_read_class(
            book,
            &issuer,
            &[fa_policy::Op::IssueCapability],
            "issuing a capability",
            Some(EntryClass::POLICY_CONTROL),
        )
    })?;
    // The token is written only after the issuance commits; refuse an
    // existing path first, so a grant is never journaled with its secret lost.
    if std::fs::symlink_metadata(ctx.files.resolve(&out_path)).is_ok() {
        return Err(usage(
            format!("--out {out_path} already exists; an existing file is never overwritten"),
            "choose a new --out path for the holder's token",
        ));
    }
    let holder_vid = fa_model::principal_vid(&holder);
    let mut issued = match selected_template {
        Some(template) => {
            Capability::from_template(holder_vid, template, Some(&ops), issuer.holder())
                .map_err(|e| usage(format!("the issued capability: {e}"), FIX))?
        }
        None => Capability::new(holder_vid, profile, &ops, issuer.holder())
            .map_err(|e| usage(format!("the issued capability: {e}"), FIX))?,
    };
    if args.switch("--book-scope")
        || selected_template.is_some_and(|t| t.required_caveats().contains(&"books"))
        || issuer.books().is_some()
    {
        issued = issued
            .for_books(&[book.context().book_id])
            .map_err(|e| usage(format!("--book-scope: {e}"), FIX))?;
    }
    if issuer.operator_kind() == fa_policy::OperatorKind::Agent {
        issued = issued
            .with_operator_kind(fa_policy::OperatorKind::Agent)
            .map_err(|e| usage(format!("inherited operator_kind: {e}"), FIX))?;
    }
    if let Some(raw_kind) = args.flag("--operator-kind") {
        let kind = fa_policy::OperatorKind::from_name(raw_kind).ok_or_else(|| {
            usage(
                format!("--operator-kind `{raw_kind}` must be `human` or `agent`"),
                "--operator-kind human|agent",
            )
        })?;
        issued = issued
            .with_operator_kind(kind)
            .map_err(|e| usage(format!("--operator-kind `{raw_kind}`: {e}"), FIX))?;
    }
    if issuer.has_requires_dry_run_caveat() || args.switch("--requires-dry-run") {
        issued = issued.with_requires_dry_run();
    }
    if let Some(text) = args.flag("--redaction") {
        let contract = text.parse::<u16>().map_err(|_| {
            usage(
                format!("--redaction `{text}` is not a u16 redaction contract id"),
                "--redaction <contract-id> (`redaction_contracts.toml`)",
            )
        })?;
        issued = issued
            .with_redaction(contract)
            .map_err(|e| usage(format!("--redaction `{text}`: {e}"), FIX))?;
    } else if let Some(contract) = issuer.redaction() {
        issued = issued
            .with_redaction(contract)
            .map_err(|e| usage(format!("inherited redaction: {e}"), FIX))?;
    }
    let accounts = args.flag_all("--account");
    if !accounts.is_empty() {
        issued = issued
            .for_accounts(&accounts)
            .map_err(|e| usage(format!("--account: {e}"), FIX))?;
    }
    if let Some(text) = args.flag("--branch") {
        let branch = if text.len() == 32 && text.is_ascii() {
            let mut raw = [0u8; 16];
            for (i, slot) in raw.iter_mut().enumerate() {
                *slot = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| {
                    usage(
                        format!("--branch `{text}` is not a 32-hex branch id"),
                        "--branch <32-hex>",
                    )
                })?;
            }
            Id128(raw)
        } else {
            return Err(usage(
                format!("--branch `{text}` is not a 32-hex branch id"),
                "--branch <32-hex>",
            ));
        };
        issued = issued
            .on_branch(branch)
            .map_err(|e| usage(format!("--branch `{text}`: {e}"), FIX))?;
    }
    let class_names = args.flag_all("--class");
    if !class_names.is_empty() {
        let mut classes = Vec::with_capacity(class_names.len());
        for name in &class_names {
            classes.push(fa_model::EntryClass::from_name(name).ok_or_else(|| {
                usage(
                    format!("--class `{name}` is not a registered EntryClass"),
                    "`fa capabilities --json` lists the registered entry classes",
                )
            })?);
        }
        issued = issued
            .for_classes(&classes)
            .map_err(|e| usage(format!("--class: {e}"), FIX))?;
    }
    // A daily limit is a root's shared budget, never a fresh allowance for
    // each descendant. The kernel independently checks this lineage at issue.
    for (unit, maximum) in issuer.daily_totals() {
        issued = issued
            .with_daily_total(*unit, *maximum)
            .map_err(|e| usage(format!("inherited daily limit: {e}"), FIX))?;
    }
    if !issuer.daily_totals().is_empty() {
        let root = match issuer.daily_root() {
            Some(root) => root,
            None => issuer
                .commitment()
                .map_err(|e| Fail::Internal(format!("issuer commitment: {e}")))?,
        };
        issued = issued
            .with_daily_root(root)
            .map_err(|e| usage(format!("inherited daily root: {e}"), FIX))?;
    }
    for text in args.flag_all("--daily-total") {
        let amount = Amount::parse(text, &book.context().units).map_err(|e| {
            usage(format!("--daily-total `{text}`: {e:?}"), "--daily-total \"1000.00 USD\" (an exact positive gross-debit limit for each registered unit)")
        })?;
        issued = issued
            .with_daily_total(amount.unit, amount.mantissa)
            .map_err(|e| usage(format!("--daily-total `{text}`: {e}"), FIX))?;
    }
    for text in args.flag_all("--ceiling") {
        let amount = Amount::parse(text, &book.context().units).map_err(|e| {
            usage(
                format!("--ceiling `{text}`: {e:?}"),
                "--ceiling \"1000.00 USD\" (an exact amount at the unit's scale)",
            )
        })?;
        issued = issued
            .with_ceiling(amount.unit, amount.mantissa)
            .map_err(|e| usage(format!("--ceiling `{text}`: {e}"), FIX))?;
    }
    if let Some(text) = args.flag("--expires-at") {
        let seq = text.parse::<u64>().map_err(|_| {
            usage(
                format!("--expires-at `{text}` is not a commit sequence"),
                "--expires-at <seq> (the token is admitted while the head is below it)",
            )
        })?;
        issued = issued.expiring_at(CommitSeq(seq));
    }
    // Read scope caveats (plan §14.2): judged before any query a holder's
    // read or write constructs, never applied as a result filter.
    let periods = args.flag_all("--period");
    if !periods.is_empty() {
        let calendar = book.periods()?;
        if let Some(code) = periods
            .iter()
            .find(|code| !calendar.iter().any(|p| p.code == **code))
        {
            return Err(usage(
                format!("--period `{code}` is not a period of this book"),
                "`fa period list` lists the book's period codes",
            ));
        }
        issued = issued
            .for_periods(&periods)
            .map_err(|e| usage(format!("--period: {e}"), FIX))?;
    }
    if let Some(text) = args.flag("--effective-through") {
        let day = DateDay::parse(text).map_err(|e| {
            usage(
                format!("--effective-through `{text}`: {e}"),
                "--effective-through YYYY-MM-DD (the token reaches effective dates on or before it)",
            )
        })?;
        issued = issued.effective_through(day);
    }
    if let Some(text) = args.flag("--known-at-most") {
        let seq = text.parse::<u64>().map_err(|_| {
            usage(
                format!("--known-at-most `{text}` is not a commit sequence"),
                "--known-at-most <seq> (the token reads recorded frontiers at or before it, never the head beyond)",
            )
        })?;
        issued = issued.known_at_most(CommitSeq(seq));
    }
    if let Some(template) = selected_template {
        issued
            .validate_template(template)
            .map_err(|e| usage(format!("the issued `{template}` capability: {e}"), FIX))?;
    }
    let mut secret = [0u8; 32];
    Entropy::production()
        .fill(&mut secret)
        .map_err(BookError::Entropy)?;
    let issued = issued.holder_bound(fa_policy::possession_digest(&secret));
    let token = fa_policy::CapabilityToken::new(holder.clone(), issued.clone(), secret)
        .map_err(|e| Fail::Internal(format!("capability token: {e}")))?;
    let token_bytes = token
        .canonical_bytes()
        .map_err(|e| Fail::Internal(format!("capability token: {e}")))?;
    let commitment = issued
        .commitment()
        .map_err(|e| Fail::Internal(format!("capability commitment: {e}")))?;
    let default_date = book
        .spec()?
        .opening_date
        .or_else(|| book.periods().ok()?.first().map(|p| p.start))
        .unwrap_or(DateDay(0));
    let date = date_flag(args, default_date)?;
    let key = args
        .flag("--key")
        .map(|k| k.as_bytes().to_vec())
        .unwrap_or_else(|| commitment.to_vec());
    let default_desc = format!("capability issue to {holder}");
    let description = args.flag("--description").unwrap_or(&default_desc);
    let recorded = book.issue_capability(issuer, issued, date, &key, description)??;
    write_new_output_file(
        &ctx.files,
        &out_path,
        &token_bytes,
        "capability token",
        "--out",
    )?;
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "capability_issued",
        vec![
            ("commitment", s(hex(&commitment))),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("holder", s(format!("{holder_vid:032x}", holder_vid = holder_vid.0))),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
            ("token", s(&out_path)),
        ],
        &format!(
            "issued capability {} to {holder} at {}; token written to {out_path} (keep it 0600; launch fa-mcp with --token {out_path})",
            hex(&commitment),
            recorded.recorded_at.0
        ),
    );
    Ok(())
}

/// The undated control records' recorded date: `--date`, else the book's
/// opening date (as `fa capability` uses).
pub(crate) fn control_date(args: &Args, book: &Book) -> Result<DateDay, Fail> {
    let default_date = book
        .spec()?
        .opening_date
        .or_else(|| book.periods().ok()?.first().map(|p| p.start))
        .unwrap_or(DateDay(0));
    date_flag(args, default_date)
}

fn draft_name<'a>(args: &'a Args, sub: &str) -> Result<&'a str, Fail> {
    match args.positional.get(2) {
        Some(name) if args.positional.len() == 3 => Ok(name.as_str()),
        _ => Err(usage(
            format!("draft {sub} takes exactly one draft name"),
            format!("fa draft {sub} <name>"),
        )),
    }
}

/// One draft as robot data (plan §15.2, bead fa-s7x).
pub(crate) fn draft_json(view: &fa_journal::DraftView) -> Json {
    let closed = view.closed.as_ref();
    obj(vec![
        ("draft", s(format!("{:032x}", view.vid.0))),
        ("name", s(&view.body.name)),
        ("owner", s(format!("{:032x}", view.body.owner.0))),
        ("state", s(view.state.name())),
        ("opened_at", Json::Int(i128::from(view.opened_at.0))),
        ("intents", Json::Int(view.intents.len() as i128)),
        (
            "closed_at",
            closed.map_or(Json::Null, |c| Json::Int(i128::from(c.recorded_at.0))),
        ),
        (
            "closed_by",
            closed.map_or(Json::Null, |c| s(format!("{:032x}", c.by.0))),
        ),
        (
            "outcome",
            closed
                .and_then(|c| c.promoted.as_ref())
                .map_or(Json::Null, |(outcome, _)| s(format!("{:032x}", outcome.0))),
        ),
    ])
}

/// One planned intent as robot data: the entry its promotion will create.
pub(crate) fn draft_intent_json(book: &Book, planned: &fa_journal::PlannedIntent) -> Json {
    let p = planned.intent.proposal();
    let entry = fa_model::entry_vid(
        book.context().book_id,
        &p.principal_ref.0.to_le_bytes(),
        &p.idempotency_key,
    );
    obj(vec![
        ("record", s(format!("{:032x}", planned.record.0))),
        ("recorded_at", Json::Int(i128::from(planned.recorded_at.0))),
        ("entry", s(format!("{:032x}", entry.0))),
        ("class", s(p.class.name().unwrap_or("?"))),
        ("effective_date", s(p.effective_date.render())),
        ("idempotency_key", s(hex(&p.idempotency_key))),
        ("legs", Json::Int(p.legs.len() as i128)),
        ("principal", s(format!("{:032x}", p.principal_ref.0))),
    ])
}

/// Admit the named logical branch before a lifecycle command discloses the
/// book coordinate. The native lifecycle still checks ownership and state.
fn admit_named_draft_write(book: &Book, capability: &Capability, name: &str) -> Result<(), Fail> {
    fa_policy::admit_draft_container(
        capability,
        capability.holder(),
        fa_policy::Op::Post,
        book.context().book_id,
        fa_model::draft_branch(book.context().book_id, name),
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.admit_current(capability)??;
    Ok(())
}

/// `fa draft new|plan|list|show|promote|discard` (plan §15.2, bead fa-s7x):
/// an intent log that reaches trunk only when a principal holding `approve`
/// who is not its owner promotes it, replaying every intent in one batch.
fn draft_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let sub = args.positional.get(1).map(String::as_str);
    match sub {
        Some("new") => {
            let name = draft_name(args, "new")?.to_string();
            let capability = ctx.capability(args, &["post"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_named_draft_write(book, &capability, &name)
            })?;
            let date = control_date(args, &book)?;
            let default_desc = format!("draft {name}");
            let description = args.flag("--description").unwrap_or(&default_desc);
            let opened = book.open_draft(capability, &name, date, description)??;
            ctx.out.at_book(&book)?;
            ctx.out.event(
                "draft_opened",
                draft_record_fields(&name, &opened),
                &format!(
                    "draft {name} {} at {}",
                    if opened.already_recorded {
                        "was already open"
                    } else {
                        "opened"
                    },
                    opened.recorded_at.0
                ),
            );
            Ok(())
        }
        Some("plan") => {
            let name = draft_name(args, "plan")?.to_string();
            let path = args.require("--intent", "entry.json (or - for stdin)")?;
            let text = ctx.files.read_text(path)?;
            let doc = parse_json(path, &text)?;
            plan_document_into_draft(ctx, args, &name, None, &doc)
        }
        Some("list") => {
            let drafts = if ctx.authority.is_some() || args.flag("--token").is_some() {
                let capability = ctx.capability(args, &["read"])?;
                let mut result = Vec::new();
                let book = ctx.books.open_admitted(args, |book| {
                    result = book.drafts_admitted(&capability)??;
                    Ok(())
                })?;
                ctx.out.at_book(&book)?;
                result
            } else {
                let book = ctx.books.open(args)?;
                let drafts = book.drafts()?;
                ctx.out.at_book(&book)?;
                drafts
            };
            let human = if drafts.is_empty() {
                "no drafts in this book".to_string()
            } else {
                drafts
                    .iter()
                    .map(|d| {
                        format!(
                            "{} {} {} intent(s), owner {:032x}",
                            d.body.name,
                            d.state.name(),
                            d.intents.len(),
                            d.body.owner.0
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            ctx.out.event(
                "drafts",
                vec![("drafts", Json::Arr(drafts.iter().map(draft_json).collect()))],
                &human,
            );
            Ok(())
        }
        Some("show") => {
            let name = draft_name(args, "show")?.to_string();
            let (book, view) = if ctx.authority.is_some() || args.flag("--token").is_some() {
                let capability = ctx.capability(args, &["read"])?;
                let mut found = None;
                let book = ctx.books.open_admitted(args, |book| {
                    found = book.draft_admitted(&capability, &name)??;
                    Ok(())
                })?;
                let Some(view) = found else {
                    return Err(fa_journal::draft::unknown_draft_refusal(
                        book.context().book_id,
                        &name,
                        Some(&capability),
                    )
                    .into());
                };
                (book, view)
            } else {
                let book = ctx.books.open(args)?;
                let Some(view) = book.draft(&name)? else {
                    return Err(fa_journal::draft::unknown_draft_refusal(
                        book.context().book_id,
                        &name,
                        None,
                    )
                    .into());
                };
                (book, view)
            };
            ctx.out.at_book(&book)?;
            let intents: Vec<Json> = view
                .intents
                .iter()
                .map(|i| draft_intent_json(&book, i))
                .collect();
            let entries = view
                .closed
                .as_ref()
                .and_then(|c| c.promoted.as_ref())
                .map_or(Json::Null, |(_, entries)| {
                    Json::Arr(
                        entries
                            .iter()
                            .map(|e| s(format!("{:032x}", e.vid.0)))
                            .collect(),
                    )
                });
            ctx.out.event(
                "draft_detail",
                vec![
                    ("draft", draft_json(&view)),
                    ("intents", Json::Arr(intents)),
                    ("promoted_entries", entries),
                ],
                &format!(
                    "draft {name}: {}, {} planned intent(s)",
                    view.state.name(),
                    view.intents.len()
                ),
            );
            Ok(())
        }
        Some("promote") => {
            let name = draft_name(args, "promote")?.to_string();
            let capability = ctx.capability(args, &["approve"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                book.admit_draft_promote(&capability, &name)??;
                Ok(())
            })?;
            let date = control_date(args, &book)?;
            let default_desc = format!("promote draft {name}");
            let description = args.flag("--description").unwrap_or(&default_desc);
            let promoted = book.promote_draft(capability, &name, date, description)??;
            ctx.out.at_book(&book)?;
            ctx.out.event(
                "draft_promoted",
                vec![
                    ("draft", s(format!("{:032x}", promoted.draft.0))),
                    ("name", s(&name)),
                    (
                        "control_entry",
                        s(format!("{:032x}", promoted.control_entry.0)),
                    ),
                    ("outcome", s(format!("{:032x}", promoted.outcome.0))),
                    (
                        "entries",
                        Json::Arr(
                            promoted
                                .entries
                                .iter()
                                .map(|e| s(format!("{:032x}", e.vid.0)))
                                .collect(),
                        ),
                    ),
                    (
                        "periods",
                        Json::Arr(promoted.periods.iter().map(s).collect()),
                    ),
                    ("recorded_at", Json::Int(i128::from(promoted.recorded_at.0))),
                    ("already_recorded", Json::Bool(promoted.already_recorded)),
                ],
                &format!(
                    "draft {name} promoted: {} entr{} at {}{}",
                    promoted.entries.len(),
                    if promoted.entries.len() == 1 {
                        "y"
                    } else {
                        "ies"
                    },
                    promoted.recorded_at.0,
                    if promoted.already_recorded {
                        " (already recorded)"
                    } else {
                        ""
                    }
                ),
            );
            Ok(())
        }
        Some("discard") => {
            let name = draft_name(args, "discard")?.to_string();
            let capability = ctx.capability(args, &["post"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_named_draft_write(book, &capability, &name)
            })?;
            let date = control_date(args, &book)?;
            let default_desc = format!("discard draft {name}");
            let description = args
                .flag("--reason")
                .or_else(|| args.flag("--description"))
                .unwrap_or(&default_desc);
            let discarded = book.discard_draft(capability, &name, date, description)??;
            ctx.out.at_book(&book)?;
            ctx.out.event(
                "draft_discarded",
                draft_record_fields(&name, &discarded),
                &format!("draft {name} discarded at {}", discarded.recorded_at.0),
            );
            Ok(())
        }
        other => Err(unhandled("draft", other)),
    }
}

fn draft_record_fields(
    name: &str,
    recorded: &fa_journal::DraftRecorded,
) -> Vec<(&'static str, Json)> {
    vec![
        ("draft", s(format!("{:032x}", recorded.draft.0))),
        ("name", s(name)),
        (
            "control_entry",
            s(format!("{:032x}", recorded.control_entry.0)),
        ),
        ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
        ("already_recorded", Json::Bool(recorded.already_recorded)),
    ]
}

/// `fa post|reverse|reserve|resolve --draft <name>` and `fa draft plan`
/// (plan §15.2 `plan_in_draft`): build the intent exactly as the command
/// would post it, rehearse it under every posting law, and journal it into
/// the draft. Nothing reaches trunk until the draft is promoted.
fn plan_document_into_draft(
    ctx: &mut Ctx<'_>,
    args: &Args,
    name: &str,
    forced: Option<EntryClass>,
    doc: &Json,
) -> Result<(), Fail> {
    if args.switch("--dry-run") || args.flag("--plan-out").is_some() {
        return Err(usage(
            "--draft journals a rehearsed intent into the draft; it is not a dry run",
            "drop --dry-run/--plan-out to plan into the draft, or drop --draft to rehearse only",
        ));
    }
    if doc.get("intents").is_some() {
        if forced.is_some() {
            return Err(usage(
                "this typed entry command accepts one intent, not a PostBatch",
                "append the batch with fa batch --intent <file> --draft <name>",
            ));
        }
        return post_batch_document(ctx, args, doc, Some(name));
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(args, crate::fx::posting_ops(doc))?;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted(args, |book| {
        crate::fx::admit_draft_intent_sources(book, &capability, doc, name)
    })?;
    let earlier = batch_plan::draft_entries(&mut book, &capability, name, doc)?;
    let BuiltPost { request: req, .. } = build_post_request_with_prior(
        out,
        &mut book,
        args,
        forced,
        doc,
        who,
        capability,
        &earlier,
        Some(name),
    )?;
    let req = prepare_balancing_request(args, req)?;
    let intent = PostIntent::new(req.proposal, req.approvals).map_err(|e| {
        usage(
            format!("cannot plan this entry: {e}"),
            "check the entry intent",
        )
    })?;
    plan_intent_into_draft(out, &mut book, req.capability, name, intent)
}

/// Append one complete typed batch without discarding its native profile.
/// The retained preview and record identify every member of the atomic append.
pub(crate) fn plan_batch_into_draft(
    out: &Out,
    book: &mut Book,
    capability: Capability,
    name: &str,
    batch: PostBatch,
) -> Result<(), Fail> {
    let planned = book.plan_batch_into_draft(capability, name, batch.clone())??;
    batch_plan::emit_draft(out, book, name, &batch, &planned)
}

pub(crate) fn plan_fx_close_batch_into_draft(
    out: &Out,
    book: &mut Book,
    capability: Capability,
    name: &str,
    batch: PostBatch,
    selected: &[fa::PreparedFxRevaluation],
) -> Result<(), Fail> {
    let planned =
        book.plan_fx_close_batch_into_draft(capability, name, batch.clone(), selected)??;
    batch_plan::emit_draft(out, book, name, &batch, &planned)
}

/// Append one exact intent and expose the kernel's retained ordered preview.
/// Source-derived commands use this after authenticating their complete review
/// bytes, so the surface never reconstructs or changes the reviewed proposal.
pub(crate) fn plan_intent_into_draft(
    out: &Out,
    book: &mut Book,
    capability: Capability,
    name: &str,
    intent: PostIntent,
) -> Result<(), Fail> {
    let entry = batch_plan::proposal_vid(intent.proposal())?;
    let planned = book.plan_into_draft(capability, name, intent)??;
    emit_draft_intent_planned(out, book, name, entry, &planned)
}

fn emit_draft_intent_planned(
    out: &Out,
    book: &Book,
    name: &str,
    entry: VId,
    planned: &fa_journal::DraftPlanned,
) -> Result<(), Fail> {
    out.at_book(book)?;
    let (plan_digest, proposal_digest, balancing) = match &planned.plan {
        Some(preview) => {
            let member = preview.members().last().ok_or_else(|| {
                Fail::Internal("an admitted draft preview has no appended member".into())
            })?;
            let balancing = fa_journal::limit::balancing_request(member.intent.proposal())
                .map_err(|error| Fail::Internal(format!("draft balancing request: {error}")))?
                .map(|(ordinal, requested)| {
                    let leg = member
                        .entry
                        .proposal
                        .legs
                        .get(usize::from(ordinal))
                        .ok_or_else(|| {
                            Fail::Internal("an admitted draft lost its balancing leg".into())
                        })?;
                    Ok::<_, Fail>((
                        render_amount(
                            Amount::new(leg.amount.unit, requested),
                            &book.context().units,
                        )?,
                        render_amount(leg.amount, &book.context().units)?,
                    ))
                })
                .transpose()?;
            (
                s(hex(&preview.digest().map_err(|error| {
                    Fail::Internal(format!("encode the ordered draft preview: {error}"))
                })?)),
                s(hex(&member.entry.proposal_digest)),
                balancing,
            )
        }
        None => (Json::Null, Json::Null, None),
    };
    let recorded = &planned.recorded;
    let mut fields = draft_record_fields(name, recorded);
    fields.push(("entry", s(format!("{:032x}", entry.0))));
    fields.push(("plan_digest", plan_digest));
    fields.push(("proposal_digest", proposal_digest));
    fields.push((
        "requested",
        balancing
            .as_ref()
            .map_or(Json::Null, |(requested, _)| s(requested)),
    ));
    fields.push((
        "moved",
        balancing.as_ref().map_or(Json::Null, |(_, moved)| s(moved)),
    ));
    let balancing_detail = balancing.map_or(String::new(), |(requested, moved)| {
        format!("; requested {requested}, reviewed {moved}")
    });
    out.event(
        "draft_planned",
        fields,
        &format!(
            "planned into draft {name} (entry {:032x} on promotion){balancing_detail}{}",
            entry.0,
            if recorded.already_recorded {
                "; already planned"
            } else {
                ""
            }
        ),
    );
    Ok(())
}

/// `fa post|invoice|bill|receipt|payment --scenario <name>` and `fa scenario
/// run` (plan §15.2, bead fa-k07b): build the intent exactly as the command
/// would post it, rehearse it on the scenario's materialization (trunk at
/// the fork sequence plus every earlier intent of the scenario), and journal
/// it into the scenario. Trunk receives the record, never the entry.
pub(crate) fn plan_document_into_scenario(
    ctx: &mut Ctx<'_>,
    args: &Args,
    name: &str,
    forced: Option<EntryClass>,
    doc: &Json,
) -> Result<(), Fail> {
    if args.flag_all("--scenario").len() > 1 || name.is_empty() {
        return Err(usage(
            "--scenario needs one nonempty name",
            "select one scenario with --scenario <name>",
        ));
    }
    if args.flag("--draft").is_some() {
        return Err(usage(
            "--draft and --scenario name different intent logs; nothing was planned",
            "plan into the draft with --draft <name>, or run in the scenario with --scenario <name>",
        ));
    }
    if args.switch("--dry-run") || args.flag("--plan-out").is_some() {
        return Err(usage(
            "--scenario rehearses the intent on the scenario and journals it there; it is not a dry run",
            "drop --dry-run/--plan-out to run the intent in the scenario, or drop --scenario to rehearse it on trunk",
        ));
    }
    if doc.get("intents").is_some() {
        if forced.is_some() {
            return Err(usage(
                "this typed entry command accepts one intent, not a PostBatch",
                "run the complete batch with fa batch --intent <file> --scenario <name>",
            ));
        }
        return scenario_batch::run(ctx, args, name, doc);
    }
    let who = ctx.principal(args);
    // A dependent EntryRef binds its scenario target, including its seal.
    let reads_target = !batch_plan::dependency_targets(doc)?.is_empty();
    // A PPA rehearsal reads retained-earnings role history; dependent targets
    // materialize the owned scenario via `book.scenario`. These implied ops
    // apply only to the embedded owner; a bound capability or explicit `--grant`
    // is unchanged.
    let implied: &[&str] =
        if reads_target || doc.get("relates_to").is_some() || args.flag("--relates-to").is_some() {
            &["read", "post"]
        } else {
            crate::fx::posting_ops(doc)
        };
    let capability = ctx.capability(args, implied)?;
    let out = &ctx.out;
    // Current authority to run intents in a scenario is admitted before the
    // book, its frontier or the scenario is disclosed.
    let mut book = ctx.books.open_admitted(args, |book| {
        if reads_target {
            // A named target may belong to another entry class. As with a
            // draft dependency, a whole-book Post grant can derive the
            // reference but gains no reusable read capability.
            fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        book.admit_scenario_plan(&capability)??;
        crate::fx::admit_intent_sources(book, &capability, doc)?;
        Ok(())
    })?;
    let (built, retained) = if doc.get("fx").is_some() || doc.get("external_subledger").is_some() {
        build_scenario_source_request(out, &mut book, args, forced, doc, who, &capability, name)?
    } else if reads_target {
        let mut scenario = scenario_batch::source_book(&mut book, &capability, name)?;
        let prepared = scenario_batch::preparation_capability(&capability)?;
        let mut built =
            build_post_request(out, &mut scenario.book, args, forced, doc, who, prepared)?;
        // Only the original current capability can authorize the retained Plan.
        built.request.capability = capability;
        (built, None)
    } else {
        (
            build_post_request(out, &mut book, args, forced, doc, who, capability)?,
            None,
        )
    };
    let BuiltPost { request: req, .. } = built;
    let req = prepare_balancing_request(args, req)?;
    let intent = PostIntent::new(req.proposal, req.approvals).map_err(|e| {
        usage(
            format!("cannot run this entry in a scenario: {e}"),
            "check the entry intent",
        )
    })?;
    let intent = if args
        .positional
        .first()
        .is_some_and(|verb| verb == "invoice")
    {
        crate::typed::scope_scenario_invoice(&book, &req.capability, name, &intent)?
    } else {
        intent
    };
    let intent = scenario_batch::preserve_retained_member(&book, intent, retained.as_ref())?;
    let entry = batch_plan::proposal_vid(intent.proposal())?;
    let run = book.run_in_scenario(req.capability, name, intent)??;
    out.at_book(&book)?;
    let recorded = &run.recorded;
    out.event(
        "scenario_run",
        vec![
            ("scenario", s(format!("{:032x}", recorded.scenario.0))),
            ("name", s(name)),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
            ("ordinal", Json::Int(run.ordinal as i128)),
            ("entry", s(format!("{:032x}", entry.0))),
            ("rehearsed", Json::Bool(run.rehearsed.is_some())),
        ],
        &format!(
            "ran in scenario {name} as intent #{} (entry {:032x} in the scenario; trunk unchanged){}",
            run.ordinal,
            entry.0,
            if recorded.already_recorded {
                "; already recorded"
            } else {
                ""
            }
        ),
    );
    Ok(())
}

/// Derive retained-source effects at the scenario's original operation prefix.
/// Rate evidence, external detail and independent reviews must all exist in
/// that isolated history. Later trunk deliveries and attestations cannot
/// enter a frozen counterfactual or change the basis of its exact retry.
#[allow(clippy::too_many_arguments)]
fn build_scenario_source_request(
    out: &Out,
    book: &mut Book,
    args: &Args,
    forced: Option<EntryClass>,
    doc: &Json,
    principal: VId,
    capability: &Capability,
    name: &str,
) -> Result<(BuiltPost, Option<PostIntent>), Fail> {
    let key = req_str(doc, "idempotency_key", "intent")?;
    let source_key = if args
        .positional
        .first()
        .is_some_and(|verb| verb == "invoice")
    {
        crate::typed::scope_scenario_invoice_key(book, capability, name, key.as_bytes())?
    } else {
        key.as_bytes().to_vec()
    };
    let (mut scenario, retained) =
        book.materialize_scenario_intent_source(capability, name, &source_key)??;
    let prepared = scenario_batch::preparation_capability(capability)?;
    let mut built = build_post_request(
        out,
        &mut scenario.book,
        args,
        forced,
        doc,
        principal,
        prepared,
    )?;
    // The preparation grant exists only inside the isolated scratch history.
    built.request.capability = capability.clone();
    Ok((built, retained))
}

/// One complete receipt for every atomic counterfactual operation. Typed
/// invoices and generic batches share the record, ordering and retry contract.
pub(crate) fn emit_scenario_batch(
    out: &Out,
    book: &Book,
    name: &str,
    batch: &PostBatch,
    run: &fa::ScenarioBatchRun,
) -> Result<(), Fail> {
    let members = batch
        .members()
        .iter()
        .enumerate()
        .map(|(index, member)| {
            let entry = batch_plan::proposal_vid(member.proposal())?;
            Ok(obj(vec![
                ("ordinal", Json::Int((run.ordinal + index) as i128)),
                ("entry", s(format!("{:032x}", entry.0))),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let recorded = &run.recorded;
    out.at_book(book)?;
    out.event(
        "scenario_batch_run",
        vec![
            ("scenario", s(format!("{:032x}", recorded.scenario.0))),
            ("name", s(name)),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
            ("ordinal", Json::Int(run.ordinal as i128)),
            ("members", Json::Arr(members)),
            ("rehearsed", Json::Bool(!run.rehearsed.is_empty())),
        ],
        &format!(
            "ran atomic batch in scenario {name} as {} intents from #{}{}",
            batch.members().len(),
            run.ordinal,
            if recorded.already_recorded {
                "; already recorded"
            } else {
                ""
            }
        ),
    );
    Ok(())
}

/// A 64-hex digest from a flag.
pub(crate) fn parse_digest(text: &str, what: &str) -> Result<[u8; 32], Fail> {
    let bad = || {
        usage(
            format!("{what} `{text}` is not a 64-hex digest"),
            format!("{what} <proposal_digest printed by --plan-out>"),
        )
    };
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut digest = [0u8; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(digest)
}

// ---------------------------------------------------------------------------
// calendar -> crates/fa-cli/src/cli/calendar.rs (fa-r8zg.5)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// post
// ---------------------------------------------------------------------------

/// A 32-hex entry identity from an intent field.
pub(crate) fn parse_vid(text: &str, what: &str) -> Result<VId, Fail> {
    u128::from_str_radix(text, 16).map(VId).map_err(|_| {
        usage(
            format!("{what} `{text}` is not a 32-hex vid"),
            format!("{what}: the `vid` from the posted event"),
        )
    })
}

/// The `legs` array of an intent: each leg with its optional `source_ordinal`
/// (meaningful only for a Resolution(Posts)).
/// A leg's `settles` array: `{entry, ordinal, amount}` per application; the
/// entry's current digest is read from the book so the handle self-verifies.
fn parse_settles(
    leg_doc: &Json,
    what: &str,
    ctx: &BookContext,
    book: &mut Book,
    earlier: &batch_plan::PriorEntries,
    carrying_draft: Option<(&Capability, &str)>,
) -> Result<Vec<fa_model::Settlement>, Fail> {
    let Some(list) = leg_doc.get("settles") else {
        return Ok(Vec::new());
    };
    let Some(list) = list.as_arr() else {
        return Err(usage(
            format!("{what}: `settles` must be an array"),
            "settles: [{\"entry\": \"<vid>\", \"ordinal\": 0, \"amount\": \"300.00 USD\"}]",
        ));
    };
    let mut out = Vec::with_capacity(list.len());
    for (j, item) in list.iter().enumerate() {
        let what = format!("{what}.settles[{j}]");
        let vid = parse_vid(req_str(item, "entry", &what)?, &format!("{what}.entry"))?;
        let target = match carrying_draft {
            Some((capability, name)) => book.draft_source_entry_ref(capability, name, vid)??,
            None => batch_plan::target_entry(book, earlier, vid)?.map(|entry| entry.entry_ref(vid)),
        };
        let Some(target) = target else {
            return Err(if carrying_draft.is_some() {
                usage(
                    format!(
                        "{what}: entry {:032x} is unavailable for this application",
                        vid.0
                    ),
                    "supply an authorized retained open-item identity; an authorized reader can list open items",
                )
            } else {
                usage(
                    format!("{what}: no entry {:032x} in this book", vid.0),
                    "fa open-items --account <code> lists the open items to apply to",
                )
            });
        };
        let ordinal = match item.get("ordinal") {
            Some(Json::Int(n)) => u16::try_from(*n).map_err(|_| {
                usage(
                    format!("{what}: ordinal {n} is out of range"),
                    "ordinal: the 0-based index of the open item's leg",
                )
            })?,
            Some(other) => match other.as_str().and_then(|t| t.parse::<u16>().ok()) {
                Some(n) => n,
                None => {
                    return Err(usage(
                        format!("{what}: ordinal must be a small non-negative integer"),
                        "ordinal: the 0-based index of the open item's leg",
                    ));
                }
            },
            None => 0,
        };
        let amount_s = req_str(item, "amount", &what)?;
        let amount = Amount::parse(amount_s, &ctx.units).map_err(|e| {
            usage(
                format!("{what}: amount `{amount_s}`: {e:?}"),
                "amount: \"300.00 USD\" (exact, in the leg's unit)",
            )
        })?;
        out.push(fa_model::Settlement {
            target,
            ordinal,
            amount,
        });
    }
    Ok(out)
}

fn parse_legs(
    doc: &Json,
    ctx: &BookContext,
    book: &mut Book,
    earlier: &batch_plan::PriorEntries,
    carrying_draft: Option<(&Capability, &str)>,
) -> Result<Vec<(LegPayload, Option<u16>)>, Fail> {
    let legs_doc = doc.get("legs").and_then(Json::as_arr).ok_or_else(|| {
        usage(
            "intent: `legs` must be an array (or `reverses` a vid)",
            "fa robot-docs examples",
        )
    })?;
    let mut legs = Vec::with_capacity(legs_doc.len());
    for (i, l) in legs_doc.iter().enumerate() {
        let what = format!("legs[{i}]");
        if l.get("base_amount").is_some() || l.get("base_totals").is_some() {
            return Err(usage(
                format!("{what}: functional values must be derived from retained Rate evidence"),
                "remove base_amount/base_totals and supply intent.fx with a named law and Rate document OIDs",
            ));
        }
        let side = match req_str(l, "side", &what)? {
            "debit" | "dr" | "Debit" => Side::Debit,
            "credit" | "cr" | "Credit" => Side::Credit,
            other => {
                return Err(usage(
                    format!("{what}: side `{other}`"),
                    "side: debit|credit",
                ));
            }
        };
        let account = req_str(l, "account", &what)?;
        let amount_s = req_str(l, "amount", &what)?;
        let amount = Amount::parse(amount_s, &ctx.units).map_err(|e| {
            usage(
                format!("{what}: amount `{amount_s}`: {e:?}"),
                "amount: \"1500.00 USD\" (exact, at the unit's scale, non-negative)",
            )
        })?;
        let ordinal = match l.get("source_ordinal") {
            None => None,
            Some(Json::Int(n)) => Some(u16::try_from(*n).map_err(|_| {
                usage(
                    format!("{what}: source_ordinal {n} is out of range"),
                    "source_ordinal: the 0-based index of the hold leg this leg draws from",
                )
            })?),
            Some(other) => match other.as_str().and_then(|t| t.parse::<u16>().ok()) {
                Some(n) => Some(n),
                None => {
                    return Err(usage(
                        format!("{what}: source_ordinal must be a small non-negative integer"),
                        "source_ordinal: the 0-based index of the hold leg this leg draws from",
                    ));
                }
            },
        };
        let memo = match l.get("memo") {
            None | Some(Json::Null) => None,
            Some(Json::Str(m)) if m.is_empty() => None,
            Some(Json::Str(m)) => Some(book.seal_text(m)?),
            Some(_) => {
                return Err(usage(
                    format!("{what}: memo must be a string"),
                    "memo: \"optional leg memo\"",
                ));
            }
        };
        let mut leg = LegPayload::simple(side, account_vid(ctx.book_id, account), amount);
        leg.memo = memo;
        leg.settles = parse_settles(l, &what, ctx, book, earlier, carrying_draft)?;
        // A leg names its legal entity (required in a multi-entity book)
        // and its counterparty by code; the kernel checks both exist
        // (plan §4.1, §4.5). Dimension ids ascend: entity 1, the registered
        // kinds 2..=9, party 12.
        let code_field = |field: &str| -> Result<Option<&str>, Fail> {
            match l.get(field) {
                None | Some(Json::Null) => Ok(None),
                Some(Json::Str(code)) if !code.is_empty() => Ok(Some(code.as_str())),
                Some(_) => Err(usage(
                    format!("{what}: {field} must be a non-empty code"),
                    "legs: [{\"side\": \"debit\", \"account\": \"1200\", \"amount\": \"10.00 USD\", \"entity\": \"ACME\", \"party\": \"C-17\"}]",
                )),
            }
        };
        if let Some(code) = code_field("entity")? {
            leg.dimension_set.push((
                fa_model::LEGAL_ENTITY_DIMENSION,
                fa_model::entity_value_vid(ctx.book_id, code),
            ));
        }
        if let Some(code) = code_field("party")? {
            leg.dimension_set.push((
                fa_model::PARTY_DIMENSION,
                fa_model::party_value_vid(ctx.book_id, code),
            ));
        }
        // The registered dimensions (cost center, project, ...; fa-ficc),
        // kept ascending by dimension id as the model requires.
        leg.dimension_set
            .extend(crate::dimension::leg_dimensions(l, &what, ctx.book_id)?);
        leg.dimension_set.sort_by_key(|(dimension, _)| *dimension);
        legs.push((leg, ordinal));
    }
    Ok(legs)
}

fn post_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    post_with(ctx, args, None)
}

/// Reverse an identified entry without making the operator re-enter its
/// legs. The original effective date is the default, never today's date or
/// the next open period; any explicit date still passes the kernel's law.
/// `fa reclass <vid> --from <account> --to <account> --amount "<amount>"
/// --reason <name>` (plan §8.2, Appendix B `Reclass`; bead fa-xvba): a
/// Reclassification citing the target with `Reclassifies`, moving `amount`
/// of its leg on `from` to `to` with the leg's side and dimensions. The
/// date, period and evidence default to the target's; the default key is
/// `reclass:<target>:<from>:<to>:<amount>`.
fn reclass_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa reclass <vid> --from 6100 --to 6200 --amount \"300.00 USD\" --reason WrongAccount [--effective YYYY-MM-DD] [--description <text>] [--key K] [--dry-run]";
    if args.positional.len() != 2 {
        return Err(usage("reclass needs exactly one entry vid", EXAMPLE));
    }
    for flag in [
        "--from",
        "--to",
        "--amount",
        "--reason",
        "--effective",
        "--period",
        "--key",
        "--description",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("reclass takes only one {flag}"), EXAMPLE));
        }
    }
    let target = args.positional[1]
        .strip_prefix("E:")
        .unwrap_or(&args.positional[1]);
    let vid = parse_vid(target, "reclass target")?;
    let need = |flag: &str| {
        args.flag(flag)
            .ok_or_else(|| usage(format!("reclass needs {flag}"), EXAMPLE))
    };
    let (from, to, amount) = (need("--from")?, need("--to")?, need("--amount")?);
    let key = args.flag("--key").map_or_else(
        || format!("reclass:{:032x}:{from}:{to}:{amount}", vid.0),
        str::to_string,
    );
    let mut fields = vec![
        ("class", s("Reclassification")),
        ("reclassifies", s(format!("{:032x}", vid.0))),
        (
            "moves",
            Json::Arr(vec![obj(vec![
                ("from", s(from)),
                ("to", s(to)),
                ("amount", s(amount)),
            ])]),
        ),
        ("idempotency_key", s(key)),
    ];
    for (flag, field) in [
        ("--reason", "reason"),
        ("--effective", "effective_date"),
        ("--period", "effective_period"),
        ("--description", "description"),
    ] {
        if let Some(value) = args.flag(flag) {
            fields.push((field, s(value)));
        }
    }
    post_document(ctx, args, Some(EntryClass::RECLASSIFICATION), obj(fields))
}

pub(crate) fn reverse_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.flag("--review").is_some() {
        return correction_review::restore(ctx, args);
    }
    if args.flag("--replace-with").is_none()
        && (args.switch("--review-only")
            || [
                "--review-out",
                "--digest",
                "--approval",
                "--reversal-approval",
            ]
            .iter()
            .any(|flag| !args.flag_all(flag).is_empty()))
    {
        return Err(usage(
            "correction reviews retain both the reversal and the corrected replacement",
            "fa reverse <vid> --reason <name> --replace-with <corrected.json|-> --review-only; restore a complete pair with fa replace --review <file|hex|-> --digest <review_digest>",
        ));
    }
    if args.positional.len() != 2 {
        return Err(usage(
            "reverse needs exactly one entry vid",
            "fa reverse <vid> --reason WrongAccount [--effective YYYY-MM-DD]",
        ));
    }
    for flag in [
        "--reason",
        "--effective",
        "--period",
        "--key",
        "--description",
        "--replace-with",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("reverse takes only one {flag}"),
                "fa reverse <vid> --reason WrongAccount [--effective YYYY-MM-DD]",
            ));
        }
    }
    let target = args.positional[1]
        .strip_prefix("E:")
        .unwrap_or(&args.positional[1]);
    let vid = parse_vid(target, "reverse target")?;
    let key = args
        .flag("--key")
        .map(str::to_string)
        .unwrap_or_else(|| format!("reverse:{:032x}", vid.0));
    let mut fields = vec![
        ("class", s("Reversal")),
        ("reverses", s(format!("{:032x}", vid.0))),
        ("idempotency_key", s(key)),
    ];
    for (flag, field) in [
        ("--reason", "reason"),
        ("--effective", "effective_date"),
        ("--period", "effective_period"),
        ("--description", "description"),
    ] {
        if let Some(value) = args.flag(flag) {
            fields.push((field, s(value)));
        }
    }
    if let Some(path) = args.flag("--replace-with") {
        return correction(ctx, args, vid, &obj(fields), path);
    }
    post_document(ctx, args, Some(EntryClass::REVERSAL), obj(fields))
}

/// `fa reverse <vid> --replace-with <intent>` (plan §8.2, bead fa-giar): the
/// target's exact Reversal and its corrected Replacement commit as one pair,
/// both or neither, under the reversal's reason. The replacement intent is an
/// ordinary entry intent without `class` or a supersession field; its date,
/// period and key default to the target's date, the target's period and
/// `replace:<target vid>`.
fn correction(
    ctx: &mut Ctx<'_>,
    args: &Args,
    vid: VId,
    reversal: &Json,
    path: &str,
) -> Result<(), Fail> {
    const FIX: &str = "fa reverse <vid> --reason <name> --replace-with <corrected entry intent>; the intent carries the corrected legs (and optionally effective_date, description, evidence)";
    correction_review::options(args, false)?;
    let text = ctx.files.read_text(path)?;
    let doc = parse_json(path, &text)?;
    let Json::Obj(supplied) = &doc else {
        return Err(usage("the replacement intent must be an object", FIX));
    };
    for field in ["class", "reverses", "reason", "resolves", "intents"] {
        if doc.get(field).is_some() {
            return Err(usage(
                format!(
                    "the replacement intent takes no `{field}`: fa reverse supplies the class, the target and the reason"
                ),
                FIX,
            ));
        }
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(args, crate::fx::posting_ops(&doc))?;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted(args, |book| {
        crate::fx::admit_intent_sources(book, &capability, &doc)
    })?;
    let Some((target, _)) = book.read_entry(vid)? else {
        return Err(usage(
            format!("reverse: no entry {:032x} in this book", vid.0),
            "fa entry show <vid> to check the identity",
        ));
    };
    let mut fields = supplied.clone();
    fields.push(("class".into(), s("Replacement")));
    if doc.get("effective_date").is_none() {
        fields.push((
            "effective_date".into(),
            s(target.proposal.effective_date.to_string()),
        ));
        if doc.get("effective_period").is_none()
            && let Some(period) = &target.proposal.effective_period
        {
            fields.push(("effective_period".into(), s(&period.code)));
        }
    }
    if doc.get("idempotency_key").is_none() {
        fields.push((
            "idempotency_key".into(),
            s(format!("replace:{:032x}", vid.0)),
        ));
    }
    let BuiltPost {
        request: reversal_req,
        reversal_detail,
        ..
    } = build_post_request(
        out,
        &mut book,
        args,
        Some(EntryClass::REVERSAL),
        reversal,
        who,
        capability.clone(),
    )?;
    let (_, reason) = reversal_detail
        .ok_or_else(|| Fail::Internal("a typed reversal was built without its reason".into()))?;
    let BuiltPost {
        request: mut replacement_req,
        ..
    } = build_post_request(
        out,
        &mut book,
        args,
        None,
        &Json::Obj(fields),
        who,
        capability,
    )?;
    replacement_req
        .proposal
        .supersession
        .push(fa_model::Supersession {
            target: target.entry_ref(vid),
            kind: fa_model::SupersessionKind::Replaces,
            reason_code: reason.code,
        });
    correction_review::finish(
        out,
        &mut book,
        &ctx.files,
        args,
        reversal_req,
        replacement_req,
    )
}

/// Reason names and numeric codes have one registry-backed meaning. The
/// reason is part of the sealed proposal and therefore part of retry
/// identity; the caller's explanation belongs in its description.
fn reversal_reason(value: Option<&Json>) -> Result<Reason, Fail> {
    let reasons =
        ReasonCodes::embedded().map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;
    let supplied = value.and_then(Json::as_str);
    let reason = supplied.and_then(|text| {
        reasons.rows.iter().find(|r| {
            r.scope == "supersession"
                && (r.name == text || text.parse::<u16>().ok() == Some(r.code))
        })
    });
    if let Some(reason) = reason {
        return Ok(reason.clone());
    }
    let names: Vec<&str> = reasons
        .rows
        .iter()
        .filter(|r| r.scope == "supersession")
        .map(|r| r.name.as_str())
        .collect();
    let nearest_name = supplied.and_then(|name| nearest(name, &names));
    let suggestion = nearest_name
        .map(|name| format!("did you mean `{name}`? "))
        .unwrap_or_default();
    // The registered names, the nearest spelling first.
    let mut one_of: Vec<String> = nearest_name.map(str::to_string).into_iter().collect();
    one_of.extend(
        names
            .iter()
            .filter(|n| Some(**n) != nearest_name)
            .map(|n| (*n).to_string()),
    );
    Err(Refusal::new(
        fa_journal::refusal::code::SUPERSESSION_REASON,
        exit::REFUSAL,
        match supplied {
            Some(name) => format!("reversal reason `{name}` is not registered"),
            None => "a reversal requires a registered reason string".to_string(),
        },
        "plan §8.2; registries/reason_codes.toml (scope supersession)",
        format!(
            "{suggestion}set `reason` in the reversal intent, or `fa reverse <vid> --reason <name>`; registered reasons: {}",
            reasons.listing("supersession")
        ),
    )
    .or_field_change("reason", one_of)
    .into())
}

pub(crate) fn lineage_json(link: &fa_model::Supersession, reasons: &ReasonCodes) -> Json {
    obj(vec![
        ("entry", s(format!("{:032x}", link.target.vid.0))),
        ("kind", s(format!("{:?}", link.kind))),
        ("reason_code", Json::Int(i128::from(link.reason_code))),
        (
            "reason",
            reasons
                .get("supersession", link.reason_code)
                .map_or(Json::Null, |reason| s(&reason.name)),
        ),
    ])
}

fn reserve_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    post_with(ctx, args, Some(EntryClass::PENDING))
}

fn resolve_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    post_with(ctx, args, Some(EntryClass::RESOLUTION))
}

fn post_with(ctx: &mut Ctx<'_>, args: &Args, forced: Option<EntryClass>) -> Result<(), Fail> {
    check_post_planning_options(args)?;
    if args.flag("--review").is_some() {
        return post_review(ctx, args);
    }
    if args.flag("--digest").is_some() || !args.flag_all("--approval").is_empty() {
        return Err(usage(
            "--digest and --approval restore a sealed review; nothing was posted",
            POST_REVIEW_EXAMPLE,
        ));
    }
    let path = args.require("--intent", "entry.json (or - for stdin)")?;
    let text = ctx.files.read_text(path)?;
    let doc = parse_json(path, &text)?;
    post_document(ctx, args, forced, doc)
}

/// Construct a fixed recurring template using the ordinary intent parser.
/// The schedule kernel admits its supported template subset independently.
pub(crate) fn recurring_template(
    out: &Out,
    book: &mut Book,
    args: &Args,
    doc: &Json,
    principal: VId,
    capability: Capability,
) -> Result<EntryPayload, Fail> {
    if doc.get("fx").is_some() || doc.get("external_subledger").is_some() {
        return Err(usage(
            "recurring templates require fixed native-unit legs without source-derived FX or external feeds",
            "provide an Original entry intent with explicit legs and a start effective_date",
        ));
    }
    Ok(build_post_request(
        out,
        book,
        args,
        Some(EntryClass::ORIGINAL),
        doc,
        principal,
        capability,
    )?
    .request
    .proposal)
}

/// A batch member's failure names its member; nothing in the batch is posted.
fn batch_member_fail(index: usize, fail: Fail) -> Fail {
    match fail {
        Fail::Usage(e) => usage(format!("batch member {index}: {}", e.message), e.fix),
        Fail::Refusal(r) => Fail::Refusal(
            Refusal {
                message: format!("batch member {index}: {}", r.message),
                ..r
            }
            .at("member", index),
        ),
        other => other,
    }
}

/// `fa post --intent` with a PostBatch intent (plan §5.8, Appendix B):
/// `{"idempotency_key": K, "intents": [<entry intent>, ...]}` commits every
/// member atomically and in order, each member seeing the earlier members'
/// effects (an invoice and its application in one batch: the application
/// names the invoice's identity-derived vid). The batch key is the identity
/// of its IntentOutcome, so an identical retry returns the recorded outcome.
fn post_batch_document(
    ctx: &mut Ctx<'_>,
    args: &Args,
    doc: &Json,
    draft: Option<&str>,
) -> Result<(), Fail> {
    const FIX: &str = "a batch intent is {\"idempotency_key\": \"...\", \"intents\": [<entry intent>, ...]}; fa robot-docs examples shows an entry intent";
    for flag in [
        "--balancing",
        "--timeout-ns",
        "--reverse-on",
        "--prior-period-error",
        "--evidence",
        "--relates-to",
    ] {
        if !args.flag_all(flag).is_empty() {
            return Err(usage(
                format!("a batch intent takes no {flag}; nothing was posted"),
                "put timeout_ns, reverse_on, prior_period_error and evidence in each member intent; rehearse prior-period adjustments on their case scenario",
            ));
        }
    }
    let Json::Obj(fields) = doc else {
        return Err(usage("a batch intent must be an object", FIX));
    };
    if let Some((field, _)) = fields
        .iter()
        .find(|(field, _)| !matches!(field.as_str(), "idempotency_key" | "intents"))
    {
        return Err(usage(format!("batch intent: unknown field `{field}`"), FIX));
    }
    let Some(Json::Str(key)) = doc.get("idempotency_key") else {
        return Err(usage("a batch intent needs a string idempotency_key", FIX));
    };
    let Some(Json::Arr(members)) = doc.get("intents") else {
        return Err(usage(
            "batch intent: intents must be an array of entry intents",
            FIX,
        ));
    };
    let who = ctx.principal(args);
    let capability = ctx.capability(args, crate::fx::posting_ops(doc))?;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted(args, |book| match draft {
        Some(name) => crate::fx::admit_draft_intent_sources(book, &capability, doc, name),
        None => crate::fx::admit_intent_sources(book, &capability, doc),
    })?;
    let mut intents = Vec::with_capacity(members.len());
    let mut classes = Vec::with_capacity(members.len());
    let mut earlier = batch_plan::PriorEntries::new();
    if let Some(name) = draft {
        for entry in book.draft_entries(&capability, name)?? {
            let vid = batch_plan::proposal_vid(&entry.proposal)?;
            if earlier.insert(vid, entry).is_some() {
                return Err(Fail::Internal(
                    "a retained draft repeats an entry identity".into(),
                ));
            }
        }
    }
    let mut incoming = batch_plan::PriorEntries::new();
    for (i, member) in members.iter().enumerate() {
        let intent = match crate::disposal::batch_review(member, book.context().book_id, who)
            .map_err(|f| batch_member_fail(i, f))?
        {
            Some(intent) => {
                classes.push("Original".to_string());
                intent
            }
            None => {
                let built = build_post_request_with_prior(
                    out,
                    &mut book,
                    args,
                    None,
                    member,
                    who,
                    capability.clone(),
                    &earlier,
                    draft,
                )
                .map_err(|f| batch_member_fail(i, f))?;
                classes.push(built.class_name);
                PostIntent::new(built.request.proposal, built.request.approvals).map_err(|e| {
                    usage(format!("batch member {i}: {e}"), "check the member intent")
                })?
            }
        };
        if draft.is_some() {
            batch_plan::remember(&mut incoming, &intent).map_err(|f| batch_member_fail(i, f))?;
            let vid = batch_plan::proposal_vid(intent.proposal())?;
            // Original reviewed targets win on a retry: fresh private-text
            // salts must not rewrite a later member's authenticated EntryRef.
            earlier.entry(vid).or_insert_with(|| incoming[&vid].clone());
        } else {
            batch_plan::remember(&mut earlier, &intent).map_err(|f| batch_member_fail(i, f))?;
        }
        intents.push(intent);
    }
    let batch = fa::PostBatch::new(key.as_bytes().to_vec(), intents)
        .map_err(|e| usage(format!("batch intent: {e}; nothing was posted"), FIX))?;
    submit_post_batch(
        out, &mut book, &ctx.files, args, batch, capability, &classes, draft,
    )
}

/// One publication path for explicit batches and typed compound operations.
/// Every caller supplies already resolved proposals; planning, draft retention,
/// current authority, atomic publication and retries remain native batch law.
#[allow(clippy::too_many_arguments)]
pub(crate) fn submit_post_batch(
    out: &Out,
    book: &mut Book,
    files: &Files,
    args: &Args,
    batch: fa::PostBatch,
    capability: Capability,
    classes: &[String],
    draft: Option<&str>,
) -> Result<(), Fail> {
    let key = std::str::from_utf8(batch.idempotency_key())
        .map_err(|error| Fail::Internal(format!("CLI batch key is not UTF-8: {error}")))?
        .to_string();
    if let Some(name) = draft {
        return plan_batch_into_draft(out, book, capability, name, batch);
    }
    if args.switch("--dry-run") || out.is_bound_agent() {
        let plan = book.plan_batch(batch, &capability)??;
        return batch_plan::emit(out, book, files, args, &plan, &capability);
    }
    let posted = book.post_batch(batch, &capability)??;
    out.at_book(book)?;
    let members_json: Vec<Json> = posted
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            obj(vec![
                ("index", Json::Int(i as i128)),
                ("vid", s(format!("{:032x}", e.vid.0))),
                ("entry_digest", s(hex(&e.entry_digest))),
                (
                    "class",
                    classes.get(i).map_or(Json::Null, |c| s(c.as_str())),
                ),
                (
                    "period",
                    posted.periods.get(i).map_or(Json::Null, |p| s(p.as_str())),
                ),
            ])
        })
        .collect();
    let human = if posted.already_recorded {
        format!(
            "Batch `{key}` is already recorded as outcome {:032x} at sequence {}: {} entries; nothing new was written.",
            posted.outcome.0,
            posted.recorded_at.0,
            posted.entries.len()
        )
    } else {
        format!(
            "Posted batch `{key}` atomically at sequence {}: {} entries, outcome {:032x}.\n{}",
            posted.recorded_at.0,
            posted.entries.len(),
            posted.outcome.0,
            posted
                .entries
                .iter()
                .enumerate()
                .map(|(i, e)| format!("  {i}: {:032x}", e.vid.0))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    out.event(
        "batch_posted",
        vec![
            ("outcome", s(format!("{:032x}", posted.outcome.0))),
            ("idempotency_key", s(key.as_str())),
            ("recorded_at", Json::Int(i128::from(posted.recorded_at.0))),
            ("already_recorded", Json::Bool(posted.already_recorded)),
            ("members", Json::Arr(members_json)),
        ],
        &human,
    );
    Ok(())
}

pub(crate) fn check_post_planning_options(args: &Args) -> Result<(), Fail> {
    if args.flag_all("--plan-out").len() > 1 {
        return Err(usage(
            "--plan-out may be supplied only once",
            "choose one new plan output file",
        ));
    }
    if let Some(path) = args.flag("--plan-out") {
        if !args.switch("--dry-run") {
            return Err(usage(
                "--plan-out requires --dry-run; nothing was posted",
                "add --dry-run to rehearse the entry and save its exact plan",
            ));
        }
        if path == "-" {
            return Err(usage(
                "--plan-out names a new file; - is not an output file",
                "omit --plan-out to receive the complete plan bytes as hex on stdout",
            ));
        }
    }
    Ok(())
}

fn balancing_leg(args: &Args) -> Result<Option<u16>, Fail> {
    args.flag("--balancing")
        .map(|value| {
            value.parse::<u16>().map_err(|_| {
                usage(
                    format!("--balancing `{value}` is not a leg ordinal"),
                    "--balancing 0 or --balancing 1 (the leg whose account's limit decides the amount)",
                )
            })
        })
        .transpose()
}

/// Preserve the requested amount in the intent. Availability is resolved by
/// the posting kernel against its witnessed state, including scratch replays.
fn prepare_balancing_request(args: &Args, mut req: PostRequest) -> Result<PostRequest, Fail> {
    if let Some(leg) = balancing_leg(args)? {
        req.proposal = fa_journal::balancing_proposal(req.proposal, leg)?;
    }
    Ok(req)
}

struct BuiltPost {
    request: PostRequest,
    class_name: String,
    typed_reversal: bool,
    reversal_detail: Option<(String, Reason)>,
}

/// Build an adjustment-layer `PostRequest` (`Original` or `Adjusting`) with
/// the ordinary entry parser so `fa recon post` can attach its sealed
/// Schedule M-1/M-3 / statutory reason-code tag before planning or posting.
pub(crate) fn build_recon_post_request(
    out: &Out,
    book: &mut Book,
    args: &Args,
    doc: &Json,
    principal: VId,
    capability: Capability,
) -> Result<(PostRequest, String), Fail> {
    let built = build_post_request(out, book, args, None, doc, principal, capability)?;
    Ok((built.request, built.class_name))
}

/// Build a typed operation's Original member with the ordinary entry parser.
/// Its caller must admit current authority before any source or chart access.
pub(crate) fn build_original_post_intent(
    out: &Out,
    book: &mut Book,
    args: &Args,
    doc: &Json,
    principal: VId,
    capability: Capability,
) -> Result<PostIntent, Fail> {
    let built = build_post_request(
        out,
        book,
        args,
        Some(EntryClass::ORIGINAL),
        doc,
        principal,
        capability,
    )?;
    PostIntent::new(built.request.proposal, built.request.approvals).map_err(|error| {
        usage(
            format!("invalid Original member: {error}"),
            "check the typed document's inputs",
        )
    })
}

/// Build and bind the invoice member before its scenario inventory relief.
/// FX retries recover their original seals after valuation and key scoping,
/// so the following native disposal members see the same immutable invoice.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_scenario_invoice_intent(
    out: &Out,
    book: &mut Book,
    args: &Args,
    doc: &Json,
    principal: VId,
    capability: &Capability,
    name: &str,
) -> Result<PostIntent, Fail> {
    let (invoice, retained) = if doc.get("fx").is_some() {
        let (built, retained) = build_scenario_source_request(
            out,
            book,
            args,
            Some(EntryClass::ORIGINAL),
            doc,
            principal,
            capability,
            name,
        )?;
        let invoice =
            PostIntent::new(built.request.proposal, built.request.approvals).map_err(|error| {
                usage(
                    format!("invalid scenario invoice: {error}"),
                    "check the typed document's inputs",
                )
            })?;
        (invoice, retained)
    } else {
        (
            build_original_post_intent(out, book, args, doc, principal, capability.clone())?,
            None,
        )
    };
    let invoice = crate::typed::scope_scenario_invoice(book, capability, name, &invoice)?;
    scenario_batch::preserve_retained_member(book, invoice, retained.as_ref())
}

/// The timing fields of an entry intent, and the earlier period an
/// Adjusting entry's out-of-period correction relates to (plan §8.2).
struct PostTiming {
    timeout_ns: Option<u64>,
    reverse_on: Option<DateDay>,
    prior_period_error: Option<String>,
    relates_to: Option<String>,
}

/// Parse complete pairs into the canonical proposal before planning or approval.
/// Reversals inherit their target's exact terms; there is no independent match
/// command and no partially posted counterpart.
fn attach_intercompany_pairs(doc: &Json, proposal: &mut EntryPayload) -> Result<(), Fail> {
    const FIX: &str = "intercompany_pairs is an array of {pair_key, left_leg, right_leg}; ordinals are zero-based and ascending; each pair names opposite equal base-unit legs in distinct legal entities of this same complete entry";
    let Json::Obj(fields) = doc else {
        return Err(usage("intent must be an object", FIX));
    };
    let mut supplied = fields
        .iter()
        .filter(|(name, _)| name == "intercompany_pairs");
    let Some((_, value)) = supplied.next() else {
        return Ok(());
    };
    if supplied.next().is_some() {
        return Err(usage("intercompany_pairs was supplied more than once", FIX));
    }
    if !matches!(proposal.class, EntryClass::ORIGINAL | EntryClass::ADJUSTING) {
        return Err(usage(
            "only Original and Adjusting intents declare pairs; a Reversal inherits its target's exact declaration",
            FIX,
        ));
    }
    let Json::Arr(items) = value else {
        return Err(usage("intercompany_pairs must be an array", FIX));
    };
    if items.is_empty() || items.len() > fa_model::limits::MAX_LEGS_PER_ENTRY / 2 {
        return Err(usage(
            "intercompany_pairs has an invalid number of pairs",
            FIX,
        ));
    }
    let mut pairs = Vec::with_capacity(items.len());
    for item in items {
        let Json::Obj(fields) = item else {
            return Err(usage("each intercompany pair must be an object", FIX));
        };
        let mut seen = std::collections::BTreeSet::new();
        for (name, _) in fields {
            if !matches!(name.as_str(), "pair_key" | "left_leg" | "right_leg") || !seen.insert(name)
            {
                return Err(usage(
                    format!("unknown or repeated intercompany pair field {name}"),
                    FIX,
                ));
            }
        }
        let pair_key = item
            .get("pair_key")
            .and_then(Json::as_str)
            .ok_or_else(|| usage("intercompany pair_key must be a string", FIX))?;
        let ordinal = |name: &str| -> Result<u16, Fail> {
            match item.get(name) {
                Some(Json::Int(value)) => u16::try_from(*value)
                    .map_err(|_| usage(format!("intercompany {name} is out of range"), FIX)),
                _ => Err(usage(
                    format!("intercompany {name} must be an integer"),
                    FIX,
                )),
            }
        };
        pairs.push(fa_model::IntercompanyPair {
            pair_key: pair_key.to_string(),
            left_leg: ordinal("left_leg")?,
            right_leg: ordinal("right_leg")?,
        });
    }
    pairs.sort_by(|left, right| left.pair_key.cmp(&right.pair_key));
    proposal
        .set_intercompany_pairs(&fa_model::IntercompanyPairs { pairs })
        .map_err(|error| usage(error.to_string(), FIX))
}

/// Timing is request data. The posting kernel resolves its committed tick
/// anchor and schedule law, and judges the prior period; the CLI never reads
/// a clock or creates an effect.
fn post_timing(args: &Args, doc: &Json, class: EntryClass) -> Result<PostTiming, Fail> {
    let Json::Obj(fields) = doc else {
        return Err(usage("intent must be an object", "fa robot-docs examples"));
    };
    const FIELDS: &[&str] = &[
        "class",
        "effective_date",
        "document_date",
        "effective_period",
        "idempotency_key",
        "description",
        "legs",
        "evidence",
        "event",
        "reverses",
        "reclassifies",
        "revises",
        "restates",
        "moves",
        "reason",
        "resolves",
        "disposition",
        "amount",
        "proportion",
        "timeout_ns",
        "reverse_on",
        "prior_period_error",
        "relates_to",
        "fx",
        "application",
        "intercompany_pairs",
        "external_subledger",
        "obligation_maturity",
        "receivable_maturity",
        "valuation_adjustments",
    ];
    if let Some((field, _)) = fields
        .iter()
        .find(|(field, _)| !FIELDS.contains(&field.as_str()))
    {
        return Err(usage(
            format!("intent: unknown field `{field}`"),
            "use timeout_ns for a Pending duration in nanoseconds, or reverse_on for an Adjusting reversal date; fa robot-docs examples lists the supported intent fields",
        ));
    }
    for (field, flag, allowed, name) in [
        ("timeout_ns", "--timeout-ns", EntryClass::PENDING, "Pending"),
        (
            "reverse_on",
            "--reverse-on",
            EntryClass::ADJUSTING,
            "Adjusting",
        ),
        (
            "prior_period_error",
            "--prior-period-error",
            EntryClass::ADJUSTING,
            "Adjusting",
        ),
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("{flag} may be supplied only once"),
                format!("supply one {flag} value, or use the intent's {field} field"),
            ));
        }
        if doc.get(field).is_some() && args.flag(flag).is_some() {
            return Err(usage(
                format!("{field} was supplied in both the intent and {flag}"),
                format!("supply {field} in the intent or {flag}, once"),
            ));
        }
        if (doc.get(field).is_some() || args.flag(flag).is_some()) && class != allowed {
            return Err(usage(
                format!("{field} belongs to a {name} entry only"),
                format!("remove {field}/{flag}, or use class {name}"),
            ));
        }
    }
    let bad_timeout = || {
        usage(
            "timeout_ns must be an integer from 0 through 18446744073709551615 nanoseconds",
            "timeout_ns: 5000000000, or --timeout-ns 5000000000 (five seconds from the latest committed TimeEvidence tick)",
        )
    };
    let timeout_ns = match doc.get("timeout_ns") {
        Some(Json::Int(n)) => Some(u64::try_from(*n).map_err(|_| bad_timeout())?),
        Some(_) => return Err(bad_timeout()),
        None => args
            .flag("--timeout-ns")
            .map(|text| {
                if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad_timeout());
                }
                text.parse::<u64>().map_err(|_| bad_timeout())
            })
            .transpose()?,
    };
    let reverse_text = match doc.get("reverse_on") {
        Some(Json::Str(text)) => Some(text.as_str()),
        Some(_) => {
            return Err(usage(
                "reverse_on must be a civil-date string",
                "reverse_on: \"YYYY-MM-DD\", or --reverse-on YYYY-MM-DD",
            ));
        }
        None => args.flag("--reverse-on"),
    };
    let reverse_on = reverse_text
        .map(|text| {
            DateDay::parse(text).map_err(|e| {
                usage(
                    format!("reverse_on `{text}`: {e:?}"),
                    "reverse_on: \"YYYY-MM-DD\", or --reverse-on YYYY-MM-DD",
                )
            })
        })
        .transpose()?;
    let prior_period_error = match doc.get("prior_period_error") {
        Some(Json::Str(code)) => Some(code.clone()),
        Some(_) => {
            return Err(usage(
                "prior_period_error must be a period code string",
                "prior_period_error: \"FY2025-P12\", or --prior-period-error FY2025-P12 (the earlier period whose error this Adjusting entry corrects)",
            ));
        }
        None => args.flag("--prior-period-error").map(str::to_string),
    };
    if args.flag_all("--relates-to").len() > 1
        || (doc.get("relates_to").is_some() && args.flag("--relates-to").is_some())
    {
        return Err(usage(
            "relates_to must be supplied once, in the intent or --relates-to",
            "use relates_to: \"FY2025-P12\" on the scenario intent for a PriorPeriodAdjustment case",
        ));
    }
    let relates_to = match doc.get("relates_to") {
        Some(Json::Str(code)) if !code.trim().is_empty() => Some(code.clone()),
        Some(_) => {
            return Err(usage(
                "relates_to must name the corrected earlier period",
                "relates_to: \"FY2025-P12\", or --relates-to FY2025-P12",
            ));
        }
        None => args.flag("--relates-to").map(str::to_string),
    };
    if relates_to.is_some()
        && !matches!(
            class,
            EntryClass::ORIGINAL | EntryClass::ADJUSTING | EntryClass::PRIOR_PERIOD_ADJUSTMENT
        )
    {
        return Err(usage(
            "relates_to belongs to a prior-period adjustment or its Original/Adjusting scenario template",
            "rehearse an adjustment through retained_earnings with fa post --scenario <name> --relates-to <prior-period> --intent <file>",
        ));
    }
    Ok(PostTiming {
        timeout_ns,
        reverse_on,
        prior_period_error,
        relates_to,
    })
}

/// Resolve and seal the request once. Planning and posting must use these
/// same bytes; rebuilding a description would change its randomized seal.
fn build_post_request(
    out: &Out,
    book: &mut Book,
    args: &Args,
    forced: Option<EntryClass>,
    doc: &Json,
    who: VId,
    capability: Capability,
) -> Result<BuiltPost, Fail> {
    build_post_request_with_prior(
        out,
        book,
        args,
        forced,
        doc,
        who,
        capability,
        &batch_plan::PriorEntries::new(),
        None,
    )
}

/// A batch may resolve only earlier members' sealed proposals. These are
/// request construction inputs; the carried native transaction independently
/// checks their identities, digests, admission and open amounts before commit.
#[allow(clippy::too_many_arguments)]
fn build_post_request_with_prior(
    out: &Out,
    book: &mut Book,
    args: &Args,
    forced: Option<EntryClass>,
    doc: &Json,
    who: VId,
    capability: Capability,
    earlier: &batch_plan::PriorEntries,
    draft: Option<&str>,
) -> Result<BuiltPost, Fail> {
    if doc.get("fx").is_some() || doc.get("external_subledger").is_some() {
        if let Some(name) = draft.filter(|_| capability.branch().is_some()) {
            book.admit_draft_sources(&capability, name)??;
        } else {
            fa_policy::admit_read(&capability, who, book.context().book_id)
                .and_then(|()| {
                    fa_policy::require(
                        &capability,
                        fa_policy::Op::Post,
                        "preparing an FX-valued posting",
                    )
                })
                .and_then(|()| {
                    fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
                })
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            book.read_scope(who, &capability)??;
        }
    }
    let ctx = book.context().clone();
    let carrying_draft = draft
        .filter(|_| capability.branch().is_some() && crate::fx::is_carrying_settlement(doc))
        .map(|name| (&capability, name));
    let class_name = match doc.get("class") {
        None => match forced {
            Some(EntryClass::PENDING) => "Pending",
            Some(EntryClass::RESOLUTION) => "Resolution",
            Some(EntryClass::REVERSAL) => "Reversal",
            Some(EntryClass::ADJUSTING) => "Adjusting",
            _ => "Original",
        },
        Some(Json::Str(name)) => name,
        Some(_) => {
            return Err(usage(
                "intent: class must be a string",
                "class: Pending|Adjusting|Original|…",
            ));
        }
    };
    let class = EntryClass::from_name(class_name).ok_or_else(|| {
        usage(
            format!("unknown class `{class_name}`"),
            "class: Original|Adjusting|Reversal|Pending|Resolution|…",
        )
    })?;
    if forced.is_some_and(|f| f != class) {
        return Err(usage(
            format!(
                "`fa {}` posts a {} but the intent says class `{class_name}`",
                args.positional
                    .first()
                    .map(String::as_str)
                    .unwrap_or("post"),
                forced.and_then(EntryClass::name).unwrap_or("?")
            ),
            "remove `class` from the intent, or use `fa post`",
        ));
    }
    let PostTiming {
        timeout_ns,
        reverse_on,
        prior_period_error,
        relates_to,
    } = post_timing(args, doc, class)?;
    let typed_reversal = forced == Some(EntryClass::REVERSAL);
    if doc.get("reclassifies").is_some() && class != EntryClass::RECLASSIFICATION {
        return Err(usage(
            "`reclassifies` names the target of a Reclassification only",
            "set class: \"Reclassification\" (or use fa reclass), or remove `reclassifies`",
        ));
    }
    if doc.get("amount").is_some() && class != EntryClass::RESOLUTION {
        return Err(usage(
            "`amount` posts a two-leg hold: it belongs to a Resolution (fa post-reserve) only",
            "name the entry's legs in `legs`",
        ));
    }
    if doc.get("proportion").is_some() && class != EntryClass::RESOLUTION {
        return Err(usage(
            "a proportional post belongs to a Resolution of a held entry",
            "use fa post-reserve --proportion 0.37 --law BalancedLargestRemainder, or remove proportion",
        ));
    }
    if doc.get("revises").is_some() && class != EntryClass::REVISION {
        return Err(usage(
            "`revises` names the target of a Revision only",
            "set class: \"Revision\" and plan it in its Revision case's scenario, or remove `revises`",
        ));
    }
    if doc.get("restates").is_some() && class != EntryClass::RESTATEMENT {
        return Err(usage(
            "`restates` names the target of a Restatement only",
            "set class: \"Restatement\" and plan it in its Restatement case's scenario, or remove `restates`",
        ));
    }
    let dated_by_target = typed_reversal
        || class == EntryClass::RECLASSIFICATION
        || class == EntryClass::REVISION
        || class == EntryClass::RESTATEMENT;
    let supplied_date = if dated_by_target && doc.get("effective_date").is_none() {
        None
    } else {
        let date_s = req_str(doc, "effective_date", "intent")?;
        Some(DateDay::parse(date_s).map_err(|e| {
            usage(
                format!("effective_date `{date_s}`: {e:?}"),
                "effective_date: \"YYYY-MM-DD\"",
            )
        })?)
    };
    let mut target_date = None;
    let mut target_period = None;
    let key = req_str(doc, "idempotency_key", "intent")?;
    let description = doc.get("description").and_then(Json::as_str).unwrap_or("");
    // The source document's own date (Appendix A `document_date`): recorded
    // on the entry, and judged against its period for cutoff (plan §5.1).
    let document_date = match doc.get("document_date") {
        None | Some(Json::Null) => None,
        Some(Json::Str(text)) => Some(DateDay::parse(text).map_err(|e| {
            usage(
                format!("document_date `{text}`: {e:?}"),
                "document_date: \"YYYY-MM-DD\", the source document's own date",
            )
        })?),
        Some(_) => {
            return Err(usage(
                "intent: `document_date` must be a string",
                "document_date: \"YYYY-MM-DD\"",
            ));
        }
    };
    // A Reversal names its target; its legs are the exact side-swap of the
    // target's, derived here so an agent never has to retype amounts. A
    // Resolution names the hold it resolves and either posts a sub-vector
    // drawn leg by leg from it or voids it (plan §5.4).
    let mut supersession = Vec::new();
    let mut pending = None;
    let mut control = None;
    let mut proportional_extension = None;
    let mut reversal_detail = None;
    let mut reversal_base_totals = None;
    let mut reversal_rate_evidence = Vec::new();
    let mut reversal_valuation_basis = None;
    let mut reversal_lot_basis = None;
    let mut reversal_asset_basis = None;
    let mut reversal_application_terms = None;
    let mut reversal_fx_settlement_terms = None;
    let mut reversal_intercompany_pairs = None;
    let mut target_evidence = Vec::new();
    let legs: Vec<LegPayload> = if class == EntryClass::RECLASSIFICATION {
        // A Reclassification names its target and moves part of its legs to
        // other accounts (plan §8.2, Appendix B Reclass; bead fa-xvba). A move
        // takes the target's leg side and dimensions on `from`, so the caller
        // names accounts and an amount, never a side. The date, period and
        // evidence default to the target's.
        const FIX: &str = "fa reclass <vid> --from <account> --to <account> --amount \"<amount>\" --reason <name>";
        if doc.get("reverses").is_some() || doc.get("resolves").is_some() {
            return Err(usage(
                "a Reclassification names its target with `reclassifies` only",
                FIX,
            ));
        }
        let target_s = doc
            .get("reclassifies")
            .and_then(Json::as_str)
            .ok_or_else(|| {
                usage(
                    "a Reclassification names its target: `reclassifies` (vid)",
                    FIX,
                )
            })?;
        let reason = reversal_reason(doc.get("reason"))?;
        if reason.name == "Other" && description.trim().is_empty() {
            return Err(Refusal::new(
                fa_journal::refusal::code::SUPERSESSION_REASON,
                exit::REFUSAL,
                "the reclassification reason Other requires a description",
                "plan §8.2 (Other(text)); registries/reason_codes.toml",
                "state the reason in the intent's description or use `fa reclass <vid> ... --reason Other --description <explanation>`",
            )
            .into());
        }
        let vid = parse_vid(target_s, "reclassifies")?;
        let Some(target) = batch_plan::target_entry(book, earlier, vid)? else {
            return Err(usage(
                format!("reclassifies: no entry {target_s} in this book"),
                "fa entry show <vid> to check the identity",
            ));
        };
        supersession.push(fa_model::Supersession {
            target: target.entry_ref(vid),
            kind: fa_model::SupersessionKind::Reclassifies,
            reason_code: reason.code,
        });
        target_date = Some(target.proposal.effective_date);
        target_period = target.proposal.effective_period.clone();
        target_evidence.clone_from(&target.proposal.evidence);
        match (doc.get("moves"), doc.get("legs")) {
            (Some(Json::Arr(moves)), None) if !moves.is_empty() => {
                let mut legs = Vec::with_capacity(moves.len() * 2);
                for (i, m) in moves.iter().enumerate() {
                    let what = format!("moves[{i}]");
                    let from = req_str(m, "from", &what)?;
                    let to = req_str(m, "to", &what)?;
                    let amount_s = req_str(m, "amount", &what)?;
                    let amount = Amount::parse(amount_s, &ctx.units).map_err(|e| {
                        usage(
                            format!("{what}: amount `{amount_s}`: {e:?}"),
                            "amount: \"300.00 USD\" (exact, at the unit's scale, positive)",
                        )
                    })?;
                    let from_vid = account_vid(ctx.book_id, from);
                    let sources: Vec<&LegPayload> = target
                        .proposal
                        .legs
                        .iter()
                        .filter(|l| l.account_ref == from_vid && l.amount.unit == amount.unit)
                        .collect();
                    let Some(source) = sources.first() else {
                        return Err(usage(
                            format!("{what}: the target has no leg on account {from} in that unit"),
                            "fa entry show <vid> lists the target's legs; move out of one of them",
                        ));
                    };
                    if sources
                        .iter()
                        .any(|l| l.side != source.side || l.dimension_set != source.dimension_set)
                    {
                        return Err(usage(
                            format!(
                                "{what}: the target's legs on {from} differ in side or dimensions"
                            ),
                            "name each moved leg explicitly in the intent's `legs`",
                        ));
                    }
                    let opposite = if source.side == Side::Debit {
                        Side::Credit
                    } else {
                        Side::Debit
                    };
                    let mut out_of = LegPayload::simple(opposite, from_vid, amount);
                    out_of.dimension_set.clone_from(&source.dimension_set);
                    let mut into =
                        LegPayload::simple(source.side, account_vid(ctx.book_id, to), amount);
                    into.dimension_set.clone_from(&source.dimension_set);
                    legs.push(out_of);
                    legs.push(into);
                }
                legs
            }
            (None, Some(_)) => {
                let parsed = parse_legs(doc, &ctx, book, earlier, carrying_draft)?;
                if let Some(i) = parsed.iter().position(|(_, o)| o.is_some()) {
                    return Err(usage(
                        format!("legs[{i}]: `source_ordinal` belongs to a Resolution(Posts) only"),
                        "remove it",
                    ));
                }
                parsed.into_iter().map(|(l, _)| l).collect()
            }
            _ => {
                return Err(usage(
                    "a Reclassification carries either `moves` ([{\"from\", \"to\", \"amount\"}], at least one) or explicit `legs`",
                    FIX,
                ));
            }
        }
    } else if let Some((field, kind)) = match class {
        EntryClass::REVISION => Some(("revises", fa_model::SupersessionKind::Revises)),
        EntryClass::RESTATEMENT => Some(("restates", fa_model::SupersessionKind::Restates)),
        _ => None,
    } {
        // A Revision names the posting it revises, and a Restatement the
        // posting it restates, with delta legs (plan §8.2 Revises/Restates,
        // §8.3; beads fa-75j4, fa-651f). Each is planned in its case's
        // scenario and reaches trunk only in the case's own Post. The
        // date, period and evidence default to the target's.
        let name = class.name().unwrap_or("?");
        let fix = format!(
            "an intent with class \"{name}\", \"{field}\": \"<vid>\", \"reason\": \"<name>\" and the delta \"legs\", run in the case's scenario: fa scenario run <name> --intent <file>"
        );
        if doc.get("reverses").is_some()
            || doc.get("resolves").is_some()
            || doc.get("moves").is_some()
        {
            return Err(usage(
                format!(
                    "a {name} names its target with `{field}` and carries explicit delta `legs`"
                ),
                fix,
            ));
        }
        let target_s = doc.get(field).and_then(Json::as_str).ok_or_else(|| {
            usage(
                format!("a {name} names the posting it corrects: `{field}` (vid)"),
                fix.clone(),
            )
        })?;
        let reason = reversal_reason(doc.get("reason"))?;
        if reason.name == "Other" && description.trim().is_empty() {
            return Err(Refusal::new(
                fa_journal::refusal::code::SUPERSESSION_REASON,
                exit::REFUSAL,
                format!(
                    "the {} reason Other requires a description",
                    name.to_lowercase()
                ),
                "plan §8.2 (Other(text)); registries/reason_codes.toml",
                "state the reason in the intent's description",
            )
            .into());
        }
        let vid = parse_vid(target_s, field)?;
        let Some(target) = batch_plan::target_entry(book, earlier, vid)? else {
            return Err(usage(
                format!("{field}: no entry {target_s} in this book"),
                "fa entry show <vid> to check the identity",
            ));
        };
        supersession.push(fa_model::Supersession {
            target: target.entry_ref(vid),
            kind,
            reason_code: reason.code,
        });
        target_date = Some(target.proposal.effective_date);
        target_period = target.proposal.effective_period.clone();
        target_evidence.clone_from(&target.proposal.evidence);
        let parsed = parse_legs(doc, &ctx, book, earlier, carrying_draft)?;
        if let Some(i) = parsed.iter().position(|(_, o)| o.is_some()) {
            return Err(usage(
                format!("legs[{i}]: `source_ordinal` belongs to a Resolution(Posts) only"),
                "remove it",
            ));
        }
        parsed.into_iter().map(|(l, _)| l).collect()
    } else if let Some(target_s) = doc.get("reverses").and_then(Json::as_str) {
        if doc.get("fx").is_some() {
            return Err(usage(
                "a Reversal derives its exact valuation from the target; do not supply fx",
                "remove fx; use a paired Replacement to post corrected legs with new Rate evidence",
            ));
        }
        // Earlier raw-post clients recorded zero when no reason was supplied.
        // Let the kernel compare that complete historical request with the
        // recorded outcome. It refuses every fresh zero-reason correction
        // before publication; this path never invents a registered reason or
        // guesses that two requests are equivalent. Typed reverse remains strict.
        let legacy_reason = !typed_reversal
            && class == EntryClass::REVERSAL
            && match doc.get("reason") {
                None | Some(Json::Int(0)) => true,
                Some(Json::Str(reason)) => reason == "0",
                _ => false,
            };
        let reason = if legacy_reason {
            None
        } else {
            Some(reversal_reason(doc.get("reason"))?)
        };
        if reason.as_ref().is_some_and(|r| r.name == "Other") && description.trim().is_empty() {
            return Err(Refusal::new(
                fa_journal::refusal::code::SUPERSESSION_REASON,
                exit::REFUSAL,
                "the reversal reason Other requires a description",
                "plan §8.2 (Other(text)); registries/reason_codes.toml",
                "state the reason in the intent's description or use `fa reverse <vid> --reason Other --description <explanation>`",
            ).into());
        }
        let vid = parse_vid(target_s, "reverses")?;
        let target = if let Some(name) = draft.filter(|_| capability.branch().is_some()) {
            // A retained member is already private to this admitted owner.
            // Published sources require their entire mirrored footprint and
            // generated reversal effects to be admitted before payload access.
            // The purpose-specific preflight returns no source payload and
            // grants no reusable Read authority to this Post-only capability.
            if let Some(target) = earlier.get(&vid) {
                Some(target.clone())
            } else if book.admit_draft_reversal_source(
                &capability,
                name,
                vid,
                supplied_date,
                doc.get("effective_period").and_then(Json::as_str),
            )?? {
                book.read_entry(vid)?.map(|(entry, _)| entry)
            } else {
                None
            }
        } else {
            batch_plan::target_entry(book, earlier, vid)?
        };
        let Some(target) = target else {
            return Err(usage(
                format!("reverses: no admitted entry {target_s} in this book"),
                "use an existing target whose complete footprint is admitted by this capability",
            ));
        };
        supersession.push(fa_model::Supersession {
            target: target.entry_ref(vid),
            kind: fa_model::SupersessionKind::Reverses,
            reason_code: reason.as_ref().map_or(0, |r| r.code),
        });
        target_date = Some(target.proposal.effective_date);
        target_period = target.proposal.effective_period.clone();
        reversal_base_totals = target.proposal.base_totals.clone();
        reversal_valuation_basis = target
            .proposal
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_VALUATION_EXTENSION)
            .cloned();
        reversal_lot_basis = target
            .proposal
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::LOT_DISPOSAL_EXTENSION)
            .cloned();
        reversal_asset_basis = target
            .proposal
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::ASSET_CHARGE_EXTENSION)
            .cloned();
        reversal_application_terms = target
            .proposal
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::APPLICATION_TERMS_EXTENSION)
            .cloned();
        reversal_fx_settlement_terms = target
            .proposal
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_TERMS_EXTENSION)
            .cloned();
        reversal_intercompany_pairs = target
            .proposal
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::INTERCOMPANY_PAIRS_EXTENSION)
            .cloned();
        if let Some(totals) = &mut reversal_base_totals {
            std::mem::swap(&mut totals.debits, &mut totals.credits);
            reversal_rate_evidence = target
                .proposal
                .evidence
                .iter()
                .filter(|evidence| evidence.role == fa_journal::fx::RATE_EVIDENCE_ROLE)
                .copied()
                .collect();
        }
        reversal_detail = reason.map(|reason| (format!("{:032x}", vid.0), reason));
        if doc.get("legs").is_some() {
            return Err(usage(
                "a Reversal's legs are derived from the target; do not supply `legs`",
                "remove `legs`; a Reversal derives its exact opposite legs from the target. To post corrected legs, add them as the paired Replacement: --replace-with <file>",
            ));
        }
        target
            .proposal
            .legs
            .iter()
            .map(|l| {
                // Every field survives except the applications: the undo of
                // a reversed entry's applications is derived by the kernel,
                // never re-entered (plan §5.7).
                let mut swapped = l.clone();
                swapped.side = if l.side == Side::Debit {
                    Side::Credit
                } else {
                    Side::Debit
                };
                swapped.settles = Vec::new();
                swapped
            })
            .collect()
    } else if class == EntryClass::RESOLUTION {
        let target_s = doc.get("resolves").and_then(Json::as_str).ok_or_else(|| {
            usage(
                "a Resolution names the hold it resolves: `resolves` (vid)",
                "resolves: the `vid` from the reserve event; disposition: \"posts\" with legs, or \"voids\"",
            )
        })?;
        let vid = parse_vid(target_s, "resolves")?;
        let Some(hold) = batch_plan::target_entry(book, earlier, vid)? else {
            return Err(usage(
                format!("resolves: no entry {target_s} in this book"),
                "fa entry show <vid> to check the identity",
            ));
        };
        let resolution_of = Some(hold.entry_ref(vid));
        let disposition = doc.get("disposition").and_then(Json::as_str).unwrap_or(
            if doc.get("legs").is_some()
                || doc.get("amount").is_some()
                || doc.get("proportion").is_some()
            {
                "posts"
            } else {
                "voids"
            },
        );
        match disposition {
            "voids" | "void" | "release" => {
                if doc.get("legs").is_some()
                    || doc.get("amount").is_some()
                    || doc.get("proportion").is_some()
                {
                    return Err(usage(
                        "a Voids resolution carries no legs, amount or proportion",
                        "remove the posting inputs, or set disposition to \"posts\"",
                    ));
                }
                // A void releases the hold for good (verbs.toml [[dangerous]]).
                gate(out, args, "resolve", None, &Condition::Voids)?;
                control = Some(ControlPayload::ReservationRelease);
                pending = Some(Pending {
                    timeout_ns: None,
                    resolution_of,
                    disposition: Some(Disposition::Voids),
                });
                Vec::new()
            }
            "posts" | "post" => {
                let forms = ["legs", "amount", "proportion"]
                    .iter()
                    .filter(|field| doc.get(field).is_some())
                    .count();
                if forms != 1 {
                    return Err(usage(
                        "a Posts resolution requires exactly one of legs, amount or proportion",
                        "supply explicit legs, a two-leg amount, or proportion: {law: \"BalancedLargestRemainder\", rate: \"0.37\"}",
                    ));
                }
                let mut pairs: Vec<(u16, LegPayload)> = Vec::new();
                if let Some(proportion) = doc.get("proportion") {
                    let Json::Obj(fields) = proportion else {
                        return Err(usage(
                            "proportion must be an object with law and an exact rate string",
                            "proportion: {law: \"BalancedLargestRemainder\", rate: \"0.37\"}",
                        ));
                    };
                    if fields.iter().any(|(key, _)| key != "law" && key != "rate") {
                        return Err(usage(
                            "proportion accepts only law and rate",
                            "proportion: {law: \"BalancedLargestRemainder\", rate: \"0.37\"}",
                        ));
                    }
                    let law = req_str(proportion, "law", "proportion")?;
                    let rate = req_str(proportion, "rate", "proportion")?;
                    let prepared =
                        book.prepare_proportional_post(&capability, &hold.proposal, law, rate)??;
                    proportional_extension = Some(prepared.extension_bytes);
                    pairs.extend(prepared.source_ordinals.into_iter().zip(prepared.legs));
                } else if let Some(text) = doc.get("amount") {
                    // Appendix B PostReserve `amount`: sugar for a two-leg,
                    // single-unit hold, each leg posting `amount` on its
                    // own account, side and dimensions; the kernel bounds it
                    // by what each leg reserved.
                    if doc.get("legs").is_some() {
                        return Err(usage(
                            "a Posts resolution names `legs` or `amount`, not both",
                            "remove `amount`, or remove `legs` to post the same amount on both legs of a two-leg hold",
                        ));
                    }
                    let text = text
                        .as_str()
                        .ok_or_else(|| usage("amount must be a string", "amount: \"60.00 USD\""))?;
                    let [first, second] = hold.proposal.legs.as_slice() else {
                        return Err(usage(
                            format!(
                                "`amount` posts a two-leg hold; this hold has {} legs",
                                hold.proposal.legs.len()
                            ),
                            "name each posted leg in `legs` (with source_ordinal where an account repeats)",
                        ));
                    };
                    if first.amount.unit != second.amount.unit
                        || first.base_amount.is_some()
                        || second.base_amount.is_some()
                    {
                        return Err(usage(
                            "`amount` posts a single-unit hold without base valuations",
                            "name each posted leg in `legs`",
                        ));
                    }
                    let amount = Amount::parse(text, &ctx.units)
                        .map_err(|e| usage(format!("amount: {e}"), "amount: \"60.00 USD\""))?;
                    if amount.unit != first.amount.unit {
                        return Err(usage(
                            "amount is not in the hold's unit",
                            "write the amount in the unit the hold reserved",
                        ));
                    }
                    for (ordinal, held) in [(0u16, first), (1, second)] {
                        let mut leg = held.clone();
                        leg.amount = amount;
                        leg.settles = Vec::new();
                        pairs.push((ordinal, leg));
                    }
                }
                let listed = if pairs.is_empty() {
                    parse_legs(doc, &ctx, book, earlier, carrying_draft)?
                } else {
                    Vec::new()
                };
                for (i, (leg, explicit)) in listed.into_iter().enumerate() {
                    let ordinal = match explicit {
                        Some(o) => o,
                        None => {
                            let candidates: Vec<usize> = hold
                                .proposal
                                .legs
                                .iter()
                                .enumerate()
                                .filter(|(_, t)| {
                                    t.account_ref == leg.account_ref && t.side == leg.side
                                })
                                .map(|(o, _)| o)
                                .collect();
                            match candidates.as_slice() {
                                [one] => u16::try_from(*one).map_err(|_| {
                                    usage("the hold has more than u16 legs", "fa entry show <vid>")
                                })?,
                                [] => {
                                    return Err(usage(
                                        format!(
                                            "legs[{i}]: the hold has no {} leg on that account",
                                            if leg.side == Side::Debit {
                                                "debit"
                                            } else {
                                                "credit"
                                            }
                                        ),
                                        "post only accounts and sides the hold reserved (fa entry show <hold vid>); anything else is a Voids plus a new Original",
                                    ));
                                }
                                many => {
                                    return Err(usage(
                                        format!(
                                            "legs[{i}]: the hold has several matching legs (ordinals {many:?})"
                                        ),
                                        "add \"source_ordinal\" to the leg",
                                    ));
                                }
                            }
                        }
                    };
                    if pairs.iter().any(|(o, _)| *o == ordinal) {
                        return Err(usage(
                            format!("legs[{i}]: source_ordinal {ordinal} is used twice"),
                            "one posted leg per hold leg",
                        ));
                    }
                    pairs.push((ordinal, leg));
                }
                pairs.sort_by_key(|(o, _)| *o);
                pending = Some(Pending {
                    timeout_ns: None,
                    resolution_of,
                    disposition: Some(Disposition::Posts {
                        source_ordinals: pairs.iter().map(|(o, _)| *o).collect(),
                    }),
                });
                pairs.into_iter().map(|(_, l)| l).collect()
            }
            other => {
                return Err(usage(
                    format!("disposition `{other}`"),
                    "disposition: posts|voids",
                ));
            }
        }
    } else if doc.get("external_subledger").is_some() {
        if doc.get("legs").is_some() {
            return Err(usage(
                "external_subledger derives all summary legs from its reviewed detail document",
                "omit legs and supply external_subledger: D:<reviewed detail document oid>",
            ));
        }
        Vec::new()
    } else {
        if class == EntryClass::PENDING {
            pending = Some(Pending {
                timeout_ns,
                resolution_of: None,
                disposition: None,
            });
        }
        let parsed = parse_legs(doc, &ctx, book, earlier, carrying_draft)?;
        if let Some(i) = parsed.iter().position(|(_, o)| o.is_some()) {
            return Err(usage(
                format!("legs[{i}]: `source_ordinal` belongs to a Resolution(Posts) only"),
                "remove it, or set resolves/disposition to post a sub-vector of a hold",
            ));
        }
        parsed.into_iter().map(|(l, _)| l).collect()
    };
    let unit_totals = EntryPayload::fold_unit_totals(&legs)
        .map_err(fa_journal::KernelError::Model)
        .map_err(BookError::Kernel)?;
    let effective_date = supplied_date.or(target_date).ok_or_else(|| {
        usage(
            "a reversal, reclassification or revision needs its target's effective date",
            "fa entry show <vid> --json",
        )
    })?;
    let effective_period = doc
        .get("effective_period")
        .and_then(Json::as_str)
        .map(|c| PeriodRef {
            calendar: ctx.calendar.id.clone(),
            code: c.to_string(),
        })
        .or_else(|| {
            if supplied_date.is_none() {
                target_period
            } else {
                None
            }
        });
    if args.flag_all("--event").len() > 1 {
        return Err(usage(
            "--event may be supplied at most once",
            "--event <code|vid>",
        ));
    }
    let doc_event = match doc.get("event") {
        None | Some(Json::Null) => None,
        Some(Json::Str(s)) => Some(s.as_str()),
        Some(_) => {
            return Err(usage(
                "intent: `event` must be a string (event code or 32-hex vid)",
                "\"event\": \"EV-1001\"",
            ));
        }
    };
    let flag_event = args.flag("--event");
    if let (Some(a), Some(b)) = (doc_event, flag_event)
        && a != b
    {
        return Err(usage(
            "intent `event` and `--event` disagree",
            "supply the event once via `--event <code|vid>` or `\"event\": \"<code|vid>\"`",
        ));
    }
    let event_arg = flag_event.or(doc_event);
    let mut proposal = EntryPayload {
        schema_minor: if proportional_extension.is_some() {
            fa_model::entry::PROPORTIONAL_POST_SCHEMA_MINOR
        } else {
            0
        },
        book_id: ctx.book_id,
        branch_id: Id128::TRUNK,
        class,
        effective_date,
        document_date,
        description: book.seal_text(description)?,
        effective_period,
        legs,
        control,
        unit_totals,
        base_totals: reversal_base_totals,
        idempotency_key: key.as_bytes().to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid(fa_model::domain_digest(
                b"fa:intent:v1",
                &[&ctx.book_id.0, &who.0.to_le_bytes(), key.as_bytes()],
            )),
            intent_kind: 1,
        },
        principal_ref: who,
        session_ref: None,
        evidence: document::parse_evidence(doc, args, book)?,
        supersession,
        pending,
        external_ids: Vec::new(),
        extensions: proportional_extension
            .map(|bytes| vec![(fa_model::entry::PROPORTIONAL_POST_EXTENSION, bytes)])
            .unwrap_or_default(),
        tags: Vec::new(),
    };
    if let Some(extension) = reversal_valuation_basis {
        proposal.schema_minor = fa_model::entry::FX_ITEM_CARRYING_SCHEMA_MINOR;
        proposal.extensions.push(extension);
        proposal.extensions.sort_by_key(|(tag, _)| *tag);
    }
    if let Some(extension) = reversal_lot_basis {
        proposal.schema_minor = fa_model::entry::LOT_DISPOSAL_SCHEMA_MINOR;
        proposal.extensions.push(extension);
        proposal.extensions.sort_by_key(|(tag, _)| *tag);
    }
    if let Some(extension) = reversal_asset_basis {
        proposal.schema_minor = proposal
            .schema_minor
            .max(fa_model::entry::ASSET_CHARGE_SCHEMA_MINOR);
        proposal.extensions.push(extension);
        proposal.extensions.sort_by_key(|(tag, _)| *tag);
    }
    if let Some(extension) = reversal_application_terms {
        proposal.schema_minor = proposal
            .schema_minor
            .max(fa_model::entry::APPLICATION_TERMS_SCHEMA_MINOR);
        proposal.extensions.push(extension);
        proposal.extensions.sort_by_key(|(tag, _)| *tag);
    }
    if let Some(extension) = reversal_fx_settlement_terms {
        proposal.schema_minor = proposal
            .schema_minor
            .max(fa_model::entry::FX_SETTLEMENT_TERMS_SCHEMA_MINOR);
        proposal.extensions.push(extension);
        proposal.extensions.sort_by_key(|(tag, _)| *tag);
    }
    if let Some(extension) = reversal_intercompany_pairs {
        proposal.schema_minor = proposal
            .schema_minor
            .max(fa_model::entry::INTERCOMPANY_PAIRS_SCHEMA_MINOR);
        proposal.extensions.push(extension);
        proposal.extensions.sort_by_key(|(tag, _)| *tag);
    }
    for evidence in reversal_rate_evidence {
        if !proposal.evidence.contains(&evidence) {
            proposal.evidence.push(evidence);
        }
    }
    // A Reclassification rests on its target's documents unless the intent
    // names its own (fa-xvba).
    if proposal.evidence.is_empty() {
        proposal.evidence = target_evidence;
    }
    proposal.evidence.sort_unstable();
    if let Some(ev_arg) = event_arg {
        let rea = book.rea_snapshot(None)?;
        let stripped = ev_arg.strip_prefix("EV:").unwrap_or(ev_arg);
        let matched = if stripped.len() == 32
            && stripped.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(raw) = u128::from_str_radix(stripped, 16)
        {
            rea.events
                .get(&VId(raw))
                .or_else(|| rea.events.values().find(|e| e.spec.code == ev_arg))
        } else {
            let derived = fa_model::event_vid(ctx.book_id, stripped);
            rea.events
                .get(&derived)
                .or_else(|| rea.events.values().find(|e| e.spec.code == stripped))
        };
        match matched {
            Some(ev_row) => {
                proposal.with_event_ref(ev_row.vid, ev_row.event_digest);
                for ev_ref in &ev_row.spec.evidence {
                    if !proposal.evidence.contains(ev_ref) {
                        proposal.evidence.push(*ev_ref);
                    }
                }
                proposal.evidence.sort_unstable();
            }
            None => {
                let missing_vid = if stripped.len() == 32
                    && stripped.bytes().all(|b| b.is_ascii_hexdigit())
                    && let Ok(raw) = u128::from_str_radix(stripped, 16)
                {
                    VId(raw)
                } else {
                    fa_model::event_vid(ctx.book_id, stripped)
                };
                proposal.with_event_ref(missing_vid, [0u8; 32]);
            }
        }
    }
    attach_intercompany_pairs(doc, &mut proposal)?;
    let proposal =
        crate::external_subledger::value_intent(book, &capability, doc, proposal, draft)?;
    let proposal = crate::fx::value_intent(book, &capability, doc, proposal, draft)?;
    let proposal = match reverse_on {
        Some(day) => fa_journal::with_auto_reverse(proposal, day),
        None => proposal,
    };
    let proposal = match prior_period_error {
        Some(code) => fa_journal::with_prior_period_error(
            proposal,
            &PeriodRef {
                calendar: ctx.calendar.id.clone(),
                code,
            },
        )
        .map_err(BookError::Kernel)?,
        None => proposal,
    };
    let mut proposal = proposal;
    if let Some(code) = relates_to {
        proposal
            .with_prior_period_adjustment(&PeriodRef {
                calendar: ctx.calendar.id.clone(),
                code,
            })
            .map_err(|error| Fail::Internal(error.to_string()))?;
    }
    let proposal = apply_valuation_adjustments(doc, &ctx, proposal)?;
    let proposal = crate::obligation::declare_terms(book, doc, proposal)?;
    let proposal = crate::application::declare_terms(doc, proposal)?;
    Ok(BuiltPost {
        request: PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability,
        },
        class_name: class_name.to_string(),
        typed_reversal,
        reversal_detail,
    })
}

/// The intent's `valuation_adjustments`, if any, as the proposal's extension
/// 34 (plan §11.6, fa-8j3g): explicit dated valuation inputs, each naming its
/// basis law and its applicability. The kernel validates the terms before the
/// entry posts; `solvency.balance_sheet_test` applies and cites them.
fn apply_valuation_adjustments(
    doc: &Json,
    ctx: &fa_journal::BookContext,
    mut proposal: EntryPayload,
) -> Result<EntryPayload, Fail> {
    use fa_model::valuation::{
        InlineValuationTerms, ValuationApplicabilityLaw, ValuationBasisLaw, ValuationSubject,
    };

    if let Some(raw_val) = doc.get("valuation_adjustments") {
        let items = raw_val.as_arr().ok_or_else(|| {
            usage(
                "intent: `valuation_adjustments` must be an array",
                "\"valuation_adjustments\": [{\"valuation_id\": \"VAL-1\", \"account\": \"1510\", \"basis_law\": \"signed_delta\", \"effective_date\": \"2026-04-30\", \"amount\": \"22.00 USD\"}]",
            )
        })?;
        let mut terms = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            let where_s = format!("valuation_adjustments[{i}]");
            let valuation_id = req_str(item, "valuation_id", &where_s)?.to_string();
            let subject = if let Some(inst_s) = item.get("instrument").and_then(Json::as_str) {
                let carrying_code = req_str(item, "carrying_account", &where_s)?;
                let inst_vid =
                    if inst_s.len() == 32 && inst_s.bytes().all(|b| b.is_ascii_hexdigit()) {
                        parse_vid(inst_s, "instrument")?
                    } else {
                        fa_model::instrument_vid(ctx.book_id, inst_s)
                    };
                ValuationSubject::Instrument {
                    instrument: inst_vid,
                    carrying_account: account_vid(ctx.book_id, carrying_code),
                }
            } else {
                let acct_code = req_str(item, "account", &where_s)?;
                ValuationSubject::Account(account_vid(ctx.book_id, acct_code))
            };
            let entity = match item.get("entity").and_then(Json::as_str) {
                Some(e_code) => Some(
                    if e_code.len() == 32 && e_code.bytes().all(|b| b.is_ascii_hexdigit()) {
                        parse_vid(e_code, "entity")?
                    } else {
                        fa_model::legal_entity_vid(ctx.book_id, e_code)
                    },
                ),
                None => None,
            };
            // A valuation names its law; none is assumed.
            let basis_s = req_str(item, "basis_law", &where_s)?;
            let basis_law = match basis_s {
                "signed_delta" | "SignedDelta" => ValuationBasisLaw::SignedDelta,
                "absolute_signed_basis" | "AbsoluteSignedBasis" => {
                    ValuationBasisLaw::AbsoluteSignedBasis
                }
                other => {
                    return Err(usage(
                        format!("{where_s}: unknown basis_law `{other}`"),
                        "\"basis_law\": \"signed_delta\" | \"absolute_signed_basis\"",
                    ));
                }
            };
            let applicability = if let (Some(from_s), Some(to_s)) = (
                item.get("effective_from").and_then(Json::as_str),
                item.get("effective_through").and_then(Json::as_str),
            ) {
                let effective_from = DateDay::parse(from_s).map_err(|e| {
                    usage(
                        format!("{where_s}.effective_from `{from_s}`: {e:?}"),
                        "effective_from: \"YYYY-MM-DD\"",
                    )
                })?;
                let effective_through = DateDay::parse(to_s).map_err(|e| {
                    usage(
                        format!("{where_s}.effective_through `{to_s}`: {e:?}"),
                        "effective_through: \"YYYY-MM-DD\"",
                    )
                })?;
                ValuationApplicabilityLaw::EffectiveWindow {
                    effective_from,
                    effective_through,
                }
            } else {
                let eff_s = req_str(item, "effective_date", &where_s)?;
                let effective_date = DateDay::parse(eff_s).map_err(|e| {
                    usage(
                        format!("{where_s}.effective_date `{eff_s}`: {e:?}"),
                        "effective_date: \"YYYY-MM-DD\"",
                    )
                })?;
                ValuationApplicabilityLaw::ExactAsOf { effective_date }
            };
            let amt_s = req_str(item, "amount", &where_s)?;
            let amt = Amount::parse(amt_s, &ctx.units).map_err(|e| {
                usage(
                    format!("{where_s}.amount `{amt_s}`: {e:?}"),
                    "amount: \"22.00 USD\" (or \"-10.00 USD\")",
                )
            })?;
            let supersedes = item
                .get("supersedes")
                .and_then(Json::as_str)
                .map(str::to_string);
            terms.push(InlineValuationTerms {
                valuation_id,
                subject,
                entity,
                unit: amt.unit,
                basis_law,
                applicability,
                signed_amount: amt.mantissa,
                supersedes,
            });
        }
        // Canonical order is by valuation_id; the kernel refuses a repeat.
        terms.sort_by(|a, b| a.valuation_id.cmp(&b.valuation_id));
        let ext = InlineValuationTerms::to_extension(&terms).map_err(|e| {
            usage(
                format!("valuation_adjustments: {e}"),
                "check valuation_adjustments fields",
            )
        })?;
        fa_model::valuation::validate_terms(&ext.1).map_err(|(field, why)| {
            usage(
                format!("valuation_adjustments: {field} {why}"),
                "\"valuation_adjustments\": [{\"valuation_id\": \"VAL-1\", \"account\": \"1510\", \"basis_law\": \"signed_delta\", \"effective_date\": \"2026-04-30\", \"amount\": \"22.00 USD\"}]",
            )
        })?;
        proposal.schema_minor = proposal.schema_minor.max(fa_model::entry::EXTENSIONS_MINOR);
        proposal.extensions.retain(|(t, _)| *t != ext.0);
        proposal.extensions.push(ext);
        proposal.extensions.sort_by_key(|(t, _)| *t);
    }

    Ok(proposal)
}

pub(crate) fn post_document(
    ctx: &mut Ctx<'_>,
    args: &Args,
    forced: Option<EntryClass>,
    doc: Json,
) -> Result<(), Fail> {
    if let Some(name) = args.flag("--scenario") {
        let name = name.to_string();
        return plan_document_into_scenario(ctx, args, &name, forced, &doc);
    }
    if let Some(name) = args.flag("--draft") {
        let name = name.to_string();
        return plan_document_into_draft(ctx, args, &name, forced, &doc);
    }
    let review_mode = args.switch("--review-only") || args.flag("--review-out").is_some();
    if review_mode && (args.switch("--dry-run") || doc.get("intents").is_some()) {
        return Err(usage(
            "a review seals one entry proposal for approval: no --dry-run or batch; nothing was posted",
            "fa post --intent entry.json --review-out review.bin (then fa approve --review review.bin --digest <review_digest> --as <approver>)",
        ));
    }
    if forced.is_none() && doc.get("intents").is_some() {
        return post_batch_document(ctx, args, &doc, None);
    }
    check_post_planning_options(args)?;
    let who = ctx.principal(args);
    let capability = ctx.capability(args, crate::fx::posting_ops(&doc))?;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted(args, |book| {
        crate::fx::admit_intent_sources(book, &capability, &doc)
    })?;
    let BuiltPost {
        request: req,
        class_name,
        typed_reversal,
        reversal_detail,
    } = build_post_request(out, &mut book, args, forced, &doc, who, capability)?;
    if review_mode {
        if !req.approvals.is_empty() {
            return Err(usage(
                "a review is the unapproved proposal; approvals attach when it is restored",
                POST_REVIEW_EXAMPLE,
            ));
        }
        let req = prepare_balancing_request(args, req)?;
        let proposal = if balancing_leg(args)?.is_some() {
            book.review_balancing(req.proposal, &req.capability)??
        } else {
            req.proposal
        };
        let intent = PostIntent::new(proposal, Vec::new()).map_err(|e| {
            usage(
                format!("cannot seal this entry for review: {e}"),
                "check the entry intent",
            )
        })?;
        return emit_post_review(out, &book, &ctx.files, args, &intent, &class_name);
    }
    if args.switch("--dry-run") {
        let req = prepare_balancing_request(args, req)?;
        let intent = PostIntent::new(req.proposal, req.approvals).map_err(|e| {
            usage(
                format!("cannot plan this entry: {e}"),
                "check the entry intent",
            )
        })?;
        let plan = book.plan(intent, &req.capability)??;
        return emit_post_plan(out, &book, &ctx.files, args, &plan, &req.capability);
    }
    // `--balancing <leg>` (post and reserve): the leg moves at most what its
    // account's limit admits, decided inside the posting transaction; the
    // event names what was asked and what moved.
    let balancing = balancing_leg(args)?;
    let (posted, amounts) = match balancing {
        None => (book.post(req)??, None),
        Some(leg) => {
            let unit = req
                .proposal
                .legs
                .get(usize::from(leg))
                .map(|l| l.amount.unit);
            let balanced = book.post_balancing(req, leg)??;
            let unit = unit.ok_or_else(|| {
                Fail::Internal(format!(
                    "balancing leg {leg} was admitted but does not exist"
                ))
            })?;
            let units = &book.context().units;
            (
                balanced.posted,
                Some((
                    render_amount(Amount::new(unit, balanced.requested), units)?,
                    render_amount(Amount::new(unit, balanced.moved), units)?,
                )),
            )
        }
    };
    out.at_book(&book)?;
    emit_posted(
        out,
        posted,
        &class_name,
        typed_reversal,
        reversal_detail,
        amounts,
    )
}

const POST_REVIEW_EXAMPLE: &str = "fa post --review <file|hex|-> --digest <review_digest> --approval <vid> [--dry-run [--plan-out <new-file>]] --json";

/// `fa post --intent <file> --review-only | --review-out <new-file>` (fa-6f3g,
/// the case-studies plan's A0): the entry proposal sealed once, as the
/// portable canonical bytes of an unapproved PostIntent. Re-parsing the intent
/// would seal its description afresh and change its digest, so an approval
/// is recorded from the unchanged review and its independently retained
/// review_digest (`fa approve --review --digest`). The approval binds the
/// proposal_digest; posting restores the same review with `--review`.
/// Nothing is published.
fn emit_post_review(
    out: &Out,
    book: &Book,
    files: &Files,
    args: &Args,
    intent: &PostIntent,
    class_name: &str,
) -> Result<(), Fail> {
    let bytes = intent
        .canonical_bytes()
        .map_err(|e| Fail::Internal(format!("post review bytes: {e}")))?;
    let review_digest = intent
        .digest()
        .map_err(|e| Fail::Internal(format!("post review digest: {e}")))?;
    let proposal_digest = intent
        .proposal()
        .proposal_digest()
        .map_err(|e| Fail::Internal(format!("post proposal digest: {e}")))?;
    let amounts = balancing_review_amounts(book, intent.proposal())?;
    if let Some(path) = args.flag("--review-out") {
        write_review_file(files, path, &bytes)?;
    }
    out.event(
        "post_reviewed",
        vec![
            ("class", s(class_name)),
            (
                "effective_date",
                s(intent.proposal().effective_date.render()),
            ),
            ("legs", Json::Int(intent.proposal().legs.len() as i128)),
            ("review_digest", s(hex(&review_digest))),
            ("proposal_digest", s(hex(&proposal_digest))),
            ("requested", amounts.as_ref().map_or(Json::Null, |(requested, _)| s(requested))),
            ("moved", amounts.as_ref().map_or(Json::Null, |(_, moved)| s(moved))),
            ("bytes", s(hex(&bytes))),
            ("file", args.flag("--review-out").map_or(Json::Null, s)),
        ],
        &format!(
            "review {class_name} proposal {}{}; an approver records fa approve --review <file|hex> --digest {} --as <approver>, then fa post --review <file|hex> --digest {} --approval <vid>; nothing was published",
            hex(&proposal_digest),
            amounts.as_ref().map_or(String::new(), |(requested, moved)| format!(" (requested {requested}, reviewed movement {moved})")),
            hex(&review_digest),
            hex(&review_digest)
        ),
    );
    Ok(())
}

/// A balancing review carries the original request extension and the resolved
/// legs the approver sees. No amount is recomputed in the surface.
fn balancing_review_amounts(
    book: &Book,
    proposal: &EntryPayload,
) -> Result<Option<(String, String)>, Fail> {
    fa_journal::limit::balancing_request(proposal)
        .map_err(|error| {
            usage(
                format!("invalid balancing review: {error}"),
                POST_REVIEW_EXAMPLE,
            )
        })?
        .map(|(ordinal, requested)| {
            let leg = proposal.legs.get(usize::from(ordinal)).ok_or_else(|| {
                usage(
                    "balancing review lost its selected leg",
                    POST_REVIEW_EXAMPLE,
                )
            })?;
            Ok((
                render_amount(
                    Amount::new(leg.amount.unit, requested),
                    &book.context().units,
                )?,
                render_amount(leg.amount, &book.context().units)?,
            ))
        })
        .transpose()
}

/// `fa post --review <file|hex|-> --digest <review_digest> [--approval
/// <vid>]... [--dry-run [--plan-out <new-file>]]` (fa-6f3g): restore an
/// unchanged `fa post` review, attach the recorded approvals of its
/// proposal_digest, and plan or post it under the ordinary posting laws. A
/// closing review is restored by `fa close year-end --review`.
fn post_review(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    for flag in [
        "--intent",
        "--evidence",
        "--event",
        "--balancing",
        "--timeout-ns",
        "--reverse-on",
        "--prior-period-error",
        "--relates-to",
        "--draft",
        "--scenario",
        "--review-out",
    ] {
        if !args.flag_all(flag).is_empty() {
            return Err(usage(
                format!(
                    "a restored review supplies the complete unchanged proposal; it takes no {flag}"
                ),
                POST_REVIEW_EXAMPLE,
            ));
        }
    }
    if args.switch("--review-only") {
        return Err(usage(
            "--review-only seals a new review from --intent; --review restores one",
            POST_REVIEW_EXAMPLE,
        ));
    }
    let dry_run = args.switch("--dry-run");
    // The capability `fa commit --plan` acts under, so a plan made here
    // commits unchanged. Admit static authority and current token status
    // before reading `--review` or opening the book (doctrine 8).
    let capability = ctx.capability(args, &["post"])?;
    fa_policy::require(
        &capability,
        fa_policy::Op::Post,
        "posting a restored review",
    )
    .and_then(|()| {
        if dry_run {
            Ok(())
        } else {
            fa_policy::admit_direct_write(&capability)
        }
    })
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    if !dry_run && capability.profile() == fa_policy::Profile::Agent {
        return Err(Fail::Refusal(fa_journal::policy::refusal(
            &fa_policy::Denial::AgentOnTrunk,
        )));
    }
    ctx.books.admit_current_before_input(args, &capability)?;
    let review = restore_post_review(ctx, args)?;
    let digest = review
        .proposal()
        .proposal_digest()
        .map_err(|e| Fail::Internal(format!("post proposal digest: {e}")))?;
    let approvals = args
        .flag_all("--approval")
        .iter()
        .map(|value| {
            Ok(fa_model::ApprovalRef {
                approval_vid: parse_vid(value, "--approval")?,
                approved_digest: digest,
            })
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let class_name = review
        .proposal()
        .class
        .name()
        .unwrap_or("Entry")
        .to_string();
    // The sealed review retains the admitted amount; the kernel always receives
    // the original request so idempotency still binds R and the selected leg.
    // Approval references above bind the retained resolved digest, never R.
    let request = fa_journal::limit::request_form(review.proposal()).map_err(|error| {
        usage(
            format!("invalid balancing review request: {error}"),
            POST_REVIEW_EXAMPLE,
        )
    })?;
    let balancing = request.is_some();
    let intent = PostIntent::new(
        request.unwrap_or_else(|| review.proposal().clone()),
        approvals,
    )
    .map_err(|e| usage(format!("post review approvals: {e}"), POST_REVIEW_EXAMPLE))?;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted(args, |book| {
        let explicit: Vec<_> = intent
            .proposal()
            .legs
            .iter()
            .map(|leg| (leg.amount.unit, leg.amount.mantissa))
            .collect();
        let policy_intent = fa_policy::Intent {
            principal: intent.proposal().principal_ref,
            trunk: intent.proposal().branch_id == Id128::TRUNK,
            op: fa_policy::Op::Post,
            book: book.context().book_id,
            legs: &explicit,
        };
        let base = if dry_run {
            fa_policy::admit_base_for_plan(&capability, &policy_intent)
        } else {
            fa_policy::admit_base(&capability, &policy_intent)
        };
        base.and_then(|()| {
            fa_policy::reach_class(
                &capability,
                &fa_policy::Reach::whole_book(true),
                None,
                intent.proposal().class,
            )
        })
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;
    let plan = book.plan(intent, &capability)??;
    if balancing && plan.certificate().proposal_digest != digest {
        return Err(Fail::Refusal(fa_journal::refusal::Refusal::new(
            fa_journal::refusal::code::PLAN_INVALIDATED,
            fa_journal::refusal::exit::CONFLICT,
            "available balance changed the movement retained in this review; nothing was posted",
            "plan §5.5 / §4.6 (approval and review bind the resolved effects)",
            "create a fresh --balancing review, inspect its requested and moved amounts, then obtain approvals for its new proposal_digest",
        )));
    }
    if dry_run {
        return emit_post_plan(out, &book, &ctx.files, args, &plan, &capability);
    }
    let posted = book.commit_plan(plan, &capability)??;
    out.at_book(&book)?;
    let amounts = balancing_review_amounts(&book, review.proposal())?;
    emit_posted(out, posted, &class_name, false, None, amounts)
}

/// Restores an unchanged `fa post` review from `--review <file|hex|->` and
/// `--digest <review_digest>`: its bytes decode, hash to the digest, carry
/// no approvals, and are not a closing review (fa-6f3g). `fa post --review`
/// plans or posts it; `fa document attest manual --review` records a
/// ManualAssertion over its proposal_digest (fa-kokk).
pub(crate) fn restore_post_review(ctx: &Ctx<'_>, args: &Args) -> Result<PostIntent, Fail> {
    let expected = parse_digest(
        args.require("--digest", "<review_digest>")?,
        "review digest",
    )?;
    let path = args.require("--review", "<file|hex|->")?;
    let bytes = read_review_bytes(&ctx.files, path, ctx.authority().is_some())?;
    let review = PostIntent::decode_review(&bytes).map_err(|e| {
        usage(
            format!("invalid post review: {e}"),
            "use the unchanged bytes of fa post --review-only or --review-out",
        )
    })?;
    if review
        .digest()
        .map_err(|e| Fail::Internal(format!("post review digest: {e}")))?
        != expected
        || !review.approvals().is_empty()
        || review.proposal().class == EntryClass::CLOSING
    {
        return Err(usage(
            "post review digest or type does not match",
            "use the review's independently retained review_digest; a closing review is restored by fa close year-end --review",
        ));
    }
    Ok(review)
}

/// A plan is portable canonical bytes, never an authority token supplied by
/// the caller. Decode only within its format bound before the kernel checks
/// its book authentication, capability binding, and current snapshot.
enum CommitPlan {
    Post(Box<PostPlan>),
    Replacement(Box<ReplacementPlan>),
    Batch(Box<fa::BatchPlan>),
}

fn read_post_plan(files: &Files, path: &str) -> Result<CommitPlan, Fail> {
    let bytes = read_bounded_plan_bytes(
        files,
        path,
        b"FA-",
        "PostEntry, Replace or PostBatch",
        fa::MAX_BATCH_PLAN_BYTES.max(MAX_PLAN_BYTES),
    )?;
    let decoded = if bytes.starts_with(fa::BatchPlan::MAGIC) {
        fa::BatchPlan::decode(&bytes).map(|plan| CommitPlan::Batch(Box::new(plan)))
    } else if bytes.starts_with(ReplacementPlan::MAGIC) {
        ReplacementPlan::decode(&bytes).map(|plan| CommitPlan::Replacement(Box::new(plan)))
    } else {
        PostPlan::decode(&bytes).map(|plan| CommitPlan::Post(Box::new(plan)))
    };
    decoded.map_err(|e| {
        usage(
            format!("{path} is not a canonical posting plan: {e}"),
            "use the complete binary plan file or bytes hex string from a successful --dry-run",
        )
    })
}

pub(crate) fn build_proposal_from_intent(
    out: &Out,
    book: &mut Book,
    args: &Args,
    doc: &Json,
    who: VId,
    capability: Capability,
) -> Result<EntryPayload, Fail> {
    Ok(
        build_post_request(out, book, args, None, doc, who, capability)?
            .request
            .proposal,
    )
}

/// Both plan transports accept their existing canonical binary form and
/// its complete hex encoding. Bound allocation before either codec runs.
pub(crate) fn read_plan_bytes(
    files: &Files,
    path: &str,
    domain: &[u8],
    kind: &str,
) -> Result<Vec<u8>, Fail> {
    read_bounded_plan_bytes(files, path, domain, kind, MAX_PLAN_BYTES)
}

pub(crate) fn read_bounded_plan_bytes(
    files: &Files,
    path: &str,
    domain: &[u8],
    kind: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, Fail> {
    let limit = max_bytes * 2 + 2; // hex, optionally followed by CRLF
    let read = |reader: &mut dyn Read| -> Result<Vec<u8>, Fail> {
        let mut bytes = Vec::new();
        reader
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| {
                usage(
                    format!("{path}: {e}"),
                    "pass a readable plan file or - for stdin",
                )
            })?;
        Ok(bytes)
    };
    let bytes = if path == "-" {
        match &files.stdin {
            Stdin::Forwarded(bytes) => {
                if bytes.len() > limit {
                    return Err(usage(
                        "plan input exceeds its bounded wire size",
                        "pass the complete plan bytes from a successful --dry-run",
                    ));
                }
                bytes.clone()
            }
            Stdin::Missing => {
                return Err(usage(
                    "- names plan stdin, but no bytes reached the command",
                    "forward the plan event's bytes string, or pass its saved plan file",
                ));
            }
            Stdin::Process => read(&mut std::io::stdin().lock())?,
        }
    } else {
        let mut file = std::fs::File::open(files.resolve(path)).map_err(|e| {
            usage(
                format!("{path}: {e}"),
                "pass the plan file saved with --dry-run --plan-out",
            )
        })?;
        read(&mut file)?
    };
    if bytes.len() > limit {
        return Err(usage(
            "plan input exceeds its bounded wire size",
            "pass the complete plan bytes from a successful --dry-run",
        ));
    }
    if bytes.starts_with(domain) {
        if bytes.len() > max_bytes {
            return Err(usage(
                "plan exceeds its bounded input size",
                "pass the complete plan bytes from a successful --dry-run",
            ));
        }
        return Ok(bytes);
    }
    let Some(text) = std::str::from_utf8(&bytes)
        .ok()
        .map(str::trim)
        .filter(|text| {
            !text.is_empty() && text.len() % 2 == 0 && text.bytes().all(|b| b.is_ascii_hexdigit())
        })
    else {
        return Err(usage(
            format!("expected a canonical binary {kind} plan or its complete hex encoding"),
            "pass --plan <file> or forward the plan event's bytes string on stdin with --plan -",
        ));
    };
    if text.len() / 2 > max_bytes {
        return Err(usage(
            "plan exceeds its canonical format limit",
            "pass the complete plan bytes from a successful --dry-run",
        ));
    }
    let decoded = text
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair)
                .map_err(|_| usage("invalid plan hex", "pass the complete plan bytes string"))?;
            u8::from_str_radix(digits, 16)
                .map_err(|_| usage("invalid plan hex", "pass the complete plan bytes string"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(decoded)
}

pub(crate) fn write_new_output_file(
    files: &Files,
    path: &str,
    bytes: &[u8],
    what: &str,
    flag: &str,
) -> Result<(), Fail> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(files.resolve(path)).map_err(|e| {
        usage(
            format!("cannot create {what} file {path}: {e}"),
            format!("choose a new {flag} path; an existing file is never overwritten"),
        )
    })?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|e| {
        Fail::Environment(format!(
            "could not finish {what} file {path}: {e}; preserve the partial file and retry with a new output path"
        ))
    })
}

pub(crate) fn write_post_plan(files: &Files, path: &str, bytes: &[u8]) -> Result<(), Fail> {
    if path.is_empty() || path == "-" {
        return Err(usage(
            "--plan-out names a new file; - is not an output file",
            "omit --plan-out or use --dry-run to receive the complete plan bytes as hex on stdout",
        ));
    }
    write_new_output_file(files, path, bytes, "plan", "--plan-out")
}

/// A Reclassification's net effect for its plan: the target plus this
/// entry's delta per (account, unit), the `Reclassifies` netting law
/// (supersession_kinds.toml; bead fa-xvba), sorted by account code. Earlier
/// reclassifications of the same target are not netted here: they may move
/// amounts into accounts this caller does not reach, and `fa explain
/// lineage` shows the whole component under read authority. `None` for
/// every other class.
fn reclass_net_effect(
    book: &Book,
    proposal: &EntryPayload,
    accounts: &std::collections::BTreeMap<VId, fa_journal::AccountRow>,
) -> Result<Option<(Json, Vec<String>)>, Fail> {
    let target = match proposal.supersession.first() {
        Some(link) if proposal.class == EntryClass::RECLASSIFICATION => link.target.vid,
        _ => return Ok(None),
    };
    let Some((entry, _)) = book.read_entry(target)? else {
        return Ok(None);
    };
    let overflow = || Fail::Internal("a reclassification's net effect overflows i128".into());
    let mut cells: std::collections::BTreeMap<(VId, fa_money::UnitId), (i128, i128)> =
        std::collections::BTreeMap::new();
    for leg in entry.proposal.legs.iter().chain(&proposal.legs) {
        let cell = cells
            .entry((leg.account_ref, leg.amount.unit))
            .or_insert((0, 0));
        let total = if leg.side == Side::Debit {
            &mut cell.0
        } else {
            &mut cell.1
        };
        *total = total
            .checked_add(leg.amount.mantissa)
            .ok_or_else(overflow)?;
    }
    let units = &book.context().units;
    let mut rows = Vec::with_capacity(cells.len());
    for ((account, unit), (debits, credits)) in cells {
        let (code, name) = accounts
            .get(&account)
            .map_or(("?", "?"), |row| (row.code.as_str(), row.name.as_str()));
        let net = render_amount(
            Amount::new(unit, debits.checked_sub(credits).ok_or_else(overflow)?),
            units,
        )?;
        rows.push((
            (code.to_string(), unit),
            obj(vec![
                ("account", s(code)),
                ("account_vid", s(format!("{:032x}", account.0))),
                ("account_name", s(name)),
                ("unit", s(registered_unit_code(unit, units)?)),
                (
                    "debits",
                    s(render_amount(Amount::new(unit, debits), units)?),
                ),
                (
                    "credits",
                    s(render_amount(Amount::new(unit, credits), units)?),
                ),
                ("net", s(&net)),
            ]),
            format!("  {code} ({name}) net {net}"),
        ));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let (json, human): (Vec<Json>, Vec<String>) = rows
        .into_iter()
        .map(|(_, json, human)| (json, human))
        .unzip();
    Ok(Some((Json::Arr(json), human)))
}

pub(crate) fn emit_post_plan(
    out: &Out,
    book: &Book,
    files: &Files,
    args: &Args,
    plan: &PostPlan,
    capability: &Capability,
) -> Result<(), Fail> {
    let certificate = plan.certificate();
    let proposal = plan.proposal();
    let rule_derived = matches!(&plan.intent().proposal().origin, EntryOrigin::Rule { .. });
    let derivation = match &proposal.origin {
        EntryOrigin::Rule {
            rule_version_oid,
            event_ref,
            inputs_digest,
        } => Some((
            hex(&rule_version_oid.0),
            format!("{:032x}", event_ref.0),
            hex(inputs_digest),
        )),
        _ => None,
    };
    let reverse_on = fa_journal::schedule::auto_reverse(proposal)
        .map_err(|error| Fail::Internal(format!("admitted plan reversal schedule: {error}")))?
        .map(|(date, _)| date);
    let encode_error = |e| Fail::Internal(format!("encode the admitted post plan: {e}"));
    let bytes = plan.canonical_bytes().map_err(encode_error)?;
    let plan_digest = hex(&plan.digest().map_err(encode_error)?);
    let certificate_digest = hex(&certificate.digest().map_err(encode_error)?);
    let accounts: std::collections::BTreeMap<_, _> =
        book.accounts()?.into_iter().map(|a| (a.vid, a)).collect();
    let mut human_legs = Vec::new();
    let legs = proposal
        .legs
        .iter()
        .enumerate()
        .map(|(ordinal, leg)| {
            let account = accounts.get(&leg.account_ref).ok_or_else(|| {
                Fail::Internal(format!(
                    "admitted plan leg {ordinal} names a missing account {:032x}",
                    leg.account_ref.0
                ))
            })?;
            let amount = render_amount(leg.amount, &book.context().units)?;
            let side = side_name(leg.side);
            let base = leg
                .base_amount
                .map(|amount| render_amount(amount, &book.context().units))
                .transpose()?
                .map_or_else(String::new, |amount| format!("; functional {amount}"));
            human_legs.push(format!(
                "  {ordinal}: {side} {} ({}) {amount}{base}{}",
                account.code,
                account.name,
                plan_dimensions_text(&leg.dimension_set)
            ));
            Ok(obj(vec![
                ("ordinal", Json::Int(ordinal as i128)),
                ("account", s(&account.code)),
                ("account_vid", s(format!("{:032x}", leg.account_ref.0))),
                ("side", s(side)),
                ("amount", s(amount)),
                ("dimensions", plan_dimensions_json(&leg.dimension_set)),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let balancing = fa_journal::limit::balancing_request(plan.intent().proposal())
        .map_err(|error| Fail::Internal(format!("admitted plan balancing request: {error}")))?
        .map(|(ordinal, requested)| {
            let leg = proposal.legs.get(usize::from(ordinal)).ok_or_else(|| {
                Fail::Internal("admitted balancing plan lost its selected leg".into())
            })?;
            Ok::<_, Fail>((
                ordinal,
                render_amount(
                    Amount::new(leg.amount.unit, requested),
                    &book.context().units,
                )?,
                render_amount(leg.amount, &book.context().units)?,
            ))
        })
        .transpose()?;
    let valuation = if let Some(totals) = &proposal.base_totals {
        let unit = fa_money::UnitId(totals.unit_id);
        let law = fa::FxLawId::from_oid(&totals.fx_law_oid)
            .ok_or_else(|| Fail::Internal("admitted plan has an unknown FX law".into()))?;
        let amounts = proposal
            .legs
            .iter()
            .enumerate()
            .map(|(ordinal, leg)| {
                let amount = leg.base_amount.ok_or_else(|| {
                    Fail::Internal("admitted valued plan has an unvalued leg".into())
                })?;
                Ok(obj(vec![
                    ("ordinal", Json::Int(ordinal as i128)),
                    (
                        "base_amount",
                        s(render_amount(amount, &book.context().units)?),
                    ),
                ]))
            })
            .collect::<Result<Vec<_>, Fail>>()?;
        obj(vec![
            (
                "base_unit",
                s(registered_unit_code(unit, &book.context().units)?),
            ),
            ("law", s(law.name())),
            ("law_oid", s(hex(&totals.fx_law_oid.0))),
            (
                "debits",
                s(render_amount(
                    Amount::new(unit, totals.debits),
                    &book.context().units,
                )?),
            ),
            (
                "credits",
                s(render_amount(
                    Amount::new(unit, totals.credits),
                    &book.context().units,
                )?),
            ),
            ("legs", Json::Arr(amounts)),
        ])
    } else {
        Json::Null
    };
    let net_effect = reclass_net_effect(book, proposal, &accounts)?;
    let (application, application_lines) = crate::application::review(proposal)?;
    let (fx_differences, fx_difference_lines) = crate::fx::settlement_difference_review(proposal)?;
    // What journal-entry testing would flag, said before the commit (plan
    // §5.1, fa-d5un): data only, never a refusal or a change to the plan.
    // The duplicate scan reads other entries. A launch-bound session's own
    // token decides whether it may; the embedded posture's operator acts
    // with the owner's authority, so it reads as the planning principal.
    let embedded_reader;
    let reader = if out.is_bound() {
        capability
    } else {
        embedded_reader = Capability::embedded(capability.holder(), &["read"])
            .map_err(|e| Fail::Internal(format!("the embedded read capability: {e}")))?;
        &embedded_reader
    };
    let warned = book.plan_warnings(plan, reader)?;
    let warnings = Json::Arr(
        warned
            .warnings
            .iter()
            .map(|warning| {
                obj(vec![
                    ("kind", s(warning.kind.name())),
                    (
                        "legs",
                        Json::Arr(
                            warning
                                .legs
                                .iter()
                                .map(|leg| Json::Int(i128::from(*leg)))
                                .collect(),
                        ),
                    ),
                    (
                        "entries",
                        Json::Arr(
                            warning
                                .entries
                                .iter()
                                .map(|vid| s(format!("{:032x}", vid.0)))
                                .collect(),
                        ),
                    ),
                    ("message", s(&warning.message)),
                ])
            })
            .collect(),
    );
    let unchecked = Json::Arr(
        warned
            .unchecked
            .iter()
            .map(|(kind, reason)| obj(vec![("kind", s(kind.name())), ("reason", s(reason))]))
            .collect(),
    );
    let reasons =
        ReasonCodes::embedded().map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;
    let resolves = proposal
        .pending
        .as_ref()
        .and_then(|pending| pending.resolution_of.as_ref());
    let disposition = proposal
        .pending
        .as_ref()
        .and_then(|pending| pending.disposition.as_ref())
        .map(|disposition| match disposition {
            Disposition::Posts { .. } => "posts",
            Disposition::Voids => "voids",
            Disposition::Expires { .. } => "expires",
        });
    let proportional = book.proportional_post_basis(proposal)?;
    let proportional_json = proportional.as_ref().map_or(Json::Null, |(law, rate)| {
        let source_ordinals = match proposal
            .pending
            .as_ref()
            .and_then(|pending| pending.disposition.as_ref())
        {
            Some(Disposition::Posts { source_ordinals }) => source_ordinals
                .iter()
                .map(|ordinal| Json::Int(i128::from(*ordinal)))
                .collect(),
            _ => Vec::new(),
        };
        obj(vec![
            ("law", s(law.name())),
            ("version", Json::Int(i128::from(law.version()))),
            ("rate_numerator", s(rate.numerator().to_string())),
            ("rate_denominator", s(rate.denominator().to_string())),
            ("source_ordinals", Json::Arr(source_ordinals)),
        ])
    });
    // A lot disposal's cost relief was priced by its account's lot law
    // (fa-0hs4.9): the rehearsal names that law beside the legs it derived.
    let lot_disposal = proposal
        .lot_disposal_basis()
        .map_err(|error| Fail::Internal(format!("admitted plan lot-disposal basis: {error}")))?
        .map(|basis| {
            let account = accounts.get(&basis.account).ok_or_else(|| {
                Fail::Internal(format!(
                    "admitted lot disposal names a missing account {:032x}",
                    basis.account.0
                ))
            })?;
            let quantity = render_amount(basis.quantity, &book.context().units)?;
            let line = format!(
                "\nLot disposal: {quantity} from {} under {} ({}, {} rounding) over the lots recorded through sequence {}; policy entry {:032x}",
                account.code,
                basis.law.name(),
                basis.regime.as_str(),
                basis.rounding_law.name(),
                basis.known_at.0,
                basis.policy.vid.0,
            );
            let json = obj(vec![
                ("account", s(&account.code)),
                ("account_vid", s(format!("{:032x}", basis.account.0))),
                ("quantity", s(quantity)),
                ("law", s(basis.law.name())),
                ("regime", s(basis.regime.as_str())),
                ("rounding_law", s(basis.rounding_law.name())),
                ("known_at", Json::Int(i128::from(basis.known_at.0))),
                ("policy_entry", s(format!("{:032x}", basis.policy.vid.0))),
                ("policy_digest", s(hex(&basis.policy.entry_digest))),
            ]);
            Ok::<_, Fail>((json, line))
        })
        .transpose()?;
    let bound = out.is_bound();
    let authority_posture = out.authority_posture();
    let bound_void = !out.can_confirm() && disposition == Some("voids");
    // An Agent's trunk plan is a rehearsal (plan §15.3): it binds the
    // Agent's capability, which commit_plan refuses (FA-REF-013), so no
    // commit is suggested; a Human principal posts the intent.
    let rehearsal = out.is_bound_agent();
    let command = if !out.can_confirm() {
        "fa_post_commit_plan".to_string()
    } else if bound {
        operator_command(
            args,
            &format!(
                "commit --plan {}",
                quoted_argument(args.flag("--plan-out").unwrap_or("-"))
            ),
        )
    } else {
        let quoted = |word: &str| format!("'{}'", word.replace('\'', "'\\''"));
        let mut command = format!(
            "fa commit --plan {}",
            quoted(args.flag("--plan-out").unwrap_or("-"))
        );
        for flag in ["--book", "--keys", "--as"] {
            if let Some(value) = args.flag(flag) {
                command.push_str(&format!(" {flag} {}", quoted(value)));
            }
        }
        // The verb's implied operations (a disposal's or allocation's read,
        // a year-end close's read and close) and every --grant: a restored
        // plan never grants them, so the commit caller supplies the same
        // capability through these ordinary command arguments.
        command.push_str(&commit_grants(capability));
        command.push_str(" --json");
        command
    };
    let commit_guidance = if rehearsal {
        if rule_derived {
            "This Agent-profile plan is a rehearsal: it commits for no one (FA-REF-013). A Human holding read and post must independently prepare the same rule derivation with --dry-run, review the new single-entry plan, and commit it under that same capability."
        } else {
            "This Agent-profile plan is a rehearsal: it commits for no one (FA-REF-013). Plan the same intent into a draft with --draft <name> (open one with `fa draft new <name>`); a Human holding approve promotes the draft."
        }.to_string()
    } else if bound_void {
        "MCP cannot commit this void plan. Ask the operator to separately prepare, review and confirm the release.".to_string()
    } else {
        command.clone()
    };
    let next_actions = if bound_void || rehearsal {
        Vec::new()
    } else {
        vec![(command, if !out.can_confirm() {
            "review this exact plan, then call fa_post_commit_plan with plan set to data.bytes in the same launch-bound session"
        } else if bound {
            OPERATOR_PLAN_GUIDANCE
        } else {
            "review this exact plan, then commit it with the same caller capability; when --plan is -, forward data.bytes on stdin"
        }.to_string())]
    };
    let mut human = format!(
        "Planned {} effective {} in {} at sequence {}; nothing was written to the book.\nPreparer {:032x}\nProposal {}\nNative effects {}\nCertificate {}\n{}\nScope: same-snapshot-post; any intervening publication requires another dry run. Authority: {authority_posture}.\n{commit_guidance}",
        proposal.class.name().unwrap_or("?"),
        proposal.effective_date.render(),
        certificate.period,
        certificate.snapshot_seq.0,
        certificate.principal.0,
        hex(&certificate.proposal_digest),
        hex(&certificate.effects_digest),
        certificate_digest,
        human_legs.join("\n"),
    );
    if let Some((rule, event, inputs)) = &derivation {
        human.push_str(&format!(
            "\nRule {rule} over event {event}; inputs {inputs}"
        ));
    }
    if let Some(date) = reverse_on {
        human.push_str(&format!("\nScheduled exact reversal on {}", date.render()));
    }
    if let Some((ordinal, requested, moved)) = &balancing {
        human.push_str(&format!(
            "\nBalancing leg {ordinal}: requested {requested}, planned {moved}"
        ));
    }
    if let Some(disposition) = disposition {
        human.push_str(&format!("\nResolution disposition: {disposition}"));
    }
    if let Some((law, rate)) = &proportional {
        human.push_str(&format!(
            "\nProportional post: {} v{} at exact rate {}/{}; unposted held amounts are released",
            law.name(),
            law.version(),
            rate.numerator(),
            rate.denominator(),
        ));
    }
    if let Some((_, line)) = &lot_disposal {
        human.push_str(line);
    }
    if !application_lines.is_empty() {
        human.push('\n');
        human.push_str(&application_lines.join("\n"));
    }
    if !fx_difference_lines.is_empty() {
        human.push('\n');
        human.push_str(&fx_difference_lines.join("\n"));
    }
    if let Some((_, lines)) = &net_effect {
        human.push_str("\nNet effect (the target plus this entry):\n");
        human.push_str(&lines.join("\n"));
    }
    if let Some(target) = resolves {
        human.push_str(&format!("\nResolves hold {:032x}", target.vid.0));
    }
    for link in &proposal.supersession {
        let reason = reasons
            .get("supersession", link.reason_code)
            .map_or("unregistered historical reason", |reason| {
                reason.name.as_str()
            });
        human.push_str(&format!(
            "\n{:?} {:032x}; reason {} ({reason})",
            link.kind, link.target.vid.0, link.reason_code,
        ));
    }
    let encoded = hex(&bytes);
    if args.flag("--plan-out").is_none() {
        human.push_str(&format!(
            "\nComplete canonical plan bytes (hex):\n{encoded}"
        ));
    }
    // Complete rendering and encoding before creating a file, and create
    // the entire optional file before publishing any successful plan event.
    if let Some(path) = args.flag("--plan-out") {
        write_post_plan(files, path, &bytes)?;
    }
    for warning in &warned.warnings {
        out.warn(format!("{}: {}", warning.kind.name(), warning.message));
    }
    for (kind, reason) in &warned.unchecked {
        out.warn(format!("{} not checked: {reason}", kind.name()));
    }
    if bound_void || rehearsal {
        out.warn(&commit_guidance);
    }
    out.known_at(certificate.snapshot_seq);
    out.effective(format!("period:{}", certificate.period));
    out.event_with_actions(
        "plan",
        vec![
            (
                "intent_kind",
                s(if rule_derived {
                    "RuleDerived"
                } else {
                    "PostEntry"
                }),
            ),
            ("class", s(proposal.class.name().unwrap_or("?"))),
            (
                "derivation",
                derivation.map_or(Json::Null, |(rule, event, inputs)| {
                    obj(vec![
                        ("ir_digest", s(rule)),
                        ("event", s(event)),
                        ("inputs_digest", s(inputs)),
                    ])
                }),
            ),
            ("effective_date", s(proposal.effective_date.render())),
            (
                "reverse_on",
                reverse_on.map_or(Json::Null, |date| s(date.render())),
            ),
            ("period", s(&certificate.period)),
            ("principal", s(format!("{:032x}", certificate.principal.0))),
            ("idempotency_key", s(hex(&proposal.idempotency_key))),
            ("intent_digest", s(hex(&certificate.intent_digest))),
            ("proposal_digest", s(hex(&certificate.proposal_digest))),
            ("effects_digest", s(hex(&certificate.effects_digest))),
            (
                "snapshot_seq",
                Json::Int(i128::from(certificate.snapshot_seq.0)),
            ),
            (
                "security_policy_epoch",
                Json::Int(i128::from(certificate.security_policy_epoch)),
            ),
            (
                "expires_at",
                certificate
                    .expires_at
                    .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
            ),
            (
                "capability_commitment",
                s(hex(&certificate.capability_commitment)),
            ),
            ("certificate_digest", s(certificate_digest)),
            ("plan_digest", s(plan_digest)),
            ("legs", Json::Arr(legs)),
            (
                "requested",
                balancing
                    .as_ref()
                    .map_or(Json::Null, |(_, requested, _)| s(requested)),
            ),
            (
                "moved",
                balancing
                    .as_ref()
                    .map_or(Json::Null, |(_, _, moved)| s(moved)),
            ),
            ("valuation", valuation),
            ("application", application),
            ("fx_differences", fx_differences),
            (
                "resolves",
                resolves.map_or(Json::Null, |entry| s(format!("{:032x}", entry.vid.0))),
            ),
            ("disposition", disposition.map_or(Json::Null, s)),
            ("proportional_post", proportional_json),
            (
                "lot_disposal",
                lot_disposal.map_or(Json::Null, |(json, _)| json),
            ),
            (
                "supersedes",
                Json::Arr(
                    proposal
                        .supersession
                        .iter()
                        .map(|link| lineage_json(link, &reasons))
                        .collect(),
                ),
            ),
            (
                "evidence",
                Json::Arr(
                    proposal
                        .evidence
                        .iter()
                        .map(|evidence| {
                            obj(vec![
                                ("document_oid", s(hex(&evidence.document_oid.0))),
                                ("doc_commit", s(hex(&evidence.doc_commit))),
                                ("role", Json::Int(i128::from(evidence.role))),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "net_effect",
                net_effect.map_or(Json::Null, |(json, _)| json),
            ),
            ("approvals", Json::Int(plan.approvals().len() as i128)),
            ("warnings", warnings),
            ("unchecked", unchecked),
            ("bytes", s(encoded)),
            ("file", args.flag("--plan-out").map_or(Json::Null, s)),
            ("scope", s("same-snapshot-post")),
            ("authority", s(authority_posture)),
        ],
        &human,
        &next_actions,
    );
    Ok(())
}

fn emit_replacement_plan(
    out: &Out,
    book: &Book,
    files: &Files,
    args: &Args,
    plan: &ReplacementPlan,
    capability: &Capability,
) -> Result<(), Fail> {
    let encode = |e| Fail::Internal(format!("encode admitted correction plan: {e}"));
    let bytes = plan.canonical_bytes().map_err(encode)?;
    let digest = hex(&plan.digest().map_err(encode)?);
    let certificate_digest = hex(&plan.certificate_digest().map_err(encode)?);
    let certificate = plan.replacement().certificate();
    let target = plan.reversal().proposal().supersession[0].target;
    let accounts: std::collections::BTreeMap<_, _> =
        book.accounts()?.into_iter().map(|a| (a.vid, a)).collect();
    let reasons = ReasonCodes::embedded().map_err(|e| Fail::Internal(e.to_string()))?;
    let mut human = format!(
        "Planned atomic correction of {:032x} at sequence {}; nothing was written.\nCertificate {certificate_digest}",
        target.vid.0, certificate.snapshot_seq.0
    );
    let mut members = Vec::new();
    for member in [plan.reversal(), plan.replacement()] {
        let proposal = member.proposal();
        let mut legs = Vec::new();
        human.push_str(&format!(
            "\n{} effective {} in {}:",
            proposal.class.name().unwrap_or("?"),
            proposal.effective_date,
            member.certificate().period
        ));
        for (ordinal, leg) in proposal.legs.iter().enumerate() {
            let account = accounts
                .get(&leg.account_ref)
                .ok_or_else(|| Fail::Internal("an admitted correction account is absent".into()))?;
            let amount = render_amount(leg.amount, &book.context().units)?;
            human.push_str(&format!(
                "\n  {} {} {amount}{}",
                side_name(leg.side),
                account.code,
                plan_dimensions_text(&leg.dimension_set)
            ));
            legs.push(obj(vec![
                ("ordinal", Json::Int(ordinal as i128)),
                ("account", s(&account.code)),
                ("account_vid", s(format!("{:032x}", leg.account_ref.0))),
                ("side", s(side_name(leg.side))),
                ("amount", s(amount)),
                ("dimensions", plan_dimensions_json(&leg.dimension_set)),
            ]));
        }
        members.push(obj(vec![
            ("class", s(proposal.class.name().unwrap_or("?"))),
            ("effective_date", s(proposal.effective_date.render())),
            ("period", s(&member.certificate().period)),
            ("idempotency_key", s(hex(&proposal.idempotency_key))),
            ("intent_digest", s(hex(&member.certificate().intent_digest))),
            (
                "proposal_digest",
                s(hex(&member.certificate().proposal_digest)),
            ),
            (
                "entry_digest",
                s(hex(&member.prepared_entry().entry_digest)),
            ),
            ("legs", Json::Arr(legs)),
            (
                "supersedes",
                Json::Arr(
                    proposal
                        .supersession
                        .iter()
                        .map(|link| lineage_json(link, &reasons))
                        .collect(),
                ),
            ),
            (
                "evidence",
                Json::Arr(
                    proposal
                        .evidence
                        .iter()
                        .map(|e| {
                            obj(vec![
                                ("document_oid", s(hex(&e.document_oid.0))),
                                ("doc_commit", s(hex(&e.doc_commit))),
                                ("role", Json::Int(i128::from(e.role))),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("approvals", Json::Int(member.approvals().len() as i128)),
        ]));
    }
    let encoded = hex(&bytes);
    let rehearsal = out.is_bound_agent();
    let command = if !out.can_confirm() {
        "fa_post_commit_plan".to_string()
    } else if out.is_bound() {
        operator_command(
            args,
            &format!(
                "commit --plan {}",
                quoted_argument(args.flag("--plan-out").unwrap_or("-"))
            ),
        )
    } else {
        let quoted = |word: &str| format!("'{}'", word.replace('\'', "'\\''"));
        let mut command = format!(
            "fa commit --plan {}",
            quoted(args.flag("--plan-out").unwrap_or("-"))
        );
        for flag in ["--book", "--keys", "--as"] {
            if let Some(value) = args.flag(flag) {
                command.push_str(&format!(" {flag} {}", quoted(value)));
            }
        }
        command.push_str(&commit_grants(capability));
        command.push_str(" --json");
        command
    };
    let actions = if rehearsal {
        let warning = "This Agent-profile correction plan is a rehearsal and cannot commit to trunk (FA-REF-013). To retain both reviewed entries, repeat the correction with --draft <empty draft> for independent promotion.";
        out.warn(warning);
        human.push_str(&format!("\n{warning}"));
        Vec::new()
    } else {
        human.push_str(&format!("\nReview both entries, then {command}"));
        vec![(command, if out.is_bound() && out.can_confirm() {
            OPERATOR_PLAN_GUIDANCE
        } else {
            "commit the complete artifact with the same independently supplied capability; forward data.bytes when the input is stdin"
        }.into())]
    };
    if args.flag("--plan-out").is_none() {
        human.push_str(&format!(
            "\nComplete canonical plan bytes (hex):\n{encoded}"
        ));
    }
    if let Some(path) = args.flag("--plan-out") {
        write_post_plan(files, path, &bytes)?;
    }
    out.at_book(book)?;
    out.known_at(certificate.snapshot_seq);
    out.event_with_actions(
        "replacement_plan",
        vec![
            ("intent_kind", s("Replace")),
            ("target", s(format!("{:032x}", target.vid.0))),
            ("principal", s(format!("{:032x}", certificate.principal.0))),
            ("effects_digest", s(hex(&certificate.effects_digest))),
            (
                "snapshot_seq",
                Json::Int(i128::from(certificate.snapshot_seq.0)),
            ),
            (
                "security_policy_epoch",
                Json::Int(i128::from(certificate.security_policy_epoch)),
            ),
            (
                "expires_at",
                certificate
                    .expires_at
                    .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
            ),
            (
                "capability_commitment",
                s(hex(&certificate.capability_commitment)),
            ),
            ("certificate_digest", s(certificate_digest)),
            ("plan_digest", s(digest)),
            ("members", Json::Arr(members)),
            ("bytes", s(encoded)),
            ("file", args.flag("--plan-out").map_or(Json::Null, s)),
            ("scope", s("same-snapshot-replacement")),
            ("authority", s(out.authority_posture())),
        ],
        &human,
        &actions,
    );
    Ok(())
}

fn commit_replacement_cmd(
    ctx: &mut Ctx<'_>,
    args: &Args,
    plan: ReplacementPlan,
) -> Result<(), Fail> {
    let encode = |e| {
        usage(
            format!("correction plan: {e}"),
            "pass the unchanged artifact from a successful correction dry-run",
        )
    };
    let plan_digest = hex(&plan.digest().map_err(encode)?);
    let certificate_digest = hex(&plan.certificate_digest().map_err(encode)?);
    let capability = ctx.capability(args, &["post"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_for_post(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Post,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;
    let (reversal, replacement) = match book.commit_replacement_plan(plan.clone(), &capability)? {
        Ok(pair) => pair,
        Err(refusal) if refusal.code == fa_journal::refusal::code::PLAN_INVALIDATED => {
            let replanned = match book.replan_replacement(&plan, &capability)? {
                Ok(replanned) => Ok(fresh_replacement(replanned)?),
                Err(replan) => Err(replan),
            };
            return Err(stale_plan(refusal, replanned, &ctx.out, args));
        }
        Err(refusal) => return Err(refusal.into()),
    };
    ctx.out.at_book(&book)?;
    let already = matches!(replacement, Posted::AlreadyRecorded { .. });
    ctx.out.event("replacement_plan_committed", vec![
        ("reversal", s(format!("{:032x}", reversal.entry_ref().vid.0))),
        ("reversal_digest", s(hex(&reversal.entry_ref().entry_digest))),
        ("replacement", s(format!("{:032x}", replacement.entry_ref().vid.0))),
        ("replacement_digest", s(hex(&replacement.entry_ref().entry_digest))),
        ("recorded_at", Json::Int(i128::from(replacement.recorded_at().0))),
        ("reversal_period", reversal.period().map_or(Json::Null, s)),
        ("replacement_period", replacement.period().map_or(Json::Null, s)),
        ("already_recorded", Json::Bool(already)),
        ("plan_digest", s(&plan_digest)), ("certificate_digest", s(&certificate_digest)),
    ], &format!("{} correction plan {plan_digest}: reversal {:032x} and replacement {:032x} at sequence {}", if already { "Already committed" } else { "Committed" }, reversal.entry_ref().vid.0, replacement.entry_ref().vid.0, replacement.recorded_at().0));
    Ok(())
}

fn commit_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 1 || args.flag_all("--plan").len() != 1 {
        return Err(usage(
            "commit requires exactly one --plan and no positional arguments",
            if !ctx.out.can_confirm() {
                "call fa_post_commit_plan with exactly one of plan or plan_file; this session's authority stays fixed"
            } else if ctx.out.is_bound() {
                "fa --token '<same-token-file>' commit --plan <file|-> --json; replace <same-token-file> with the original token file and keep the same book"
            } else {
                "fa commit --plan <file|-> [--as <principal>] [--grant <op>]... --json"
            },
        ));
    }
    let path = args.require("--plan", "the exact reviewed plan file, or - for stdin")?;
    let preflight_cap = ctx.capability(args, &["post"])?;
    fa_policy::require(&preflight_cap, fa_policy::Op::Post, "committing a plan")
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    if preflight_cap.profile() == fa_policy::Profile::Agent {
        return Err(Fail::Refusal(fa_journal::policy::refusal(
            &fa_policy::Denial::AgentOnTrunk,
        )));
    }
    ctx.books.admit_current_before_input(args, &preflight_cap)?;
    let plan = match read_post_plan(&ctx.files, path)? {
        CommitPlan::Post(plan) => *plan,
        CommitPlan::Replacement(plan) => return commit_replacement_cmd(ctx, args, *plan),
        CommitPlan::Batch(plan) => return batch_plan::commit(ctx, args, *plan),
    };
    let plan_digest = hex(&plan.digest().map_err(|e| {
        usage(
            format!("cannot identify plan: {e}"),
            "pass the unchanged plan from --dry-run",
        )
    })?);
    let certificate_digest = hex(&plan.certificate().digest().map_err(|e| {
        usage(
            format!("cannot identify plan certificate: {e}"),
            "pass the unchanged plan from --dry-run",
        )
    })?);
    // The artifact is never confirmation for a bound MCP host's dangerous
    // release, even when its capability exactly matches an owner's plan.
    // This check runs before the book is opened and before retry lookup.
    let voids = matches!(
        plan.proposal()
            .pending
            .as_ref()
            .and_then(|pending| pending.disposition.as_ref()),
        Some(Disposition::Voids)
    ) || matches!(
        plan.proposal().control.as_ref(),
        Some(ControlPayload::ReservationRelease)
    );
    if !ctx.out.can_confirm() && voids {
        gate(&ctx.out, args, "resolve", None, &Condition::Voids)?;
    }
    if plan.proposal().class == EntryClass::CLOSING {
        gate(
            &ctx.out,
            args,
            "close",
            Some("year-end"),
            &Condition::Always,
        )?;
    }
    let capability = ctx.capability(args, &["post"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_for_post(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Post,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        Ok(())
    })?;
    let posted = match book.commit_plan(plan.clone(), &capability)? {
        Ok(posted) => posted,
        Err(refusal) if refusal.code == fa_journal::refusal::code::PLAN_INVALIDATED => {
            let replanned = match book.replan(&plan, &capability)? {
                Ok(replanned) => Ok(fresh_post(replanned)?),
                Err(replan) => Err(replan),
            };
            return Err(stale_plan(refusal, replanned, &ctx.out, args));
        }
        Err(refusal) => return Err(refusal.into()),
    };
    let (entry_ref, recorded_at, period, already_recorded) = match posted {
        Posted::Committed {
            entry_ref,
            recorded_at,
            period,
        } => (entry_ref, recorded_at, Some(period), false),
        Posted::AlreadyRecorded {
            entry_ref,
            recorded_at,
        } => (entry_ref, recorded_at, None, true),
    };
    ctx.out.at_book(&book)?;
    if let Some(period) = &period {
        ctx.out.effective(format!("period:{period}"));
    }
    ctx.out.event(
        "plan_committed",
        vec![
            ("vid", s(format!("{:032x}", entry_ref.vid.0))),
            ("entry_digest", s(hex(&entry_ref.entry_digest))),
            ("recorded_at", Json::Int(i128::from(recorded_at.0))),
            ("period", period.as_ref().map_or(Json::Null, s)),
            ("already_recorded", Json::Bool(already_recorded)),
            ("plan_digest", s(&plan_digest)),
            ("certificate_digest", s(&certificate_digest)),
        ],
        &format!(
            "{} plan {plan_digest} as entry {:032x}, recorded at {} (certificate {certificate_digest})",
            if already_recorded { "Already committed" } else { "Committed" }, entry_ref.vid.0, recorded_at.0,
        ),
    );
    Ok(())
}

/// A fresh plan in a stale plan's refusal detail (fa-we7).
struct FreshPlan {
    plan_digest: [u8; 32],
    certificate_digest: [u8; 32],
    snapshot_seq: CommitSeq,
    security_policy_epoch: u64,
    /// A PostEntry plan's period; null for a correction or a batch.
    period: Option<String>,
    /// For a correction, its replacement member's, as its dry run shows.
    effects_digest: [u8; 32],
    bytes: Vec<u8>,
}

fn fresh_error(error: fa::IntentError) -> Fail {
    Fail::Internal(format!("fresh plan: {error}"))
}

fn fresh_post(replanned: fa::Replanned) -> Result<(Vec<&'static str>, FreshPlan), Fail> {
    let plan = &replanned.plan;
    let certificate = plan.certificate();
    Ok((
        replanned.changed,
        FreshPlan {
            plan_digest: plan.digest().map_err(fresh_error)?,
            certificate_digest: certificate.digest().map_err(fresh_error)?,
            snapshot_seq: certificate.snapshot_seq,
            security_policy_epoch: certificate.security_policy_epoch,
            period: Some(certificate.period.clone()),
            effects_digest: certificate.effects_digest,
            bytes: plan.canonical_bytes().map_err(fresh_error)?,
        },
    ))
}

fn fresh_replacement(
    replanned: fa::Replanned<ReplacementPlan>,
) -> Result<(Vec<&'static str>, FreshPlan), Fail> {
    let plan = &replanned.plan;
    let certificate = plan.replacement().certificate();
    Ok((
        replanned.changed,
        FreshPlan {
            plan_digest: plan.digest().map_err(fresh_error)?,
            certificate_digest: plan.certificate_digest().map_err(fresh_error)?,
            snapshot_seq: certificate.snapshot_seq,
            security_policy_epoch: certificate.security_policy_epoch,
            period: None,
            effects_digest: certificate.effects_digest,
            bytes: plan.canonical_bytes().map_err(fresh_error)?,
        },
    ))
}

fn fresh_batch(
    replanned: fa::Replanned<fa::BatchPlan>,
) -> Result<(Vec<&'static str>, FreshPlan), Fail> {
    let plan = &replanned.plan;
    let certificate = plan.certificate();
    Ok((
        replanned.changed,
        FreshPlan {
            plan_digest: plan.digest().map_err(fresh_error)?,
            certificate_digest: plan.certificate_digest().map_err(fresh_error)?,
            snapshot_seq: certificate.snapshot_seq,
            security_policy_epoch: certificate.security_policy_epoch,
            period: None,
            effects_digest: certificate.effects_digest,
            bytes: plan.canonical_bytes().map_err(fresh_error)?,
        },
    ))
}

/// A stale plan's PlanInvalidated (plan §10.4, fa-we7): the refusal names
/// what changed and carries a fresh plan of the same intent at the current
/// head in its `detail`, never committed here. When the intent can no
/// longer be planned (the period closed, its key recorded meanwhile), the
/// detail carries that refusal instead.
fn stale_plan(
    mut refusal: Refusal,
    replanned: Result<(Vec<&'static str>, FreshPlan), Refusal>,
    out: &Out,
    args: &Args,
) -> Fail {
    let detail = match replanned {
        Ok((changed, fresh)) => {
            refusal.fix = if !out.can_confirm() {
                "review detail.fresh_plan (detail.changed names what differs from the refused plan); to commit it unchanged, call fa_post_commit_plan with plan set to detail.fresh_plan.bytes"
                    .to_string()
            } else if out.is_bound() {
                format!(
                    "review detail.fresh_plan (detail.changed names what differs from the refused plan); pass detail.fresh_plan.bytes on stdin to {}; replace <same-token-file> with the original token file and reuse the same holder capability",
                    operator_command(args, "commit --plan -")
                )
            } else {
                "review detail.fresh_plan (detail.changed names what differs from the refused plan); to commit it unchanged, pass its bytes: fa commit --plan - (the hex on stdin)"
                    .to_string()
            };
            obj(vec![
                ("changed", Json::Arr(changed.into_iter().map(s).collect())),
                (
                    "fresh_plan",
                    obj(vec![
                        ("plan_digest", s(hex(&fresh.plan_digest))),
                        ("certificate_digest", s(hex(&fresh.certificate_digest))),
                        ("snapshot_seq", Json::Int(i128::from(fresh.snapshot_seq.0))),
                        (
                            "security_policy_epoch",
                            Json::Int(i128::from(fresh.security_policy_epoch)),
                        ),
                        ("period", fresh.period.map_or(Json::Null, s)),
                        ("effects_digest", s(hex(&fresh.effects_digest))),
                        ("bytes", s(hex(&fresh.bytes))),
                    ]),
                ),
                ("replan_refusal", Json::Null),
            ])
        }
        Err(replan) => obj(vec![
            ("changed", Json::Null),
            ("fresh_plan", Json::Null),
            (
                "replan_refusal",
                obj(vec![
                    ("refusal_id", s(replan.code)),
                    ("exit", Json::Int(i128::from(replan.exit))),
                    ("message", s(&replan.message)),
                    ("fix", s(&replan.fix)),
                ]),
            ),
        ]),
    };
    Fail::RefusalDetail(Box::new((refusal, detail)))
}

pub(crate) fn emit_posted(
    out: &Out,
    posted: Posted,
    class_name: &str,
    typed_reversal: bool,
    reversal_detail: Option<(String, Reason)>,
    amounts: Option<(String, String)>,
) -> Result<(), Fail> {
    let (requested, moved) = match &amounts {
        Some((r, m)) => (s(r), s(m)),
        None => (Json::Null, Json::Null),
    };
    let balancing_text = amounts.as_ref().map_or(String::new(), |(r, m)| {
        format!(" · balancing: requested {r}, moved {m}")
    });
    match posted {
        Posted::Committed {
            entry_ref,
            recorded_at,
            period,
        } => {
            if typed_reversal {
                let (target, reason) = reversal_detail.ok_or_else(|| {
                    Fail::Internal("an admitted typed reversal has no supersession".into())
                })?;
                out.event(
                    "reversed",
                    vec![
                        ("vid", s(format!("{:032x}", entry_ref.vid.0))),
                        ("entry_digest", s(hex(&entry_ref.entry_digest))),
                        ("recorded_at", Json::Int(i128::from(recorded_at.0))),
                        ("period", s(&period)),
                        ("target", s(&target)),
                        ("reason_code", Json::Int(i128::from(reason.code))),
                        ("reason", s(&reason.name)),
                    ],
                    &format!(
                        "reversed {target} as {:032x} in {period}, recorded at {} · reason {}",
                        entry_ref.vid.0, recorded_at.0, reason.name
                    ),
                );
                return Ok(());
            }
            out.event(
                "posted",
                vec![
                    ("class", s(class_name)),
                    ("vid", s(format!("{:032x}", entry_ref.vid.0))),
                    ("entry_digest", s(hex(&entry_ref.entry_digest))),
                    ("recorded_at", Json::Int(i128::from(recorded_at.0))),
                    ("period", s(&period)),
                    ("requested", requested),
                    ("moved", moved),
                ],
                &format!(
                    "posted {:032x} in {period}, recorded at {} (entry_digest {}){balancing_text}",
                    entry_ref.vid.0,
                    recorded_at.0,
                    hex(&entry_ref.entry_digest)
                ),
            );
        }
        Posted::AlreadyRecorded {
            entry_ref,
            recorded_at,
        } => {
            out.event(
                "recorded",
                vec![
                    ("vid", s(format!("{:032x}", entry_ref.vid.0))),
                    ("entry_digest", s(hex(&entry_ref.entry_digest))),
                    ("recorded_at", Json::Int(i128::from(recorded_at.0))),
                    ("requested", requested),
                    ("moved", moved),
                ],
                &format!(
                    "already recorded as {:032x} at {} (same idempotency_key); nothing new was written{balancing_text}",
                    entry_ref.vid.0, recorded_at.0
                ),
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// allocate / settle
// ---------------------------------------------------------------------------

const MAX_REVIEW_BYTES: usize = {
    let a = if MAX_ALLOCATION_REVIEW_BYTES > MAX_BALANCE_ALLOCATION_REVIEW_BYTES {
        MAX_ALLOCATION_REVIEW_BYTES
    } else {
        MAX_BALANCE_ALLOCATION_REVIEW_BYTES
    };
    let b = if MAX_SETTLEMENT_REVIEW_BYTES > MAX_SETTLEMENT_GROUP_REVIEW_BYTES {
        MAX_SETTLEMENT_REVIEW_BYTES
    } else {
        MAX_SETTLEMENT_GROUP_REVIEW_BYTES
    };
    let existing = if a > b { a } else { b };
    if existing > MAX_REPLACEMENT_REVIEW_BYTES {
        existing
    } else {
        MAX_REPLACEMENT_REVIEW_BYTES
    }
};

pub(crate) fn decode_hex_bytes(text: &str, what: &str) -> Result<Vec<u8>, Fail> {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || !trimmed.len().is_multiple_of(2)
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(usage(
            format!("expected a canonical binary {what} or its complete hex encoding"),
            format!("pass --review <file> or the {what} event's complete bytes hex string"),
        ));
    }
    if trimmed.len() / 2 > MAX_REVIEW_BYTES {
        return Err(usage(
            format!("{what} exceeds its canonical format limit"),
            format!("pass the complete {what} bytes from a successful review"),
        ));
    }
    trimmed
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair).map_err(|_| {
                usage(
                    "invalid review hex",
                    "pass the complete review bytes string",
                )
            })?;
            u8::from_str_radix(digits, 16).map_err(|_| {
                usage(
                    "invalid review hex",
                    "pass the complete review bytes string",
                )
            })
        })
        .collect()
}

/// An approval-free retained review a typed command restores unchanged: a
/// PostEntry intent, or a schema-control proposal (lot policy, asset
/// schedule), which keeps its own Control-origin codec.
pub(crate) trait RetainedReview: Sized {
    fn decode_review(bytes: &[u8]) -> Result<Self, fa::IntentError>;
    fn review_bytes(&self) -> Result<Vec<u8>, fa::IntentError>;
    fn review_digest(&self) -> Result<[u8; 32], fa::IntentError>;
    fn reviewed(&self) -> &fa_model::EntryPayload;
    fn approval_free(&self) -> bool;
}

impl RetainedReview for fa::PostIntent {
    fn decode_review(bytes: &[u8]) -> Result<Self, fa::IntentError> {
        let review = Self::decode(bytes)?;
        if !matches!(&review.proposal().origin, EntryOrigin::Intent { .. }) {
            return Err(fa::IntentError::Invalid(
                "a PostEntry review requires an Intent-origin request; use a single native rule plan",
            ));
        }
        Ok(review)
    }
    fn review_bytes(&self) -> Result<Vec<u8>, fa::IntentError> {
        self.canonical_bytes()
    }
    fn review_digest(&self) -> Result<[u8; 32], fa::IntentError> {
        self.digest()
    }
    fn reviewed(&self) -> &fa_model::EntryPayload {
        self.proposal()
    }
    fn approval_free(&self) -> bool {
        self.approvals().is_empty()
    }
}

impl RetainedReview for fa::SchemaControlReview {
    fn decode_review(bytes: &[u8]) -> Result<Self, fa::IntentError> {
        Self::decode(bytes)
    }
    fn review_bytes(&self) -> Result<Vec<u8>, fa::IntentError> {
        self.canonical_bytes()
    }
    fn review_digest(&self) -> Result<[u8; 32], fa::IntentError> {
        self.digest()
    }
    fn reviewed(&self) -> &fa_model::EntryPayload {
        self.proposal()
    }
    fn approval_free(&self) -> bool {
        // The codec never carries approvals; they are cited on restore.
        true
    }
}

pub(crate) fn read_review_bytes(files: &Files, path: &str, bound: bool) -> Result<Vec<u8>, Fail> {
    let is_inline_hex = path != "-"
        && path.len() >= 28
        && path.len().is_multiple_of(2)
        && path.bytes().all(|b| b.is_ascii_hexdigit());
    if is_inline_hex {
        return decode_hex_bytes(path, "review");
    }
    if bound && path != "-" {
        return Err(usage(
            "--review cannot name a host filesystem path in a launch-bound request",
            "pass the review event's complete bytes hex string in review, or forward it on stdin with -",
        ));
    }
    let limit = MAX_REVIEW_BYTES * 2 + 2;
    let read = |reader: &mut dyn Read| -> Result<Vec<u8>, Fail> {
        let mut bytes = Vec::new();
        reader
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| {
                usage(
                    format!("{path}: {e}"),
                    "pass a readable review file, - for stdin, or complete review bytes in hex",
                )
            })?;
        Ok(bytes)
    };
    let bytes = if path == "-" {
        match &files.stdin {
            Stdin::Forwarded(bytes) => {
                if bytes.len() > limit {
                    return Err(usage(
                        "review input exceeds its bounded wire size",
                        "pass the complete review bytes from a successful review",
                    ));
                }
                bytes.clone()
            }
            Stdin::Missing => {
                return Err(usage(
                    "- names review stdin, but no bytes reached the command",
                    "forward the review event's bytes string, or pass its saved review file",
                ));
            }
            Stdin::Process => read(&mut std::io::stdin().lock())?,
        }
    } else {
        let mut file = std::fs::File::open(files.resolve(path)).map_err(|e| {
            usage(
                format!("{path}: {e}"),
                "pass the review file saved with --review-out, or its complete hex bytes",
            )
        })?;
        read(&mut file)?
    };
    if bytes.len() > limit {
        return Err(usage(
            "review input exceeds its bounded wire size",
            "pass the complete review bytes from a successful review",
        ));
    }
    if bytes.starts_with(b"FA-INTENT\0")
        || bytes.starts_with(ReplacementReview::MAGIC)
        || bytes.starts_with(fa::SchemaControlReview::MAGIC)
        || bytes.starts_with(fa::RecurringPlan::MAGIC)
        || bytes.starts_with(b"FA-ALLOC-REVIEW\0")
        || bytes.starts_with(b"FA-BAL-REVIEW\0")
        || bytes.starts_with(b"FA-SETTLEMENT-REVIEW\0")
        || bytes.starts_with(b"FA-SETTLEMENT-GROUP-REVIEW\0")
    {
        if bytes.len() > MAX_REVIEW_BYTES {
            return Err(usage(
                "review exceeds its bounded input size",
                "pass the complete review bytes from a successful review",
            ));
        }
        return Ok(bytes);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        usage(
            "expected a canonical binary review or its complete hex encoding",
            "pass --review <file> or the review event's complete bytes hex string",
        )
    })?;
    decode_hex_bytes(text, "review")
}

pub(crate) fn write_review_file(files: &Files, path: &str, bytes: &[u8]) -> Result<(), Fail> {
    if path.is_empty() || path == "-" {
        return Err(usage(
            "--review-out names a new file; - is not an output file",
            "use --review-only to receive the complete review bytes as hex on stdout without writing a file",
        ));
    }
    write_new_output_file(files, path, bytes, "review", "--review-out")
}

fn approve_any_review_bytes(
    ctx: &mut Ctx<'_>,
    args: &Args,
    bytes: &[u8],
    digest: [u8; 32],
) -> Result<(), Fail> {
    if bytes.starts_with(b"FA-INTENT\0") {
        return approve_post_review_bytes(ctx, args, bytes, digest);
    }
    // Only a native entry review has a class-aware approval path here.
    // Preserve the prior whole-book admission for specialized reviews.
    // They keep their own source and allocation checks; this dispatcher
    // never unwraps them into an ordinary entry review.
    if let Some(authority) = ctx.authority() {
        bound_scope_refusal(
            authority.capability(),
            &[fa_policy::Op::Read, fa_policy::Op::Approve],
            false,
            None,
            "approve",
            args,
        )?;
    }
    if bytes.starts_with(b"FA-BAL-REVIEW\0") || bytes.starts_with(b"FA-ALLOC-REVIEW\0") {
        approve_allocation_review_bytes(ctx, args, bytes, digest)
    } else if bytes.starts_with(b"FA-SETTLEMENT-GROUP-REVIEW\0")
        || bytes.starts_with(b"FA-SETTLEMENT-REVIEW\0")
    {
        approve_settlement_review_bytes(ctx, args, bytes, digest)
    } else {
        Err(usage(
            "unrecognized review artifact format",
            "supply a review exported by `fa post --review-out`, `fa close year-end --review-out`, `fa allocate --review-out` or `fa settle --review-out`",
        ))
    }
}

/// Validate the portable, approval-free entry and the independently held
/// review digest before deriving the proposal a direct or remote caller signs.
pub(crate) fn checked_entry_approval_review(
    bytes: &[u8],
    expected_digest: [u8; 32],
) -> Result<PostIntent, Fail> {
    let review = PostIntent::decode_review(bytes).map_err(|error| {
        usage(
            format!("invalid entry approval review: {error}"),
            "supply the unchanged canonical entry review and its independently retained review_digest",
        )
    })?;
    if review
        .digest()
        .map_err(|error| Fail::Internal(format!("entry approval review digest: {error}")))?
        != expected_digest
    {
        return Err(usage(
            "entry approval review digest does not match",
            "supply the unchanged review with its independently retained review_digest, not its proposal_digest",
        ));
    }
    if !review.approvals().is_empty() {
        return Err(usage(
            "an entry approval review must contain no prior approvals",
            "approve the original unapproved review; supply each returned approval only when restoring it for posting",
        ));
    }
    Ok(review)
}

/// Approve the exact sealed entry, without reconstructing its description,
/// replacing its evidence or deriving a class from a caller-supplied flag.
/// This is an approval of a supplied proposal, not a posting rehearsal or
/// a claim that its source observations or accounting laws still hold.
fn approve_post_review_bytes(
    ctx: &mut Ctx<'_>,
    args: &Args,
    bytes: &[u8],
    expected_digest: [u8; 32],
) -> Result<(), Fail> {
    let review = checked_entry_approval_review(bytes, expected_digest)?;
    let capability = ctx.capability(args, &["read", "approve"])?;
    // Judge the supplied proposal's actor, operation, book, class and amount
    // ceilings before opening storage. Account subtrees and calendar periods
    // are resolved by the native preflight before a signing-key file is read.
    let legs: Vec<_> = review
        .proposal()
        .legs
        .iter()
        .map(|leg| (leg.amount.unit, leg.amount.mantissa))
        .collect();
    fa_policy::admit_base(
        &capability,
        &fa_policy::Intent {
            principal: capability.holder(),
            trunk: true,
            op: fa_policy::Op::Approve,
            book: review.proposal().book_id,
            legs: &legs,
        },
    )
    .and_then(|()| fa_policy::require_class(&capability, Some(review.proposal().class)))
    .map_err(|denial| fa_journal::policy::refusal(&denial))?;
    let routed_through_daemon = ctx.routed_through_daemon();
    let files = &ctx.files;
    let mut key = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_entry_approval(&capability, review.proposal())??;
        key = crate::principal::load_principal_key_from_files(
            files,
            routed_through_daemon,
            args,
            "--sign-key",
        )?;
        Ok(())
    })?;
    let approved = match &key {
        Some(key) => book.approve_entry_signed(capability, review.proposal(), key)??,
        None => book.approve_entry(capability, review.proposal())??,
    };
    emit_approved(&ctx.out, &book, approved)
}

fn approve_allocation_review_bytes(
    ctx: &mut Ctx<'_>,
    args: &Args,
    bytes: &[u8],
    digest: [u8; 32],
) -> Result<(), Fail> {
    let capability = ctx.capability(args, &["read", "approve"])?;
    let routed_through_daemon = ctx.routed_through_daemon();
    enum DecodedAllocationReview {
        Balance(Box<BalanceAllocationReview>),
        Explicit(Box<AllocationReview>),
    }
    let files = &ctx.files;
    let mut decoded = None;
    let mut key = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_base(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Approve,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .and_then(|()| {
            fa_policy::require(
                &capability,
                fa_policy::Op::Read,
                "approving an allocation review",
            )
        })
        .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
        .and_then(|()| fa_policy::require_class(&capability, None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        decoded = Some(if bytes.starts_with(b"FA-BAL-REVIEW\0") {
            DecodedAllocationReview::Balance(Box::new(
                BalanceAllocationReview::decode(bytes).map_err(|e| {
                    usage(
                        format!("invalid balance allocation review: {e}"),
                        "supply the unchanged review exported by `fa allocate --review-out`",
                    )
                })?,
            ))
        } else {
            DecodedAllocationReview::Explicit(Box::new(AllocationReview::decode(bytes).map_err(
                |e| {
                    usage(
                        format!("invalid allocation review: {e}"),
                        "supply the unchanged review exported by `fa allocate --review-out`",
                    )
                },
            )?))
        });
        key = crate::principal::load_principal_key_from_files(
            files,
            routed_through_daemon,
            args,
            "--sign-key",
        )?;
        Ok(())
    })?;
    let decoded =
        decoded.ok_or_else(|| Fail::Internal("decoded allocation review is missing".into()))?;
    if let Some(key) = key {
        book.sign_with_principal_key(key);
    }
    let approved = match decoded {
        DecodedAllocationReview::Balance(review) => {
            book.approve_balance_allocation(&review, digest, &capability)??
        }
        DecodedAllocationReview::Explicit(review) => {
            book.approve_allocation_review(&review, digest, &capability)??
        }
    };
    emit_approved(&ctx.out, &book, approved)
}

fn approve_settlement_review_bytes(
    ctx: &mut Ctx<'_>,
    args: &Args,
    bytes: &[u8],
    digest: [u8; 32],
) -> Result<(), Fail> {
    let capability = ctx.capability(args, &["read", "approve"])?;
    let routed_through_daemon = ctx.routed_through_daemon();
    enum DecodedSettlementReview {
        Group(Box<SettlementGroupReview>),
        Single(Box<SettlementReview>),
    }
    let files = &ctx.files;
    let mut decoded = None;
    let mut key = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_base(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Approve,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .and_then(|()| {
            fa_policy::require(
                &capability,
                fa_policy::Op::Read,
                "approving a settlement review",
            )
        })
        .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
        .and_then(|()| fa_policy::require_class(&capability, None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        decoded = Some(if bytes.starts_with(b"FA-SETTLEMENT-GROUP-REVIEW\0") {
            DecodedSettlementReview::Group(Box::new(SettlementGroupReview::decode(bytes).map_err(
                |e| {
                    usage(
                        format!("invalid settlement group review: {e}"),
                        "supply the unchanged review exported by `fa settle --review-out`",
                    )
                },
            )?))
        } else {
            DecodedSettlementReview::Single(Box::new(SettlementReview::decode(bytes).map_err(
                |e| {
                    usage(
                        format!("invalid settlement review: {e}"),
                        "supply the unchanged review exported by `fa settle --review-out`",
                    )
                },
            )?))
        });
        key = crate::principal::load_principal_key_from_files(
            files,
            routed_through_daemon,
            args,
            "--sign-key",
        )?;
        Ok(())
    })?;
    let decoded =
        decoded.ok_or_else(|| Fail::Internal("decoded settlement review is missing".into()))?;
    if let Some(key) = key {
        book.sign_with_principal_key(key);
    }
    let approved = match decoded {
        DecodedSettlementReview::Group(review) => {
            book.approve_settlement_group_review(&review, digest, &capability)??
        }
        DecodedSettlementReview::Single(review) => {
            book.approve_settlement_review(&review, digest, &capability)??
        }
    };
    emit_approved(&ctx.out, &book, approved)
}

/// An allocation reads the book and posts to it: the presented capability
/// is the principal's and is current (not expired or revoked) before
/// anything is read or written.
fn admit_allocation(book: &Book, who: VId, capability: &Capability) -> Result<(), Fail> {
    let _ = book.read_scope(who, capability)??;
    Ok(())
}

/// A saved handoff must match its original authority and independent digest
/// before the native plan can prepare its driver Workpaper.
fn admit_allocation_restore(
    book: &Book,
    capability: &Capability,
    proposal: &fa_model::EntryPayload,
    verify: impl FnOnce() -> Result<(), fa::AllocationReviewError>,
) -> Result<(), Fail> {
    let legs: Vec<_> = proposal
        .legs
        .iter()
        .map(|leg| (leg.amount.unit, leg.amount.mantissa))
        .collect();
    fa_policy::admit_for_post(
        capability,
        &fa_policy::Intent {
            principal: proposal.principal_ref,
            trunk: true,
            op: fa_policy::Op::Post,
            book: book.context().book_id,
            legs: &legs,
        },
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    if proposal.book_id != book.context().book_id || proposal.branch_id != Id128::TRUNK {
        return Err(usage(
            "the saved allocation review belongs to a different book or branch",
            "restore the original review in its source book",
        ));
    }
    verify().map_err(allocation_review_refusal)
}

fn allocation_review_refusal(error: fa::AllocationReviewError) -> Fail {
    Fail::Refusal(fa_journal::Refusal::new(
        fa_journal::refusal::code::PLAN_INVALIDATED,
        fa_journal::refusal::exit::CONFLICT,
        error.to_string(),
        "plan §6.3 / §10.4 (exact allocation review)",
        "use the unchanged saved review and its independently retained digest",
    ))
}

/// Adds the allocation's driver evidence to the caller's, keeping the list
/// strictly ascending as the entry codec requires (`EntryPayload::validate`,
/// fa-model). The driver's oid depends on the book id, so appending it
/// unsorted refused about half of all `fa allocate --evidence` calls.
fn with_driver_evidence(evidence: &mut Vec<fa_model::EvidenceRef>, driver: fa_model::EvidenceRef) {
    if !evidence.contains(&driver) {
        evidence.push(driver);
        evidence.sort_unstable();
    }
}

fn parse_rounding_law(name: &str) -> Result<fa_money::RoundingLaw, Fail> {
    match name {
        "HalfEven" | "half_even" | "half-even" => Ok(fa_money::RoundingLaw::HalfEven),
        "HalfUp" | "half_up" | "half-up" => Ok(fa_money::RoundingLaw::HalfUp),
        "HalfDown" | "half_down" | "half-down" => Ok(fa_money::RoundingLaw::HalfDown),
        "HalfAwayFromZero" | "half_away_from_zero" => Ok(fa_money::RoundingLaw::HalfAwayFromZero),
        "HalfTowardZero" | "half_toward_zero" => Ok(fa_money::RoundingLaw::HalfTowardZero),
        "Down" | "down" | "TowardZero" | "toward_zero" => Ok(fa_money::RoundingLaw::TowardZero),
        "Up" | "up" | "AwayFromZero" | "away_from_zero" => Ok(fa_money::RoundingLaw::AwayFromZero),
        "Floor" | "floor" | "TowardNegativeInfinity" => Ok(fa_money::RoundingLaw::Floor),
        "Ceiling" | "ceiling" | "TowardPositiveInfinity" => Ok(fa_money::RoundingLaw::Ceiling),
        other => Err(usage(
            format!("unknown rounding law `{other}`"),
            "rounding: HalfEven|HalfUp|HalfDown|HalfAwayFromZero|HalfTowardZero|TowardZero|AwayFromZero|Floor|Ceiling",
        )),
    }
}

fn parse_allocation_method(doc: &Json, book_id: Id128) -> Result<AllocationMethod, Fail> {
    let method_name = doc
        .get("method")
        .or_else(|| doc.get("law"))
        .and_then(Json::as_str)
        .unwrap_or("largest_remainder");
    if doc.get("brackets").is_some() && !matches!(method_name, "tiered" | "Tiered") {
        return Err(usage(
            "only method tiered accepts a bracket schedule",
            "select method: tiered, or remove brackets",
        ));
    }
    match method_name {
        "largest_remainder" | "LargestRemainder" | "hamilton" => {
            Ok(AllocationMethod::LargestRemainder)
        }
        "waterfall" | "Waterfall" => Ok(AllocationMethod::Waterfall),
        "tiered" | "Tiered" => Ok(AllocationMethod::Tiered {
            // Bounds in amount notation are resolved after the source unit.
            brackets: Vec::new(),
        }),
        "equal_split_residual_first" | "EqualSplitResidualFirst" | "equal_split" => {
            Ok(AllocationMethod::EqualSplitResidualFirst)
        }
        "by_units_then_value" | "ByUnitsThenValue" => {
            // Read both exact keys together with the ordered destinations.
            Ok(AllocationMethod::ByUnitsThenValue { values: Vec::new() })
        }
        "pro_rata_residual_to_named" | "ProRataResidualToNamed" | "pro_rata" => {
            let rounding = match doc.get("rounding").and_then(Json::as_str) {
                Some(r) => parse_rounding_law(r)?,
                None => fa_money::RoundingLaw::HalfEven,
            };
            let recipient = doc
                .get("recipient")
                .or_else(|| doc.get("residual_account"))
                .ok_or_else(|| {
                    usage(
                        "allocation method pro_rata requires a residual recipient",
                        "recipient: \"6099\", or {\"account\":\"6100\",\"dimensions\":{\"cost_center\":\"SALES\"}}",
                    )
                })?;
            let recipient_code = match recipient {
                Json::Str(code) => code.as_str(),
                Json::Obj(_) => req_str(recipient, "account", "allocation recipient")?,
                _ => {
                    return Err(usage(
                        "allocation recipient must name an account or a complete target cell",
                        "recipient: \"6099\", or {\"account\":\"6100\",\"dimensions\":{\"cost_center\":\"SALES\"}}",
                    ));
                }
            };
            // Dimensional destinations are resolved after the ordered target
            // list is parsed, so an ambiguous account never selects a cell.
            let recipient = account_vid(book_id, recipient_code).0;
            Ok(AllocationMethod::ProRataResidualToNamed {
                rounding,
                recipient,
            })
        }
        other => Err(usage(
            format!("unknown allocation method `{other}`"),
            "method: largest_remainder|pro_rata_residual_to_named|waterfall|tiered|equal_split_residual_first|by_units_then_value",
        )),
    }
}

fn allocation_method_name(method: &AllocationMethod) -> &'static str {
    match method {
        AllocationMethod::LargestRemainder => "largest_remainder",
        AllocationMethod::ProRataResidualToNamed { .. } => "pro_rata_residual_to_named",
        AllocationMethod::Waterfall => "waterfall",
        AllocationMethod::Tiered { .. } => "tiered",
        AllocationMethod::EqualSplitResidualFirst => "equal_split_residual_first",
        AllocationMethod::ByUnitsThenValue { .. } => "by_units_then_value",
    }
}

fn parse_allocation_integer(value: Option<&Json>, what: &str, key: &str) -> Result<u128, Fail> {
    let parsed = match value {
        Some(Json::Int(value)) => u128::try_from(*value).ok(),
        Some(Json::Str(value))
            if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            value.parse::<u128>().ok()
        }
        _ => None,
    };
    parsed.ok_or_else(|| {
        usage(
            format!("{what}: `{key}` must be an explicit non-negative integer"),
            "by_units_then_value targets require basis (quantity) and value; use integer JSON numbers or unsigned decimal strings through u128::MAX",
        )
    })
}

struct ParsedAllocationTargets {
    method: AllocationMethod,
    targets: Vec<AllocationTarget>,
    cells: Vec<fa::AllocationTargetCell>,
}

fn parse_allocation_targets(
    doc: &Json,
    book_id: Id128,
    method: AllocationMethod,
    units: &fa_money::UnitRegistry,
    unit: fa_money::UnitId,
    source_dimensions: &[(u32, VId)],
) -> Result<ParsedAllocationTargets, Fail> {
    let targets_arr = doc
        .get("targets")
        .and_then(Json::as_arr)
        .ok_or_else(|| {
            usage(
                "allocation intent requires a `targets` array",
                "targets: [{\"account\": \"5100\", \"basis\": 60}, {\"account\": \"5200\", \"basis\": 40}]",
            )
        })?;
    if targets_arr.len() > fa_journal::allocation::MAX_POSTING_TARGETS {
        return Err(usage(
            "allocation has more than 1024 targets",
            "split the allocation into separately reviewed postings",
        ));
    }
    let recipient = doc.get("recipient").or_else(|| doc.get("residual_account"));
    let dimensional = targets_arr
        .iter()
        .any(|target| target.get("dimensions").is_some() || target.get("dims").is_some())
        || matches!(recipient, Some(Json::Obj(_)));
    let mut out = Vec::with_capacity(targets_arr.len());
    let mut cells = Vec::new();
    let two_key = matches!(&method, AllocationMethod::ByUnitsThenValue { .. });
    let mut values = Vec::new();
    for (i, item) in targets_arr.iter().enumerate() {
        let what = format!("targets[{i}]");
        if item.get("value").is_some() && !two_key {
            return Err(usage(
                format!("{what}: only by_units_then_value accepts a secondary `value`"),
                "select method: by_units_then_value and supply basis and value for every target",
            ));
        }
        if two_key {
            if item.get("weight").is_some() || item.get("cap").is_some() {
                return Err(usage(
                    format!("{what}: by_units_then_value requires quantity in `basis`"),
                    "remove weight and cap; supply explicit basis and value for every target",
                ));
            }
            values.push(parse_allocation_integer(item.get("value"), &what, "value")?);
        }
        let account_code = req_str(item, "account", &what)?;
        let account = account_vid(book_id, account_code);
        let id = if dimensional {
            let cell = fa::AllocationTargetCell {
                account,
                dimensions: if item.get("dimensions").is_some() || item.get("dims").is_some() {
                    parse_allocation_dimensions(item, &what, book_id)?
                } else {
                    source_dimensions.to_vec()
                },
            };
            let id = cell.identity()?;
            cells.push(cell);
            id
        } else {
            account.0
        };
        let basis_val = item
            .get("basis")
            .or_else(|| item.get("weight"))
            .or_else(|| item.get("cap"));
        let basis = if two_key {
            parse_allocation_integer(item.get("basis"), &what, "basis")?
        } else {
            match basis_val {
                Some(Json::Int(n)) => u128::try_from(*n).map_err(|_| {
                    usage(
                        format!("{what}: basis must be a non-negative integer"),
                        "basis: non-negative integer weight or cap",
                    )
                })?,
                Some(Json::Str(text)) => {
                    if let Ok(n) = text.parse::<u128>() {
                        n
                    } else {
                        let amt = Amount::parse(text, units).map_err(|e| {
                        usage(
                            format!("{what}: basis `{text}`: {e:?}"),
                            "basis: non-negative integer weight, or exact amount string for waterfall cap",
                        )
                    })?;
                        if amt.unit != unit || amt.mantissa < 0 {
                            return Err(usage(
                                format!(
                                    "{what}: basis amount must be non-negative in the allocation unit"
                                ),
                                "use the same unit as the allocation source",
                            ));
                        }
                        amt.mantissa.unsigned_abs()
                    }
                }
                Some(_) => {
                    return Err(usage(
                        format!("{what}: basis must be a non-negative integer"),
                        "basis: 100",
                    ));
                }
                None if matches!(
                    method,
                    AllocationMethod::EqualSplitResidualFirst | AllocationMethod::Tiered { .. }
                ) =>
                {
                    1
                }
                None => {
                    return Err(usage(
                        format!("{what}: missing `basis` (or `weight`/`cap`)"),
                        "targets: [{\"account\": \"5100\", \"basis\": 1}]",
                    ));
                }
            }
        };
        out.push(AllocationTarget { id, basis });
    }
    let method = match method {
        AllocationMethod::ByUnitsThenValue { .. } => AllocationMethod::ByUnitsThenValue { values },
        AllocationMethod::Tiered { .. } => AllocationMethod::Tiered {
            brackets: parse_allocation_brackets(doc, units, unit, out.len())?,
        },
        AllocationMethod::ProRataResidualToNamed {
            rounding,
            recipient: account,
        } if dimensional => {
            let matches: Vec<_> = match recipient {
                Some(recipient_doc @ Json::Obj(_)) => {
                    let cell = fa::AllocationTargetCell {
                        account: VId(account),
                        dimensions: if recipient_doc.get("dimensions").is_some()
                            || recipient_doc.get("dims").is_some()
                        {
                            parse_allocation_dimensions(recipient_doc, "recipient", book_id)?
                        } else {
                            source_dimensions.to_vec()
                        },
                    };
                    cells
                        .iter()
                        .enumerate()
                        .filter(|(_, target)| **target == cell)
                        .map(|(i, _)| i)
                        .collect()
                }
                _ => cells
                    .iter()
                    .enumerate()
                    .filter(|(_, cell)| cell.account.0 == account)
                    .map(|(i, _)| i)
                    .collect(),
            };
            let [index] = matches.as_slice() else {
                return Err(usage(
                    "allocation residual recipient must identify exactly one declared target cell",
                    "use recipient: {\"account\":\"6100\",\"dimensions\":{\"cost_center\":\"SALES\"}} when an account has multiple targets",
                ));
            };
            AllocationMethod::ProRataResidualToNamed {
                rounding,
                recipient: out[*index].id,
            }
        }
        method => method,
    };
    Ok(ParsedAllocationTargets {
        method,
        targets: out,
        cells,
    })
}

fn parse_allocation_brackets(
    doc: &Json,
    units: &fa_money::UnitRegistry,
    unit: fa_money::UnitId,
    target_count: usize,
) -> Result<Vec<fa::AllocationBracket>, Fail> {
    let rows = doc.get("brackets").and_then(Json::as_arr).ok_or_else(|| {
        usage(
            "tiered allocation requires an ordered brackets array",
            "brackets: [{\"upper_bound\":\"100.00 USD\",\"weights\":[9,1]}, {\"upper_bound\":\"unbounded\",\"weights\":[8,2]}]",
        )
    })?;
    if rows.is_empty()
        || rows.len() > fa_money::allocation::MAX_ALLOCATION_BRACKETS
        || target_count == 0
        || rows
            .len()
            .checked_mul(target_count)
            .is_none_or(|cells| cells > fa_money::allocation::MAX_ALLOCATION_BRACKET_WEIGHTS)
    {
        return Err(usage(
            "tiered allocation requires 1 through 64 brackets and at most 4096 bracket weights",
            "supply a complete bounded schedule over the declared targets",
        ));
    }
    let mut brackets = Vec::with_capacity(rows.len());
    let mut lower = 0;
    for (index, row) in rows.iter().enumerate() {
        let what = format!("brackets[{index}]");
        let Json::Obj(fields) = row else {
            return Err(usage(
                format!("{what}: bracket must be an object"),
                "provide upper_bound and weights",
            ));
        };
        if fields.len() != 2
            || fields
                .iter()
                .any(|(name, _)| !matches!(name.as_str(), "upper_bound" | "weights"))
        {
            return Err(usage(
                format!("{what}: a bracket has exactly upper_bound and weights"),
                "remove unknown fields and retain every band's explicit bound and weights",
            ));
        }
        let upper_bound = match row.get("upper_bound") {
            Some(Json::Int(value)) => u128::try_from(*value).map_err(|_| {
                usage(
                    format!("{what}: upper_bound must be positive"),
                    "use a cumulative native-mantissa bound",
                )
            })?,
            Some(Json::Str(value)) if value == "unbounded" => u128::MAX,
            Some(Json::Str(value)) => match value.parse::<u128>() {
                Ok(value) => value,
                Err(_) => {
                    let amount = Amount::parse(value, units).map_err(|error| {
                        usage(format!("{what}: upper_bound `{value}`: {error:?}"), "use an exact amount in the source unit, an integer magnitude or unbounded")
                    })?;
                    if amount.unit != unit || amount.mantissa < 0 {
                        return Err(usage(
                            format!("{what}: upper_bound must be nonnegative in the source unit"),
                            "use the allocation's native unit",
                        ));
                    }
                    amount.mantissa.unsigned_abs()
                }
            },
            _ => {
                return Err(usage(
                    format!("{what}: missing or invalid upper_bound"),
                    "provide a cumulative amount or unbounded",
                ));
            }
        };
        if upper_bound <= lower {
            return Err(usage(
                format!("{what}: cumulative upper bounds must be positive and strictly increasing"),
                "order marginal bands by their upper bounds; unbounded can only be last",
            ));
        }
        let weights = row.get("weights").and_then(Json::as_arr).ok_or_else(|| {
            usage(
                format!("{what}: missing weights array"),
                "give one nonnegative integer weight for each target, in target order",
            )
        })?;
        if weights.len() != target_count {
            return Err(usage(
                format!("{what}: weights must match all {target_count} targets"),
                "retain zero weights and the declared target order",
            ));
        }
        let weights = weights
            .iter()
            .map(|weight| {
                match weight {
                    Json::Int(value) => u128::try_from(*value).ok(),
                    Json::Str(value) => value.parse::<u128>().ok(),
                    _ => None,
                }
                .ok_or_else(|| {
                    usage(
                        format!("{what}: each weight must be a nonnegative integer"),
                        "use an integer or an unsigned integer string",
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if weights.iter().all(|weight| *weight == 0) {
            return Err(usage(
                format!("{what}: weights sum to zero"),
                "give at least one target a positive weight in every bracket",
            ));
        }
        brackets.push(fa::AllocationBracket {
            upper_bound,
            weights,
        });
        lower = upper_bound;
    }
    Ok(brackets)
}

fn parse_allocation_dimensions(
    doc: &Json,
    what: &str,
    book_id: Id128,
) -> Result<Vec<(u32, VId)>, Fail> {
    if doc.get("dimensions").is_some() && doc.get("dims").is_some() {
        return Err(usage(
            format!("{what}: dimensions and dims name the same field"),
            "supply just one dimension set",
        ));
    }
    let Some(dims) = doc.get("dimensions").or_else(|| doc.get("dims")) else {
        return Ok(Vec::new());
    };
    if matches!(dims, Json::Obj(_)) {
        let wrapper = obj(vec![("dimensions", dims.clone())]);
        let mut dimensions = crate::dimension::leg_dimensions(&wrapper, what, book_id)?;
        dimensions.sort_by_key(|(id, _)| *id);
        return Ok(dimensions);
    }
    let Some(arr) = dims.as_arr() else {
        return Err(usage(
            format!(
                "{what}: dimensions must be an object of value codes or an array of dimension identities"
            ),
            "dimensions: {\"cost_center\":\"ENG\"}, or [{\"dimension\": 1, \"value\": \"<32-hex-vid>\"}]",
        ));
    };
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let what = format!("{what}.dimensions[{i}]");
        let dim = match item.get("dimension") {
            Some(Json::Int(n)) => u32::try_from(*n).map_err(|_| {
                usage(
                    format!("{what}: dimension id out of u32 range"),
                    "dimension: 1",
                )
            })?,
            _ => {
                return Err(usage(
                    format!("{what}: missing integer `dimension`"),
                    "dimension: 1",
                ));
            }
        };
        let val_s = req_str(item, "value", &what)?;
        let vid = parse_vid(val_s, &format!("{what}.value"))?;
        out.push((dim, vid));
    }
    out.sort_by_key(|(id, _)| *id);
    if out.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(usage(
            format!("{what}: dimensions names a dimension twice"),
            "an allocation cell carries one value of each dimension",
        ));
    }
    Ok(out)
}

pub(crate) fn plan_dimensions_json(dimensions: &[(u32, VId)]) -> Json {
    Json::Arr(
        dimensions
            .iter()
            .map(|(dimension, value)| {
                obj(vec![
                    ("dimension", Json::Int(i128::from(*dimension))),
                    ("value", s(format!("{:032x}", value.0))),
                ])
            })
            .collect(),
    )
}

fn plan_dimensions_text(dimensions: &[(u32, VId)]) -> String {
    if dimensions.is_empty() {
        return String::new();
    }
    format!(
        " [{}]",
        dimensions
            .iter()
            .map(|(dimension, value)| format!(
                "{}={:032x}",
                crate::dimension::code_of(*dimension),
                value.0
            ))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn render_proposal_legs(
    book: &Book,
    proposal: &EntryPayload,
) -> Result<(Vec<Json>, Vec<String>), Fail> {
    let accounts: std::collections::BTreeMap<_, _> =
        book.accounts()?.into_iter().map(|a| (a.vid, a)).collect();
    let mut human_legs = Vec::new();
    let legs = proposal
        .legs
        .iter()
        .enumerate()
        .map(|(ordinal, leg)| {
            let account = accounts.get(&leg.account_ref).ok_or_else(|| {
                usage(
                    format!(
                        "allocation/settlement leg {ordinal} names an unknown account {:032x}",
                        leg.account_ref.0
                    ),
                    "fa chart list shows the installed account codes",
                )
            })?;
            let amount = render_amount(leg.amount, &book.context().units)?;
            let side = side_name(leg.side);
            human_legs.push(format!(
                "  {ordinal}: {side} {} ({}) {amount}{}",
                account.code,
                account.name,
                plan_dimensions_text(&leg.dimension_set)
            ));
            Ok(obj(vec![
                ("ordinal", Json::Int(ordinal as i128)),
                ("account", s(&account.code)),
                ("account_vid", s(format!("{:032x}", leg.account_ref.0))),
                ("side", s(side)),
                ("amount", s(amount)),
                ("dimensions", plan_dimensions_json(&leg.dimension_set)),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    Ok((legs, human_legs))
}

fn allocation_export_target(files: &Files, path: &str, flag: &str) -> Result<PathBuf, Fail> {
    let target = files.resolve(path);
    let unavailable = |reason: &str| {
        usage(
            format!("cannot create {flag} file {path}: {reason}"),
            format!("choose a new path for {flag} in an existing directory"),
        )
    };
    let name = target.file_name().filter(|name| {
        path != "-"
            && !path.is_empty()
            && target
                .as_os_str()
                .as_encoded_bytes()
                .ends_with(name.as_encoded_bytes())
    });
    let name = name.ok_or_else(|| unavailable("expected a file name"))?;
    let parent = target
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = parent
        .canonicalize()
        .map_err(|error| unavailable(&format!("cannot resolve output directory: {error}")))?;
    if !parent.is_dir() {
        return Err(unavailable("output directory is not a directory"));
    }
    let resolved = parent.join(name);
    match std::fs::symlink_metadata(&resolved) {
        Ok(_) => Err(unavailable("destination already exists")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(resolved),
        Err(error) => Err(unavailable(&error.to_string())),
    }
}

fn same_allocation_export_directory(review: &Path, workpaper: &Path) -> bool {
    if review == workpaper {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Canonicalization can preserve different case spellings of one directory.
        std::fs::metadata(review)
            .ok()
            .zip(std::fs::metadata(workpaper).ok())
            .is_some_and(|(review, workpaper)| {
                review.dev() == workpaper.dev() && review.ino() == workpaper.ino()
            })
    }
    #[cfg(not(unix))]
    false
}

#[allow(clippy::too_many_arguments)]
fn emit_allocation_reviewed(
    out: &Out,
    book: &Book,
    files: &Files,
    args: &Args,
    kind: &str,
    source_code: &str,
    source_period: Option<&str>,
    source_digest: Option<[u8; 32]>,
    posting: &AllocationPosting,
    proposal: &EntryPayload,
    review_digest: [u8; 32],
    proposal_digest: [u8; 32],
    driver_oid: Oid,
    bytes: &[u8],
) -> Result<(), Fail> {
    let review_out = args.flag("--review-out");
    let workpaper = args
        .flag("--workpaper-out")
        .map(|path| -> Result<_, Fail> {
            let driver_target = allocation_export_target(files, path, "--workpaper-out")?;
            if let Some(review_path) = review_out {
                let review_target = allocation_export_target(files, review_path, "--review-out")?;
                let review_name = review_target.file_name();
                let driver_name = driver_target.file_name();
                // Reject ASCII case aliases even on case-sensitive filesystems.
                if review_name.zip(driver_name).is_some_and(|(review, driver)| {
                    review
                        .as_encoded_bytes()
                        .eq_ignore_ascii_case(driver.as_encoded_bytes())
                }) && review_target
                    .parent()
                    .zip(driver_target.parent())
                    .is_some_and(|(review, driver)| same_allocation_export_directory(review, driver))
                {
                    let message = if review_name == driver_name {
                        "--review-out and --workpaper-out name the same file"
                    } else {
                        "--review-out and --workpaper-out differ only by ASCII case in the same directory"
                    };
                    return Err(usage(
                        message,
                        "choose distinct new output files for the review and its Workpaper",
                    ));
                }
            }
            Ok((path, posting.basis_bytes()?))
        })
        .transpose()?;
    if let Some(path) = review_out {
        write_review_file(files, path, bytes)?;
    }
    if let Some((path, basis)) = workpaper {
        write_new_output_file(
            files,
            path,
            &basis,
            "allocation Workpaper",
            "--workpaper-out",
        )?;
    }
    out.at_book(book)?;
    let (legs, human_legs) = render_proposal_legs(book, proposal)?;
    let total_str = render_amount(posting.request.total, &book.context().units)?;
    let method_str = allocation_method_name(&posting.request.method);
    let side_str = side_name(posting.source_side);
    let review_hex = hex(&review_digest);
    let proposal_hex = hex(&proposal_digest);
    let driver_hex = hex(&driver_oid.0);
    let encoded = hex(bytes);
    let (two_key_basis, basis_text) = match &posting.request.method {
        AllocationMethod::ByUnitsThenValue { values } => {
            let mut rows = Vec::with_capacity(values.len());
            let mut lines = Vec::with_capacity(values.len());
            for (target, value) in posting.request.targets.iter().zip(values) {
                let target_id = format!("{:032x}", target.id);
                rows.push(obj(vec![
                    ("target_id", s(&target_id)),
                    ("quantity", s(target.basis.to_string())),
                    ("value", s(value.to_string())),
                ]));
                lines.push(format!(
                    "  {target_id}: quantity {}, secondary value {value}",
                    target.basis
                ));
            }
            (
                Json::Arr(rows),
                format!(
                    "\nBasis in target order (value breaks equal remainder ties):\n{}",
                    lines.join("\n")
                ),
            )
        }
        _ => (Json::Null, String::new()),
    };
    let human = format!(
        "Reviewed {kind} allocation from {source_code} ({side_str} {total_str}, {method_str})\nReview digest: {review_hex}\nProposal digest: {proposal_hex}\nDriver workpaper: {driver_hex}\n{}{basis_text}",
        human_legs.join("\n")
    );
    out.event(
        "allocation_reviewed",
        vec![
            ("kind", s(kind)),
            ("source", s(source_code)),
            ("source_period", source_period.map_or(Json::Null, s)),
            (
                "source_digest",
                source_digest.map_or(Json::Null, |d| s(hex(&d))),
            ),
            ("source_side", s(side_str)),
            ("total", s(total_str)),
            ("method", s(method_str)),
            ("two_key_basis", two_key_basis),
            ("review_digest", s(review_hex)),
            ("proposal_digest", s(proposal_hex)),
            ("driver_document_oid", s(driver_hex)),
            ("legs", Json::Arr(legs)),
            ("bytes", s(encoded)),
            ("file", args.flag("--review-out").map_or(Json::Null, s)),
        ],
        &human,
    );
    Ok(())
}

fn stage_allocation_review(ctx: &mut Ctx<'_>, args: &Args, draft: &str) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa allocate --review <file|-|hex> --digest <review_digest> --draft <name> [--approval <vid>]...";
    if args.positional.len() != 1
        || args.flag_all("--draft").len() != 1
        || args.flag_all("--review").len() != 1
        || args.flag_all("--digest").len() != 1
        || args.flag("--intent").is_some()
        || args.flag("--period").is_some()
        || args.flag("--evidence").is_some()
        || args.flag("--review-out").is_some()
        || args.flag("--plan-out").is_some()
        || args.switch("--approve")
        || args.switch("--dry-run")
        || args.switch("--review-only")
        || args
            .flag("--branch")
            .is_some_and(|branch| branch != "trunk")
    {
        return Err(usage(
            "an allocation draft requires one unchanged review and digest, with no request or mode overrides",
            EXAMPLE,
        ));
    }
    let capability = ctx.capability(args, &["read", "post"])?;
    fa_policy::require(
        &capability,
        fa_policy::Op::Read,
        "restoring an allocation review",
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    let review_arg = args.require("--review", "<file|-|hex>")?;
    let digest = parse_digest(
        args.require("--digest", "<64-hex review_digest>")?,
        "--digest",
    )?;
    let bytes = read_review_bytes(&ctx.files, review_arg, ctx.out.is_bound())?;
    let (review, source) = if bytes.starts_with(b"FA-BAL-REVIEW\0") {
        let balance = BalanceAllocationReview::decode(&bytes).map_err(|e| {
            usage(
                format!("invalid balance allocation review: {e}"),
                "supply the unchanged review exported by fa allocate --review-out",
            )
        })?;
        balance
            .verify_for(&digest)
            .map_err(allocation_review_refusal)?;
        (
            balance.review().clone(),
            Some(fa_journal::allocation::BalanceSource {
                period: balance.source_period().to_string(),
                digest: balance.source_digest(),
            }),
        )
    } else {
        let review = AllocationReview::decode(&bytes).map_err(|e| {
            usage(
                format!("invalid allocation review: {e}"),
                "supply the unchanged review exported by fa allocate --review-out",
            )
        })?;
        review
            .verify_for(&digest)
            .map_err(allocation_review_refusal)?;
        (review, None)
    };
    let proposal_digest = review
        .proposal_digest()
        .map_err(allocation_review_refusal)?;
    let approvals = args
        .flag_all("--approval")
        .into_iter()
        .map(|value| {
            Ok(fa_model::ApprovalRef {
                approval_vid: parse_vid(value, "--approval")?,
                approved_digest: proposal_digest,
            })
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let intent = PostIntent::new(review.proposal().clone(), approvals)
        .map_err(|e| usage(format!("invalid reviewed allocation intent: {e}"), EXAMPLE))?;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        book.admit_current(&capability)??;
        Ok(())
    })?;
    // Native Plan admission checks ownership, the retained driver, the
    // exact reviewed legs and the current posting laws in one rehearsal.
    if let Some(source) = source {
        let entry = batch_plan::proposal_vid(intent.proposal())?;
        let planned =
            book.plan_balance_allocation_into_draft(capability, draft, intent, source)??;
        emit_draft_intent_planned(&ctx.out, &book, draft, entry, &planned)
    } else {
        plan_intent_into_draft(&ctx.out, &mut book, capability, draft, intent)
    }
}

fn allocate_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    check_post_planning_options(args)?;
    if let Some(driver_path) = args.flag("--workpaper-out")
        && (args.flag_all("--workpaper-out").len() != 1
            || driver_path.is_empty()
            || driver_path == "-"
            || args.positional.len() != 1
            || args.flag("--review").is_some()
            || args.flag("--draft").is_some()
            || args.switch("--approve")
            || !(args.flag("--review-out").is_some() || args.switch("--review-only"))
            || args.flag("--review-out") == Some(driver_path))
    {
        return Err(usage(
            "--workpaper-out requires a fresh allocation review and a distinct output file",
            "fa allocate --intent <file.json|-> --review-out <review> --workpaper-out <new-file>",
        ));
    }
    if let Some(draft) = args.flag("--draft") {
        return stage_allocation_review(ctx, args, draft);
    }
    let sub = args.positional.get(1).map(String::as_str);
    if let Some(other) = sub.filter(|s| *s != "approve") {
        return Err(usage(
            format!("`fa allocate` has no subcommand `{other}`"),
            "fa allocate --intent <file.json|->, fa allocate --review <file|-|hex> --digest <64-hex>, or fa allocate approve --review <file|-|hex> --digest <64-hex>",
        ));
    }
    if sub == Some("approve") || args.switch("--approve") {
        if args.flag("--intent").is_some()
            || args.flag("--review-out").is_some()
            || args.switch("--review-only")
            || args.switch("--dry-run")
        {
            return Err(usage(
                "allocate approve takes only --review <file|-|hex> and --digest <64-hex>",
                "fa allocate approve --review <file|-|hex> --digest <review_digest>",
            ));
        }
        let review_arg = args.require("--review", "<file|-|hex>")?;
        let digest_text = args.require("--digest", "<64-hex review_digest>")?;
        let digest = parse_digest(digest_text, "--digest")?;
        let preflight_cap = ctx.capability(args, &["read", "approve"])?;
        for op in [fa_policy::Op::Read, fa_policy::Op::Approve] {
            fa_policy::require(&preflight_cap, op, "approving an allocation review")
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        if preflight_cap.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        fa_policy::admit_direct_write(&preflight_cap)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        ctx.books.admit_current_before_input(args, &preflight_cap)?;
        let bytes = read_review_bytes(&ctx.files, review_arg, ctx.out.is_bound())?;
        return approve_allocation_review_bytes(ctx, args, &bytes, digest);
    }

    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    let out = &ctx.out;
    let dry_run = args.switch("--dry-run");
    let review_mode = args.flag("--review-out").is_some() || args.switch("--review-only");

    if let Some(review_arg) = args.flag("--review") {
        if args.flag("--intent").is_some()
            || args.flag("--review-out").is_some()
            || args.switch("--review-only")
        {
            return Err(usage(
                "--review cannot be combined with --intent, --review-out, or --review-only",
                "fa allocate --review <file|-|hex> --digest <64-hex> [--approval <vid>]... [--dry-run]",
            ));
        }
        let digest_text = args.require("--digest", "<64-hex review_digest>")?;
        let digest = parse_digest(digest_text, "--digest")?;
        for op in [fa_policy::Op::Read, fa_policy::Op::Post] {
            fa_policy::require(&capability, op, "restoring an allocation review")
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        if !dry_run {
            if capability.profile() == fa_policy::Profile::Agent {
                return Err(Fail::Refusal(fa_journal::policy::refusal(
                    &fa_policy::Denial::AgentOnTrunk,
                )));
            }
            fa_policy::admit_direct_write(&capability)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        ctx.books.admit_current_before_input(args, &capability)?;
        let bytes = read_review_bytes(&ctx.files, review_arg, out.is_bound())?;
        enum RestoredAllocation {
            Balance(Box<BalanceAllocationReview>, Vec<fa_model::ApprovalRef>),
            Explicit(Box<AllocationReview>, Vec<fa_model::ApprovalRef>),
        }
        let mut restored = None;
        // Current authority (holder, book, expiry, revocation) and review
        // integrity are admitted before the book is observed or logged.
        let mut book = ctx.books.open_admitted(args, |book| {
            admit_allocation(book, who, &capability)?;
            restored = Some(if bytes.starts_with(b"FA-BAL-REVIEW\0") {
                let review = BalanceAllocationReview::decode(&bytes).map_err(|e| {
                    usage(
                        format!("invalid balance allocation review: {e}"),
                        "supply the unchanged review exported by `fa allocate --review-out`",
                    )
                })?;
                admit_allocation_restore(book, &capability, review.review().proposal(), || {
                    review.verify_for(&digest)
                })?;
                let prop_digest = review.review().proposal_digest().map_err(|e| {
                    usage(
                        format!("invalid allocation review proposal: {e}"),
                        "supply an unchanged review",
                    )
                })?;
                let approvals = args
                    .flag_all("--approval")
                    .iter()
                    .map(|v| {
                        Ok(fa_model::ApprovalRef {
                            approval_vid: parse_vid(v, "--approval")?,
                            approved_digest: prop_digest,
                        })
                    })
                    .collect::<Result<Vec<_>, Fail>>()?;
                RestoredAllocation::Balance(Box::new(review), approvals)
            } else {
                let review = AllocationReview::decode(&bytes).map_err(|e| {
                    usage(
                        format!("invalid allocation review: {e}"),
                        "supply the unchanged review exported by `fa allocate --review-out`",
                    )
                })?;
                admit_allocation_restore(book, &capability, review.proposal(), || {
                    review.verify_for(&digest)
                })?;
                let prop_digest = review.proposal_digest().map_err(|e| {
                    usage(
                        format!("invalid allocation review proposal: {e}"),
                        "supply an unchanged review",
                    )
                })?;
                let approvals = args
                    .flag_all("--approval")
                    .iter()
                    .map(|v| {
                        Ok(fa_model::ApprovalRef {
                            approval_vid: parse_vid(v, "--approval")?,
                            approved_digest: prop_digest,
                        })
                    })
                    .collect::<Result<Vec<_>, Fail>>()?;
                RestoredAllocation::Explicit(Box::new(review), approvals)
            });
            Ok(())
        })?;
        let restored = restored
            .ok_or_else(|| Fail::Internal("restored allocation review is missing".into()))?;
        let plan = match restored {
            RestoredAllocation::Balance(review, approvals) => {
                book.plan_balance_allocation_with_driver(&review, digest, approvals, &capability)??
            }
            RestoredAllocation::Explicit(review, approvals) => {
                book.plan_allocation_with_driver(&review, digest, approvals, &capability)??
            }
        };
        if args.switch("--dry-run") {
            return emit_post_plan(out, &book, &ctx.files, args, &plan, &capability);
        }
        let posted = book.commit_plan(plan, &capability)??;
        out.at_book(&book)?;
        return emit_posted(out, posted, "Allocation", false, None, None);
    }

    if review_mode && dry_run {
        return Err(usage(
            "cannot combine --review-out/--review-only with --dry-run",
            "export the review first, or omit --review-out/--review-only to rehearse a PostPlan with --dry-run",
        ));
    }
    let path = args.require("--intent", "allocation.json (or - for stdin)")?;
    for op in [fa_policy::Op::Read, fa_policy::Op::Post] {
        fa_policy::require(&capability, op, "posting an allocation")
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    if !review_mode && !dry_run {
        if capability.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        fa_policy::admit_direct_write(&capability)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    ctx.books.admit_current_before_input(args, &capability)?;
    let text = ctx.files.read_text(path)?;
    let doc = parse_json(path, &text)?;
    let mut book = ctx
        .books
        .open_admitted(args, |book| admit_allocation(book, who, &capability))?;
    let book_ctx = book.context().clone();
    let source_code = req_str(&doc, "source", "allocation intent")?;
    let source_vid = account_vid(book_ctx.book_id, source_code);
    let date_s = req_str(&doc, "effective_date", "allocation intent")?;
    let effective_date = DateDay::parse(date_s).map_err(|e| {
        usage(
            format!("effective_date `{date_s}`: {e:?}"),
            "effective_date: \"YYYY-MM-DD\"",
        )
    })?;
    let effective_period = doc
        .get("effective_period")
        .and_then(Json::as_str)
        .map(|c| PeriodRef {
            calendar: book_ctx.calendar.id.clone(),
            code: c.to_string(),
        });
    let key = req_str(&doc, "idempotency_key", "allocation intent")?;
    let description = doc.get("description").and_then(Json::as_str).unwrap_or("");
    let method = parse_allocation_method(&doc, book_ctx.book_id)?;
    let dimensions = parse_allocation_dimensions(&doc, "allocation intent", book_ctx.book_id)?;

    let source_period = doc
        .get("source_period")
        .and_then(Json::as_str)
        .or_else(|| args.flag("--period"))
        .map(str::to_string);

    if let Some(period) = source_period {
        if doc.get("total").is_some() {
            return Err(usage(
                "supply either `total` (explicit allocation) or `source_period`/`--period` (journal-derived balance allocation), not both",
                "remove `total` to derive the balance from the journal period, or remove `source_period`/`--period`",
            ));
        }
        let unit = match doc.get("unit").and_then(Json::as_str) {
            Some(code) => book_ctx.units.lookup(code).ok_or_else(|| {
                usage(
                    format!("unknown unit `{code}`"),
                    "use a registered unit code such as USD",
                )
            })?,
            None => book.spec()?.base_unit,
        };
        let parsed = parse_allocation_targets(
            &doc,
            book_ctx.book_id,
            method,
            &book_ctx.units,
            unit,
            &dimensions,
        )?;
        let bal_req = BalanceAllocationRequest {
            source: source_vid,
            period: period.clone(),
            unit,
            dimensions,
            method: parsed.method,
            targets: parsed.targets,
            target_cells: parsed.cells,
        };
        let prepared = book.prepare_balance_allocation(&bal_req, &capability)??;
        let driver_ev = prepared.posting().driver_evidence(book_ctx.book_id)?;
        let mut evidence = document::parse_evidence(&doc, args, &mut book)?;
        with_driver_evidence(&mut evidence, driver_ev);
        let template = EntryPayload {
            schema_minor: 0,
            book_id: book_ctx.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ALLOCATION,
            effective_date,
            document_date: None,
            description: book.seal_text(description)?,
            effective_period,
            legs: Vec::new(),
            control: None,
            unit_totals: Vec::new(),
            base_totals: None,
            idempotency_key: key.as_bytes().to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid(fa_model::domain_digest(
                    b"fa:intent:v1",
                    &[&book_ctx.book_id.0, &who.0.to_le_bytes(), key.as_bytes()],
                )),
                intent_kind: 1,
            },
            principal_ref: who,
            session_ref: None,
            evidence,
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let review = BalanceAllocationReview::new(&prepared, template).map_err(|e| {
            usage(
                format!("cannot build balance allocation review: {e}"),
                "check the allocation targets and template fields",
            )
        })?;
        let review_digest = review
            .digest()
            .map_err(|e| Fail::Internal(format!("balance allocation review digest: {e}")))?;
        let proposal_digest = review
            .review()
            .proposal_digest()
            .map_err(|e| Fail::Internal(format!("balance allocation proposal digest: {e}")))?;
        let bytes = review
            .canonical_bytes()
            .map_err(|e| Fail::Internal(format!("balance allocation review bytes: {e}")))?;
        if review_mode {
            return emit_allocation_reviewed(
                out,
                &book,
                &ctx.files,
                args,
                "balance",
                source_code,
                Some(&period),
                Some(review.source_digest()),
                review.review().posting(),
                review.review().proposal(),
                review_digest,
                proposal_digest,
                driver_ev.document_oid,
                &bytes,
            );
        }
        let approvals = args
            .flag_all("--approval")
            .iter()
            .map(|v| {
                Ok(fa_model::ApprovalRef {
                    approval_vid: parse_vid(v, "--approval")?,
                    approved_digest: proposal_digest,
                })
            })
            .collect::<Result<Vec<_>, Fail>>()?;
        let plan = book.plan_balance_allocation_with_driver(
            &review,
            review_digest,
            approvals,
            &capability,
        )??;
        if args.switch("--dry-run") {
            return emit_post_plan(out, &book, &ctx.files, args, &plan, &capability);
        }
        let posted = book.commit_plan(plan, &capability)??;
        out.at_book(&book)?;
        emit_posted(out, posted, "Allocation", false, None, None)
    } else {
        let total_s = req_str(
            &doc,
            "total",
            "explicit allocation intent (or supply source_period/--period)",
        )?;
        let total = Amount::parse(total_s, &book_ctx.units).map_err(|e| {
            usage(
                format!("total `{total_s}`: {e:?}"),
                "total: \"100.00 USD\" (positive amount in a registered unit)",
            )
        })?;
        let source_side = match req_str(&doc, "source_side", "explicit allocation intent")? {
            "debit" | "dr" | "Debit" => Side::Debit,
            "credit" | "cr" | "Credit" => Side::Credit,
            other => {
                return Err(usage(
                    format!("source_side `{other}`"),
                    "source_side: debit|credit (the side posted to the source account)",
                ));
            }
        };
        let parsed = parse_allocation_targets(
            &doc,
            book_ctx.book_id,
            method,
            &book_ctx.units,
            total.unit,
            &dimensions,
        )?;
        let posting = AllocationPosting {
            source: source_vid,
            source_side,
            dimensions,
            target_cells: parsed.cells,
            request: AllocationRequest {
                total,
                method: parsed.method,
                targets: parsed.targets,
            },
        };
        // Compute before importing any durable driver or evidence. In
        // particular, a well-formed progressive schedule may not cover the
        // requested total; that refusal must leave the book unchanged.
        posting.request.execute().map_err(|error| {
            usage(
                format!("cannot compute allocation: {error}"),
                "check that the selected law and complete allocation basis cover the total",
            )
        })?;
        let driver_ev = posting.driver_evidence(book_ctx.book_id)?;
        let mut evidence = document::parse_evidence(&doc, args, &mut book)?;
        with_driver_evidence(&mut evidence, driver_ev);
        let template = EntryPayload {
            schema_minor: 0,
            book_id: book_ctx.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ALLOCATION,
            effective_date,
            document_date: None,
            description: book.seal_text(description)?,
            effective_period,
            legs: Vec::new(),
            control: None,
            unit_totals: Vec::new(),
            base_totals: None,
            idempotency_key: key.as_bytes().to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid(fa_model::domain_digest(
                    b"fa:intent:v1",
                    &[&book_ctx.book_id.0, &who.0.to_le_bytes(), key.as_bytes()],
                )),
                intent_kind: 1,
            },
            principal_ref: who,
            session_ref: None,
            evidence,
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let review = AllocationReview::new(posting, template).map_err(|e| {
            usage(
                format!("cannot build allocation review: {e}"),
                "check the allocation total, source_side, and targets",
            )
        })?;
        let review_digest = review
            .digest()
            .map_err(|e| Fail::Internal(format!("allocation review digest: {e}")))?;
        let proposal_digest = review
            .proposal_digest()
            .map_err(|e| Fail::Internal(format!("allocation proposal digest: {e}")))?;
        let bytes = review
            .canonical_bytes()
            .map_err(|e| Fail::Internal(format!("allocation review bytes: {e}")))?;
        if review_mode {
            return emit_allocation_reviewed(
                out,
                &book,
                &ctx.files,
                args,
                "explicit",
                source_code,
                None,
                None,
                review.posting(),
                review.proposal(),
                review_digest,
                proposal_digest,
                driver_ev.document_oid,
                &bytes,
            );
        }
        let approvals = args
            .flag_all("--approval")
            .iter()
            .map(|v| {
                Ok(fa_model::ApprovalRef {
                    approval_vid: parse_vid(v, "--approval")?,
                    approved_digest: proposal_digest,
                })
            })
            .collect::<Result<Vec<_>, Fail>>()?;
        let plan =
            book.plan_allocation_with_driver(&review, review_digest, approvals, &capability)??;
        if args.switch("--dry-run") {
            return emit_post_plan(out, &book, &ctx.files, args, &plan, &capability);
        }
        let posted = book.commit_plan(plan, &capability)??;
        out.at_book(&book)?;
        emit_posted(out, posted, "Allocation", false, None, None)
    }
}

fn parse_settlement_targets(item: &Json, what: &str) -> Result<Vec<(VId, u16)>, Fail> {
    let arr = item.get("targets").and_then(Json::as_arr).ok_or_else(|| {
        usage(
            format!("{what}: missing `targets` array"),
            "targets: [{\"entry\": \"<32-hex-vid>\", \"ordinal\": 0}]",
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, t) in arr.iter().enumerate() {
        let twhat = format!("{what}.targets[{i}]");
        let vid_s = req_str(t, "entry", &twhat)?;
        let vid = parse_vid(vid_s, &format!("{twhat}.entry"))?;
        let ordinal = match t.get("ordinal") {
            Some(Json::Int(n)) => u16::try_from(*n).map_err(|_| {
                usage(
                    format!("{twhat}: ordinal {n} is out of u16 range"),
                    "ordinal: 0-based leg index on the target entry",
                )
            })?,
            None => 0,
            _ => {
                return Err(usage(
                    format!("{twhat}: ordinal must be a non-negative integer"),
                    "ordinal: 0",
                ));
            }
        };
        out.push((vid, ordinal));
    }
    Ok(out)
}

fn parse_payment_leg(item: &Json, what: &str) -> Result<u16, Fail> {
    match item.get("payment_leg") {
        Some(Json::Int(n)) => u16::try_from(*n).map_err(|_| {
            usage(
                format!("{what}: payment_leg {n} is out of u16 range"),
                "payment_leg: 0-based index of the applying leg in `legs`",
            )
        }),
        _ => Err(usage(
            format!("{what}: missing integer `payment_leg`"),
            "payment_leg: 0 (the 0-based index of the applying leg in `legs`)",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_settlement_reviewed(
    out: &Out,
    book: &Book,
    files: &Files,
    args: &Args,
    kind: &str,
    known_at: CommitSeq,
    proposal: &EntryPayload,
    applications: Vec<Json>,
    review_digest: [u8; 32],
    proposal_digest: [u8; 32],
    bytes: &[u8],
) -> Result<(), Fail> {
    if let Some(path) = args.flag("--review-out") {
        write_review_file(files, path, bytes)?;
    }
    out.at_book(book)?;
    out.known_at(known_at);
    let (legs, human_legs) = render_proposal_legs(book, proposal)?;
    let review_hex = hex(&review_digest);
    let proposal_hex = hex(&proposal_digest);
    let encoded = hex(bytes);
    let human = format!(
        "Reviewed {kind} settlement at sequence {}\nReview digest: {review_hex}\nProposal digest: {proposal_hex}\n{}",
        known_at.0,
        human_legs.join("\n")
    );
    out.event(
        "settlement_reviewed",
        vec![
            ("kind", s(kind)),
            ("known_at", Json::Int(i128::from(known_at.0))),
            ("review_digest", s(review_hex)),
            ("proposal_digest", s(proposal_hex)),
            ("applications", Json::Arr(applications)),
            ("legs", Json::Arr(legs)),
            ("bytes", s(encoded)),
            ("file", args.flag("--review-out").map_or(Json::Null, s)),
        ],
        &human,
    );
    Ok(())
}

fn settle_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    check_post_planning_options(args)?;
    let sub = args.positional.get(1).map(String::as_str);
    if let Some(other) = sub.filter(|s| *s != "approve") {
        return Err(usage(
            format!("`fa settle` has no subcommand `{other}`"),
            "fa settle --intent <file.json|->, fa settle --review <file|-|hex> [--digest <64-hex>], or fa settle approve --review <file|-|hex> --digest <64-hex>",
        ));
    }
    if sub == Some("approve") || args.switch("--approve") {
        if args.flag("--intent").is_some()
            || args.flag("--review-out").is_some()
            || args.switch("--review-only")
            || args.switch("--dry-run")
        {
            return Err(usage(
                "settle approve takes only --review <file|-|hex> and --digest <64-hex>",
                "fa settle approve --review <file|-|hex> --digest <review_digest>",
            ));
        }
        let review_arg = args.require("--review", "<file|-|hex>")?;
        let digest_text = args.require("--digest", "<64-hex review_digest>")?;
        let digest = parse_digest(digest_text, "--digest")?;
        let preflight_cap = ctx.capability(args, &["read", "approve"])?;
        for op in [fa_policy::Op::Read, fa_policy::Op::Approve] {
            fa_policy::require(&preflight_cap, op, "approving a settlement review")
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        if preflight_cap.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        fa_policy::admit_direct_write(&preflight_cap)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        ctx.books.admit_current_before_input(args, &preflight_cap)?;
        let bytes = read_review_bytes(&ctx.files, review_arg, ctx.out.is_bound())?;
        return approve_settlement_review_bytes(ctx, args, &bytes, digest);
    }

    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    let out = &ctx.out;
    let dry_run = args.switch("--dry-run");
    let review_mode = args.flag("--review-out").is_some() || args.switch("--review-only");

    if let Some(review_arg) = args.flag("--review") {
        if args.flag("--intent").is_some()
            || args.flag("--review-out").is_some()
            || args.switch("--review-only")
        {
            return Err(usage(
                "--review cannot be combined with --intent, --review-out, or --review-only",
                "fa settle --review <file|-|hex> [--digest <64-hex>] [--approval <vid>]... [--dry-run]",
            ));
        }
        let expected_digest = args
            .flag("--digest")
            .map(|t| parse_digest(t, "--digest"))
            .transpose()?;
        for op in [fa_policy::Op::Read, fa_policy::Op::Post] {
            fa_policy::require(&capability, op, "restoring a settlement review")
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        if !dry_run {
            if capability.profile() == fa_policy::Profile::Agent {
                return Err(Fail::Refusal(fa_journal::policy::refusal(
                    &fa_policy::Denial::AgentOnTrunk,
                )));
            }
            fa_policy::admit_direct_write(&capability)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        ctx.books.admit_current_before_input(args, &capability)?;
        let bytes = read_review_bytes(&ctx.files, review_arg, out.is_bound())?;
        enum RestoredSettlement {
            Group(
                Box<SettlementGroupReview>,
                Vec<fa_model::ApprovalRef>,
                String,
            ),
            Single(Box<SettlementReview>, Vec<fa_model::ApprovalRef>, String),
        }
        let mut restored = None;
        let mut book = ctx.books.open_admitted(args, |book| {
            book.read_scope(who, &capability)??;
            restored = Some(if bytes.starts_with(b"FA-SETTLEMENT-GROUP-REVIEW\0") {
                let review = SettlementGroupReview::decode(&bytes).map_err(|e| {
                    usage(
                        format!("invalid settlement group review: {e}"),
                        "supply the unchanged review exported by `fa settle --review-out`",
                    )
                })?;
                if let Some(expected) = expected_digest {
                    let actual = review.digest().map_err(|e| {
                        usage(
                            format!("invalid settlement group review: {e}"),
                            "supply an unchanged review",
                        )
                    })?;
                    if actual != expected {
                        return Err(Refusal::new(
                            fa_journal::refusal::code::PLAN_INVALIDATED,
                            exit::CONFLICT,
                            "settlement group review digest does not match --digest",
                            "fa:settlement-group-review:v1; plan §5.7 / §10.4",
                            "supply the unchanged review and its matching --digest",
                        )
                        .into());
                    }
                }
                let prop_digest = review.proposal().proposal_digest().map_err(|e| {
                    usage(
                        format!("invalid settlement proposal: {e}"),
                        "supply an unchanged review",
                    )
                })?;
                let approvals = args
                    .flag_all("--approval")
                    .iter()
                    .map(|v| {
                        Ok(fa_model::ApprovalRef {
                            approval_vid: parse_vid(v, "--approval")?,
                            approved_digest: prop_digest,
                        })
                    })
                    .collect::<Result<Vec<_>, Fail>>()?;
                let class_name = review
                    .proposal()
                    .class
                    .name()
                    .unwrap_or("Original")
                    .to_string();
                RestoredSettlement::Group(Box::new(review), approvals, class_name)
            } else {
                let review = SettlementReview::decode(&bytes).map_err(|e| {
                    usage(
                        format!("invalid settlement review: {e}"),
                        "supply the unchanged review exported by `fa settle --review-out`",
                    )
                })?;
                if let Some(expected) = expected_digest {
                    let actual = review.digest().map_err(|e| {
                        usage(
                            format!("invalid settlement review: {e}"),
                            "supply an unchanged review",
                        )
                    })?;
                    if actual != expected {
                        return Err(Refusal::new(
                            fa_journal::refusal::code::PLAN_INVALIDATED,
                            exit::CONFLICT,
                            "settlement review digest does not match --digest",
                            "fa:settlement-review:v1; plan §5.7 / §10.4",
                            "supply the unchanged review and its matching --digest",
                        )
                        .into());
                    }
                }
                let prop_digest = review.proposal().proposal_digest().map_err(|e| {
                    usage(
                        format!("invalid settlement proposal: {e}"),
                        "supply an unchanged review",
                    )
                })?;
                let approvals = args
                    .flag_all("--approval")
                    .iter()
                    .map(|v| {
                        Ok(fa_model::ApprovalRef {
                            approval_vid: parse_vid(v, "--approval")?,
                            approved_digest: prop_digest,
                        })
                    })
                    .collect::<Result<Vec<_>, Fail>>()?;
                let class_name = review
                    .proposal()
                    .class
                    .name()
                    .unwrap_or("Original")
                    .to_string();
                RestoredSettlement::Single(Box::new(review), approvals, class_name)
            });
            Ok(())
        })?;
        let restored = restored
            .ok_or_else(|| Fail::Internal("restored settlement review is missing".into()))?;
        let (plan, class_name) = match restored {
            RestoredSettlement::Group(review, approvals, class_name) => {
                let group_plan =
                    book.plan_settlement_group_review(&review, approvals, &capability)??;
                (group_plan.into_post_plan(), class_name)
            }
            RestoredSettlement::Single(review, approvals, class_name) => {
                let single_plan =
                    book.plan_settlement_review(&review, approvals, &capability)??;
                (single_plan.into_post_plan(), class_name)
            }
        };
        if args.switch("--dry-run") {
            return emit_post_plan(out, &book, &ctx.files, args, &plan, &capability);
        }
        let posted = book.commit_plan(plan, &capability)??;
        out.at_book(&book)?;
        return emit_posted(out, posted, &class_name, false, None, None);
    }

    if review_mode && dry_run {
        return Err(usage(
            "cannot combine --review-out/--review-only with --dry-run",
            "export the review first, or omit --review-out/--review-only to rehearse a PostPlan with --dry-run",
        ));
    }
    let path = args.require("--intent", "settlement.json (or - for stdin)")?;
    for op in [fa_policy::Op::Read, fa_policy::Op::Post] {
        fa_policy::require(&capability, op, "posting a settlement")
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    if !review_mode && !dry_run {
        if capability.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        fa_policy::admit_direct_write(&capability)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    ctx.books.admit_current_before_input(args, &capability)?;
    let text = ctx.files.read_text(path)?;
    let doc = parse_json(path, &text)?;
    let Json::Obj(fields) = &doc else {
        return Err(usage(
            "settlement intent must be a JSON object",
            "fa settle --help",
        ));
    };

    let carrying_group = crate::fx::is_carrying_group(&doc);
    let base_fields: Vec<(String, Json)> = fields
        .iter()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "payment_leg" | "targets" | "payments" | "applications"
            ) && !(carrying_group && k == "fx")
        })
        .cloned()
        .collect();
    let base_doc = Json::Obj(base_fields);

    let mut book = ctx.books.open_admitted(args, |book| {
        if carrying_group {
            crate::fx::admit_intent_sources(book, &capability, &doc)?;
        } else {
            book.read_scope(who, &capability)??;
        }
        Ok(())
    })?;
    let proposal =
        build_proposal_from_intent(out, &mut book, args, &base_doc, who, capability.clone())?;
    let class_name = proposal.class.name().unwrap_or("Original").to_string();
    let accounts: std::collections::BTreeMap<_, _> =
        book.accounts()?.into_iter().map(|a| (a.vid, a)).collect();

    if let Some(payments_val) = doc.get("payments").or_else(|| doc.get("applications")) {
        if doc.get("payment_leg").is_some() || doc.get("targets").is_some() {
            return Err(usage(
                "supply either `payments` (multi-leg group) or `payment_leg` + `targets` (single-leg), not both",
                "put each leg selection inside `payments: [{\"payment_leg\": 0, \"targets\": [...]}]`",
            ));
        }
        let payments_arr = payments_val.as_arr().ok_or_else(|| {
            usage(
                "`payments` must be an array of leg selections",
                "payments: [{\"payment_leg\": 0, \"targets\": [{\"entry\": \"<vid>\", \"ordinal\": 0}]}]",
            )
        })?;
        let mut payments = Vec::with_capacity(payments_arr.len());
        for (i, p) in payments_arr.iter().enumerate() {
            let what = format!("payments[{i}]");
            let payment_leg = parse_payment_leg(p, &what)?;
            let targets = parse_settlement_targets(p, &what)?;
            payments.push(SettlementLegSelection {
                payment_leg,
                targets,
            });
        }
        let req = SettlementGroupRequest { proposal, payments };
        let prepared = crate::fx::prepare_group_intent(&mut book, &capability, &doc, req)?;
        if review_mode {
            let review = prepared.export_review().map_err(|e| {
                usage(
                    format!("cannot export settlement group review: {e}"),
                    "check the settlement group proposal and targets",
                )
            })?;
            let review_digest = review
                .digest()
                .map_err(|e| Fail::Internal(format!("settlement group review digest: {e}")))?;
            let proposal_digest = review
                .proposal()
                .proposal_digest()
                .map_err(|e| Fail::Internal(format!("settlement group proposal digest: {e}")))?;
            let bytes = review
                .canonical_bytes()
                .map_err(|e| Fail::Internal(format!("settlement group review bytes: {e}")))?;
            let apps = review
                .allocations()
                .iter()
                .map(|part| {
                    let code = accounts
                        .get(&part.allocation.request.account)
                        .map_or("?", |a| a.code.as_str());
                    let unapplied = render_amount(
                        Amount::new(
                            fa_money::UnitId(part.allocation.request.unit_id),
                            part.allocation.unapplied,
                        ),
                        &book.context().units,
                    )?;
                    Ok(obj(vec![
                        ("payment_leg", Json::Int(i128::from(part.payment_leg))),
                        ("account", s(code)),
                        (
                            "applied_count",
                            Json::Int(part.allocation.allocations.len() as i128),
                        ),
                        ("unapplied", s(unapplied)),
                    ]))
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            return emit_settlement_reviewed(
                out,
                &book,
                &ctx.files,
                args,
                "group",
                review.known_at(),
                review.proposal(),
                apps,
                review_digest,
                proposal_digest,
                &bytes,
            );
        }
        let prop_digest = prepared
            .proposal()
            .proposal_digest()
            .map_err(|e| Fail::Internal(format!("settlement group proposal digest: {e}")))?;
        let approvals = args
            .flag_all("--approval")
            .iter()
            .map(|v| {
                Ok(fa_model::ApprovalRef {
                    approval_vid: parse_vid(v, "--approval")?,
                    approved_digest: prop_digest,
                })
            })
            .collect::<Result<Vec<_>, Fail>>()?;
        let plan = book
            .plan_prepared_settlement_group(prepared, approvals, &capability)??
            .into_post_plan();
        if args.switch("--dry-run") {
            return emit_post_plan(out, &book, &ctx.files, args, &plan, &capability);
        }
        let posted = book.commit_plan(plan, &capability)??;
        out.at_book(&book)?;
        emit_posted(out, posted, &class_name, false, None, None)
    } else {
        let payment_leg = parse_payment_leg(&doc, "settlement intent")?;
        let targets = parse_settlement_targets(&doc, "settlement intent")?;
        let req = SettlementPostRequest {
            proposal,
            payment_leg,
            targets,
        };
        let prepared = book.prepare_settlement(req, &capability)??;
        if review_mode {
            let review = prepared.export_review().map_err(|e| {
                usage(
                    format!("cannot export settlement review: {e}"),
                    "check the settlement proposal and targets",
                )
            })?;
            let review_digest = review
                .digest()
                .map_err(|e| Fail::Internal(format!("settlement review digest: {e}")))?;
            let proposal_digest = review
                .proposal()
                .proposal_digest()
                .map_err(|e| Fail::Internal(format!("settlement proposal digest: {e}")))?;
            let bytes = review
                .canonical_bytes()
                .map_err(|e| Fail::Internal(format!("settlement review bytes: {e}")))?;
            let alloc = review.allocation();
            let code = accounts
                .get(&alloc.request.account)
                .map_or("?", |a| a.code.as_str());
            let unapplied = render_amount(
                Amount::new(fa_money::UnitId(alloc.request.unit_id), alloc.unapplied),
                &book.context().units,
            )?;
            let apps = vec![obj(vec![
                ("payment_leg", Json::Int(i128::from(review.payment_leg()))),
                ("account", s(code)),
                ("applied_count", Json::Int(alloc.allocations.len() as i128)),
                ("unapplied", s(unapplied)),
            ])];
            return emit_settlement_reviewed(
                out,
                &book,
                &ctx.files,
                args,
                "single",
                alloc.known_at,
                review.proposal(),
                apps,
                review_digest,
                proposal_digest,
                &bytes,
            );
        }
        let prop_digest = prepared
            .proposal()
            .proposal_digest()
            .map_err(|e| Fail::Internal(format!("settlement proposal digest: {e}")))?;
        let approvals = args
            .flag_all("--approval")
            .iter()
            .map(|v| {
                Ok(fa_model::ApprovalRef {
                    approval_vid: parse_vid(v, "--approval")?,
                    approved_digest: prop_digest,
                })
            })
            .collect::<Result<Vec<_>, Fail>>()?;
        let plan = book
            .plan_prepared_settlement(prepared, approvals, &capability)??
            .into_post_plan();
        if args.switch("--dry-run") {
            return emit_post_plan(out, &book, &ctx.files, args, &plan, &capability);
        }
        let posted = book.commit_plan(plan, &capability)??;
        out.at_book(&book)?;
        emit_posted(out, posted, &class_name, false, None, None)
    }
}

// ---------------------------------------------------------------------------
// tb / verify / registers / entry
// ---------------------------------------------------------------------------

/// The envelope's effective selector for a period selection (plan §4.8).
pub(crate) fn periods_selector(periods: &[String]) -> String {
    match periods {
        [] => "all".to_string(),
        [one] => format!("period:{one}"),
        many => format!("periods:{}", many.join(",")),
    }
}

pub(crate) fn time_selection_json(time: &fa::InstantSelection) -> Json {
    let resolution = &time.resolution;
    let tick = |tick: &fa_time::TimeObservation, entry: VId| {
        obj(vec![
            ("entry", s(format!("{:032x}", entry.0))),
            ("recorded_at", Json::Int(i128::from(tick.recorded_at))),
            (
                "observed_utc_ns",
                Json::Int(i128::from(tick.observed_utc_ns)),
            ),
            ("source", Json::Int(i128::from(tick.source))),
            ("monotonic_ok", Json::Bool(tick.monotonic_ok)),
        ])
    };
    obj(vec![
        (
            "requested_instant",
            s(fa_time::UtcInstant::from_unix_ns(resolution.requested_utc_ns).to_string()),
        ),
        (
            "requested_utc_ns",
            Json::Int(i128::from(resolution.requested_utc_ns)),
        ),
        ("frontier", Json::Int(i128::from(resolution.frontier))),
        (
            "resolved_seq",
            Json::Int(i128::from(resolution.resolved_seq)),
        ),
        ("precision", s(resolution.precision_grade())),
        ("source_grade", s(resolution.source_grade())),
        ("lower", tick(&resolution.lower, time.lower_entry)),
        (
            "upper",
            resolution
                .upper
                .as_ref()
                .zip(time.upper_entry)
                .map_or(Json::Null, |(observation, entry)| tick(observation, entry)),
        ),
    ])
}

/// Parse and resolve a known-at selector. An instant records its evidence
/// beside the resolved sequence; missing evidence is never a HEAD fallback.
pub(crate) fn known_at_flag(
    args: &Args,
    book: &Book,
    out: &Out,
) -> Result<(Option<CommitSeq>, Option<u64>), Fail> {
    let flag = if args.flag("--known-at").is_some() {
        "--known-at"
    } else {
        "--as-known-at"
    };
    if args.flag_all("--as-known-at").len() + args.flag_all("--known-at").len() > 1 {
        return Err(usage(
            format!("{flag} may be supplied only once; --known-at and --as-known-at are aliases"),
            format!("{flag} HEAD, <u64 commit sequence>, or <RFC3339 instant>"),
        ));
    }
    match args.flag(flag) {
        None | Some("HEAD") => Ok((None, None)),
        Some(value) if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
            let sequence = value.parse::<u64>().map_err(|_| {
                usage(
                    format!("{flag} commit sequence exceeds u64"),
                    format!("{flag} HEAD or an existing unsigned commit sequence"),
                )
            })?;
            Ok((Some(CommitSeq(sequence)), None))
        }
        Some(value) => {
            let instant = fa_time::UtcInstant::parse(value).map_err(|error| {
                usage(
                    format!("invalid {flag} selector: {error}"),
                    format!("{flag} HEAD, <u64 commit sequence>, or 2026-03-15T00:00:00Z"),
                )
            })?;
            let time = book.resolve_known_at_instant(instant.unix_ns())??;
            out.time_selection(Some(&time));
            Ok((
                Some(CommitSeq(time.resolution.resolved_seq)),
                Some(instant.unix_ns()),
            ))
        }
    }
}

/// Resolve an authorized read's recorded coordinate. Resolving an instant
/// currently reads TimeEvidence at the head, so scoped tokens must use an
/// explicit sequence until that lookup itself has a bounded read API.
pub(crate) fn known_at_read_flag(
    args: &Args,
    book: &Book,
    out: &Out,
    capability: &Capability,
) -> Result<(Option<CommitSeq>, Option<u64>), Fail> {
    if let Some(value) = args
        .flag("--known-at")
        .or_else(|| args.flag("--as-known-at"))
        && value != "HEAD"
        && !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        admit_whole_book_read(book, capability, &[], "resolving a known-at instant")?;
    }
    known_at_flag(args, book, out)
}

/// Refuse an explicit `known_at` beyond the pre-`AccessEvent` book head,
/// matching `fa::subledger::admitted_at`'s `STRUCTURE` refusal (`exit 2`).
/// Call only after capability admission so an unauthorized caller never
/// observes `book.head()`.
pub(crate) fn reject_future_whole_book_prefix(
    book: &Book,
    known_at: Option<CommitSeq>,
) -> Result<(), Fail> {
    if let Some(seq) = known_at {
        let head = book.head()?;
        if seq > head {
            return Err(Fail::Refusal(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::exit::USAGE,
                format!("known-at {} is beyond the book head {}", seq.0, head.0),
                "plan §7.5 (recorded/effective report coordinates)",
                "select a retained known-at frontier at or before the book head",
            )));
        }
    }
    Ok(())
}

/// Refuse an explicit `known_at` beyond the pre-`AccessEvent` book head for
/// functional-currency reports and register verification, matching
/// `prepare_functional_report`'s `STATEMENT_INVALID` refusal (`exit 3`).
pub(crate) fn reject_future_functional_prefix(
    book: &Book,
    known_at: Option<CommitSeq>,
) -> Result<(), Fail> {
    if let Some(seq) = known_at {
        let head = book.head()?;
        if seq > head {
            return Err(Fail::Refusal(fa_journal::Refusal::new(
                fa::statements::STATEMENT_INVALID,
                fa_journal::exit::REFUSAL,
                format!(
                    "functional report known-at {} is beyond book head {}",
                    seq.0, head.0
                ),
                "plan §12.1 / FA-INV-04 mapping-partition (exact statement over the journal)",
                "select balance-sheet or income-statement with an existing period; correct the named mapping or input and recompute from the journal without adding a balancing entry",
            )));
        }
    }
    Ok(())
}

const TB_VIEW_EXAMPLE: &str = "fa tb --period FY2026-P03 --as-originally-reported | --as-issued-to <audience> | --as-reported-in C:<oid>";

pub(crate) fn selected_periods(args: &Args, book: &Book) -> Result<Vec<String>, Fail> {
    selected_periods_with(args, |year| {
        Ok(book
            .periods()?
            .into_iter()
            .filter(|period| period.fiscal_year == year)
            .map(|period| period.code)
            .collect())
    })
}

pub(crate) fn selected_periods_at(
    args: &Args,
    book: &mut BookRef<'_>,
    principal: VId,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Result<Vec<String>, Fail> {
    selected_periods_with(args, |year| {
        let definitions = book
            .context()
            .calendar
            .periods_for_year(year)
            .map_err(|error| {
                usage(
                    format!("cannot resolve fiscal year {year}: {error}"),
                    "select a valid fiscal year",
                )
            })?;
        let codes: Vec<_> = definitions
            .iter()
            .map(|period| period.code.as_str())
            .collect();
        let scope = book.read_scope(principal, capability)??;
        // Admit the complete requested year before looking up which slots
        // had actually been declared at the selected prefix.
        let at = scope.admit_periods(&codes, known_at)??;
        if known_at.is_some() && scope.admit_whole_book(Some(at))?.is_ok() {
            book.prepare_report_history(principal, capability, Some(at))??;
        }
        let scope = book.read_scope(principal, capability)??;
        let mut declared = Vec::new();
        for code in codes {
            if scope.period_at(code, Some(at))??.is_some() {
                declared.push(code.to_string());
            }
        }
        Ok(declared)
    })
}

fn selected_periods_with(
    args: &Args,
    expand_year: impl FnOnce(i32) -> Result<Vec<String>, Fail>,
) -> Result<Vec<String>, Fail> {
    if args.flag_all("--fiscal-year").len() > 1
        || (args.flag("--fiscal-year").is_some() && args.flag("--period").is_some())
    {
        return Err(usage(
            "select repeated --period values or one --fiscal-year, not both",
            "--period FY2026-P03 (repeatable) or --fiscal-year 2026",
        ));
    }
    let mut periods: Vec<String> = args
        .flag_all("--period")
        .iter()
        .map(|p| (*p).to_string())
        .collect();
    if let Some(fy) = args.flag("--fiscal-year") {
        let fy: i32 = fy
            .parse()
            .map_err(|_| usage("--fiscal-year must be a year", "--fiscal-year 2026"))?;
        periods.extend(expand_year(fy)?);
    }
    if periods.is_empty() {
        return Err(usage(
            "no periods selected",
            "--period FY2026-P03 (repeatable) or --fiscal-year 2026",
        ));
    }
    periods.sort();
    periods.dedup();
    Ok(periods)
}

/// An account's net movement, debits minus credits, in checked arithmetic.
/// Both are journal folds, so a result outside the exact amount range is a
/// foundation defect in the fold (exit 5), never a value to wrap or saturate.
fn tb_net(code: &str, debits: i128, credits: i128) -> Result<i128, Fail> {
    debits.checked_sub(credits).ok_or_else(|| {
        Fail::Internal(format!(
            "account {code}: debits {debits} minus credits {credits} is outside the exact amount range; nothing was written, and `fa doctor --json` checks the book and its derived state"
        ))
    })
}

/// Admit current whole-book Read, Produce and direct-write authority before a
/// certifying command observes book metadata or writes any host output.
pub(crate) fn admit_direct_certification(
    book: &Book,
    capability: &Capability,
    purpose: &str,
) -> Result<(), Fail> {
    book.read_scope(capability.holder(), capability)??;
    fa_policy::require(capability, fa_policy::Op::Produce, purpose)
        .and_then(|()| fa_policy::admit_direct_write(capability))
        .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))
}

/// Complete report families admit their native input closure before loading
/// history, including Produce when their existing retention contract needs it.
pub(crate) fn prepare_certificate_history(
    book: &mut Book,
    capability: &Capability,
    additional_ops: &[fa_policy::Op],
    known_at: Option<CommitSeq>,
) -> Result<(), Fail> {
    if additional_ops.contains(&fa_policy::Op::Produce) {
        admit_direct_certification(book, capability, "certifying and retaining a report")?;
    }
    admit_whole_book_read(
        book,
        capability,
        additional_ops,
        "certifying and retaining a report",
    )?;
    book.prepare_report_history(capability.holder(), capability, known_at)??;
    Ok(())
}

/// Preparing native report history requires Read; retaining a resulting
/// certificate separately requires Produce.
/// Full history can be loaded only by a current whole-book reader. A scoped
/// caller keeps the existing evaluation path without loading additional data;
/// this adapter does not manufacture a scoped native-history capability.
pub(crate) fn prepare_native_certificate_history(
    book: &mut Book,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Result<(), Fail> {
    fa_policy::admit_read(capability, capability.holder(), book.context().book_id)
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.admit_current(capability)??;
    if fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None).is_ok() {
        book.prepare_report_history(capability.holder(), capability, known_at)??;
    }
    Ok(())
}

pub(crate) fn tb_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    // A dimension-filtered report is its own literal fold
    // (fa-ficc); it refuses the flags of every other mode.
    if args.flag("--dimension").is_some() {
        return crate::dimension::tb(ctx, args);
    }
    const RENDER_EXAMPLE: &str = "fa tb --period FY2026-P03 --render pdf --out trial-balance.pdf";
    let render = render_request(args, RENDER_EXAMPLE)?;
    if render.is_some()
        && (args.switch("--summary")
            || args.switch("--functional")
            || args.flag("--branch").is_some())
    {
        return Err(usage(
            "--render renders a trunk trial balance of native leaf accounts; it does not combine with --summary, --functional or --branch",
            RENDER_EXAMPLE,
        ));
    }
    if args.switch("--functional") {
        return crate::fx::functional_tb(ctx, args);
    }
    if args.positional.len() != 1 {
        return Err(usage("unexpected trial-balance argument", "fa tb --help"));
    }
    if args.flag_all("--as-of").len() > 1 {
        return Err(usage("--as-of may be supplied only once", "fa tb --help"));
    }
    if args.flag_all("--certificate-out").len() > 1 {
        return Err(usage(
            "--certificate-out may be supplied only once",
            "fa tb --help",
        ));
    }
    if !args.flag_all("--root").is_empty() && !args.switch("--summary") {
        return Err(usage(
            "--root requires --summary",
            "fa tb --period <code> --summary --root <code> --json",
        ));
    }
    let view = crate::issuance::reported_view(args, TB_VIEW_EXAMPLE)?;
    let as_of_day = if let Some(date) = args.flag("--as-of") {
        if args.flag("--period").is_some()
            || args.flag("--fiscal-year").is_some()
            || args.switch("--activity")
        {
            return Err(usage(
                "--as-of cannot be combined with --period, --fiscal-year or --activity",
                "fa tb --as-of 2026-03-15 --book <dir>",
            ));
        }
        Some(DateDay::parse(date).map_err(|e| {
            usage(
                format!("{e}; --as-of requires a civil date; instant selectors are unsupported"),
                "--as-of YYYY-MM-DD",
            )
        })?)
    } else {
        if args.flag_all("--fiscal-year").len() > 1
            || (args.flag("--fiscal-year").is_some() && args.flag("--period").is_some())
        {
            return Err(usage(
                "select repeated --period values or one --fiscal-year, not both",
                "--period FY2026-P03 (repeatable) or --fiscal-year 2026",
            ));
        }
        if let Some(fy) = args.flag("--fiscal-year")
            && fy.parse::<i32>().is_err()
        {
            return Err(usage("--fiscal-year must be a year", "--fiscal-year 2026"));
        }
        if args.flag("--fiscal-year").is_none() && args.flag_all("--period").is_empty() {
            let _ = ctx.books.locate(args)?;
            return Err(usage(
                "no periods selected",
                "--period FY2026-P03 (repeatable) or --fiscal-year 2026",
            ));
        }
        None
    };
    let who = ctx.principal(args);
    let retain_certificate = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let summary_cap = if args.switch("--summary") {
        let ops: &[&str] = if retain_certificate {
            &["read", "produce"]
        } else {
            &["read"]
        };
        Some(ctx.capability(args, ops)?)
    } else {
        None
    };
    let certify_cap = if !args.switch("--summary") && retain_certificate {
        Some(ctx.capability(args, &["read", "produce"])?)
    } else {
        None
    };
    // A native trial balance, plain or certified, is read under the
    // session's capability: admitted before the book is observed, and its
    // selection judged against the scope caveats before any query is
    // constructed (doctrine 8, fa-0x0); a caveat refuses, never filters. A
    // head read also loads its register window under it (fa-715).
    let read_cap = match &certify_cap {
        Some(capability) => capability.clone(),
        None => ctx.capability(args, &["read"])?,
    };
    let out = &ctx.out;
    let is_scenario_branch = args
        .flag("--branch")
        .is_some_and(|branch| branch != "trunk");
    // Account-subtree capabilities serve certified and uncertified period
    // activity over their projected account reach without loading unrelated
    // entries (plan §14.2, FA-INV-10.whole-entry, bead fa-0x0.1). Stock reads,
    // summaries, branches, restatement views, and document renders keep their
    // existing whole-book fail-closed gates.
    if read_cap.accounts().is_some()
        && args.switch("--activity")
        && !args.switch("--summary")
        && !is_scenario_branch
        && view.is_none()
        && render.is_none()
        && as_of_day.is_none()
    {
        return tb_scoped_activity_cmd(ctx, args, who, &read_cap, certify_cap.as_ref());
    }
    let mut resolved_coordinate = None;
    // A trial balance stamps its admitted report prefix. Opening at HEAD
    // would expose that frontier in refusals and discard resolved TimeEvidence.
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if let Some(capability) = summary_cap.as_ref() {
            // A summary retains the whole underlying leaf fold even when
            // --root selects fewer displayed groups. Certification and branch
            // materialization require current whole-book reach.
            if retain_certificate {
                admit_direct_certification(
                    book,
                    capability,
                    "certifying and retaining a summary trial balance",
                )?;
            } else {
                book.read_scope(who, capability)??;
            }
            let known_at = if retain_certificate || is_scenario_branch {
                None
            } else {
                let coordinate = known_at_read_flag(args, book, out, capability)?;
                resolved_coordinate = Some(coordinate);
                coordinate.0
            };
            book.prepare_report_history(who, capability, known_at)??;
        } else if let Some(capability) = certify_cap.as_ref() {
            admit_direct_certification(
                book,
                capability,
                "certifying and retaining a trial balance",
            )?;
            if !is_scenario_branch {
                let coordinate = known_at_read_flag(args, book, out, capability)?;
                resolved_coordinate = Some(coordinate);
            }
            prepare_native_certificate_history(book, capability, None)?;
        } else {
            let scope = book.read_scope(who, &read_cap)??;
            if !is_scenario_branch {
                let coordinate = known_at_read_flag(args, book, out, &read_cap)?;
                if let Some(day) = as_of_day {
                    scope.admit_as_of(day, coordinate.0)??;
                } else if let Some(fy) = args.flag("--fiscal-year") {
                    let year: i32 = fy
                        .parse()
                        .map_err(|_| usage("--fiscal-year must be a year", "--fiscal-year 2026"))?;
                    let definitions =
                        book.context()
                            .calendar
                            .periods_for_year(year)
                            .map_err(|error| {
                                usage(
                                    format!("cannot resolve fiscal year {year}: {error}"),
                                    "select a valid fiscal year",
                                )
                            })?;
                    let codes: Vec<String> = definitions.into_iter().map(|p| p.code).collect();
                    let selection = if args.switch("--activity") {
                        TrialBalanceSelection::Activity(codes)
                    } else {
                        TrialBalanceSelection::Periods(codes)
                    };
                    scope.admit_report(&selection.into(), coordinate.0)??;
                } else {
                    let mut periods: Vec<String> = args
                        .flag_all("--period")
                        .iter()
                        .map(|p| (*p).to_string())
                        .collect();
                    periods.sort();
                    periods.dedup();
                    let selection = if args.switch("--activity") {
                        TrialBalanceSelection::Activity(periods)
                    } else {
                        TrialBalanceSelection::Periods(periods)
                    };
                    scope.admit_report(&selection.into(), coordinate.0)??;
                }
                resolved_coordinate = Some(coordinate);
            }
        }
        Ok(())
    })?;
    let (mut known_at, requested_utc_ns) = match resolved_coordinate {
        Some(coordinate) => coordinate,
        None => known_at_read_flag(args, &book, out, &read_cap)?,
    };
    if let Some(seq) = known_at {
        out.at_prefix(&book, seq);
    }
    let selection = if let Some(day) = as_of_day {
        TrialBalanceSelection::AsOf(day)
    } else {
        let periods = selected_periods_at(args, &mut book, who, &read_cap, known_at)?;
        if args.switch("--activity") {
            TrialBalanceSelection::Activity(periods)
        } else {
            TrialBalanceSelection::Periods(periods)
        }
    };
    // Plan §7.4: a restatement view pins the period's known-at: as
    // originally reported (its first StatementIssuance, else its first Lock;
    // never HEAD, never a Close), as issued to an audience, or as reported in
    // a retained statement certificate.
    if let Some(view) = &view {
        let period = match &selection {
            TrialBalanceSelection::Periods(periods) | TrialBalanceSelection::Activity(periods)
                if periods.len() == 1 =>
            {
                periods[0].clone()
            }
            _ => {
                return Err(usage(
                    "a restatement view reads one period as it was reported; select exactly one --period",
                    TB_VIEW_EXAMPLE,
                ));
            }
        };
        // The period's scope is judged before its issuances, transitions or
        // certificate are read; the pinned coordinate is judged again before
        // the fold.
        book.read_scope(who, &read_cap)??
            .admit_report(&selection.clone().into(), known_at)??;
        known_at = Some(crate::issuance::reported_known_at(
            &book, &read_cap, view, &period,
        )?);
    }
    if let Some(capability) = summary_cap {
        book.prepare_report_history(who, &capability, known_at)??;
        if retain_certificate && requested_utc_ns.is_some() {
            if let Some(at) = known_at {
                // The selector is admitted. Keep its evidence beside the
                // sequence the caller can use to request a certificate.
                out.at_prefix(&book, at);
            }
            return Err(usage(
                "summary certificates bind a recorded sequence; instant-resolution evidence is not part of this certificate format",
                format!(
                    "use --as-known-at {} to certify this resolved summary",
                    known_at.map_or(0, |seq| seq.0)
                ),
            ));
        }
        let roots: Vec<VId> = args
            .flag_all("--root")
            .into_iter()
            .flat_map(|r| r.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|code| account_vid(book.context().book_id, code))
            .collect();
        let scope = if roots.is_empty() {
            SummaryScope::AllRoots
        } else {
            SummaryScope::Selected(roots)
        };
        let request = SummaryRequest {
            selection: selection.clone(),
            scope,
            known_at,
        };
        if retain_certificate {
            let certified = book.certify_summary_trial_balance(who, &capability, &request)??;
            out.at_prefix(&book, certified.report.source.known_at);
            let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
            let (bytes, retained) = notary::retain_report_artifact(
                &mut book,
                &ctx.files,
                args,
                &artifact,
                &capability,
            )?;
            let digest = hex(artifact.digest());
            render_summary_trial_balance(out, &book, &certified.report, &selection, Some(&digest))?;
            notary::emit_report_artifact(
                out,
                args,
                &artifact,
                "fa:summary-trial-balance:v1",
                &bytes,
                &retained,
            );
            return Ok(());
        }
        let summary = book.summary_trial_balance(who, &capability, &request)??;
        out.at_prefix(&book, summary.source.known_at);
        return render_summary_trial_balance(out, &book, &summary, &selection, None);
    }
    let admitted_at = book
        .read_scope(who, &read_cap)??
        .admit_report(&selection.clone().into(), known_at)??;
    out.at_prefix(&book, admitted_at);
    let (tb, certificate, served) = if let Some(capability) = certify_cap.as_ref() {
        book.prepare_native_certificate_history(capability, known_at)?;
        let certified = match requested_utc_ns {
            Some(instant) => {
                book.certify_trial_balance_at_instant(selection.clone(), instant)??
            }
            None => book.certify_trial_balance(selection.clone(), known_at)??,
        };
        out.time_selection(certified.certificate.time_selection.as_ref());
        (certified.report, Some(certified.certificate), None)
    } else {
        // An admitted read is answered from maintained registers plus the
        // exact tail when they can serve its selected prefix, and says how
        // it was served (fa-715, plan §17). Loading the head window is only
        // preparation; historical reads use their own retained state.
        // Every read below rechecks its admitted scope before inspecting the
        // register window and reports its actual maintained or literal basis.
        let preparation_refusal = if known_at.is_none() {
            match &selection {
                TrialBalanceSelection::AsOf(day) => {
                    book.prepare_as_of_head_read(who, &read_cap, *day)?
                }
                _ => book.prepare_head_reads(who, &read_cap)?,
            }
            .err()
        } else {
            None
        };
        let scope = book.read_scope(who, &read_cap)??;
        let (report, served) = match &selection {
            TrialBalanceSelection::AsOf(day) => {
                scope.balance_as_of_served(*day, Some(admitted_at))??
            }
            TrialBalanceSelection::Periods(periods) => {
                scope.trial_balance_served_at(periods, Some(admitted_at))??
            }
            TrialBalanceSelection::Activity(periods) => {
                scope.period_activity_served_at(periods, Some(admitted_at))??
            }
        };
        let served = match (served, preparation_refusal) {
            (fa_registers::Served::Literal(_), Some(refusal)) => {
                fa_registers::Served::Literal(format!(
                    "this capability cannot load the register window ({}: {}); the read folds the journal",
                    refusal.code, refusal.message
                ))
            }
            (served, _) => served,
        };
        (report, None, Some(served))
    };
    validate_trial_balance_units(&tb, &book.context().units)?;
    // A requested document is rendered (a missing clock tick refused) and
    // written before a certificate is retained or the report emitted.
    let rendering = render
        .as_ref()
        .map(|request| {
            let rendering =
                render_trial_balance_document(&book, &ctx.files, &tb, &selection, request)?;
            write_rendering(&ctx.files, request, &rendering)?;
            Ok::<_, Fail>(rendering)
        })
        .transpose()?;
    let retained = certificate
        .as_ref()
        .zip(certify_cap.as_ref())
        .map(|(certificate, cap)| {
            notary::retain_report_certificate(&mut book, &ctx.files, args, certificate, cap)
        })
        .transpose()?;
    let digest = certificate
        .as_ref()
        .map(|certificate| hex(&certificate.digest));
    render_trial_balance(
        out,
        &book,
        &tb,
        &selection,
        digest.as_deref(),
        served.as_ref(),
    )?;
    if let (Some(certificate), Some((bytes, retained))) = (certificate.as_ref(), retained) {
        notary::emit_report_certificate(out, args, certificate, &bytes, &retained);
    }
    if let (Some(request), Some(rendering)) = (render.as_ref(), rendering) {
        emit_rendering(out, request, rendering);
    }
    Ok(())
}

fn tb_scoped_activity_cmd(
    ctx: &mut Ctx<'_>,
    args: &Args,
    who: VId,
    read_cap: &Capability,
    certify_cap: Option<&Capability>,
) -> Result<(), Fail> {
    let flag = if args.flag("--known-at").is_some() {
        "--known-at"
    } else {
        "--as-known-at"
    };
    if args.flag_all("--as-known-at").len() + args.flag_all("--known-at").len() > 1 {
        return Err(usage(
            format!("{flag} may be supplied only once; --known-at and --as-known-at are aliases"),
            format!("{flag} HEAD or <u64 commit sequence>"),
        ));
    }
    let (known_at, requested_instant) = match args.flag(flag) {
        None | Some("HEAD") => (None, false),
        Some(value) if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
            let sequence = value.parse::<u64>().map_err(|_| {
                usage(
                    format!("{flag} commit sequence exceeds u64"),
                    format!("{flag} HEAD or an existing unsigned commit sequence"),
                )
            })?;
            (Some(CommitSeq(sequence)), false)
        }
        Some(value) => {
            fa_time::UtcInstant::parse(value).map_err(|error| {
                usage(
                    format!("invalid {flag} selector: {error}"),
                    format!("{flag} HEAD or <u64 commit sequence>"),
                )
            })?;
            (None, true)
        }
    };
    let files = &ctx.files;
    let mut computed: Option<(
        fa_registers::ScopedPeriodActivity,
        Option<fa::ScopedPeriodActivityCertificate>,
    )> = None;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if requested_instant {
            let active_cap = certify_cap.unwrap_or(read_cap);
            fa_policy::admit_read(active_cap, who, book.context().book_id)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            book.admit_current(active_cap)??;
            let denial = fa_policy::reach(active_cap, &fa_policy::Reach::whole_book(true), None)
                .err()
                .unwrap_or_else(|| fa_policy::denial::Denial::OutOfScope {
                    caveat: "accounts",
                    value: "resolving a known-at instant requires whole-book authority".into(),
                });
            return Err(Fail::Refusal(fa_journal::policy::refusal(&denial)));
        }
        let periods = if let Some(fy) = args.flag("--fiscal-year") {
            let year: i32 = fy
                .parse()
                .map_err(|_| usage("--fiscal-year must be a year", "--fiscal-year 2026"))?;
            book.context()
                .calendar
                .periods_for_year(year)
                .map_err(|error| {
                    usage(
                        format!("cannot resolve fiscal year {year}: {error}"),
                        "select a valid fiscal year",
                    )
                })?
                .into_iter()
                .map(|p| p.code)
                .collect()
        } else {
            let mut periods: Vec<String> = args
                .flag_all("--period")
                .iter()
                .map(|p| (*p).to_string())
                .collect();
            periods.sort();
            periods.dedup();
            periods
        };
        if let Some(cap) = certify_cap {
            let certified = book.certify_scoped_period_activity(who, cap, &periods, known_at)??;
            if let Some(path) = args.flag("--certificate-out") {
                if path.is_empty() || path == "-" {
                    return Err(usage(
                        "--certificate-out names a new file; - is not an output file",
                        "use --certify to receive the complete certificate as hex on stdout",
                    ));
                }
                let target = files.resolve(path);
                if std::fs::symlink_metadata(&target).is_ok() {
                    return Err(usage(
                        format!("certificate output {path} already exists"),
                        "choose a new --certificate-out path; an existing file is never overwritten",
                    ));
                }
                if !target
                    .parent()
                    .is_some_and(|dir| dir.as_os_str().is_empty() || dir.is_dir())
                {
                    return Err(usage(
                        format!("the directory of certificate output {path} does not exist"),
                        "create the directory first, or choose a --certificate-out path in an existing one",
                    ));
                }
            }
            computed = Some((certified.report, Some(certified.certificate)));
        } else {
            let report = book.scoped_period_activity(who, read_cap, &periods, known_at)??;
            computed = Some((report, None));
        }
        Ok(())
    })?;
    let Some((report, certificate)) = computed else {
        return Err(Fail::Internal(
            "admitted scoped period-activity read produced no report".into(),
        ));
    };
    ctx.out.at_prefix(&book, report.subtree.known_at);
    if let (Some(cert), Some(cap)) = (certificate, certify_cap) {
        let (bytes, retained) = notary::retain_scoped_period_activity_certificate(
            &mut book, &ctx.files, args, &cert, cap,
        )?;
        let digest = hex(&cert.digest);
        render_scoped_trial_balance(
            &ctx.out,
            &book,
            &report,
            &cert.scope_commitment,
            Some(&digest),
        )?;
        notary::emit_scoped_period_activity_certificate(&ctx.out, args, &cert, &bytes, &retained);
    } else {
        let visible_accounts = report.subtree.account_vids();
        let scope_commitment = fa::scoped_activity::compute_scope_commitment(
            book.context().book_id,
            report.subtree.known_at,
            report.subtree.chart_epoch,
            &report.trial_balance.periods,
            &report.subtree.roots,
            &visible_accounts,
            &report.subtree.subtree_digest,
        )?;
        render_scoped_trial_balance(&ctx.out, &book, &report, &scope_commitment, None)?;
    }
    Ok(())
}

/// A trunk trial balance (stock, activity or as-of) as a rendered document
/// (fa-cet): one table per native unit, each row an account's debits,
/// credits and net, exactly as `fa tb` reports them.
fn render_trial_balance_document(
    book: &Book,
    files: &Files,
    tb: &fa_registers::TrialBalance,
    selection: &TrialBalanceSelection,
    request: &RenderRequest<'_>,
) -> Result<Rendering, Fail> {
    let specs = unit_format_specs(
        &book.context().units,
        tb.rows
            .iter()
            .map(|row| row.unit_id)
            .chain(tb.unit_totals.keys().copied()),
    )?;
    if specs.is_empty() {
        return Err(usage(
            "the trial balance has no rows, so there is no document to render",
            "post entries first, or read it without --render",
        ));
    }
    let effective_label = match selection {
        TrialBalanceSelection::AsOf(day) => format!("as of {}", day.render()),
        TrialBalanceSelection::Activity(periods) => format!("activity {}", periods.join(", ")),
        TrialBalanceSelection::Periods(periods) => match tb.effective_through {
            Some(day) => format!("{} (through {})", periods.join(", "), day.render()),
            None => periods.join(", "),
        },
    };
    let input = fa::TrialBalanceIrInput {
        book_id: book.context().book_id,
        branch_id: Id128::TRUNK,
        known_at: tb.known_at.0,
        effective_label,
        activity_only: tb.activity,
        rows: tb
            .rows
            .iter()
            .map(|row| fa::TrialBalanceIrRow {
                account_code: row.code.clone(),
                account_name: row.name.clone(),
                unit_id: row.unit_id,
                debits: row.debits,
                credits: row.credits,
            })
            .collect(),
    };
    let ir = fa::render_trial_balance_ir(&input, &specs)
        .map_err(|e| Fail::Internal(format!("trial balance IR: {e}")))?;
    render_ir(book, files, request, &ir)
}

pub(crate) fn render_summary_trial_balance(
    out: &Out,
    book: &Book,
    summary: &fa::SummaryTrialBalance,
    selection: &TrialBalanceSelection,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let units = &book.context().units;
    validate_trial_balance_units(&summary.source, units)?;
    let periods: &[String] = match selection {
        TrialBalanceSelection::Periods(periods) | TrialBalanceSelection::Activity(periods) => {
            periods
        }
        TrialBalanceSelection::AsOf(_) => &[],
    };
    out.known_at(summary.source.known_at);
    out.effective(match selection {
        TrialBalanceSelection::AsOf(date) => format!("as-of:{date}"),
        _ => periods_selector(periods),
    });
    let render = |unit: u32, m: i128| render_amount(Amount::new(fa_money::UnitId(unit), m), units);
    let groups: Vec<Json> = summary
        .groups
        .iter()
        .map(|g| {
            let rows: Vec<Json> = g
                .rows
                .iter()
                .map(|r| {
                    Ok(obj(vec![
                        ("code", s(&r.code)),
                        ("name", s(&r.name)),
                        ("type", s(r.account_type.name().unwrap_or("?"))),
                        ("debits", s(render(r.unit_id, r.debits)?)),
                        ("credits", s(render(r.unit_id, r.credits)?)),
                        (
                            "net",
                            s(render(r.unit_id, tb_net(&r.code, r.debits, r.credits)?)?),
                        ),
                        ("debits_pending", s(render(r.unit_id, r.debits_pending)?)),
                        ("credits_pending", s(render(r.unit_id, r.credits_pending)?)),
                    ]))
                })
                .collect::<Result<_, Fail>>()?;
            Ok(obj(vec![
                ("code", s(&g.account.code)),
                ("name", s(&g.account.name)),
                (
                    "type",
                    s(AccountType(g.account.account_type).name().unwrap_or("?")),
                ),
                ("leaf", Json::Bool(g.account.is_leaf)),
                (
                    "leaves",
                    Json::Arr(g.leaves.iter().map(|l| s(&l.code)).collect()),
                ),
                ("rows", Json::Arr(rows)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    let pending_totals: Vec<Json> = summary
        .pending_unit_totals
        .iter()
        .map(|(u, (d, c))| {
            Ok(obj(vec![
                (
                    "unit",
                    s(registered_unit_code(fa_money::UnitId(*u), units)?),
                ),
                ("debits_pending", s(render(*u, *d)?)),
                ("credits_pending", s(render(*u, *c)?)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    let totals: Vec<Json> = summary
        .unit_totals
        .iter()
        .map(|(u, (d, c))| {
            Ok(obj(vec![
                (
                    "unit",
                    s(registered_unit_code(fa_money::UnitId(*u), units)?),
                ),
                ("debits", s(render(*u, *d)?)),
                ("credits", s(render(*u, *c)?)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    let uncovered: Vec<Json> = summary
        .uncovered_leaves
        .iter()
        .map(|l| s(&l.code))
        .collect();
    out.event_with_certificate(
        "summary_trial_balance",
        vec![
            ("periods", Json::Arr(periods.iter().map(s).collect())),
            ("known_at", Json::Int(i128::from(summary.source.known_at.0))),
            (
                "effective_through",
                summary
                    .source
                    .effective_through
                    .map_or(Json::Null, |d| s(d.render())),
            ),
            ("activity", Json::Bool(summary.source.activity)),
            (
                "mode",
                s(if summary.source.activity {
                    "activity"
                } else {
                    "stock"
                }),
            ),
            ("complete", Json::Bool(summary.is_complete())),
            ("balanced", Json::Bool(summary.is_complete_and_balanced())),
            ("groups", Json::Arr(groups)),
            ("uncovered_leaves", Json::Arr(uncovered)),
            ("unit_totals", Json::Arr(totals)),
            ("pending_unit_totals", Json::Arr(pending_totals)),
        ],
        &format!(
            "summary trial balance · {} group(s) · complete={} · balanced={}",
            summary.groups.len(),
            summary.is_complete(),
            summary.is_complete_and_balanced()
        ),
        certificate,
    );
    Ok(())
}

/// `fa statement lint --definition <name> [--as-known-at HEAD|<seq>]`: does
/// the definition partition the chart a statement folds at that frontier
/// (plan §12.1, FA-INV-04)? Findings are data (`clean`), never a refusal.
fn statement_lint(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa statement lint --definition us_gaap_small_company_balance_sheet [--as-known-at <seq>] --json";
    for flag in [
        "--for",
        "--compare",
        "--before",
        "--after",
        "--max-publications",
        "--certificate-out",
        "--branch",
        "--before-certificate",
        "--after-certificate",
        "--from-diff",
        "--certificate",
        "--issued-to",
        "--document",
        "--key",
        "--date",
        "--plan",
        "--approval",
        "--render",
        "--out",
    ] {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!("{flag} does not apply to `fa statement lint`, which reads the chart"),
                EXAMPLE,
            ));
        }
    }
    for switch in ["--certify", "--as-originally-reported", "--dry-run"] {
        if args.switch(switch) {
            return Err(usage(
                format!("{switch} does not apply to `fa statement lint`"),
                EXAMPLE,
            ));
        }
    }
    if args.flag_all("--definition").len() != 1 {
        return Err(usage(
            format!(
                "statement lint takes exactly one --definition: {}",
                fa::statements::LINTABLE_DEFINITIONS.join(", ")
            ),
            EXAMPLE,
        ));
    }
    let definition = args.require("--definition", "the definition to lint")?;
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let mut admitted_at = None;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(who, &cap)??;
        let (requested, _) = known_at_read_flag(args, book, &ctx.out, &cap)?;
        let at = scope.admit_whole_book(requested)??;
        if let Some(seq) = requested
            && seq > book.head()?
        {
            return Err(Fail::Refusal(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::exit::USAGE,
                "chart history cannot select a future recorded sequence",
                "plan §4.3 (journaled chart history)",
                "select an existing recorded sequence",
            )));
        }
        admitted_at = Some(at);
        Ok(())
    })?;
    let at =
        admitted_at.ok_or_else(|| Fail::Internal("statement lint known-at is missing".into()))?;
    let report = book.lint_statement(definition, at, &cap)??;
    ctx.out.at_prefix(&book, at);
    render_statement_lint(ctx, &report, at)
}

pub(crate) fn render_statement_lint(
    ctx: &mut Ctx<'_>,
    report: &fa::StatementLintReport,
    at: CommitSeq,
) -> Result<(), Fail> {
    let definition = &report.definition_name;
    let strings = |items: &[String]| Json::Arr(items.iter().map(s).collect());
    let clean = report.is_clean();
    let human = if clean {
        format!(
            "{definition} partitions the chart at {}: {} covered leaves, each mapped once",
            at.0, report.covered_leaf_count
        )
    } else {
        format!(
            "{definition} does not partition the chart at {}: {} unmapped, {} multiply mapped, {} unknown, {} summary, {} outside coverage",
            at.0,
            report.unmapped_leaves.len(),
            report.multiply_mapped_leaves.len(),
            report.unknown_referenced_codes.len(),
            report.summary_referenced_codes.len(),
            report.outside_coverage_codes.len()
        )
    };
    ctx.out.event(
        "statement_lint",
        vec![
            ("definition", s(&report.definition_name)),
            ("version", Json::Int(i128::from(report.definition_version))),
            ("definition_digest", s(hex(&report.definition_digest.0))),
            ("known_at", Json::Int(i128::from(at.0))),
            ("clean", Json::Bool(clean)),
            (
                "covered_leaves",
                Json::Int(i128::from(report.covered_leaf_count)),
            ),
            (
                "mapped_leaves",
                Json::Int(i128::from(report.mapped_leaf_count)),
            ),
            ("unmapped_leaves", strings(&report.unmapped_leaves)),
            (
                "multiply_mapped_leaves",
                Json::Arr(
                    report
                        .multiply_mapped_leaves
                        .iter()
                        .map(|(account, lines)| {
                            obj(vec![("account", s(account)), ("lines", strings(lines))])
                        })
                        .collect(),
                ),
            ),
            ("unknown_codes", strings(&report.unknown_referenced_codes)),
            ("summary_codes", strings(&report.summary_referenced_codes)),
            (
                "outside_coverage_codes",
                strings(&report.outside_coverage_codes),
            ),
            ("empty_lines", strings(&report.empty_account_lines)),
            (
                "mappings",
                Json::Arr(
                    report
                        .mappings
                        .iter()
                        .map(|(account, line)| {
                            obj(vec![("account", s(account)), ("line", s(line))])
                        })
                        .collect(),
                ),
            ),
            (
                "report_digest",
                s(hex(&report
                    .digest()
                    .map_err(|e| Fail::Internal(format!("statement lint digest: {e}")))?
                    .0)),
            ),
        ],
        &human,
    );
    Ok(())
}

pub(crate) fn statement_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if let Some(flag) = ["--expect", "--request-out"]
        .into_iter()
        .find(|flag| args.flag(flag).is_some())
        && !(args.positional.get(1).is_some_and(|name| name == "diff")
            && (args.flag("--before-certificate").is_some()
                || args.flag("--after-certificate").is_some()))
    {
        return Err(usage(
            format!("{flag} applies to a comparison of two saved equity statements"),
            "fa statement diff --before-certificate C:<before> --after-certificate C:<after> --expect '<equity-roll-forward-diff JSON>' [--request-out <new-file>] [--certify]",
        ));
    }
    if args.positional.len() == 2
        && (matches!(
            args.positional[1].as_str(),
            "template" | "define" | "activate" | "custom"
        ) || (args.positional[1] == "lint" && args.flag("--file").is_some()))
    {
        return crate::custom_statement::command(ctx, args);
    }
    if args.positional.len() == 2
        && args.positional[1] == "trace"
        && args.flag("--from-diff").is_none()
        && args.flag("--before-certificate").is_none()
        && args.flag("--after-certificate").is_none()
        && args
            .flag("--definition")
            .is_some_and(|name| StatementDefinition::embedded(name).is_err())
    {
        return crate::custom_statement::trace(ctx, args);
    }
    if args.flag("--file").is_some()
        || args.flag("--scale-digits").is_some()
        || args.flag("--residual-line").is_some()
        || args.flag("--residual-label").is_some()
    {
        return Err(usage(
            "custom-definition options require statement define, activate, lint --file, or custom",
            "fa statement custom --definition <name> --for <period>",
        ));
    }
    if args.positional.len() != 2 {
        return Err(usage(
            "statement needs a registered definition name, diff|trace, or issue|issuances",
            "fa statement balance-sheet|income-statement --for <period> [--compare <period>] --json",
        ));
    }
    let functional = args.switch("--functional");
    if functional
        && matches!(
            args.positional[1].as_str(),
            "issue" | "issuances" | "lint" | "regulatory" | "equity-roll-forward"
        )
    {
        return Err(usage(
            "--functional selects a balance sheet, income statement, statement diff or publication trace; issue a retained functional certificate with statement issue --certificate, and use --branch draft:<name>|scenario:<name> for an uncertified statement review",
            "fa statement balance-sheet --functional --for <period> [--branch draft:<name>|scenario:<name>]",
        ));
    }
    // Statement issuance (plan §12.5, bead fa-wrrw).
    match args.positional[1].as_str() {
        "issue" => return crate::issuance::issue(ctx, args),
        "issuances" => return crate::issuance::issuances(ctx, args),
        "lint" => return statement_lint(ctx, args),
        "regulatory" => return crate::regulatory::statement_regulatory(ctx, args),
        "equity-roll-forward" => return statement_equity_roll_forward(ctx, args),
        _ => {}
    }
    if let Some(flag) = crate::issuance::ISSUE_ONLY
        .iter()
        .find(|flag| crate::issuance::present(args, flag))
    {
        return Err(usage(
            format!("{flag} applies only to `fa statement issue`, never to a statement report"),
            "fa statement issue --certificate C:<oid> --issued-to <audience> --dry-run --json",
        ));
    }
    for flag in [
        "--for",
        "--compare",
        "--definition",
        "--before",
        "--after",
        "--max-publications",
        "--certificate-out",
        "--before-certificate",
        "--after-certificate",
        "--from-diff",
        "--expect",
        "--request-out",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("{flag} may be supplied only once"),
                "fa statement balance-sheet --for FY2026-P03 --compare FY2026-P02 --json",
            ));
        }
    }
    const RENDER_EXAMPLE: &str =
        "fa statement balance-sheet --for FY2026-P03 --render pdf --out balance-sheet.pdf";
    let render = render_request(args, RENDER_EXAMPLE)?;
    let presentation = presentation_request(args)?;
    let from_certificates = ["--before-certificate", "--after-certificate", "--from-diff"]
        .iter()
        .any(|flag| args.flag(flag).is_some());
    if render.is_some()
        && (from_certificates || matches!(args.positional[1].as_str(), "diff" | "trace"))
    {
        return Err(usage(
            "--render renders one statement; a diff or trace is not rendered",
            RENDER_EXAMPLE,
        ));
    }
    if presentation.is_some()
        && (from_certificates || matches!(args.positional[1].as_str(), "diff" | "trace"))
    {
        return Err(usage(
            "--present-in presents one statement report; a diff, trace or certificate comparison is not presented",
            PRESENT_EXAMPLE,
        ));
    }
    if from_certificates {
        return statement_from_certificates(ctx, args);
    }
    let period = args.require("--for", "<period>, for example FY2026-P03")?;
    if period.is_empty() || args.flag("--compare").is_some_and(str::is_empty) {
        return Err(usage(
            "statement period codes must not be empty",
            "--for FY2026-P03 [--compare FY2026-P02]",
        ));
    }
    let mode = args.positional[1].as_str();
    if matches!(mode, "diff" | "trace") {
        if args.flag("--known-at").is_some()
            || args.flag("--as-known-at").is_some()
            || crate::issuance::view_flag(args).is_some()
        {
            return Err(usage(
                "statement diff and trace select two frontiers with --before and --after; --known-at, --as-known-at and the restatement views (--as-originally-reported, --as-issued-to, --as-reported-in, --as-currently-stated) do not select this workflow",
                "fa statement diff --definition balance-sheet --for <period> --before <seq> --after <seq> --json",
            ));
        }
        if mode == "diff" && args.flag("--max-publications").is_some() {
            return Err(usage(
                "--max-publications bounds a statement trace, not a two-frontier diff",
                "use statement trace with --max-publications, or omit that flag for statement diff",
            ));
        }
        let def_name = args.require("--definition", "balance-sheet|income-statement")?;
        let definition = StatementDefinition::embedded(def_name).map_err(|error| {
            usage(
                format!("statement definition: {error}"),
                "fa statement diff --definition balance-sheet --for <period> --before <seq> --json",
            )
        })?;
        let before_raw = args.require("--before", "<seq>")?;
        let before = CommitSeq(before_raw.parse::<u64>().map_err(|_| {
            usage(
                "--before must be a recorded CommitSeq integer",
                "--before 1",
            )
        })?);
        let after = match args.flag("--after") {
            None | Some("HEAD") => None,
            Some(raw) => Some(CommitSeq(raw.parse::<u64>().map_err(|_| {
                usage(
                    "--after must be HEAD or a recorded CommitSeq integer",
                    "--after HEAD",
                )
            })?)),
        };
        let selection = StatementSelection {
            definition,
            periods: vec![period.to_string()],
            comparative: args
                .flag("--compare")
                .into_iter()
                .map(String::from)
                .collect(),
        };
        let who = ctx.principal(args);
        let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
        let capability = ctx.capability(
            args,
            if certify {
                &["read", "produce"]
            } else {
                &["read"]
            },
        )?;
        let mut book = ctx.books.open_admitted(args, |book| {
            prepare_certificate_history(
                book,
                &capability,
                if certify {
                    &[fa_policy::Op::Produce]
                } else {
                    &[]
                },
                Some(before),
            )?;
            let head = book.head()?;
            let resolved_after = after.unwrap_or(head);
            if before > resolved_after || resolved_after > head {
                return Err(Fail::Refusal(fa_journal::Refusal::new(
                    fa::statements::STATEMENT_INVALID,
                    exit::REFUSAL,
                    "comparison needs before <= after <= observed book head",
                    "plan §8.3 / §12.5 (same statement question at two recorded frontiers)",
                    "use the same book, branch, definition, periods, valuation basis and units on both sides, with before <= after; compare policy or presentation changes separately",
                )));
            }
            Ok(())
        })?;
        let comparison = StatementDiffRequest {
            selection,
            before,
            after,
        };
        if mode == "diff" {
            if certify {
                let certified = if functional {
                    book.certify_functional_statement_diff(who, &capability, &comparison)??
                } else {
                    book.certify_statement_diff(who, &capability, &comparison)??
                };
                return emit_certified_statement_diff(
                    &ctx.out,
                    &ctx.files,
                    args,
                    &mut book,
                    &capability,
                    &certified,
                );
            }
            let diff = if functional {
                book.functional_statement_diff(who, &capability, &comparison)??
            } else {
                book.statement_diff(who, &capability, &comparison)??
            };
            return render_statement_diff(&ctx.out, &book, &diff, None);
        }
        let request = StatementTraceRequest {
            comparison,
            max_publications: max_publications(args)?,
        };
        if certify {
            let certified = if functional {
                book.certify_functional_statement_trace(who, &capability, &request)??
            } else {
                book.certify_statement_trace(who, &capability, &request)??
            };
            return emit_certified_statement_trace(
                &ctx.out,
                &ctx.files,
                args,
                &mut book,
                &capability,
                &certified,
            );
        }
        let trace = if functional {
            book.functional_statement_trace(who, &capability, &request)??
        } else {
            book.statement_trace(who, &capability, &request)??
        };
        return render_statement_trace(&ctx.out, &book, &trace, None);
    }
    let definition = StatementDefinition::embedded(mode).map_err(|error| {
        usage(
            format!("statement definition: {error}"),
            "fa statement balance-sheet|income-statement --for <period> --json",
        )
    })?;
    let mut selection = StatementSelection {
        definition,
        periods: vec![period.to_string()],
        comparative: args
            .flag("--compare")
            .into_iter()
            .map(String::from)
            .collect(),
    };
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let view = crate::issuance::reported_view(
        args,
        "fa statement balance-sheet --for FY2026-P03 --as-originally-reported | --as-issued-to <audience> | --as-reported-in C:<oid>",
    )?;
    let who = ctx.principal(args);
    let capability = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    // Each column's reach is judged against the scope caveats before the
    // book is stamped or any column/transition is read (doctrine 8, fa-0x0),
    // and the pinned coordinate is judged again before the fold.
    let reach = if functional {
        ReportSelection::FunctionalStatement(Box::new(selection.clone()))
    } else {
        ReportSelection::from(selection.clone())
    };
    let is_scenario_branch = args
        .flag("--branch")
        .is_some_and(|branch| branch != "trunk");
    let mut resolved_coordinate = None;
    let mut admitted_seq = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if certify {
            admit_direct_certification(book, &capability, "certifying and retaining a statement")?;
        }
        let scope = book.read_scope(who, &capability)??;
        if !is_scenario_branch {
            let coordinate = known_at_read_flag(args, book, out, &capability)?;
            let seq = scope.admit_report(&reach, coordinate.0)??;
            resolved_coordinate = Some(coordinate);
            admitted_seq = Some(seq);
        }
        if !functional {
            prepare_native_certificate_history(book, &capability, None)?;
        }
        Ok(())
    })?;
    let (mut known_at, requested_utc_ns) = match resolved_coordinate {
        Some(coordinate) => coordinate,
        None => known_at_read_flag(args, &book, &ctx.out, &capability)?,
    };
    if let Some(seq) = admitted_seq {
        ctx.out.at_prefix(&book, seq);
    } else if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    } else {
        ctx.out.at_book(&book)?;
    }
    // Plan §7.4: native views retain their coordinate semantics. Functional
    // issued views replay the saved question and inherit omitted comparatives;
    // selecting an old prefix alone cannot establish the issued valuation basis.
    let mut reported_source = None;
    if let Some(view) = &view {
        book.read_scope(who, &capability)??
            .admit_report(&reach, known_at)??;
        if functional {
            let (at, source) =
                crate::issuance::reported_statement_source(&book, &capability, view, period)?;
            known_at = Some(at);
            if let Some(source) = source {
                let ReportSelection::FunctionalStatement(saved) = &source.selection else {
                    return Err(crate::issuance::functional_statement_mismatch(
                        "the reported certificate is not a built-in functional statement",
                    ));
                };
                if saved.definition.name() != selection.definition.name()
                    || saved.definition.kind() != selection.definition.kind()
                    || args
                        .flag("--definition")
                        .is_some_and(|name| name != saved.definition.name())
                    || saved.periods != selection.periods
                    || args
                        .flag("--compare")
                        .is_some_and(|_| saved.comparative != selection.comparative)
                {
                    return Err(crate::issuance::functional_statement_mismatch(
                        "the requested definition, primary period or comparative differs from the reported functional statement",
                    ));
                }
                selection = (**saved).clone();
                reported_source = Some(source);
            }
        } else {
            known_at = Some(crate::issuance::reported_known_at(
                &book,
                &capability,
                view,
                period,
            )?);
        }
    }
    let reach = if functional {
        ReportSelection::FunctionalStatement(Box::new(selection.clone()))
    } else {
        reach
    };
    book.read_scope(who, &capability)??
        .admit_report(&reach, known_at)??;
    if !functional {
        book.prepare_native_certificate_history(&capability, known_at)?;
    }
    let render_definition = render.as_ref().map(|_| selection.definition.clone());
    let (statement, certificate) = if let Some(source) = reported_source {
        // Retention reuses the issued bytes instead of invoking the fresh
        // certification API, so keep its Produce gate before any rendered
        // document can be written by the shared presentation path.
        if certify {
            fa_policy::require(
                &capability,
                fa_policy::Op::Produce,
                "retaining an issued functional statement certificate",
            )
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        let bytes = source
            .canonical_bytes()
            .map_err(|error| Fail::Internal(format!("reported functional statement: {error}")))?;
        book.replay_report_artifact_for_with_history(
            who,
            &capability,
            &bytes,
            Some(&source.digest),
            fa::ReportArtifactExpectation::AsSupplied,
        )??;
        let fa::ReportOutput::FunctionalStatement(statement) = book.replay_report(&source)?? else {
            return Err(Fail::Internal(
                "reported functional statement returned another family".into(),
            ));
        };
        ctx.out.time_selection(source.time_selection.as_ref());
        (*statement, certify.then_some(source))
    } else if functional && certify {
        let certified = match requested_utc_ns {
            Some(instant) => {
                book.certify_functional_statement_at_instant(who, &capability, selection, instant)??
            }
            None => book.certify_functional_statement(who, &capability, selection, known_at)??,
        };
        ctx.out
            .time_selection(certified.certificate.time_selection.as_ref());
        (certified.statement, Some(certified.certificate))
    } else if functional {
        (
            book.functional_statement(who, &capability, selection, known_at)??,
            None,
        )
    } else if certify {
        let certified = match requested_utc_ns {
            Some(instant) => book.certify_statement_at_instant(selection, instant)??,
            None => book.certify_statement(selection, known_at)??,
        };
        ctx.out
            .time_selection(certified.certificate.time_selection.as_ref());
        (certified.statement, Some(certified.certificate))
    } else {
        (book.statement(selection, known_at)??, None)
    };
    // Render every amount, column and mapping before retaining a certificate
    // or emitting a success. Missing units never become printable fallbacks.
    let rendered = statement_presentation_basis(&statement, &book.context().units, functional)?;
    let presented = presentation
        .map(|request| present_statement(&statement, &book.context().units, request))
        .transpose()?;
    // A requested document is rendered (a missing clock tick refused) and
    // written before a certificate is retained or the report emitted.
    let rendering = match (render.as_ref(), render_definition.as_ref()) {
        (Some(request), Some(definition)) => {
            let specs = unit_format_specs(
                &book.context().units,
                statement.lines.iter().map(|line| line.unit_id),
            )?;
            let mut ir = fa::render_statement_ir(&statement, definition, &specs)
                .map_err(|e| Fail::Internal(format!("statement IR: {e}")))?;
            if let Some(presented) = &presented {
                ir = ir
                    .with_presentation(&presented.units)
                    .map_err(|e| Fail::Internal(format!("presented statement IR: {e}")))?;
            }
            if functional {
                let unit = functional_statement_unit(&statement, &book.context().units)?;
                ir.definition_name
                    .push_str(&format!(" (functional {unit}; retained base amounts)"));
                ir.markdown.push_str(&format!("\nValuation basis: functional currency {unit}, from retained base amounts verified under their original laws.\n"));
            }
            let rendering = render_ir(&book, &ctx.files, request, &ir)?;
            write_rendering(&ctx.files, request, &rendering)?;
            Some(rendering)
        }
        _ => None,
    };
    let retained = certificate
        .as_ref()
        .map(|certificate| {
            notary::retain_report_certificate(&mut book, &ctx.files, args, certificate, &capability)
        })
        .transpose()?;
    let digest = certificate
        .as_ref()
        .map(|certificate| hex(&certificate.digest));
    emit_statement(&ctx.out, &statement, rendered, digest.as_deref());
    if let Some(presented) = presented {
        let (fields, human) = presented.display;
        ctx.out.event("statement_presented", fields, &human);
    }
    if let (Some(certificate), Some((bytes, retained))) = (certificate.as_ref(), retained) {
        notary::emit_report_certificate(&ctx.out, args, certificate, &bytes, &retained);
    }
    if let (Some(request), Some(rendering)) = (render.as_ref(), rendering) {
        emit_rendering(&ctx.out, request, rendering);
    }
    Ok(())
}

const STATEMENT_CERTIFICATES_EXAMPLE: &str = "fa statement diff --before-certificate C:<oid> --after-certificate C:<oid> [--certify] --json, or fa statement trace --from-diff C:<oid> [--max-publications 64] --certify --json";

/// `--max-publications` for a statement trace (default 64); the library
/// refuses a value outside 1..=256.
pub(crate) fn max_publications(args: &Args) -> Result<usize, Fail> {
    args.flag("--max-publications")
        .unwrap_or("64")
        .parse()
        .map_err(|_| {
            usage(
                "--max-publications must be an integer in 1..=256",
                "--max-publications 64",
            )
        })
}

/// Retain a certified statement comparison (after its replay), then render
/// the bridge and its certificate.
pub(crate) fn emit_certified_statement_diff(
    out: &Out,
    files: &Files,
    args: &Args,
    book: &mut Book,
    capability: &Capability,
    certified: &fa::CertifiedStatementDiff,
) -> Result<(), Fail> {
    let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
    let (bytes, retained) =
        notary::retain_report_artifact(book, files, args, &artifact, capability)?;
    render_statement_diff(out, book, &certified.report, Some(&hex(artifact.digest())))?;
    notary::emit_report_artifact(
        out,
        args,
        &artifact,
        certified.certificate.output_format(),
        &bytes,
        &retained,
    );
    Ok(())
}

/// Retain a certified statement trace (after its replay), then render the
/// publications and the trace certificate.
pub(crate) fn emit_certified_statement_trace(
    out: &Out,
    files: &Files,
    args: &Args,
    book: &mut Book,
    capability: &Capability,
    certified: &fa::CertifiedStatementTrace,
) -> Result<(), Fail> {
    let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
    let (bytes, retained) =
        notary::retain_report_artifact(book, files, args, &artifact, capability)?;
    render_statement_trace(out, book, &certified.report, Some(&hex(artifact.digest())))?;
    notary::emit_report_artifact(
        out,
        args,
        &artifact,
        std::str::from_utf8(certified.certificate.output_format())
            .map_err(|error| Fail::Internal(format!("statement trace format: {error}")))?,
        &bytes,
        &retained,
    );
    Ok(())
}

/// The statement a caller says it means (`--for`, `--compare`,
/// `--definition`) must be exactly the one the retained certificates answer.
/// It is checked, never used to re-select; omitting it accepts theirs.
fn statement_question_matches(args: &Args, selection: &fa::ReportSelection) -> Result<(), Fail> {
    let selection = selection.statement_metadata()
        .map_err(|error| Fail::Internal(format!("statement selection metadata: {error}")))?
        .ok_or_else(|| Fail::Refusal(fa_journal::Refusal::new(
            fa::certificate::code::CERTIFICATE_INVALID,
            exit::VERIFICATION,
            "the source certificate does not select a financial statement",
            "plan §8.3 / §13.6 (a statement comparison preserves its source family)",
            "pass two retained native or functional statement certificates of the same definition",
        )))?;
    let definition = selection.definition_name;
    let comparative: Vec<String> = args
        .flag("--compare")
        .into_iter()
        .map(String::from)
        .collect();
    let same_definition = args
        .flag("--definition")
        .is_none_or(|name| name == definition);
    let same_periods = args.flag("--for").is_none_or(|period| {
        selection.periods == [period] && selection.comparative == comparative.as_slice()
    });
    if same_definition && same_periods {
        return Ok(());
    }
    let compared = if selection.comparative.is_empty() {
        "no comparative".to_string()
    } else {
        format!("comparative {}", selection.comparative.join(", "))
    };
    Err(fa_journal::Refusal::new(
        fa::certificate::code::CERTIFICATE_INVALID,
        exit::VERIFICATION,
        format!(
            "the certificates answer {definition} for {} with {compared}, not the statement --for/--compare/--definition name",
            selection.periods.join(", ")
        ),
        "plan §8.3 / §13.6 (a retained comparison answers only the question its sources were certified for)",
        "pass the certificates of the statement you mean, or omit --for, --compare and --definition to accept theirs",
    )
    .into())
}

/// `statement diff --before-certificate --after-certificate` bridges two
/// retained statement certificates; `statement trace --from-diff` attributes a
/// saved comparison to every intermediate publication. Both replay what was
/// retained and keep the original source certificates. Frontiers are never
/// re-selected; a stated --for/--compare/--definition is checked against them.
fn statement_from_certificates(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    for flag in [
        "--before",
        "--after",
        "--known-at",
        "--as-known-at",
        "--branch",
    ] {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!(
                    "{flag} selects a frontier; certificate inputs already fix both frontiers on trunk"
                ),
                STATEMENT_CERTIFICATES_EXAMPLE,
            ));
        }
    }
    if let Some(flag) = crate::issuance::view_flag(args) {
        return Err(usage(
            format!(
                "{flag} selects a frontier; certificate inputs already fix both frontiers on trunk"
            ),
            STATEMENT_CERTIFICATES_EXAMPLE,
        ));
    }
    if args.flag("--compare").is_some() && args.flag("--for").is_none() {
        return Err(usage(
            "--compare names the comparative column of a --for period",
            "--for FY2026-P03 --compare FY2026-P02, or omit both to accept the certificates' own periods",
        ));
    }
    // The statement verb also serves date-, unit-, role- and regulatory-
    // selected families. None may silently reinterpret a saved question.
    // Check registered statement options only; global authority and output
    // controls remain available. Frontier-specific errors above stay precise.
    let registry = crate::verbs::registry().map_err(|error| Fail::Internal(error.into()))?;
    let verb = registry
        .verbs
        .iter()
        .find(|verb| verb.name == "statement")
        .ok_or_else(|| Fail::Internal("statement verb is missing".into()))?;
    const SAVED_FLAGS: &[&str] = &[
        "--before-certificate",
        "--after-certificate",
        "--from-diff",
        "--for",
        "--compare",
        "--definition",
        "--max-publications",
        "--certificate-out",
        "--expect",
        "--request-out",
        "--grant",
    ];
    for flag in &verb.flags {
        if args.flag(flag).is_some() && !SAVED_FLAGS.contains(&flag.as_str()) {
            return Err(usage(
                format!("{flag} does not apply to a statement selected by saved certificates"),
                STATEMENT_CERTIFICATES_EXAMPLE,
            ));
        }
    }
    for switch in &verb.switches {
        if args.switch(switch) && !["--certify", "--functional"].contains(&switch.as_str()) {
            return Err(usage(
                format!("{switch} does not apply to a statement selected by saved certificates"),
                STATEMENT_CERTIFICATES_EXAMPLE,
            ));
        }
    }
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let who = ctx.principal(args);
    match args.positional[1].as_str() {
        "diff" => {
            if args.flag("--from-diff").is_some() || args.flag("--max-publications").is_some() {
                return Err(usage(
                    "--from-diff and --max-publications start a statement trace, not a statement diff",
                    "fa statement trace --from-diff C:<oid> --certify --json",
                ));
            }
            let (Some(before), Some(after)) = (
                args.flag("--before-certificate"),
                args.flag("--after-certificate"),
            ) else {
                return Err(usage(
                    "a certificate comparison needs both --before-certificate and --after-certificate",
                    STATEMENT_CERTIFICATES_EXAMPLE,
                ));
            };
            if before == "-" && after == "-" {
                return Err(usage(
                    "only one certificate can arrive on stdin",
                    "pass the other certificate as its C:<oid> or its saved file",
                ));
            }
            let capability = ctx.capability(
                args,
                if certify {
                    &["read", "produce"]
                } else {
                    &["read"]
                },
            )?;
            // Admission precedes fetching retained bytes or reading a file.
            let mut book = ctx.books.open_admitted(args, |book| {
                prepare_certificate_history(
                    book,
                    &capability,
                    if certify {
                        &[fa_policy::Op::Produce]
                    } else {
                        &[]
                    },
                    None,
                )
            })?;
            let decode = fa::ReportArtifact::decode;
            let before = notary::certificate_input(
                &book,
                &ctx.files,
                "--before-certificate",
                before,
                who,
                &capability,
                decode,
            )?;
            let after = notary::certificate_input(
                &book,
                &ctx.files,
                "--after-certificate",
                after,
                who,
                &capability,
                decode,
            )?;
            if let (Some(before), Some(after)) = (
                before.equity_roll_forward_certificate(),
                after.equity_roll_forward_certificate(),
            ) {
                return statement_equity_diff_from_certificates(
                    &ctx.out,
                    &ctx.files,
                    args,
                    &mut book,
                    who,
                    &capability,
                    before,
                    after,
                    certify,
                );
            }
            if before.family() != fa::ReportArtifactFamily::Native
                || after.family() != fa::ReportArtifactFamily::Native
            {
                return Err(fa_journal::Refusal::new(
                    fa::certificate::code::CERTIFICATE_INVALID,
                    exit::VERIFICATION,
                    format!(
                        "statement comparison cannot combine {} and {} certificates",
                        before.family().name(),
                        after.family().name(),
                    ),
                    "plan §8.3 / §12.1 (both sources must answer the same typed statement question)",
                    "pass two native/functional statement certificates, or two v2 equity-roll-forward certificates with the independently retained equity-roll-forward-diff --expect request",
                ).into());
            }
            if let Some(flag) = ["--expect", "--request-out"]
                .into_iter()
                .find(|flag| args.flag(flag).is_some())
            {
                return Err(usage(
                    format!("{flag} applies only to saved equity-roll-forward comparisons"),
                    "omit --expect and --request-out for built-in or custom statement comparisons",
                ));
            }
            let (before, after) = (before.source_certificate(), after.source_certificate());
            // Mismatched sources are the library's refusal; this checks only
            // the question the caller stated against the first source.
            statement_question_matches(args, &before.selection)?;
            if args.switch("--functional") && !before.selection.uses_functional_valuations() {
                return Err(fa_journal::Refusal::new(
                    fa::certificate::code::CERTIFICATE_INVALID,
                    exit::VERIFICATION,
                    "--functional requires two functional statement source certificates",
                    "plan §8.3 / §12.5 (a comparison preserves its sources' accounting basis)",
                    "pass two retained functional statement certificates, or omit --functional to compare two native statement certificates",
                ).into());
            }
            // Functional sources also need immutable Entry creation history
            // when their prefix is HEAD after reopening a checkpointed book.
            for source in [before, after] {
                if source.selection.uses_functional_valuations() {
                    let bytes = source.canonical_bytes().map_err(|error| {
                        Fail::Internal(format!("functional comparison source: {error}"))
                    })?;
                    book.replay_report_artifact_for_with_history(
                        who,
                        &capability,
                        &bytes,
                        Some(&source.digest),
                        fa::ReportArtifactExpectation::AsSupplied,
                    )??;
                }
            }
            // Both sources replay: load the earlier retained prefix.
            book.prepare_report_history(
                who,
                &capability,
                Some(before.known_at.min(after.known_at)),
            )??;
            if certify {
                let certified =
                    book.compare_statement_certificates(who, &capability, before, after)??;
                return emit_certified_statement_diff(
                    &ctx.out,
                    &ctx.files,
                    args,
                    &mut book,
                    &capability,
                    &certified,
                );
            }
            let diff = book.diff_statement_certificates(who, &capability, before, after)??;
            render_statement_diff(&ctx.out, &book, &diff, None)
        }
        "trace" => {
            if args.flag("--before-certificate").is_some()
                || args.flag("--after-certificate").is_some()
            {
                return Err(usage(
                    "a statement trace starts from one saved comparison: --from-diff, not --before-certificate or --after-certificate",
                    "fa statement diff --before-certificate C:<oid> --after-certificate C:<oid> --certify --json, then fa statement trace --from-diff <its C:oid> --certify --json",
                ));
            }
            let Some(comparison) = args.flag("--from-diff") else {
                return Err(usage(
                    "a statement trace from certificates needs --from-diff",
                    STATEMENT_CERTIFICATES_EXAMPLE,
                ));
            };
            if !certify {
                return Err(usage(
                    "statement trace --from-diff certifies every intermediate publication of the saved comparison; add --certify",
                    "fa statement trace --from-diff C:<oid> --certify --json",
                ));
            }
            let capability = ctx.capability(args, &["read", "produce"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                prepare_certificate_history(book, &capability, &[fa_policy::Op::Produce], None)
            })?;
            let limit = max_publications(args)?;
            let comparison = notary::certificate_input(
                &book,
                &ctx.files,
                "--from-diff",
                comparison,
                who,
                &capability,
                fa::StatementDiffCertificate::decode,
            )?;
            statement_question_matches(args, &comparison.report_selection()?)?;
            if args.switch("--functional") && !comparison.uses_functional_valuations() {
                return Err(fa_journal::Refusal::new(
                    fa::certificate::code::CERTIFICATE_INVALID,
                    exit::VERIFICATION,
                    "--functional requires a retained functional statement comparison",
                    "plan §8.3 / §12.5 (a trace preserves its sources' accounting basis)",
                    "pass a functional statement diff, or omit --functional to trace a native comparison",
                ).into());
            }
            // The trace replays every publication from the earlier source on.
            let (before, after) = comparison.sources();
            book.prepare_report_history(
                who,
                &capability,
                Some(before.known_at.min(after.known_at)),
            )??;
            let certified = if comparison.uses_functional_valuations() {
                book.certify_functional_statement_trace_from_diff(
                    who,
                    &capability,
                    &comparison,
                    limit,
                )??
            } else {
                book.certify_statement_trace_from_diff(who, &capability, &comparison, limit)??
            };
            emit_certified_statement_trace(
                &ctx.out,
                &ctx.files,
                args,
                &mut book,
                &capability,
                &certified,
            )
        }
        other => Err(usage(
            format!(
                "certificate inputs select statement diff or statement trace, not statement {other}"
            ),
            STATEMENT_CERTIFICATES_EXAMPLE,
        )),
    }
}

fn statement_columns_json(statement: &Statement) -> Vec<Json> {
    statement
        .columns
        .iter()
        .map(|column| {
            let mode = if column.effective_from.is_some() {
                "activity"
            } else {
                "stock"
            };
            obj(vec![
                ("label", s(&column.label)),
                ("periods", Json::Arr(column.periods.iter().map(s).collect())),
                ("mode", s(mode)),
                (
                    "effective_from",
                    column
                        .effective_from
                        .map_or(Json::Null, |day| s(day.render())),
                ),
                ("effective_through", s(column.effective_through.render())),
            ])
        })
        .collect()
}

fn statement_line_changes_json(
    changes: &[fa::StatementLineChange],
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Json>, Fail> {
    changes
        .iter()
        .map(|line| {
            let unit = fa_money::UnitId(line.unit_id);
            let code = registered_unit_code(unit, units)?;
            let fmt_vec = |vals: &[i128]| -> Result<Json, Fail> {
                Ok(Json::Arr(
                    vals.iter()
                        .map(|m| Ok(s(render_amount(Amount::new(unit, *m), units)?)))
                        .collect::<Result<Vec<_>, Fail>>()?,
                ))
            };
            Ok(obj(vec![
                ("code", s(&line.code)),
                ("label", s(&line.label)),
                ("unit", s(code)),
                ("before", fmt_vec(&line.before)?),
                ("after", fmt_vec(&line.after)?),
                ("delta", fmt_vec(&line.delta)?),
            ]))
        })
        .collect()
}

fn statement_mapping_json(mapping: &fa::AccountMapping) -> Result<Json, Fail> {
    let account_type = AccountType(mapping.account.account_type)
        .name()
        .ok_or_else(|| {
            Fail::Internal(format!(
                "statement mapping {} has an unregistered account type",
                mapping.account.code
            ))
        })?;
    Ok(obj(vec![
        ("account_vid", s(format!("{:032x}", mapping.account.id))),
        ("account", s(&mapping.account.code)),
        ("name", s(&mapping.account.name)),
        ("type", s(account_type)),
        ("line", s(&mapping.line_code)),
    ]))
}

fn statement_mapping_changes_json(
    changes: &[fa::StatementMappingChange],
) -> Result<Vec<Json>, Fail> {
    changes
        .iter()
        .map(|c| {
            Ok(obj(vec![
                ("account_vid", s(format!("{:032x}", c.account_id))),
                (
                    "before",
                    match &c.before {
                        Some(m) => statement_mapping_json(m)?,
                        None => Json::Null,
                    },
                ),
                (
                    "after",
                    match &c.after {
                        Some(m) => statement_mapping_json(m)?,
                        None => Json::Null,
                    },
                ),
            ]))
        })
        .collect()
}

pub(crate) fn render_statement_diff(
    out: &Out,
    book: &Book,
    diff: &fa::StatementDiff,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let units = &book.context().units;
    let before = diff.before();
    let after = diff.after();
    let periods: Vec<String> = after
        .columns
        .iter()
        .flat_map(|column| column.periods.iter().cloned())
        .collect();
    out.known_at(CommitSeq(after.known_at));
    out.effective(periods_selector(&periods));
    let columns = statement_columns_json(after);
    let lines = statement_line_changes_json(diff.lines(), units)?;
    let mapping_changes = statement_mapping_changes_json(diff.mapping_changes())?;
    let mut fields = vec![
        ("name", s(&after.definition_name)),
        (
            "definition_version",
            Json::Int(i128::from(after.definition_version)),
        ),
        ("definition_digest", s(hex(&after.definition_digest))),
        ("before_known_at", Json::Int(i128::from(before.known_at))),
        ("after_known_at", Json::Int(i128::from(after.known_at))),
        ("amounts_changed", Json::Bool(diff.amounts_changed())),
        ("unchanged", Json::Bool(diff.is_unchanged())),
        ("columns", Json::Arr(columns)),
        ("lines", Json::Arr(lines)),
        ("mapping_changes", Json::Arr(mapping_changes)),
    ];
    let mut human = format!(
        "{} diff · {} -> {} · unchanged={}",
        after.definition_name,
        before.known_at,
        after.known_at,
        diff.is_unchanged()
    );
    // The event declares all three fields (nullable), so a native diff
    // carries them too, as the statement event does.
    if let Some(base_unit) = diff.functional_unit() {
        let code = registered_unit_code(base_unit, units)?;
        fields.extend([
            ("functional", Json::Bool(true)),
            ("base_unit", s(&code)),
            ("valuation_basis", s("retained-base-amounts")),
        ]);
        human.push_str(&format!(" · functional {code} · retained base amounts"));
    } else {
        fields.extend([
            ("functional", Json::Bool(false)),
            ("base_unit", Json::Null),
            ("valuation_basis", s("native-amounts")),
        ]);
    }
    out.event_with_certificate("statement_diff", fields, &human, certificate);
    Ok(())
}

pub(crate) fn render_statement_trace(
    out: &Out,
    book: &Book,
    trace: &fa::StatementTrace,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let units = &book.context().units;
    let summary = trace.summary();
    let before = summary.before();
    let after = summary.after();
    let periods: Vec<String> = after
        .columns
        .iter()
        .flat_map(|column| column.periods.iter().cloned())
        .collect();
    out.known_at(CommitSeq(after.known_at));
    out.effective(periods_selector(&periods));
    let columns = statement_columns_json(after);
    let lines = statement_line_changes_json(summary.lines(), units)?;
    let mapping_changes = statement_mapping_changes_json(summary.mapping_changes())?;
    let publications = trace
        .publications()
        .iter()
        .map(|pub_step| {
            let entries: Vec<Json> = pub_step
                .entries
                .iter()
                .map(|link| {
                    let event_name = match link.event {
                        StatementEntryEvent::Recorded => "recorded",
                        StatementEntryEvent::BecameVisible => "became_visible",
                    };
                    obj(vec![
                        ("event", s(event_name)),
                        ("vid", s(format!("{:032x}", link.entry_ref.vid.0))),
                        ("entry_digest", s(hex(&link.entry_ref.entry_digest))),
                        ("class", s(link.class.name().unwrap_or("?"))),
                        ("recorded_at", Json::Int(i128::from(link.recorded_at.0))),
                        (
                            "posting_date",
                            link.posting_date.map_or(Json::Null, |d| s(d.render())),
                        ),
                        ("principal", s(format!("{:032x}", link.principal.0))),
                        (
                            "references",
                            Json::Arr(
                                link.references
                                    .iter()
                                    .map(|r| s(format!("{:032x}", r.vid.0)))
                                    .collect(),
                            ),
                        ),
                        (
                            "migration_run",
                            link.migration_run
                                .map_or(Json::Null, |v| s(format!("{:032x}", v.0))),
                        ),
                    ])
                })
                .collect();
            Ok(obj(vec![
                ("recorded_at", Json::Int(i128::from(pub_step.recorded_at.0))),
                ("unchanged", Json::Bool(pub_step.is_unchanged())),
                ("entries", Json::Arr(entries)),
                (
                    "changes",
                    Json::Arr(statement_line_changes_json(&pub_step.changes, units)?),
                ),
                (
                    "mapping_changes",
                    Json::Arr(statement_mapping_changes_json(&pub_step.mapping_changes)?),
                ),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let mut fields = vec![
        ("name", s(&after.definition_name)),
        (
            "definition_version",
            Json::Int(i128::from(after.definition_version)),
        ),
        ("definition_digest", s(hex(&after.definition_digest))),
        ("before_known_at", Json::Int(i128::from(before.known_at))),
        ("after_known_at", Json::Int(i128::from(after.known_at))),
        ("had_changes", Json::Bool(trace.had_changes())),
        (
            "publication_count",
            Json::Int(trace.publications().len() as i128),
        ),
        ("columns", Json::Arr(columns)),
        ("lines", Json::Arr(lines)),
        ("mapping_changes", Json::Arr(mapping_changes)),
        ("publications", Json::Arr(publications)),
    ];
    let mut human = format!(
        "{} trace · {} -> {} · {} publication(s) · had_changes={}",
        after.definition_name,
        before.known_at,
        after.known_at,
        trace.publications().len(),
        trace.had_changes()
    );
    if let Some(base_unit) = summary.functional_unit() {
        let code = registered_unit_code(base_unit, units)?;
        fields.extend([
            ("functional", Json::Bool(true)),
            ("base_unit", s(&code)),
            ("valuation_basis", s("retained-base-amounts")),
        ]);
        human.push_str(&format!(" · functional {code} · retained base amounts"));
    } else {
        fields.extend([
            ("functional", Json::Bool(false)),
            ("base_unit", Json::Null),
            ("valuation_basis", s("native-amounts")),
        ]);
    }
    out.event_with_certificate("statement_trace", fields, &human, certificate);
    Ok(())
}

pub(crate) type StatementPresentation = (Vec<(&'static str, Json)>, String);

pub(crate) fn statement_presentation(
    statement: &Statement,
    units: &fa_money::UnitRegistry,
) -> Result<StatementPresentation, Fail> {
    statement_presentation_basis(statement, units, false)
}

fn functional_statement_unit(
    statement: &Statement,
    units: &fa_money::UnitRegistry,
) -> Result<String, Fail> {
    let unit = statement
        .lines
        .first()
        .map(|line| line.unit_id)
        .ok_or_else(|| Fail::Internal("a functional statement has no unit".into()))?;
    if statement.lines.iter().any(|line| line.unit_id != unit) {
        return Err(Fail::Internal(
            "a functional statement contains more than one unit".into(),
        ));
    }
    registered_unit_code(fa_money::UnitId(unit), units)
}

pub(crate) fn statement_presentation_basis(
    statement: &Statement,
    units: &fa_money::UnitRegistry,
    functional: bool,
) -> Result<StatementPresentation, Fail> {
    if statement.columns.is_empty() {
        return Err(Fail::Internal("a statement has no columns".into()));
    }
    let mut human = format!(
        "{} · definition version {} · known at {}\n",
        statement.definition_name, statement.definition_version, statement.known_at,
    );
    let columns = statement
        .columns
        .iter()
        .map(|column| {
            let mode = if column.effective_from.is_some() {
                "activity"
            } else {
                "stock"
            };
            human.push_str(&format!(
                "{}: {} · {mode}{} through {}\n",
                column.label,
                column.periods.join(", "),
                column
                    .effective_from
                    .map_or(String::new(), |day| format!(" from {}", day.render())),
                column.effective_through.render(),
            ));
            obj(vec![
                ("label", s(&column.label)),
                ("periods", Json::Arr(column.periods.iter().map(s).collect())),
                ("mode", s(mode)),
                (
                    "effective_from",
                    column
                        .effective_from
                        .map_or(Json::Null, |day| s(day.render())),
                ),
                ("effective_through", s(column.effective_through.render())),
            ])
        })
        .collect();
    human.push_str(&format!("{:<34}", "line"));
    for column in &statement.columns {
        human.push_str(&format!(" {:>24}", column.label));
    }
    human.push('\n');
    let mut lines = Vec::with_capacity(statement.lines.len());
    for line in &statement.lines {
        if line.amounts.len() != statement.columns.len() {
            return Err(Fail::Internal(format!(
                "statement line {} has {} amounts for {} columns",
                line.code,
                line.amounts.len(),
                statement.columns.len(),
            )));
        }
        let unit = fa_money::UnitId(line.unit_id);
        let code = registered_unit_code(unit, units)?;
        let amounts = line
            .amounts
            .iter()
            .map(|mantissa| render_amount(Amount::new(unit, *mantissa), units))
            .collect::<Result<Vec<_>, Fail>>()?;
        human.push_str(&format!("{:<34}", line.label));
        for amount in &amounts {
            human.push_str(&format!(" {amount:>24}"));
        }
        human.push('\n');
        lines.push(obj(vec![
            ("code", s(&line.code)),
            ("label", s(&line.label)),
            ("unit", s(code)),
            ("amounts", Json::Arr(amounts.iter().map(s).collect())),
        ]));
    }
    let mappings = statement
        .mappings
        .iter()
        .map(|mapping| {
            let account_type = AccountType(mapping.account.account_type)
                .name()
                .ok_or_else(|| {
                    Fail::Internal(format!(
                        "statement mapping {} has an unregistered account type",
                        mapping.account.code
                    ))
                })?;
            Ok(obj(vec![
                ("account_vid", s(format!("{:032x}", mapping.account.id))),
                ("account", s(&mapping.account.code)),
                ("name", s(&mapping.account.name)),
                ("type", s(account_type)),
                ("line", s(&mapping.line_code)),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let mut fields = vec![
        ("name", s(&statement.definition_name)),
        (
            "definition_version",
            Json::Int(i128::from(statement.definition_version)),
        ),
        ("definition_digest", s(hex(&statement.definition_digest))),
        ("known_at", Json::Int(i128::from(statement.known_at))),
        ("columns", Json::Arr(columns)),
        ("lines", Json::Arr(lines)),
        ("mappings", Json::Arr(mappings)),
        (
            "scope",
            s(if functional {
                "single-book-functional-currency"
            } else {
                "single-book-native-units"
            }),
        ),
    ];
    if functional {
        let unit = functional_statement_unit(statement, units)?;
        fields.extend([
            ("functional", Json::Bool(true)),
            ("base_unit", s(&unit)),
            ("valuation_basis", s("retained-base-amounts")),
        ]);
        human.push_str(&format!("Scope: one book, functional currency {unit}; retained base amounts verified under their original laws.\n"));
    } else {
        fields.extend([
            ("functional", Json::Bool(false)),
            ("base_unit", Json::Null),
            ("valuation_basis", s("native-amounts")),
        ]);
        human.push_str(
            "Scope: one book, exact native units; no FX conversion or presentation rounding.\n",
        );
    }
    Ok((fields, human))
}

const PRESENT_EXAMPLE: &str = "fa statement balance-sheet --for FY2026-P03 --present-in thousands [--rounding HalfEven] --json";

/// A statement presented in whole units, thousands or millions (plan §12.1
/// presentation rounding): how many decimal places of the unit to drop
/// beyond its scale, and the registered rounding law.
#[derive(Clone, Copy, Debug)]
struct PresentationRequest {
    name: &'static str,
    extra_digits: u8,
    law: fa_money::RoundingLaw,
}

struct PresentedStatementOutput {
    display: StatementPresentation,
    units: Vec<fa::PresentedStatement>,
}

/// `--present-in units|thousands|millions [--rounding <law>]`, checked
/// before the book is read. `--rounding` alone is refused.
fn presentation_request(args: &Args) -> Result<Option<PresentationRequest>, Fail> {
    let law = match args.flag("--rounding") {
        None => None,
        Some(name) => Some(fa_money::RoundingLaw::from_name(name).ok_or_else(|| {
            usage(
                format!("--rounding `{name}` is not a registered rounding law"),
                "--rounding HalfUp|HalfDown|HalfEven|HalfAwayFromZero|HalfTowardZero|Ceiling|Floor|TowardZero|AwayFromZero (registries/rounding_laws.toml)",
            )
        })?),
    };
    let Some(present_in) = args.flag("--present-in") else {
        return match law {
            Some(_) => Err(usage(
                "--rounding applies only with --present-in",
                PRESENT_EXAMPLE,
            )),
            None => Ok(None),
        };
    };
    let (name, extra_digits) = match present_in {
        "units" => ("units", 0),
        "thousands" => ("thousands", 3),
        "millions" => ("millions", 6),
        other => {
            return Err(usage(
                format!("--present-in `{other}` is not a presentation scale"),
                "--present-in units|thousands|millions",
            ));
        }
    };
    Ok(Some(PresentationRequest {
        name,
        extra_digits,
        law: law.unwrap_or(fa_money::RoundingLaw::HalfEven),
    }))
}

/// The statement presented per unit under the request: every line divided
/// by 10^(unit scale + extra digits) under the rounding law, with an explicit
/// residual line before any total whose rounded operands do not sum to its
/// rounded value (fa_statements::custom::apply_presentation_rounding), so the
/// presented statement foots. The exact statement is unchanged; its
/// certificate (when retained) binds the exact amounts.
fn present_statement(
    statement: &Statement,
    units: &fa_money::UnitRegistry,
    request: PresentationRequest,
) -> Result<PresentedStatementOutput, Fail> {
    let definition = fa::CustomStatementDefinition::from_builtin(
        &StatementDefinition::embedded(&statement.definition_name)
            .map_err(|e| Fail::Internal(format!("statement definition: {e}")))?,
    );
    let mut unit_ids: Vec<u32> = statement.lines.iter().map(|l| l.unit_id).collect();
    unit_ids.sort_unstable();
    unit_ids.dedup();
    let mut blocks = Vec::new();
    let mut unit_presentations = Vec::new();
    let mut human = format!(
        "{} presented in {} ({:?})",
        statement.definition_name, request.name, request.law
    );
    for unit_id in unit_ids {
        let unit = units.get(fa_money::UnitId(unit_id)).ok_or_else(|| {
            amount_corruption(fa_money::AmountError::UnknownUnit(unit_id.to_string()))
        })?;
        let digits = unit
            .scale
            .checked_add(request.extra_digits)
            .ok_or_else(|| {
                usage(
                    format!("{} cannot be presented in {}", unit.code, request.name),
                    "--present-in units",
                )
            })?;
        let mut single = statement.clone();
        single.lines.retain(|l| l.unit_id == unit_id);
        let presented = fa::apply_presentation_rounding(
            &single,
            &definition,
            &fa::PresentationRoundingSpec {
                rounding_law: request.law,
                scale_reduction_digits: digits,
                residual_line_code: "presentation_rounding".into(),
                residual_line_label: "Presentation rounding".into(),
            },
        )
        .map_err(|e| usage(format!("presentation: {e}"), PRESENT_EXAMPLE))?;
        let digest = presented
            .digest()
            .map_err(|e| Fail::Internal(format!("presented statement digest: {e}")))?;
        let mut lines = Vec::with_capacity(presented.lines.len());
        for line in &presented.lines {
            let errors = line
                .rounding_errors
                .iter()
                .map(|e| render_amount(Amount::new(fa_money::UnitId(unit_id), *e), units).map(s))
                .collect::<Result<Vec<_>, _>>()?;
            human.push_str(&format!(
                "\n  {:<52} {}",
                line.label,
                line.presented_amounts
                    .iter()
                    .map(i128::to_string)
                    .collect::<Vec<_>>()
                    .join("  ")
            ));
            lines.push(obj(vec![
                ("code", s(&line.code)),
                ("label", s(&line.label)),
                (
                    "presented",
                    Json::Arr(
                        line.presented_amounts
                            .iter()
                            .map(|a| Json::Int(*a))
                            .collect(),
                    ),
                ),
                ("rounding_error", Json::Arr(errors)),
                ("residual", Json::Bool(line.is_residual_line)),
            ]));
        }
        blocks.push(obj(vec![
            ("unit", s(&unit.code)),
            ("divisor", Json::Int(presented.divisor)),
            ("digest", s(hex(&digest.0))),
            ("lines", Json::Arr(lines)),
        ]));
        unit_presentations.push(presented);
    }
    let fields = vec![
        ("definition", s(&statement.definition_name)),
        ("present_in", s(request.name)),
        ("rounding_law", s(format!("{:?}", request.law))),
        (
            "columns",
            Json::Arr(statement.columns.iter().map(|c| s(&c.label)).collect()),
        ),
        ("units", Json::Arr(blocks)),
    ];
    Ok(PresentedStatementOutput {
        display: (fields, human),
        units: unit_presentations,
    })
}

fn emit_statement(
    out: &Out,
    statement: &Statement,
    (fields, human): StatementPresentation,
    certificate: Option<&str>,
) {
    out.known_at(CommitSeq(statement.known_at));
    let periods: Vec<String> = statement
        .columns
        .iter()
        .flat_map(|column| column.periods.iter().cloned())
        .collect();
    out.effective(periods_selector(&periods));
    out.event_with_certificate("statement", fields, &human, certificate);
}

/// Original and verified replay share the exact same checked presentation.
pub(crate) fn render_statement(
    out: &Out,
    book: &Book,
    statement: &Statement,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let rendered = statement_presentation(statement, &book.context().units)?;
    emit_statement(out, statement, rendered, certificate);
    Ok(())
}

/// The functional replay retains its valuation basis through the typed
/// output rather than rendering committed base amounts as native currency.
pub(crate) fn render_functional_statement(
    out: &Out,
    book: &Book,
    statement: &Statement,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let rendered = statement_presentation_basis(statement, &book.context().units, true)?;
    emit_statement(out, statement, rendered, certificate);
    Ok(())
}

/// Check presentation inputs before retaining a certificate or emitting any
/// report. Even a zero total must name a registered unit.
fn validate_trial_balance_units(
    tb: &fa_registers::TrialBalance,
    units: &fa_money::UnitRegistry,
) -> Result<(), Fail> {
    for unit in tb
        .rows
        .iter()
        .map(|row| row.unit_id)
        .chain(tb.unit_totals.keys().copied())
        .chain(tb.pending_unit_totals.keys().copied())
    {
        registered_unit_code(fa_money::UnitId(unit), units)?;
    }
    Ok(())
}

/// A report's `--render md|html|svg|pdf|pdfa [--out <new-file>] [--fmd-bin <path>]`
/// request (fa-cet), checked before the book is read.
pub(crate) struct RenderRequest<'a> {
    pub(crate) format: fa::StatementRenderFormat,
    pub(crate) out: Option<&'a str>,
    pub(crate) fmd_bin: Option<&'a str>,
}

pub(crate) fn render_request<'a>(
    args: &'a Args,
    example: &str,
) -> Result<Option<RenderRequest<'a>>, Fail> {
    if args.flag_all("--render").len() > 1
        || args.flag_all("--out").len() > 1
        || args.flag_all("--fmd-bin").len() > 1
    {
        return Err(usage(
            "--render, --out and --fmd-bin may each be supplied only once",
            example,
        ));
    }
    let Some(raw) = args.flag("--render") else {
        if args.flag("--out").is_some() {
            return Err(usage("--out names the file --render writes", example));
        }
        if args.flag("--fmd-bin").is_some() {
            return Err(usage("--fmd-bin requires --render and --out", example));
        }
        return Ok(None);
    };
    let format =
        fa::StatementRenderFormat::parse(raw).map_err(|e| usage(e.to_string(), example))?;
    let out = args.flag("--out");
    if out.is_some_and(|path| path.is_empty() || path == "-") {
        return Err(usage(
            "--out names a new file; - is not an output file",
            example,
        ));
    }
    let fmd_bin = args.flag("--fmd-bin");
    if fmd_bin.is_some_and(|path| path.is_empty()) {
        return Err(usage("--fmd-bin names a franken_markdown binary", example));
    }
    if out.is_none() && (format != fa::StatementRenderFormat::Markdown || fmd_bin.is_some()) {
        return Err(usage(
            format!(
                "--render {} writes a document file: name a new one with --out",
                format.as_str()
            ),
            example,
        ));
    }
    Ok(Some(RenderRequest {
        format,
        out,
        fmd_bin,
    }))
}

/// The registered display metadata (code, scale) of each unit `ids` names.
pub(crate) fn unit_format_specs(
    units: &fa_money::UnitRegistry,
    ids: impl IntoIterator<Item = u32>,
) -> Result<Vec<fa::UnitFormatSpec>, Fail> {
    let mut specs: Vec<fa::UnitFormatSpec> = Vec::new();
    for id in ids {
        if specs.iter().any(|spec| spec.unit_id == id) {
            continue;
        }
        let code = registered_unit_code(fa_money::UnitId(id), units)?;
        let scale = units
            .get(fa_money::UnitId(id))
            .map(|unit| unit.scale)
            .ok_or_else(|| Fail::Internal(format!("unit {id} has no registered scale")))?;
        specs.push(fa::UnitFormatSpec {
            unit_id: id,
            code,
            scale,
        });
    }
    Ok(specs)
}

/// A report rendered as its `--render` request asks (fa-cet), before
/// anything is written: HTML, SVG and PDF are dated by the latest
/// corroborated TimeEvidence tick known at the report's own frontier, never
/// the wall clock, so one report renders to the same bytes whenever it is
/// rendered; with no such tick only Markdown, which carries no date,
/// renders. A PDF/A is checked by the PDF/A-2b validator.
pub(crate) struct Rendering {
    pub(crate) bytes: Vec<u8>,
    pub(crate) tick: Option<fa_journal::Tick>,
    pub(crate) pdfa_valid: bool,
    pub(crate) ir_digest: [u8; 32],
    pub(crate) markdown: String,
    pub(crate) already_written: bool,
}

pub(crate) fn render_ir(
    book: &Book,
    files: &Files,
    request: &RenderRequest<'_>,
    ir: &fa::StatementMarkdownIr,
) -> Result<Rendering, Fail> {
    use fa::StatementRenderFormat as Format;
    let require_tick = || -> Result<fa_journal::Tick, Fail> {
        book.corroborated_tick_at(CommitSeq(ir.known_at))?
            .ok_or_else(|| {
                Fail::Environment(format!(
                    "--render {} dates the document by the book's latest corroborated clock tick known at {}, and none is retained; render Markdown (--render md), which carries no date, or let fad's timed work journal TimeEvidence ticks first",
                    request.format.as_str(),
                    ir.known_at
                ))
            })
    };
    if let Some(bin_raw) = request.fmd_bin {
        let out_str = request
            .out
            .ok_or_else(|| usage("--fmd-bin requires --out <new-file>", "--out <new-file>"))?;
        let out_resolved = files.resolve(out_str);
        if out_resolved.exists() {
            return Err(usage(
                format!("cannot create rendering file {out_str}: file already exists"),
                "choose a new --out path; an existing file is never overwritten",
            ));
        }
        let tick = if request.format == Format::Markdown {
            None
        } else {
            Some(require_tick()?)
        };
        let epoch_secs = tick
            .as_ref()
            .map_or(0, |t| t.observed_utc_ns / 1_000_000_000);
        let bin_path = std::path::Path::new(bin_raw);
        let resolved_bin = if bin_path.components().count() > 1 {
            Some(files.resolve(bin_raw))
        } else {
            Some(bin_path.to_path_buf())
        };
        let receipt: fa::FmdRenderReceipt = fa::invoke_fmd_render(
            ir,
            request.format,
            epoch_secs,
            &out_resolved,
            resolved_bin.as_deref(),
        )
        .map_err(|e| Fail::Environment(e.to_string()))?;
        let pdfa_valid = receipt.format == Format::Pdfa2b;
        if pdfa_valid {
            fa::validate_pdfa2b(&receipt.output_bytes).map_err(|e| Fail::Verification {
                message: format!("the rendered PDF/A-2b fails its validator: {e}"),
                detail: Json::Null,
                cite: Some("ISO 19005-2 (PDF/A-2b), fa-cet".into()),
                fix: Some("render --render pdf instead, and report this as a defect".into()),
            })?;
        }
        let _ = (
            &receipt.output_digest,
            &receipt.output_path,
            receipt.source_date_epoch,
        );
        return Ok(Rendering {
            bytes: receipt.output_bytes,
            tick,
            pdfa_valid,
            ir_digest: receipt.ir_digest.0,
            markdown: ir.markdown.clone(),
            already_written: true,
        });
    }
    type Renderer = fn(&fa::StatementMarkdownIr, u64) -> Result<Vec<u8>, fa::StatementError>;
    let dated = |render: Renderer| -> Result<(Vec<u8>, Option<fa_journal::Tick>), Fail> {
        let tick = require_tick()?;
        let bytes = render(ir, tick.observed_utc_ns / 1_000_000_000)
            .map_err(|e| Fail::Internal(format!("rendering {}: {e}", request.format.as_str())))?;
        Ok((bytes, Some(tick)))
    };
    let (bytes, tick) = match request.format {
        Format::Markdown => (ir.markdown.as_bytes().to_vec(), None),
        Format::Html => dated(fa::render_html)?,
        Format::Svg => dated(fa::render_svg)?,
        Format::Pdf => dated(fa::render_pdf)?,
        Format::Pdfa2b => dated(fa::render_pdfa)?,
    };
    let pdfa_valid = request.format == Format::Pdfa2b;
    if pdfa_valid {
        fa::validate_pdfa2b(&bytes).map_err(|e| Fail::Verification {
            message: format!("the rendered PDF/A-2b fails its validator: {e}"),
            detail: Json::Null,
            cite: Some("ISO 19005-2 (PDF/A-2b), fa-cet".into()),
            fix: Some("render --render pdf instead, and report this as a defect".into()),
        })?;
    }
    let ir_digest = ir
        .digest()
        .map_err(|e| Fail::Internal(format!("rendering IR digest: {e}")))?
        .0;
    Ok(Rendering {
        bytes,
        tick,
        pdfa_valid,
        ir_digest,
        markdown: ir.markdown.clone(),
        already_written: false,
    })
}

/// Write a rendering to its new `--out` file, before the report is emitted
/// or its certificate retained, so a path that cannot be written refuses
/// the whole command.
pub(crate) fn write_rendering(
    files: &Files,
    request: &RenderRequest<'_>,
    rendering: &Rendering,
) -> Result<(), Fail> {
    if rendering.already_written {
        return Ok(());
    }
    match request.out {
        Some(path) => write_new_output_file(files, path, &rendering.bytes, "rendering", "--out"),
        None => Ok(()),
    }
}

/// Emit `rendered` after the report; without `--out` (Markdown only) the
/// document travels inline.
pub(crate) fn emit_rendering(out: &Out, request: &RenderRequest<'_>, rendering: Rendering) {
    let digest = fa_model::domain_digest(b"fa:rendering-file:v1", &[&rendering.bytes]);
    let inline = request.out.is_none().then_some(rendering.markdown);
    let human = match (&inline, request.out) {
        (Some(markdown), _) => markdown.trim_end().to_string(),
        (None, path) => format!(
            "rendered {} ({} bytes) to {}",
            request.format.as_str(),
            rendering.bytes.len(),
            path.unwrap_or_default()
        ),
    };
    let tick = rendering.tick.as_ref();
    out.event(
        "rendered",
        vec![
            ("format", s(request.format.as_str())),
            ("ir_digest", s(hex(&rendering.ir_digest))),
            ("digest", s(hex(&digest))),
            ("bytes", Json::Int(rendering.bytes.len() as i128)),
            ("out", request.out.map_or(Json::Null, s)),
            (
                "created",
                tick.map_or(Json::Null, |tick| {
                    s(fa::format_utc_epoch_iso8601(
                        tick.observed_utc_ns / 1_000_000_000,
                    ))
                }),
            ),
            (
                "tick",
                tick.map_or(Json::Null, |tick| s(format!("{:032x}", tick.entry.0))),
            ),
            (
                "pdfa_valid",
                if rendering.pdfa_valid {
                    Json::Bool(true)
                } else {
                    Json::Null
                },
            ),
            ("markdown", inline.map_or(Json::Null, s)),
        ],
        &human,
    );
}

/// The same renderer serves both an original report and its verified replay.
/// Its coordinate comes from the certified selector, never the present head.
pub(crate) fn render_trial_balance(
    out: &Out,
    book: &Book,
    tb: &fa_registers::TrialBalance,
    selection: &TrialBalanceSelection,
    certificate: Option<&str>,
    served: Option<&fa_registers::Served>,
) -> Result<(), Fail> {
    render_trial_balance_with_units(
        out,
        &book.context().units,
        tb,
        selection,
        certificate,
        served,
    )
}

/// Render an account-subtree period-activity fold (bead fa-0x0.1), explicitly
/// distinguishing it from a whole-book trial balance in both robot and human
/// output while exposing zero mixed-scope entry identities or sibling accounts.
pub(crate) fn render_scoped_trial_balance(
    out: &Out,
    book: &Book,
    report: &fa_registers::ScopedPeriodActivity,
    scope_commitment: &[u8; 32],
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let selection = TrialBalanceSelection::Activity(report.trial_balance.periods.clone());
    let served = fa_registers::Served::Literal(format!(
        "account-subtree scoped period activity (not whole-book); roots: {}; chart_epoch: {}; scope_commitment: {}",
        report.subtree.roots.join(","),
        report.subtree.chart_epoch.0,
        hex(scope_commitment),
    ));
    render_trial_balance_inner(
        out,
        &book.context().units,
        &report.trial_balance,
        &selection,
        certificate,
        Some(&served),
        None,
        Some((&report.subtree, scope_commitment)),
    )
}

/// How a selected-prefix read was answered (`tb_served`, plan §17): maintained cells
/// at their cursors plus the exact tail, or the literal journal fold and why.
fn served_json(served: &fa_registers::Served) -> Json {
    match served {
        fa_registers::Served::Maintained(periods) => obj(vec![
            ("mode", s("maintained")),
            (
                "tail_length",
                Json::Int(periods.iter().map(|(_, _, tail)| *tail as i128).sum()),
            ),
            ("reason", Json::Null),
            (
                "periods",
                Json::Arr(
                    periods
                        .iter()
                        .map(|(period, served_at, tail)| {
                            obj(vec![
                                ("period", s(period)),
                                ("served_at", Json::Int(i128::from(served_at.0))),
                                ("tail_entries", Json::Int(*tail as i128)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]),
        fa_registers::Served::Literal(reason) => obj(vec![
            ("mode", s("literal")),
            ("tail_length", Json::Null),
            ("reason", s(reason)),
            ("periods", Json::Arr(Vec::new())),
        ]),
    }
}

fn render_trial_balance_with_units(
    out: &Out,
    units: &fa_money::UnitRegistry,
    tb: &fa_registers::TrialBalance,
    selection: &TrialBalanceSelection,
    certificate: Option<&str>,
    served: Option<&fa_registers::Served>,
) -> Result<(), Fail> {
    render_trial_balance_filtered(out, units, tb, selection, certificate, served, None)
}

/// The dimension filter a `trial_balance` names (`tb_dimension`, fa-ficc).
pub(crate) struct TbDimension<'a> {
    pub dimension: &'a str,
    pub value: &'a str,
    /// The value and its descendants, whose tagged legs the report folds.
    pub values: &'a [String],
}

/// A trial balance over only the legs tagged with `dimension`'s values
/// (`fa tb --dimension`), with its certificate's digest when certified.
pub(crate) fn render_tagged_trial_balance(
    out: &Out,
    book: &Book,
    tb: &fa_registers::TrialBalance,
    selection: &TrialBalanceSelection,
    dimension: &TbDimension<'_>,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    render_trial_balance_filtered(
        out,
        &book.context().units,
        tb,
        selection,
        certificate,
        None,
        Some(dimension),
    )
}

fn render_trial_balance_filtered(
    out: &Out,
    units: &fa_money::UnitRegistry,
    tb: &fa_registers::TrialBalance,
    selection: &TrialBalanceSelection,
    certificate: Option<&str>,
    served: Option<&fa_registers::Served>,
    dimension: Option<&TbDimension<'_>>,
) -> Result<(), Fail> {
    render_trial_balance_inner(
        out,
        units,
        tb,
        selection,
        certificate,
        served,
        dimension,
        None,
    )
}

pub(crate) fn trial_balance_rows(
    tb: &fa_registers::TrialBalance,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Json>, Fail> {
    let render =
        |unit, mantissa| render_amount(Amount::new(fa_money::UnitId(unit), mantissa), units);
    tb.rows
        .iter()
        .map(|row| {
            Ok(obj(vec![
                ("code", s(&row.code)),
                ("name", s(&row.name)),
                ("type", s(row.account_type.name().unwrap_or("?"))),
                ("debits", s(render(row.unit_id, row.debits)?)),
                ("credits", s(render(row.unit_id, row.credits)?)),
                (
                    "net",
                    s(render(
                        row.unit_id,
                        tb_net(&row.code, row.debits, row.credits)?,
                    )?),
                ),
                (
                    "debits_pending",
                    s(render(row.unit_id, row.debits_pending)?),
                ),
                (
                    "credits_pending",
                    s(render(row.unit_id, row.credits_pending)?),
                ),
            ]))
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn render_trial_balance_inner(
    out: &Out,
    units: &fa_money::UnitRegistry,
    tb: &fa_registers::TrialBalance,
    selection: &TrialBalanceSelection,
    certificate: Option<&str>,
    served: Option<&fa_registers::Served>,
    dimension: Option<&TbDimension<'_>>,
    scoped: Option<(&fa_registers::ResolvedAccountSubtree, &[u8; 32])>,
) -> Result<(), Fail> {
    validate_trial_balance_units(tb, units)?;
    let periods: &[String] = match selection {
        TrialBalanceSelection::Periods(periods) | TrialBalanceSelection::Activity(periods) => {
            periods
        }
        TrialBalanceSelection::AsOf(_) => &[],
    };
    out.known_at(tb.known_at);
    out.effective(match selection {
        TrialBalanceSelection::AsOf(date) => format!("as-of:{date}"),
        _ => periods_selector(periods),
    });
    let render = |unit: u32, m: i128| render_amount(Amount::new(fa_money::UnitId(unit), m), units);
    let rows = trial_balance_rows(tb, units)?;
    let pending_totals: Vec<Json> = tb
        .pending_unit_totals
        .iter()
        .map(|(u, (d, c))| {
            Ok(obj(vec![
                (
                    "unit",
                    s(registered_unit_code(fa_money::UnitId(*u), units)?),
                ),
                ("debits_pending", s(render(*u, *d)?)),
                ("credits_pending", s(render(*u, *c)?)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    let totals: Vec<Json> = tb
        .unit_totals
        .iter()
        .map(|(u, (d, c))| {
            Ok(obj(vec![
                (
                    "unit",
                    s(registered_unit_code(fa_money::UnitId(*u), units)?),
                ),
                ("debits", s(render(*u, *d)?)),
                ("credits", s(render(*u, *c)?)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    if out.json {
        out.event_with_certificate(
            "trial_balance",
            vec![
                ("periods", Json::Arr(periods.iter().map(s).collect())),
                ("known_at", Json::Int(i128::from(tb.known_at.0))),
                (
                    "effective_through",
                    tb.effective_through.map_or(Json::Null, |d| s(d.render())),
                ),
                ("activity", Json::Bool(tb.activity)),
                (
                    "mode",
                    s(if scoped.is_some() {
                        "scoped_activity"
                    } else if tb.activity {
                        "activity"
                    } else {
                        "stock"
                    }),
                ),
                ("rows", Json::Arr(rows)),
                ("unit_totals", Json::Arr(totals)),
                ("pending_unit_totals", Json::Arr(pending_totals)),
                ("balanced", Json::Bool(tb.is_balanced())),
                ("served", served.map_or(Json::Null, served_json)),
                (
                    "dimension",
                    dimension.map_or(Json::Null, |dimension| {
                        obj(vec![
                            ("dimension", s(dimension.dimension)),
                            ("value", s(dimension.value)),
                            (
                                "values",
                                Json::Arr(dimension.values.iter().map(s).collect()),
                            ),
                        ])
                    }),
                ),
            ],
            "",
            certificate,
        );
    } else {
        if let Some((subtree, scope_commitment)) = scoped {
            out.line(format!(
                "scoped period activity (not whole-book) · roots: {} · chart epoch {} · {} · known at {} · scope {}",
                subtree.roots.join(", "),
                subtree.chart_epoch.0,
                periods.join(", "),
                tb.known_at.0,
                hex(scope_commitment),
            ));
        } else if let Some(day) = tb.effective_through {
            out.line(format!(
                "trial balance through {day} · known at {}",
                tb.known_at.0
            ));
        } else {
            out.line(format!(
                "period activity · {} · known at {}",
                periods.join(", "),
                tb.known_at.0
            ));
        }
        if let Some(dimension) = dimension {
            out.line(format!(
                "only legs tagged {} {} ({}); the other legs of their entries are left out, so the totals need not balance",
                dimension.dimension,
                dimension.value,
                dimension.values.join(", ")
            ));
        }
        out.line(out.style().header(&format!(
            "{:<10} {:<28} {:>22} {:>22} {:>22} {:>22}",
            "code",
            "account",
            "posted debits",
            "posted credits",
            "pending debits",
            "pending credits"
        )));
        for r in &tb.rows {
            out.line(format!(
                "{:<10} {:<28} {:>22} {:>22} {:>22} {:>22}",
                r.code,
                r.name,
                render(r.unit_id, r.debits)?,
                render(r.unit_id, r.credits)?,
                render(r.unit_id, r.debits_pending)?,
                render(r.unit_id, r.credits_pending)?
            ));
        }
        let total_units: std::collections::BTreeSet<_> = tb
            .unit_totals
            .keys()
            .chain(tb.pending_unit_totals.keys())
            .copied()
            .collect();
        for u in total_units {
            let (d, c) = tb.unit_totals.get(&u).copied().unwrap_or_default();
            let (pd, pc) = tb.pending_unit_totals.get(&u).copied().unwrap_or_default();
            out.line(format!(
                "{:<39} {:>22} {:>22} {:>22} {:>22}",
                "total",
                render(u, d)?,
                render(u, c)?,
                render(u, pd)?,
                render(u, pc)?
            ));
        }
        out.line(format!("balanced: {}", tb.is_balanced()));
    }
    Ok(())
}

fn drift_json(drifts: &[fa_registers::Drift]) -> Vec<Json> {
    drifts
        .iter()
        .map(|d| {
            obj(vec![
                ("account", s(format!("{:032x}", d.key.account.0))),
                ("unit_id", Json::Int(i128::from(d.key.unit_id))),
                (
                    "stored",
                    d.stored.map_or(Json::Null, |(dd, cc, n)| {
                        obj(vec![
                            ("debits", Json::Int(dd)),
                            ("credits", Json::Int(cc)),
                            ("entry_count", Json::Int(i128::from(n))),
                        ])
                    }),
                ),
                (
                    "refolded",
                    obj(vec![
                        ("debits", Json::Int(d.refolded.0)),
                        ("credits", Json::Int(d.refolded.1)),
                        ("entry_count", Json::Int(i128::from(d.refolded.2))),
                    ]),
                ),
            ])
        })
        .collect()
}

/// The `availability_verified` fields (also the detail of a failed
/// verification): each limited account in its unit, and each drift row with
/// the account its stored cell claims.
fn availability_fields(
    v: &fa_registers::AvailabilityVerification,
    amount: &dyn Fn(&str, i128) -> Result<Json, Fail>,
) -> Result<Vec<(&'static str, Json)>, Fail> {
    let cell = |c: &fa_journal::LimitCell| {
        obj(vec![
            ("debits_posted", Json::Int(c.debits_posted)),
            ("credits_posted", Json::Int(c.credits_posted)),
            ("debits_pending", Json::Int(c.debits_pending)),
            ("credits_pending", Json::Int(c.credits_pending)),
            ("generation", Json::Int(i128::from(c.generation))),
        ])
    };
    let mut accounts = Vec::with_capacity(v.accounts.len());
    for a in &v.accounts {
        accounts.push(obj(vec![
            ("account", s(&a.code)),
            ("period", a.period.as_ref().map_or(Json::Null, s)),
            ("normal", s(side_name(a.normal))),
            (
                "lower_bound",
                a.limit
                    .lower
                    .map_or(Ok(Json::Null), |m| amount(&a.code, m))?,
            ),
            (
                "upper_bound",
                a.limit
                    .upper
                    .map_or(Ok(Json::Null), |m| amount(&a.code, m))?,
            ),
            ("net", amount(&a.code, a.net)?),
            ("pending_out", amount(&a.code, a.pending_out)?),
            ("pending_in", amount(&a.code, a.pending_in)?),
            ("generation", Json::Int(i128::from(a.cell.generation))),
        ]));
    }
    let drift: Vec<Json> = v
        .drift
        .iter()
        .map(|d| {
            obj(vec![
                ("account", s(&d.code)),
                ("period", d.period.as_ref().map_or(Json::Null, s)),
                (
                    "stored_period",
                    d.stored_period.as_ref().map_or(Json::Null, s),
                ),
                ("stored", d.stored.as_ref().map_or(Json::Null, cell)),
                ("refolded", cell(&d.refolded)),
                (
                    "stored_account",
                    d.stored_account
                        .map_or(Json::Null, |a| s(format!("{:032x}", a.0))),
                ),
                (
                    "stored_account_code",
                    d.stored_account_code.as_ref().map_or(Json::Null, s),
                ),
            ])
        })
        .collect();
    Ok(vec![
        ("known_at", Json::Int(i128::from(v.known_at.0))),
        ("accounts_checked", Json::Int(v.accounts_checked as i128)),
        ("cells_checked", Json::Int(v.cells_checked as i128)),
        ("accounts", Json::Arr(accounts)),
        ("drift", Json::Arr(drift)),
    ])
}

fn usage_fields(v: &fa_journal::UsageVerification) -> Vec<(&'static str, Json)> {
    vec![
        ("known_at", Json::Int(i128::from(v.known_at.0))),
        ("charges_checked", Json::Int(v.charges_checked as i128)),
        ("cells_checked", Json::Int(v.cells_checked as i128)),
        ("drift", Json::Arr(v.drift.iter().map(s).collect())),
    ]
}

fn verify_usage_at(
    book: &mut Book,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Result<fa_journal::UsageVerification, Fail> {
    let verified = match book.verify_usage(capability, known_at) {
        Ok(result) => result?,
        Err(BookError::Kernel(fa_journal::KernelError::Corrupt(problem))) => {
            return Err(Fail::Verification {
                message: format!("daily usage verification failed: {problem}"),
                detail: obj(vec![("problem", s(&problem))]),
                cite: Some("FA-INV-10.ceiling / FA-INV-04 (daily usage refolds from immutable admission history)".into()),
                fix: Some("retain this finding with fa verify usage --json and the same --book and --as-known-at; preserve the original native history".into()),
            });
        }
        Err(error) => return Err(error.into()),
    };
    if !verified.is_green() {
        return Err(Fail::Verification {
            message: format!("daily usage differs from its immutable admission history: {}", verified.drift.join("; ")),
            detail: obj(usage_fields(&verified)),
            cite: Some("FA-INV-10.ceiling / FA-INV-04 (daily usage is a verified projection)".into()),
            fix: Some("retain this finding with fa verify usage --json; preserve the original book history and do not reset a cell or replace a quota to bypass its spent capacity".into()),
        });
    }
    Ok(verified)
}

/// The targets `fa verify book` runs, cheapest first (plan §15.3 Proofs;
/// fa-waow). Fiscal-year closing and external export verification require
/// their own selected year or artifact.
const BOOK_VERIFY_TARGETS: [&str; 14] = [
    "projections",
    "periods",
    "schedules",
    "accumulator",
    "open-items",
    "availability",
    "usage",
    "fx-conversion",
    "retention",
    "entities",
    "registers",
    "functional-registers",
    "search",
    "replay",
];

/// `fa verify book`: every book-level verify target in one call, entities
/// and registers over every period. Each target emits its own event; then
/// `book_verification` names each target's verdict. Any target's
/// verification failure is exit 8; otherwise the first other failure (a
/// refusal, an I/O error) is returned as itself, after the remaining
/// targets ran.
fn verify_book(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2
        || args.flag("--period").is_some()
        || args.flag("--fiscal-year").is_some()
    {
        return Err(usage(
            "verify book runs every target over the whole book and takes no positional argument or period filter",
            "fa verify book --book <dir> --json",
        ));
    }
    let periods: Vec<String> = {
        let principal = ctx.principal(args);
        let capability = ctx.capability(args, &["read", "verify"])?;
        let book = ctx.books.open_admitted(args, |book| {
            admit_registers(book, principal, &capability, "verifying the book")
        })?;
        book.periods()?.into_iter().map(|p| p.code).collect()
    };
    let mut targets = Vec::new();
    let mut human = Vec::new();
    let mut failed = Vec::new();
    let mut first_error = None;
    for target in BOOK_VERIFY_TARGETS {
        let by_period = matches!(target, "entities" | "registers" | "functional-registers");
        let (verdict, detail) = if by_period && periods.is_empty() {
            ("skipped", "the book has no periods".to_string())
        } else {
            let mut sub = args.clone();
            sub.positional = vec![
                "verify".to_string(),
                if target == "functional-registers" {
                    "registers".to_string()
                } else {
                    target.to_string()
                },
            ];
            if target == "functional-registers" {
                sub.switches.push("--functional".to_string());
            }
            // The existing whole-book strict mode requires native caches.
            // Functional caches are optional; explicitly select them with
            // `verify registers --functional --require-materialized`.
            if target != "registers" {
                sub.switches.retain(|s| s != "--require-materialized");
            }
            if by_period {
                sub.flags.insert("--period".to_string(), periods.clone());
            }
            match verify_cmd(ctx, &sub) {
                Ok(()) => ("pass", String::new()),
                Err(fail) => {
                    let detail = crate::triage::describe(&fail);
                    // The document reader and certificate replay can report
                    // verification failures through their typed refusal/error.
                    let verification_failure = match &fail {
                        Fail::Verification { .. } => true,
                        Fail::Refusal(r) => r.exit == fa_journal::exit::VERIFICATION,
                        Fail::RefusalDetail(boxed) => {
                            boxed.0.exit == fa_journal::exit::VERIFICATION
                        }
                        Fail::Book(e) => e.exit() == fa_journal::exit::VERIFICATION,
                        _ => false,
                    };
                    if verification_failure {
                        failed.push(target);
                        ("fail", detail)
                    } else {
                        first_error.get_or_insert(fail);
                        ("error", detail)
                    }
                }
            }
        };
        human.push(if detail.is_empty() {
            format!("{target:<13} {verdict}")
        } else {
            format!("{target:<13} {verdict}: {detail}")
        });
        targets.push(obj(vec![
            ("target", s(target)),
            ("verdict", s(verdict)),
            ("detail", s(&detail)),
        ]));
    }
    let green = failed.is_empty() && first_error.is_none();
    ctx.out.event(
        "book_verification",
        vec![
            ("green", Json::Bool(green)),
            ("targets", Json::Arr(targets.clone())),
        ],
        &human.join("\n"),
    );
    if !failed.is_empty() {
        return Err(Fail::Verification {
            message: format!("book verification failed: {}", failed.join(", ")),
            detail: Json::Arr(targets),
            cite: Some(
                "plan §16: the journal is the truth; every derived structure refolds to it".into(),
            ),
            fix: Some(format!(
                "run each failing target alone for its finding: {}",
                failed
                    .iter()
                    .map(|t| {
                        if *t == "functional-registers" {
                            "fa verify registers --functional --period <code> --json".to_string()
                        } else if *t == "registers" && args.switch("--require-materialized") {
                            format!("fa verify {t} --require-materialized --json")
                        } else {
                            format!("fa verify {t} --json")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
            )),
        });
    }
    first_error.map_or(Ok(()), Err)
}

/// `fa verify fx-conversion [--as-known-at HEAD|<seq>|<RFC3339>]` (plan §6.4,
/// §15.3; FA-INV-01 `base`, `base-residual`, `realized-fx`): every FX-valued
/// entry recorded at the selected prefix, recomputed from the Rate documents
/// it cites under the law it names. Current whole-book read and verify are
/// admitted before the book is read; exit 8 on any drift.
fn verify_fx_conversion(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str =
        "fa verify fx-conversion --book <dir> [--as-known-at HEAD|<seq>|<RFC3339>] [--json]";
    if args.positional.len() > 2 {
        return Err(usage(
            "verify fx-conversion takes no extra positional arguments",
            EXAMPLE,
        ));
    }
    if args.flag("--period").is_some() || args.flag("--fiscal-year").is_some() {
        return Err(usage(
            "verify fx-conversion checks every valued entry at the selected prefix; it takes no period filter",
            EXAMPLE,
        ));
    }
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "verify"])?;
    let out = &ctx.out;
    let mut resolved_known_at = None;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        fa_policy::admit_read(&capability, principal, book.context().book_id)
            .and_then(|()| {
                fa_policy::require(
                    &capability,
                    fa_policy::Op::Verify,
                    "verifying FX conversions",
                )
            })
            .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.read_scope(principal, &capability)??;
        let (known_at, _) = known_at_flag(args, book, out)?;
        reject_future_functional_prefix(book, known_at)?;
        resolved_known_at = Some(known_at);
        Ok(())
    })?;
    let known_at = resolved_known_at.flatten();
    if let Some(seq) = known_at {
        out.at_prefix(&book, seq);
    } else {
        out.at_book(&book)?;
    }
    let v = book.verify_fx_conversions_with_history(&capability, known_at)??;
    out.at_prefix(&book, v.known_at);
    let valued: u64 = v.checked.values().sum();
    let fields = vec![
        ("known_at", Json::Int(i128::from(v.known_at.0))),
        ("valued_entries", Json::Int(i128::from(valued))),
        (
            "by_law",
            Json::Obj(
                v.checked
                    .iter()
                    .map(|(law, n)| (law.clone(), Json::Int(i128::from(*n))))
                    .collect(),
            ),
        ),
        (
            "drift",
            Json::Arr(
                v.drift
                    .iter()
                    .map(|d| {
                        obj(vec![
                            ("entry", s(format!("{:032x}", d.entry.0))),
                            ("recorded_at", Json::Int(i128::from(d.recorded_at.0))),
                            ("law", s(&d.law)),
                            ("problem", s(&d.problem)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ];
    if v.is_green() {
        out.event(
            "fx_conversion_verified",
            fields,
            &format!(
                "{valued} FX-valued entr{} recompute from their Rate documents at sequence {}",
                if valued == 1 { "y" } else { "ies" },
                v.known_at.0
            ),
        );
        Ok(())
    } else {
        Err(Fail::Verification {
            message: format!(
                "{} of {valued} FX-valued entries do not recompute: {}",
                v.drift.len(),
                v.drift
                    .iter()
                    .map(|d| format!("{:032x} ({}): {}", d.entry.0, d.law, d.problem))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            detail: obj(fields),
            cite: Some(
                "FA-INV-01 (`base`, `base-residual`, `realized-fx`: functional valuations recompute from the cited Rate documents under the named law)".into(),
            ),
            fix: Some(
                "retain this finding with fa verify fx-conversion --json and the same --book and --as-known-at; correct a mis-valued entry with a Reversal and a Replacement, never in place".into(),
            ),
        })
    }
}

fn verify_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.switch("--functional") {
        return verify_functional_registers_cmd(ctx, args);
    }
    let out = &ctx.out;
    let target = args.positional.get(1).map(String::as_str);
    if args.switch("--require-materialized") && !matches!(target, Some("book" | "registers")) {
        return Err(usage(
            "--require-materialized is supported only by verify book and verify registers",
            "fa verify book --require-materialized, or fa verify registers --period <code> --require-materialized",
        ));
    }
    if args.flag("--as-known-at").is_some()
        && !matches!(
            target,
            Some("periods" | "close" | "usage" | "fx-conversion" | "search")
        )
    {
        return Err(usage(
            "--as-known-at is supported only by verify periods, verify close, verify usage, verify fx-conversion and verify search",
            "select periods, close, usage, fx-conversion or search for historical verification, or omit --as-known-at",
        ));
    }
    match target {
        Some("book") => verify_book(ctx, args),
        Some("export") => crate::export::verify_export(ctx, args),
        Some("fx-conversion") => verify_fx_conversion(ctx, args),
        Some("search") => verify_search(ctx, args),
        Some("retention") => verify_retention(ctx, args),
        Some("accumulator") => notary::verify_accumulator(ctx, args),
        Some("close") => crate::closing::verify_close(ctx, args),
        Some("usage") => {
            if args.positional.len() != 2
                || args.flag("--period").is_some()
                || args.flag("--fiscal-year").is_some()
            {
                return Err(usage(
                    "verify usage checks every root, day and unit at one recorded prefix and takes no period filter",
                    "fa verify usage [--as-known-at HEAD|<seq>|<RFC3339>] --book <dir> --json",
                ));
            }
            let capability = ctx.capability(args, &["read", "verify"])?;
            let mut resolved_known_at = None;
            let mut book = ctx.books.open_admitted_unstamped(args, |book| {
                admit_whole_book_read(
                    book,
                    &capability,
                    &[fa_policy::Op::Verify],
                    "verifying daily usage",
                )?;
                let (known_at, _) = known_at_flag(args, book, out)?;
                if let Some(seq) = known_at {
                    let head = book.head()?;
                    if seq > head {
                        return Err(Fail::Refusal(fa_journal::Refusal::new(
                            fa_journal::refusal::code::STRUCTURE,
                            fa_journal::exit::USAGE,
                            format!(
                                "usage verification prefix {} exceeds the current head {}",
                                seq.0, head.0
                            ),
                            "plan §7.1 / §14.2 (usage is checked at one recorded prefix)",
                            format!("select a recorded sequence at or before {}", head.0),
                        )));
                    }
                }
                resolved_known_at = Some(known_at);
                Ok(())
            })?;
            let known_at = resolved_known_at.flatten();
            if let Some(seq) = known_at {
                out.at_prefix(&book, seq);
            } else {
                out.at_book(&book)?;
            }
            let verified = verify_usage_at(&mut book, &capability, known_at)?;
            out.at_prefix(&book, verified.known_at);
            out.event(
                "usage_verified",
                usage_fields(&verified),
                &format!(
                    "daily usage verified from immutable history: {} charges, {} cells agree at {}",
                    verified.charges_checked, verified.cells_checked, verified.known_at.0
                ),
            );
            Ok(())
        }
        Some("entities") => {
            if args.positional.len() != 2 {
                return Err(usage(
                    "verify entities takes no positional argument",
                    "fa verify entities (--period <code>)... | --fiscal-year N --book <dir> --json",
                ));
            }
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["read", "verify"])?;
            let book = ctx.books.open_admitted(args, |book| {
                admit_registers(
                    book,
                    principal,
                    &capability,
                    "verifying per-entity registers",
                )
            })?;
            let periods = selected_periods(args, &book)?;
            out.effective(periods_selector(&periods));
            let mut details = Vec::new();
            let mut findings = Vec::new();
            for p in &periods {
                let v = book.verify_entities(p)?;
                findings.extend(v.findings.iter().map(|f| format!("{p}: {f}")));
                details.push(obj(vec![
                    ("period", s(p)),
                    ("green", Json::Bool(v.is_green())),
                    ("known_at", Json::Int(i128::from(v.known_at.0))),
                    ("cells_checked", Json::Int(v.cells_checked as i128)),
                    ("entries_checked", Json::Int(v.entries_checked as i128)),
                    ("fold_digest", s(hex(&v.fold_digest))),
                    ("findings", Json::Arr(v.findings.iter().map(s).collect())),
                ]));
            }
            if findings.is_empty() {
                out.event(
                    "entities_verified",
                    vec![("periods", Json::Arr(details))],
                    &format!(
                        "per-entity registers verified by refold: {} green",
                        periods.join(", ")
                    ),
                );
                Ok(())
            } else {
                Err(Fail::Verification {
                    message: format!(
                        "per-entity registers differ from the journal: {}",
                        findings.join("; ")
                    ),
                    detail: Json::Arr(details),
                    cite: Some(
                        "FA-INV-01.per-entity (entity cells sum to the plain fold; every entry balances per unit and entity)"
                            .into(),
                    ),
                    fix: Some(
                        "retain this finding: the journal is the truth and derived registers are rebuilt from it (fa registers materialize --period <code> --yes)"
                            .into(),
                    ),
                })
            }
        }
        Some("registers") => {
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["read", "verify"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_registers(book, principal, &capability, "verifying derived registers")
            })?;
            let periods = selected_periods(args, &book)?;
            verify_usage_at(&mut book, &capability, None)?;
            out.effective(periods_selector(&periods));
            let mut all_green = true;
            let mut details = Vec::new();
            let mut diagnostics = Vec::new();
            let mut actions = Vec::new();
            let mut repairs = Vec::new();
            let mut failing: Vec<&str> = Vec::new();
            let mut maintenance: Vec<&str> = Vec::new();
            let codes: Vec<&str> = periods.iter().map(String::as_str).collect();
            for (p, v) in periods.iter().zip(book.verify_registers_each(&codes)?) {
                let v = match v {
                    Ok(v) => v,
                    Err(BookError::Registers(fa_registers::RegisterError::ProjectionDrift(
                        why,
                    )))
                    | Err(BookError::Registers(fa_registers::RegisterError::Kernel(
                        fa_journal::KernelError::Corrupt(why),
                    ))) => {
                        return Err(Fail::Verification {
                            message: format!("register verification failed in {p}: {why}"),
                            detail: obj(vec![("period", s(p)), ("problem", s(&why))]),
                            cite: Some("FA-INV-04 (registers are derived from the journal)".into()),
                            fix: Some(format!(
                                "retain this finding (`fa verify registers --period {p} --json`); if repair is intended, run `fa registers materialize --period {p} --yes --json`"
                            )),
                        });
                    }
                    Err(error) => return Err(error.into()),
                };
                diagnostics.extend(v.projection_errors.iter().map(|e| format!("{p}: {e}")));
                if !v.drift.is_empty() {
                    diagnostics.push(format!("{p}: {} posted cells differ", v.drift.len()));
                }
                if !v.pending_drift.is_empty() {
                    diagnostics.push(format!(
                        "{p}: {} pending cells differ",
                        v.pending_drift.len()
                    ));
                }
                all_green &= v.is_green();
                if !v.is_green() {
                    failing.push(p.as_str());
                    repairs.push(format!("--period {p}"));
                }
                if args.switch("--require-materialized")
                    && v.is_green()
                    && (v.cache_status != fa_registers::CacheStatus::Verified || v.stale)
                {
                    maintenance.push(p.as_str());
                }
                if v.is_green() && v.stale {
                    if v.cache_status == fa_registers::CacheStatus::Verified {
                        out.warn(format!(
                            "{p}: verified cache has {} unread journal entries; run fa registers advance --period {p} --json",
                            v.lag_entries
                        ));
                    }
                    actions.push((
                        format!("fa registers advance --period {p} --json"),
                        "consume unread journal entries after the verified cache prefix".into(),
                    ));
                }
                if v.cache_status == fa_registers::CacheStatus::Uninitialized {
                    // An absent cache is lag, never drift (fa-0hs4.5).
                    let unread = if v.lag_entries == 0 {
                        String::new()
                    } else {
                        format!(" ({} journal entries unread)", v.lag_entries)
                    };
                    out.warn(format!(
                        "{p}: register cache is uninitialized; no processed prefix is certified; initialize it with fa registers advance --period {p} --json{unread}"
                    ));
                }
                details.push(obj(vec![
                    ("period", s(p)),
                    ("green", Json::Bool(v.is_green())),
                    (
                        "cache_status",
                        s(match v.cache_status {
                            fa_registers::CacheStatus::Uninitialized => "uninitialized",
                            fa_registers::CacheStatus::Verified => "verified",
                            fa_registers::CacheStatus::Corrupt => "corrupt",
                        }),
                    ),
                    (
                        "verified_through",
                        v.verified_through
                            .map_or(Json::Null, |s| Json::Int(i128::from(s.0))),
                    ),
                    ("stale", Json::Bool(v.stale)),
                    ("lag_entries", Json::Int(v.lag_entries as i128)),
                    ("cells_checked", Json::Int(v.cells_checked as i128)),
                    ("refold_digest", s(hex(&v.refold_digest))),
                    (
                        "stored_digest",
                        v.stored_digest.map_or(Json::Null, |d| s(hex(&d))),
                    ),
                    ("drift", Json::Arr(drift_json(&v.drift))),
                    ("pending_drift", Json::Arr(drift_json(&v.pending_drift))),
                    (
                        "projection_errors",
                        Json::Arr(v.projection_errors.iter().map(s).collect()),
                    ),
                ]));
            }
            if all_green && !maintenance.is_empty() {
                return Err(Fail::Verification {
                    message: format!(
                        "register caches are uninitialized or stale in {}",
                        maintenance.join(", ")
                    ),
                    detail: Json::Arr(details),
                    cite: Some(
                        "--require-materialized (operator requires initialized, current register caches)"
                            .into(),
                    ),
                    fix: Some(format!(
                        "initialize or advance the selected caches with the same --book: {}",
                        maintenance
                            .iter()
                            .map(|p| format!("fa registers advance --period {p} --json"))
                            .collect::<Vec<_>>()
                            .join("; ")
                    )),
                });
            }
            if all_green {
                out.event_with_actions(
                    "registers_verified",
                    vec![("periods", Json::Arr(details))],
                    &format!("registers verified by refold: {} green", periods.join(", ")),
                    &actions,
                );
                Ok(())
            } else {
                Err(Fail::Verification {
                    message: format!(
                        "stored registers differ from the refold in {}{}",
                        failing.join(", "),
                        if diagnostics.is_empty() {
                            String::new()
                        } else {
                            format!("; {}", diagnostics.join("; "))
                        }
                    ),
                    detail: Json::Arr(details),
                    cite: Some("FA-INV-04 (registers are derived from the journal)".into()),
                    fix: Some(format!(
                        "retain this verification finding; if repair is intended, run fa registers materialize {} --yes --json with the same --book",
                        repairs.join(" ")
                    )),
                })
            }
        }
        Some("projections") => {
            if args.positional.len() != 2 {
                return Err(usage(
                    "unexpected verify projections argument",
                    "fa verify projections --book <dir> [--json]",
                ));
            }
            if args.flag("--period").is_some() || args.flag("--fiscal-year").is_some() {
                return Err(usage(
                    "verify projections checks every entry at the current head and takes no period filter",
                    "fa verify projections --book <dir> [--json]",
                ));
            }
            let capability = ctx.capability(args, &["read", "verify"])?;
            let book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(
                    book,
                    &capability,
                    &[fa_policy::Op::Verify],
                    "verifying leg projections",
                )
            })?;
            let v = book.verify_projections(None)?;
            out.known_at(v.known_at);
            let fields = vec![
                ("known_at", Json::Int(i128::from(v.known_at.0))),
                ("entries_checked", Json::Int(v.entries_checked as i128)),
                ("legs_checked", Json::Int(v.legs_checked as i128)),
                ("edges_checked", Json::Int(v.edges_checked as i128)),
                ("drift", Json::Arr(v.drift.iter().map(s).collect())),
            ];
            if v.is_green() {
                out.event(
                    "projections_verified",
                    fields,
                    &format!(
                        "leg projections verified against canonical payloads: {} entries, {} legs, {} edges at {}",
                        v.entries_checked, v.legs_checked, v.edges_checked, v.known_at.0
                    ),
                );
                Ok(())
            } else {
                Err(Fail::Verification {
                    message: format!(
                        "leg projections differ from canonical entry payloads: {}",
                        v.drift.join("; ")
                    ),
                    detail: obj(fields),
                    cite: Some("FA-INV-16 (leg projections equal entry payloads)".into()),
                    fix: Some(
                        "retain this finding with fa verify projections --json and the same --book; then preview the repair from the journal with fa recover projections --dry-run --json, and publish it with --yes if intended".into(),
                    ),
                })
            }
        }
        Some("availability") => {
            let capability = ctx.capability(args, &["read", "verify"])?;
            let book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(
                    book,
                    &capability,
                    &[fa_policy::Op::Verify],
                    "verifying availability",
                )
            })?;
            let v = book.verify_availability()?;
            let units = &book.context().units;
            let unit_of: std::collections::BTreeMap<String, fa_money::UnitId> = book
                .accounts()?
                .into_iter()
                .filter_map(|a| match a.unit_policy {
                    UnitPolicy::Single(u) => Some((a.code, u)),
                    _ => None,
                })
                .collect();
            let amount = |code: &str, m: i128| -> Result<Json, Fail> {
                let unit = unit_of.get(code).ok_or_else(|| {
                    Fail::Internal(format!("limited account `{code}` has no single unit"))
                })?;
                Ok(s(render_amount(Amount::new(*unit, m), units)?))
            };
            let fields = availability_fields(&v, &amount)?;
            if v.is_green() {
                out.event(
                    "availability_verified",
                    fields,
                    &format!(
                        "availability verified by refold: {} limited accounts, {} cells, stored cells agree",
                        v.accounts_checked, v.cells_checked
                    ),
                );
                Ok(())
            } else {
                Err(Fail::Verification {
                    message: format!(
                        "{} limited accounts' stored cells differ from the refold",
                        v.drift.len()
                    ),
                    detail: obj(fields),
                    cite: None,
                    fix: None,
                })
            }
        }
        Some("open-items") => {
            let capability = ctx.capability(args, &["read", "verify"])?;
            let book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(
                    book,
                    &capability,
                    &[fa_policy::Op::Verify],
                    "verifying open items",
                )
            })?;
            let v = book.verify_open_items()?;
            let drift: Vec<Json> = v
                .drift
                .iter()
                .map(|d| {
                    obj(vec![
                        ("entry", s(format!("{:032x}", d.entry.0))),
                        ("ordinal", Json::Int(i128::from(d.ordinal))),
                        ("stored", d.stored.map_or(Json::Null, Json::Int)),
                        ("refolded", Json::Int(d.refolded)),
                    ])
                })
                .collect();
            let fields = vec![
                ("known_at", Json::Int(i128::from(v.known_at.0))),
                ("legs_checked", Json::Int(v.legs_checked as i128)),
                ("drift", Json::Arr(drift)),
            ];
            if v.is_green() {
                out.event(
                    "open_items_verified",
                    fields,
                    &format!(
                        "open items verified by refold: {} legs, applied mirrors agree",
                        v.legs_checked
                    ),
                );
                Ok(())
            } else {
                Err(Fail::Verification {
                    message: format!(
                        "{} applied mirrors differ from the open-item fold",
                        v.drift.len()
                    ),
                    detail: obj(fields),
                    cite: Some(
                        "FA-INV-04.open-amount (an applied mirror is the fold of SETTLES and UNSETTLES over the lineage)".into(),
                    ),
                    fix: Some(
                        "retain this finding with fa verify open-items --json and the same --book; the leg-projection recovery rebuilds applied mirrors from the journal: preview it with fa recover projections --dry-run --json, and publish it with --yes if intended".into(),
                    ),
                })
            }
        }
        Some("schedules") => {
            if args.positional.len() > 2 {
                return Err(usage(
                    "verify schedules takes no extra positional arguments",
                    "fa verify schedules --book <dir> [--json]",
                ));
            }
            if args.flag("--period").is_some() || args.flag("--fiscal-year").is_some() {
                return Err(usage(
                    "verify schedules checks every Schedule vertex at the current head and takes no period filter",
                    "fa verify schedules --book <dir> [--json]",
                ));
            }
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["read", "verify"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                fa_policy::admit_read(&capability, principal, book.context().book_id)
                    .and_then(|()| {
                        fa_policy::require(
                            &capability,
                            fa_policy::Op::Verify,
                            "verifying schedules",
                        )
                    })
                    .and_then(|()| {
                        fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
                    })
                    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                book.read_scope(principal, &capability)??;
                Ok(())
            })?;
            let v = book.verify_schedules_with_history(&capability)??;
            let fields = vec![
                ("schedules_checked", Json::Int(v.schedules_checked as i128)),
                ("executed", Json::Int(v.executed as i128)),
                ("cancelled", Json::Int(v.cancelled as i128)),
                ("drift", Json::Arr(v.drift.iter().map(s).collect())),
            ];
            if v.is_green() {
                out.event(
                    "schedules_verified",
                    fields,
                    &format!(
                        "schedules verified by refold: {} schedules ({} executed, {} cancelled), mirrors agree",
                        v.schedules_checked, v.executed, v.cancelled
                    ),
                );
                Ok(())
            } else {
                Err(Fail::Verification {
                    message: format!(
                        "{} schedule mirrors differ from the journal fold: {}",
                        v.drift.len(),
                        v.drift.join("; ")
                    ),
                    detail: obj(fields),
                    cite: Some("FA-INV-04 (schedules and SCHEDULED_BY mirrors are derived from the journal)".into()),
                    fix: Some(
                        "retain this finding with fa verify schedules --json and the same --book".into(),
                    ),
                })
            }
        }
        Some("periods") => {
            if args.positional.len() > 2 {
                return Err(usage(
                    "verify periods takes no extra positional arguments",
                    "fa verify periods --book <dir> [--as-known-at HEAD|<seq>|<RFC3339>] [--json]",
                ));
            }
            if args.flag("--period").is_some() || args.flag("--fiscal-year").is_some() {
                return Err(usage(
                    "verify periods checks complete journal history and every Period at the selected prefix; it takes no period filter",
                    "fa verify periods --book <dir> [--as-known-at HEAD|<seq>|<RFC3339>] [--json]",
                ));
            }
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["read", "verify"])?;
            let mut resolved_known_at = None;
            let mut book = ctx.books.open_admitted_unstamped(args, |book| {
                // Admit current whole-book authority on trunk before branch
                // selection, timestamp resolution, or native history loading.
                fa_policy::admit_read(&capability, principal, book.context().book_id)
                    .and_then(|()| {
                        fa_policy::require(
                            &capability,
                            fa_policy::Op::Verify,
                            "verifying complete period history",
                        )
                    })
                    .and_then(|()| {
                        fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
                    })
                    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                book.read_scope(principal, &capability)??;
                let (known_at, _) = known_at_flag(args, book, out)?;
                if let Some(seq) = known_at {
                    let head = book.head()?;
                    if seq > head {
                        return Err(Fail::Refusal(fa_journal::Refusal::new(
                            fa_journal::refusal::code::STRUCTURE,
                            fa_journal::exit::USAGE,
                            format!(
                                "verification prefix {} exceeds the book head {}",
                                seq.0, head.0
                            ),
                            "plan §7.1 (recorded prefixes)",
                            format!("verify at or before {}", head.0),
                        )));
                    }
                }
                resolved_known_at = Some(known_at);
                Ok(())
            })?;
            let known_at = resolved_known_at.flatten();
            if let Some(seq) = known_at {
                out.at_prefix(&book, seq);
            } else {
                out.at_book(&book)?;
            }
            let verified = match book.verify_periods_with_history(principal, &capability, known_at)
            {
                Ok(result) => result?,
                Err(BookError::Kernel(fa_journal::KernelError::Corrupt(problem))) => {
                    return Err(Fail::Verification {
                        message: format!("period history verification failed: {problem}"),
                        detail: obj(vec![("problem", s(&problem))]),
                        cite: Some("FA-INV-02 (immutable journal history and rebuildable period state)".into()),
                        fix: Some(
                            "retain this finding with fa verify periods --json and the same --book and --as-known-at; preserve the original native history".into(),
                        ),
                    });
                }
                Err(error) => return Err(error.into()),
            };
            let history = verified.history;
            let v = verified.periods;
            out.at_prefix(&book, v.known_at);
            let periods: Vec<Json> = v
                .periods
                .iter()
                .map(|p| {
                    obj(vec![
                        ("code", s(&p.code)),
                        ("fiscal_year", Json::Int(i128::from(p.fiscal_year))),
                        ("ordinal", Json::Int(i128::from(p.ordinal))),
                        ("kind", s(kind_name(p.kind))),
                        ("born_state", s(p.born_state.name())),
                        (
                            "stored_state",
                            p.stored_state.map_or(Json::Null, |st| s(st.name())),
                        ),
                        ("refolded_state", s(p.refolded_state.name())),
                        ("transitions", Json::Int(p.transitions as i128)),
                        ("green", Json::Bool(p.green)),
                    ])
                })
                .collect();
            let fields = vec![
                ("known_at", Json::Int(i128::from(v.known_at.0))),
                ("periods_checked", Json::Int(v.periods_checked as i128)),
                ("legacy_periods", Json::Int(v.legacy_periods as i128)),
                (
                    "history_commits_checked",
                    Json::Int(i128::from(history.commits_checked)),
                ),
                (
                    "history_entries_checked",
                    Json::Int(history.entries_checked as i128),
                ),
                (
                    "transitions_checked",
                    Json::Int(v.transitions_checked as i128),
                ),
                ("periods", Json::Arr(periods)),
                ("drift", Json::Arr(v.drift.iter().map(s).collect())),
            ];
            if v.is_green() {
                out.event(
                    "periods_verified",
                    fields,
                    &format!(
                        "periods verified through native history: {} commits, {} immutable entries, {} periods, {} transition(s); state mirrors agree at {}{}",
                        history.commits_checked, history.entries_checked,
                        v.periods_checked, v.transitions_checked, v.known_at.0,
                        if v.legacy_periods == 0 { String::new() } else {
                            format!("; {} legacy period(s) use the calendar baseline without journaled creation provenance", v.legacy_periods)
                        }
                    ),
                );
                Ok(())
            } else {
                Err(Fail::Verification {
                    message: format!(
                        "{} period state or mirror discrepancy(s) found: {}",
                        v.drift.len(),
                        v.drift.join("; ")
                    ),
                    detail: obj(fields),
                    cite: Some("FA-INV-02 (period state is a rebuildable projection of immutable birth declarations and PeriodControl transitions)".into()),
                    fix: Some(
                        "retain this finding with fa verify periods --json and the same --book and --as-known-at".into(),
                    ),
                })
            }
        }
        Some("replay") => {
            // Replay verification (plan §15.2, §16): every accounting
            // commit's recorded rows are replayed into a fresh scratch book
            // and checked against the source pair by pair, entry by entry and
            // fold by fold. It proves the retained history reproduces the
            // book's accounting state; it does not re-perform the posting
            // laws (rows are copied, not re-posted, and both sides fold with
            // the same code).
            if args.positional.len() != 2
                || args.flag("--period").is_some()
                || args.flag("--fiscal-year").is_some()
                || args
                    .flag("--branch")
                    .is_some_and(|branch| branch != "trunk")
            {
                return Err(usage(
                    "verify replay checks the whole trunk history and takes no argument or branch filter",
                    "fa verify replay --book <dir> [--json]",
                ));
            }
            let reader = ctx.capability(args, &["read", "verify"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(
                    book,
                    &reader,
                    &[fa_policy::Op::Verify],
                    "verifying a book replay",
                )
            })?;
            let keys = BookKeys::generate(&Entropy::production())?;
            let (scratch, map) =
                book.replay_into_scratch(&reader, None, keys, Entropy::production())??;
            let v = book.verify_replay(&reader, &scratch, &map)??;
            out.known_at(map.source_prefix);
            out.event(
                "replay_verified",
                vec![
                    ("source_prefix", Json::Int(i128::from(map.source_prefix.0))),
                    ("commits", Json::Int(map.pairs.len() as i128)),
                    ("pairs_checked", Json::Int(v.pairs_checked as i128)),
                    ("entries_checked", Json::Int(v.entries_checked as i128)),
                    ("folds_checked", Json::Int(v.folds_checked as i128)),
                    ("seq_map_digest", s(hex(&v.seq_map_digest))),
                ],
                &format!(
                    "history through {} replayed into a fresh scratch book: {} commits, {} entries and {} period folds agree with the source",
                    map.source_prefix.0, v.pairs_checked, v.entries_checked, v.folds_checked
                ),
            );
            Ok(())
        }
        other => Err(unhandled("verify", other)),
    }
}

pub(crate) fn open_items_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const RENDER_EXAMPLE: &str = "fa open-items --account 1200 [--render md | --render pdfa --out open-items.pdf] --book <dir>";
    let render_req = render_request(args, RENDER_EXAMPLE)?;
    if render_req.is_some() && args.flag("--account").is_none() {
        return Err(usage(
            "`fa open-items --render` renders one account's open-items schedule: pass --account <code>",
            RENDER_EXAMPLE,
        ));
    }
    if args.positional.len() != 1 {
        return Err(usage(
            "unexpected open-items argument",
            "fa open-items [--account <code>] [--as-of YYYY-MM-DD] [--as-known-at HEAD|<seq>|<RFC3339>] --book <dir>",
        ));
    }
    if args.flag_all("--as-of").len() > 1 {
        return Err(usage(
            "--as-of may be supplied only once",
            "fa open-items --help",
        ));
    }
    if args.flag_all("--certificate-out").len() > 1 {
        return Err(usage(
            "--certificate-out may be supplied only once",
            "fa open-items --help",
        ));
    }
    for flag in ["--csv-out", "--applications-csv-out"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("{flag} may be supplied only once"),
                "fa open-items --help",
            ));
        }
    }
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let as_of_day = if let Some(as_of) = args.flag("--as-of") {
        if certify {
            return Err(usage(
                "--as-of open-items snapshot cannot be combined with --certify; use `fa gl aging` for effective-date aging",
                "fa open-items [--account <code>] --as-of YYYY-MM-DD --book <dir>",
            ));
        }
        Some(DateDay::parse(as_of).map_err(|e| {
            usage(
                format!("{e}; --as-of requires a civil date; instant selectors are unsupported"),
                "--as-of YYYY-MM-DD",
            )
        })?)
    } else {
        None
    };
    let who = ctx.principal(args);
    let read_cap = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    let certify_cap = if as_of_day.is_none() && certify {
        Some(read_cap.clone())
    } else {
        None
    };
    let is_scenario_branch = args
        .flag("--branch")
        .is_some_and(|branch| branch != "trunk");
    let mut resolved_coordinate = None;
    let mut admitted_seq = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if let Some(capability) = certify_cap.as_ref() {
            admit_direct_certification(
                book,
                capability,
                "certifying and retaining an open-items report",
            )?;
            let known_at = if !is_scenario_branch {
                let coordinate = known_at_read_flag(args, book, out, capability)?;
                resolved_coordinate = Some(coordinate);
                coordinate.0
            } else {
                None
            };
            prepare_native_certificate_history(book, capability, known_at)?;
        } else {
            let scope = book.read_scope(who, &read_cap)??;
            if !is_scenario_branch {
                let coordinate = known_at_read_flag(args, book, out, &read_cap)?;
                let seq = if let Some(day) = as_of_day {
                    scope.admit_as_of(day, coordinate.0)??
                } else {
                    let account = args
                        .flag("--account")
                        .map(|code| account_vid(book.context().book_id, code));
                    scope.admit_report(&ReportSelection::OpenItems { account }, coordinate.0)??
                };
                if let Some(requested) = coordinate.0 {
                    let head = book.head()?;
                    if requested > head {
                        return Err(Fail::Book(BookError::Registers(
                            fa_registers::RegisterError::InvalidSelection(format!(
                                "known-at sequence {} is beyond book head {}",
                                requested.0, head.0
                            )),
                        )));
                    }
                }
                resolved_coordinate = Some(coordinate);
                admitted_seq = Some(seq);
            }
        }
        Ok(())
    })?;
    let account = args
        .flag("--account")
        .map(|code| account_vid(book.context().book_id, code));
    let (known_at, requested_utc_ns) = match resolved_coordinate {
        Some(coordinate) => coordinate,
        None => known_at_read_flag(args, &book, out, &read_cap)?,
    };
    if let Some(seq) = admitted_seq {
        out.at_prefix(&book, seq);
    } else if let Some(seq) = known_at {
        out.at_prefix(&book, seq);
    } else {
        out.at_book(&book)?;
    }
    let (report, certificate) = if let Some(day) = as_of_day {
        // Judged against the scope caveats before the query is constructed
        // (doctrine 8, fa-0x0): the snapshot reaches every period that
        // starts by its day.
        book.read_scope(who, &read_cap)??
            .admit_as_of(day, known_at)??;
        let snapshot = book.open_items_as_of(account, day, known_at)?;
        out.effective(format!("as-of:{day}"));
        let chart = book.accounts()?;
        let needed: std::collections::BTreeSet<VId> = snapshot
            .items
            .iter()
            .map(|i| i.account)
            .chain(account)
            .collect();
        let mut accounts = std::collections::BTreeMap::new();
        for row in chart {
            if row.created_at <= snapshot.known_at && needed.contains(&row.vid) {
                accounts.insert(row.vid, row);
            }
        }
        if let Some(acc) = account
            && !accounts.contains_key(&acc)
        {
            return Err(
                BookError::Registers(fa_registers::RegisterError::InvalidSelection(format!(
                    "unknown account {:032x} at sequence {}",
                    acc.0, snapshot.known_at.0
                )))
                .into(),
            );
        }
        (
            fa_registers::open_items::OpenItemsReport {
                known_at: snapshot.known_at,
                account_filter: account,
                accounts,
                items: snapshot.items,
            },
            None,
        )
    } else if let Some(capability) = certify_cap.as_ref() {
        book.prepare_native_certificate_history(capability, known_at)?;
        let selection = ReportSelection::OpenItems { account };
        book.read_scope(who, &read_cap)??
            .admit_report(&selection, known_at)??;
        let certified = match requested_utc_ns {
            Some(instant) => book.certify_report_at_instant(selection, instant)??,
            None => book.certify_report(selection, known_at)??,
        };
        out.time_selection(certified.certificate.time_selection.as_ref());
        let ReportOutput::OpenItems(report) = certified.report else {
            return Err(Fail::Internal(
                "open-items certification returned another report kind".into(),
            ));
        };
        (report, Some(certified.certificate))
    } else {
        // Open items reach the whole book (doctrine 8, fa-0x0).
        book.read_scope(who, &read_cap)??
            .admit_report(&ReportSelection::OpenItems { account }, known_at)??;
        (book.open_items_report(account, known_at)?, None)
    };
    validate_open_items_report(&report, &book.context().units)?;
    let rendering = render_req
        .as_ref()
        .map(|request| {
            let acc_vid = account.ok_or_else(|| {
                usage(
                    "`fa open-items --render` requires --account <code>",
                    RENDER_EXAMPLE,
                )
            })?;
            let acc_row = report.accounts.get(&acc_vid).ok_or_else(|| {
                Fail::Internal(format!(
                    "open-items report omits account {:032x}",
                    acc_vid.0
                ))
            })?;
            let mut item_units: std::collections::BTreeSet<u32> =
                report.items.iter().map(|i| i.unit_id).collect();
            let unit_id = match item_units.len() {
                0 => book.spec()?.base_unit.0,
                1 => item_units.pop_first().unwrap(),
                _ => {
                    return Err(usage(
                        "`fa open-items --render` requires a single-currency open-items set",
                        RENDER_EXAMPLE,
                    ));
                }
            };
            let specs = unit_format_specs(&book.context().units, [unit_id])?;
            let mut ir_items = Vec::with_capacity(report.items.len());
            for item in &report.items {
                let settled = item
                    .original
                    .checked_sub(item.open)
                    .ok_or_else(|| Fail::Internal("open-items settled amount overflow".into()))?;
                ir_items.push(fa::OpenItemIrRow {
                    item_vid_hex: format!("{:032x}:{}", item.entry.0, item.ordinal),
                    effective_date: item.effective_date.render(),
                    counterparty_or_memo: format!("leg {}", item.ordinal),
                    original_amount: item.original,
                    settled_amount: settled,
                    open_amount: item.open,
                });
            }
            let input = fa::OpenItemsIrInput {
                book_id: book.context().book_id,
                branch_id: Id128::TRUNK,
                known_at: report.known_at.0,
                account_code: acc_row.code.clone(),
                account_name: acc_row.name.clone(),
                unit_id,
                items: ir_items,
            };
            let ir = fa::render_open_items_ir(&input, &specs)
                .map_err(|e| Fail::Internal(format!("open-items IR: {e}")))?;
            let rendering = render_ir(&book, &ctx.files, request, &ir)?;
            write_rendering(&ctx.files, request, &rendering)?;
            Ok::<_, Fail>(rendering)
        })
        .transpose()?;
    // The same report as text CSV (fa-registers' exact exporters): every
    // item with its original, applied and open mantissas, and every
    // application against those items, undone ones included. New files only,
    // written after admission.
    type Csv = fn(
        &fa_registers::open_items::OpenItemsReport,
    ) -> Result<String, fa_registers::RegisterError>;
    let exporters: [(&str, Csv); 2] = [
        (
            "--csv-out",
            fa_registers::open_items::OpenItemsReport::to_csv,
        ),
        (
            "--applications-csv-out",
            fa_registers::open_items::OpenItemsReport::applications_to_csv,
        ),
    ];
    for (flag, render) in exporters {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("{flag} may be supplied only once"),
                "fa open-items --help",
            ));
        }
        if let Some(path) = args.flag(flag) {
            let csv = render(&report).map_err(BookError::Registers)?;
            write_new_output_file(&ctx.files, path, csv.as_bytes(), "open-items", flag)?;
        }
    }
    let retained = certificate
        .as_ref()
        .zip(certify_cap.as_ref())
        .map(|(certificate, cap)| {
            notary::retain_report_certificate(&mut book, &ctx.files, args, certificate, cap)
        })
        .transpose()?;
    let digest = certificate
        .as_ref()
        .map(|certificate| hex(&certificate.digest));
    render_open_items(out, &book, &report, digest.as_deref())?;
    if let (Some(certificate), Some((bytes, retained))) = (certificate.as_ref(), retained) {
        notary::emit_report_certificate(out, args, certificate, &bytes, &retained);
    }
    if let (Some(request), Some(rendering)) = (render_req.as_ref(), rendering) {
        emit_rendering(out, request, rendering);
    }
    Ok(())
}

/// Refuse corrupt presentation inputs before retaining or emitting a report.
fn validate_open_items_report(
    report: &fa_registers::open_items::OpenItemsReport,
    units: &fa_money::UnitRegistry,
) -> Result<(), Fail> {
    for account in report
        .items
        .iter()
        .map(|item| item.account)
        .chain(report.account_filter)
    {
        if !report.accounts.contains_key(&account) {
            return Err(Fail::Internal(format!(
                "open-items report omits account {:032x} at sequence {}",
                account.0, report.known_at.0
            )));
        }
    }
    for item in &report.items {
        registered_unit_code(fa_money::UnitId(item.unit_id), units)?;
    }
    Ok(())
}

/// Account labels and item history belong to the same resolved snapshot.
/// Replay uses this renderer without observing the present chart.
pub(crate) fn render_open_items(
    out: &Out,
    book: &Book,
    report: &fa_registers::open_items::OpenItemsReport,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    validate_open_items_report(report, &book.context().units)?;
    out.known_at(report.known_at);
    let items = &report.items;
    let code_of = |vid: VId| {
        report
            .accounts
            .get(&vid)
            .map(|account| account.code.as_str())
            .ok_or_else(|| {
                Fail::Internal(format!(
                    "open-items report omits account {:032x} at sequence {}",
                    vid.0, report.known_at.0
                ))
            })
    };
    let filter = report.account_filter.map(code_of).transpose()?;
    let render = |unit: u32, m: i128| {
        render_amount(
            Amount::new(fa_money::UnitId(unit), m),
            &book.context().units,
        )
    };
    let rows: Vec<Json> = items
        .iter()
        .map(|i| {
            Ok(obj(vec![
                ("entry", s(format!("{:032x}", i.entry.0))),
                ("ordinal", Json::Int(i128::from(i.ordinal))),
                ("account", s(code_of(i.account)?)),
                (
                    "side",
                    s(if i.side == Side::Debit {
                        "debit"
                    } else {
                        "credit"
                    }),
                ),
                ("effective_date", s(i.effective_date.render())),
                ("recorded_at", Json::Int(i128::from(i.recorded_at.0))),
                ("original", s(render(i.unit_id, i.original)?)),
                ("applied", s(render(i.unit_id, i.applied)?)),
                ("applied_out", s(render(i.unit_id, i.applied_out)?)),
                ("open", s(render(i.unit_id, i.open)?)),
                (
                    "applications",
                    Json::Arr(
                        i.applications
                            .iter()
                            .map(|a| {
                                Ok(obj(vec![
                                    ("entry", s(format!("{:032x}", a.entry.0))),
                                    ("ordinal", Json::Int(i128::from(a.ordinal))),
                                    ("amount", s(render(i.unit_id, a.amount)?)),
                                    ("recorded_at", Json::Int(i128::from(a.recorded_at.0))),
                                    ("live", Json::Bool(a.live)),
                                ]))
                            })
                            .collect::<Result<_, Fail>>()?,
                    ),
                ),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    if out.json {
        out.event_with_certificate(
            "open_items",
            vec![
                ("account", filter.map_or(Json::Null, s)),
                ("count", Json::Int(items.len() as i128)),
                ("items", Json::Arr(rows)),
            ],
            "",
            certificate,
        );
    } else {
        out.line(out.style().header(&format!(
            "{:<10} {:<34} {:>3} {:<6} {:>18} {:>18} {:>18} {:>18}",
            "account", "entry", "leg", "side", "original", "applied", "applied_out", "open"
        )));
        for i in items {
            out.line(format!(
                "{:<10} {:<34} {:>3} {:<6} {:>18} {:>18} {:>18} {:>18}",
                code_of(i.account)?,
                format!("{:032x}", i.entry.0),
                i.ordinal,
                if i.side == Side::Debit {
                    "debit"
                } else {
                    "credit"
                },
                render(i.unit_id, i.original)?,
                render(i.unit_id, i.applied)?,
                render(i.unit_id, i.applied_out)?,
                render(i.unit_id, i.open)?
            ));
        }
        out.line(format!("{} open item(s)", items.len()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// gl (detail | roll-forward | aging | cash-flow)
// ---------------------------------------------------------------------------

/// Called after current read admission. Existing GL certificate formats bind
/// a sequence, so an instant request must not silently lose its TimeEvidence.
fn gl_known_at(args: &Args, book: &Book, out: &Out) -> Result<Option<CommitSeq>, Fail> {
    let (known_at, requested_utc_ns) = known_at_flag(args, book, out)?;
    if let (Some(sequence), Some(_)) = (known_at, requested_utc_ns)
        && (args.switch("--certify") || args.flag("--certificate-out").is_some())
    {
        // The format refusal can leave the opener before its usual stamp.
        out.at_prefix(book, sequence);
        return Err(usage(
            "GL certificates bind a recorded sequence; instant-resolution evidence is not part of this certificate format",
            format!(
                "use --as-known-at {} to certify this resolved GL report",
                sequence.0
            ),
        ));
    }
    Ok(known_at)
}

pub(crate) fn parse_gl_scope(
    args: &Args,
    book: &impl ReadSource,
    capability: &Capability,
    out: &Out,
    default_label: &str,
    example: &str,
) -> Result<RollForwardRequest, Fail> {
    let known_at = gl_known_at(args, book.book(), out)?;
    if let Some(seq) = known_at {
        out.known_at(seq);
    }
    let accounts: Vec<VId> = args
        .flag_all("--account")
        .into_iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|code| account_vid(book.book().context().book_id, code))
        .collect();
    if accounts.is_empty() {
        return Err(usage("--account is required", example));
    }
    let window = parse_gl_window(args, book, capability, out, known_at, default_label)?;
    Ok(RollForwardRequest {
        accounts,
        units: window.units,
        label: window.label,
        effective_from: window.from,
        effective_through: window.to,
        known_at,
    })
}

/// The selection every gl view shares after its accounts: native units
/// (the book's base unit when none is named), inclusive civil dates and the
/// label. `known_at` is the view's already-resolved frontier.
struct GlWindow {
    units: Vec<u32>,
    from: DateDay,
    to: DateDay,
    label: String,
}

fn parse_gl_window(
    args: &Args,
    book: &impl ReadSource,
    capability: &Capability,
    out: &Out,
    known_at: Option<CommitSeq>,
    default_label: &str,
) -> Result<GlWindow, Fail> {
    let units = parse_gl_units(args, book, capability, known_at)?;
    let from = DateDay::parse(args.require("--from", "YYYY-MM-DD")?).map_err(|e| {
        usage(
            format!("{e}; --from requires a civil date"),
            "--from YYYY-MM-DD",
        )
    })?;
    let to = DateDay::parse(args.require("--to", "YYYY-MM-DD")?).map_err(|e| {
        usage(
            format!("{e}; --to requires a civil date"),
            "--to YYYY-MM-DD",
        )
    })?;
    let label = args.flag("--label").unwrap_or(default_label).to_string();
    out.effective(format!("between:{from}..{to}"));
    Ok(GlWindow {
        units,
        from,
        to,
        label,
    })
}

pub(crate) fn parse_gl_units(
    args: &Args,
    book: &impl ReadSource,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Result<Vec<u32>, Fail> {
    let unit_codes: Vec<&str> = args
        .flag_all("--unit")
        .into_iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let units: Vec<u32> = if unit_codes.is_empty() {
        vec![
            book.read_scope(capability.holder(), capability)??
                .spec_at(known_at)??
                .ok_or(BookError::NoBook)?
                .base_unit
                .0,
        ]
    } else {
        unit_codes
            .into_iter()
            .map(|code| {
                book.book()
                    .context()
                    .units
                    .lookup(code)
                    .map(|u| u.0)
                    .ok_or_else(|| {
                        usage(
                            format!("unknown unit `{code}`"),
                            "pass a registered currency/unit code such as USD",
                        )
                    })
            })
            .collect::<Result<_, Fail>>()?
    };
    Ok(units)
}

pub(crate) struct GeneralLedgerPresentation {
    fields: Vec<(&'static str, Json)>,
    human: String,
}

/// Resolve every label, amount and index before retention, an output file, or
/// a success event. Native reads and recipient-bound replay share this view.
pub(crate) fn general_ledger_presentation(
    book: &Book,
    gl: &fa::GeneralLedger,
) -> Result<GeneralLedgerPresentation, Fail> {
    let units = &book.context().units;
    let accounts_by_id: std::collections::BTreeMap<u128, _> =
        gl.accounts().iter().map(|a| (a.id, a)).collect();
    let cells: Vec<Json> = gl
        .cells()
        .iter()
        .map(|c| {
            let acc = accounts_by_id.get(&c.account_id).ok_or_else(|| {
                Fail::Internal(format!(
                    "gl cell references missing account {:032x}",
                    c.account_id
                ))
            })?;
            let unit_code = registered_unit_code(fa_money::UnitId(c.unit_id), units)?;
            let fmt = |m: i128| render_amount(Amount::new(fa_money::UnitId(c.unit_id), m), units);
            let line_count = c
                .line_end
                .checked_sub(c.line_start)
                .ok_or_else(|| Fail::Internal("gl cell has an inverted line range".into()))?;
            Ok(obj(vec![
                ("account", s(&acc.code)),
                ("account_vid", s(format!("{:032x}", c.account_id))),
                ("name", s(&acc.name)),
                (
                    "type",
                    s(AccountType(acc.account_type).name().unwrap_or("unknown")),
                ),
                ("unit", s(unit_code)),
                ("opening", s(fmt(c.opening)?)),
                ("debits", s(fmt(c.debits)?)),
                ("credits", s(fmt(c.credits)?)),
                ("net_change", s(fmt(c.net_change)?)),
                ("closing", s(fmt(c.closing)?)),
                ("line_count", Json::Int(i128::from(line_count))),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    let lines: Vec<Json> = gl
        .lines()
        .iter()
        .map(|line| {
            let cell = gl
                .cells()
                .get(line.cell_index as usize)
                .ok_or_else(|| Fail::Internal("gl line cell_index out of bounds".into()))?;
            let acc = accounts_by_id
                .get(&cell.account_id)
                .ok_or_else(|| Fail::Internal("gl cell account missing".into()))?;
            let bucket = gl
                .buckets()
                .get(line.bucket_index as usize)
                .ok_or_else(|| Fail::Internal("gl line bucket_index out of bounds".into()))?;
            let unit_code = registered_unit_code(fa_money::UnitId(cell.unit_id), units)?;
            let fmt =
                |m: i128| render_amount(Amount::new(fa_money::UnitId(cell.unit_id), m), units);
            Ok(obj(vec![
                ("account", s(&acc.code)),
                ("unit", s(unit_code)),
                ("entry_digest", s(hex(&line.entry_digest))),
                ("leg_index", Json::Int(i128::from(line.leg_index))),
                ("recorded_at", Json::Int(i128::from(line.recorded_seq))),
                ("effective_date", s(line.effective_day.render())),
                ("class", s(bucket.class.name().unwrap_or("unknown"))),
                ("reason_code", s(&bucket.reason_code)),
                ("debits", s(fmt(line.debits)?)),
                ("credits", s(fmt(line.credits)?)),
                ("running_balance", s(fmt(line.running_balance)?)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    Ok(GeneralLedgerPresentation {
        fields: vec![
            ("label", s(gl.label())),
            ("known_at", Json::Int(i128::from(gl.known_at().0))),
            ("effective_from", s(gl.effective_from().render())),
            ("effective_through", s(gl.effective_through().render())),
            ("cells", Json::Arr(cells)),
            ("lines", Json::Arr(lines)),
        ],
        human: format!(
            "gl detail `{}` ({}..={}): {} cell(s), {} line(s)",
            gl.label(),
            gl.effective_from(),
            gl.effective_through(),
            gl.cells().len(),
            gl.lines().len()
        ),
    })
}

pub(crate) fn render_general_ledger(
    out: &Out,
    gl: &fa::GeneralLedger,
    presentation: GeneralLedgerPresentation,
    certificate: Option<&str>,
) {
    out.known_at(gl.known_at());
    out.effective(format!(
        "between:{}..{}",
        gl.effective_from(),
        gl.effective_through()
    ));
    out.event_with_certificate(
        "general_ledger",
        presentation.fields,
        &presentation.human,
        certificate,
    );
}

pub(crate) fn render_roll_forward(
    out: &Out,
    book: &Book,
    report: &fa::RollForward,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    out.known_at(CommitSeq(report.known_at));
    out.effective(format!(
        "between:{}..{}",
        report.effective_from, report.effective_through
    ));
    let units = &book.context().units;
    let accounts: std::collections::BTreeMap<u128, _> = report
        .accounts
        .iter()
        .map(|account| (account.id, account))
        .collect();
    let buckets: Vec<Json> = report
        .buckets
        .iter()
        .map(|bucket| {
            obj(vec![
                ("class", s(bucket.class.name().unwrap_or("unknown"))),
                ("reason_code", s(&bucket.reason_code)),
                (
                    "rule_digest",
                    bucket
                        .rule_digest
                        .as_ref()
                        .map_or(Json::Null, |digest| s(hex(digest))),
                ),
            ])
        })
        .collect();
    let rows: Vec<Json> = report
        .rows
        .iter()
        .map(|row| {
            let account = accounts
                .get(&row.account_id)
                .ok_or_else(|| Fail::Internal("roll-forward row account missing".into()))?;
            let unit = fa_money::UnitId(row.unit_id);
            let render = |mantissa| render_amount(Amount::new(unit, mantissa), units);
            let activity = row
                .activity
                .iter()
                .map(|amount| Ok(s(render(*amount)?)))
                .collect::<Result<Vec<_>, Fail>>()?;
            Ok(obj(vec![
                ("account", s(&account.code)),
                ("account_vid", s(format!("{:032x}", row.account_id))),
                ("name", s(&account.name)),
                (
                    "type",
                    s(AccountType(account.account_type)
                        .name()
                        .unwrap_or("unknown")),
                ),
                ("unit", s(registered_unit_code(unit, units)?)),
                ("opening", s(render(row.opening)?)),
                ("activity", Json::Arr(activity)),
                ("net_change", s(render(row.net_change)?)),
                ("closing", s(render(row.closing)?)),
            ]))
        })
        .collect::<Result<_, Fail>>()?;
    out.event_with_certificate(
        "roll_forward",
        vec![
            ("label", s(&report.label)),
            ("known_at", Json::Int(i128::from(report.known_at))),
            ("effective_from", s(report.effective_from.render())),
            ("effective_through", s(report.effective_through.render())),
            ("buckets", Json::Arr(buckets)),
            ("rows", Json::Arr(rows)),
            ("movement_count", Json::Int(report.movements.len() as i128)),
        ],
        &format!(
            "roll-forward `{}` ({}..={}): {} row(s), {} movement(s)",
            report.label,
            report.effective_from,
            report.effective_through,
            report.rows.len(),
            report.movements.len(),
        ),
        certificate,
    );
    Ok(())
}

pub(crate) fn render_aging(
    out: &Out,
    book: &Book,
    capability: &Capability,
    aging: &fa::EffectiveDateAging,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    out.known_at(aging.known_at);
    out.effective(format!("as-of:{}", aging.effective_through));
    let units = &book.context().units;
    let accounts: std::collections::BTreeMap<VId, String> = book
        .accounts_at(aging.known_at, capability)??
        .into_iter()
        .map(|account| (account.vid, account.code))
        .collect();
    if let Some(account) = aging.account
        && !accounts.contains_key(&account)
    {
        return Err(
            BookError::Registers(fa_registers::RegisterError::InvalidSelection(format!(
                "unknown account {:032x} at sequence {}",
                account.0, aging.known_at.0
            )))
            .into(),
        );
    }
    let code_of = |vid: VId| -> Result<&str, Fail> {
        accounts
            .get(&vid)
            .map(String::as_str)
            .ok_or_else(|| Fail::Internal(format!("aging omits account {:032x}", vid.0)))
    };
    let bands = aging
        .bands
        .iter()
        .map(|band| {
            obj(vec![
                (
                    "lower_inclusive",
                    Json::Int(i128::from(band.lower_inclusive)),
                ),
                (
                    "upper_inclusive",
                    band.upper_inclusive
                        .map_or(Json::Null, |upper| Json::Int(i128::from(upper))),
                ),
            ])
        })
        .collect();
    let items = aging
        .items
        .iter()
        .map(|aged| {
            let item = &aged.item;
            let render =
                |amount| render_amount(Amount::new(fa_money::UnitId(item.unit_id), amount), units);
            Ok(obj(vec![
                ("entry", s(format!("{:032x}", item.entry.0))),
                ("ordinal", Json::Int(i128::from(item.ordinal))),
                ("account", s(code_of(item.account)?)),
                (
                    "side",
                    s(if item.side == Side::Debit {
                        "debit"
                    } else {
                        "credit"
                    }),
                ),
                ("effective_date", s(item.effective_date.render())),
                ("recorded_at", Json::Int(i128::from(item.recorded_at.0))),
                ("original", s(render(item.original)?)),
                ("applied", s(render(item.applied)?)),
                ("applied_out", s(render(item.applied_out)?)),
                ("open", s(render(item.open)?)),
                ("age_days", Json::Int(i128::from(aged.age_days))),
                ("bucket", Json::Int(aged.bucket as i128)),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let cells = aging
        .cells
        .iter()
        .map(|cell| {
            let unit = fa_money::UnitId(cell.unit_id);
            let render = |amount| render_amount(Amount::new(unit, amount), units);
            Ok(obj(vec![
                ("account", s(code_of(cell.account)?)),
                ("unit", s(registered_unit_code(unit, units)?)),
                ("bucket", Json::Int(cell.bucket as i128)),
                ("debits", s(render(cell.amounts.debits)?)),
                ("credits", s(render(cell.amounts.credits)?)),
                ("item_count", Json::Int(i128::from(cell.amounts.item_count))),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let totals = aging
        .totals
        .iter()
        .map(|total| {
            let unit = fa_money::UnitId(total.unit_id);
            let render = |amount| render_amount(Amount::new(unit, amount), units);
            Ok(obj(vec![
                ("account", s(code_of(total.account)?)),
                ("unit", s(registered_unit_code(unit, units)?)),
                ("debits", s(render(total.amounts.debits)?)),
                ("credits", s(render(total.amounts.credits)?)),
                (
                    "item_count",
                    Json::Int(i128::from(total.amounts.item_count)),
                ),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let account = aging.account.map(code_of).transpose()?;
    out.event_with_certificate(
        "aging",
        vec![
            ("account", account.map_or(Json::Null, s)),
            ("known_at", Json::Int(i128::from(aging.known_at.0))),
            ("effective_through", s(aging.effective_through.render())),
            ("bands", Json::Arr(bands)),
            ("items", Json::Arr(items)),
            ("cells", Json::Arr(cells)),
            ("totals", Json::Arr(totals)),
        ],
        &format!(
            "effective-date aging through {}: {} open item(s) across {} cell(s)",
            aging.effective_through,
            aging.items.len(),
            aging.cells.len()
        ),
        certificate,
    );
    Ok(())
}

fn parse_digest32(text: &str, what: &str) -> Result<[u8; 32], Fail> {
    if text.len() != 64 {
        return Err(usage(
            format!("{what} must be a 64-character hex digest"),
            "pass the entry's 64-hex entry_digest",
        ));
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = core::str::from_utf8(chunk).unwrap_or("");
        out[idx] = u8::from_str_radix(s, 16).map_err(|_| {
            usage(
                format!("{what} must be valid hexadecimal"),
                "pass the entry's 64-hex entry_digest",
            )
        })?;
    }
    Ok(out)
}

/// Reject unrecognized policy inputs before deriving or retaining a report.
/// Existing optional defaults remain the responsibility of the typed parsers.
pub(crate) fn validate_cash_flow_policy_fields(doc: &Json, indirect: bool) -> Result<(), Fail> {
    let check = |value: &Json, allowed: &[&str], context: &str| -> Result<(), Fail> {
        let Json::Obj(fields) = value else {
            return Err(usage(
                format!("{context} must be a JSON object"),
                "use the documented direct or indirect cash-flow policy fields",
            ));
        };
        for (field, _) in fields {
            if !allowed.contains(&field.as_str()) {
                return Err(usage(
                    format!("unknown {context} field '{field}'"),
                    "use the documented direct or indirect cash-flow policy fields",
                ));
            }
        }
        Ok(())
    };
    let allowed: &[&str] = if indirect {
        &[
            "name",
            "cash_policy",
            "cash_accounts",
            "assignments",
            "adjustments",
        ]
    } else {
        &["name", "cash_accounts", "assignments"]
    };
    check(doc, allowed, "cash-flow policy")?;
    for (field, allowed) in [
        (
            "assignments",
            &["entry_digest", "leg_index", "activity"][..],
        ),
        (
            "adjustments",
            &["entry_digest", "leg_index", "category", "sign", "reason"][..],
        ),
    ] {
        let Some(value) = doc.get(field) else {
            continue;
        };
        let Json::Arr(items) = value else {
            return Err(usage(
                format!("cash-flow policy '{field}' must be an array"),
                "provide an array of explicit journal-leg classifications or adjustments",
            ));
        };
        for (index, item) in items.iter().enumerate() {
            check(item, allowed, &format!("{field}[{index}]"))?;
        }
    }
    Ok(())
}

/// Validate the non-cash side of every indirect classification family.
fn validate_indirect_adjustment_fields(doc: &Json) -> Result<(), Fail> {
    let Some(value) = doc.get("adjustments") else {
        return Ok(());
    };
    let Json::Arr(items) = value else {
        return Err(usage(
            "cash-flow policy 'adjustments' must be an array",
            "provide explicit journal-leg adjustments with category, sign and reason",
        ));
    };
    for item in items {
        let Json::Obj(fields) = item else {
            return Err(usage(
                "each indirect adjustment must be a JSON object",
                "provide entry_digest, leg_index, category, sign and reason",
            ));
        };
        for (field, _) in fields {
            if !["entry_digest", "leg_index", "category", "sign", "reason"]
                .contains(&field.as_str())
            {
                return Err(usage(
                    format!("unknown indirect adjustment field '{field}'"),
                    "provide entry_digest, leg_index, category, sign and reason",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod indirect_cash_flow_basis_input_tests {
    use super::*;

    fn policy(text: &str) -> Json {
        crate::json::parse(text).expect("test policy JSON")
    }

    #[test]
    fn indirect_rule_and_split_shapes_retain_adjustment_fields() {
        let rules = policy(
            r#"{"name":"indirect","cash_policy":"cash-rules","cash_accounts":["1000"],"account_rules":[{"account":"4000","activity":"operating"}],"overrides":[],"adjustments":[]}"#,
        );
        let splits = policy(
            r#"{"name":"indirect","cash_policy":"cash-splits","cash_accounts":["1000"],"splits":[{"entry_digest":"entry","leg_index":2,"reason":"Principal and interest","portions":[{"activity":"financing","amount":"100.00 USD"},{"activity":"operating","amount":"10.00 USD"}]}],"adjustments":[]}"#,
        );
        assert!(validate_cash_flow_rules_policy_fields(&rules, true).is_ok());
        assert!(validate_cash_flow_split_policy_fields(&splits, true).is_ok());
        assert!(validate_cash_flow_rules_policy_fields(&rules, false).is_err());
        assert!(validate_cash_flow_split_policy_fields(&splits, false).is_err());
    }

    #[test]
    fn indirect_cash_classification_families_are_exclusive() {
        for text in [
            r#"{"splits":[],"assignments":[],"adjustments":[]}"#,
            r#"{"splits":[],"account_rules":[],"adjustments":[]}"#,
            r#"{"splits":[],"overrides":[],"adjustments":[]}"#,
        ] {
            assert!(validate_cash_flow_split_policy_fields(&policy(text), true).is_err());
        }
        for text in [
            r#"{"account_rules":[],"assignments":[],"adjustments":[]}"#,
            r#"{"account_rules":[],"splits":[],"adjustments":[]}"#,
        ] {
            assert!(validate_cash_flow_rules_policy_fields(&policy(text), true).is_err());
        }
        assert!(
            validate_cash_flow_policy_fields(
                &policy(r#"{"assignments":[],"overrides":[],"adjustments":[]}"#),
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn richer_indirect_bases_reject_malformed_adjustments() {
        for adjustments in [
            r#"[{"entry_digest":"entry","leg_index":0,"category":"non_cash","sign":"debit_minus_credit","reason":"Depreciation","amout":"20.00 USD"}]"#,
            r#"[7]"#,
            r#"{}"#,
        ] {
            let rules = policy(&format!(
                r#"{{"account_rules":[],"adjustments":{adjustments}}}"#
            ));
            let splits = policy(&format!(r#"{{"splits":[],"adjustments":{adjustments}}}"#));
            assert!(validate_cash_flow_rules_policy_fields(&rules, true).is_err());
            assert!(validate_cash_flow_split_policy_fields(&splits, true).is_err());
        }
    }

    #[test]
    fn richer_indirect_bases_reject_unknown_nested_classification_fields() {
        let rules = policy(
            r#"{"account_rules":[{"account":"4000","activty":"operating"}],"adjustments":[]}"#,
        );
        let overrides = policy(
            r#"{"account_rules":[],"overrides":[{"entry_digest":"entry","leg_index":0,"activity":"operating","amount":"10.00 USD"}],"adjustments":[]}"#,
        );
        let splits = policy(
            r#"{"splits":[{"entry_digest":"entry","leg_index":0,"reason":"Receipt","portions":[{"activity":"operating","amout":"20.00 USD"}]}],"adjustments":[]}"#,
        );
        assert!(validate_cash_flow_rules_policy_fields(&rules, true).is_err());
        assert!(validate_cash_flow_rules_policy_fields(&overrides, true).is_err());
        assert!(validate_cash_flow_split_policy_fields(&splits, true).is_err());
    }

    #[test]
    fn explicit_indirect_shape_and_object_requirement_remain_strict() {
        let explicit = policy(
            r#"{"name":"indirect","cash_policy":"cash","cash_accounts":["1000"],"assignments":[{"entry_digest":"entry","leg_index":0,"activity":"operating"}],"adjustments":[{"entry_digest":"depreciation","leg_index":0,"category":"non_cash","sign":"debit_minus_credit","reason":"Depreciation"}]}"#,
        );
        assert!(validate_cash_flow_policy_fields(&explicit, true).is_ok());
        for text in ["null", "[]", "42"] {
            let doc = policy(text);
            assert!(validate_cash_flow_policy_fields(&doc, true).is_err());
            assert!(validate_cash_flow_rules_policy_fields(&doc, true).is_err());
            assert!(validate_cash_flow_split_policy_fields(&doc, true).is_err());
        }
    }
}

pub(crate) fn parse_cash_flow_definition(
    doc: &Json,
    book_id: Id128,
    default_accounts: &[VId],
    default_name: &str,
) -> Result<CashFlowDefinition, Fail> {
    let Json::Obj(fields) = doc else {
        return Err(usage(
            "cash-flow policy must be a JSON object",
            r#"{"name":"cash-v1","assignments":[...]}"#,
        ));
    };
    let get = |k: &str| fields.iter().find(|(name, _)| name == k).map(|(_, v)| v);
    let name = match get("name") {
        Some(Json::Str(s)) => s.clone(),
        None => default_name.to_string(),
        _ => {
            return Err(usage(
                "policy `name` must be a string",
                r#"{"name":"cash-v1","assignments":[...]}"#,
            ));
        }
    };
    let cash_accounts: Vec<u128> = match get("cash_accounts") {
        None => default_accounts.iter().map(|v| v.0).collect(),
        Some(Json::Arr(items)) => items
            .iter()
            .map(|item| {
                let Json::Str(code) = item else {
                    return Err(usage(
                        "cash_accounts entries must be account code strings",
                        r#""cash_accounts":["1000"]"#,
                    ));
                };
                if code.len() == 32 && code.bytes().all(|b| b.is_ascii_hexdigit()) {
                    u128::from_str_radix(code, 16).map_err(|_| {
                        usage("invalid 32-hex account vid", r#""cash_accounts":["1000"]"#)
                    })
                } else {
                    Ok(account_vid(book_id, code).0)
                }
            })
            .collect::<Result<_, Fail>>()?,
        _ => {
            return Err(usage(
                "`cash_accounts` must be an array of account codes",
                r#""cash_accounts":["1000"]"#,
            ));
        }
    };
    let assignments = parse_cash_flow_assignments(get("assignments"), "assignment")?;
    Ok(CashFlowDefinition {
        name,
        cash_accounts,
        assignments,
    })
}

fn parse_cash_flow_activity(act: &str) -> Result<CashFlowActivity, Fail> {
    Ok(match act {
        "operating" | "Operating" => CashFlowActivity::Operating,
        "investing" | "Investing" => CashFlowActivity::Investing,
        "financing" | "Financing" => CashFlowActivity::Financing,
        "exchange_effect" | "exchange_effects" | "ExchangeEffect" => {
            CashFlowActivity::ExchangeEffect
        }
        "internal_transfer" | "InternalTransfer" => CashFlowActivity::InternalTransfer,
        other => {
            return Err(usage(
                format!("unknown cash-flow activity `{other}`"),
                "use operating, investing, financing, exchange_effect, or internal_transfer",
            ));
        }
    })
}

/// Whole original cash legs: a direct policy's `assignments` or a rule
/// policy's `overrides` (`what` names one item in messages).
fn parse_cash_flow_assignments(
    value: Option<&Json>,
    what: &str,
) -> Result<Vec<CashFlowAssignment>, Fail> {
    match value {
        None => Ok(Vec::new()),
        Some(Json::Arr(items)) => items
            .iter()
            .map(|item| {
                let Json::Obj(af) = item else {
                    return Err(usage(
                        format!("each {what} must be a JSON object"),
                        r#"{"entry_digest":"...","leg_index":0,"activity":"operating"}"#,
                    ));
                };
                let aget = |k: &str| af.iter().find(|(n, _)| n == k).map(|(_, v)| v);
                let Some(Json::Str(digest_hex)) = aget("entry_digest") else {
                    return Err(usage(
                        format!("{what} requires string `entry_digest`"),
                        r#"{"entry_digest":"<64-hex>","leg_index":0,"activity":"operating"}"#,
                    ));
                };
                let entry_digest = parse_digest32(digest_hex, &format!("{what}.entry_digest"))?;
                let Some(Json::Int(leg_idx)) = aget("leg_index") else {
                    return Err(usage(
                        format!("{what} requires integer `leg_index`"),
                        r#"{"entry_digest":"<64-hex>","leg_index":0,"activity":"operating"}"#,
                    ));
                };
                let leg_index = u32::try_from(*leg_idx).map_err(|_| {
                    usage(
                        format!("{what} `leg_index` must fit in u32"),
                        r#""leg_index":0"#,
                    )
                })?;
                let Some(Json::Str(act)) = aget("activity") else {
                    return Err(usage(
                        format!("{what} requires string `activity`"),
                        r#""activity":"operating|investing|financing|exchange_effect|internal_transfer""#,
                    ));
                };
                Ok(CashFlowAssignment {
                    entry_digest,
                    leg_index,
                    activity: parse_cash_flow_activity(act)?,
                })
            })
            .collect(),
        _ => Err(usage(
            format!("`{what}s` must be an array"),
            format!(
                r#""{what}s":[{{"entry_digest":"...","leg_index":0,"activity":"operating"}}]"#
            ),
        )),
    }
}

pub(crate) fn cash_flow_activity_name(activity: CashFlowActivity) -> &'static str {
    match activity {
        CashFlowActivity::Operating => "operating",
        CashFlowActivity::Investing => "investing",
        CashFlowActivity::Financing => "financing",
        CashFlowActivity::ExchangeEffect => "exchange_effect",
        CashFlowActivity::InternalTransfer => "internal_transfer",
    }
}

const SPLIT_POLICY_EXAMPLE: &str = r#"{"name":"loan-payments-v1","cash_accounts":["1000"],"splits":[{"entry_digest":"<64-hex>","leg_index":0,"reason":"Principal and interest","portions":[{"activity":"financing","amount":"80.00 USD"},{"activity":"operating","amount":"20.00 USD"}]}]}"#;

/// Keep each supplied unit until the cited native cash leg has been checked.
/// The library's portion type is an i128 in its source leg's unit, so passing
/// only parsed mantissas would silently accept e.g. EUR portions of a USD leg.
type CashFlowSourceUnits = std::collections::BTreeMap<([u8; 32], u32), fa_money::UnitId>;

pub(crate) struct ParsedCashFlowSplits {
    definition: fa::cash_flow_split::CashFlowSplitDefinition,
    leg_units: CashFlowSourceUnits,
}

impl ParsedCashFlowSplits {
    pub(crate) fn bind_to_source(
        self,
        source: &fa::GeneralLedger,
    ) -> Result<fa::cash_flow_split::CashFlowSplitDefinition, Refusal> {
        let source_units = cash_flow_source_units(source)?;
        for (citation, unit) in self.leg_units {
            match source_units.get(&citation) {
                Some(source_unit) if *source_unit == unit => {}
                Some(source_unit) => {
                    return Err(cash_flow_split_source_refusal(format!(
                        "cash split {} leg {} declares unit {}, but its native cash leg has unit {}",
                        hex(&citation.0),
                        citation.1,
                        unit.0,
                        source_unit.0,
                    )));
                }
                None => {
                    return Err(cash_flow_split_source_refusal(format!(
                        "cash split {} leg {} is outside the selected native cash ledger",
                        hex(&citation.0),
                        citation.1,
                    )));
                }
            }
        }
        Ok(self.definition)
    }
}

fn cash_flow_split_source_refusal(message: impl Into<String>) -> Refusal {
    Refusal::new(
        fa_journal::refusal::code::STRUCTURE,
        exit::USAGE,
        message,
        "plan §12.1 (cash portions preserve each original leg's native unit)",
        "use gl detail at the same account, units, dates and known-at; quote every portion in its cited cash leg's unit and split that exact original amount",
    )
}

fn cash_flow_source_units(source: &fa::GeneralLedger) -> Result<CashFlowSourceUnits, Refusal> {
    source
        .lines()
        .iter()
        .map(|line| {
            let cell = source
                .cells()
                .get(line.cell_index as usize)
                .ok_or_else(|| {
                    cash_flow_split_source_refusal("cash split source leg has no native unit cell")
                })?;
            Ok((
                (line.entry_digest, line.leg_index),
                fa_money::UnitId(cell.unit_id),
            ))
        })
        .collect()
}

/// Split policies are a separate format selected by `splits`. Every nested
/// field is checked so a misspelled classification or amount cannot disappear.
pub(crate) fn validate_cash_flow_split_policy_fields(
    doc: &Json,
    indirect: bool,
) -> Result<(), Fail> {
    let check = |value: &Json, allowed: &[&str], context: &str| -> Result<(), Fail> {
        let Json::Obj(fields) = value else {
            return Err(usage(
                format!("{context} must be a JSON object"),
                SPLIT_POLICY_EXAMPLE,
            ));
        };
        for (field, _) in fields {
            if !allowed.contains(&field.as_str()) {
                return Err(usage(
                    format!("unknown {context} field '{field}'"),
                    SPLIT_POLICY_EXAMPLE,
                ));
            }
        }
        Ok(())
    };
    let allowed: &[&str] = if indirect {
        &[
            "name",
            "cash_policy",
            "cash_accounts",
            "splits",
            "adjustments",
        ]
    } else {
        &["name", "cash_accounts", "splits"]
    };
    check(doc, allowed, "cash split policy")?;
    if indirect {
        validate_indirect_adjustment_fields(doc)?;
    }
    let Some(Json::Arr(splits)) = doc.get("splits") else {
        return Err(usage(
            "cash split policy requires an array `splits`",
            SPLIT_POLICY_EXAMPLE,
        ));
    };
    for split in splits {
        check(
            split,
            &["entry_digest", "leg_index", "reason", "portions"],
            "cash split",
        )?;
        let Some(Json::Arr(portions)) = split.get("portions") else {
            return Err(usage(
                "each cash split requires an array `portions`",
                SPLIT_POLICY_EXAMPLE,
            ));
        };
        for portion in portions {
            check(portion, &["activity", "amount"], "cash split portion")?;
        }
    }
    Ok(())
}

pub(crate) fn parse_cash_flow_splits(
    doc: &Json,
    book_id: Id128,
    default_accounts: &[VId],
    default_name: &str,
    units: &fa_money::UnitRegistry,
) -> Result<ParsedCashFlowSplits, Fail> {
    use fa::cash_flow_split::{CashFlowLegSplit, CashFlowPortion, CashFlowSplitDefinition};

    validate_cash_flow_split_policy_fields(doc, false)?;
    // Share direct-policy name/account defaults, after the split format has
    // excluded assignments and every other format's fields.
    let base = parse_cash_flow_definition(doc, book_id, default_accounts, default_name)?;
    let Some(Json::Arr(items)) = doc.get("splits") else {
        return Err(usage(
            "cash split policy requires `splits`",
            SPLIT_POLICY_EXAMPLE,
        ));
    };
    if items.len() > fa::MAX_GENERAL_LEDGER_LINES {
        return Err(usage(
            "cash split policy exceeds the native leg bound",
            SPLIT_POLICY_EXAMPLE,
        ));
    }
    let string = |value: &Json, field: &str| -> Result<String, Fail> {
        match value.get(field) {
            Some(Json::Str(text)) if !text.trim().is_empty() => Ok(text.clone()),
            _ => Err(usage(
                format!("cash split `{field}` requires a nonempty string"),
                SPLIT_POLICY_EXAMPLE,
            )),
        }
    };
    let mut splits = Vec::with_capacity(items.len());
    let mut leg_units = std::collections::BTreeMap::new();
    for item in items {
        let entry_digest = parse_digest32(&string(item, "entry_digest")?, "split.entry_digest")?;
        let leg_index = match item.get("leg_index") {
            Some(Json::Int(index)) => u32::try_from(*index)
                .map_err(|_| usage("cash split leg_index must fit in u32", SPLIT_POLICY_EXAMPLE))?,
            _ => {
                return Err(usage(
                    "cash split requires integer leg_index",
                    SPLIT_POLICY_EXAMPLE,
                ));
            }
        };
        let reason = string(item, "reason")?;
        let Some(Json::Arr(values)) = item.get("portions") else {
            return Err(usage(
                "cash split requires `portions`",
                SPLIT_POLICY_EXAMPLE,
            ));
        };
        if values.is_empty()
            || values.len() > fa::cash_flow_split::MAX_CASH_FLOW_SPLIT_PARTS_PER_LEG
        {
            return Err(usage(
                "each cash split needs one to five portions",
                SPLIT_POLICY_EXAMPLE,
            ));
        }
        let mut portions = Vec::with_capacity(values.len());
        let mut leg_unit = None;
        for value in values {
            let text = string(value, "amount")?;
            let amount = Amount::parse(&text, units).map_err(|error| {
                usage(
                    format!("cash split amount `{text}`: {error}"),
                    SPLIT_POLICY_EXAMPLE,
                )
            })?;
            if leg_unit.is_some_and(|unit| unit != amount.unit) {
                return Err(usage(
                    "all portions of one cash leg must declare the same native unit",
                    SPLIT_POLICY_EXAMPLE,
                ));
            }
            leg_unit = Some(amount.unit);
            portions.push(CashFlowPortion {
                activity: parse_cash_flow_activity(&string(value, "activity")?)?,
                amount: amount.mantissa,
            });
        }
        let unit =
            leg_unit.ok_or_else(|| usage("cash split has no amount", SPLIT_POLICY_EXAMPLE))?;
        if leg_units.insert((entry_digest, leg_index), unit).is_some() {
            return Err(usage(
                "cash split repeats an original leg",
                SPLIT_POLICY_EXAMPLE,
            ));
        }
        splits.push(CashFlowLegSplit {
            entry_digest,
            leg_index,
            reason,
            portions,
        });
    }
    let definition = CashFlowSplitDefinition {
        name: base.name,
        cash_accounts: base.cash_accounts,
        splits,
    };
    // The existing definition codec enforces bounded reasons, unique activities
    // and strictly positive amounts before any native read or certificate write.
    definition.canonical_bytes()?;
    Ok(ParsedCashFlowSplits {
        definition,
        leg_units,
    })
}

pub(crate) fn cash_flow_split_rows_json(
    report: &fa::cash_flow_split::SplitCashFlow,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Json>, Fail> {
    let source_units = cash_flow_source_units(report.source())?;
    report
        .definition()
        .splits
        .iter()
        .map(|split| {
            let unit = *source_units
                .get(&(split.entry_digest, split.leg_index))
                .ok_or_else(|| {
                    cash_flow_split_source_refusal("cash split output has no cited native leg")
                })?;
            let portions = split
                .portions
                .iter()
                .map(|portion| {
                    Ok(obj(vec![
                        ("activity", s(cash_flow_activity_name(portion.activity))),
                        (
                            "amount",
                            s(render_amount(Amount::new(unit, portion.amount), units)?),
                        ),
                    ]))
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            Ok(obj(vec![
                ("entry_digest", s(hex(&split.entry_digest))),
                ("leg_index", Json::Int(i128::from(split.leg_index))),
                ("reason", s(&split.reason)),
                ("portions", Json::Arr(portions)),
            ]))
        })
        .collect()
}

const RULES_POLICY_EXAMPLE: &str = r#"{"name":"cash-rules-v1","cash_accounts":["1000"],"account_rules":[{"account":"4000","activity":"operating"}],"overrides":[]}"#;

/// A rule policy (fa-i9yn) is its own format: `account_rules` classify non-cash
/// counterpart accounts and `overrides` fix whole cash legs. An indirect
/// report adds its adjustment inputs while retaining this complete policy.
pub(crate) fn validate_cash_flow_rules_policy_fields(
    doc: &Json,
    indirect: bool,
) -> Result<(), Fail> {
    let check = |value: &Json, allowed: &[&str], context: &str| -> Result<(), Fail> {
        let Json::Obj(fields) = value else {
            return Err(usage(
                format!("{context} must be a JSON object"),
                RULES_POLICY_EXAMPLE,
            ));
        };
        for (field, _) in fields {
            if !allowed.contains(&field.as_str()) {
                return Err(usage(
                    format!("unknown {context} field '{field}'"),
                    RULES_POLICY_EXAMPLE,
                ));
            }
        }
        Ok(())
    };
    let allowed: &[&str] = if indirect {
        &[
            "name",
            "cash_policy",
            "cash_accounts",
            "account_rules",
            "overrides",
            "adjustments",
        ]
    } else {
        &["name", "cash_accounts", "account_rules", "overrides"]
    };
    check(doc, allowed, "cash-flow rule policy")?;
    if indirect {
        validate_indirect_adjustment_fields(doc)?;
    }
    for (field, allowed) in [
        ("account_rules", &["account", "activity"][..]),
        ("overrides", &["entry_digest", "leg_index", "activity"][..]),
    ] {
        let Some(value) = doc.get(field) else {
            continue;
        };
        let Json::Arr(items) = value else {
            return Err(usage(
                format!("cash-flow rule policy '{field}' must be an array"),
                RULES_POLICY_EXAMPLE,
            ));
        };
        for (index, item) in items.iter().enumerate() {
            check(item, allowed, &format!("{field}[{index}]"))?;
        }
    }
    Ok(())
}

pub(crate) fn parse_cash_flow_rules_policy(
    doc: &Json,
    book_id: Id128,
    default_accounts: &[VId],
    default_name: &str,
) -> Result<fa::cash_flow_policy::CashFlowPolicy, Fail> {
    // Name and cash accounts parse exactly as a direct policy's do; the
    // validator has already refused `assignments` in this format.
    let direct = parse_cash_flow_definition(doc, book_id, default_accounts, default_name)?;
    let Some(Json::Arr(items)) = doc.get("account_rules") else {
        return Err(usage(
            "a rule policy requires an `account_rules` array",
            RULES_POLICY_EXAMPLE,
        ));
    };
    let account_rules = items
        .iter()
        .map(|item| {
            let Some(Json::Str(code)) = item.get("account") else {
                return Err(usage(
                    "account rule requires string `account` (a non-cash posting account code)",
                    RULES_POLICY_EXAMPLE,
                ));
            };
            let account_id = if code.len() == 32 && code.bytes().all(|b| b.is_ascii_hexdigit()) {
                u128::from_str_radix(code, 16)
                    .map_err(|_| usage("invalid 32-hex account vid", RULES_POLICY_EXAMPLE))?
            } else {
                account_vid(book_id, code).0
            };
            let Some(Json::Str(activity)) = item.get("activity") else {
                return Err(usage(
                    "account rule requires string `activity`",
                    r#""activity":"operating|investing|financing|exchange_effect""#,
                ));
            };
            Ok(fa::cash_flow_policy::CashFlowAccountRule {
                account_id,
                activity: parse_cash_flow_activity(activity)?,
            })
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    Ok(fa::cash_flow_policy::CashFlowPolicy {
        name: direct.name,
        cash_accounts: direct.cash_accounts,
        account_rules,
        overrides: parse_cash_flow_assignments(doc.get("overrides"), "override")?,
    })
}

pub(crate) fn parse_indirect_cash_flow_definition(
    doc: &Json,
    default_name: &str,
) -> Result<(String, IndirectCashFlowDefinition), Fail> {
    let Json::Obj(fields) = doc else {
        return Err(usage(
            "indirect cash-flow policy must be a JSON object",
            r#"{"name":"indirect-v1","assignments":[...],"adjustments":[...]}"#,
        ));
    };
    let get = |k: &str| fields.iter().find(|(name, _)| name == k).map(|(_, v)| v);
    let name = match get("name") {
        Some(Json::Str(s)) => s.clone(),
        None => default_name.to_string(),
        _ => {
            return Err(usage(
                "policy `name` must be a string",
                r#"{"name":"indirect-v1"}"#,
            ));
        }
    };
    let cash_policy = match get("cash_policy") {
        Some(Json::Str(s)) => s.clone(),
        None => name.clone(),
        _ => {
            return Err(usage(
                "policy `cash_policy` must be a string",
                r#"{"cash_policy":"direct-v1"}"#,
            ));
        }
    };
    let adjustments = match get("adjustments") {
        None => Vec::new(),
        Some(Json::Arr(items)) => items
            .iter()
            .map(|item| {
                let Json::Obj(af) = item else {
                    return Err(usage(
                        "each adjustment must be a JSON object",
                        r#"{"entry_digest":"...","leg_index":0,"category":"non_cash","sign":"debit_minus_credit","reason":"..."}"#,
                    ));
                };
                let aget = |k: &str| af.iter().find(|(n, _)| n == k).map(|(_, v)| v);
                let Some(Json::Str(digest_hex)) = aget("entry_digest") else {
                    return Err(usage(
                        "adjustment requires string `entry_digest`",
                        r#"{"entry_digest":"<64-hex>","leg_index":0,"category":"non_cash","sign":"debit_minus_credit","reason":"..."}"#,
                    ));
                };
                let entry_digest = parse_digest32(digest_hex, "adjustment.entry_digest")?;
                let Some(Json::Int(leg_idx)) = aget("leg_index") else {
                    return Err(usage(
                        "adjustment requires integer `leg_index`",
                        r#""leg_index":0"#,
                    ));
                };
                let leg_index = u32::try_from(*leg_idx).map_err(|_| {
                    usage("adjustment `leg_index` must fit in u32", r#""leg_index":0"#)
                })?;
                let Some(Json::Str(cat)) = aget("category") else {
                    return Err(usage(
                        "adjustment requires string `category`",
                        r#""category":"non_cash|working_capital|non_operating""#,
                    ));
                };
                let category = match cat.as_str() {
                    "non_cash" | "NonCash" => AdjustmentCategory::NonCash,
                    "working_capital" | "WorkingCapital" => AdjustmentCategory::WorkingCapital,
                    "non_operating" | "NonOperating" => AdjustmentCategory::NonOperating,
                    other => {
                        return Err(usage(
                            format!("unknown adjustment category `{other}`"),
                            "use non_cash, working_capital, or non_operating",
                        ));
                    }
                };
                let Some(Json::Str(sgn)) = aget("sign") else {
                    return Err(usage(
                        "adjustment requires string `sign`",
                        r#""sign":"debit_minus_credit|credit_minus_debit""#,
                    ));
                };
                let sign = match sgn.as_str() {
                    "debit_minus_credit" | "DebitMinusCredit" => AdjustmentSign::DebitMinusCredit,
                    "credit_minus_debit" | "CreditMinusDebit" => AdjustmentSign::CreditMinusDebit,
                    other => {
                        return Err(usage(
                            format!("unknown adjustment sign `{other}`"),
                            "use debit_minus_credit or credit_minus_debit",
                        ));
                    }
                };
                let Some(Json::Str(reason)) = aget("reason") else {
                    return Err(usage(
                        "adjustment requires string `reason`",
                        r#""reason":"depreciation expense""#,
                    ));
                };
                Ok(IndirectCashFlowAdjustment {
                    entry_digest,
                    leg_index,
                    category,
                    sign,
                    reason: reason.clone(),
                })
            })
            .collect::<Result<_, Fail>>()?,
        _ => {
            return Err(usage(
                "`adjustments` must be an array",
                r#""adjustments":[...]"#,
            ));
        }
    };
    Ok((
        cash_policy,
        IndirectCashFlowDefinition { name, adjustments },
    ))
}

/// Preserve the selected native classification family. Split amounts retain
/// their supplied currency until checked against the actual historical leg;
/// that read fixes HEAD before the indirect reader observes income or adjustments.
pub(crate) fn parse_indirect_cash_flow_basis(
    doc: &Json,
    book: &impl ReadSource,
    principal: VId,
    capability: &Capability,
    request: &mut RollForwardRequest,
    cash_policy_name: &str,
    source_mismatch: fn(Refusal) -> Fail,
) -> Result<fa::CashFlowBasisDefinition, Fail> {
    let split = doc.get("splits").is_some();
    let rules = doc.get("account_rules").is_some();
    if split {
        validate_cash_flow_split_policy_fields(doc, true)?;
    } else if rules {
        validate_cash_flow_rules_policy_fields(doc, true)?;
    } else {
        validate_cash_flow_policy_fields(doc, true)?;
    }
    let Json::Obj(fields) = doc else {
        return Err(usage(
            "cash-flow policy must be an object",
            "pass a JSON policy",
        ));
    };
    // The full document has already passed its family's strict validator.
    // Reuse the direct parser with only the independent cash-basis fields.
    let mut fields: Vec<_> = fields
        .iter()
        .filter(|(name, _)| !["name", "cash_policy", "adjustments"].contains(&name.as_str()))
        .cloned()
        .collect();
    fields.push(("name".to_string(), s(cash_policy_name)));
    let cash_doc = Json::Obj(fields);
    if split {
        let parsed = parse_cash_flow_splits(
            &cash_doc,
            book.book().context().book_id,
            &request.accounts,
            cash_policy_name,
            &book.book().context().units,
        )?;
        let source = book
            .read_scope(principal, capability)??
            .general_ledger(request)??;
        request.known_at = Some(source.known_at());
        Ok(fa::CashFlowBasisDefinition::Split(
            parsed.bind_to_source(&source).map_err(source_mismatch)?,
        ))
    } else if rules {
        Ok(fa::CashFlowBasisDefinition::Policy(
            parse_cash_flow_rules_policy(
                &cash_doc,
                book.book().context().book_id,
                &request.accounts,
                cash_policy_name,
            )?,
        ))
    } else {
        Ok(fa::CashFlowBasisDefinition::Explicit(
            parse_cash_flow_definition(
                &cash_doc,
                book.book().context().book_id,
                &request.accounts,
                cash_policy_name,
            )?,
        ))
    }
}

/// Admit certification before observing report inputs or an external output
/// path. Retention repeats the native authority checks at publication; this
/// preflight never reserves authority or creates an empty output artifact.
fn gl_certificate_preflight(
    book: &Book,
    files: &Files,
    args: &Args,
    capability: &Capability,
) -> Result<(), Fail> {
    admit_direct_certification(
        book,
        capability,
        "certifying and retaining a general-ledger report",
    )?;
    if let Some(path) = args.flag("--certificate-out") {
        if path.is_empty() || path == "-" {
            return Err(usage(
                "--certificate-out names a new file; - is not an output file",
                "use --certify to receive the complete certificate as hex on stdout",
            ));
        }
        match std::fs::symlink_metadata(files.resolve(path)) {
            Ok(_) => {
                return Err(usage(
                    format!("certificate output {path} already exists"),
                    "choose a new --certificate-out path; an existing file is never overwritten",
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(usage(
                    format!("cannot inspect certificate output {path}: {error}"),
                    "choose a new --certificate-out path in a writable directory",
                ));
            }
        }
    }
    Ok(())
}

// ---- gl -> crates/fa-cli/src/cli/gl.rs (fa-r8zg.5) ----

const EQUITY_ROLL_FORWARD_EXAMPLE: &str = "fa statement equity-roll-forward (--for FY2026-P01 | --from 2026-01-01 --to 2026-12-31) [--as-originally-reported | --as-currently-stated] [--issuance 3100 --distribution 3200] [--certify | --certificate-out <new-file>] --book <dir>";

/// Compare the two original equity reports under a separately chosen question.
/// A role, date or recorded frontier is never inferred from either artifact.
#[allow(clippy::too_many_arguments)]
fn statement_equity_diff_from_certificates(
    out: &Out,
    files: &Files,
    args: &Args,
    book: &mut Book,
    principal: VId,
    capability: &Capability,
    before: &fa::EquityRollForwardCertificate,
    after: &fa::EquityRollForwardCertificate,
    certify: bool,
) -> Result<(), Fail> {
    if let Some(flag) = ["--for", "--compare", "--definition"]
        .into_iter()
        .find(|flag| args.flag(flag).is_some())
        .or_else(|| args.switch("--functional").then_some("--functional"))
    {
        return Err(usage(
            format!("{flag} cannot replace the explicit equity comparison request"),
            "select native units, dates, label, known_at, after_known_at and both owner-account roles in --expect JSON with kind equity-roll-forward-diff",
        ));
    }
    if let Some(path) = args.flag("--request-out") {
        if path.is_empty() || path == "-" {
            return Err(usage(
                "--request-out names a new canonical verification-request file",
                "omit --request-out to retain verification_request_hex from the equity_roll_forward_diff event",
            ));
        }
        if args
            .flag("--certificate-out")
            .is_some_and(|other| files.resolve(path) == files.resolve(other))
        {
            return Err(usage(
                "--request-out and --certificate-out must name different new files",
                "keep the independently chosen request separately from the delivered certificate",
            ));
        }
    }
    let expected = notary::equity_diff_expectation(args, book, principal, capability)?;
    let request_bytes = expected.canonical_bytes()?;
    book.prepare_report_history(
        principal,
        capability,
        Some(before.known_at().min(after.known_at())),
    )??;
    out.at_book(book)?;
    let write_request = || -> Result<(), Fail> {
        if let Some(path) = args.flag("--request-out") {
            write_new_output_file(
                files,
                path,
                &request_bytes,
                "equity verification request",
                "--request-out",
            )?;
        }
        Ok(())
    };
    if certify {
        let certified = book.compare_equity_roll_forward_certificates(
            principal, capability, before, after, &expected,
        )??;
        // Both original statements have replayed against the independent
        // request before creating any file or retaining a comparison.
        write_request()?;
        let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
        let (bytes, retained) = notary::retain_report_artifact_for(
            book,
            files,
            args,
            &artifact,
            capability,
            fa::ReportArtifactExpectation::EquityRollForwardDiff(&expected),
        )?;
        render_equity_roll_forward_diff(
            out,
            book,
            &certified.report,
            (before.digest(), after.digest()),
            &request_bytes,
            args.flag("--request-out"),
            Some(&hex(certified.certificate.digest())),
        )?;
        let format = std::str::from_utf8(fa::EQUITY_DIFF_OUTPUT_FORMAT)
            .map_err(|error| Fail::Internal(format!("equity comparison output format: {error}")))?;
        notary::emit_report_artifact_for(
            out,
            args,
            &artifact,
            format,
            &bytes,
            &retained,
            &notary::equity_diff_expectation_json(&expected),
        );
        return Ok(());
    }
    let report = book
        .diff_equity_roll_forward_certificates(principal, capability, before, after, &expected)??;
    write_request()?;
    render_equity_roll_forward_diff(
        out,
        book,
        &report,
        (before.digest(), after.digest()),
        &request_bytes,
        args.flag("--request-out"),
        None,
    )
}

/// `fa statement equity-roll-forward` (plan §12.1, bead fa-nzix): the
/// statement of changes in equity over an inclusive effective window at one
/// recorded prefix. It reads like the lead schedule it is built from: the
/// whole recorded prefix is judged before the window projects it.
fn statement_equity_roll_forward(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.flag_all("--certificate-out").len() > 1 {
        return Err(usage(
            "--certificate-out may be supplied only once",
            EQUITY_ROLL_FORWARD_EXAMPLE,
        ));
    }
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    if let Some(flag) = [
        "--compare",
        "--definition",
        "--before",
        "--after",
        "--max-publications",
        "--branch",
        "--before-certificate",
        "--after-certificate",
        "--from-diff",
        "--certificate",
        "--issued-to",
        "--document",
        "--key",
        "--date",
        "--plan",
        "--approval",
        "--as-issued-to",
        "--as-reported-in",
        "--render",
        "--out",
        "--present-in",
        "--rounding",
    ]
    .into_iter()
    .find(|flag| args.flag(flag).is_some())
    .or_else(|| args.switch("--dry-run").then_some("--dry-run"))
    {
        return Err(usage(
            format!(
                "{flag} does not apply to statement equity-roll-forward: select one --for period or inclusive --from/--to dates over every equity, revenue and expense leaf"
            ),
            EQUITY_ROLL_FORWARD_EXAMPLE,
        ));
    }
    let periods = args.flag_all("--for");
    if periods.len() > 1
        || periods
            .first()
            .is_some_and(|period| period.trim().is_empty())
    {
        return Err(usage(
            "equity-roll-forward --for selects exactly one nonempty period",
            EQUITY_ROLL_FORWARD_EXAMPLE,
        ));
    }
    let period = periods.first().copied();
    if period.is_some() && (args.flag("--from").is_some() || args.flag("--to").is_some()) {
        return Err(usage(
            "--for fixes the period's dates; it cannot be combined with --from or --to",
            EQUITY_ROLL_FORWARD_EXAMPLE,
        ));
    }
    let view = crate::issuance::reported_view(args, EQUITY_ROLL_FORWARD_EXAMPLE)?;
    if view.is_some() && period.is_none() {
        return Err(usage(
            "--as-originally-reported needs --for to name the period whose first issuance or Lock fixes known-at",
            EQUITY_ROLL_FORWARD_EXAMPLE,
        ));
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    let out = &ctx.out;
    let mut resolved_known_at = None;
    let mut admitted_at = None;
    let mut book =
        ctx.books
            .open_admitted_unstamped(args, |book: &mut Book| -> Result<(), Fail> {
                if certify {
                    gl_certificate_preflight(book, &ctx.files, args, &capability)?;
                }
                let scope = book.read_scope(who, &capability)??;
                let (known_at, _) = known_at_read_flag(args, book, out, &capability)?;
                let at = scope.admit_whole_book(known_at)??;
                book.prepare_report_history(who, &capability, known_at)??;
                resolved_known_at = known_at;
                admitted_at = Some(at);
                Ok(())
            })?;
    let mut known_at = resolved_known_at;
    if let Some(at) = admitted_at {
        out.at_prefix(&book, at);
    } else {
        out.at_book(&book)?;
    }
    if let Some(view) = &view {
        // Resolve the period's issuance/Lock only after current whole-book
        // authority, then judge the selected historical prefix again below.
        admit_whole_book_read(
            &book,
            &capability,
            &[],
            "resolving an equity restatement view",
        )?;
        known_at = Some(crate::issuance::reported_known_at(
            &book,
            &capability,
            view,
            period
                .ok_or_else(|| Fail::Internal("equity restatement view lost its period".into()))?,
        )?);
    }
    book.prepare_report_history(who, &capability, known_at)??;
    if let Some(seq) = known_at {
        out.known_at(seq);
    }
    let window = if let Some(period) = period {
        let scope = book.read_scope(who, &capability)??;
        scope.admit_whole_book(known_at)??;
        let row = scope.period_at(period, known_at)??.ok_or_else(|| {
            usage(
                format!("no period `{period}` at the selected known-at"),
                "select a period recorded at that prefix",
            )
        })?;
        let from = row.start;
        let to = DateDay(
            row.end
                .0
                .checked_sub(1)
                .ok_or_else(|| Fail::Internal("equity report period end underflow".into()))?,
        );
        out.effective(format!("between:{from}..{to}"));
        GlWindow {
            units: parse_gl_units(args, &book, &capability, known_at)?,
            from,
            to,
            label: args
                .flag("--label")
                .unwrap_or("equity-roll-forward")
                .to_string(),
        }
    } else {
        parse_gl_window(
            args,
            &book,
            &capability,
            out,
            known_at,
            "equity-roll-forward",
        )?
    };
    let named = |flag: &str| -> Vec<VId> {
        args.flag_all(flag)
            .into_iter()
            .flat_map(|s| s.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|code| account_vid(book.context().book_id, code))
            .collect()
    };
    let request = fa::EquityRollForwardRequest {
        units: window.units,
        label: window.label,
        effective_from: window.from,
        effective_through: window.to,
        known_at,
        issuance_accounts: named("--issuance"),
        distribution_accounts: named("--distribution"),
    };
    if certify {
        let certified = book.certify_equity_roll_forward(who, &capability, &request)??;
        let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
        let expected = certified.certificate.request();
        let expectation = notary::equity_expectation_json(expected);
        let (bytes, retained) = notary::retain_report_artifact_for(
            &mut book,
            &ctx.files,
            args,
            &artifact,
            &capability,
            fa::ReportArtifactExpectation::EquityRollForward(expected),
        )?;
        render_equity_roll_forward(out, &book, &certified.report, Some(&hex(artifact.digest())))?;
        notary::emit_report_artifact_for(
            out,
            args,
            &artifact,
            fa::EQUITY_REPORT_FORMAT,
            &bytes,
            &retained,
            &expectation,
        );
        Ok(())
    } else {
        let report = book.equity_roll_forward(who, &capability, &request)??;
        render_equity_roll_forward(out, &book, &report, None)
    }
}

/// The Statement of Changes in Equity as `equity_roll_forward`: every unit's
/// reconciliation and every classified equity leg it folded.
pub(crate) fn render_equity_roll_forward(
    out: &Out,
    book: &Book,
    report: &fa::EquityRollForwardReport,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let statement = &report.statement;
    out.known_at(CommitSeq(statement.known_at));
    let units = &book.context().units;
    let mut human = format!(
        "equity roll-forward `{}` ({}..={})",
        statement.label,
        statement.effective_from.render(),
        statement.effective_through.render()
    );
    let mut unit_rows = Vec::with_capacity(statement.units.len());
    for u in &statement.units {
        let fmt = |m: i128| render_amount(Amount::new(fa_money::UnitId(u.unit_id), m), units);
        human.push_str(&format!(
            "\n  {}: opening as reported {} + prior-period adjustments {} = opening as adjusted {}; + net income {} + issuances {} + distributions {} + other {} = closing {}",
            registered_unit_code(fa_money::UnitId(u.unit_id), units)?,
            fmt(u.opening_total_equity)?,
            fmt(u.prior_period_adjustments)?,
            fmt(u.opening_equity_as_adjusted)?,
            fmt(u.net_income)?,
            fmt(u.issuances)?,
            fmt(u.distributions)?,
            fmt(u.other_equity_movements)?,
            fmt(u.closing_total_equity)?,
        ));
        unit_rows.push(obj(vec![
            (
                "unit",
                s(registered_unit_code(fa_money::UnitId(u.unit_id), units)?),
            ),
            (
                "opening_contributed_equity",
                s(fmt(u.opening_contributed_equity)?),
            ),
            (
                "opening_unclosed_earnings",
                s(fmt(u.opening_unclosed_earnings)?),
            ),
            ("opening_total_equity", s(fmt(u.opening_total_equity)?)),
            (
                "prior_period_adjustments",
                s(fmt(u.prior_period_adjustments)?),
            ),
            (
                "opening_equity_as_adjusted",
                s(fmt(u.opening_equity_as_adjusted)?),
            ),
            ("net_income", s(fmt(u.net_income)?)),
            ("issuances", s(fmt(u.issuances)?)),
            ("distributions", s(fmt(u.distributions)?)),
            ("other_equity_movements", s(fmt(u.other_equity_movements)?)),
            ("closing_transfers_net", s(fmt(u.closing_transfers_net)?)),
            ("net_equity_change", s(fmt(u.net_equity_change)?)),
            (
                "closing_contributed_equity",
                s(fmt(u.closing_contributed_equity)?),
            ),
            (
                "closing_unclosed_earnings",
                s(fmt(u.closing_unclosed_earnings)?),
            ),
            ("closing_total_equity", s(fmt(u.closing_total_equity)?)),
            ("tie_out_residual", s(fmt(u.equity_tie_out_residual)?)),
        ]));
    }
    let movements = equity_movements_json(report, units)?;
    out.event_with_certificate(
        "equity_roll_forward",
        vec![
            ("label", s(&statement.label)),
            ("known_at", Json::Int(i128::from(statement.known_at))),
            ("effective_from", s(statement.effective_from.render())),
            ("effective_through", s(statement.effective_through.render())),
            ("units", Json::Arr(unit_rows)),
            ("movement_count", Json::Int(report.movements.len() as i128)),
            ("movements", Json::Arr(movements)),
        ],
        &human,
        certificate,
    );
    Ok(())
}

/// Every original classified leg keeps its original account code, case and
/// source-period citation on both sides of an equity comparison.
pub(crate) fn equity_movements_json(
    report: &fa::EquityRollForwardReport,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Json>, Fail> {
    let codes: std::collections::BTreeMap<u128, &str> = report
        .accounts
        .iter()
        .map(|a| (a.id, a.code.as_str()))
        .collect();
    let code = |id: u128| {
        codes
            .get(&id)
            .copied()
            .ok_or_else(|| Fail::Internal("equity roll-forward account missing".into()))
    };
    report
        .movements
        .iter()
        .map(|m| {
            let (side, mantissa) = if m.debits > 0 {
                ("debit", m.debits)
            } else {
                ("credit", m.credits)
            };
            Ok(obj(vec![
                ("entry_digest", s(hex(&m.entry_digest))),
                ("leg_index", Json::Int(i128::from(m.leg_index))),
                ("recorded_at", Json::Int(i128::from(m.recorded_seq))),
                ("effective_date", s(m.effective_day.render())),
                ("class", s(m.class.name().unwrap_or("unknown"))),
                (
                    "kind",
                    s(match m.kind {
                        fa::EquityActivityKind::Issuance => "issuance",
                        fa::EquityActivityKind::Distribution => "distribution",
                        fa::EquityActivityKind::ClosingTransfer => "closing_transfer",
                        fa::EquityActivityKind::OtherEquity => "other_equity",
                        fa::EquityActivityKind::PriorPeriodAdjustment => "prior_period_adjustment",
                    }),
                ),
                (
                    "case",
                    m.case_ordinal
                        .map_or(Json::Null, |ordinal| Json::Int(i128::from(ordinal))),
                ),
                (
                    "relates_to",
                    m.relates_to
                        .as_ref()
                        .map_or(Json::Null, |period| s(&period.code)),
                ),
                ("account", s(code(m.account_id)?)),
                ("side", s(side)),
                (
                    "amount",
                    s(render_amount(
                        Amount::new(fa_money::UnitId(m.unit_id), mantissa),
                        units,
                    )?),
                ),
            ]))
        })
        .collect()
}

/// Shared exact presentation for retained comparisons and a case's read-only
/// Post bridge. This helper supplies no certificate identity or assurance.
pub(crate) fn equity_diff_presentation(
    book: &Book,
    report: &fa::EquityRollForwardDiff,
) -> Result<(Vec<Json>, String), Fail> {
    let before = &report.before().statement;
    let after = &report.after().statement;
    let units = &book.context().units;
    let mut human = format!(
        "equity roll-forward diff `{}` ({}..={}) · {} -> {}",
        after.label,
        after.effective_from.render(),
        after.effective_through.render(),
        before.known_at,
        after.known_at,
    );
    let mut unit_rows = Vec::with_capacity(report.units().len());
    for unit in report.units() {
        let id = fa_money::UnitId(unit.unit_id);
        let code = registered_unit_code(id, units)?;
        human.push_str(&format!("\n  {code}: before | after | delta"));
        let mut lines = Vec::with_capacity(unit.lines.len());
        for line in &unit.lines {
            let original = render_amount(Amount::new(id, line.before), units)?;
            let current = render_amount(Amount::new(id, line.after), units)?;
            let delta = render_amount(Amount::new(id, line.delta), units)?;
            human.push_str(&format!(
                "\n    {}: {original} | {current} | {delta}",
                line.code,
            ));
            lines.push(obj(vec![
                ("code", s(line.code)),
                ("before", s(original)),
                ("after", s(current)),
                ("delta", s(delta)),
            ]));
        }
        unit_rows.push(obj(vec![("unit", s(code)), ("lines", Json::Arr(lines))]));
    }
    Ok((unit_rows, human))
}

pub(crate) fn render_equity_roll_forward_diff(
    out: &Out,
    book: &Book,
    report: &fa::EquityRollForwardDiff,
    sources: (&[u8; 32], &[u8; 32]),
    verification_request: &[u8],
    request_file: Option<&str>,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let before = &report.before().statement;
    let after = &report.after().statement;
    let units = &book.context().units;
    out.known_at(CommitSeq(after.known_at));
    let (unit_rows, mut human) = equity_diff_presentation(book, report)?;
    human.push_str(&format!(
        "\nOriginal sources: {} -> {}",
        hex(sources.0),
        hex(sources.1),
    ));
    if let Some(path) = request_file {
        human.push_str(&format!(
            "\nIndependent verification request: {path}; retain it separately for fa-verify --equity-diff-request."
        ));
    }
    out.event_with_certificate(
        "equity_roll_forward_diff",
        vec![
            ("label", s(&after.label)),
            ("before_known_at", Json::Int(i128::from(before.known_at))),
            ("after_known_at", Json::Int(i128::from(after.known_at))),
            ("effective_from", s(after.effective_from.render())),
            ("effective_through", s(after.effective_through.render())),
            ("before_certificate", s(hex(sources.0))),
            ("after_certificate", s(hex(sources.1))),
            ("units", Json::Arr(unit_rows)),
            (
                "before_movement_count",
                Json::Int(report.before().movements.len() as i128),
            ),
            (
                "after_movement_count",
                Json::Int(report.after().movements.len() as i128),
            ),
            (
                "before_movements",
                Json::Arr(equity_movements_json(report.before(), units)?),
            ),
            (
                "after_movements",
                Json::Arr(equity_movements_json(report.after(), units)?),
            ),
            ("verification_request_hex", s(hex(verification_request))),
            ("request_file", request_file.map_or(Json::Null, s)),
        ],
        &human,
        certificate,
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// explain
// ---------------------------------------------------------------------------

fn side_name(side: Side) -> &'static str {
    if side == Side::Debit {
        "debit"
    } else {
        "credit"
    }
}

// ---- explain -> crates/fa-cli/src/cli/explain.rs (fa-r8zg.5) ----

/// A period's register cells fold every account of the book, and
/// maintaining them publishes: current whole-book `read` and `verify`
/// authority on trunk is admitted before the book is observed, exactly as
/// `fa verify periods` admits it, so a revoked, expired or scoped token
/// neither reads a fold nor advances the cache.
fn admit_registers(
    book: &Book,
    principal: VId,
    capability: &Capability,
    what: &str,
) -> Result<(), Fail> {
    fa_policy::admit_read(capability, principal, book.context().book_id)
        .and_then(|()| fa_policy::require(capability, fa_policy::Op::Verify, what))
        .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    let _ = book.read_scope(principal, capability)??;
    Ok(())
}

fn verify_functional_registers_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 || args.positional.get(1).map(String::as_str) != Some("registers")
    {
        return Err(usage(
            "--functional selects functional registers; verify book already checks their integrity",
            "fa verify registers --functional --period <code> [--as-known-at <sequence>] [--require-materialized]",
        ));
    }
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "verify"])?;
    let mut resolved = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(principal, &capability)??;
        fa_policy::require(
            &capability,
            fa_policy::Op::Verify,
            "verifying functional registers",
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        let (selected, _) = known_at_read_flag(args, book, out, &capability)?;
        let at = scope.admit_whole_book(selected)??;
        reject_future_functional_prefix(book, selected)?;
        resolved = Some((selected, at));
        Ok(())
    })?;
    let (selected, at) =
        resolved.ok_or_else(|| Fail::Internal("functional verify coordinate is missing".into()))?;
    ctx.out.at_prefix(&book, at);
    let periods = selected_periods_at(args, &mut book, principal, &capability, selected)?;
    let period_refs: Vec<_> = periods.iter().map(String::as_str).collect();
    let verified =
        book.verify_functional_registers_each(principal, &capability, &period_refs, Some(at))??;
    let mut details = Vec::new();
    let mut failing = Vec::new();
    let mut lagging = Vec::new();
    for (period, verified) in periods.iter().zip(verified) {
        if !verified.is_green() {
            failing.push(period.as_str());
        } else if !verified.available || verified.stale {
            lagging.push(period.as_str());
        }
        details.push(obj(vec![
            ("period", s(period)),
            (
                "status",
                s(if !verified.is_green() {
                    "drift"
                } else if verified.available {
                    "verified_prefix"
                } else {
                    "absent"
                }),
            ),
            ("available", Json::Bool(verified.available)),
            ("stale", Json::Bool(verified.stale)),
            ("lag_entries", Json::Int(verified.lag_entries as i128)),
            (
                "through",
                verified
                    .through
                    .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
            ),
            (
                "findings",
                Json::Arr(verified.drift.iter().map(s).collect()),
            ),
        ]));
    }
    ctx.out.at_prefix(&book, at);
    ctx.out.effective(periods_selector(&periods));
    if !failing.is_empty() {
        return Err(Fail::Verification {
            message: format!("functional register prefixes differ from the journal in {}", failing.join(", ")),
            detail: Json::Arr(details),
            cite: Some("FA-INV-04 (registers are derived from the journal)".into()),
            fix: Some("retain the finding; explicit recovery is `fa registers materialize --functional --period <code> --yes`".into()),
        });
    }
    if args.switch("--require-materialized") && !lagging.is_empty() {
        return Err(Fail::Verification {
            message: format!(
                "functional registers are uninitialized or have unread journal entries in {}",
                lagging.join(", "),
            ),
            detail: Json::Arr(details),
            cite: Some("plan §5.3 (materialized registers follow journal activity)".into()),
            fix: Some(format!(
                "advance the selected caches with `fa registers advance --functional {} --json` using the same --book, then rerun verification",
                lagging
                    .iter()
                    .map(|period| format!("--period {period}"))
                    .collect::<Vec<_>>()
                    .join(" "),
            )),
        });
    }
    ctx.out.event(
        "functional_registers_verified",
        vec![("known_at", Json::Int(i128::from(at.0))), ("periods", Json::Arr(details))],
        &format!("functional cached prefixes checked against the journal for {}; {} uninitialized or lagging caches; absent caches make no verification claim", periods.join(", "), lagging.len()),
    );
    Ok(())
}

fn functional_registers_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let rebuild = match args.positional.get(1).map(String::as_str) {
        Some("advance") => false,
        Some("materialize") => {
            if !args.switch("--yes") {
                return Err(usage(
                    "rebuilding functional registers requires --yes",
                    "fa registers materialize --functional --period <code> --yes",
                ));
            }
            true
        }
        _ => {
            return Err(usage(
                "functional registers require advance or materialize",
                "fa registers advance --functional --period <code>",
            ));
        }
    };
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "verify", "maintain"])?;
    fa_policy::require(
        &capability,
        fa_policy::Op::Maintain,
        "maintaining functional registers",
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_registers(
            book,
            principal,
            &capability,
            "maintaining functional registers",
        )
    })?;
    let periods = selected_periods(args, &book)?;
    for period in &periods {
        let advanced = if rebuild {
            book.rebuild_functional_registers(principal, &capability, period)
        } else {
            book.advance_functional_registers(principal, &capability, period)
        };
        let advanced = match advanced {
            Ok(value) => value?,
            Err(BookError::Registers(fa_registers::RegisterError::ProjectionDrift(why))) => {
                return Err(Fail::Verification {
                    message: format!("functional register cache drift in {period}: {why}"),
                    detail: obj(vec![("period", s(period)), ("problem", s(&why))]),
                    cite: Some("FA-INV-04 (registers are derived from the journal)".into()),
                    fix: Some(format!(
                        "retain the finding; to rebuild from the authoritative journal, run `fa registers materialize --functional --period {period} --yes --json` with the same --book"
                    )),
                });
            }
            Err(error) => return Err(error.into()),
        };
        let fold = &advanced.fold;
        ctx.out.at_book(&book)?;
        ctx.out.effective(format!("period:{period}"));
        ctx.out.event(
            "functional_registers_advanced",
            vec![
                ("period", s(period)),
                ("base_unit", s(registered_unit_code(fold.base_unit, &book.context().units)?)),
                ("from", Json::Int(i128::from(advanced.from.0))),
                ("through", Json::Int(i128::from(advanced.through.0))),
                ("recorded_at", if advanced.wrote { Json::Int(i128::from(advanced.published_at.0)) } else { Json::Null }),
                ("entries_decoded", Json::Int(advanced.entries_decoded as i128)),
                ("legs_folded", Json::Int(i128::from(advanced.legs_folded))),
                ("rebuilt", Json::Bool(advanced.rebuilt)),
                ("wrote", Json::Bool(advanced.wrote)),
                ("checkpoint_through", advanced.checkpoint.as_ref().map_or(Json::Null, |c| Json::Int(i128::from(c.through.0)))),
                ("checkpoint_digest", advanced.checkpoint.as_ref().map_or(Json::Null, |c| s(hex(&c.body_digest)))),
                ("cells", Json::Int(fold.cells.len() as i128)),
                ("pending_cells", Json::Int(fold.pending.len() as i128)),
                ("entries", Json::Int(i128::from(fold.entries))),
                ("watermark", fold.watermark.map_or(Json::Null, |seq| Json::Int(i128::from(seq.0)))),
                ("fold_digest", s(hex(&fold.fold_digest))),
            ],
            &format!(
                "{period}: functional registers through {}, {} entries decoded, {} legs folded, {} posted cells, {} pending cells ({})",
                advanced.through.0, advanced.entries_decoded, advanced.legs_folded,
                fold.cells.len(), fold.pending.len(),
                if !advanced.wrote { "already current" } else if advanced.rebuilt { "rebuilt from journal" } else { "advanced" },
            ),
        );
    }
    Ok(())
}

fn registers_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.switch("--functional") {
        return functional_registers_cmd(ctx, args);
    }
    let out = &ctx.out;
    match args.positional.get(1).map(String::as_str) {
        Some("advance") => {
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["read", "verify", "maintain"])?;
            fa_policy::require(
                &capability,
                fa_policy::Op::Maintain,
                "maintaining derived registers",
            )
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_registers(
                    book,
                    principal,
                    &capability,
                    "maintaining derived registers",
                )
            })?;
            let periods = selected_periods(args, &book)?;
            for p in &periods {
                out.effective(format!("period:{p}"));
                let advanced = match book.advance_registers(principal, &capability, p) {
                    Ok(advanced) => advanced?,
                    Err(BookError::Registers(fa_registers::RegisterError::ProjectionDrift(
                        why,
                    ))) => {
                        return Err(Fail::Verification {
                            message: format!("register cache drift in {p}: {why}"),
                            detail: obj(vec![("period", s(p)), ("problem", s(&why))]),
                            cite: Some("FA-INV-04 (registers are derived from the journal)".into()),
                            fix: Some(format!(
                                "run `fa verify registers --period {p} --json` with the same --book and retain the finding; if repair is intended, run `fa registers materialize --period {p} --yes --json`"
                            )),
                        });
                    }
                    Err(error) => return Err(error.into()),
                };
                let fold = &advanced.fold;
                out.at_book(&book)?;
                out.event(
                    "registers_advanced",
                    vec![
                        ("period", s(p)),
                        ("from", Json::Int(i128::from(advanced.from.0))),
                        ("through", Json::Int(i128::from(advanced.through.0))),
                        (
                            "recorded_at",
                            if advanced.wrote {
                                Json::Int(i128::from(advanced.published_at.0))
                            } else {
                                Json::Null
                            },
                        ),
                        ("entries_decoded", Json::Int(advanced.entries_decoded as i128)),
                        ("rebuilt", Json::Bool(advanced.rebuilt)),
                        ("wrote", Json::Bool(advanced.wrote)),
                        (
                            "checkpoint_through",
                            advanced.checkpoint.map_or(Json::Null, |checkpoint| {
                                Json::Int(i128::from(checkpoint.through.0))
                            }),
                        ),
                        (
                            "checkpoint_digest",
                            advanced.checkpoint.map_or(Json::Null, |checkpoint| {
                                s(hex(&checkpoint.body_digest))
                            }),
                        ),
                        (
                            "checkpoint_cadence",
                            Json::Int(i128::from(advanced.checkpoint_cadence)),
                        ),
                        (
                            "recovered_from",
                            advanced
                                .recovered_from
                                .map_or(Json::Null, |through| Json::Int(i128::from(through.0))),
                        ),
                        ("cells", Json::Int(fold.cells.len() as i128)),
                        ("pending_cells", Json::Int(fold.pending.len() as i128)),
                        ("entries", Json::Int(fold.entries as i128)),
                        (
                            "watermark",
                            fold.watermark
                                .map_or(Json::Null, |w| Json::Int(i128::from(w.0))),
                        ),
                        ("fold_digest", s(hex(&fold.fold_digest))),
                    ],
                    &format!(
                        "{p}: registers through {}, {} entries decoded, {} posted cells, {} pending cells ({})",
                        advanced.through.0,
                        advanced.entries_decoded,
                        fold.cells.len(),
                        fold.pending.len(),
                        if !advanced.wrote {
                            "already current"
                        } else if advanced.rebuilt {
                            "rebuilt from journal"
                        } else if advanced.recovered_from.is_some() {
                            "recovered from checkpoint"
                        } else {
                            "advanced"
                        }
                    ),
                );
            }
            Ok(())
        }
        Some("materialize") => {
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["read", "verify", "maintain"])?;
            fa_policy::require(
                &capability,
                fa_policy::Op::Maintain,
                "materializing derived registers",
            )
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_registers(
                    book,
                    principal,
                    &capability,
                    "materializing derived registers",
                )
            })?;
            let periods = selected_periods(args, &book)?;
            // Rematerializing over cells a period already has rewrites them
            // (verbs.toml [[dangerous]]): every period is checked, and the
            // whole command refused, before anything is written.
            let codes: Vec<&str> = periods.iter().map(String::as_str).collect();
            for v in book.verify_registers_each(&codes)? {
                let v = match v {
                    Ok(v) => v,
                    Err(BookError::Registers(fa_registers::RegisterError::ProjectionDrift(_)))
                    | Err(BookError::Registers(fa_registers::RegisterError::Kernel(
                        fa_journal::KernelError::Corrupt(_),
                    ))) => {
                        // Malformed derived values still require explicit
                        // replacement authorization. The rebuild below must
                        // independently fold valid journal payloads.
                        gate(
                            out,
                            args,
                            "registers",
                            Some("materialize"),
                            &Condition::ExistingCells,
                        )?;
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                let existing = v.stored_digest.is_some()
                    || v.drift
                        .iter()
                        .chain(&v.pending_drift)
                        .any(|d| d.stored.is_some());
                if existing {
                    gate(
                        out,
                        args,
                        "registers",
                        Some("materialize"),
                        &Condition::ExistingCells,
                    )?;
                }
            }
            let materialized =
                book.materialize_registers_each(principal, &capability, &codes)??;
            for (p, result) in periods.iter().zip(materialized) {
                let (fold, seq) = result?;
                // Every period is published before the first event, so each
                // event names the frontier its own period left.
                out.at_book(&book)?;
                out.known_at(seq);
                out.effective(format!("period:{p}"));
                out.event(
                    "registers_materialized",
                    vec![
                        ("period", s(p)),
                        ("cells", Json::Int(fold.cells.len() as i128)),
                        ("pending_cells", Json::Int(fold.pending.len() as i128)),
                        ("entries", Json::Int(fold.entries as i128)),
                        (
                            "watermark",
                            fold.watermark
                                .map_or(Json::Null, |w| Json::Int(i128::from(w.0))),
                        ),
                        ("fold_digest", s(hex(&fold.fold_digest))),
                        ("recorded_at", Json::Int(i128::from(seq.0))),
                    ],
                    &format!(
                        "{p}: {} posted cells from {} posting entries, {} pending cells (fold digest {})",
                        fold.cells.len(),
                        fold.entries,
                        fold.pending.len(),
                        hex(&fold.fold_digest[..8])
                    ),
                );
            }
            Ok(())
        }
        other => Err(unhandled("registers", other)),
    }
}

/// Explicit recovery from verified native history. A dry run previews the
/// exact changes; publishing needs --yes (gated from argv by verbs.toml
/// [[dangerous]] before this handler runs) and rechecks the reviewed basis.
fn recover_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(1).map(String::as_str) {
        Some("outcomes") => outcome_recovery::recover(ctx, args),
        Some("projections") => {
            let out = &ctx.out;
            if args.positional.len() != 2 {
                return Err(usage(
                    "unexpected recover projections argument",
                    "fa recover projections --dry-run --book <dir> --json",
                ));
            }
            let dry_run = args.switch("--dry-run");
            if args.flag_all("--basis").len() > 1 {
                return Err(usage(
                    "--basis may be supplied only once",
                    "fa recover projections --yes --basis <the dry run's basis> --json",
                ));
            }
            let basis = args
                .flag("--basis")
                .map(|text| {
                    text.parse::<u64>().map(CommitSeq).map_err(|_| {
                        usage(
                            "--basis is the recorded sequence a dry run previewed",
                            "fa recover projections --yes --basis <the dry run's basis> --json",
                        )
                    })
                })
                .transpose()?;
            if dry_run && (args.switch("--yes") || basis.is_some()) {
                return Err(usage(
                    "--dry-run previews and writes nothing; --yes and --basis publish",
                    "fa recover projections --dry-run --json, then fa recover projections --yes --basis <its basis> --json",
                ));
            }
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["read", "verify", "schema_change"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                if capability.profile() == fa_policy::Profile::Agent {
                    return Err(Fail::Refusal(fa_journal::policy::refusal(
                        &fa_policy::Denial::AgentOnTrunk,
                    )));
                }
                if !dry_run {
                    fa_policy::admit_direct_write(&capability)
                        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                }
                admit_whole_book_read(
                    book,
                    &capability,
                    &[fa_policy::Op::Verify, fa_policy::Op::SchemaChange],
                    "rebuilding leg projections",
                )
            })?;
            let before = book.head()?;
            let outcome = if dry_run {
                book.prepare_projection_rebuild(principal, &capability)
                    .map(|prepared| prepared.map(|p| p.preview().clone()))
            } else if let Some(basis) = basis {
                // The publication is the previewed repair: prepared again
                // at the head, refused unless that head is the preview's.
                match book.prepare_projection_rebuild(principal, &capability) {
                    Ok(Ok(prepared)) if prepared.preview().basis != basis => {
                        return Err(Refusal::new(
                            fa_journal::refusal::code::PLAN_INVALIDATED,
                            exit::CONFLICT,
                            format!(
                                "the head moved from the previewed basis {} to {}; this is not the repair that was previewed",
                                basis.0,
                                prepared.preview().basis.0
                            ),
                            "plan §4.2, FA-INV-16 (a recovery publishes the repair it previewed)",
                            "preview again with fa recover projections --dry-run --json, retain it, and publish with --yes --basis <its basis>",
                        )
                        .into());
                    }
                    Ok(Ok(prepared)) => {
                        book.publish_projection_rebuild(principal, &capability, prepared)
                    }
                    Ok(Err(refusal)) => Ok(Err(refusal)),
                    Err(error) => Err(error),
                }
            } else {
                book.rebuild_projections(principal, &capability)
            };
            let report = match outcome {
                Ok(report) => report?,
                // The repair was published, but the independent checks still
                // find drift: report the commit, never "nothing was repaired".
                Err(BookError::Kernel(fa_journal::KernelError::Corrupt(problem)))
                    if book.head()? != before =>
                {
                    let published = book.head()?;
                    return Err(Fail::Verification {
                        message: format!(
                            "the repair was published at sequence {}, but projections or open items still do not verify: {problem}",
                            published.0
                        ),
                        detail: obj(vec![
                            ("problem", s(&problem)),
                            ("basis", Json::Int(i128::from(before.0))),
                            ("recorded_at", Json::Int(i128::from(published.0))),
                        ]),
                        cite: Some("FA-INV-16 (leg projections equal entry payloads)".into()),
                        fix: Some("do not post; retain fa verify projections --json and fa verify open-items --json at this head and preserve the book for inspection".into()),
                    });
                }
                // Orphans, occupied identities, incompatible endpoints: nothing
                // is repaired around them, and nothing was published.
                Err(BookError::Kernel(fa_journal::KernelError::Corrupt(problem))) => {
                    return Err(Fail::Verification {
                        message: format!("leg projections cannot be recovered from the journal: {problem}"),
                        detail: obj(vec![("problem", s(&problem))]),
                        cite: Some("FA-INV-16 (leg projections equal entry payloads)".into()),
                        fix: Some("retain this finding with fa verify projections --json and fa verify open-items --json; preserve the book, since the journal does not determine this repair".into()),
                    });
                }
                Err(error) => return Err(error.into()),
            };
            out.at_book(&book)?;
            let changes = report.legs_created
                + report.legs_repaired
                + report.edges_created
                + report.edges_repaired
                + report.edges_retired;
            out.event(
                "projections_rebuilt",
                vec![
                    ("dry_run", Json::Bool(dry_run)),
                    ("basis", Json::Int(i128::from(report.basis.0))),
                    (
                        "recorded_at",
                        if report.wrote {
                            Json::Int(i128::from(report.published_at.0))
                        } else {
                            Json::Null
                        },
                    ),
                    ("wrote", Json::Bool(report.wrote)),
                    ("entries_checked", Json::Int(report.entries_checked as i128)),
                    ("legs_checked", Json::Int(report.legs_checked as i128)),
                    ("legs_created", Json::Int(report.legs_created as i128)),
                    ("legs_repaired", Json::Int(report.legs_repaired as i128)),
                    ("edges_created", Json::Int(report.edges_created as i128)),
                    ("edges_repaired", Json::Int(report.edges_repaired as i128)),
                    ("edges_retired", Json::Int(report.edges_retired as i128)),
                ],
                &format!(
                    "{} {} projection changes over {} entries and {} legs at {}{}",
                    if dry_run {
                        "would publish"
                    } else {
                        "published"
                    },
                    changes,
                    report.entries_checked,
                    report.legs_checked,
                    report.basis.0,
                    if report.wrote {
                        format!(" (recorded at {})", report.published_at.0)
                    } else if dry_run && changes > 0 {
                        format!(
                            "; publish exactly this repair with fa recover projections --yes --basis {}",
                            report.basis.0
                        )
                    } else {
                        "; projections already equal the journal".to_string()
                    }
                ),
            );
            Ok(())
        }
        other => Err(unhandled("recover", other)),
    }
}

/// A posting principal identifies the original namespace. The current
/// capability alone grants visibility of the resulting complete entry.
enum EntrySelector<'a> {
    Vid(&'a str, VId),
    PostingKey { principal: VId, key: &'a str },
}

fn entry_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    match args.positional.get(1).map(String::as_str) {
        Some(command @ ("show" | "lookup")) => {
            let selector = if command == "lookup" {
                const EXAMPLE: &str = "fa entry lookup <original-posting-principal> <idempotency-key> --book <dir> --json";
                let [_, _, principal, key] = args.positional.as_slice() else {
                    return Err(usage(
                        "entry lookup requires the posting principal and exact key",
                        EXAMPLE,
                    ));
                };
                if principal.is_empty()
                    || key.is_empty()
                    || key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES
                {
                    return Err(usage(
                        "supply a nonempty principal and a bounded posting key",
                        EXAMPLE,
                    ));
                }
                EntrySelector::PostingKey {
                    principal: principal_vid(principal),
                    key,
                }
            } else {
                let vid_s = args.positional.get(2).ok_or_else(|| {
                    usage(
                        "entry show needs a vid (32 hex)",
                        "fa entry show <vid> --book <dir>",
                    )
                })?;
                let vid = u128::from_str_radix(vid_s, 16).map_err(|_| {
                    usage(
                        format!("`{vid_s}` is not a 32-hex vid"),
                        "use the `vid` from the posted event",
                    )
                })?;
                EntrySelector::Vid(vid_s, VId(vid))
            };
            let who = ctx.principal(args);
            let capability = ctx.capability(args, &["read"])?;
            let mut scoped_entry = None;
            let mut keyed_entry = None;
            let book = ctx.books.open_admitted(args, |book| {
                match selector {
                    EntrySelector::PostingKey { principal, key } => {
                        keyed_entry = book.lookup_posted_entry_at_head(
                            who,
                            &capability,
                            principal,
                            key.as_bytes(),
                        )??;
                    }
                    EntrySelector::Vid(_, vid) if capability.is_scoped() => {
                        scoped_entry =
                            Some(book.read_entry_scoped_at_head(who, &capability, vid)??);
                    }
                    EntrySelector::Vid(_, _) => {
                        book.read_scope(who, &capability)??
                            .admit_whole_book(None)??;
                    }
                }
                Ok(())
            })?;
            let units = &book.context().units;
            let seal_key = &book.context().seal_key;
            let canonical_vid;
            let (vid_s, selected) = match selector {
                EntrySelector::Vid(text, vid) => (
                    text,
                    match scoped_entry {
                        Some(entry) => entry,
                        None => book
                            .read_scope(who, &capability)??
                            .read_entry(vid, None)??,
                    },
                ),
                EntrySelector::PostingKey { .. } => {
                    let Some((vid, entry, at)) = keyed_entry else {
                        out.event(
                            "entry_lookup_unknown",
                            vec![("status", s("Unknown"))],
                            "No matching posting is visible. The publication outcome remains unknown.",
                        );
                        return Ok(());
                    };
                    canonical_vid = format!("{:032x}", vid.0);
                    (canonical_vid.as_str(), Some((entry, at)))
                }
            };
            match selected {
                None => {
                    // Every field is always present; absence is spelled null.
                    let mut fields = vec![("found", Json::Bool(false)), ("vid", s(vid_s))];
                    for absent in [
                        "class",
                        "effective_date",
                        "document_date",
                        "recorded_at",
                        "entry_digest",
                        "proposal_digest",
                        "description",
                        "approvals",
                        "legs",
                        "supersedes",
                        "application",
                        "fx_differences",
                    ] {
                        fields.push((absent, Json::Null));
                    }
                    out.event("entry", fields, &format!("no entry {vid_s}"));
                    Ok(())
                }
                Some((entry, seq)) => {
                    let reasons = ReasonCodes::embedded()
                        .map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;
                    let description = untrusted_text_json(
                        entry
                            .proposal
                            .description
                            .open(seal_key, fa_model::limits::MAX_DESCRIPTION_BYTES)
                            .ok(),
                        format!("E:{vid_s}"),
                    );
                    let legs: Vec<Json> = entry
                        .proposal
                        .legs
                        .iter()
                        .enumerate()
                        .map(|(idx, l)| {
                            let memo = untrusted_text_json(
                                l.memo.as_ref().and_then(|m| {
                                    m.open(seal_key, fa_model::limits::MAX_MEMO_BYTES).ok()
                                }),
                                format!("E:{vid_s}:L{idx}"),
                            );
                            Ok(obj(vec![
                                (
                                    "side",
                                    s(if l.side == Side::Debit {
                                        "debit"
                                    } else {
                                        "credit"
                                    }),
                                ),
                                ("account", s(format!("{:032x}", l.account_ref.0))),
                                ("amount", s(render_amount(l.amount, units)?)),
                                ("memo", memo),
                                (
                                    "dimensions",
                                    Json::Arr(
                                        l.dimension_set
                                            .iter()
                                            .map(|(dimension, value)| {
                                                obj(vec![
                                                    (
                                                        "dimension",
                                                        s(crate::dimension::code_of(*dimension)),
                                                    ),
                                                    ("value", s(format!("{:032x}", value.0))),
                                                ])
                                            })
                                            .collect(),
                                    ),
                                ),
                            ]))
                        })
                        .collect::<Result<_, Fail>>()?;
                    let (application, application_lines) =
                        crate::application::review(&entry.proposal)?;
                    let (fx_differences, fx_difference_lines) =
                        crate::fx::settlement_difference_review(&entry.proposal)?;
                    let fields = vec![
                        ("found", Json::Bool(true)),
                        ("vid", s(vid_s)),
                        ("class", s(entry.proposal.class.name().unwrap_or("?"))),
                        ("effective_date", s(entry.proposal.effective_date.render())),
                        (
                            "document_date",
                            entry
                                .proposal
                                .document_date
                                .map_or(Json::Null, |day| s(day.render())),
                        ),
                        ("recorded_at", Json::Int(i128::from(seq.0))),
                        ("entry_digest", s(hex(&entry.entry_digest))),
                        ("proposal_digest", s(hex(&entry.proposal_digest))),
                        ("description", description),
                        ("approvals", Json::Int(entry.approvals.len() as i128)),
                        ("legs", Json::Arr(legs)),
                        ("application", application),
                        ("fx_differences", fx_differences),
                        (
                            "supersedes",
                            Json::Arr(
                                entry
                                    .proposal
                                    .supersession
                                    .iter()
                                    .map(|l| lineage_json(l, &reasons))
                                    .collect(),
                            ),
                        ),
                    ];
                    let mut human = format!(
                        "{} {} recorded at {} · {} legs · entry_digest {}",
                        entry.proposal.class.name().unwrap_or("?"),
                        entry.proposal.effective_date.render(),
                        seq.0,
                        entry.proposal.legs.len(),
                        hex(&entry.entry_digest)
                    );
                    if let Some(day) = entry.proposal.document_date {
                        human.push_str(&format!("\ndocument dated {}", day.render()));
                    }
                    if !application_lines.is_empty() {
                        human.push('\n');
                        human.push_str(&application_lines.join("\n"));
                    }
                    if !fx_difference_lines.is_empty() {
                        human.push('\n');
                        human.push_str(&fx_difference_lines.join("\n"));
                    }
                    for link in &entry.proposal.supersession {
                        let reason = reasons
                            .get("supersession", link.reason_code)
                            .map_or("unregistered historical reason", |r| r.name.as_str());
                        human.push_str(&format!(
                            "\n{:?} {:032x} · reason {} ({reason})",
                            link.kind, link.target.vid.0, link.reason_code
                        ));
                    }
                    out.event("entry", fields, &human);
                    Ok(())
                }
            }
        }
        other => Err(unhandled("entry", other)),
    }
}

// ---- procedure / trace / jet / benford -> crates/fa-cli/src/cli/procedure.rs (fa-r8zg.5) ----

// ---------------------------------------------------------------------------
// migrate -> crates/fa-cli/src/cli/migrate.rs (fa-r8zg.5)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// events / search / verify_search / verify_retention -> crates/fa-cli/src/cli/events_search.rs (fa-r8zg.5)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests;
