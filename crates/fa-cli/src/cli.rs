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

use core::cell::{Cell, RefCell};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::rc::Rc;

use fa::book::{Book, BookError};
use fa::{MAX_PLAN_BYTES, PostBatch, PostIntent, ReplacementReview, TrialBalanceSelection};
#[cfg(test)]
use fa_journal::BalanceLimit;
use fa_journal::{Capability, PostRequest, Posted, Refusal, exit};
#[cfg(test)]
use fa_model::{AccountType, Oid};
use fa_money::Amount;
#[cfg(test)]
use fa_money::Side;
use fa_registry::reason_codes::ReasonCodes;
#[cfg(test)]
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::args::{self, Args, UsageError, nearest};
use crate::authority::{LaunchAuthority, owner_envelope};
use crate::document;
use crate::json::{Json, obj, s};
use crate::notary;
use crate::verbs::{self, Condition, Registry, Verb};

mod allocate_settle;
use allocate_settle::{allocate_cmd, settle_cmd};
mod allocation_review;
use allocation_review::{
    admit_allocation, admit_allocation_restore, allocation_review_refusal,
    approve_allocation_review_bytes, approve_any_review_bytes, approve_settlement_review_bytes,
    emit_allocation_reviewed, parse_allocation_dimensions, parse_allocation_method,
    parse_allocation_targets, plan_dimensions_text, render_proposal_legs, with_driver_evidence,
};
pub(crate) use allocation_review::{checked_entry_approval_review, plan_dimensions_json};
mod batch_plan;
pub(crate) use batch_plan::{emit as emit_batch_plan, staged_entries};
mod book_setup;
#[cfg(test)]
use book_setup::demo_error_to_fail;
pub use book_setup::parse_cli_invocation;
use book_setup::{book_cmd, book_dir, demo_cmd, optional_str, req_str};
pub(crate) use book_setup::{date_flag, hex, keys_path, named_book, parse_json, principal};
mod books_io;
use books_io::resolve_in;
pub(crate) use books_io::{
    BookRef, BookSource, ReadSource, RecordedSeqCheck, check_recorded_seq_not_future,
};
pub use books_io::{Books, Files, Stdin};
mod bound_admission;
pub(crate) use bound_admission::{
    ASSERT_OVER_REVIEW, bound_command_rule, command_again, commit_plan_command,
    confirm_plan_digest, gate, quoted_argument, shell_word, unhandled, verify_confirm_plan,
};
use bound_admission::{
    OPERATOR_PLAN_GUIDANCE, admit_bound_command, admit_bound_files, admit_daemon_files,
    bound_scope_refusal, check_flags, close_task_plan_only, closing_draft_only,
    confine_to_launch_files, draft_preview_only, gate_from_argv, granted, host_path_arguments,
    operator_command, period_plan_only, post_plan_only, refuse_chosen_program,
};
pub use bound_admission::{bound_command_admissible, bound_command_ops};
mod calendar;
use calendar::{calendar_cmd, kind_name};
mod capability;
use capability::capability_cmd;
mod cash_flow;
pub(crate) use cash_flow::{
    ParsedCashFlowSplits, cash_flow_activity_name, cash_flow_split_rows_json,
    equity_diff_presentation, equity_movements_json, parse_cash_flow_definition,
    parse_cash_flow_rules_policy, parse_cash_flow_splits, parse_indirect_cash_flow_basis,
    parse_indirect_cash_flow_definition, policy_cash_flow_decisions_json,
    render_equity_roll_forward, render_equity_roll_forward_diff, validate_cash_flow_policy_fields,
    validate_cash_flow_rules_policy_fields, validate_cash_flow_split_policy_fields,
};
use cash_flow::{
    gl_certificate_preflight, statement_equity_diff_from_certificates,
    statement_equity_roll_forward,
};
mod chart_period;
pub use chart_period::parse_chart_specs;
pub(crate) use chart_period::{
    ApprovalContent, accept_waiting, admit_whole_book_read, admit_whole_book_read_class,
    approval_content, emit_approved,
};
use chart_period::{approve_cmd, chart_cmd, period_cmd};
mod correction_review;
pub(crate) mod document_claim;
mod draft_scenario;
use draft_scenario::{
    build_scenario_source_request, draft_cmd, draft_record_fields, emit_draft_intent_planned,
    plan_document_into_draft,
};
pub(crate) use draft_scenario::{
    control_date, draft_intent, draft_json, emit_scenario_batch, plan_batch_into_draft,
    plan_document_into_scenario, plan_fx_close_batch_into_draft, plan_intent_into_draft,
};
pub(crate) mod entry_review;
mod events_search;
pub(crate) use events_search::find_event;
use events_search::{event_cmd, search_cmd, verify_retention, verify_search};
mod explain;
pub(crate) use explain::{
    entry_action, explain_cmd, render_balance_explanation, untrusted_text_json,
};
mod gl;
use gl::{gl_cmd, plain_gl_prefix_read};
pub(crate) use gl::{
    render_cash_flow, render_due_date_aging, render_indirect_cash_flow, render_policy_cash_flow,
    render_split_cash_flow,
};
mod help_docs;
mod ledger_text;
use help_docs::{capabilities_cmd, emit_help, help_cmd, here, robot_docs_cmd, triage_text};
mod migrate;
use migrate::migrate_cmd;
mod outcome_recovery;
mod plan_commit;
pub(crate) use plan_commit::{
    ApprovalNeed, Completion, HoldTiming, NewOutputFile, RetainedReview, decode_hex_bytes,
    display_reader, emit_post_plan, emit_posted, emit_posted_timed, hold_deadline,
    read_bounded_plan_bytes, read_plan_bytes, read_review_bytes, review_author, steps_text,
    timeout_of, write_new_output_file, write_post_plan, write_review_file,
};
use plan_commit::{commit_cmd, emit_replacement_plan, fresh_batch, stale_plan};
mod posting;
use posting::{
    BuiltPost, batch_member_fail, build_post_request, build_post_request_with_prior,
    post_batch_document, post_cmd, prepare_balancing_request, reclass_cmd, reserve_cmd,
    resolve_cmd, reversal_reason,
};
pub(crate) use posting::{
    build_original_post_intent, build_proposal_from_intent, build_recon_post_request,
    build_scenario_invoice_intent, check_post_planning_options, check_similar_entries,
    check_similar_to_review, duplicate_reason, lineage_json, parse_digest, parse_vid,
    post_document, recurring_template, restore_post_review, reverse_cmd, review_capability,
    submit_post_batch, warn_of_similar_planned,
};
mod procedure;
use procedure::{benford_cmd, jet_cmd, trace_cmd};
pub(crate) use procedure::{
    coverage_json, emit_run as emit_procedure_run, finding_json, procedure_cmd,
    procedure_parameters, procedure_selector, refuse_untaken_date,
};
mod registers_ops;
use registers_ops::{
    admit_registers, entry_cmd, recover_cmd, registers_cmd, side_name,
    verify_functional_registers_cmd,
};
mod reports;
pub(crate) use reports::{
    FiscalSelection, RenderRequest, Rendering, admit_direct_certification, aging_presentation,
    emit_rendering, general_ledger_presentation, known_at_flag, known_at_read_flag,
    known_at_selection, open_items_cmd, parse_gl_scope, parse_gl_units, period_dates,
    periods_selector, prepare_certificate_history, prepare_native_certificate_history,
    reject_future_functional_prefix, reject_future_whole_book_prefix, render_aging,
    render_general_ledger, render_ir, render_open_items, render_request, render_roll_forward,
    render_summary_trial_balance, report_dates, roll_forward_presentation, selected_periods,
    selected_periods_at, statement_render_fail, tb_cmd, time_selection_json, unit_format_specs,
    write_rendering,
};
use reports::{GlWindow, gl_known_at, parse_gl_window, tb_net, validate_trial_balance_units};
mod scenario_batch;
mod statement;
pub(crate) use statement::{
    EXCLUDED_QUANTITY_UNITS, StatementPresentation, emit_certified_statement_diff,
    emit_certified_statement_trace, excluded_quantities_json, excluded_quantities_note,
    expand_statement_selector, max_publications, render_functional_statement, render_statement,
    render_statement_diff, render_statement_lint, render_statement_trace,
    resolve_statement_selector, statement_cmd, statement_presentation,
    statement_presentation_basis,
};
mod verify;
#[cfg(test)]
use verify::availability_fields;
pub(crate) use verify::one_check_at_a_time;
use verify::verify_cmd;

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
    ("asset", crate::asset::asset_cmd),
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
    /// The daemon's answer to this command is missing, with what to do about
    /// it where something can be done: a foundation failure, exit 5.
    Unanswered {
        message: String,
        fix: Option<String>,
    },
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

/// Historical unit registry as of `known_at`, excluding precision-version
/// successors recorded after `known_at` so historical reports and `fa replay`
/// of pre-cutover certificates reproduce exact `"100.00 USD"` spellings
/// instead of leaking later `"100.00 USD@v0"` disambiguation
/// (`FA-INV-02.unit-version`, `FA-INV-11`).
///
/// Unit evolution appends strictly monotonically in commit order, so
/// truncating at the smallest successor `UnitId` with `recorded_at > known_at`
/// preserves every earlier `UnitId` index identically with zero DB reads.
pub(crate) fn units_at_known_at(
    book: &Book,
    known_at: CommitSeq,
) -> std::borrow::Cow<'_, fa_money::UnitRegistry> {
    let units = &book.context().units;
    let Some(min_future_id) = book
        .unit_cutovers()
        .values()
        .filter(|cut| cut.recorded_at > known_at)
        .map(|cut| cut.successor_unit_id.0)
        .min()
    else {
        return std::borrow::Cow::Borrowed(units);
    };
    let mut historical = fa_money::UnitRegistry::empty();
    for (_, unit) in units.iter().take(min_future_id as usize) {
        let _ = historical.register(unit.clone());
    }
    std::borrow::Cow::Owned(historical)
}

/// Unambiguous unit spelling for trial-balance totals: `USD` when version 0 is
/// the only/latest version in `units`, `USD@v0` once a successor exists, and
/// `USD@vN` for later versions (matching `Amount::try_render`).
pub(crate) fn registered_unit_spelling(
    unit: fa_money::UnitId,
    units: &fa_money::UnitRegistry,
) -> Result<String, Fail> {
    let def = units
        .get(unit)
        .ok_or_else(|| amount_corruption(fa_money::AmountError::UnknownUnit(unit.to_string())))?;
    if def.version == 0 && units.lookup(&def.code) != Some(unit) {
        Ok(format!("{}@v0", def.code))
    } else {
        Ok(def.spelling())
    }
}

/// Resolve a unit code or version-pinned spelling (`"USD"` vs `"USD@v0"`) as
/// of `effective_date`: explicit `@v<N>` pins stay verbatim while bare codes
/// resolve to the version active on `effective_date`.
pub(crate) fn resolve_unit_on(
    book: &Book,
    code: &str,
    effective_date: fa_time::DateDay,
) -> Option<fa_money::UnitId> {
    if code.contains("@v") {
        book.context().units.lookup(code)
    } else {
        fa_journal::active_unit_for_code_on(
            &book.context().units,
            book.unit_cutovers(),
            code,
            effective_date,
        )
    }
}

/// The units `code` selects for a report through `last_day`: written alone,
/// every precision version that entries can be in by then, oldest first, so
/// that no balance is left out unsaid; `"EUR@v0"` is that version only. Empty
/// when `units` holds none.
pub(crate) fn units_named(
    book: &Book,
    units: &fa_money::UnitRegistry,
    code: &str,
    last_day: fa_time::DateDay,
) -> Vec<fa_money::UnitId> {
    if code.contains("@v") {
        units.lookup(code).into_iter().collect()
    } else {
        fa_journal::unit_versions_through(units, book.unit_cutovers(), code, last_day)
    }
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
    /// The launch-bound capability used to authorize coordinate head stamping
    /// (Doctrine 8); absent on the unbound owner CLI.
    stamp_capability: Option<Capability>,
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
    /// Required disclosure when reading an `open-for-scenario` branch (`fa-r8zg.39`).
    branch_notice: Option<String>,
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
/// Whether the counted-work witness is requested via `FA_WORK_WITNESS=1` (`fa-0hs4.6`).
#[must_use]
pub fn env_work_witness() -> bool {
    std::env::var("FA_WORK_WITNESS").as_deref() == Ok("1")
}

fn work_witness_json(posture: &str, census: fa_journal::op_witness::RawOpCensus) -> Json {
    obj(vec![
        ("posture", s(posture)),
        ("rows_read", Json::Int(i128::from(census.rows_read()))),
        ("rows_hashed", Json::Int(i128::from(census.rows_hashed))),
        ("staged_bytes", Json::Int(i128::from(census.staged_bytes))),
        ("point_reads", Json::Int(i128::from(census.point_reads))),
        ("witnesses", Json::Int(i128::from(census.witnesses))),
        ("vertex_scans", Json::Int(i128::from(census.vertex_scans))),
        ("scanned_rows", Json::Int(i128::from(census.scanned_rows))),
        ("edge_scans", Json::Int(i128::from(census.edge_scans))),
        ("scanned_edges", Json::Int(i128::from(census.scanned_edges))),
        (
            "register_cell_touches",
            Json::Int(i128::from(census.register_cell_touches)),
        ),
        (
            "verify_cells_checked",
            Json::Int(i128::from(census.verify_cells_checked)),
        ),
        (
            "verify_legs_folded",
            Json::Int(i128::from(census.verify_legs_folded)),
        ),
        (
            "snapshot_frontier_scans",
            Json::Int(i128::from(census.snapshot_frontier_scans)),
        ),
    ])
}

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
            work: None,
        },
    )
}

struct RobotMetadata<'a> {
    certificate: Option<&'a str>,
    time_selection: Option<&'a fa::InstantSelection>,
    authority: Json,
    work: Option<(&'static str, fa_journal::op_witness::RawOpCensus)>,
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
    let mut envelope = vec![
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
    ];
    if let Some((posture, census)) = metadata.work {
        envelope.push(("work", work_witness_json(posture, census)));
    }
    obj(envelope)
}

/// Capability used when stamping the envelope's head coordinate: the
/// launch-bound session capability when bound, or the local owner's embedded
/// read capability when unbound.
fn stamp_capability(said: &RefCell<Said>) -> Result<Capability, Fail> {
    if let Some(cap) = said.borrow().stamp_capability.clone() {
        return Ok(cap);
    }
    Capability::embedded(VId(1), &["read"]).map_err(|e| Fail::Internal(e.to_string()))
}

/// Point `said`'s coordinate at `book`'s head now, keeping a narrowed
/// effective selector (`all` otherwise).
fn stamp(said: &RefCell<Said>, book: &impl ReadSource) -> Result<(), Fail> {
    let cap = stamp_capability(said)?;
    let head = book.head(&cap)??;
    said.borrow_mut().time_selection = None;
    stamp_at(said, book.book(), head);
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
    stdout_failure: Cell<Option<std::io::ErrorKind>>,
    said: Rc<RefCell<Said>>,
    work_witness_posture: Option<&'static str>,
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
            said.stamp_capability = authority.map(|a| a.capability().clone());
            said.agent =
                authority.is_some_and(|a| a.profile() == crate::authority::LaunchProfile::Agent);
            said.can_confirm = authority.is_some_and(LaunchAuthority::can_confirm);
        }
        self
    }

    fn with_work_witness(mut self, posture: Option<&'static str>) -> Self {
        self.work_witness_posture = posture;
        self
    }

    pub(crate) fn is_bound(&self) -> bool {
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
            stdout_failure: Cell::new(None),
            said: Rc::new(RefCell::new(Said::default())),
            work_witness_posture: None,
        }
    }

    /// The command's resolved human styling.
    pub(crate) fn style(&self) -> Style {
        self.style
    }

    /// Point the envelope coordinate at `book`'s head now, keeping a
    /// narrowed effective selector (`all` otherwise). Every book a command
    /// opens passes through here, and reads/writes refresh it under their
    /// session capability (Doctrine 8).
    pub(crate) fn at_book(&self, book: &impl ReadSource) -> Result<(), Fail> {
        stamp(&self.said, book)
    }

    /// Point the envelope coordinate at the sequence a write just produced.
    /// A newly committed write (`!already_recorded`) stamps `recorded_at`
    /// directly without re-reading head (the write itself may have reached the
    /// capability's `expires_at` bound or revoked the caller's capability). An
    /// idempotent replay (`already_recorded`) refreshes to the current
    /// authorized head.
    pub(crate) fn at_write(
        &self,
        book: &impl ReadSource,
        recorded_at: CommitSeq,
        already_recorded: bool,
    ) -> Result<(), Fail> {
        if !already_recorded {
            self.said.borrow_mut().time_selection = None;
            self.at_prefix(book.book(), recorded_at);
            return Ok(());
        }
        self.at_book(book)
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

    /// Exchanges the warnings that the following events carry for `warnings`.
    pub(crate) fn swap_warnings(&self, warnings: Vec<String>) -> Vec<String> {
        std::mem::replace(&mut self.said.borrow_mut().warnings, warnings)
    }

    /// One line of data on stdout.
    pub(crate) fn line(&self, text: impl AsRef<str>) {
        match &self.sink {
            Sink::Stdio => {
                // Never append an error event to a partial machine record.
                if self.stdout_failure.get().is_none()
                    && let Err(error) = writeln!(std::io::stdout().lock(), "{}", text.as_ref())
                {
                    self.stdout_failure.set(Some(error.kind()));
                }
            }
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
            Sink::Stdio => {
                // Losing diagnostics must not mask the original refusal.
                let _ = writeln!(std::io::stderr().lock(), "{}", text.as_ref());
            }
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

    /// As `event_with_certificate`, naming also the commands that come
    /// next (`next_actions`).
    pub(crate) fn event_with_certificate_and_actions(
        &self,
        name: &str,
        fields: Vec<(&str, Json)>,
        human: &str,
        certificate: Option<&str>,
        actions: &[(String, String)],
    ) {
        self.emit_event(name, fields, human, actions, certificate);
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
                    work: self.work_witness_posture.and_then(|posture| {
                        fa_journal::op_witness::snapshot().map(|census| (posture, census))
                    }),
                },
            );
            match self.format {
                OutputFormat::Toon => self.line(line.render_toon()),
                OutputFormat::Json | OutputFormat::Human => self.line(line.render()),
            }
        } else if !human.is_empty() {
            let notice = self.said.borrow().branch_notice.clone();
            if let Some(notice) = notice {
                self.line(notice);
            }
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

// ---- Books, BookRef, BookSource, Files, Stdin -> crates/fa-cli/src/cli/books_io.rs (fa-r8zg.5) ----

/// Whether the daemon journaled its own clock before handing over a command
/// that needs current TimeEvidence (plan §7.1a). It never journals twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonClock {
    /// `--bootstrap-system`: a corroborated daemon tick precedes the command.
    Recorded,
    /// The daemon records no time, so such a command journals its own reading.
    Off,
}

#[derive(Clone, Debug)]
struct DaemonFiles {
    book_dir: PathBuf,
    files_root: Option<PathBuf>,
    clock: DaemonClock,
}

/// Everything a command runs against.
pub(crate) struct Ctx<'a> {
    pub(crate) out: Out,
    pub(crate) books: BookSource<'a>,
    pub(crate) files: Files,
    authority: Option<LaunchAuthority>,
    daemon_files: Option<DaemonFiles>,
    /// The intent document being posted: a refusal quotes the codes in it.
    pub(crate) typed: Option<Rc<Json>>,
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

    /// The daemon already journaled its clock for this command.
    pub(crate) fn time_already_recorded(&self) -> bool {
        self.daemon_files
            .as_ref()
            .is_some_and(|daemon| daemon.clock == DaemonClock::Recorded)
    }

    /// A bound host reuses the launch capability verbatim. The handler's
    /// implied ops exist only on the explicit embedded-owner route.
    pub(crate) fn capability(&self, args: &Args, implied: &[&str]) -> Result<Capability, Fail> {
        if let Some(authority) = &self.authority {
            return Ok(authority.capability().clone());
        }
        let mut ops = implied.to_vec();
        ops.extend(args.flag_all("--grant"));
        granted(self.principal(args), &ops)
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
    run_for_daemon_with_witness(
        argv,
        book,
        dir,
        files_root,
        client_cwd,
        stdin,
        DaemonClock::Off,
        env_work_witness(),
        capture,
    )
}

/// [`run_for_daemon`] with an explicit counted-work witness switch
/// (`fa-0hs4.6`) and the daemon's [`DaemonClock`].
#[allow(clippy::too_many_arguments)]
pub fn run_for_daemon_with_witness(
    argv: &[String],
    book: &mut Book,
    dir: PathBuf,
    files_root: Option<PathBuf>,
    client_cwd: Option<PathBuf>,
    stdin: Stdin,
    clock: DaemonClock,
    work_witness: bool,
    capture: bool,
) -> (u8, Captured) {
    let daemon_files = DaemonFiles {
        book_dir: dir.clone(),
        files_root: files_root.clone(),
        clock,
    };
    let files = Files {
        cwd: client_cwd,
        stdin,
    };
    run_scoped_with(
        argv,
        Books::Held { book, dir },
        files,
        None,
        Some(daemon_files),
        work_witness,
        capture,
        dispatch,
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
    run_for_daemon_bound_with_witness(
        argv,
        book,
        dir,
        files_root,
        client_cwd,
        stdin,
        authority,
        DaemonClock::Off,
        env_work_witness(),
        capture,
    )
}

/// [`run_for_daemon_bound`] with an explicit counted-work witness switch
/// (`fa-0hs4.6`) and the daemon's [`DaemonClock`].
#[allow(clippy::too_many_arguments)]
pub fn run_for_daemon_bound_with_witness(
    argv: &[String],
    book: &mut Book,
    dir: PathBuf,
    files_root: Option<PathBuf>,
    client_cwd: Option<PathBuf>,
    stdin: Stdin,
    authority: &LaunchAuthority,
    clock: DaemonClock,
    work_witness: bool,
    capture: bool,
) -> (u8, Captured) {
    let daemon_files = DaemonFiles {
        book_dir: dir.clone(),
        files_root,
        clock,
    };
    let files = Files {
        cwd: client_cwd,
        stdin,
    };
    run_scoped_with(
        argv,
        Books::Held { book, dir },
        files,
        Some(authority),
        Some(daemon_files),
        work_witness,
        capture,
        dispatch,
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
        // This pass runs no handler; the tick it asks for comes after it.
        clock: DaemonClock::Off,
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
        false,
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
        ("schedule", Some("sweep")) => !args.switch("--dry-run") && !args.switch("--no-tick"),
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
        if matches!(
            arg,
            "--json" | "--robot" | "--format=json" | "--robot-triage"
        ) {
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
    let json_switch = args.switch("--json") || args.switch("--robot-triage");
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
    rewrite_flags(argv, reg, false).0
}

/// Follow the parser's value boundaries. A literal description such as
/// `--robot` is data, even when a different option needs correction.
type Corrections = Vec<(String, String)>;

fn rewrite_flags(argv: &[String], reg: &Registry, suggest: bool) -> (Vec<String>, Corrections) {
    let values = reg.value_flags();
    let mut known = values.clone();
    known.extend(reg.switches());
    let mut out = Vec::with_capacity(argv.len());
    let mut warnings = Vec::new();
    let mut rest = argv.iter();
    while let Some(a) = rest.next() {
        if a == "--" {
            out.push(a.clone());
            break;
        }
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if a.starts_with("--") => (n, Some(v)),
            _ => (a.as_str(), None),
        };
        let mut flag = reg.flag_alias(name).unwrap_or(name);
        if suggest
            && flag.starts_with("--")
            && !known.contains(&flag)
            && let Some(fix) = nearest(flag, &known)
        {
            warnings.push((flag.to_string(), fix.to_string()));
            flag = fix;
        }
        out.push(inline.map_or_else(|| flag.to_string(), |v| format!("{flag}={v}")));
        if inline.is_none()
            && values.contains(&flag)
            && let Some(value) = rest.next()
        {
            out.push(value.clone());
        }
    }
    out.extend(rest.cloned());
    (out, warnings)
}

/// Plan §15.3 intent inference: a flag within the correction distance of a
/// registered one is corrected when the command only reads (its bound route
/// needs nothing but read or verify), and the run carries a warning naming
/// the correction. A writing command is never corrected: it fails as usage,
/// naming the fix.
pub(crate) fn correct_read_flags(argv: &[String], reg: &Registry) -> (Vec<String>, Corrections) {
    let (corrected, warnings) = rewrite_flags(argv, reg, true);
    if warnings.is_empty() {
        return (corrected, warnings);
    }
    let reads = args::parse(&corrected, &reg.value_flags(), &reg.switches())
        .is_ok_and(|parsed| only_reads(&parsed, reg));
    if reads {
        (corrected, warnings)
    } else {
        (apply_flag_aliases(argv, reg), Vec::new())
    }
}

/// Whether the command only reads: its bound route requires nothing but read
/// or verify (a certifying `tb --certificate-out` needs produce). A command
/// without a route of its own counts as a write.
pub(crate) fn only_reads(args: &Args, reg: &Registry) -> bool {
    let mut args = args.clone();
    args.positional = reg.expand_alias(&args.positional);
    let Some(verb) = args.positional.first().and_then(|word| reg.verb(word)) else {
        return false;
    };
    if let Some(default) = &verb.default_subcommand
        && args.positional.len() == 1
    {
        args.positional.push(default.clone());
    }
    bound_command_rule(&verb.name, &args).is_some_and(|(ops, _)| {
        ops.iter()
            .all(|op| matches!(op, fa_policy::Op::Read | fa_policy::Op::Verify))
    })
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
        env_work_witness(),
        capture,
        dispatch,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_scoped_with(
    argv: &[String],
    books: Books<'_>,
    mut files: Files,
    authority: Option<&LaunchAuthority>,
    daemon_files: Option<DaemonFiles>,
    work_witness: bool,
    capture: bool,
    dispatch: impl FnOnce(&mut Ctx<'_>, &Registry, &Args) -> Result<(), Fail>,
) -> (u8, Captured) {
    let witness_posture = work_witness.then_some(if daemon_files.is_some() {
        "fad"
    } else {
        "direct"
    });
    let _work_guard = work_witness.then(fa_journal::op_witness::begin);
    let reg = match registry() {
        Ok(r) => r,
        Err(fail) => {
            return finish_into(
                Out::new_format(output_format_from_raw_argv(argv), capture)
                    .with_authority(authority)
                    .with_work_witness(witness_posture),
                Err(fail),
            );
        }
    };
    let (argv, corrections) = correct_read_flags(argv, reg);
    let argv = argv.as_slice();
    let raw_format = output_format_from_raw_argv(argv);
    let mut args = match args::parse(argv, &reg.value_flags(), &reg.switches()) {
        Ok(a) => a,
        Err(e) => {
            return finish_into(
                Out::new_format(raw_format, capture)
                    .with_authority(authority)
                    .with_work_witness(witness_posture),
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
                    "identity, authority, book, keys and transport are fixed by this session's token or server; ask the operator for one with the profile you need",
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
                Out::new_format(raw_format, capture)
                    .with_authority(authority)
                    .with_work_witness(witness_posture),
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
    let out = Out::styled_format(format, capture, style)
        .with_authority(authority)
        .with_work_witness(witness_posture);
    for (flag, fix) in corrections {
        out.warn(format!("`{flag}` is not a flag; ran as `{fix}`"));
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
        typed: None,
    };
    let result = dispatch(&mut ctx, reg, &args)
        .map_err(|fail| crate::typed_codes::name(&mut ctx, &args, fail));
    finish_into(ctx.out, result)
}

fn finish_into(out: Out, result: Result<(), Fail>) -> (u8, Captured) {
    let code = finish(&out, result);
    let code = if matches!(&out.sink, Sink::Stdio) {
        let failure = out
            .stdout_failure
            .get()
            .or_else(|| std::io::stdout().flush().err().map(|e| e.kind()));
        delivery_exit(code, failure)
    } else {
        code
    };
    (code, out.into_captured())
}

/// An incomplete response says nothing about the commit outcome. Retain
/// the original refusal when present. Never replay a command on a pipe error.
pub(crate) fn delivery_exit(code: u8, failure: Option<std::io::ErrorKind>) -> u8 {
    let Some(kind) = failure else { return code };
    let _ = writeln!(
        std::io::stderr().lock(),
        "fa: incomplete stdout ({kind}). Keep the reader open for the full response. Check any write by its idempotency key before retrying."
    );
    if code == 0 {
        fa_journal::exit::FOUNDATION
    } else {
        code
    }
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

/// A launch-bound request about to be forwarded to fad, refused here when it
/// names a host path and its session was launched without `--files`. fad
/// rebuilds a token session with its own `--files-root` as the session's
/// root, so the path would otherwise be read or written under that root by a
/// session launched to name no host file. A session launched with a root
/// keeps fad's rule: its relative paths resolve under fad's `--files-root`.
#[must_use]
pub fn refuse_unrooted_host_paths(
    argv: &[String],
    parsed: &Args,
    reg: &Registry,
    authority: &LaunchAuthority,
    capture: bool,
) -> Option<(u8, Captured)> {
    if authority.files().is_some() {
        return None;
    }
    // Name the command as dispatch will. A command line that does not expand,
    // or names no verb, is refused by fad's dispatcher before any file opens.
    let mut expanded = parsed.clone();
    expand_command(&mut expanded, reg).ok()?;
    let verb = reg.verb(expanded.positional.first()?)?;
    if let Some(default) = &verb.default_subcommand
        && expanded.positional.len() == 1
        && !expanded.switch("--help")
    {
        expanded.positional.push(default.clone());
    }
    let fail = confine_to_launch_files(authority, &verb.name, &expanded).err()?;
    Some(host_failure_with_authority(argv, fail, authority, capture))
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

/// The daemon gave no usable answer (exit 5): what `error` means for the one
/// who `asked`, and what to do next.
#[must_use]
pub fn unanswered(
    argv: &[String],
    error: &crate::client::ClientError,
    asked: crate::client::Asked,
    book: &std::path::Path,
    capture: bool,
) -> (u8, Captured) {
    let (message, fix) = error.explained(asked, book);
    host_failure(argv, Fail::Unanswered { message, fix }, capture)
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
    access_record_for(authority.capability(), authority.principal(), args)
}

pub(crate) fn access_record_for(
    capability: &Capability,
    principal: &str,
    args: &Args,
) -> Result<Option<fa::access_log::AccessRecord>, Fail> {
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
        || draft_preview_only(verb, args)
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
        principal: capability.holder(),
        principal_name: principal.to_owned(),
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
            r.fix = "this session's identity and authority are fixed by its token or its server; ask the book's steward for one with the profile and operations you need".to_string();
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
                let fix = e.fix_hint();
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
        Err(Fail::Unanswered { message, fix }) => Failure {
            exit: exit::FOUNDATION,
            refusal_id: None,
            diag: format!(
                "error (exit {}): {message}{}",
                exit::FOUNDATION,
                fix.as_ref()
                    .map_or_else(String::new, |hint| format!("\n  fix: {hint}"))
            ),
            message,
            cite: None,
            fix,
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
    // Help only prints, so it reads a command that came as one word
    // (`"bank import"`). One that would run is refused by `unknown_command`.
    let asked = usize::from(args.positional.first().is_some_and(|word| word == "help"));
    if (asked == 1 || args.switch("--help"))
        && let Some(word) = args.positional.get(asked)
        && let Some(words) = help_docs::taken_apart(reg, word)
    {
        args.positional.splice(asked..=asked, words);
    }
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
    if args.asks_version() {
        let text = version_text("fa");
        ctx.out
            .event("version", vec![("version", s(VERSION))], &text);
        return Ok(());
    }
    // An alias expands in the verb position (plan §15.3: the spellings agents
    // try first). It is a registered synonym, never a guessed correction.
    let mut expanded = args.clone();
    expand_command(&mut expanded, reg)?;
    dispatch_expanded(ctx, reg, &args.positional, &expanded, execute)
        .map_err(|fail| in_typed_words(fail, reg, &args.positional))
}

/// A usage error in the words the caller typed: `fa roll-forward`, not the
/// `fa gl roll-forward` it stands for.
fn in_typed_words(fail: Fail, reg: &Registry, typed: &[String]) -> Fail {
    let Fail::Usage(error) = fail else {
        return fail;
    };
    let Some((alias, _)) = reg
        .leading_alias(typed)
        .filter(|(alias, _)| alias.expands.len() > 1)
    else {
        return Fail::Usage(error);
    };
    let full = format!("fa {}", alias.expands.join(" "));
    let said = format!("fa {}", alias.name);
    let respell = |text: &str| {
        let mut parts = text.split(full.as_str());
        let mut respelled = parts.next().unwrap_or_default().to_string();
        for rest in parts {
            // `fa chart open` must not match inside `fa chart open-account`.
            let whole = !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '-');
            respelled.push_str(if whole { &said } else { &full });
            respelled.push_str(rest);
        }
        respelled
    };
    Fail::Usage(UsageError {
        message: respell(&error.message),
        fix: respell(&error.fix),
    })
}

/// `typed` holds the command words before their alias became `args`.
fn dispatch_expanded(
    ctx: &mut Ctx<'_>,
    reg: &Registry,
    typed: &[String],
    args: &Args,
    execute: impl FnOnce(&mut Ctx<'_>, &Verb, &Args, Handler) -> Result<(), Fail>,
) -> Result<(), Fail> {
    let out = &ctx.out;
    let Some(word) = args.positional.first() else {
        check_flags(reg, None, args, typed)?;
        if args.switch("--help") {
            return emit_help(out, reg, None, None, None);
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
        return Err(help_docs::unknown_command(reg, &args.positional).into());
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
    check_flags(reg, Some(verb), args, typed)?;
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
        return emit_help(
            out,
            reg,
            Some(verb),
            args.positional.get(1).map(String::as_str),
            args.positional.get(2).map(String::as_str),
        );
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
            Some(sub) => return Err(help_docs::unknown_subcommand(reg, verb, sub).into()),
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
    refuse_chosen_program(ctx, args)?;
    // A files root grants no authority over member books. An explicit
    // request for the underlying FX plan, or for the group's members and
    // ownership, also needs host authority, regardless of its destination.
    // Deny it before opening a cold group or checking paths. Plain unrooted
    // paths keep their usage errors.
    if verb.name == "consolidate"
        && (args.switch("--include-plan")
            || args.switch("--include-sources")
            || args.switch("--include-group")
            || ctx.authority().is_some_and(|a| a.files().is_some())
            || ctx
                .daemon_files
                .as_ref()
                .is_some_and(|d| d.files_root.is_some()))
    {
        crate::consolidate::admit_member_access(ctx, args)?;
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
    // The kernel names what an entry file would say; a command says it with
    // the flags it takes.
    let told_to = |refusal| {
        let refusal = document_claim::offered_to(verb, args, refusal);
        crate::typed::name_the_flag(verb, args, refusal)
    };
    execute(ctx, verb, args, handler).map_err(|fail| match fail {
        Fail::Refusal(refusal) => Fail::Refusal(told_to(refusal)),
        Fail::RefusalDetail(told) => {
            let (refusal, detail) = *told;
            Fail::RefusalDetail(Box::new((told_to(refusal), detail)))
        }
        other => other,
    })
}

// ---- bound_admission -> crates/fa-cli/src/cli/bound_admission.rs (fa-r8zg.5) ----
// ---- help / capabilities / robot-docs -> crates/fa-cli/src/cli/help_docs.rs (fa-r8zg.5) ----
// ---- book / demo -> crates/fa-cli/src/cli/book_setup.rs (fa-r8zg.5) ----
// ---- chart / period / approve -> crates/fa-cli/src/cli/chart_period.rs (fa-r8zg.5) ----
// ---- capability -> crates/fa-cli/src/cli/capability.rs (fa-r8zg.5) ----
// ---- draft / scenario -> crates/fa-cli/src/cli/draft_scenario.rs (fa-r8zg.5) ----
// ---- post / reclass / reverse / reserve / resolve -> crates/fa-cli/src/cli/posting.rs (fa-r8zg.5) ----
// ---- plan / commit / review -> crates/fa-cli/src/cli/plan_commit.rs (fa-r8zg.5) ----
// ---- allocation / settlement reviews -> crates/fa-cli/src/cli/allocation_review.rs (fa-r8zg.5) ----
// ---- reports / tb / open-items / gl renderers -> crates/fa-cli/src/cli/reports.rs (fa-r8zg.5) ----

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
    let units = units_at_known_at(book, tb.known_at);
    render_trial_balance_with_units(out, &units, tb, selection, certificate, served)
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
    let units = units_at_known_at(book, report.trial_balance.known_at);
    render_trial_balance_inner(
        out,
        &units,
        &report.trial_balance,
        &selection,
        certificate,
        Some(&served),
        None,
        Some((&report.subtree, scope_commitment)),
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_trial_balance_with_conversions(
    out: &Out,
    units: &fa_money::UnitRegistry,
    tb: &fa_registers::TrialBalance,
    selection: &TrialBalanceSelection,
    certificate: Option<&str>,
    served: Option<&fa_registers::Served>,
    conversions: &[fa_registers::UnitVersionConversion],
) -> Result<(), Fail> {
    render_trial_balance_inner(
        out,
        units,
        tb,
        selection,
        certificate,
        served,
        None,
        None,
        conversions,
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
    let units = units_at_known_at(book, tb.known_at);
    render_trial_balance_filtered(
        out,
        &units,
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
        &[],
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

/// The `unit_conversion` rows of a report that spans precision versions of a
/// unit; null when it does not.
pub(crate) fn unit_conversions_json(conversions: &[fa_registers::UnitVersionConversion]) -> Json {
    if conversions.is_empty() {
        return Json::Null;
    }
    Json::Arr(
        conversions
            .iter()
            .map(|c| {
                obj(vec![
                    (
                        "from_unit",
                        s(format!("{}@v{}", c.from_code, c.from_version)),
                    ),
                    ("from_scale", Json::Int(i128::from(c.from_scale))),
                    ("to_unit", s(format!("{}@v{}", c.from_code, c.to_version))),
                    ("to_scale", Json::Int(i128::from(c.to_scale))),
                    ("factor", s(c.factor.to_string())),
                    ("law", s(c.law)),
                    ("effective_from", s(c.effective_from.render())),
                    ("control_entry", s(format!("{:032x}", c.control_entry.0))),
                ])
            })
            .collect(),
    )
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
    unit_conversions: &[fa_registers::UnitVersionConversion],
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
                    s(registered_unit_spelling(fa_money::UnitId(*u), units)?),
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
                    s(registered_unit_spelling(fa_money::UnitId(*u), units)?),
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
                ("unit_conversions", unit_conversions_json(unit_conversions)),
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
            if dimension.dimension == fa_model::LEGAL_ENTITY_DIMENSION_CODE {
                out.line(format!(
                    "only the legs of company {}; every entry balances within each company, so unlike an analytic slice these totals {}",
                    dimension.value,
                    if tb.is_balanced() {
                        "balance"
                    } else {
                        "should balance, and do not: run fa verify"
                    }
                ));
            } else {
                out.line(format!(
                    "only legs tagged {} {} ({}); the other legs of their entries are left out, so the totals need not balance",
                    dimension.dimension,
                    dimension.value,
                    dimension.values.join(", ")
                ));
            }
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

// ---- verify -> crates/fa-cli/src/cli/verify.rs (fa-r8zg.5) ----
// ---- cash-flow / equity roll-forward -> crates/fa-cli/src/cli/cash_flow.rs (fa-r8zg.5) ----
// ---- gl -> crates/fa-cli/src/cli/gl.rs (fa-r8zg.5) ----
// ---- explain -> crates/fa-cli/src/cli/explain.rs (fa-r8zg.5) ----
// ---- registers / recover / entry -> crates/fa-cli/src/cli/registers_ops.rs (fa-r8zg.5) ----
// ---- procedure / trace / jet / benford -> crates/fa-cli/src/cli/procedure.rs (fa-r8zg.5) ----
// ---- migrate -> crates/fa-cli/src/cli/migrate.rs (fa-r8zg.5) ----
// ---- events / search / verify_search / verify_retention -> crates/fa-cli/src/cli/events_search.rs (fa-r8zg.5) ----

#[cfg(test)]
mod tests;
