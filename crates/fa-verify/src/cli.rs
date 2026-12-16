//! The `fa-verify` command line (plan §13.3: "it ships as a static binary
//! and as a library … its output is a verification report with every
//! check's result and scope label").
//!
//! ```text
//! fa-verify <command> <file> [options] [--json] [--hex]
//!
//!   state        <state>                         an AccumulatorState's bytes on their own
//!   checkpoint   <checkpoint> --key K...         a TransparencyCheckpoint signed by a trusted key
//!   inclusion    <proof> --checkpoint C ANCHOR   an entry recorded within the checkpoint's prefix
//!   prefix       <proof> --checkpoint C ANCHOR   the complete prefix (seq_range_complete)
//!   balance      <proof> --checkpoint C ANCHOR   a posted balance refolded (recomputation)
//!   scope        <proof> --checkpoint C --key K --account A --from D --to D [--prefix P]
//!                                                one account's day interval (scope_index_complete)
//!   consistency  <proof> --trusted C --claimed C ANCHOR
//!                                                the claimed checkpoint extends the trusted one
//!   doc-commit   <document> --kind N [--expect H]
//!                                                a document's public commitment from its bytes
//!   bundle       <bundle> --key K... [--receipt R] [--account A --from D --to D]
//!                                                an evidence bundle and optional recipient interval
//!   scenario     <bundle> --key K... --scenario-request Q [--receipt R] [--expect H]
//!                                                conditional additive scenario mathematics;
//!                                                historical admission and native markers unjudged
//!   report       <bundle> --key K... [--units N,N,... | --base-unit N] [--view detail]
//!                                                a native report or supported statistical procedure;
//!                                                legacy statement units come from the recipient
//! ```
//!
//! `ANCHOR` is how the caller trusts the checkpoint, and there are exactly
//! two ways: `--key K...` (a signed `TransparencyCheckpoint` whose signature
//! by one of the keys verifies first), or `--unsigned-checkpoint` (a raw
//! 80-byte checkpoint statement the caller obtained and trusts out of band;
//! no signature or origin is checked, and the report says so). A proof never
//! supplies its own anchor, and a scope's question (`--account`, `--from`,
//! `--to`) comes from the caller, never from the proof. The proof may be
//! named positionally or with `--proof`; `--checkpoint`/`--next-checkpoint`
//! are accepted for `consistency` as `--trusted`/`--claimed`.
//!
//! Every check is `pass`, `fail`, or `unrun` (a check it rests on did not
//! pass); only `pass` is green.
//!
//! Exit codes: `0` every check passed, `8` a check failed or did not run
//! (the artifact does not verify, or an input exceeds the
//! [`MAX_INPUT_BYTES`] bound), `2` usage (an unknown command or flag, a
//! missing, repeated, inapplicable or malformed argument; syntax is judged
//! before any file is opened and report-view compatibility after source
//! verification), `5` an input file could not be read.
//! Robot mode (`--json`) prints one deterministic JSON object on stdout;
//! otherwise the report is text. A usage or I/O error is also a diagnostic
//! line on stderr. Bare `fa-verify`, `help` and `--help` print the usage and
//! exit `0`.
//!
//! Inputs are the artifacts' raw bytes; `--hex` reads every input file as
//! hexadecimal text instead (whitespace ignored), as the golden fixtures
//! store them.

mod access_log;
mod aging_open_items;
mod bundle_ads;
mod external_feed;
mod multi_book;
mod native_subledger;
mod procedure_checks;
mod report_checks;
mod scenario;
mod solvency;
mod statement_checks;
#[cfg(test)]
mod tests;

use aging_open_items::{
    aging_checks, due_date_aging_checks, due_date_reconciliation_checks, lots_checks,
    open_items_checks, portfolio_checks, reconciliation_checks,
};
use bundle_ads::{
    ExtractSelection, attestation_signatures_check, bundle_checks, extract_units, extract_verdict,
    recipient_bundle_checkpoint, recipient_bundle_scope,
};
use procedure_checks::procedure_checks;
use report_checks::{account_check, explanation_checks, summary_checks};
use statement_checks::{
    cash_flow_checks, consolidation_checks, custom_statement_checks, equity_checks,
    equity_diff_checks, functional_checks, functional_statement_checks, general_ledger_checks,
    indirect_cash_flow_checks, regulatory_schedule_checks, roll_forward_checks,
    split_cash_flow_checks, statement_checks, statement_diff_checks, statement_diff_mode,
    statement_trace_checks, statement_trace_mode,
};

use crate::ads::{AdsFiles, AdsReport, ExtractOptions, UnitDefinitions, verify_ads_with_options};
use crate::blake3::hex;
use crate::bundle::{BundleReport, BundleScope, Completeness, Grade, verify_bundle};
use crate::checkpoint::{CheckpointError, SignedCheckpoint, verify_checkpoint};
use crate::document::doc_commit;
use crate::envelope::LeafEnvelope;
use crate::proof::production::derivation::{PREFIX_FORMAT_V2, verify_prefix_with_status};
use crate::proof::{Checkpoint, RecordCheck, VerifyError, verify_consistency, verify_inclusion};
use crate::scope::{IndexDerivation, ScopeClaim, verify_scope};
use crate::state::verify_state;
use crate::verify_balance;

/// What a run prints and how it exits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub exit: i32,
    pub stdout: String,
    pub stderr: String,
}

pub const EXIT_VERIFIED: i32 = 0;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_IO: i32 = 5;
pub const EXIT_FAILED: i32 = 8;

/// The largest input file this verifier judges (64 MiB). A larger export is
/// refused (exit 8), never read in part; an embedding with its own resource
/// policy can call the library directly.
pub const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;

/// The library grammar's usage text (the `fa-verify` binary appends it to
/// its own `--help`).
pub const USAGE: &str = "\
fa-verify — the dependency-free verifier (FrankenAccounting plan §13.3)

usage: fa-verify <command> <file> [options] [--json] [--hex]

commands:
  access-log   <proof> --book HEX32 --branch HEX32 --key K...
               --after-seq N --through-seq N [--reader HEX32] [--expect-checkpoint HEX64]
               [--expect-certificate HEX64 [--certificate C]]
                                                one portable complete access-attempt proof;
                                                book, branch, interval and reader are your selection
               <prefix> --state S --checkpoint C --key K...
               --after-seq N --through-seq N [--reader HEX32]
                                                raw three-component compatibility form; optional
                                                --book/--branch bind the expected signed identity
  state        <state>                          an AccumulatorState's bytes on their own
  checkpoint   <checkpoint> --key K...          a TransparencyCheckpoint signed by a trusted key
               [--witness W... [--quorum N]]    and cosigned by N of the named witnesses (default
                                                all): witnessed detection, never prevention
  inclusion    <proof> --checkpoint C ANCHOR    an entry recorded within the checkpoint's prefix
  prefix       <proof> --checkpoint C ANCHOR    every leaf of the prefix, with payload assurance
  balance      <proof> --checkpoint C ANCHOR    a posted balance refolded (recomputation)
  scope        <proof> --checkpoint C --key K --account A --from D --to D [--prefix P]
                                                one account's day interval (scope_index_complete)
  consistency  <proof> --trusted C --claimed C ANCHOR
                                                the claimed checkpoint extends the trusted one
  doc-commit   <document> --kind N [--expect H] a document's public commitment from its bytes
  bundle       <bundle> --key K... [--receipt R] [--account A --from D --to D]
               [--expect-checkpoint HEX64]
                                                an evidence bundle (.fab), every predicate graded
                                                optional account and days require an exact match
                                                against the checkpoint's signed scope index
  scenario     <bundle> --key K... (--scenario-request Q | --package-request Q [--expect-request H]) [--receipt R] [--expect H]
                                                conditional additive scenario mathematics or privilege-safe scenario package;
                                                historical admission and native markers unjudged
  report       <bundle> --key K... [--checkpoint C] [--receipt R] [--expect H] [--expect-utc-ns N]
               [--pin-maturity OID:DAY ...]        require selected unpaid cash-flow installments
               [--pin-installment ENTRY:ORDINAL:DAY:UNIT:ENTITY:UNPAID ...]
                                                check remaining minor units on a journal leg (- for no entity)
               [--units N,N,... | --base-unit N | --equity-diff-request Q] [--view detail]
               [--subledger CODE --control-account A --through D --known-at N]
               [--external-feed FEED --control-account A --through D --known-at N [--population-manifest FILE | --reviewed-population-manifest FILE]]
                                                independently recompute native or dimension-filtered
                                                trial balances, summary groups, statements, open items, balance explanations,
                                                statement comparisons and complete native publication traces,
                                                effective-date or due-date aging, reconciliation, whole-chart aging portfolios,
                                                native AR/AP party/control reconciliation, account roll-forwards,
                                                direct cash flows, changes in equity and their comparisons, lot schedules,
                                                native/functional one-book consolidated group statements,
                                                and bounded statistical procedures: JET round-amount/period-end v1/v2,
                                                post-closing/weekend v1, suspense aging v3, expense capitalization v2,
                                                unusual-account pairs v2, exact same-day/different-date duplicates v1,
                                                round-amount density v1, Benford digit profiles v2 and one-account LIBR/FIFO/LIFO/pro-rata v2.
                                                JET round-amount/period-end v2 and suspense aging v3 accept an optional inclusive effective cutoff;
                                                Tracing v2 requires a claim date and canonical account/source handles,
                                                and checks its declared intraday order and law (LIBR also binds replenishment)
                                                within the source-selected native unit and legal entity.
                                                All other listed statistical profiles require no cutoff or input handles;
                                                Replacement histories require current target-derived identities and later
                                                authenticated references resolving every corrected entry; unresolved and
                                                legacy identities refuse. Exact statistical and decision-card
                                                replay does not establish fraud, approval admission or policy activation.
                                                V1 statements require --units;
                                                native traces retain every consecutive source, including zero-effect steps;
                                                migration and legacy-ambiguous Replacement traces are refused;
                                                lot schedules require the recipient's --base-unit;
                                                equity comparisons require the independently retained canonical request Q;
                                                V2/V3 registry bundles require --receipt or trusted --expect
  ads          <dir> --key K... [--receipt R]   an ADS extract (fa export ads --with-proofs): its
                                                bundle graded, then GL_Detail exactly the entries it
                                                proves through the certificate's cutoff,
                                                Trial_Balance exactly their refold and, against a
                                                complete prefix, Chart_of_Accounts its declarations
               [--unit-definition ID:CODE:SCALE ...] [--require-entry-ids]
               [--expect-turnover CODE:DEBIT_MINOR:CREDIT_MINOR ...]
               [--through D --expect-checkpoint HEX64 [--account CODE]]
                                                require the whole chart or one chart account at
                                                your effective cutoff and signed checkpoint
  saft         <dir> --key K... [--receipt R]   a FrankenAccounting SAF-T extract and its proof.
                                                Checks transactions, balance assertions and accounts
                                                against the signed journal. OECD XSD validation
                                                requires a separate standards validator.
               [--unit-definition ID:CODE:SCALE ...] [--require-entry-ids]
               [--expect-turnover CODE:DEBIT_MINOR:CREDIT_MINOR ...]
               [--through D --expect-checkpoint HEX64]
                                                require the whole chart at your effective cutoff
                                                and signed checkpoint (D is days since 1970-01-01)
  multi-book   <run> [--expect-run-digest H | --expect H]
               [--expect-input-digest H] [--expect-plan-digest H] [--require-plan] [--require-sources]
               [--allow-rate ENTITY:PURPOSE:COMMIT ...] [--ownership ENTITY:BPS[,BPS...] ...]
                                                check a translated run from fa consolidate --input
                                                with --output. Checks CTA, pairs, eliminations, group
                                                equity, statement formulas and optional rate pins.
                                                With --include-plan at export, also reprice all lines
                                                and check opening balances and CTA spreads. Use
                                                --require-plan to refuse a bare run.
                                                --require-sources requires an --include-sources export.
                                                Recompute eliminations, monetary NCI and statements
                                                from member folds and direct stakes. Pin the input
                                                and plan digests independently. --ownership then
                                                checks a direct stake. Without sources it checks
                                                caller-supplied partitions only.
                                                Original journals and ownership history are omitted.
  solvency     <envelope> [--expect H] [--pin-maturity OID:DAY ...]
               [--pin-credit OID:MANTISSA ...]
                                                independently replay a min-plus cash-flow liquidity
                                                envelope offline (legal insolvency is not judged)

ANCHOR — how you trust the checkpoint (exactly one; a proof never supplies its own):
  --key K...             C is a signed TransparencyCheckpoint; its signature by one of
                         these keys is verified first (scope and bundle require this)
  --unsigned-checkpoint  C is a raw 80-byte checkpoint statement that you obtained and
                         trust independently; no signature or origin is checked here.
                         For consistency the --claimed checkpoint is the producer's claim,
                         not a trusted anchor: its sequence boundary is not authenticated

options:
  --proof P      the proof file (instead of naming it positionally)
  --require-entry-ids    ADS and SAF-T: bind every printed transaction ID to its journal proposal.
                         Refuses replacement entries with ambiguous historical identities.
  --unit-definition ID:CODE:SCALE  ADS and SAF-T: check every transaction line against your unit
                 definitions, e.g. 0:USD:2. Repeat for each used code. IDs are decimal.
  --expect-turnover CODE:DEBIT_MINOR:CREDIT_MINOR  check gross debit and credit totals in the
                 balance scope. Supply one per selected currency, with a --unit-definition.
                 Amounts are unsigned minor units. For account-scoped ADS, only its legs count.
  --key K        a trusted Ed25519 public key, 64 hex characters (repeatable)
  --state S      access-log raw form: canonical AccumulatorState exported for C's signed state_oid
  --book HEX32 --branch HEX32  access-log: independently selected identities, required for
                 portable proofs; use 32 zeroes for trunk. Neither flag opens a source book.
  --expect-utc-ns N  report: require the authenticated requested instant to equal N nanoseconds
                 since the Unix epoch. Two instants in the same clock bucket remain distinct.
                 A sequence-selected report fails this check. Existing trust requirements apply.
  --expect-checkpoint HEX64  require the exact signed checkpoint OID retained by the recipient.
                 For bundle it can accompany an account and interval. Access logs pair it
                 with --book and --branch. ADS pairs it with --through.
  --after-seq N --through-seq N  access-log: recipient-selected recording interval (N, N];
                 the lower bound cannot precede S's authenticated access_after boundary
  --reader HEX32 access-log: optional principal ID, exactly 32 hex digits (optional 0x);
                 names are display data. Attempts do not prove successful delivery.
  --expect-certificate HEX64  access-log: verify the retained report's complete
                 output against the signed proof and your independent certificate digest.
                 Omit --certificate for a package. Use --certificate C for a separate file.
  --account A    scope and bundle take an account vid in decimal or 0x-prefixed hex.
                 ADS takes the chart account code as written, including any leading zeros.
  --through D    ADS recipient cutoff in days since 1970-01-01. With --expect-checkpoint,
                 omitting --account requests the whole chart.
  --from D --to D  an inclusive effective-day interval (days since 1970-01-01)
  --receipt R    a bundle's detached production receipt
  --population-manifest FILE  external feed: compare authenticated child Workpapers, row count
                 and gross cells with the recipient's source-extract declaration.
  --reviewed-population-manifest FILE  also require the binary declaration's original intake
                 and a later Reviewed record by a distinct principal at --known-at.
  --units N,N,...  V1 statements require 1..=4096 strictly ascending unique native unit IDs;
                 obtain the complete list independently. For V1 it is a report premise,
                 not proof of unit registration or labels. For V2 the list is optional;
                 if supplied it must exactly match the authenticated registry closure.
  --base-unit N  required only for lot schedules: your expected numeric cost unit ID.
                 This premise does not prove Book genesis or disposal-law admission.
                 It cannot be combined with --units or used for another report family.
  --package-request Q  scenario: independently retained canonical privilege-safe scenario
                 package request (fa:scenario-package-request:v1). Pins recipient, scope, policy,
                 method, claim (conditional_arithmetic), commitments, assumptions, expected
                 schedule output digest, and every withheld field. Never derived from the bundle.
  --expect-request H  scenario: optional 64-hex pin over the canonical --package-request digest.
  --scenario-request Q  scenario: independently retained canonical scenario question.
                 Fixes book, scenario, fork, exact Plan prefix, start date, periods, activity,
                 assumptions and method (native-original-additive:v1 or
                 native-original-additive-dimensioned:v1). Requires a trusted --key plus
                 either a signed outer --receipt or independent --expect certificate pin.
                 Dimensioned bundles additionally prove every authenticated fork dimension
                 definition, prefix association and assumed Plan coordinate; hypothetical
                 entries are assumed effects, never committed trunk members. Historical
                 planner admission, native-marker membership and economic truth are unjudged.
  --equity-diff-request Q  report: independently retained canonical equity comparison question.
                 Fixes both recorded frontiers, dates, label, units and owner-account roles;
                 required even when --expect or --receipt authenticates the outer certificate.
                 Cannot be combined with --units, --base-unit or --view detail.
  --subledger CODE --control-account A --through D --known-at N
                 report: all four independently selected inputs are required for native
                 AR/AP reconciliation, even with a receipt or certificate digest pin.
                 A is the control account vid (decimal or 0x-prefixed hex), D the signed
                 i32 civil-day number, and N the fixed recorded u64 sequence, never HEAD.
                 Verifies every party's gross posted and pending debit/credit columns.
                 Cannot be combined with --units, --base-unit, --equity-diff-request or --view.
  --view detail  report: derive complete general-ledger detail from a verified roll-forward.
                 Keeps zero cells, offsetting legs, gross turnover and exact running balances.
                 --expect still pins the original outer RollForwardCertificate; the derived
                 detail output digest is separate. Balances use effective-date order at the
                 selected recorded prefix, not balances observed when entries were recorded.
                 Other report families refuse; no new certificate or trust premise is added.
  --json         one JSON report on stdout (robot mode)
  --hex          read every input file as hexadecimal text

Input files are limited to 64 MiB. No book, network or other program is used.
Native prefix v1 checks envelopes only (record_check: not_supplied). V2 from
fa proof prefix --with-record recomputes every payload and scope selector
(record_check: recomputed). Neither establishes accounting validity, posted
balances or document bytes. Obtain the covering checkpoint independently.
The raw --proof/--checkpoint grammar (operator-trusted 80-byte checkpoints, balance
expectations) and the document and redacted-view commands: fa-verify --help.
exit codes: 0 verified · 2 usage · 5 file I/O · 8 verification failed
";

const COMMANDS: [&str; 16] = [
    "access-log",
    "state",
    "checkpoint",
    "inclusion",
    "prefix",
    "balance",
    "scope",
    "consistency",
    "doc-commit",
    "bundle",
    "report",
    "scenario",
    "ads",
    "saft",
    "multi-book",
    "solvency",
];

/// Flags that take a value, and the switches.
pub const VALUE_FLAGS: [&str; 49] = [
    "--state",
    "--book",
    "--branch",
    "--expect-checkpoint",
    "--certificate",
    "--expect-certificate",
    "--after-seq",
    "--through-seq",
    "--reader",
    "--key",
    "--witness",
    "--quorum",
    "--proof",
    "--checkpoint",
    "--next-checkpoint",
    "--trusted",
    "--claimed",
    "--account",
    "--from",
    "--to",
    "--prefix",
    "--kind",
    "--expect",
    "--expect-utc-ns",
    "--receipt",
    "--units",
    "--unit-definition",
    "--expect-turnover",
    "--base-unit",
    "--equity-diff-request",
    "--scenario-request",
    "--package-request",
    "--expect-request",
    "--view",
    "--subledger",
    "--external-feed",
    "--population-manifest",
    "--reviewed-population-manifest",
    "--control-account",
    "--through",
    "--known-at",
    "--expect-run-digest",
    "--expect-input-digest",
    "--expect-plan-digest",
    "--allow-rate",
    "--ownership",
    "--pin-maturity",
    "--pin-installment",
    "--pin-credit",
];
const SWITCHES: [&str; 6] = [
    "--json",
    "--hex",
    "--unsigned-checkpoint",
    "--require-entry-ids",
    "--require-plan",
    "--require-sources",
];

/// The flags each command admits beyond `--json` and `--hex`. Anything else
/// is refused before a file is opened.
fn admitted(command: &str) -> &'static [&'static str] {
    match command {
        "checkpoint" => &["--key", "--witness", "--quorum"],
        "access-log" => &[
            "--proof",
            "--state",
            "--checkpoint",
            "--certificate",
            "--expect-certificate",
            "--book",
            "--branch",
            "--expect-checkpoint",
            "--key",
            "--after-seq",
            "--through-seq",
            "--reader",
        ],
        "inclusion" | "prefix" | "balance" => {
            &["--proof", "--checkpoint", "--key", "--unsigned-checkpoint"]
        }
        // `--unsigned-checkpoint` is admitted only to be refused with the
        // reason: a scope proof rests on the signed scope-index root.
        "scope" => &[
            "--proof",
            "--checkpoint",
            "--key",
            "--unsigned-checkpoint",
            "--account",
            "--from",
            "--to",
            "--prefix",
        ],
        "consistency" => &[
            "--proof",
            "--trusted",
            "--claimed",
            "--checkpoint",
            "--next-checkpoint",
            "--key",
            "--unsigned-checkpoint",
        ],
        "doc-commit" => &["--kind", "--expect"],
        "bundle" => &[
            "--key",
            "--receipt",
            "--account",
            "--from",
            "--to",
            "--expect-checkpoint",
        ],
        "ads" => &[
            "--expect-turnover",
            "--require-entry-ids",
            "--unit-definition",
            "--key",
            "--receipt",
            "--account",
            "--through",
            "--expect-checkpoint",
        ],
        "saft" => &[
            "--expect-turnover",
            "--require-entry-ids",
            "--key",
            "--receipt",
            "--through",
            "--expect-checkpoint",
            "--unit-definition",
        ],
        "report" => &[
            "--key",
            "--pin-maturity",
            "--pin-installment",
            "--receipt",
            "--checkpoint",
            "--expect",
            "--expect-utc-ns",
            "--units",
            "--base-unit",
            "--equity-diff-request",
            "--view",
            "--subledger",
            "--external-feed",
            "--population-manifest",
            "--reviewed-population-manifest",
            "--control-account",
            "--through",
            "--known-at",
        ],
        "scenario" => &[
            "--key",
            "--receipt",
            "--checkpoint",
            "--expect",
            "--scenario-request",
            "--package-request",
            "--expect-request",
        ],
        "multi-book" => &[
            "--require-plan",
            "--require-sources",
            "--expect",
            "--expect-run-digest",
            "--expect-input-digest",
            "--expect-plan-digest",
            "--allow-rate",
            "--ownership",
        ],
        "solvency" => &["--expect", "--pin-maturity", "--pin-credit"],
        _ => &[],
    }
}

// ---- a minimal deterministic JSON writer -----------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    List(Vec<Json>),
    Obj(Vec<(&'static str, Json)>),
}

fn write_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

impl Json {
    fn write(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
            Self::Int(n) => out.push_str(&n.to_string()),
            Self::Str(s) => write_str(out, s),
            Self::List(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Self::Obj(fields) => {
                out.push('{');
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_str(out, k);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }

    /// The scalar rendered for the text report.
    fn text(&self) -> String {
        match self {
            Self::Str(s) => s.clone(),
            other => {
                let mut s = String::new();
                other.write(&mut s);
                s
            }
        }
    }
}

fn s(v: impl Into<String>) -> Json {
    Json::Str(v.into())
}

fn h(bytes: &[u8]) -> Json {
    Json::Str(hex(bytes))
}

/// A `u64` count or index; beyond `i64` it is rendered as a string.
fn n(v: u64) -> Json {
    i64::try_from(v).map_or_else(|_| Json::Str(v.to_string()), Json::Int)
}

/// Amounts are exact: rendered as decimal strings, never as JSON numbers a
/// consumer might round.
fn amount(v: i128) -> Json {
    Json::Str(v.to_string())
}

fn day(d: Option<i32>) -> Json {
    d.map_or(Json::Null, |d| Json::Int(i64::from(d)))
}

// ---- the report --------------------------------------------------------------

/// A check's result: only `Pass` is green.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Pass,
    Fail,
    /// Not evaluated: a check it rests on did not pass.
    Unrun,
}

impl Verdict {
    fn word(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unrun => "unrun",
        }
    }
}

struct Check {
    name: &'static str,
    scope: &'static str,
    verdict: Verdict,
    detail: Vec<(&'static str, Json)>,
    reason: Option<String>,
}

impl Check {
    fn pass(name: &'static str, scope: &'static str, detail: Vec<(&'static str, Json)>) -> Self {
        Self {
            name,
            scope,
            verdict: Verdict::Pass,
            detail,
            reason: None,
        }
    }

    fn fail(name: &'static str, scope: &'static str, e: &VerifyError) -> Self {
        Self {
            name,
            scope,
            verdict: Verdict::Fail,
            detail: Vec::new(),
            reason: Some(e.to_string()),
        }
    }

    fn json(&self) -> Json {
        Json::Obj(vec![
            ("check", s(self.name)),
            ("scope", s(self.scope)),
            ("result", s(self.verdict.word())),
            ("detail", Json::Obj(self.detail.clone())),
            ("reason", self.reason.clone().map_or(Json::Null, Json::Str)),
        ])
    }
}

/// Why a run ended without a report: bad usage (exit 2), an unreadable input
/// (exit 5), or an input over [`MAX_INPUT_BYTES`] that is refused unread
/// (exit 8).
#[derive(Debug)]
struct Usage {
    message: String,
    fix: String,
    exit: i32,
    verdict: &'static str,
}

fn usage(message: impl Into<String>, fix: impl Into<String>) -> Usage {
    Usage {
        message: message.into(),
        fix: fix.into(),
        exit: EXIT_USAGE,
        verdict: "usage",
    }
}

fn report(command: &str, json: bool, checks: &[Check]) -> Output {
    let verified = !checks.is_empty() && checks.iter().all(|c| matches!(c.verdict, Verdict::Pass));
    let exit = if verified { EXIT_VERIFIED } else { EXIT_FAILED };
    let stdout = if json {
        let mut out = String::new();
        Json::Obj(vec![
            ("v", Json::Int(1)),
            ("tool", s("fa-verify")),
            ("command", s(command)),
            ("verdict", s(if verified { "verified" } else { "failed" })),
            (
                "checks",
                Json::List(checks.iter().map(Check::json).collect()),
            ),
            ("error", Json::Null),
        ])
        .write(&mut out);
        out.push('\n');
        out
    } else {
        let mut out = format!(
            "fa-verify {command}: {}\n",
            if verified { "VERIFIED" } else { "FAILED" }
        );
        for c in checks {
            let mark = c.verdict.word().to_ascii_uppercase();
            out.push_str(&format!("{mark} {} ({})", c.name, c.scope));
            if let Some(r) = &c.reason {
                out.push_str(&format!(": {r}"));
            }
            out.push('\n');
            for (k, v) in &c.detail {
                out.push_str(&format!("  {k}: {}\n", v.text()));
            }
        }
        out
    };
    let stderr = if verified {
        String::new()
    } else {
        let failed = checks
            .iter()
            .filter(|c| !matches!(c.verdict, Verdict::Pass))
            .count();
        format!(
            "fa-verify: {command}: not verified ({failed} of {} checks did not pass)\n",
            checks.len()
        )
    };
    Output {
        exit,
        stdout,
        stderr,
    }
}

fn usage_output(command: &str, json: bool, u: &Usage) -> Output {
    if json {
        let mut out = String::new();
        Json::Obj(vec![
            ("v", Json::Int(1)),
            ("tool", s("fa-verify")),
            ("command", s(command)),
            ("verdict", s(u.verdict)),
            ("checks", Json::List(Vec::new())),
            (
                "error",
                Json::Obj(vec![("message", s(&u.message)), ("fix", s(&u.fix))]),
            ),
        ])
        .write(&mut out);
        out.push('\n');
        Output {
            exit: u.exit,
            stdout: out,
            stderr: format!("fa-verify: {}\n", u.message),
        }
    } else {
        Output {
            exit: u.exit,
            stdout: String::new(),
            stderr: format!("fa-verify: {}\n  fix: {}\n", u.message, u.fix),
        }
    }
}

// ---- arguments -----------------------------------------------------------------

/// Optimal-string-alignment distance, for "did you mean" suggestions.
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = best;
        }
    }
    d[a.len()][b.len()]
}

/// A spelling hint for the CLI, including the executable's extra commands.
/// The caller must never execute the suggestion in place of the original.
#[must_use]
pub fn closest<'a>(word: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let len = word.chars().count();
    candidates
        .iter()
        .filter(|c| len.abs_diff(c.chars().count()) <= 2)
        .map(|c| (distance(word, c), *c))
        .filter(|(d, _)| *d <= 2)
        .min()
        .map(|(_, c)| c)
}

struct Args {
    command: String,
    positional: Vec<String>,
    values: Vec<(String, String)>,
    json: bool,
    hex: bool,
}

impl Args {
    fn one(&self, flag: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(f, _)| f == flag)
            .map(|(_, v)| v.as_str())
    }

    fn all(&self, flag: &str) -> Vec<&str> {
        self.values
            .iter()
            .filter(|(f, _)| f == flag)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn has(&self, flag: &str) -> bool {
        self.values.iter().any(|(f, _)| f == flag)
    }

    /// The value of `flag`, or of its `alias`; naming both is ambiguous.
    fn either(&self, flag: &str, alias: &str) -> Result<Option<&str>, Usage> {
        match (self.one(flag), self.one(alias)) {
            (Some(_), Some(_)) => Err(usage(
                format!("`{flag}` and `{alias}` name the same input"),
                format!("pass `{flag}` once"),
            )),
            (a, b) => Ok(a.or(b)),
        }
    }

    /// Refuse, before any file is opened, a flag `command` does not take.
    fn admitted_by(&self, command: &str) -> Result<(), Usage> {
        let admitted = admitted(command);
        for (flag, _) in &self.values {
            if flag != "--json" && flag != "--hex" && !admitted.contains(&flag.as_str()) {
                return Err(usage(
                    format!("`{flag}` does not apply to `{command}`"),
                    format!("drop `{flag}`; run `fa-verify --help` for what `{command}` takes"),
                ));
            }
        }
        Ok(())
    }
}

fn parse(args: &[String]) -> Result<Args, Usage> {
    let mut command = None;
    let mut positional = Vec::new();
    let mut values = Vec::new();
    let (mut json, mut hex) = (false, false);
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if SWITCHES.contains(&a.as_str()) {
            if values.iter().any(|(f, _)| f == a) {
                return Err(usage(
                    format!("`{a}` may be supplied only once"),
                    format!("drop the repeated `{a}`"),
                ));
            }
            match a.as_str() {
                "--json" => json = true,
                "--hex" => hex = true,
                _ => {}
            }
            values.push((a.clone(), String::new()));
        } else if a.starts_with("--") {
            let (flag, inline) = match a.split_once('=') {
                Some((f, v)) => (f.to_string(), Some(v.to_string())),
                None => (a.clone(), None),
            };
            if !VALUE_FLAGS.contains(&flag.as_str()) {
                let known: Vec<&str> = VALUE_FLAGS.iter().chain(&SWITCHES).copied().collect();
                let hint = closest(&flag, &known).map_or_else(
                    || "run `fa-verify --help`".to_string(),
                    |c| format!("did you mean `{c}`?"),
                );
                return Err(usage(format!("unknown flag `{flag}`"), hint));
            }
            let value = match inline {
                Some(v) => v,
                None => {
                    i += 1;
                    args.get(i)
                        .filter(|v| !v.starts_with("--"))
                        .cloned()
                        .ok_or_else(|| {
                            usage(
                                format!("`{flag}` needs a value"),
                                format!(
                                    "pass `{flag} <value>` (write ./--name for a file whose name begins with --)"
                                ),
                            )
                        })?
                }
            };
            if value.is_empty() {
                return Err(usage(
                    format!("`{flag}` needs a non-empty value"),
                    format!("pass `{flag} <value>`"),
                ));
            }
            if !matches!(
                flag.as_str(),
                "--key"
                    | "--witness"
                    | "--unit-definition"
                    | "--expect-turnover"
                    | "--allow-rate"
                    | "--ownership"
                    | "--pin-maturity"
                    | "--pin-installment"
                    | "--pin-credit"
            ) && values.iter().any(|(f, _)| *f == flag)
            {
                return Err(usage(
                    format!("`{flag}` may be supplied only once"),
                    format!("pass one `{flag}`"),
                ));
            }
            values.push((flag, value));
        } else if command.is_none() {
            command = Some(a.clone());
        } else {
            positional.push(a.clone());
        }
        i += 1;
    }
    Ok(Args {
        command: command.unwrap_or_default(),
        positional,
        values,
        json,
        hex,
    })
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let value = |c: u8| (c as char).to_digit(16);
    digits
        .chunks(2)
        .map(|p| u8::try_from(value(p[0])? * 16 + value(p[1])?).ok())
        .collect()
}

fn key(text: &str) -> Result<[u8; 32], Usage> {
    let key: [u8; 32] = unhex(text).and_then(|b| b.try_into().ok()).ok_or_else(|| {
        usage(
            format!("`--key {text}` is not 64 hex characters"),
            "pass the book's checkpoint public key as 64 hex characters",
        )
    })?;
    // Trusted-key admission (ruling 3392): a key that is not a curve point
    // or is a small-order point is never trusted.
    crate::ed25519::check_public_key(&key).map_err(|reason| {
        usage(
            format!("`--key {text}` cannot be trusted: {reason}"),
            "pass the book's checkpoint public key (Book::checkpoint_public_key)",
        )
    })?;
    Ok(key)
}

fn identity_hex<const N: usize>(value: &str, flag: &str) -> Result<[u8; N], Usage> {
    let digits = value.strip_prefix("0x").unwrap_or(value);
    let invalid = || {
        usage(
            format!("{flag} requires exactly {} hex digits", N * 2),
            "supply the independently retained identity, optionally prefixed by 0x",
        )
    };
    if digits.len() != N * 2 || !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut bytes = [0; N];
    for (byte, pair) in bytes.iter_mut().zip(digits.as_bytes().as_chunks::<2>().0) {
        let text = std::str::from_utf8(pair).map_err(|_| invalid())?;
        *byte = u8::from_str_radix(text, 16).map_err(|_| invalid())?;
    }
    Ok(bytes)
}

fn account(text: &str) -> Result<u128, Usage> {
    let parsed = match text.strip_prefix("0x") {
        Some(h) if h.len() <= 32 && h.bytes().all(|b| b.is_ascii_hexdigit()) => {
            u128::from_str_radix(h, 16).ok()
        }
        Some(_) => None,
        None => text.parse::<u128>().ok(),
    };
    parsed.ok_or_else(|| {
        usage(
            format!("`--account {text}` is not an account vid"),
            "pass a decimal vid or 0x followed by up to 32 hex characters",
        )
    })
}

fn account_interval(args: &Args) -> Result<ScopeClaim, Usage> {
    let command = format!("`{}`", args.command);
    let vid = args.one("--account").ok_or_else(|| {
        usage(
            format!("{command} needs `--account`"),
            "pass the account vid you are asking about",
        )
    })?;
    Ok(ScopeClaim {
        account: account(vid)?,
        from: int(args, "--from", &command)?,
        to: int(args, "--to", &command)?,
    })
}

fn expected_report_instant(raw: &str) -> Result<u64, Usage> {
    if raw.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(ns) = raw.parse::<u64>()
    {
        return Ok(ns);
    }
    Err(usage(
        "--expect-utc-ns requires an unsigned decimal u64",
        "pass the expected UTC instant in nanoseconds since the Unix epoch",
    ))
}

/// Statements include zero-valued lines for the recipient's complete native
/// unit universe. Never derive that universe from the output being checked.
fn statement_units(raw: &str) -> Result<Vec<u32>, Usage> {
    let invalid = || {
        usage(
            "`--units` requires 1..=4096 strictly ascending unique decimal u32 unit IDs",
            "pass the complete independently obtained unit ID list, for example --units 0,1,2; omit --units for a trial balance or a version-2 registry bundle",
        )
    };
    let mut units = Vec::new();
    for token in raw.split(',') {
        if units.len() == 4096 || token.is_empty() || !token.bytes().all(|c| c.is_ascii_digit()) {
            return Err(invalid());
        }
        let id = token.parse::<u32>().map_err(|_| invalid())?;
        if units.last().is_some_and(|previous| *previous >= id) {
            return Err(invalid());
        }
        units.push(id);
    }
    Ok(units)
}

fn int<T: std::str::FromStr>(args: &Args, flag: &str, what: &str) -> Result<T, Usage> {
    let raw = args.one(flag).ok_or_else(|| {
        usage(
            format!("{what} needs `{flag}`"),
            format!("pass `{flag} <n>`"),
        )
    })?;
    raw.parse::<T>().map_err(|_| {
        usage(
            format!("`{flag} {raw}` is not a valid number"),
            format!("pass `{flag} <n>`"),
        )
    })
}

type Read<'a> = &'a dyn Fn(&str) -> std::io::Result<Vec<u8>>;

fn oversized(path: &str) -> Usage {
    Usage {
        message: format!("`{path}`: input exceeds the {MAX_INPUT_BYTES}-byte bound"),
        fix: "verify a smaller artifact (an earlier checkpoint, an inclusion proof, or a narrower scope), or call the fa_verify library under your own resource policy".to_string(),
        exit: EXIT_FAILED,
        verdict: "failed",
    }
}

/// Read one input. A reader that enforces [`MAX_INPUT_BYTES`] before
/// allocating reports an oversized file as `ErrorKind::FileTooLarge`; the
/// bound is checked again here for readers that do not.
fn load(read: Read<'_>, path: &str, hex_input: bool) -> Result<Vec<u8>, Usage> {
    let bytes = read(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::FileTooLarge {
            oversized(path)
        } else {
            Usage {
                message: format!("cannot read `{path}`: {e}"),
                fix: "check the path and its permissions".to_string(),
                exit: EXIT_IO,
                verdict: "io_error",
            }
        }
    })?;
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(oversized(path));
    }
    if hex_input {
        let text = String::from_utf8(bytes).map_err(|_| {
            usage(
                format!("`{path}` is not hex text"),
                "drop `--hex` for raw bytes",
            )
        })?;
        unhex(&text).ok_or_else(|| {
            usage(
                format!("`{path}` is not hex text"),
                "drop `--hex` for raw bytes",
            )
        })
    } else {
        Ok(bytes)
    }
}

// ---- commands ----------------------------------------------------------------

fn checkpoint_check(signed: &Result<SignedCheckpoint, VerifyError>) -> Check {
    match signed {
        Err(e) => Check::fail("checkpoint", "signature", e),
        Ok(c) => Check::pass(
            "checkpoint",
            "signature",
            vec![
                ("oid", h(&c.oid)),
                ("book_id", h(&c.checkpoint.book_id)),
                ("branch_id", h(&c.checkpoint.branch_id)),
                ("through_seq", n(c.checkpoint.through_seq)),
                ("leaf_count", n(c.checkpoint.leaf_count)),
                ("root", h(&c.checkpoint.root)),
                ("state_oid", h(&c.state_oid)),
                ("scope_index_root", h(&c.scope_index_root)),
                (
                    "substrate_chain_commitment",
                    h(&c.substrate_chain_commitment),
                ),
                (
                    "time_evidence_oid",
                    c.time_evidence_oid.map_or(Json::Null, |oid| h(&oid)),
                ),
                (
                    "signed_by",
                    Json::List(c.signed_by.iter().map(|k| h(k)).collect()),
                ),
                (
                    "not_judged",
                    Json::List(c.not_judged.iter().map(|k| h(k)).collect()),
                ),
            ],
        ),
    }
}

/// The witnesses' cosignatures (plan §13.5, fa-qtfd): at least `quorum` of
/// the `named` witness keys signed the checkpoint's body. The claim is
/// witnessed detection (checkpoints that later disagree expose a fork),
/// never prevention: no witness policy with intersecting quorums is judged.
fn witness_check(
    signed: &Result<SignedCheckpoint, VerifyError>,
    named: usize,
    quorum: usize,
) -> Check {
    let (signed_by, failure) = match signed {
        Ok(c) => (c.signed_by.clone(), None),
        Err(VerifyError::Checkpoint(CheckpointError::NoTrustedSignature)) => (Vec::new(), None),
        Err(e) => (Vec::new(), Some(e.to_string())),
    };
    let detail = vec![
        ("claim", s("witnessed_detection")),
        ("quorum", n(u64::try_from(quorum).unwrap_or(u64::MAX))),
        ("named", n(u64::try_from(named).unwrap_or(u64::MAX))),
        (
            "signed",
            n(u64::try_from(signed_by.len()).unwrap_or(u64::MAX)),
        ),
        (
            "signed_by",
            Json::List(signed_by.iter().map(|k| h(k)).collect()),
        ),
    ];
    match failure {
        Some(why) => Check {
            name: "witnesses",
            scope: "quorum",
            verdict: Verdict::Fail,
            detail,
            reason: Some(why),
        },
        None if signed_by.len() >= quorum => Check::pass("witnesses", "quorum", detail),
        None => Check {
            name: "witnesses",
            scope: "quorum",
            verdict: Verdict::Fail,
            detail,
            reason: Some(format!(
                "{} of the {named} named witnesses signed; the quorum is {quorum}",
                signed_by.len()
            )),
        },
    }
}

fn envelope_detail(index: u64, e: &LeafEnvelope) -> Json {
    Json::Obj(vec![
        ("leaf_index", n(index)),
        ("commit_seq", n(e.commit_seq)),
        ("ordinal", Json::Int(i64::from(e.within_commit_ordinal))),
        ("record_digest", h(&e.record_digest)),
        ("class", Json::Int(i64::from(e.class))),
        ("effective_day", day(e.effective_day)),
    ])
}

/// How the caller trusts a checkpoint (the `ANCHOR` of the usage text).
enum Trust {
    /// A signed `TransparencyCheckpoint`, judged against these keys.
    Keys(Vec<[u8; 32]>),
    /// A raw 80-byte checkpoint statement the caller trusts out of band.
    Unsigned,
}

/// The `--key`s or `--unsigned-checkpoint`, exactly one of them; parsed
/// before any file is opened.
fn trust(args: &Args) -> Result<Trust, Usage> {
    let keys = args.all("--key");
    match (keys.is_empty(), args.has("--unsigned-checkpoint")) {
        (false, true) => Err(usage(
            "`--key` and `--unsigned-checkpoint` are two different anchors",
            "pass `--key` for a signed checkpoint, or `--unsigned-checkpoint` for a raw one you trust independently",
        )),
        (true, false) => Err(usage(
            "no trusted anchor: a checkpoint is judged only against keys you name, or as a raw checkpoint you say you trust",
            "pass the book's checkpoint public key with `--key <64 hex>`, or `--unsigned-checkpoint` for a raw 80-byte checkpoint obtained independently",
        )),
        (true, true) => Ok(Trust::Unsigned),
        (false, false) => Ok(Trust::Keys(
            keys.into_iter().map(key).collect::<Result<_, _>>()?,
        )),
    }
}

/// The checkpoint file a command names under `flag` (or its `alias`).
fn checkpoint_path<'a>(args: &'a Args, flag: &str, alias: Option<&str>) -> Result<&'a str, Usage> {
    let path = match alias {
        Some(alias) => args.either(flag, alias)?,
        None => args.one(flag),
    };
    path.ok_or_else(|| {
        usage(
            format!("`{}` needs `{flag} <file>`", args.command),
            format!("pass the checkpoint the proof is judged against with `{flag}`"),
        )
    })
}

/// A checkpoint whose anchor check passed, with its signed form when the
/// caller trusted it through `--key`.
type Anchored = Option<(Checkpoint, Option<SignedCheckpoint>)>;

/// The checkpoint a proof is judged against: its check, and the checkpoint
/// itself when that check passed.
fn anchor(
    trust: &Trust,
    path: &str,
    role: &'static str,
    args: &Args,
    read: Read<'_>,
) -> Result<(Check, Anchored), Usage> {
    let bytes = load(read, path, args.hex)?;
    Ok(match trust {
        Trust::Keys(keys) => {
            let signed = verify_checkpoint(&bytes, keys);
            let check = checkpoint_check(&signed);
            (check, signed.ok().map(|c| (c.checkpoint, Some(c))))
        }
        Trust::Unsigned => match Checkpoint::decode(&bytes) {
            Err(e) => (
                Check::fail(role, unsigned_scope(role), &VerifyError::from(e)),
                None,
            ),
            Ok(cp) => {
                let mut detail = vec![
                    ("format", s("unsigned_raw_checkpoint")),
                    ("book_id", h(&cp.book_id)),
                    ("branch_id", h(&cp.branch_id)),
                    ("through_seq", n(cp.through_seq)),
                    ("leaf_count", n(cp.leaf_count)),
                    ("root", h(&cp.root)),
                    ("signature_verification", s("not_performed")),
                ];
                if role == "claimed_checkpoint" {
                    detail.push((
                        "claimed_sequence_boundary",
                        s("not_verified_by_consistency"),
                    ));
                }
                (
                    Check::pass(role, unsigned_scope(role), detail),
                    Some((cp, None)),
                )
            }
        },
    })
}

/// The scope label of an unsigned checkpoint: the trusted one rests on the
/// caller's own trust; a claimed one is only the producer's claim.
fn unsigned_scope(role: &str) -> &'static str {
    if role == "claimed_checkpoint" {
        "producer_claim"
    } else {
        "operator_trusted"
    }
}

fn subject<'a>(args: &'a Args, what: &str) -> Result<&'a str, Usage> {
    match (args.positional.as_slice(), args.one("--proof")) {
        ([one], None) => Ok(one.as_str()),
        ([], Some(one)) => Ok(one),
        ([], None) => Err(usage(
            format!("`{}` needs {what}", args.command),
            format!("fa-verify {} <file> …", args.command),
        )),
        (_, Some(_)) => Err(usage(
            format!("`{}` names its file twice", args.command),
            format!(
                "name the file positionally or with `--proof`, not both: fa-verify {} <file> …",
                args.command
            ),
        )),
        _ => Err(usage(
            format!(
                "`{}` takes one file, got {}",
                args.command,
                args.positional.len()
            ),
            format!("fa-verify {} <file> …", args.command),
        )),
    }
}

fn run_command(args: &Args, read: Read<'_>) -> Result<Vec<Check>, Usage> {
    let cmd = args.command.as_str();
    if !COMMANDS.contains(&cmd) {
        return unreachable_command(cmd);
    }
    args.admitted_by(cmd)?;
    match cmd {
        "access-log" => access_log::run(args, read),
        "scenario" => scenario::run(args, read),
        "multi-book" => multi_book::run(args, read),
        "solvency" => solvency::run(args, read),
        "state" => {
            let bytes = load(read, subject(args, "a state file")?, args.hex)?;
            Ok(vec![match verify_state(&bytes) {
                Err(e) => Check::fail("state", "state", &e),
                Ok(st) => Check::pass(
                    "state",
                    "state",
                    vec![
                        ("oid", h(&st.oid)),
                        ("through_seq", n(st.checkpoint.through_seq)),
                        ("leaf_count", n(st.checkpoint.leaf_count)),
                        ("root", h(&st.checkpoint.root)),
                        ("peaks", n(st.peaks.len() as u64)),
                        (
                            "evidence_after_seq",
                            st.evidence_after_seq.map_or(Json::Null, n),
                        ),
                        (
                            "access_after_seq",
                            st.access_after_seq.map_or(Json::Null, n),
                        ),
                        (
                            "prev_state_oid",
                            st.prev_state_oid.map_or(Json::Null, |o| h(&o)),
                        ),
                        (
                            "signatures",
                            s("unsigned (a TransparencyCheckpoint signs it)"),
                        ),
                    ],
                ),
            }])
        }
        "checkpoint" => {
            let file = subject(args, "a checkpoint file")?;
            let keys = args.all("--key");
            if keys.is_empty() {
                return Err(usage(
                    "no trusted key: a checkpoint is judged only against keys you name",
                    "pass the book's checkpoint public key with `--key <64 hex>`",
                ));
            }
            let keys: Vec<[u8; 32]> = keys.into_iter().map(key).collect::<Result<_, _>>()?;
            let witnesses: Vec<[u8; 32]> = args
                .all("--witness")
                .into_iter()
                .map(key)
                .collect::<Result<_, _>>()?;
            let quorum = match args.one("--quorum") {
                None => witnesses.len(),
                Some(text) => text.parse::<usize>().map_err(|_| {
                    usage(
                        format!("--quorum {text} is not a count"),
                        "pass how many named witnesses must have signed, e.g. --quorum 2",
                    )
                })?,
            };
            if args.one("--quorum").is_some() && (witnesses.is_empty() || quorum == 0) {
                return Err(usage(
                    "--quorum counts the --witness keys that signed: name at least one witness and a quorum of at least 1",
                    "fa-verify checkpoint <file> --key <book key> --witness <key>... --quorum <n>",
                ));
            }
            if witnesses.iter().any(|w| keys.contains(w)) {
                return Err(usage(
                    "a witness key is also a --key: a witness must be independent of the key it cosigns",
                    "name the book's key with --key and each witness's own key with --witness",
                ));
            }
            let bytes = load(read, file, args.hex)?;
            let mut checks = vec![checkpoint_check(&verify_checkpoint(&bytes, &keys))];
            if !witnesses.is_empty() {
                checks.push(witness_check(
                    &verify_checkpoint(&bytes, &witnesses),
                    witnesses.len(),
                    quorum,
                ));
            }
            Ok(checks)
        }
        "inclusion" | "prefix" | "balance" | "scope" => {
            let proof_path = subject(args, "a proof file")?;
            let checkpoint_file = checkpoint_path(args, "--checkpoint", None)?;
            let trust = trust(args)?;
            if cmd == "scope" && matches!(trust, Trust::Unsigned) {
                return Err(usage(
                    "`scope` needs a signed checkpoint: the scope-index root it proves against is part of the signed statement",
                    "pass the book's checkpoint public key with `--key <64 hex>`",
                ));
            }
            let claim = if cmd == "scope" {
                Some(account_interval(args)?)
            } else {
                None
            };
            let (anchor_check, anchored) =
                anchor(&trust, checkpoint_file, "checkpoint", args, read)?;
            let prefix = match args.one("--prefix") {
                Some(p) => Some(load(read, p, args.hex)?),
                None => None,
            };
            let proof = load(read, proof_path, args.hex)?;
            let mut checks = vec![anchor_check];
            let Some((cp, signed)) = anchored else {
                return Ok(checks);
            };
            checks.push(match cmd {
                "inclusion" => match verify_inclusion(&proof, &cp) {
                    Err(e) => Check::fail("inclusion", "inclusion", &e),
                    Ok(inc) => Check::pass(
                        "inclusion",
                        inc.scope,
                        vec![
                            ("leaf", envelope_detail(inc.leaf_index, &inc.envelope)),
                            (
                                "record",
                                s(match inc.record {
                                    RecordCheck::NotSupplied => "not_supplied",
                                    RecordCheck::Recomputed => "recomputed",
                                }),
                            ),
                        ],
                    ),
                },
                "prefix" => match verify_prefix_with_status(&proof, &cp) {
                    Err(e) => Check::fail("prefix", "seq_range_complete", &e),
                    Ok(verified) => {
                        let complete = verified.record_check == RecordCheck::Recomputed;
                        Check::pass(
                            "prefix",
                            verified.prefix.scope,
                            vec![
                                ("leaves", n(verified.prefix.envelopes.len() as u64)),
                                (
                                    "record_check",
                                    s(if complete {
                                        "recomputed"
                                    } else {
                                        "not_supplied"
                                    }),
                                ),
                                (
                                    "scope_derivation",
                                    s(if complete {
                                        "all_prefix_payloads_checked"
                                    } else {
                                        "not_verified"
                                    }),
                                ),
                            ],
                        )
                    }
                },
                "balance" => match verify_balance(&proof, &cp) {
                    Err(e) => Check::fail("balance", "recomputation", &e),
                    Ok(b) => Check::pass(
                        "balance",
                        b.scope,
                        vec![
                            ("account", s(format!("0x{:032x}", b.claim.account))),
                            ("unit", Json::Int(i64::from(b.claim.unit))),
                            ("effective_through", day(b.claim.effective_through)),
                            ("debits", amount(b.claim.debits)),
                            ("credits", amount(b.claim.credits)),
                            (
                                "contributing",
                                Json::List(b.contributing.iter().map(|i| n(*i)).collect()),
                            ),
                        ],
                    ),
                },
                _ => {
                    let claim = claim.unwrap_or(ScopeClaim {
                        account: 0,
                        from: 0,
                        to: 0,
                    });
                    // `scope` admits only `--key` trust (refused above), so a
                    // passing anchor is always a signed checkpoint.
                    let scoped = signed.as_ref().map_or_else(
                        || {
                            Err(VerifyError::Format {
                                expected: crate::checkpoint::CHECKPOINT_BODY_DOMAIN,
                            })
                        },
                        |signed| verify_scope(&proof, signed, &claim, prefix.as_deref()),
                    );
                    match scoped {
                        Err(e) => Check::fail("scope", "scope_index_complete", &e),
                        Ok(r) => Check::pass(
                            "scope",
                            r.scope,
                            vec![
                                ("account", s(format!("0x{:032x}", r.account))),
                                ("from", Json::Int(i64::from(r.from))),
                                ("to", Json::Int(i64::from(r.to))),
                                (
                                    "leaves",
                                    Json::List(
                                        r.leaves
                                            .iter()
                                            .map(|(i, e)| envelope_detail(*i, e))
                                            .collect(),
                                    ),
                                ),
                                (
                                    "index_derivation",
                                    match &r.index_derivation {
                                        IndexDerivation::Recomputed => {
                                            s("recomputed from the complete prefix")
                                        }
                                        IndexDerivation::Signed { by } => Json::Obj(vec![(
                                            "signed_by",
                                            Json::List(by.iter().map(|k| h(k)).collect()),
                                        )]),
                                    },
                                ),
                            ],
                        ),
                    }
                }
            });
            // A complete prefix with its records also re-checks every
            // attestation signature against the key chains it holds (plan
            // §14.5, fa-kae).
            if cmd == "prefix"
                && checks
                    .last()
                    .is_some_and(|c| matches!(c.verdict, Verdict::Pass))
                && crate::codec::Reader::new(&proof)
                    .bytes(64, "proof.format")
                    .ok()
                    == Some(PREFIX_FORMAT_V2)
            {
                checks.push(attestation_signatures_check(&proof, &cp));
            }
            Ok(checks)
        }
        "consistency" => {
            let proof_path = subject(args, "a proof file")?;
            let trusted_file = checkpoint_path(args, "--trusted", Some("--checkpoint"))?;
            let claimed_file = checkpoint_path(args, "--claimed", Some("--next-checkpoint"))?;
            let trust = trust(args)?;
            let (trusted_check, trusted) = anchor(&trust, trusted_file, "checkpoint", args, read)?;
            let (claimed_check, claimed) =
                anchor(&trust, claimed_file, "claimed_checkpoint", args, read)?;
            let proof = load(read, proof_path, args.hex)?;
            let mut checks = vec![trusted_check, claimed_check];
            if let (Some((t, _)), Some((c, _))) = (&trusted, &claimed) {
                checks.push(match verify_consistency(&proof, t, c) {
                    Err(e) => Check::fail("consistency", "consistency", &e),
                    Ok(r) => Check::pass(
                        "consistency",
                        r.scope,
                        vec![
                            ("trusted_leaf_count", n(r.trusted.leaf_count)),
                            ("extended_leaf_count", n(r.extended.leaf_count)),
                            ("extended_through_seq", n(r.extended.through_seq)),
                        ],
                    ),
                });
            }
            Ok(checks)
        }
        "doc-commit" => {
            let bytes = load(read, subject(args, "a document file")?, args.hex)?;
            let kind = int::<u8>(args, "--kind", "`doc-commit`")?;
            let commit = doc_commit(kind, &bytes);
            let mut detail = vec![
                ("kind", Json::Int(i64::from(kind))),
                ("length", n(bytes.len() as u64)),
                ("doc_commit", h(&commit)),
            ];
            match args.one("--expect") {
                None => Ok(vec![Check::pass("doc_commit", "public_commitment", detail)]),
                Some(e) => {
                    let expected = unhex(e).filter(|b| b.len() == 32).ok_or_else(|| {
                        usage(
                            format!("`--expect {e}` is not 64 hex characters"),
                            "pass the doc_commit the entry's evidence cites",
                        )
                    })?;
                    detail.push(("expected", h(&expected)));
                    let matches = expected == commit;
                    Ok(vec![Check {
                        name: "doc_commit",
                        scope: "public_commitment",
                        verdict: if matches {
                            Verdict::Pass
                        } else {
                            Verdict::Fail
                        },
                        detail,
                        reason: (!matches).then(|| {
                            "the bytes and kind do not produce the expected doc_commit".to_string()
                        }),
                    }])
                }
            }
        }
        "bundle" => {
            let file = subject(args, "a bundle file")?;
            let expected_checkpoint = args
                .one("--expect-checkpoint")
                .map(|value| identity_hex(value, "bundle --expect-checkpoint"))
                .transpose()?;
            let interval = if ["--account", "--from", "--to"]
                .iter()
                .any(|f| args.one(f).is_some())
            {
                let claim = account_interval(args)?;
                if claim.from > claim.to {
                    return Err(usage(
                        "the recipient's account interval is reversed",
                        "pass an inclusive --from day at or before --to",
                    ));
                }
                Some(claim)
            } else {
                None
            };
            let keys = args.all("--key");
            if keys.is_empty() {
                return Err(usage(
                    "no trusted key: a bundle is judged only against keys you name",
                    "pass the book's checkpoint public key with `--key <64 hex>`",
                ));
            }
            let keys: Vec<[u8; 32]> = keys.into_iter().map(key).collect::<Result<_, _>>()?;
            let bytes = load(read, file, args.hex)?;
            let receipt = match args.one("--receipt") {
                Some(p) => Some(load(read, p, args.hex)?),
                None => None,
            };
            let verified = verify_bundle(&bytes, &keys, receipt.as_deref());
            let mut checks = match &verified {
                Err(e) => vec![Check {
                    name: "bundle",
                    scope: "format",
                    verdict: Verdict::Fail,
                    detail: Vec::new(),
                    reason: Some(e.to_string()),
                }],
                Ok(report) => bundle_checks(report),
            };
            if let Some(expected) = interval {
                checks.push(recipient_bundle_scope(verified.as_ref().ok(), expected));
            }
            if let Some(expected) = expected_checkpoint {
                checks.push(recipient_bundle_checkpoint(
                    verified.as_ref().ok(),
                    expected,
                ));
            }
            Ok(checks)
        }
        "report" => {
            let file = subject(args, "a report bundle file")?;
            let maturity_pins = solvency::report_pins(args)?;
            let expected_utc_ns = args
                .one("--expect-utc-ns")
                .map(expected_report_instant)
                .transpose()?;
            let detail_view = match args.one("--view") {
                None => false,
                Some("detail") => true,
                Some(value) => {
                    return Err(usage(
                        format!("unknown report view `{value}`"),
                        "use --view detail for a RollForwardCertificate report, or omit --view",
                    ));
                }
            };
            let keys = args.all("--key");
            if keys.is_empty() {
                return Err(usage(
                    "no trusted key: report verification needs recipient-owned checkpoint keys",
                    "pass --key <64 hex> from an independent trusted source",
                ));
            }
            let keys: Vec<[u8; 32]> = keys.into_iter().map(key).collect::<Result<_, _>>()?;
            let expected_digest: Option<[u8; 32]> = args
                .one("--expect")
                .map(|raw| {
                    unhex(raw)
                        .and_then(|bytes| bytes.try_into().ok())
                        .ok_or_else(|| {
                            usage(
                                format!("`--expect {raw}` is not 64 hex characters"),
                                "pass the independently selected report certificate digest (the outer certificate for composed aging, reconciliation, roll-forward and cash-flow reports)",
                            )
                        })
                })
                .transpose()?;
            let units = args.one("--units").map(statement_units).transpose()?;
            let base_unit = args.one("--base-unit").map(|raw| {
                if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(usage(
                        "`--base-unit` requires one decimal u32 unit identifier",
                        "supply the cost base unit you independently expect for this lot schedule",
                    ));
                }
                raw.parse::<u32>().map_err(|_| usage(
                    "`--base-unit` exceeds the u32 unit identifier bound",
                    "supply the cost base unit you independently expect for this lot schedule",
                ))
            }).transpose()?;
            if units.is_some() && base_unit.is_some() {
                return Err(usage(
                    "`--base-unit` and `--units` select different report profiles",
                    "use --base-unit for lots, or --units for a native financial statement",
                ));
            }
            let external_feed_request = external_feed::request(args)?;
            let declared_path = args.one("--population-manifest");
            let reviewed_path = args.one("--reviewed-population-manifest");
            if declared_path.is_some() && reviewed_path.is_some() {
                return Err(usage(
                    "choose one population manifest option",
                    "use --reviewed-population-manifest to require the parent's recorded intake and review",
                ));
            }
            let manifest = if let Some(path) = reviewed_path.or(declared_path) {
                if external_feed_request.is_none() {
                    return Err(usage(
                        "a population manifest requires the external-feed question",
                        "supply --external-feed, --control-account, --through and --known-at",
                    ));
                }
                let bytes = load(read, path, false)?;
                let parsed = if reviewed_path.is_some() {
                    crate::report::ExternalFeedManifest::parse_reviewed_workpaper(&bytes)
                } else {
                    crate::report::ExternalFeedManifest::parse(&bytes)
                };
                Some(parsed.map_err(|reason| {
                    usage(
                        reason,
                        "supply the independently retained source population manifest",
                    )
                })?)
            } else {
                None
            };
            let native_subledger_request = if external_feed_request.is_some() {
                None
            } else {
                native_subledger::request(args)?
            };
            let equity_request = if let Some(path) = args.one("--equity-diff-request") {
                if units.is_some() || base_unit.is_some() || detail_view {
                    return Err(usage(
                        "--equity-diff-request cannot be combined with --units, --base-unit or --view detail",
                        "retain the complete independent equity question in the canonical request file",
                    ));
                }
                let request = load(read, path, args.hex)?;
                Some(crate::report::EquityRollForwardDiffRequest::decode(&request).map_err(|error| usage(
                    format!("invalid independent equity request: {error}"),
                    "supply the original canonical request retained separately from the delivered report bundle",
                ))?)
            } else {
                None
            };
            let mut checks = Vec::new();
            let expected_checkpoint = if let Some(path) = args.one("--checkpoint") {
                let bytes = load(read, path, args.hex)?;
                let signed = verify_checkpoint(&bytes, &keys);
                checks.push(checkpoint_check(&signed));
                match signed {
                    Ok(signed) => Some(signed.checkpoint),
                    Err(_) => return Ok(checks),
                }
            } else {
                None
            };
            let bytes = load(read, file, args.hex)?;
            let receipt = args
                .one("--receipt")
                .map(|p| load(read, p, args.hex))
                .transpose()?;
            let verified = if let Some(expected) = &external_feed_request {
                if let Some(manifest) = manifest.as_ref().filter(|_| reviewed_path.is_some()) {
                    crate::report::verify_report_external_feed_with_reviewed_manifest(
                        &bytes,
                        &keys,
                        expected_checkpoint.as_ref(),
                        receipt.as_deref(),
                        expected,
                        expected_digest.as_ref(),
                        manifest,
                    )
                } else {
                    crate::report::verify_report_external_feed_expected(
                        &bytes,
                        &keys,
                        expected_checkpoint.as_ref(),
                        receipt.as_deref(),
                        expected,
                        expected_digest.as_ref(),
                    )
                }
            } else if let Some(expected) = &native_subledger_request {
                crate::report::verify_report_native_subledger_expected(
                    &bytes,
                    &keys,
                    expected_checkpoint.as_ref(),
                    receipt.as_deref(),
                    expected,
                    expected_digest.as_ref(),
                )
            } else if let Some(expected) = &equity_request {
                crate::report::verify_equity_roll_forward_diff_report_expected(
                    &bytes,
                    &keys,
                    expected_checkpoint.as_ref(),
                    receipt.as_deref(),
                    expected,
                    expected_digest.as_ref(),
                )
            } else if let Some(base_unit) = base_unit {
                crate::report::verify_lots_report_expected(
                    &bytes,
                    &keys,
                    expected_checkpoint.as_ref(),
                    receipt.as_deref(),
                    base_unit,
                    expected_digest.as_ref(),
                )
            } else {
                match units.as_deref() {
                    Some(units) => crate::report::verify_statement_report_expected(
                        &bytes,
                        &keys,
                        expected_checkpoint.as_ref(),
                        receipt.as_deref(),
                        units,
                        expected_digest.as_ref(),
                    ),
                    None => crate::report::verify_report_expected(
                        &bytes,
                        &keys,
                        expected_checkpoint.as_ref(),
                        receipt.as_deref(),
                        expected_digest.as_ref(),
                    ),
                }
            };
            match verified {
                Err(error) => checks.push(Check {
                    name: error.predicate,
                    scope: "recomputation",
                    verdict: Verdict::Fail,
                    detail: Vec::new(),
                    reason: Some(error.detail),
                }),
                Ok(report) => {
                    let detail = if detail_view {
                        if report.roll_forward.is_none() {
                            return Err(usage(
                                "--view detail requires a RollForwardCertificate report",
                                "select an exported account roll-forward or GL-detail proof bundle",
                            ));
                        }
                        match report.general_ledger_detail() {
                            Ok(detail) => Some(detail),
                            Err(error) => {
                                checks.push(Check {
                                    name: error.predicate,
                                    scope: "recomputation",
                                    verdict: Verdict::Fail,
                                    detail: Vec::new(),
                                    reason: Some(error.detail),
                                });
                                return Ok(checks);
                            }
                        }
                    } else {
                        None
                    };
                    checks.push(Check::pass(
                        "report_bundle",
                        report.scope,
                        vec![
                            ("bundle_digest", h(&report.bundle_digest)),
                            ("certificate_digest", h(&report.certificate_digest)),
                            ("output_digest", h(&report.output_digest)),
                            ("known_at", n(report.known_at)),
                            ("effective_through", day(report.effective_through)),
                            (
                                "report_mode",
                                s(if report.external_feed.is_some() {
                                    "external_feed_reconciliation"
                                } else if report.native_subledger.is_some() {
                                    "native_subledger_reconciliation"
                                } else if report.procedure.is_some() {
                                    "procedure"
                                } else if report.explanation.is_some() {
                                    "balance_explanation"
                                } else if report.aging_portfolio.is_some() {
                                    "aging_portfolio"
                                } else if report.aging_reconciliation.is_some() {
                                    "aging_reconciliation"
                                } else if report.due_date_aging_reconciliation.is_some() {
                                    "due_date_aging_reconciliation"
                                } else if report.aging.is_some() {
                                    "effective_date_aging"
                                } else if report.due_date_aging.is_some() {
                                    "due_date_aging"
                                } else if let Some(group) = &report.consolidation {
                                    if group.base_unit.is_some() {
                                        "functional_consolidation"
                                    } else {
                                        "consolidation"
                                    }
                                } else if let Some(custom) = &report.custom_statement {
                                    if custom.functional_unit.is_some() {
                                        "functional_custom_statement"
                                    } else {
                                        "custom_statement"
                                    }
                                } else if report.regulatory_schedule.is_some() {
                                    "regulatory_schedule"
                                } else if report.functional_statement.is_some() {
                                    "functional_statement"
                                } else if let Some(trace) = &report.statement_trace {
                                    statement_trace_mode(trace)
                                } else if let Some(comparison) = &report.statement_diff {
                                    statement_diff_mode(comparison)
                                } else if report.functional_trial_balance.is_some() {
                                    if report.activity {
                                        "functional_activity"
                                    } else {
                                        "functional_stock"
                                    }
                                } else if report.equity_roll_forward_diff.is_some() {
                                    "equity_roll_forward_diff"
                                } else if report.equity_roll_forward.is_some() {
                                    "equity_roll_forward"
                                } else if report.indirect_cash_flow.is_some() {
                                    "indirect_cash_flow"
                                } else if let Some(cash) = &report.cash_flow {
                                    if cash.policy.is_some() {
                                        "policy_cash_flow"
                                    } else {
                                        "cash_flow"
                                    }
                                } else if report.split_cash_flow.is_some() {
                                    "split_cash_flow"
                                } else if report.roll_forward.is_some() {
                                    "roll_forward"
                                } else if report.open_items.is_some() {
                                    "open_items"
                                } else if report.lots.is_some() {
                                    "lots"
                                } else if report.summary.is_some() {
                                    if report.activity {
                                        "summary_activity"
                                    } else {
                                        "summary_stock"
                                    }
                                } else if report.activity {
                                    "activity"
                                } else {
                                    "stock"
                                }),
                            ),
                            ("records", n(report.checked_records as u64)),
                            (
                                "rows",
                                n(if let Some(external) = &report.external_feed {
                                    external.rows.len()
                                } else if let Some(subledger) = &report.native_subledger {
                                    subledger.rows.len()
                                } else if let Some(procedure) = &report.procedure {
                                    procedure.findings.len()
                                } else if let Some(explanation) = &report.explanation {
                                    explanation.contributions.len()
                                } else if let Some(portfolio) = &report.aging_portfolio {
                                    portfolio.accounts.iter().map(|a| a.rows.len()).sum()
                                } else if let Some(comparison) = &report.aging_reconciliation {
                                    comparison.rows.len()
                                } else if let Some(comparison) =
                                    &report.due_date_aging_reconciliation
                                {
                                    comparison.rows.len()
                                } else if let Some(aging) = &report.aging {
                                    aging.items.len()
                                } else if let Some(aging) = &report.due_date_aging {
                                    aging.items.len() + aging.unscheduled.len()
                                } else if let Some(group) = &report.consolidation {
                                    group.balance_sheet.lines.len()
                                        + group.income_statement.lines.len()
                                } else if let Some(custom) = &report.custom_statement {
                                    custom.statement.lines.len()
                                } else if let Some(regulatory) = &report.regulatory_schedule {
                                    regulatory.statement.lines.len()
                                } else if let Some(functional) = &report.functional_statement {
                                    functional.statement.lines.len()
                                } else if let Some(trace) = &report.statement_trace {
                                    trace.summary.lines.len()
                                } else if let Some(comparison) = &report.statement_diff {
                                    comparison.lines.len()
                                } else if let Some(functional) = &report.functional_trial_balance {
                                    functional.cells.len() + functional.pending.len()
                                } else if let Some(comparison) = &report.equity_roll_forward_diff {
                                    comparison.units.len() * 15
                                } else if let Some(equity) = &report.equity_roll_forward {
                                    equity.units.len()
                                } else if let Some(indirect) = &report.indirect_cash_flow {
                                    indirect.units.len()
                                } else if let Some(cash) = &report.cash_flow {
                                    cash.units.len()
                                } else if let Some(cash) = &report.split_cash_flow {
                                    cash.units.len()
                                } else if let Some(schedule) = &report.roll_forward {
                                    schedule.rows.len()
                                } else if let Some(open_items) = &report.open_items {
                                    open_items.items.len()
                                } else if let Some(lots) = &report.lots {
                                    lots.lots.len()
                                } else if let Some(statement) = &report.statement {
                                    statement.lines.len()
                                } else if let Some(summary) = &report.summary {
                                    summary.groups.iter().map(|group| group.rows.len()).sum()
                                } else {
                                    report.rows.len()
                                } as u64),
                            ),
                            ("unit_universe_source", s(report.unit_universe_source)),
                            (
                                "native_read_attestations",
                                s("retained; not used as outsider proofs"),
                            ),
                        ],
                    ));
                    if let Some(expected) = expected_utc_ns {
                        let actual = report
                            .time_selection
                            .as_ref()
                            .map(|time| time.requested_utc_ns);
                        let reason = match actual {
                            None => Some(
                                "the report was selected by sequence and has no requested instant",
                            ),
                            Some(ns) if ns != expected => Some(
                                "the report's requested instant differs from the recipient's instant",
                            ),
                            Some(_) => None,
                        };
                        checks.push(Check {
                            name: "recipient_instant",
                            scope: "requested_utc_ns",
                            verdict: if reason.is_none() {
                                Verdict::Pass
                            } else {
                                Verdict::Fail
                            },
                            detail: vec![
                                ("expected_utc_ns", n(expected)),
                                ("requested_utc_ns", actual.map_or(Json::Null, n)),
                            ],
                            reason: reason.map(str::to_owned),
                        });
                    }
                    if let Some(time) = &report.time_selection {
                        checks.push(Check::pass(
                            "time_selection",
                            "authenticated_tick_bucket",
                            vec![
                                ("requested_utc_ns", n(time.requested_utc_ns)),
                                ("frontier", n(time.frontier)),
                                ("resolved_seq", n(time.resolved_seq)),
                                ("precision_grade", s("tick_bucket")),
                                ("lower_entry", s(format!("{:032x}", time.lower_entry))),
                                ("lower_recorded_at", n(time.lower.recorded_at)),
                                ("lower_observed_utc_ns", n(time.lower.observed_utc_ns)),
                                (
                                    "upper_entry",
                                    time.upper_entry
                                        .map_or(Json::Null, |entry| s(format!("{entry:032x}"))),
                                ),
                                (
                                    "upper_recorded_at",
                                    time.upper.map_or(Json::Null, |tick| n(tick.recorded_at)),
                                ),
                                (
                                    "upper_observed_utc_ns",
                                    time.upper
                                        .map_or(Json::Null, |tick| n(tick.observed_utc_ns)),
                                ),
                                ("source_grade", s(time.source_grade())),
                                ("physical_commit_time", s("not_judged")),
                                ("external_utc_accuracy", s("not_judged")),
                                ("book_genesis_policy_admission", s("not_judged")),
                            ],
                        ));
                    }
                    if let Some(dimension) = &report.dimension {
                        checks.push(Check::pass(
                            "dimension_filter",
                            "authenticated_journal",
                            vec![
                                ("dimension", s(&dimension.dimension)),
                                ("value", s(&dimension.value)),
                                (
                                    "included_values",
                                    Json::List(dimension.values.iter().map(s).collect()),
                                ),
                                (
                                    "selection",
                                    s("tagged legs, including declared descendants"),
                                ),
                                ("monetary_footing", s("not required for a filtered view")),
                            ],
                        ));
                    }
                    if let Some(statement) = &report.statement {
                        checks.extend(statement_checks(statement, report.unit_universe_source));
                    }
                    if let Some(custom) = &report.custom_statement {
                        checks.extend(custom_statement_checks(custom));
                        checks.extend(statement_checks(
                            &custom.statement,
                            report.unit_universe_source,
                        ));
                    }
                    if let Some(regulatory) = &report.regulatory_schedule {
                        checks.extend(regulatory_schedule_checks(regulatory));
                        checks.extend(statement_checks(
                            &regulatory.statement,
                            report.unit_universe_source,
                        ));
                    }
                    if let Some(group) = &report.consolidation {
                        checks.extend(consolidation_checks(group));
                        checks.extend(statement_checks(
                            &group.balance_sheet,
                            report.unit_universe_source,
                        ));
                        checks.extend(statement_checks(
                            &group.income_statement,
                            report.unit_universe_source,
                        ));
                    }
                    if let Some(comparison) = &report.statement_diff {
                        checks.extend(statement_diff_checks(
                            comparison,
                            report.unit_universe_source,
                        ));
                    }
                    if let Some(trace) = &report.statement_trace {
                        checks.extend(statement_trace_checks(trace, report.unit_universe_source));
                    }
                    if let Some(functional) = &report.functional_statement {
                        checks.extend(functional_statement_checks(functional));
                        checks.extend(statement_checks(
                            &functional.statement,
                            report.unit_universe_source,
                        ));
                    }
                    if let Some(open_items) = &report.open_items {
                        checks.extend(open_items_checks(open_items));
                    }
                    if let Some(subledger) = &report.native_subledger {
                        checks.extend(native_subledger::checks(subledger));
                    }
                    if let Some(external) = &report.external_feed {
                        checks.extend(external_feed::checks(external));
                        if let Some(manifest) = &manifest {
                            checks.push(external_feed::population_check(manifest, external));
                        }
                    }
                    if let Some(procedure) = &report.procedure {
                        checks.extend(procedure_checks(procedure));
                    }
                    if !maturity_pins.is_empty() {
                        checks.push(solvency::report_maturities(&report, &maturity_pins));
                    }
                    if let Some(lots) = &report.lots {
                        checks.extend(lots_checks(lots));
                    }
                    if let Some(explanation) = &report.explanation {
                        checks.extend(explanation_checks(explanation));
                    }
                    if let Some(aging) = &report.aging {
                        checks.extend(aging_checks(aging));
                    }
                    if let Some(aging) = &report.due_date_aging {
                        checks.extend(due_date_aging_checks(aging));
                    }
                    if let Some(comparison) = &report.aging_reconciliation {
                        checks.extend(reconciliation_checks(comparison));
                        checks.extend(aging_checks(&comparison.aging));
                    }
                    if let Some(portfolio) = &report.aging_portfolio {
                        checks.extend(portfolio_checks(portfolio));
                    }
                    if let Some(comparison) = &report.due_date_aging_reconciliation {
                        checks.extend(due_date_reconciliation_checks(comparison));
                        checks.extend(due_date_aging_checks(&comparison.aging));
                    }
                    if let Some(detail) = &detail {
                        checks.extend(general_ledger_checks(detail));
                    } else if let Some(schedule) = &report.roll_forward {
                        checks.extend(roll_forward_checks(schedule));
                    }
                    if let Some(equity) = &report.equity_roll_forward {
                        checks.extend(equity_checks(equity));
                    }
                    if let Some(comparison) = &report.equity_roll_forward_diff {
                        checks.extend(equity_diff_checks(comparison));
                    }
                    if let Some(functional) = &report.functional_trial_balance {
                        checks.extend(functional_checks(functional));
                    }
                    if let Some(cash) = &report.cash_flow {
                        checks.extend(cash_flow_checks(cash));
                    }
                    if let Some(cash) = &report.split_cash_flow {
                        checks.extend(split_cash_flow_checks(cash));
                    }
                    if let Some(indirect) = &report.indirect_cash_flow {
                        checks.extend(indirect_cash_flow_checks(indirect));
                    }
                    if let Some(summary) = &report.summary {
                        checks.extend(summary_checks(summary));
                    }
                    for row in &report.rows {
                        checks.push(Check::pass(
                            "trial_balance_row",
                            "recomputation",
                            vec![
                                ("account", s(format!("{:032x}", row.account))),
                                ("code", s(&row.code)),
                                ("unit", n(u64::from(row.unit))),
                                ("debits", s(row.debits.to_string())),
                                ("credits", s(row.credits.to_string())),
                                ("debits_pending", s(row.debits_pending.to_string())),
                                ("credits_pending", s(row.credits_pending.to_string())),
                            ],
                        ));
                    }
                    checks.push(Check::pass(
                        "canonical_report",
                        report.scope,
                        vec![("output_digest", h(&report.output_digest))],
                    ));
                    if let Some(receipt) = report.receipt {
                        checks.push(Check::pass(
                            "production_receipt",
                            "signature",
                            vec![("signed_by", h(&receipt.signed_by))],
                        ));
                    }
                }
            }
            Ok(checks)
        }
        "ads" => {
            let definitions = extract_units(args)?;
            let dir = subject(args, "an ADS package directory")?;
            let selection = ExtractSelection::from_args(args, cmd)?;
            let keys = args.all("--key");
            if keys.is_empty() {
                return Err(usage(
                    "no trusted key: an ADS extract is judged only against keys you name",
                    "pass the book's checkpoint public key with `--key <64 hex>`",
                ));
            }
            let keys: Vec<[u8; 32]> = keys.into_iter().map(key).collect::<Result<_, _>>()?;
            let text = |name: &str| -> Result<String, Usage> {
                let path = format!("{dir}/{name}");
                String::from_utf8(load(read, &path, false)?).map_err(|_| {
                    usage(
                        format!("`{path}` is not UTF-8 text"),
                        "name the directory `fa export ads --with-proofs --out <dir>` wrote",
                    )
                })
            };
            let certificate = text("ADS_Coordinate_Certificate.toml")?;
            let chart_of_accounts = text("Chart_of_Accounts.txt")?;
            let gl_detail = text("GL_Detail.txt")?;
            let trial_balance = text("Trial_Balance.txt")?;
            let bundle = load(read, &format!("{dir}/ADS_Proof.fab"), false)?;
            let receipt = match args.one("--receipt") {
                Some(p) => load(read, p, args.hex)?,
                None => load(read, &format!("{dir}/ADS_Proof.receipt"), false)?,
            };
            let verified = verify_ads_with_options(
                AdsFiles {
                    certificate: &certificate,
                    chart_of_accounts: &chart_of_accounts,
                    gl_detail: &gl_detail,
                    trial_balance: &trial_balance,
                },
                &bundle,
                &keys,
                Some(&receipt),
                ExtractOptions {
                    unit_definitions: definitions.as_ref(),
                    require_entry_ids: args.has("--require-entry-ids"),
                },
            );
            Ok(extract_verdict(verified, "ads_extract", selection))
        }
        "saft" => {
            let definitions = extract_units(args)?;
            let dir = subject(args, "a SAF-T package directory")?;
            let selection = ExtractSelection::from_args(args, cmd)?;
            let keys = args.all("--key");
            if keys.is_empty() {
                return Err(usage(
                    "no trusted key: a SAF-T extract is judged only against keys you name",
                    "pass the book's checkpoint public key with `--key <64 hex>`",
                ));
            }
            let keys: Vec<[u8; 32]> = keys.into_iter().map(key).collect::<Result<_, _>>()?;
            let path = format!("{dir}/SAF-T.xml");
            let xml = String::from_utf8(load(read, &path, false)?).map_err(|_| {
                usage(
                    format!("`{path}` is not UTF-8 text"),
                    "name the directory `fa export saft --with-proofs --out <dir>` wrote",
                )
            })?;
            let bundle = load(read, &format!("{dir}/SAFT_Proof.fab"), false)?;
            let receipt = match args.one("--receipt") {
                Some(p) => load(read, p, args.hex)?,
                None => load(read, &format!("{dir}/SAFT_Proof.receipt"), false)?,
            };
            let verified = crate::saft::verify_saft_with_options(
                &xml,
                &bundle,
                &keys,
                Some(&receipt),
                ExtractOptions {
                    unit_definitions: definitions.as_ref(),
                    require_entry_ids: args.has("--require-entry-ids"),
                },
            );
            Ok(extract_verdict(verified, "saft_extract", selection))
        }
        _ => unreachable_command(cmd),
    }
}

fn unreachable_command(cmd: &str) -> Result<Vec<Check>, Usage> {
    let hint = closest(cmd, &COMMANDS).map_or_else(
        || "run `fa-verify help --json`".to_string(),
        |c| format!("did you mean `{c}`? run `fa-verify help {c} --json`"),
    );
    Err(usage(format!("unknown command `{cmd}`"), hint))
}

/// Run `fa-verify` with `args` (without the program name), reading input
/// files through `read`.
pub fn run(args: &[String], read: Read<'_>) -> Output {
    let help = args.is_empty()
        || args.iter().any(|a| a == "--help" || a == "-h")
        || args.first().is_some_and(|a| a == "help");
    if help {
        return Output {
            exit: EXIT_VERIFIED,
            stdout: USAGE.to_string(),
            stderr: String::new(),
        };
    }
    let json = args.iter().any(|a| a == "--json");
    let parsed = match parse(args) {
        Ok(p) => p,
        Err(u) => return usage_output("", json, &u),
    };
    if parsed.command.is_empty() {
        return usage_output("", json, &usage("no command", "run `fa-verify --help`"));
    }
    match run_command(&parsed, read) {
        Ok(checks) => report(&parsed.command, parsed.json, &checks),
        Err(u) => usage_output(&parsed.command, parsed.json, &u),
    }
}
