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
mod external_feed;
mod multi_book;
mod native_subledger;
mod scenario;
mod solvency;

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
  scenario     <bundle> --key K... --scenario-request Q [--receipt R] [--expect H]
                                                conditional additive scenario mathematics;
                                                historical admission and native markers unjudged
  report       <bundle> --key K... [--checkpoint C] [--receipt R] [--expect H] [--expect-utc-ns N]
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
               [--expect-input-digest H] [--expect-plan-digest H]
               [--allow-rate ENTITY:PURPOSE:COMMIT ...] [--ownership ENTITY:BPS[,BPS...] ...]
                                                independently recompute translated multi-book Čech
                                                cocycle / CTA conservation, rate-document OID bindings,
                                                and exact ownership-plus-NCI partitions offline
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
pub const VALUE_FLAGS: [&str; 46] = [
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
    "--pin-credit",
];
const SWITCHES: [&str; 4] = [
    "--json",
    "--hex",
    "--unsigned-checkpoint",
    "--require-entry-ids",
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
        ],
        "multi-book" => &[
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

fn closest<'a>(word: &str, candidates: &[&'a str]) -> Option<&'a str> {
    candidates
        .iter()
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

fn account_check(name: &'static str, account: &crate::report::VerifiedReportAccount) -> Check {
    let policy = match account.unit_policy {
        crate::report::OpenItemUnitPolicy::Single(unit) => format!("single:{unit}"),
        crate::report::OpenItemUnitPolicy::AnyCurrency => "any_currency".into(),
        crate::report::OpenItemUnitPolicy::AnyUnit => "any_unit".into(),
    };
    Check::pass(
        name,
        "recomputation",
        vec![
            ("account", s(format!("{:032x}", account.account))),
            ("code", s(&account.code)),
            ("name", s(&account.name)),
            ("account_type", n(u64::from(account.account_type))),
            (
                "normal_balance",
                s(if account.normal_balance == 0 {
                    "debit"
                } else {
                    "credit"
                }),
            ),
            ("is_leaf", Json::Bool(account.is_leaf)),
            ("unit_policy", s(policy)),
            (
                "limit_lower",
                account
                    .limit
                    .as_ref()
                    .and_then(|limit| limit.lower)
                    .map_or(Json::Null, |value| s(value.to_string())),
            ),
            (
                "limit_upper",
                account
                    .limit
                    .as_ref()
                    .and_then(|limit| limit.upper)
                    .map_or(Json::Null, |value| s(value.to_string())),
            ),
            (
                "limit_scope",
                account.limit.as_ref().map_or(Json::Null, |limit| {
                    s(if limit.period_scoped {
                        "period"
                    } else {
                        "lifetime"
                    })
                }),
            ),
            ("created_at", n(account.created_at)),
        ],
    )
}

fn summary_checks(report: &crate::report::VerifiedSummaryTrialBalance) -> Vec<Check> {
    let (selection, roots) = match &report.scope {
        crate::report::SummaryScope::AllRoots => ("all_roots", Json::Null),
        crate::report::SummaryScope::Selected(roots) => (
            "selected_roots",
            Json::List(roots.iter().map(|id| s(format!("{id:032x}"))).collect()),
        ),
    };
    let mut checks = vec![Check::pass(
        "summary_coverage",
        "recomputation",
        vec![
            ("selection", s(selection)),
            ("selected_roots", roots),
            ("complete", Json::Bool(report.is_complete())),
            ("group_count", n(report.groups.len() as u64)),
            (
                "uncovered_leaf_count",
                n(report.uncovered_leaves.len() as u64),
            ),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            ("source_scope", s("complete native trial balance")),
            (
                "coverage",
                s("all historical posting leaves, including zero activity"),
            ),
        ],
    )];
    for group in &report.groups {
        let mut check = account_check("summary_group", &group.account);
        check.detail.extend([
            ("leaf_count", n(group.leaves.len() as u64)),
            ("row_count", n(group.rows.len() as u64)),
        ]);
        checks.push(check);
        for leaf in &group.leaves {
            let mut check = account_check("summary_leaf", leaf);
            check
                .detail
                .push(("root", s(format!("{:032x}", group.account.account))));
            checks.push(check);
        }
        for row in &group.rows {
            checks.push(Check::pass(
                "summary_row",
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
    }
    for leaf in &report.uncovered_leaves {
        checks.push(account_check("summary_uncovered_leaf", leaf));
    }
    for (&unit, &(debits, credits)) in &report.unit_totals {
        let (debits_pending, credits_pending) = report.pending_unit_totals[&unit];
        checks.push(Check::pass(
            "summary_unit_total",
            "recomputation",
            vec![
                ("unit", n(u64::from(unit))),
                ("debits", s(debits.to_string())),
                ("credits", s(credits.to_string())),
                ("debits_pending", s(debits_pending.to_string())),
                ("credits_pending", s(credits_pending.to_string())),
                ("selection", s("selected monetary source rows only")),
            ],
        ));
    }
    checks
}

fn explanation_checks(report: &crate::report::VerifiedBalanceExplanation) -> Vec<Check> {
    let mut checks = vec![
        Check::pass(
            "balance_explanation",
            "authenticated_parameters",
            vec![
                ("account", s(format!("{:032x}", report.account))),
                ("period", s(&report.period)),
                ("known_at", n(report.known_at)),
                ("unit_universe_source", s("authenticated-registry")),
                ("reason_code_source", s("authenticated-registry")),
                ("history", s("complete recorded-time cell history")),
                (
                    "evidence_heads",
                    s("committed citations; document authenticity not judged"),
                ),
            ],
        ),
        account_check("balance_explanation_account", &report.account_row),
        Check::pass(
            "balance_explanation_fold",
            "recomputation",
            vec![
                ("scope", s("whole selected period")),
                ("fold_digest", h(&report.fold_digest)),
                ("watermark", report.watermark.map_or(Json::Null, n)),
                (
                    "last_changed_at",
                    report.last_changed_at().map_or(Json::Null, n),
                ),
                ("posted_cells", n(report.cells.len() as u64)),
                ("pending_cells", n(report.pending.len() as u64)),
            ],
        ),
    ];
    for (column, cells) in [("posted", &report.cells), ("pending", &report.pending)] {
        for cell in cells {
            checks.push(Check::pass(
                "balance_explanation_cell",
                "recomputation",
                vec![
                    ("account", s(format!("{:032x}", cell.account))),
                    ("period", s(&cell.period)),
                    ("unit", n(u64::from(cell.unit_id))),
                    ("column", s(column)),
                    ("debits", s(cell.debits.to_string())),
                    ("credits", s(cell.credits.to_string())),
                    ("entry_count", n(cell.entry_count)),
                ],
            ));
        }
    }
    for c in &report.contributions {
        checks.push(Check::pass(
            "balance_contribution",
            "recomputation",
            vec![
                ("entry", s(format!("{:032x}", c.entry))),
                ("entry_digest", h(&c.entry_digest)),
                ("class", n(u64::from(c.class))),
                ("effective_date", day(Some(c.effective_date))),
                ("recorded_at", n(c.recorded_at)),
                ("visible_at", n(c.visible_at)),
                ("ordinal", n(u64::from(c.ordinal))),
                ("side", s(if c.debit { "debit" } else { "credit" })),
                ("unit", n(u64::from(c.unit_id))),
                ("mantissa", s(c.mantissa.to_string())),
                ("column", s(c.column.name())),
                ("released_at", c.released_at.map_or(Json::Null, n)),
                (
                    "resolves",
                    c.resolves.map_or(Json::Null, |id| s(format!("{id:032x}"))),
                ),
            ],
        ));
        for lineage in &c.supersedes {
            let reason = &report.supersession_reasons[&lineage.reason_code];
            checks.push(Check::pass(
                "balance_contribution_supersession",
                "authenticated_journal",
                vec![
                    ("entry", s(format!("{:032x}", c.entry))),
                    ("ordinal", n(u64::from(c.ordinal))),
                    ("target", s(format!("{:032x}", lineage.target))),
                    ("target_digest", h(&lineage.entry_digest)),
                    ("kind", n(u64::from(lineage.kind))),
                    ("reason_code", n(u64::from(lineage.reason_code))),
                    ("reason_name", s(&reason.name)),
                    ("reason_meaning", s(&reason.meaning)),
                ],
            ));
        }
        for evidence in &c.evidence {
            checks.push(Check::pass(
                "balance_contribution_evidence",
                "authenticated_journal",
                vec![
                    ("entry", s(format!("{:032x}", c.entry))),
                    ("ordinal", n(u64::from(c.ordinal))),
                    ("document_oid", h(&evidence.document_oid)),
                    ("doc_commit", h(&evidence.doc_commit)),
                    ("role", n(u64::from(evidence.role))),
                ],
            ));
        }
    }
    for change in &report.history {
        checks.push(Check::pass(
            "balance_history",
            "recomputation",
            vec![
                ("recorded_at", n(change.recorded_at)),
                ("unit", n(u64::from(change.unit_id))),
                ("debits", s(change.debits.to_string())),
                ("credits", s(change.credits.to_string())),
                ("debits_pending", s(change.debits_pending.to_string())),
                ("credits_pending", s(change.credits_pending.to_string())),
            ],
        ));
    }
    checks
}

fn procedure_checks(report: &crate::report::VerifiedProcedure) -> Vec<Check> {
    let mut summary = vec![
        ("book", h(&report.book_id)),
        ("known_at", n(report.known_at)),
        ("procedure", s(&report.procedure)),
        ("version", n(u64::from(report.version))),
        ("effective_through", day(report.effective_through)),
        ("claim", s("statistical")),
        ("evidence", s(report.parameters.evidence())),
    ];
    let parameters = report.parameters.parameters();
    if parameters.is_empty() {
        summary.push(("comparisons", n(report.comparisons)));
    } else {
        for (parameter, value) in parameters {
            summary.push((
                parameter,
                i64::try_from(value).map_or_else(|_| amount(value), Json::Int),
            ));
        }
    }
    for (name, identity) in report.parameters.inputs() {
        summary.push((name, s(identity)));
    }
    if matches!(
        report.parameters,
        crate::report::VerifiedProcedureParameters::TraceLibr { .. }
    ) {
        summary.extend([
            (
                "trace_scope",
                s("one account, source-selected native unit and legal entity"),
            ),
            ("legal_entitlement", s("not_judged")),
            ("source_document_truth", s("not_judged")),
        ]);
    }
    if matches!(
        report.parameters,
        crate::report::VerifiedProcedureParameters::CashFlowSolvency { .. }
    ) {
        summary.extend([
            ("maturity_source", s("selected live original entry terms; otherwise the unscheduled book screen")),
            ("scheduled_evidence", s("exact document commitments and ImportReceipts at the original recorded frontier")),
            ("source_document_contents", s("not_judged")),
            ("external_terms_truth", s("not_judged")),
            ("legal_insolvency", s("not_judged")),
        ]);
    }
    if report.parameters.is_intercompany() {
        summary.extend([
            (
                "coverage_scope",
                s("native declared pairs and live intercompany role legs"),
            ),
            ("entity_basis", s("authenticated literal leg dimensions")),
            ("posting_admission", s("not_judged")),
        ]);
    }
    summary.extend([
        ("population", n(report.population)),
        ("live_entries", n(report.live_entries)),
        ("live_legs", n(report.live_legs)),
        ("findings", n(report.findings.len() as u64)),
        ("parameters_digest", h(&report.parameters_digest)),
        ("inputs_digest", h(&report.inputs_digest)),
        ("findings_digest", h(&report.findings_digest)),
        ("decision_card_digest", h(&report.decision_card_digest)),
        ("policy_oid", h(&report.policy_oid)),
        (
            "proof_scope",
            s(
                "exact statistical replay; fraud, approval admission, rule execution and policy activation are not established",
            ),
        ),
    ]);
    let mut checks = vec![Check::pass(
        "procedure_summary",
        "statistical_replay",
        summary,
    )];
    for finding in &report.findings {
        let value = finding.statistic.value();
        let rendered_value = if matches!(
            finding.statistic,
            crate::report::VerifiedProcedureStatistic::TracedAmount { .. }
                | crate::report::VerifiedProcedureStatistic::AgedOpenAmount { .. }
                | crate::report::VerifiedProcedureStatistic::SplitTotal { .. }
                | crate::report::VerifiedProcedureStatistic::StructuredTransfers { .. }
                | crate::report::VerifiedProcedureStatistic::RoundTrip { .. }
                | crate::report::VerifiedProcedureStatistic::RoundTripCycle { .. }
                | crate::report::VerifiedProcedureStatistic::CircularFlow { .. }
                | crate::report::VerifiedProcedureStatistic::LayeredFlow { .. }
                | crate::report::VerifiedProcedureStatistic::PartyCircularFlow { .. }
                | crate::report::VerifiedProcedureStatistic::PartyLayeredFlow { .. }
                | crate::report::VerifiedProcedureStatistic::SubsequentEventAmount { .. }
                | crate::report::VerifiedProcedureStatistic::UnrecordedLiabilityAmount { .. }
                | crate::report::VerifiedProcedureStatistic::CapitalizedExpense { .. }
                | crate::report::VerifiedProcedureStatistic::IntercompanyUndeclared { .. }
                | crate::report::VerifiedProcedureStatistic::StaleInventory { .. }
                | crate::report::VerifiedProcedureStatistic::InsolvencyDeficit { .. }
                | crate::report::VerifiedProcedureStatistic::ValuedInsolvencyDeficit { .. }
                | crate::report::VerifiedProcedureStatistic::CashFlowShortfall { .. }
                | crate::report::VerifiedProcedureStatistic::ScheduledCashFlowShortfall { .. }
                | crate::report::VerifiedProcedureStatistic::InvestorPrincipal { .. }
                | crate::report::VerifiedProcedureStatistic::UnresolvedInvestorCash { .. }
        ) {
            amount(value)
        } else {
            // Preserve the existing count JSON: integers through i64::MAX,
            // exact decimal strings above it. Monetary amounts are always strings.
            i64::try_from(value).map_or_else(|_| amount(value), Json::Int)
        };
        let mut details = vec![
            (
                "entry",
                finding
                    .entry
                    .map_or(Json::Null, |entry| s(format!("{entry:032x}"))),
            ),
            (
                "severity",
                s(match finding.severity {
                    0 => "info",
                    1 => "low",
                    2 => "medium",
                    3 => "high",
                    4 => "critical",
                    _ => "unknown",
                }),
            ),
            ("statistic", s(finding.statistic.name())),
            ("value", rendered_value),
            ("scale", n(u64::from(finding.statistic.scale()))),
            ("population", n(finding.population)),
        ];
        match &finding.statistic {
            crate::report::VerifiedProcedureStatistic::ScheduledCashFlowShortfall {
                unit,
                entity,
                accounts,
                entries,
                documents,
                ..
            }
            | crate::report::VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
                unit,
                entity,
                accounts,
                entries,
                documents,
                ..
            } => {
                details.extend([
                    ("unit", n(u64::from(*unit))),
                    (
                        "legal_entity",
                        entity.map_or(Json::Null, |id| s(format!("{id:032x}"))),
                    ),
                    (
                        "accounts",
                        Json::List(accounts.iter().map(|id| s(format!("{id:032x}"))).collect()),
                    ),
                    (
                        "entries",
                        Json::List(entries.iter().map(|id| s(format!("{id:032x}"))).collect()),
                    ),
                    (
                        "documents",
                        Json::List(documents.iter().map(|oid| h(oid)).collect()),
                    ),
                ]);
                let basis =
                    if let crate::report::VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
                        instruments,
                        ..
                    } = &finding.statistic
                    {
                        if instruments.is_empty() {
                            ("valuation_basis", s("authenticated_account_schedule"))
                        } else {
                            details.push((
                                "instruments",
                                Json::List(
                                    instruments
                                        .iter()
                                        .map(|id| s(format!("{id:032x}")))
                                        .collect(),
                                ),
                            ));
                            ("valuation_basis", s("authenticated_instrument_schedule"))
                        }
                    } else {
                        ("maturity_basis", s("authenticated_schedule"))
                    };
                details.push(basis);
            }
            crate::report::VerifiedProcedureStatistic::CashFlowShortfall {
                unit,
                entity,
                accounts,
                entries,
                ..
            } => {
                details.extend([
                    ("unit", n(u64::from(*unit))),
                    (
                        "legal_entity",
                        entity.map_or(Json::Null, |id| s(format!("{id:032x}"))),
                    ),
                    (
                        "accounts",
                        Json::List(accounts.iter().map(|id| s(format!("{id:032x}"))).collect()),
                    ),
                    (
                        "entries",
                        Json::List(entries.iter().map(|id| s(format!("{id:032x}"))).collect()),
                    ),
                    ("maturity_basis", s("unscheduled_book_liability_screen")),
                ]);
            }
            crate::report::VerifiedProcedureStatistic::IntercompanyUndeclared {
                account,
                ordinal,
                unit,
                period,
                ..
            } => {
                details.extend([
                    ("account", s(format!("{account:032x}"))),
                    ("ordinal", n(u64::from(*ordinal))),
                    ("unit", n(u64::from(*unit))),
                    ("period", period.as_deref().map_or(Json::Null, s)),
                ]);
            }
            crate::report::VerifiedProcedureStatistic::InvestorPrincipal {
                party,
                unit,
                accounts,
                entries,
                ..
            } => {
                details.push(("party", s(format!("{party:032x}"))));
                details.push(("unit", n(u64::from(*unit))));
                details.push((
                    "accounts",
                    Json::List(accounts.iter().map(|id| s(format!("{id:032x}"))).collect()),
                ));
                details.push((
                    "entries",
                    Json::List(entries.iter().map(|id| s(format!("{id:032x}"))).collect()),
                ));
                details.push(("principal_rule", s("posted_principal_transfer_v1")));
            }
            crate::report::VerifiedProcedureStatistic::UnresolvedInvestorCash {
                unit,
                accounts,
                entries,
                ..
            }
            | crate::report::VerifiedProcedureStatistic::InsolvencyDeficit {
                unit,
                accounts,
                entries,
                ..
            } => {
                details.push(("unit", n(u64::from(*unit))));
                details.push((
                    "accounts",
                    Json::List(accounts.iter().map(|id| s(format!("{id:032x}"))).collect()),
                ));
                details.push((
                    "entries",
                    Json::List(entries.iter().map(|id| s(format!("{id:032x}"))).collect()),
                ));
            }
            crate::report::VerifiedProcedureStatistic::IsoWeekday { iso } => {
                details.push(("iso_weekday", n(u64::from(*iso))));
            }
            crate::report::VerifiedProcedureStatistic::SuspenseAge {
                account,
                age,
                entries,
            } => {
                details.push(("account", s(format!("{account:032x}"))));
                details.push(("age_days", n(*age)));
                details.push((
                    "entries",
                    Json::List(
                        entries
                            .iter()
                            .map(|entry| s(format!("{entry:032x}")))
                            .collect(),
                    ),
                ));
            }
            crate::report::VerifiedProcedureStatistic::CapitalizedExpense {
                capital_asset,
                cost_accounts,
                unit,
                ..
            } => {
                details.push(("capital_asset", s(format!("{capital_asset:032x}"))));
                details.push((
                    "cost_accounts",
                    Json::List(
                        cost_accounts
                            .iter()
                            .map(|account| s(format!("{account:032x}")))
                            .collect(),
                    ),
                ));
                details.push(("unit_id", n(u64::from(*unit))));
            }
            crate::report::VerifiedProcedureStatistic::StaleInventory {
                account,
                unit,
                legs,
                ..
            } => {
                details.extend([
                    ("account", s(format!("{account:032x}"))),
                    ("unit", n(u64::from(*unit))),
                    (
                        "legs",
                        Json::List(
                            legs.iter()
                                .map(|(entry, ordinal)| {
                                    Json::Obj(vec![
                                        ("entry", s(format!("{entry:032x}"))),
                                        ("ordinal", n(u64::from(*ordinal))),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]);
            }
            crate::report::VerifiedProcedureStatistic::AgedOpenAmount {
                account,
                unit,
                debit,
                totals,
                items,
                legs,
                ..
            } => {
                details.extend([
                    ("account", s(format!("{account:032x}"))),
                    ("unit", n(u64::from(*unit))),
                    ("side", s(if *debit { "debit" } else { "credit" })),
                    ("items", n(*items)),
                    (
                        "buckets",
                        Json::List(totals.iter().copied().map(amount).collect()),
                    ),
                    (
                        "legs",
                        Json::List(
                            legs.iter()
                                .map(|(entry, ordinal)| {
                                    Json::Obj(vec![
                                        ("entry", s(format!("{entry:032x}"))),
                                        ("ordinal", n(u64::from(*ordinal))),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]);
            }
            crate::report::VerifiedProcedureStatistic::RoundLegs { ordinals } => {
                details.push((
                    "leg_ordinals",
                    Json::List(
                        ordinals
                            .iter()
                            .map(|ordinal| n(u64::from(*ordinal)))
                            .collect(),
                    ),
                ));
            }
            crate::report::VerifiedProcedureStatistic::AccountRoundLegs {
                account, legs, ..
            } => {
                details.push(("account", s(format!("{account:032x}"))));
                details.push((
                    "legs",
                    Json::List(
                        legs.iter()
                            .map(|(entry, ordinal)| {
                                Json::Obj(vec![
                                    ("entry", s(format!("{entry:032x}"))),
                                    ("ordinal", n(u64::from(*ordinal))),
                                ])
                            })
                            .collect(),
                    ),
                ));
            }
            crate::report::VerifiedProcedureStatistic::TracedAmount {
                account,
                unit,
                entries,
                ..
            } => {
                details.push(("account", s(format!("{account:032x}"))));
                details.push(("unit", n(u64::from(*unit))));
                details.push((
                    "entries",
                    Json::List(
                        entries
                            .iter()
                            .map(|entry| s(format!("{entry:032x}")))
                            .collect(),
                    ),
                ));
            }
            crate::report::VerifiedProcedureStatistic::DaysToPeriodEnd { period, .. }
            | crate::report::VerifiedProcedureStatistic::CommitsAfterClose { period, .. } => {
                details.push(("period", s(period)));
            }
            crate::report::VerifiedProcedureStatistic::DaysBetweenPeriods {
                effective_period,
                document_period,
                ..
            } => {
                details.push(("effective_period", s(effective_period)));
                details.push(("document_period", s(document_period)));
            }
            crate::report::VerifiedProcedureStatistic::UnrecordedLiabilityAmount {
                account,
                unit,
                effective_period,
                document_period,
                ..
            } => {
                details.push(("account", s(format!("{account:032x}"))));
                details.push(("unit", n(u64::from(*unit))));
                details.push(("effective_period", s(effective_period)));
                details.push(("document_period", s(document_period)));
            }
            crate::report::VerifiedProcedureStatistic::DuplicateEntries { entries, .. }
            | crate::report::VerifiedProcedureStatistic::ReversalChainEntries { entries } => {
                details.push((
                    "entries",
                    Json::List(
                        entries
                            .iter()
                            .map(|entry| s(format!("{entry:032x}")))
                            .collect(),
                    ),
                ));
            }
            crate::report::VerifiedProcedureStatistic::DaysApart { earlier, later, .. } => {
                details.push((
                    "entries",
                    Json::List(
                        [earlier, later]
                            .into_iter()
                            .map(|entry| s(format!("{entry:032x}")))
                            .collect(),
                    ),
                ));
            }
            crate::report::VerifiedProcedureStatistic::PreparerAccountPostings {
                account, ..
            }
            | crate::report::VerifiedProcedureStatistic::RuleShare { account, .. } => {
                details.push(("account", s(format!("{account:032x}"))));
            }
            crate::report::VerifiedProcedureStatistic::DaysToReversal {
                original,
                reversal,
                ..
            } => {
                details.push(("original_entry", s(format!("{original:032x}"))));
                details.push(("reversal_entry", s(format!("{reversal:032x}"))));
            }
            crate::report::VerifiedProcedureStatistic::SubsequentEventAmount {
                unit,
                period,
                prior_period,
                original,
                ..
            } => {
                details.extend([
                    ("unit", n(u64::from(*unit))),
                    ("period", s(period)),
                    ("prior_period", s(prior_period)),
                    (
                        "original_entry",
                        original.map_or(Json::Null, |entry| s(format!("{entry:032x}"))),
                    ),
                ]);
            }
            crate::report::VerifiedProcedureStatistic::RelativeSizeFactor {
                largest_entry,
                second_entry,
                account,
                ..
            } => {
                details.push(("largest_entry", s(format!("{largest_entry:032x}"))));
                details.push(("second_entry", s(format!("{second_entry:032x}"))));
                details.push((
                    "account",
                    account.map_or(Json::Null, |account| s(format!("{account:032x}"))),
                ));
            }
            crate::report::VerifiedProcedureStatistic::SplitTotal { entries, .. } => {
                details.push((
                    "entries",
                    Json::List(
                        entries
                            .iter()
                            .map(|entry| s(format!("{entry:032x}")))
                            .collect(),
                    ),
                ));
            }
            crate::report::VerifiedProcedureStatistic::StructuredTransfers {
                from,
                to,
                unit,
                entity,
                transfers,
                entries,
                ..
            } => {
                details.extend([
                    ("from_account", s(format!("{from:032x}"))),
                    ("to_account", s(format!("{to:032x}"))),
                    ("unit", n(u64::from(*unit))),
                    (
                        "legal_entity",
                        entity.map_or(Json::Null, |entity| s(format!("{entity:032x}"))),
                    ),
                    ("transfers", n(*transfers)),
                    (
                        "entries",
                        Json::List(
                            entries
                                .iter()
                                .map(|entry| s(format!("{entry:032x}")))
                                .collect(),
                        ),
                    ),
                ]);
            }
            crate::report::VerifiedProcedureStatistic::RoundTrip {
                outbound,
                returned,
                from,
                to,
                unit,
                entity,
                ..
            } => {
                details.extend([
                    ("outbound_entry", s(format!("{outbound:032x}"))),
                    ("return_entry", s(format!("{returned:032x}"))),
                    ("from_account", s(format!("{from:032x}"))),
                    ("to_account", s(format!("{to:032x}"))),
                    ("unit", n(u64::from(*unit))),
                    (
                        "legal_entity",
                        entity.map_or(Json::Null, |entity| s(format!("{entity:032x}"))),
                    ),
                ]);
            }
            crate::report::VerifiedProcedureStatistic::RoundTripCycle {
                hops,
                unit,
                entity,
                ..
            }
            | crate::report::VerifiedProcedureStatistic::CircularFlow {
                hops, unit, entity, ..
            }
            | crate::report::VerifiedProcedureStatistic::LayeredFlow {
                hops, unit, entity, ..
            } => {
                details.extend([
                    ("hop_count", n(hops.len() as u64)),
                    ("unit", n(u64::from(*unit))),
                    (
                        "legal_entity",
                        entity.map_or(Json::Null, |entity| s(format!("{entity:032x}"))),
                    ),
                    (
                        "entries",
                        Json::List(
                            hops.iter()
                                .map(|(entry, _)| s(format!("{entry:032x}")))
                                .collect(),
                        ),
                    ),
                    (
                        "accounts",
                        Json::List(
                            hops.iter()
                                .map(|(_, account)| s(format!("{account:032x}")))
                                .collect(),
                        ),
                    ),
                ]);
                if let crate::report::VerifiedProcedureStatistic::LayeredFlow {
                    destination, ..
                } = &finding.statistic
                {
                    details.push(("destination_account", s(format!("{destination:032x}"))));
                }
            }
            crate::report::VerifiedProcedureStatistic::PartyCircularFlow {
                hops,
                unit,
                entity,
                ..
            }
            | crate::report::VerifiedProcedureStatistic::PartyLayeredFlow {
                hops,
                unit,
                entity,
                ..
            } => {
                details.extend([
                    ("hop_count", n(hops.len() as u64)),
                    ("unit", n(u64::from(*unit))),
                    (
                        "legal_entity",
                        entity.map_or(Json::Null, |entity| s(format!("{entity:032x}"))),
                    ),
                    (
                        "entries",
                        Json::List(
                            hops.iter()
                                .map(|(entry, _)| s(format!("{entry:032x}")))
                                .collect(),
                        ),
                    ),
                    (
                        "party_nodes",
                        Json::List(
                            hops.iter()
                                .map(|(_, party)| s(format!("{party:032x}")))
                                .collect(),
                        ),
                    ),
                ]);
                if let crate::report::VerifiedProcedureStatistic::PartyLayeredFlow {
                    destination,
                    ..
                } = &finding.statistic
                {
                    details.push(("destination_party_node", s(format!("{destination:032x}"))));
                }
            }
            crate::report::VerifiedProcedureStatistic::AccountPairOccurrences {
                first_account,
                second_account,
                ..
            } => {
                details.push(("first_account", s(format!("{first_account:032x}"))));
                details.push(("second_account", s(format!("{second_account:032x}"))));
            }
            crate::report::VerifiedProcedureStatistic::FirstDigitPopulation { counts }
            | crate::report::VerifiedProcedureStatistic::FirstDigitMad { counts, .. } => {
                details.push((
                    "first_digit_counts",
                    Json::List(counts.iter().copied().map(n).collect()),
                ));
                let scored = matches!(
                    finding.statistic,
                    crate::report::VerifiedProcedureStatistic::FirstDigitMad { .. }
                );
                details.push(("conformity_scored", Json::Bool(scored)));
                if let crate::report::VerifiedProcedureStatistic::FirstDigitMad {
                    ks_1e9,
                    chi_square_1e6,
                    ..
                } = &finding.statistic
                {
                    details.push(("ks_1e9", n(*ks_1e9)));
                    details.push(("chi_square_1e6", chi_square_1e6.map_or(Json::Null, n)));
                }
            }
            crate::report::VerifiedProcedureStatistic::DigitPopulation { counts }
            | crate::report::VerifiedProcedureStatistic::DigitMad { counts, .. } => {
                let name = if matches!(
                    report.parameters,
                    crate::report::VerifiedProcedureParameters::SecondDigit { .. }
                ) {
                    "second_digit_counts"
                } else {
                    "first_two_digits_counts"
                };
                details.push((name, Json::List(counts.iter().copied().map(n).collect())));
                let scored = matches!(
                    finding.statistic,
                    crate::report::VerifiedProcedureStatistic::DigitMad { .. }
                );
                details.push(("conformity_scored", Json::Bool(scored)));
                if let crate::report::VerifiedProcedureStatistic::DigitMad {
                    ks_1e9,
                    chi_square_1e6,
                    max_z_milli,
                    ..
                } = &finding.statistic
                {
                    details.push(("ks_1e9", n(*ks_1e9)));
                    details.push(("chi_square_1e6", chi_square_1e6.map_or(Json::Null, n)));
                    details.push(("max_z_milli", n(*max_z_milli)));
                }
            }
        }
        details.push(("narrative", s(&finding.narrative)));
        checks.push(Check::pass(
            "procedure_finding",
            "statistical_replay",
            details,
        ));
    }
    checks
}

fn open_items_checks(report: &crate::report::VerifiedOpenItems) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "open_items_parameters",
        "authenticated_parameters",
        vec![
            (
                "account_filter",
                report
                    .account_filter
                    .map_or(Json::Null, |id| s(format!("{id:032x}"))),
            ),
            ("unit_universe_source", s("authenticated-registry")),
            (
                "application_history",
                s("complete; reversed applications retained"),
            ),
            ("amount_basis", s("native units")),
        ],
    )];
    for account in report.accounts.values() {
        checks.push(account_check("open_item_account", account));
    }
    for item in &report.items {
        checks.push(Check::pass(
            "open_item",
            "recomputation",
            vec![
                ("entry", s(format!("{:032x}", item.entry))),
                ("ordinal", n(u64::from(item.ordinal))),
                ("account", s(format!("{:032x}", item.account))),
                ("unit", n(u64::from(item.unit_id))),
                ("side", s(if item.debit { "debit" } else { "credit" })),
                ("effective_date", day(Some(item.effective_date))),
                ("recorded_at", n(item.recorded_at)),
                ("original", s(item.original.to_string())),
                ("applied", s(item.applied.to_string())),
                ("applied_out", s(item.applied_out.to_string())),
                ("open", s(item.open.to_string())),
                ("applications", n(item.applications.len() as u64)),
            ],
        ));
        for application in &item.applications {
            checks.push(Check::pass(
                "open_item_application",
                "recomputation",
                vec![
                    ("target_entry", s(format!("{:032x}", item.entry))),
                    ("target_ordinal", n(u64::from(item.ordinal))),
                    ("entry", s(format!("{:032x}", application.entry))),
                    ("ordinal", n(u64::from(application.ordinal))),
                    ("amount", s(application.amount.to_string())),
                    ("recorded_at", n(application.recorded_at)),
                    ("live", Json::Bool(application.live)),
                ],
            ));
        }
    }
    checks
}

fn portfolio_checks(report: &crate::report::VerifiedAgingPortfolio) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "aging_portfolio",
        "recomputation",
        vec![
            ("book", h(&report.book_id)),
            ("known_at", n(report.known_at)),
            ("effective_through", day(Some(report.effective_through))),
            (
                "scope",
                s(match &report.scope {
                    crate::report::AgingPortfolioScope::AllPosting => "all-posting",
                    crate::report::AgingPortfolioScope::Selected(_) => "selected",
                }),
            ),
            ("selected_accounts", n(report.accounts.len() as u64)),
            (
                "uncovered_accounts",
                n(report.uncovered_accounts.len() as u64),
            ),
            ("complete", Json::Bool(report.is_complete())),
            ("reconciled", Json::Bool(report.is_reconciled())),
            (
                "complete_and_reconciled",
                Json::Bool(report.is_complete_and_reconciled()),
            ),
            (
                "has_pending_reservations",
                Json::Bool(report.has_pending_reservations()),
            ),
            (
                "buckets",
                Json::List(
                    report
                        .upper_bounds
                        .iter()
                        .map(|value| n(u64::from(*value)))
                        .collect(),
                ),
            ),
            (
                "aging_certificate_digest",
                h(&report.aging_certificate_digest),
            ),
            (
                "control_certificate_digest",
                h(&report.control_certificate_digest),
            ),
            (
                "comparison",
                s("posted debit net minus open debit net, separately per account and native unit"),
            ),
            ("external_subledger", s("not judged")),
        ],
    )];
    for account in &report.accounts {
        checks.push(account_check(
            "aging_portfolio_selected_account",
            &account.account,
        ));
        for row in &account.rows {
            checks.push(Check::pass(
                "aging_portfolio_row",
                "recomputation",
                vec![
                    ("account", s(format!("{:032x}", account.account.account))),
                    ("unit", n(u64::from(row.unit_id))),
                    ("posted_debits", s(row.posted_debits.to_string())),
                    ("posted_credits", s(row.posted_credits.to_string())),
                    ("pending_debits", s(row.pending_debits.to_string())),
                    ("pending_credits", s(row.pending_credits.to_string())),
                    ("open_debits", s(row.open_debits.to_string())),
                    ("open_credits", s(row.open_credits.to_string())),
                    ("open_item_count", n(row.open_item_count)),
                    ("posted_net", s(row.posted_net.to_string())),
                    ("open_net", s(row.open_net.to_string())),
                    ("difference", s(row.difference.to_string())),
                    ("reconciled", Json::Bool(row.difference == 0)),
                ],
            ));
        }
    }
    for account in &report.uncovered_accounts {
        checks.push(account_check("aging_portfolio_uncovered_account", account));
    }
    checks
}

fn reconciliation_checks(report: &crate::report::VerifiedAgingReconciliation) -> Vec<Check> {
    let mut checks = vec![
        Check::pass(
            "aging_reconciliation",
            "recomputation",
            vec![
                ("book", h(&report.book_id)),
                ("known_at", n(report.known_at)),
                ("effective_through", day(Some(report.effective_through))),
                ("account", s(format!("{:032x}", report.account.account))),
                ("reconciled", Json::Bool(report.is_reconciled())),
                ("units", n(report.rows.len() as u64)),
                (
                    "aging_certificate_digest",
                    h(&report.aging_certificate_digest),
                ),
                (
                    "control_certificate_digest",
                    h(&report.control_certificate_digest),
                ),
                (
                    "scope",
                    s("selected-account consistency at one recorded prefix and effective cutoff"),
                ),
                (
                    "comparison",
                    s("posted debit net minus open debit net, separately per native unit"),
                ),
                (
                    "pending",
                    s("reported separately; excluded from the comparison"),
                ),
                ("external_subledger", s("not judged")),
            ],
        ),
        account_check("aging_reconciliation_account", &report.account),
    ];
    for row in &report.rows {
        checks.push(Check::pass(
            "aging_reconciliation_row",
            "recomputation",
            vec![
                ("account", s(format!("{:032x}", report.account.account))),
                ("unit", n(u64::from(row.unit_id))),
                ("posted_debits", s(row.posted_debits.to_string())),
                ("posted_credits", s(row.posted_credits.to_string())),
                ("pending_debits", s(row.pending_debits.to_string())),
                ("pending_credits", s(row.pending_credits.to_string())),
                ("open_debits", s(row.open_debits.to_string())),
                ("open_credits", s(row.open_credits.to_string())),
                ("open_item_count", n(row.open_item_count)),
                ("posted_net", s(row.posted_net.to_string())),
                ("open_net", s(row.open_net.to_string())),
                ("difference", s(row.difference.to_string())),
                ("reconciled", Json::Bool(row.difference == 0)),
            ],
        ));
    }
    checks
}

fn due_date_reconciliation_checks(
    report: &crate::report::VerifiedDueDateAgingReconciliation,
) -> Vec<Check> {
    let mut checks = vec![
        Check::pass(
            "due_date_aging_reconciliation",
            "recomputation",
            vec![
                ("book", h(&report.book_id)),
                ("known_at", n(report.known_at)),
                ("effective_through", day(Some(report.effective_through))),
                ("account", s(format!("{:032x}", report.account.account))),
                ("reconciled", Json::Bool(report.is_reconciled())),
                ("units", n(report.rows.len() as u64)),
                (
                    "aging_certificate_digest",
                    h(&report.aging_certificate_digest),
                ),
                (
                    "control_certificate_digest",
                    h(&report.control_certificate_digest),
                ),
                (
                    "scope",
                    s("selected-account consistency at one recorded prefix and effective cutoff"),
                ),
                (
                    "comparison",
                    s(
                        "posted debit net minus scheduled and unscheduled open debit net, separately per native unit",
                    ),
                ),
                (
                    "open_item_count",
                    s("distinct original entry and leg identities; not installment parts"),
                ),
                (
                    "pending",
                    s("reported separately; excluded from the comparison"),
                ),
                ("external_subledger", s("not judged")),
            ],
        ),
        account_check("due_date_aging_reconciliation_account", &report.account),
    ];
    for row in &report.rows {
        checks.push(Check::pass(
            "due_date_aging_reconciliation_row",
            "recomputation",
            vec![
                ("account", s(format!("{:032x}", report.account.account))),
                ("unit", n(u64::from(row.unit_id))),
                ("posted_debits", s(row.posted_debits.to_string())),
                ("posted_credits", s(row.posted_credits.to_string())),
                ("pending_debits", s(row.pending_debits.to_string())),
                ("pending_credits", s(row.pending_credits.to_string())),
                ("open_debits", s(row.open_debits.to_string())),
                ("open_credits", s(row.open_credits.to_string())),
                ("open_item_count", n(row.open_item_count)),
                ("posted_net", s(row.posted_net.to_string())),
                ("open_net", s(row.open_net.to_string())),
                ("difference", s(row.difference.to_string())),
                ("reconciled", Json::Bool(row.difference == 0)),
            ],
        ));
    }
    checks
}

fn lots_checks(report: &crate::report::VerifiedLots) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "lots_parameters",
        "authenticated_parameters",
        vec![
            ("book", h(&report.book_id)),
            ("known_at", n(report.known_at)),
            ("effective_through", day(report.effective_through)),
            ("account", s(format!("{:032x}", report.account))),
            ("account_code", s(&report.account_code)),
            ("account_name", s(&report.account_name)),
            ("base_unit", n(u64::from(report.base_unit))),
            ("base_unit_source", s("recipient_expectation")),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            ("lots", n(report.lots.len() as u64)),
            (
                "reliefs",
                n(report
                    .lots
                    .iter()
                    .map(|lot| lot.relieves.len() as u64)
                    .sum()),
            ),
            (
                "selection",
                s(
                    "complete account history; effective cutoff before settlement and reversal netting",
                ),
            ),
            (
                "acquisition_pairing",
                s(if report.dimensioned {
                    "quantity and base-cost debits paired by ordinal within each complete dimension set"
                } else {
                    "one native quantity debit and one base-cost debit per acquisition"
                }),
            ),
            ("cost_flow_law_admission", s("not_judged")),
            ("book_genesis", s("not_judged")),
            (
                "producer_authorization",
                s("not_judged; saved capability bytes grant no current authority"),
            ),
        ],
    )];
    if report.dimensioned {
        checks[0].detail.push(("dimensioned", Json::Bool(true)));
        checks[0]
            .detail
            .push(("dimension_partition", s("exact_complete_set")));
    }
    for lot in &report.lots {
        let mut row = Check::pass(
            "lot_row",
            "recomputation",
            vec![
                ("entry", s(format!("{:032x}", lot.entry))),
                ("entry_digest", h(&lot.entry_digest)),
                ("quantity_ordinal", n(u64::from(lot.qty_ordinal))),
                ("cost_ordinal", n(u64::from(lot.cost_ordinal))),
                ("account", s(format!("{:032x}", lot.account))),
                ("side", s(if lot.debit { "debit" } else { "credit" })),
                ("effective_date", day(Some(lot.effective_date))),
                ("recorded_at", n(lot.recorded_at)),
                ("quantity_unit", n(u64::from(lot.original_quantity.unit))),
                (
                    "original_quantity",
                    s(lot.original_quantity.mantissa.to_string()),
                ),
                (
                    "relieved_quantity",
                    s(lot.relieved_quantity.mantissa.to_string()),
                ),
                ("open_quantity", s(lot.open_quantity.mantissa.to_string())),
                ("cost_unit", n(u64::from(lot.original_cost.unit))),
                ("original_cost", s(lot.original_cost.mantissa.to_string())),
                ("relieved_cost", s(lot.relieved_cost.mantissa.to_string())),
                ("open_cost", s(lot.open_cost.mantissa.to_string())),
                ("reliefs", n(lot.relieves.len() as u64)),
            ],
        );
        if report.dimensioned {
            row.detail.push((
                "dimensions",
                Json::List(
                    lot.dimensions
                        .iter()
                        .map(|(kind, value)| {
                            Json::Obj(vec![
                                ("kind", n(u64::from(*kind))),
                                ("value", s(format!("{value:032x}"))),
                            ])
                        })
                        .collect(),
                ),
            ));
        }
        checks.push(row);
        for relief in &lot.relieves {
            checks.push(Check::pass(
                "lot_relief",
                "recomputation",
                vec![
                    ("acquisition_entry", s(format!("{:032x}", lot.entry))),
                    (
                        "disposal_entry",
                        s(format!("{:032x}", relief.disposal_entry)),
                    ),
                    (
                        "quantity_ordinal",
                        relief
                            .qty_ordinal
                            .map_or(Json::Null, |ordinal| n(u64::from(ordinal))),
                    ),
                    (
                        "cost_ordinal",
                        relief
                            .cost_ordinal
                            .map_or(Json::Null, |ordinal| n(u64::from(ordinal))),
                    ),
                    ("quantity_unit", n(u64::from(relief.quantity.unit))),
                    ("quantity", s(relief.quantity.mantissa.to_string())),
                    ("cost_unit", n(u64::from(relief.cost.unit))),
                    ("cost", s(relief.cost.mantissa.to_string())),
                    ("recorded_at", n(relief.recorded_at)),
                    ("live", Json::Bool(relief.live)),
                ],
            ));
        }
    }
    checks
}

fn aging_checks(report: &crate::report::VerifiedAging) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "aging_parameters",
        "authenticated_parameters",
        vec![
            ("book", h(&report.book_id)),
            ("known_at", n(report.known_at)),
            ("effective_through", day(Some(report.effective_through))),
            (
                "account_filter",
                report
                    .account_filter
                    .map_or(Json::Null, |id| s(format!("{id:032x}"))),
            ),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            (
                "age_basis",
                s("civil days since effective date; no contractual due date inferred"),
            ),
            (
                "selection",
                s("effective cutoff before settlement and reversal netting"),
            ),
            (
                "amount_basis",
                s("native units; separate debit and credit totals"),
            ),
            (
                "producer_authorization",
                s("not judged; saved capability bytes grant no current authority"),
            ),
        ],
    )];
    for (index, band) in report.bands.iter().enumerate() {
        checks.push(Check::pass(
            "aging_band",
            "recomputation",
            vec![
                ("bucket", n(index as u64)),
                ("lower_inclusive", n(band.lower_inclusive)),
                (
                    "upper_inclusive",
                    band.upper_inclusive.map_or(Json::Null, n),
                ),
            ],
        ));
    }
    for aged in &report.items {
        let item = &aged.item;
        checks.push(Check::pass(
            "aging_item",
            "recomputation",
            vec![
                ("entry", s(format!("{:032x}", item.entry))),
                ("ordinal", n(u64::from(item.ordinal))),
                ("account", s(format!("{:032x}", item.account))),
                ("unit", n(u64::from(item.unit_id))),
                ("side", s(if item.debit { "debit" } else { "credit" })),
                ("effective_date", day(Some(item.effective_date))),
                ("recorded_at", n(item.recorded_at)),
                ("original", s(item.original.to_string())),
                ("applied", s(item.applied.to_string())),
                ("applied_out", s(item.applied_out.to_string())),
                ("open", s(item.open.to_string())),
                ("age_days", n(aged.age_days)),
                ("bucket", n(aged.bucket as u64)),
                ("applications", n(item.applications.len() as u64)),
            ],
        ));
        for application in &item.applications {
            checks.push(Check::pass(
                "aging_application",
                "recomputation",
                vec![
                    ("target_entry", s(format!("{:032x}", item.entry))),
                    ("target_ordinal", n(u64::from(item.ordinal))),
                    ("entry", s(format!("{:032x}", application.entry))),
                    ("ordinal", n(u64::from(application.ordinal))),
                    ("amount", s(application.amount.to_string())),
                    ("recorded_at", n(application.recorded_at)),
                    ("live", Json::Bool(application.live)),
                ],
            ));
        }
    }
    for cell in &report.cells {
        checks.push(Check::pass(
            "aging_cell",
            "recomputation",
            vec![
                ("account", s(format!("{:032x}", cell.account))),
                ("unit", n(u64::from(cell.unit_id))),
                ("bucket", n(cell.bucket as u64)),
                ("debits", s(cell.amounts.debits.to_string())),
                ("credits", s(cell.amounts.credits.to_string())),
                ("item_count", n(cell.amounts.item_count)),
            ],
        ));
    }
    for total in &report.totals {
        checks.push(Check::pass(
            "aging_total",
            "recomputation",
            vec![
                ("account", s(format!("{:032x}", total.account))),
                ("unit", n(u64::from(total.unit_id))),
                ("debits", s(total.amounts.debits.to_string())),
                ("credits", s(total.amounts.credits.to_string())),
                ("item_count", n(total.amounts.item_count)),
            ],
        ));
    }
    checks
}

fn due_date_aging_checks(report: &crate::report::VerifiedDueDateAging) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "due_date_aging_parameters",
        "authenticated_parameters",
        vec![
            ("book", h(&report.book_id)),
            ("known_at", n(report.known_at)),
            ("effective_through", day(Some(report.effective_through))),
            (
                "account_filter",
                report
                    .account_filter
                    .map_or(Json::Null, |id| s(format!("{id:032x}"))),
            ),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            (
                "age_basis",
                s("civil days past journaled contractual due dates"),
            ),
            (
                "settlement_order",
                s("earliest contractual installment first"),
            ),
            (
                "missing_terms",
                s("explicitly unscheduled; no inferred maturity"),
            ),
            (
                "economic_truth",
                s("not judged; the journal authenticates the recorded terms"),
            ),
        ],
    )];
    for (index, band) in report.bands.iter().enumerate() {
        checks.push(Check::pass(
            "due_date_aging_band",
            "recomputation",
            vec![
                ("bucket", n(index as u64)),
                ("lower_inclusive", n(band.lower_inclusive)),
                (
                    "upper_inclusive",
                    band.upper_inclusive.map_or(Json::Null, n),
                ),
            ],
        ));
    }
    for row in &report.items {
        let item = &row.item;
        checks.push(Check::pass(
            "due_date_aging_item",
            "recomputation",
            vec![
                ("entry", s(format!("{:032x}", item.entry))),
                ("ordinal", n(u64::from(item.ordinal))),
                ("account", s(format!("{:032x}", item.account))),
                ("unit", n(u64::from(item.unit_id))),
                ("side", s(if item.debit { "debit" } else { "credit" })),
                ("effective_date", day(Some(item.effective_date))),
                ("recorded_at", n(item.recorded_at)),
                ("original", s(item.original.to_string())),
                ("applied", s(item.applied.to_string())),
                ("applied_out", s(item.applied_out.to_string())),
                ("item_open", s(item.open.to_string())),
                ("due_date", day(Some(row.due_date))),
                ("open", s(row.open.to_string())),
                ("days_past_due", n(row.days_past_due)),
                ("bucket", n(row.bucket as u64)),
            ],
        ));
    }
    for row in &report.unscheduled {
        let item = &row.item;
        let (reason, reason_code) = match row.reason {
            crate::report::VerifiedUnscheduled::NoTerms => ("no_terms", Json::Null),
            crate::report::VerifiedUnscheduled::MissingMaturity => ("missing_maturity", Json::Null),
            crate::report::VerifiedUnscheduled::Disputed { reason_code } => {
                ("disputed", n(u64::from(reason_code)))
            }
        };
        checks.push(Check::pass(
            "due_date_aging_unscheduled",
            "recomputation",
            vec![
                ("entry", s(format!("{:032x}", item.entry))),
                ("ordinal", n(u64::from(item.ordinal))),
                ("account", s(format!("{:032x}", item.account))),
                ("unit", n(u64::from(item.unit_id))),
                ("side", s(if item.debit { "debit" } else { "credit" })),
                ("open", s(item.open.to_string())),
                ("reason", s(reason)),
                ("reason_code", reason_code),
            ],
        ));
    }
    // A scheduled item may contribute several installments; emit its history
    // once, identified by the immutable original entry/ordinal.
    let mut shown = std::collections::BTreeSet::new();
    for item in report
        .items
        .iter()
        .map(|row| &row.item)
        .chain(report.unscheduled.iter().map(|row| &row.item))
    {
        if !shown.insert((item.entry, item.ordinal)) {
            continue;
        }
        for application in &item.applications {
            checks.push(Check::pass(
                "due_date_aging_application",
                "recomputation",
                vec![
                    ("target_entry", s(format!("{:032x}", item.entry))),
                    ("target_ordinal", n(u64::from(item.ordinal))),
                    ("entry", s(format!("{:032x}", application.entry))),
                    ("ordinal", n(u64::from(application.ordinal))),
                    ("amount", s(application.amount.to_string())),
                    ("recorded_at", n(application.recorded_at)),
                    ("live", Json::Bool(application.live)),
                ],
            ));
        }
    }
    for cell in &report.cells {
        checks.push(Check::pass(
            "due_date_aging_cell",
            "recomputation",
            vec![
                ("account", s(format!("{:032x}", cell.account))),
                ("unit", n(u64::from(cell.unit_id))),
                ("bucket", n(cell.bucket as u64)),
                ("debits", s(cell.amounts.debits.to_string())),
                ("credits", s(cell.amounts.credits.to_string())),
                ("item_count", n(cell.amounts.item_count)),
            ],
        ));
    }
    for (name, totals) in [
        ("due_date_aging_total", &report.totals),
        (
            "due_date_aging_unscheduled_total",
            &report.unscheduled_totals,
        ),
    ] {
        for total in totals {
            checks.push(Check::pass(
                name,
                "recomputation",
                vec![
                    ("account", s(format!("{:032x}", total.account))),
                    ("unit", n(u64::from(total.unit_id))),
                    ("debits", s(total.amounts.debits.to_string())),
                    ("credits", s(total.amounts.credits.to_string())),
                    ("item_count", n(total.amounts.item_count)),
                ],
            ));
        }
    }
    checks
}

fn consolidation_checks(report: &crate::report::VerifiedConsolidation) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "consolidation_basis",
        "recomputation",
        vec![
            ("book", h(&report.book_id)),
            ("branch", h(&report.branch_id)),
            ("known_at", n(report.known_at)),
            ("period", s(&report.period)),
            ("effective_through", day(Some(report.effective_through))),
            (
                "base_unit",
                report
                    .base_unit
                    .map_or(Json::Null, |unit| n(u64::from(unit))),
            ),
            (
                "valuation_basis",
                s(if report.base_unit.is_some() {
                    "retained-base-amounts"
                } else {
                    "native-units"
                }),
            ),
            ("rounding_law", s(report.rounding_law)),
            ("run_digest", h(&report.run_digest)),
            ("book_parameters_source", s(report.book_parameters_source)),
            (
                "ownership_and_roles",
                s("authenticated historical journal controls"),
            ),
            (
                "method",
                s("one-book cost investment elimination and direct noncontrolling interests"),
            ),
            ("genesis_registration", s("not_judged")),
            ("registry_activation", s("not_judged")),
            ("economic_truth", s("not_judged")),
        ],
    )];
    for member in &report.members {
        checks.push(Check::pass(
            "consolidation_member",
            "recomputation",
            vec![
                ("entity", s(&member.code)),
                ("name", s(&member.name)),
                ("parent", member.parent.as_ref().map_or(Json::Null, s)),
                (
                    "ownership_bps",
                    member
                        .ownership_bps
                        .map_or(Json::Null, |value| n(u64::from(value))),
                ),
            ],
        ));
    }
    for (column, eliminations) in [
        ("stock", &report.eliminations),
        ("income", &report.income_eliminations),
    ] {
        for elimination in eliminations {
            checks.push(Check::pass(
                "consolidation_elimination",
                "recomputation",
                vec![
                    ("column", s(column)),
                    ("code", s(&elimination.code)),
                    ("description", s(&elimination.description)),
                    ("unit", n(u64::from(elimination.unit_id))),
                    ("legs", n(elimination.legs.len() as u64)),
                ],
            ));
            for leg in &elimination.legs {
                checks.push(Check::pass(
                    "consolidation_elimination_leg",
                    "recomputation",
                    vec![
                        ("column", s(column)),
                        ("code", s(&elimination.code)),
                        ("entity", h(&leg.entity_id)),
                        ("account", s(format!("{:032x}", leg.account_id))),
                        ("unit", n(u64::from(leg.unit_id))),
                        ("debits", amount(leg.debits)),
                        ("credits", amount(leg.credits)),
                    ],
                ));
            }
        }
    }
    for equity in &report.equity_reconciliations {
        checks.push(Check::pass(
            "consolidation_equity_reconciliation",
            "recomputation",
            vec![
                ("unit", n(u64::from(equity.unit_id))),
                ("parent_total_equity", amount(equity.parent_total_equity)),
                (
                    "subsidiaries_total_equity",
                    amount(equity.subsidiaries_total_equity),
                ),
                ("equity_eliminations", amount(equity.equity_eliminations)),
                (
                    "noncontrolling_interest_equity",
                    amount(equity.non_controlling_interest_equity),
                ),
                (
                    "controlling_interest_equity",
                    amount(equity.controlling_interest_equity),
                ),
                (
                    "consolidated_total_equity",
                    amount(equity.consolidated_total_equity),
                ),
            ],
        ));
    }
    checks
}

fn regulatory_schedule_checks(report: &crate::report::VerifiedRegulatorySchedule) -> Vec<Check> {
    vec![Check::pass(
        "regulatory_schedule_recomputation",
        "recomputation",
        vec![
            ("form", s(report.form)),
            ("schedule", s(&report.schedule_code)),
            ("instruction_version", s(&report.instruction_version)),
            ("schedule_digest", h(&report.schedule_digest)),
            ("calculation", s("general_ledger_projection")),
            (
                "definition_binding",
                s("complete schedule and declared inputs bound by the certificate"),
            ),
            (
                "declared_inputs",
                Json::List(
                    report
                        .declared_instrument_inputs
                        .iter()
                        .map(|input| {
                            Json::Obj(vec![
                                ("line", s(&input.line_code)),
                                ("instrument_kind", s(&input.instrument_kind)),
                                ("attribute", s(&input.attribute_name)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "instrument_inputs_read",
                Json::Bool(report.instrument_inputs_read),
            ),
            ("instrument_values", s("not_judged")),
            ("published_regulatory_instructions", s("not_judged")),
            ("regulatory_compliance", s("not_judged")),
        ],
    )]
}

fn custom_activation_checks(
    activation: &crate::report::VerifiedCustomActivation,
    definition_digest: &[u8; 32],
) -> Vec<Check> {
    vec![Check::pass(
        "custom_statement_recomputation",
        "recomputation",
        vec![
            ("definition_digest", h(definition_digest)),
            ("activation", s(format!("{:032x}", activation.activation))),
            ("activated_at", n(activation.activated_at)),
            ("effective_from", day(Some(activation.effective_from))),
            ("reviewed_chart_digest", h(&activation.chart_digest)),
            (
                "definition_binding",
                s("exact definition digest and identity in the authenticated activation control"),
            ),
            (
                "mapping_partition",
                s("complete reviewed chart and every exact report column"),
            ),
            (
                "approval_references",
                n(activation.approval_refs.len() as u64),
            ),
            (
                "approval_admission_verified",
                Json::Bool(activation.approval_admission_verified),
            ),
            (
                "definition_birth_verified",
                Json::Bool(activation.definition_birth_verified),
            ),
            ("approval_row_birth", s("not_judged")),
            ("human_profiles", s("not_judged")),
            ("separation_of_duties", s("not_judged")),
            ("security_policy_admission", s("not_judged")),
            ("registry_activation", s("not_judged")),
        ],
    )]
}

fn custom_statement_checks(report: &crate::report::VerifiedCustomStatement) -> Vec<Check> {
    let mut checks =
        custom_activation_checks(&report.activation, &report.statement.definition_digest);
    if let Some(base_unit) = report.functional_unit {
        checks.push(Check::pass(
            "functional_custom_statement_basis",
            "recomputation",
            vec![
                ("base_unit", n(u64::from(base_unit))),
                ("valuation_basis", s("retained-base-amounts")),
                (
                    "rate_visibility",
                    s("complete authenticated import history at or before first use"),
                ),
                (
                    "book_parameters_source",
                    report.book_parameters_source.map_or(Json::Null, s),
                ),
                ("genesis_registration", s("not_judged")),
                ("external_rate_truth", s("not_judged")),
            ],
        ));
    }
    checks.extend(custom_presentation_checks(report.presented.as_ref()));
    checks
}

fn custom_presentation_checks(
    presented: Option<&crate::report::VerifiedPresentedStatement>,
) -> Vec<Check> {
    let mut checks = Vec::new();
    if let Some(presented) = presented {
        checks.push(Check::pass(
            "custom_statement_presentation",
            "recomputation",
            vec![
                ("rounding_law", n(u64::from(presented.rounding_law))),
                (
                    "scale_reduction_digits",
                    n(u64::from(presented.scale_reduction_digits)),
                ),
                ("divisor", amount(presented.divisor)),
                (
                    "rounding_errors",
                    s("presented mantissas times the declared divisor minus exact mantissas"),
                ),
            ],
        ));
        for line in &presented.lines {
            checks.push(Check::pass(
                "custom_statement_presented_line",
                "recomputation",
                vec![
                    ("code", s(&line.code)),
                    ("label", s(&line.label)),
                    ("unit", n(u64::from(line.unit))),
                    (
                        "exact_amounts",
                        Json::List(line.exact_amounts.iter().copied().map(amount).collect()),
                    ),
                    (
                        "presented_amounts",
                        Json::List(line.presented_amounts.iter().copied().map(amount).collect()),
                    ),
                    (
                        "rounding_errors",
                        Json::List(line.rounding_errors.iter().copied().map(amount).collect()),
                    ),
                    ("is_residual_line", Json::Bool(line.is_residual_line)),
                ],
            ));
        }
    }
    checks
}

fn functional_statement_checks(report: &crate::report::VerifiedFunctionalStatement) -> Vec<Check> {
    vec![Check::pass(
        "functional_statement_basis",
        "recomputation",
        vec![
            ("base_unit", n(u64::from(report.base_unit))),
            ("valuation_basis", s("retained-base-amounts")),
            (
                "valuation_laws",
                s(
                    "original SpotClose/PeriodAverage/SettlementCarryingBasis v1; exact inherited reversals",
                ),
            ),
            (
                "rounding",
                s(
                    "HalfEven; deterministic per-entity/unit residual; remaining carrying relief and exact final remainder",
                ),
            ),
            (
                "rate_visibility",
                s("complete signed ImportReceipt history through first use"),
            ),
            ("book_parameters_source", s(report.book_parameters_source)),
            ("genesis_registration", s("not_judged")),
            ("registry_activation", s("not_judged")),
            ("external_rate_truth", s("not_judged")),
        ],
    )]
}

fn functional_checks(report: &crate::report::VerifiedFunctionalTrialBalance) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "functional_basis",
        "recomputation",
        vec![
            ("base_unit", n(u64::from(report.base_unit))),
            ("effective_through", day(report.effective_through)),
            ("activity", Json::Bool(report.activity)),
            ("entries", n(report.entries)),
            ("watermark", report.watermark.map_or(Json::Null, n)),
            ("fold_digest", h(&report.fold_digest)),
            (
                "valuation_laws",
                s(
                    "original SpotClose/PeriodAverage/SettlementCarryingBasis v1; exact inherited reversals",
                ),
            ),
            (
                "rounding",
                s(
                    "HalfEven; deterministic per-entity/unit residual; remaining carrying relief and exact final remainder",
                ),
            ),
            (
                "rate_visibility",
                s("complete signed ImportReceipt history through first use"),
            ),
            ("book_parameters_source", s(report.book_parameters_source)),
            ("genesis_registration", s("not_judged")),
            ("registry_activation", s("not_judged")),
            ("external_rate_truth", s("not_judged")),
        ],
    )];
    for (column, cells) in [("posted", &report.cells), ("pending", &report.pending)] {
        for cell in cells {
            let account = &report.accounts[&cell.account];
            checks.push(Check::pass(
                "functional_trial_balance_cell",
                "recomputation",
                vec![
                    ("column", s(column)),
                    ("account", s(format!("{:032x}", cell.account))),
                    ("code", s(&account.code)),
                    ("name", s(&account.name)),
                    ("account_type", n(u64::from(account.account_type))),
                    ("account_created_at", n(account.created_at)),
                    ("unit", n(u64::from(cell.unit_id))),
                    ("entity", cell.entity.as_ref().map_or(Json::Null, s)),
                    ("debits", amount(cell.debits)),
                    ("credits", amount(cell.credits)),
                    ("entry_count", n(cell.entry_count)),
                ],
            ));
        }
    }
    checks
}

fn equity_diff_checks(report: &crate::report::VerifiedEquityRollForwardDiff) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "equity_diff_parameters",
        "recomputation",
        vec![
            ("book", h(&report.before.book_id)),
            ("before", n(report.before.known_at)),
            ("after", n(report.after.known_at)),
            ("label", s(&report.before.label)),
            ("effective_from", day(Some(report.before.effective_from))),
            (
                "effective_through",
                day(Some(report.before.effective_through)),
            ),
            ("before_source_digest", h(&report.before_digest)),
            ("after_source_digest", h(&report.after_digest)),
            ("independent_request_matched", Json::Bool(true)),
            (
                "source_digest_basis",
                s("complete original v2 equity report, including movement and case citations"),
            ),
            ("economic_treatment_verified", Json::Bool(false)),
            ("approval_admission_verified", Json::Bool(false)),
        ],
    )];
    for unit in &report.units {
        for line in &unit.lines {
            checks.push(Check::pass(
                "equity_diff_line",
                "recomputation",
                vec![
                    ("unit", n(u64::from(unit.unit_id))),
                    ("code", s(line.code)),
                    ("before", amount(line.before)),
                    ("after", amount(line.after)),
                    ("delta", amount(line.delta)),
                ],
            ));
        }
    }
    for (side, source) in [("before", &report.before), ("after", &report.after)] {
        for mut check in equity_checks(source) {
            check.detail.insert(0, ("comparison_side", s(side)));
            checks.push(check);
        }
    }
    checks
}

fn equity_checks(report: &crate::report::VerifiedEquityRollForward) -> Vec<Check> {
    let accounts =
        |ids: &[u128]| Json::List(ids.iter().map(|id| s(format!("{id:032x}"))).collect());
    let mut checks = vec![Check::pass(
        "equity_parameters",
        "authenticated_parameters",
        vec![
            ("book", h(&report.book_id)),
            ("known_at", n(report.known_at)),
            ("format_version", n(u64::from(report.format_version))),
            ("label", s(&report.label)),
            ("effective_from", day(Some(report.effective_from))),
            ("effective_through", day(Some(report.effective_through))),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            ("issuance_accounts", accounts(&report.issuance_accounts)),
            (
                "distribution_accounts",
                accounts(&report.distribution_accounts),
            ),
            ("amount_basis", s("native units; credit minus debit")),
            (
                "classification_basis",
                s(
                    "authenticated owner roles and recorded entry classes; v2 separates prior-period adjustments and cites their recorded case and period; economic treatment and approval not judged",
                ),
            ),
        ],
    )];
    for account in &report.accounts {
        checks.push(Check::pass(
            "equity_account",
            "authenticated_metadata",
            vec![
                ("account", s(format!("{:032x}", account.id))),
                ("code", s(&account.code)),
                ("name", s(&account.name)),
                ("account_type", n(u64::from(account.account_type))),
                ("is_leaf", Json::Bool(account.is_leaf)),
            ],
        ));
    }
    for unit in &report.units {
        checks.push(Check::pass(
            "equity_unit",
            "recomputation",
            vec![
                ("unit", n(u64::from(unit.unit_id))),
                (
                    "opening_contributed_equity",
                    amount(unit.opening_contributed_equity),
                ),
                (
                    "opening_unclosed_earnings",
                    amount(unit.opening_unclosed_earnings),
                ),
                ("opening_total_equity", amount(unit.opening_total_equity)),
                (
                    "prior_period_adjustments",
                    amount(unit.prior_period_adjustments),
                ),
                (
                    "opening_equity_as_adjusted",
                    amount(unit.opening_equity_as_adjusted),
                ),
                ("net_income", amount(unit.net_income)),
                ("issuances", amount(unit.issuances)),
                ("distributions", amount(unit.distributions)),
                (
                    "other_equity_movements",
                    amount(unit.other_equity_movements),
                ),
                ("closing_transfers_net", amount(unit.closing_transfers_net)),
                ("net_equity_change", amount(unit.net_equity_change)),
                (
                    "closing_contributed_equity",
                    amount(unit.closing_contributed_equity),
                ),
                (
                    "closing_unclosed_earnings",
                    amount(unit.closing_unclosed_earnings),
                ),
                ("closing_total_equity", amount(unit.closing_total_equity)),
                (
                    "equity_tie_out_residual",
                    amount(unit.equity_tie_out_residual),
                ),
            ],
        ));
    }
    for movement in &report.movements {
        checks.push(Check::pass(
            "equity_movement",
            "recomputation",
            vec![
                ("entry_digest", h(&movement.entry_digest)),
                ("leg_index", n(u64::from(movement.leg_index))),
                ("recorded_seq", n(movement.recorded_seq)),
                ("effective_day", day(Some(movement.effective_day))),
                ("class", n(u64::from(movement.class))),
                ("kind", s(movement.kind.name())),
                (
                    "case_ordinal",
                    movement
                        .case_ordinal
                        .map_or(Json::Null, |case| n(u64::from(case))),
                ),
                (
                    "relates_to",
                    movement
                        .relates_to
                        .as_ref()
                        .map_or(Json::Null, |(calendar, period)| {
                            Json::Obj(vec![("calendar", s(calendar)), ("code", s(period))])
                        }),
                ),
                ("account", s(format!("{:032x}", movement.account_id))),
                ("unit", n(u64::from(movement.unit_id))),
                ("debits", amount(movement.debits)),
                ("credits", amount(movement.credits)),
            ],
        ));
    }
    checks
}

fn roll_forward_checks(report: &crate::report::VerifiedRollForward) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "roll_forward_parameters",
        "authenticated_parameters",
        vec![
            ("book", h(&report.book_id)),
            ("known_at", n(report.known_at)),
            ("label", s(&report.label)),
            ("effective_from", day(Some(report.effective_from))),
            ("effective_through", day(Some(report.effective_through))),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            (
                "units",
                Json::List(
                    report
                        .units
                        .iter()
                        .map(|&unit| n(u64::from(unit)))
                        .collect(),
                ),
            ),
            ("amount_basis", s("native units; debit minus credit")),
            (
                "classification_basis",
                s(
                    "recorded entry class, numeric supersession reasons and Rule-origin version; rule execution not judged",
                ),
            ),
        ],
    )];
    for account in &report.accounts {
        checks.push(Check::pass(
            "roll_forward_account",
            "authenticated_metadata",
            vec![
                ("account", s(format!("{:032x}", account.id))),
                ("code", s(&account.code)),
                ("name", s(&account.name)),
                ("account_type", n(u64::from(account.account_type))),
                ("is_leaf", Json::Bool(account.is_leaf)),
            ],
        ));
    }
    for (index, bucket) in report.buckets.iter().enumerate() {
        checks.push(Check::pass(
            "roll_forward_bucket",
            "recomputation",
            vec![
                ("bucket", n(index as u64)),
                ("class", n(u64::from(bucket.class))),
                ("reason_code", s(&bucket.reason_code)),
                (
                    "rule_digest",
                    bucket
                        .rule_digest
                        .as_ref()
                        .map_or(Json::Null, |digest| h(digest)),
                ),
            ],
        ));
    }
    for row in &report.rows {
        checks.push(Check::pass(
            "roll_forward_row",
            "recomputation",
            vec![
                ("account", s(format!("{:032x}", row.account_id))),
                ("unit", n(u64::from(row.unit_id))),
                ("opening", amount(row.opening)),
                (
                    "activity",
                    Json::List(row.activity.iter().copied().map(amount).collect()),
                ),
                ("net_change", amount(row.net_change)),
                ("closing", amount(row.closing)),
            ],
        ));
    }
    for movement in &report.movements {
        checks.push(Check::pass(
            "roll_forward_movement",
            "recomputation",
            vec![
                ("entry_digest", h(&movement.entry_digest)),
                ("leg_index", n(u64::from(movement.leg_index))),
                ("recorded_seq", n(movement.recorded_seq)),
                ("effective_day", day(Some(movement.effective_day))),
                ("account", s(format!("{:032x}", movement.account_id))),
                ("unit", n(u64::from(movement.unit_id))),
                ("class", n(u64::from(movement.bucket.class))),
                ("reason_code", s(&movement.bucket.reason_code)),
                (
                    "rule_digest",
                    movement
                        .bucket
                        .rule_digest
                        .as_ref()
                        .map_or(Json::Null, |digest| h(digest)),
                ),
                ("debits", amount(movement.debits)),
                ("credits", amount(movement.credits)),
            ],
        ));
    }
    checks
}

fn general_ledger_checks(detail: &crate::report::VerifiedGeneralLedgerDetail) -> Vec<Check> {
    let ledger = &detail.ledger;
    let accounts: std::collections::BTreeMap<_, _> = ledger
        .accounts
        .iter()
        .map(|account| (account.id, account))
        .collect();
    let mut checks = vec![Check::pass(
        "general_ledger_detail",
        "recomputation",
        vec![
            ("book", h(&ledger.book_id)),
            ("known_at", n(ledger.known_at)),
            ("label", s(&ledger.label)),
            ("effective_from", day(Some(ledger.effective_from))),
            ("effective_through", day(Some(ledger.effective_through))),
            (
                "source_certificate_digest",
                h(&detail.source_certificate_digest),
            ),
            ("source_output_digest", h(&detail.source_output_digest)),
            ("detail_output_digest", h(&detail.output_digest)),
            ("output_format", s("fa:general-ledger:v1")),
            (
                "output_binding",
                s("deterministic_projection_of_verified_roll_forward"),
            ),
            (
                "running_order",
                s("account_unit_effective_recorded_entry_leg"),
            ),
            ("balance_basis", s("selected_prefix_effective_order")),
            ("sign_convention", s("debit_minus_credit")),
            ("accounting_basis", s("posted_native_units")),
            ("economic_truth", s("not_judged")),
            ("source_document_authenticity", s("not_judged")),
            ("accounts", n(ledger.accounts.len() as u64)),
            ("cells", n(ledger.cells.len() as u64)),
            ("lines", n(ledger.lines.len() as u64)),
            (
                "units",
                Json::List(
                    ledger
                        .units
                        .iter()
                        .map(|&unit| n(u64::from(unit)))
                        .collect(),
                ),
            ),
        ],
    )];
    for (index, cell) in ledger.cells.iter().enumerate() {
        let account = accounts.get(&cell.account_id);
        checks.push(Check::pass(
            "general_ledger_cell",
            "recomputation",
            vec![
                ("cell_index", n(index as u64)),
                ("account_id", s(format!("{:032x}", cell.account_id))),
                (
                    "code",
                    account.map_or(Json::Null, |account| s(&account.code)),
                ),
                (
                    "name",
                    account.map_or(Json::Null, |account| s(&account.name)),
                ),
                (
                    "account_type",
                    account.map_or(Json::Null, |account| n(u64::from(account.account_type))),
                ),
                (
                    "is_leaf",
                    account.map_or(Json::Null, |account| Json::Bool(account.is_leaf)),
                ),
                ("unit_id", n(u64::from(cell.unit_id))),
                ("opening", amount(cell.opening)),
                ("debits", amount(cell.debits)),
                ("credits", amount(cell.credits)),
                ("net_change", amount(cell.net_change)),
                ("closing", amount(cell.closing)),
                ("line_start", n(u64::from(cell.line_start))),
                ("line_end", n(u64::from(cell.line_end))),
            ],
        ));
    }
    for (index, line) in ledger.lines.iter().enumerate() {
        // The projector constructs these indices from the complete verified
        // source; they never come directly from an untrusted detail payload.
        let cell = &ledger.cells[line.cell_index as usize];
        let bucket = &ledger.buckets[line.bucket_index as usize];
        checks.push(Check::pass(
            "general_ledger_line",
            "recomputation",
            vec![
                ("line_index", n(index as u64)),
                ("cell_index", n(u64::from(line.cell_index))),
                ("account_id", s(format!("{:032x}", cell.account_id))),
                ("unit_id", n(u64::from(cell.unit_id))),
                ("entry_digest", h(&line.entry_digest)),
                ("leg_index", n(u64::from(line.leg_index))),
                ("recorded_seq", n(line.recorded_seq)),
                ("effective_day", day(Some(line.effective_day))),
                ("bucket_index", n(u64::from(line.bucket_index))),
                ("class", n(u64::from(bucket.class))),
                ("reason_code", s(&bucket.reason_code)),
                (
                    "rule_digest",
                    bucket
                        .rule_digest
                        .as_ref()
                        .map_or(Json::Null, |digest| h(digest)),
                ),
                ("debits", amount(line.debits)),
                ("credits", amount(line.credits)),
                ("running_balance", amount(line.running_balance)),
            ],
        ));
    }
    checks
}

fn cash_activity(activity: crate::report::CashFlowActivity) -> &'static str {
    use crate::report::CashFlowActivity;
    match activity {
        CashFlowActivity::Operating => "operating",
        CashFlowActivity::Investing => "investing",
        CashFlowActivity::Financing => "financing",
        CashFlowActivity::ExchangeEffect => "exchange_effect",
        CashFlowActivity::InternalTransfer => "internal_transfer",
    }
}

fn cash_basis(basis: crate::report::CashFlowDecisionBasis) -> &'static str {
    use crate::report::CashFlowDecisionBasis;
    match basis {
        CashFlowDecisionBasis::AccountRules => "account_rules",
        CashFlowDecisionBasis::ExplicitOverride => "explicit_override",
        CashFlowDecisionBasis::InternalTransfer => "internal_transfer",
    }
}

fn cash_section(section: crate::report::CashFlowSection) -> Json {
    Json::Obj(vec![
        ("inflows", amount(section.inflows)),
        ("outflows", amount(section.outflows)),
        ("net", amount(section.net)),
    ])
}

fn indirect_cash_flow_checks(report: &crate::report::VerifiedIndirectCashFlow) -> Vec<Check> {
    use crate::report::{AdjustmentCategory, AdjustmentSign, VerifiedCashFlowBasis};
    let (kind, mut source) = match &report.cash {
        VerifiedCashFlowBasis::Explicit(cash) => ("explicit", cash_flow_checks(cash)),
        VerifiedCashFlowBasis::Policy(cash) => ("policy", cash_flow_checks(cash)),
        VerifiedCashFlowBasis::Split(cash) => ("split", split_cash_flow_checks(cash)),
    };
    let mut checks = vec![Check::pass(
        "indirect_cash_flow_parameters",
        "authenticated_parameters",
        vec![
            ("definition", s(&report.definition.name)),
            ("cash_basis", s(kind)),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            (
                "source_scope",
                s("whole-book native earnings and non-cash monetary leaf detail"),
            ),
            ("adjustment_selection", s("not_judged")),
            ("definition_approval", s("not_judged")),
        ],
    )];
    checks.append(&mut source);
    checks.extend(statement_checks(&report.income, "authenticated-registry"));
    for adjustment in &report.definition.adjustments {
        checks.push(Check::pass(
            "indirect_cash_flow_adjustment",
            "authenticated_parameters",
            vec![
                ("entry_digest", h(&adjustment.entry_digest)),
                ("leg_index", n(u64::from(adjustment.leg_index))),
                (
                    "category",
                    s(match adjustment.category {
                        AdjustmentCategory::NonCash => "non_cash",
                        AdjustmentCategory::WorkingCapital => "working_capital",
                        AdjustmentCategory::NonOperating => "non_operating",
                    }),
                ),
                (
                    "sign",
                    s(match adjustment.sign {
                        AdjustmentSign::DebitMinusCredit => "debit_minus_credit",
                        AdjustmentSign::CreditMinusDebit => "credit_minus_debit",
                    }),
                ),
                ("reason", s(&adjustment.reason)),
            ],
        ));
    }
    if let Some(detail) = &report.non_cash_source {
        checks.push(Check::pass(
            "indirect_non_cash_source",
            "recomputation",
            vec![
                ("book", h(&detail.book_id)),
                ("known_at", n(detail.known_at)),
                ("label", s(&detail.label)),
                ("effective_from", day(Some(detail.effective_from))),
                ("effective_through", day(Some(detail.effective_through))),
                (
                    "units",
                    Json::List(detail.units.iter().map(|&u| n(u64::from(u))).collect()),
                ),
            ],
        ));
        for account in &detail.accounts {
            checks.push(Check::pass(
                "indirect_non_cash_account",
                "authenticated_metadata",
                vec![
                    ("account", s(format!("{:032x}", account.id))),
                    ("code", s(&account.code)),
                    ("name", s(&account.name)),
                    ("account_type", n(u64::from(account.account_type))),
                    ("is_leaf", Json::Bool(account.is_leaf)),
                ],
            ));
        }
        for (index, bucket) in detail.buckets.iter().enumerate() {
            checks.push(Check::pass(
                "indirect_non_cash_bucket",
                "recomputation",
                vec![
                    ("bucket", n(index as u64)),
                    ("class", n(u64::from(bucket.class))),
                    ("reason_code", s(&bucket.reason_code)),
                    (
                        "rule_digest",
                        bucket.rule_digest.as_ref().map_or(Json::Null, |d| h(d)),
                    ),
                ],
            ));
        }
        for (index, cell) in detail.cells.iter().enumerate() {
            checks.push(Check::pass(
                "indirect_non_cash_cell",
                "recomputation",
                vec![
                    ("cell", n(index as u64)),
                    ("account", s(format!("{:032x}", cell.account_id))),
                    ("unit", n(u64::from(cell.unit_id))),
                    ("opening", amount(cell.opening)),
                    ("debits", amount(cell.debits)),
                    ("credits", amount(cell.credits)),
                    ("net_change", amount(cell.net_change)),
                    ("closing", amount(cell.closing)),
                    ("line_start", n(u64::from(cell.line_start))),
                    ("line_end", n(u64::from(cell.line_end))),
                ],
            ));
        }
        for line in &detail.lines {
            checks.push(Check::pass(
                "indirect_non_cash_movement",
                "recomputation",
                vec![
                    ("cell", n(u64::from(line.cell_index))),
                    ("entry_digest", h(&line.entry_digest)),
                    ("leg_index", n(u64::from(line.leg_index))),
                    ("recorded_seq", n(line.recorded_seq)),
                    ("effective_day", day(Some(line.effective_day))),
                    ("bucket", n(u64::from(line.bucket_index))),
                    ("debits", amount(line.debits)),
                    ("credits", amount(line.credits)),
                    ("running_balance", amount(line.running_balance)),
                ],
            ));
        }
    }
    for c in &report.contributions {
        checks.push(Check::pass(
            "indirect_cash_flow_contribution",
            "recomputation",
            vec![
                ("entry_digest", h(&c.entry_digest)),
                ("leg_index", n(u64::from(c.leg_index))),
                ("account", s(format!("{:032x}", c.account_id))),
                ("unit", n(u64::from(c.unit_id))),
                ("amount", amount(c.amount)),
            ],
        ));
    }
    for unit in &report.units {
        checks.push(Check::pass(
            "indirect_cash_flow_unit",
            "recomputation",
            vec![
                ("unit", n(u64::from(unit.unit_id))),
                ("net_income", amount(unit.net_income)),
                ("non_cash", amount(unit.non_cash)),
                ("working_capital", amount(unit.working_capital)),
                ("non_operating", amount(unit.non_operating)),
                ("operating", amount(unit.operating)),
                ("direct_operating", amount(unit.direct_operating)),
                ("operating_residual", amount(unit.operating_residual)),
                ("opening", amount(unit.opening)),
                ("investing", amount(unit.investing)),
                ("financing", amount(unit.financing)),
                ("exchange_effects", amount(unit.exchange_effects)),
                ("net_change", amount(unit.net_change)),
                ("closing", amount(unit.closing)),
            ],
        ));
    }
    checks
}

fn split_cash_flow_checks(report: &crate::report::VerifiedSplitCashFlow) -> Vec<Check> {
    let ledger = &report.ledger;
    let mut checks = vec![Check::pass(
        "split_cash_flow_parameters",
        "authenticated_parameters",
        vec![
            ("book", h(&ledger.book_id)),
            ("known_at", n(ledger.known_at)),
            ("label", s(&ledger.label)),
            ("definition", s(&report.definition.name)),
            ("effective_from", day(Some(ledger.effective_from))),
            ("effective_through", day(Some(ledger.effective_through))),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            (
                "units",
                Json::List(ledger.units.iter().map(|&u| n(u64::from(u))).collect()),
            ),
            (
                "cash_accounts",
                Json::List(
                    report
                        .definition
                        .cash_accounts
                        .iter()
                        .map(|id| s(format!("{id:032x}")))
                        .collect(),
                ),
            ),
            (
                "amount_basis",
                s("positive portions in the original cash leg's native unit and direction"),
            ),
            (
                "gross_basis",
                s("net only within original entry, native unit and activity section"),
            ),
            (
                "running_balance_basis",
                s("effective-day order, then recorded sequence and original leg citation"),
            ),
            ("economic_classification", s("not_judged")),
            ("cash_equivalence", s("not_judged")),
            ("definition_approval", s("not_judged")),
        ],
    )];
    for account in &ledger.accounts {
        checks.push(Check::pass(
            "split_cash_flow_account",
            "authenticated_metadata",
            vec![
                ("account", s(format!("{:032x}", account.id))),
                ("code", s(&account.code)),
                ("name", s(&account.name)),
                ("account_type", n(u64::from(account.account_type))),
                ("is_leaf", Json::Bool(account.is_leaf)),
            ],
        ));
    }
    for (index, bucket) in ledger.buckets.iter().enumerate() {
        checks.push(Check::pass(
            "split_cash_flow_bucket",
            "recomputation",
            vec![
                ("bucket", n(index as u64)),
                ("class", n(u64::from(bucket.class))),
                ("reason_code", s(&bucket.reason_code)),
                (
                    "rule_digest",
                    bucket
                        .rule_digest
                        .as_ref()
                        .map_or(Json::Null, |digest| h(digest)),
                ),
                ("rule_execution", s("not_judged")),
            ],
        ));
    }
    for (index, cell) in ledger.cells.iter().enumerate() {
        checks.push(Check::pass(
            "split_cash_flow_cell",
            "recomputation",
            vec![
                ("cell", n(index as u64)),
                ("account", s(format!("{:032x}", cell.account_id))),
                ("unit", n(u64::from(cell.unit_id))),
                ("opening", amount(cell.opening)),
                ("debits", amount(cell.debits)),
                ("credits", amount(cell.credits)),
                ("net_change", amount(cell.net_change)),
                ("closing", amount(cell.closing)),
                ("line_start", n(u64::from(cell.line_start))),
                ("line_end", n(u64::from(cell.line_end))),
            ],
        ));
    }
    let splits: std::collections::BTreeMap<_, _> = report
        .definition
        .splits
        .iter()
        .map(|split| ((split.entry_digest, split.leg_index), split))
        .collect();
    for line in &ledger.lines {
        let split = splits.get(&(line.entry_digest, line.leg_index));
        checks.push(Check::pass(
            "split_cash_flow_movement",
            "recomputation",
            vec![
                ("cell", n(u64::from(line.cell_index))),
                ("entry_digest", h(&line.entry_digest)),
                ("leg_index", n(u64::from(line.leg_index))),
                ("recorded_seq", n(line.recorded_seq)),
                ("effective_day", day(Some(line.effective_day))),
                ("bucket", n(u64::from(line.bucket_index))),
                ("debits", amount(line.debits)),
                ("credits", amount(line.credits)),
                ("running_balance", amount(line.running_balance)),
                ("reason", split.map_or(Json::Null, |split| s(&split.reason))),
                (
                    "portions",
                    Json::List(
                        split
                            .into_iter()
                            .flat_map(|split| &split.portions)
                            .map(|portion| {
                                Json::Obj(vec![
                                    ("activity", s(cash_activity(portion.activity))),
                                    ("amount", amount(portion.amount)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ],
        ));
    }
    for unit in &report.units {
        checks.push(Check::pass(
            "split_cash_flow_unit",
            "recomputation",
            vec![
                ("unit", n(u64::from(unit.unit_id))),
                ("opening", amount(unit.opening)),
                ("operating", cash_section(unit.operating)),
                ("investing", cash_section(unit.investing)),
                ("financing", cash_section(unit.financing)),
                ("exchange_effects", cash_section(unit.exchange_effects)),
                ("net_change", amount(unit.net_change)),
                ("closing", amount(unit.closing)),
            ],
        ));
    }
    checks
}

fn cash_flow_checks(report: &crate::report::VerifiedCashFlow) -> Vec<Check> {
    let ledger = &report.ledger;
    let mut checks = vec![Check::pass(
        "cash_flow_parameters",
        "authenticated_parameters",
        vec![
            ("book", h(&ledger.book_id)),
            ("known_at", n(ledger.known_at)),
            ("label", s(&ledger.label)),
            ("definition", s(&report.definition.name)),
            ("effective_from", day(Some(ledger.effective_from))),
            ("effective_through", day(Some(ledger.effective_through))),
            (
                "source_certificate_digest",
                h(&report.source_certificate_digest),
            ),
            (
                "units",
                Json::List(
                    ledger
                        .units
                        .iter()
                        .map(|&unit| n(u64::from(unit)))
                        .collect(),
                ),
            ),
            (
                "cash_accounts",
                Json::List(
                    report
                        .definition
                        .cash_accounts
                        .iter()
                        .map(|id| s(format!("{id:032x}")))
                        .collect(),
                ),
            ),
            (
                "amount_basis",
                s("registered native units; debit minus credit; no cross-unit conversion"),
            ),
            (
                "gross_basis",
                s("net only within original entry, native unit and activity section"),
            ),
            (
                "running_balance_basis",
                s("effective-day order, then recorded sequence and original leg citation"),
            ),
            ("economic_classification", s("not_judged")),
            ("cash_equivalence", s("not_judged")),
            ("definition_approval", s("not_judged")),
        ],
    )];
    for account in &ledger.accounts {
        checks.push(Check::pass(
            "cash_flow_account",
            "authenticated_metadata",
            vec![
                ("account", s(format!("{:032x}", account.id))),
                ("code", s(&account.code)),
                ("name", s(&account.name)),
                ("account_type", n(u64::from(account.account_type))),
                ("is_leaf", Json::Bool(account.is_leaf)),
            ],
        ));
    }
    for (index, bucket) in ledger.buckets.iter().enumerate() {
        checks.push(Check::pass(
            "cash_flow_bucket",
            "recomputation",
            vec![
                ("bucket", n(index as u64)),
                ("class", n(u64::from(bucket.class))),
                ("reason_code", s(&bucket.reason_code)),
                (
                    "rule_digest",
                    bucket
                        .rule_digest
                        .as_ref()
                        .map_or(Json::Null, |digest| h(digest)),
                ),
                ("rule_execution", s("not_judged")),
            ],
        ));
    }
    for (index, cell) in ledger.cells.iter().enumerate() {
        checks.push(Check::pass(
            "cash_flow_cell",
            "recomputation",
            vec![
                ("cell", n(index as u64)),
                ("account", s(format!("{:032x}", cell.account_id))),
                ("unit", n(u64::from(cell.unit_id))),
                ("opening", amount(cell.opening)),
                ("debits", amount(cell.debits)),
                ("credits", amount(cell.credits)),
                ("net_change", amount(cell.net_change)),
                ("closing", amount(cell.closing)),
                ("line_start", n(u64::from(cell.line_start))),
                ("line_end", n(u64::from(cell.line_end))),
            ],
        ));
    }
    let activities: std::collections::BTreeMap<_, _> = report
        .definition
        .assignments
        .iter()
        .map(|assignment| {
            (
                (assignment.entry_digest, assignment.leg_index),
                assignment.activity,
            )
        })
        .collect();
    for line in &ledger.lines {
        checks.push(Check::pass(
            "cash_flow_movement",
            "recomputation",
            vec![
                ("cell", n(u64::from(line.cell_index))),
                ("entry_digest", h(&line.entry_digest)),
                ("leg_index", n(u64::from(line.leg_index))),
                ("recorded_seq", n(line.recorded_seq)),
                ("effective_day", day(Some(line.effective_day))),
                ("bucket", n(u64::from(line.bucket_index))),
                ("debits", amount(line.debits)),
                ("credits", amount(line.credits)),
                ("running_balance", amount(line.running_balance)),
                (
                    "activity",
                    activities
                        .get(&(line.entry_digest, line.leg_index))
                        .map_or(Json::Null, |&activity| s(cash_activity(activity))),
                ),
            ],
        ));
    }
    for unit in &report.units {
        checks.push(Check::pass(
            "cash_flow_unit",
            "recomputation",
            vec![
                ("unit", n(u64::from(unit.unit_id))),
                ("opening", amount(unit.opening)),
                ("operating", cash_section(unit.operating)),
                ("investing", cash_section(unit.investing)),
                ("financing", cash_section(unit.financing)),
                ("exchange_effects", cash_section(unit.exchange_effects)),
                ("net_change", amount(unit.net_change)),
                ("closing", amount(unit.closing)),
            ],
        ));
    }
    if let Some(verified) = &report.policy {
        checks.push(Check::pass(
            "cash_flow_policy",
            "authenticated_parameters",
            vec![
                ("source_certificate_digest", h(&verified.source_certificate_digest)),
                ("name", s(&verified.policy.name)),
                ("cash_accounts", Json::List(verified.policy.cash_accounts.iter().map(|id| s(format!("{id:032x}"))).collect())),
                ("decision_basis", s("every original nonzero counterpart in the same entry and native unit, plus explicit overrides")),
                ("policy_approval", s("not_judged")),
            ],
        ));
        for rule in &verified.policy.account_rules {
            checks.push(Check::pass(
                "cash_flow_rule",
                "authenticated_parameters",
                vec![
                    ("account", s(format!("{:032x}", rule.account_id))),
                    ("activity", s(cash_activity(rule.activity))),
                    ("historical_account", s("existing monetary leaf")),
                ],
            ));
        }
        for assignment in &verified.policy.overrides {
            checks.push(Check::pass(
                "cash_flow_override",
                "authenticated_parameters",
                vec![
                    ("entry_digest", h(&assignment.entry_digest)),
                    ("leg_index", n(u64::from(assignment.leg_index))),
                    ("activity", s(cash_activity(assignment.activity))),
                ],
            ));
        }
        for decision in &verified.decisions {
            checks.push(Check::pass(
                "cash_flow_decision",
                "recomputation",
                vec![
                    ("entry_digest", h(&decision.entry_digest)),
                    ("leg_index", n(u64::from(decision.leg_index))),
                    ("activity", s(cash_activity(decision.activity))),
                    ("basis", s(cash_basis(decision.basis))),
                ],
            ));
        }
    }
    checks
}

fn statement_trace_mode(trace: &crate::report::VerifiedStatementTrace) -> &'static str {
    match (trace.summary.custom.is_some(), trace.summary.valuation) {
        (false, crate::report::StatementDiffValuation::Native) => "statement_trace",
        (true, crate::report::StatementDiffValuation::Native) => "custom_statement_trace",
        (false, crate::report::StatementDiffValuation::Functional { .. }) => {
            "functional_statement_trace"
        }
        (true, crate::report::StatementDiffValuation::Functional { .. }) => {
            "functional_custom_statement_trace"
        }
    }
}

fn statement_trace_checks(
    trace: &crate::report::VerifiedStatementTrace,
    unit_universe_source: &str,
) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "statement_trace_parameters",
        "recomputation",
        vec![
            ("before_known_at", n(trace.summary.before_known_at)),
            ("after_known_at", n(trace.summary.after_known_at)),
            ("publications", n(trace.publications.len() as u64)),
            (
                "coverage",
                s("every consecutive publication, including zero-effect publications"),
            ),
            (
                "attribution",
                s("atomic publication; entry links do not assign per-entry monetary effects"),
            ),
            ("case_approval", s("not_judged")),
            ("statement_issuance", s("not_judged")),
            ("economic_truth", s("not_judged")),
        ],
    )];
    checks.extend(statement_diff_checks(&trace.summary, unit_universe_source));
    if trace.summary.custom.is_some() {
        checks.push(Check::pass(
            "custom_statement_trace_basis",
            "recomputation",
            vec![
                (
                    "selection",
                    s("same original definition, activation, periods, comparatives and presentation at every frontier"),
                ),
                ("deltas", s("exact unrounded statement amounts")),
                (
                    "source_presentations",
                    s("independently recomputed at every consecutive source frontier"),
                ),
                (
                    "source_commitments",
                    s("complete independently reconstructed exact statements"),
                ),
                ("human_activation_admission", s("not_judged")),
            ],
        ));
    }
    if let crate::report::StatementDiffValuation::Functional {
        base_unit,
        book_parameters_source,
    } = trace.summary.valuation
    {
        checks.push(Check::pass(
            "functional_statement_trace_basis",
            "recomputation",
            vec![
                ("base_unit", n(u64::from(base_unit))),
                ("valuation_basis", s("retained-base-amounts")),
                (
                    "historical_rate_closure",
                    s("exact Rate subset at every consecutive source frontier"),
                ),
                (
                    "rate_visibility",
                    s("authenticated import history at or before first use"),
                ),
                ("book_parameters_source", s(book_parameters_source)),
                ("genesis_registration", s("not_judged")),
                ("registry_activation", s("not_judged")),
                ("external_rate_truth", s("not_judged")),
                ("case_admission", s("not_judged")),
            ],
        ));
    }
    for publication in &trace.publications {
        checks.push(Check::pass(
            "statement_trace_publication",
            "recomputation",
            vec![
                ("recorded_at", n(publication.recorded_at)),
                ("before_source_digest", h(&publication.before_source_digest)),
                ("after_source_digest", h(&publication.after_source_digest)),
                ("entries", n(publication.entries.len() as u64)),
                ("line_changes", n(publication.changes.len() as u64)),
                (
                    "mapping_changes",
                    n(publication.mapping_changes.len() as u64),
                ),
                (
                    "unchanged",
                    Json::Bool(
                        publication.changes.is_empty() && publication.mapping_changes.is_empty(),
                    ),
                ),
            ],
        ));
        for entry in &publication.entries {
            checks.push(Check::pass(
                "statement_trace_entry",
                "authenticated_journal",
                vec![
                    ("publication", n(publication.recorded_at)),
                    (
                        "event",
                        s(match entry.event {
                            crate::report::VerifiedStatementEntryEvent::Recorded => "recorded",
                            crate::report::VerifiedStatementEntryEvent::BecameVisible => {
                                "became_visible"
                            }
                        }),
                    ),
                    ("entry", s(format!("{:032x}", entry.entry))),
                    ("digest", h(&entry.digest)),
                    ("class", n(u64::from(entry.class))),
                    ("recorded_at", n(entry.recorded_at)),
                    ("posting_date", day(entry.posting_date)),
                    ("principal", s(format!("{:032x}", entry.principal))),
                    (
                        "migration_run",
                        entry
                            .migration_run
                            .map_or(Json::Null, |run| s(format!("{run:032x}"))),
                    ),
                    (
                        "references",
                        Json::List(
                            entry
                                .references
                                .iter()
                                .map(|(vid, digest)| {
                                    Json::Obj(vec![
                                        ("entry", s(format!("{vid:032x}"))),
                                        ("digest", h(digest)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ],
            ));
        }
        for line in &publication.changes {
            let amounts = |values: &[i128]| {
                Json::List(values.iter().map(|amount| s(amount.to_string())).collect())
            };
            checks.push(Check::pass(
                "statement_trace_line",
                "recomputation",
                vec![
                    ("recorded_at", n(publication.recorded_at)),
                    ("code", s(&line.code)),
                    ("label", s(&line.label)),
                    ("unit", n(u64::from(line.unit))),
                    ("before", amounts(&line.before)),
                    ("after", amounts(&line.after)),
                    ("delta", amounts(&line.delta)),
                ],
            ));
        }
        for change in &publication.mapping_changes {
            let mapping = |value: &crate::report::StatementMapping| {
                Json::Obj(vec![
                    ("account", s(format!("{:032x}", value.account))),
                    ("code", s(&value.code)),
                    ("name", s(&value.name)),
                    ("account_type", n(u64::from(value.account_type))),
                    ("is_leaf", Json::Bool(value.is_leaf)),
                    ("line_code", s(&value.line_code)),
                ])
            };
            checks.push(Check::pass(
                "statement_trace_mapping",
                "recomputation",
                vec![
                    ("recorded_at", n(publication.recorded_at)),
                    ("account", s(format!("{:032x}", change.account))),
                    ("before", change.before.as_ref().map_or(Json::Null, mapping)),
                    ("after", change.after.as_ref().map_or(Json::Null, mapping)),
                ],
            ));
        }
    }
    checks
}

fn statement_diff_mode(comparison: &crate::report::VerifiedStatementDiff) -> &'static str {
    match (comparison.custom.is_some(), comparison.valuation) {
        (false, crate::report::StatementDiffValuation::Native) => "statement_diff",
        (true, crate::report::StatementDiffValuation::Native) => "custom_statement_diff",
        (false, crate::report::StatementDiffValuation::Functional { .. }) => {
            "functional_statement_diff"
        }
        (true, crate::report::StatementDiffValuation::Functional { .. }) => {
            "functional_custom_statement_diff"
        }
    }
}

fn statement_diff_checks(
    comparison: &crate::report::VerifiedStatementDiff,
    unit_universe_source: &str,
) -> Vec<Check> {
    let mut checks = vec![Check::pass(
        "statement_diff_parameters",
        "recomputation",
        vec![
            ("before_known_at", n(comparison.before_known_at)),
            ("after_known_at", n(comparison.after_known_at)),
            ("before_digest", h(&comparison.before_digest)),
            ("after_digest", h(&comparison.after_digest)),
            (
                "mapping_changes",
                n(comparison.mapping_changes.len() as u64),
            ),
            ("case_approval", s("not_judged")),
            ("statement_issuance", s("not_judged")),
            ("economic_truth", s("not_judged")),
        ],
    )];
    if let Some(custom) = &comparison.custom {
        checks.extend(custom_activation_checks(
            &custom.activation,
            &comparison.before.definition_digest,
        ));
        checks.push(Check::pass(
            "custom_statement_diff_basis",
            "recomputation",
            vec![
                (
                    "selection",
                    s("same exact definition, activation, periods, comparatives and presentation"),
                ),
                ("deltas", s("exact unrounded statement amounts")),
                (
                    "source_commitments",
                    s("complete independently reconstructed exact statements"),
                ),
                (
                    "source_presentations",
                    s("independently recomputed at both original frontiers"),
                ),
            ],
        ));
        for (side, presented) in [
            ("before", custom.before_presented.as_ref()),
            ("after", custom.after_presented.as_ref()),
        ] {
            for mut check in custom_presentation_checks(presented) {
                check.detail.insert(0, ("side", s(side)));
                checks.push(check);
            }
        }
    }
    if let crate::report::StatementDiffValuation::Functional {
        base_unit,
        book_parameters_source,
    } = comparison.valuation
    {
        checks.push(Check::pass(
            "functional_statement_diff_basis",
            "recomputation",
            vec![
                ("base_unit", n(u64::from(base_unit))),
                ("valuation_basis", s("retained-base-amounts")),
                (
                    "historical_rate_closure",
                    s("exact Rate documents referenced by authenticated entries at each original frontier"),
                ),
                (
                    "rate_visibility",
                    s("original signed ImportReceipt history through first use at each frontier"),
                ),
                ("book_parameters_source", s(book_parameters_source)),
                ("genesis_registration", s("not_judged")),
                ("registry_activation", s("not_judged")),
                ("external_rate_truth", s("not_judged")),
                ("case_admission", s("not_judged")),
            ],
        ));
    }
    for (side, statement) in [("before", &comparison.before), ("after", &comparison.after)] {
        for mut check in statement_checks(statement, unit_universe_source) {
            check.detail.insert(0, ("side", s(side)));
            checks.push(check);
        }
    }
    for line in &comparison.lines {
        let amounts = |values: &[i128]| {
            Json::List(values.iter().map(|amount| s(amount.to_string())).collect())
        };
        checks.push(Check::pass(
            "statement_diff_line",
            "recomputation",
            vec![
                ("code", s(&line.code)),
                ("label", s(&line.label)),
                ("unit", n(u64::from(line.unit))),
                ("before", amounts(&line.before)),
                ("after", amounts(&line.after)),
                ("delta", amounts(&line.delta)),
            ],
        ));
    }
    for change in &comparison.mapping_changes {
        let mapping = |value: &crate::report::StatementMapping| {
            Json::Obj(vec![
                ("account", s(format!("{:032x}", value.account))),
                ("code", s(&value.code)),
                ("name", s(&value.name)),
                ("account_type", n(u64::from(value.account_type))),
                ("is_leaf", Json::Bool(value.is_leaf)),
                ("line_code", s(&value.line_code)),
            ])
        };
        checks.push(Check::pass(
            "statement_diff_mapping",
            "recomputation",
            vec![
                ("account", s(format!("{:032x}", change.account))),
                ("before", change.before.as_ref().map_or(Json::Null, mapping)),
                ("after", change.after.as_ref().map_or(Json::Null, mapping)),
            ],
        ));
    }
    checks
}

fn statement_checks(
    statement: &crate::report::VerifiedStatement,
    unit_universe_source: &str,
) -> Vec<Check> {
    let authenticated_registry = unit_universe_source == "authenticated-registry";
    let mut checks = vec![Check::pass(
        "statement_parameters",
        if authenticated_registry {
            "authenticated_parameters"
        } else {
            "recipient_selected_units"
        },
        vec![
            ("definition", s(&statement.definition_name)),
            ("definition_digest", h(&statement.definition_digest)),
            ("kind", s(statement.kind)),
            ("unit_universe_source", s(unit_universe_source)),
            (
                "units",
                Json::List(
                    statement
                        .units
                        .iter()
                        .map(|unit| n(u64::from(*unit)))
                        .collect(),
                ),
            ),
            (
                "unit_registration",
                s(if authenticated_registry {
                    "canonical registry closure bound to a trusted certificate pin or signed receipt; journaled activation not verified"
                } else {
                    "not authenticated by the checkpoint prefix"
                }),
            ),
            ("unit_labels", s("not verified")),
            (
                "definition_authority",
                s(if authenticated_registry {
                    "bound to a recipient-selected certificate digest or signed production receipt"
                } else {
                    "report parameter; independent approval is not established"
                }),
            ),
        ],
    )];
    checks.push(Check::pass(
        "statement_definition",
        "recomputation",
        vec![
            ("name", s(&statement.definition_name)),
            ("version", n(u64::from(statement.definition_version))),
            ("definition_digest", h(&statement.definition_digest)),
            ("mapped_accounts", n(statement.mappings.len() as u64)),
        ],
    ));
    for column in &statement.columns {
        checks.push(Check::pass(
            "statement_column",
            "recomputation",
            vec![
                ("label", s(&column.label)),
                (
                    "periods",
                    Json::List(column.periods.iter().map(s).collect()),
                ),
                ("effective_from", day(column.effective_from)),
                ("effective_through", day(Some(column.effective_through))),
            ],
        ));
    }
    for line in &statement.lines {
        checks.push(Check::pass(
            "statement_line",
            "recomputation",
            vec![
                ("code", s(&line.code)),
                ("label", s(&line.label)),
                ("unit", n(u64::from(line.unit))),
                (
                    "amounts",
                    Json::List(
                        line.amounts
                            .iter()
                            .map(|amount| s(amount.to_string()))
                            .collect(),
                    ),
                ),
            ],
        ));
    }
    checks
}

/// The examiner supplies these independently of the package and its receipt.
struct ExtractSelection<'a> {
    account: Option<&'a str>,
    effective_through: String,
    checkpoint: [u8; 32],
}

impl<'a> ExtractSelection<'a> {
    fn from_args(args: &'a Args, command: &str) -> Result<Option<Self>, Usage> {
        let account = args.one("--account");
        match (
            account,
            args.one("--through"),
            args.one("--expect-checkpoint"),
        ) {
            (None, None, None) => Ok(None),
            (_, Some(_), Some(checkpoint)) => Ok(Some(Self {
                account,
                effective_through: crate::bundle::civil(int(args, "--through", command)?),
                checkpoint: identity_hex(checkpoint, "--expect-checkpoint")?,
            })),
            _ => Err(usage(
                format!("{command} selection requires both --through and --expect-checkpoint"),
                "supply the effective day and independently retained checkpoint OID",
            )),
        }
    }

    fn check(&self, report: Option<&AdsReport>, scope: &'static str) -> Check {
        let (verdict, reason) = match report.filter(|report| report.verified()) {
            None => (Verdict::Unrun, Some("the extract package did not verify")),
            Some(report) if report.bundle.manifest.checkpoint_oid != self.checkpoint => (
                Verdict::Fail,
                Some("the signed checkpoint differs from the requested checkpoint"),
            ),
            Some(report) if report.effective_through != self.effective_through => (
                Verdict::Fail,
                Some("the effective cutoff differs from the requested day"),
            ),
            Some(report) if report.account_scope.as_deref() != self.account => (
                Verdict::Fail,
                Some("the account selection differs from the requested scope"),
            ),
            Some(_) => (Verdict::Pass, None),
        };
        Check {
            name: "recipient_selection",
            scope,
            verdict,
            detail: vec![
                ("account_scope", self.account.map_or(Json::Null, s)),
                ("effective_through", s(&self.effective_through)),
                ("checkpoint_oid", h(&self.checkpoint)),
            ],
            reason: reason.map(str::to_owned),
        }
    }
}

/// Decimal ID and scale delimit the case-sensitive code. The definition is
/// supplied by the recipient independently of the extract being checked.
fn extract_units(args: &Args) -> Result<Option<UnitDefinitions>, Usage> {
    let values = args.all("--unit-definition");
    let controls = args.all("--expect-turnover");
    if values.is_empty() && controls.is_empty() {
        return Ok(None);
    }
    let hint = "use --unit-definition ID:CODE:SCALE, for example 0:USD:2";
    let mut definitions = Vec::with_capacity(values.len());
    for value in values {
        let malformed = || usage(format!("invalid unit definition {value:?}"), hint);
        let (id, rest) = value.split_once(':').ok_or_else(malformed)?;
        let (code, scale) = rest.rsplit_once(':').ok_or_else(malformed)?;
        if !id.bytes().all(|b| b.is_ascii_digit()) || !scale.bytes().all(|b| b.is_ascii_digit()) {
            return Err(malformed());
        }
        definitions.push((
            id.parse().map_err(|_| malformed())?,
            code.to_owned(),
            scale.parse().map_err(|_| malformed())?,
        ));
    }
    let definitions = UnitDefinitions::new(definitions).map_err(|why| usage(why, hint))?;
    if controls.is_empty() {
        return Ok(Some(definitions));
    }
    let hint = "use --expect-turnover CODE:DEBIT_MINOR:CREDIT_MINOR with --unit-definition";
    let mut expected = Vec::with_capacity(controls.len());
    for control in controls {
        let malformed = || usage(format!("invalid turnover control {control:?}"), hint);
        let (rest, credits) = control.rsplit_once(':').ok_or_else(malformed)?;
        let (code, debits) = rest.rsplit_once(':').ok_or_else(malformed)?;
        if !debits.bytes().all(|b| b.is_ascii_digit())
            || !credits.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(malformed());
        }
        expected.push((
            code.to_owned(),
            debits.parse().map_err(|_| malformed())?,
            credits.parse().map_err(|_| malformed())?,
        ));
    }
    definitions
        .with_turnover(expected)
        .map(Some)
        .map_err(|why| usage(why, hint))
}

fn extract_verdict(
    verified: Result<AdsReport, crate::bundle::BundleError>,
    scope: &'static str,
    selection: Option<ExtractSelection<'_>>,
) -> Vec<Check> {
    let mut checks = match &verified {
        Err(e) => vec![Check {
            name: "bundle",
            scope: "format",
            verdict: Verdict::Fail,
            detail: Vec::new(),
            reason: Some(e.to_string()),
        }],
        Ok(report) => ads_checks(report, scope),
    };
    if let Some(selection) = selection {
        checks.push(selection.check(verified.as_ref().ok(), scope));
    }
    checks
}

/// The bundle's checks, then the extract's: exactly the proven selection.
fn ads_checks(report: &AdsReport, name: &'static str) -> Vec<Check> {
    let mut checks = bundle_checks(&report.bundle);
    let mut detail = vec![
        ("effective_through", s(report.effective_through.as_str())),
        ("known_at_seq", report.known_at_seq.map_or(Json::Null, n)),
        (
            "account_scope",
            report.account_scope.as_deref().map_or(Json::Null, s),
        ),
        ("entries", n(report.entries)),
        (
            "authenticated_entry_ids",
            report.authenticated_entry_ids.map_or(Json::Null, n),
        ),
        ("rows", n(report.rows)),
        ("tb_rows", n(report.tb_rows)),
        ("chart_rows", report.chart_rows.map_or(Json::Null, n)),
        (
            "denomination_rows",
            report.denomination_rows.map_or(Json::Null, n),
        ),
        (
            "chart_coverage",
            s(if report.chart_rows.is_some() {
                "authenticated_declarations"
            } else {
                "not_authenticated"
            }),
        ),
        (
            "dimension_rows",
            report.dimension_rows.map_or(Json::Null, n),
        ),
        (
            "dimension_coverage",
            s(if report.dimension_rows.is_some() {
                "complete_native_leg_identities"
            } else {
                "not_authenticated"
            }),
        ),
        (
            "units",
            Json::List(
                report
                    .units
                    .iter()
                    .map(|(code, id)| {
                        Json::Obj(vec![
                            ("code", s(code.as_str())),
                            ("unit_id", Json::Int(i64::from(*id))),
                        ])
                    })
                    .collect(),
            ),
        ),
    ];
    if let Some(totals) = &report.turnover {
        detail.push((
            "turnover",
            Json::List(
                totals
                    .iter()
                    .map(|total| {
                        Json::Obj(vec![
                            ("code", s(&total.code)),
                            ("unit_id", n(u64::from(total.unit_id))),
                            ("scale", n(u64::from(total.scale))),
                            ("debit_minor", s(total.debits.to_string())),
                            ("credit_minor", s(total.credits.to_string())),
                        ])
                    })
                    .collect(),
            ),
        ));
    }
    if name == "saft_extract" {
        detail.push(("oecd_xsd_validated", Json::Bool(false)));
    }
    checks.push(if report.verified() {
        Check::pass(name, "completeness", detail)
    } else {
        Check {
            name,
            scope: "completeness",
            verdict: if report.bundle.verified() {
                Verdict::Fail
            } else {
                Verdict::Unrun
            },
            detail,
            reason: Some(report.failures.join("; ")),
        }
    });
    checks
}

/// The bundle's identity, then every graded predicate in report order.
/// The `attestation_signatures` check of a complete prefix with records.
fn attestation_signatures_check(proof: &[u8], cp: &Checkpoint) -> Check {
    const NAME: &str = "attestation_signatures";
    match crate::attestation_signatures::verify_attestation_signatures(proof, cp) {
        Err(e) => Check::fail(NAME, "signature", &e),
        Ok(Err(why)) => Check {
            name: NAME,
            scope: "signature",
            verdict: Verdict::Fail,
            detail: Vec::new(),
            reason: Some(why),
        },
        Ok(Ok(r)) => Check::pass(
            NAME,
            "signature",
            vec![
                ("attestations", n(r.attestations)),
                ("signed", n(r.signed)),
                ("keyed_principals", n(r.keyed_principals)),
                ("key_generations", n(r.key_generations)),
            ],
        ),
    }
}

fn recipient_bundle_scope(report: Option<&BundleReport>, expected: ScopeClaim) -> Check {
    let authenticated = report.filter(|report| {
        ["manifest", "completeness", "entries"].iter().all(|name| {
            report
                .checks
                .iter()
                .any(|c| c.check == *name && c.grade == Grade::Pass)
        })
    });
    let (verdict, reason) = match authenticated {
        None => (
            Verdict::Unrun,
            Some("the manifest and its complete entry selection have not verified".into()),
        ),
        Some(r)
            if r.manifest.scope == BundleScope::Account(expected)
                && r.manifest.completeness == Completeness::ScopeIndexComplete =>
        {
            (Verdict::Pass, None)
        }
        Some(_) => (
            Verdict::Fail,
            Some(
                "the authenticated bundle scope differs from the recipient's account interval"
                    .into(),
            ),
        ),
    };
    Check {
        name: "recipient_scope",
        scope: Completeness::ScopeIndexComplete.label(),
        verdict,
        detail: vec![
            ("account", s(format!("0x{:032x}", expected.account))),
            ("from", Json::Int(i64::from(expected.from))),
            ("to", Json::Int(i64::from(expected.to))),
        ],
        reason,
    }
}

fn recipient_bundle_checkpoint(report: Option<&BundleReport>, expected: [u8; 32]) -> Check {
    // Passing the manifest binds its OID to the checkpoint whose signature verified.
    let actual = report
        .filter(|report| {
            report
                .checks
                .iter()
                .any(|check| check.check == "manifest" && check.grade == Grade::Pass)
        })
        .map(|report| report.manifest.checkpoint_oid);
    let (verdict, reason) = match actual {
        Some(oid) if oid == expected => (Verdict::Pass, None),
        Some(_) => (
            Verdict::Fail,
            Some("the authenticated checkpoint differs from the recipient's pin".into()),
        ),
        None => (
            Verdict::Unrun,
            Some("the bundle's checkpoint and manifest binding have not verified".into()),
        ),
    };
    Check {
        name: "recipient_checkpoint",
        scope: "checkpoint_identity",
        verdict,
        detail: vec![
            ("expected_checkpoint_oid", h(&expected)),
            ("checkpoint_oid", actual.map_or(Json::Null, |oid| h(&oid))),
        ],
        reason,
    }
}

fn bundle_checks(report: &BundleReport) -> Vec<Check> {
    let m = &report.manifest;
    let scope = match &m.scope {
        BundleScope::Prefix => s("prefix"),
        BundleScope::Account(c) => Json::Obj(vec![
            ("account", s(format!("0x{:032x}", c.account))),
            ("from", Json::Int(i64::from(c.from))),
            ("to", Json::Int(i64::from(c.to))),
        ]),
        BundleScope::Entries(leaves) => Json::Obj(vec![(
            "leaves",
            Json::List(leaves.iter().map(|i| n(*i)).collect()),
        )]),
    };
    let mut checks = vec![Check::pass(
        "bundle",
        "format",
        vec![
            ("bundle_digest", h(&report.digest)),
            (
                "format",
                s(format!(
                    "{}.{}",
                    report.summary.format.0, report.summary.format.1
                )),
            ),
            ("book_id", h(&m.book_id)),
            ("branch_id", h(&m.branch_id)),
            ("through_seq", n(m.through_seq)),
            ("leaf_count", n(m.leaf_count)),
            ("checkpoint_oid", h(&m.checkpoint_oid)),
            ("scope", scope),
            ("completeness", s(m.completeness.label())),
            ("entries", n(report.summary.entries)),
            ("documents", n(report.summary.documents)),
            ("inline", n(report.summary.inline)),
            ("balances", n(report.summary.balances.len() as u64)),
        ],
    )];
    for c in &report.checks {
        let (verdict, reason) = match &c.grade {
            Grade::Pass => (Verdict::Pass, None),
            Grade::Fail(why) => (Verdict::Fail, Some(why.clone())),
            Grade::Unrun(why) => (Verdict::Unrun, Some(why.clone())),
        };
        let mut detail = vec![("subject", s(&c.subject))];
        if c.check == "payload_disclosure" {
            // These are the disclosure predicate's facts, with its own
            // pass/fail/unrun grade, not a trusted claim from the header.
            detail.extend([
                ("distinct_journal_records", n(m.leaf_count)),
                ("selected_entries", n(report.summary.entries)),
                ("balance_proofs", n(report.summary.balances.len() as u64)),
            ]);
        }
        if c.check == "production_receipt"
            && let Some(r) = &report.receipt
        {
            detail.extend([
                (
                    "producer_principal",
                    s(format!("0x{:032x}", r.producer_principal)),
                ),
                ("produced_at_seq", n(r.produced_at_seq)),
                ("capability_commitment", h(&r.capability_commitment)),
                (
                    "time_evidence_oid",
                    r.time_evidence_oid.map_or_else(
                        || s("absent (interim: TimeEvidence is not yet bound)"),
                        |o| h(&o),
                    ),
                ),
                ("signed_by", h(&r.signed_by)),
            ]);
        }
        checks.push(Check {
            name: c.check,
            scope: c.scope,
            verdict,
            detail,
            reason,
        });
    }
    checks
}

fn unreachable_command(cmd: &str) -> Result<Vec<Check>, Usage> {
    let hint = closest(cmd, &COMMANDS).map_or_else(
        || "run `fa-verify --help`".to_string(),
        |c| format!("did you mean `{c}`?"),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_statement_checks_separate_journal_binding_from_human_admission_and_rounding() {
        use crate::report::{
            PresentedStatementLine, VerifiedCustomActivation, VerifiedCustomStatement,
            VerifiedPresentedStatement, VerifiedStatement,
        };
        let mut custom = VerifiedCustomStatement {
            activation: VerifiedCustomActivation {
                activation: 19,
                activated_at: 11,
                effective_from: 0,
                chart_digest: [4; 32],
                approval_refs: vec![(21, [5; 32]), (22, [5; 32])],
                approval_admission_verified: false,
                definition_birth_verified: false,
            },
            statement: VerifiedStatement {
                definition_name: "company-income".into(),
                definition_version: 2,
                definition_digest: [3; 32],
                kind: "IncomeStatement",
                units: vec![7],
                columns: vec![],
                lines: vec![],
                mappings: vec![],
            },
            functional_unit: Some(7),
            presented: Some(VerifiedPresentedStatement {
                rounding_law: 3,
                scale_reduction_digits: 2,
                divisor: 100,
                lines: vec![PresentedStatementLine {
                    code: "rounding.total".into(),
                    label: "Presentation rounding".into(),
                    unit: 7,
                    exact_amounts: vec![0],
                    presented_amounts: vec![-1],
                    rounding_errors: vec![-100],
                    is_residual_line: true,
                }],
            }),
            book_parameters_source: Some(
                "certificate-bound-report-parameters; genesis-registration-not-proved",
            ),
        };
        let checks = custom_statement_checks(&custom);
        let rendered = report("report", true, &checks);
        assert_eq!(rendered.exit, EXIT_VERIFIED);
        for expected in [
            "custom_statement_recomputation",
            "\"approval_references\":2",
            "\"approval_admission_verified\":false",
            "\"definition_birth_verified\":false",
            "\"approval_row_birth\":\"not_judged\"",
            "\"human_profiles\":\"not_judged\"",
            "\"separation_of_duties\":\"not_judged\"",
            "\"security_policy_admission\":\"not_judged\"",
            "\"genesis_registration\":\"not_judged\"",
            "\"external_rate_truth\":\"not_judged\"",
            "\"base_unit\":7",
            "\"valuation_basis\":\"retained-base-amounts\"",
            "\"rounding_law\":3",
            "\"divisor\":\"100\"",
            "\"exact_amounts\":[\"0\"]",
            "\"presented_amounts\":[\"-1\"]",
            "\"rounding_errors\":[\"-100\"]",
            "\"is_residual_line\":true",
        ] {
            assert!(
                rendered.stdout.contains(expected),
                "{expected}: {}",
                rendered.stdout
            );
        }
        assert!(checks.iter().all(|check| check.scope == "recomputation"));
        custom.functional_unit = None;
        custom.book_parameters_source = None;
        custom.presented = None;
        let native = custom_statement_checks(&custom);
        assert_eq!(native.len(), 1);
        assert_eq!(native[0].name, "custom_statement_recomputation");
    }

    #[test]
    fn functional_statement_trace_discloses_every_frontier_and_retained_rate_premises() {
        use crate::report::{
            StatementDiffValuation, VerifiedStatement, VerifiedStatementDiff,
            VerifiedStatementPublication, VerifiedStatementTrace,
        };
        let statement = VerifiedStatement {
            definition_name: "income-statement".into(),
            definition_version: 1,
            definition_digest: [4; 32],
            kind: "IncomeStatement",
            units: vec![7],
            columns: vec![],
            lines: vec![],
            mappings: vec![],
        };
        let mut trace = VerifiedStatementTrace {
            summary: VerifiedStatementDiff {
                custom: None,
                valuation: StatementDiffValuation::Functional {
                    base_unit: 7,
                    book_parameters_source: "certificate-bound-report-parameters; genesis-registration-not-proved",
                },
                before_known_at: 11,
                after_known_at: 12,
                before_digest: [5; 32],
                after_digest: [6; 32],
                before: statement.clone(),
                after: statement,
                lines: vec![],
                mapping_changes: vec![],
            },
            publications: vec![VerifiedStatementPublication {
                recorded_at: 12,
                before_source_digest: [7; 32],
                after_source_digest: [8; 32],
                entries: vec![],
                changes: vec![],
                mapping_changes: vec![],
            }],
        };
        let checks = statement_trace_checks(&trace, "authenticated-registry");
        let basis = checks
            .iter()
            .find(|check| check.name == "functional_statement_trace_basis")
            .expect("a functional trace must disclose its historical valuation basis");
        let mut json = String::new();
        basis.json().write(&mut json);
        for expected in [
            "\"base_unit\":7",
            "\"valuation_basis\":\"retained-base-amounts\"",
            "exact Rate subset at every consecutive source frontier",
            "authenticated import history at or before first use",
            "\"genesis_registration\":\"not_judged\"",
            "\"registry_activation\":\"not_judged\"",
            "\"external_rate_truth\":\"not_judged\"",
            "\"case_admission\":\"not_judged\"",
        ] {
            assert!(json.contains(expected), "{expected}: {json}");
        }
        let publication = checks
            .iter()
            .find(|check| check.name == "statement_trace_publication")
            .expect("a zero-effect publication must still be displayed");
        let mut json = String::new();
        publication.json().write(&mut json);
        assert!(json.contains("\"recorded_at\":12"), "{json}");
        assert!(json.contains("\"unchanged\":true"), "{json}");
        trace.summary.valuation = StatementDiffValuation::Native;
        assert!(
            statement_trace_checks(&trace, "authenticated-registry")
                .iter()
                .all(|check| check.name != "functional_statement_trace_basis")
        );
    }

    #[test]
    fn functional_statement_diff_renders_arithmetic_scope_without_case_or_rate_truth_claims() {
        use crate::report::{StatementDiffValuation, VerifiedStatement, VerifiedStatementDiff};
        let statement = VerifiedStatement {
            definition_name: "income-statement".into(),
            definition_version: 1,
            definition_digest: [4; 32],
            kind: "IncomeStatement",
            units: vec![7],
            columns: vec![],
            lines: vec![],
            mappings: vec![],
        };
        let mut comparison = VerifiedStatementDiff {
            custom: None,
            valuation: StatementDiffValuation::Functional {
                base_unit: 7,
                book_parameters_source: "certificate-bound-report-parameters; genesis-registration-not-proved",
            },
            before_known_at: 11,
            after_known_at: 19,
            before_digest: [5; 32],
            after_digest: [6; 32],
            before: statement.clone(),
            after: statement,
            lines: vec![],
            mapping_changes: vec![],
        };
        let checks = statement_diff_checks(&comparison, "authenticated-registry");
        let basis = checks
            .iter()
            .find(|check| check.name == "functional_statement_diff_basis")
            .expect("functional comparisons must disclose their valuation premises");
        assert_eq!(basis.scope, "recomputation");
        assert!(matches!(basis.verdict, Verdict::Pass));
        let mut json = String::new();
        basis.json().write(&mut json);
        for expected in [
            "\"base_unit\":7",
            "\"valuation_basis\":\"retained-base-amounts\"",
            "\"historical_rate_closure\":\"exact Rate documents referenced by authenticated entries at each original frontier\"",
            "\"rate_visibility\":\"original signed ImportReceipt history through first use at each frontier\"",
            "\"book_parameters_source\":\"certificate-bound-report-parameters; genesis-registration-not-proved\"",
            "\"genesis_registration\":\"not_judged\"",
            "\"registry_activation\":\"not_judged\"",
            "\"external_rate_truth\":\"not_judged\"",
            "\"case_admission\":\"not_judged\"",
        ] {
            assert!(json.contains(expected), "{expected}: {json}");
        }
        comparison.valuation = StatementDiffValuation::Native;
        assert!(
            statement_diff_checks(&comparison, "authenticated-registry")
                .iter()
                .all(|check| check.name != "functional_statement_diff_basis")
        );
        assert_eq!(statement_diff_mode(&comparison), "statement_diff");
        comparison.custom = Some(crate::report::VerifiedCustomStatementComparison {
            activation: crate::report::VerifiedCustomActivation {
                activation: 91,
                activated_at: 5,
                effective_from: 0,
                chart_digest: [8; 32],
                approval_refs: vec![(7, [9; 32]), (8, [10; 32])],
                approval_admission_verified: false,
                definition_birth_verified: false,
            },
            before_presented: Some(crate::report::VerifiedPresentedStatement {
                rounding_law: 1,
                scale_reduction_digits: 1,
                divisor: 10,
                lines: vec![],
            }),
            after_presented: Some(crate::report::VerifiedPresentedStatement {
                rounding_law: 1,
                scale_reduction_digits: 1,
                divisor: 10,
                lines: vec![],
            }),
        });
        assert_eq!(statement_diff_mode(&comparison), "custom_statement_diff");
        let checks = statement_diff_checks(&comparison, "authenticated-registry");
        let mut json = String::new();
        for check in &checks {
            check.json().write(&mut json);
        }
        for expected in [
            "\"approval_admission_verified\":false",
            "\"definition_birth_verified\":false",
            "\"deltas\":\"exact unrounded statement amounts\"",
            "\"source_presentations\":\"independently recomputed at both original frontiers\"",
            "\"side\":\"before\"",
            "\"side\":\"after\"",
        ] {
            assert!(json.contains(expected), "{expected}: {json}");
        }
        assert_eq!(
            checks
                .iter()
                .filter(|check| check.name == "custom_statement_presentation")
                .count(),
            2,
        );
        comparison.valuation = StatementDiffValuation::Functional {
            base_unit: 7,
            book_parameters_source: "certificate-bound-report-parameters; genesis-registration-not-proved",
        };
        assert_eq!(
            statement_diff_mode(&comparison),
            "functional_custom_statement_diff"
        );
        let mut trace = crate::report::VerifiedStatementTrace {
            summary: comparison,
            publications: Vec::new(),
        };
        assert_eq!(
            statement_trace_mode(&trace),
            "functional_custom_statement_trace"
        );
        let mut json = String::new();
        for check in statement_trace_checks(&trace, "authenticated-registry") {
            check.json().write(&mut json);
        }
        for expected in [
            "custom_statement_trace_basis",
            "same original definition, activation, periods, comparatives and presentation at every frontier",
            "independently recomputed at every consecutive source frontier",
            "exact unrounded statement amounts",
            "exact Rate subset at every consecutive source frontier",
            "\"human_activation_admission\":\"not_judged\"",
            "\"approval_admission_verified\":false",
        ] {
            assert!(json.contains(expected), "{expected}: {json}");
        }
        trace.summary.valuation = StatementDiffValuation::Native;
        assert_eq!(statement_trace_mode(&trace), "custom_statement_trace");
    }

    #[test]
    fn reconciliation_renders_discrepancies_as_verified_data_with_exact_amounts() {
        use crate::report::*;
        let report = VerifiedAgingReconciliation {
            book_id: [3; 16],
            known_at: 9,
            effective_through: 40,
            account: VerifiedReportAccount {
                account: 9,
                code: "ar".into(),
                name: "Receivable".into(),
                account_type: 1,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: OpenItemUnitPolicy::AnyCurrency,
                limit: None,
                created_at: 2,
            },
            aging: VerifiedAging {
                book_id: [3; 16],
                known_at: 9,
                effective_through: 40,
                account_filter: Some(9),
                source_certificate_digest: [4; 32],
                bands: vec![],
                items: vec![],
                cells: vec![],
                totals: vec![],
            },
            control_rows: vec![],
            rows: vec![VerifiedAgingReconciliationRow {
                unit_id: 7,
                posted_debits: i128::MAX,
                posted_credits: 0,
                pending_debits: 27,
                pending_credits: 0,
                open_debits: 10,
                open_credits: 0,
                open_item_count: 1,
                posted_net: i128::MAX,
                open_net: 10,
                difference: i128::MAX - 10,
            }],
            aging_certificate_digest: [5; 32],
            control_certificate_digest: [6; 32],
        };
        let checks = reconciliation_checks(&report);
        assert_eq!(
            checks.iter().map(|check| check.name).collect::<Vec<_>>(),
            [
                "aging_reconciliation",
                "aging_reconciliation_account",
                "aging_reconciliation_row",
            ]
        );
        assert!(
            checks
                .iter()
                .all(|check| matches!(check.verdict, Verdict::Pass))
        );
        let mut json = String::new();
        for check in checks {
            check.json().write(&mut json);
        }
        for expected in [
            format!("\"posted_debits\":\"{}\"", i128::MAX),
            format!("\"difference\":\"{}\"", i128::MAX - 10),
            "\"pending_debits\":\"27\"".into(),
            "\"reconciled\":false".into(),
            "\"unit\":7".into(),
            format!("\"aging_certificate_digest\":\"{}\"", "05".repeat(32)),
            format!("\"control_certificate_digest\":\"{}\"", "06".repeat(32)),
            "\"external_subledger\":\"not judged\"".into(),
        ] {
            assert!(json.contains(&expected), "{expected}: {json}");
        }
    }

    #[test]
    fn balance_explanation_renders_exact_history_and_authenticated_provenance() {
        use crate::report::{
            ExplanationCell, ExplanationCellChange, ExplanationColumn, ExplanationContribution,
            ExplanationEvidence, ExplanationReason, ExplanationSupersession, OpenItemUnitPolicy,
            VerifiedBalanceExplanation, VerifiedReportAccount,
        };
        let report = VerifiedBalanceExplanation {
            account: 9,
            account_row: VerifiedReportAccount {
                account: 9,
                code: "cash".into(),
                name: "Cash".into(),
                account_type: 1,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: OpenItemUnitPolicy::Single(1),
                limit: None,
                created_at: 2,
            },
            period: "P1".into(),
            known_at: 9,
            fold_digest: [3; 32],
            watermark: Some(9),
            cells: vec![ExplanationCell {
                account: 9,
                unit_id: 1,
                period: "P1".into(),
                debits: 0,
                credits: i128::MAX,
                entry_count: 1,
            }],
            pending: vec![],
            contributions: vec![ExplanationContribution {
                entry: 2,
                entry_digest: [4; 32],
                class: 4,
                effective_date: 10,
                recorded_at: 9,
                visible_at: 9,
                ordinal: 0,
                debit: false,
                unit_id: 1,
                mantissa: i128::MAX,
                column: ExplanationColumn::Posted,
                released_at: None,
                resolves: None,
                supersedes: vec![ExplanationSupersession {
                    target: 1,
                    entry_digest: [5; 32],
                    kind: 1,
                    reason_code: 1,
                }],
                evidence: vec![ExplanationEvidence {
                    document_oid: [7; 32],
                    doc_commit: [8; 32],
                    role: 2,
                }],
            }],
            history: vec![ExplanationCellChange {
                recorded_at: 9,
                unit_id: 1,
                debits: 0,
                credits: i128::MAX,
                debits_pending: 0,
                credits_pending: 0,
            }],
            supersession_reasons: std::collections::BTreeMap::from([(
                1,
                ExplanationReason {
                    code: 1,
                    name: "Historical name".into(),
                    meaning: "Historical reason meaning".into(),
                },
            )]),
        };
        let checks = explanation_checks(&report);
        assert_eq!(
            checks.iter().map(|check| check.name).collect::<Vec<_>>(),
            [
                "balance_explanation",
                "balance_explanation_account",
                "balance_explanation_fold",
                "balance_explanation_cell",
                "balance_contribution",
                "balance_contribution_supersession",
                "balance_contribution_evidence",
                "balance_history",
            ]
        );
        let mut json = String::new();
        for check in checks {
            Json::Obj(check.detail).write(&mut json);
        }
        for expected in [
            format!("\"mantissa\":\"{}\"", i128::MAX),
            format!("\"credits\":\"{}\"", i128::MAX),
            "\"reason_code\":1".into(),
            "\"reason_name\":\"Historical name\"".into(),
            "\"reason_meaning\":\"Historical reason meaning\"".into(),
            "\"entry_count\":1".into(),
            "\"scope\":\"whole selected period\"".into(),
            format!("\"document_oid\":\"{}\"", "07".repeat(32)),
            format!("\"doc_commit\":\"{}\"", "08".repeat(32)),
            "\"evidence_heads\":\"committed citations; document authenticity not judged\"".into(),
        ] {
            assert!(json.contains(&expected), "{expected}: {json}");
        }
    }

    #[test]
    fn roll_forward_renders_exact_signed_rows_and_complete_classified_citations() {
        use crate::report::*;
        let bucket = RollForwardBucket {
            class: 4,
            reason_code: "supersession:1,2".into(),
            rule_digest: Some([7; 32]),
        };
        let report = VerifiedRollForward {
            book_id: [3; 16],
            known_at: 9,
            label: "Lead schedule".into(),
            effective_from: 10,
            effective_through: 40,
            source_certificate_digest: [4; 32],
            accounts: vec![RollForwardAccount {
                id: 1,
                code: "1000".into(),
                name: "Cash".into(),
                account_type: 1,
                is_leaf: true,
            }],
            units: vec![0],
            buckets: vec![bucket.clone()],
            rows: vec![RollForwardRow {
                account_id: 1,
                unit_id: 0,
                opening: i128::MAX,
                activity: vec![-i128::MAX],
                net_change: -i128::MAX,
                closing: 0,
            }],
            movements: vec![RollForwardMovement {
                entry_digest: [5; 32],
                leg_index: 2,
                recorded_seq: 8,
                effective_day: 30,
                account_id: 1,
                unit_id: 0,
                bucket,
                debits: 0,
                credits: i128::MAX,
            }],
        };
        let checks = roll_forward_checks(&report);
        assert_eq!(
            checks.iter().map(|check| check.name).collect::<Vec<_>>(),
            [
                "roll_forward_parameters",
                "roll_forward_account",
                "roll_forward_bucket",
                "roll_forward_row",
                "roll_forward_movement",
            ]
        );
        let render = |index: usize| {
            let mut value = String::new();
            Json::Obj(checks[index].detail.clone()).write(&mut value);
            value
        };
        assert!(render(0).contains("rule execution not judged"));
        assert!(render(2).contains("\"reason_code\":\"supersession:1,2\""));
        assert!(render(2).contains(&format!("\"rule_digest\":\"{}\"", "07".repeat(32))));
        assert!(render(3).contains(&format!("\"activity\":[\"{}\"]", -i128::MAX)));
        assert!(render(3).contains(&format!("\"opening\":\"{}\"", i128::MAX)));
        assert!(render(4).contains("\"recorded_seq\":8"));
        assert!(render(4).contains("\"leg_index\":2"));
        assert!(render(4).contains(&format!("\"entry_digest\":\"{}\"", "05".repeat(32))));
        assert!(render(4).contains(&format!("\"credits\":\"{}\"", i128::MAX)));
    }

    #[test]
    fn general_ledger_detail_renders_exact_amounts_and_separate_source_trust_scope() {
        use crate::report::*;
        let detail = VerifiedGeneralLedgerDetail {
            source_certificate_digest: [4; 32],
            source_output_digest: [5; 32],
            output_digest: [6; 32],
            output: Vec::new(),
            ledger: VerifiedGeneralLedger {
                book_id: [3; 16],
                known_at: 9,
                label: "Selected ledger".into(),
                effective_from: 10,
                effective_through: 40,
                accounts: vec![RollForwardAccount {
                    id: 1,
                    code: "3000".into(),
                    name: "Equity".into(),
                    account_type: 3,
                    is_leaf: true,
                }],
                units: vec![0],
                buckets: vec![RollForwardBucket {
                    class: 4,
                    reason_code: "supersession:1".into(),
                    rule_digest: Some([7; 32]),
                }],
                cells: vec![GeneralLedgerCell {
                    account_id: 1,
                    unit_id: 0,
                    opening: -i128::MAX,
                    debits: i128::MAX,
                    credits: 0,
                    net_change: i128::MAX,
                    closing: 0,
                    line_start: 0,
                    line_end: 1,
                }],
                lines: vec![GeneralLedgerLine {
                    cell_index: 0,
                    entry_digest: [8; 32],
                    leg_index: 2,
                    recorded_seq: 8,
                    effective_day: 20,
                    bucket_index: 0,
                    debits: i128::MAX,
                    credits: 0,
                    running_balance: 0,
                }],
            },
        };
        let checks = general_ledger_checks(&detail);
        assert_eq!(
            checks.iter().map(|check| check.name).collect::<Vec<_>>(),
            [
                "general_ledger_detail",
                "general_ledger_cell",
                "general_ledger_line"
            ]
        );
        assert!(checks.iter().all(|check| check.scope == "recomputation"));
        let output = report("report", true, &checks);
        assert_eq!(output.exit, EXIT_VERIFIED);
        for expected in [
            format!("\"source_certificate_digest\":\"{}\"", "04".repeat(32)),
            format!("\"source_output_digest\":\"{}\"", "05".repeat(32)),
            format!("\"detail_output_digest\":\"{}\"", "06".repeat(32)),
            "\"output_binding\":\"deterministic_projection_of_verified_roll_forward\"".into(),
            "\"balance_basis\":\"selected_prefix_effective_order\"".into(),
            "\"sign_convention\":\"debit_minus_credit\"".into(),
            "\"economic_truth\":\"not_judged\"".into(),
            "\"source_document_authenticity\":\"not_judged\"".into(),
            "\"code\":\"3000\"".into(),
            format!("\"opening\":\"{}\"", -i128::MAX),
            format!("\"debits\":\"{}\"", i128::MAX),
            "\"running_balance\":\"0\"".into(),
            "\"recorded_seq\":8".into(),
            "\"leg_index\":2".into(),
            "\"reason_code\":\"supersession:1\"".into(),
            format!("\"rule_digest\":\"{}\"", "07".repeat(32)),
        ] {
            assert!(
                output.stdout.contains(&expected),
                "{expected}: {}",
                output.stdout
            );
        }
        assert_eq!(
            output,
            report("report", true, &general_ledger_checks(&detail))
        );
        let human = report("report", false, &checks);
        assert_eq!(human.exit, EXIT_VERIFIED);
        assert!(human.stdout.contains("general_ledger_line"));
        assert!(human.stdout.contains("source_certificate_digest"));
    }

    #[test]
    fn cash_flow_renders_exact_gross_sections_gl_and_policy_derivation() {
        use crate::report::*;
        let assignment = CashFlowAssignment {
            entry_digest: [5; 32],
            leg_index: 2,
            activity: CashFlowActivity::Operating,
        };
        let mut report = VerifiedCashFlow {
            source_certificate_digest: [4; 32],
            ledger: VerifiedGeneralLedger {
                book_id: [3; 16],
                known_at: 9,
                label: "Cash source".into(),
                effective_from: 10,
                effective_through: 40,
                accounts: vec![RollForwardAccount {
                    id: 1,
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: 1,
                    is_leaf: true,
                }],
                units: vec![0, 7],
                buckets: vec![RollForwardBucket {
                    class: 4,
                    reason_code: "supersession:1".into(),
                    rule_digest: Some([7; 32]),
                }],
                cells: vec![
                    GeneralLedgerCell {
                        account_id: 1,
                        unit_id: 0,
                        opening: i128::MAX,
                        debits: 0,
                        credits: i128::MAX,
                        net_change: -i128::MAX,
                        closing: 0,
                        line_start: 0,
                        line_end: 1,
                    },
                    GeneralLedgerCell {
                        account_id: 1,
                        unit_id: 7,
                        opening: 0,
                        debits: 0,
                        credits: 0,
                        net_change: 0,
                        closing: 0,
                        line_start: 1,
                        line_end: 1,
                    },
                ],
                lines: vec![GeneralLedgerLine {
                    cell_index: 0,
                    entry_digest: [5; 32],
                    leg_index: 2,
                    recorded_seq: 8,
                    effective_day: 30,
                    bucket_index: 0,
                    debits: 0,
                    credits: i128::MAX,
                    running_balance: 0,
                }],
            },
            definition: CashFlowDefinition {
                name: "Cash policy €".into(),
                cash_accounts: vec![1],
                assignments: vec![assignment.clone()],
            },
            units: vec![
                CashFlowUnit {
                    unit_id: 0,
                    opening: i128::MAX,
                    operating: CashFlowSection {
                        inflows: 0,
                        outflows: i128::MAX,
                        net: -i128::MAX,
                    },
                    investing: CashFlowSection::default(),
                    financing: CashFlowSection::default(),
                    exchange_effects: CashFlowSection::default(),
                    net_change: -i128::MAX,
                    closing: 0,
                },
                CashFlowUnit {
                    unit_id: 7,
                    opening: 0,
                    operating: CashFlowSection::default(),
                    investing: CashFlowSection::default(),
                    financing: CashFlowSection::default(),
                    exchange_effects: CashFlowSection::default(),
                    net_change: 0,
                    closing: 0,
                },
            ],
            policy: Some(VerifiedCashFlowPolicy {
                source_certificate_digest: [6; 32],
                policy: CashFlowPolicy {
                    name: "Cash policy €".into(),
                    cash_accounts: vec![1],
                    account_rules: vec![CashFlowAccountRule {
                        account_id: 9,
                        activity: CashFlowActivity::Investing,
                    }],
                    overrides: vec![assignment],
                },
                decisions: vec![CashFlowPolicyDecision {
                    entry_digest: [5; 32],
                    leg_index: 2,
                    activity: CashFlowActivity::Operating,
                    basis: CashFlowDecisionBasis::ExplicitOverride,
                }],
            }),
        };
        let checks = cash_flow_checks(&report);
        assert_eq!(
            checks.iter().map(|check| check.name).collect::<Vec<_>>(),
            [
                "cash_flow_parameters",
                "cash_flow_account",
                "cash_flow_bucket",
                "cash_flow_cell",
                "cash_flow_cell",
                "cash_flow_movement",
                "cash_flow_unit",
                "cash_flow_unit",
                "cash_flow_policy",
                "cash_flow_rule",
                "cash_flow_override",
                "cash_flow_decision",
            ]
        );
        let render = |index: usize| {
            let mut value = String::new();
            Json::Obj(checks[index].detail.clone()).write(&mut value);
            value
        };
        assert!(render(0).contains("\"economic_classification\":\"not_judged\""));
        assert!(render(0).contains("\"units\":[0,7]"));
        assert!(render(2).contains("\"reason_code\":\"supersession:1\""));
        assert!(render(3).contains(&format!("\"credits\":\"{}\"", i128::MAX)));
        assert!(render(4).contains("\"line_start\":1,\"line_end\":1"));
        assert!(render(5).contains(&format!("\"entry_digest\":\"{}\"", "05".repeat(32))));
        assert!(render(5).contains("\"recorded_seq\":8"));
        assert!(render(5).contains("\"leg_index\":2"));
        assert!(render(5).contains("\"running_balance\":\"0\""));
        assert!(render(6).contains(&format!(
            "\"operating\":{{\"inflows\":\"0\",\"outflows\":\"{}\",\"net\":\"{}\"}}",
            i128::MAX,
            -i128::MAX
        )));
        assert!(render(7).contains("\"unit\":7,\"opening\":\"0\""));
        assert!(render(8).contains(&format!(
            "\"source_certificate_digest\":\"{}\"",
            "06".repeat(32)
        )));
        assert!(render(9).contains("\"activity\":\"investing\""));
        assert!(render(11).contains("\"basis\":\"explicit_override\""));
        report.policy = None;
        assert_eq!(cash_flow_checks(&report).len(), 8);
        assert_eq!(
            cash_basis(CashFlowDecisionBasis::AccountRules),
            "account_rules"
        );
        assert_eq!(
            cash_basis(CashFlowDecisionBasis::InternalTransfer),
            "internal_transfer"
        );
        let split = VerifiedSplitCashFlow {
            source_certificate_digest: report.source_certificate_digest,
            ledger: report.ledger,
            definition: CashFlowSplitDefinition {
                name: "Original principal and interest".into(),
                cash_accounts: vec![1],
                splits: vec![CashFlowLegSplit {
                    entry_digest: [5; 32],
                    leg_index: 2,
                    reason: "Documented principal and interest".into(),
                    portions: vec![
                        CashFlowPortion {
                            activity: CashFlowActivity::Operating,
                            amount: 7,
                        },
                        CashFlowPortion {
                            activity: CashFlowActivity::Financing,
                            amount: i128::MAX - 7,
                        },
                    ],
                }],
            },
            units: report.units,
        };
        let checks = split_cash_flow_checks(&split);
        assert_eq!(checks.len(), 8);
        assert_eq!(checks[5].name, "split_cash_flow_movement");
        let mut movement = String::new();
        Json::Obj(checks[5].detail.clone()).write(&mut movement);
        assert!(movement.contains("Documented principal and interest"));
        assert!(movement.contains("\"activity\":\"operating\",\"amount\":\"7\""));
        assert!(movement.contains(&format!(
            "\"activity\":\"financing\",\"amount\":\"{}\"",
            i128::MAX - 7
        )));
        assert!(movement.contains("\"leg_index\":2"));
    }

    #[test]
    fn aging_renders_effective_age_bands_exact_totals_and_undone_applications() {
        use crate::report::*;
        let amounts = VerifiedAgingAmounts {
            debits: i128::MAX,
            credits: 0,
            item_count: 1,
        };
        let report = VerifiedAging {
            book_id: [3; 16],
            known_at: 9,
            effective_through: 40,
            account_filter: Some(9),
            source_certificate_digest: [4; 32],
            bands: vec![VerifiedAgingBand {
                lower_inclusive: 0,
                upper_inclusive: None,
            }],
            items: vec![VerifiedAgedOpenItem {
                item: VerifiedOpenItem {
                    entry: 1,
                    ordinal: 0,
                    account: 9,
                    unit_id: 1,
                    debit: true,
                    effective_date: 10,
                    recorded_at: 3,
                    original: i128::MAX,
                    applied: 0,
                    applied_out: 0,
                    open: i128::MAX,
                    applications: vec![VerifiedApplication {
                        entry: 2,
                        ordinal: 1,
                        amount: 40,
                        recorded_at: 4,
                        live: false,
                    }],
                },
                age_days: 30,
                bucket: 0,
            }],
            cells: vec![VerifiedAgingCell {
                account: 9,
                unit_id: 1,
                bucket: 0,
                amounts: amounts.clone(),
            }],
            totals: vec![VerifiedAgingTotal {
                account: 9,
                unit_id: 1,
                amounts,
            }],
        };
        let checks = aging_checks(&report);
        assert_eq!(
            checks.iter().map(|check| check.name).collect::<Vec<_>>(),
            [
                "aging_parameters",
                "aging_band",
                "aging_item",
                "aging_application",
                "aging_cell",
                "aging_total",
            ]
        );
        let render = |index: usize| {
            let mut rendered = String::new();
            Json::Obj(checks[index].detail.clone()).write(&mut rendered);
            rendered
        };
        assert!(render(0).contains("no contractual due date inferred"));
        assert!(render(1).contains("\"upper_inclusive\":null"));
        assert!(render(2).contains(&format!("\"open\":\"{}\"", i128::MAX)));
        assert!(render(2).contains("\"age_days\":30"));
        assert!(render(3).contains("\"live\":false"));
        assert!(render(4).contains(&format!("\"debits\":\"{}\"", i128::MAX)));
        assert!(render(5).contains("\"credits\":\"0\""));
    }

    #[test]
    fn due_date_aging_renders_installments_unscheduled_reasons_and_history_once() {
        use crate::report::*;
        let item = VerifiedOpenItem {
            entry: 1,
            ordinal: 1,
            account: 9,
            unit_id: 1,
            debit: false,
            effective_date: 10,
            recorded_at: 3,
            original: 100,
            applied: 40,
            applied_out: 0,
            open: 60,
            applications: vec![VerifiedApplication {
                entry: 2,
                ordinal: 0,
                amount: 40,
                recorded_at: 4,
                live: true,
            }],
        };
        let mut disputed = item.clone();
        disputed.entry = 3;
        disputed.original = i128::MAX;
        disputed.applied = 0;
        disputed.open = i128::MAX;
        disputed.applications.clear();
        let report = VerifiedDueDateAging {
            book_id: [3; 16],
            known_at: 9,
            effective_through: 40,
            account_filter: Some(9),
            source_certificate_digest: [4; 32],
            bands: vec![
                VerifiedAgingBand {
                    lower_inclusive: 0,
                    upper_inclusive: Some(0),
                },
                VerifiedAgingBand {
                    lower_inclusive: 1,
                    upper_inclusive: None,
                },
            ],
            items: vec![
                VerifiedDueDateAgedItem {
                    item: item.clone(),
                    due_date: 60,
                    open: 50,
                    days_past_due: 0,
                    bucket: 0,
                },
                VerifiedDueDateAgedItem {
                    item,
                    due_date: 30,
                    open: 10,
                    days_past_due: 10,
                    bucket: 1,
                },
            ],
            cells: vec![],
            totals: vec![VerifiedAgingTotal {
                account: 9,
                unit_id: 1,
                amounts: VerifiedAgingAmounts {
                    debits: 0,
                    credits: 60,
                    item_count: 2,
                },
            }],
            unscheduled: vec![VerifiedUnscheduledItem {
                item: disputed,
                reason: VerifiedUnscheduled::Disputed { reason_code: 9 },
            }],
            unscheduled_totals: vec![VerifiedAgingTotal {
                account: 9,
                unit_id: 1,
                amounts: VerifiedAgingAmounts {
                    debits: 0,
                    credits: i128::MAX,
                    item_count: 1,
                },
            }],
        };
        let checks = due_date_aging_checks(&report);
        assert_eq!(
            checks
                .iter()
                .filter(|c| c.name == "due_date_aging_application")
                .count(),
            1
        );
        let render = |name: &str| {
            let mut rendered = String::new();
            for check in checks.iter().filter(|c| c.name == name) {
                Json::Obj(check.detail.clone()).write(&mut rendered);
            }
            rendered
        };
        assert!(render("due_date_aging_parameters").contains("no inferred maturity"));
        assert!(render("due_date_aging_item").contains("\"days_past_due\":10"));
        assert!(render("due_date_aging_item").contains("\"item_open\":\"60\""));
        assert!(render("due_date_aging_item").contains("\"open\":\"10\""));
        assert!(render("due_date_aging_unscheduled").contains("\"reason\":\"disputed\""));
        assert!(render("due_date_aging_unscheduled").contains("\"reason_code\":9"));
        assert!(
            render("due_date_aging_unscheduled_total")
                .contains(&format!("\"credits\":\"{}\"", i128::MAX))
        );
    }

    #[test]
    fn open_items_render_exact_amounts_and_undone_application_history() {
        let report = crate::report::VerifiedOpenItems {
            account_filter: Some(9),
            accounts: std::collections::BTreeMap::new(),
            items: vec![crate::report::VerifiedOpenItem {
                entry: 1,
                ordinal: 0,
                account: 9,
                unit_id: 1,
                debit: true,
                effective_date: 10,
                recorded_at: 3,
                original: i128::MAX,
                applied: 0,
                applied_out: 0,
                open: i128::MAX,
                applications: vec![crate::report::VerifiedApplication {
                    entry: 2,
                    ordinal: 1,
                    amount: 40,
                    recorded_at: 4,
                    live: false,
                }],
            }],
        };
        let checks = open_items_checks(&report);
        assert_eq!(
            checks.iter().map(|check| check.name).collect::<Vec<_>>(),
            [
                "open_items_parameters",
                "open_item",
                "open_item_application"
            ]
        );
        let mut rendered = String::new();
        Json::Obj(checks[1].detail.clone()).write(&mut rendered);
        assert!(rendered.contains(&format!("\"open\":\"{}\"", i128::MAX)));
        rendered.clear();
        Json::Obj(checks[2].detail.clone()).write(&mut rendered);
        assert!(rendered.contains("\"live\":false"));
        assert!(rendered.contains("\"amount\":\"40\""));
    }
    use std::collections::BTreeMap;

    const ACCUMULATOR: &str = include_str!("../tests/fixtures/accumulator_v1.txt");
    const CHECKPOINT: &str = include_str!("../tests/fixtures/checkpoint_v1.txt");
    const BUNDLE: &str = include_str!("../tests/fixtures/bundle_v1.txt");

    /// The pinned vectors as an in-memory file system (hex text, so the
    /// tests also exercise `--hex`).
    fn files() -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        for line in ACCUMULATOR
            .lines()
            .chain(CHECKPOINT.lines())
            .chain(BUNDLE.lines())
        {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let (name, hexed) = line.split_once(' ').unwrap();
            out.insert(name.to_string(), hexed.as_bytes().to_vec());
        }
        out
    }

    fn key_hex() -> String {
        String::from_utf8(files()["public_key"].clone()).unwrap()
    }

    fn run_with(args: &[&str], fs: &BTreeMap<String, Vec<u8>>) -> Output {
        let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
        let read = |p: &str| {
            fs.get(p)
                .cloned()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such file"))
        };
        run(&args, &read)
    }

    #[test]
    fn bundle_recipient_can_require_its_own_account_interval() {
        let fs = files();
        let key = key_hex();
        // The frozen signed account vector selects account 16 over every i32 day.
        let first = i32::MIN.to_string();
        let last = i32::MAX.to_string();
        let verify = |file, account, from, to, key: &str, extra: &[&str]| {
            let mut args = vec![
                "bundle",
                file,
                "--key",
                key,
                "--account",
                account,
                "--from",
                from,
                "--to",
                to,
                "--hex",
                "--json",
            ];
            args.extend_from_slice(extra);
            run_with(&args, &fs)
        };
        let grade = |output: &Output, name, scope, result| {
            let clause = format!(r#""check":"{name}","scope":"{scope}","result":"{result}""#);
            assert!(
                output.stdout.contains(&clause),
                "missing {clause}: {}",
                output.stdout
            );
        };
        let right = verify("bundle_account", "0x10", &first, &last, &key, &[]);
        assert_eq!(right.exit, EXIT_VERIFIED, "{}", right.stdout);
        grade(&right, "recipient_scope", "scope_index_complete", "pass");
        assert!(right.stdout.contains(
            r#""account":"0x00000000000000000000000000000010","from":-2147483648,"to":2147483647"#
        ));

        for (file, account, from, to) in [
            ("bundle_account", "17", first.as_str(), last.as_str()),
            ("bundle_account", "16", "0", last.as_str()),
            ("bundle_account", "16", first.as_str(), "0"),
            ("bundle_prefix", "16", first.as_str(), last.as_str()),
            ("bundle_entries", "16", first.as_str(), last.as_str()),
        ] {
            let receipt = if file == "bundle_prefix" {
                &["--receipt", "receipt"][..]
            } else {
                &[]
            };
            let wrong = verify(file, account, from, to, &key, receipt);
            assert_eq!(wrong.exit, EXIT_FAILED, "{file}: {}", wrong.stdout);
            grade(&wrong, "recipient_scope", "scope_index_complete", "fail");
            assert_eq!(
                wrong.stdout.matches(r#""result":"fail""#).count(),
                1,
                "{}",
                wrong.stdout
            );
            grade(&wrong, "checkpoint", "signature", "pass");
            grade(&wrong, "manifest", "manifest", "pass");
            if file == "bundle_prefix" {
                grade(&wrong, "production_receipt", "production", "pass");
            }
        }
        let wrong_key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let untrusted = verify("bundle_account", "16", &first, &last, wrong_key, &[]);
        assert_eq!(untrusted.exit, EXIT_FAILED, "{}", untrusted.stdout);
        grade(&untrusted, "checkpoint", "signature", "fail");
        grade(
            &untrusted,
            "recipient_scope",
            "scope_index_complete",
            "unrun",
        );
        let legacy = run_with(
            &["bundle", "bundle_account", "--hex", "--key", &key, "--json"],
            &fs,
        );
        assert_eq!(legacy.exit, EXIT_VERIFIED, "{}", legacy.stdout);
        assert!(!legacy.stdout.contains("recipient_scope"));

        for options in [
            &["--account", "16"][..],
            &["--from", "0", "--to", "1"],
            &["--account", "16", "--to", "1"],
            &["--account", "16", "--from", "0"],
            &["--account", "0x+1", "--from", "0", "--to", "1"],
            &["--account", "16", "--from", "1", "--to", "0"],
            &["--account", "16", "--from", "day", "--to", "1"],
            &["--account", "16", "--from", "0", "--to", "2147483648"],
            &["--account", "16", "--from", "0", "--to", "1", "--from=0"],
        ] {
            let mut args = vec![
                "bundle",
                "unopened",
                "--key",
                &key,
                "--receipt",
                "also-unopened",
            ];
            args.extend_from_slice(options);
            let args = args.into_iter().map(String::from).collect::<Vec<_>>();
            let out = run(&args, &|file| panic!("usage read {file} for {options:?}"));
            assert_eq!(out.exit, EXIT_USAGE, "{options:?}: {}", out.stderr);
        }
    }

    #[test]
    fn an_incomplete_or_malformed_ads_selection_refuses_before_reading_the_package() {
        let key = key_hex();
        let pin = "00".repeat(32);
        for flags in [
            &["--account", "1000"][..],
            &["--through", "20543"],
            &["--expect-checkpoint", &pin],
            &["--through", "today", "--expect-checkpoint", &pin],
            &["--through", "20543", "--expect-checkpoint", "xyz"],
            &["--expect-turnover", "USD:1:1"],
            &[
                "--unit-definition",
                "0:USD:2",
                "--expect-turnover",
                "EUR:1:1",
            ],
            &[
                "--unit-definition",
                "0:USD:2",
                "--expect-turnover",
                "USD:1:-1",
            ],
            &[
                "--unit-definition",
                "0:USD:2",
                "--expect-turnover",
                "USD:1.00:1",
            ],
            &[
                "--unit-definition",
                "0:USD:2",
                "--expect-turnover",
                "USD:0:340282366920938463463374607431768211456",
            ],
            &[
                "--unit-definition",
                "0:USD:2",
                "--expect-turnover",
                "USD:1:1",
                "--expect-turnover",
                "USD:1:1",
            ],
            &["--unit-definition", "USD:2"],
            &["--unit-definition", "0::2"],
            &["--unit-definition", "0:USD:39"],
            &[
                "--unit-definition",
                "0:USD:2",
                "--unit-definition",
                "0:EUR:2",
            ],
            &[
                "--unit-definition",
                "0:USD:2",
                "--unit-definition",
                "1:USD:0",
            ],
        ] {
            for command in ["ads", "saft"] {
                let mut args = vec![command, "unopened", "--key", &key];
                args.extend_from_slice(flags);
                let args = args.into_iter().map(String::from).collect::<Vec<_>>();
                let out = run(&args, &|file| panic!("read {file} for {flags:?}"));
                assert_eq!(out.exit, EXIT_USAGE, "{}", out.stderr);
            }
        }
    }

    #[test]
    fn extract_dimension_coverage_is_explicit_in_json_and_human_reports() {
        // This tests presentation of the report's coverage field. The frozen
        // signed bundle supplies an authentic bundle report, not new goldens.
        let fs = files();
        let bytes = unhex(std::str::from_utf8(&fs["bundle_prefix"]).unwrap()).unwrap();
        let trusted = key(&key_hex()).unwrap_or_else(|_| panic!("pinned key is malformed"));
        let bundle = verify_bundle(&bytes, &[trusted], None).unwrap();
        assert!(bundle.verified());
        let mut extract = AdsReport::new(bundle, "2026-03-31".into(), Some(7));
        for (coverage, expected, label) in [
            (None, "null", "not_authenticated"),
            (Some(2), "2", "complete_native_leg_identities"),
            (Some(0), "0", "complete_native_leg_identities"),
        ] {
            extract.dimension_rows = coverage;
            let checks = ads_checks(&extract, "ads_extract");
            let json = report("ads", true, &checks).stdout;
            assert!(
                json.contains(&format!("\"dimension_rows\":{expected}")),
                "{json}"
            );
            assert!(
                json.contains(&format!("\"dimension_coverage\":\"{label}\"")),
                "{json}"
            );
            let human = report("ads", false, &checks).stdout;
            assert!(
                human.contains(&format!("dimension_rows: {expected}")),
                "{human}"
            );
            assert!(human.contains(label), "{human}");
        }
    }

    /// `bundle` grades every predicate: the pinned bundles verify with the
    /// pinned key, the prefix bundle with its receipt; a receipt over
    /// another bundle fails only its own check; another key fails the
    /// checkpoint and leaves what rests on it unrun (exit 8); a missing key
    /// and `--receipt` on another command are usage (exit 2).
    #[test]
    fn bundles_are_graded_predicate_by_predicate() {
        let fs = files();
        let key = key_hex();
        for name in ["bundle_prefix", "bundle_account", "bundle_entries"] {
            let out = run_with(&["bundle", name, "--key", &key, "--hex", "--json"], &fs);
            assert_eq!(out.exit, 0, "{name}: {}", out.stdout);
            assert!(
                out.stdout.contains("\"verdict\":\"verified\""),
                "{}",
                out.stdout
            );
        }
        let with_receipt: [&str; 7] = [
            "bundle",
            "bundle_prefix",
            "--key",
            &key,
            "--receipt",
            "receipt",
            "--hex",
        ];
        let out = run_with(&with_receipt, &fs);
        assert_eq!(out.exit, 0, "{}", out.stdout);
        assert!(
            out.stdout.contains("PASS production_receipt (production)"),
            "{}",
            out.stdout
        );
        let mut elsewhere = with_receipt;
        elsewhere[1] = "bundle_account";
        let out = run_with(&elsewhere, &fs);
        assert_eq!(out.exit, 8);
        assert_eq!(out.stdout.matches("FAIL ").count(), 1, "{}", out.stdout);
        assert!(
            out.stdout.contains("FAIL production_receipt"),
            "{}",
            out.stdout
        );
        let other = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let out = run_with(
            &[
                "bundle",
                "bundle_entries",
                "--key",
                other,
                "--hex",
                "--json",
            ],
            &fs,
        );
        assert_eq!(out.exit, 8);
        assert!(
            out.stdout.contains("\"result\":\"unrun\""),
            "{}",
            out.stdout
        );
        assert_eq!(run_with(&["bundle", "bundle_prefix", "--hex"], &fs).exit, 2);
        let out = run_with(
            &[
                "checkpoint",
                "checkpoint",
                "--key",
                &key,
                "--receipt",
                "receipt",
                "--hex",
            ],
            &fs,
        );
        assert_eq!(out.exit, 2);
        assert!(
            out.stderr
                .contains("`--receipt` does not apply to `checkpoint`"),
            "{}",
            out.stderr
        );
    }

    #[test]
    fn help_is_exit_zero_and_names_every_command() {
        for args in [&[][..], &["--help"][..], &["help"][..]] {
            let out = run_with(args, &files());
            assert_eq!(out.exit, 0);
            for c in COMMANDS {
                assert!(out.stdout.contains(c), "{c}");
            }
        }
    }

    /// Every command over the pinned vectors verifies, in both modes, and
    /// the JSON report is one deterministic line naming each check's scope.
    #[test]
    fn the_pinned_vectors_verify_through_every_command() {
        let fs = files();
        let key = key_hex();
        let cases: Vec<Vec<&str>> = vec![
            vec!["state", "state"],
            vec!["checkpoint", "checkpoint", "--key", &key],
            vec![
                "inclusion",
                "inclusion",
                "--checkpoint",
                "checkpoint",
                "--key",
                &key,
            ],
            vec![
                "prefix",
                "prefix",
                "--checkpoint",
                "checkpoint",
                "--key",
                &key,
            ],
            vec![
                "balance",
                "balance",
                "--checkpoint",
                "checkpoint",
                "--key",
                &key,
            ],
            vec![
                "scope",
                "scope",
                "--checkpoint",
                "checkpoint",
                "--key",
                &key,
                "--account",
                "0x10",
                "--from",
                "20527",
                "--to",
                "20527",
                "--prefix",
                "prefix",
            ],
            vec![
                "scope",
                "scope_empty",
                "--checkpoint",
                "checkpoint",
                "--key",
                &key,
                "--account",
                "32",
                "--from",
                "20528",
                "--to",
                "20600",
            ],
        ];
        for case in cases {
            let mut args = case.clone();
            args.push("--hex");
            let text = run_with(&args, &fs);
            assert_eq!(text.exit, 0, "{case:?}: {}{}", text.stdout, text.stderr);
            assert!(text.stdout.contains("VERIFIED"), "{}", text.stdout);
            args.push("--json");
            let json = run_with(&args, &fs);
            assert_eq!(json.exit, 0, "{case:?}");
            assert!(
                json.stdout.starts_with("{\"v\":1,\"tool\":\"fa-verify\""),
                "{}",
                json.stdout
            );
            assert!(json.stdout.contains("\"verdict\":\"verified\""));
            assert_eq!(json.stdout.lines().count(), 1);
            assert_eq!(run_with(&args, &fs), json, "deterministic");
        }
        let scope = run_with(
            &[
                "scope",
                "scope",
                "--checkpoint",
                "checkpoint",
                "--key",
                &key,
                "--account",
                "0x10",
                "--from",
                "20527",
                "--to",
                "20527",
                "--prefix",
                "prefix",
                "--hex",
                "--json",
            ],
            &fs,
        );
        assert!(scope.stdout.contains("\"scope\":\"scope_index_complete\""));
        assert!(scope.stdout.contains("recomputed from the complete prefix"));
        let balance = run_with(
            &[
                "balance",
                "balance",
                "--checkpoint",
                "checkpoint",
                "--key",
                &key,
                "--hex",
                "--json",
            ],
            &fs,
        );
        assert!(balance.stdout.contains("\"scope\":\"membership_only\""));
    }

    #[test]
    fn report_expectation_is_a_digest_and_invalid_syntax_precedes_io() {
        let key = key_hex();
        // This digest is a small-order curve encoding. Digests are not keys:
        // successful syntax admission must reach the nonexistent bundle file.
        let digest = "00".repeat(32);
        let missing = |_: &str| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "fixture"));
        let args = [
            "report", "missing", "--key", &key, "--expect", &digest, "--json",
        ]
        .map(str::to_string);
        assert_eq!(run(&args, &missing).exit, EXIT_IO);
        let no_read = |_: &str| -> std::io::Result<Vec<u8>> {
            panic!("invalid report digest must refuse before any file read")
        };
        let malformed = [
            "report",
            "missing",
            "--key",
            &key,
            "--expect",
            "not-a-digest",
        ]
        .map(str::to_string);
        assert_eq!(run(&malformed, &no_read).exit, EXIT_USAGE);
    }

    #[test]
    fn recipient_instant_usage_is_checked_before_io() {
        let key = key_hex();
        let no_read = |_: &str| -> std::io::Result<Vec<u8>> { panic!("unexpected file access") };
        for value in [
            "",
            "-1",
            "+1",
            "1.0",
            "2026-01-01T00:00:00Z",
            "18446744073709551616",
        ] {
            let args =
                ["report", "missing", "--key", &key, "--expect-utc-ns", value].map(str::to_string);
            assert_eq!(run(&args, &no_read).exit, EXIT_USAGE, "{value}");
        }
        for args in [
            vec![
                "report",
                "missing",
                "--expect-utc-ns",
                "42",
                "--expect-utc-ns=42",
            ],
            vec!["bundle", "missing", "--expect-utc-ns", "42"],
        ] {
            let args = args.into_iter().map(str::to_string).collect::<Vec<_>>();
            assert_eq!(run(&args, &no_read).exit, EXIT_USAGE);
        }
        assert_eq!(expected_report_instant("0").unwrap(), 0);
        assert_eq!(
            expected_report_instant("18446744073709551615").unwrap(),
            u64::MAX
        );
    }

    #[test]
    fn equity_diff_request_input_preserves_digest_pin_and_refuses_conflicting_profiles() {
        let key = key_hex();
        let no_read = |_: &str| -> std::io::Result<Vec<u8>> {
            panic!("conflicting equity request profiles must refuse before file I/O")
        };
        for extra in [
            ["--units", "0"],
            ["--base-unit", "1"],
            ["--view", "detail"],
            ["--equity-diff-request", "again"],
        ] {
            let args = [
                "report",
                "missing",
                "--key",
                &key,
                "--equity-diff-request",
                "request",
                extra[0],
                extra[1],
            ]
            .map(str::to_string);
            assert_eq!(run(&args, &no_read).exit, EXIT_USAGE);
        }
        let args = [
            "report",
            "missing",
            "--key",
            &key,
            "--equity-diff-request",
            "request",
            "--expect",
            &"00".repeat(32),
        ]
        .map(str::to_string);
        let malformed = |path: &str| {
            assert_eq!(path, "request");
            Ok(b"a bundle is not an independent accounting question".to_vec())
        };
        assert_eq!(run(&args, &malformed).exit, EXIT_USAGE);
        let expected = crate::report::EquityRollForwardDiffRequest {
            before: 7,
            after: 8,
            label: "Equity".into(),
            effective_from: 10,
            effective_through: 20,
            units: vec![1],
            issuance_accounts: vec![30],
            distribution_accounts: vec![31],
        }
        .canonical_bytes()
        .unwrap();
        let files = |path: &str| {
            if path == "request" {
                Ok(expected.clone())
            } else {
                assert_eq!(path, "missing");
                Err(std::io::Error::new(std::io::ErrorKind::NotFound, "fixture"))
            }
        };
        assert_eq!(run(&args, &files).exit, EXIT_IO);
    }

    #[test]
    fn equity_diff_rendering_preserves_exact_amounts_source_sides_and_case_scope() {
        use crate::report::{
            EquityActivityKind, EquityMovement, EquityRollForwardDiffLine,
            EquityRollForwardDiffUnit, VerifiedEquityRollForward, VerifiedEquityRollForwardDiff,
        };
        let before = VerifiedEquityRollForward {
            format_version: 2,
            book_id: [7; 16],
            known_at: 7,
            label: "Equity".into(),
            effective_from: 10,
            effective_through: 20,
            source_certificate_digest: [1; 32],
            issuance_accounts: vec![30],
            distribution_accounts: vec![31],
            accounts: vec![],
            units: vec![],
            movements: vec![],
        };
        let mut after = before.clone();
        after.known_at = 8;
        after.movements.push(EquityMovement {
            entry_digest: [4; 32],
            leg_index: 0,
            recorded_seq: 8,
            effective_day: 10,
            class: 15,
            kind: EquityActivityKind::PriorPeriodAdjustment,
            account_id: 30,
            unit_id: 1,
            debits: 80,
            credits: 0,
            case_ordinal: Some(7),
            relates_to: Some(("cy".into(), "FY2025".into())),
        });
        let comparison = VerifiedEquityRollForwardDiff {
            before,
            after,
            before_digest: [2; 32],
            after_digest: [3; 32],
            units: vec![EquityRollForwardDiffUnit {
                unit_id: 1,
                lines: vec![EquityRollForwardDiffLine {
                    code: "prior_period_adjustments",
                    before: 0,
                    after: -80,
                    delta: -80,
                }],
            }],
        };
        let output = report("report", true, &equity_diff_checks(&comparison));
        assert_eq!(output.exit, EXIT_VERIFIED);
        for expected in [
            "equity_diff_parameters",
            "\"independent_request_matched\":true",
            "\"economic_treatment_verified\":false",
            "\"approval_admission_verified\":false",
            "\"comparison_side\":\"before\"",
            "\"comparison_side\":\"after\"",
            "\"delta\":\"-80\"",
            "\"case_ordinal\":7",
            "FY2025",
        ] {
            assert!(
                output.stdout.contains(expected),
                "{expected}: {}",
                output.stdout
            );
        }
    }

    #[test]
    fn general_ledger_detail_view_syntax_precedes_io_and_source_failure_emits_no_detail() {
        let key = key_hex();
        let no_read = |_: &str| -> std::io::Result<Vec<u8>> {
            panic!("invalid detail arguments must refuse before any file read")
        };
        for arguments in [
            vec!["report", "missing", "--key", &key, "--view", "summary"],
            vec!["report", "missing", "--key", &key, "--view", ""],
            vec!["report", "missing", "--key", &key, "--view"],
            vec![
                "report", "missing", "--key", &key, "--view", "detail", "--view", "detail",
            ],
            vec!["bundle", "missing", "--key", &key, "--view", "detail"],
        ] {
            let args: Vec<String> = arguments.into_iter().map(str::to_string).collect();
            assert_eq!(run(&args, &no_read).exit, EXIT_USAGE);
        }
        let args = [
            "report", "broken", "--key", &key, "--view", "detail", "--json",
        ]
        .map(str::to_string);
        let broken = |_: &str| Ok(b"not a report bundle".to_vec());
        let output = run(&args, &broken);
        assert_eq!(output.exit, EXIT_FAILED);
        assert!(!output.stdout.contains("general_ledger_detail"));
        assert!(!output.stdout.contains("general_ledger_cell"));
        assert!(!output.stdout.contains("detail_output_digest"));
    }

    #[test]
    fn statement_unit_input_is_bounded_canonical_and_refused_before_io() {
        let key = key_hex();
        let no_read = |_: &str| -> std::io::Result<Vec<u8>> {
            panic!("invalid statement unit parameters must refuse before file I/O")
        };
        for units in [
            "",
            ",",
            "0,",
            "0,,1",
            "1,0",
            "0,0",
            "-1",
            "+1",
            "1.0",
            "0, 1",
            "4294967296",
        ] {
            let args = [
                "report", "missing", "--key", &key, "--units", units, "--json",
            ]
            .map(str::to_string);
            let output = run(&args, &no_read);
            assert_eq!(output.exit, EXIT_USAGE, "{units}: {}", output.stdout);
        }
        for count in [4095, 4096] {
            let input = (0..count)
                .map(|id| id.to_string())
                .collect::<Vec<_>>()
                .join(",");
            let parsed =
                statement_units(&input).unwrap_or_else(|_| panic!("valid boundary {count}"));
            assert_eq!(parsed.len(), count);
        }
        let oversized = (0..4097)
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let args = ["report", "missing", "--key", &key, "--units", &oversized].map(str::to_string);
        assert_eq!(run(&args, &no_read).exit, EXIT_USAGE);
        assert_eq!(
            statement_units("0,1,4294967295").unwrap_or_else(|_| panic!("u32 boundary")),
            vec![0, 1, u32::MAX]
        );
        let misplaced = ["bundle", "missing", "--key", &key, "--units", "0"].map(str::to_string);
        assert_eq!(run(&misplaced, &no_read).exit, EXIT_USAGE);
        let repeated = [
            "report", "missing", "--key", &key, "--units", "0", "--units", "1",
        ]
        .map(str::to_string);
        assert_eq!(run(&repeated, &no_read).exit, EXIT_USAGE);
        let missing = |_: &str| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "fixture"));
        let valid = ["report", "missing", "--key", &key, "--units", "0,1"].map(str::to_string);
        assert_eq!(run(&valid, &missing).exit, EXIT_IO);
    }

    #[test]
    fn statement_result_preserves_exact_columns_and_declares_unit_premise() {
        let statement = crate::report::VerifiedStatement {
            definition_name: "income-statement".into(),
            definition_version: 1,
            definition_digest: [7; 32],
            mappings: Vec::new(),
            kind: "IncomeStatement",
            columns: vec![
                crate::report::StatementColumn {
                    label: "current".into(),
                    periods: vec!["FY2026-P01".into()],
                    effective_from: Some(20_454),
                    effective_through: 20_484,
                },
                crate::report::StatementColumn {
                    label: "comparative".into(),
                    periods: vec!["FY2025-P01".into()],
                    effective_from: Some(20_089),
                    effective_through: 20_119,
                },
            ],
            lines: vec![crate::report::StatementLine {
                code: "income".into(),
                label: "Net income".into(),
                unit: 0,
                amounts: vec![i128::MAX, i128::MIN],
            }],
            units: vec![0, 1],
        };
        let checks = statement_checks(&statement, "recipient-supplied");
        let output = report("report", true, &checks);
        assert_eq!(output.exit, EXIT_VERIFIED);
        assert!(
            output
                .stdout
                .contains("\"unit_universe_source\":\"recipient-supplied\"")
        );
        assert!(
            output
                .stdout
                .contains("not authenticated by the checkpoint prefix")
        );
        assert!(
            output
                .stdout
                .contains("independent approval is not established")
        );
        assert!(output.stdout.contains("\"units\":[0,1]"));
        assert!(output.stdout.contains("\"label\":\"comparative\""));
        assert!(output.stdout.contains("\"periods\":[\"FY2025-P01\"]"));
        assert!(output.stdout.contains(&format!(
            "\"amounts\":[\"{}\",\"{}\"]",
            i128::MAX,
            i128::MIN
        )));
        let human = report("report", false, &checks);
        assert!(human.stdout.contains("statement_line (recomputation)"));
        assert!(human.stdout.contains("recipient-supplied"));
        assert!(human.stdout.contains(&i128::MIN.to_string()));
    }

    #[test]
    fn lot_base_unit_syntax_and_conflicting_profiles_are_refused_before_io() {
        let key = key_hex();
        let no_read = |_: &str| -> std::io::Result<Vec<u8>> {
            panic!("invalid lot base expectation must refuse before file I/O")
        };
        for value in ["", "-1", "+1", "1.0", "1,2", " 1", "4294967296"] {
            let args = [
                "report",
                "missing",
                "--key",
                &key,
                "--base-unit",
                value,
                "--json",
            ]
            .map(str::to_string);
            assert_eq!(run(&args, &no_read).exit, EXIT_USAGE, "{value}");
        }
        for args in [
            vec!["bundle", "missing", "--key", &key, "--base-unit", "0"],
            vec![
                "report",
                "missing",
                "--key",
                &key,
                "--base-unit",
                "0",
                "--units",
                "0,1",
            ],
            vec![
                "report",
                "missing",
                "--key",
                &key,
                "--base-unit",
                "0",
                "--base-unit",
                "1",
            ],
        ] {
            assert_eq!(
                run(
                    &args.into_iter().map(str::to_string).collect::<Vec<_>>(),
                    &no_read
                )
                .exit,
                EXIT_USAGE
            );
        }
        let missing = |_: &str| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "fixture"));
        for value in ["0", "4294967295"] {
            let args =
                ["report", "missing", "--key", &key, "--base-unit", value].map(str::to_string);
            assert_eq!(run(&args, &missing).exit, EXIT_IO);
        }
    }

    #[test]
    fn lot_result_preserves_cost_only_relief_and_declares_the_base_premise() {
        use crate::report::{VerifiedLot, VerifiedLotAmount, VerifiedLotRelief, VerifiedLots};
        let amount = |unit, mantissa| VerifiedLotAmount { unit, mantissa };
        let schedule = VerifiedLots {
            book_id: [3; 16],
            known_at: 20,
            effective_through: Some(30),
            account: 7,
            account_code: "1400".into(),
            account_name: "Inventory".into(),
            base_unit: 0,
            dimensioned: false,
            source_certificate_digest: [5; 32],
            lots: vec![VerifiedLot {
                entry: 11,
                entry_digest: [9; 32],
                qty_ordinal: 0,
                cost_ordinal: 2,
                account: 7,
                dimensions: Vec::new(),
                debit: true,
                effective_date: 10,
                recorded_at: 3,
                original_quantity: amount(10, 10),
                relieved_quantity: amount(10, 10),
                open_quantity: amount(10, 0),
                original_cost: amount(0, 100),
                relieved_cost: amount(0, 60),
                open_cost: amount(0, 40),
                relieves: vec![VerifiedLotRelief {
                    disposal_entry: 12,
                    qty_ordinal: None,
                    cost_ordinal: Some(2),
                    quantity: amount(10, 0),
                    cost: amount(0, 40),
                    recorded_at: 6,
                    live: false,
                }],
            }],
        };
        let checks = lots_checks(&schedule);
        assert_eq!(
            checks.iter().map(|check| check.name).collect::<Vec<_>>(),
            ["lots_parameters", "lot_row", "lot_relief"]
        );
        let output = report("report", true, &checks);
        assert_eq!(output.exit, EXIT_VERIFIED);
        for expected in [
            "\"base_unit_source\":\"recipient_expectation\"",
            "\"cost_flow_law_admission\":\"not_judged\"",
            "\"quantity_ordinal\":null",
            "\"quantity\":\"0\"",
            "\"cost\":\"40\"",
            "\"live\":false",
            "\"open_quantity\":\"0\"",
            "\"open_cost\":\"40\"",
        ] {
            assert!(
                output.stdout.contains(expected),
                "missing {expected}: {}",
                output.stdout
            );
        }
        assert!(!output.stdout.contains("\"dimensions\""));
        let mut attributed = schedule;
        attributed.dimensioned = true;
        attributed.lots[0].dimensions = vec![(2, 101), (4, 401)];
        let output = report("report", true, &lots_checks(&attributed));
        for expected in [
            "\"dimensioned\":true",
            "\"dimension_partition\":\"exact_complete_set\"",
            "\"dimensions\":[{\"kind\":2,\"value\":\"00000000000000000000000000000065\"},{\"kind\":4,\"value\":\"00000000000000000000000000000191\"}]",
        ] {
            assert!(output.stdout.contains(expected), "{}", output.stdout);
        }
        attributed.lots.clear();
        let empty = report("report", true, &lots_checks(&attributed));
        assert!(empty.stdout.contains("\"dimensioned\":true"));
        assert!(empty.stdout.contains("\"lots\":0"));
    }

    /// A tampered artifact, an untrusted key, or a question the proof does
    /// not answer each exit 8 with the failing check named; nothing about
    /// the artifact ever exits 0 or 2 then.
    #[test]
    fn tampered_artifacts_and_wrong_questions_exit_8() {
        let key = key_hex();
        let mut fs = files();
        let flip = |fs: &mut BTreeMap<String, Vec<u8>>, name: &str, at: usize| {
            let v = fs.get_mut(name).unwrap();
            v[at] = if v[at] == b'0' { b'1' } else { b'0' };
        };
        flip(&mut fs, "checkpoint", 200);
        let out = run_with(
            &[
                "prefix",
                "prefix",
                "--checkpoint",
                "checkpoint",
                "--key",
                &key,
                "--hex",
                "--json",
            ],
            &fs,
        );
        assert_eq!(out.exit, 8, "{}", out.stdout);
        assert!(out.stdout.contains("\"verdict\":\"failed\""));
        assert!(
            out.stdout
                .contains("\"check\":\"checkpoint\",\"scope\":\"signature\",\"result\":\"fail\"")
        );

        let fs = files();
        // A valid key that did not sign (RFC 8032 TEST 1's public key).
        let other = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let out = run_with(&["checkpoint", "checkpoint", "--key", other, "--hex"], &fs);
        assert_eq!(out.exit, 8);
        assert!(
            out.stdout.contains("no signature by a key you trust"),
            "{}",
            out.stdout
        );
        // A key that cannot be trusted at all (the identity, a small-order
        // point) is refused at admission (ruling 3392), as usage.
        let identity = format!("01{}", "00".repeat(31));
        let out = run_with(
            &["checkpoint", "checkpoint", "--key", &identity, "--hex"],
            &fs,
        );
        assert_eq!(out.exit, 2, "{}", out.stderr);
        assert!(out.stderr.contains("small-order"), "{}", out.stderr);

        let mut fs = files();
        flip(&mut fs, "inclusion", 300);
        let out = run_with(
            &[
                "inclusion",
                "inclusion",
                "--checkpoint",
                "checkpoint",
                "--key",
                &key,
                "--hex",
            ],
            &fs,
        );
        assert_eq!(out.exit, 8, "{}", out.stdout);
        assert!(out.stdout.contains("PASS checkpoint") && out.stdout.contains("FAIL inclusion"));

        let fs = files();
        let out = run_with(
            &[
                "scope",
                "scope",
                "--checkpoint",
                "checkpoint",
                "--key",
                &key,
                "--account",
                "0x10",
                "--from",
                "20527",
                "--to",
                "20528",
                "--hex",
            ],
            &fs,
        );
        assert_eq!(out.exit, 8, "another question");
        assert!(
            out.stdout.contains("another scope than the one asked"),
            "{}",
            out.stdout
        );

        let out = run_with(
            &[
                "doc-commit",
                "state",
                "--kind",
                "1",
                "--expect",
                &"00".repeat(32),
                "--hex",
            ],
            &fs,
        );
        assert_eq!(out.exit, 8);
    }

    /// Usage errors exit 2, name what was wrong and how to fix it, and
    /// suggest the closest command or flag.
    #[test]
    fn usage_errors_exit_2_and_name_the_fix() {
        let fs = files();
        let key = key_hex();
        let out = run_with(&["chekpoint", "checkpoint", "--key", &key], &fs);
        assert_eq!(out.exit, 2);
        assert!(
            out.stderr.contains("did you mean `checkpoint`?"),
            "{}",
            out.stderr
        );
        let out = run_with(&["checkpoint", "checkpoint", "--kye", &key], &fs);
        assert_eq!(out.exit, 2);
        assert!(
            out.stderr.contains("did you mean `--key`?"),
            "{}",
            out.stderr
        );
        let out = run_with(&["checkpoint", "checkpoint", "--hex"], &fs);
        assert_eq!(out.exit, 2);
        assert!(out.stderr.contains("--key"), "{}", out.stderr);
        let out = run_with(
            &[
                "prefix",
                "missing",
                "--checkpoint",
                "checkpoint",
                "--key",
                &key,
                "--hex",
                "--json",
            ],
            &fs,
        );
        assert_eq!(out.exit, 5, "an unreadable input is I/O (5), not usage");
        assert!(
            out.stdout.contains("\"verdict\":\"io_error\"")
                && out.stdout.contains("cannot read `missing`")
        );
        let out = run_with(
            &[
                "scope",
                "scope",
                "--checkpoint",
                "checkpoint",
                "--key",
                &key,
                "--hex",
            ],
            &fs,
        );
        assert_eq!(out.exit, 2, "a scope needs the caller's question");
        let out = run_with(&["state", "state"], &fs);
        assert_eq!(
            out.exit, 8,
            "hex text read as raw bytes does not decode: a verification failure"
        );
    }

    #[test]
    fn numeric_audit_json_keeps_full_width_thresholds_and_monetary_results_exact() {
        use crate::report::{
            VerifiedProcedure, VerifiedProcedureFinding, VerifiedProcedureParameters,
            VerifiedProcedureStatistic,
        };
        let mut run = VerifiedProcedure {
            procedure: "numbers.threshold_splitting".into(),
            version: 1,
            book_id: [1; 16],
            known_at: 7,
            effective_through: None,
            parameters: VerifiedProcedureParameters::ThresholdSplitting {
                currency_iso4217: 840,
                floor: 1i128 << 100,
                min_count: 2,
                threshold: i128::MAX,
                window_days: u32::MAX,
            },
            population: 2,
            live_entries: 2,
            live_legs: 4,
            comparisons: 2,
            findings: vec![VerifiedProcedureFinding {
                entry: Some(11),
                severity: 3,
                statistic: VerifiedProcedureStatistic::SplitTotal {
                    mantissa: i128::MAX,
                    scale: 2,
                    entries: vec![11, 12],
                },
                population: 2,
                narrative: "exact source observations".into(),
            }],
            parameters_digest: [2; 32],
            inputs_digest: [3; 32],
            findings_digest: [4; 32],
            policy_oid: [5; 32],
            decision_card: Vec::new(),
            decision_card_digest: [6; 32],
        };
        let render = |run: &VerifiedProcedure| {
            let mut text = String::new();
            Json::List(procedure_checks(run).iter().map(Check::json).collect()).write(&mut text);
            text
        };
        let json = render(&run);
        assert!(json.contains(&format!("\"threshold\":\"{}\"", i128::MAX)));
        assert!(json.contains(&format!("\"floor\":\"{}\"", 1i128 << 100)));
        assert!(json.contains("\"window_days\":4294967295"));
        assert!(json.contains("\"min_count\":2"));
        assert!(json.contains(&format!("\"value\":\"{}\"", i128::MAX)));
        assert!(json.contains("\"statistic\":\"split_total\""));
        assert!(json.contains("\"entries\":[\"0000000000000000000000000000000b\""));
        run.procedure = "graph.structuring".into();
        run.version = 2;
        run.parameters = VerifiedProcedureParameters::GraphStructuring {
            currency_iso4217: 840,
            floor: 0,
            min_count: 1,
            threshold: i128::MAX,
            window_days: u32::MAX,
        };
        run.findings[0].entry = None;
        run.findings[0].statistic = VerifiedProcedureStatistic::StructuredTransfers {
            from: 10,
            to: 20,
            unit: 1,
            entity: Some(30),
            transfers: 3,
            mantissa: i128::MAX,
            scale: 2,
            entries: vec![11, 12],
        };
        let json = render(&run);
        assert!(json.contains("\"statistic\":\"chain_mantissa\""));
        assert!(json.contains("\"from_account\":\"0000000000000000000000000000000a\""));
        assert!(json.contains("\"to_account\":\"00000000000000000000000000000014\""));
        assert!(json.contains("\"legal_entity\":\"0000000000000000000000000000001e\""));
        assert!(json.contains("\"transfers\":3"));
        assert!(json.contains(&format!("\"value\":\"{}\"", i128::MAX)));
        run.procedure = "graph.round_trips".into();
        run.parameters = VerifiedProcedureParameters::GraphRoundTrips {
            max_hops: 8,
            max_search_steps: 250_000,
            period_end_days: 7,
            window_days: 5,
        };
        run.findings[0].statistic = VerifiedProcedureStatistic::RoundTripCycle {
            hops: vec![(11, 10), (12, 20), (13, 40)],
            unit: 1,
            entity: Some(30),
            mantissa: i128::MAX,
            scale: 2,
        };
        let json = render(&run);
        assert!(json.contains("\"statistic\":\"round_trip_mantissa\""));
        assert!(json.contains("\"max_hops\":8"));
        assert!(json.contains("\"hop_count\":3"));
        assert!(json.contains("\"entries\":[\"0000000000000000000000000000000b\",\"0000000000000000000000000000000c\",\"0000000000000000000000000000000d\"]"));
        assert!(json.contains("\"accounts\":[\"0000000000000000000000000000000a\",\"00000000000000000000000000000014\",\"00000000000000000000000000000028\"]"));
        assert!(json.contains("\"legal_entity\":\"0000000000000000000000000000001e\""));
        assert!(json.contains(&format!("\"value\":\"{}\"", i128::MAX)));
        run.procedure = "numbers.relative_size_factor".into();
        run.parameters = VerifiedProcedureParameters::RelativeSizeFactor {
            min_rsf_bps: 50_000,
            min_subset_size: 3,
        };
        run.findings[0].statistic = VerifiedProcedureStatistic::RelativeSizeFactor {
            basis_points: i128::MAX,
            largest_entry: 11,
            second_entry: 12,
            account: None,
        };
        let json = render(&run);
        assert!(json.contains("\"min_rsf_bps\":50000"));
        assert!(json.contains("\"account\":null"));
        assert!(json.contains("\"statistic\":\"rsf_bps\""));
        assert!(json.contains(&format!("\"value\":\"{}\"", i128::MAX)));
        run.procedure = "solvency.balance_sheet_test".into();
        run.version = 3;
        run.parameters = VerifiedProcedureParameters::BalanceSheetSolvency {
            fair_value_haircut_bps: 2_500,
        };
        run.findings[0].severity = 4;
        run.findings[0].statistic = VerifiedProcedureStatistic::InsolvencyDeficit {
            unit: 1,
            amount: i128::MAX,
            scale: 2,
            accounts: vec![10, 20],
            entries: vec![11, 12],
        };
        let json = render(&run);
        assert!(json.contains("\"statistic\":\"insolvency_deficit\""));
        assert!(json.contains("\"fair_value_haircut_bps\":2500"));
        assert!(json.contains("\"severity\":\"critical\""));
        assert!(json.contains("\"unit\":1"));
        assert!(json.contains("\"scale\":2"));
        assert!(json.contains("\"accounts\":[\"0000000000000000000000000000000a\",\"00000000000000000000000000000014\"]"));
        assert!(json.contains("\"entries\":[\"0000000000000000000000000000000b\",\"0000000000000000000000000000000c\"]"));
        assert!(json.contains(&format!("\"value\":\"{}\"", i128::MAX)));
        run.findings[0].statistic = VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
            unit: 1,
            entity: Some(30),
            amount: 3,
            scale: 2,
            accounts: vec![10, 20],
            entries: vec![11, 12],
            documents: vec![[7; 32]],
            instruments: vec![],
        };
        let json = render(&run);
        assert!(json.contains("\"statistic\":\"insolvency_deficit\""));
        assert!(json.contains("\"value\":\"3\""));
        assert!(json.contains("\"valuation_basis\":\"authenticated_account_schedule\""));
        assert!(json.contains("\"legal_entity\":\"0000000000000000000000000000001e\""));
        assert!(json.contains(&format!("\"documents\":[\"{}\"]", "07".repeat(32))));
        let VerifiedProcedureStatistic::ValuedInsolvencyDeficit { instruments, .. } =
            &mut run.findings[0].statistic
        else {
            unreachable!()
        };
        instruments.push(31);
        let json = render(&run);
        assert!(json.contains("\"valuation_basis\":\"authenticated_instrument_schedule\""));
        assert!(json.contains("\"instruments\":[\"0000000000000000000000000000001f\"]"));

        run.procedure = "aging.inventory".into();
        run.parameters = VerifiedProcedureParameters::InventoryAging { stale_days: 90 };
        run.findings[0].severity = 3;
        run.findings[0].statistic = VerifiedProcedureStatistic::StaleInventory {
            account: 10,
            unit: 2,
            amount: 3,
            scale: 0,
            legs: vec![(11, 0), (12, 2)],
        };
        let json = render(&run);
        assert!(json.contains("\"statistic\":\"stale_inventory_balance\""));
        assert!(json.contains("\"stale_days\":90"));
        assert!(json.contains("\"unit\":2"));
        assert!(json.contains("\"scale\":0"));
        assert!(json.contains("\"account\":\"0000000000000000000000000000000a\""));
        assert!(json.contains("\"legs\":[{\"entry\":\"0000000000000000000000000000000b\",\"ordinal\":0},{\"entry\":\"0000000000000000000000000000000c\",\"ordinal\":2}]"));
        assert!(
            json.contains("\"value\":\"3\""),
            "even small whole-unit amounts stay strings"
        );
        run.procedure = "recon.intercompany".into();
        run.version = 3;
        run.parameters = VerifiedProcedureParameters::IntercompanyCoverage;
        run.findings[0].entry = Some(11);
        run.findings[0].severity = 4;
        run.findings[0].statistic = VerifiedProcedureStatistic::IntercompanyUndeclared {
            account: 10,
            ordinal: 256,
            unit: 0,
            amount: i128::MAX,
            scale: 2,
            period: Some("FY2026-P01".into()),
        };
        let json = render(&run);
        assert!(json.contains("\"statistic\":\"intercompany_undeclared\""));
        assert!(json.contains(
            "\"coverage_scope\":\"native declared pairs and live intercompany role legs\""
        ));
        assert!(json.contains("\"posting_admission\":\"not_judged\""));
        assert!(json.contains("\"ordinal\":256"));
        assert!(json.contains("\"period\":\"FY2026-P01\""));
        assert!(json.contains(&format!("\"value\":\"{}\"", i128::MAX)));
    }

    #[test]
    fn json_strings_are_escaped() {
        let mut out = String::new();
        Json::Str("a\"b\\c\nd\u{1}".into()).write(&mut out);
        assert_eq!(out, "\"a\\\"b\\\\c\\nd\\u0001\"");
        assert_eq!(distance("chekpoint", "checkpoint"), 1);
        assert_eq!(distance("--kye", "--key"), 1);
    }
}
