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
//!                [--certification C]             an evidence bundle, optional recipient interval
//!                                                and FRE 902(11) certification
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
mod filing_tieout;
mod group_certificate;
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
    ExtractSelection, attestation_signatures_check, bundle_checks, certification_checks,
    extract_units, extract_verdict, recipient_bundle_checkpoint, recipient_bundle_scope,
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
use crate::bundle::{BundleCheck, BundleReport, BundleScope, Completeness, Grade, verify_bundle};
use crate::checkpoint::{CheckpointError, SignedCheckpoint, verify_checkpoint};
use crate::document::doc_commit;
use crate::envelope::LeafEnvelope;
use crate::production::verify_fre_902_11_certification;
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
               [--balance ACCOUNT:UNIT:YYYY-MM-DD] [--expect-checkpoint HEX64] [--certification C]
                                                an evidence bundle (.fab) or totals-only bundle
                                                (`fa:totals-bundle:v1`), every predicate graded;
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
  multi-book   <run> [--expect-run-digest H | --expect H] [--expect-group-run H]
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
                                                With --include-group at export, also recompute the
                                                group run digest (fa consolidate's run_digest);
                                                --expect-group-run pins it to the run digest a
                                                group-certificate verified, tying this run to that
                                                month's certificate.
  solvency     <envelope> [--expect H] [--pin-maturity OID:DAY ...]
               [--pin-credit OID:MANTISSA ...]
                                                independently replay a min-plus cash-flow liquidity
                                                envelope offline (legal insolvency is not judged)
  filing-tieout <certificate> [--filing FILE] [--expect H] [--require-filing-bytes]
                                                independently verify a filing tie-out certificate
                                                against embedded or supplied XBRL/iXBRL/CSV bytes
                                                and recompute every exact/decimals-rounded fact
                                                and missing certified row (reports arithmetic_only
                                                when filing bytes are absent)
  group-certificate <certificate> --prefix P --checkpoint C --key K...
               [--expect H] [--expect-run H]
                                                a month's member-book group certificate (fa consolidate
                                                --period --input --certify): its approval approves its
                                                proposal and is signed by a key its principal registered
                                                in the group book. P and C are the group book's
                                                fa proof prefix --with-record and signed-checkpoint.
                                                Profile, op, uploader and approval order are read as
                                                recorded; statements are not recomputed. --expect-run
                                                pins the group run digest (fa consolidate's run_digest,
                                                not an exported run's translation_run_digest); tie an
                                                --include-group export to it with multi-book
                                                --expect-group-run
  group-range-certificate <certificate> --prefix P --checkpoint C --key K... [--expect H]
               [--month-run F...]
                                                a range's group certificate (fa consolidate --for
                                                --month-certificates --certify) and every month it embeds:
                                                rows in order, one more Human approval stated after every
                                                month's, by no month's Workpaper uploader. With one
                                                --month-run per month, in order (fa consolidate --period
                                                --output F --include-group), each is its month's run,
                                                translated members' equity carries from month to month,
                                                and the income statement and its eliminations are summed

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
  --certification C  bundle: the FRE 902(11) certification that came with it. Its counts, schedule,
                 custody table and list of weaknesses must be the ones the bundle's records give.
                 Not judged: the matter, the wording and other text around those sections, the
                 documents' grades, a privilege claim, the ID of an entry whose record does not
                 determine it, and whether the journal holds further such records.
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
                 assumptions, method (native-original-additive:v1,
                 native-original-additive-dimensioned:v1, or native-original-additive-valued:v1
                 for foreign money, whose every assumed value is recomputed from the Rates its
                 entry cites, received at or before the fork) and period rule: whether closed
                 periods were treated as open, which the answer then states with each period's
                 recorded state. Requires a trusted --key plus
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

const COMMANDS: [&str; 19] = [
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
    "filing-tieout",
    "group-certificate",
    "group-range-certificate",
];

/// Flags that take a value, and the switches.
pub const VALUE_FLAGS: [&str; 55] = [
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
    "--expect-run",
    "--expect-run-digest",
    "--expect-group-run",
    "--month-run",
    "--expect-input-digest",
    "--expect-plan-digest",
    "--allow-rate",
    "--ownership",
    "--pin-maturity",
    "--pin-installment",
    "--pin-credit",
    "--balance",
    "--filing",
    "--certification",
];
const SWITCHES: [&str; 7] = [
    "--json",
    "--hex",
    "--unsigned-checkpoint",
    "--require-entry-ids",
    "--require-plan",
    "--require-sources",
    "--require-filing-bytes",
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
            "--balance",
            "--certification",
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
            "--expect-group-run",
            "--expect-input-digest",
            "--expect-plan-digest",
            "--allow-rate",
            "--ownership",
        ],
        "solvency" => &["--expect", "--pin-maturity", "--pin-credit"],
        "filing-tieout" => &["--expect", "--filing", "--require-filing-bytes"],
        // `--unsigned-checkpoint` is admitted only to be refused with the
        // reason: the approver's key chain is read under a signed checkpoint.
        "group-certificate" => &[
            "--key",
            "--checkpoint",
            "--unsigned-checkpoint",
            "--prefix",
            "--expect",
            "--expect-run",
        ],
        "group-range-certificate" => &[
            "--key",
            "--checkpoint",
            "--unsigned-checkpoint",
            "--prefix",
            "--expect",
            "--month-run",
        ],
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
                    | "--month-run"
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

fn is_totals_bundle(bytes: &[u8]) -> bool {
    let header = crate::totals::TOTALS_BUNDLE_FORMAT;
    if bytes.len() < 4 + header.len() {
        return false;
    }
    let len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    len == header.len() && &bytes[4..4 + header.len()] == header
}

fn parse_totals_balance_spec(raw: &str) -> Result<crate::totals::TotalsBundleExpectation, Usage> {
    let mut parts = raw.splitn(3, ':');
    let account = parts.next().unwrap_or("").trim();
    let unit = parts.next().unwrap_or("").trim();
    let date = parts.next().unwrap_or("").trim();
    if account.is_empty() || unit.is_empty() || date.is_empty() {
        return Err(usage(
            format!("invalid --balance `{raw}`: expected <account>:<UNIT>:<YYYY-MM-DD>"),
            "pass --balance 1000:USD:2026-03-31",
        ));
    }
    let day = parse_civil_ymd(date)?;
    Ok(crate::totals::TotalsBundleExpectation {
        account_code: account.to_string(),
        unit_code: unit.to_string(),
        day,
        utc_offset_seconds: None,
    })
}

fn parse_civil_ymd(s: &str) -> Result<i32, Usage> {
    let bytes = s.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(usage(
            format!("invalid date `{s}`: expected YYYY-MM-DD"),
            "pass an ISO calendar date like 2026-03-31",
        ));
    }
    let y: i32 = s[0..4]
        .parse()
        .map_err(|_| usage(format!("invalid year in `{s}`"), "use YYYY-MM-DD"))?;
    let m: u32 = s[5..7]
        .parse()
        .map_err(|_| usage(format!("invalid month in `{s}`"), "use YYYY-MM-DD"))?;
    let d: u32 = s[8..10]
        .parse()
        .map_err(|_| usage(format!("invalid day in `{s}`"), "use YYYY-MM-DD"))?;
    let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    let max_day = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => {
            return Err(usage(
                format!("month out of range in `{s}`"),
                "use YYYY-MM-DD with month 01..12",
            ));
        }
    };
    if d == 0 || d > max_day {
        return Err(usage(
            format!("day out of range in `{s}`"),
            "use a valid calendar date YYYY-MM-DD",
        ));
    }
    // Howard Hinnant civil-from-days inverse, exact days since 1970-01-01.
    let y_adj = i64::from(y) - i64::from(m <= 2);
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    i32::try_from(days)
        .map_err(|_| usage(format!("date `{s}` out of i32 day range"), "use YYYY-MM-DD"))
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
        "filing-tieout" => filing_tieout::run(args, read),
        "group-certificate" | "group-range-certificate" => group_certificate::run(args, read),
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
            let certification = args
                .one("--certification")
                .map(|path| {
                    String::from_utf8(load(read, path, args.hex)?).map_err(|_| {
                        usage(
                            format!("`{path}` is not a certification: it is not text"),
                            "pass the FRE902_11_CERTIFICATION.md that came with the bundle",
                        )
                    })
                })
                .transpose()?;
            if is_totals_bundle(&bytes) || args.one("--balance").is_some() {
                if certification.is_some() {
                    return Err(usage(
                        "a totals-only bundle holds no entries, so no certification of entries can be checked against it",
                        "drop --certification, or name the bundle the certification came with",
                    ));
                }
                if interval.is_some() {
                    return Err(usage(
                        "a totals-only bundle takes --balance <account>:<UNIT>:<YYYY-MM-DD>, not --account/--from/--to",
                        "pass --balance <account>:<UNIT>:<YYYY-MM-DD> for a totals-only bundle",
                    ));
                }
                let raw_spec = args.one("--balance").ok_or_else(|| {
                    usage(
                        "a totals-only bundle requires your independently expected --balance <account>:<UNIT>:<YYYY-MM-DD>",
                        "pass --balance <account>:<UNIT>:<YYYY-MM-DD> naming the balance you are verifying",
                    )
                })?;
                let expect = parse_totals_balance_spec(raw_spec)?;
                let mut checks = Vec::new();
                match crate::totals::verify_totals_bundle(&bytes, &keys, &expect) {
                    Err(e) => {
                        checks.push(Check {
                            name: "totals_bundle",
                            scope: "totals",
                            verdict: Verdict::Fail,
                            detail: vec![("predicate", Json::Str(e.predicate.to_string()))],
                            reason: Some(e.reason),
                        });
                    }
                    Ok(verified) => {
                        let b = &verified.balance;
                        let mut detail = vec![
                            ("account", Json::Str(b.account_code.clone())),
                            ("unit", Json::Str(b.unit_code.clone())),
                            ("scale", Json::Int(i64::from(b.scale))),
                            ("day", Json::Int(i64::from(b.day))),
                            ("net", Json::Str(b.net.to_string())),
                            ("through_seq", Json::Int(b.through_seq as i64)),
                            (
                                "index_derivation",
                                Json::Str(match &b.index_derivation {
                                    crate::totals::TotalsIndexDerivation::Signed { .. } => {
                                        "signed".to_string()
                                    }
                                    crate::totals::TotalsIndexDerivation::Recomputed => {
                                        "recomputed".to_string()
                                    }
                                }),
                            ),
                            ("after_seq_notice", Json::Str(b.after_seq_notice.clone())),
                        ];
                        if let (Some(d), Some(c)) = (b.debits, b.credits) {
                            detail.push(("debits", Json::Str(d.to_string())));
                            detail.push(("credits", Json::Str(c.to_string())));
                        }
                        checks.push(Check {
                            name: "totals_bundle",
                            scope: "totals",
                            verdict: Verdict::Pass,
                            detail,
                            reason: None,
                        });
                        match &b.day_over {
                            crate::totals::DayOverStatus::Over { message, .. } => {
                                checks.push(Check {
                                    name: "day_over",
                                    scope: "totals",
                                    verdict: Verdict::Pass,
                                    detail: vec![("status", Json::Str(message.clone()))],
                                    reason: None,
                                });
                            }
                            crate::totals::DayOverStatus::NotShown { message, .. } => {
                                checks.push(Check {
                                    name: "day_over",
                                    scope: "totals",
                                    verdict: Verdict::Fail,
                                    detail: Vec::new(),
                                    reason: Some(message.clone()),
                                });
                            }
                        }
                        if let Some(rcpt) = receipt.as_deref() {
                            let digest = crate::totals::totals_bundle_digest(&bytes);
                            match crate::bundle::receipt_grade(rcpt, &digest, &keys) {
                                Ok(_) => checks.push(Check {
                                    name: "receipt",
                                    scope: "totals",
                                    verdict: Verdict::Pass,
                                    detail: vec![("bundle_digest", Json::Str(hex(&digest)))],
                                    reason: None,
                                }),
                                Err(why) => checks.push(Check {
                                    name: "receipt",
                                    scope: "totals",
                                    verdict: Verdict::Fail,
                                    detail: Vec::new(),
                                    reason: Some(why),
                                }),
                            }
                        }
                        if let Some(expected_cp) = expected_checkpoint {
                            if verified.checkpoint.oid == expected_cp {
                                checks.push(Check {
                                    name: "expected_checkpoint",
                                    scope: "totals",
                                    verdict: Verdict::Pass,
                                    detail: vec![(
                                        "checkpoint_oid",
                                        Json::Str(hex(&verified.checkpoint.oid)),
                                    )],
                                    reason: None,
                                });
                            } else {
                                checks.push(Check {
                                    name: "expected_checkpoint",
                                    scope: "totals",
                                    verdict: Verdict::Fail,
                                    detail: Vec::new(),
                                    reason: Some(format!(
                                        "totals bundle checkpoint {} does not match expected {}",
                                        hex(&verified.checkpoint.oid),
                                        hex(&expected_cp),
                                    )),
                                });
                            }
                        }
                    }
                }
                return Ok(checks);
            }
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
            if let Some(certification) = &certification {
                checks.extend(certification_checks(verified.as_ref().ok(), certification));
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
                                } else if let Some(cash) = &report.split_cash_flow {
                                    if cash.policy.is_some() {
                                        "policy_cash_flow"
                                    } else {
                                        "split_cash_flow"
                                    }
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
                                    report
                                        .comparative_consolidation
                                        .iter()
                                        .chain([group])
                                        .map(|group| {
                                            group.balance_sheet.lines.len()
                                                + group.income_statement.lines.len()
                                        })
                                        .sum::<usize>()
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
                        // A company's values are the genesis declaration that
                        // the certificate-bound Book parameters carry (fa-ci14).
                        let company = dimension.dimension == "legal_entity";
                        checks.push(Check::pass(
                            "dimension_filter",
                            if company {
                                "certificate_bound_book_parameters"
                            } else {
                                "authenticated_journal"
                            },
                            vec![
                                ("dimension", s(&dimension.dimension)),
                                ("value", s(&dimension.value)),
                                (
                                    "included_values",
                                    Json::List(dimension.values.iter().map(s).collect()),
                                ),
                                (
                                    "selection",
                                    s(if company {
                                        "legs naming the company"
                                    } else {
                                        "tagged legs, including declared descendants"
                                    }),
                                ),
                                (
                                    "monetary_footing",
                                    s(if company {
                                        "checked: every entry of the bundle balances within each company and native unit (functional_footing)"
                                    } else {
                                        "not required for a filtered view"
                                    }),
                                ),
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
                    for group in report
                        .consolidation
                        .iter()
                        .chain(&report.comparative_consolidation)
                    {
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

/// Complete registered leg-dimension closing table used by `fa-verify`
/// (`(id, code, closing_treatment)`), exposed so workspace tests can assert
/// exact 1-to-1 parity with `fa_model::ids::ALL_DIMENSION_CLOSING_RULES`
/// without adding any crate dependency to `fa-verify` (`fa-r8zg.31`).
#[must_use]
pub fn registered_dimension_closing_rules() -> Vec<(u32, &'static str, &'static str)> {
    crate::report::scenario::registered_dimension_closing_rules()
}

/// `fa-r8zg.31`: an unknown `YearEndClose` computation version in a signed
/// report bundle is refused by name (`supported_report`), never misclassified
/// as a source/leg mismatch.
#[cfg(test)]
#[test]
fn an_unknown_closing_version_is_refused_by_name() {
    use std::collections::BTreeMap;

    use crate::blake3::{hash_parts, hex};
    use crate::checkpoint::{
        CHECKPOINT_BODY_DOMAIN, CHECKPOINT_SCHEMA_MAJOR, CHECKPOINT_SCHEMA_MINOR,
        CHECKPOINT_SIGNATURE_DOMAIN, SCHEME_ED25519, signer_key_id,
    };
    use crate::codec::{Reader, Writer};
    use crate::ed25519::sign_for_test;
    use crate::envelope::{
        ENTRY_DIGEST_DOMAIN, KIND_ENTRY, PROPOSAL_DIGEST_DOMAIN, envelope_of_entry,
    };
    use crate::proof::{Checkpoint, PREFIX_FORMAT};
    use crate::report::REPORT_BUNDLE_FORMAT;
    use crate::tree::{leaf_hash, root_of};

    const BOOK: [u8; 16] = [3; 16];
    const PRINCIPAL: u128 = 7;

    let unhex_str = |src: &str| -> Vec<u8> {
        let cleaned: String = src.chars().filter(|c| !c.is_whitespace()).collect();
        (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).unwrap())
            .collect()
    };

    let mut docs = Vec::new();
    for source in [
        include_str!("report/tests/registries.hex"),
        include_str!("report/functional/registries.hex"),
    ] {
        let bytes = unhex_str(source);
        let mut r = Reader::new(&bytes);
        let count = r.count(6, 8, "registries").unwrap();
        for _ in 0..count {
            let name = std::str::from_utf8(r.bytes(64, "registry.name").unwrap())
                .unwrap()
                .to_string();
            let body = r.bytes(1024 * 1024, "registry.bytes").unwrap().to_vec();
            docs.push((name, body));
        }
        r.finish("registries").unwrap();
    }
    let mut closure_bytes = Vec::new();
    for (name, doc) in &docs {
        closure_bytes.extend_from_slice(name.as_bytes());
        closure_bytes.push(0);
        closure_bytes.extend_from_slice(&hash_parts(b"fa:registry-canonical-digest:v1", &[doc]));
    }
    let registry_closure = hash_parts(b"fa:report-registry-closure:v2", &[&closure_bytes]);

    let account_id = |code: &str| crate::ads::account_vid(&BOOK, code);
    let framed = |domain: &[u8], parts: &[&[u8]]| -> [u8; 32] {
        let mut w = Writer::default();
        for part in parts {
            w.bytes(part);
        }
        hash_parts(domain, &[&w.buf])
    };
    let finish = |mut w: Writer, seq: u64| -> (Vec<u8>, usize, LeafEnvelope) {
        let len = w.buf.len();
        let proposal = hash_parts(PROPOSAL_DIGEST_DOMAIN, &[&w.buf]);
        let digest = hash_parts(ENTRY_DIGEST_DOMAIN, &[&proposal, &[]]);
        w.fixed(&proposal).fixed(&digest);
        let envelope = envelope_of_entry(&w.buf, len, seq, 0).unwrap();
        (w.buf, len, envelope)
    };
    let erasable = |w: &mut Writer| {
        w.fixed(&[0; 32]).u8(0).fixed(&[0; 24]).bytes(&[]);
    };
    let header = |minor: u16, class: u16, day: i32, period: Option<&str>| -> Writer {
        let mut w = Writer::default();
        w.u16(1)
            .u16(minor)
            .fixed(&BOOK)
            .fixed(&[0; 16])
            .u16(class)
            .i32(day)
            .u8(0);
        erasable(&mut w);
        match period {
            Some(code) => {
                w.u8(1).bytes(b"cy").bytes(code.as_bytes());
            }
            None => {
                w.u8(0);
            }
        }
        w
    };
    let schema_entry = |seq: u64, kind: u16, body: &[u8], key: &[u8]| {
        let mut w = header(0, 17, 0, None);
        w.count(0)
            .u8(1)
            .u8(1)
            .u16(kind)
            .bytes(body)
            .count(0)
            .u8(0)
            .bytes(key)
            .u8(3)
            .u16(if kind == 13 { 13 } else { 1 })
            .fixed(&[0; 32])
            .u128(PRINCIPAL)
            .u8(0)
            .count(0)
            .count(0)
            .u8(0)
            .count(0)
            .count(0);
        finish(w, seq)
    };

    let mut chart_bytes = Writer::default();
    chart_bytes.count(3);
    for (code, kind) in [("1000", 1u8), ("3000", 3), ("4000", 4)] {
        chart_bytes
            .bytes(code.as_bytes())
            .bytes(code.as_bytes())
            .u8(kind)
            .u8(u8::from(matches!(kind, 2..=4)))
            .u8(1)
            .fixed(&(-1i64).to_le_bytes())
            .u8(0);
    }
    let mut periods = Writer::default();
    periods
        .fixed(b"fa:period-creation:v1")
        .bytes(b"cy")
        .i32(1970)
        .count(2);
    for (code, start, end, ordinal, kind) in [
        ("P1", 0i32, 31i32, 1u16, 0u8),
        ("FY1970-CLOSE", 364, 365, 2, 3),
    ] {
        periods
            .bytes(code.as_bytes())
            .i32(1970)
            .u16(ordinal)
            .u8(kind)
            .i32(start)
            .i32(end)
            .u8(0);
    }
    let mut open_close = header(0, 16, 364, Some("FY1970-CLOSE"));
    open_close
        .count(0)
        .u8(1)
        .u8(0)
        .bytes(b"cy")
        .bytes(b"FY1970-CLOSE")
        .u8(0)
        .u8(1)
        .u16(1)
        .u8(0)
        .count(0)
        .u8(0)
        .bytes(&3u64.to_le_bytes())
        .u8(3)
        .u16(1)
        .fixed(&[0; 32])
        .u128(PRINCIPAL)
        .u8(0)
        .count(0)
        .count(0)
        .u8(0)
        .count(0)
        .count(0);
    let mut route_body = Writer::default();
    route_body
        .fixed(b"FA-CLOSING-ROUTES")
        .u16(1)
        .i32(0)
        .count(1)
        .u128(account_id("4000"))
        .u128(account_id("3000"));
    let routes_rec = schema_entry(4, 12, &route_body.buf, b"routes");
    let routes_vid = {
        let d = framed(
            b"fa:vid:entry:v1",
            &[&BOOK, &PRINCIPAL.to_le_bytes(), b"routes"],
        );
        u128::from_le_bytes(d[..16].try_into().unwrap())
    };
    let routes_digest = framed(b"fa:closing-routes:v1", &[&BOOK, &route_body.buf]);

    let mut sale = header(0, 1, 10, None);
    sale.count(2);
    for (side, code) in [(0u8, "1000"), (1u8, "4000")] {
        sale.u8(side)
            .u128(account_id(code))
            .u32(0)
            .fixed(&100i128.to_le_bytes())
            .u8(0)
            .count(0)
            .u8(0)
            .count(0);
    }
    sale.u8(0)
        .count(1)
        .u32(0)
        .fixed(&100i128.to_le_bytes())
        .fixed(&100i128.to_le_bytes())
        .u8(0)
        .bytes(b"sale")
        .u8(0)
        .fixed(&[0; 32])
        .u16(1)
        .u128(PRINCIPAL)
        .u8(0)
        .count(0)
        .count(0)
        .u8(0)
        .count(0)
        .count(0);

    let mut book_spec = Writer::default();
    book_spec
        .u16(2)
        .fixed(&BOOK)
        .bytes(b"Closing version CLI fixture")
        .u32(0)
        .bytes(b"cy")
        .u8(0)
        .u8(0)
        .u8(1);

    let build_bundle = |closing_version: u16| -> (Vec<u8>, String, String) {
        let mut basis = Writer::default();
        basis
            .fixed(b"FA-YEAR-CLOSE\0")
            .u16(closing_version)
            .i32(1970)
            .bytes(b"FY1970-CLOSE")
            .i32(364)
            .u64(5)
            .u128(routes_vid)
            .fixed(&routes_digest)
            .fixed(&[0x55; 32]);
        let mut close_entry = header(1, 8, 364, Some("FY1970-CLOSE"));
        close_entry.count(2);
        for (side, code) in [(0u8, "4000"), (1u8, "3000")] {
            close_entry
                .u8(side)
                .u128(account_id(code))
                .u32(0)
                .fixed(&100i128.to_le_bytes())
                .u8(0)
                .count(0)
                .u8(0)
                .count(0);
        }
        close_entry
            .u8(0)
            .count(1)
            .u32(0)
            .fixed(&100i128.to_le_bytes())
            .fixed(&100i128.to_le_bytes())
            .u8(0)
            .bytes(b"close-1970")
            .u8(0)
            .fixed(&[0; 32])
            .u16(1)
            .u128(PRINCIPAL)
            .u8(0)
            .count(0)
            .count(0)
            .u8(0)
            .count(0)
            .count(0)
            .count(1)
            .u16(12)
            .bytes(&basis.buf);

        let records = vec![
            schema_entry(1, 1, &chart_bytes.buf, b"chart"),
            schema_entry(2, 13, &periods.buf, b"periods"),
            finish(open_close.clone(), 3),
            routes_rec.clone(),
            finish(sale.clone(), 5),
            finish(close_entry, 6),
        ];

        let all_envelopes: Vec<Vec<u8>> = records.iter().map(|(_, _, e)| e.encode()).collect();
        let all_leaves: Vec<[u8; 32]> = all_envelopes.iter().map(|e| leaf_hash(e)).collect();
        let root = root_of(&all_leaves);
        let entry_leaves: Vec<[u8; 32]> = records
            .iter()
            .filter(|(_, _, e)| e.kind == KIND_ENTRY)
            .map(|(_, _, e)| leaf_hash(&e.encode()))
            .collect();
        let checkpoint = Checkpoint {
            book_id: BOOK,
            branch_id: [0; 16],
            through_seq: 6,
            leaf_count: all_leaves.len() as u64,
            root,
        };
        let mut ck_body = Writer::default();
        ck_body
            .u16(CHECKPOINT_SCHEMA_MAJOR)
            .u16(CHECKPOINT_SCHEMA_MINOR)
            .fixed(&checkpoint.encode())
            .fixed(&[0; 32])
            .fixed(&[0; 32])
            .fixed(&[0; 32])
            .u8(0)
            .u8(0);
        let body_digest = hash_parts(CHECKPOINT_BODY_DOMAIN, &[&ck_body.buf]);
        let mut sign_msg = Vec::with_capacity(CHECKPOINT_SIGNATURE_DOMAIN.len() + 32);
        sign_msg.extend_from_slice(CHECKPOINT_SIGNATURE_DOMAIN);
        sign_msg.extend_from_slice(&body_digest);
        let seed = [0x42u8; 32];
        let (public_key, signature) = sign_for_test(&seed, &sign_msg);
        let mut signed_ck = Writer::default();
        signed_ck
            .fixed(&ck_body.buf)
            .count(1)
            .fixed(&signer_key_id(&public_key))
            .u16(SCHEME_ED25519)
            .bytes(&signature);

        let mut prefix = Writer::default();
        prefix
            .bytes(PREFIX_FORMAT)
            .fixed(&checkpoint.encode())
            .count(all_envelopes.len());
        for env in &all_envelopes {
            prefix.bytes(env);
        }

        let dummy_output = b"fa:functional-trial-balance:v1-placeholder";
        let mut cert = Writer::default();
        cert.fixed(b"fa:report-certificate:v10")
            .bytes(b"fa-fold-over-prefix")
            .bytes(b"embedded-owner")
            .bytes(b"fa:functional-trial-balance:v1")
            .fixed(&BOOK)
            .fixed(&[0; 16])
            .u64(6)
            .u8(8)
            .u8(1)
            .i32(364)
            .fixed(&registry_closure)
            .fixed(&root_of(&entry_leaves))
            .u64(entry_leaves.len() as u64)
            .count(8);
        for _ in 0..8 {
            cert.bytes(b"native read witnesses are opaque");
        }
        cert.bytes(dummy_output)
            .fixed(&hash_parts(b"fa:report-output:v1", &[dummy_output]))
            .u8(0);
        let pin = hash_parts(b"fa:report-certificate:v10", &[&cert.buf]);
        cert.fixed(&pin);

        let mut bundle = Writer::default();
        bundle
            .bytes(REPORT_BUNDLE_FORMAT)
            .u16(3)
            .u16(0)
            .bytes(&cert.buf)
            .bytes(&signed_ck.buf)
            .bytes(&prefix.buf)
            .count(records.len());
        for (bytes, len, _) in &records {
            bundle.u32(*len as u32).bytes(bytes);
        }
        bundle.count(0).count(docs.len());
        for (name, body) in &docs {
            bundle.bytes(name.as_bytes()).bytes(body);
        }
        bundle.bytes(&book_spec.buf).count(0);
        (bundle.buf, hex(&public_key), hex(&pin))
    };

    for unknown in [0u16, 6, 99] {
        let (bundle, key_hex, pin_hex) = build_bundle(unknown);
        let fs = BTreeMap::from([("bundle.far".to_string(), bundle)]);
        let read = |p: &str| {
            fs.get(p)
                .cloned()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such file"))
        };
        let json_out = run(
            &[
                "report".into(),
                "bundle.far".into(),
                "--key".into(),
                key_hex.clone(),
                "--expect".into(),
                pin_hex.clone(),
                "--json".into(),
            ],
            &read,
        );
        assert_eq!(json_out.exit, EXIT_FAILED, "{}", json_out.stdout);
        assert!(
            json_out.stdout.contains("\"check\":\"supported_report\""),
            "unknown version {unknown} must refuse via supported_report: {}",
            json_out.stdout
        );
        assert!(
            json_out.stdout.contains(&format!(
                "unsupported YearEndClose computation version {unknown}"
            )),
            "unknown version {unknown} must be named in JSON output: {}",
            json_out.stdout
        );
        assert!(
            !json_out.stdout.contains("\"check\":\"functional_closing\""),
            "unknown version {unknown} must not report as a mismatch: {}",
            json_out.stdout
        );

        let human_out = run(
            &[
                "report".into(),
                "bundle.far".into(),
                "--key".into(),
                key_hex,
                "--expect".into(),
                pin_hex,
            ],
            &read,
        );
        assert_eq!(human_out.exit, EXIT_FAILED, "{}", human_out.stdout);
        assert!(
            human_out.stdout.contains("FAIL supported_report")
                && human_out.stdout.contains(&format!(
                    "unsupported YearEndClose computation version {unknown}"
                )),
            "human output must name version {unknown}: {}",
            human_out.stdout
        );
    }

    // Positive control: a known closing version (1) advances past Basis::read
    // and never triggers `supported_report`.
    let (known_bundle, key_hex, pin_hex) = build_bundle(1);
    let fs = BTreeMap::from([("bundle.far".to_string(), known_bundle)]);
    let read = |p: &str| {
        fs.get(p)
            .cloned()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such file"))
    };
    let known_out = run(
        &[
            "report".into(),
            "bundle.far".into(),
            "--key".into(),
            key_hex,
            "--expect".into(),
            pin_hex,
            "--json".into(),
        ],
        &read,
    );
    assert!(
        !known_out.stdout.contains("\"name\":\"supported_report\""),
        "known version 1 must pass Basis::read: {}",
        known_out.stdout
    );
}

/// `fa-r8zg.31`: one closed year per registered dimension kind (driven from
/// `REGISTERED_DIMENSIONS`, mirroring `fa_model::DIMENSION_KINDS` plus
/// `legal_entity` and `party`), each verified offline through `fa-verify::cli::run`.
#[cfg(test)]
#[test]
fn a_close_with_any_registered_dimension_kind_verifies_offline() {
    use std::collections::BTreeMap;

    use crate::blake3::{hash_parts, hex};
    use crate::checkpoint::{
        CHECKPOINT_BODY_DOMAIN, CHECKPOINT_SCHEMA_MAJOR, CHECKPOINT_SCHEMA_MINOR,
        CHECKPOINT_SIGNATURE_DOMAIN, SCHEME_ED25519, signer_key_id,
    };
    use crate::codec::{Reader, Writer};
    use crate::ed25519::sign_for_test;
    use crate::envelope::{
        ENTRY_DIGEST_DOMAIN, KIND_ENTRY, PROPOSAL_DIGEST_DOMAIN, envelope_of_entry,
    };
    use crate::proof::{Checkpoint, PREFIX_FORMAT};
    use crate::report::REPORT_BUNDLE_FORMAT;
    use crate::report::dimension::{DimensionClosingTreatment, REGISTERED_DIMENSIONS};
    use crate::tree::{leaf_hash, root_of};

    const BOOK: [u8; 16] = [3; 16];
    const PRINCIPAL: u128 = 7;

    let unhex_str = |src: &str| -> Vec<u8> {
        let cleaned: String = src.chars().filter(|c| !c.is_whitespace()).collect();
        (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).unwrap())
            .collect()
    };

    let mut docs = Vec::new();
    for source in [
        include_str!("report/tests/registries.hex"),
        include_str!("report/functional/registries.hex"),
    ] {
        let bytes = unhex_str(source);
        let mut r = Reader::new(&bytes);
        let count = r.count(6, 8, "registries").unwrap();
        for _ in 0..count {
            let name = std::str::from_utf8(r.bytes(64, "registry.name").unwrap())
                .unwrap()
                .to_string();
            let body = r.bytes(1024 * 1024, "registry.bytes").unwrap().to_vec();
            docs.push((name, body));
        }
        r.finish("registries").unwrap();
    }
    let mut closure_bytes = Vec::new();
    for (name, doc) in &docs {
        closure_bytes.extend_from_slice(name.as_bytes());
        closure_bytes.push(0);
        closure_bytes.extend_from_slice(&hash_parts(b"fa:registry-canonical-digest:v1", &[doc]));
    }
    let registry_closure = hash_parts(b"fa:report-registry-closure:v2", &[&closure_bytes]);

    let account_id = |code: &str| crate::ads::account_vid(&BOOK, code);
    let framed = |domain: &[u8], parts: &[&[u8]]| -> [u8; 32] {
        let mut w = Writer::default();
        for part in parts {
            w.bytes(part);
        }
        hash_parts(domain, &[&w.buf])
    };
    let vid_of = |domain: &[u8], parts: &[&[u8]]| -> u128 {
        let d = framed(domain, parts);
        u128::from_le_bytes(d[..16].try_into().unwrap())
    };
    let entry_id = |key: &[u8]| vid_of(b"fa:vid:entry:v1", &[&BOOK, &PRINCIPAL.to_le_bytes(), key]);
    let dim_val_vid = |dim_code: &str, val_code: &str| {
        vid_of(
            b"fa:vid:dimension-value:v1",
            &[&BOOK, dim_code.as_bytes(), val_code.as_bytes()],
        )
    };
    let law_oid_8 = framed(b"fa:fx-law:v1", &[&8u16.to_le_bytes(), &1u16.to_le_bytes()]);

    let unit_table_digest = {
        let rows = [
            ("USD", 2u8, 1u8, Some(840u16)),
            ("EUR", 2, 1, Some(978)),
            ("GBP", 2, 1, Some(826)),
            ("JPY", 0, 1, Some(392)),
            ("CHF", 2, 1, Some(756)),
            ("CAD", 2, 1, Some(124)),
            ("AUD", 2, 1, Some(36)),
            ("KWD", 3, 1, Some(414)),
            ("BTC", 8, 2, None),
            ("ETH", 18, 2, None),
            ("SHARE", 6, 3, None),
            ("HOUR", 2, 4, None),
            ("EACH", 0, 5, None),
        ];
        let mut table = Writer::default();
        table.count(rows.len());
        for (id, (code, scale, kind, iso)) in rows.into_iter().enumerate() {
            let mut def = Writer::default();
            def.fixed(b"FAU\0")
                .u16(1)
                .u16(0)
                .u32(id as u32)
                .bytes(code.as_bytes())
                .u16(0)
                .u8(scale)
                .u8(kind)
                .u8(u8::from(iso.is_some()));
            if let Some(iso) = iso {
                def.u16(iso);
            }
            def.u16(3);
            table.bytes(&def.buf);
        }
        framed(b"fa:unit-table:v1", &[&table.buf])
    };

    let finish = |mut w: Writer, seq: u64| -> (Vec<u8>, usize, LeafEnvelope) {
        let len = w.buf.len();
        let proposal = hash_parts(PROPOSAL_DIGEST_DOMAIN, &[&w.buf]);
        let digest = hash_parts(ENTRY_DIGEST_DOMAIN, &[&proposal, &[]]);
        w.fixed(&proposal).fixed(&digest);
        let envelope = envelope_of_entry(&w.buf, len, seq, 0).unwrap();
        (w.buf, len, envelope)
    };
    let erasable = |w: &mut Writer| {
        w.fixed(&[0; 32]).u8(0).fixed(&[0; 24]).bytes(&[]);
    };
    let header = |minor: u16, class: u16, day: i32, period: Option<&str>| -> Writer {
        let mut w = Writer::default();
        w.u16(1)
            .u16(minor)
            .fixed(&BOOK)
            .fixed(&[0; 16])
            .u16(class)
            .i32(day)
            .u8(0);
        erasable(&mut w);
        match period {
            Some(code) => {
                w.u8(1).bytes(b"cy").bytes(code.as_bytes());
            }
            None => {
                w.u8(0);
            }
        }
        w
    };
    let schema_entry = |seq: u64, kind: u16, body: &[u8], key: &[u8]| {
        let mut w = header(0, 17, 0, None);
        w.count(0)
            .u8(1)
            .u8(1)
            .u16(kind)
            .bytes(body)
            .count(0)
            .u8(0)
            .bytes(key)
            .u8(3)
            .u16(if kind == 13 { 13 } else { 1 })
            .fixed(&[0; 32])
            .u128(PRINCIPAL)
            .u8(0)
            .count(0)
            .count(0)
            .u8(0)
            .count(0)
            .count(0);
        finish(w, seq)
    };

    let chart_rows: [(&str, u8, u8); 3] = [("1000", 1, 0), ("3000", 3, 1), ("4000", 4, 1)];
    let mut chart_bytes = Writer::default();
    chart_bytes.count(chart_rows.len());
    for (code, typ, normal) in chart_rows {
        chart_bytes
            .bytes(code.as_bytes())
            .bytes(code.as_bytes())
            .u8(typ)
            .u8(normal)
            .u8(1)
            .fixed(&(-1i64).to_le_bytes())
            .u8(0);
    }
    let mut periods = Writer::default();
    periods
        .fixed(b"fa:period-creation:v1")
        .bytes(b"cy")
        .i32(1970)
        .count(2);
    for (code, start, end, ordinal, kind) in [
        ("P1", 0i32, 31i32, 1u16, 0u8),
        ("FY1970-CLOSE", 364, 365, 2, 3),
    ] {
        periods
            .bytes(code.as_bytes())
            .i32(1970)
            .u16(ordinal)
            .u8(kind)
            .i32(start)
            .i32(end)
            .u8(0);
    }
    let mut open_close = header(0, 16, 364, Some("FY1970-CLOSE"));
    open_close
        .count(0)
        .u8(1)
        .u8(0)
        .bytes(b"cy")
        .bytes(b"FY1970-CLOSE")
        .u8(0)
        .u8(1)
        .u16(1)
        .u8(0)
        .count(0)
        .u8(0)
        .bytes(&3u64.to_le_bytes())
        .u8(3)
        .u16(1)
        .fixed(&[0; 32])
        .u128(PRINCIPAL)
        .u8(0)
        .count(0)
        .count(0)
        .u8(0)
        .count(0)
        .count(0);
    let mut route_body = Writer::default();
    route_body
        .fixed(b"FA-CLOSING-ROUTES")
        .u16(1)
        .i32(0)
        .count(1)
        .u128(account_id("4000"))
        .u128(account_id("3000"));
    let routes_vid = entry_id(b"routes");
    let routes_digest = framed(b"fa:closing-routes:v1", &[&BOOK, &route_body.buf]);

    let verify_case = |dim_id: u32, dim_code: &str, version: u16| {
        let valued = matches!(version, 2..=4);
        let preserves_fund = matches!(version, 3 | 4);
        let with_entity = dim_id == 1;
        let entity_code = with_entity.then_some("E1");

        let mut book_spec = Writer::default();
        book_spec
            .u16(2)
            .fixed(&BOOK)
            .bytes(b"Dimension closing CLI fixture")
            .u32(0)
            .bytes(b"cy")
            .u8(0)
            .u8(0)
            .u8(1);
        if let Some(code) = entity_code {
            book_spec
                .u8(0)
                .count(1)
                .bytes(code.as_bytes())
                .bytes(code.as_bytes())
                .u32(0);
        }

        let mut records = vec![
            schema_entry(1, 1, &chart_bytes.buf, b"chart"),
            schema_entry(2, 13, &periods.buf, b"periods"),
            finish(open_close.clone(), 3),
            schema_entry(4, 12, &route_body.buf, b"routes"),
        ];
        let mut next_seq = 5u64;
        let mut fund_controls: Vec<(u128, u64, [u8; 32])> = Vec::new();
        let val_code = if with_entity { "E1" } else { "V1" };
        let val_vid = dim_val_vid(dim_code, val_code);

        if dim_id != 1 && dim_id != 12 {
            let mut decl = Writer::default();
            decl.fixed(b"fa:dimension-value:v1")
                .bytes(dim_code.as_bytes())
                .bytes(val_code.as_bytes())
                .bytes(b"Fixture value")
                .u8(0)
                .u8(0)
                .u8(0);
            let key = format!("dim-{dim_code}-{val_code}");
            let rec = schema_entry(next_seq, 17, &decl.buf, key.as_bytes());
            if dim_id == 7 {
                fund_controls.push((entry_id(key.as_bytes()), next_seq, rec.2.record_digest));
            }
            records.push(rec);
            next_seq += 1;
        }

        let sale_seq = next_seq;
        next_seq += 1;
        let sale_key = format!("sale-{dim_code}-v{version}");
        let sale_vid = entry_id(sale_key.as_bytes());
        let sale_dims: &[(u32, u128)] = &[(dim_id, val_vid)];
        let mut sale = header(0, 1, 10, None);
        sale.count(2);
        for (side, code) in [(0u8, "1000"), (1u8, "4000")] {
            sale.u8(side)
                .u128(account_id(code))
                .u32(0)
                .fixed(&100i128.to_le_bytes())
                .u8(0)
                .count(sale_dims.len());
            for &(d, v) in sale_dims {
                sale.u32(d).u128(v);
            }
            sale.u8(0).count(0);
        }
        sale.u8(0)
            .count(1)
            .u32(0)
            .fixed(&100i128.to_le_bytes())
            .fixed(&100i128.to_le_bytes())
            .u8(0)
            .bytes(sale_key.as_bytes())
            .u8(0)
            .fixed(&[0; 32])
            .u16(1)
            .u128(PRINCIPAL)
            .u8(0)
            .count(0)
            .count(0)
            .u8(0)
            .count(0)
            .count(0);
        let sale_rec = finish(sale, sale_seq);

        let mut src = Writer::default();
        src.fixed(&BOOK)
            .i32(1970)
            .i32(0)
            .i32(364)
            .u8(1)
            .u128(routes_vid)
            .fixed(&routes_digest);
        if valued {
            src.fixed(&book_spec.buf)
                .fixed(&unit_table_digest)
                .fixed(&law_oid_8);
        }
        if preserves_fund {
            src.fixed(b"fa:year-end-close-fund-controls:v1")
                .u64(fund_controls.len() as u64);
            for (vid, seq, digest) in &fund_controls {
                src.u128(*vid).u64(*seq).fixed(digest);
            }
        }
        for code in ["4000", "3000"] {
            let (_, typ, normal) = chart_rows.into_iter().find(|(c, _, _)| *c == code).unwrap();
            src.u128(account_id(code))
                .bytes(code.as_bytes())
                .bytes(code.as_bytes())
                .u8(typ)
                .u8(normal)
                .u8(1)
                .u64(1)
                .u8(1)
                .bytes(&[]);
        }
        src.u128(sale_vid)
            .u64(sale_seq)
            .fixed(&sale_rec.2.record_digest)
            .u64(1);
        let source_domain: &[u8] = match version {
            4 => b"fa:year-end-close-source:v4",
            3 => b"fa:year-end-close-source:v3",
            2 => b"fa:year-end-close-source:v2",
            _ => b"fa:year-end-close-source:v1",
        };
        let source_digest = hash_parts(source_domain, &[&src.buf]);

        let close_seq = next_seq;
        let close_key = format!("close-{dim_code}-v{version}");
        let close_vid = entry_id(close_key.as_bytes());
        let close_dims: Vec<(u32, u128)> = if with_entity || dim_id == 7 {
            vec![(dim_id, val_vid)]
        } else {
            Vec::new()
        };
        let mut basis = Writer::default();
        basis
            .fixed(b"FA-YEAR-CLOSE\0")
            .u16(version)
            .i32(1970)
            .bytes(b"FY1970-CLOSE")
            .i32(364)
            .u64(sale_seq)
            .u128(routes_vid)
            .fixed(&routes_digest)
            .fixed(&source_digest);
        let mut close_entry = header(1, 8, 364, Some("FY1970-CLOSE"));
        close_entry.count(2);
        for (side, code) in [(0u8, "4000"), (1u8, "3000")] {
            close_entry
                .u8(side)
                .u128(account_id(code))
                .u32(0)
                .fixed(&100i128.to_le_bytes());
            if valued {
                close_entry.u8(1).u32(0).fixed(&100i128.to_le_bytes());
            } else {
                close_entry.u8(0);
            }
            close_entry.count(close_dims.len());
            for &(d, v) in &close_dims {
                close_entry.u32(d).u128(v);
            }
            close_entry.u8(0).count(0);
        }
        close_entry
            .u8(0)
            .count(1)
            .u32(0)
            .fixed(&100i128.to_le_bytes())
            .fixed(&100i128.to_le_bytes());
        if valued {
            close_entry
                .u8(1)
                .u32(0)
                .fixed(&100i128.to_le_bytes())
                .fixed(&100i128.to_le_bytes())
                .fixed(&law_oid_8)
                .count(0)
                .u8(0);
        } else {
            close_entry.u8(0);
        }
        close_entry
            .bytes(close_key.as_bytes())
            .u8(0)
            .fixed(&[0; 32])
            .u16(1)
            .u128(PRINCIPAL)
            .u8(0)
            .count(0)
            .count(0)
            .u8(0)
            .count(0)
            .count(0)
            .count(1)
            .u16(12)
            .bytes(&basis.buf);
        let close_rec = finish(close_entry, close_seq);

        records.push(sale_rec.clone());
        records.push(close_rec.clone());

        // Compute exact fa:functional-trial-balance:v1 output bytes.
        let mut stock_sources = Writer::default();
        for (seq, vid, digest) in [
            (sale_seq, sale_vid, sale_rec.2.record_digest),
            (close_seq, close_vid, close_rec.2.record_digest),
        ] {
            stock_sources
                .u64(seq)
                .u128(vid)
                .fixed(&digest)
                .u64(seq)
                .u8(0)
                .u8(0);
        }
        let mut cells = [
            (account_id("1000"), 100i128, 0i128, 1u64),
            (account_id("3000"), 0i128, 100i128, 1u64),
            (account_id("4000"), 100i128, 100i128, 2u64),
        ];
        cells.sort_by_key(|(acct, _, _, _)| *acct);
        let write_cells = |w: &mut Writer| {
            w.count(cells.len());
            for (acct, dr, cr, count) in cells {
                w.u128(acct).u32(0);
                if let Some(code) = entity_code {
                    w.u8(1).bytes(code.as_bytes());
                } else {
                    w.u8(0);
                }
                w.i128(dr).i128(cr).u64(count);
            }
        };
        let mut fold_w = Writer::default();
        fold_w
            .bytes(&book_spec.buf)
            .i32(364)
            .u32(0)
            .u64(2)
            .u8(1)
            .u64(close_seq)
            .fixed(&hash_parts(
                b"fa:register-functional-stock-sources:v1",
                &[&stock_sources.buf],
            ));
        write_cells(&mut fold_w);
        fold_w.count(0);
        let fold_digest = hash_parts(b"fa:register-functional-stock:v1", &[&fold_w.buf]);

        let mut out_w = Writer::default();
        out_w
            .fixed(b"fa:functional-trial-balance:v1")
            .bytes(b"retained-base-amounts")
            .u8(1)
            .i32(364)
            .u8(1)
            .i32(364)
            .u32(0)
            .u64(close_seq)
            .u8(1)
            .u64(close_seq)
            .u64(2)
            .fixed(&fold_digest);
        write_cells(&mut out_w);
        out_w.count(0);
        let mut sorted_accounts: Vec<(u128, &str, u8, u8)> = chart_rows
            .into_iter()
            .map(|(code, typ, normal)| (account_id(code), code, typ, normal))
            .collect();
        sorted_accounts.sort_by_key(|(acct, _, _, _)| *acct);
        out_w.count(sorted_accounts.len());
        for (acct, code, typ, normal) in sorted_accounts {
            out_w
                .u128(acct)
                .u128(acct)
                .bytes(code.as_bytes())
                .bytes(code.as_bytes())
                .u8(typ)
                .u8(normal)
                .u8(1)
                .u8(1)
                .u8(0)
                .u64(1);
        }

        let all_envelopes: Vec<Vec<u8>> = records.iter().map(|(_, _, e)| e.encode()).collect();
        let all_leaves: Vec<[u8; 32]> = all_envelopes.iter().map(|e| leaf_hash(e)).collect();
        let root = root_of(&all_leaves);
        let entry_leaves: Vec<[u8; 32]> = records
            .iter()
            .filter(|(_, _, e)| e.kind == KIND_ENTRY)
            .map(|(_, _, e)| leaf_hash(&e.encode()))
            .collect();
        let checkpoint = Checkpoint {
            book_id: BOOK,
            branch_id: [0; 16],
            through_seq: close_seq,
            leaf_count: all_leaves.len() as u64,
            root,
        };
        let mut ck_body = Writer::default();
        ck_body
            .u16(CHECKPOINT_SCHEMA_MAJOR)
            .u16(CHECKPOINT_SCHEMA_MINOR)
            .fixed(&checkpoint.encode())
            .fixed(&[0; 32])
            .fixed(&[0; 32])
            .fixed(&[0; 32])
            .u8(0)
            .u8(0);
        let body_digest = hash_parts(CHECKPOINT_BODY_DOMAIN, &[&ck_body.buf]);
        let mut sign_msg = Vec::with_capacity(CHECKPOINT_SIGNATURE_DOMAIN.len() + 32);
        sign_msg.extend_from_slice(CHECKPOINT_SIGNATURE_DOMAIN);
        sign_msg.extend_from_slice(&body_digest);
        let seed = [0x43u8; 32];
        let (public_key, signature) = sign_for_test(&seed, &sign_msg);
        let mut signed_ck = Writer::default();
        signed_ck
            .fixed(&ck_body.buf)
            .count(1)
            .fixed(&signer_key_id(&public_key))
            .u16(SCHEME_ED25519)
            .bytes(&signature);

        let mut prefix = Writer::default();
        prefix
            .bytes(PREFIX_FORMAT)
            .fixed(&checkpoint.encode())
            .count(all_envelopes.len());
        for env in &all_envelopes {
            prefix.bytes(env);
        }

        let mut cert = Writer::default();
        cert.fixed(b"fa:report-certificate:v10")
            .bytes(b"fa-fold-over-prefix")
            .bytes(b"embedded-owner")
            .bytes(b"fa:functional-trial-balance:v1")
            .fixed(&BOOK)
            .fixed(&[0; 16])
            .u64(close_seq)
            .u8(8)
            .u8(1)
            .i32(364)
            .fixed(&registry_closure)
            .fixed(&root_of(&entry_leaves))
            .u64(entry_leaves.len() as u64)
            .count(8);
        for _ in 0..8 {
            cert.bytes(b"native read witnesses are opaque");
        }
        cert.bytes(&out_w.buf)
            .fixed(&hash_parts(b"fa:report-output:v1", &[&out_w.buf]))
            .u8(0);
        let pin = hash_parts(b"fa:report-certificate:v10", &[&cert.buf]);
        cert.fixed(&pin);

        let mut bundle = Writer::default();
        bundle
            .bytes(REPORT_BUNDLE_FORMAT)
            .u16(3)
            .u16(0)
            .bytes(&cert.buf)
            .bytes(&signed_ck.buf)
            .bytes(&prefix.buf)
            .count(records.len());
        for (bytes, len, _) in &records {
            bundle.u32(*len as u32).bytes(bytes);
        }
        bundle.count(0).count(docs.len());
        for (name, body) in &docs {
            bundle.bytes(name.as_bytes()).bytes(body);
        }
        bundle.bytes(&book_spec.buf).count(0);

        let key_hex = hex(&public_key);
        let pin_hex = hex(&pin);
        let fs = BTreeMap::from([("bundle.far".to_string(), bundle.buf)]);
        let read = |p: &str| {
            fs.get(p)
                .cloned()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such file"))
        };
        let out = run(
            &[
                "report".into(),
                "bundle.far".into(),
                "--key".into(),
                key_hex,
                "--expect".into(),
                pin_hex,
                "--json".into(),
            ],
            &read,
        );
        assert_eq!(
            out.exit, EXIT_VERIFIED,
            "dimension `{dim_code}` (id {dim_id}) under YearEndClose v{version} must verify offline: {}",
            out.stdout
        );
        assert!(
            out.stdout.contains("\"verdict\":\"verified\""),
            "dimension `{dim_code}` (id {dim_id}) v{version} JSON must report verdict=verified: {}",
            out.stdout
        );
    };

    for row in REGISTERED_DIMENSIONS {
        let versions: &[u16] = match row.closing_treatment {
            DimensionClosingTreatment::BalancingScope => &[1, 2, 3, 4],
            DimensionClosingTreatment::ClosesWithAccount => {
                if row.id >= 13 {
                    &[1, 2, 3, 4]
                } else {
                    &[1, 4]
                }
            }
            DimensionClosingTreatment::PreservedFromVersion3 => &[3, 4],
            DimensionClosingTreatment::ClosesWithAccountFromVersion4 => &[4],
        };
        for &version in versions {
            verify_case(row.id, row.code, version);
        }
    }
}

#[test]
fn cli_bundle_verifies_totals_only_bundle_and_refuses_unended_day() {
    use std::collections::BTreeMap;

    use crate::totals::{
        GrossOpening, TOTALS_BUNDLE_FORMAT, TOTALS_FOLD_VERSION, TotalsBalanceProof,
        dates_part_hash, gross_part_hash, leaf_hash as totals_leaf_hash, net_part_hash,
        tag_part_hash, totals_root, unit_table_digest,
    };

    let seed = [0x42u8; 32];
    let (pub_key, _) = crate::ed25519::sign_for_test(&seed, b"");
    let key_id = crate::checkpoint::signer_key_id(&pub_key);
    let book_id = [0x7bu8; 16];
    let day = parse_civil_ymd("2026-03-31").unwrap();
    let acct_vid = crate::ads::account_vid(&book_id, "1000");

    let tag_salt = [1u8; 32];
    let dates_salt = [2u8; 32];
    let net_salt = [3u8; 32];
    let gross_h = gross_part_hash(&[4u8; 32], 50_000, 10_000);
    let th = tag_part_hash(&tag_salt, acct_vid, "1000", "USD", 2);
    let dh = dates_part_hash(&dates_salt, day, day + 30);
    let nh = net_part_hash(&net_salt, 40_000);
    let leaf_h = totals_leaf_hash(&th, &dh, &nh, &gross_h);
    let units_digest = unit_table_digest(&BTreeMap::from([("USD".to_string(), 2)]));
    let troot = totals_root(TOTALS_FOLD_VERSION, 1, &units_digest, &leaf_h);

    // Build a minor-1 checkpoint with totals_index_root and no time tick (day NOT shown over).
    let mut cp_body = crate::codec::Writer::default();
    cp_body
        .u16(1)
        .u16(1) // minor 1 (totals index)
        .fixed(&book_id)
        .fixed(&[0u8; 16])
        .u64(5) // through_seq
        .u64(1) // leaf_count
        .fixed(&[0x99u8; 32]) // acc root
        .fixed(&[0x11u8; 32]) // state_oid
        .fixed(&[0x22u8; 32]) // scope_index_root
        .fixed(&[0x33u8; 32]) // substrate_chain_commitment
        .u8(0) // witness_policy_oid = None
        .u8(0) // time_evidence_oid = None
        .fixed(&troot);
    let body_digest = crate::blake3::hash_parts(b"fa:checkpoint:v1", &[&cp_body.buf]);
    let mut sig_msg = crate::checkpoint::CHECKPOINT_SIGNATURE_DOMAIN.to_vec();
    sig_msg.extend_from_slice(&body_digest);
    let (_, sig) = crate::ed25519::sign_for_test(&seed, &sig_msg);
    let mut cp_bytes = cp_body;
    cp_bytes.count(1).fixed(&key_id).u16(1).bytes(&sig);

    let proof = TotalsBalanceProof {
        fold_version: TOTALS_FOLD_VERSION,
        leaf_count: 1,
        leaf_index: 0,
        unit_table_digest: units_digest,
        account_code: "1000".into(),
        unit_code: "USD".into(),
        scale: 2,
        from: day,
        until: day + 30,
        net: 40_000,
        tag_salt,
        dates_salt,
        net_salt,
        gross: GrossOpening::Hidden(gross_h),
        path: Vec::new(),
    };
    let proof_bytes = proof.encode();

    let mut bw = crate::codec::Writer::default();
    bw.bytes(TOTALS_BUNDLE_FORMAT)
        .bytes(&cp_bytes.buf)
        .u8(0) // no time evidence -> day_over = NotShown
        .bytes(&proof_bytes)
        .bytes(b"totals-only manifest");

    let fs = BTreeMap::from([("totals.fab".to_string(), bw.buf)]);
    let read = |p: &str| {
        fs.get(p)
            .cloned()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "missing"))
    };
    let out = run(
        &[
            "bundle".into(),
            "totals.fab".into(),
            "--key".into(),
            hex(&pub_key),
            "--balance".into(),
            "1000:USD:2026-03-31".into(),
            "--json".into(),
        ],
        &read,
    );
    // Must read the totals bundle cleanly, verify the totals proof, and STILL exit non-zero
    // because day_over is NotShown (fa-r8zg.55).
    assert_ne!(
        out.exit, EXIT_VERIFIED,
        "unended day must not exit 0: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains("\"check\":\"totals_bundle\"")
            && out.stdout.contains("\"predicate\":\"day_not_over\"")
            && out.stdout.contains("not shown"),
        "expected totals_bundle fail with predicate day_not_over: {}",
        out.stdout
    );
}

/// `fa-r8zg.35`: an annual income statement (`FY2026` current with `FY2025`
/// comparative, each covering 12 monthly periods plus an adjustment period)
/// and matching annual balance sheet verify completely offline through
/// `fa-verify::cli::run`, with FY2025 already closed by a `Closing` entry
/// (left out of the annual income statement and included on the balance sheet),
/// and refuse one-cent tampering, dropped adjustment periods, and closing
/// leakage.
#[cfg(test)]
#[test]
fn annual_statement_certificate_verifies_offline() {
    use std::collections::BTreeMap;

    use crate::blake3::{hash_parts, hex};
    use crate::checkpoint::{
        CHECKPOINT_BODY_DOMAIN, CHECKPOINT_SCHEMA_MAJOR, CHECKPOINT_SCHEMA_MINOR,
        CHECKPOINT_SIGNATURE_DOMAIN, SCHEME_ED25519, signer_key_id,
    };
    use crate::codec::{Reader, Writer};
    use crate::ed25519::sign_for_test;
    use crate::envelope::{ENTRY_DIGEST_DOMAIN, PROPOSAL_DIGEST_DOMAIN, envelope_of_entry};
    use crate::proof::{Checkpoint, PREFIX_FORMAT};
    use crate::report::{
        REPORT_BUNDLE_FORMAT, StatementColumn, StatementLine, StatementMapping, VerifiedStatement,
    };
    use crate::tree::{leaf_hash, root_of};

    const STATEMENT_CERTIFICATE_FORMAT: &[u8; 24] = b"fa:report-certificate:v4";
    const BOOK: [u8; 16] = [0x35; 16];
    const PRINCIPAL: u128 = 7;

    let unhex_str = |src: &str| -> Vec<u8> {
        let cleaned: String = src.chars().filter(|c| !c.is_whitespace()).collect();
        (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).unwrap())
            .collect()
    };

    let docs = {
        let raw = unhex_str(include_str!("report/tests/registries.hex"));
        let mut r = Reader::new(&raw);
        let n = r.count(4, 8, "registries").unwrap();
        let mut out = Vec::new();
        for _ in 0..n {
            let name = std::str::from_utf8(r.bytes(64, "registry.name").unwrap())
                .unwrap()
                .to_string();
            let body = r.bytes(1024 * 1024, "registry.bytes").unwrap().to_vec();
            out.push((name, body));
        }
        r.finish("registries").unwrap();
        out
    };
    let registry_closure = {
        let mut bytes = Vec::new();
        for (name, body) in &docs {
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(0);
            bytes.extend_from_slice(&hash_parts(b"fa:registry-canonical-digest:v1", &[body]));
        }
        hash_parts(b"fa:report-registry-closure:v2", &[&bytes])
    };

    let is_def = unhex_str(include_str!("report/tests/income-statement.hex"));
    let bs_def = unhex_str(include_str!("report/tests/balance-sheet.hex"));
    let is_def_digest = hash_parts(
        b"fa:statement-definition:v1",
        &[&(is_def.len() as u32).to_le_bytes(), &is_def],
    );
    let bs_def_digest = hash_parts(
        b"fa:statement-definition:v1",
        &[&(bs_def.len() as u32).to_le_bytes(), &bs_def],
    );

    let account_id = |code: &str| crate::ads::account_vid(&BOOK, code);
    let chart_rows: [(&str, &str, u8, bool); 4] = [
        ("1000", "Cash", 1, true),
        ("3000", "Retained Earnings", 3, true),
        ("4000", "Revenue", 4, true),
        ("5000", "Expenses", 5, true),
    ];

    let erasable = |w: &mut Writer| {
        w.fixed(&[0; 32]).u8(0).fixed(&[0; 24]).bytes(&[]);
    };
    let finish_entry =
        |mut w: Writer, seq: u64| -> (Vec<u8>, usize, crate::envelope::LeafEnvelope) {
            let len = w.buf.len();
            let proposal = hash_parts(PROPOSAL_DIGEST_DOMAIN, &[&w.buf]);
            let digest = hash_parts(ENTRY_DIGEST_DOMAIN, &[&proposal, &[]]);
            w.fixed(&proposal).fixed(&digest);
            let env = envelope_of_entry(&w.buf, len, seq, 0).unwrap();
            (w.buf, len, env)
        };
    let schema_entry = |seq: u64, kind: u16, body: &[u8], key: &[u8]| {
        let mut w = Writer::default();
        w.u16(1)
            .u16(0)
            .fixed(&BOOK)
            .fixed(&[0; 16])
            .u16(17)
            .i32(0)
            .u8(0);
        erasable(&mut w);
        w.u8(0)
            .count(0)
            .u8(1)
            .u8(1)
            .u16(kind)
            .bytes(body)
            .count(0)
            .u8(0)
            .bytes(key)
            .u8(3)
            .u16(if kind == 13 { 13 } else { 1 })
            .fixed(&[0; 32])
            .u128(PRINCIPAL)
            .u8(0)
            .count(0)
            .count(0)
            .u8(0)
            .count(0)
            .count(0);
        finish_entry(w, seq)
    };
    let post_entry = |seq: u64,
                      class: u16,
                      day: i32,
                      period: Option<&str>,
                      key: &[u8],
                      legs: &[(&str, bool, i128)]| {
        let mut w = Writer::default();
        w.u16(1)
            .u16(0)
            .fixed(&BOOK)
            .fixed(&[0; 16])
            .u16(class)
            .i32(day)
            .u8(0);
        erasable(&mut w);
        match period {
            Some(code) => {
                w.u8(1).bytes(b"cy").bytes(code.as_bytes());
            }
            None => {
                w.u8(0);
            }
        }
        w.count(legs.len());
        for (code, debit, amount) in legs {
            w.u8(u8::from(!debit))
                .u128(account_id(code))
                .u32(0) // USD
                .i128(*amount)
                .u8(0)
                .count(0)
                .u8(0)
                .count(0);
        }
        w.u8(0)
            .count(0)
            .u8(0)
            .bytes(key)
            .u8(0)
            .fixed(&[0; 32])
            .u16(1)
            .u128(PRINCIPAL)
            .u8(0)
            .count(0)
            .count(0)
            .u8(0)
            .count(0)
            .count(0);
        finish_entry(w, seq)
    };

    // Build chart + FY2025 (12 normal + 1 adjustment + 1 closing) + FY2026 (12 normal + 1 adjustment).
    let mut chart_buf = Writer::default();
    chart_buf.count(chart_rows.len());
    for (code, name, typ, leaf) in chart_rows {
        chart_buf
            .bytes(code.as_bytes())
            .bytes(name.as_bytes())
            .u8(typ)
            .u8(u8::from(matches!(typ, 2..=4)))
            .u8(u8::from(leaf))
            .fixed(&0i64.to_le_bytes())
            .u8(0);
    }

    let encode_year_periods =
        |year: i32, include_closing: bool| -> (Vec<u8>, Vec<String>, i32, i32) {
            let month_starts = |y: i32| -> [(i32, i32); 12] {
                let mut out = [(0i32, 0i32); 12];
                for m in 1..=12u8 {
                    let s = parse_civil_ymd(&format!("{y:04}-{m:02}-01")).unwrap();
                    let e = if m == 12 {
                        parse_civil_ymd(&format!("{:04}-01-01", y + 1)).unwrap()
                    } else {
                        parse_civil_ymd(&format!("{y:04}-{:02}-01", m + 1)).unwrap()
                    };
                    out[(m - 1) as usize] = (s, e);
                }
                out
            };
            let months = month_starts(year);
            let year_start = months[0].0;
            let dec_last = months[11].1 - 1;
            let year_end = months[11].1;
            let mut p = Writer::default();
            let count = 13 + usize::from(include_closing);
            p.fixed(b"fa:period-creation:v1")
                .bytes(b"cy")
                .i32(year)
                .count(count);
            let mut annual_codes = Vec::with_capacity(13);
            for (i, &(s, e)) in months.iter().enumerate() {
                let code = format!("FY{year}-P{:02}", i + 1);
                annual_codes.push(code.clone());
                p.bytes(code.as_bytes())
                    .i32(year)
                    .u16((i + 1) as u16)
                    .u8(0) // Normal
                    .i32(s)
                    .i32(e)
                    .u8(0);
            }
            let adj = format!("FY{year}-ADJ1");
            annual_codes.push(adj.clone());
            p.bytes(adj.as_bytes())
                .i32(year)
                .u16(13)
                .u8(2) // Adjustment
                .i32(dec_last)
                .i32(year_end)
                .u8(0);
            if include_closing {
                let close = format!("FY{year}-CLOSE");
                p.bytes(close.as_bytes())
                    .i32(year)
                    .u16(14)
                    .u8(3) // Closing
                    .i32(dec_last)
                    .i32(year_end)
                    .u8(0);
            }
            annual_codes.sort();
            (p.buf, annual_codes, year_start, year_end - 1)
        };

    let (fy25_buf, fy25_periods, fy25_start, fy25_last) = encode_year_periods(2025, true);
    let (fy26_buf, fy26_periods, fy26_start, fy26_last) = encode_year_periods(2026, false);

    let mut records = vec![
        schema_entry(1, 1, &chart_buf.buf, b"chart-annual"),
        schema_entry(2, 13, &fy25_buf, b"periods-2025"),
        schema_entry(3, 13, &fy26_buf, b"periods-2026"),
    ];
    let mut seq = 4u64;
    // Initial capital on 2025-01-01: Cash 50_000 / Retained Earnings 50_000.
    records.push(post_entry(
        seq,
        1,
        parse_civil_ymd("2025-01-01").unwrap(),
        None,
        b"cap-2025",
        &[("1000", true, 50_000), ("3000", false, 50_000)],
    ));
    seq += 1;

    // FY2025 monthly postings (12 months): 800 revenue & 200 expense each month
    // => 9_600 revenue, 2_400 expense; plus FY2025-ADJ1: 1_400 revenue & 600 expense
    // => FY2025 hand total: Revenue = 11_000, Expenses = 3_000, Net income = 8_000.
    for m in 1..=12u8 {
        let day = parse_civil_ymd(&format!("2025-{m:02}-15")).unwrap();
        records.push(post_entry(
            seq,
            1,
            day,
            None,
            format!("fy25-rev-{m}").as_bytes(),
            &[("1000", true, 800), ("4000", false, 800)],
        ));
        seq += 1;
        records.push(post_entry(
            seq,
            1,
            day,
            None,
            format!("fy25-exp-{m}").as_bytes(),
            &[("5000", true, 200), ("1000", false, 200)],
        ));
        seq += 1;
    }
    let fy25_dec31 = parse_civil_ymd("2025-12-31").unwrap();
    records.push(post_entry(
        seq,
        1,
        fy25_dec31,
        Some("FY2025-ADJ1"),
        b"fy25-adj1",
        &[
            ("1000", true, 1_400),
            ("4000", false, 1_400),
            ("5000", true, 600),
            ("1000", false, 600),
        ],
    ));
    seq += 1;
    // FY2025 Closing entry (class = 8) placed INSIDE FY2025-P12 (one of the
    // 13 periods in the comparative annual range): moves 8_000 net income to
    // Retained Earnings. An annual income statement MUST leave Closing entries
    // out even when inside the selected period range, while the balance sheet
    // includes them.
    records.push(post_entry(
        seq,
        8,
        fy25_dec31,
        Some("FY2025-P12"),
        b"fy25-close",
        &[
            ("4000", true, 11_000),
            ("5000", false, 3_000),
            ("3000", false, 8_000),
        ],
    ));
    seq += 1;

    // FY2026 monthly postings (12 months): 1_000 revenue & 300 expense each month
    // => 12_000 revenue, 3_600 expense; plus FY2026-ADJ1: 2_500 revenue & 900 expense
    // => FY2026 hand total: Revenue = 14_500, Expenses = 4_500, Net income = 10_000.
    for m in 1..=12u8 {
        let day = parse_civil_ymd(&format!("2026-{m:02}-15")).unwrap();
        records.push(post_entry(
            seq,
            1,
            day,
            None,
            format!("fy26-rev-{m}").as_bytes(),
            &[("1000", true, 1_000), ("4000", false, 1_000)],
        ));
        seq += 1;
        records.push(post_entry(
            seq,
            1,
            day,
            None,
            format!("fy26-exp-{m}").as_bytes(),
            &[("5000", true, 300), ("1000", false, 300)],
        ));
        seq += 1;
    }
    let fy26_dec31 = parse_civil_ymd("2026-12-31").unwrap();
    records.push(post_entry(
        seq,
        1,
        fy26_dec31,
        Some("FY2026-ADJ1"),
        b"fy26-adj1",
        &[
            ("1000", true, 2_500),
            ("4000", false, 2_500),
            ("5000", true, 900),
            ("1000", false, 900),
        ],
    ));
    let known_at = seq;

    let seed = [0x35u8; 32];
    let (pub_key, _) = sign_for_test(&seed, b"");
    let key_id = signer_key_id(&pub_key);
    let all_envs: Vec<Vec<u8>> = records.iter().map(|(_, _, e)| e.encode()).collect();
    let root = root_of(&all_envs.iter().map(|e| leaf_hash(e)).collect::<Vec<_>>());
    let checkpoint = Checkpoint {
        book_id: BOOK,
        branch_id: [0; 16],
        through_seq: known_at,
        leaf_count: all_envs.len() as u64,
        root,
    };
    let mut prefix = Writer::default();
    prefix
        .bytes(PREFIX_FORMAT)
        .fixed(&checkpoint.encode())
        .count(all_envs.len());
    for env in &all_envs {
        prefix.bytes(env);
    }

    let signed_cp_bytes = {
        let mut body = Writer::default();
        body.u16(CHECKPOINT_SCHEMA_MAJOR)
            .u16(CHECKPOINT_SCHEMA_MINOR)
            .fixed(&BOOK)
            .fixed(&[0; 16])
            .u64(known_at)
            .u64(all_envs.len() as u64)
            .fixed(&root)
            .fixed(&[0x11; 32])
            .fixed(&[0x22; 32])
            .fixed(&[0x33; 32])
            .u8(0)
            .u8(0);
        let body_digest = hash_parts(CHECKPOINT_BODY_DOMAIN, &[&body.buf]);
        let mut sig_msg = CHECKPOINT_SIGNATURE_DOMAIN.to_vec();
        sig_msg.extend_from_slice(&body_digest);
        let (_, sig) = sign_for_test(&seed, &sig_msg);
        body.count(1).fixed(&key_id).u16(SCHEME_ED25519).bytes(&sig);
        body.buf
    };

    let build_statement_bundle = |def: &[u8],
                                  def_digest: [u8; 32],
                                  stmt: &VerifiedStatement,
                                  cur_periods: &[String],
                                  cmp_periods: &[String]|
     -> (Vec<u8>, [u8; 32]) {
        let mut out = Writer::default();
        out.fixed(b"FA-STATEMENT\0")
            .u16(1)
            .u16(0)
            .fixed(&BOOK)
            .fixed(&[0; 16])
            .u64(known_at)
            .bytes(stmt.definition_name.as_bytes())
            .u32(stmt.definition_version)
            .fixed(&def_digest)
            .bytes(def)
            .count(stmt.columns.len());
        for col in &stmt.columns {
            out.bytes(col.label.as_bytes()).count(col.periods.len());
            for p in &col.periods {
                out.bytes(p.as_bytes());
            }
            out.u8(u8::from(col.effective_from.is_some()));
            if let Some(d) = col.effective_from {
                out.i32(d);
            }
            out.i32(col.effective_through);
        }
        out.count(stmt.lines.len());
        for line in &stmt.lines {
            out.bytes(line.code.as_bytes())
                .bytes(line.label.as_bytes())
                .u32(line.unit)
                .count(line.amounts.len());
            for amt in &line.amounts {
                out.i128(*amt);
            }
        }
        out.count(stmt.mappings.len());
        for m in &stmt.mappings {
            out.u128(m.account)
                .bytes(m.code.as_bytes())
                .bytes(m.name.as_bytes())
                .u8(m.account_type)
                .u8(u8::from(m.is_leaf))
                .bytes(m.line_code.as_bytes());
        }
        let output = out.buf;

        let mut cert = Writer::default();
        cert.fixed(STATEMENT_CERTIFICATE_FORMAT)
            .bytes(b"fa-fold-over-prefix")
            .bytes(b"embedded-owner")
            .bytes(b"fa:statement:v1")
            .fixed(&BOOK)
            .fixed(&[0; 16])
            .u64(known_at)
            .u8(2)
            .bytes(def)
            .count(cur_periods.len());
        for p in cur_periods {
            cert.bytes(p.as_bytes());
        }
        cert.count(cmp_periods.len());
        for p in cmp_periods {
            cert.bytes(p.as_bytes());
        }
        cert.fixed(&registry_closure)
            .fixed(&root)
            .u64(all_envs.len() as u64)
            .count(7);
        for _ in 0..7 {
            cert.bytes(b"opaque");
        }
        cert.bytes(&output)
            .fixed(&hash_parts(b"fa:report-output:v1", &[&output]))
            .u8(0);
        let cert_digest = hash_parts(STATEMENT_CERTIFICATE_FORMAT, &[&cert.buf]);
        cert.fixed(&cert_digest);

        let mut bundle = Writer::default();
        bundle
            .bytes(REPORT_BUNDLE_FORMAT)
            .u16(2)
            .u16(0)
            .bytes(&cert.buf)
            .bytes(&signed_cp_bytes)
            .bytes(&prefix.buf)
            .count(records.len());
        for (bytes, len, _) in &records {
            bundle.u32(*len as u32).bytes(bytes);
        }
        bundle.count(0).count(docs.len());
        for (name, bytes) in &docs {
            bundle.bytes(name.as_bytes()).bytes(bytes);
        }
        (bundle.buf, cert_digest)
    };

    // 1. Annual Income Statement: FY2026 (13 periods) vs FY2025 (13 periods, after year-end close).
    let make_is = |rev26: i128, exp26: i128, rev25: i128, exp25: i128| VerifiedStatement {
        definition_name: "income-statement".into(),
        definition_version: 1,
        definition_digest: is_def_digest,
        kind: "IncomeStatement",
        units: (0..13).collect(),
        columns: vec![
            StatementColumn {
                label: "current".into(),
                periods: fy26_periods.clone(),
                effective_from: Some(fy26_start),
                effective_through: fy26_last,
            },
            StatementColumn {
                label: "comparative".into(),
                periods: fy25_periods.clone(),
                effective_from: Some(fy25_start),
                effective_through: fy25_last,
            },
        ],
        lines: [
            ("revenue", "Revenue", rev26, rev25),
            ("expense", "Expenses", exp26, exp25),
            ("net_income", "Net income", rev26 - exp26, rev25 - exp25),
        ]
        .into_iter()
        .flat_map(|(code, label, c26, c25)| {
            (0..13u32).map(move |unit| StatementLine {
                code: code.into(),
                label: label.into(),
                unit,
                amounts: if unit == 0 {
                    vec![c26, c25]
                } else {
                    vec![0, 0]
                },
            })
        })
        .collect(),
        mappings: vec![
            StatementMapping {
                account: account_id("4000"),
                code: "4000".into(),
                name: "Revenue".into(),
                account_type: 4,
                is_leaf: true,
                line_code: "revenue".into(),
            },
            StatementMapping {
                account: account_id("5000"),
                code: "5000".into(),
                name: "Expenses".into(),
                account_type: 5,
                is_leaf: true,
                line_code: "expense".into(),
            },
        ],
    };

    let expected_is = make_is(14_500, 4_500, 11_000, 3_000);
    let (is_bundle, is_cert_digest) = build_statement_bundle(
        &is_def,
        is_def_digest,
        &expected_is,
        &fy26_periods,
        &fy25_periods,
    );

    // 2. Annual Balance Sheet at the same frontier: includes FY2025 Closing entry!
    // FY2025 end: Cash = 50_000 + 8_000 = 58_000; Equity = 50_000 + 8_000 = 58_000; unclosed = 0.
    // FY2026 end: Cash = 58_000 + 10_000 = 68_000; Equity = 58_000; unclosed rev = 14_500, exp = 4_500, earnings = 10_000; total equity = 68_000.
    let expected_bs = VerifiedStatement {
        definition_name: "balance-sheet".into(),
        definition_version: 1,
        definition_digest: bs_def_digest,
        kind: "BalanceSheet",
        units: (0..13).collect(),
        columns: vec![
            StatementColumn {
                label: "current".into(),
                periods: fy26_periods.clone(),
                effective_from: None,
                effective_through: fy26_last,
            },
            StatementColumn {
                label: "comparative".into(),
                periods: fy25_periods.clone(),
                effective_from: None,
                effective_through: fy25_last,
            },
        ],
        lines: [
            ("assets", "Assets", 68_000, 58_000),
            ("liabilities", "Liabilities", 0, 0),
            ("equity", "Posted equity", 58_000, 58_000),
            ("unclosed_revenue", "Unclosed revenue, all years", 14_500, 0),
            ("unclosed_expense", "Unclosed expenses, all years", 4_500, 0),
            (
                "unclosed_earnings",
                "Unclosed earnings, all years",
                10_000,
                0,
            ),
            (
                "total_equity",
                "Equity including unclosed earnings",
                68_000,
                58_000,
            ),
            (
                "liabilities_and_equity",
                "Liabilities and equity including unclosed earnings",
                68_000,
                58_000,
            ),
            (
                "balance_check",
                "Assets less liabilities and equity (must equal zero)",
                0,
                0,
            ),
        ]
        .into_iter()
        .flat_map(|(code, label, c26, c25)| {
            (0..13u32).map(move |unit| StatementLine {
                code: code.into(),
                label: label.into(),
                unit,
                amounts: if unit == 0 {
                    vec![c26, c25]
                } else {
                    vec![0, 0]
                },
            })
        })
        .collect(),
        mappings: vec![
            StatementMapping {
                account: account_id("1000"),
                code: "1000".into(),
                name: "Cash".into(),
                account_type: 1,
                is_leaf: true,
                line_code: "assets".into(),
            },
            StatementMapping {
                account: account_id("3000"),
                code: "3000".into(),
                name: "Retained Earnings".into(),
                account_type: 3,
                is_leaf: true,
                line_code: "equity".into(),
            },
            StatementMapping {
                account: account_id("4000"),
                code: "4000".into(),
                name: "Revenue".into(),
                account_type: 4,
                is_leaf: true,
                line_code: "unclosed_revenue".into(),
            },
            StatementMapping {
                account: account_id("5000"),
                code: "5000".into(),
                name: "Expenses".into(),
                account_type: 5,
                is_leaf: true,
                line_code: "unclosed_expense".into(),
            },
        ],
    };
    let (bs_bundle, bs_cert_digest) = build_statement_bundle(
        &bs_def,
        bs_def_digest,
        &expected_bs,
        &fy26_periods,
        &fy25_periods,
    );

    // Planted negative 1: 1-cent tamper on FY2026 annual revenue.
    let (tampered_cent, tampered_cent_digest) = build_statement_bundle(
        &is_def,
        is_def_digest,
        &make_is(14_501, 4_500, 11_000, 3_000),
        &fy26_periods,
        &fy25_periods,
    );
    // Planted negative 2: closing leakage (FY2025 comparative zeroed as if Closing were folded).
    let (closing_leak, closing_leak_digest) = build_statement_bundle(
        &is_def,
        is_def_digest,
        &make_is(14_500, 4_500, 0, 0),
        &fy26_periods,
        &fy25_periods,
    );
    // Planted negative 3: dropping FY2025-ADJ1 from comparative selector while claiming full totals.
    let fy25_no_adj: Vec<String> = fy25_periods
        .iter()
        .filter(|p| p.as_str() != "FY2025-ADJ1")
        .cloned()
        .collect();
    let mut is_missing_adj = expected_is;
    is_missing_adj.columns[1].periods = fy25_no_adj.clone();
    let (missing_adj, missing_adj_digest) = build_statement_bundle(
        &is_def,
        is_def_digest,
        &is_missing_adj,
        &fy26_periods,
        &fy25_no_adj,
    );

    let fs = BTreeMap::from([
        ("annual-is.farb".to_string(), is_bundle),
        ("annual-bs.farb".to_string(), bs_bundle),
        ("tampered-cent.farb".to_string(), tampered_cent),
        ("closing-leak.farb".to_string(), closing_leak),
        ("missing-adj.farb".to_string(), missing_adj),
    ]);
    let read = |p: &str| {
        fs.get(p)
            .cloned()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "missing"))
    };

    // Verify annual income statement (JSON + human) with exact certificate pin.
    let is_json = run(
        &[
            "report".into(),
            "annual-is.farb".into(),
            "--key".into(),
            hex(&pub_key),
            "--expect".into(),
            hex(&is_cert_digest),
            "--json".into(),
        ],
        &read,
    );
    assert_eq!(
        is_json.exit, EXIT_VERIFIED,
        "annual income statement must verify offline: {}",
        is_json.stdout
    );
    assert!(
        is_json.stdout.contains("\"verdict\":\"verified\"")
            && is_json.stdout.contains("FY2026-ADJ1")
            && is_json.stdout.contains("FY2025-ADJ1")
            && is_json.stdout.contains("14500")
            && is_json.stdout.contains("11000"),
        "annual income statement JSON missing expected totals/periods: {}",
        is_json.stdout
    );
    let is_human = run(
        &[
            "report".into(),
            "annual-is.farb".into(),
            "--key".into(),
            hex(&pub_key),
            "--expect".into(),
            hex(&is_cert_digest),
        ],
        &read,
    );
    assert_eq!(is_human.exit, EXIT_VERIFIED, "{}", is_human.stdout);
    assert!(
        is_human.stdout.contains("VERIFIED"),
        "expected VERIFIED in human output: {}",
        is_human.stdout
    );

    // Verify annual balance sheet at the same frontier (confirming Closing is included).
    let bs_json = run(
        &[
            "report".into(),
            "annual-bs.farb".into(),
            "--key".into(),
            hex(&pub_key),
            "--expect".into(),
            hex(&bs_cert_digest),
            "--json".into(),
        ],
        &read,
    );
    assert_eq!(
        bs_json.exit, EXIT_VERIFIED,
        "annual balance sheet must verify offline: {}",
        bs_json.stdout
    );
    assert!(
        bs_json.stdout.contains("\"verdict\":\"verified\"")
            && bs_json.stdout.contains("68000")
            && bs_json.stdout.contains("58000"),
        "{}",
        bs_json.stdout
    );

    // All three planted negatives must fail with EXIT_FAILED (8).
    for (file, digest, label) in [
        (
            "tampered-cent.farb",
            tampered_cent_digest,
            "one-cent tamper",
        ),
        ("closing-leak.farb", closing_leak_digest, "closing leakage"),
        (
            "missing-adj.farb",
            missing_adj_digest,
            "dropped adjustment period",
        ),
    ] {
        let neg = run(
            &[
                "report".into(),
                file.into(),
                "--key".into(),
                hex(&pub_key),
                "--expect".into(),
                hex(&digest),
                "--json".into(),
            ],
            &read,
        );
        assert_eq!(
            neg.exit, EXIT_FAILED,
            "{label} must fail offline verification with exit 8: {}",
            neg.stdout
        );
    }
}
