//! The write-authority matrix (fa-mg2j, plan §14, doctrine 8 "authorization
//! precedes observation").
//!
//! Every command a launch-bound session (MCP, `fa --token`, fad tokens) can
//! name to write is a row stating, independently of the code, the
//! operations it requires, and the CLI's bound-route table must name
//! exactly those operations.
//!
//! An MCP token-bound session never holds more than the Preparer launch ceiling
//! (read, post, post_softclosed, verify, reconcile, produce, partial_view, maintain):
//! a row needing any other operation (approve, witness, schema_change,
//! hold, erase, privileged, migrate, close, issue_capability) can never be
//! run by MCP, and a token with exactly its operations is refused when the
//! MCP session is bound. Ordinary Human operator tokens have separate coverage
//! in operator_tokens.rs. Every other row is run in process over an in-memory
//! book with an issued holder-bound token, and must refuse with exit 7, the
//! named refusal, an unchanged book head and no host file written when the
//! token lacks any one of its operations (FA-REF-011), has expired
//! (FA-REF-014), was revoked (FA-REF-023) or was issued by another book
//! (FA-REF-156). With exactly its operations the command is admitted: rows
//! with complete inputs succeed, and the rest fail, if at all, for a reason
//! other than authority.
//!
//! Coverage: every subcommand of a verb the registry marks as writing is a
//! row, a read-only variant, or a named host-only command, so a new
//! writing command without a row fails here.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fa::{Book, BookKeys, Entropy};
use fa_cli::authority::{LaunchAuthority, LaunchProfile};
use fa_cli::cli::{Books, Captured, Files, Stdin, bound_command_ops, run, run_with_authority};
use fa_cli::json::{self, Json};
use fa_cli::verbs::registry;
use fa_journal::BookSpec;
use fa_model::{Id128, principal_vid};
use fa_money::UnitRegistry;
use fa_policy::{Capability, CapabilityToken, Op, Profile, possession_digest};
use fa_time::{DateDay, FiscalCalendar};
use fgdb_types::CommitSeq;

#[path = "../../fa/tests/support/signed_approval.rs"]
mod signed_approval;
use signed_approval::ApproveWithKey;

const ISSUER: &str = "matrix-issuer";
const HOLDER: &str = "matrix-holder";
const DAY: &str = "2026-03-14";
const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn book_head(book: &Book) -> CommitSeq {
    book.head(&fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap())
        .unwrap()
        .unwrap()
}

/// What a command with exactly its operations must do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admitted {
    /// Its inputs are complete: it succeeds (exit 0).
    Succeeds,
    /// The read succeeds and publishes its immutable certificate receipt.
    RetainsCertificate,
    /// Its inputs are placeholders: it may fail, but never on authority.
    Reaches,
}

struct Row {
    argv: Vec<String>,
    ops: Vec<Op>,
    admitted: Admitted,
    /// A host file the command would create; it must not exist after any
    /// refusal.
    output: Option<&'static str>,
}

fn row(argv: &[&str], ops: &[Op], admitted: Admitted) -> Row {
    Row {
        argv: argv.iter().map(|a| (*a).to_string()).collect(),
        ops: ops.to_vec(),
        admitted,
        output: None,
    }
}

/// Commands that write but are never a launch-bound session's: the bound
/// route has no row for them, so it refuses them before the book.
const HOST_ONLY: &[(&str, Option<&str>, &str)] = &[
    (
        "bank",
        Some("fetch"),
        "runs the host's fwc connector subprocess with its credentials (fa-lzrn)",
    ),
    ("book", Some("create"), "creates the book itself"),
    (
        "checkpoint",
        Some("witness"),
        "a witness cosigns with its own key file on the host and writes nothing to the book; no launch profile holds witness (fa-qtfd)",
    ),
    (
        "checkpoint",
        Some("witness-key"),
        "writes a new secret key file on the host and opens no book (fa-qtfd)",
    ),
    (
        "chart",
        Some("import"),
        "installs the chart (schema genesis)",
    ),
    ("period", Some("create"), "births fiscal periods"),
    (
        "capability",
        Some("issue"),
        "issuance runs as the issuer on the host or with --issuer-token",
    ),
    (
        "party",
        Some("identifiers"),
        "a bank-detail change is host-only (plan §14.4)",
    ),
    (
        "bank",
        Some("unmatch"),
        "always dangerous: confirmed on the host",
    ),
    (
        "bank",
        Some("reconcile"),
        "always dangerous: a statement close is confirmed on the host",
    ),
    (
        "bank",
        Some("self-confirmation"),
        "whether one person may confirm their own matches needs schema_change on the host (fa-r8zg.34)",
    ),
    (
        "recover",
        Some("projections"),
        "needs schema_change on trunk and --yes, outside every launch ceiling",
    ),
    (
        "rule",
        Some("test"),
        "reads a rule's golden corpus, a host directory of case files, and writes nothing; MCP evaluates a rule over a recorded event inline (fa-c34)",
    ),
    (
        "schedule",
        Some("sweep"),
        "sweeping due holds and scheduled reversals exercises the book's intrinsic System principal on the host (fa-gpd4)",
    ),
    ("demo", Some("init"), "creates a sandbox book"),
];

fn fixture() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fa-write-authority-{}-{id}", std::process::id()));
        let created = std::fs::create_dir(&path);
        if created
            .as_ref()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists)
        {
            continue;
        }
        created.expect("create the fixture directory");
        return path;
    }
}

fn spec(book_id: Id128, name: &str) -> BookSpec {
    let units = UnitRegistry::embedded().expect("units");
    BookSpec {
        book_id,
        name: name.into(),
        base_unit: units.lookup("USD").expect("USD"),
        calendar: FiscalCalendar::monthly("matrix", 1, 1).expect("calendar"),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    }
}

fn argv(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| (*a).to_string()).collect()
}

fn parse_line(out: &Captured) -> Json {
    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{out:?}");
    registry()
        .expect("verbs.toml")
        .check_line(lines[0])
        .map_err(|error| format!("{error}\n{out:?}"))
        .expect("the robot line matches its registered schema");
    json::parse(lines[0]).expect("robot JSON")
}

fn refusal_id(event: &Json) -> Option<&str> {
    event
        .get("data")
        .and_then(|data| data.get("refusal_id"))
        .and_then(Json::as_str)
}

/// The owner's embedded posture, for setup.
fn owner(book: &mut Book, dir: &Path, args: &[&str]) -> Json {
    let mut argv = argv(args);
    argv.push("--json".to_string());
    let (exit, out) = run(
        &argv,
        Books::Held {
            book,
            dir: dir.join("book"),
        },
        Files {
            cwd: Some(dir.to_path_buf()),
            stdin: Stdin::Missing,
        },
        true,
    );
    assert_eq!(exit, 0, "owner {args:?}: {out:?}");
    parse_line(&out)
}

struct Matrix {
    dir: PathBuf,
    book: Book,
    issuer: Capability,
    day: DateDay,
    seed: u8,
}

impl Matrix {
    fn issue(
        &mut self,
        ops: &[Op],
        expires_at: Option<CommitSeq>,
    ) -> (Capability, CapabilityToken) {
        self.seed = self.seed.checked_add(1).expect("fewer than 256 tokens");
        let secret = [self.seed; 32];
        let mut issued = Capability::new(
            principal_vid(HOLDER),
            Profile::Human,
            ops,
            self.issuer.holder(),
        )
        .expect("issued capability");
        if let Some(at) = expires_at {
            issued = issued.expiring_at(at);
        }
        let issued = issued.holder_bound(possession_digest(&secret));
        let key = format!("matrix-issue-{}", self.seed);
        if ops.contains(&Op::Restate) {
            let plan = self
                .book
                .prepare_capability_issuance(
                    self.issuer.clone(),
                    issued.clone(),
                    self.day,
                    key.as_bytes(),
                    "write-authority matrix",
                )
                .expect("kernel")
                .expect("prepared restate issuance");
            let approver_a = Capability::embedded(principal_vid("matrix-approver-1"), &["approve"])
                .expect("approver 1");
            let approver_b = Capability::embedded(principal_vid("matrix-approver-2"), &["approve"])
                .expect("approver 2");
            let a = self
                .book
                .approve_with_key(approver_a, plan.proposal_digest)
                .expect("kernel")
                .expect("approval 1")
                .approval();
            let b = self
                .book
                .approve_with_key(approver_b, plan.proposal_digest)
                .expect("kernel")
                .expect("approval 2")
                .approval();
            self.book
                .issue_capability_approved(self.issuer.clone(), &plan, vec![a, b])
                .expect("kernel")
                .expect("issued with restate approvals");
        } else {
            self.book
                .issue_capability(
                    self.issuer.clone(),
                    issued.clone(),
                    self.day,
                    key.as_bytes(),
                    "write-authority matrix",
                )
                .expect("kernel")
                .expect("issued");
        }
        let token = CapabilityToken::new(HOLDER, issued.clone(), secret).expect("token");
        (issued, token)
    }

    fn authority(&self, token: &CapabilityToken) -> LaunchAuthority {
        LaunchAuthority::from_token(self.dir.join("book"), None, token)
            .expect("token authority")
            .with_files(Some(self.dir.clone()))
            .expect("files root")
    }

    fn bound(&mut self, authority: &LaunchAuthority, args: &[String]) -> (u8, Captured) {
        let mut argv = args.to_vec();
        argv.push("--json".to_string());
        run_with_authority(
            &argv,
            Books::Held {
                book: &mut self.book,
                dir: self.dir.join("book"),
            },
            Files {
                cwd: None,
                stdin: Stdin::Missing,
            },
            authority,
            true,
        )
    }

    /// Run `row` under `authority` and require the named refusal with an
    /// unchanged head and no host output.
    fn refused(&mut self, authority: &LaunchAuthority, row: &Row, want: &str, case: &str) {
        let before = book_head(&self.book);
        let (exit, out) = self.bound(authority, &row.argv);
        assert_eq!(exit, 7, "{case} {:?}: {out:?}", row.argv);
        let event = parse_line(&out);
        assert_eq!(event.get("event").and_then(Json::as_str), Some("error"));
        assert_eq!(
            refusal_id(&event),
            Some(want),
            "{case} {:?}: {out:?}",
            row.argv
        );
        assert_eq!(
            book_head(&self.book),
            before,
            "{case} {:?} moved the book",
            row.argv
        );
        if let Some(file) = row.output {
            assert!(
                !self.dir.join(file).exists(),
                "{case} {:?} wrote {file}",
                row.argv
            );
        }
    }
}

/// The ops a token missing `op` from `ops` holds: the others, or an
/// unrelated op when `op` was the only one.
fn without(ops: &[Op], op: Op) -> Vec<Op> {
    let rest: Vec<Op> = ops.iter().copied().filter(|o| *o != op).collect();
    if !rest.is_empty() {
        return rest;
    }
    vec![if op == Op::Verify {
        Op::Read
    } else {
        Op::Verify
    }]
}

fn names(ops: &[Op]) -> BTreeSet<&'static str> {
    ops.iter().map(|op| op.name()).collect()
}

/// The bound-route table's ops for `argv`, as the CLI parses it.
fn table_ops(row_argv: &[String]) -> Option<BTreeSet<&'static str>> {
    let reg = registry().expect("verbs.toml");
    assert!(reg.verb(&row_argv[0]).is_some(), "a registered verb");
    // The binary's own sets, global switches such as --yes included.
    let args = fa_cli::args::parse(row_argv, &reg.value_flags(), &reg.switches())
        .expect("row argv parses");
    bound_command_ops(&row_argv[0], &args).map(names)
}

fn write_files(dir: &Path, files: &[(&str, &str)]) {
    for (name, text) in files {
        std::fs::write(dir.join(name), text).expect("fixture file");
    }
}

fn rows(document: &str, entry: &str) -> Vec<Row> {
    use Admitted::{Reaches, RetainsCertificate, Succeeds};
    let mut rows = vec![
        row(
            &["recover", "outcomes", "--dry-run"],
            &[Op::Read, Op::SchemaChange],
            Succeeds,
        ),
        row(
            &["recover", "outcomes", "--yes", "--basis", "0"],
            &[Op::Read, Op::SchemaChange],
            Reaches,
        ),
        row(
            &[
                "close",
                "start",
                "--run",
                "matrix-run",
                "--period",
                "FY2026-P03",
                "--tasks",
                "close-tasks.json",
            ],
            &[Op::Read, Op::Close],
            Reaches,
        ),
        row(
            &[
                "close",
                "start",
                "--run",
                "matrix-from-drafts",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                "1",
                "--tasks",
                r#"[{"id":"fx","draft":"missing"}]"#,
            ],
            &[Op::Read, Op::Close, Op::Produce],
            Reaches,
        ),
        row(
            &[
                "close",
                "step",
                "--run",
                "matrix-run",
                "--task",
                "matrix-task",
                "--dry-run",
            ],
            &[Op::Read, Op::Close],
            Reaches,
        ),
        row(
            &[
                "close",
                "step",
                "--run",
                ZERO_DIGEST,
                "--task",
                "matrix-task",
            ],
            &[Op::Read, Op::Close, Op::Approve],
            Reaches,
        ),
        row(
            &["close", "run", "--run", ZERO_DIGEST],
            &[Op::Read, Op::Close, Op::Approve],
            Reaches,
        ),
        row(
            &["tb", "--period", "FY2026-P03", "--certify"],
            &[Op::Read, Op::Produce],
            RetainsCertificate,
        ),
        row(
            &[
                "statement",
                "balance-sheet",
                "--for",
                "FY2026-P03",
                "--certify",
            ],
            &[Op::Read, Op::Produce],
            RetainsCertificate,
        ),
        row(
            &[
                "explain",
                "balance",
                "1000",
                "--period",
                "FY2026-P03",
                "--certify",
            ],
            &[Op::Read, Op::Produce],
            RetainsCertificate,
        ),
        row(
            &["open-items", "--account", "1200", "--certify"],
            &[Op::Read, Op::Produce],
            RetainsCertificate,
        ),
        row(
            &[
                "tb",
                "--period",
                "FY2026-P03",
                "--dimension",
                "cost_center=not-created",
                "--certify",
            ],
            &[Op::Read, Op::Produce],
            Reaches,
        ),
        row(
            &["post", "--intent", "post.json", "--evidence", document],
            &[Op::Post],
            Succeeds,
        ),
        row(&["commit", "--plan", "junk.plan"], &[Op::Post], Reaches),
        row(
            &["reverse", entry, "--reason", "WrongAccount"],
            &[Op::Post],
            Succeeds,
        ),
        row(
            &[
                "reclass",
                entry,
                "--from",
                "4000",
                "--to",
                "3000",
                "--amount",
                "1.00 USD",
                "--reason",
                "WrongAccount",
            ],
            &[Op::Post],
            Reaches,
        ),
        row(
            &["reserve", "--intent", "hold.json", "--evidence", document],
            &[Op::Post],
            Succeeds,
        ),
        row(&["resolve", "--intent", "junk.json"], &[Op::Post], Reaches),
        row(
            &[
                "accrue",
                "--date",
                DAY,
                "--debit",
                "6000",
                "--credit",
                "2000",
                "--amount",
                "1.00 USD",
                "--evidence",
                document,
            ],
            &[Op::Post],
            Succeeds,
        ),
        row(
            &[
                "defer",
                "--date",
                DAY,
                "--debit",
                "4000",
                "--credit",
                "2000",
                "--amount",
                "1.00 USD",
                "--evidence",
                document,
            ],
            &[Op::Post],
            Succeeds,
        ),
        row(&["batch", "--intent", "junk.json"], &[Op::Post], Reaches),
        row(
            &["post-reserve", entry, "--date", DAY, "--amount", "1.00 USD"],
            &[Op::Post],
            Reaches,
        ),
        row(
            &[
                "assert-balance",
                "--account",
                "1200",
                "--period",
                "FY2026-P03",
                "--balance",
                "100.00 USD",
            ],
            &[Op::Reconcile],
            Reaches,
        ),
        row(
            &["void-reserve", entry, "--date", DAY],
            &[Op::Post],
            Reaches,
        ),
        row(
            &[
                "replace",
                entry,
                "--reason",
                "WrongAccount",
                "--intent",
                "junk.json",
            ],
            &[Op::Post],
            Reaches,
        ),
        row(
            &[
                "invoice",
                "--party",
                "C-1",
                "--number",
                "INV-1",
                "--date",
                DAY,
                "--receivable",
                "1200",
                "--revenue",
                "4000",
                "--line",
                "qty=1 unit_price=\"1.00 USD\" item=X product=Y",
                "--evidence",
                document,
            ],
            &[Op::Post],
            Reaches,
        ),
        row(
            &[
                "bill",
                "--party",
                "V-1",
                "--number",
                "B-1",
                "--date",
                DAY,
                "--payable",
                "2000",
                "--line",
                "amount=\"1.00 USD\" account=6000 item=hosting",
                "--evidence",
                document,
            ],
            &[Op::Post],
            Reaches,
        ),
        row(
            &[
                "receipt",
                "--party",
                "C-1",
                "--number",
                "R-1",
                "--date",
                DAY,
                "--cash",
                "1000",
                "--receivable",
                "1200",
                "--amount",
                "1.00 USD",
                "--evidence",
                document,
            ],
            &[Op::Post],
            Reaches,
        ),
        row(
            &[
                "payment",
                "--party",
                "V-1",
                "--number",
                "P-1",
                "--date",
                DAY,
                "--cash",
                "1000",
                "--payable",
                "2000",
                "--amount",
                "1.00 USD",
                "--evidence",
                document,
            ],
            &[Op::Post],
            Reaches,
        ),
        row(
            &["allocate", "--intent", "junk.json"],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &["settle", "--intent", "junk.json"],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &[
                "depreciate",
                "--review",
                ZERO_DIGEST,
                "--digest",
                ZERO_DIGEST,
                "--draft",
                "reviewed-assets",
            ],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &[
                "amortize",
                "--review",
                ZERO_DIGEST,
                "--digest",
                ZERO_DIGEST,
                "--draft",
                "reviewed-assets",
            ],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &[
                "fx",
                "revalue",
                "--review",
                ZERO_DIGEST,
                "--digest",
                ZERO_DIGEST,
                "--draft",
                "reviewed-fx",
            ],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &["approve", "--proposal", ZERO_DIGEST],
            &[Op::Approve],
            Reaches,
        ),
        row(
            &["principal", "key", "add", "--sign-key", "principal.key"],
            &[Op::Approve],
            Reaches,
        ),
        row(&["checkpoint", "create"], &[Op::Witness], Reaches),
        // Witness lies beyond every session ceiling: only a person confirms
        // that the book's clock is right after a long gap (fa-r8zg.56).
        row(
            &[
                "schedule",
                "confirm-clock",
                "--reason",
                "The company was dormant",
                "--yes",
            ],
            &[Op::Read, Op::Witness],
            Reaches,
        ),
        row(&["period", "open", "FY2026-P04"], &[Op::Close], Reaches),
        row(
            &["period", "soft-close", "FY2026-P03"],
            &[Op::Close],
            Reaches,
        ),
        row(
            &[
                "period",
                "close",
                "FY2026-P03",
                "--reason",
                "Scheduled",
                "--yes",
            ],
            &[Op::Close],
            Reaches,
        ),
        row(
            &[
                "period",
                "lock",
                "FY2026-P03",
                "--reason",
                "AuditComplete",
                "--yes",
            ],
            &[Op::Close],
            Reaches,
        ),
        row(
            &[
                "period",
                "reopen",
                "FY2026-P03",
                "--reason",
                "LateTransactions",
                "--yes",
            ],
            &[Op::Reopen],
            Reaches,
        ),
        row(
            &[
                "case",
                "open",
                "--kind",
                "Restatement",
                "--periods",
                "FY2026-P03",
            ],
            &[Op::Read, Op::Restate],
            Reaches,
        ),
        row(
            &[
                "case",
                "determine",
                "1",
                "--on",
                DAY,
                "--authority",
                document,
            ],
            &[Op::Read, Op::Restate],
            Reaches,
        ),
        row(
            &["case", "rehearse", "1", "--certificate", "rehearsal.cert"],
            &[Op::Read, Op::Restate, Op::Produce],
            Reaches,
        ),
        row(
            &["case", "approve", "1", "--approval", ZERO_DIGEST],
            &[Op::Read, Op::Restate],
            Reaches,
        ),
        row(
            &["case", "post", "1"],
            &[Op::Read, Op::Restate, Op::Post],
            Reaches,
        ),
        row(
            &["case", "disclose", "1", "--document", ZERO_DIGEST],
            &[Op::Read, Op::Restate],
            Reaches,
        ),
        row(&["case", "close", "1"], &[Op::Read, Op::Restate], Reaches),
        row(
            &[
                "statement",
                "issue",
                "--certificate",
                ZERO_DIGEST,
                "--issued-to",
                "auditor",
                "--dry-run",
            ],
            &[Op::Read, Op::Close],
            Reaches,
        ),
        row(
            &["statement", "issue", "--plan", "junk.plan"],
            &[Op::Read, Op::Close],
            Reaches,
        ),
        row(
            &[
                "cash-policy",
                "define",
                "--file",
                "cash-policy.json",
                "--policy-version",
                "1",
                "--from",
                DAY,
                "--key",
                "matrix-cash-policy",
            ],
            &[Op::RuleChange],
            Reaches,
        ),
        row(
            &[
                "cash-policy",
                "activate",
                "--plan",
                "junk.plan",
                "--digest",
                ZERO_DIGEST,
            ],
            &[Op::RuleChange],
            Reaches,
        ),
        row(
            &[
                "production",
                "open",
                "matrix-matter",
                "--bates-prefix",
                "MTX",
            ],
            &[Op::Produce],
            Succeeds,
        ),
        row(
            &[
                "exhibit",
                "mark",
                document,
                "--label",
                "Px-1",
                "--matter",
                "matrix-matter",
            ],
            &[Op::Produce],
            Succeeds,
        ),
        row(
            &[
                "produce",
                "--matter",
                "no-such-matter",
                "--document",
                document,
                "--out",
                "matrix-volume",
            ],
            &[Op::Read, Op::Produce],
            Reaches,
        ),
        row(
            &[
                "engagement",
                "open",
                "matrix-engagement",
                "--kind",
                "audit",
                "--period",
                "FY2026-P03",
                "--overall",
                "100.00 USD",
                "--performance",
                "50.00 USD",
                "--clearly-trivial",
                "5.00 USD",
            ],
            &[Op::Produce],
            Succeeds,
        ),
        row(
            &[
                "engagement",
                "file",
                "no-such-engagement",
                "--document",
                "0000000000000000000000000000000000000000000000000000000000000000",
            ],
            &[Op::Produce],
            Reaches,
        ),
        // The certificate it files is a report over the whole book.
        row(
            &[
                "engagement",
                "file",
                "no-such-engagement",
                "--certificate",
                "C:0000000000000000000000000000000000000000000000000000000000000000",
            ],
            &[Op::Read, Op::Produce],
            Reaches,
        ),
        row(
            &[
                "engagement",
                "complete",
                "no-such-engagement",
                "--completion-date",
                "2026-04-30",
                "--report-release",
                "2026-04-15",
            ],
            &[Op::Produce],
            Reaches,
        ),
        row(
            &[
                "engagement",
                "carry-forward",
                "no-such-engagement",
                "--from",
                "no-such-prior",
            ],
            &[Op::Produce],
            Reaches,
        ),
        row(
            &[
                "engagement",
                "draw",
                "no-such-engagement",
                "--account",
                "1200",
                "--method",
                "mus",
                "--seed",
                "7",
                "--secret",
                "no-such-secret",
                "--interval",
                "100.00 USD",
                "--confidence",
                "95",
            ],
            &[Op::Produce, Op::Read],
            Reaches,
        ),
        row(
            &[
                "adjustment",
                "propose",
                "--engagement",
                "no-such-engagement",
                "--intent",
                "-",
            ],
            &[Op::Produce],
            Reaches,
        ),
        row(
            &[
                "adjustment",
                "book",
                "--engagement",
                "no-such-engagement",
                "--proposal",
                "1",
                "--entry",
                "E:00000000000000000000000000000000",
            ],
            &[Op::Read, Op::Produce],
            Reaches,
        ),
        row(
            &[
                "adjustment",
                "pass",
                "--engagement",
                "no-such-engagement",
                "--proposal",
                "1",
                "--reason",
                "Other",
            ],
            &[Op::Produce],
            Reaches,
        ),
        row(&["draft", "new", "matrix-draft"], &[Op::Post], Succeeds),
        row(
            &["draft", "plan", "matrix-draft", "--intent", "junk.json"],
            &[Op::Post],
            Reaches,
        ),
        row(&["draft", "discard", "no-such-draft"], &[Op::Post], Reaches),
        row(
            &["draft", "promote", "no-such-draft"],
            &[Op::Approve],
            Reaches,
        ),
        row(
            &["scenario", "fork", "matrix-scenario"],
            &[Op::Post],
            Reaches,
        ),
        row(
            &["book", "fork", "receivership", "--authority", document],
            &[Op::Receivership, Op::Hold, Op::Post],
            Reaches,
        ),
        row(
            &[
                "scenario",
                "run",
                "no-such-scenario",
                "--intent",
                "junk.json",
            ],
            &[Op::Post],
            Reaches,
        ),
        row(
            &["scenario", "discard", "no-such-scenario"],
            &[Op::Post],
            Reaches,
        ),
        row(
            &["document", "add", "receipt.txt", "--kind", "Receipt"],
            &[Op::Post],
            Succeeds,
        ),
        row(
            &["document", "redact", document],
            &[Op::Privileged],
            Reaches,
        ),
        row(
            &["document", "custody", document, "--to", "custodian"],
            &[Op::Post],
            Reaches,
        ),
        row(&["document", "erase", document], &[Op::Erase], Reaches),
        row(
            &[
                "document",
                "hold",
                "place",
                "--authority",
                document,
                "--subject",
                document,
            ],
            &[Op::Hold],
            Reaches,
        ),
        row(
            &["document", "attest", "review", document],
            &[Op::Approve],
            Reaches,
        ),
        row(
            &[
                "document",
                "attest",
                "confirmed",
                document,
                "--party",
                "no-such-party",
                "--balance",
                "1.00 USD",
                "--as-of",
                "2026-03-31",
            ],
            &[Op::Produce],
            Reaches,
        ),
        row(
            &[
                "document",
                "attest",
                "represented",
                document,
                "--claim",
                "all transactions are recorded",
                "--as-of",
                "2026-03-31",
            ],
            &[Op::Approve],
            Reaches,
        ),
        row(
            &["document", "attach", entry, "--evidence", document],
            &[Op::Read, Op::Post],
            Succeeds,
        ),
        row(
            &["document", "extract", document],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &["document", "import", "run", "junk.json"],
            &[Op::Post],
            Reaches,
        ),
        row(
            &[
                "event",
                "record",
                "--code",
                "EV-1",
                "--kind",
                "sale",
                "--occurred-on",
                DAY,
                "--evidence",
                document,
            ],
            &[Op::Post],
            Reaches,
        ),
        row(
            &["migrate", "open", "--intent", "junk.json"],
            &[Op::Read, Op::Post, Op::Migrate],
            Reaches,
        ),
        row(
            &["migrate", "stage", "no-such-run", "--intent", "junk.json"],
            &[Op::Read, Op::Post, Op::Migrate],
            Reaches,
        ),
        row(
            &["migrate", "finalize", "no-such-run"],
            &[Op::Read, Op::Post, Op::Migrate],
            Reaches,
        ),
        row(
            &["migrate", "abandon", "no-such-run"],
            &[Op::Read, Op::Post, Op::Migrate],
            Reaches,
        ),
        row(
            &[
                "migrate",
                "import",
                "--action",
                "prepare",
                "--intent",
                "junk.json",
            ],
            &[Op::Read, Op::Post, Op::Migrate],
            Reaches,
        ),
        row(
            &["capability", "revoke", "--commitment", ZERO_DIGEST],
            &[Op::Read, Op::IssueCapability],
            Reaches,
        ),
        row(
            &["chart", "open", "account.json", "--opened", "2026-03-01"],
            &[Op::SchemaChange],
            Reaches,
        ),
        row(
            &["chart", "close", "6100", "--on", "2026-03-31"],
            &[Op::SchemaChange],
            Reaches,
        ),
        row(
            &["chart", "promote", "6100", "--on", "2026-03-31"],
            &[Op::SchemaChange],
            Reaches,
        ),
        // fa-r8zg.51: correcting a side counts the earlier corrections.
        row(
            &["chart", "side", "6100", "credit"],
            &[Op::Read, Op::SchemaChange],
            Reaches,
        ),
        // fa-kxc4: an account role is a schema control read back by Lantern.
        row(
            &["chart", "role", "1000", "suspense"],
            &[Op::Read, Op::SchemaChange],
            Succeeds,
        ),
        // fa-thp: a unit and a unit version are journaled schema controls
        // (kind 32). The cutover is after every dated row here, so no later
        // row posts the superseded USD@v0 on or after it.
        row(
            &["unit", "add", "XAU", "--scale", "6", "--kind", "commodity"],
            &[Op::Read, Op::SchemaChange],
            Succeeds,
        ),
        row(
            &[
                "unit",
                "version",
                "USD",
                "--scale",
                "4",
                "--effective-from",
                "2026-12-01",
            ],
            &[Op::Read, Op::SchemaChange],
            Succeeds,
        ),
        // fa-ficc: a dimension value is a schema control legs then tag.
        row(
            &["dimension", "add", "cost_center", "CC10", "--name", "Ops"],
            &[Op::SchemaChange],
            Succeeds,
        ),
        row(
            &[
                "dimension",
                "constrain",
                "cost_center",
                "6100",
                "--allow",
                "CC10",
            ],
            &[Op::Read, Op::SchemaChange],
            Succeeds,
        ),
        // --remove on an account never required writes nothing, so the
        // later rows' legs on 6100 need no cost center.
        row(
            &["dimension", "require", "cost_center", "6100", "--remove"],
            &[Op::Read, Op::SchemaChange],
            Reaches,
        ),
        row(
            &[
                "dimension",
                "close",
                "cost_center",
                "CC10",
                "--on",
                "2027-01-01",
            ],
            &[Op::SchemaChange],
            Reaches,
        ),
        // fa-c34: a rule version is policy data under rule_change.
        row(
            &["rule", "propose", "fee.rule"],
            &[Op::RuleChange],
            Succeeds,
        ),
        // Deriving from an address the book does not hold reaches the
        // kernel under read and post alone.
        row(
            &[
                "rule",
                "derive",
                "--rule",
                ZERO_DIGEST,
                "--event",
                "EV-NONE",
            ],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        // Planning an activation of an address the book does not hold
        // reaches the kernel under rule_change alone.
        row(
            &["rule", "activate", ZERO_DIGEST, "--from", DAY, "--dry-run"],
            &[Op::RuleChange],
            Reaches,
        ),
        // Planning a withdrawal lists the events it would leave without a
        // rule; committing the plan reads nothing back.
        row(
            &[
                "rule",
                "withdraw",
                "matrix-rule",
                "--from",
                DAY,
                "--reason",
                "matrix",
                "--dry-run",
            ],
            &[Op::Read, Op::RuleChange],
            Reaches,
        ),
        row(
            &["rule", "withdraw", "--plan", "junk.plan"],
            &[Op::RuleChange],
            Reaches,
        ),
        row(
            &["party", "add", "party.json"],
            &[Op::SchemaChange],
            Reaches,
        ),
        // The fixture's sale debits 1200 with no party, so the designation
        // reaches its own refusal and the book is unchanged.
        row(
            &[
                "subledger",
                "add",
                "AR",
                "--control",
                "1200",
                "--kind",
                "receivables",
            ],
            &[Op::Read, Op::SchemaChange],
            Reaches,
        ),
        // The retained fixture document is an Invoice, so exact authority
        // reaches the feed's Workpaper-detail validation. Missing either
        // operation must still refuse before that document is observed.
        row(
            &[
                "subledger",
                "feed",
                "--document",
                &format!("D:{document}"),
                "--date",
                DAY,
                "--key",
                "matrix-external-feed",
            ],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &[
                "party",
                "relate",
                "V-17",
                "V-18",
                "--kind",
                "related",
                "--basis",
                "common_control",
                "--valid-from",
                "2026-01-01",
            ],
            &[Op::SchemaChange],
            Reaches,
        ),
        row(
            &["party", "bind", "V-17", "--external-id", "qbo:55"],
            &[Op::SchemaChange],
            Reaches,
        ),
        row(
            &["instrument", "add", "junk.json"],
            &[Op::SchemaChange],
            Reaches,
        ),
        row(
            &["instrument", "profile", "junk.json"],
            &[Op::SchemaChange],
            Reaches,
        ),
        row(
            &["entity", "add", "junk.json"],
            &[Op::SchemaChange],
            Reaches,
        ),
        row(
            &["finding", "record", "jet.round_amounts"],
            &[Op::Read, Op::Produce],
            Reaches,
        ),
        row(
            &[
                "finding",
                "review",
                "F:00000000000000000000000000000001",
                "--action",
                "acknowledge",
                "--note",
                "matrix",
            ],
            &[Op::Read, Op::Approve],
            Reaches,
        ),
        row(
            &[
                "bank",
                "import",
                "statement.csv",
                "--bank-format",
                "csv",
                "--account",
                "1000",
            ],
            &[Op::Read, Op::Post, Op::Reconcile],
            Reaches,
        ),
        row(
            &["bank", "match", "--import", ZERO_DIGEST],
            &[Op::Read, Op::Reconcile],
            Reaches,
        ),
        row(
            &[
                "bank",
                "propose",
                "--import",
                ZERO_DIGEST,
                "--line",
                "1",
                "--entry",
                "00000000000000000000000000000001:0",
                "--reason",
                "matrix",
            ],
            &[Op::Read, Op::Post, Op::Reconcile],
            Reaches,
        ),
        row(
            &[
                "bank",
                "propose",
                "--draft",
                "no-such-draft",
                "--import",
                ZERO_DIGEST,
                "--line",
                "1",
                "--entry",
                "00000000000000000000000000000001:0",
                "--reason",
                "matrix",
            ],
            &[Op::Read, Op::Post, Op::Reconcile],
            Reaches,
        ),
        row(
            &[
                "bank",
                "confirm",
                "--import",
                ZERO_DIGEST,
                "--line-ordinal",
                "1",
                "--proposal-digest",
                ZERO_DIGEST,
                "--source-known-at",
                "1",
                "--proposer",
                "00000000000000000000000000000001",
            ],
            &[Op::Read, Op::Reconcile],
            Reaches,
        ),
        row(
            &["bank", "status", "--import", ZERO_DIGEST],
            &[Op::Read, Op::Reconcile],
            Reaches,
        ),
        row(
            &["bank", "history", "--account", "1000"],
            &[Op::Read, Op::Reconcile],
            Reaches,
        ),
        row(
            &["bank", "reconciliation", "--import", ZERO_DIGEST],
            &[Op::Read, Op::Reconcile],
            Reaches,
        ),
        row(
            &["fx", "rate", "add", "--from-json", "rate.json"],
            &[Op::Post],
            Reaches,
        ),
        row(
            &[
                "fx",
                "routes",
                "set",
                "--route",
                "1000:1010:4010",
                "--effective-from",
                "2026-01-01",
                "--key",
                "matrix-routes",
            ],
            &[Op::Read, Op::SchemaChange],
            Reaches,
        ),
        row(
            &[
                "fx",
                "revalue",
                "--period",
                "FY2026-P03",
                "--account",
                "1000",
                "--rate",
                "D:0000000000000000000000000000000000000000000000000000000000000000",
                "--key",
                "matrix-revalue",
                "--review-only",
            ],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &["fx", "purchase", "--from-json", "junk.json"],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &["registers", "materialize", "--period", "FY2026-P03"],
            &[Op::Read, Op::Verify, Op::Maintain],
            Succeeds,
        ),
        row(
            &["registers", "advance", "--period", "FY2026-P03"],
            &[Op::Read, Op::Verify, Op::Maintain],
            Succeeds,
        ),
        row(
            &["close", "bank-coverage", "--period", "FY2026-P03"],
            &[Op::Read, Op::Reconcile],
            Reaches,
        ),
        row(
            &[
                "close",
                "fx-rates",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                "1",
            ],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &[
                "close",
                "map",
                "--route",
                "4000:3000",
                "--effective-from",
                "2026-01-01",
                "--key",
                "matrix-map",
            ],
            &[Op::Read, Op::SchemaChange],
            Reaches,
        ),
        row(
            &[
                "close",
                "year-end",
                "--fiscal-year",
                "2026",
                "--period",
                "FY2026-CLOSE",
                "--key",
                "matrix-close",
                "--review-only",
            ],
            // Preparing a closing draft for review needs read and post
            // (d83f19076); closing the year needs close as well (below).
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &[
                "close",
                "year-end",
                "--fiscal-year",
                "2026",
                "--period",
                "FY2026-CLOSE",
                "--key",
                "matrix-close-year",
            ],
            &[Op::Read, Op::Post, Op::Close],
            Reaches,
        ),
        row(
            &[
                "close",
                "stage-assets",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                "1",
                "--draft",
                "missing",
                "--key",
                "matrix-stage",
            ],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &[
                "close",
                "stage-fx",
                "--period",
                "FY2026-P03",
                "--account",
                "1200",
                "--rate",
                &format!("D:{document}"),
                "--as-known-at",
                "1",
                "--draft",
                "missing",
                "--key",
                "matrix-stage-fx",
            ],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        // Lots and asset schedules (083e1ccde, 23bd97ee1): each restores a
        // placeholder review after authority, so none changes the book.
        row(
            &["dispose", "--review", ZERO_DIGEST, "--digest", ZERO_DIGEST],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &[
                "chart",
                "lot-policy",
                "set",
                "--review",
                ZERO_DIGEST,
                "--digest",
                ZERO_DIGEST,
            ],
            &[Op::Read, Op::SchemaChange],
            Reaches,
        ),
        row(
            &[
                "schedule",
                "asset",
                "create",
                "matrix-asset",
                "--review",
                ZERO_DIGEST,
                "--digest",
                ZERO_DIGEST,
            ],
            &[Op::Read, Op::SchemaChange],
            Reaches,
        ),
        row(
            &[
                "chart",
                "limit",
                "set",
                "1000",
                "--review",
                ZERO_DIGEST,
                "--digest",
                ZERO_DIGEST,
            ],
            &[Op::Read, Op::SchemaChange],
            Reaches,
        ),
        // No schedule has this name, so neither changes the book.
        row(
            &[
                "asset",
                "dispose",
                "--schedule",
                "matrix-asset",
                "--date",
                DAY,
                "--final-period",
                "none",
                "--proceeds",
                "0.00 USD",
                "--gain-loss",
                "6100",
                "--key",
                "matrix-dispose",
                "--evidence",
                &format!("D:{document}"),
            ],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &[
                "asset",
                "impair",
                "--schedule",
                "matrix-asset",
                "--date",
                DAY,
                "--carrying",
                "1.00 USD",
                "--loss",
                "6100",
                "--framework",
                "ifrs",
                "--key",
                "matrix-impair",
                "--evidence",
                &format!("D:{document}"),
            ],
            &[Op::Read, Op::Post],
            Reaches,
        ),
        row(
            &["document", "retention", "activate", "--plan", "junk.plan"],
            &[Op::RuleChange],
            Reaches,
        ),
        row(
            &[
                "document",
                "retention",
                "cut",
                document,
                "--seq",
                "1",
                "--day",
                DAY,
            ],
            &[Op::Erase],
            Reaches,
        ),
        row(
            &[
                "recon",
                "anchor",
                "--parent-book-id",
                "00000000000000000000000000000001",
                "--parent-known-at",
                "1",
            ],
            &[Op::SchemaChange],
            Reaches,
        ),
        row(
            &[
                "recon",
                "post",
                "--reason-code",
                "M1-PERM-MEALS",
                "--intent",
                "junk.json",
            ],
            &[Op::Post],
            Reaches,
        ),
        row(
            &[
                "recon",
                "book-to-book",
                "--period",
                "FY2026-P03",
                "--parent-certificate",
                ZERO_DIGEST,
            ],
            &[Op::Read, Op::Reconcile],
            Reaches,
        ),
        row(
            &[
                "principal",
                "register",
                "--name",
                "matrix-user",
                "--kind",
                "Human",
            ],
            &[Op::IssueCapability],
            Reaches,
        ),
        row(
            &[
                "document",
                "external-policy-set",
                "--mode",
                "ByReferenceOnly",
                "--authority",
                document,
                "--description",
                "matrix",
            ],
            &[Op::RuleChange],
            Reaches,
        ),
        row(
            &[
                "document",
                "add-by-reference",
                "--doc-commit",
                ZERO_DIGEST,
                "--size",
                "10",
                "--kind",
                "Invoice",
                "--mime",
                "application/pdf",
                "--store",
                "book-blobs",
            ],
            &[Op::Post],
            Reaches,
        ),
        row(
            &[
                "checkpoint",
                "policy-set",
                "--cadence-commits",
                "100",
                "--description",
                "matrix",
            ],
            &[Op::RuleChange],
            Reaches,
        ),
        row(
            &[
                "entity",
                "acquisition-allocation",
                "--from-json",
                "junk.json",
            ],
            &[Op::SchemaChange],
            Reaches,
        ),
        row(
            &["fx", "commodity", "rate", "add", "--from-json", "junk.json"],
            &[Op::Post],
            Reaches,
        ),
    ];
    let mut produce = row(
        &[
            "finding",
            "export",
            "--certificate",
            "C:00",
            "--out",
            "finding.md",
        ],
        &[Op::Read, Op::Produce],
        Reaches,
    );
    produce.output = Some("finding.md");
    rows.push(produce);
    let mut disclose = row(
        &["document", "disclose", document, "--out", "disclosure.bin"],
        &[Op::Read, Op::Produce],
        Reaches,
    );
    disclose.output = Some("disclosure.bin");
    rows.push(disclose);
    let mut proof = row(
        &["proof", "checkpoint", "--out", "matrix.checkpoint"],
        &[Op::Read, Op::Produce],
        Reaches,
    );
    proof.output = Some("matrix.checkpoint");
    rows.push(proof);
    let mut bundle = row(
        &[
            "bundle",
            "produce",
            "--out",
            "matrix.fab",
            "--receipt-out",
            "matrix.receipt",
        ],
        &[Op::Read, Op::Produce],
        Reaches,
    );
    bundle.output = Some("matrix.fab");
    rows.push(bundle);
    for args in [
        vec!["tb", "--period", "FY2026-P03"],
        vec!["statement", "income-statement", "--for", "FY2026-P03"],
        vec!["explain", "balance", "1000", "--period", "FY2026-P03"],
        vec!["open-items", "--account", "1200"],
    ] {
        let file = match args[0] {
            "tb" => "matrix-tb.certificate",
            "statement" => "matrix-statement.certificate",
            "explain" => "matrix-explanation.certificate",
            "open-items" => "matrix-open-items.certificate",
            _ => unreachable!(),
        };
        let mut args = args;
        args.extend(["--certificate-out", file]);
        let mut report = row(&args, &[Op::Read, Op::Produce], RetainsCertificate);
        report.output = Some(file);
        rows.push(report);
    }
    rows
}

/// The authority refusals; an admitted command never reports one.
const AUTHORITY: &[&str] = &["FA-REF-011", "FA-REF-014", "FA-REF-023", "FA-REF-156"];

#[test]
fn every_bound_writing_command_is_admitted_on_exactly_its_operations() {
    let dir = fixture();
    write_files(
        &dir,
        &[
            (
                "chart.json",
                r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"2000","name":"Payables","type":"Liability","unit":"USD"},{"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
            ),
            ("invoice.txt", "Invoice 1: 100.00 USD for services."),
            ("receipt.txt", "Receipt 1: 1.00 USD received."),
            (
                "sale.json",
                r#"{"effective_date":"2026-03-14","idempotency_key":"matrix-sale","legs":[{"side":"debit","account":"1200","amount":"100.00 USD"},{"side":"credit","account":"4000","amount":"100.00 USD"}]}"#,
            ),
            (
                "post.json",
                r#"{"effective_date":"2026-03-14","idempotency_key":"matrix-post","legs":[{"side":"debit","account":"1000","amount":"5.00 USD"},{"side":"credit","account":"4000","amount":"5.00 USD"}]}"#,
            ),
            (
                "hold.json",
                r#"{"effective_date":"2026-03-14","idempotency_key":"matrix-hold","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
            ),
            (
                "account.json",
                r#"{"code":"6100","name":"Office supplies","type":"Expense","unit":"USD"}"#,
            ),
            (
                "party.json",
                r#"{"code":"V-17","kind":"Vendor","name":"Acme Supplies"}"#,
            ),
            (
                "fee.rule",
                r#"rule fee v1 for event Sale { debit "1200" "1.00 USD" credit "4000" "1.00 USD" }"#,
            ),
            ("junk.json", "{}"),
            ("junk.plan", "not a plan"),
            ("statement.csv", "date,amount,reference\n"),
        ],
    );
    let mut book = Book::create_memory(
        BookKeys::for_development(0x4d),
        spec(Id128([0x4d; 16]), "Write authority matrix"),
        Entropy::deterministic(0x4d),
    )
    .expect("book");
    owner(&mut book, &dir, &["chart", "import", "chart.json"]);
    owner(
        &mut book,
        &dir,
        &["period", "create", "--fiscal-year", "2026"],
    );
    owner(&mut book, &dir, &["period", "open", "FY2026-P03"]);
    let document = owner(
        &mut book,
        &dir,
        &[
            "document",
            "add",
            "invoice.txt",
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let document = document
        .get("data")
        .and_then(|d| d.get("oid"))
        .and_then(Json::as_str)
        .expect("document oid")
        .to_string();
    let entry = owner(
        &mut book,
        &dir,
        &["post", "--intent", "sale.json", "--evidence", &document],
    );
    let entry = entry
        .get("data")
        .and_then(|d| d.get("vid"))
        .and_then(Json::as_str)
        .expect("entry vid")
        .to_string();

    let rows = rows(&document, &entry);
    let ceiling: BTreeSet<Op> = LaunchProfile::Preparer.ceiling().iter().copied().collect();
    let (bound_rows, host_rows): (Vec<&Row>, Vec<&Row>) = rows
        .iter()
        .partition(|r| r.ops.iter().all(|op| ceiling.contains(op)));
    let all: Vec<Op> = bound_rows
        .iter()
        .flat_map(|r| r.ops.iter().copied())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let beyond: Vec<Op> = host_rows
        .iter()
        .flat_map(|r| r.ops.iter().copied())
        .filter(|op| !ceiling.contains(op))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut issuer_ops: Vec<&str> = all.iter().chain(&beyond).map(|op| op.name()).collect();
    issuer_ops.push(Op::IssueCapability.name());
    let issuer = Capability::embedded(principal_vid(ISSUER), &issuer_ops).expect("issuer");
    let mut m = Matrix {
        dir: dir.clone(),
        book,
        issuer,
        day: DateDay::parse(DAY).expect("day"),
        seed: 0,
    };

    // The bound-route table names exactly each row's operations.
    for row in &rows {
        assert_eq!(
            table_ops(&row.argv),
            Some(names(&row.ops)),
            "bound_command_ops disagrees with the matrix for {:?}",
            row.argv
        );
    }

    // Tokens: one that expires at the next commit, one revoked, one from
    // another book, then every missing-op and exact-op token.
    let head = book_head(&m.book);
    let (_, expired) = m.issue(&all, Some(CommitSeq(head.0 + 2)));
    let (revoked_cap, revoked) = m.issue(&all, None);
    m.book
        .revoke_capability(
            m.issuer.clone(),
            revoked_cap.commitment().expect("commitment"),
            m.day,
            b"matrix-revoke",
            "write-authority matrix",
        )
        .expect("kernel")
        .expect("revoked");
    let mut foreign_book = Book::create_memory(
        BookKeys::for_development(0x4e),
        spec(Id128([0x4e; 16]), "Another book"),
        Entropy::deterministic(0x4e),
    )
    .expect("another book");
    let schema = Capability::embedded(principal_vid(ISSUER), &["schema_change"]).expect("schema");
    foreign_book
        .create_periods(2026, schema.holder(), &schema)
        .expect("kernel")
        .expect("periods");
    let foreign_secret = [0xf0; 32];
    let foreign_cap = Capability::new(
        principal_vid(HOLDER),
        Profile::Human,
        &all,
        m.issuer.holder(),
    )
    .expect("foreign capability")
    .holder_bound(possession_digest(&foreign_secret));
    foreign_book
        .issue_capability(
            m.issuer.clone(),
            foreign_cap.clone(),
            m.day,
            b"matrix-foreign",
            "write-authority matrix",
        )
        .expect("kernel")
        .expect("issued in the other book");
    let foreign = CapabilityToken::new(HOLDER, foreign_cap, foreign_secret).expect("token");

    let mut by_ops: BTreeMap<BTreeSet<&'static str>, CapabilityToken> = BTreeMap::new();
    let mut tokens = |m: &mut Matrix, ops: &[Op]| -> LaunchAuthority {
        let key = names(ops);
        if !by_ops.contains_key(&key) {
            let (_, token) = m.issue(ops, None);
            by_ops.insert(key.clone(), token);
        }
        m.authority(&by_ops[&key])
    };
    assert!(book_head(&m.book).0 >= head.0 + 2, "the expiry has passed");

    // No session binds a token beyond the ceiling, so these rows are the
    // operator's even though the table names their operations.
    for row in &host_rows {
        let (_, token) = m.issue(&row.ops, None);
        let refused = LaunchAuthority::from_token(dir.join("book"), None, &token)
            .expect_err("a token beyond the Preparer ceiling binds no session");
        assert!(
            refused.contains("beyond the preparer session ceiling"),
            "{:?}: {refused}",
            row.argv
        );
    }

    for row in &bound_rows {
        for op in &row.ops {
            let authority = tokens(&mut m, &without(&row.ops, *op));
            m.refused(
                &authority,
                row,
                "FA-REF-011",
                &format!("missing {}", op.name()),
            );
        }
        for (case, token, code) in [
            ("expired", &expired, "FA-REF-014"),
            ("revoked", &revoked, "FA-REF-023"),
            ("another book's", &foreign, "FA-REF-156"),
        ] {
            let authority = m.authority(token);
            m.refused(&authority, row, code, case);
        }

        let authority = tokens(&mut m, &row.ops);
        if row.argv[0] == "void-reserve" {
            // A bound request cannot supply host confirmation. Keep that
            // refusal separate so the valid row reaches its operation guard.
            let mut with_confirmation = row.argv.clone();
            with_confirmation.push("--yes".into());
            let before = book_head(&m.book);
            let (exit, out) = m.bound(&authority, &with_confirmation);
            assert_eq!(exit, 2, "{with_confirmation:?}: {out:?}");
            assert!(
                out.stdout
                    .contains("--yes cannot override launch-bound authority")
            );
            assert_eq!(book_head(&m.book), before);
        }
        let (exit, out) = m.bound(&authority, &row.argv);
        match row.admitted {
            Admitted::Succeeds => {
                assert_eq!(exit, 0, "exact ops {:?}: {out:?}", row.argv);
                parse_line(&out);
            }
            Admitted::RetainsCertificate => {
                assert_eq!(exit, 0, "exact ops {:?}: {out:?}", row.argv);
                let lines: Vec<_> = out.stdout.lines().collect();
                assert_eq!(lines.len(), 2, "report and certificate: {out:?}");
                for line in &lines {
                    registry().unwrap().check_line(line).expect("robot schema");
                }
                let receipt = json::parse(lines[1]).expect("certificate receipt");
                assert_eq!(
                    receipt.get("event").and_then(Json::as_str),
                    Some("report_certificate"),
                    "{out:?}"
                );
                let digest = receipt
                    .get("data")
                    .and_then(|data| data.get("oid"))
                    .and_then(Json::as_str)
                    .expect("retained certificate digest");
                assert_eq!(digest.len(), 64, "{out:?}");
                if let Some(file) = row.output {
                    assert!(m.dir.join(file).exists(), "certificate copy is written");
                }
            }
            Admitted::Reaches => {
                if exit != 0 {
                    let event = parse_line(&out);
                    assert!(
                        !refusal_id(&event).is_some_and(|code| AUTHORITY.contains(&code)),
                        "exact ops {:?} was refused on authority: {out:?}",
                        row.argv
                    );
                }
            }
        }
    }
}

#[test]
fn requires_dry_run_operator_tokens_refuse_control_and_metadata_writes_but_allow_previews() {
    let dir = fixture();
    write_files(
        &dir,
        &[
            (
                "chart.json",
                r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
            ),
            (
                "fee.rule",
                r#"rule fee v1 for event Sale { debit "1200" "1.00 USD" credit "4000" "1.00 USD" }"#,
            ),
        ],
    );
    let mut book = Book::create_memory(
        BookKeys::for_development(0x71),
        spec(Id128([0x71; 16]), "Required rehearsal control admission"),
        Entropy::deterministic(0x71),
    )
    .unwrap();
    owner(&mut book, &dir, &["chart", "import", "chart.json"]);
    owner(
        &mut book,
        &dir,
        &["period", "create", "--fiscal-year", "2026"],
    );
    owner(&mut book, &dir, &["period", "open", "FY2026-P03"]);
    let ops = [
        Op::Read,
        Op::Close,
        Op::Post,
        Op::RuleChange,
        Op::Witness,
        Op::Produce,
        Op::Maintain,
        Op::Verify,
        Op::SchemaChange,
    ];
    let mut issuer_ops: Vec<_> = ops.iter().map(|op| op.name()).collect();
    issuer_ops.push("issue_capability");
    let issuer = Capability::embedded(principal_vid(ISSUER), &issuer_ops).unwrap();
    let mut m = Matrix {
        dir: dir.clone(),
        book,
        issuer,
        day: DateDay::parse(DAY).unwrap(),
        seed: 0,
    };
    let mut authorities = Vec::new();
    for (required, seed) in [(true, 0x72), (false, 0x73)] {
        let secret = [seed; 32];
        let cap = Capability::new(
            principal_vid(HOLDER),
            Profile::Human,
            &ops,
            m.issuer.holder(),
        )
        .unwrap()
        .holder_bound(possession_digest(&secret));
        let cap = if required {
            cap.with_requires_dry_run()
        } else {
            cap
        };
        m.book
            .issue_capability(
                m.issuer.clone(),
                cap.clone(),
                m.day,
                &[seed],
                "control rehearsal test",
            )
            .unwrap()
            .unwrap();
        let token = CapabilityToken::new(HOLDER, cap, secret).unwrap();
        authorities.push(
            LaunchAuthority::from_operator_token(dir.join("book"), None, &token)
                .unwrap()
                .with_files(Some(dir.clone()))
                .unwrap(),
        );
    }

    let journal = |book: &Book| {
        let fa::QuerySelection::Native(query) =
            fa::compile_query("MATCH (e:Entry) RETURN e,e._fa_payload AS payload ORDER BY e")
                .unwrap()
                .selection
        else {
            panic!("the journal population query must be native");
        };
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        book.query_native(&read_cap, &query, book_head(book), None)
            .unwrap()
            .unwrap()
            .rows
    };
    let writes = [
        argv(&[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--yes",
        ]),
        argv(&["period", "open", "FY2026-P04"]),
        argv(&["rule", "propose", "fee.rule"]),
        argv(&["checkpoint", "create"]),
        argv(&["registers", "materialize", "--period", "FY2026-P03"]),
        argv(&["tb", "--period", "FY2026-P03", "--certify"]),
        argv(&[
            "tb",
            "--period",
            "FY2026-P03",
            "--certificate-out",
            "unrehearsed.cert",
        ]),
    ];
    for words in &writes {
        let before = book_head(&m.book);
        let (exit, out) = m.bound(&authorities[0], words);
        assert_eq!(exit, 7, "{words:?}: {out:?}");
        assert!(
            out.stdout.contains("requires_dry_run"),
            "{words:?}: {out:?}"
        );
        assert_eq!(book_head(&m.book), before, "{words:?} published");
    }
    assert!(
        !m.dir.join("unrehearsed.cert").exists(),
        "refused certificate production must create no output file"
    );
    for (words, access_command) in [
        (argv(&["tb", "--period", "FY2026-P03"]), Some("tb")),
        (argv(&["recover", "outcomes", "--dry-run"]), None),
        (
            argv(&["period", "open", "FY2026-P04", "--dry-run"]),
            Some("period open"),
        ),
        (
            argv(&[
                "period",
                "close",
                "FY2026-P03",
                "--reason",
                "Scheduled",
                "--dry-run",
            ]),
            Some("period close"),
        ),
    ] {
        let before = book_head(&m.book);
        let entries = journal(&m.book);
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        let periods = m.book.periods(&read_cap).unwrap().unwrap();
        let (exit, out) = m.bound(&authorities[0], &words);
        assert_eq!(exit, 0, "{words:?}: {out:?}");
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        let access = m.book.access_log(&read_cap, before).unwrap().unwrap();
        if let Some(command) = access_command {
            assert_eq!(access.len(), 1, "{words:?} owes exactly one access receipt");
            let access = &access[0];
            assert_eq!(access.record.command, command);
            assert_eq!(access.record.principal, principal_vid(HOLDER));
            assert_eq!(access.record.principal_name, HOLDER);
            assert_eq!(
                access.record.capability_commitment,
                authorities[0].capability().commitment().unwrap()
            );
            let mut requested = words.clone();
            requested.push("--json".to_string());
            assert_eq!(
                access.record.request_digest,
                fa::access_log::request_digest(&requested)
            );
            assert_eq!(access.observed_at, before);
            assert_eq!(access.recorded_at.0, before.0 + 1);
            assert_eq!(
                book_head(&m.book),
                access.recorded_at,
                "{words:?} publishes only its access receipt"
            );
        } else {
            assert!(
                access.is_empty(),
                "{words:?} is a nonpublishing recovery preview"
            );
            assert_eq!(book_head(&m.book), before, "{words:?} published");
        }
        assert_eq!(
            journal(&m.book),
            entries,
            "{words:?} changed journal entries"
        );
        assert_eq!(
            m.book.periods(&read_cap).unwrap().unwrap(),
            periods,
            "{words:?} changed periods"
        );
    }
    let before = book_head(&m.book);
    let recovery = argv(&[
        "recover",
        "outcomes",
        "--yes",
        "--basis",
        &before.0.to_string(),
    ]);
    let (exit, out) = m.bound(&authorities[0], &recovery);
    assert_eq!(exit, 7, "{recovery:?}: {out:?}");
    assert!(
        out.stdout.contains("requires_dry_run"),
        "{recovery:?}: {out:?}"
    );
    assert_eq!(book_head(&m.book), before, "{recovery:?} published");
    let (exit, out) = m.bound(&authorities[1], &recovery);
    assert_eq!(exit, 0, "unrestricted {recovery:?}: {out:?}");
    for words in &writes {
        let (exit, out) = m.bound(&authorities[1], words);
        assert_eq!(exit, 0, "unrestricted {words:?}: {out:?}");
    }
}

/// Every subcommand of a verb the registry marks as writing is a matrix
/// row, a variant the bound route admits on read alone, or a named
/// host-only command; nothing that writes is unaccounted for.
#[test]
fn every_writing_command_is_in_the_matrix_or_named_host_only() {
    let reg = registry().expect("verbs.toml");
    let covered: BTreeSet<(String, Option<String>)> = rows("D", "E")
        .iter()
        .map(|r| {
            let sub = reg
                .verb(&r.argv[0])
                .filter(|v| !v.subcommands.is_empty())
                .map(|_| r.argv[1].clone());
            (r.argv[0].clone(), sub)
        })
        .collect();
    let host_only: BTreeSet<(String, Option<String>)> = HOST_ONLY
        .iter()
        .map(|(verb, sub, _)| ((*verb).to_string(), sub.map(str::to_string)))
        .collect();
    let read_only = names(&[Op::Read]);
    let mut missing = Vec::new();
    for verb in reg.verbs.iter().filter(|v| v.writes) {
        let subs: Vec<Option<String>> = if verb.subcommands.is_empty() {
            vec![None]
        } else {
            verb.subcommands.iter().cloned().map(Some).collect()
        };
        for sub in subs {
            let key = (verb.name.clone(), sub.clone());
            if covered.contains(&key) || host_only.contains(&key) {
                continue;
            }
            let mut base = vec![verb.name.clone()];
            base.extend(sub.clone());
            let args = fa_cli::args::parse(&base, &[], &[]).expect("bare argv parses");
            match bound_command_ops(&verb.name, &args).map(names) {
                Some(ops) if ops.is_subset(&read_only) => {}
                other => missing.push(format!("{key:?} -> {other:?}")),
            }
        }
    }
    assert!(
        missing.is_empty(),
        "writing commands with no matrix row and no host-only reason: {missing:#?}"
    );
    for (verb, sub, why) in HOST_ONLY {
        let mut base = vec![(*verb).to_string()];
        base.extend(sub.map(str::to_string));
        let args = fa_cli::args::parse(&base, &[], &[]).expect("bare argv parses");
        assert_eq!(
            bound_command_ops(verb, &args),
            None,
            "{verb} {sub:?} is named host-only ({why}) but the bound route admits it"
        );
    }
}
