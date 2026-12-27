//! Persisted producer artifacts checked by the independent outsider verifier.
//! Every CLI invocation opens the book anew. Bound proof exports publish only
//! their AccessEvents; the retained proof and ledger remain unchanged.

#![forbid(unsafe_code)]

#[path = "proofs/aging.rs"]
mod aging;
#[path = "proofs/aging_portfolio.rs"]
mod aging_portfolio;
#[path = "proofs/cash_flow.rs"]
mod cash_flow;
#[path = "proofs/dimension_report.rs"]
mod dimension_report;
#[path = "proofs/entry_kinds.rs"]
mod entry_kinds;
#[path = "proofs/explanation_report.rs"]
mod explanation_report;
#[path = "proofs/indirect_cash_flow_basis.rs"]
mod indirect_cash_flow_basis;
#[path = "proofs/prefix.rs"]
mod prefix;
#[path = "proofs/procedure.rs"]
mod procedure;
#[path = "proofs/report.rs"]
mod report;
#[path = "proofs/roll_forward.rs"]
mod roll_forward;
#[path = "cli_support/signing_key.rs"]
mod signing_key;
#[path = "proofs/statement_diff.rs"]
mod statement_diff;
#[path = "proofs/summary.rs"]
mod summary;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa::book::{Book, BookKeys, Entropy};
use fa_cli::authority::{LaunchAuthority, LaunchProfile};
use fa_cli::cli::{Files, Stdin};
use fa_cli::entry::fa_with_authority;
use fa_cli::json::{self, Json};
use fa_journal::BookSpec;
use fa_model::{Id128, Oid, account_vid, principal_vid};
use fa_policy::Capability;
use fa_verify::{Checkpoint, RecordCheck};
use signing_key::signing_key;

const BOOK_ID: Id128 = Id128([0x51; 16]);
const KEY_SEED: u8 = 53;
const UNKNOWN_STATE: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const UNKNOWN_ENTRY: &str = "ffffffffffffffffffffffffffffffff";

fn book_head(book: &Book) -> fgdb_types::CommitSeq {
    book.head(&fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap())
        .unwrap()
        .unwrap()
}

fn get<'a>(value: &'a Json, key: &str) -> &'a Json {
    value
        .get("data")
        .and_then(|data| data.get(key))
        .or_else(|| value.get(key))
        .expect(key)
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    get(value, key).as_str().expect(key)
}

fn integer(value: &Json, key: &str) -> i128 {
    match get(value, key) {
        Json::Int(value) => *value,
        value => panic!("{key} must be an integer: {value:?}"),
    }
}

fn parse_line(stdout: &str, stderr: &str) -> Json {
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{stdout}\n{stderr}");
    fa_cli::verbs::registry()
        .expect("registry")
        .check_line(lines[0])
        .unwrap_or_else(|error| panic!("{error}\n{stdout}\n{stderr}"));
    json::parse(lines[0]).expect("one robot object")
}

fn run(book: &Path, args: &[&str]) -> (i32, Json) {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .output()
        .expect("run fa");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let line = parse_line(&stdout, &stderr);
    assert_eq!(text(&line, "event") == "error", code != 0, "{line:?}");
    (code, line)
}

fn ok(book: &Path, args: &[&str]) -> Json {
    let (code, line) = run(book, args);
    assert_eq!(code, 0, "args={args:?}: {}", line.render());
    line
}

fn exported(book: &Path, args: &[&str]) -> Json {
    let mut argv = vec!["proof"];
    argv.extend_from_slice(args);
    let line = ok(book, &argv);
    assert_eq!(text(&line, "event"), "proof_exported");
    assert_eq!(text(&line, "kind"), args[0]);
    if args[0] == "access-log" {
        assert_eq!(text(&line, "signatures"), "ed25519");
        assert_eq!(
            text(&line, "trust"),
            "recipient_book_branch_and_checkpoint_key"
        );
    } else if args[0] == "signed-checkpoint" {
        assert_eq!(text(&line, "signatures"), "ed25519");
        assert_eq!(text(&line, "trust"), "checkpoint_public_key");
    } else if args[0] == "state" {
        assert_eq!(text(&line, "signatures"), "unsigned");
        assert_eq!(text(&line, "trust"), "signed_state_oid_required");
    } else {
        assert_eq!(text(&line, "signatures"), "unsigned");
        assert_eq!(text(&line, "trust"), "external_checkpoint_required");
    }
    assert_eq!(
        unhex(text(&line, "checkpoint_public_key")).len(),
        32,
        "every export names the book's checkpoint public key"
    );
    assert_eq!(
        integer(get(&line, "coordinate"), "known_at"),
        integer(&line, "through_seq")
    );
    let checkpoint = Checkpoint::decode(&unhex(text(&line, "checkpoint_bytes")))
        .expect("every export names the exact independent checkpoint format");
    assert_eq!(
        fa_verify::blake3::hex(&checkpoint.root),
        text(&line, "root")
    );
    assert_eq!(checkpoint.leaf_count, integer(&line, "leaf_count") as u64);
    if let Some(raw) = get(&line, "bytes").as_str() {
        assert_eq!(unhex(raw).len() as i128, integer(&line, "byte_len"));
    }
    line
}

fn unhex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0, "even hex length");
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII hex"), 16).expect("hex byte")
        })
        .collect()
}

fn bytes(value: &Json) -> Vec<u8> {
    unhex(text(value, "bytes"))
}

fn temp_dir() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("fa-proofs-cli-{}-{id}", std::process::id()));
        match std::fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create retained fixture {}: {error}", path.display()),
        }
    }
}

fn write(dir: &Path, name: &str, contents: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write retained fixture");
    path.display().to_string()
}

struct Fixture {
    dir: PathBuf,
    book: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        Self::named("Portable proof fixture")
    }

    fn named(name: &str) -> Self {
        let dir = temp_dir();
        let book = dir.join("book");
        let units = fa_money::UnitRegistry::embedded().expect("units");
        let keys = BookKeys::for_development(KEY_SEED);
        let handle = Book::create_dir(
            &book,
            keys.clone(),
            BookSpec {
                book_id: BOOK_ID,
                name: name.into(),
                base_unit: units.lookup("USD").expect("USD"),
                calendar: fa_time::FiscalCalendar::monthly("fiscal", 1, 1).expect("calendar"),
                time_zone_policy: None,
                entities: Vec::new(),
                opening_date: None,
            },
            Entropy::deterministic(u64::from(KEY_SEED)),
        )
        .expect("create persisted book");
        keys.save(&book.join("book.keys")).expect("save keys");
        drop(handle);
        Self { dir, book }
    }

    fn open(&self) -> Book {
        Book::open_dir(
            &self.book,
            BookKeys::load(&self.book.join("book.keys")).expect("load fixture keys"),
            Entropy::deterministic(97),
        )
        .expect("reopen persisted book")
    }

    fn head(&self) -> u64 {
        book_head(&self.open()).0
    }

    fn assert_proof_accesses_since(&self, before: u64, principal: &str, count: usize) {
        let book = self.open();
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        let events = book
            .access_log(&read_cap, fgdb_types::CommitSeq(before))
            .unwrap()
            .unwrap();
        assert_eq!(events.len(), count, "one receipt per bound export");
        for (index, event) in events.iter().enumerate() {
            let observed = before + u64::try_from(index).unwrap();
            assert_eq!(event.record.principal_name, principal);
            assert_eq!(event.record.command, "bundle produce");
            assert_eq!(event.observed_at.0, observed);
            assert_eq!(event.recorded_at.0, observed + 1);
        }
        assert_eq!(
            book_head(&book).0,
            before + u64::try_from(count).unwrap(),
            "proof export publishes only its audit receipt, no accounting or certificate changes"
        );
    }

    fn checkpoint(&self) -> Json {
        ok(&self.book, &["checkpoint", "create", "--grant", "witness"])
    }

    fn chart_and_evidence(&self) -> String {
        let chart = write(
            &self.dir,
            "chart.json",
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
        );
        ok(&self.book, &["chart", "import", &chart]);
        ok(&self.book, &["period", "create", "--fiscal-year", "2026"]);
        ok(&self.book, &["period", "open", "FY2026-P03"]);
        let source = write(&self.dir, "receipt.txt", "Retained proof fixture receipts.");
        let document = ok(
            &self.book,
            &[
                "document",
                "add",
                &source,
                "--kind",
                "Receipt",
                "--grade",
                "HumanUpload",
            ],
        );
        text(&document, "oid").to_string()
    }

    fn post(&self, key: &str, date: &str, amount: &str, evidence: &str) -> Json {
        let intent = write(
            &self.dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"4000","amount":"{amount} USD"}}]}}"#
            ),
        );
        ok(
            &self.book,
            &["post", "--intent", &intent, "--evidence", evidence],
        )
    }
}

/// Recompute a cross-year PPA from a retained report bundle without opening
/// the book, then refuse the same signed bundle when its PPA payload is absent.
#[test]
fn equity_roll_forward_prior_period_line_verifies_offline() {
    let fixture = Fixture::new();
    let invoke = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .arg("--book")
            .arg(&fixture.book)
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .output()
            .expect("run the retained PPA proof workflow");
        let exit = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        eprintln!(
            "PPA proof argv=fa --book {:?} {args:?} --json exit={exit}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            fixture.book,
        );
        assert_eq!(exit, 0, "PPA proof step: {args:?}");
        let registry = fa_cli::verbs::registry().unwrap();
        stdout
            .lines()
            .map(|line| {
                registry.check_line(line).unwrap();
                json::parse(line).unwrap()
            })
            .collect::<Vec<_>>()
    };
    let chart = write(
        &fixture.dir,
        "ppa-chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    invoke(&["chart", "import", &chart]);
    invoke(&["chart", "role", "3000", "retained_earnings"]);
    for year in ["2025", "2026"] {
        invoke(&["period", "create", "--fiscal-year", year]);
    }
    for period in ["FY2025-P12", "FY2026-P01"] {
        invoke(&["period", "open", period]);
    }
    let source = write(
        &fixture.dir,
        "ppa-source.txt",
        "Fixture bank advice: a December 2025 receipt was omitted.",
    );
    let document = invoke(&[
        "document",
        "add",
        &source,
        "--kind",
        "Receipt",
        "--grade",
        "HumanUpload",
    ]);
    let evidence = text(&document[0], "oid");
    let opening = write(
        &fixture.dir,
        "ppa-opening.json",
        r#"{"idempotency_key":"2025-capital","effective_date":"2025-12-01","legs":[{"side":"debit","account":"1000","amount":"100.00 USD"},{"side":"credit","account":"3000","amount":"100.00 USD"}]}"#,
    );
    invoke(&["post", "--intent", &opening, "--evidence", evidence]);
    invoke(&["period", "soft-close", "FY2025-P12"]);
    invoke(&[
        "period",
        "close",
        "FY2025-P12",
        "--reason",
        "Scheduled",
        "--yes",
    ]);
    invoke(&[
        "case",
        "open",
        "--kind",
        "PriorPeriodAdjustment",
        "--periods",
        "FY2025-P12",
        "--determined-on",
        "2026-01-02",
        "--authority",
        evidence,
    ]);
    invoke(&["scenario", "fork", "adjusted", "--as", "analyst"]);
    let intent = write(
        &fixture.dir,
        "ppa-adjustment.json",
        &format!(
            r#"{{"idempotency_key":"cross-year-ppa","effective_date":"2026-01-02","relates_to":"FY2025-P12","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"50.00 USD"}},{{"side":"credit","account":"3000","amount":"50.00 USD"}}]}}"#
        ),
    );
    invoke(&[
        "scenario", "run", "adjusted", "--intent", &intent, "--as", "analyst",
    ]);
    let diff = fixture.dir.join("ppa.diff");
    invoke(&[
        "scenario",
        "diff",
        "adjusted",
        "--period",
        "FY2025-P12",
        "--period",
        "FY2026-P01",
        "--certificate-out",
        diff.to_str().unwrap(),
    ]);
    invoke(&[
        "case",
        "rehearse",
        "1",
        "--certificate",
        diff.to_str().unwrap(),
    ]);
    let plan = invoke(&["case", "approve", "1", "--dry-run"]);
    let digest = text(&plan[0], "digest");
    let mut approvals = Vec::new();
    for principal in ["controller", "auditor"] {
        let approved = invoke(&[
            "approve",
            "--proposal",
            digest,
            "--as",
            principal,
            "--sign-key",
            &signing_key(&fixture.book, principal),
        ]);
        approvals.push(text(&approved[0], "approval_vid").to_string());
    }
    invoke(&[
        "case",
        "approve",
        "1",
        "--approval",
        &approvals[0],
        "--approval",
        &approvals[1],
    ]);
    let posted = invoke(&["case", "post", "1", "--yes"]);
    let posted_entries = get(get(&posted[0], "case"), "posted").as_arr().unwrap();
    assert_eq!(posted_entries.len(), 1);
    let adjustment_digest: [u8; 32] = unhex(text(&posted_entries[0], "entry_digest"))
        .try_into()
        .unwrap();

    let certificate_path = fixture.dir.join("ppa-equity.cert");
    let certified = invoke(&[
        "statement",
        "equity-roll-forward",
        "--from",
        "2026-01-01",
        "--to",
        "2026-12-31",
        "--unit",
        "USD",
        "--label",
        "FY2026 correction",
        "--certificate-out",
        certificate_path.to_str().unwrap(),
    ]);
    let metadata = certified
        .iter()
        .find(|event| text(event, "event") == "report_certificate")
        .unwrap();
    let encoded = bytes(metadata);
    assert_eq!(std::fs::read(&certificate_path).unwrap(), encoded);
    let artifact = fa::ReportArtifact::decode(&encoded).unwrap();
    let state = fixture.checkpoint();
    let produced = invoke(&[
        "bundle",
        "produce",
        "--certificate",
        certificate_path.to_str().unwrap(),
        "--state",
        text(&state, "oid"),
    ]);
    let bundle = bytes(&produced[0]);
    let receipt = unhex(text(&produced[0], "receipt"));
    let key = fixture.open().checkpoint_public_key();
    let verified = fa_verify::report::verify_report_expected(
        &bundle,
        &[key],
        None,
        Some(&receipt),
        Some(artifact.digest()),
    )
    .expect("the independent verifier recomputes the cross-year PPA");
    assert_eq!(verified.output, artifact.output());
    let equity = verified.equity_roll_forward.unwrap();
    assert_eq!(equity.units.len(), 1);
    let unit = &equity.units[0];
    assert_eq!(unit.opening_total_equity, 10_000);
    assert_eq!(unit.prior_period_adjustments, 5_000);
    assert_eq!(unit.opening_equity_as_adjusted, 15_000);
    assert_eq!(unit.closing_total_equity, 15_000);
    assert_eq!(unit.net_income, 0);
    assert_eq!(equity.movements.len(), 1);
    assert_eq!(equity.movements[0].case_ordinal, Some(1));
    assert_eq!(
        equity.movements[0].relates_to.as_ref().unwrap().1,
        "FY2025-P12"
    );

    // The same independently selected certificate authenticates inputs even
    // without a receipt. The negative below therefore tests omitted payloads,
    // not an intentionally mismatched detached receipt.
    fa_verify::report::verify_report_expected(&bundle, &[key], None, None, Some(artifact.digest()))
        .expect("positive control under the negative's exact recipient authority");
    let mut reader = fa_model::Reader::new(&bundle);
    reader.bytes(64, "report format").unwrap();
    assert_eq!(reader.u16("major").unwrap(), 2);
    assert_eq!(reader.u16("minor").unwrap(), 0);
    for field in ["certificate", "signed checkpoint", "prefix proof"] {
        reader.bytes(64 * 1024 * 1024, field).unwrap();
    }
    let count_at = reader.offset();
    let count = reader.u32("record count").unwrap();
    let mut omitted = None;
    for _ in 0..count {
        let start = reader.offset();
        reader.u32("proposal length").unwrap();
        let payload = reader.bytes(64 * 1024 * 1024, "record").unwrap();
        if let Ok(entry) = fa_model::Entry::decode(payload)
            && entry.entry_digest == adjustment_digest
        {
            assert_eq!(
                entry.proposal.class,
                fa_model::EntryClass::PRIOR_PERIOD_ADJUSTMENT
            );
            assert_eq!(
                entry.proposal.effective_date,
                fa_time::DateDay::parse("2026-01-02").unwrap()
            );
            assert_eq!(entry.proposal.legs.len(), 2);
            assert!(
                entry
                    .proposal
                    .legs
                    .iter()
                    .all(|leg| leg.amount.mantissa == 5_000)
            );
            assert!(omitted.replace((start, reader.offset())).is_none());
        }
    }
    let (start, end) = omitted.expect("locate the actual PPA entry, not a reference to it");
    let mut missing = bundle[..start].to_vec();
    missing.extend_from_slice(&bundle[end..]);
    missing[count_at..count_at + 4].copy_from_slice(&(count - 1).to_le_bytes());
    let refusal = fa_verify::report::verify_report_expected(
        &missing,
        &[key],
        None,
        None,
        Some(artifact.digest()),
    )
    .unwrap_err();
    assert_eq!(refusal.predicate, "record_completeness");

    let expected = fa_verify::blake3::hex(artifact.digest());
    let public_key = fa_verify::blake3::hex(&key);
    for (input, bytes, expected_exit) in [("ppa.fab", &bundle, 0), ("omitted-ppa.fab", &missing, 8)]
    {
        let args = [
            "report",
            input,
            "--key",
            &public_key,
            "--expect",
            &expected,
            "--json",
        ]
        .map(str::to_string);
        let read = |name: &str| {
            assert_eq!(name, input, "verification has no path to the live book");
            Ok(bytes.clone())
        };
        let result = fa_verify::cli::run(&args, &read);
        eprintln!(
            "PPA offline argv={args:?} exit={}\nstdout:\n{}\nstderr:\n{}",
            result.exit, result.stdout, result.stderr
        );
        assert_eq!(
            result.exit, expected_exit,
            "{}{}",
            result.stdout, result.stderr
        );
        if expected_exit == 8 {
            assert!(
                result.stdout.contains("record_completeness"),
                "{}",
                result.stdout
            );
        }
    }
}

/// The signed anchor end to end through the CLI: `fa proof signed-checkpoint`
/// exports the journaled TransparencyCheckpoint, the independent verifier
/// checks its signature against the public key every export names, and a
/// prefix proof is judged against the checkpoint that signature covers. A
/// flipped byte or another key is refused.
#[test]
fn a_signed_checkpoint_export_verifies_against_the_named_public_key() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    f.post("signed-sale", "2026-03-10", "5.00", &evidence);
    let created = f.checkpoint();
    assert_eq!(text(&created, "signatures"), "ed25519");
    let signed = exported(&f.book, &["signed-checkpoint"]);
    let key: [u8; 32] = unhex(text(&signed, "checkpoint_public_key"))
        .try_into()
        .expect("32-byte key");
    assert_eq!(
        text(&created, "public_key"),
        text(&signed, "checkpoint_public_key")
    );
    let verified = fa_verify::verify_checkpoint(&bytes(&signed), &[key])
        .expect("the book's own key verifies its checkpoint");
    let raw = Checkpoint::decode(&unhex(text(&signed, "checkpoint_bytes")))
        .expect("the raw statement of the same state");
    assert_eq!(
        verified.checkpoint, raw,
        "the signature covers this statement"
    );
    assert_eq!(
        fa_verify::blake3::hex(&verified.oid),
        text(&created, "checkpoint_oid")
    );
    let prefix = exported(&f.book, &["prefix"]);
    let complete = fa_verify::verify_prefix(&bytes(&prefix), &verified.checkpoint)
        .expect("the prefix proof verifies against the signed anchor");
    assert_eq!(
        complete.envelopes.len() as u64,
        verified.checkpoint.leaf_count
    );

    let mut flipped = bytes(&signed);
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert!(fa_verify::verify_checkpoint(&flipped, &[key]).is_err());
    let mut stranger = key;
    stranger[0] ^= 0x80;
    assert!(
        fa_verify::verify_checkpoint(&bytes(&signed), &[stranger]).is_err(),
        "another key never verifies it"
    );
}

/// The full state exposes authenticated coverage boundaries that the raw
/// 80-byte checkpoint omits. The same fixed state selects all three artifacts,
/// even after later reads and checkpoints advance the source book.
#[test]
fn canonical_state_export_preserves_access_boundaries_and_historical_selection() {
    let f = Fixture::new();
    let (code, absent) = run(&f.book, &["proof", "state"]);
    assert_eq!(code, 2, "{}", absent.render());
    assert_eq!(text(&absent, "refusal_id"), "FA-REF-145");

    let auditor = LaunchAuthority::new(
        f.book.clone(),
        None,
        "state-proof-auditor",
        LaunchProfile::Preparer,
        &["read"],
    )
    .unwrap();
    let after_seq = f.head();
    let (code, log) = bound(&auditor, &["access", "log"]);
    assert_eq!(code, 0, "{}", log.render());
    assert_eq!(integer(&log, "count"), 1);
    let created = f.checkpoint();
    let state_oid = text(&created, "oid");
    let exported_state = exported(&f.book, &["state", "--state", state_oid]);
    let state_bytes = bytes(&exported_state);
    let native = fa_notary::AccumulatorState::decode(&state_bytes).unwrap();
    assert_eq!(native.access_after, Some(fgdb_types::CommitSeq(1)));
    assert_eq!(native.evidence_after, Some(fgdb_types::CommitSeq(1)));
    assert_eq!(native.canonical_bytes().unwrap(), state_bytes);
    assert_eq!(
        integer(get(&exported_state, "claim"), "access_after_seq"),
        1
    );

    let signed = exported(&f.book, &["signed-checkpoint", "--state", state_oid]);
    let prefix = exported(&f.book, &["prefix", "--with-record", "--state", state_oid]);
    let signed_bytes = bytes(&signed);
    let prefix_bytes = bytes(&prefix);
    let key: [u8; 32] = unhex(text(&signed, "checkpoint_public_key"))
        .try_into()
        .unwrap();
    let independent_state = fa_verify::verify_state(&state_bytes).unwrap();
    let anchor = fa_verify::verify_checkpoint(&signed_bytes, &[key]).unwrap();
    assert_eq!(independent_state.oid, anchor.state_oid);
    assert_eq!(independent_state.checkpoint, anchor.checkpoint);
    assert_eq!(fa_verify::blake3::hex(&independent_state.oid), state_oid);
    let complete = fa_verify::proof::production::derivation::verify_prefix_with_records(
        &prefix_bytes,
        &anchor.checkpoint,
    )
    .unwrap();
    assert_eq!(
        complete
            .envelopes
            .iter()
            .filter(|leaf| leaf.kind == 6)
            .count(),
        1,
        "the bound read's receipt belongs to this authenticated prefix"
    );

    let output = f.dir.join("access-state.bin");
    let file = exported(
        &f.book,
        &[
            "state",
            "--state",
            state_oid,
            "--out",
            output.to_str().unwrap(),
        ],
    );
    assert_eq!(get(&file, "bytes"), &Json::Null);
    assert_eq!(std::fs::read(&output).unwrap(), state_bytes);

    // The recipient has only these three files and chooses the recorded
    // interval and reader independently of their contents.
    let after = after_seq.to_string();
    let through = anchor.checkpoint.through_seq.to_string();
    let reader = format!("{:032x}", principal_vid("state-proof-auditor").0);
    let public_key = fa_verify::blake3::hex(&key);
    let argv = [
        "access-log",
        "prefix.bin",
        "--state",
        "state.bin",
        "--checkpoint",
        "signed.bin",
        "--key",
        &public_key,
        "--after-seq",
        &after,
        "--through-seq",
        &through,
        "--reader",
        &reader,
        "--json",
    ]
    .map(str::to_string);
    let read = |path: &str| match path {
        "prefix.bin" => Ok(prefix_bytes.clone()),
        "state.bin" => Ok(state_bytes.clone()),
        "signed.bin" => Ok(signed_bytes.clone()),
        other => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("offline verification cannot read {other}"),
        )),
    };
    let verified = fa_verify::cli::run(&argv, &read);
    assert_eq!(
        verified.exit, 0,
        "argv={argv:?}\n{}\n{}",
        verified.stdout, verified.stderr
    );
    let offline = json::parse(verified.stdout.trim()).expect("one verified access-log object");
    let checks = get(&offline, "checks")
        .as_arr()
        .expect("verification checks");
    assert_eq!(checks.len(), 1);
    assert_eq!(text(&checks[0], "scope"), "access_log_complete");
    assert_eq!(text(&checks[0], "result"), "pass");
    let detail = get(&checks[0], "detail");
    assert_eq!(integer(detail, "count"), 1);
    assert_eq!(text(detail, "reader"), reader);
    let events = get(detail, "events")
        .as_arr()
        .expect("verified access events");
    assert_eq!(events.len(), 1);
    assert_eq!(text(&events[0], "command"), "access log");
    assert_eq!(text(&events[0], "principal_name"), "state-proof-auditor");

    let (code, later_log) = bound(&auditor, &["access", "log"]);
    assert_eq!(code, 0, "{}", later_log.render());
    let later = f.checkpoint();
    assert_ne!(text(&later, "oid"), state_oid);
    let head = f.head();
    assert_eq!(
        bytes(&exported(&f.book, &["state", "--state", state_oid])),
        state_bytes,
        "later reads and checkpoints cannot change an earlier state's bytes"
    );
    assert_eq!(
        text(&exported(&f.book, &["state"]), "state_oid"),
        text(&later, "oid"),
        "an omitted selector chooses the latest recorded state"
    );
    assert_eq!(f.head(), head, "owner proof exports make no publication");

    let (code, refused) = run(&f.book, &["proof", "state", "--state", UNKNOWN_STATE]);
    assert_eq!(code, 2, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-145");
    let (code, refused) = run(&f.book, &["proof", "state", "--with-record"]);
    assert_eq!(code, 2, "{}", refused.render());
    assert_eq!(f.head(), head);
}

/// `fa bundle produce` end to end: a prefix bundle and an account-interval
/// bundle with a recomputed balance, written to new files and checked by the
/// independent verifier with the key the event names; inline output equals
/// the files; usage mistakes refuse before the book is read.
#[test]
fn bundles_produced_by_the_cli_verify_offline_with_their_receipts() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    let (code, refusal) = run(&f.book, &["bundle", "produce"]);
    assert_eq!(code, 2, "{}", refusal.render());
    assert_eq!(
        text(&refusal, "refusal_id"),
        "FA-REF-145",
        "no checkpoint yet"
    );
    f.post("bundle-sale-1", "2026-03-10", "12.34", &evidence);
    f.post("bundle-sale-2", "2026-03-20", "2.00", &evidence);
    let checkpoint = f.checkpoint();

    let fab = f.dir.join("prefix.fab");
    let receipt = f.dir.join("prefix.receipt");
    let line = ok(
        &f.book,
        &[
            "bundle",
            "produce",
            "--out",
            fab.to_str().unwrap(),
            "--receipt-out",
            receipt.to_str().unwrap(),
        ],
    );
    assert_eq!(text(&line, "event"), "bundle_produced");
    assert_eq!(text(&line, "scope"), "prefix");
    assert_eq!(get(&line, "bytes"), &Json::Null);
    let key: [u8; 32] = unhex(text(&line, "checkpoint_public_key"))
        .try_into()
        .expect("32-byte key");
    assert!(text(&line, "verify").starts_with("fa-verify bundle "));
    let missing_book = f.dir.join("absent-book");
    let (code, redirect) = run(&missing_book, &["bundle", "show", "nonexistent.fab"]);
    assert_eq!(code, 2);
    assert!(text(&redirect, "fix").contains("fa-verify bundle <file.fab> --key"));
    assert!(!missing_book.exists());
    let recipient = |bundle: &Path| {
        let out = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
            .arg("bundle")
            .arg(bundle)
            .args(["--key", text(&checkpoint, "public_key"), "--receipt"])
            .arg(&receipt)
            .arg("--json")
            .output()
            .unwrap();
        (
            out.status.code(),
            json::parse(std::str::from_utf8(&out.stdout).unwrap()).unwrap(),
        )
    };
    let (status, inspected) = recipient(&fab);
    assert_eq!(status, Some(0), "{inspected:?}");
    assert_eq!(text(&inspected, "verdict"), "verified");
    let manifest = get(&inspected, "checks")
        .as_arr()
        .unwrap()
        .iter()
        .find(|check| text(check, "check") == "bundle" && text(check, "scope") == "format")
        .map(|check| get(check, "detail"))
        .unwrap();
    assert_eq!(text(manifest, "bundle_digest"), text(&line, "digest"));
    assert_eq!(text(manifest, "book_id"), text(&checkpoint, "book"));
    let bundle_bytes = std::fs::read(&fab).expect("bundle file");
    let receipt_bytes = std::fs::read(&receipt).expect("receipt file");
    assert_eq!(bundle_bytes.len() as i128, integer(&line, "byte_len"));
    let report = fa_verify::verify_bundle(&bundle_bytes, &[key], Some(&receipt_bytes))
        .expect("a well-formed bundle");
    assert!(report.verified(), "{:#?}", report.checks);
    assert_eq!(
        fa_verify::blake3::hex(&report.digest),
        text(&line, "digest")
    );
    assert!(report.receipt.is_some(), "the receipt verified");

    // Inline output carries the same deterministic body.
    let inline = ok(&f.book, &["bundle", "produce"]);
    assert_eq!(unhex(text(&inline, "bytes")), bundle_bytes);

    // One account's interval with a recomputed balance.
    let line = ok(
        &f.book,
        &[
            "bundle",
            "produce",
            "--account",
            "1000",
            "--from",
            "2026-03-01",
            "--to",
            "2026-03-31",
            "--balance",
            "1000:USD:2026-03-31",
        ],
    );
    assert_eq!(text(&line, "scope"), "account");
    assert_eq!(integer(&line, "balances"), 1);
    let report = fa_verify::verify_bundle(
        &unhex(text(&line, "bytes")),
        &[key],
        Some(&unhex(text(&line, "receipt"))),
    )
    .expect("a well-formed account bundle");
    assert!(report.verified(), "{:#?}", report.checks);
    assert_eq!(report.summary.balances.len(), 1);

    // Tampering is caught; usage mistakes exit 2 before any read.
    let mut flipped = bundle_bytes.clone();
    let middle = flipped.len() / 2;
    flipped[middle] ^= 1;
    let damaged = f.dir.join("damaged.fab");
    std::fs::write(&damaged, &flipped).unwrap();
    let (status, inspected) = recipient(&damaged);
    assert_eq!(status, Some(8), "{inspected:?}");
    assert_eq!(text(&inspected, "verdict"), "failed");
    assert!(
        fa_verify::verify_bundle(&flipped, &[key], Some(&receipt_bytes))
            .map_or(true, |report| !report.verified())
    );
    for args in [
        vec!["bundle", "produce", "--account", "1000", "--entry", "E:00"],
        vec!["bundle", "produce", "--from", "2026-03-01"],
        vec!["bundle", "produce", "--out", "x.fab"],
        vec!["bundle", "produce", "--balance", "1000"],
        vec!["bundle", "export"],
    ] {
        let (code, refusal) = run(&f.book, &args);
        assert_eq!(code, 2, "{args:?}: {}", refusal.render());
    }
}

#[test]
fn all_five_exports_verify_independently_at_recorded_checkpoints_after_reopen() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    let first = f.post("first-sale", "2026-03-10", "12.34", &evidence);
    let old_state = f.checkpoint();
    let second = f.post("second-sale", "2026-03-20", "2.00", &evidence);
    let new_state = f.checkpoint();
    let later = f.post("later-sale", "2026-03-21", "9.00", &evidence);
    let before = f.head();

    let old_export = exported(&f.book, &["checkpoint", "--state", text(&old_state, "oid")]);
    let old = Checkpoint::decode(&bytes(&old_export)).expect("independent old checkpoint decode");
    assert_eq!(bytes(&old_export).len(), Checkpoint::ENCODED_LEN);
    assert_eq!(
        text(&old_export, "bytes"),
        text(&old_export, "checkpoint_bytes")
    );
    assert_eq!(text(&old_export, "state_oid"), text(&old_state, "oid"));
    assert_eq!(old.through_seq, integer(&old_state, "through_seq") as u64);
    // Chart, fiscal-year birth, period opening, the evidence document's
    // import receipt (fa-va02), and the first posting.
    assert_eq!(old.leaf_count, 5);

    let new_export = exported(&f.book, &["checkpoint"]);
    let new = Checkpoint::decode(&bytes(&new_export)).expect("independent new checkpoint decode");
    assert_eq!(text(&new_export, "state_oid"), text(&new_state, "oid"));
    assert_eq!(new.through_seq, integer(&new_state, "through_seq") as u64);
    assert_eq!(new.book_id, BOOK_ID.0);
    assert_eq!(new.branch_id, Id128::TRUNK.0);
    assert_eq!(new.leaf_count, 6);
    assert!(new.through_seq < integer(&later, "recorded_at") as u64);
    assert_eq!(
        bytes(&exported(&f.book, &["checkpoint", "--state", "latest"])),
        bytes(&new_export)
    );

    let inclusion = exported(&f.book, &["inclusion", "--entry", text(&first, "vid")]);
    let included = fa_verify::verify_inclusion(&bytes(&inclusion), &new)
        .expect("producer inclusion verifies independently");
    assert_eq!(included.record, RecordCheck::NotSupplied);
    assert_eq!(
        included.envelope.commit_seq,
        integer(&first, "recorded_at") as u64
    );
    assert_eq!(
        fa_verify::blake3::hex(&included.envelope.record_digest),
        text(&first, "entry_digest")
    );
    let typed_entry = format!("E:{}", text(&first, "vid"));
    let disclosed = exported(
        &f.book,
        &["inclusion", "--entry", &typed_entry, "--with-record"],
    );
    let checked_record = fa_verify::verify_inclusion(&bytes(&disclosed), &new)
        .expect("producer record is independently recomputed");
    assert_eq!(checked_record.envelope, included.envelope);

    let consistency = exported(
        &f.book,
        &[
            "consistency",
            "--state",
            text(&old_state, "oid"),
            "--next-state",
            text(&new_state, "oid"),
        ],
    );
    let extended = fa_verify::verify_consistency(&bytes(&consistency), &old, &new)
        .expect("new recorded root extends the trusted old root");
    assert_eq!(extended.trusted, old);
    assert_eq!(extended.extended, new);
    assert_eq!(
        text(&consistency, "next_state_oid"),
        text(&new_state, "oid")
    );
    assert_eq!(
        Checkpoint::decode(&unhex(text(&consistency, "next_checkpoint_bytes")))
            .expect("claimed next checkpoint"),
        new
    );
    // Swapped states are a request error (exit 2), never reported as a
    // history that fails to extend (exit 8).
    let (code, refused) = run(
        &f.book,
        &[
            "proof",
            "consistency",
            "--state",
            text(&new_state, "oid"),
            "--next-state",
            text(&old_state, "oid"),
        ],
    );
    assert_eq!(code, 2, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-100");
    assert!(
        text(&refused, "message").contains("precedes --state"),
        "{}",
        refused.render()
    );

    let prefix = exported(&f.book, &["prefix"]);
    let complete = fa_verify::verify_prefix(&bytes(&prefix), &new)
        .expect("complete prefix independently reconstructs the root");
    assert_eq!(complete.envelopes.len() as u64, new.leaf_count);
    for posted in [&first, &second] {
        assert!(complete.envelopes.iter().any(|envelope| {
            fa_verify::blake3::hex(&envelope.record_digest) == text(posted, "entry_digest")
        }));
    }
    assert!(!complete.envelopes.iter().any(|envelope| {
        fa_verify::blake3::hex(&envelope.record_digest) == text(&later, "entry_digest")
    }));

    let filtered = exported(
        &f.book,
        &[
            "balance",
            "--account",
            "1000",
            "--unit",
            "USD",
            "--as-of",
            "2026-03-15",
        ],
    );
    let balance = fa_verify::verify_balance(&bytes(&filtered), &new)
        .expect("independent exact balance recomputation");
    assert_eq!(balance.claim.account, account_vid(BOOK_ID, "1000").0);
    assert_eq!(
        balance.claim.unit,
        fa_money::UnitRegistry::embedded()
            .unwrap()
            .lookup("USD")
            .unwrap()
            .0
    );
    assert_eq!(
        balance.claim.effective_through,
        Some(fa_time::DateDay::parse("2026-03-15").unwrap().0)
    );
    assert_eq!((balance.claim.debits, balance.claim.credits), (1234, 0));
    assert_eq!(balance.contributing.len(), 1);
    let all_days = exported(&f.book, &["balance", "--account", "1000", "--unit", "USD"]);
    let all_days = fa_verify::verify_balance(&bytes(&all_days), &new).expect("all effective days");
    assert_eq!(all_days.claim.effective_through, None);
    assert_eq!((all_days.claim.debits, all_days.claim.credits), (1434, 0));
    assert_eq!(all_days.contributing.len(), 2);

    assert!(
        fa_verify::verify_prefix(&bytes(&prefix), &old).is_err(),
        "another recorded root is not silently trusted"
    );
    let mut damaged = bytes(&disclosed);
    *damaged.last_mut().expect("nonempty inclusion") ^= 1;
    assert!(fa_verify::verify_inclusion(&damaged, &new).is_err());
    assert_eq!(
        f.head(),
        before,
        "export creates no checkpoint, journal entry, or other write"
    );
}

#[test]
fn missing_unknown_and_empty_checkpoints_have_distinct_read_only_outcomes() {
    let f = Fixture::new();
    let before = f.head();
    let absent_output = f.dir.join("absent-checkpoint.bin");
    let (code, missing) = run(
        &f.book,
        &[
            "proof",
            "checkpoint",
            "--out",
            absent_output.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 2, "{}", missing.render());
    assert_eq!(
        text(&missing, "refusal_id"),
        fa::proof::code::PROOF_STATE_UNKNOWN
    );
    assert!(!absent_output.exists());
    assert_eq!(f.head(), before);

    let recorded = f.checkpoint();
    let before = f.head();
    let empty = exported(&f.book, &["checkpoint"]);
    let checkpoint = Checkpoint::decode(&bytes(&empty)).expect("empty checkpoint");
    assert_eq!(checkpoint.leaf_count, 0);
    assert_eq!(text(&empty, "state_oid"), text(&recorded, "oid"));
    let prefix = exported(&f.book, &["prefix"]);
    assert!(
        fa_verify::verify_prefix(&bytes(&prefix), &checkpoint)
            .expect("empty complete prefix")
            .envelopes
            .is_empty()
    );

    for args in [
        vec!["proof", "checkpoint", "--state", UNKNOWN_STATE],
        vec!["proof", "consistency", "--next-state", UNKNOWN_STATE],
    ] {
        let (code, refusal) = run(&f.book, &args);
        assert_eq!(code, 2, "args={args:?}: {}", refusal.render());
        assert_eq!(
            text(&refusal, "refusal_id"),
            fa::proof::code::PROOF_STATE_UNKNOWN
        );
    }
    let (code, refusal) = run(&f.book, &["proof", "inclusion", "--entry", UNKNOWN_ENTRY]);
    assert_eq!(code, 3, "{}", refusal.render());
    assert_eq!(text(&refusal, "refusal_id"), fa_notary::code::NOT_IN_PREFIX);
    assert_eq!(f.head(), before);
}

#[test]
fn malformed_duplicate_and_inapplicable_proof_flags_refuse_before_book_open() {
    let dir = temp_dir();
    let missing_book = dir.join("not-created");
    let destination = dir.join("must-not-exist.bin");
    let output = destination.to_str().unwrap();
    for args in [
        vec!["proof", "unknown"],
        vec!["proof", "checkpoint", "unexpected"],
        vec!["proof", "checkpoint", "--state", "not-an-oid"],
        vec![
            "proof",
            "checkpoint",
            "--state",
            UNKNOWN_STATE,
            "--state",
            "latest",
        ],
        vec!["proof", "checkpoint", "--entry", UNKNOWN_ENTRY],
        vec!["proof", "checkpoint", "--out", output, "--out", output],
        vec!["proof", "inclusion"],
        vec!["proof", "inclusion", "--entry", "E:short"],
        vec![
            "proof",
            "inclusion",
            "--entry",
            UNKNOWN_ENTRY,
            "--entry",
            UNKNOWN_ENTRY,
        ],
        vec![
            "proof",
            "inclusion",
            "--entry",
            UNKNOWN_ENTRY,
            "--with-record",
            "--with-record",
        ],
        vec![
            "proof",
            "inclusion",
            "--entry",
            UNKNOWN_ENTRY,
            "--account",
            "1000",
        ],
        vec!["proof", "consistency"],
        vec!["proof", "consistency", "--next-state", "latest"],
        vec!["proof", "prefix", "--with-record", "--with-record"],
        vec!["proof", "prefix", "--as-of", "2026-03-15"],
        vec!["proof", "balance", "--account", "1000"],
        vec!["proof", "balance", "--unit", "USD"],
        vec![
            "proof",
            "balance",
            "--account",
            "1000",
            "--unit",
            "USD",
            "--as-of",
            "2026-02-30",
        ],
        vec![
            "proof",
            "balance",
            "--account",
            "1000",
            "--unit",
            "USD",
            "--next-state",
            UNKNOWN_STATE,
        ],
    ] {
        let (code, refusal) = run(&missing_book, &args);
        assert_eq!(code, 2, "args={args:?}: {}", refusal.render());
        assert_eq!(text(&refusal, "class"), "usage");
        assert!(!text(&refusal, "fix").is_empty());
    }
    assert!(!missing_book.exists());
    assert!(!destination.exists());
}

#[test]
fn raw_file_export_is_private_verifiable_and_never_overwrites() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    let posted = f.post("file-sale", "2026-03-10", "12.34", &evidence);
    f.checkpoint();
    let before = f.head();
    let checkpoint_line = exported(&f.book, &["checkpoint"]);
    let checkpoint = Checkpoint::decode(&bytes(&checkpoint_line)).expect("checkpoint");
    let path = f.dir.join("inclusion.proof");
    let args = [
        "inclusion",
        "--entry",
        text(&posted, "vid"),
        "--with-record",
        "--out",
        path.to_str().unwrap(),
    ];
    let exported_line = exported(&f.book, &args);
    assert_eq!(get(&exported_line, "bytes"), &Json::Null);
    assert_eq!(text(&exported_line, "file"), path.to_str().unwrap());
    let raw = std::fs::read(&path).expect("raw exported bytes");
    assert_eq!(raw.len() as i128, integer(&exported_line, "byte_len"));
    assert_eq!(
        fa_verify::verify_inclusion(&raw, &checkpoint)
            .expect("file verifies independently")
            .record,
        RecordCheck::Recomputed
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let mut repeated = vec!["proof"];
    repeated.extend_from_slice(&args);
    let (code, failure) = run(&f.book, &repeated);
    assert_eq!(code, 5, "{}", failure.render());
    assert_eq!(std::fs::read(&path).expect("original retained"), raw);
    assert_eq!(f.head(), before);
}

#[test]
fn false_or_malformed_checkpoint_chains_refuse_export_without_touching_destination() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_journal::rows::book_root;
    use fa_model::symbols::{label, property, relation};
    use fgdb::{Database, DatabaseKeys, WriteBatch};
    use fgdb_types::CanonicalScalar;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    for corrupt_head in [false, true] {
        let f = Fixture::new();
        f.checkpoint();
        let runtime = RuntimeBuilder::new().build().expect("runtime");
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let keys = DatabaseKeys::new(
            [KEY_SEED; 32],
            DatabaseSecurityNamespaceId([KEY_SEED + 1; 32]),
            [KEY_SEED + 2; 32],
        );
        let store = f.book.join("store");
        let mut db = runtime
            .block_on(async { Database::open(&cx.commit(), &store, keys).await })
            .expect("open substrate");
        let prior = fa_notary::latest(&db, None)
            .expect("read prior")
            .expect("checkpoint");
        let mut false_state = prior.state;
        false_state.prev_state_oid = Some(prior.oid);
        false_state.through_seq = db.frontier().expect("frontier");
        false_state.root[0] ^= 1;
        let payload = false_state
            .canonical_bytes()
            .expect("canonical false state");
        let oid = fa_notary::state_oid(&payload);
        let scalar = |bytes| CanonicalScalar::bytes(bytes).expect("bounded scalar");
        let mut props = vec![
            (property::FA_PAYLOAD, scalar(payload)),
            (property::FA_DIGEST, scalar(oid.0.to_vec())),
            (property::BOOK_ID, scalar(BOOK_ID.0.to_vec())),
        ];
        props.sort_by_key(|(key, _)| key.0);
        let mut batch = WriteBatch::new(relation::DERIVED_FROM);
        if !corrupt_head {
            batch.create_vertex(
                fa_notary::state_vid(&oid),
                vec![label::ACCUMULATOR_STATE],
                props,
            );
        }
        batch.set_vertex_property(
            book_root(),
            property::ACCUMULATOR_HEAD,
            Some(scalar(if corrupt_head {
                vec![0xff]
            } else {
                oid.0.to_vec()
            })),
        );
        runtime
            .block_on(async { db.write(&cx.commit(), batch).await })
            .expect("plant tampering");
        drop(db);
        drop(runtime);
        let before = f.head();
        let path = f.dir.join("must-not-export.proof");
        for kind in ["checkpoint", "prefix"] {
            let (code, failure) = run(&f.book, &["proof", kind, "--out", path.to_str().unwrap()]);
            assert_eq!(code, 8, "{}", failure.render());
            assert_eq!(
                text(&failure, "refusal_id"),
                fa_notary::code::ACCUMULATOR_DRIFT
            );
            assert_eq!(text(&failure, "class"), "verification");
            assert!(!path.exists());
        }
        assert_eq!(f.head(), before);
    }
}

fn bound(authority: &LaunchAuthority, args: &[&str]) -> (u8, Json) {
    let argv: Vec<_> = args
        .iter()
        .copied()
        .chain(["--json"])
        .map(str::to_string)
        .collect();
    let (code, out) = fa_with_authority(
        &argv,
        Files {
            cwd: None,
            stdin: Stdin::Forwarded(Vec::new()),
        },
        authority,
        true,
    );
    let line = parse_line(&out.stdout, &out.stderr);
    assert_eq!(line.get("authority"), Some(&authority.envelope_json()));
    (code, line)
}

#[test]
fn a_bound_agent_needs_explicit_read_and_produce_and_cannot_select_a_host_file() {
    let dir = temp_dir();
    let missing_book = dir.join("not-created");
    for grants in [&["read"][..], &["produce"][..], &[][..]] {
        let authority = LaunchAuthority::new(
            missing_book.clone(),
            None,
            "proof-agent",
            LaunchProfile::Agent,
            grants,
        )
        .expect("bounded launch");
        let (code, denial) = bound(&authority, &["proof", "prefix"]);
        assert_eq!(code, 7, "{}", denial.render());
        assert_eq!(
            text(&denial, "refusal_id"),
            fa_policy::denial::code::CAPABILITY
        );
    }
    assert!(
        !missing_book.exists(),
        "authority refusal precedes opening the book"
    );

    let f = Fixture::new();
    f.checkpoint();
    let authority = LaunchAuthority::new(
        f.book.clone(),
        None,
        "proof-agent",
        LaunchProfile::Agent,
        &["read", "produce"],
    )
    .expect("explicit producer authority");
    let before = f.head();
    let (code, checkpoint_line) = bound(&authority, &["proof", "checkpoint"]);
    assert_eq!(code, 0, "{}", checkpoint_line.render());
    let checkpoint = Checkpoint::decode(&bytes(&checkpoint_line)).expect("bound checkpoint");
    let (code, prefix) = bound(&authority, &["proof", "prefix"]);
    assert_eq!(code, 0, "{}", prefix.render());
    fa_verify::verify_prefix(&bytes(&prefix), &checkpoint)
        .expect("agent read and produce is lawful on trunk");
    let destination = f.dir.join("forbidden-host-path.proof");
    let (code, refusal) = bound(
        &authority,
        &["proof", "prefix", "--out", destination.to_str().unwrap()],
    );
    assert_eq!(code, 2, "{}", refusal.render());
    assert_eq!(text(&refusal, "class"), "usage");
    assert!(!destination.exists());
    // The files a filing comparison reads are host paths like any other.
    let secret = write(&f.dir, "not-for-agents.json", "a line only the host reads");
    let document = "ab".repeat(32);
    for (flag, map, against) in [("--map", &*secret, "-"), ("--against", "-", &*secret)] {
        let (code, refusal) = bound(
            &authority,
            &[
                "procedure",
                "run",
                "tieout.filing",
                "--document",
                &document,
                "--map",
                map,
                "--against",
                against,
            ],
        );
        assert_eq!(code, 2, "{}", refusal.render());
        assert!(
            text(&refusal, "message").starts_with(&format!("{flag} cannot name a host")),
            "{}",
            refusal.render()
        );
        assert!(!refusal.render().contains("a line only"));
    }
    // fa-7dw: each bound proof read records its access receipt before it
    // observes; the host path is refused before the book is opened, so the
    // receipts are the only publication.
    let book = f.open();
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    let events = book
        .access_log(&read_cap, fgdb_types::CommitSeq(before))
        .unwrap()
        .unwrap();
    let commands: Vec<&str> = events
        .iter()
        .map(|event| {
            assert_eq!(event.record.principal_name, "proof-agent");
            event.record.command.as_str()
        })
        .collect();
    assert_eq!(commands, ["proof checkpoint", "proof prefix"]);
    assert_eq!(book_head(&book).0, before + 2);
}

#[test]
fn facade_expiry_and_revocation_refuse_before_observing_requested_checkpoint() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fgdb::{Database, DatabaseKeys};
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    let f = Fixture::new();
    f.checkpoint();
    let holder = principal_vid("outside-auditor");
    let capability = Capability::embedded(holder, &["read", "produce"]).expect("producer");
    let unknown = fa::ProofRequest {
        state: Some(Oid([0xff; 32])),
        kind: fa::ProofKind::Prefix,
    };
    let book = f.open();
    let before = book_head(&book);
    let expired = capability.clone().expiring_at(before);
    let refusal = book
        .export_proof(holder, &expired, unknown)
        .expect("read result")
        .expect_err("expired");
    assert_eq!(refusal.code, fa_policy::denial::code::EXPIRED);
    assert_eq!(refusal.exit, 7);
    let wrong_holder = book
        .export_proof(principal_vid("another-principal"), &capability, unknown)
        .expect("read result")
        .expect_err("holder mismatch");
    assert_eq!(wrong_holder.code, fa_policy::denial::code::CAPABILITY);
    let context = book.context().clone();
    let description = book
        .seal_text("Withdraw proof export authority.")
        .expect("sealed reason");
    assert_eq!(book_head(&book), before);
    drop(book);

    let runtime = RuntimeBuilder::new().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [KEY_SEED; 32],
        DatabaseSecurityNamespaceId([KEY_SEED + 1; 32]),
        [KEY_SEED + 2; 32],
    );
    let store = f.book.join("store");
    let mut db = runtime
        .block_on(async { Database::open(&cx.commit(), &store, keys).await })
        .expect("open substrate");
    let revoker = principal_vid("owner");
    runtime
        .block_on(fa_journal::policy::revoke_capability(
            &mut db,
            &cx,
            &context,
            fa_journal::policy::RevocationRequest {
                capability: Capability::embedded(revoker, &["issue_capability"]).expect("revoker"),
                revoked: capability.commitment().expect("commitment"),
                effective_date: fa_time::DateDay::parse("2026-03-22").expect("date"),
                idempotency_key: b"revoke-proof-auditor".to_vec(),
                description,
            },
        ))
        .expect("journal write")
        .expect("revocation admitted");
    drop(db);
    drop(runtime);

    let book = f.open();
    let after_revocation = book_head(&book);
    let refusal = book
        .export_proof(holder, &capability, unknown)
        .expect("read result")
        .expect_err("revoked");
    assert_eq!(refusal.code, fa_policy::denial::code::REVOKED);
    assert_eq!(refusal.exit, 7);
    assert_eq!(book_head(&book), after_revocation);
}

/// Plan §13.1 (fa-2q91): `fa export ads --with-proofs` writes the auditor's
/// extract at exactly a recorded state's sequence, beside that state's
/// complete-prefix bundle and receipt. `fa_verify::ads` proves offline that
/// GL_Detail is exactly the proven entries the export selects; an entry
/// taken out, an amount altered or a row added fails.
#[test]
fn an_ads_extract_with_proofs_is_exactly_its_proven_selection_offline() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    let export = |name: &str| -> (PathBuf, Vec<String>) {
        let dir = f.dir.join(name);
        let args = [
            "export",
            "ads",
            "--period",
            "FY2026-P03",
            "--out",
            dir.to_str().unwrap(),
            "--with-proofs",
        ]
        .map(str::to_string)
        .to_vec();
        (dir, args)
    };
    fn strs(args: &[String]) -> Vec<&str> {
        args.iter().map(String::as_str).collect()
    }
    let (_, early) = export("early");
    let (code, refusal) = run(&f.book, &strs(&early));
    assert_eq!(code, 2, "{}", refusal.render());
    assert_eq!(text(&refusal, "refusal_id"), "FA-REF-145", "no state yet");
    // --with-proofs proves an ADS package written to a directory, at the
    // state's own sequence.
    let (code, _) = run(
        &f.book,
        &["export", "saft", "--period", "FY2026-P03", "--with-proofs"],
    );
    assert_eq!(code, 2);

    f.post("ads-1", "2026-03-10", "12.34", &evidence);
    f.post("ads-2", "2026-03-20", "2.00", &evidence);
    f.checkpoint();
    // Recorded after the state: not in the extract.
    f.post("ads-3", "2026-03-25", "5.00", &evidence);
    let (dir, args) = export("ads");
    let line = ok(&f.book, &strs(&args));
    let proof = get(&line, "proof");
    assert_eq!(integer(&line, "known_at"), integer(proof, "through_seq"));
    assert_eq!(
        integer(&line, "entries"),
        2,
        "the later posting is not in it"
    );
    assert_eq!(text(proof, "completeness"), "seq_range_complete");
    let key: [u8; 32] = unhex(text(proof, "checkpoint_public_key"))
        .try_into()
        .expect("32-byte key");
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).expect(name);
    let certificate = read("ADS_Coordinate_Certificate.toml");
    let bundle = std::fs::read(dir.join("ADS_Proof.fab")).expect("bundle");
    let receipt = std::fs::read(dir.join("ADS_Proof.receipt")).expect("receipt");
    let tb = read("Trial_Balance.txt");
    let chart = read("Chart_of_Accounts.txt");
    let verify_package = |chart: &str, gl: &str, tb: &str| {
        fa_verify::ads::verify_ads(&certificate, chart, gl, tb, &bundle, &[key], Some(&receipt))
            .expect("a well-formed bundle")
    };
    let verify_with = |gl: &str, tb: &str| verify_package(&chart, gl, tb);
    let verify = |gl: &str| verify_with(gl, &tb);
    let gl = read("GL_Detail.txt");
    let report = verify(&gl);
    assert!(report.verified(), "{:?}", report.failures);
    assert_eq!((report.entries, report.rows), (2, 4));
    // The chart is exactly the one the proven entries declare: the code,
    // name, type and normal balance of each account.
    assert_eq!(report.chart_rows, Some(2), "{chart}");
    assert!(chart.contains("1000|Cash|Asset|D\n"), "{chart}");
    for bad in [
        chart.replace("|Cash|", "|Petty cash|"),
        chart.replace("Cash|Asset", "Cash|Expense"),
        format!("{chart}9999|Suspense|Asset|D\n"),
    ] {
        let judged = verify_package(&bad, &gl, &tb);
        assert!(!judged.verified(), "{bad}");
        assert!(
            judged
                .failures
                .iter()
                .any(|f| f.contains("Chart_of_Accounts")),
            "{:?}",
            judged.failures
        );
    }
    // The trial balance is the refold of the two proven entries, and so is
    // proven too; an altered balance is not.
    assert_eq!(report.tb_rows, 2);
    assert!(tb.contains("1000|2026-03-31|D|14.34|USD|2\n"), "{tb}");
    assert!(tb.contains("4000|2026-03-31|C|14.34|USD|2\n"), "{tb}");
    let altered = verify_with(&gl, &tb.replace("C|14.34", "C|14.35"));
    assert!(!altered.verified());
    assert!(
        altered
            .failures
            .iter()
            .any(|f| f.contains("is not the refold")),
        "{:?}",
        altered.failures
    );
    let usd = fa_money::UnitRegistry::embedded()
        .unwrap()
        .lookup("USD")
        .unwrap();
    assert_eq!(report.units, vec![("USD".to_string(), usd.0)]);
    // The verifier derives account vids exactly as the book does.
    assert_eq!(
        fa_verify::ads::account_vid(&BOOK_ID.0, "1000"),
        account_vid(BOOK_ID, "1000").0
    );

    // Planted: the first entry's rows taken out; an amount altered; a row
    // added under another Journal_ID.
    let rows: Vec<&str> = gl.lines().collect();
    let first = rows[1].split('|').next().unwrap();
    let without: String = rows
        .iter()
        .filter(|row| !row.starts_with(&format!("{first}|")))
        .map(|row| format!("{row}\n"))
        .collect();
    let missing = verify(&without);
    assert!(!missing.verified());
    assert!(
        missing
            .failures
            .iter()
            .any(|f| f.contains("missing from GL_Detail")),
        "{:?}",
        missing.failures
    );
    // One row deleted: its entry keeps line 1 only, which no proven entry is.
    assert!(rows[2].starts_with(&format!("{first}|2|")), "{gl}");
    let one_row_less: String = rows
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 2)
        .map(|(_, row)| format!("{row}\n"))
        .collect();
    let short = verify(&one_row_less);
    assert!(!short.verified());
    assert!(
        short
            .failures
            .iter()
            .any(|f| f.contains("missing from GL_Detail")),
        "{:?}",
        short.failures
    );
    assert!(!verify(&gl.replacen("12.34", "12.35", 1)).verified());
    let extra = format!(
        "{gl}{}\n",
        rows[1].replacen(first, "00000000000000000000000000000000", 1)
    );
    let added = verify(&extra);
    assert!(!added.verified());
    assert!(
        added
            .failures
            .iter()
            .any(|f| f.contains("is no proven entry")),
        "{:?}",
        added.failures
    );

    // `fa-verify ads <dir>` reads the package by its names: exit 0 on the
    // export as written, 8 when GL_Detail is altered, 2 with no key.
    let cli = |gl_detail: &str, trial_balance: &str, with_key: bool, definitions: &[&str]| {
        let mut args = vec![
            "ads".to_string(),
            dir.to_str().unwrap().to_string(),
            "--json".to_string(),
        ];
        if with_key {
            args.extend([
                "--key".to_string(),
                text(proof, "checkpoint_public_key").to_string(),
            ]);
        }
        for definition in definitions {
            args.extend(["--unit-definition".into(), (*definition).to_owned()]);
        }
        let read = |path: &str| {
            if path.ends_with("/GL_Detail.txt") {
                Ok(gl_detail.as_bytes().to_vec())
            } else if path.ends_with("/Trial_Balance.txt") {
                Ok(trial_balance.as_bytes().to_vec())
            } else {
                std::fs::read(path)
            }
        };
        fa_verify::cli::run(&args, &read)
    };
    let verified = cli(&gl, &tb, true, &[]);
    assert_eq!(verified.exit, 0, "{}{}", verified.stdout, verified.stderr);
    let report = json::parse(verified.stdout.trim()).expect("one JSON report");
    assert_eq!(text(&report, "verdict"), "verified");
    let Json::Arr(checks) = get(&report, "checks") else {
        panic!("checks: {}", verified.stdout);
    };
    let extract = checks
        .iter()
        .find(|check| text(check, "check") == "ads_extract")
        .expect("the extract is a named check");
    assert_eq!(text(extract, "result"), "pass");
    assert_eq!(integer(get(extract, "detail"), "entries"), 2);
    assert_eq!(
        text(get(extract, "detail"), "chart_coverage"),
        "authenticated_declarations"
    );
    assert_eq!(cli(&without, &tb, true, &[]).exit, 8);
    assert_eq!(cli(&gl, &tb, false, &[]).exit, 2);

    let definitions = ["0:USD:2", "1:EUR:2"];
    let correct = cli(&gl, &tb, true, &definitions);
    assert_eq!(correct.exit, 0, "{}", correct.stdout);
    assert!(correct.stdout.contains(r#""denomination_rows":4"#));
    let relabeled = (gl.replace("|USD|", "|EUR|"), tb.replace("|USD|", "|EUR|"));
    let shifted = (
        gl.replace("12.34|USD|2", "1.234|USD|3")
            .replace("2.00|USD|2", "0.200|USD|3"),
        tb.replace("14.34|USD|2", "1.434|USD|3"),
    );
    for (gl, tb) in [relabeled, shifted] {
        assert_eq!(cli(&gl, &tb, true, &[]).exit, 0);
        assert_eq!(cli(&gl, &tb, true, &definitions).exit, 8);
    }
}

/// Plan §13.1 (fa-2q91): one account's month, `fa export ads --account 1000
/// --period FY2026-P03 --with-proofs`, is proven by that account's scope
/// index (ScopeIndexComplete) over every effective day through the cutoff.
/// GL_Detail is exactly the proven entries with a Cash leg, each whole;
/// Trial_Balance is Cash's own refold. An entry without a Cash leg, a
/// missing entry, an altered balance, a stripped scope or another
/// account's scope fails offline.
#[test]
fn an_account_month_ads_extract_is_proven_by_its_scope_index_offline() {
    let f = Fixture::new();
    let chart = write(
        &f.dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"2000","name":"Payables","type":"Liability","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6000","name":"Expense","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&f.book, &["chart", "import", &chart]);
    ok(&f.book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&f.book, &["period", "open", "FY2026-P03"]);
    let source = write(
        &f.dir,
        "receipt.txt",
        "Account-month proof fixture receipts.",
    );
    let evidence = text(
        &ok(
            &f.book,
            &[
                "document",
                "add",
                &source,
                "--kind",
                "Receipt",
                "--grade",
                "HumanUpload",
            ],
        ),
        "oid",
    )
    .to_string();
    let post = |key: &str, date: &str, debit: &str, credit: &str, amount: &str| {
        let intent = write(
            &f.dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount} USD"}},{{"side":"credit","account":"{credit}","amount":"{amount} USD"}}]}}"#
            ),
        );
        ok(
            &f.book,
            &["post", "--intent", &intent, "--evidence", &evidence],
        );
    };
    post("sale-1", "2026-03-05", "1000", "4000", "12.34");
    // No Cash leg: outside the account's extract.
    post("bill-1", "2026-03-08", "6000", "2000", "3.00");
    post("pay-1", "2026-03-12", "2000", "1000", "3.00");
    let checkpoint = f.checkpoint();
    // Recorded after the state: in neither extract.
    post("sale-2", "2026-03-20", "1000", "4000", "5.00");

    let export = |name: &str, account: Option<&str>| -> (PathBuf, Json) {
        let dir = f.dir.join(name);
        let mut args = vec!["export", "ads"];
        if let Some(code) = account {
            args.extend(["--account", code]);
        }
        args.extend([
            "--period",
            "FY2026-P03",
            "--out",
            dir.to_str().unwrap(),
            "--with-proofs",
        ]);
        let line = ok(&f.book, &args);
        (dir, line)
    };
    let (dir, line) = export("cash", Some("1000"));
    let (whole, whole_line) = export("whole", None);
    assert_eq!(text(&line, "account_scope"), "1000");
    assert_eq!(get(&whole_line, "account_scope"), &Json::Null);
    let proof = get(&line, "proof");
    assert_eq!(text(proof, "completeness"), "scope_index_complete");
    assert_eq!(integer(&line, "known_at"), integer(proof, "through_seq"));
    assert_eq!(integer(&line, "entries"), 2, "sale-1 and pay-1");
    assert_eq!(integer(&whole_line, "entries"), 3);
    let key: [u8; 32] = unhex(text(proof, "checkpoint_public_key"))
        .try_into()
        .expect("32-byte key");
    let read = |dir: &Path, name: &str| std::fs::read_to_string(dir.join(name)).expect(name);
    let certificate = read(&dir, "ADS_Coordinate_Certificate.toml");
    assert!(
        certificate.ends_with("account_scope = \"1000\"\n"),
        "{certificate}"
    );
    let bundle = std::fs::read(dir.join("ADS_Proof.fab")).expect("bundle");
    let receipt = std::fs::read(dir.join("ADS_Proof.receipt")).expect("receipt");
    let gl = read(&dir, "GL_Detail.txt");
    let tb = read(&dir, "Trial_Balance.txt");
    let chart = read(&dir, "Chart_of_Accounts.txt");
    let verify_as = |certificate: &str, gl: &str, tb: &str| {
        fa_verify::ads::verify_ads(certificate, &chart, gl, tb, &bundle, &[key], Some(&receipt))
            .expect("a well-formed bundle")
    };
    let verify_with = |gl: &str, tb: &str| verify_as(&certificate, gl, tb);
    let report = verify_with(&gl, &tb);
    assert!(report.verified(), "{:?}", report.failures);
    assert_eq!(report.account_scope.as_deref(), Some("1000"));
    assert_eq!((report.entries, report.rows), (2, 4));
    // One account's run carries no chart declaration: its chart is not
    // judged, and the report says so rather than passing it.
    assert_eq!(report.chart_rows, None);
    assert_eq!(
        chart
            .lines()
            .skip(1)
            .map(|row| &row[..4])
            .collect::<Vec<_>>(),
        ["1000", "2000", "4000"],
        "the accounts Cash's entries name: {chart}"
    );
    assert!(!gl.contains("|6000|"), "{gl}");
    // Cash's own balance only: 12.34 in, 3.00 out.
    assert_eq!(report.tb_rows, 1);
    assert_eq!(
        tb.lines().skip(1).collect::<Vec<_>>(),
        ["1000|2026-03-31|D|9.34|USD|2"],
        "{tb}"
    );

    // Planted: bill-1's rows, copied from the whole-chart extract.
    let whole_gl = read(&whole, "GL_Detail.txt");
    let bill: String = whole_gl
        .lines()
        .filter(|row| row.contains("|6000|"))
        .flat_map(|row| {
            let id = row.split('|').next().unwrap();
            whole_gl
                .lines()
                .filter(move |other| other.starts_with(&format!("{id}|")))
        })
        .take(2)
        .map(|row| format!("{row}\n"))
        .collect();
    assert_eq!(bill.lines().count(), 2, "{whole_gl}");
    let smuggled = verify_with(&format!("{gl}{bill}"), &tb);
    assert!(!smuggled.verified());
    assert!(
        smuggled
            .failures
            .iter()
            .any(|f| f.contains("is no proven entry")),
        "{:?}",
        smuggled.failures
    );
    // Planted: pay-1's rows taken out.
    let rows: Vec<&str> = gl.lines().collect();
    let last = rows.last().unwrap().split('|').next().unwrap();
    let without: String = rows
        .iter()
        .filter(|row| !row.starts_with(&format!("{last}|")))
        .map(|row| format!("{row}\n"))
        .collect();
    let missing = verify_with(&without, &tb);
    assert!(
        missing
            .failures
            .iter()
            .any(|f| f.contains("missing from GL_Detail")),
        "{:?}",
        missing.failures
    );
    // Planted: Cash's balance altered.
    let altered = verify_with(&gl, &tb.replace("D|9.34", "D|9.35"));
    assert!(
        altered
            .failures
            .iter()
            .any(|f| f.contains("is not the refold")),
        "{:?}",
        altered.failures
    );
    // Planted: the scope stripped (a whole chart claimed over one
    // account's bundle), and another account's scope.
    let stripped = verify_as(
        &certificate.replace("account_scope = \"1000\"\n", ""),
        &gl,
        &tb,
    );
    assert!(
        stripped
            .failures
            .iter()
            .any(|f| f
                .contains("a whole-chart ADS extract is judged against a complete-prefix bundle")),
        "{:?}",
        stripped.failures
    );
    let other = verify_as(
        &certificate.replace("account_scope = \"1000\"", "account_scope = \"4000\""),
        &gl,
        &tb,
    );
    assert!(
        other
            .failures
            .iter()
            .any(|f| f.contains("account 4000's entries")),
        "{:?}",
        other.failures
    );

    // `fa-verify ads <dir>` names the scope; --account is ADS-only and
    // names a chart account.
    let cli = fa_verify::cli::run(
        &[
            "ads".to_string(),
            dir.to_str().unwrap().to_string(),
            "--json".to_string(),
            "--key".to_string(),
            text(proof, "checkpoint_public_key").to_string(),
        ],
        &|path: &str| std::fs::read(path),
    );
    assert_eq!(cli.exit, 0, "{}{}", cli.stdout, cli.stderr);
    let parsed = json::parse(cli.stdout.trim()).expect("one JSON report");
    let Json::Arr(checks) = get(&parsed, "checks") else {
        panic!("checks: {}", cli.stdout);
    };
    let extract = checks
        .iter()
        .find(|check| text(check, "check") == "ads_extract")
        .expect("the extract is a named check");
    assert_eq!(text(get(extract, "detail"), "account_scope"), "1000");
    assert_eq!(
        text(get(extract, "detail"), "chart_coverage"),
        "not_authenticated"
    );
    // The examiner retained the checkpoint at creation and specified the
    // account and March cutoff independently of either export.
    let requested = |path: &Path, code: Option<&str>, day: &str, checkpoint: &str| {
        let mut args = vec![
            "ads",
            path.to_str().unwrap(),
            "--json",
            "--key",
            text(proof, "checkpoint_public_key"),
            "--through",
            day,
            "--expect-checkpoint",
            checkpoint,
        ];
        if let Some(code) = code {
            args.extend(["--account", code]);
        }
        fa_verify::cli::run(
            &args.into_iter().map(String::from).collect::<Vec<_>>(),
            &|p| std::fs::read(p),
        )
    };
    let pin = text(&checkpoint, "checkpoint_oid");
    // Independently known cash receipts and disbursements. Both pairs have
    // the same 934-cent ending balance, but only the first matches activity.
    for (control, expected_exit) in [("USD:1234:300", 0), ("USD:1334:400", 8)] {
        let args = [
            "ads",
            dir.to_str().unwrap(),
            "--json",
            "--key",
            text(proof, "checkpoint_public_key"),
            "--through",
            "20543",
            "--expect-checkpoint",
            pin,
            "--account",
            "1000",
            "--unit-definition",
            "0:USD:2",
            "--expect-turnover",
            control,
        ];
        let checked = fa_verify::cli::run(&args.map(String::from), &|p| std::fs::read(p));
        assert_eq!(checked.exit, expected_exit, "{}", checked.stdout);
        if expected_exit == 0 {
            assert!(
                checked
                    .stdout
                    .contains(r#""debit_minor":"1234","credit_minor":"300""#)
            );
        } else {
            assert!(
                checked
                    .stdout
                    .contains("expected 1334 debit and 400 credit")
            );
        }
    }
    let wrong_pin = "00".repeat(32);
    for (package, account, through, checkpoint, exit) in [
        (&dir, Some("1000"), "20543", pin, 0),
        (&whole, None, "20543", pin, 0),
        (&dir, None, "20543", pin, 8),
        (&whole, Some("1000"), "20543", pin, 8),
        (&dir, Some("4000"), "20543", pin, 8),
        (&dir, Some("1000"), "20542", pin, 8),
        (&dir, Some("1000"), "20543", wrong_pin.as_str(), 8),
    ] {
        let response = requested(package, account, through, checkpoint);
        assert_eq!(response.exit, exit, "{}", response.stdout);
        let parsed = json::parse(response.stdout.trim()).unwrap();
        let Json::Arr(checks) = get(&parsed, "checks") else {
            panic!("missing checks")
        };
        let check = checks
            .iter()
            .find(|c| text(c, "check") == "recipient_selection")
            .unwrap();
        assert_eq!(
            text(check, "result"),
            if exit == 0 { "pass" } else { "fail" }
        );
    }
    for format in [
        "saft",
        "csv-gl",
        "beancount",
        "hledger",
        "ndjson",
        "xbrl",
        "part370",
        "warehouse",
    ] {
        let (code, refused) = run(
            &f.book,
            &[
                "export",
                format,
                "--account",
                "1000",
                "--as-of",
                "2026-03-31",
            ],
        );
        assert_eq!(code, 2, "{format}: {}", refused.render());
        assert_eq!(
            text(&refused, "message"),
            format!("--account is not a flag of `fa export {format}`; it belongs to export ads")
        );
        assert!(
            text(&refused, "fix").starts_with(&format!("flags of `fa export {format}`: --")),
            "{format}: {}",
            refused.render()
        );
    }
    let unknown = f.dir.join("unknown");
    let (code, refused) = run(
        &f.book,
        &[
            "export",
            "ads",
            "--account",
            "9999",
            "--period",
            "FY2026-P03",
            "--out",
            unknown.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 3, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-004");
    assert!(
        !unknown.exists(),
        "nothing is written for an unknown account"
    );
}

/// Plan §13.1 (fa-2q91, scoreboard G3-06): `fa export saft --with-proofs`
/// writes the SAF-T 2.00 extract at exactly a recorded state's sequence,
/// beside that state's complete-prefix bundle and receipt, in a new
/// directory. `fa_verify::saft` reads it without fa-formats and judges it
/// as `fa-verify ads` does: its transactions are exactly the proven entries
/// the export selects, its balance assertions their refold, and its
/// accounts the proven chart. An altered amount, a dropped transaction, an
/// altered assertion, a renamed account or a moved coordinate fails.
#[test]
fn a_saft_extract_with_proofs_is_exactly_its_proven_selection_offline() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    f.post("saft-1", "2026-03-10", "12.34", &evidence);
    f.post("saft-2", "2026-03-20", "2.00", &evidence);
    let checkpoint = f.checkpoint();
    // Recorded after the state: not in the extract.
    f.post("saft-3", "2026-03-25", "5.00", &evidence);
    let dir = f.dir.join("saft");
    let line = ok(
        &f.book,
        &[
            "export",
            "saft",
            "--period",
            "FY2026-P03",
            "--out",
            dir.to_str().unwrap(),
            "--with-proofs",
        ],
    );
    let proof = get(&line, "proof");
    assert_eq!(text(proof, "completeness"), "seq_range_complete");
    assert_eq!(text(proof, "bundle"), "SAFT_Proof.fab");
    assert_eq!(integer(&line, "known_at"), integer(proof, "through_seq"));
    assert_eq!(integer(&line, "entries"), 2);
    let key: [u8; 32] = unhex(text(proof, "checkpoint_public_key"))
        .try_into()
        .expect("32-byte key");
    let xml = std::fs::read_to_string(dir.join("SAF-T.xml")).expect("SAF-T.xml");
    let bundle = std::fs::read(dir.join("SAFT_Proof.fab")).expect("bundle");
    let receipt = std::fs::read(dir.join("SAFT_Proof.receipt")).expect("receipt");
    let verify = |xml: &str| {
        fa_verify::saft::verify_saft(xml, &bundle, &[key], Some(&receipt))
            .expect("a well-formed bundle")
    };
    let report = verify(&xml);
    assert!(report.verified(), "{:?}", report.failures);
    assert_eq!((report.entries, report.rows), (2, 4));
    assert_eq!(report.tb_rows, 2);
    assert_eq!(report.chart_rows, Some(2));
    assert_eq!(report.effective_through, "2026-03-31");

    let fails_on = |bad: &str, part: &str| {
        assert_ne!(bad, xml, "the planted edit changed nothing");
        let judged = verify(bad);
        assert!(!judged.verified(), "{bad}");
        assert!(
            judged.failures.iter().any(|f| f.contains(part)),
            "{part}: {:?}",
            judged.failures
        );
    };
    // An amount in the transactions, the first entry's debit.
    fails_on(
        &xml.replacen(
            "<DebitAmount>12.34</DebitAmount>",
            "<DebitAmount>12.35</DebitAmount>",
            1,
        ),
        "is no proven entry",
    );
    // A whole transaction dropped.
    let start = xml.find("    <Transaction>").unwrap();
    let end =
        xml[start..].find("    </Transaction>\n").unwrap() + start + "    </Transaction>\n".len();
    let dropped = format!("{}{}", &xml[..start], &xml[end..]);
    fails_on(&dropped, "missing from GeneralLedgerEntries");
    // A balance assertion.
    fails_on(
        &xml.replacen("<Amount>14.34</Amount>", "<Amount>14.35</Amount>", 1),
        "is not the refold",
    );
    // An account renamed in the master files.
    fails_on(
        &xml.replace(
            "<AccountDescription>Cash</AccountDescription>",
            "<AccountDescription>Petty cash</AccountDescription>",
        ),
        "GeneralLedgerAccounts row",
    );
    // The coordinate moved.
    let seq = integer(proof, "through_seq");
    fails_on(
        &xml.replace(
            &format!("<KnownAtSeq>{seq}</KnownAtSeq>"),
            &format!("<KnownAtSeq>{}</KnownAtSeq>", seq + 1),
        ),
        "known_at_seq",
    );

    // `fa-verify saft <dir>` reads the package by its names: exit 0 as
    // written, 8 when a transaction is dropped, 2 with no key.
    let cli = |xml_text: &str, with_key: bool, selection: &[&str]| {
        let mut args = vec![
            "saft".to_string(),
            dir.to_str().unwrap().to_string(),
            "--json".to_string(),
        ];
        if with_key {
            args.extend([
                "--key".to_string(),
                text(proof, "checkpoint_public_key").to_string(),
            ]);
        }
        args.extend(selection.iter().map(|s| (*s).to_owned()));
        let read = |path: &str| {
            if path.ends_with("/SAF-T.xml") {
                Ok(xml_text.as_bytes().to_vec())
            } else {
                std::fs::read(path)
            }
        };
        fa_verify::cli::run(&args, &read)
    };
    let definitions = [
        "--unit-definition",
        "0:USD:2",
        "--unit-definition",
        "1:EUR:2",
    ];
    for (control, expected_exit) in [("USD:1434:1434", 0), ("USD:1433:1433", 8)] {
        let flags = ["--unit-definition", "0:USD:2", "--expect-turnover", control];
        let checked = cli(&xml, true, &flags);
        assert_eq!(checked.exit, expected_exit, "{}", checked.stdout);
    }
    let correct = cli(&xml, true, &definitions);
    assert_eq!(correct.exit, 0, "{}", correct.stdout);
    assert!(correct.stdout.contains(r#""denomination_rows":4"#));
    let strict = ["--require-entry-ids"];
    let identified = cli(&xml, true, &strict);
    assert_eq!(identified.exit, 0, "{}", identified.stdout);
    assert!(identified.stdout.contains(r#""authenticated_entry_ids":2"#));

    // Change one printed identity to a different valid 32-hex label.
    // Every amount, coordinate, checkpoint and signed bundle byte stays put.
    let (_, first) = xml.split_once("<TransactionID>").unwrap();
    let (id, _) = first.split_once("</TransactionID>").unwrap();
    let replacement = (0..=2)
        .map(|i| format!("<TransactionID>{i:032x}</TransactionID>"))
        .find(|candidate| !xml.contains(candidate.as_str()))
        .expect("two transactions cannot use all three labels");
    let relabeled = xml.replacen(
        &format!("<TransactionID>{id}</TransactionID>"),
        &replacement,
        1,
    );
    let ordinary = cli(&relabeled, true, &[]);
    assert_eq!(ordinary.exit, 0, "{}", ordinary.stdout);
    assert!(
        ordinary
            .stdout
            .contains(r#""authenticated_entry_ids":null"#)
    );
    let rejected = cli(&relabeled, true, &strict);
    assert_eq!(rejected.exit, 8, "{}", rejected.stdout);
    assert!(
        rejected.stdout.contains("is no proven entry"),
        "{}",
        rejected.stdout
    );

    // Change the assertion dates too, so the XML still agrees with itself.
    let invalid_cutoff = xml.replace("2026-03-31", "2026-03-32");
    let rejected = cli(&invalid_cutoff, true, &strict);
    assert_eq!(rejected.exit, 8, "{}", rejected.stdout);
    assert!(
        rejected.stdout.contains("invalid effective_through date"),
        "{}",
        rejected.stdout
    );
    // The two original transactions also comprise this complete signed
    // prefix at a much later effective cutoff. Compare calendar days
    // numerically across the four-to-five-digit year boundary.
    let future_cutoff = xml.replace("2026-03-31", "10000-03-31");
    let future = cli(&future_cutoff, true, &strict);
    assert_eq!(future.exit, 0, "{}", future.stdout);
    assert!(future.stdout.contains(r#""authenticated_entry_ids":2"#));
    // The second posting and AuditFileVersion both contain "2.00".
    // A version error must not stand in for a denomination mismatch.
    let version = "<AuditFileVersion>2.00</AuditFileVersion>";
    let wrong_version = xml.replace(version, "<AuditFileVersion>0.200</AuditFileVersion>");
    fails_on(&wrong_version, "AuditFileVersion is not 2.00");
    assert_eq!(cli(&wrong_version, true, &[]).exit, 8);

    let mut rescaled = xml.replace("<Amount>14.34</Amount>", "<Amount>1.434</Amount>");
    assert_eq!(rescaled.matches("<Amount>1.434</Amount>").count(), 2);
    for tag in ["DebitAmount", "CreditAmount"] {
        for (old, new) in [("12.34", "1.234"), ("2.00", "0.200")] {
            let original = format!("<{tag}>{old}</{tag}>");
            assert_eq!(rescaled.matches(&original).count(), 1);
            rescaled = rescaled.replace(&original, &format!("<{tag}>{new}</{tag}>"));
        }
    }
    let relabeled = xml.replace(
        "<CurrencyCode>USD</CurrencyCode>",
        "<CurrencyCode>EUR</CurrencyCode>",
    );
    assert_eq!(
        relabeled
            .matches("<CurrencyCode>EUR</CurrencyCode>")
            .count(),
        6
    );
    for altered in [relabeled, rescaled] {
        assert!(altered.contains(version));
        let ordinary = cli(&altered, true, &[]);
        assert_eq!(ordinary.exit, 0, "{}", ordinary.stdout);
        let bound = cli(&altered, true, &definitions);
        assert_eq!(bound.exit, 8, "{}", bound.stdout);
    }
    let verified = cli(&xml, true, &[]);
    assert_eq!(verified.exit, 0, "{}{}", verified.stdout, verified.stderr);
    let parsed = json::parse(verified.stdout.trim()).expect("one JSON report");
    let Json::Arr(checks) = get(&parsed, "checks") else {
        panic!("checks: {}", verified.stdout);
    };
    let extract = checks
        .iter()
        .find(|check| text(check, "check") == "saft_extract")
        .expect("the extract is a named check");
    assert_eq!(text(extract, "result"), "pass");
    assert_eq!(
        get(get(extract, "detail"), "oecd_xsd_validated"),
        &Json::Bool(false)
    );
    assert_eq!(cli(&dropped, true, &[]).exit, 8);
    assert_eq!(cli(&xml, false, &[]).exit, 2);

    let pin = text(&checkpoint, "checkpoint_oid");
    let other_pin = "ff".repeat(32);
    for (file, day, requested, exit, result) in [
        (&xml, "20543", pin, 0, "pass"),
        (&xml, "20542", pin, 8, "fail"),
        (&xml, "20543", other_pin.as_str(), 8, "fail"),
        (&dropped, "20543", pin, 8, "unrun"),
    ] {
        let reply = cli(
            file,
            true,
            &["--through", day, "--expect-checkpoint", requested],
        );
        assert_eq!(reply.exit, exit, "{}", reply.stdout);
        let parsed = json::parse(reply.stdout.trim()).unwrap();
        let Json::Arr(checks) = get(&parsed, "checks") else {
            panic!("missing checks")
        };
        let recipient = checks
            .iter()
            .find(|c| text(c, "check") == "recipient_selection")
            .unwrap();
        assert_eq!(text(recipient, "result"), result);
        assert_eq!(text(recipient, "scope"), "saft_extract");
    }
}

/// fa-mv0f: a migrated book's extracts verify offline. Every demo book holds
/// a finalized MigrationRun. A proved whole-chart extract's bundle carries a
/// migration-aware balance over every chart cell, whose run bodies let
/// fa-verify decide each chunk's visibility. The migration entries are in
/// GL_Detail and proven, in ADS and SAF-T alike. One taken out fails, and
/// the same extract judged against the state's plain prefix bundle (no
/// balances) is refused, naming the visibility it cannot prove.
#[test]
fn a_migrated_books_extracts_verify_offline() {
    let dir = temp_dir();
    let book = dir.join("book");
    let (code, made) = run(
        &book,
        &["demo", "init", "--scenario", "retail", "--seed", "7"],
    );
    assert_eq!(code, 0, "{}", made.render());
    ok(&book, &["checkpoint", "create", "--grant", "witness"]);
    let export = |format: &str| {
        let out = dir.join(format);
        let line = ok(
            &book,
            &[
                "export",
                format,
                "--as-of",
                "2026-12-31",
                "--out",
                out.to_str().unwrap(),
                "--with-proofs",
            ],
        );
        (out, line)
    };
    let (ads, line) = export("ads");
    let proof = get(&line, "proof");
    let key: [u8; 32] = unhex(text(proof, "checkpoint_public_key"))
        .try_into()
        .expect("32-byte key");
    let read = |name: &str| std::fs::read_to_string(ads.join(name)).expect(name);
    let (certificate, chart, gl, tb) = (
        read("ADS_Coordinate_Certificate.toml"),
        read("Chart_of_Accounts.txt"),
        read("GL_Detail.txt"),
        read("Trial_Balance.txt"),
    );
    let receipt = std::fs::read(ads.join("ADS_Proof.receipt")).expect("receipt");
    let verify = |gl: &str, bundle: &[u8], receipt: &[u8]| {
        fa_verify::ads::verify_ads(&certificate, &chart, gl, &tb, bundle, &[key], Some(receipt))
            .expect("a well-formed bundle")
    };
    let bundle = std::fs::read(ads.join("ADS_Proof.fab")).expect("bundle");
    let report = verify(&gl, &bundle, &receipt);
    assert!(report.verified(), "{:?}", report.failures);
    assert!(report.chart_rows.is_some(), "{report:?}");
    // The migration entries (Entry_Class 12) are in the extract, proven.
    let migrated: Vec<&str> = gl
        .lines()
        .skip(1)
        .filter(|row| row.split('|').nth(4) == Some("12"))
        .collect();
    assert!(!migrated.is_empty(), "{gl}");
    let id = migrated[0].split('|').next().unwrap();
    let without: String = gl
        .lines()
        .filter(|row| !row.starts_with(&format!("{id}|")))
        .map(|row| format!("{row}\n"))
        .collect();
    let missing = verify(&without, &bundle, &receipt);
    assert!(
        missing
            .failures
            .iter()
            .any(|f| f.contains("missing from GL_Detail")),
        "{:?}",
        missing.failures
    );
    // The same extract against the state's plain prefix bundle: nothing
    // decides the chunks' visibility, so they are refused, not guessed.
    let plain = dir.join("plain.fab");
    let plain_receipt = dir.join("plain.receipt");
    ok(
        &book,
        &[
            "bundle",
            "produce",
            "--state",
            text(proof, "state"),
            "--out",
            plain.to_str().unwrap(),
            "--receipt-out",
            plain_receipt.to_str().unwrap(),
        ],
    );
    let unproven = verify(
        &gl,
        &std::fs::read(&plain).expect("plain bundle"),
        &std::fs::read(&plain_receipt).expect("plain receipt"),
    );
    assert!(!unproven.verified());
    assert!(
        unproven
            .failures
            .iter()
            .any(|f| f.contains("proves whether its run makes it visible")),
        "{:?}",
        unproven.failures
    );

    // SAF-T of the same book verifies the same way.
    let (saft, saft_line) = export("saft");
    let saft_proof = get(&saft_line, "proof");
    let saft_key: [u8; 32] = unhex(text(saft_proof, "checkpoint_public_key"))
        .try_into()
        .expect("32-byte key");
    let judged = fa_verify::saft::verify_saft(
        &std::fs::read_to_string(saft.join("SAF-T.xml")).expect("SAF-T.xml"),
        &std::fs::read(saft.join("SAFT_Proof.fab")).expect("bundle"),
        &[saft_key],
        Some(&std::fs::read(saft.join("SAFT_Proof.receipt")).expect("receipt")),
    )
    .expect("a well-formed bundle");
    assert!(judged.verified(), "{:?}", judged.failures);
    assert_eq!(judged.entries, report.entries);
    let xml = std::fs::read_to_string(saft.join("SAF-T.xml")).unwrap();
    assert!(xml.contains("<AccountRolesV1>cash</AccountRolesV1>"));
    let forged = xml.replacen(
        "<AccountRolesV1>cash</AccountRolesV1>",
        "<AccountRolesV1>receivable</AccountRolesV1>",
        1,
    );
    let rejected = fa_verify::saft::verify_saft(
        &forged,
        &std::fs::read(saft.join("SAFT_Proof.fab")).unwrap(),
        &[saft_key],
        Some(&std::fs::read(saft.join("SAFT_Proof.receipt")).unwrap()),
    )
    .unwrap();
    assert!(!rejected.verified());
    assert!(
        rejected
            .failures
            .iter()
            .any(|why| why.contains("proven declaration")),
        "{:?}",
        rejected.failures
    );
    // A later removal changes only the later prefix's role claims. A forged
    // reintroduction of the old role cannot borrow its earlier assignment.
    ok(&book, &["chart", "role", "1010", "cash", "--remove"]);
    ok(&book, &["checkpoint", "create", "--grant", "witness"]);
    let removed = dir.join("saft-role-removed");
    ok(
        &book,
        &[
            "export",
            "saft",
            "--as-of",
            "2026-12-31",
            "--out",
            removed.to_str().unwrap(),
            "--with-proofs",
        ],
    );
    let removed_xml = std::fs::read_to_string(removed.join("SAF-T.xml")).unwrap();
    let removed_bundle = std::fs::read(removed.join("SAFT_Proof.fab")).unwrap();
    let removed_receipt = std::fs::read(removed.join("SAFT_Proof.receipt")).unwrap();
    let verify_removed = |xml: &str| {
        fa_verify::saft::verify_saft(xml, &removed_bundle, &[saft_key], Some(&removed_receipt))
            .unwrap()
    };
    let judged = verify_removed(&removed_xml);
    assert!(judged.verified(), "{:?}", judged.failures);
    let mut stale_role = removed_xml;
    let account = stale_role.find("<AccountID>1010</AccountID>").unwrap();
    let end =
        account + stale_role[account..].find("</NormalSide>").unwrap() + "</NormalSide>".len();
    stale_role.insert_str(end, "<AccountRolesV1>cash</AccountRolesV1>");
    let rejected = verify_removed(&stale_role);
    assert!(!rejected.verified());
    assert!(
        rejected
            .failures
            .iter()
            .any(|why| why.contains("proven declaration")),
        "{:?}",
        rejected.failures
    );
}

#[test]
fn ads_text_survives_real_post_export_reimport_and_offline_verification() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    let description = "line one\nline two\rpipe | slash \\ tab\t café";
    let memo = "memo | with\nnew line and literal \\n";
    let intent = format!(
        "{{\"effective_date\":\"2026-03-10\",\"description\":{},\"idempotency_key\":\"ads-text\",\"legs\":[{{\"side\":\"debit\",\"account\":\"1000\",\"amount\":\"12.34 USD\",\"memo\":{}}},{{\"side\":\"credit\",\"account\":\"4000\",\"amount\":\"12.34 USD\"}}]}}",
        Json::Str(description.into()).render(),
        Json::Str(memo.into()).render(),
    );
    let path = write(&f.dir, "ads-text.json", &intent);
    ok(
        &f.book,
        &["post", "--intent", &path, "--evidence", &evidence],
    );
    f.checkpoint();
    let dir = f.dir.join("escaped-ads");
    let export = ok(
        &f.book,
        &[
            "export",
            "ads",
            "--period",
            "FY2026-P03",
            "--out",
            dir.to_str().unwrap(),
            "--with-proofs",
        ],
    );
    let key = text(get(&export, "proof"), "checkpoint_public_key");
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
    let package = fa_formats::ads::AdsPackage {
        chart_of_accounts: read("Chart_of_Accounts.txt"),
        gl_detail: read("GL_Detail.txt"),
        trial_balance: read("Trial_Balance.txt"),
        certificate_toml: read("ADS_Coordinate_Certificate.toml"),
    };
    assert!(package.certificate_toml.contains("aicpa_ads_gl_v3"));
    assert_eq!(
        package.gl_detail.lines().count(),
        3,
        "two legs, no split text rows"
    );
    let restored =
        fa_formats::ads::read_ads_package(&package, &fa_formats::UnitCatalog::embedded().unwrap())
            .unwrap();
    assert_eq!(restored.entries[0].description, description);
    assert_eq!(restored.entries[0].legs[0].memo.as_deref(), Some(memo));
    assert_eq!(
        fa_formats::hex_encode(&restored.coordinate.content_digest),
        text(&export, "content_digest")
    );
    let args = vec![
        "ads".into(),
        dir.to_str().unwrap().into(),
        "--key".into(),
        key.into(),
        "--json".into(),
    ];
    let verified = fa_verify::cli::run(&args, &|path| std::fs::read(path));
    assert_eq!(verified.exit, 0, "{}{}", verified.stdout, verified.stderr);
    // A bad escape is a format failure even in an unauthenticated text field.
    let corrupt = package.gl_detail.replacen("\\p", "\\q", 1);
    let rejected = fa_verify::cli::run(&args, &|path| {
        if Path::new(path)
            .file_name()
            .is_some_and(|name| name == "GL_Detail.txt")
        {
            Ok(corrupt.as_bytes().to_vec())
        } else {
            std::fs::read(path)
        }
    });
    assert_eq!(rejected.exit, 8, "{}{}", rejected.stdout, rejected.stderr);
}

/// fa-qtfd (plan §13.5): a witness cosigns a recorded checkpoint with its
/// own key, a second witness adds its signature onto the first's, and
/// fa-verify meets a quorum of two named witnesses but not three. A witness
/// extends only the history it signed: the next state is cosigned with
/// --previous, while a rollback, another key's previous file, a key file
/// readable by others and a rewritten history under the same book key (a
/// second book with the same identity whose posting differs) are refused
/// and write nothing.
#[test]
fn witnesses_cosign_an_extending_history_and_refuse_a_rewritten_one() {
    use std::os::unix::fs::PermissionsExt;

    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    f.post("w-1", "2026-03-10", "5.00", &evidence);
    let created = f.checkpoint();
    let book_key = text(&created, "public_key").to_string();
    let path = |name: &str| f.dir.join(name).display().to_string();
    let witness_key = |name: &str| {
        let made = ok(
            &f.book,
            &["checkpoint", "witness-key", "--out", &path(name)],
        );
        let mode = std::fs::metadata(path(name)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "a witness key is a 0600 file");
        (path(name), text(&made, "public_key").to_string())
    };
    let (alice, alice_pk) = witness_key("alice.key");
    let (bob, bob_pk) = witness_key("bob.key");
    let (_, carol_pk) = witness_key("carol.key");
    let witness = |book: &Path, args: &[&str]| {
        run(
            book,
            &[&["checkpoint", "witness", "--grant", "witness"][..], args].concat(),
        )
    };
    let (code, first) = witness(&f.book, &["--key", &alice, "--out", &path("a1.cp")]);
    assert_eq!(code, 0, "{}", first.render());
    assert_eq!(text(&first, "claim"), "witnessed_detection");
    assert_eq!(text(&first, "state_oid"), text(&created, "oid"));
    assert_eq!(get(&first, "extends"), &Json::Null);
    assert_eq!(text(&first, "book_public_key"), book_key);
    let (code, both) = witness(
        &f.book,
        &[
            "--key",
            &bob,
            "--onto",
            &path("a1.cp"),
            "--out",
            &path("ab.cp"),
        ],
    );
    assert_eq!(code, 0, "{}", both.render());
    assert_ne!(
        text(&both, "checkpoint_oid"),
        text(&first, "checkpoint_oid")
    );

    let verify = |file: &str, extra: &[&str]| {
        let mut args: Vec<String> = ["checkpoint", file, "--key", book_key.as_str(), "--json"]
            .map(str::to_string)
            .to_vec();
        args.extend(extra.iter().map(|a| (*a).to_string()));
        let read = |p: &str| std::fs::read(p);
        let out = fa_verify::cli::run(&args, &read);
        (
            out.exit,
            json::parse(out.stdout.trim()).expect("one JSON report"),
        )
    };
    let (code, report) = verify(
        &path("ab.cp"),
        &["--witness", &alice_pk, "--witness", &bob_pk],
    );
    assert_eq!(code, 0, "{}", report.render());
    let (code, report) = verify(
        &path("ab.cp"),
        &[
            "--witness",
            &alice_pk,
            "--witness",
            &bob_pk,
            "--witness",
            &carol_pk,
            "--quorum",
            "3",
        ],
    );
    assert_eq!(code, 8, "carol never signed: {}", report.render());
    assert!(
        report
            .render()
            .contains("2 of the 3 named witnesses signed")
    );
    let (code, _) = verify(
        &path("a1.cp"),
        &["--witness", &alice_pk, "--witness", &bob_pk],
    );
    assert_eq!(code, 8, "only alice signed a1");
    let (code, _) = verify(&path("ab.cp"), &["--witness", &book_key]);
    assert_eq!(code, 2, "the book's own key is no witness");
    // The book's signature comes from the book, never from the --onto file:
    // a copy with it stripped, or altered, still yields one that verifies.
    let a1 =
        fa_notary::TransparencyCheckpoint::decode(&std::fs::read(path("a1.cp")).unwrap()).unwrap();
    let book_key_bytes: [u8; 32] = unhex(&book_key).try_into().unwrap();
    let book_id = fa_notary::checkpoint::signer_key_id(&book_key_bytes);
    let mut stripped = a1.clone();
    stripped.signatures.retain(|s| s.signer_key_id != book_id);
    assert_eq!(stripped.signatures.len(), 1, "only alice's is left");
    let mut altered = a1.clone();
    for s in &mut altered.signatures {
        if s.signer_key_id == book_id {
            s.bytes[0] ^= 1;
        }
    }
    // A copy that already claims a junk signature under bob's key id: bob
    // still signs afresh rather than passing the junk on as his cosignature.
    let bob_key_bytes: [u8; 32] = unhex(&bob_pk).try_into().unwrap();
    let mut planted = a1.clone();
    planted
        .signatures
        .push(fa_notary::checkpoint::CheckpointSignature {
            signer_key_id: fa_notary::checkpoint::signer_key_id(&bob_key_bytes),
            scheme: a1.signatures[0].scheme,
            bytes: vec![0; 64],
        });
    planted
        .signatures
        .sort_by_key(|s| (s.signer_key_id, s.scheme));
    for (name, copy) in [
        ("stripped", stripped),
        ("altered", altered),
        ("planted", planted),
    ] {
        let file = path(&format!("{name}.cp"));
        std::fs::write(&file, copy.canonical_bytes().unwrap()).unwrap();
        let out = path(&format!("{name}-b.cp"));
        let (code, line) = witness(&f.book, &["--key", &bob, "--onto", &file, "--out", &out]);
        assert_eq!(code, 0, "{name}: {}", line.render());
        let (code, report) = verify(&out, &["--witness", &alice_pk, "--witness", &bob_pk]);
        assert_eq!(code, 0, "{name}: {}", report.render());
    }

    // The next state extends the one alice signed: cosigned with --previous.
    f.post("w-2", "2026-03-11", "6.00", &evidence);
    let next = f.checkpoint();
    let (code, second) = witness(
        &f.book,
        &[
            "--key",
            &alice,
            "--previous",
            &path("a1.cp"),
            "--out",
            &path("a2.cp"),
        ],
    );
    assert_eq!(code, 0, "{}", second.render());
    assert_eq!(text(&second, "state_oid"), text(&next, "oid"));
    assert_eq!(
        integer(get(&second, "extends"), "leaf_count"),
        integer(&created, "leaf_count")
    );
    // Refused, nothing written: another key's previous file; a rollback to
    // the earlier state; a key file others can read.
    let (code, refused) = witness(
        &f.book,
        &[
            "--key",
            &bob,
            "--previous",
            &path("a1.cp"),
            "--out",
            &path("x1.cp"),
        ],
    );
    assert_eq!(code, 2, "{}", refused.render());
    assert!(text(&refused, "message").contains("no signature by this witness key"));
    let (code, refused) = witness(
        &f.book,
        &[
            "--key",
            &alice,
            "--previous",
            &path("a2.cp"),
            "--state",
            text(&created, "oid"),
            "--out",
            &path("x2.cp"),
        ],
    );
    assert_eq!(code, 8, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-124");
    std::fs::set_permissions(&alice, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (code, refused) = witness(&f.book, &["--key", &alice, "--out", &path("x3.cp")]);
    assert_eq!(code, 4, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-155");
    std::fs::set_permissions(&alice, std::fs::Permissions::from_mode(0o600)).unwrap();
    for name in ["x1.cp", "x2.cp", "x3.cp"] {
        assert!(!f.dir.join(name).exists(), "{name}");
    }

    // A rewritten history under the same book key: the same identity and
    // signing key, a different first posting. Its checkpoint verifies under
    // the book key, but it does not extend what alice signed.
    let g = Fixture::new();
    let g_evidence = g.chart_and_evidence();
    g.post("w-1", "2026-03-10", "50.00", &g_evidence);
    g.post("w-2", "2026-03-11", "6.00", &g_evidence);
    let rewritten = g.checkpoint();
    assert_eq!(
        text(&rewritten, "public_key"),
        book_key,
        "the same signing key"
    );
    let (code, refused) = witness(
        &g.book,
        &[
            "--key",
            &alice,
            "--previous",
            &path("a2.cp"),
            "--out",
            &path("x4.cp"),
        ],
    );
    assert_eq!(code, 8, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-124");
    assert!(
        text(&refused, "message")
            .contains("does not extend the checkpoint this witness signed last"),
        "{}",
        refused.render()
    );
    assert!(!f.dir.join("x4.cp").exists());
}

/// The accounting MMR excludes the genesis BookSpec. Both books have genuine
/// signatures and the same empty accounting statement, yet the substrate chain
/// binds different genesis bytes. This must fail both on retry and on advance.
#[test]
fn witness_requires_the_complete_signed_body_on_the_selected_chain() {
    let original = Fixture::new();
    let fork = Fixture::named("Different genesis");
    let first = original.checkpoint();
    let other = fork.checkpoint();
    assert_eq!(text(&first, "public_key"), text(&other, "public_key"));
    assert_eq!(
        integer(&first, "through_seq"),
        integer(&other, "through_seq")
    );
    assert_eq!(integer(&first, "leaf_count"), 0);
    assert_eq!(text(&first, "root"), text(&other, "root"));
    assert_ne!(
        text(&first, "checkpoint_oid"),
        text(&other, "checkpoint_oid")
    );

    let path = |name: &str| original.dir.join(name).display().to_string();
    let key = path("witness.key");
    let previous = path("previous.cp");
    ok(
        &original.book,
        &["checkpoint", "witness-key", "--out", &key],
    );
    let witness = |book: &Path, file: &str, extra: &[&str]| {
        let mut args = vec![
            "checkpoint",
            "witness",
            "--grant",
            "witness",
            "--key",
            key.as_str(),
            "--out",
            file,
        ];
        args.extend_from_slice(extra);
        run(book, &args)
    };
    assert_eq!(witness(&original.book, &previous, &[]).0, 0);
    let retained = std::fs::read(&previous).unwrap();
    let extension = ["--previous", previous.as_str()];
    let retry = path("retry.cp");
    assert_eq!(witness(&original.book, &retry, &extension).0, 0);
    assert_eq!(std::fs::read(&retry).unwrap(), retained);
    let assert_diverged = |name: &str| {
        let out = path(name);
        let (code, refused) = witness(&fork.book, &out, &extension);
        assert_eq!(code, 8, "{}", refused.render());
        assert_eq!(text(&refused, "refusal_id"), "FA-REF-124");
        assert!(!Path::new(&out).exists());
    };
    assert_diverged("fork-retry.cp");
    fork.checkpoint();
    assert_diverged("fork-advance.cp");
    assert_eq!(std::fs::read(&previous).unwrap(), retained);
}

/// FA-INV-14.witnessed, the negative (planted): a witness that signed a
/// later state refuses to cosign a rolled-back one, and refuses a forked
/// history under the same book key, with FA-REF-124 each time. Nothing is
/// signed: no output file appears, and the witness's own last checkpoint is
/// byte-identical afterwards.
#[test]
fn a_witness_refuses_to_cosign_a_rolled_back_or_forked_history() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    f.post("r-1", "2026-03-10", "5.00", &evidence);
    let earlier = f.checkpoint();
    let path = |name: &str| f.dir.join(name).display().to_string();
    ok(
        &f.book,
        &["checkpoint", "witness-key", "--out", &path("w.key")],
    );
    let witness = |book: &Path, args: &[&str]| {
        run(
            book,
            &[&["checkpoint", "witness", "--grant", "witness"][..], args].concat(),
        )
    };
    let (code, line) = witness(&f.book, &["--key", &path("w.key"), "--out", &path("w1.cp")]);
    assert_eq!(code, 0, "{}", line.render());
    f.post("r-2", "2026-03-11", "6.00", &evidence);
    f.checkpoint();
    let (code, line) = witness(
        &f.book,
        &[
            "--key",
            &path("w.key"),
            "--previous",
            &path("w1.cp"),
            "--out",
            &path("w2.cp"),
        ],
    );
    assert_eq!(code, 0, "{}", line.render());
    let signed_last = std::fs::read(path("w2.cp")).unwrap();

    // Rollback: asked to cosign the earlier state after signing the later.
    let (code, refused) = witness(
        &f.book,
        &[
            "--key",
            &path("w.key"),
            "--previous",
            &path("w2.cp"),
            "--state",
            text(&earlier, "oid"),
            "--out",
            &path("rolled-back.cp"),
        ],
    );
    assert_eq!(code, 8, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-124");

    // Fork: the same identity and book key, a different first posting.
    let g = Fixture::new();
    let g_evidence = g.chart_and_evidence();
    g.post("r-1", "2026-03-10", "50.00", &g_evidence);
    g.post("r-2", "2026-03-11", "6.00", &g_evidence);
    let forked = g.checkpoint();
    assert_eq!(
        text(&forked, "public_key"),
        text(&earlier, "public_key"),
        "the fork is signed by the same book key"
    );
    let (code, refused) = witness(
        &g.book,
        &[
            "--key",
            &path("w.key"),
            "--previous",
            &path("w2.cp"),
            "--out",
            &path("forked.cp"),
        ],
    );
    assert_eq!(code, 8, "{}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-124");

    for name in ["rolled-back.cp", "forked.cp"] {
        assert!(!f.dir.join(name).exists(), "{name} was signed");
    }
    assert_eq!(
        std::fs::read(path("w2.cp")).unwrap(),
        signed_last,
        "the witness's last checkpoint is unchanged"
    );
}

/// `fa proof suffix` (plan §13.2): a recipient that kept an old state gets
/// everything appended since in one export, including a document's import
/// receipt, which no entry vid names (so `proof inclusion` cannot cut it),
/// and checks it offline. The consistency proof extends the old checkpoint
/// to the new one, and each record is a recomputed inclusion at the new
/// checkpoint, at consecutive leaves from the old leaf count. Written to a
/// new directory, the files carry the same bytes. A missing --state, an
/// existing directory and a reversed pair are refused, writing nothing.
#[test]
fn a_suffix_carries_every_appended_leaf_and_verifies_against_both_checkpoints() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    f.post("s-1", "2026-03-10", "5.00", &evidence);
    let old_state = f.checkpoint();
    let posted = f.post("s-2", "2026-03-11", "6.00", &evidence);
    let memo = write(&f.dir, "memo.txt", "A later supporting memo.");
    ok(
        &f.book,
        &[
            "document",
            "add",
            &memo,
            "--kind",
            "Receipt",
            "--grade",
            "HumanUpload",
        ],
    );
    let new_state = f.checkpoint();
    let (old_oid, new_oid) = (text(&old_state, "oid"), text(&new_state, "oid"));
    let checkpoint = |oid: &str| {
        Checkpoint::decode(&bytes(&exported(&f.book, &["checkpoint", "--state", oid])))
            .expect("a checkpoint statement")
    };
    let (old, new) = (checkpoint(old_oid), checkpoint(new_oid));

    let line = ok(
        &f.book,
        &[
            "proof",
            "suffix",
            "--state",
            old_oid,
            "--next-state",
            new_oid,
        ],
    );
    assert_eq!(text(&line, "event"), "proof_suffix_exported");
    assert_eq!(integer(&line, "from_leaf") as u64, old.leaf_count);
    assert_eq!(integer(&line, "to_leaf") as u64, new.leaf_count);
    let records: Vec<Vec<u8>> = get(&line, "records")
        .as_arr()
        .expect("inline records")
        .iter()
        .map(|r| unhex(r.as_str().expect("hex")))
        .collect();
    assert_eq!(
        records.len(),
        2,
        "the posting and the memo's import receipt"
    );
    assert_eq!(records.len() as u64, new.leaf_count - old.leaf_count);
    let consistency = unhex(text(&line, "consistency"));
    let extended = fa_verify::verify_consistency(&consistency, &old, &new)
        .expect("the suffix extends the retained root");
    assert_eq!((extended.trusted, extended.extended), (old, new));
    let mut kinds = Vec::new();
    for (leaf, record) in (old.leaf_count..).zip(&records) {
        let included = fa_verify::verify_inclusion(record, &new)
            .expect("each record verifies at the new root");
        assert_eq!(included.leaf_index, leaf);
        assert_eq!(included.record, RecordCheck::Recomputed);
        kinds.push(included.envelope.kind);
    }
    assert!(
        kinds.contains(&1) && kinds.iter().any(|k| *k != 1),
        "an entry and an evidence record: {kinds:?}"
    );
    // The posting's record is exactly what `proof inclusion --with-record` cuts.
    let single = exported(
        &f.book,
        &[
            "inclusion",
            "--entry",
            text(&posted, "vid"),
            "--with-record",
            "--state",
            new_oid,
        ],
    );
    assert!(records.contains(&bytes(&single)));
    // The latest state is the default end.
    let latest = ok(&f.book, &["proof", "suffix", "--state", old_oid]);
    assert_eq!(text(&latest, "next_state_oid"), new_oid);

    // To a new directory: the same bytes, record files in leaf order.
    let out = f.dir.join("suffix").display().to_string();
    let written = ok(
        &f.book,
        &["proof", "suffix", "--state", old_oid, "--out", &out],
    );
    assert_eq!(get(&written, "records"), &Json::Null);
    let files: Vec<String> = get(&written, "files")
        .as_arr()
        .expect("files")
        .iter()
        .map(|p| p.as_str().expect("a path").to_string())
        .collect();
    assert_eq!(files.len(), 3, "{}", written.render());
    assert_eq!(std::fs::read(&files[0]).unwrap(), consistency);
    for (file, record) in files[1..].iter().zip(&records) {
        assert_eq!(&std::fs::read(file).unwrap(), record);
    }
    let mut sorted = files[1..].to_vec();
    sorted.sort();
    assert_eq!(sorted, files[1..], "name order is leaf order");

    // Refused, nothing written.
    let (code, refused) = run(&f.book, &["proof", "suffix"]);
    assert_eq!(code, 2, "{}", refused.render());
    let (code, refused) = run(
        &f.book,
        &["proof", "suffix", "--state", old_oid, "--out", &out],
    );
    assert_ne!(code, 0, "an existing directory: {}", refused.render());
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 3);
    let reversed = f.dir.join("reversed").display().to_string();
    let (code, refused) = run(
        &f.book,
        &[
            "proof",
            "suffix",
            "--state",
            new_oid,
            "--next-state",
            old_oid,
            "--out",
            &reversed,
        ],
    );
    assert_eq!(code, 2, "a suffix runs forward: {}", refused.render());
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-100");
    assert!(
        text(&refused, "message").contains("precedes --state"),
        "swapped states are a request error, not a rewritten history: {}",
        refused.render()
    );
    assert!(!f.dir.join("reversed").exists());
}

#[test]
fn sample_and_export_with_proofs_admit_pinned_and_refuse_out_of_scope_pre_stamp() {
    let dir = temp_dir();
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "SampleExportScope"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"AR","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart]);
    ok(&book, &["chart", "role", "1200", "receivable"]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P01"]);
    let doc_path = write(&dir, "inv.txt", "Customer invoice for pinned sample test");
    let doc = ok(
        &book,
        &[
            "document",
            "add",
            &doc_path,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let doc_oid = text(&doc, "oid").to_string();

    let post_ar = |key: &str, day: &str, amount: &str| {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{day}","legs":[{{"side":"debit","account":"1200","amount":"{amount} USD"}},{{"side":"credit","account":"4000","amount":"{amount} USD"}}]}}"#
            ),
        );
        ok(
            &book,
            &["post", "--intent", &intent, "--evidence", &doc_oid],
        );
    };
    post_ar("ar-inv-1", "2026-01-10", "500.00");
    let checkpoint = ok(&book, &["checkpoint", "create", "--grant", "witness"]);
    let checkpoint_state = text(&checkpoint, "oid").to_string();
    let pin = integer(checkpoint.get("coordinate").unwrap(), "known_at");
    let pin_str = pin.to_string();
    let past_pin_str = (pin + 1).to_string();

    // Advance HEAD beyond `pin` with a second AR invoice.
    post_ar("ar-inv-2", "2026-01-20", "700.00");

    let head_of = || -> i128 {
        let info = ok(&book, &["book", "info"]);
        integer(info.get("coordinate").unwrap(), "known_at")
    };
    let access_since = |since: i128| -> i128 {
        let log = ok(&book, &["access", "log", "--since", &since.to_string()]);
        integer(&log, "count")
    };
    assert!(head_of() > pin);

    let issue = |name: &str, extra: &[&str]| -> String {
        let path = dir.join(format!("{name}.token"));
        let path_str = path.to_str().unwrap().to_string();
        let mut args = vec![
            "capability",
            "issue",
            "--holder",
            name,
            "--profile",
            "human",
            "--op",
            "read",
            "--grant",
            "read",
            "--grant",
            "issue_capability",
            "--out",
            &path_str,
        ];
        args.extend_from_slice(extra);
        ok(&book, &args);
        path_str
    };
    let pinned_token = issue(
        "pinned-auditor",
        &[
            "--op",
            "produce",
            "--grant",
            "produce",
            "--known-at-most",
            &pin_str,
        ],
    );
    let periods_token = issue("period-auditor", &["--period", "FY2026-P01"]);
    let accounts_token = issue("account-auditor", &["--account", "1000"]);
    let effective_token = issue("effective-auditor", &["--effective-through", "2026-01-15"]);

    // 1. Positive pinned `sample` (explicit account, `--population ar`, and `--as-of`).
    for (label, extra) in [
        (
            "pinned account sample",
            vec![
                "--token",
                pinned_token.as_str(),
                "sample",
                "uniform",
                "--account",
                "1200",
                "--seed",
                "7",
                "--size",
                "1",
                "--as-known-at",
                pin_str.as_str(),
            ],
        ),
        (
            "pinned population ar-open sample",
            vec![
                "--token",
                pinned_token.as_str(),
                "sample",
                "uniform",
                "--population",
                "ar-open",
                "--seed",
                "7",
                "--size",
                "1",
                "--as-known-at",
                pin_str.as_str(),
            ],
        ),
        (
            "pinned as-of sample",
            vec![
                "--token",
                pinned_token.as_str(),
                "sample",
                "uniform",
                "--account",
                "1200",
                "--as-of",
                "2026-01-31",
                "--seed",
                "7",
                "--size",
                "1",
                "--as-known-at",
                pin_str.as_str(),
            ],
        ),
    ] {
        let (code, res) = run(&book, &extra);
        assert_eq!(code, 0, "{label}: {}", res.render());
        assert_eq!(
            integer(res.get("coordinate").unwrap(), "known_at"),
            pin,
            "{label} coordinate must stay pinned"
        );
        assert_eq!(
            integer(&res, "population_count"),
            1,
            "{label} must see only the pre-pin invoice"
        );
    }

    // 2. A missing account on pinned `sample` keeps coordinate pinned (never leaks HEAD).
    let (code, missing_acct) = run(
        &book,
        &[
            "--token",
            &pinned_token,
            "sample",
            "uniform",
            "--account",
            "9999",
            "--seed",
            "7",
            "--size",
            "1",
            "--as-known-at",
            &pin_str,
        ],
    );
    assert_eq!(code, 3, "{}", missing_acct.render());
    assert_eq!(
        integer(missing_acct.get("coordinate").unwrap(), "known_at"),
        pin,
        "missing account error leaked HEAD: {}",
        missing_acct.render()
    );

    // 3. Out-of-scope `sample` calls refuse pre-stamp with Null coordinate and zero AccessEvents.
    for (label, argv) in [
        (
            "sample pinned HEAD",
            vec![
                "--token",
                pinned_token.as_str(),
                "sample",
                "uniform",
                "--account",
                "1200",
                "--seed",
                "7",
                "--size",
                "1",
            ],
        ),
        (
            "sample pinned past-pin",
            vec![
                "--token",
                pinned_token.as_str(),
                "sample",
                "uniform",
                "--account",
                "1200",
                "--seed",
                "7",
                "--size",
                "1",
                "--as-known-at",
                past_pin_str.as_str(),
            ],
        ),
        (
            "sample periods caveat",
            vec![
                "--token",
                periods_token.as_str(),
                "sample",
                "uniform",
                "--account",
                "1200",
                "--seed",
                "7",
                "--size",
                "1",
            ],
        ),
        (
            "sample accounts caveat",
            vec![
                "--token",
                accounts_token.as_str(),
                "sample",
                "uniform",
                "--account",
                "1200",
                "--seed",
                "7",
                "--size",
                "1",
            ],
        ),
        (
            "sample effective caveat on all-effective",
            vec![
                "--token",
                effective_token.as_str(),
                "sample",
                "uniform",
                "--account",
                "1200",
                "--seed",
                "7",
                "--size",
                "1",
            ],
        ),
        (
            "sample effective caveat past as-of",
            vec![
                "--token",
                effective_token.as_str(),
                "sample",
                "uniform",
                "--account",
                "1200",
                "--as-of",
                "2026-01-31",
                "--seed",
                "7",
                "--size",
                "1",
            ],
        ),
    ] {
        let before = head_of();
        let (code, err) = run(&book, &argv);
        assert_eq!(code, 7, "{label}: {}", err.render());
        assert_eq!(
            err.get("coordinate"),
            Some(&Json::Null),
            "{label} leaked coordinate: {}",
            err.render()
        );
        assert_eq!(
            access_since(before),
            0,
            "{label} committed spurious AccessEvent"
        );
    }

    // 4. Plain pinned `export ads --period --account --as-known-at <pin>` succeeds with
    // coordinate pinned to `pin`, while `--with-proofs` refuses pre-stamp (fa-2q91: checks
    // checkpoint chain integrity at HEAD) with zero AccessEvents and no --out directory.
    let run_in_dir = |args: &[&str]| -> (i32, Json) {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&dir)
            .arg("--book")
            .arg(&book)
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .output()
            .expect("run fa");
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let parsed = parse_line(&stdout, &stderr);
        (output.status.code().unwrap_or(-1), parsed)
    };
    let (code, exported) = run_in_dir(&[
        "--token",
        &pinned_token,
        "export",
        "ads",
        "--period",
        "FY2026-P01",
        "--account",
        "1200",
        "--as-known-at",
        &pin_str,
        "--out",
        "ads-pinned",
    ]);
    assert_eq!(code, 0, "{}", exported.render());
    assert_eq!(
        integer(exported.get("coordinate").unwrap(), "known_at"),
        pin,
        "pinned ADS export leaked HEAD: {}",
        exported.render()
    );
    assert!(dir.join("ads-pinned").exists());

    let before = head_of();
    let (code, proved_refused) = run_in_dir(&[
        "--token",
        &pinned_token,
        "export",
        "ads",
        "--period",
        "FY2026-P01",
        "--account",
        "1200",
        "--with-proofs",
        "--state",
        &checkpoint_state,
        "--out",
        "ads-proved",
    ]);
    assert_eq!(code, 7, "{}", proved_refused.render());
    assert_eq!(proved_refused.get("coordinate"), Some(&Json::Null));
    assert_eq!(access_since(before), 0);
    assert!(!dir.join("ads-proved").exists());

    // 5. A missing account on pinned `export ads` keeps coordinate pinned and creates no dir.
    let (code, missing_export_acct) = run_in_dir(&[
        "--token",
        &pinned_token,
        "export",
        "ads",
        "--period",
        "FY2026-P01",
        "--account",
        "9999",
        "--as-known-at",
        &pin_str,
        "--out",
        "ads-missing-acct",
    ]);
    assert_eq!(code, 3, "{}", missing_export_acct.render());
    assert_eq!(
        integer(missing_export_acct.get("coordinate").unwrap(), "known_at"),
        pin,
        "export missing account error leaked HEAD: {}",
        missing_export_acct.render()
    );
    assert!(!dir.join("ads-missing-acct").exists());

    // 6. Unresolvable instant `--as-known-at` on `export part370` refuses pre-stamp with zero AccessEvent.
    let before = head_of();
    let (code, p370_err) = run(
        &book,
        &[
            "export",
            "part370",
            "--as-of",
            "2026-01-31",
            "--as-known-at",
            "2026-01-01T00:00:00Z",
            "--grant",
            "produce",
        ],
    );
    assert_ne!(code, 0, "{}", p370_err.render());
    assert_eq!(
        p370_err.get("coordinate"),
        Some(&Json::Null),
        "export part370 leaked coordinate: {}",
        p370_err.render()
    );
    assert_eq!(
        access_since(before),
        0,
        "export part370 committed spurious AccessEvent"
    );
}

#[test]
fn witness_policy_cli_lifecycle_and_offline_fa_verify_policy_file() {
    let dir = temp_dir();
    let book = dir.join("book");
    let (code, created) = run(&book, &["book", "create", "--name", "Witness Policy CLI"]);
    assert_eq!(code, 0, "{}", created.render());

    let gen_key = |name: &str| -> (String, String) {
        let path = dir.join(format!("{name}.key")).display().to_string();
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .args(["checkpoint", "witness-key", "--out", &path, "--json"])
            .env_remove("FA_BOOK")
            .output()
            .expect("run fa checkpoint witness-key");
        let stdout = String::from_utf8(output.stdout).expect("UTF-8");
        let stderr = String::from_utf8(output.stderr).expect("UTF-8");
        assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
        let line = parse_line(&stdout, &stderr);
        (path, text(&line, "public_key").to_string())
    };
    let (w1_key, w1_pub) = gen_key("w1");
    let (w2_key, w2_pub) = gen_key("w2");
    let (_w3_key, w3_pub) = gen_key("w3");
    let (outsider_key, outsider_pub) = gen_key("outsider");

    // 1. Before activation, policy-show reports found=false and policy-set refuses without rule_change.
    let (code, empty) = run(&book, &["checkpoint", "policy-show"]);
    assert_eq!(code, 0, "{}", empty.render());
    assert_eq!(get(&empty, "found"), &Json::Bool(false));

    let s1 = format!("{w1_pub}:alpha");
    let s2 = format!("{w2_pub}:beta");
    let s3 = format!("{w3_pub}:gamma");
    let (code, no_grant) = run(
        &book,
        &[
            "checkpoint",
            "policy-set",
            "--witness",
            &s1,
            "--witness",
            &s2,
            "--witness",
            &s3,
            "--quorum",
            "2",
            "--reason",
            "unauthorized attempt",
            "--dry-run",
        ],
    );
    assert_eq!(
        code,
        7,
        "missing rule_change must refuse exit 7: {}",
        no_grant.render()
    );
    assert_eq!(text(&no_grant, "refusal_id"), "FA-REF-011");

    // 2. Plan gen-0 (2-of-3), approve with two independent Humans, activate.
    let p0_path = dir.join("p0.plan").display().to_string();
    let (code, planned0) = run(
        &book,
        &[
            "checkpoint",
            "policy-set",
            "--witness",
            &s1,
            "--witness",
            &s2,
            "--witness",
            &s3,
            "--quorum",
            "2",
            "--reason",
            "initial 2-of-3 quorum",
            "--dry-run",
            "--plan-out",
            &p0_path,
            "--grant",
            "rule_change",
            "--as",
            "steward",
        ],
    );
    assert_eq!(code, 0, "{}", planned0.render());
    assert_eq!(integer(&planned0, "generation"), 0);
    assert_eq!(integer(&planned0, "quorum"), 2);
    assert_eq!(integer(&planned0, "anchor_count"), 3);
    let p0_digest = text(&planned0, "proposal_digest").to_string();
    let gen0_policy_digest = text(&planned0, "policy_digest").to_string();

    let approve = |digest: &str, who: &str| {
        let (code, approved) = run(
            &book,
            &[
                "approve",
                "--proposal",
                digest,
                "--as",
                who,
                "--sign-key",
                &signing_key(&book, who),
            ],
        );
        assert_eq!(code, 0, "{}", approved.render());
        approved
    };
    let app_a = approve(&p0_digest, "approver-a");
    let app_b = approve(&p0_digest, "approver-b");
    let vid_a = text(&app_a, "approval_vid").to_string();
    let vid_b = text(&app_b, "approval_vid").to_string();

    let (code, act0) = run(
        &book,
        &[
            "checkpoint",
            "policy-set",
            "--plan",
            &p0_path,
            "--approval",
            &vid_a,
            "--approval",
            &vid_b,
            "--grant",
            "rule_change",
            "--as",
            "steward",
        ],
    );
    assert_eq!(code, 0, "{}", act0.render());
    assert_eq!(integer(&act0, "generation"), 0);
    assert_eq!(text(&act0, "policy_digest"), gen0_policy_digest);
    assert_eq!(get(&act0, "already_recorded"), &Json::Bool(false));
    let seq0 = integer(&act0, "recorded_at");

    // 3. Export raw fa:witness-policy:v1 bytes with policy-show --out.
    let gen0_file = dir.join("gen0.policy").display().to_string();
    let (code, show0) = run(&book, &["checkpoint", "policy-show", "--out", &gen0_file]);
    assert_eq!(code, 0, "{}", show0.render());
    assert_eq!(get(&show0, "found"), &Json::Bool(true));
    assert_eq!(integer(&show0, "generation"), 0);
    assert_eq!(text(&show0, "policy_digest"), gen0_policy_digest);

    // 4. Create checkpoint (automatically binds gen-0 witness_policy_oid),
    //    verify outsider witness refusal, 1-of-2 quorum failure in real fa-verify,
    //    and 2-of-3 quorum PASS in real fa-verify --policy-file!
    let (code, cp) = run(&book, &["checkpoint", "create", "--grant", "witness"]);
    assert_eq!(code, 0, "{}", cp.render());
    let book_id = text(&cp, "book").to_string();
    let branch_id = text(&cp, "branch").to_string();
    let book_pub = text(&cp, "public_key").to_string();

    let bad_cp = dir.join("outsider.cp").display().to_string();
    let (code, refused_outsider) = run(
        &book,
        &[
            "checkpoint",
            "witness",
            "--key",
            &outsider_key,
            "--out",
            &bad_cp,
            "--grant",
            "witness",
        ],
    );
    assert_eq!(
        code,
        7,
        "unlisted witness must refuse exit 7: {}",
        refused_outsider.render()
    );
    assert!(!Path::new(&bad_cp).exists());

    let cp_1 = dir.join("cp-1of2.cp").display().to_string();
    let (code, w1_ev) = run(
        &book,
        &[
            "checkpoint",
            "witness",
            "--key",
            &w1_key,
            "--out",
            &cp_1,
            "--grant",
            "witness",
        ],
    );
    assert_eq!(code, 0, "{}", w1_ev.render());

    let run_verify = |cp_path: &str, policy_file: &str, expect_policy: &str| {
        Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
            .args([
                "witness",
                "--checkpoint",
                cp_path,
                "--expect-book",
                &book_id,
                "--expect-branch",
                &branch_id,
                "--publisher-key",
                &book_pub,
                "--policy-file",
                policy_file,
                "--expect-policy",
                expect_policy,
                "--json",
            ])
            .output()
            .expect("run fa-verify witness --policy-file")
    };

    let v_short = run_verify(&cp_1, &gen0_file, &gen0_policy_digest);
    assert_eq!(
        v_short.status.code(),
        Some(8),
        "1-of-2 witness cosignature must fail quorum in fa-verify: stdout={} stderr={}",
        String::from_utf8_lossy(&v_short.stdout),
        String::from_utf8_lossy(&v_short.stderr)
    );

    let cp_2 = dir.join("cp-2of3.cp").display().to_string();
    let (code, w2_ev) = run(
        &book,
        &[
            "checkpoint",
            "witness",
            "--key",
            &w2_key,
            "--onto",
            &cp_1,
            "--out",
            &cp_2,
            "--grant",
            "witness",
        ],
    );
    assert_eq!(code, 0, "{}", w2_ev.render());

    let v_ok = run_verify(&cp_2, &gen0_file, &gen0_policy_digest);
    assert_eq!(
        v_ok.status.code(),
        Some(0),
        "2-of-3 active witness cosignatures must verify exit 0 in fa-verify --policy-file: stdout={} stderr={}",
        String::from_utf8_lossy(&v_ok.stdout),
        String::from_utf8_lossy(&v_ok.stderr)
    );

    // 5. Rotate to gen-1 (w2, w3, outsider) with overlap_through, then check
    //    bitemporal history, beyond-head refusal (FA-REF-103), and Doctrine-8
    //    known_at_most token pinning (FA-REF-011).
    let (code, info) = run(&book, &["book", "info"]);
    assert_eq!(code, 0, "{}", info.render());
    let head_now = integer(info.get("coordinate").unwrap(), "known_at");
    let overlap_seq = (head_now + 100).to_string();
    let s4 = format!("{outsider_pub}:delta");
    let p1_path = dir.join("p1.plan").display().to_string();
    let (code, planned1) = run(
        &book,
        &[
            "checkpoint",
            "policy-set",
            "--witness",
            &s2,
            "--witness",
            &s3,
            "--witness",
            &s4,
            "--quorum",
            "2",
            "--overlap-through",
            &overlap_seq,
            "--reason",
            "rotate alpha out for delta",
            "--dry-run",
            "--plan-out",
            &p1_path,
            "--grant",
            "rule_change",
            "--as",
            "steward",
        ],
    );
    assert_eq!(code, 0, "{}", planned1.render());
    assert_eq!(integer(&planned1, "generation"), 1);
    assert_eq!(text(&planned1, "previous_policy_oid"), gen0_policy_digest);
    let p1_digest = text(&planned1, "proposal_digest").to_string();
    let app1_a = approve(&p1_digest, "approver-a");
    let app1_b = approve(&p1_digest, "approver-b");
    let (code, act1) = run(
        &book,
        &[
            "checkpoint",
            "policy-set",
            "--plan",
            &p1_path,
            "--approval",
            text(&app1_a, "approval_vid"),
            "--approval",
            text(&app1_b, "approval_vid"),
            "--grant",
            "rule_change",
            "--as",
            "steward",
        ],
    );
    assert_eq!(code, 0, "{}", act1.render());
    assert_eq!(integer(&act1, "generation"), 1);

    let (code, show_head) = run(&book, &["checkpoint", "policy-show"]);
    assert_eq!(code, 0, "{}", show_head.render());
    assert_eq!(integer(&show_head, "generation"), 1);

    let seq0_str = seq0.to_string();
    let (code, show_hist) = run(
        &book,
        &["checkpoint", "policy-show", "--as-known-at", &seq0_str],
    );
    assert_eq!(code, 0, "{}", show_hist.render());
    assert_eq!(integer(&show_hist, "generation"), 0);
    assert_eq!(text(&show_hist, "policy_digest"), gen0_policy_digest);

    let future = (integer(&act1, "recorded_at") + 50).to_string();
    let (code, beyond) = run(
        &book,
        &["checkpoint", "policy-show", "--as-known-at", &future],
    );
    assert_eq!(
        code,
        3,
        "beyond-head must refuse exit 3: {}",
        beyond.render()
    );
    assert_eq!(text(&beyond, "refusal_id"), "FA-REF-103");

    // Doctrine 8: pinned Auditor token observes seq0 and refuses HEAD without leaking coordinate.
    let token_path = dir.join("auditor.token").display().to_string();
    let (code, issued) = run(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "auditor-wp",
            "--profile",
            "human",
            "--op",
            "read",
            "--known-at-most",
            &seq0_str,
            "--out",
            &token_path,
            "--as",
            "steward",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
        ],
    );
    assert_eq!(code, 0, "{}", issued.render());

    let (code, pinned_ok) = run(
        &book,
        &[
            "--token",
            &token_path,
            "checkpoint",
            "policy-show",
            "--as-known-at",
            &seq0_str,
        ],
    );
    assert_eq!(code, 0, "{}", pinned_ok.render());
    assert_eq!(integer(&pinned_ok, "generation"), 0);
    assert_eq!(
        integer(pinned_ok.get("coordinate").unwrap(), "known_at"),
        seq0
    );

    let (code, pinned_head) = run(
        &book,
        &["--token", &token_path, "checkpoint", "policy-show"],
    );
    assert_eq!(
        code,
        7,
        "pinned token at HEAD must refuse exit 7: {}",
        pinned_head.render()
    );
    assert_eq!(text(&pinned_head, "refusal_id"), "FA-REF-011");
    assert_eq!(pinned_head.get("coordinate"), Some(&Json::Null));
}

// ---- a filed report compared with the books (plan §12.1, fa-r8zg.47)

/// What the facts below refer to: the end of 2026, the end of 2026 for one
/// segment, the year 2026, and US dollars.
const FILED_CONTEXTS: &str = r#"
  <xbrli:context id="end">
    <xbrli:entity><xbrli:identifier scheme="http://www.sec.gov/CIK">0001234567</xbrli:identifier></xbrli:entity>
    <xbrli:period><xbrli:instant>2026-12-31</xbrli:instant></xbrli:period>
  </xbrli:context>
  <xbrli:context id="west">
    <xbrli:entity>
      <xbrli:identifier scheme="http://www.sec.gov/CIK">0001234567</xbrli:identifier>
      <xbrli:segment><xbrldi:explicitMember dimension="us-gaap:StatementBusinessSegmentsAxis">acme:WestMember</xbrldi:explicitMember></xbrli:segment>
    </xbrli:entity>
    <xbrli:period><xbrli:instant>2026-12-31</xbrli:instant></xbrli:period>
  </xbrli:context>
  <xbrli:context id="year">
    <xbrli:entity><xbrli:identifier scheme="http://www.sec.gov/CIK">0001234567</xbrli:identifier></xbrli:entity>
    <xbrli:period><xbrli:startDate>2026-01-01</xbrli:startDate><xbrli:endDate>2026-12-31</xbrli:endDate></xbrli:period>
  </xbrli:context>
  <xbrli:unit id="usd"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>
"#;

const FILED_NAMESPACES: &str = r#"xmlns:xbrli="http://www.xbrl.org/2003/instance" xmlns:xbrldi="http://xbrl.org/2006/xbrldi" xmlns:iso4217="http://www.xbrl.org/2003/iso4217" xmlns:us-gaap="http://fasb.org/us-gaap/2026" xmlns:acme="http://acme.example.com/2026""#;

/// Certify the 2026 balance sheet and income statement as the books stand.
fn certified_year(fixture: &Fixture) -> Vec<String> {
    ["balance-sheet", "income-statement"]
        .iter()
        .map(|kind| {
            let certificate = aging::certify(fixture, &["statement", kind, "--for", "FY2026"]);
            format!("C:{}", text(&certificate, "oid"))
        })
        .collect()
}

/// Keep a filed report in the book and return its oid.
fn filed(fixture: &Fixture, name: &str, contents: &str) -> String {
    let path = write(&fixture.dir, name, contents);
    let document = ok(
        &fixture.book,
        &[
            "document",
            "add",
            &path,
            "--kind",
            "Disclosure",
            "--grade",
            "HumanUpload",
        ],
    );
    text(&document, "oid").to_string()
}

fn tie_out_arguments<'a>(
    document: &'a str,
    map: &'a str,
    against: &'a [String],
    more: &[&'a str],
) -> Vec<&'a str> {
    let mut arguments = vec![
        "procedure",
        "run",
        "tieout.filing",
        "--document",
        document,
        "--map",
        map,
    ];
    for certificate in against {
        arguments.extend(["--against", certificate.as_str()]);
    }
    arguments.extend_from_slice(more);
    arguments
}

/// Compare, log every fact, and return one result per version of the books.
fn tie_out(
    fixture: &Fixture,
    document: &str,
    map: &str,
    against: &[String],
    more: &[&str],
) -> Vec<Json> {
    let line = ok(
        &fixture.book,
        &tie_out_arguments(document, map, against, more),
    );
    assert_eq!(text(&line, "event"), "filing_tieout");
    assert_eq!(text(&line, "document"), document);
    let versions = get(&line, "versions").as_arr().expect("versions").to_vec();
    for version in &versions {
        for fact in get(version, "results").as_arr().expect("results") {
            eprintln!(
                "tieout known_ats={} {}",
                get(version, "known_ats").render(),
                fact.render()
            );
        }
    }
    versions
}

fn filed_fact<'a>(version: &'a Json, concept: &str) -> &'a Json {
    get(version, "results")
        .as_arr()
        .expect("results")
        .iter()
        .find(|fact| text(get(fact, "concept"), "untrusted_content") == concept)
        .unwrap_or_else(|| panic!("{concept} is missing: {}", version.render()))
}

/// One fact's outcome and its three amounts.
fn compared(version: &Json, concept: &str) -> String {
    let fact = filed_fact(version, concept);
    let amount = |key: &str| get(fact, key).as_str().unwrap_or("none").to_string();
    format!(
        "{} filed={} book={} difference={}",
        text(fact, "outcome"),
        amount("filed"),
        amount("book"),
        amount("difference")
    )
}

fn rows_not_filed(version: &Json) -> Vec<&str> {
    get(version, "rows_not_filed")
        .as_arr()
        .expect("rows_not_filed")
        .iter()
        .map(|row| text(row, "row"))
        .collect()
}

/// Let `fa-verify` recompute a tie-out certificate, which holds the filing,
/// without the book.
fn recompute_offline(certificate: &str, more: &[&str]) -> fa_verify::cli::Output {
    let arguments: Vec<String> = ["filing-tieout", certificate, "--json"]
        .iter()
        .chain(more)
        .map(ToString::to_string)
        .collect();
    fa_verify::cli::run(&arguments, &|file| std::fs::read(file))
}

/// The number of the line of `contents` that holds `mark`, counted from 1.
fn line_of(contents: &str, mark: &str) -> i128 {
    let index = contents
        .lines()
        .position(|line| line.contains(mark))
        .unwrap_or_else(|| panic!("{mark} is not in the filing"));
    index as i128 + 1
}

/// Every filed fact gets one outcome, and every certified line the filing
/// leaves out is listed, so nothing on either side goes unnoticed.
#[test]
fn filing_tieout_reports_agree_differ_and_missing_in_both_directions() {
    let fixture = Fixture::new();
    let evidence = fixture.chart_and_evidence();
    fixture.post("filed-sale", "2026-03-10", "1250.00", &evidence);
    let against = certified_year(&fixture);
    let report = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<xbrli:xbrl {FILED_NAMESPACES}>{FILED_CONTEXTS}
  <us-gaap:Assets contextRef="end" unitRef="usd" decimals="2">1250.00</us-gaap:Assets>
  <us-gaap:Assets contextRef="west" unitRef="usd" decimals="2">700.00</us-gaap:Assets>
  <us-gaap:Revenues contextRef="year" unitRef="usd" decimals="2">1200.00</us-gaap:Revenues>
  <us-gaap:OperatingIncomeLoss contextRef="year" unitRef="usd" decimals="INF">1250</us-gaap:OperatingIncomeLoss>
  <us-gaap:Goodwill contextRef="end" unitRef="usd" decimals="0">40</us-gaap:Goodwill>
  <acme:Backlog contextRef="end" unitRef="usd" decimals="0">900</acme:Backlog>
  <acme:Headroom contextRef="end" unitRef="usd" decimals="0">about 5</acme:Headroom>
</xbrli:xbrl>
"#
    );
    let document = filed(&fixture, "annual-report.xml", &report);
    let map = write(
        &fixture.dir,
        "mapping.json",
        r#"{"facts":[
            {"concept":"us-gaap:Assets","row":"balance-sheet/assets"},
            {"concept":"us-gaap:Revenues","row":"income-statement/revenue"},
            {"concept":"us-gaap:OperatingIncomeLoss","sum":[
                {"row":"income-statement/revenue"},
                {"row":"income-statement/expense","negate":true}]},
            {"concept":"us-gaap:Goodwill","row":"balance-sheet/goodwill"}
        ]}"#,
    );
    let head = fixture.head();
    let versions = tie_out(&fixture, &document, &map, &against, &[]);
    let [version] = versions.as_slice() else {
        panic!("one version of the books: {versions:?}");
    };
    assert_eq!(get(version, "compared_facts_agree"), &Json::Bool(false));
    for (key, expected) in [
        ("facts", 6),
        ("mapped", 4),
        ("agrees", 2),
        ("agrees_after_rounding", 0),
        ("differs", 1),
        ("no_certified_row", 1),
        ("not_mapped", 2),
    ] {
        assert_eq!(integer(version, key), expected, "{key}");
    }
    assert_eq!(
        compared(version, "us-gaap:Assets"),
        "agrees filed=1250.00 book=1250.00 difference=none"
    );
    assert_eq!(
        compared(version, "us-gaap:OperatingIncomeLoss"),
        "agrees filed=1250 book=1250.00 difference=none"
    );
    assert_eq!(
        compared(version, "us-gaap:Revenues"),
        "differs filed=1200.00 book=1250.00 difference=-50.00"
    );
    let revenue = filed_fact(version, "us-gaap:Revenues");
    assert_eq!(text(revenue, "period"), "2026-01-01..2026-12-31");
    assert_eq!(
        integer(revenue, "line"),
        line_of(&report, "<us-gaap:Revenues")
    );
    assert_eq!(
        compared(version, "acme:Backlog"),
        "not_mapped filed=900 book=none difference=none"
    );
    // The segment's assets are another fact than the company's, so the rule
    // for the company does not silently cover them.
    let segment = get(version, "results")
        .as_arr()
        .unwrap()
        .iter()
        .find(|fact| text(get(fact, "context"), "untrusted_content") == "west")
        .expect("the segment's fact");
    assert_eq!(text(segment, "outcome"), "not_mapped");
    let goodwill = filed_fact(version, "us-gaap:Goodwill");
    assert_eq!(text(goodwill, "outcome"), "no_certified_row");
    assert_eq!(
        get(goodwill, "missing_rows"),
        &Json::Arr(vec![json::s("balance-sheet/goodwill")])
    );
    let unreadable = get(version, "unreadable").as_arr().unwrap();
    assert_eq!(unreadable.len(), 1, "{unreadable:?}");
    assert_eq!(
        text(get(&unreadable[0], "concept"), "untrusted_content"),
        "acme:Headroom"
    );
    assert_eq!(
        integer(&unreadable[0], "line"),
        line_of(&report, "<acme:Headroom")
    );
    assert_eq!(
        rows_not_filed(version),
        [
            "balance-sheet/liabilities",
            "balance-sheet/equity",
            "balance-sheet/unclosed_revenue",
            "balance-sheet/unclosed_expense",
            "balance-sheet/unclosed_earnings",
            "balance-sheet/total_equity",
            "balance-sheet/liabilities_and_equity",
            "balance-sheet/balance_check",
            "income-statement/net_income",
        ]
    );
    assert_eq!(fixture.head(), head, "a comparison writes nothing");

    let printed = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(&fixture.book)
        .args(tie_out_arguments(&document, &map, &against, &[]))
        .env_remove("FA_BOOK")
        .output()
        .expect("print the comparison");
    assert!(printed.status.success(), "{printed:?}");
    let printed = String::from_utf8(printed.stdout).unwrap();
    for part in [
        "concept=us-gaap:Revenues context=year unit=USD filed=1200.00 book=1250.00",
        "unreadable concept=acme:Headroom",
        "not filed: balance-sheet/total_equity 2026-12-31 1250.00 USD",
        "2 agree, 0 agree after the filing's own rounding, 1 differ, 1 without a certified row, 2 not mapped, 1 unreadable; 9 certified row(s) not in the filing",
    ] {
        assert!(printed.contains(part), "{part} is missing from:\n{printed}");
    }

    // What cannot be compared is refused with the way out, before any result.
    for (arguments, expected) in [
        (
            tie_out_arguments(&document, &map, &[], &[]),
            "needs the certified statements",
        ),
        (
            tie_out_arguments(&document, &map, &against, &["--against", &against[0]]),
            "is named twice",
        ),
        (
            tie_out_arguments(
                &document,
                &map,
                &against,
                &["--effective-through", "2026-12-31"],
            ),
            "--effective-through does not apply",
        ),
        (
            vec!["procedure", "run", "jet.weekend", "--map", &map],
            "--map applies to `procedure run tieout.filing`",
        ),
    ] {
        let (code, refusal) = run(&fixture.book, &arguments);
        assert_eq!(code, 2, "{arguments:?}: {}", refusal.render());
        assert!(
            text(&refusal, "message").contains(expected),
            "{}",
            refusal.render()
        );
        assert!(get(&refusal, "fix").as_str().is_some());
    }
}

/// A report exported from the books agrees with them. One changed digit, one
/// dropped line and one swapped period are each found and named, and after a
/// closed month is restated the report still agrees with the books it was
/// drawn from and differs from the restated ones.
#[test]
fn a_changed_filing_fact_is_found_and_named() {
    let fixture = Fixture::new();
    let evidence = fixture.chart_and_evidence();
    let sale = fixture.post("filed-sale", "2026-03-10", "1250.00", &evidence);
    let before = certified_year(&fixture);
    let path = fixture.dir.join("exported.xbrl").display().to_string();
    ok(
        &fixture.book,
        &["export", "xbrl", "--as-of", "2026-12-31", "--out", &path],
    );
    let exported = std::fs::read_to_string(&path).expect("the exported report");
    ok(
        &fixture.book,
        &[
            "period",
            "close",
            "FY2026-P03",
            "--reason",
            "Scheduled",
            "--as",
            "controller",
            "--yes",
        ],
    );
    let map = write(
        &fixture.dir,
        "mapping.json",
        r#"{"facts":[
            {"concept":"us-gaap:Assets","row":"balance-sheet/assets"},
            {"concept":"us-gaap:Revenues","row":"income-statement/revenue"},
            {"concept":"us-gaap:NetIncomeLoss","row":"income-statement/net_income"}
        ]}"#,
    );

    let original = filed(&fixture, "as-exported.xml", &exported);
    let versions = tie_out(&fixture, &original, &map, &before, &[]);
    assert_eq!(versions.len(), 1);
    assert_eq!(
        get(&versions[0], "compared_facts_agree"),
        &Json::Bool(true),
        "{}",
        versions[0].render()
    );
    assert_eq!(integer(&versions[0], "agrees"), 3);

    let changed = exported.replace(">1250.00</us-gaap:Revenues>", ">1350.00</us-gaap:Revenues>");
    assert_ne!(changed, exported);
    let document = filed(&fixture, "one-digit-changed.xml", &changed);
    let versions = tie_out(&fixture, &document, &map, &before, &[]);
    assert_eq!(integer(&versions[0], "differs"), 1);
    assert_eq!(integer(&versions[0], "agrees"), 2);
    assert_eq!(
        compared(&versions[0], "us-gaap:Revenues"),
        "differs filed=1350.00 book=1250.00 difference=100.00"
    );
    assert_eq!(
        integer(filed_fact(&versions[0], "us-gaap:Revenues"), "line"),
        line_of(&changed, "<us-gaap:Revenues")
    );

    let mangled: String = exported
        .lines()
        .filter(|line| !line.contains("<us-gaap:Assets "))
        .map(|line| {
            let line = if line.contains("<us-gaap:Revenues ") {
                line.replace("ctx_duration_current", "ctx_current")
            } else {
                line.to_string()
            };
            line + "\n"
        })
        .collect();
    let document = filed(&fixture, "line-dropped-period-swapped.xml", &mangled);
    let versions = tie_out(&fixture, &document, &map, &before, &[]);
    assert!(
        rows_not_filed(&versions[0]).contains(&"balance-sheet/assets"),
        "{}",
        versions[0].render()
    );
    let swapped = filed_fact(&versions[0], "us-gaap:Revenues");
    assert_eq!(text(swapped, "outcome"), "no_certified_row");
    assert_eq!(text(swapped, "period"), "2026-12-31");
    assert_eq!(
        get(swapped, "missing_rows"),
        &Json::Arr(vec![json::s("income-statement/revenue")])
    );

    // The certificate holds the filing and recomputes without the book.
    let certificate = fixture.dir.join("tieout.cert").display().to_string();
    let versions = tie_out(
        &fixture,
        &original,
        &map,
        &before,
        &["--certify", "--certificate-out", &certificate],
    );
    let kept = std::fs::read(&certificate).expect("the tie-out certificate");
    assert_eq!(unhex(text(&versions[0], "certificate_bytes")), kept);
    let digest = text(&versions[0], "certificate_digest");
    let verified = recompute_offline(
        &certificate,
        &["--expect", digest, "--require-filing-bytes"],
    );
    assert_eq!(verified.exit, 0, "{}\n{}", verified.stdout, verified.stderr);
    let other_report = write(&fixture.dir, "other-report.xml", &changed);
    let refused = recompute_offline(&certificate, &["--filing", &other_report]);
    assert_eq!(refused.exit, 8, "{}\n{}", refused.stdout, refused.stderr);
    let mut forged = kept;
    let at = forged
        .windows(15)
        .position(|bytes| bytes == b">1250.00</us-ga")
        .expect("the filing is in the certificate");
    forged[at + 1] = b'9';
    let forged_path = fixture.dir.join("forged.cert");
    std::fs::write(&forged_path, forged).unwrap();
    let refused = recompute_offline(&forged_path.display().to_string(), &[]);
    assert_eq!(refused.exit, 8, "{}\n{}", refused.stdout, refused.stderr);

    restate_the_sale(&fixture, text(&sale, "vid"));
    let mut both = certified_year(&fixture);
    both.extend(before);
    let versions = tie_out(&fixture, &original, &map, &both, &[]);
    let [as_filed, restated] = versions.as_slice() else {
        panic!("two versions of the books: {versions:?}");
    };
    assert_eq!(get(as_filed, "compared_facts_agree"), &Json::Bool(true));
    assert_eq!(get(restated, "compared_facts_agree"), &Json::Bool(false));
    assert_eq!(
        compared(restated, "us-gaap:Assets"),
        "differs filed=1250.00 book=1350.00 difference=-100.00"
    );
    let unwritten = fixture.dir.join("two-versions.cert").display().to_string();
    let (code, refusal) = run(
        &fixture.book,
        &tie_out_arguments(&original, &map, &both, &["--certificate-out", &unwritten]),
    );
    assert_eq!(code, 2, "{}", refusal.render());
    assert!(
        both.iter()
            .all(|certificate| text(&refusal, "fix").contains(certificate.as_str())),
        "the way out names each version's certificates: {}",
        refusal.render()
    );
    assert!(!Path::new(&unwritten).exists());
}

/// Correct the closed month's sale from 1,250.00 to 1,350.00 through a
/// restatement case with two approvals.
fn restate_the_sale(fixture: &Fixture, sale: &str) {
    let book = &fixture.book;
    let slip = write(
        &fixture.dir,
        "deposit-slip.txt",
        "The deposit slip of 10 March shows 1,350.00, not 1,250.00.",
    );
    let slip = ok(
        book,
        &[
            "document",
            "add",
            &slip,
            "--kind",
            "BankStatement",
            "--grade",
            "HumanUpload",
        ],
    );
    ok(
        book,
        &[
            "case",
            "open",
            "--kind",
            "Restatement",
            "--periods",
            "FY2026-P03",
            "--determined-on",
            "2026-06-01",
            "--authority",
            text(&slip, "oid"),
        ],
    );
    ok(
        book,
        &["scenario", "fork", "restate-march", "--as", "analyst"],
    );
    let intent = write(
        &fixture.dir,
        "restate-march.json",
        &format!(
            r#"{{"class":"Restatement","restates":"{sale}","reason":"WrongAmount","idempotency_key":"restate-march","legs":[{{"side":"debit","account":"1000","amount":"100.00 USD"}},{{"side":"credit","account":"4000","amount":"100.00 USD"}}]}}"#
        ),
    );
    ok(
        book,
        &[
            "scenario",
            "run",
            "restate-march",
            "--as",
            "analyst",
            "--grant",
            "restate",
            "--intent",
            &intent,
        ],
    );
    let rehearsed = fixture.dir.join("restate-march.cert").display().to_string();
    aging::certify(
        fixture,
        &[
            "scenario",
            "diff",
            "restate-march",
            "--period",
            "FY2026-P03",
            "--certificate-out",
            &rehearsed,
        ],
    );
    ok(
        book,
        &["case", "rehearse", "1", "--certificate", &rehearsed],
    );
    let proposal = ok(book, &["case", "approve", "1", "--dry-run"]);
    let mut approve = vec!["case".to_string(), "approve".into(), "1".into()];
    for who in ["controller", "partner"] {
        let approval = ok(
            book,
            &[
                "approve",
                "--proposal",
                text(&proposal, "digest"),
                "--as",
                who,
                "--sign-key",
                &signing_key(book, who),
            ],
        );
        let approval = text(&approval, "approval_vid").to_string();
        approve.extend(["--approval".into(), approval]);
    }
    let approve: Vec<&str> = approve.iter().map(String::as_str).collect();
    ok(book, &approve);
    ok(book, &["case", "post", "1"]);
}

/// Only the rounding a fact itself states is allowed for: no number in the
/// request or the program widens it.
#[test]
fn filing_tieout_uses_the_filings_own_rounding_and_no_tolerance() {
    let fixture = Fixture::new();
    let evidence = fixture.chart_and_evidence();
    fixture.post("filed-sale", "2026-03-10", "1234567.89", &evidence);
    let against = certified_year(&fixture);
    let facts = [
        ("acme:Thousands", r#"decimals="-3" scale="3""#, "1,235"),
        ("acme:WrongThousand", r#"decimals="-3" scale="3""#, "1,234"),
        ("acme:Millions", r#"decimals="-6" scale="6""#, "1"),
        ("acme:Cents", r#"decimals="2""#, "1,234,567.89"),
        ("acme:OneCentOff", r#"decimals="2""#, "1,234,567.88"),
        (
            "acme:ClaimsExactness",
            r#"decimals="INF" scale="3""#,
            "1,235",
        ),
        ("acme:Negative", r#"decimals="2" sign="-""#, "1,234,567.89"),
    ];
    let cells: String = facts
        .iter()
        .map(|(concept, attributes, value)| {
            format!(
                "  <p><ix:nonFraction name=\"{concept}\" contextRef=\"end\" unitRef=\"usd\" {attributes} format=\"ixt:numdotdecimal\">{value}</ix:nonFraction></p>\n"
            )
        })
        .collect();
    let page = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:ix="http://www.xbrl.org/2013/inlineXBRL" {FILED_NAMESPACES}>
<head><title>Annual report</title></head>
<body>
  <ix:header><ix:resources>{FILED_CONTEXTS}</ix:resources></ix:header>
{cells}</body>
</html>
"#
    );
    let document = filed(&fixture, "annual-report.xhtml", &page);
    let rules: Vec<String> = facts
        .iter()
        .map(|(concept, ..)| {
            format!(
                r#"{{"concept":"{concept}","row":"balance-sheet/assets","negate":{}}}"#,
                *concept == "acme:Negative"
            )
        })
        .collect();
    let map = write(
        &fixture.dir,
        "mapping.json",
        &format!(r#"{{"facts":[{}]}}"#, rules.join(",")),
    );
    let versions = tie_out(&fixture, &document, &map, &against, &[]);
    for (concept, expected) in [
        (
            "acme:Thousands",
            "agrees_after_stated_rounding filed=1235000 book=1234567.89 difference=432.11",
        ),
        (
            "acme:WrongThousand",
            "differs filed=1234000 book=1234567.89 difference=-567.89",
        ),
        (
            "acme:Millions",
            "agrees_after_stated_rounding filed=1000000 book=1234567.89 difference=-234567.89",
        ),
        (
            "acme:Cents",
            "agrees filed=1234567.89 book=1234567.89 difference=none",
        ),
        (
            "acme:OneCentOff",
            "differs filed=1234567.88 book=1234567.89 difference=-0.01",
        ),
        (
            "acme:ClaimsExactness",
            "differs filed=1235000 book=1234567.89 difference=432.11",
        ),
        (
            "acme:Negative",
            "agrees filed=-1234567.89 book=-1234567.89 difference=none",
        ),
    ] {
        assert_eq!(compared(&versions[0], concept), expected, "{concept}");
    }
    let (code, refusal) = run(
        &fixture.book,
        &tie_out_arguments(&document, &map, &against, &["--tolerance", "1"]),
    );
    assert_eq!(code, 2, "{}", refusal.render());

    // The same law holds for a table whose columns the mapping declares.
    let table = filed(
        &fixture,
        "schedule.csv",
        "Line;As of;Currency;Amount;Places\nTotal assets;2026-12-31;USD;1235000;-3\nTotal liabilities;2026-12-31;USD;0.01;\nTotal equity;2026-12-31\n",
    );
    let map = write(
        &fixture.dir,
        "table-mapping.json",
        r#"{"facts":[
            {"concept":"Total assets","row":"balance-sheet/assets"},
            {"concept":"Total liabilities","row":"balance-sheet/liabilities"}],
           "csv":{"delimiter":";","header":true,"concept":1,"period":2,"unit":3,"value":4,"decimals":5}}"#,
    );
    let certificate = fixture.dir.join("schedule.cert").display().to_string();
    let versions = tie_out(
        &fixture,
        &table,
        &map,
        &against,
        &["--certificate-out", &certificate],
    );
    let verified = recompute_offline(&certificate, &["--require-filing-bytes"]);
    assert_eq!(verified.exit, 0, "{}\n{}", verified.stdout, verified.stderr);
    assert_eq!(
        compared(&versions[0], "Total assets"),
        "agrees_after_stated_rounding filed=1235000 book=1234567.89 difference=432.11"
    );
    assert_eq!(
        compared(&versions[0], "Total liabilities"),
        "differs filed=0.01 book=0.00 difference=0.01"
    );
    // A row that ends early is reported with the column number the mapping
    // uses, counted from 1.
    let [short] = get(&versions[0], "unreadable").as_arr().unwrap() else {
        panic!("one unreadable row: {}", versions[0].render());
    };
    assert_eq!(integer(short, "line"), 4);
    assert_eq!(
        text(get(short, "reason"), "untrusted_content"),
        "CSV row is missing value column 4"
    );
}

/// An annual report as companies file it: facts inside text blocks and inside
/// each other, footnote marks, amounts in words and with decimal commas, one
/// amount at two roundings. What cannot be read is named, and `fa-verify`
/// finds the very same facts in the page.
#[test]
fn a_report_marked_up_like_a_real_one_ties_out_and_verifies_offline() {
    let fixture = Fixture::new();
    let evidence = fixture.chart_and_evidence();
    fixture.post("filed-sale", "2026-03-10", "1250000.00", &evidence);
    let against = certified_year(&fixture);
    let page = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:ix="http://www.xbrl.org/2013/inlineXBRL" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" {FILED_NAMESPACES}>
<head><title>Annual report &#8212; 2026</title></head>
<body>
<div style="display:none"><ix:header>
<ix:hidden><ix:nonNumeric name="dei:EntityRegistrantName" contextRef="year">Acme &amp; Sons</ix:nonNumeric></ix:hidden>
<ix:resources>{FILED_CONTEXTS}</ix:resources></ix:header></div>
<!-- <ix:nonFraction name="acme:Draft" contextRef="end" unitRef="usd" decimals="0">1</ix:nonFraction> -->
<ix:nonNumeric name="acme:Discussion" contextRef="year" escape="true" continuedAt="more"><p title="a > b">Revenue was
$<ix:nonFraction name="us-gaap:Revenues" contextRef="year" unitRef="usd" decimals="-5" scale="6" format="ixt:num-dot-decimal">1.3</ix:nonFraction>&#160;million.</p></ix:nonNumeric>
<ix:continuation id="more"><p>Our filing fee was <ix:nonFraction name="acme:FilingFee" contextRef="year" unitRef="usd" decimals="0" format="ixt-sec:numwordsen">Twenty-five</ix:nonFraction> dollars.</p></ix:continuation>
<table>
<tr><td>Revenue</td><td>$<ix:nonFraction name="us-gaap:Revenues" contextRef="year" unitRef="usd" decimals="-3" scale="3" format="ixt:num-dot-decimal"><span>1,250</span><ix:exclude><sup>(1)</sup></ix:exclude></ix:nonFraction></td></tr>
<tr><td>Assets</td><td><ix:nonFraction name="us-gaap:Assets" contextRef="end" unitRef="usd" decimals="2" format="ixt:num-comma-decimal">1.250.000,00</ix:nonFraction></td></tr>
<tr><td>Liabilities</td><td><ix:nonFraction name="us-gaap:Liabilities" contextRef="end" unitRef="usd" decimals="-3" scale="3" format="ixt:fixed-zero">&#8212;</ix:nonFraction></td></tr>
<tr><td>Equity</td><td><ix:nonFraction name="us-gaap:StockholdersEquity" contextRef="end" unitRef="usd" decimals="0"><ix:nonFraction name="acme:RetainedEarnings" contextRef="end" unitRef="usd" decimals="0">1,250,000</ix:nonFraction></ix:nonFraction></td></tr>
<tr><td>Goodwill</td><td><ix:nonFraction name="us-gaap:Goodwill" contextRef="end" unitRef="usd" xsi:nil="true"/></td></tr>
<tr><td>Backlog</td><td><ix:nonFraction name="acme:Backlog" contextRef="end" unitRef="usd" decimals="-3" scale="3">900</ix:nonFraction></td></tr>
<tr><td>Backlog</td><td><ix:nonFraction name="acme:Backlog" contextRef="end" unitRef="usd" decimals="-3" scale="3">905</ix:nonFraction></td></tr>
<tr><td>Headroom</td><td><ix:nonFraction name="acme:Headroom" contextRef="end" unitRef="usd" decimals="0" format="ixt:num-wan">5</ix:nonFraction></td></tr>
<tr><td>Our share</td><td><ix:fraction name="acme:Share" contextRef="end" unitRef="usd"><ix:numerator>1</ix:numerator>/<ix:denominator>3</ix:denominator></ix:fraction></td></tr>
</table>
</body>
</html>
"#
    );
    let document = filed(&fixture, "annual-report.htm", &page);
    let map = write(
        &fixture.dir,
        "mapping.json",
        r#"{"facts":[
            {"concept":"us-gaap:Revenues","row":"income-statement/revenue"},
            {"concept":"us-gaap:Assets","row":"balance-sheet/assets"},
            {"concept":"us-gaap:Liabilities","row":"balance-sheet/liabilities"},
            {"concept":"us-gaap:StockholdersEquity","row":"balance-sheet/total_equity"},
            {"concept":"us-gaap:Goodwill","row":"balance-sheet/goodwill"}
        ]}"#,
    );
    let certificate = fixture.dir.join("annual.cert").display().to_string();
    let versions = tie_out(
        &fixture,
        &document,
        &map,
        &against,
        &["--certificate-out", &certificate],
    );
    let [version] = versions.as_slice() else {
        panic!("one version of the books: {versions:?}");
    };
    let read: Vec<String> = get(version, "results")
        .as_arr()
        .expect("results")
        .iter()
        .map(|fact| {
            format!(
                "{} {} {}",
                text(get(fact, "concept"), "untrusted_content"),
                get(fact, "filed").as_str().unwrap_or("-"),
                text(fact, "outcome")
            )
        })
        .collect();
    assert_eq!(
        read,
        [
            "dei:EntityRegistrantName - non_numeric",
            "us-gaap:Revenues 1300000 agrees_after_stated_rounding",
            "acme:Discussion - non_numeric",
            "acme:FilingFee 25 not_mapped",
            "us-gaap:Revenues 1250000 agrees",
            "us-gaap:Assets 1250000.00 agrees",
            "us-gaap:Liabilities 0 agrees",
            "acme:RetainedEarnings 1250000 not_mapped",
            "us-gaap:StockholdersEquity 1250000 agrees",
            "us-gaap:Goodwill - nil_fact",
            "acme:Backlog 900000 not_mapped",
            "acme:Backlog 905000 not_mapped",
        ]
    );
    let unreadable: Vec<(&str, i128)> = get(version, "unreadable")
        .as_arr()
        .expect("unreadable")
        .iter()
        .map(|fact| {
            let concept = text(get(fact, "concept"), "untrusted_content");
            (concept, integer(fact, "line"))
        })
        .collect();
    assert_eq!(
        unreadable,
        [
            ("acme:Headroom", line_of(&page, "acme:Headroom")),
            ("acme:Share", line_of(&page, "acme:Share")),
        ]
    );
    // Revenue at two roundings is one number; the backlog is stated twice to
    // the thousand and differs.
    let [backlog] = get(version, "conflicts").as_arr().unwrap() else {
        panic!("one conflict: {}", version.render());
    };
    assert_eq!(
        (text(backlog, "first"), text(backlog, "second")),
        ("900000", "905000")
    );
    assert_eq!(get(version, "compared_facts_agree"), &Json::Bool(false));

    let verified = recompute_offline(&certificate, &["--require-filing-bytes"]);
    assert_eq!(verified.exit, 0, "{}\n{}", verified.stdout, verified.stderr);
    for part in [
        "\"format\":\"inline_xbrl\"",
        "\"filing_bytes_checked\":true",
        "\"agrees\":4",
        "\"agrees_after_rounding\":1",
        "\"unreadable_facts\":2",
        "\"conflicting_repeats\":1",
    ] {
        assert!(
            verified.stdout.contains(part),
            "{part}: {}",
            verified.stdout
        );
    }
}

/// `fa replace` stores the correction under the identity its target gives
/// it, and the offline verifier names it the same way. A procedure and a
/// trace that hold the correction therefore leave the book, though no later
/// entry refers to it (fa-trhi).
#[test]
fn a_replaced_entry_does_not_keep_a_procedure_or_a_trace_inside_the_book() {
    let case = entry_kinds::Case::new();
    let before = case.fixture.head();
    let wrong = case.post("wrong-amount", "4000", "1999.00", &[]);
    let replacement = case.replace(&wrong, "4000", "2000.00");
    let trace = case.trace("trace", before, &[]);
    let traced: Vec<String> = entry_kinds::entries(&trace)
        .iter()
        .filter(|entry| text(entry, "class") == "Replacement")
        .map(|entry| text(entry, "vid").to_string())
        .collect();
    assert_eq!(
        traced,
        std::slice::from_ref(&replacement),
        "{}",
        trace.render()
    );
    let run = case.certify("procedure", &["procedure", "run", "jet.round_amounts"]);
    let cited: std::collections::BTreeSet<&str> = get(&run, "findings")
        .as_arr()
        .unwrap()
        .iter()
        .flat_map(|finding| get(finding, "cites").as_arr().unwrap())
        .filter_map(|cite| match cite.get("entry") {
            Some(Json::Str(entry)) => Some(entry.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        cited,
        std::collections::BTreeSet::from([replacement.as_str()]),
        "the round correction is the one finding: {}",
        run.render()
    );
    let (state, key) = case.checkpointed();
    for name in ["trace", "procedure"] {
        let (exit, output) = case.verify_offline(name, &state, &key);
        assert_eq!(exit, 0, "{name}: {output}");
        assert!(
            output.contains(r#""verdict":"verified""#),
            "{name}: {output}"
        );
    }
}
