//! Persisted migration runs through the public facade and the actual fa CLI.
//! Setup posts through the kernel and obtains real approvals. Export must
//! prove the same balance as the literal register fold without writing.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa::book::{Book, BookKeys, Entropy};
use fa::{ProofKind, ProofRequest};
use fa_cli::json::{self, Json};
use fa_journal::migration::kind;
use fa_journal::{
    AccountSpec, BookSpec, Document, PostRequest, RunBody, RunControlRequest, RunMode,
    TrialBalanceLine, UnitPolicy, open_proposal,
};
use fa_model::{
    ApprovalRef, EntryClass, EntryOrigin, EntryPayload, EvidenceRef, Id128, LegPayload, Oid,
    PeriodRef, account_vid,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_notary::StoredState;
use fa_policy::Capability;
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fa_verify::{Balance, Checkpoint};
use fgdb_types::VId;

#[path = "../../fa/tests/support/signed_approval.rs"]
mod signed_approval;
use signed_approval::ApproveWithKey;

const BOOK_ID: Id128 = Id128([0x62; 16]);
const PREPARER: VId = VId(7);
const OPENING: &str = "FY2026-OPEN";

fn day() -> DateDay {
    DateDay::from_ymd(2026, 1, 1).unwrap()
}

fn capability(ops: &[&str]) -> Capability {
    Capability::embedded(PREPARER, ops).unwrap()
}

fn book_head(book: &Book) -> fgdb_types::CommitSeq {
    book.head(&fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap())
        .unwrap()
        .unwrap()
}

fn directory() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let index = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fa-migration-proof-cli-{}-{index}",
            std::process::id()
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create retained fixture {}: {error}", path.display()),
        }
    }
}

struct Fixture {
    path: PathBuf,
    unit: UnitId,
    evidence: EvidenceRef,
}

impl Fixture {
    fn new() -> Self {
        Self::in_unit("USD")
    }

    fn in_unit(code: &str) -> Self {
        let path = directory().join("book");
        let keys = BookKeys::for_development(91);
        let units = UnitRegistry::embedded().unwrap();
        let usd = units.lookup("USD").unwrap();
        let unit = units.lookup(code).unwrap();
        let mut book = Book::create_dir(
            &path,
            keys.clone(),
            BookSpec {
                book_id: BOOK_ID,
                name: "Migration proof integration".into(),
                base_unit: usd,
                calendar: FiscalCalendar::monthly("cal", 1, 1).unwrap(),
                time_zone_policy: None,
                entities: Vec::new(),
                opening_date: None,
            },
            Entropy::deterministic(91),
        )
        .unwrap();
        keys.save(&path.join("book.keys")).unwrap();
        let accounts: Vec<_> = [("1000", 1, 0), ("2000", 2, 1), ("3000", 3, 1)]
            .into_iter()
            .map(|(code, account_type, normal_balance)| AccountSpec {
                code: code.into(),
                name: code.into(),
                account_type,
                normal_balance,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(unit),
                parent_code: None,
                limit: None,
            })
            .collect();
        book.install_chart(
            &accounts,
            PREPARER,
            day(),
            b"chart",
            &fa_journal::Capability::embedded(PREPARER, &["schema_change"]).unwrap(),
        )
        .unwrap()
        .unwrap();
        book.create_periods(
            2026,
            fgdb_types::VId(1),
            &Capability::embedded(fgdb_types::VId(1), &["schema_change"]).unwrap(),
        )
        .unwrap()
        .unwrap();
        for (index, transition) in [
            PeriodTransition::Open,
            PeriodTransition::SoftClose,
            PeriodTransition::Close,
        ]
        .into_iter()
        .enumerate()
        {
            book.transition_period(
                OPENING,
                transition,
                PREPARER,
                1,
                format!("opening-{index}").as_bytes(),
                &capability(&["close"]),
            )
            .unwrap()
            .unwrap();
        }
        let lock = book
            .plan_transition(
                &capability(&["close"]),
                OPENING,
                PeriodTransition::Lock,
                PREPARER,
                1,
                b"lock-opening",
            )
            .unwrap()
            .unwrap();
        let digest = book.plan_digest(&lock).unwrap().unwrap();
        let approval = book
            .approve_with_key(Capability::embedded(VId(8), &["approve"]).unwrap(), digest)
            .unwrap()
            .unwrap()
            .approval();
        book.transition_planned(
            &lock,
            PeriodTransition::Lock,
            &capability(&["close"]),
            &[approval],
        )
        .unwrap()
        .unwrap();
        let source = Document {
            book_id: BOOK_ID,
            kind: 18,
            mime: "text/csv".into(),
            grade: 3,
            retrieved_by: PREPARER,
            bytes: format!("account,unit,net\n1000,{code},5000\n3000,{code},-5000\n").into_bytes(),
        };
        book.add_document(&source).unwrap().unwrap();
        Self {
            path,
            unit,
            evidence: source.evidence_ref(1),
        }
    }

    fn open(&self) -> Book {
        Book::open_dir(
            &self.path,
            BookKeys::load(&self.path.join("book.keys")).unwrap(),
            Entropy::deterministic(93),
        )
        .unwrap()
    }

    fn checkpoint(book: &mut Book) -> StoredState {
        book.checkpoint(PREPARER, &capability(&["witness"]))
            .unwrap()
            .unwrap()
            .stored
    }

    fn stage(&self, book: &mut Book) -> VId {
        let body = RunBody {
            book_id: BOOK_ID,
            run_key: "legacy-opening".into(),
            source_system: "legacy".into(),
            mode: RunMode::OpeningOnly,
            trial_balance: self.evidence.document_oid,
            opening_date: day(),
            lines: [("1000", 5_000), ("3000", -5_000)]
                .into_iter()
                .map(|(account, mantissa)| TrialBalanceLine {
                    account_code: account.into(),
                    unit: self.unit,
                    mantissa,
                })
                .collect(),
            periods: Vec::new(),
            detail_base: Vec::new(),
            sole_opening_source: false,
        };
        let proposal = open_proposal(
            book.context(),
            PREPARER,
            &body,
            vec![self.evidence],
            b"open-run",
            book.seal_text("Open migration").unwrap(),
        )
        .unwrap();
        book.open_migration_run(
            &body,
            RunControlRequest {
                proposal,
                capability: capability(&["post", "migrate"]),
                approvals: Vec::new(),
            },
        )
        .unwrap()
        .unwrap();
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(BOOK_ID, "1000"),
                Amount::new(self.unit, 5_000),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(BOOK_ID, "3000"),
                Amount::new(self.unit, 5_000),
            ),
        ];
        let proposal = EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id: BOOK_ID,
            branch_id: Id128::TRUNK,
            class: EntryClass::MIGRATION,
            effective_date: day(),
            document_date: None,
            description: book.seal_text("Opening chunk").unwrap(),
            effective_period: Some(PeriodRef {
                calendar: "cal".into(),
                code: OPENING.into(),
            }),
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: b"opening-chunk".to_vec(),
            origin: EntryOrigin::Migration {
                run_ref: body.vid(),
                source_system: body.source_system.clone(),
                source_id: book.seal_text("legacy-JE-1").unwrap(),
                source_recorded_at_ns: Some(42),
                source_entered_by: None,
                source_approved_by: None,
                batch_oid: Oid([5; 32]),
            },
            principal_ref: PREPARER,
            session_ref: None,
            evidence: vec![self.evidence],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let approvals = approve(book, &proposal);
        book.post(PostRequest {
            proposal,
            approvals,
            plan_certificate: None,
            capability: capability(&["post", "migrate"]),
        })
        .unwrap()
        .unwrap();
        body.vid()
    }

    fn terminal(book: &mut Book, run: VId, transition: u8) {
        let mig_cap = Capability::embedded(PREPARER, &["read", "migrate"]).unwrap();
        let proposal = book
            .plan_migration_transition(
                &mig_cap,
                run,
                transition,
                PREPARER,
                b"finish-run",
                book.seal_text("Finish migration").unwrap(),
            )
            .unwrap()
            .unwrap();
        let approvals = if transition == kind::FINALIZE {
            approve(book, &proposal)
        } else {
            Vec::new()
        };
        book.transition_migration_run(RunControlRequest {
            proposal,
            capability: capability(&["post", "migrate"]),
            approvals,
        })
        .unwrap()
        .unwrap();
    }

    fn export(&self, state: &StoredState, account: &str, cutoff: Option<&str>) -> Vec<u8> {
        let state_oid = fa_verify::blake3::hex(&state.oid.0);
        let units = UnitRegistry::embedded().unwrap();
        let unit = &units.get(self.unit).unwrap().code;
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fa"));
        cmd.arg("--book").arg(&self.path).args([
            "proof",
            "balance",
            "--state",
            &state_oid,
            "--account",
            account,
            "--unit",
            unit,
            "--json",
        ]);
        if let Some(day) = cutoff {
            cmd.args(["--as-of", day]);
        }
        let output = cmd.env_remove("FA_BOOK").output().unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
        let lines: Vec<_> = stdout.lines().collect();
        assert_eq!(lines.len(), 1, "{stdout}\n{stderr}");
        fa_cli::verbs::registry()
            .unwrap()
            .check_line(lines[0])
            .unwrap();
        let value = json::parse(lines[0]).unwrap();
        assert_eq!(text(&value, "event"), "proof_exported");
        assert_eq!(text(&value, "signatures"), "unsigned");
        assert_eq!(text(&value, "trust"), "external_checkpoint_required");
        let bytes = unhex(text(&value, "bytes"));
        let book = self.open();
        let request = ProofRequest {
            state: Some(state.oid),
            kind: ProofKind::Balance {
                account: account_vid(BOOK_ID, account),
                unit: self.unit,
                effective_through: cutoff.map(|day| DateDay::parse(day).unwrap()),
            },
        };
        let artifact = book
            .export_proof(PREPARER, &capability(&["read", "produce"]), request)
            .unwrap()
            .unwrap();
        assert_eq!(
            artifact.bytes, bytes,
            "facade and CLI export identical bytes"
        );
        bytes
    }
}

fn approve(book: &mut Book, proposal: &EntryPayload) -> Vec<ApprovalRef> {
    let digest = proposal.proposal_digest().unwrap();
    [VId(8), VId(9)]
        .into_iter()
        .map(|principal| {
            book.approve_with_key(
                Capability::embedded(principal, &["approve"]).unwrap(),
                digest,
            )
            .unwrap()
            .unwrap()
            .approval()
        })
        .collect()
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value
        .get("data")
        .and_then(|data| data.get(key))
        .or_else(|| value.get(key))
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("missing {key}: {value:?}"))
}

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|bytes| u8::from_str_radix(std::str::from_utf8(bytes).unwrap(), 16).unwrap())
        .collect()
}

fn anchor(state: &StoredState) -> Checkpoint {
    // The fixture retains the checkpoint at publication, separately from
    // the untrusted export. The export never establishes its own trust.
    Checkpoint {
        book_id: state.state.book_id.0,
        branch_id: state.state.branch_id.0,
        through_seq: state.state.through_seq.0,
        leaf_count: state.state.leaf_count,
        root: state.state.root,
    }
}

/// Facade balance exports are payload-complete v3 for every scope (69270c52,
/// fa-n6fh), with or without migration candidates: every prefix payload is
/// disclosed, so the independent verifier derives the scope and recomputes.
fn verified(bytes: &[u8], state: &StoredState, expected: i128) -> Balance {
    let format: &[u8] = b"fa:acc-balance-proof:v3";
    assert_eq!(
        &bytes[..4],
        &u32::try_from(format.len()).unwrap().to_le_bytes()
    );
    assert_eq!(&bytes[4..4 + format.len()], format);
    let report = fa_verify::verify_balance(bytes, &anchor(state)).unwrap();
    assert_eq!(report.scope, "recomputation");
    assert_eq!((report.claim.debits, report.claim.credits), (expected, 0));
    report
}

fn literal_cash(book: &Book) -> i128 {
    let fold = book
        .fold_period(&capability(&["read"]), OPENING)
        .unwrap()
        .unwrap();
    fold.cells
        .iter()
        .find(|cell| cell.key.account == account_vid(BOOK_ID, "1000"))
        .map_or(0, |cell| cell.debits)
}

#[test]
fn migration_open_preserves_maximum_run_name_and_retries_once() {
    let fixture = Fixture::new();
    let run_key = "R".repeat(fa_journal::migration::MAX_RUN_KEY_BYTES);
    let trial_balance = fa_verify::blake3::hex(&fixture.evidence.document_oid.0);
    let argv = |args: &[&str], expected: i32| {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .arg("--book")
            .arg(&fixture.path)
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        let row = json::parse(&stdout)
            .unwrap_or_else(|error| panic!("{args:?}: {error:?}\n{stdout}\n{stderr}"));
        let known_at = row
            .get("coordinate")
            .and_then(|coord| coord.get("known_at"));
        eprintln!(
            "args={args:?} exit={:?} event={} refusal={:?} known_at={known_at:?}",
            output.status.code(),
            text(&row, "event"),
            row.get("data").and_then(|data| data.get("refusal_id")),
        );
        assert_eq!(output.status.code(), Some(expected), "{stdout}\n{stderr}");
        row
    };
    let write_intent = |file: &str, source: &str| {
        let intent = fixture.path.with_file_name(file);
        std::fs::write(
            &intent,
            format!(
                r#"{{"run_key":"{run_key}","source_system":"{source}","mode":"OpeningOnly","trial_balance":"{trial_balance}","opening_date":"2026-01-01","lines":[{{"account":"1000","unit":"USD","debit":"50.00"}},{{"account":"3000","unit":"USD","credit":"50.00"}}]}}"#,
            ),
        )
        .unwrap();
        intent
    };
    let intent = write_intent("original-run.json", "legacy");
    let args = ["migrate", "open", "--intent", intent.to_str().unwrap()];
    let opened = argv(&args, 0);
    let retry = argv(&args, 0);
    let first_data = opened.get("data").unwrap();
    let retry_data = retry.get("data").unwrap();
    assert_eq!(text(&opened, "event"), "migration_controlled");
    assert_eq!(text(first_data, "run_key"), run_key);
    assert_eq!(first_data.get("already_recorded"), Some(&Json::Bool(false)));
    assert_eq!(retry_data.get("already_recorded"), Some(&Json::Bool(true)));
    for field in ["run_vid", "control_entry", "recorded_at"] {
        assert_eq!(first_data.get(field), retry_data.get(field), "{field}");
    }
    assert_eq!(opened.get("coordinate"), retry.get("coordinate"));

    let changed = write_intent("changed-run.json", "other-legacy");
    let refused = argv(
        &["migrate", "open", "--intent", changed.to_str().unwrap()],
        6,
    );
    assert_eq!(
        text(refused.get("data").unwrap(), "refusal_id"),
        "FA-REF-032"
    );
    assert_eq!(opened.get("coordinate"), refused.get("coordinate"));
}

#[test]
fn persisted_migrations_export_before_and_after_finalize_or_abandon_without_writes() {
    for terminal in [kind::FINALIZE, kind::ABANDON] {
        let fixture = Fixture::new();
        let mut book = fixture.open();
        let before = Fixture::checkpoint(&mut book);
        let run = fixture.stage(&mut book);
        assert_eq!(literal_cash(&book), 0);
        let staged = Fixture::checkpoint(&mut book);
        Fixture::terminal(&mut book, run, terminal);
        let expected = if terminal == kind::FINALIZE { 5_000 } else { 0 };
        assert_eq!(literal_cash(&book), expected);
        let after = Fixture::checkpoint(&mut book);
        let head = book_head(&book);
        drop(book);

        verified(&fixture.export(&before, "1000", None), &before, 0);
        let original_staged = fixture.export(&staged, "1000", None);
        let staged_report = verified(&original_staged, &staged, 0);
        assert!(staged_report.contributing.is_empty());
        let final_bytes = fixture.export(&after, "1000", Some("2026-01-01"));
        let final_report = verified(&final_bytes, &after, expected);
        assert_eq!(
            final_report.contributing.len(),
            usize::from(terminal == kind::FINALIZE)
        );
        assert_eq!(fixture.export(&staged, "1000", None), original_staged);
        assert!(fa_verify::verify_balance(&final_bytes, &anchor(&staged)).is_err());
        verified(&fixture.export(&after, "2000", None), &after, 0);
        verified(
            &fixture.export(&after, "1000", Some("2025-12-31")),
            &after,
            0,
        );
        assert_eq!(
            book_head(&fixture.open()),
            head,
            "proof export is read-only"
        );
    }
}

#[test]
fn migration_proof_export_keeps_read_and_produce_authority_mandatory() {
    let fixture = Fixture::new();
    let mut book = fixture.open();
    fixture.stage(&mut book);
    let state = Fixture::checkpoint(&mut book);
    let request = ProofRequest {
        state: Some(state.oid),
        kind: ProofKind::Balance {
            account: account_vid(BOOK_ID, "1000"),
            unit: fixture.unit,
            effective_through: None,
        },
    };
    let head = book_head(&book);
    for ops in [&["read"][..], &["produce"][..]] {
        let refusal = book
            .export_proof(PREPARER, &capability(ops), request)
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.exit, 7);
        assert_eq!(book_head(&book), head);
    }
    let allowed = book
        .export_proof(PREPARER, &capability(&["read", "produce"]), request)
        .unwrap()
        .unwrap();
    verified(&allowed.bytes, &state, 0);
    assert_eq!(book_head(&book), head);
}

/// One proved `fa export ads` package, read back.
struct AdsPackage {
    key: [u8; 32],
    certificate: String,
    chart: String,
    gl: String,
    tb: String,
    bundle: Vec<u8>,
    receipt: Vec<u8>,
}

impl AdsPackage {
    fn export(fixture: &Fixture) -> Self {
        Self::export_with(fixture, &[]).0
    }

    /// [`Self::export`] with `extra` arguments, and the envelope's warnings.
    fn export_with(fixture: &Fixture, extra: &[&str]) -> (Self, Vec<String>) {
        Self::export_at(fixture, "ads", "2026-12-31", extra)
    }

    fn export_at(
        fixture: &Fixture,
        name: &str,
        cutoff: &str,
        extra: &[&str],
    ) -> (Self, Vec<String>) {
        let out = fixture.path.parent().unwrap().join(name);
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .arg("--book")
            .arg(&fixture.path)
            .args(["export", "ads", "--as-of", cutoff, "--out"])
            .arg(&out)
            .args(["--with-proofs", "--json"])
            .args(extra)
            .env_remove("FA_BOOK")
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
        let lines: Vec<_> = stdout.lines().collect();
        assert_eq!(lines.len(), 1, "{stdout}\n{stderr}");
        fa_cli::verbs::registry()
            .unwrap()
            .check_line(lines[0])
            .unwrap();
        let line = json::parse(lines[0]).unwrap();
        let warnings = match line.get("warnings") {
            Some(Json::Arr(items)) => items
                .iter()
                .map(|w| w.as_str().unwrap().to_string())
                .collect(),
            other => panic!("warnings: {other:?}\n{stdout}"),
        };
        let hex = line
            .get("data")
            .and_then(|data| data.get("proof"))
            .and_then(|proof| proof.get("checkpoint_public_key"))
            .and_then(Json::as_str)
            .unwrap()
            .to_string();
        let read = |name: &str| std::fs::read_to_string(out.join(name)).unwrap();
        let package = Self {
            key: (0..32)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
            certificate: read("ADS_Coordinate_Certificate.toml"),
            chart: read("Chart_of_Accounts.txt"),
            gl: read("GL_Detail.txt"),
            tb: read("Trial_Balance.txt"),
            bundle: std::fs::read(out.join("ADS_Proof.fab")).unwrap(),
            receipt: std::fs::read(out.join("ADS_Proof.receipt")).unwrap(),
        };
        (package, warnings)
    }

    fn verify(&self, gl: &str) -> fa_verify::ads::AdsReport {
        fa_verify::ads::verify_ads(
            &self.certificate,
            &self.chart,
            gl,
            &self.tb,
            &self.bundle,
            &[self.key],
            Some(&self.receipt),
        )
        .unwrap()
    }

    /// The GL_Detail rows of migration entries (Entry_Class 12).
    fn migration_rows(gl: &str) -> String {
        gl.lines()
            .skip(1)
            .filter(|row| row.split('|').nth(4) == Some("12"))
            .map(|row| format!("{row}\n"))
            .collect()
    }
}

/// fa-mv0f: a proved ADS extract counts a migration chunk exactly when its
/// run was finalized. Both extracts verify offline: the finalized run's chunk
/// is in GL_Detail and proven, and the abandoned run's is in neither the
/// extract nor any balance's fold. Planted: the finalized run's chunk rows,
/// smuggled into the abandoned run's extract, are no proven entry there,
/// because the abandoned book's balances do not read its hidden chunk.
#[test]
fn proved_ads_extracts_count_a_chunk_exactly_when_its_run_was_finalized() {
    let [finalized, abandoned] = [kind::FINALIZE, kind::ABANDON].map(|terminal| {
        let fixture = Fixture::new();
        let mut book = fixture.open();
        let run = fixture.stage(&mut book);
        Fixture::terminal(&mut book, run, terminal);
        Fixture::checkpoint(&mut book);
        drop(book);
        AdsPackage::export(&fixture)
    });
    let report = finalized.verify(&finalized.gl);
    assert!(report.verified(), "{:?}", report.failures);
    let rows = AdsPackage::migration_rows(&finalized.gl);
    assert_eq!(rows.lines().count(), 2, "{}", finalized.gl);
    let strict = |gl| {
        fa_verify::ads::verify_ads_with_options(
            fa_verify::ads::AdsFiles {
                certificate: &finalized.certificate,
                chart_of_accounts: &finalized.chart,
                gl_detail: gl,
                trial_balance: &finalized.tb,
            },
            &finalized.bundle,
            &[finalized.key],
            Some(&finalized.receipt),
            fa_verify::ads::ExtractOptions {
                require_entry_ids: true,
                ..Default::default()
            },
        )
        .unwrap()
    };
    let ids = strict(&finalized.gl);
    assert!(ids.verified(), "{:?}", ids.failures);
    assert_eq!(ids.authenticated_entry_ids, Some(ids.entries));
    let (id, _) = rows.split_once('|').unwrap();
    let renamed = finalized.gl.replace(id, "00000000000000000000000000000000");
    assert!(finalized.verify(&renamed).verified());
    let refused = strict(&renamed);
    assert!(!refused.verified());
    assert_eq!(refused.authenticated_entry_ids, None);
    let report = abandoned.verify(&abandoned.gl);
    assert!(report.verified(), "{:?}", report.failures);
    assert!(
        AdsPackage::migration_rows(&abandoned.gl).is_empty(),
        "{}",
        abandoned.gl
    );
    let smuggled = abandoned.verify(&format!("{}{rows}", abandoned.gl));
    assert!(!smuggled.verified());
    assert!(
        smuggled
            .failures
            .iter()
            .any(|f| f.contains("is no proven entry")),
        "{:?}",
        smuggled.failures
    );
}

/// Keep the old missing-witness control: a validly signed account selection
/// without migration balance witnesses must still fail extract verification.
/// The supported CLI now supplies those witnesses, so construct the deficient
/// bundle explicitly instead of expecting an incomplete export from it.
#[test]
fn an_account_extract_over_a_migrated_account_is_refused_naming_what_its_bundle_lacks() {
    let fixture = Fixture::new();
    let mut book = fixture.open();
    let run = fixture.stage(&mut book);
    Fixture::terminal(&mut book, run, kind::FINALIZE);
    let state = Fixture::checkpoint(&mut book);
    let plain = book
        .produce_bundle(
            PREPARER,
            &capability(&["read", "produce"]),
            Some(state.oid),
            &fa::BundleRequest {
                scope: fa::BundleScope::Index(fa::ScopeRequest::Account {
                    account: account_vid(BOOK_ID, "1000"),
                    from: i32::MIN,
                    to: DateDay::parse("2026-12-31").unwrap().0,
                }),
                balances: Vec::new(),
                inline_documents: false,
            },
        )
        .unwrap()
        .unwrap()
        .unwrap();
    drop(book);
    let (mut package, _) = AdsPackage::export_with(&fixture, &["--account", "1000"]);
    assert!(
        !AdsPackage::migration_rows(&package.gl).is_empty(),
        "{}",
        package.gl
    );
    let supported = package.verify(&package.gl);
    assert!(supported.verified(), "{:?}", supported.failures);
    package.bundle = plain.bundle.bytes;
    package.receipt = plain.receipt;
    let bundle =
        fa_verify::bundle::verify_bundle(&package.bundle, &[package.key], Some(&package.receipt))
            .unwrap();
    assert!(bundle.verified(), "{:?}", bundle.checks);
    let report = package.verify(&package.gl);
    assert!(!report.verified());
    assert!(
        report
            .failures
            .iter()
            .any(|f| f.contains("no migration-aware balance over this account's cells")),
        "{:?}",
        report.failures
    );
}

#[path = "migration_proofs/scoped.rs"]
mod scoped;
