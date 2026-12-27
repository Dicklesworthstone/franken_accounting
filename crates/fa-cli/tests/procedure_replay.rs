//! A portable analytic certificate survives a process boundary and later posts.
//! The certificate comes from AsyncBook; the separate real fa binary reopens
//! the persisted book and proves native reads before emitting procedure_run.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use asupersync::Budget;
use asupersync::fs::UnixVfs;
use asupersync::runtime::RuntimeBuilder;
use fa::procedure_certificate::{ProcedureCertificate, ProcedureRequest};
use fa::{AsyncBook, Book, BookKeys, Capability, Entropy};
use fa_cli::json::{self, Json};
use fa_lantern::catalog::Inputs;
use fa_model::account_vid;
use fa_time::DateDay;
use fgdb_types::VId;
use fgdb_types::context::PurposeContexts;

fn temp() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let path = std::env::temp_dir().join(format!(
            "fa-procedure-replay-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => return path,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => panic!("{}: {e}", path.display()),
        }
    }
}

fn book_head(book: &Book) -> fgdb_types::CommitSeq {
    book.head(&fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap())
        .unwrap()
        .unwrap()
}

fn call(book: &Path, args: &[&str], input: Option<&[u8]>) -> (i32, String, Vec<Json>) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fa"));
    command
        .arg("--book")
        .arg(book)
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK");
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        command.stdin(Stdio::piped());
    }
    let mut child = command.spawn().expect("spawn fa");
    if let Some(input) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input)
            .expect("forward artifact stdin");
    }
    let result = child.wait_with_output().unwrap();
    let stdout = String::from_utf8(result.stdout).unwrap();
    let registry = fa_cli::verbs::registry().unwrap();
    let events = stdout
        .lines()
        .map(|line| {
            registry
                .check_line(line)
                .unwrap_or_else(|error| panic!("{args:?}: {error:?}\n{line}"));
            json::parse(line).unwrap()
        })
        .collect();
    let exit = result.status.code().unwrap_or(-1);
    if exit == 0 {
        assert!(
            result.stderr.is_empty(),
            "{args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    (exit, stdout, events)
}

fn ok(book: &Path, args: &[&str]) -> Vec<Json> {
    let (exit, stdout, events) = call(book, args, None);
    assert_eq!(exit, 0, "{args:?}\n{stdout}");
    events
}
#[track_caller]
fn data(value: &Json) -> &Json {
    value.get("data").unwrap()
}
#[track_caller]
fn text<'a>(value: &'a Json, name: &str) -> &'a str {
    match value.get(name).and_then(Json::as_str) {
        Some(text) => text,
        None => panic!("{name} is not a text of {}", value.render()),
    }
}
#[track_caller]
fn number(value: &Json, name: &str) -> i128 {
    match value.get(name) {
        Some(Json::Int(n)) => *n,
        _ => panic!("{value:?}: {name}"),
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[allow(clippy::too_many_arguments)]
fn post(
    book: &Path,
    dir: &Path,
    evidence: &str,
    key: &str,
    date: u8,
    from: &str,
    to: &str,
    amount: &str,
) -> VId {
    let path = dir.join(format!("{key}.json"));
    std::fs::write(&path, format!(r#"{{"idempotency_key":"{key}","effective_date":"2026-01-{date:02}","legs":[{{"side":"credit","account":"{from}","amount":"{amount}"}},{{"side":"debit","account":"{to}","amount":"{amount}"}}]}}"#)).unwrap();
    let result = ok(
        book,
        &[
            "post",
            "--intent",
            path.to_str().unwrap(),
            "--evidence",
            evidence,
        ],
    );
    VId(u128::from_str_radix(text(data(&result[0]), "vid"), 16).unwrap())
}

#[test]
fn analytic_artifacts_replay_after_reopen_with_no_partial_output_or_new_authority() {
    let dir = temp();
    let path = dir.join("book");
    ok(
        &path,
        &["book", "create", "--name", "Portable analytic evidence"],
    );
    let chart = dir.join("chart.json");
    std::fs::write(&chart, r#"{"accounts":[{"code":"1000","name":"Cash A","type":"Asset","unit":"USD"},{"code":"1010","name":"Cash B","type":"Asset","unit":"USD"},{"code":"1020","name":"Cash C","type":"Asset","unit":"USD"},{"code":"3000","name":"Capital","type":"Equity","unit":"USD"},{"code":"6000","name":"Expense","type":"Expense","unit":"USD"}]}"#).unwrap();
    ok(&path, &["chart", "import", chart.to_str().unwrap()]);
    ok(&path, &["period", "create", "--fiscal-year", "2026"]);
    ok(&path, &["period", "open", "FY2026-P01"]);
    let doc = dir.join("source.txt");
    std::fs::write(&doc, "Actual source document for process-boundary replay").unwrap();
    let evidence = ok(
        &path,
        &[
            "document",
            "add",
            doc.to_str().unwrap(),
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = text(data(&evidence[0]), "oid");
    let source = post(
        &path,
        &dir,
        evidence,
        "source",
        1,
        "3000",
        "1000",
        "100.00 USD",
    );
    post(
        &path,
        &dir,
        evidence,
        "hop2",
        2,
        "1000",
        "1010",
        "80.00 USD",
    );
    post(
        &path,
        &dir,
        evidence,
        "hop3",
        3,
        "1010",
        "1020",
        "60.00 USD",
    );
    post(
        &path,
        &dir,
        evidence,
        "spent",
        4,
        "1020",
        "6000",
        "10.00 USD",
    );

    let keys = BookKeys::load(&path.join("book.keys")).unwrap();
    let head = || book_head(&Book::open_dir(&path, keys.clone(), Entropy::production()).unwrap());
    let before = head();
    let certificates: Vec<ProcedureCertificate> = {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let vfs = cx.commit().with_restriction(UnixVfs::new);
        let book = runtime
            .block_on(AsyncBook::open_with_vfs(
                &cx,
                vfs,
                &path,
                keys.clone(),
                Entropy::production(),
            ))
            .unwrap();
        let principal = VId(73);
        let capability = Capability::embedded(principal, &["read", "produce"]).unwrap();
        [
            "trace.network_fifo",
            "trace.network_lifo",
            "trace.network_libr",
            "trace.network_pro_rata",
        ]
        .into_iter()
        .map(|id| {
            let mut request = ProcedureRequest::new(
                id,
                Inputs {
                    account: Some(account_vid(book.context().book_id, "1000")),
                    source: Some(source),
                },
            )
            .unwrap();
            request.known_at = Some(before);
            request.effective_through = Some(DateDay::from_ymd(2026, 1, 31).unwrap());
            let result = book
                .certify_procedure(&cx, principal, &capability, &request)
                .unwrap()
                .unwrap();
            assert_eq!(book.head(&cx).unwrap(), before);
            result.certificate
        })
        .collect()
    }; // close the AsyncBook before independent CLI processes take the lease.
    assert_eq!(head(), before);
    let original = certificates[0].canonical_bytes().unwrap();
    let (exit, stdout, events) = call(&path, &["certificate", "status", "-"], Some(&original));
    assert_eq!(exit, 0, "{stdout}");
    assert_eq!(events.len(), 1);
    assert_eq!(text(&events[0], "event"), "certificate_status");
    assert_eq!(text(data(&events[0]), "status"), "Current");
    assert_eq!(number(data(&events[0]), "known_at"), i128::from(before.0));
    assert_eq!(number(data(&events[0]), "checked_at"), i128::from(before.0));
    assert_eq!(
        text(events[0].get("coordinate").unwrap(), "effective"),
        "through:2026-01-31"
    );
    assert_eq!(head(), before, "freshness is a read");
    post(
        &path,
        &dir,
        evidence,
        "later-backdated",
        1,
        "3000",
        "1000",
        "900.00 USD",
    );
    let after = head();
    assert!(after > before);

    for (i, certificate) in certificates.iter().enumerate() {
        let bytes = certificate.canonical_bytes().unwrap();
        let file = dir.join(format!("procedure-{i}.cert"));
        std::fs::write(&file, &bytes).unwrap();
        let status = ok(&path, &["certificate", "status", file.to_str().unwrap()]);
        assert_eq!(status.len(), 1);
        assert_eq!(text(&status[0], "event"), "certificate_status");
        assert_eq!(text(&status[0], "certificate"), hex(certificate.digest()));
        assert_eq!(text(data(&status[0]), "status"), "Changed");
        assert_eq!(number(data(&status[0]), "known_at"), i128::from(before.0));
        assert_eq!(number(data(&status[0]), "checked_at"), i128::from(after.0));
        assert_eq!(
            text(status[0].get("coordinate").unwrap(), "effective"),
            "through:2026-01-31"
        );
        assert_eq!(
            data(&status[0])
                .get("later_entries")
                .and_then(Json::as_arr)
                .unwrap()
                .len(),
            0,
            "procedure freshness does not invent a monetary supersession list"
        );
        let args = ["replay", file.to_str().unwrap()];
        let (exit, stdout, events) = call(&path, &args, None);
        assert_eq!(exit, 0, "{stdout}");
        assert_eq!(events.len(), 1);
        assert_eq!(text(&events[0], "event"), "procedure_run");
        assert_eq!(text(&events[0], "certificate"), hex(certificate.digest()));
        let result = data(&events[0]);
        assert_eq!(text(result, "procedure"), certificate.report().procedure);
        assert_eq!(
            text(result, "findings_digest"),
            hex(&certificate.report().findings_digest)
        );
        assert_eq!(number(result, "known_at"), i128::from(before.0));
        let findings = result.get("findings").and_then(Json::as_arr).unwrap();
        assert_eq!(
            findings
                .iter()
                .map(|f| number(f.get("statistic").unwrap(), "value"))
                .sum::<i128>(),
            10_000
        );
        let spent = findings
            .iter()
            .find(|f| text(f.get("statistic").unwrap(), "name") == "spent_mantissa")
            .unwrap();
        assert_eq!(number(spent.get("statistic").unwrap(), "value"), 1_000);
        assert_eq!(spent.get("cites").and_then(Json::as_arr).unwrap().len(), 14);
        assert_eq!(call(&path, &args, None).1, stdout);
        let (stdin_exit, stdin_output, _) = call(&path, &["replay", "-"], Some(&bytes));
        assert_eq!(stdin_exit, 0, "{stdin_output}");
        assert_eq!(stdin_output, stdout);
        let encoded = dir.join(format!("procedure-{i}.hex"));
        std::fs::write(&encoded, hex(&bytes)).unwrap();
        let (hex_exit, hex_output, _) = call(&path, &["replay", encoded.to_str().unwrap()], None);
        assert_eq!(hex_exit, 0, "{hex_output}");
        assert_eq!(hex_output, stdout);
        assert_eq!(
            head(),
            after,
            "replay must not journal output or move its basis"
        );

        let mut damaged = bytes.clone();
        *damaged.last_mut().unwrap() ^= 1;
        for bad in [&damaged[..], &bytes[..bytes.len() / 2]] {
            let (exit, error_output, events) = call(&path, &["replay", "-"], Some(bad));
            assert_eq!(exit, 8, "{error_output}");
            assert_eq!(
                events.len(),
                1,
                "no partial results on failure: {error_output}"
            );
            assert_eq!(text(&events[0], "event"), "error");
            let (exit, error_output, events) =
                call(&path, &["certificate", "status", "-"], Some(bad));
            assert_eq!(exit, 8, "{error_output}");
            assert_eq!(
                events.len(),
                1,
                "no freshness event before historical validity"
            );
            assert_eq!(text(&events[0], "event"), "error");
        }
    }
}

#[test]
fn circular_flow_budget_refuses_inside_search_without_partial_output_or_head_change() {
    let dir = temp();
    let path = dir.join("book");
    ok(
        &path,
        &["book", "create", "--name", "Bounded circular search"],
    );
    let chart = dir.join("chart.json");
    std::fs::write(&chart, r#"{"accounts":[{"code":"1000","name":"Cash A","type":"Asset","unit":"USD"},{"code":"1010","name":"Cash B","type":"Asset","unit":"USD"},{"code":"1020","name":"Cash C","type":"Asset","unit":"USD"}]}"#).unwrap();
    ok(&path, &["chart", "import", chart.to_str().unwrap()]);
    ok(&path, &["period", "create", "--fiscal-year", "2026"]);
    ok(&path, &["period", "open", "FY2026-P01"]);
    let doc = dir.join("source.txt");
    std::fs::write(&doc, "Synthetic three-transfer circular-flow source").unwrap();
    let evidence = ok(
        &path,
        &[
            "document",
            "add",
            doc.to_str().unwrap(),
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = text(data(&evidence[0]), "oid");
    for (key, date, from, to) in [
        ("hop1", 5, "1000", "1010"),
        ("hop2", 6, "1010", "1020"),
        ("hop3", 7, "1020", "1000"),
    ] {
        post(&path, &dir, evidence, key, date, from, to, "1.00 USD");
    }
    let keys = BookKeys::load(&path.join("book.keys")).unwrap();
    let head = || book_head(&Book::open_dir(&path, keys.clone(), Entropy::production()).unwrap());
    let before = head();
    let args = [
        "procedure",
        "run",
        "graph.round_trips",
        "--param",
        "max_hops=3",
    ];
    let complete = ok(&path, &args);
    assert_eq!(complete.len(), 1);
    assert_eq!(text(&complete[0], "event"), "procedure_run");
    let result = data(&complete[0]);
    assert_eq!(
        result.get("findings").and_then(Json::as_arr).unwrap().len(),
        1
    );
    let work = result.get("work").unwrap();
    assert_eq!(number(work, "legs"), 3);
    assert_eq!(number(work, "comparisons"), 8);

    let mut bounded = args.to_vec();
    bounded.extend(["--budget", "7"]);
    let (exit, output, events) = call(&path, &bounded, None);
    assert_eq!(exit, 3, "{output}");
    assert_eq!(events.len(), 1, "{output}");
    assert_eq!(text(&events[0], "event"), "error");
    assert!(output.contains("8 > 7 work units"), "{output}");
    assert!(!output.contains("\"findings\""), "{output}");
    assert_eq!(head(), before);

    bounded.pop();
    bounded.push("11");
    let sufficient = ok(&path, &bounded);
    assert_eq!(
        text(data(&sufficient[0]), "findings_digest"),
        text(result, "findings_digest")
    );
    assert_eq!(
        data(&sufficient[0]).get("work").unwrap(),
        result.get("work").unwrap()
    );
    assert_eq!(head(), before);
}

#[test]
fn procedure_calibrate_emits_statistical_conformal_bound_and_fallback_card() {
    let dir = temp();
    let path = dir.join("book");
    ok(
        &path,
        &["book", "create", "--name", "Conformal Calibration Co"],
    );
    // Measure a genuine narrow Wilson 95% benefit interval (200 clean + 200 anomaly items,
    // width ~752 bps <= 1500 bps) so threshold 2 beats fallback 3 without synthetic constants.
    let clean_scores_json = (0..200)
        .map(|i| (i % 3).to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let labeled_items_json = (0..200)
        .map(|_| r#"{"score": 2, "anomaly": false}"#)
        .chain((0..200).map(|_| r#"{"score": 3, "anomaly": true}"#))
        .collect::<Vec<_>>()
        .join(", ");
    let cal_json = format!(
        r#"{{"clean_scores": [{clean_scores_json}], "labeled_items": [{labeled_items_json}], "candidate_thresholds": [1, 2, 3, 4]}}"#
    );
    let cal_file = dir.join("calibration.json");
    std::fs::write(&cal_file, &cal_json).unwrap();

    let events = ok(
        &path,
        &[
            "procedure",
            "calibrate",
            "jet.round_amounts",
            "--parameter",
            "round_power",
            "--file",
            cal_file.to_str().unwrap(),
            "--alpha-bps",
            "1500",
            "--delta-bps",
            "500",
        ],
    );
    assert_eq!(events.len(), 1);
    assert_eq!(text(&events[0], "event"), "procedure_calibrated");
    let d = data(&events[0]);
    assert_eq!(text(d, "procedure"), "jet.round_amounts");
    assert_eq!(text(d, "parameter"), "round_power");
    assert_eq!(text(d, "claim_class"), "statistical");
    assert_eq!(number(d, "pinned_fallback_threshold"), 3);
    assert_eq!(number(d, "selected_threshold"), 2);
    assert_eq!(d.get("used_fallback"), Some(&Json::Bool(false)));
    let digest = text(d, "decision_card_digest").to_string();
    assert_eq!(digest.len(), 64);

    // Too few labeled items (4 clean + 4 anomaly) yields a wide Wilson 95% benefit
    // interval (> 1500 bps) and must select the pinned fallback honestly (`fa-r8zg.20`).
    let tiny_cal_json = r#"{
        "clean_scores": [0, 0, 0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 4],
        "labeled_items": [
            {"score": 0, "anomaly": false},
            {"score": 1, "anomaly": false},
            {"score": 2, "anomaly": false},
            {"score": 2, "anomaly": false},
            {"score": 3, "anomaly": true},
            {"score": 4, "anomaly": true},
            {"score": 5, "anomaly": true},
            {"score": 6, "anomaly": true}
        ],
        "candidate_thresholds": [1, 2, 3, 4]
    }"#;
    let (tiny_exit, tiny_out, tiny_events) = call(
        &path,
        &[
            "procedure",
            "calibrate",
            "jet.round_amounts",
            "--parameter",
            "round_power",
            "--file",
            "-",
            "--alpha-bps",
            "1500",
            "--delta-bps",
            "500",
        ],
        Some(tiny_cal_json.as_bytes()),
    );
    assert_eq!(tiny_exit, 0, "{tiny_out}");
    assert_eq!(
        data(&tiny_events[0]).get("used_fallback"),
        Some(&Json::Bool(true))
    );
    assert_eq!(
        number(data(&tiny_events[0]), "selected_threshold"),
        number(data(&tiny_events[0]), "pinned_fallback_threshold")
    );

    let metrics = d.get("selected_metrics").unwrap();
    for interval_key in ["precision", "recall", "clean_fpr"] {
        let iv = metrics.get(interval_key).unwrap();
        let lower = number(iv, "lower_bps");
        let point = number(iv, "point_bps");
        let upper = number(iv, "upper_bps");
        assert!(
            0 <= lower && lower <= point && point <= upper && upper <= 10_000,
            "{interval_key}: {iv:?}"
        );
    }

    // Inline stdin replay (`--file -`) produces the exact same decision_card_digest.
    let (exit, stdin_out, stdin_events) = call(
        &path,
        &[
            "procedure",
            "calibrate",
            "jet.round_amounts",
            "--parameter",
            "round_power",
            "--file",
            "-",
            "--alpha-bps",
            "1500",
            "--delta-bps",
            "500",
        ],
        Some(cal_json.as_bytes()),
    );
    assert_eq!(exit, 0, "{stdin_out}");
    assert_eq!(text(data(&stdin_events[0]), "decision_card_digest"), digest);

    // Multi-procedure e-BH FDR control via optional `ebh_hypotheses` emits `findings_ebh_calibrated`,
    // supports both explicit `e_value_scaled` and split-conformal `score` conversion, replays bit-for-bit,
    // and drops to conservative e-Bonferroni fallback when `--policy-epoch` mismatches.
    let ebh_json = r#"{
        "clean_scores": [0, 0, 0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 4],
        "labeled_items": [
            {"score": 0, "anomaly": false},
            {"score": 1, "anomaly": false},
            {"score": 2, "anomaly": false},
            {"score": 4, "anomaly": true},
            {"score": 5, "anomaly": true}
        ],
        "candidate_thresholds": [1, 2, 3, 4],
        "fdr_alpha_bps": 1000,
        "ebh_hypotheses": [
            {"procedure": "jet.round_amounts", "key": "f-high", "e_value_scaled": 450000},
            {"procedure": "jet.period_end_timing", "key": "f-mid", "e_value_scaled": 150000},
            {"procedure": "numbers.threshold_splitting", "key": "f-edge", "e_value_scaled": 133334},
            {"procedure": "jet.weekend", "key": "f-clean-score", "score": 2, "calibrator": "vovk_wang_half"}
        ]
    }"#;
    let (ebh_exit, ebh_out, ebh_events) = call(
        &path,
        &[
            "procedure",
            "calibrate",
            "jet.round_amounts",
            "--parameter",
            "round_power",
            "--file",
            "-",
            "--alpha-bps",
            "1500",
            "--delta-bps",
            "500",
        ],
        Some(ebh_json.as_bytes()),
    );
    assert_eq!(ebh_exit, 0, "{ebh_out}");
    assert_eq!(ebh_events.len(), 2);
    assert_eq!(text(&ebh_events[0], "event"), "procedure_calibrated");
    assert_eq!(text(&ebh_events[1], "event"), "findings_ebh_calibrated");
    let ebh_d = data(&ebh_events[1]);
    assert_eq!(text(ebh_d, "claim_class"), "statistical");
    assert_eq!(number(ebh_d, "target_fdr_bps"), 1000);
    assert_eq!(number(ebh_d, "e_value_scale"), 10000);
    assert_eq!(number(ebh_d, "hypothesis_count"), 4);
    assert_eq!(number(ebh_d, "ebh_rejection_count"), 3);
    assert_eq!(number(ebh_d, "bonferroni_fallback_rejection_count"), 1);
    assert_eq!(number(ebh_d, "selected_rejection_count"), 3);
    assert_eq!(ebh_d.get("used_fallback"), Some(&Json::Bool(false)));
    let ebh_digest = text(ebh_d, "decision_card_digest").to_string();
    assert_eq!(ebh_digest.len(), 64);

    let (fb_exit, fb_out, fb_events) = call(
        &path,
        &[
            "procedure",
            "calibrate",
            "jet.round_amounts",
            "--parameter",
            "round_power",
            "--file",
            "-",
            "--alpha-bps",
            "1500",
            "--delta-bps",
            "500",
            "--policy-epoch",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ],
        Some(ebh_json.as_bytes()),
    );
    assert_eq!(fb_exit, 0, "{fb_out}");
    let fb_d = data(&fb_events[1]);
    assert_eq!(fb_d.get("used_fallback"), Some(&Json::Bool(true)));
    assert_eq!(number(fb_d, "selected_rejection_count"), 1);

    // Impossible conformal target on candidates strictly below empirical max forces deterministic fallback.
    let tight_json = r#"{
        "clean_scores": [4, 4, 4, 4, 4, 4, 4, 4, 4, 4],
        "labeled_items": [
            {"score": 4, "anomaly": false},
            {"score": 5, "anomaly": true}
        ],
        "candidate_thresholds": [1, 2]
    }"#;
    let (fb_exit, fb_out, fb_events) = call(
        &path,
        &[
            "procedure",
            "calibrate",
            "jet.round_amounts",
            "--parameter",
            "round_power",
            "--file",
            "-",
            "--alpha-bps",
            "500",
        ],
        Some(tight_json.as_bytes()),
    );
    assert_eq!(fb_exit, 0, "{fb_out}");
    let fb = data(&fb_events[0]);
    assert_eq!(fb.get("used_fallback"), Some(&Json::Bool(true)));
    assert_eq!(
        number(fb, "selected_threshold"),
        number(fb, "pinned_fallback_threshold")
    );

    // Floating-point scores are refused at CLI input parsing (exactness is constitutional).
    let float_json = r#"{"clean_scores":[1.5],"labeled_items":[{"score":1,"anomaly":false}]}"#;
    let (fl_exit, fl_out, _) = call(
        &path,
        &[
            "procedure",
            "calibrate",
            "jet.round_amounts",
            "--parameter",
            "round_power",
            "--file",
            "-",
        ],
        Some(float_json.as_bytes()),
    );
    assert_eq!(fl_exit, 2, "{fl_out}");
}

#[test]
fn declared_intercompany_reconciliation_certifies_replays_and_keeps_historical_exceptions() {
    let dir = temp();
    let path = dir.join("book");
    ok(
        &path,
        &[
            "book",
            "create",
            "--name",
            "Declared intercompany reconciliation",
            "--entity",
            "A:Alpha",
            "--entity",
            "B:Beta",
        ],
    );
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"1100","name":"Due from","type":"Asset","unit":"USD"},
            {"code":"2000","name":"Due to","type":"Liability","unit":"USD"},
            {"code":"3000","name":"Capital","type":"Equity","unit":"USD"},
            {"code":"4000","name":"Sales","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"Expense","type":"Expense","unit":"USD"}
        ]}"#,
    )
    .unwrap();
    ok(&path, &["chart", "import", chart.to_str().unwrap()]);
    ok(&path, &["period", "create", "--fiscal-year", "2026"]);
    for period in ["FY2026-P01", "FY2026-P02"] {
        ok(&path, &["period", "open", period]);
    }
    let source = dir.join("source.txt");
    std::fs::write(
        &source,
        "Synthetic intercompany and unrelated source assertions",
    )
    .unwrap();
    let recorded = ok(
        &path,
        &[
            "document",
            "add",
            source.to_str().unwrap(),
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = text(data(&recorded[0]), "oid").to_string();
    let intent = dir.join("declared.json");
    std::fs::write(
        &intent,
        r#"{
            "effective_date":"2026-01-15",
            "idempotency_key":"declared-sale",
            "description":"Declared reciprocal sale",
            "intercompany_pairs":[
                {"pair_key":"sale-activity","left_leg":1,"right_leg":2},
                {"pair_key":"sale-balance","left_leg":0,"right_leg":3}
            ],
            "legs":[
                {"side":"debit","account":"1100","amount":"100.00 USD","entity":"A"},
                {"side":"credit","account":"4000","amount":"100.00 USD","entity":"A"},
                {"side":"debit","account":"6000","amount":"100.00 USD","entity":"B"},
                {"side":"credit","account":"2000","amount":"100.00 USD","entity":"B"}
            ]
        }"#,
    )
    .unwrap();
    ok(
        &path,
        &[
            "post",
            "--intent",
            intent.to_str().unwrap(),
            "--evidence",
            &evidence,
        ],
    );

    // Pair declarations establish the population without account-name guesses
    // or roles. The plan spelling and explicit procedure have identical data.
    let clean = ok(&path, &["recon", "intercompany"]);
    assert_eq!(number(data(&clean[0]), "version"), 3);
    assert_eq!(number(data(&clean[0]), "finding_count"), 0);
    let explicit = ok(&path, &["procedure", "run", "recon.intercompany"]);
    assert_eq!(data(&clean[0]), data(&explicit[0]));
    for (account, role) in [
        ("1100", "intercompany"),
        ("2000", "intercompany"),
        ("4000", "intercompany_activity"),
        ("6000", "intercompany_activity"),
    ] {
        ok(&path, &["chart", "role", account, role]);
    }

    let mut unrelated = Vec::new();
    for (key, entity, debit, credit) in [
        ("unrelated-a", "A", "1100", "3000"),
        ("unrelated-b", "B", "1000", "2000"),
    ] {
        let file = dir.join(format!("{key}.json"));
        std::fs::write(
            &file,
            format!(
                r#"{{"effective_date":"2026-01-20","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"7.00 USD","entity":"{entity}"}},{{"side":"credit","account":"{credit}","amount":"7.00 USD","entity":"{entity}"}}]}}"#
            ),
        )
        .unwrap();
        let posted = ok(
            &path,
            &[
                "post",
                "--intent",
                file.to_str().unwrap(),
                "--evidence",
                &evidence,
            ],
        );
        unrelated.push(text(data(&posted[0]), "vid").to_string());
    }
    // These different postings cancel in the retained v2 aggregate algorithm.
    let legacy = ok(&path, &["procedure", "run", "recon.intercompany@2"]);
    assert_eq!(number(data(&legacy[0]), "finding_count"), 0);

    let file = dir.join("intercompany.cert");
    let certified = ok(
        &path,
        &[
            "recon",
            "intercompany",
            "--effective-through",
            "2026-01-31",
            "--certificate-out",
            file.to_str().unwrap(),
        ],
    );
    assert_eq!(certified.len(), 2);
    let report = data(&certified[0]);
    assert_eq!(number(report, "finding_count"), 2);
    for finding in report.get("findings").and_then(Json::as_arr).unwrap() {
        assert_eq!(
            text(finding.get("statistic").unwrap(), "name"),
            "intercompany_undeclared"
        );
        assert_eq!(number(finding.get("statistic").unwrap(), "value"), 700);
    }
    let retained = format!("C:{}", text(data(&certified[1]), "oid"));
    let frontier = number(report, "known_at").to_string();
    let replayed = ok(&path, &["replay", &retained]);
    assert_eq!(data(&replayed[0]), report);

    for entry in &unrelated {
        ok(
            &path,
            &[
                "reverse",
                entry,
                "--reason",
                "Duplicate",
                "--effective",
                "2026-02-15",
            ],
        );
    }
    let historical = ok(
        &path,
        &["recon", "intercompany", "--effective-through", "2026-01-31"],
    );
    assert_eq!(number(data(&historical[0]), "finding_count"), 2);
    let current = ok(
        &path,
        &["recon", "intercompany", "--effective-through", "2026-02-28"],
    );
    assert_eq!(number(data(&current[0]), "finding_count"), 0);
    let pinned = ok(
        &path,
        &[
            "recon",
            "intercompany",
            "--as-known-at",
            &frontier,
            "--effective-through",
            "2026-01-31",
        ],
    );
    assert_eq!(data(&pinned[0]), report);
    let replayed = ok(&path, &["replay", &retained]);
    assert_eq!(data(&replayed[0]), report);

    let before = ok(&path, &["book", "info"]);
    for extra in [
        vec!["--period", "FY2026-P01"],
        vec!["--parent-known-at", "1"],
        vec!["--dry-run"],
    ] {
        let mut args = vec!["recon", "intercompany"];
        args.extend(extra);
        let (exit, output, events) = call(&path, &args, None);
        assert_eq!(exit, 2, "{output}");
        assert_eq!(events.len(), 1, "{output}");
        assert_eq!(text(&events[0], "event"), "error");
    }
    let (exit, output, events) = call(
        &path,
        &["recon", "intercompany", "--budget", "1", "--certify"],
        None,
    );
    assert_eq!(exit, 3, "{output}");
    assert_eq!(events.len(), 1, "{output}");
    assert_eq!(text(&events[0], "event"), "error");
    assert_eq!(ok(&path, &["book", "info"]), before);
}

fn declared_group() -> (PathBuf, Vec<String>) {
    let dir = temp();
    let path = dir.join("book");
    ok(
        &path,
        &[
            "book",
            "create",
            "--name",
            "Declared consolidation",
            "--entity",
            "A:Alpha",
            "--entity",
            "B:Beta",
        ],
    );
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[
            {"code":"1100","name":"Receivables","type":"Asset","unit":"USD"},
            {"code":"2000","name":"Payables","type":"Liability","unit":"USD"},
            {"code":"4000","name":"Sales","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"Expense","type":"Expense","unit":"USD"}
        ]}"#,
    )
    .unwrap();
    ok(&path, &["chart", "import", chart.to_str().unwrap()]);
    ok(&path, &["period", "create", "--fiscal-year", "2026"]);
    for period in ["FY2026-P01", "FY2026-P02"] {
        ok(&path, &["period", "open", period]);
    }
    let source = dir.join("source.txt");
    std::fs::write(
        &source,
        "Synthetic declared trades and separate external activity",
    )
    .unwrap();
    let recorded = ok(
        &path,
        &[
            "document",
            "add",
            source.to_str().unwrap(),
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = text(data(&recorded[0]), "oid").to_string();

    // Distinct declarations may share every account endpoint. These are
    // ordinary shared accounts that also carry unrelated external activity.
    let mut originals = Vec::new();
    for (key, amount) in [("sale-100", "100.00"), ("sale-025", "25.00")] {
        let intent = dir.join(format!("{key}.json"));
        std::fs::write(
            &intent,
            format!(
                r#"{{
                    "effective_date":"2026-01-15",
                    "idempotency_key":"{key}",
                    "intercompany_pairs":[
                        {{"pair_key":"{key}-activity","left_leg":1,"right_leg":2}},
                        {{"pair_key":"{key}-balance","left_leg":0,"right_leg":3}}
                    ],
                    "legs":[
                        {{"side":"debit","account":"1100","amount":"{amount} USD","entity":"A"}},
                        {{"side":"credit","account":"4000","amount":"{amount} USD","entity":"A"}},
                        {{"side":"debit","account":"6000","amount":"{amount} USD","entity":"B"}},
                        {{"side":"credit","account":"2000","amount":"{amount} USD","entity":"B"}}
                    ]
                }}"#
            ),
        )
        .unwrap();
        let posted = ok(
            &path,
            &[
                "post",
                "--intent",
                intent.to_str().unwrap(),
                "--evidence",
                &evidence,
            ],
        );
        originals.push(text(data(&posted[0]), "vid").to_string());
    }
    for (key, entity, debit, credit) in [
        ("external-sale", "A", "1100", "4000"),
        ("external-expense", "B", "6000", "2000"),
    ] {
        let intent = dir.join(format!("{key}.json"));
        std::fs::write(
            &intent,
            format!(
                r#"{{"effective_date":"2026-01-20","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"40.00 USD","entity":"{entity}"}},{{"side":"credit","account":"{credit}","amount":"40.00 USD","entity":"{entity}"}}]}}"#
            ),
        )
        .unwrap();
        ok(
            &path,
            &[
                "post",
                "--intent",
                intent.to_str().unwrap(),
                "--evidence",
                &evidence,
            ],
        );
    }

    (dir, originals)
}

fn rows<'a>(value: &'a Json, name: &str) -> &'a [Json] {
    value.get(name).and_then(Json::as_arr).unwrap()
}

fn assert_totals(report: &Json, gross: &str) {
    fn amount(report: &Json, statement: &str, code: &str) -> String {
        let statement = data(report).get(statement).unwrap();
        let line = rows(statement, "lines")
            .iter()
            .find(|line| text(line, "code") == code && text(line, "unit") == "USD")
            .unwrap();
        rows(line, "amounts")[0].as_str().unwrap().to_string()
    }

    for (statement, line) in [
        ("balance_sheet", "assets"),
        ("balance_sheet", "liabilities"),
        ("income_statement", "revenue"),
        ("income_statement", "expense"),
    ] {
        assert_eq!(amount(report, statement, line), gross, "{statement}/{line}");
    }
    assert_eq!(amount(report, "balance_sheet", "balance_check"), "0.00 USD");
    assert_eq!(amount(report, "income_statement", "net_income"), "0.00 USD");
}

#[test]
fn retired_delta_preserves_original_consolidation_and_rejects_wrong_prefix() {
    use fa::ReportSelection;
    use fgdb_types::CommitSeq;

    let (dir, originals) = declared_group();
    let path = dir.join("book");
    let open = || {
        let keys = BookKeys::load(&path.join("book.keys")).unwrap();
        Book::open_dir(&path, keys, Entropy::production()).unwrap()
    };
    let who = VId(7);
    let producer = Capability::embedded(who, &["read", "produce"]).unwrap();
    let mut book = open();
    let at = book_head(&book);
    let period = "FY2026-P01".to_string();
    let mut originals_at = Vec::new();
    for selection in [
        ReportSelection::FunctionalConsolidation {
            period: period.clone(),
        },
        ReportSelection::Consolidation {
            period: period.clone(),
        },
        ReportSelection::DeclaredFunctionalConsolidation {
            period: period.clone(),
        },
        ReportSelection::DeclaredConsolidation { period },
    ] {
        let certified = book
            .certify_report_with_history(who, &producer, selection, Some(at))
            .unwrap()
            .unwrap();
        originals_at.push(certified.certificate);
    }
    assert_eq!(book_head(&book), at);
    book.compact_storage().unwrap();
    drop(book);

    for cycle in 0..2 {
        if cycle == 1 {
            ok(
                &path,
                &[
                    "reverse",
                    &originals[0],
                    "--reason",
                    "Duplicate",
                    "--effective",
                    "2026-01-25",
                ],
            );
            open().compact_storage().unwrap();
        }
        let mut book = open();
        let head = book_head(&book);
        assert_eq!(head > at, cycle == 1);
        assert!(
            !book
                .has_delta_since(&producer, CommitSeq(0))
                .unwrap()
                .unwrap()
        );
        let pinned = producer.clone().known_at_most(at);
        if cycle == 1 {
            let denied = book
                .certify_report_with_history(
                    who,
                    &pinned,
                    originals_at[0].selection.clone(),
                    Some(head),
                )
                .unwrap()
                .unwrap_err();
            assert_eq!(denied.exit, 7);
            assert!(
                !book
                    .has_delta_since(&producer, CommitSeq(0))
                    .unwrap()
                    .unwrap()
            );
        }
        for original in &originals_at {
            let certified = book
                .certify_report_with_history(who, &pinned, original.selection.clone(), Some(at))
                .unwrap()
                .unwrap();
            assert!(
                book.has_delta_since(&producer, CommitSeq(0))
                    .unwrap()
                    .unwrap()
            );
            assert_eq!(
                certified.certificate.canonical_bytes().unwrap(),
                original.canonical_bytes().unwrap()
            );
            assert_eq!(
                book.replay_report(&producer, original)
                    .unwrap()
                    .unwrap()
                    .canonical_bytes()
                    .unwrap(),
                original.output
            );
            let mut wrong = original.clone();
            wrong.known_at = CommitSeq(at.0 - 1);
            assert_eq!(
                book.replay_report(&producer, &wrong)
                    .unwrap()
                    .unwrap_err()
                    .exit,
                8
            );
            if cycle == 1 {
                let latest = book
                    .certify_report_with_history(who, &producer, original.selection.clone(), None)
                    .unwrap()
                    .unwrap();
                assert_eq!(latest.certificate.known_at, head);
                assert_ne!(latest.certificate.journal_root, original.journal_root);
                if matches!(
                    original.selection,
                    ReportSelection::FunctionalConsolidation { .. }
                        | ReportSelection::Consolidation { .. }
                ) {
                    assert_ne!(latest.report, certified.report);
                }
            }
            eprintln!(
                "cycle={cycle} prefix={} retired_after={} selection={:?} authority={} journal={} output={}",
                at.0,
                head.0,
                original.selection,
                hex(&pinned.commitment().unwrap()),
                hex(&original.journal_root),
                hex(&original.output_digest)
            );
        }
        assert_eq!(book_head(&book), head);
    }
    let before = ok(&path, &["book", "info"]);
    for (index, original) in originals_at.iter().enumerate() {
        let file = dir.join(format!("prefix-{index}.cert"));
        std::fs::write(&file, original.canonical_bytes().unwrap()).unwrap();
        let replay = ok(&path, &["replay", file.to_str().unwrap()]);
        let declared = matches!(
            original.selection,
            ReportSelection::DeclaredConsolidation { .. }
                | ReportSelection::DeclaredFunctionalConsolidation { .. }
        );
        assert_totals(
            &replay[0],
            if declared { "40.00 USD" } else { "165.00 USD" },
        );
        assert_eq!(
            rows(data(&replay[0]), "eliminations").len(),
            if declared { 4 } else { 0 }
        );
    }
    assert_eq!(ok(&path, &["book", "info"]), before);
}

#[test]
fn declared_consolidation_certifies_shared_account_pairs_and_preserves_legacy_replay() {
    let (dir, originals) = declared_group();
    let path = dir.join("book");
    let report = ok(&path, &["consolidate", "--period", "FY2026-P01"]);
    assert_totals(&report[0], "40.00 USD");
    let known_at =
        fgdb_types::CommitSeq(u64::try_from(number(data(&report[0]), "known_at")).unwrap());
    let frontier = known_at.0.to_string();
    let mut certificates = Vec::new();
    for functional in [false, true] {
        let file = dir.join(if functional {
            "declared-functional.cert"
        } else {
            "declared-native.cert"
        });
        let mut args = vec![
            "consolidate",
            "--period",
            "FY2026-P01",
            "--as-known-at",
            &frontier,
            "--certificate-out",
            file.to_str().unwrap(),
        ];
        if functional {
            args.push("--functional");
        }
        let certified = ok(&path, &args);
        assert_eq!(certified.len(), 2);
        assert_totals(&certified[0], "40.00 USD");
        assert_eq!(rows(data(&certified[0]), "eliminations").len(), 4);
        assert_eq!(rows(data(&certified[0]), "income_eliminations").len(), 2);
        assert!(
            rows(data(&certified[0]), "eliminations")
                .iter()
                .all(|entry| text(entry, "code").starts_with("ELIM-IC-DECLARED-"))
        );
        let bytes = std::fs::read(&file).unwrap();
        let decoded = fa::ReportCertificate::decode(&bytes).unwrap();
        assert_eq!(decoded.known_at, known_at);
        assert_eq!(decoded.canonical_bytes().unwrap(), bytes);
        assert_eq!(
            decoded.selection,
            if functional {
                fa::ReportSelection::DeclaredFunctionalConsolidation {
                    period: "FY2026-P01".into(),
                }
            } else {
                fa::ReportSelection::DeclaredConsolidation {
                    period: "FY2026-P01".into(),
                }
            }
        );
        assert!(bytes.starts_with(if functional {
            fa::certificate::DECLARED_FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT
        } else {
            fa::certificate::DECLARED_CONSOLIDATION_CERTIFICATE_FORMAT
        }));
        let retained = format!("C:{}", text(data(&certified[1]), "oid"));
        for source in [retained.as_str(), file.to_str().unwrap()] {
            assert_eq!(ok(&path, &["replay", source])[0], certified[0]);
        }
        certificates.push((retained, file, certified[0].clone()));
    }

    // V6 and v7 intentionally keep the historical method. At this prefix the
    // accounts carry no roles, so old reports retain the full 165.00 gross.
    let mut legacy_files = Vec::new();
    {
        let keys = BookKeys::load(&path.join("book.keys")).unwrap();
        let mut book = Book::open_dir(&path, keys, Entropy::production()).unwrap();
        let producer = Capability::embedded(VId(7), &["read", "produce"]).unwrap();
        let head = book_head(&book);
        for (selection, format, name) in [
            (
                fa::ReportSelection::Consolidation {
                    period: "FY2026-P01".into(),
                },
                fa::certificate::CONSOLIDATION_CERTIFICATE_FORMAT,
                "legacy-native.cert",
            ),
            (
                fa::ReportSelection::FunctionalConsolidation {
                    period: "FY2026-P01".into(),
                },
                fa::certificate::FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT,
                "legacy-functional.cert",
            ),
        ] {
            let legacy = book
                .certify_report_with_history(VId(7), &producer, selection.clone(), Some(known_at))
                .unwrap()
                .unwrap();
            let bytes = legacy.certificate.canonical_bytes().unwrap();
            assert!(bytes.starts_with(format));
            let resident = book
                .certify_report(&producer, selection, Some(known_at))
                .unwrap()
                .unwrap();
            assert_eq!(resident.certificate.canonical_bytes().unwrap(), bytes);
            assert_eq!(
                book.replay_report(&producer, &fa::ReportCertificate::decode(&bytes).unwrap())
                    .unwrap()
                    .unwrap()
                    .canonical_bytes()
                    .unwrap(),
                legacy.certificate.output
            );
            let file = dir.join(name);
            std::fs::write(&file, bytes).unwrap();
            legacy_files.push(file);
        }
        assert_eq!(book_head(&book), head, "certification is a read");
    }
    let legacy_reports: Vec<_> = legacy_files
        .iter()
        .map(|file| {
            let replayed = ok(&path, &["replay", file.to_str().unwrap()]);
            assert_totals(&replayed[0], "165.00 USD");
            assert!(rows(data(&replayed[0]), "eliminations").is_empty());
            replayed[0].clone()
        })
        .collect();

    // Two adjacent witness ticks bracket the reports before the role changes.
    const LOWER: u64 = 1_773_576_000_000_000_000;
    const REQUESTED: u64 = LOWER + 5_000_000_000;
    let (lower, upper, trusted_key) = {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let witness = Capability::embedded(VId(7), &["witness"]).unwrap();
        let keys = BookKeys::load(&path.join("book.keys")).unwrap();
        let mut book = Book::open_dir(&path, keys, Entropy::production()).unwrap();
        let mut tick = |ns| {
            runtime
                .block_on(book.record_tick(&root, ns, true, &witness))
                .unwrap()
                .unwrap()
        };
        let lower = tick(LOWER);
        let upper = tick(LOWER + 10_000_000_000);
        (lower, upper, book.checkpoint_public_key())
    };

    // This checkpoint covers both clock ticks and all accounting at the
    // resolved sequence, but predates the report's eventual observation frontier.
    let earlier_state = ok(&path, &["checkpoint", "create", "--grant", "witness"]);
    let earlier_oid = text(data(&earlier_state[0]), "oid");

    // With roles assigned, the existing aggregate law handles the remaining
    // 40.00 only. The 125.00 already declared must never be eliminated twice.
    for (account, role) in [
        ("1100", "intercompany"),
        ("2000", "intercompany"),
        ("4000", "intercompany_activity"),
        ("6000", "intercompany_activity"),
    ] {
        ok(&path, &["chart", "role", account, role]);
    }
    let with_roles = ok(
        &path,
        &["consolidate", "--period", "FY2026-P01", "--certify"],
    );
    assert_totals(&with_roles[0], "0.00 USD");
    assert_eq!(rows(data(&with_roles[0]), "eliminations").len(), 5);
    assert_eq!(rows(data(&with_roles[0]), "income_eliminations").len(), 3);
    assert_eq!(
        rows(data(&with_roles[0]), "eliminations")
            .iter()
            .filter(|entry| text(entry, "code").starts_with("ELIM-IC-GROUP-"))
            .count(),
        1
    );
    // Reopen after the changes. Both bases must certify the earlier 40.00
    // gross, preserve the witness identities, and replay the full robot row.
    for functional in [false, true] {
        let file = dir.join(if functional {
            "functional-instant.cert"
        } else {
            "native-instant.cert"
        });
        let mut args = vec![
            "consolidate",
            "--period",
            "FY2026-P01",
            "--as-known-at",
            "2026-03-15T12:00:05Z",
            "--certificate-out",
            file.to_str().unwrap(),
        ];
        if functional {
            args.push("--functional");
        }
        let certified = ok(&path, &args);
        assert_totals(&certified[0], "40.00 USD");
        let certificate = fa::ReportCertificate::decode(&std::fs::read(&file).unwrap()).unwrap();
        let time = certificate.time_selection.unwrap();
        assert_eq!(time.resolution.requested_utc_ns, REQUESTED);
        let coordinate = certified[0]
            .get("coordinate")
            .and_then(|row| row.get("time_evidence"))
            .expect("consolidation publishes the retained clock evidence");
        assert_eq!(
            number(coordinate, "requested_utc_ns"),
            i128::from(REQUESTED)
        );
        assert_eq!(
            number(coordinate, "frontier"),
            i128::from(time.resolution.frontier)
        );
        assert_eq!(
            number(coordinate, "resolved_seq"),
            i128::from(certificate.known_at.0)
        );
        assert_eq!(time.lower_entry, lower.entry_ref.vid);
        assert_eq!(time.upper_entry, Some(upper.entry_ref.vid));
        assert_eq!(certificate.known_at.0, upper.recorded_at.0 - 1);
        let retained = format!("C:{}", text(data(&certified[1]), "oid"));
        assert_eq!(ok(&path, &["replay", &retained])[0], certified[0]);
        let (exit, stdout, _) = call(
            &path,
            &[
                "bundle",
                "produce",
                "--certificate",
                &retained,
                "--state",
                earlier_oid,
            ],
            None,
        );
        assert_eq!(exit, 3, "{stdout}");
        assert!(stdout.contains("FA-REF-126"), "{stdout}");
        assert!(
            stdout.contains(r#""command":"fa checkpoint create --grant witness""#),
            "{stdout}"
        );

        ok(&path, &["checkpoint", "create", "--grant", "witness"]);
        let bundle = file.with_extension("fab");
        let receipt = file.with_extension("receipt");
        ok(
            &path,
            &[
                "bundle",
                "produce",
                "--certificate",
                &retained,
                "--out",
                bundle.to_str().unwrap(),
                "--receipt-out",
                receipt.to_str().unwrap(),
            ],
        );
        let verified = fa_verify::report::verify_report_expected(
            &std::fs::read(bundle).unwrap(),
            &[trusted_key],
            None,
            Some(&std::fs::read(receipt).unwrap()),
            Some(&certificate.digest),
        )
        .unwrap();
        assert_eq!(verified.output, certificate.output);
        assert!(verified.consolidation.is_some());
        let observed = verified.time_selection.unwrap();
        assert_eq!(observed.requested_utc_ns, REQUESTED);
        assert_eq!(observed.frontier, time.resolution.frontier);
        assert_eq!(observed.resolved_seq, certificate.known_at.0);
        assert_eq!(observed.lower_entry, lower.entry_ref.vid.0);
        assert_eq!(observed.upper_entry, Some(upper.entry_ref.vid.0));
    }
    let role_certificate = format!("C:{}", text(data(&with_roles[1]), "oid"));

    ok(
        &path,
        &[
            "reverse",
            &originals[0],
            "--reason",
            "Duplicate",
            "--effective",
            "2026-02-15",
        ],
    );
    let january = ok(&path, &["consolidate", "--period", "FY2026-P01"]);
    assert_totals(&january[0], "0.00 USD");
    assert_eq!(rows(data(&january[0]), "eliminations").len(), 5);
    let february = ok(&path, &["consolidate", "--period", "FY2026-P02"]);
    assert_totals(&february[0], "0.00 USD");
    assert_eq!(rows(data(&february[0]), "eliminations").len(), 3);
    assert_eq!(rows(data(&february[0]), "income_eliminations").len(), 1);
    assert!(
        rows(data(&february[0]), "eliminations")
            .iter()
            .all(|entry| !text(entry, "code").contains("sale-100"))
    );
    assert!(
        text(&rows(data(&february[0]), "income_eliminations")[0], "code")
            .contains("sale-100-activity")
    );
    let status = ok(&path, &["certificate", "status", &role_certificate]);
    assert_eq!(text(data(&status[0]), "status"), "Current");

    // A later-recorded reversal effective in January supersedes that report;
    // the future-effective reversal above did not erase January's stock.
    ok(
        &path,
        &[
            "reverse",
            &originals[1],
            "--reason",
            "Duplicate",
            "--effective",
            "2026-01-25",
        ],
    );
    let january = ok(&path, &["consolidate", "--period", "FY2026-P01"]);
    assert_totals(&january[0], "0.00 USD");
    assert_eq!(rows(data(&january[0]), "eliminations").len(), 3);
    assert_eq!(rows(data(&january[0]), "income_eliminations").len(), 2);
    let status = ok(&path, &["certificate", "status", &role_certificate]);
    assert_eq!(text(data(&status[0]), "status"), "SupersededBy");
    assert_eq!(rows(data(&status[0]), "later_entries").len(), 1);

    for (retained, file, original) in &certificates {
        for source in [retained.as_str(), file.to_str().unwrap()] {
            assert_eq!(ok(&path, &["replay", source])[0], *original);
        }
    }
    for (file, original) in legacy_files.iter().zip(&legacy_reports) {
        assert_eq!(ok(&path, &["replay", file.to_str().unwrap()])[0], *original);
    }
    assert_eq!(ok(&path, &["replay", &role_certificate])[0], with_roles[0]);
}

#[path = "procedure_replay/extended.rs"]
mod extended;

#[path = "procedure_replay/all_families.rs"]
mod all_families;

#[test]
fn every_certificate_family_certifies_retains_replays_and_reports_status() {
    all_families::run();
}

fn call_human(book: &Path, args: &[&str]) -> (i32, String, String) {
    let result = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .env_remove("FA_BOOK")
        .output()
        .expect("spawn fa");
    (
        result.status.code().unwrap_or(-1),
        String::from_utf8(result.stdout).unwrap(),
        String::from_utf8(result.stderr).unwrap(),
    )
}

fn seed_calibration_entries(path: &Path, start: usize, count: usize) {
    let keys = BookKeys::load(&path.join("book.keys")).unwrap();
    let mut book = Book::open_dir(path, keys, Entropy::deterministic(20)).unwrap();
    let book_id = book.context().book_id;
    let usd = book.base_unit();
    let cash = account_vid(book_id, "1000");
    let exp = account_vid(book_id, "6000");
    let principal = VId(73);
    let cap = Capability::embedded(principal, &["read", "post"]).unwrap();
    let doc = fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"fa-r8zg.20-calibration-evidence".to_vec(),
    };
    book.add_document(&doc).unwrap().unwrap();
    let ev_ref = doc.evidence_ref(1);
    for idx in start..(start + count) {
        let day = DateDay::from_ymd(2026, 1, ((idx % 28) + 1) as u8).unwrap();
        // Mix varied non-round and round USD amounts across leading digits 1..9.
        let cents: i128 = if idx.is_multiple_of(7) {
            100_000 * i128::try_from((idx % 9) + 1).unwrap()
        } else {
            11_234 + i128::try_from(idx).unwrap() * 1_731
        };
        let legs = vec![
            fa_model::LegPayload::simple(
                fa_money::Side::Debit,
                exp,
                fa_money::Amount::new(usd, cents),
            ),
            fa_model::LegPayload::simple(
                fa_money::Side::Credit,
                cash,
                fa_money::Amount::new(usd, cents),
            ),
        ];
        let key = format!("cal-pop-{idx:04}");
        let intent_oid = fa_model::Oid(fa_model::domain_digest(
            b"fa:cal-pop-test:v1",
            &[key.as_bytes()],
        ));
        let proposal = fa_model::EntryPayload {
            schema_minor: 0,
            book_id,
            branch_id: fa_model::Id128::TRUNK,
            class: fa_model::EntryClass::ORIGINAL,
            effective_date: day,
            document_date: Some(day),
            description: book.seal_text(&format!("Calibration entry {idx}")).unwrap(),
            effective_period: None,
            unit_totals: fa_model::EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.into_bytes(),
            origin: fa_model::EntryOrigin::Intent {
                intent_oid,
                intent_kind: 1,
            },
            principal_ref: principal,
            session_ref: None,
            evidence: vec![ev_ref],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        book.post(fa_journal::PostRequest {
            proposal,
            approvals: Vec::new(),
            capability: cap.clone(),
            plan_certificate: None,
        })
        .unwrap()
        .unwrap();
    }
}

fn certify_on_book(path: &Path, procedure_id: &str) -> ProcedureCertificate {
    let keys = BookKeys::load(&path.join("book.keys")).unwrap();
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let vfs = cx.commit().with_restriction(UnixVfs::new);
    let book = runtime
        .block_on(AsyncBook::open_with_vfs(
            &cx,
            vfs,
            path,
            keys,
            Entropy::production(),
        ))
        .unwrap();
    let head = book.head(&cx).unwrap();
    let principal = VId(73);
    let cap = Capability::embedded(principal, &["read", "produce"]).unwrap();
    let mut request = ProcedureRequest::new(procedure_id, Inputs::default()).unwrap();
    request.known_at = Some(head);
    request.effective_through = Some(DateDay::from_ymd(2026, 1, 31).unwrap());
    book.certify_procedure(&cx, principal, &cap, &request)
        .unwrap()
        .unwrap()
        .certificate
}

/// Acceptance test 2 for `fa-r8zg.20`:
/// Without a cited retained `DetectorThresholdCard`, `benford.first_digit` at
/// population 16 and 196 reports `uncalibrated` and `jet.round_amounts` at 196
/// reports `measured_synthetic` (with the no-claim disclosure). Neither run
/// emits `split_conformal_calibrated` in its FADC v2 decision card.
#[test]
fn run_without_a_threshold_card_never_claims_calibration() {
    let dir = temp();
    let path = dir.join("book");
    ok(
        &path,
        &["book", "create", "--name", "Honest Calibration Co"],
    );
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Expense","type":"Expense","unit":"USD"}]}"#,
    )
    .unwrap();
    ok(&path, &["chart", "import", chart.to_str().unwrap()]);
    ok(&path, &["period", "create", "--fiscal-year", "2026"]);
    ok(&path, &["period", "open", "FY2026-P01"]);

    // 1. Population 16: benford.first_digit is uncalibrated on both JSON and human surfaces,
    //    and its certified FADC v2 decision card pins registry_default / Uncalibrated.
    seed_calibration_entries(&path, 0, 16);
    let benford_16 = ok(&path, &["procedure", "run", "benford.first_digit"]);
    let cal_16 = text(data(&benford_16[0]), "calibration");
    assert!(
        cal_16.starts_with("Calibration: uncalibrated"),
        "expected uncalibrated at pop 16, got: {cal_16}"
    );
    assert!(!cal_16.contains("split_conformal"), "{cal_16}");
    let (hcode, hout, herr) = call_human(&path, &["procedure", "run", "benford.first_digit"]);
    assert_eq!(hcode, 0, "{hout}\n{herr}");
    assert!(hout.contains("Calibration: uncalibrated"), "{hout}");

    let cert_16 = certify_on_book(&path, "benford.first_digit");
    let dc_16 = &cert_16.report().decision_card;
    assert_eq!(dc_16.version, fa_policy::DECISION_CARD_VERSION_V2);
    assert_eq!(dc_16.chosen.action, "registry_default");
    assert_eq!(dc_16.reason, fa_policy::DecisionReason::Uncalibrated);
    assert_eq!(dc_16.cited_threshold_card, None);

    // 2. Population 196 (well past the former hardcoded 100 cutoff):
    //    benford.first_digit STILL reports uncalibrated, and jet.round_amounts
    //    reports measured_synthetic with its explicit no-claim sentence; neither
    //    ever claims split_conformal_calibrated.
    seed_calibration_entries(&path, 16, 180);
    let benford_196 = ok(&path, &["procedure", "run", "benford.first_digit"]);
    let cal_196 = text(data(&benford_196[0]), "calibration");
    assert!(
        cal_196.starts_with("Calibration: uncalibrated"),
        "expected uncalibrated at pop 196, got: {cal_196}"
    );
    assert!(!cal_196.contains("split_conformal"), "{cal_196}");

    let cert_b196 = certify_on_book(&path, "benford.first_digit");
    let dc_b196 = &cert_b196.report().decision_card;
    assert_eq!(dc_b196.version, fa_policy::DECISION_CARD_VERSION_V2);
    assert_eq!(dc_b196.chosen.action, "registry_default");
    assert_eq!(dc_b196.reason, fa_policy::DecisionReason::Uncalibrated);
    assert_eq!(dc_b196.cited_threshold_card, None);

    let round_196 = ok(&path, &["procedure", "run", "jet.round_amounts"]);
    let round_cal = text(data(&round_196[0]), "calibration");
    assert!(
        round_cal.starts_with("Calibration: measured_synthetic"),
        "expected measured_synthetic at pop 196, got: {round_cal}"
    );
    assert!(
        round_cal.contains(fa_lantern::MEASURED_SYNTHETIC_NO_CLAIM),
        "measured_synthetic must carry explicit no-claim disclosure: {round_cal}"
    );
    assert!(!round_cal.contains("split_conformal"), "{round_cal}");
    let (hcode, hout, herr) = call_human(&path, &["procedure", "run", "jet.round_amounts"]);
    assert_eq!(hcode, 0, "{hout}\n{herr}");
    assert!(hout.contains("Calibration: measured_synthetic"), "{hout}");

    let cert_r196 = certify_on_book(&path, "jet.round_amounts");
    let dc_r196 = &cert_r196.report().decision_card;
    // The population is the whole journal prefix: the chart, the periods'
    // creation and the period's opening are three entries of their own.
    assert_eq!(cert_r196.report().population, 196 + 3);
    assert_eq!(dc_r196.version, fa_policy::DECISION_CARD_VERSION_V2);
    assert_eq!(dc_r196.chosen.action, "registry_default");
    assert_eq!(dc_r196.reason, fa_policy::DecisionReason::Uncalibrated);
    assert_eq!(dc_r196.cited_threshold_card, None);
}

/// Acceptance test 4 for `fa-r8zg.20`:
/// Historical FADC v1 procedure certificates replay byte-for-byte through `fa replay`,
/// keep their exact certificate digest, and disclose in human mode that the v1
/// `split_conformal_calibrated` label did not reflect split-conformal calibration.
#[test]
fn v1_decision_cards_replay_byte_for_byte() {
    let dir = temp();
    let path = dir.join("book");
    ok(&path, &["book", "create", "--name", "Legacy V1 Replay Co"]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Expense","type":"Expense","unit":"USD"}]}"#,
    )
    .unwrap();
    ok(&path, &["chart", "import", chart.to_str().unwrap()]);
    ok(&path, &["period", "create", "--fiscal-year", "2026"]);
    ok(&path, &["period", "open", "FY2026-P01"]);
    seed_calibration_entries(&path, 0, 105);

    // Certify after 105 postings (v2 card), then build the exact historical v1
    // certificate bytes that predated `fa-r8zg.20`. The population also counts
    // the chart, the periods' creation and the period's opening.
    let v2_cert = certify_on_book(&path, "jet.round_amounts");
    let report = v2_cert.report();
    assert_eq!(report.population, 105 + 3);
    assert_eq!(
        report.decision_card.version,
        fa_policy::DECISION_CARD_VERSION_V2
    );

    let policy_oid = fa_policy::Steward::embedded().unwrap().policy_oid;
    let v1_card = fa_policy::decide_lantern_threshold_v1(
        Some(policy_oid),
        policy_oid,
        &report.procedure,
        report.version,
        &report.parameters,
        report.population,
    );
    assert_eq!(v1_card.version, fa_policy::DECISION_CARD_VERSION_V1);
    assert_eq!(v1_card.chosen.action, fa_policy::CALIBRATED_ACTION_NAME);
    let v1_card_bytes = v1_card.canonical_bytes().unwrap();
    let v1_card_digest = v1_card.digest().unwrap();

    let v2_cert_bytes = v2_cert.canonical_bytes().unwrap();
    let v2_body = &v2_cert_bytes[..v2_cert_bytes.len() - 32];
    let mut r = fa_model::Reader::new(v2_body);
    let _fmt = r.bytes(64, "format").unwrap();
    let _source = r.bytes(64 * 1024 * 1024, "source").unwrap();
    let _approvals = r.bytes(1024 * 1024, "approvals").unwrap();
    let _registry: [u8; 32] = r.fixed("registry").unwrap();
    let _producer = r.u128("producer").unwrap();
    let _cap: [u8; 32] = r.fixed("cap").unwrap();
    let v2_output = r.bytes(32 * 1024 * 1024, "output").unwrap();
    r.finish().unwrap();

    let prefix_len = v2_body.len() - (4 + v2_output.len());
    let v2_card_bytes = report.decision_card.canonical_bytes().unwrap();
    // The older output format ended with its decision card: it had neither the
    // cited threshold card (none here) nor the coverage that follow it now.
    let mut coverage = fa_model::Writer::new();
    coverage.u8(0);
    report
        .coverage
        .as_ref()
        .expect("a new run states its coverage")
        .encode(&mut coverage);
    let through_card = v2_output
        .strip_suffix(coverage.finish().unwrap().as_slice())
        .expect("the coverage ends the output");
    let old_tail = 4 + v2_card_bytes.len() + 32;
    assert!(through_card.ends_with(&report.decision_card_digest));

    let mut v1_output = Vec::with_capacity(through_card.len() - old_tail + 4 + v1_card_bytes.len());
    v1_output.extend_from_slice(&22u32.to_le_bytes());
    v1_output.extend_from_slice(b"fa:procedure-output:v1");
    v1_output.extend_from_slice(&through_card[4 + 22..through_card.len() - old_tail]);
    v1_output.extend_from_slice(&(v1_card_bytes.len() as u32).to_le_bytes());
    v1_output.extend_from_slice(&v1_card_bytes);
    v1_output.extend_from_slice(&v1_card_digest);

    let mut v1_body = Vec::with_capacity(prefix_len + 4 + v1_output.len());
    v1_body.extend_from_slice(&v2_body[..prefix_len]);
    v1_body.extend_from_slice(&(v1_output.len() as u32).to_le_bytes());
    v1_body.extend_from_slice(&v1_output);
    let v1_digest = fa_model::domain_digest(b"fa:procedure-certificate-digest:v1", &[&v1_body]);
    let mut v1_cert_bytes = v1_body;
    v1_cert_bytes.extend_from_slice(&v1_digest);

    // Decode verifies canonical round-trip byte-for-byte.
    let v1_cert = ProcedureCertificate::decode(&v1_cert_bytes).expect("decode legacy v1 cert");
    assert_eq!(v1_cert.canonical_bytes().unwrap(), v1_cert_bytes);
    assert_eq!(
        v1_cert.report().decision_card.version,
        fa_policy::DECISION_CARD_VERSION_V1
    );
    assert_eq!(v1_cert.digest(), &v1_digest);

    let cert_file = dir.join("legacy-v1.cert");
    std::fs::write(&cert_file, &v1_cert_bytes).unwrap();

    // Real `fa` binary replays the v1 certificate byte-for-byte with its original digest.
    let replayed = ok(&path, &["replay", cert_file.to_str().unwrap()]);
    assert_eq!(replayed.len(), 1);
    assert_eq!(text(&replayed[0], "event"), "procedure_run");
    assert_eq!(text(&replayed[0], "certificate"), hex(&v1_digest));
    assert_eq!(text(data(&replayed[0]), "procedure"), "jet.round_amounts");
    assert_eq!(number(data(&replayed[0]), "population"), 105 + 3);

    // Status stays Current for the legacy v1 certificate.
    let status = ok(
        &path,
        &["certificate", "status", cert_file.to_str().unwrap()],
    );
    assert_eq!(text(data(&status[0]), "status"), "Current");

    // Human output explicitly discloses that the v1 label did not reflect calibration.
    let (hcode, hout, herr) = call_human(&path, &["replay", cert_file.to_str().unwrap()]);
    assert_eq!(hcode, 0, "{hout}\n{herr}");
    assert!(
        hout.contains(
            "note: retained v1 decision-card label `split_conformal_calibrated` did not reflect split-conformal calibration"
        ),
        "human replay must disclose v1 label history:\n{hout}"
    );
}

/// Acceptance test 3 for `fa-r8zg.20`:
/// End-to-end `fa procedure calibrate ... --output <card>` -> `fa document add` ->
/// `fa procedure run --threshold-card <oid>` binds the calibrated threshold,
/// prints `Calibration: split_conformal` with the exchangeability disclosure,
/// and refuses unretained cards, wrong procedure/version, conflicting `--param`,
/// post-prefix cards, overlapping calibration entries, and wide-interval false claims.
#[test]
fn calibrate_then_run_binds_the_threshold_card() {
    let dir = temp();
    let path = dir.join("book");
    ok(
        &path,
        &["book", "create", "--name", "Threshold Card Binding Co"],
    );
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Expense","type":"Expense","unit":"USD"}]}"#,
    )
    .unwrap();
    ok(&path, &["chart", "import", chart.to_str().unwrap()]);
    ok(&path, &["period", "create", "--fiscal-year", "2026"]);
    ok(&path, &["period", "open", "FY2026-P01"]);

    let doc = dir.join("src.txt");
    std::fs::write(&doc, "Source invoice for threshold card binding test").unwrap();
    let src_oid = text(
        data(
            &ok(
                &path,
                &[
                    "document",
                    "add",
                    doc.to_str().unwrap(),
                    "--kind",
                    "Invoice",
                    "--grade",
                    "HumanUpload",
                ],
            )[0],
        ),
        "oid",
    )
    .to_string();

    // Post 3 entries (one round-at-100, two non-round) and record the first
    // entry's digest for the overlap planted-negative check.
    let intent_round = dir.join("e1.json");
    std::fs::write(
        &intent_round,
        r#"{"idempotency_key":"tc-round-1","effective_date":"2026-01-10","legs":[{"side":"credit","account":"1000","amount":"500.00 USD"},{"side":"debit","account":"6000","amount":"500.00 USD"}]}"#,
    )
    .unwrap();
    let posted_round = ok(
        &path,
        &[
            "post",
            "--intent",
            intent_round.to_str().unwrap(),
            "--evidence",
            &src_oid,
        ],
    );
    let posted_entry_digest = text(data(&posted_round[0]), "entry_digest").to_string();
    assert_eq!(posted_entry_digest.len(), 64);

    post(
        &path,
        &dir,
        &src_oid,
        "tc-plain-1",
        11,
        "1000",
        "6000",
        "12.34 USD",
    );
    post(
        &path,
        &dir,
        &src_oid,
        "tc-plain-2",
        12,
        "1000",
        "6000",
        "45.67 USD",
    );

    let keys = BookKeys::load(&path.join("book.keys")).unwrap();
    let head_before_card =
        book_head(&Book::open_dir(&path, keys.clone(), Entropy::production()).unwrap());

    // Build a genuine narrow-interval calibration corpus (200 clean + 200+200 labeled)
    // with 200 disjoint external calibration entry digests.
    let clean_scores_json = (0..200)
        .map(|i| (i % 3).to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let labeled_items_json = (0..200)
        .map(|_| r#"{"score": 2, "anomaly": false}"#)
        .chain((0..200).map(|_| r#"{"score": 3, "anomaly": true}"#))
        .collect::<Vec<_>>()
        .join(", ");
    let disjoint_entries_json = (1u64..=200)
        .map(|i| format!(r#""{:064x}""#, i))
        .collect::<Vec<_>>()
        .join(", ");
    let cal_file = dir.join("cal-disjoint.json");
    std::fs::write(
        &cal_file,
        format!(
            r#"{{"clean_scores": [{clean_scores_json}], "labeled_items": [{labeled_items_json}], "candidate_thresholds": [1, 2, 3, 4], "calibration_entries": [{disjoint_entries_json}]}}"#
        ),
    )
    .unwrap();

    let card_file = dir.join("round_amounts.tcard");
    let cal_events = ok(
        &path,
        &[
            "procedure",
            "calibrate",
            "jet.round_amounts",
            "--parameter",
            "round_power",
            "--file",
            cal_file.to_str().unwrap(),
            "--alpha-bps",
            "1500",
            "--delta-bps",
            "500",
            "--output",
            card_file.to_str().unwrap(),
        ],
    );
    assert_eq!(text(&cal_events[0], "event"), "procedure_calibrated");
    assert_eq!(number(data(&cal_events[0]), "selected_threshold"), 2);
    assert_eq!(
        data(&cal_events[0]).get("used_fallback"),
        Some(&Json::Bool(false))
    );
    assert!(card_file.exists());

    // --output never overwrites an existing file.
    let (ow_exit, ow_out, _) = call(
        &path,
        &[
            "procedure",
            "calibrate",
            "jet.round_amounts",
            "--parameter",
            "round_power",
            "--file",
            cal_file.to_str().unwrap(),
            "--alpha-bps",
            "1500",
            "--delta-bps",
            "500",
            "--output",
            card_file.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(ow_exit, 2, "{ow_out}");

    // Retain the canonical card as a Workpaper document in the book.
    let added = ok(
        &path,
        &[
            "document",
            "add",
            card_file.to_str().unwrap(),
            "--kind",
            "Workpaper",
            "--mime",
            "application/vnd.franken.threshold-card.v1",
            "--grade",
            "HumanUpload",
        ],
    );
    let card_oid = text(data(&added[0]), "oid").to_string();

    // 1. Positive path: running with --threshold-card <oid> applies round_power=2
    //    and reports Calibration: split_conformal with exchangeability disclosure.
    let run_events = ok(
        &path,
        &[
            "procedure",
            "run",
            "jet.round_amounts",
            "--threshold-card",
            &card_oid,
        ],
    );
    assert_eq!(run_events.len(), 1);
    let rd = data(&run_events[0]);
    assert_eq!(text(rd, "procedure"), "jet.round_amounts");
    let params = rd.get("parameters").and_then(Json::as_arr).unwrap();
    let round_power = params
        .iter()
        .find(|p| text(p, "name") == "round_power")
        .map(|p| number(p, "value"))
        .unwrap();
    assert_eq!(round_power, 2);
    let cal_line = text(rd, "calibration");
    assert!(
        cal_line.starts_with("Calibration: split_conformal"),
        "expected split_conformal calibration, got: {cal_line}"
    );
    assert!(cal_line.contains("alpha = 15.00%"), "{cal_line}");
    assert!(cal_line.contains("n = 200"), "{cal_line}");
    assert!(
        cal_line.contains(fa_lantern::EXCHANGEABILITY_STATEMENT),
        "{cal_line}"
    );

    // Human mode prints the same Calibration: split_conformal line.
    let (hcode, hout, herr) = call_human(
        &path,
        &[
            "procedure",
            "run",
            "jet.round_amounts",
            "--threshold-card",
            &card_oid,
        ],
    );
    assert_eq!(hcode, 0, "{hout}\n{herr}");
    assert!(hout.contains("Calibration: split_conformal"), "{hout}");

    // 1b. Certified end-to-end path: calibrate -> retain -> run --threshold-card --certify
    //     -> replay -> certificate status -> bundle produce -> independent fa-verify report.
    let cert_file = dir.join("calibrated-v2.cert");
    let cert_events = ok(
        &path,
        &[
            "procedure",
            "run",
            "jet.round_amounts",
            "--threshold-card",
            &card_oid,
            "--certify",
            "--certificate-out",
            cert_file.to_str().unwrap(),
        ],
    );
    assert_eq!(cert_events.len(), 2);
    assert_eq!(text(&cert_events[0], "event"), "procedure_run");
    assert!(text(data(&cert_events[0]), "calibration").starts_with("Calibration: split_conformal"));
    assert_eq!(text(&cert_events[1], "event"), "report_certificate");
    assert_eq!(
        text(data(&cert_events[1]), "output_format"),
        "fa:procedure-output:v2"
    );
    let cert_digest_hex = text(&cert_events[0], "certificate").to_string();
    let locator = format!("C:{cert_digest_hex}");

    // `fa replay` reproduces the certified calibrated run and its `split_conformal` status.
    let replayed_cal = ok(&path, &["replay", cert_file.to_str().unwrap()]);
    assert_eq!(text(&replayed_cal[0], "event"), "procedure_run");
    assert_eq!(text(&replayed_cal[0], "certificate"), cert_digest_hex);
    assert!(
        text(data(&replayed_cal[0]), "calibration").starts_with("Calibration: split_conformal")
    );
    let status_cal = ok(&path, &["certificate", "status", &locator]);
    assert_eq!(text(data(&status_cal[0]), "status"), "Current");

    // Sign a checkpoint and produce a portable report bundle verified offline by `fa-verify`.
    ok(&path, &["checkpoint", "create", "--grant", "witness"]);
    let signed_cp = ok(&path, &["proof", "signed-checkpoint"]);
    let cp_data = data(&signed_cp[0]);
    let state_oid = text(cp_data, "state_oid").to_string();
    let bundle_events = ok(
        &path,
        &[
            "bundle",
            "produce",
            "--certificate",
            &locator,
            "--state",
            &state_oid,
        ],
    );
    let bdata = data(&bundle_events[0]);
    let unhex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let bundle_bytes = unhex(text(bdata, "bytes"));
    let receipt_bytes = unhex(text(bdata, "receipt"));
    let cp_bytes = unhex(text(cp_data, "bytes"));
    let key_bytes: [u8; 32] = unhex(text(cp_data, "checkpoint_public_key"))
        .try_into()
        .unwrap();
    let cert_digest_bytes: [u8; 32] = unhex(&cert_digest_hex).try_into().unwrap();
    let verified_cp = fa_verify::verify_checkpoint(&cp_bytes, &[key_bytes]).unwrap();
    let verified = fa_verify::report::verify_report_expected(
        &bundle_bytes,
        &[key_bytes],
        Some(&verified_cp.checkpoint),
        Some(&receipt_bytes),
        Some(&cert_digest_bytes),
    )
    .expect("fa-verify must verify calibrated v2 procedure bundle offline");
    let vproc = verified.procedure.expect("verified procedure");
    assert!(matches!(
        vproc.calibration,
        fa_verify::report::VerifiedProcedureCalibration::SplitConformal {
            alpha_bps: 1500,
            sample_size: 200,
            chosen_calibrated: true,
            ..
        }
    ));

    let fab_path = dir.join("calibrated.fab");
    let rec_path = dir.join("calibrated.receipt");
    std::fs::write(&fab_path, &bundle_bytes).unwrap();
    std::fs::write(&rec_path, &receipt_bytes).unwrap();
    let verify_args = [
        "report",
        fab_path.to_str().unwrap(),
        "--key",
        text(cp_data, "checkpoint_public_key"),
        "--receipt",
        rec_path.to_str().unwrap(),
        "--expect",
        &cert_digest_hex,
        "--json",
    ]
    .map(str::to_string);
    let verify_cli = fa_verify::cli::run(&verify_args, &|p| std::fs::read(p));
    assert_eq!(
        verify_cli.exit, 0,
        "{}\n{}",
        verify_cli.stdout, verify_cli.stderr
    );
    assert!(
        verify_cli
            .stdout
            .contains("\"calibration\":\"split_conformal\""),
        "{}",
        verify_cli.stdout
    );
    assert!(
        verify_cli.stdout.contains("\"procedure_calibration\""),
        "{}",
        verify_cli.stdout
    );

    // 2. Planted negative: unretained OID refuses with exit 3 (FA-REF-081).
    let missing_oid = "ff".repeat(32);
    let (exit, out, _) = call(
        &path,
        &[
            "procedure",
            "run",
            "jet.round_amounts",
            "--threshold-card",
            &missing_oid,
        ],
        None,
    );
    assert_eq!(exit, 3, "{out}");
    assert!(out.contains("FA-REF-081"), "{out}");

    // 3. Planted negative: card retained AFTER --known-at refuses with exit 3 (FA-REF-081).
    let before_str = head_before_card.0.to_string();
    let (exit, out, _) = call(
        &path,
        &[
            "procedure",
            "run",
            "jet.round_amounts",
            "--known-at",
            &before_str,
            "--threshold-card",
            &card_oid,
        ],
        None,
    );
    assert_eq!(exit, 3, "{out}");
    assert!(out.contains("FA-REF-081"), "{out}");

    // 4. Planted negative: wrong procedure refuses (exit 2).
    let (exit, out, _) = call(
        &path,
        &[
            "procedure",
            "run",
            "benford.first_digit",
            "--threshold-card",
            &card_oid,
        ],
        None,
    );
    assert_eq!(exit, 2, "{out}");

    // 5. Planted negative: wrong procedure version refuses (exit 2).
    let (exit, out, _) = call(
        &path,
        &[
            "procedure",
            "run",
            "jet.round_amounts@1",
            "--threshold-card",
            &card_oid,
        ],
        None,
    );
    assert_eq!(exit, 2, "{out}");

    // 6. Planted negative: conflicting explicit --param refuses (exit 2).
    let (exit, out, _) = call(
        &path,
        &[
            "procedure",
            "run",
            "jet.round_amounts",
            "--threshold-card",
            &card_oid,
            "--param",
            "round_power=3",
        ],
        None,
    );
    assert_eq!(exit, 2, "{out}");

    // 7. Planted negative: overlapping calibration entry refuses (exit 3).
    let overlapping_entries_json = std::iter::once(format!(r#""{posted_entry_digest}""#))
        .chain((2u64..=200).map(|i| format!(r#""{:064x}""#, i)))
        .collect::<Vec<_>>()
        .join(", ");
    let overlap_json = dir.join("cal-overlap.json");
    std::fs::write(
        &overlap_json,
        format!(
            r#"{{"clean_scores": [{clean_scores_json}], "labeled_items": [{labeled_items_json}], "candidate_thresholds": [1, 2, 3, 4], "calibration_entries": [{overlapping_entries_json}]}}"#
        ),
    )
    .unwrap();
    let overlap_card = dir.join("overlap.tcard");
    ok(
        &path,
        &[
            "procedure",
            "calibrate",
            "jet.round_amounts",
            "--parameter",
            "round_power",
            "--file",
            overlap_json.to_str().unwrap(),
            "--alpha-bps",
            "1500",
            "--delta-bps",
            "500",
            "--output",
            overlap_card.to_str().unwrap(),
        ],
    );
    let overlap_oid = text(
        data(
            &ok(
                &path,
                &[
                    "document",
                    "add",
                    overlap_card.to_str().unwrap(),
                    "--kind",
                    "Workpaper",
                    "--mime",
                    "application/vnd.franken.threshold-card.v1",
                    "--grade",
                    "HumanUpload",
                ],
            )[0],
        ),
        "oid",
    )
    .to_string();
    let (exit, out, _) = call(
        &path,
        &[
            "procedure",
            "run",
            "jet.round_amounts",
            "--threshold-card",
            &overlap_oid,
        ],
        None,
    );
    assert_eq!(exit, 3, "overlapping calibration entry must refuse: {out}");
    assert!(!out.contains("split_conformal"), "{out}");
    let posted_vid = text(data(&posted_round[0]), "vid");
    assert!(
        out.contains(posted_vid),
        "the refusal names the entry that was used for calibration: {out}"
    );
    assert!(
        out.contains("`fa procedure run jet.round_amounts`"),
        "{out}"
    );

    // 8. Planted negative: small labeled sample (4 items -> wide Wilson interval)
    //    falls back to registry_default and NEVER claims split_conformal.
    let wide_json = dir.join("cal-wide.json");
    std::fs::write(
        &wide_json,
        format!(
            r#"{{"clean_scores": [{clean_scores_json}], "labeled_items": [{{"score": 2, "anomaly": false}}, {{"score": 2, "anomaly": false}}, {{"score": 3, "anomaly": true}}, {{"score": 3, "anomaly": true}}], "candidate_thresholds": [1, 2, 3, 4], "calibration_entries": [{disjoint_entries_json}]}}"#
        ),
    )
    .unwrap();
    let wide_card = dir.join("wide.tcard");
    let wide_cal = ok(
        &path,
        &[
            "procedure",
            "calibrate",
            "jet.round_amounts",
            "--parameter",
            "round_power",
            "--file",
            wide_json.to_str().unwrap(),
            "--alpha-bps",
            "1500",
            "--delta-bps",
            "500",
            "--output",
            wide_card.to_str().unwrap(),
        ],
    );
    assert_eq!(
        data(&wide_cal[0]).get("used_fallback"),
        Some(&Json::Bool(true)),
        "4 labeled items must trigger Wilson-width fallback"
    );
    let wide_oid = text(
        data(
            &ok(
                &path,
                &[
                    "document",
                    "add",
                    wide_card.to_str().unwrap(),
                    "--kind",
                    "Workpaper",
                    "--mime",
                    "application/vnd.franken.threshold-card.v1",
                    "--grade",
                    "HumanUpload",
                ],
            )[0],
        ),
        "oid",
    )
    .to_string();
    let wide_run = ok(
        &path,
        &[
            "procedure",
            "run",
            "jet.round_amounts",
            "--threshold-card",
            &wide_oid,
        ],
    );
    let wide_cal_line = text(data(&wide_run[0]), "calibration");
    assert!(
        !wide_cal_line.contains("split_conformal"),
        "wide-interval fallback must never claim split_conformal: {wide_cal_line}"
    );
    assert!(
        wide_cal_line.starts_with("Calibration: uncalibrated"),
        "wide-interval fallback at overridden round_power=2 must report uncalibrated: {wide_cal_line}"
    );
}
