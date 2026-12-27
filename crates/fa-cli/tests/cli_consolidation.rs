//! End-to-end CLI multi-book consolidation and offline `fa-verify::multi_book`
//! Čech cocycle + ownership-partition verification (`fa-r8zg.2`).
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa::consolidation::multi_book::{
    Account, AccountBalance, AccountMapping, BookMemberInput, BookSnapshot, ChartMapping,
    CurrentRateMemberTranslation, EquityTranslationLayer, IncomeCloseState,
    MultiBookConsolidationInput, OwnershipSpec, TranslatedConsolidationOptions, TranslationOpening,
    audit_translated_cocycle, consolidate_multi_book_translated, verify_translated_multi_book_run,
};
use fa_cli::json::{self, Json};
use fa_journal::{FxRateDocument, FxRatePurpose, FxRateTerms};
use fa_model::{Id128, Oid};
use fa_money::rate::{ArithmeticBudget, BudgetLimits};
use fa_money::{RoundingLaw, UnitId, UnitRegistry};
use fa_time::DateDay;
use fa_verify::multi_book::{
    MultiBookCocycleExpectation, verify_ownership_partition_bps,
    verify_translated_multi_book_cocycle,
};

fn temporary_dir() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let path = std::env::temp_dir().join(format!(
            "fa-cli-consolidation-e2e-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => return path,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => panic!("temp dir: {err}"),
        }
    }
}

fn run_fa(cwd: &Path, book: &Path, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .current_dir(cwd)
        .arg("--book")
        .arg(book)
        .args(args)
        .args(["--json", "--via", "direct"])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env_remove("FA_KEYS")
        .output()
        .expect("spawn fa");
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    (output.status.code().unwrap_or(-1), stdout, stderr)
}

fn ok_data(cwd: &Path, book: &Path, args: &[&str]) -> Json {
    let (code, stdout, stderr) = run_fa(cwd, book, args);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(code, 0, "fa {args:?} failed:\n{stdout}");
    json::parse(stdout.lines().last().expect("robot event"))
        .expect("valid json")
        .get("data")
        .expect("data payload")
        .clone()
}

fn write_file(dir: &Path, name: &str, contents: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write fixture file");
    path.to_str().expect("utf8 path").to_string()
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).and_then(Json::as_str).expect(key)
}

fn rows<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value.get(key).and_then(Json::as_arr).expect(key)
}

fn head_seq(cwd: &Path, book: &Path) -> u64 {
    let (code, stdout, stderr) = run_fa(cwd, book, &["book", "info"]);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(code, 0, "fa book info failed: {stdout}");
    let event = json::parse(stdout.lines().last().expect("robot event")).expect("valid json");
    match event
        .get("coordinate")
        .expect("coordinate")
        .get("known_at")
        .expect("known_at")
    {
        Json::Int(v) => u64::try_from(*v).expect("u64 known_at"),
        other => panic!("known_at is not an integer: {other:?}"),
    }
}

#[test]
fn multi_book_consolidation_and_verify_e2e() {
    // Part 1: Real end-to-end CLI consolidation across persisted USD group/parent
    // and CAD subsidiary books (80% parent / 20% NCI) via `fa consolidate`.
    let dir = temporary_dir();
    let group = dir.join("group");
    let parent = dir.join("parent");
    let sub = dir.join("subsidiary");

    ok_data(
        &dir,
        &group,
        &[
            "book",
            "create",
            "--name",
            "Group",
            "--entity",
            "P:Parent",
            "--entity",
            "S:Subsidiary",
        ],
    );
    ok_data(
        &dir,
        &parent,
        &[
            "book",
            "create",
            "--name",
            "Parent USD",
            "--entity",
            "LP:Local Parent",
        ],
    );
    ok_data(
        &dir,
        &sub,
        &[
            "book",
            "create",
            "--name",
            "Sub CAD",
            "--base-unit",
            "CAD",
            "--entity",
            "LS:Local Sub",
        ],
    );

    let charts = [
        (
            &group,
            "group-chart.json",
            r#"{"accounts":[
{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
{"code":"1500","name":"Investment","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},
{"code":"3000","name":"Capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},
{"code":"3100","name":"Retained earnings","type":"Equity","unit":"USD","roles":["retained_earnings"]},
{"code":"3200","name":"NCI","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},
{"code":"3300","name":"CTA","type":"Equity","unit":"USD"},
{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
{"code":"5000","name":"Expense","type":"Expense","unit":"USD"},
{"code":"5900","name":"NCI income","type":"Expense","unit":"USD","roles":["noncontrolling_interest_income"]}]}"#,
        ),
        (
            &parent,
            "parent-chart.json",
            r#"{"accounts":[
{"code":"P100","name":"Parent cash","type":"Asset","unit":"USD"},
{"code":"P150","name":"Parent investment","type":"Asset","unit":"USD"},
{"code":"P300","name":"Parent capital","type":"Equity","unit":"USD"},
{"code":"P400","name":"Parent revenue","type":"Revenue","unit":"USD"}]}"#,
        ),
        (
            &sub,
            "sub-chart.json",
            r#"{"accounts":[
{"code":"S100","name":"Sub cash","type":"Asset","unit":"CAD"},
{"code":"S300","name":"Sub capital","type":"Equity","unit":"CAD","roles":["contributed_capital"]},
{"code":"S310","name":"Sub RE","type":"Equity","unit":"CAD","roles":["retained_earnings"]},
{"code":"S400","name":"Sub revenue","type":"Revenue","unit":"CAD"},
{"code":"S500","name":"Sub expense","type":"Expense","unit":"CAD"}]}"#,
        ),
    ];
    for (book, filename, body) in charts {
        let path = write_file(&dir, filename, body);
        ok_data(&dir, book, &["chart", "import", &path]);
        ok_data(&dir, book, &["period", "create", "--fiscal-year", "2026"]);
        ok_data(&dir, book, &["period", "open", "FY2026-P03"]);
    }

    let add_ev = |book: &Path, name: &str| -> String {
        let p = write_file(&dir, name, "evidence body");
        text(
            &ok_data(
                &dir,
                book,
                &[
                    "document",
                    "add",
                    &p,
                    "--kind",
                    "Invoice",
                    "--grade",
                    "HumanUpload",
                ],
            ),
            "oid",
        )
        .to_string()
    };
    let p_ev = add_ev(&parent, "p-ev.txt");
    let s_ev = add_ev(&sub, "s-ev.txt");

    let post_entry = |book: &Path,
                      entity: &str,
                      unit: &str,
                      ev: &str,
                      date: &str,
                      key: &str,
                      legs: &[(&str, &str, &str)]| {
        let legs_json = legs
            .iter()
            .map(|(side, acct, amt)| {
                format!(
                    r#"{{"side":"{side}","account":"{acct}","amount":"{amt} {unit}","entity":"{entity}"}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let path = write_file(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{date}","evidence":["{ev}"],"legs":[{legs_json}]}}"#
            ),
        );
        ok_data(&dir, book, &["post", "--intent", &path]);
    };

    post_entry(
        &parent,
        "LP",
        "USD",
        &p_ev,
        "2026-03-01",
        "p-cap",
        &[
            ("debit", "P100", "10000.00"),
            ("credit", "P300", "10000.00"),
        ],
    );
    post_entry(
        &parent,
        "LP",
        "USD",
        &p_ev,
        "2026-03-01",
        "p-inv",
        &[("debit", "P150", "5600.00"), ("credit", "P100", "5600.00")],
    );
    post_entry(
        &sub,
        "LS",
        "CAD",
        &s_ev,
        "2026-03-01",
        "s-cap",
        &[
            ("debit", "S100", "10000.00"),
            ("credit", "S300", "10000.00"),
        ],
    );
    post_entry(
        &sub,
        "LS",
        "CAD",
        &s_ev,
        "2026-03-15",
        "s-trade",
        &[
            ("debit", "S100", "2000.00"),
            ("debit", "S500", "1000.00"),
            ("credit", "S400", "3000.00"),
        ],
    );

    let add_rate = |name: &str, purpose: &str, date: &str, num: &str, den: &str| -> String {
        let path = write_file(
            &dir,
            &format!("{name}.json"),
            &format!(
                r#"{{"base_unit":"USD","quote_unit":"CAD","rate_num":"{num}","rate_den":"{den}","rounding":"HalfEven","as_of":"{date}","retrieved_at_ns":1777593600000000000,"purpose":"{purpose}","source":"cli-e2e-{name}"}}"#
            ),
        );
        text(
            &ok_data(&dir, &sub, &["fx", "rate", "add", "--from-json", &path]),
            "oid",
        )
        .to_string()
    };
    let hist = add_rate("hist", "spot_close", "2026-03-01", "7", "10");
    let close = add_rate("close", "period_close", "2026-03-31", "3", "4");
    let avg = add_rate("avg", "period_average", "2026-03-31", "18", "25");

    ok_data(
        &dir,
        &group,
        &[
            "party",
            "relate",
            "P",
            "S",
            "--kind",
            "owns",
            "--basis",
            "equity_voting",
            "--valid-from",
            "2026-03-01",
            "--pct",
            "8000/10000",
        ],
    );

    let g_head = head_seq(&dir, &group);
    let p_head = head_seq(&dir, &parent);
    let s_head = head_seq(&dir, &sub);

    let manifest_path = write_file(
        &dir,
        "consolidate.json",
        &format!(
            r#"{{"members":[
{{"entity":"P","book":"parent","period":"FY2026-P03","known_at":{p_head},"mapping_version":1,"accounts":{{"P100":"1000","P150":"1500","P300":"3000","P400":"4000"}}}},
{{"entity":"S","book":"subsidiary","period":"FY2026-P03","known_at":{s_head},"mapping_version":7,"accounts":{{"S100":"1000","S300":"3000","S310":"3100","S400":"4000","S500":"5000"}},"translation":{{"cta_account":"3300","closing_rate":"D:{close}","average_rate":"{avg}","historical_rates":["{hist}"]}}}}
]}}"#
        ),
    );

    let first = ok_data(
        &dir,
        &group,
        &[
            "consolidate",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &g_head.to_string(),
            "--input",
            &manifest_path,
        ],
    );
    let replay = ok_data(
        &dir,
        &group,
        &[
            "consolidate",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &g_head.to_string(),
            "--input",
            &manifest_path,
        ],
    );
    assert_eq!(first.get("multi_book"), Some(&Json::Bool(true)));
    assert_eq!(first.get("functional"), Some(&Json::Bool(true)));
    assert_eq!(text(&first, "valuation_basis"), "retained-current-rate");
    assert_eq!(text(&first, "run_digest"), text(&replay, "run_digest"));
    assert_eq!(text(&first, "input_digest"), text(&replay, "input_digest"));
    assert_eq!(rows(&first, "member_translations").len(), 1);
    assert_eq!(head_seq(&dir, &group), g_head, "consolidation is read-only");

    // Verify the actual host export before constructing the independent
    // engine fixture below. Only the file and pins may cross this boundary.
    let export = |name: &str| {
        run_fa(
            &dir,
            &group,
            &[
                "consolidate",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                &g_head.to_string(),
                "--input",
                &manifest_path,
                "--output",
                name,
            ],
        )
    };
    let (exit, exported, stderr) = export("native.bin");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(exit, 0, "{exported}");
    let line = exported.trim_end();
    assert_eq!(
        fa_cli::verbs::registry().unwrap().check_line(line),
        Ok("consolidation_run")
    );
    let event = json::parse(line).unwrap();
    assert_eq!(event.get("certificate"), Some(&Json::Null));
    let data = event.get("data").unwrap();
    for key in [
        "run_digest",
        "input_digest",
        "member_translations",
        "ownership_bindings",
    ] {
        assert_eq!(data.get(key), first.get(key), "{key}");
    }
    let pins = [
        ("--expect-run-digest", "translation_run_digest"),
        ("--expect-input-digest", "translation_source_input_digest"),
        ("--expect-plan-digest", "translation_plan_digest"),
    ];
    for (_, key) in pins {
        assert_eq!(first.get(key), Some(&Json::Null));
        assert_eq!(text(data, key).len(), 64);
    }
    assert_ne!(
        text(data, "translation_run_digest"),
        text(data, "run_digest")
    );
    assert_ne!(
        text(data, "translation_source_input_digest"),
        text(data, "input_digest")
    );
    let verify = |file: &str, expected: i32| {
        let mut command = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"));
        command
            .current_dir(&dir)
            .args(["multi-book", file, "--json"]);
        for (flag, key) in pins {
            command.args([flag, text(data, key)]);
        }
        let result = command.output().unwrap();
        assert_eq!(result.status.code(), Some(expected), "{result:?}");
        String::from_utf8(result.stdout).unwrap()
    };
    let receipt = verify("native.bin", 0);
    assert!(receipt.contains(r#""verdict":"verified""#), "{receipt}");
    assert!(
        receipt.contains(r#""translation_certificate_checked":true"#),
        "{receipt}"
    );
    assert!(
        receipt.contains(r#""rate_pinned_line_count":0"#),
        "{receipt}"
    );
    assert!(
        receipt.contains(r#""ending_cumulative_cta_credit":"56000""#),
        "{receipt}"
    );
    assert!(
        receipt.contains(r#""ending_retained_earnings_reporting":"144000""#),
        "{receipt}"
    );
    let original = std::fs::read(dir.join("native.bin")).unwrap();
    assert!(original.starts_with(fa_verify::multi_book::TRANSLATED_MULTI_BOOK_FORMAT));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(dir.join("native.bin"))
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }
    let (exit, again, stderr) = export("repeat.bin");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(exit, 0, "{again}");
    assert_eq!(again, exported);
    assert_eq!(std::fs::read(dir.join("repeat.bin")).unwrap(), original);
    let (exit, collision, stderr) = export("native.bin");
    assert_eq!(exit, 2, "{collision}");
    assert!(!collision.contains(r#""event":"consolidation_run""#));
    let error = json::parse(collision.trim_end()).expect("single robot error");
    assert_eq!(text(&error, "event"), "error");
    let detail = error.get("data").unwrap();
    assert_eq!(text(detail, "class"), "usage");
    assert_eq!(detail.get("exit"), Some(&Json::Int(2)));
    let message = text(detail, "message");
    assert!(message.starts_with("cannot create translated run file native.bin:"));
    let fix = text(detail, "fix");
    assert_eq!(
        fix,
        "choose a new --output path; an existing file is never overwritten"
    );
    assert_eq!(stderr, format!("usage: {message}\n  fix: {fix}\n"));
    assert_eq!(std::fs::read(dir.join("native.bin")).unwrap(), original);
    let mut altered = original;
    altered[fa_verify::multi_book::TRANSLATED_MULTI_BOOK_FORMAT.len()] ^= 1;
    std::fs::write(dir.join("altered.bin"), altered).unwrap();
    let rejected = verify("altered.bin", 8);
    assert!(
        rejected.contains(r#""predicate":"multi_book_run_digest""#),
        "{rejected}"
    );
    assert_eq!(head_seq(&dir, &group), g_head);
    assert_eq!(head_seq(&dir, &parent), p_head);
    assert_eq!(head_seq(&dir, &sub), s_head);

    // Part 2: Producer-to-pure-std offline verifier parity (fa::consolidation::multi_book ->
    // fa_verify::multi_book::verify_translated_multi_book_cocycle) on the same USD/CAD group.
    let units = UnitRegistry::embedded().unwrap();
    let usd = units.lookup("USD").unwrap().0;
    let cad = units.lookup("CAD").unwrap().0;
    let acct = |id: u128, code: &str, kind: u8| Account {
        id,
        code: code.into(),
        name: code.into(),
        account_type: kind,
        is_leaf: true,
    };
    let bal = |account_id: u128, unit_id: u32, debits: i128, credits: i128| AccountBalance {
        account_id,
        unit_id,
        debits,
        credits,
    };
    let chart = vec![
        acct(1, "1000", 1),
        acct(2, "1500", 1),
        acct(3, "2000", 2),
        acct(4, "3000", 3),
        acct(5, "3100", 3),
        acct(6, "3300", 3),
        acct(7, "3200", 3),
        acct(8, "4000", 4),
        acct(9, "5000", 5),
        acct(10, "5900", 5),
    ];
    let map = ChartMapping {
        version: 1,
        entries: chart
            .iter()
            .map(|a| AccountMapping {
                source_account_id: a.id,
                group_account_id: a.id,
            })
            .collect(),
    };
    let sub_chart: Vec<Account> = chart.iter().filter(|a| a.id != 6).cloned().collect();
    let sub_map = ChartMapping {
        version: 7,
        entries: sub_chart
            .iter()
            .map(|a| AccountMapping {
                source_account_id: a.id,
                group_account_id: a.id,
            })
            .collect(),
    };
    let parent_id = Id128([1; 16]);
    let sub_id = Id128([2; 16]);
    let d_open = DateDay::from_ymd(2026, 3, 1).unwrap();
    let d_end = DateDay::from_ymd(2026, 3, 31).unwrap();
    let make_rate = |num: u128, den: u128, at: DateDay, purpose: FxRatePurpose, src: &str| {
        FxRateDocument::new(
            FxRateTerms {
                base_unit: UnitId(usd),
                quote_unit: UnitId(cad),
                rate_num: num,
                rate_den: den,
                rounding: RoundingLaw::HalfEven,
            },
            at,
            1_777_593_600_000_000_000,
            purpose,
            src,
        )
        .unwrap()
    };
    let close_doc = make_rate(3, 4, d_end, FxRatePurpose::PeriodClose, "cli-e2e-close");
    let avg_doc = make_rate(18, 25, d_end, FxRatePurpose::PeriodAverage, "cli-e2e-avg");
    let hist_doc = make_rate(7, 10, d_open, FxRatePurpose::SpotClose, "cli-e2e-hist");

    let input = MultiBookConsolidationInput {
        consolidation_book_id: Id128([99; 16]),
        branch_id: Id128::TRUNK,
        known_at: 10,
        period: "FY2026-P03".into(),
        effective_from: d_open,
        effective_through: d_end,
        reporting_unit: usd,
        accounts: chart.clone(),
        members: vec![
            BookMemberInput {
                entity_id: parent_id,
                snapshot: BookSnapshot {
                    book_id: Id128([11; 16]),
                    branch_id: Id128::TRUNK,
                    known_at: 5,
                    period: "FY2026-P03".into(),
                    effective_from: d_open,
                    effective_through: d_end,
                    source_digest: Oid([11; 32]),
                },
                functional_unit: usd,
                accounts: chart,
                mapping: map,
                stock: vec![
                    bal(1, usd, 440_000, 0),
                    bal(2, usd, 560_000, 0),
                    bal(4, usd, 0, 1_000_000),
                ],
                income: Vec::new(),
                intercompany: Vec::new(),
            },
            BookMemberInput {
                entity_id: sub_id,
                snapshot: BookSnapshot {
                    book_id: Id128([12; 16]),
                    branch_id: Id128::TRUNK,
                    known_at: 6,
                    period: "FY2026-P03".into(),
                    effective_from: d_open,
                    effective_through: d_end,
                    source_digest: Oid([12; 32]),
                },
                functional_unit: cad,
                accounts: sub_chart,
                mapping: sub_map,
                stock: vec![
                    bal(1, cad, 1_200_000, 0),
                    bal(4, cad, 0, 1_000_000),
                    bal(8, cad, 0, 300_000),
                    bal(9, cad, 100_000, 0),
                ],
                income: vec![bal(8, cad, 0, 300_000), bal(9, cad, 100_000, 0)],
                intercompany: Vec::new(),
            },
        ],
        ownership: vec![OwnershipSpec {
            parent_entity: parent_id,
            subsidiary_entity: sub_id,
            ownership_bps: 8_000,
            investment_account_id: 2,
            subsidiary_equity_account_ids: vec![4],
            nci_equity_account_id: Some(7),
            nci_income_account_id: Some(10),
            rounding_law: RoundingLaw::HalfEven,
            acquisition_allocation: None,
        }],
    };
    let plan = CurrentRateMemberTranslation {
        entity_id: sub_id,
        cta_account_id: 6,
        retained_earnings_account_id: 5,
        closing_rate: close_doc.clone(),
        average_rate: avg_doc.clone(),
        historical_rates: vec![hist_doc.clone()],
        equity_layers: vec![EquityTranslationLayer {
            account_id: 4,
            historical_date: d_open,
            net: -1_000_000,
            dividend: false,
            activity_date: d_open,
        }],
        opening: TranslationOpening {
            source_digest: Oid([31; 32]),
            retained_earnings_functional_credit: 0,
            retained_earnings_reporting_credit: 0,
            cumulative_cta_credit: 0,
        },
        income_close_state: IncomeCloseState::Unclosed,
        intercompany_opening: Vec::new(),
        transaction_amounts: Vec::new(),
    };
    let cx = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 4096);
    let opts = TranslatedConsolidationOptions::default();
    let computed = consolidate_multi_book_translated(
        &mut budget,
        &input,
        std::slice::from_ref(&plan),
        &units,
        opts,
    )
    .expect("translated consolidation must succeed");
    let run = computed.run;
    let audit = verify_translated_multi_book_run(
        &mut budget,
        &input,
        std::slice::from_ref(&plan),
        &units,
        opts,
        &run,
    )
    .expect("producer replay and cocycle audit must verify");
    assert_eq!(computed.audit, audit);
    assert_eq!(audit.members.len(), 1);
    assert_eq!(
        audit.members[0].expected_cta_mantissa,
        audit.members[0].observed_cta_mantissa
    );
    assert_eq!(audit_translated_cocycle(&run).unwrap(), audit);

    // Feed exact producer canonical bytes into pure-std fa-verify::multi_book.
    let bytes = run.canonical_bytes().unwrap();
    let run_digest = run.digest().unwrap().0;
    let expect = MultiBookCocycleExpectation {
        expected_run_digest: Some(run_digest),
        expected_source_input_digest: Some(run.source_input_digest.0),
        expected_translation_plan_digest: Some(run.translation_plan_digest.0),
        allowed_rate_commits: BTreeMap::from([
            (
                (sub_id.0, FxRatePurpose::PeriodClose.tag()),
                BTreeSet::from([close_doc.doc_commit().unwrap()]),
            ),
            (
                (sub_id.0, FxRatePurpose::PeriodAverage.tag()),
                BTreeSet::from([avg_doc.doc_commit().unwrap()]),
            ),
            (
                (sub_id.0, FxRatePurpose::SpotClose.tag()),
                BTreeSet::from([hist_doc.doc_commit().unwrap()]),
            ),
        ]),
        ownership_bps_by_subsidiary: BTreeMap::from([(sub_id.0, vec![8_000])]),
    };
    let verified = verify_translated_multi_book_cocycle(&bytes, &expect)
        .expect("pure-std fa-verify must accept authentic producer bytes");
    assert_eq!(verified.run_digest, run_digest);
    assert_eq!(verified.members.len(), 1);
    assert!(verified.members[0].translation_certificate_checked);
    assert_eq!(
        verified.members[0].rate_pinned_line_count,
        verified.members[0].line_count
    );
    assert_eq!(
        verified.members[0].delta_cta_credit,
        audit.members[0].observed_cta_mantissa
    );

    // Planted negative controls on offline verifier:
    let mut wrong_rate = expect.clone();
    wrong_rate.allowed_rate_commits.insert(
        (sub_id.0, FxRatePurpose::SpotClose.tag()),
        BTreeSet::from([[0xff; 32]]),
    );
    assert!(
        verify_translated_multi_book_cocycle(&bytes, &wrong_rate).is_err(),
        "substituted historical rate commit must fail offline cocycle verification"
    );
    assert!(
        verify_ownership_partition_bps(&BTreeMap::from([(sub_id.0, vec![8_000, 2_001])])).is_err()
    );
    assert_eq!(
        verify_ownership_partition_bps(&BTreeMap::from([(sub_id.0, vec![8_000])]))
            .unwrap()
            .get(&sub_id.0),
        Some(&2_000)
    );

    // Part 3: Standalone static `fa-verify multi-book` binary round-trip on the
    // authentic producer artifact (exit 0), planted tamper controls (exit 8),
    // and pre-I/O usage refusal (exit 2).
    let run_bin = dir.join("translated_run.bin");
    std::fs::write(&run_bin, &bytes).expect("write translated_run.bin");
    let sub_hex = fa_verify::blake3::hex(&sub_id.0);
    let run_hex = fa_verify::blake3::hex(&run_digest);
    let input_hex = fa_verify::blake3::hex(&run.source_input_digest.0);
    let plan_hex = fa_verify::blake3::hex(&run.translation_plan_digest.0);
    let close_hex = fa_verify::blake3::hex(&close_doc.doc_commit().unwrap());
    let avg_hex = fa_verify::blake3::hex(&avg_doc.doc_commit().unwrap());
    let hist_hex = fa_verify::blake3::hex(&hist_doc.doc_commit().unwrap());

    let cli_ok = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
        .args([
            "multi-book",
            run_bin.to_str().unwrap(),
            "--expect-run-digest",
            &run_hex,
            "--expect-input-digest",
            &input_hex,
            "--expect-plan-digest",
            &plan_hex,
            "--allow-rate",
            &format!("{sub_hex}:{}:{close_hex}", FxRatePurpose::PeriodClose.tag()),
            "--allow-rate",
            &format!("{sub_hex}:{}:{avg_hex}", FxRatePurpose::PeriodAverage.tag()),
            "--allow-rate",
            &format!("{sub_hex}:{}:{hist_hex}", FxRatePurpose::SpotClose.tag()),
            "--ownership",
            &format!("{sub_hex}:8000"),
            "--json",
        ])
        .output()
        .expect("spawn fa-verify multi-book");
    let cli_stdout = String::from_utf8(cli_ok.stdout).unwrap();
    let cli_stderr = String::from_utf8(cli_ok.stderr).unwrap();
    assert_eq!(
        cli_ok.status.code(),
        Some(0),
        "fa-verify multi-book failed: stdout={cli_stdout} stderr={cli_stderr}"
    );
    assert!(
        cli_stdout.contains("\"verdict\":\"verified\"") && cli_stdout.contains(&run_hex),
        "{cli_stdout}"
    );

    // Binary negative control 1: wrong historical rate commit -> exit 8.
    let cli_bad_rate = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
        .args([
            "multi-book",
            run_bin.to_str().unwrap(),
            "--allow-rate",
            &format!(
                "{sub_hex}:{}:{}",
                FxRatePurpose::SpotClose.tag(),
                "ff".repeat(32)
            ),
            "--json",
        ])
        .output()
        .expect("spawn fa-verify bad rate");
    assert_eq!(cli_bad_rate.status.code(), Some(8));
    assert!(
        String::from_utf8(cli_bad_rate.stdout)
            .unwrap()
            .contains("\"predicate\":\"multi_book_rate_oid\"")
    );

    // Binary negative control 2: 1-bps ownership partition defect -> exit 8.
    let cli_bad_own = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
        .args([
            "multi-book",
            run_bin.to_str().unwrap(),
            "--ownership",
            &format!("{sub_hex}:8000,2001"),
            "--json",
        ])
        .output()
        .expect("spawn fa-verify bad ownership");
    assert_eq!(cli_bad_own.status.code(), Some(8));
    assert!(
        String::from_utf8(cli_bad_own.stdout)
            .unwrap()
            .contains("\"predicate\":\"multi_book_ownership_partition\"")
    );

    // Binary usage control: malformed --allow-rate refused before file I/O -> exit 2.
    let cli_bad_usage = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
        .args([
            "multi-book",
            "/nonexistent/should_not_be_opened.bin",
            "--allow-rate",
            "malformed",
            "--json",
        ])
        .output()
        .expect("spawn fa-verify bad usage");
    assert_eq!(cli_bad_usage.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&dir);
}

/// Real-binary E2E acceptance test for `fa-r8zg.19`: posting an FX-valued
/// intercompany pair with a `difference_leg` keeps earlier periods
/// consolidatable in both native and functional modes, refuses native-mode
/// consolidation of the FX period cleanly (exit 3 naming the pair and
/// `--functional`), certifies and replays `--functional` consolidation cleanly,
/// and verifies offline with the standalone `fa-verify` binary.
#[test]
fn posting_an_fx_intercompany_pair_keeps_every_period_consolidatable() {
    let dir = temporary_dir();
    let book = dir.join("fx-ic-book");

    ok_data(
        &dir,
        &book,
        &[
            "book",
            "create",
            "--name",
            "FX IC Group",
            "--entity",
            "P:Parent",
            "--entity",
            "S:Sub",
        ],
    );
    let chart = write_file(
        &dir,
        "chart.json",
        r#"{"accounts":[
{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
{"code":"1200","name":"Receivables","type":"Asset","unit":"any-currency"},
{"code":"3000","name":"Capital","type":"Equity","unit":"USD"},
{"code":"4000","name":"Revenue","type":"Revenue","unit":"any-currency"},
{"code":"6000","name":"Operating Expense","type":"Expense","unit":"USD"},
{"code":"7100","name":"IC FX Difference","type":"Expense","unit":"USD","roles":["intercompany_difference"]}]}"#,
    );
    ok_data(&dir, &book, &["chart", "import", &chart]);
    ok_data(&dir, &book, &["period", "create", "--fiscal-year", "2026"]);
    ok_data(&dir, &book, &["period", "open", "FY2026-P03"]);
    ok_data(&dir, &book, &["period", "open", "FY2026-P04"]);

    let ev_file = write_file(&dir, "support.txt", "FX intercompany invoice support");
    let ev = ok_data(
        &dir,
        &book,
        &[
            "document",
            "add",
            &ev_file,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let ev_oid = text(&ev, "oid").to_string();

    let rate_file = write_file(
        &dir,
        "rate.json",
        r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"11","rate_den":"10","rounding":"HalfEven","as_of":"2026-04-10","retrieved_at_ns":1775779200000000000,"purpose":"spot_close","source":"ecb-apr"}"#,
    );
    let rate = ok_data(
        &dir,
        &book,
        &["fx", "rate", "add", "--from-json", &rate_file],
    );
    let rate_oid = text(&rate, "oid").to_string();

    // 1. March USD capital entry (before the April FX intercompany pair).
    let mar_intent = write_file(
        &dir,
        "mar.json",
        r#"{"idempotency_key":"mar-cap","effective_date":"2026-03-10","description":"March capital","legs":[
{"side":"debit","account":"1000","amount":"500.00 USD","entity":"P"},
{"side":"credit","account":"3000","amount":"500.00 USD","entity":"P"},
{"side":"debit","account":"1000","amount":"300.00 USD","entity":"S"},
{"side":"credit","account":"3000","amount":"300.00 USD","entity":"S"}]}"#,
    );
    ok_data(
        &dir,
        &book,
        &["post", "--intent", &mar_intent, "--evidence", &ev_oid],
    );

    // 2. April FX-valued intercompany pair with 2.00 USD gain difference_leg on 7100.
    let apr_intent = write_file(
        &dir,
        "apr-fx-ic.json",
        &format!(
            r#"{{"idempotency_key":"apr-fx-ic","effective_date":"2026-04-10","description":"April EUR IC sale",
"intercompany_pairs":[{{"pair_key":"fx-cli-pair","left_leg":1,"right_leg":2,"difference_leg":4}}],
"fx":{{"law":"SpotClose","rates":["D:{rate_oid}"]}},
"legs":[
{{"side":"debit","account":"1200","amount":"100.00 EUR","entity":"P"}},
{{"side":"credit","account":"4000","amount":"100.00 EUR","entity":"P"}},
{{"side":"debit","account":"6000","amount":"112.00 USD","entity":"S"}},
{{"side":"credit","account":"1000","amount":"110.00 USD","entity":"S"}},
{{"side":"credit","account":"7100","amount":"2.00 USD","entity":"S"}}]}}"#
        ),
    );
    ok_data(
        &dir,
        &book,
        &["post", "--intent", &apr_intent, "--evidence", &ev_oid],
    );

    // 3. Earlier period FY2026-P03 stays consolidatable in BOTH native and functional modes.
    ok_data(&dir, &book, &["consolidate", "--period", "FY2026-P03"]);
    ok_data(
        &dir,
        &book,
        &["consolidate", "--period", "FY2026-P03", "--functional"],
    );

    // 4. Native consolidation of FY2026-P04 refuses cleanly (exit 3, NOT Corrupt exit 5)
    //    and names the pair key and --functional.
    let (native_code, native_out, native_err) =
        run_fa(&dir, &book, &["consolidate", "--period", "FY2026-P04"]);
    // A refusal is said once more on stderr, and nothing else is.
    assert!(
        native_err.starts_with("refused FA-REF-194 (exit 3): ") && native_err.lines().count() == 1,
        "{native_err}"
    );
    assert_eq!(
        native_code, 3,
        "native FX consolidation must exit 3: {native_out}"
    );
    assert!(
        native_out.contains("fx-cli-pair") && native_out.contains("--functional"),
        "native refusal must name pair and --functional: {native_out}"
    );

    // 5. Functional consolidation of FY2026-P04 certifies cleanly, balances, and replays.
    let (fc_code, fc_out, fc_err) = run_fa(
        &dir,
        &book,
        &[
            "consolidate",
            "--period",
            "FY2026-P04",
            "--functional",
            "--certify",
        ],
    );
    assert!(fc_err.is_empty(), "{fc_err}");
    assert_eq!(fc_code, 0, "functional consolidate failed: {fc_out}");
    let events: Vec<Json> = fc_out
        .lines()
        .map(|l| json::parse(l).expect("valid json line"))
        .collect();
    let consol = events
        .iter()
        .find(|e| text(e, "event") == "consolidation_run")
        .expect("consolidation_run event");
    let cert_ev = events
        .iter()
        .find(|e| text(e, "event") == "report_certificate")
        .expect("report_certificate event");
    let consol_data = consol.get("data").expect("consol data");
    assert_eq!(rows(consol_data, "eliminations").len(), 1);
    assert_eq!(rows(consol_data, "income_eliminations").len(), 1);

    let cert_data = cert_ev.get("data").expect("cert data");
    let cert_oid = text(cert_data, "oid").to_string();
    let cert_hex = text(cert_data, "bytes");
    let cert_bytes: Vec<u8> = (0..cert_hex.len() / 2)
        .map(|i| u8::from_str_radix(&cert_hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let decoded_cert = fa::ReportArtifact::decode(&cert_bytes).expect("decode cert");
    let expect_digest = fa_verify::blake3::hex(decoded_cert.digest());

    let locator = format!("C:{cert_oid}");
    let replayed = ok_data(&dir, &book, &["replay", &locator]);
    assert_eq!(&replayed, consol_data, "replay must match certified output");

    // 6. Export bundle + signed checkpoint and verify offline with real `fa-verify`.
    let cp = ok_data(&dir, &book, &["checkpoint", "create", "--grant", "witness"]);
    let state_oid = text(&cp, "oid").to_string();
    let signed = ok_data(
        &dir,
        &book,
        &["proof", "signed-checkpoint", "--state", &state_oid],
    );
    let trusted_key = text(&signed, "checkpoint_public_key").to_string();
    let cp_hex = text(&signed, "bytes");
    let cp_bytes: Vec<u8> = (0..cp_hex.len() / 2)
        .map(|i| u8::from_str_radix(&cp_hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let cp_path = dir.join("fx-ic.checkpoint");
    std::fs::write(&cp_path, &cp_bytes).unwrap();
    let fab = dir.join("fx-ic.fab").display().to_string();
    let receipt = dir.join("fx-ic.receipt").display().to_string();
    ok_data(
        &dir,
        &book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &locator,
            "--state",
            &state_oid,
            "--out",
            &fab,
            "--receipt-out",
            &receipt,
        ],
    );
    let verify = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
        .current_dir(&dir)
        .args([
            "report",
            &fab,
            "--key",
            &trusted_key,
            "--checkpoint",
            cp_path.to_str().unwrap(),
            "--receipt",
            &receipt,
            "--expect",
            &expect_digest,
            "--json",
        ])
        .output()
        .expect("spawn fa-verify report");
    let v_out = String::from_utf8_lossy(&verify.stdout);
    let v_err = String::from_utf8_lossy(&verify.stderr);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "fa-verify report failed: stdout={v_out} stderr={v_err}"
    );
    assert!(
        v_out.contains("\"verdict\":\"verified\""),
        "expected verified verdict: {v_out}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `fa tb --dimension legal_entity=<code>` (or `entity=`) folds one company
/// of a book with several, and its totals balance; a code the book does not
/// declare is refused naming the companies. The company's report is one
/// certificate the book replays, and its functional report verifies offline
/// with the real `fa-verify` (fa-ci14).
#[test]
fn one_companys_trial_balance_is_selected_balances_and_verifies_offline() {
    let dir = temporary_dir();
    let book = dir.join("companies-book");
    ok_data(
        &dir,
        &book,
        &[
            "book",
            "create",
            "--name",
            "Two companies",
            "--entity",
            "P:Parent",
            "--entity",
            "S:Sub",
        ],
    );
    let chart = write_file(
        &dir,
        "chart.json",
        r#"{"accounts":[
{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
{"code":"3000","name":"Capital","type":"Equity","unit":"USD"},
{"code":"6000","name":"Operating Expense","type":"Expense","unit":"USD"}]}"#,
    );
    ok_data(&dir, &book, &["chart", "import", &chart]);
    ok_data(&dir, &book, &["period", "create", "--fiscal-year", "2026"]);
    ok_data(&dir, &book, &["period", "open", "FY2026-P03"]);
    let support = write_file(&dir, "support.txt", "Capital and rent support");
    let evidence = ok_data(
        &dir,
        &book,
        &[
            "document",
            "add",
            &support,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = text(&evidence, "oid").to_string();
    let capital = write_file(
        &dir,
        "capital.json",
        r#"{"idempotency_key":"capital","effective_date":"2026-03-02","description":"Capital","legs":[
{"side":"debit","account":"1000","amount":"500.00 USD","entity":"P"},
{"side":"credit","account":"3000","amount":"500.00 USD","entity":"P"},
{"side":"debit","account":"1000","amount":"300.00 USD","entity":"S"},
{"side":"credit","account":"3000","amount":"300.00 USD","entity":"S"}]}"#,
    );
    ok_data(
        &dir,
        &book,
        &["post", "--intent", &capital, "--evidence", &evidence],
    );
    let rent = write_file(
        &dir,
        "rent.json",
        r#"{"idempotency_key":"rent","effective_date":"2026-03-20","description":"Sub's rent","legs":[
{"side":"debit","account":"6000","amount":"40.00 USD","entity":"S"},
{"side":"credit","account":"1000","amount":"40.00 USD","entity":"S"}]}"#,
    );
    ok_data(
        &dir,
        &book,
        &["post", "--intent", &rent, "--evidence", &evidence],
    );

    let moved = |data: &Json| -> Vec<(String, String, String)> {
        rows(data, "rows")
            .iter()
            .filter(|row| text(row, "debits") != "0.00 USD" || text(row, "credits") != "0.00 USD")
            .map(|row| {
                (
                    text(row, "code").to_string(),
                    text(row, "debits").to_string(),
                    text(row, "credits").to_string(),
                )
            })
            .collect()
    };
    let owned = |code: &str, debits: &str, credits: &str| {
        (code.to_string(), debits.to_string(), credits.to_string())
    };
    let sub = ok_data(
        &dir,
        &book,
        &[
            "tb",
            "--period",
            "FY2026-P03",
            "--dimension",
            "legal_entity=S",
        ],
    );
    assert_eq!(
        moved(&sub),
        vec![
            owned("1000", "300.00 USD", "40.00 USD"),
            owned("3000", "0.00 USD", "300.00 USD"),
            owned("6000", "40.00 USD", "0.00 USD"),
        ]
    );
    assert_eq!(sub.get("balanced"), Some(&Json::Bool(true)));
    let selected = sub.get("dimension").expect("dimension");
    assert_eq!(
        (text(selected, "dimension"), text(selected, "value")),
        ("legal_entity", "S")
    );
    let parent = ok_data(
        &dir,
        &book,
        &["tb", "--period", "FY2026-P03", "--dimension", "entity=P"],
    );
    assert_eq!(
        moved(&parent),
        vec![
            owned("1000", "500.00 USD", "0.00 USD"),
            owned("3000", "0.00 USD", "500.00 USD"),
        ]
    );
    assert_eq!(parent.get("balanced"), Some(&Json::Bool(true)));

    // The functional report keeps each cell's company: only S's here.
    let functional = ok_data(
        &dir,
        &book,
        &[
            "tb",
            "--period",
            "FY2026-P03",
            "--functional",
            "--dimension",
            "legal_entity=S",
        ],
    );
    let cells = rows(&functional, "rows");
    assert!(!cells.is_empty(), "{functional:?}");
    assert!(
        cells.iter().all(|cell| text(cell, "entity") == "S"),
        "{functional:?}"
    );

    let (code, stdout, stderr) = run_fa(
        &dir,
        &book,
        &[
            "tb",
            "--period",
            "FY2026-P03",
            "--dimension",
            "legal_entity=X",
        ],
    );
    assert_eq!(code, 2, "{stdout}{stderr}");
    assert!(
        format!("{stdout}{stderr}").contains("companies at"),
        "{stdout}{stderr}"
    );
    assert!(
        format!("{stdout}{stderr}").contains("P, S"),
        "{stdout}{stderr}"
    );

    // One company's report is one certificate, which the book replays.
    let events = |args: &[&str]| -> Vec<Json> {
        let (code, stdout, stderr) = run_fa(&dir, &book, args);
        assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
        assert_eq!(code, 0, "fa {args:?} failed:\n{stdout}");
        stdout
            .lines()
            .map(|line| json::parse(line).expect("valid json line"))
            .collect()
    };
    let certified = |args: &[&str]| -> (Json, String, Vec<u8>) {
        let events = events(args);
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(text(&events[1], "event"), "report_certificate");
        let certificate = events[1].get("data").expect("certificate data");
        let hex = text(certificate, "bytes");
        let bytes = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        (
            events[0].get("data").expect("report data").clone(),
            format!("C:{}", text(certificate, "oid")),
            bytes,
        )
    };
    let replayed = |locator: &str| -> Json {
        events(&["replay", locator])[0]
            .get("data")
            .expect("replayed data")
            .clone()
    };
    let (native, native_locator, _) = certified(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--dimension",
        "legal_entity=S",
        "--certify",
    ]);
    assert_eq!(moved(&native), moved(&sub));
    assert_eq!(native.get("balanced"), Some(&Json::Bool(true)));
    assert_eq!(replayed(&native_locator), native);
    let (functional, functional_locator, functional_bytes) = certified(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--functional",
        "--dimension",
        "entity=S",
        "--certify",
    ]);
    assert!(
        rows(&functional, "rows")
            .iter()
            .all(|cell| text(cell, "entity") == "S"),
        "{functional:?}"
    );
    assert_eq!(replayed(&functional_locator), functional);

    let cp = ok_data(&dir, &book, &["checkpoint", "create", "--grant", "witness"]);
    let state_oid = text(&cp, "oid").to_string();
    // The native transport carries no Book parameters, so the companies
    // cannot be rebuilt from it; the refusal names the functional report.
    let (code, stdout, stderr) = run_fa(
        &dir,
        &book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &native_locator,
            "--state",
            &state_oid,
        ],
    );
    assert_eq!(code, 3, "{stdout}{stderr}");
    let refused = format!("{stdout}{stderr}");
    assert!(
        refused.contains("only the functional report bundle carries"),
        "{refused}"
    );
    assert!(
        refused.contains("fa tb --functional --dimension legal_entity=S --certify"),
        "{refused}"
    );

    let signed = ok_data(
        &dir,
        &book,
        &["proof", "signed-checkpoint", "--state", &state_oid],
    );
    let trusted_key = text(&signed, "checkpoint_public_key").to_string();
    let cp_hex = text(&signed, "bytes");
    let cp_bytes: Vec<u8> = (0..cp_hex.len() / 2)
        .map(|i| u8::from_str_radix(&cp_hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let cp_path = dir.join("company.checkpoint");
    std::fs::write(&cp_path, &cp_bytes).unwrap();
    let fab = dir.join("company.fab").display().to_string();
    let receipt = dir.join("company.receipt").display().to_string();
    ok_data(
        &dir,
        &book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &functional_locator,
            "--state",
            &state_oid,
            "--out",
            &fab,
            "--receipt-out",
            &receipt,
        ],
    );
    let expect_digest = fa_verify::blake3::hex(
        fa::ReportArtifact::decode(&functional_bytes)
            .expect("decode certificate")
            .digest(),
    );
    let verify = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
        .current_dir(&dir)
        .args([
            "report",
            &fab,
            "--key",
            &trusted_key,
            "--checkpoint",
            cp_path.to_str().unwrap(),
            "--receipt",
            &receipt,
            "--expect",
            &expect_digest,
            "--json",
        ])
        .output()
        .expect("spawn fa-verify report");
    let v_out = String::from_utf8_lossy(&verify.stdout);
    let v_err = String::from_utf8_lossy(&verify.stderr);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "fa-verify report failed: stdout={v_out} stderr={v_err}"
    );
    assert!(
        v_out.contains("\"verdict\":\"verified\""),
        "expected verified verdict: {v_out}"
    );
    assert!(
        v_out.contains("certificate_bound_book_parameters"),
        "the companies come from the Book parameters: {v_out}"
    );

    // A later posting by P leaves S's certificates current; one by S
    // supersedes both.
    let status = |locator: &str| -> String {
        text(
            &ok_data(&dir, &book, &["certificate", "status", locator]),
            "status",
        )
        .to_string()
    };
    for (key, company, expected) in [
        ("parent-rent", "P", "Current"),
        ("sub-rent", "S", "SupersededBy"),
    ] {
        let rent = write_file(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"idempotency_key":"{key}","effective_date":"2026-03-25","description":"Later rent","legs":[
{{"side":"debit","account":"6000","amount":"10.00 USD","entity":"{company}"}},
{{"side":"credit","account":"1000","amount":"10.00 USD","entity":"{company}"}}]}}"#
            ),
        );
        ok_data(
            &dir,
            &book,
            &["post", "--intent", &rent, "--evidence", &evidence],
        );
        for locator in [&native_locator, &functional_locator] {
            assert_eq!(
                status(locator),
                expected,
                "{locator} after {company}'s rent"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// fa-zynl: one shared book of a parent P and the subsidiary S it owns two
/// thirds of (6667 bps) from 2025-01-01, over the fiscal years 2025 and 2026.
/// S's share capital is 300.00, of which P's investment is the controlling
/// 200.01 and outside holders' 99.99 is the NCI. S sells 1.00 for cash in each
/// of the first three months of both years, and in February 2026 P charges S
/// a 3.00 fee that both record. Nothing is closed.
fn group_years(dir: &Path, owned_from: &str, formed: &str, sales: &[&str]) -> PathBuf {
    let book = dir.join(format!("group-{owned_from}"));
    ok_data(
        dir,
        &book,
        &[
            "book",
            "create",
            "--name",
            "Year Group",
            "--base-unit",
            "USD",
            "--entity",
            "P:Parent",
            "--entity",
            "S:Subsidiary",
        ],
    );
    let chart = write_file(
        dir,
        "years-chart.json",
        r#"{"accounts":[
{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
{"code":"1300","name":"Due from affiliates","type":"Asset","unit":"USD","roles":["intercompany"]},
{"code":"1500","name":"Investment in subsidiary","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},
{"code":"2300","name":"Due to affiliates","type":"Liability","unit":"USD","roles":["intercompany"]},
{"code":"3000","name":"Share capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},
{"code":"3200","name":"Noncontrolling interest","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},
{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
{"code":"4300","name":"Intercompany fees","type":"Revenue","unit":"USD","roles":["intercompany_activity"]},
{"code":"5300","name":"Intercompany fee expense","type":"Expense","unit":"USD","roles":["intercompany_activity"]},
{"code":"5900","name":"NCI income","type":"Expense","unit":"USD","roles":["noncontrolling_interest_income"]}]}"#,
    );
    ok_data(dir, &book, &["chart", "import", &chart]);
    let mut opened = BTreeSet::new();
    for date in std::iter::once(&formed).chain(sales) {
        let (year, month) = (&date[..4], &date[5..7]);
        if opened.insert((year.to_string(), month.to_string())) {
            if opened.iter().filter(|(y, _)| y == year).count() == 1 {
                ok_data(dir, &book, &["period", "create", "--fiscal-year", year]);
            }
            ok_data(
                dir,
                &book,
                &["period", "open", &format!("FY{year}-P{month}")],
            );
        }
    }
    let evidence = write_file(dir, "years-support.txt", "Group formation, sales and fees");
    let evidence = ok_data(
        dir,
        &book,
        &[
            "document",
            "add",
            &evidence,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = text(&evidence, "oid").to_string();
    let post = |key: &str, date: &str, legs: &[(&str, &str, &str, &str)]| {
        let legs: Vec<String> = legs
            .iter()
            .map(|(side, account, amount, entity)| {
                format!(
                    r#"{{"side":"{side}","account":"{account}","amount":"{amount} USD","entity":"{entity}"}}"#
                )
            })
            .collect();
        let intent = write_file(
            dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{date}","legs":[{}]}}"#,
                legs.join(",")
            ),
        );
        ok_data(
            dir,
            &book,
            &["post", "--intent", &intent, "--evidence", &evidence],
        );
    };
    post(
        "formed",
        formed,
        &[
            ("debit", "1000", "1000.00", "P"),
            ("credit", "3000", "1000.00", "P"),
            ("debit", "1500", "200.01", "P"),
            ("credit", "1000", "200.01", "P"),
            ("debit", "1000", "300.00", "S"),
            ("credit", "3000", "300.00", "S"),
        ],
    );
    for date in sales {
        post(
            &format!("sale-{date}"),
            date,
            &[
                ("debit", "1000", "1.00", "S"),
                ("credit", "4000", "1.00", "S"),
            ],
        );
    }
    if sales.contains(&"2026-02-15") {
        post(
            "fee-2026-02",
            "2026-02-20",
            &[
                ("debit", "1300", "3.00", "P"),
                ("credit", "4300", "3.00", "P"),
                ("debit", "5300", "3.00", "S"),
                ("credit", "2300", "3.00", "S"),
            ],
        );
    }
    ok_data(
        dir,
        &book,
        &[
            "party",
            "relate",
            "P",
            "S",
            "--kind",
            "owns",
            "--basis",
            "equity_voting",
            "--valid-from",
            owned_from,
            "--pct",
            "6667/10000",
        ],
    );
    book
}

const YEAR_SALES: [&str; 6] = [
    "2025-01-15",
    "2025-02-15",
    "2025-03-15",
    "2026-01-15",
    "2026-02-15",
    "2026-03-15",
];

/// A whole-cent amount such as `-1.33 USD`, in cents.
fn cents(amount: &str) -> i128 {
    let number = amount.strip_suffix(" USD").expect("a USD amount");
    let (negative, digits) = match number.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, number),
    };
    let (whole, fraction) = digits.split_once('.').expect("two decimals");
    assert_eq!(fraction.len(), 2, "{amount}");
    let value = whole.parse::<i128>().unwrap() * 100 + fraction.parse::<i128>().unwrap();
    if negative { -value } else { value }
}

/// The first amount of a statement line of one consolidation column.
fn line(column: &Json, statement: &str, code: &str) -> String {
    rows(column.get(statement).expect(statement), "lines")
        .iter()
        .find(|line| text(line, "code") == code)
        .and_then(|line| rows(line, "amounts").first())
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("{statement} line {code}"))
        .to_string()
}

/// The minority's share of one column's income: debits less credits of its
/// income eliminations on the NCI income account, in cents.
fn nci_income(column: &Json) -> i128 {
    rows(column, "income_eliminations")
        .iter()
        .flat_map(|entry| rows(entry, "legs"))
        .filter(|leg| text(leg, "code") == "5900")
        .map(|leg| cents(text(leg, "debits")) - cents(text(leg, "credits")))
        .sum()
}

fn nci_equity(column: &Json) -> i128 {
    cents(text(
        &rows(column, "equity")[0],
        "non_controlling_interest_equity",
    ))
}

fn periods(column: &Json) -> Vec<String> {
    rows(column, "periods")
        .iter()
        .map(|period| period.as_str().expect("period code").to_string())
        .collect()
}

#[test]
fn a_group_in_one_book_reports_its_year_beside_the_year_before() {
    let dir = temporary_dir();
    let book = group_years(&dir, "2025-01-01", "2025-01-05", &YEAR_SALES);

    // --period is one month; a year given to it names --for.
    let (code, stdout, _) = run_fa(&dir, &book, &["consolidate", "--period", "FY2026"]);
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("fa consolidate --for FY2026"), "{stdout}");

    let year = ok_data(
        &dir,
        &book,
        &["consolidate", "--for", "FY2026", "--compare", "FY2025"],
    );
    let before = year.get("comparative").expect("comparative column");
    // A fiscal year is its twelve months and its adjustment period, as
    // `fa statement --for` reads it; the balance sheet is its last day's.
    for (column, label, through) in [
        (&year, "FY2026", "2026-12-31"),
        (before, "FY2025", "2025-12-31"),
    ] {
        assert_eq!(text(column, "period"), label);
        assert_eq!(text(column, "effective_through"), through);
        let mut expected: Vec<String> = (1..=12)
            .map(|month| format!("{label}-P{month:02}"))
            .chain([format!("{label}-A1")])
            .collect();
        expected.sort();
        assert_eq!(periods(column), expected);
    }

    // The year's income: S's 3.00 of sales; P's 3.00 fee and S's 3.00
    // expense eliminate; S's earnings for the year are nil, so the NCI's
    // share is nil and all 3.00 is the parent's.
    assert_eq!(line(&year, "income_statement", "revenue"), "3.00 USD");
    assert_eq!(line(&year, "income_statement", "expense"), "0.00 USD");
    assert_eq!(line(&year, "income_statement", "net_income"), "3.00 USD");
    let fee: Vec<(String, String, String)> = rows(&year, "income_eliminations")
        .iter()
        .flat_map(|entry| rows(entry, "legs"))
        .map(|leg| {
            (
                text(leg, "code").to_string(),
                text(leg, "debits").to_string(),
                text(leg, "credits").to_string(),
            )
        })
        .filter(|(code, _, _)| code != "5900")
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(
        fee,
        vec![
            ("4300".into(), "3.00 USD".into(), "0.00 USD".into()),
            ("5300".into(), "0.00 USD".into(), "3.00 USD".into()),
        ],
        "{year:?}"
    );
    // The year before: 3.00 of sales, a third of which (0.9999, rounded
    // once for the year to 1.00) is the NCI's.
    assert_eq!(line(before, "income_statement", "revenue"), "3.00 USD");
    assert_eq!(line(before, "income_statement", "expense"), "1.00 USD");
    assert_eq!(line(before, "income_statement", "net_income"), "2.00 USD");
    assert_eq!((nci_income(&year), nci_income(before)), (0, 100));

    // Rounded month by month the shares differ by a cent: 0.33 three times
    // in 2025, and 0.33 - 0.67 + 0.33 in 2026. The year's statement takes
    // the year's share, and the balance sheet's NCI moves by exactly it.
    let months = |year: u16| -> i128 {
        (1..=3)
            .map(|month| {
                nci_income(&ok_data(
                    &dir,
                    &book,
                    &["consolidate", "--period", &format!("FY{year}-P{month:02}")],
                ))
            })
            .sum()
    };
    assert_eq!((months(2025), months(2026)), (99, -1));
    assert_eq!(nci_equity(before), 9_999 + nci_income(before));
    assert_eq!(nci_equity(&year) - nci_equity(before), nci_income(&year));

    // The year's balance sheet, its eliminations and its equity are the
    // last month's: cash 799.99 + 306.00, the fee balances eliminated.
    let december = ok_data(&dir, &book, &["consolidate", "--period", "FY2026-P12"]);
    for key in ["eliminations", "equity"] {
        assert_eq!(year.get(key), december.get(key), "{key}");
    }
    assert_eq!(
        year.get("balance_sheet").and_then(|s| s.get("lines")),
        december.get("balance_sheet").and_then(|s| s.get("lines"))
    );
    assert_eq!(line(&year, "balance_sheet", "assets"), "1105.99 USD");
    assert_eq!(line(&year, "balance_sheet", "liabilities"), "0.00 USD");
    assert_eq!(line(before, "balance_sheet", "assets"), "1102.99 USD");
    assert_eq!(
        text(&rows(&year, "equity")[0], "non_controlling_interest_equity"),
        "100.99 USD"
    );

    // The comparative column is the earlier year's own report.
    let alone = ok_data(&dir, &book, &["consolidate", "--for", "FY2025"]);
    for key in [
        "period",
        "periods",
        "effective_through",
        "run_digest",
        "eliminations",
        "income_eliminations",
        "equity",
        "balance_sheet",
        "income_statement",
    ] {
        assert_eq!(before.get(key), alone.get(key), "{key}");
    }
    assert_eq!(alone.get("comparative"), Some(&Json::Null));
    // A quarter is its three months.
    let quarter = ok_data(&dir, &book, &["consolidate", "--for", "FY2026-Q1"]);
    assert_eq!(
        periods(&quarter),
        ["FY2026-P01", "FY2026-P02", "FY2026-P03"]
    );
    assert_eq!(line(&quarter, "income_statement", "revenue"), "3.00 USD");
    assert_eq!(text(&quarter, "effective_through"), "2026-03-31");
    // --for of one month is that month's report.
    assert_eq!(
        ok_data(&dir, &book, &["consolidate", "--for", "FY2026-P02"]),
        ok_data(&dir, &book, &["consolidate", "--period", "FY2026-P02"])
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A range is consolidated under one ownership: a stake that starts inside
/// it would put the months before the acquisition in the group's income.
#[test]
fn a_stake_that_starts_inside_a_range_is_refused_and_names_its_day() {
    let dir = temporary_dir();
    let book = group_years(&dir, "2026-04-01", "2026-04-02", &["2026-05-15"]);
    let (code, stdout, _) = run_fa(&dir, &book, &["consolidate", "--for", "FY2026"]);
    assert_eq!(code, 3, "{stdout}");
    for expected in [
        "FA-REF-194",
        "P's stake in S changes on 2026-04-01 inside FY2026",
        "fa consolidate --for <first>..<last>",
    ] {
        assert!(stdout.contains(expected), "{expected}: {stdout}");
    }
    // The quarter it starts on, and each month, consolidate.
    let quarter = ok_data(&dir, &book, &["consolidate", "--for", "FY2026-Q2"]);
    assert_eq!(line(&quarter, "income_statement", "revenue"), "1.00 USD");
    assert_eq!(nci_income(&quarter), 33);
    ok_data(&dir, &book, &["consolidate", "--period", "FY2026-P06"]);

    let _ = std::fs::remove_dir_all(&dir);
}

/// A certified group year and the year before it: one certificate whose
/// report replays byte for byte and which the independent verifier
/// recomputes, both columns, from an exported bundle.
#[test]
fn a_certified_group_year_replays_and_verifies_offline() {
    let dir = temporary_dir();
    let book = group_years(&dir, "2025-01-01", "2025-01-05", &YEAR_SALES);
    let known_at = head_seq(&dir, &book).to_string();
    for functional in [false, true] {
        let name = if functional { "functional" } else { "native" };
        let file = dir.join(format!("{name}-year.cert"));
        let mut args = vec![
            "consolidate",
            "--for",
            "FY2026",
            "--compare",
            "FY2025",
            "--as-known-at",
            &known_at,
            "--certificate-out",
            file.to_str().unwrap(),
        ];
        if functional {
            args.push("--functional");
        }
        let (code, stdout, stderr) = run_fa(&dir, &book, &args);
        assert_eq!(code, 0, "{stdout}{stderr}");
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 2, "the run and its certificate: {stdout}");
        let run = json::parse(lines[0]).unwrap();
        let certificate = json::parse(lines[1]).unwrap();
        assert_eq!(text(&run, "event"), "consolidation_run");
        assert_eq!(text(&certificate, "event"), "report_certificate");
        let year = run.get("data").unwrap();
        let before = year.get("comparative").unwrap();
        let certificate = certificate.get("data").unwrap();
        assert_eq!(
            text(certificate, "output_format"),
            if functional {
                "fa:functional-consolidation:v2"
            } else {
                "fa:consolidation:v2"
            }
        );
        let bytes = std::fs::read(&file).unwrap();
        assert!(bytes.starts_with(if functional {
            b"fa:report-certificate:v18"
        } else {
            b"fa:report-certificate:v17"
        }));
        // The same figures as the uncertified report.
        assert_eq!(line(year, "income_statement", "net_income"), "3.00 USD");
        assert_eq!(line(before, "income_statement", "net_income"), "2.00 USD");
        assert_eq!(nci_income(before), 100);

        let retained = format!("C:{}", text(certificate, "oid"));
        for source in [retained.as_str(), file.to_str().unwrap()] {
            let (code, replayed, stderr) = run_fa(&dir, &book, &["replay", source]);
            assert_eq!(code, 0, "{replayed}{stderr}");
            assert_eq!(
                replayed,
                format!("{}\n", lines[0]),
                "{source} replays the run"
            );
        }

        let verified = verify_exported(&dir, &book, &format!("{name}-year"), &retained, &bytes);
        for (column, json) in [
            (verified.consolidation.as_ref(), year),
            (verified.comparative_consolidation.as_ref(), before),
        ] {
            let column = column.expect("each column is recomputed");
            assert_eq!(column.period, text(json, "period"));
            assert_eq!(
                fa_verify::blake3::hex(&column.run_digest),
                text(json, "run_digest")
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// A range certificate whose two columns are single months: each keeps the
/// month report's ownership rule, the last day's, so a stake bought in the
/// middle of the month is no refusal. The independent verifier must apply
/// the same rule to both columns, not the range's.
#[test]
fn a_month_compared_with_a_month_keeps_the_months_ownership_offline() {
    let dir = temporary_dir();
    let book = group_years(&dir, "2026-02-15", "2026-02-16", &["2026-03-10"]);
    let known_at = head_seq(&dir, &book).to_string();
    let file = dir.join("months.cert");
    let args = [
        "consolidate",
        "--for",
        "FY2026-P03",
        "--compare",
        "FY2026-P02",
        "--as-known-at",
        &known_at,
        "--certificate-out",
        file.to_str().unwrap(),
    ];
    let (code, stdout, stderr) = run_fa(&dir, &book, &args);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "the run and its certificate: {stdout}");
    let run = json::parse(lines[0]).unwrap();
    let month = run.get("data").unwrap();
    let before = month.get("comparative").unwrap();
    for (column, label) in [(month, "FY2026-P03"), (before, "FY2026-P02")] {
        assert_eq!(periods(column), [label]);
    }
    let certificate = json::parse(lines[1]).unwrap();
    let retained = format!("C:{}", text(certificate.get("data").unwrap(), "oid"));
    let bytes = std::fs::read(&file).unwrap();
    assert!(bytes.starts_with(b"fa:report-certificate:v17"));
    let verified = verify_exported(&dir, &book, "months", &retained, &bytes);
    for (column, json) in [
        (verified.consolidation.as_ref(), month),
        (verified.comparative_consolidation.as_ref(), before),
    ] {
        let column = column.expect("each column is recomputed");
        assert_eq!(column.period, text(json, "period"));
        assert_eq!(
            fa_verify::blake3::hex(&column.run_digest),
            text(json, "run_digest")
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Export a retained report certificate at a signed checkpoint, then verify
/// the bundle offline, with the library (whose report is returned) and with
/// the real `fa-verify` binary.
fn verify_exported(
    dir: &Path,
    book: &Path,
    name: &str,
    retained: &str,
    certificate: &[u8],
) -> fa_verify::report::VerifiedReport {
    let checkpoint = ok_data(dir, book, &["checkpoint", "create", "--grant", "witness"]);
    let state = text(&checkpoint, "oid").to_string();
    let signed = ok_data(
        dir,
        book,
        &["proof", "signed-checkpoint", "--state", &state],
    );
    let key = text(&signed, "checkpoint_public_key").to_string();
    let bundle = dir.join(format!("{name}.fab"));
    let receipt = dir.join(format!("{name}.receipt"));
    ok_data(
        dir,
        book,
        &[
            "bundle",
            "produce",
            "--certificate",
            retained,
            "--state",
            &state,
            "--out",
            bundle.to_str().unwrap(),
            "--receipt-out",
            receipt.to_str().unwrap(),
        ],
    );
    let digest = fa::ReportCertificate::decode(certificate).unwrap().digest;
    let expect = fa_verify::blake3::hex(&digest);
    let verified = fa_verify::report::verify_report_expected(
        &std::fs::read(&bundle).unwrap(),
        &[hex32(&key)],
        None,
        Some(&std::fs::read(&receipt).unwrap()),
        Some(&digest),
    )
    .unwrap();
    let verify = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
        .current_dir(dir)
        .args([
            "report",
            bundle.to_str().unwrap(),
            "--key",
            &key,
            "--receipt",
            receipt.to_str().unwrap(),
            "--expect",
            &expect,
            "--json",
        ])
        .output()
        .expect("spawn fa-verify report");
    let out = String::from_utf8_lossy(&verify.stdout);
    assert_eq!(verify.status.code(), Some(0), "{out}");
    assert!(out.contains("\"verdict\":\"verified\""), "{out}");
    verified
}

fn hex32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64, "{hex}");
    let mut out = [0; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).unwrap();
    }
    out
}
