//! Foreign customer and supplier workflows derive their valuation and cash
//! relief from the immutable scenario fork and its preceding intents.

use super::*;
use fa::{Book, BookKeys, Entropy};
use fa_model::Entry;
use fa_money::Side;
use fgdb_types::VId;

const ACTOR: &str = "scenario-fx-owner";
const SCENARIO: &str = "foreign-cash";

fn read_cap() -> fa_policy::Capability {
    fa_policy::Capability::embedded(fa_model::principal_vid(ACTOR), &["read"]).unwrap()
}

fn call(book: &Path, args: &[&str]) -> (i32, String, String) {
    let mut full = args.to_vec();
    full.extend(["--as", ACTOR, "--json"]);
    fa(Some(book), &full)
}

fn ok(book: &Path, args: &[&str]) -> Json {
    let (code, out, err) = call(book, args);
    assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
    doc(&out)
}

fn open(book: &Path) -> Book {
    Book::open_dir(
        book,
        BookKeys::load(&book.join("book.keys")).unwrap(),
        Entropy::production(),
    )
    .unwrap()
}

fn vid(output: &Json, field: &str) -> VId {
    VId(u128::from_str_radix(text(output, field), 16).unwrap())
}

struct Fixture {
    dir: PathBuf,
    book: PathBuf,
    evidence: String,
    spot: String,
    settlement: String,
}

impl Fixture {
    fn new(name: &str) -> std::io::Result<Self> {
        let dir = tmp(name)?;
        let book = dir.join("book");
        ok(
            &book,
            &["book", "create", "--name", "Foreign cash forecast"],
        );
        let chart = write(
            &dir,
            "chart.json",
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"EUR"},{"code":"2200","name":"Payables","type":"Liability","unit":"EUR"},{"code":"2990","name":"Conversion","type":"Liability","unit":"any-currency"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"EUR"},{"code":"4900","name":"Realized FX","type":"Revenue","unit":"USD"},{"code":"6000","name":"Expense","type":"Expense","unit":"EUR"}]}"#,
        );
        ok(&book, &["chart", "import", &chart]);
        ok(&book, &["period", "create", "--fiscal-year", "2026"]);
        ok(&book, &["period", "open", "FY2026-P03"]);
        for (code, kind) in [("CUSTOMER", "Customer"), ("SUPPLIER", "Vendor")] {
            let party = write(
                &dir,
                &format!("{code}.json"),
                &format!(r#"{{"code":"{code}","kind":"{kind}","name":"{code}"}}"#),
            );
            ok(&book, &["party", "add", &party]);
        }
        let evidence = source_doc(&dir, &book);
        let mut fixture = Self {
            dir,
            book,
            evidence,
            spot: String::new(),
            settlement: String::new(),
        };
        fixture.spot = fixture.rate("spot", "spot_close", "2026-03-10", "12");
        fixture.settlement = fixture.rate("cash", "settlement", "2026-03-20", "15");
        ok(&fixture.book, &["scenario", "fork", SCENARIO]);
        Ok(fixture)
    }

    fn rate(&self, name: &str, purpose: &str, date: &str, numerator: &str) -> String {
        let path = write(
            &self.dir,
            &format!("{name}.json"),
            &format!(
                r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{numerator}","rate_den":"10","rounding":"HalfEven","as_of":"{date}","retrieved_at_ns":1,"purpose":"{purpose}","source":"scenario fixture {name}"}}"#,
            ),
        );
        let rate = ok(&self.book, &["fx", "rate", "add", "--from-json", &path]);
        format!("D:{}", text(&rate, "oid"))
    }

    fn source_args(&self, liability: bool, number: &str, amount: &str) -> Vec<String> {
        [
            if liability { "bill" } else { "invoice" },
            "--party",
            if liability { "SUPPLIER" } else { "CUSTOMER" },
            "--number",
            number,
            "--date",
            "2026-03-10",
            if liability {
                "--payable"
            } else {
                "--receivable"
            },
            if liability { "2200" } else { "1200" },
            if liability { "--expense" } else { "--revenue" },
            if liability { "6000" } else { "4000" },
            "--line",
            &format!("amount=\"{amount} EUR\" description=Services"),
            "--fx-rate",
            &self.spot,
            "--evidence",
            &self.evidence,
        ]
        .into_iter()
        .map(str::to_string)
        .collect()
    }

    fn cash_args(
        &self,
        liability: bool,
        number: &str,
        target: VId,
        foreign: &str,
        cash: &str,
    ) -> Vec<String> {
        [
            if liability { "payment" } else { "receipt" },
            "--party",
            if liability { "SUPPLIER" } else { "CUSTOMER" },
            "--number",
            number,
            "--date",
            "2026-03-20",
            "--cash",
            "1000",
            if liability {
                "--payable"
            } else {
                "--receivable"
            },
            if liability { "2200" } else { "1200" },
            "--amount",
            &format!("{cash} USD"),
            "--applies",
            &format!("{:032x}:0={foreign} EUR", target.0),
            "--fx-rate",
            &self.settlement,
            "--conversion",
            "2990",
            "--realized-fx",
            "4900",
            "--evidence",
            &self.evidence,
            "--scenario",
            SCENARIO,
        ]
        .into_iter()
        .map(str::to_string)
        .collect()
    }

    fn run(&self, args: &[String]) -> Json {
        ok(
            &self.book,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    }

    fn entry(&self, output: &Json) -> Entry {
        let mut owner = open(&self.book);
        let read = read_cap();
        let scenario = owner
            .materialize_scenario(&read, SCENARIO)
            .unwrap()
            .unwrap();
        scenario
            .book
            .read_entry(&read, vid(output, "entry"))
            .unwrap()
            .unwrap()
            .unwrap()
            .0
    }

    fn bound(&self, token: &str, args: &[String]) -> (i32, String, String) {
        let mut argv = vec!["--book", "book", "--token", token];
        argv.extend(args.iter().map(String::as_str));
        argv.push("--json");
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&self.dir)
            .args(&argv)
            .env_remove("FA_BOOK")
            .output()
            .unwrap();
        let code = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        check_robot_output(&argv, code, &stdout);
        (code, stdout, stderr)
    }

    fn issue(&self, name: &str, read: bool) -> Json {
        let path = self.dir.join(name);
        let mut args = vec![
            "capability",
            "issue",
            "--holder",
            ACTOR,
            "--profile",
            "human",
            "--op",
            "post",
            "--out",
            path.to_str().unwrap(),
            "--grant",
            "issue_capability",
            "--grant",
            "post",
        ];
        if read {
            args.extend(["--op", "read", "--grant", "read"]);
        }
        ok(&self.book, &args)
    }
}

fn assert_cash_basis(
    f: &Fixture,
    output: &Json,
    liability: bool,
    native: i128,
    carrying: i128,
    cash: i128,
    realized: i128,
) {
    let entry = f.entry(output);
    assert_eq!(
        entry.proposal.base_totals.as_ref().unwrap().fx_law_oid,
        fa::FxLawId::SettlementCarryingBasis.oid()
    );
    let control = entry
        .proposal
        .legs
        .iter()
        .find(|leg| !leg.settles.is_empty())
        .unwrap();
    assert_eq!(control.amount.mantissa, native);
    assert_eq!(control.base_amount.unwrap().mantissa, carrying);
    assert_eq!(
        control.side,
        if liability { Side::Debit } else { Side::Credit }
    );
    let book_id = open(&f.book).context().book_id;
    let cash_leg = entry
        .proposal
        .legs
        .iter()
        .find(|leg| leg.account_ref == fa_model::account_vid(book_id, "1000"))
        .unwrap();
    assert_eq!(cash_leg.amount.mantissa, cash);
    assert_eq!(
        cash_leg.side,
        if liability { Side::Credit } else { Side::Debit }
    );
    let gain_or_loss = entry
        .proposal
        .legs
        .iter()
        .find(|leg| leg.account_ref == fa_model::account_vid(book_id, "4900"))
        .unwrap();
    assert_eq!(gain_or_loss.amount.mantissa, realized);
    assert_eq!(
        gain_or_loss.side,
        if liability { Side::Debit } else { Side::Credit }
    );
    assert!(
        open(&f.book)
            .read_entry(&read_cap(), vid(output, "entry"))
            .unwrap()
            .unwrap()
            .is_none()
    );
}

fn typed_cash_workflow(liability: bool) -> std::io::Result<()> {
    let f = Fixture::new(if liability {
        "scenario-foreign-payment"
    } else {
        "scenario-foreign-receipt"
    })?;
    let mut source_args = f.source_args(liability, "FOREIGN-1", "100.00");
    source_args.extend(["--scenario".into(), SCENARIO.into()]);
    let source = f.run(&source_args);
    let target = vid(&source, "entry");
    let entry = f.entry(&source);
    assert_eq!(
        entry.proposal.base_totals.as_ref().unwrap().fx_law_oid,
        fa::FxLawId::SpotClose.oid()
    );
    assert!(
        open(&f.book)
            .read_entry(&read_cap(), target)
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(entry.proposal.legs[0].amount.mantissa, 10_000);
    assert_eq!(entry.proposal.legs[0].base_amount.unwrap().mantissa, 12_000);
    assert_eq!(
        entry.proposal.legs[0].side,
        if liability { Side::Credit } else { Side::Debit }
    );
    assert!(
        entry
            .proposal
            .legs
            .iter()
            .all(|leg| leg.base_amount.unwrap().mantissa == 12_000)
    );

    // The actual document is five times larger and only exists after the
    // fork. Its valuation must never replace the hypothetical source.
    let actual = f.run(&f.source_args(liability, "FOREIGN-1", "500.00"));
    let actual_entry = open(&f.book)
        .read_entry(&read_cap(), vid(&actual, "vid"))
        .unwrap()
        .unwrap()
        .unwrap()
        .0;
    assert_eq!(
        actual_entry.proposal.legs[0].base_amount.unwrap().mantissa,
        60_000
    );
    let trunk = ok(&f.book, &["tb", "--period", "FY2026-P03"]);
    let first_args = f.cash_args(liability, "FIRST", target, "40.00", "60.00");
    let first = f.run(&first_args);
    assert_cash_basis(&f, &first, liability, 4_000, 4_800, 6_000, 1_200);
    let final_args = f.cash_args(liability, "FINAL", target, "60.00", "90.00");
    let final_cash = f.run(&final_args);
    assert_cash_basis(&f, &final_cash, liability, 6_000, 7_200, 9_000, 1_800);
    assert_eq!(
        ok(&f.book, &["tb", "--period", "FY2026-P03"]).get("rows"),
        trunk.get("rows")
    );

    // Rebuilding the first receipt against the completed scenario would
    // overapply a closed item. An exact retry must use its original prefix.
    for discard in [false, true] {
        if discard {
            ok(&f.book, &["scenario", "discard", SCENARIO]);
        }
        let before = open(&f.book).head(&read_cap()).unwrap().unwrap();
        for (args, original) in [
            (&source_args, &source),
            (&first_args, &first),
            (&final_args, &final_cash),
        ] {
            let retry = f.run(args);
            assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
            assert_eq!(retry.get("rehearsed"), Some(&Json::Bool(false)));
            for field in ["control_entry", "recorded_at", "ordinal", "entry"] {
                assert_eq!(retry.get(field), original.get(field), "{field}");
            }
        }
        assert_eq!(open(&f.book).head(&read_cap()).unwrap().unwrap(), before);
    }
    let before = open(&f.book).head(&read_cap()).unwrap().unwrap();
    let changed = f.cash_args(liability, "FIRST", target, "41.00", "61.50");
    let (code, out, err) = call(
        &f.book,
        &changed.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_eq!(code, 6, "{out}\n{err}");
    assert_eq!(open(&f.book).head(&read_cap()).unwrap().unwrap(), before);
    assert_eq!(
        open(&f.book)
            .scenario(&read_cap(), SCENARIO)
            .unwrap()
            .unwrap()
            .unwrap()
            .intents
            .len(),
        3
    );
    Ok(())
}

#[test]
fn typed_foreign_receipts_use_scenario_carrying_and_retry_after_final_application()
-> std::io::Result<()> {
    typed_cash_workflow(false)
}

#[test]
fn typed_foreign_payments_use_scenario_carrying_and_retry_after_final_application()
-> std::io::Result<()> {
    typed_cash_workflow(true)
}

#[test]
fn typed_foreign_documents_value_period_average_and_reject_invalid_law_contracts()
-> std::io::Result<()> {
    let f = Fixture::new("typed-period-average-documents")?;
    // A March document selects the retained average for the period's final
    // included day, independent of its own March 10 effective date.
    let average = f.rate("march-average", "period_average", "2026-03-31", "13");
    for liability in [false, true] {
        let mut args = f.source_args(liability, "PERIOD-AVERAGE", "100.00");
        let rate = args.iter().position(|arg| arg == "--fx-rate").unwrap() + 1;
        args[rate] = average.clone();
        args.extend(["--fx-law".into(), "PeriodAverage".into()]);
        let before = open(&f.book).head(&read_cap()).unwrap().unwrap();
        let posted = f.run(&args);
        let owner = open(&f.book);
        assert_eq!(owner.head(&read_cap()).unwrap().unwrap().0, before.0 + 1);
        let entry = owner
            .read_entry(&read_cap(), vid(&posted, "vid"))
            .unwrap()
            .unwrap()
            .unwrap()
            .0;
        let totals = entry.proposal.base_totals.as_ref().unwrap();
        assert_eq!(totals.fx_law_oid, fa::FxLawId::PeriodAverage.oid());
        assert_eq!(totals.debits, 13_000);
        assert_eq!(totals.credits, 13_000);
        assert_eq!(entry.proposal.legs[0].amount.mantissa, 10_000);
        assert_eq!(entry.proposal.legs[0].base_amount.unwrap().mantissa, 13_000);
        assert_eq!(
            entry.proposal.legs[0].side,
            if liability { Side::Credit } else { Side::Debit }
        );
        assert_eq!(entry.proposal.legs[1].base_amount.unwrap().mantissa, 13_000);
    }

    let mut missing_rate = f.source_args(true, "MISSING-AVERAGE-RATE", "100.00");
    let rate = missing_rate
        .iter()
        .position(|arg| arg == "--fx-rate")
        .unwrap();
    missing_rate.drain(rate..rate + 2);
    missing_rate.extend(["--fx-law".into(), "PeriodAverage".into()]);
    let mut settlement_law = f.source_args(false, "SETTLEMENT-LAW-ON-INVOICE", "100.00");
    settlement_law.extend(["--fx-law".into(), "SettlementCarryingBasis".into()]);
    let before = open(&f.book).head(&read_cap()).unwrap().unwrap();
    for args in [missing_rate, settlement_law] {
        let (code, out, err) = call(
            &f.book,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        assert_eq!(code, 2, "{out}\n{err}");
        assert_eq!(open(&f.book).head(&read_cap()).unwrap().unwrap(), before);
    }
    Ok(())
}

#[test]
fn foreign_scenario_preparation_refuses_rates_and_evidence_added_after_the_fork()
-> std::io::Result<()> {
    let f = Fixture::new("scenario-foreign-fork-rates")?;
    let late_spot = f.rate("later-spot", "spot_close", "2026-03-10", "14");
    let mut source = f.source_args(false, "LATER-RATE", "100.00");
    let rate = source.iter().position(|arg| arg == "--fx-rate").unwrap() + 1;
    source[rate] = late_spot;
    source.extend(["--scenario".into(), SCENARIO.into()]);
    let before = open(&f.book).head(&read_cap()).unwrap().unwrap();
    let (code, out, err) = call(
        &f.book,
        &source.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_ne!(code, 0, "{out}\n{err}");
    assert_eq!(open(&f.book).head(&read_cap()).unwrap().unwrap(), before);
    assert!(
        open(&f.book)
            .scenario(&read_cap(), SCENARIO)
            .unwrap()
            .unwrap()
            .unwrap()
            .intents
            .is_empty()
    );

    source[rate] = f.spot.clone();
    let invoice = f.run(&source);
    let late_settlement = f.rate("later-cash", "settlement", "2026-03-20", "17");
    let mut cash = f.cash_args(
        false,
        "LATER-CASH-RATE",
        vid(&invoice, "entry"),
        "50.00",
        "85.00",
    );
    let rate = cash.iter().position(|arg| arg == "--fx-rate").unwrap() + 1;
    cash[rate] = late_settlement;
    let before = open(&f.book).head(&read_cap()).unwrap().unwrap();
    let (code, out, err) = call(
        &f.book,
        &cash.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_ne!(code, 0, "{out}\n{err}");
    assert_eq!(open(&f.book).head(&read_cap()).unwrap().unwrap(), before);

    let evidence_file = write(
        &f.dir,
        "late-evidence.txt",
        "New evidence after the immutable fork",
    );
    let added = ok(
        &f.book,
        &[
            "document",
            "add",
            &evidence_file,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let mut late_evidence = f.source_args(false, "LATER-EVIDENCE", "100.00");
    let evidence = late_evidence
        .iter()
        .position(|arg| arg == "--evidence")
        .unwrap()
        + 1;
    late_evidence[evidence] = text(&added, "oid").to_string();
    late_evidence.extend(["--scenario".into(), SCENARIO.into()]);
    let before = open(&f.book).head(&read_cap()).unwrap().unwrap();
    let (code, out, err) = call(
        &f.book,
        &late_evidence.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    assert_ne!(code, 0, "{out}\n{err}");
    assert_eq!(open(&f.book).head(&read_cap()).unwrap().unwrap(), before);
    assert_eq!(
        open(&f.book)
            .scenario(&read_cap(), SCENARIO)
            .unwrap()
            .unwrap()
            .unwrap()
            .intents
            .len(),
        1
    );
    Ok(())
}

#[test]
fn typed_scenario_fx_uses_current_authority_then_refuses_revoked_and_post_only_tokens()
-> std::io::Result<()> {
    let f = Fixture::new("scenario-foreign-current-authority")?;
    let mut source = f.source_args(false, "AUTHORITY", "100.00");
    source.extend(["--scenario".into(), SCENARIO.into()]);
    let source = f.run(&source);
    let args = f.cash_args(false, "DELEGATED", vid(&source, "entry"), "40.00", "60.00");
    let issued = f.issue("current-owner.token", true);
    let token =
        fa_policy::CapabilityToken::decode(&std::fs::read(f.dir.join("current-owner.token"))?)
            .unwrap();
    let mut owner = open(&f.book);
    assert!(owner.admit_current(token.capability()).unwrap().is_ok());
    let isolated = owner
        .materialize_scenario(&read_cap(), SCENARIO)
        .unwrap()
        .unwrap();
    assert!(
        isolated
            .book
            .admit_current(token.capability())
            .unwrap()
            .is_err()
    );
    drop(isolated);
    drop(owner);

    let (code, out, err) = f.bound("current-owner.token", &args);
    assert_eq!(code, 0, "{out}\n{err}");
    let original = doc(&out);
    assert_cash_basis(&f, &original, false, 4_000, 4_800, 6_000, 1_200);
    assert_eq!(
        open(&f.book)
            .scenario(&read_cap(), SCENARIO)
            .unwrap()
            .unwrap()
            .unwrap()
            .intents[1]
            .capability,
        *token.capability()
    );

    f.issue("post-only.token", false);
    let before = open(&f.book).head(&read_cap()).unwrap().unwrap();
    let (code, out, err) = f.bound("post-only.token", &args);
    assert_eq!(code, 7, "{out}\n{err}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-011");
    assert!(
        text(&doc(&out), "message").contains("`read`"),
        "post-only token must be refused for missing read op: {out}"
    );
    assert_eq!(open(&f.book).head(&read_cap()).unwrap().unwrap(), before);

    ok(&f.book, &["scenario", "discard", SCENARIO]);
    let before = open(&f.book).head(&read_cap()).unwrap().unwrap();
    let (code, out, err) = f.bound("current-owner.token", &args);
    assert_eq!(code, 0, "{out}\n{err}");
    let retry = doc(&out);
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(retry.get("control_entry"), original.get("control_entry"));
    assert_eq!(open(&f.book).head(&read_cap()).unwrap().unwrap(), before);

    ok(
        &f.book,
        &[
            "capability",
            "revoke",
            "--commitment",
            text(&issued, "commitment"),
            "--grant",
            "issue_capability",
            "--yes",
        ],
    );
    let before = open(&f.book).head(&read_cap()).unwrap().unwrap();
    let (code, out, err) = f.bound("current-owner.token", &args);
    assert_eq!(code, 7, "{out}\n{err}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-023");
    assert_eq!(open(&f.book).head(&read_cap()).unwrap().unwrap(), before);
    Ok(())
}
