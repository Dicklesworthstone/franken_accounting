//! Binary-level tests for evidence (bead fa-lp6, plan §9.1–§9.2): `fa document
//! add` records a content-addressed document and prints its citation; an
//! entry whose class requires a document is refused without one (exit 3,
//! FA-REF-080) and posts with one; a citation of an unknown document or under
//! a wrong commitment is refused; a grade only a receipt chain may confer is
//! refused at intake. Every `--json` line is checked against its event schema
//! in `registries/verbs.toml`.

#[path = "document/attachment_groups.rs"]
mod attachment_groups;

#[path = "document/party_hold.rs"]
mod party_hold;

#[allow(clippy::duplicate_mod)]
#[path = "cli_support/signing_key.rs"]
mod signing_key;
use signing_key::signing_key;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::verbs::registry;

fn fa(dir: &Path, args: &[&str]) -> (i32, String, String) {
    fa_with_cwd(dir, None, args)
}

fn fa_in_dir(dir: &Path, cwd: &Path, args: &[&str]) -> (i32, String, String) {
    fa_with_cwd(dir, Some(cwd), args)
}

fn fa_with_cwd(dir: &Path, cwd: Option<&Path>, args: &[&str]) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fa"));
    cmd.arg("--book").arg(dir).args(args).env_remove("FA_BOOK");
    if let Some(cwd) = cwd {
        cmd.current_dir(cwd);
    }
    let out = cmd.output().expect("run fa");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if args.contains(&"--json") {
        let reg = registry().expect("verbs.toml");
        for line in stdout.lines() {
            let checked = reg.check_line(line);
            assert!(checked.is_ok(), "args={args:?}: {checked:?}\n{line}");
        }
    }
    (
        out.status.code().unwrap_or(-1),
        stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn tmp(name: &str) -> std::io::Result<PathBuf> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("fa-doc-{}-{name}-{n}", std::process::id()));
        match std::fs::create_dir(&d) {
            Ok(()) => return Ok(d),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p.display().to_string()
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\":");
    let i = line.find(&pat)? + pat.len();
    let rest = &line[i..];
    if let Some(r) = rest.strip_prefix('"') {
        r.split('"').next()
    } else {
        rest.split([',', '}']).next()
    }
}

fn ok(book: &Path, args: &[&str]) -> String {
    let (code, out, err) = fa(book, args);
    assert_eq!(code, 0, "args={args:?}\nstdout={out}\nstderr={err}");
    out
}

fn refused(book: &Path, args: &[&str], code: &str, exit: i32) -> String {
    let (got, out, err) = fa(book, args);
    assert_eq!(got, exit, "args={args:?}\nstdout={out}\nstderr={err}");
    assert_eq!(field(&out, "event"), Some("error"), "{out}");
    assert_eq!(field(&out, "refusal_id"), Some(code), "{out}");
    out
}

const RENT: &str = r#""effective_date":"2026-03-15","description":"March rent","legs":[{"side":"debit","account":"6000","amount":"1500.00 USD"},{"side":"credit","account":"1000","amount":"1500.00 USD"}]"#;

#[test]
fn waste_evidence_retains_its_typed_identity_across_intake_and_listing() -> std::io::Result<()> {
    let dir = tmp("waste-evidence")?;
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Waste Co", "--json"]);
    let survey = write(&dir, "survey.txt", b"North cell survey, fiscal year end");
    let scale = write(&dir, "scale.csv", b"ticket,short_tons\n17,12.5\n");
    let mut oids = Vec::new();
    for (path, kind) in [(&survey, "AirspaceSurvey"), (&scale, "ScaleTicketRegister")] {
        let row = ok(
            &book,
            &[
                "document",
                "add",
                path,
                "--kind",
                kind,
                "--grade",
                "HumanUpload",
                "--json",
            ],
        );
        assert_eq!(field(&row, "kind"), Some(kind), "{row}");
        oids.push(field(&row, "oid").unwrap().to_owned());
    }
    let listed = ok(
        &book,
        &[
            "document",
            "list",
            "--kind",
            "ScaleTicketRegister",
            "--json",
        ],
    );
    assert!(
        listed.contains(&oids[1]) && !listed.contains(&oids[0]),
        "{listed}"
    );
    Ok(())
}

#[test]
fn documents_are_recorded_once_and_entries_must_cite_them() -> std::io::Result<()> {
    let dir = tmp("evidence")?;
    let book = dir.join("book");
    ok(
        &book,
        &["book", "create", "--name", "Evidence Co", "--json"],
    );
    let chart = write(
        &dir,
        "chart.json",
        br#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart, "--json"]);
    ok(
        &book,
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, &["period", "open", "FY2026-P03", "--json"]);

    // Intake: content-addressed, the citation printed ready to use.
    let invoice = write(
        &dir,
        "invoice.txt",
        b"INVOICE 1001 Landlord LLC: March rent 1,500.00 USD",
    );
    let out = ok(
        &book,
        &[
            "document",
            "add",
            &invoice,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    assert_eq!(field(&out, "event"), Some("document"), "{out}");
    assert_eq!(field(&out, "kind"), Some("Invoice"), "{out}");
    assert_eq!(field(&out, "grade"), Some("HumanUpload"), "{out}");
    assert_eq!(field(&out, "self_sourced"), Some("false"), "{out}");
    assert_eq!(field(&out, "already_recorded"), Some("false"), "{out}");
    let oid = field(&out, "oid").unwrap().to_string();
    let commit = field(&out, "doc_commit").unwrap().to_string();
    assert_eq!(oid.len(), 64, "{out}");
    assert_eq!(commit.len(), 64, "{out}");
    assert!(
        out.contains(&format!("\"document_oid\":\"{oid}\"")),
        "{out}"
    );

    // The same bytes again: the recorded outcome, and the book's grade stands.
    let out = ok(
        &book,
        &[
            "document",
            "add",
            &invoice,
            "--kind",
            "Invoice",
            "--grade",
            "AgentUpload",
            "--json",
        ],
    );
    assert_eq!(field(&out, "already_recorded"), Some("true"), "{out}");
    assert_eq!(field(&out, "oid"), Some(oid.as_str()), "{out}");
    assert_eq!(field(&out, "grade"), Some("HumanUpload"), "{out}");

    // Undeclared grade defaults to the self-sourced AgentUpload.
    let memo = write(&dir, "memo.txt", b"MEMO: rent accrual workpaper");
    let out = ok(
        &book,
        &["document", "add", &memo, "--kind", "Memo", "--json"],
    );
    assert_eq!(field(&out, "grade"), Some("AgentUpload"), "{out}");
    assert_eq!(field(&out, "self_sourced"), Some("true"), "{out}");
    let memo_oid = field(&out, "oid").unwrap().to_string();

    // A grade only a verified receipt chain confers is refused at intake.
    refused(
        &book,
        &[
            "document",
            "add",
            &invoice,
            "--grade",
            "ThirdPartySigned",
            "--json",
        ],
        "FA-REF-084",
        3,
    );
    // An empty file is not evidence.
    let empty = write(&dir, "empty.txt", b"");
    refused(
        &book,
        &["document", "add", &empty, "--json"],
        "FA-REF-083",
        2,
    );
    // A misspelled kind is a usage error that names the nearest kind.
    let (code, out, _) = fa(
        &book,
        &["document", "add", &invoice, "--kind", "Invoce", "--json"],
    );
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("Invoice"), "{out}");

    // An Original without evidence is refused, citing the registry row.
    let bare = write(
        &dir,
        "bare.json",
        format!(r#"{{"idempotency_key":"rent-0",{RENT}}}"#).as_bytes(),
    );
    let out = refused(
        &book,
        &["post", "--intent", &bare, "--json"],
        "FA-REF-080",
        3,
    );
    assert!(out.contains("evidence_policy.toml"), "{out}");
    assert!(out.contains("fa document add"), "{out}");
    // An agent's own upload does not meet the minimum until a principal other
    // than its uploader reviews it (fa-g21); the refusal names that remedy.
    let out = refused(
        &book,
        &["post", "--intent", &bare, "--evidence", &memo_oid, "--json"],
        "FA-REF-086",
        3,
    );
    assert!(out.contains("Reviewed attestation"), "{out}");
    assert!(out.contains("record_review"), "{out}");
    // A citation of a document the book does not hold.
    let unknown = "ab".repeat(32);
    refused(
        &book,
        &["post", "--intent", &bare, "--evidence", &unknown, "--json"],
        "FA-REF-081",
        3,
    );
    // A citation under a commitment that is not the document's.
    let wrong = write(
        &dir,
        "wrong.json",
        format!(
            r#"{{"idempotency_key":"rent-0","evidence":[{{"document_oid":"{oid}","doc_commit":"{}"}}],{RENT}}}"#,
            "00".repeat(32)
        )
        .as_bytes(),
    );
    refused(
        &book,
        &["post", "--intent", &wrong, "--json"],
        "FA-REF-082",
        3,
    );

    // Cited by flag: posted.
    let out = ok(
        &book,
        &["post", "--intent", &bare, "--evidence", &oid, "--json"],
    );
    assert_eq!(field(&out, "event"), Some("posted"), "{out}");
    // Cited in the intent (bare oid form, role Source): posted.
    let cited = write(
        &dir,
        "cited.json",
        format!(r#"{{"idempotency_key":"rent-1","evidence":["{oid}"],{RENT}}}"#).as_bytes(),
    );
    let out = ok(&book, &["post", "--intent", &cited, "--json"]);
    assert_eq!(field(&out, "event"), Some("posted"), "{out}");

    // A role is a registered name or its integer tag — the form `fa explain`
    // prints — and survives into the entry (review D3); anything else is a
    // usage error, never a silent `Source`.
    let with_role = |key: &str, extra: &str| {
        write(
            &dir,
            &format!("{key}.json"),
            format!(
                r#"{{"idempotency_key":"{key}","evidence":[{{"document_oid":"{oid}"{extra}}}],{RENT}}}"#
            )
            .as_bytes(),
        )
    };
    for (key, extra) in [
        ("bad-role-name", r#","role":"Rat""#),
        ("bad-role-type", r#","role":true"#),
        ("bad-role-tag", r#","role":99"#),
        ("bad-commit-type", r#","doc_commit":5"#),
    ] {
        let (code, out, _) = fa(
            &book,
            &["post", "--intent", &with_role(key, extra), "--json"],
        );
        assert_eq!(code, 2, "{key}: {out}");
        assert_eq!(field(&out, "event"), Some("error"), "{key}: {out}");
        assert_eq!(field(&out, "class"), Some("usage"), "{key}: {out}");
    }
    let (_, out, _) = fa(
        &book,
        &[
            "post",
            "--intent",
            &with_role("bad-role-name", r#","role":"Rat""#),
            "--json",
        ],
    );
    assert!(out.contains("Rate"), "the nearest role is named: {out}");
    let out = ok(
        &book,
        &[
            "post",
            "--intent",
            &with_role("rent-rate-role", r#","role":3"#),
            "--json",
        ],
    );
    assert_eq!(field(&out, "event"), Some("posted"), "{out}");
    let out = ok(
        &book,
        &[
            "explain",
            "balance",
            "6000",
            "--period",
            "FY2026-P03",
            "--json",
        ],
    );
    assert!(
        out.contains(r#""role":3"#),
        "the Rate role (3) survives: {out}"
    );
    assert!(
        out.contains(r#""role":1"#),
        "the Source citations remain: {out}"
    );
    Ok(())
}

/// fa-81lu (plan §9.2 AttachEvidence): `fa document attach` records the
/// documents that support a committed entry as one SupplementalEvidence. The
/// entry keeps its own evidence; `fa explain evidence` lists the supplement
/// with its documents; the same attachment again is the recorded one; an
/// unknown entry, an unknown document and a missing --evidence are refused.
/// `fa assert-balance` (plan §9.4, Appendix B AssertBalance): an
/// assertion equal to the cell's net (debits minus credits) records a
/// ClosingBalance attestation that holds (asserting again later is a new
/// assertion at the later sequence); a false one is refused FA-REF-140,
/// exit 3, naming both amounts and the difference, and records nothing.
#[test]
fn assert_balance_records_a_true_assertion_and_refuses_a_false_one() -> std::io::Result<()> {
    let dir = tmp("assert-balance")?;
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Assert Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        br#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart, "--json"]);
    ok(
        &book,
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, &["period", "open", "FY2026-P03", "--json"]);
    let statement = write(
        &dir,
        "statement.txt",
        b"Bank statement: March closing balance",
    );
    let out = ok(
        &book,
        &[
            "document",
            "add",
            &statement,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    let oid = field(&out, "oid").expect("oid").to_string();
    let rent = write(
        &dir,
        "rent.json",
        format!("{{\"idempotency_key\":\"rent\",{RENT}}}").as_bytes(),
    );
    ok(
        &book,
        &["post", "--intent", &rent, "--evidence", &oid, "--json"],
    );

    // Cash was credited 1500.00: its net is negative. Rent's is positive.
    let assert = |account: &str, balance: &str| -> Vec<String> {
        [
            "assert-balance",
            "--account",
            account,
            "--period",
            "FY2026-P03",
            "--balance",
            balance,
            "--evidence",
            &oid,
            "--json",
        ]
        .iter()
        .map(|a| (*a).to_string())
        .collect()
    };
    fn args(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }
    let cash = ok(&book, &args(&assert("1000", "-1500.00 USD")));
    assert_eq!(
        field(&cash, "event"),
        Some("attestation_recorded"),
        "{cash}"
    );
    assert_eq!(field(&cash, "claim"), Some("ClosingBalance"), "{cash}");
    assert_eq!(field(&cash, "holds"), Some("true"), "{cash}");
    assert_eq!(field(&cash, "already_recorded"), Some("false"), "{cash}");
    // Asserting again later is a new assertion at the later sequence (the
    // claim binds the sequence it was evaluated at); it holds too.
    let again = ok(&book, &args(&assert("1000", "-1500.00 USD")));
    assert_eq!(field(&again, "holds"), Some("true"), "{again}");
    assert_eq!(field(&again, "already_recorded"), Some("false"), "{again}");
    assert_ne!(
        field(&again, "attestation_vid"),
        field(&cash, "attestation_vid")
    );
    let rent_holds = ok(&book, &args(&assert("6000", "1500.00 USD")));
    assert_eq!(field(&rent_holds, "holds"), Some("true"), "{rent_holds}");
    let checked = ok(
        &book,
        &[
            "document",
            "attest",
            "register-equals",
            field(&cash, "attestation_vid").unwrap(),
            "--json",
        ],
    );
    assert_eq!(field(&checked, "holds"), Some("true"), "{checked}");

    // Planted: the wrong sign, and a wrong amount. Each is refused and
    // records nothing.
    let head = |out: &str| field(out, "known_at").map(str::to_string);
    let before = ok(&book, &["book", "info", "--json"]);
    assert!(head(&before).is_some(), "{before}");
    let wrong_sign = refused(
        &book,
        &args(&assert("1000", "1500.00 USD")),
        "FA-REF-140",
        3,
    );
    assert!(
        wrong_sign.contains("-1500.00 USD") && wrong_sign.contains("off by 3000.00 USD"),
        "{wrong_sign}"
    );
    refused(
        &book,
        &args(&assert("6000", "1499.99 USD")),
        "FA-REF-140",
        3,
    );
    let after = ok(&book, &["book", "info", "--json"]);
    assert_eq!(head(&after), head(&before), "a false assertion wrote");
    let (code, _, _) = fa(&book, &["assert-balance", "--account", "1000", "--json"]);
    assert_eq!(code, 2);

    // Authority precedes observation: an Agent token holding reconcile
    // passes the bound route, and the balance-assertion law refuses it on
    // trunk before the cell is read, so an existing and a nonexistent period
    // get the same refusal and the book learns nothing.
    let token = dir.join("agent.token").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "assert-agent",
            "--profile",
            "agent",
            "--op",
            "read",
            "--op",
            "reconcile",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "reconcile",
            "--out",
            &token,
            "--json",
        ],
    );
    let mut refusals = Vec::new();
    for period in ["FY2026-P03", "FY2099-P01"] {
        let (code, out, err) = fa(
            &book,
            &[
                "--token",
                &token,
                "assert-balance",
                "--account",
                "1000",
                "--period",
                period,
                "--balance",
                "-1500.00 USD",
                "--json",
            ],
        );
        assert_eq!(code, 7, "{period}: {out}\n{err}");
        refusals.push(field(&out, "refusal_id").map(str::to_string));
    }
    assert!(refusals[0].is_some(), "{refusals:?}");
    assert_eq!(refusals[0], refusals[1], "the period was observed first");
    Ok(())
}

/// fa-wuvw: a cell no entry can post to nets to zero, so "0.00" used to be
/// attested for it. Leaving out `--entity` in a book with one entity refused
/// the true balance and recorded a false one.
#[test]
fn a_balance_is_asserted_only_for_a_cell_the_book_can_have() -> std::io::Result<()> {
    let dir = tmp("assert-cells")?;
    let chart = write(
        &dir,
        "chart.json",
        br#"{"accounts":[{"code":"1","name":"Assets","type":"Asset","leaf":false,"unit":"any-currency"},{"code":"1000","name":"Cash","type":"Asset","unit":"USD","parent":"1"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    let invoice = write(&dir, "invoice.txt", b"March rent invoice");
    std::thread::scope(|scope| {
        for entities in [&[][..], &["HOLD"][..], &["HOLD", "SUBCO"][..]] {
            let (dir, chart, invoice) = (&dir, &chart, &invoice);
            scope.spawn(move || assert_in_a_book_declaring(entities, dir, chart, invoice));
        }
    });
    Ok(())
}

fn assert_in_a_book_declaring(entities: &[&str], dir: &Path, chart: &str, invoice: &str) {
    let book = dir.join(format!("book-{}", entities.len()));
    let mut create = vec!["book", "create", "--name", "Cells Co", "--json"];
    for entity in entities {
        create.extend(["--entity", *entity]);
    }
    ok(&book, &create);
    ok(&book, &["chart", "import", chart, "--json"]);
    ok(
        &book,
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, &["period", "open", "FY2026-P03", "--json"]);
    let added = ok(
        &book,
        &[
            "document",
            "add",
            invoice,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    let oid = field(&added, "oid").expect("oid");
    // Only a book with several entities needs the leg to name one.
    let on = if entities.len() > 1 {
        r#","entity":"HOLD""#
    } else {
        ""
    };
    let rent = write(
        dir,
        &format!("rent-{}.json", entities.len()),
        format!(
            r#"{{"idempotency_key":"rent","effective_date":"2026-03-15","description":"March rent","legs":[{{"side":"debit","account":"6000","amount":"1500.00 USD"{on}}},{{"side":"credit","account":"1000","amount":"1500.00 USD"{on}}}]}}"#
        )
        .as_bytes(),
    );
    ok(
        &book,
        &["post", "--intent", &rent, "--evidence", oid, "--json"],
    );
    let head = || field(&ok(&book, &["book", "info", "--json"]), "known_at").map(str::to_string);
    let assert = |account: &'static str, balance: &'static str, entity: Option<&'static str>| {
        let mut args = vec![
            "assert-balance",
            "--account",
            account,
            "--period",
            "FY2026-P03",
            "--balance",
            balance,
            "--json",
        ];
        args.extend(entity.iter().flat_map(|e| ["--entity", *e]));
        args
    };
    let named = (!entities.is_empty()).then_some("HOLD");
    let (truth, zero) = ("-1500.00 USD", "0.00 USD");

    // The cell the entry posted to: its balance is recorded, zero is not.
    let recorded = ok(&book, &assert("1000", truth, named));
    assert_eq!(field(&recorded, "holds"), Some("true"), "{recorded}");
    let before = head();
    let wrong = refused(&book, &assert("1000", zero, named), "FA-REF-140", 3);
    assert!(
        wrong.contains("account 1000 Cash")
            && wrong.contains("is -1500.00 USD, not 0.00 USD (off by 1500.00 USD)"),
        "{wrong}"
    );

    // No entity named: the only one is meant, and several are a question.
    if entities.len() > 1 {
        for balance in [truth, zero] {
            let which = refused(&book, &assert("1000", balance, None), "FA-REF-005", 3);
            assert!(which.contains("--entity HOLD or --entity SUBCO"), "{which}");
        }
    } else {
        refused(&book, &assert("1000", zero, None), "FA-REF-140", 3);
    }
    // An entity, a unit, an account or a summary no entry can post to.
    refused(&book, &assert("1000", zero, Some("NOPE")), "FA-REF-104", 3);
    let foreign = refused(&book, &assert("1000", "0.00 EUR", named), "FA-REF-003", 3);
    assert!(
        foreign.contains("account 1000 Cash accepts USD: no entry posts EUR to it"),
        "{foreign}"
    );
    let missing = refused(&book, &assert("9999", zero, named), "FA-REF-004", 3);
    assert!(missing.contains("9999"), "{missing}");
    let summary = refused(&book, &assert("1", zero, named), "FA-REF-002", 3);
    assert!(summary.contains("account 1 Assets"), "{summary}");
    assert_eq!(head(), before, "{entities:?}: a refused assertion wrote");

    if entities.len() < 2 {
        let implied = ok(&book, &assert("1000", truth, None));
        assert_eq!(field(&implied, "holds"), Some("true"), "{implied}");
    }
}

/// fa-doxv: `assert-balance --period P` used to attest what P alone moved
/// the account by. It refused the closing balance `fa tb --period P` shows
/// and a bank statement states, and recorded the movement in its place.
#[test]
fn a_balance_assertion_is_the_closing_balance_the_trial_balance_shows() -> std::io::Result<()> {
    let dir = tmp("assert-closing")?;
    let chart = write(
        &dir,
        "chart.json",
        br#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Capital","type":"Equity","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    let receipt = write(&dir, "receipt.txt", b"deposit slip and rent invoice");
    std::thread::scope(|scope| {
        for entities in [&[][..], &["HOLD"][..], &["HOLD", "SUBCO"][..]] {
            let (dir, chart, receipt) = (&dir, &chart, &receipt);
            scope.spawn(move || assert_closing_balances(entities, dir, chart, receipt));
        }
    });
    Ok(())
}

fn assert_closing_balances(entities: &[&str], dir: &Path, chart: &str, receipt: &str) {
    let book = dir.join(format!("book-{}", entities.len()));
    let mut create = vec!["book", "create", "--name", "Closing Co", "--json"];
    for entity in entities {
        create.extend(["--entity", *entity]);
    }
    ok(&book, &create);
    ok(&book, &["chart", "import", chart, "--json"]);
    ok(
        &book,
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    for period in ["FY2026-P03", "FY2026-P04", "FY2026-P05"] {
        ok(&book, &["period", "open", period, "--json"]);
    }
    let added = ok(
        &book,
        &[
            "document",
            "add",
            receipt,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    let oid = field(&added, "oid").expect("oid");
    let two = entities.len() > 1;
    let post_for = |entity: &str, key: &str, day: &str, debit: &str, credit: &str, amount: &str| {
        let on = if two {
            format!(r#","entity":"{entity}""#)
        } else {
            String::new()
        };
        let intent = write(
            dir,
            &format!("{key}-{}.json", entities.len()),
            format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{day}","description":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount} USD"{on}}},{{"side":"credit","account":"{credit}","amount":"{amount} USD"{on}}}]}}"#
            )
            .as_bytes(),
        );
        ok(
            &book,
            &["post", "--intent", &intent, "--evidence", oid, "--json"],
        );
    };
    let post = |key: &str, day: &str, debit: &str, credit: &str, amount: &str| {
        post_for("HOLD", key, day, debit, credit, amount);
    };
    // Cash takes in 1000.00 in March and pays 100.00 in April. Where a second
    // entity keeps cash in the same account, 7.00 comes in and 3.00 goes out,
    // and the trial balance, which has no entity rows, shows the sum.
    post("capital", "2026-03-05", "1000", "3000", "1000.00");
    post("rent", "2026-04-05", "6000", "1000", "100.00");
    if two {
        let subco = |key, day, debit, credit, amount| {
            post_for("SUBCO", key, day, debit, credit, amount);
        };
        subco("subco-capital", "2026-03-05", "1000", "3000", "7.00");
        subco("subco-rent", "2026-04-05", "6000", "1000", "3.00");
    }
    let hold_or_all = |hold: &'static str, all: &'static str| if two { all } else { hold };

    // The cash row's net, exactly as the trial balance prints it.
    let shown = |period: &str, activity: bool| {
        let mut args = vec!["tb", "--period", period, "--json"];
        args.extend(activity.then_some("--activity"));
        let tb = ok(&book, &args);
        let row = tb
            .split_once(r#""code":"1000""#)
            .unwrap_or_else(|| panic!("{entities:?} {period}: {tb}"))
            .1;
        field(row, "net").expect("net").to_string()
    };
    let assert = |period: &str, balance: &str, activity: bool| {
        let mut args = vec![
            "assert-balance",
            "--account",
            "1000",
            "--period",
            period,
            "--balance",
            balance,
            "--json",
        ];
        args.extend(activity.then_some("--activity"));
        if !entities.is_empty() {
            args.extend(["--entity", "HOLD"]);
        }
        args.into_iter().map(str::to_string).collect::<Vec<_>>()
    };
    let args = |v: &[String]| fa(&book, &v.iter().map(String::as_str).collect::<Vec<_>>());
    let recorded = |period: &str, balance: &str, activity: bool| {
        let (code, out, err) = args(&assert(period, balance, activity));
        assert_eq!(code, 0, "{entities:?} {period} {balance}: {out}\n{err}");
        assert_eq!(field(&out, "holds"), Some("true"), "{out}");
        let claim = if activity {
            "RegisterEquals"
        } else {
            "ClosingBalance"
        };
        assert_eq!(field(&out, "claim"), Some(claim), "{out}");
        field(&out, "attestation_vid").expect("vid").to_string()
    };
    let false_claim = |period: &str, balance: &str, activity: bool| {
        let (code, out, err) = args(&assert(period, balance, activity));
        assert_eq!(code, 3, "{entities:?} {period} {balance}: {out}\n{err}");
        assert_eq!(field(&out, "refusal_id"), Some("FA-REF-140"), "{out}");
        out
    };

    assert_eq!(
        shown("FY2026-P04", false),
        hold_or_all("900.00 USD", "904.00 USD")
    );
    assert_eq!(
        shown("FY2026-P04", true),
        hold_or_all("-100.00 USD", "-103.00 USD")
    );
    let closing = recorded("FY2026-P04", "900.00 USD", false);
    let movement = recorded("FY2026-P04", "-100.00 USD", true);
    assert_ne!(closing, movement);
    let wrong = false_claim("FY2026-P04", "-100.00 USD", false);
    assert!(
        wrong.contains("at the end of 2026-04-30")
            && wrong.contains("is 900.00 USD, not -100.00 USD (off by -1000.00 USD)")
            && wrong.contains("--activity")
            && wrong.contains("totals all legal entities") == two
            && wrong.contains("fa tb --as-of 2026-04-30") != two,
        "{wrong}"
    );
    if two {
        false_claim("FY2026-P04", "904.00 USD", false);
        false_claim("FY2026-P04", "-103.00 USD", true);
    }
    false_claim("FY2026-P04", "0.00 USD", false);
    false_claim("FY2026-P04", "900.00 USD", true);
    // Nothing is posted in May; the account still holds April's balance.
    assert_eq!(
        shown("FY2026-P05", false),
        hold_or_all("900.00 USD", "904.00 USD")
    );
    recorded("FY2026-P05", "900.00 USD", false);
    false_claim("FY2026-P05", "0.00 USD", false);

    // An entry backdated into March changes what April closes with; both
    // recorded claims still replay at the sequence they were made at.
    post("late-capital", "2026-03-20", "1000", "3000", "50.00");
    assert_eq!(
        shown("FY2026-P04", false),
        hold_or_all("950.00 USD", "954.00 USD")
    );
    recorded("FY2026-P04", "950.00 USD", false);
    false_claim("FY2026-P04", "900.00 USD", false);
    for (vid, claim) in [(&closing, "ClosingBalance"), (&movement, "RegisterEquals")] {
        let checked = ok(
            &book,
            &["document", "attest", "register-equals", vid, "--json"],
        );
        assert_eq!(field(&checked, "claim"), Some(claim), "{checked}");
        assert_eq!(field(&checked, "holds"), Some("true"), "{checked}");
    }
}

#[test]
fn attach_creates_supplemental_evidence() -> std::io::Result<()> {
    let dir = tmp("attach")?;
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Attach Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        br#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart, "--json"]);
    ok(
        &book,
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, &["period", "open", "FY2026-P03", "--json"]);
    let add = |name: &str, bytes: &[u8], kind: &str| -> String {
        let path = write(&dir, name, bytes);
        let out = ok(
            &book,
            &[
                "document",
                "add",
                &path,
                "--kind",
                kind,
                "--grade",
                "HumanUpload",
                "--json",
            ],
        );
        field(&out, "oid").unwrap().to_string()
    };
    let invoice = add(
        "invoice.txt",
        b"INVOICE 1001 Landlord LLC: March rent",
        "Invoice",
    );
    let lease = add("lease.txt", b"LEASE: 12 months at 1,500.00 USD", "Contract");
    let intent = write(
        &dir,
        "rent.json",
        format!(r#"{{"idempotency_key":"rent","evidence":["{invoice}"],{RENT}}}"#).as_bytes(),
    );
    let posted = ok(&book, &["post", "--intent", &intent, "--json"]);
    let entry = field(&posted, "vid").unwrap().to_string();

    let lease_cited = format!("{lease}:Contract");
    let attach = [
        "document",
        "attach",
        entry.as_str(),
        "--evidence",
        lease_cited.as_str(),
        "--json",
    ];
    let out = ok(&book, &attach);
    assert_eq!(field(&out, "event"), Some("evidence_attached"), "{out}");
    assert_eq!(field(&out, "entry"), Some(entry.as_str()), "{out}");
    assert_eq!(field(&out, "already_recorded"), Some("false"), "{out}");
    assert!(
        out.contains(&format!("\"document_oid\":\"{lease}\"")),
        "{out}"
    );
    assert!(out.contains("\"role\":\"Contract\""), "{out}");
    let supplement = field(&out, "supplement_vid").unwrap().to_string();
    let recorded_at = field(&out, "recorded_at").unwrap().to_string();

    // The same attachment again is the recorded one; nothing new is written.
    let again = ok(&book, &attach);
    assert_eq!(field(&again, "already_recorded"), Some("true"), "{again}");
    assert_eq!(field(&again, "supplement_vid"), Some(supplement.as_str()));
    assert_eq!(field(&again, "recorded_at"), Some(recorded_at.as_str()));

    // explain evidence: the entry still cites only the invoice, and the
    // supplement is listed with the lease.
    let explained = ok(&book, &["explain", "evidence", &entry, "--json"]);
    assert_eq!(field(&explained, "event"), Some("evidence_explained"));
    let cited = explained.matches("\"counts_toward_minimum\"").count();
    assert_eq!(
        cited, 1,
        "the entry's own evidence is unchanged: {explained}"
    );
    let listed = explained
        .split("\"supplements\":[{")
        .last()
        .unwrap_or_default();
    assert!(
        listed.contains(&format!("\"supplement_vid\":\"{supplement}\""))
            && listed.contains(&format!("\"document_oid\":\"{lease}\"")),
        "{explained}"
    );
    // fa-ge0y: the provenance closure names the invoice the entry was
    // posted with and its principal; the supplement and the lease joined
    // it later, so the closure as posted has its own digest.
    let line = fa_cli::json::parse(explained.trim()).expect("one robot line");
    let closure = line
        .get("data")
        .and_then(|data| data.get("closure"))
        .expect("a closure");
    let members: Vec<(String, String, String)> = closure
        .get("members")
        .and_then(fa_cli::json::Json::as_arr)
        .unwrap_or_default()
        .iter()
        .map(|m| {
            let text = |key: &str| {
                m.get(key)
                    .and_then(fa_cli::json::Json::as_str)
                    .unwrap_or_default()
                    .to_string()
            };
            (text("kind"), text("vid"), text("digest"))
        })
        .collect();
    let has = |kind: &str, check: &dyn Fn(&(String, String, String)) -> bool| {
        members.iter().any(|m| m.0 == kind && check(m))
    };
    assert!(has("document", &|m| m.2 == invoice), "{explained}");
    assert!(has("principal", &|_| true), "{explained}");
    assert!(has("origin", &|_| true), "{explained}");
    assert!(has("supplement", &|m| m.1 == supplement), "{explained}");
    assert!(has("supplement_document", &|m| m.2 == lease), "{explained}");
    let digest = |key: &str| {
        closure
            .get(key)
            .and_then(fa_cli::json::Json::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let orig_digest = digest("original_digest");
    let full_digest = digest("digest");
    assert_eq!(full_digest.len(), 64, "{explained}");
    assert_ne!(orig_digest, full_digest, "{explained}");

    // fa-ge0y: produce a format 1.3 evidence bundle carrying the entry's
    // ProvenanceClosure (`fa:closure:v1`) and verify it offline with fa-verify,
    // proving byte-for-byte agreement with `fa explain evidence` digests and
    // verifying that a later supplement does not leak into the historical bundle.
    ok(
        &book,
        &["checkpoint", "create", "--grant", "witness", "--json"],
    );
    let fab_path = dir.join("closure.fab");
    let rcpt_path = dir.join("closure.receipt");
    let produced = ok(
        &book,
        &[
            "bundle",
            "produce",
            "--entry",
            &entry,
            "--with-closures",
            "--out",
            fab_path.to_str().unwrap(),
            "--receipt-out",
            rcpt_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(
        field(&produced, "event"),
        Some("bundle_produced"),
        "{produced}"
    );
    let key_hex = field(&produced, "checkpoint_public_key").expect("checkpoint_public_key");
    let key_bytes: [u8; 32] = (0..key_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&key_hex[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .expect("32-byte key");
    let fab_bytes = std::fs::read(&fab_path).expect("bundle bytes");
    let rcpt_bytes = std::fs::read(&rcpt_path).expect("receipt bytes");
    let verified = fa_verify::verify_bundle(&fab_bytes, &[key_bytes], Some(&rcpt_bytes))
        .expect("format 1.3 bundle decodes and verifies");
    assert!(verified.verified(), "{:#?}", verified.checks);
    assert_eq!(verified.summary.format, (1, 3));
    let closure_sum = verified.summary.closures.expect("format 1.3 closures");
    assert_eq!((closure_sum.entries, closure_sum.supplements), (1, 1));
    assert!(
        verified.checks.iter().any(|c| {
            c.check == "provenance_closure"
                && matches!(c.grade, fa_verify::Grade::Pass)
                && c.subject
                    .contains(&format!("original_digest={orig_digest}"))
                && c.subject.contains(&format!("digest={full_digest}"))
        }),
        "offline provenance_closure check must bind exact fa:closure:v1 digests: {:#?}",
        verified.checks
    );
    let cli_verify = fa_verify::cli::run(
        &[
            "bundle".into(),
            "closure.fab".into(),
            "--key".into(),
            key_hex.to_string(),
            "--receipt".into(),
            "closure.receipt".into(),
            "--json".into(),
        ],
        &|p| match p {
            "closure.fab" => Ok(fab_bytes.clone()),
            "closure.receipt" => Ok(rcpt_bytes.clone()),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "unexpected path",
            )),
        },
    );
    assert_eq!(cli_verify.exit, 0, "{}", cli_verify.stdout);
    assert!(
        cli_verify.stdout.contains("\"closure_supplements\":1"),
        "{}",
        cli_verify.stdout
    );

    // An unknown document is the kernel's refusal; nothing is written.
    let unknown = "ab".repeat(32);
    refused(
        &book,
        &[
            "document",
            "attach",
            &entry,
            "--evidence",
            &unknown,
            "--json",
        ],
        "FA-REF-081",
        3,
    );
    // An entry the book does not hold, and an attachment naming nothing,
    // are usage errors.
    let (code, out, _) = fa(
        &book,
        &[
            "document",
            "attach",
            &"cd".repeat(16),
            "--evidence",
            &lease,
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("no entry"), "{out}");
    let (code, out, _) = fa(&book, &["document", "attach", &entry, "--json"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("--evidence"), "{out}");
    Ok(())
}

/// fa-lzrn (plan §9.1, fa-646's pipeline): `fa document extract` records a
/// PDF's text layer as a derived text document. Its bytes bind the source,
/// `fa document read` shows the text and its lineage, the same extraction
/// again is the recorded document, `--kind` names a different one, and it is
/// graded by who ran it, never the source's HumanUpload. A source that is not
/// a PDF is refused with FA-REF-193 and nothing is written; an unknown oid
/// is refused.
#[test]
fn extract_records_a_pdf_text_layer_as_a_derived_document() -> std::io::Result<()> {
    let dir = tmp("extract")?;
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Extract Co", "--json"]);
    let stream = b"BT /F1 12 Tf (ACME SUPPLIES INC.) Tj T* (TOTAL DUE: 1,234.56 USD) Tj ET";
    let mut pdf = format!(
        "%PDF-1.7\n1 0 obj\n<< /Length {} >>\nstream\n",
        stream.len()
    )
    .into_bytes();
    pdf.extend_from_slice(stream);
    pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
    let add = |name: &str, bytes: &[u8], kind: &str, mime: &str| -> String {
        let path = write(&dir, name, bytes);
        let out = ok(
            &book,
            &[
                "document",
                "add",
                &path,
                "--kind",
                kind,
                "--mime",
                mime,
                "--grade",
                "HumanUpload",
                "--json",
            ],
        );
        field(&out, "oid").unwrap().to_string()
    };
    let invoice = add("invoice.pdf", &pdf, "Invoice", "application/pdf");
    let text = "ACME SUPPLIES INC.\\nTOTAL DUE: 1,234.56 USD";

    let extract = ["document", "extract", invoice.as_str(), "--json"];
    let out = ok(&book, &extract);
    assert_eq!(field(&out, "event"), Some("document_extracted"), "{out}");
    assert_eq!(field(&out, "source_oid"), Some(invoice.as_str()), "{out}");
    assert_eq!(field(&out, "kind"), Some("Invoice"), "{out}");
    assert_eq!(field(&out, "grade"), Some("AgentUpload"), "{out}");
    assert_eq!(field(&out, "self_sourced"), Some("true"), "{out}");
    assert_eq!(field(&out, "already_recorded"), Some("false"), "{out}");
    assert_eq!(field(&out, "method"), Some("pdf_text_layer"), "{out}");
    assert_eq!(field(&out, "replayable"), Some("true"), "{out}");
    assert!(
        out.contains(&format!("\"sources\":[\"{invoice}\"]")),
        "{out}"
    );
    assert!(out.contains(text), "{out}");
    let derived = field(&out, "oid").unwrap().to_string();
    assert_ne!(derived, invoice);
    assert!(
        out.contains(&format!("\"source\":\"D:{derived}\"")),
        "the text's handle is the derived document: {out}"
    );

    // Deterministic: the same source again is the recorded document.
    let again = ok(&book, &extract);
    assert_eq!(field(&again, "already_recorded"), Some("true"), "{again}");
    assert_eq!(field(&again, "oid"), Some(derived.as_str()), "{again}");

    // fa document read shows the derived text and its lineage; the source
    // itself is no derivation.
    let read = ok(&book, &["document", "read", &derived, "--json"]);
    assert_eq!(field(&read, "event"), Some("document_read"), "{read}");
    assert!(
        read.contains("\"text\":null"),
        "the envelope is never text: {read}"
    );
    assert_eq!(field(&read, "method"), Some("pdf_text_layer"), "{read}");
    assert!(read.contains(text), "{read}");
    assert!(
        read.contains(&format!("\"sources\":[\"{invoice}\"]")),
        "{read}"
    );
    let source = ok(&book, &["document", "read", &invoice, "--json"]);
    assert!(source.contains("\"extraction\":null"), "{source}");

    // The kind is part of the document's identity.
    let workpaper = ok(
        &book,
        &[
            "document",
            "extract",
            &invoice,
            "--kind",
            "Workpaper",
            "--json",
        ],
    );
    assert_eq!(field(&workpaper, "kind"), Some("Workpaper"), "{workpaper}");
    assert_ne!(
        field(&workpaper, "oid"),
        Some(derived.as_str()),
        "{workpaper}"
    );

    // fa explain evidence names the derivation and its lineage when an entry
    // cites the derived text beside its source; the unreviewed AgentUpload
    // derivation does not count toward the minimum, the invoice does.
    let chart = write(
        &dir,
        "chart.json",
        br#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart, "--json"]);
    ok(
        &book,
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, &["period", "open", "FY2026-P03", "--json"]);
    let intent = write(
        &dir,
        "rent.json",
        format!(
            r#"{{"idempotency_key":"rent","evidence":["{invoice}",{{"document_oid":"{derived}","role":"Support"}}],{RENT}}}"#
        )
        .as_bytes(),
    );
    let posted = ok(&book, &["post", "--intent", &intent, "--json"]);
    let entry = field(&posted, "vid").unwrap().to_string();
    let explained = ok(&book, &["explain", "evidence", &entry, "--json"]);
    let line = fa_cli::json::parse(explained.trim()).expect("one robot line");
    let documents = line
        .get("data")
        .and_then(|data| data.get("documents"))
        .and_then(fa_cli::json::Json::as_arr)
        .unwrap_or_default();
    let text = |v: &fa_cli::json::Json, key: &str| {
        v.get(key)
            .and_then(fa_cli::json::Json::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let cited = |oid: &str| {
        documents
            .iter()
            .find(|d| text(d, "document_oid") == oid)
            .unwrap_or_else(|| panic!("{oid} is cited: {explained}"))
    };
    let derived_doc = cited(&derived);
    let extraction = derived_doc.get("extraction").expect("extraction");
    assert_eq!(text(extraction, "method"), "pdf_text_layer", "{explained}");
    assert_eq!(
        extraction
            .get("replayable")
            .and_then(fa_cli::json::Json::as_bool),
        Some(true)
    );
    let lineage = derived_doc
        .get("derived_from")
        .and_then(fa_cli::json::Json::as_arr)
        .unwrap_or_default();
    assert_eq!(lineage.len(), 1, "{explained}");
    assert_eq!(text(&lineage[0], "document_oid"), invoice, "{explained}");
    assert_eq!(text(&lineage[0], "grade"), "HumanUpload", "{explained}");
    assert_eq!(
        derived_doc
            .get("counts_toward_minimum")
            .and_then(fa_cli::json::Json::as_bool),
        Some(false),
        "{explained}"
    );
    let source_doc = cited(&invoice);
    assert_eq!(
        source_doc.get("extraction"),
        Some(&fa_cli::json::Json::Null),
        "{explained}"
    );
    assert_eq!(
        source_doc
            .get("derived_from")
            .and_then(fa_cli::json::Json::as_arr)
            .map(<[fa_cli::json::Json]>::len),
        Some(0),
        "{explained}"
    );
    assert_eq!(
        source_doc
            .get("counts_toward_minimum")
            .and_then(fa_cli::json::Json::as_bool),
        Some(true),
        "{explained}"
    );

    // Planted: a source with no PDF text layer is refused, and nothing is
    // recorded; an unknown oid and a missing oid are refused.
    let note = add("note.txt", b"not a pdf", "Other", "text/plain");
    let before = ok(&book, &["document", "list", "--json"]);
    let refusal = refused(
        &book,
        &["document", "extract", &note, "--json"],
        "FA-REF-193",
        3,
    );
    assert!(refusal.contains("invalid_header"), "{refusal}");
    let after = ok(&book, &["document", "list", "--json"]);
    assert_eq!(
        before.matches("\"oid\"").count(),
        after.matches("\"oid\"").count(),
        "a refused extraction records nothing"
    );
    // Derived text is governed as its source is (plan §9.6): a bank
    // statement's text may only be recorded under a kind its redaction
    // contract governs, so `--kind Invoice` is refused with nothing written.
    let statement = add("statement.pdf", &pdf, "BankStatement", "application/pdf");
    let before = ok(&book, &["document", "list", "--json"]);
    let refusal = refused(
        &book,
        &[
            "document",
            "extract",
            &statement,
            "--kind",
            "Invoice",
            "--grant",
            "privileged",
            "--json",
        ],
        "FA-REF-083",
        2,
    );
    assert!(refusal.contains("statement-account-block"), "{refusal}");
    let after = ok(&book, &["document", "list", "--json"]);
    assert_eq!(
        before.matches("\"oid\"").count(),
        after.matches("\"oid\"").count(),
        "a derivation outside its source's contract records nothing"
    );
    let out = ok(
        &book,
        &[
            "document",
            "extract",
            &statement,
            "--grant",
            "privileged",
            "--json",
        ],
    );
    assert_eq!(field(&out, "kind"), Some("BankStatement"), "{out}");
    refused(
        &book,
        &["document", "extract", &"ab".repeat(32), "--json"],
        "FA-REF-081",
        3,
    );
    let (code, out, _) = fa(&book, &["document", "extract", "--json"]);
    assert_eq!(code, 2, "{out}");
    Ok(())
}

/// fa-qip: `fa search` indexes documents beside entries, in one index. A text
/// document is found by its own bytes; a PDF only through the text `fa
/// document extract` derives from it, never its raw bytes (ASCII here, so
/// they would decode). `--kind` keeps one kind of hit. A document recorded
/// after a frontier is not found at it; an unknown kind is usage.
#[test]
fn search_finds_documents_by_their_own_or_extracted_text() -> std::io::Result<()> {
    let dir = tmp("search-docs")?;
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Search Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        br#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart, "--json"]);
    ok(
        &book,
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, &["period", "open", "FY2026-P03", "--json"]);
    let add = |name: &str, bytes: &[u8], mime: &str| -> String {
        let path = write(&dir, name, bytes);
        let out = ok(
            &book,
            &[
                "document",
                "add",
                &path,
                "--kind",
                "Invoice",
                "--mime",
                mime,
                "--grade",
                "HumanUpload",
                "--json",
            ],
        );
        field(&out, "oid").unwrap().to_string()
    };
    let memo = add(
        "memo.txt",
        b"Harbor Street lease renewal memo",
        "text/plain",
    );
    let intent = write(
        &dir,
        "rent.json",
        br#"{"idempotency_key":"rent","effective_date":"2026-03-10","description":"Office rent for March","legs":[{"side":"debit","account":"6000","amount":"9.00 USD","memo":"Harbor Street lease"},{"side":"credit","account":"1000","amount":"9.00 USD"}]}"#,
    );
    let out = ok(
        &book,
        &["post", "--intent", &intent, "--evidence", &memo, "--json"],
    );
    let rent = field(&out, "vid").unwrap().to_string();
    let search = |args: &[&str]| -> String {
        let mut argv = vec!["search"];
        argv.extend_from_slice(args);
        argv.push("--json");
        let out = ok(&book, &argv);
        assert_eq!(field(&out, "event"), Some("search_results"), "{out}");
        out
    };
    let hit = |out: &str, id: &str| out.contains(&format!("\"id\":\"{id}\""));

    // One query finds the document by its bytes and the entry by its memo;
    // --kind searches one kind only, and `all` is the default's index.
    let both = search(&["harbor"]);
    assert!(hit(&both, &memo) && hit(&both, &rent), "{both}");
    let documents = search(&["harbor", "--kind", "document"]);
    assert!(
        hit(&documents, &memo) && !hit(&documents, &rent),
        "{documents}"
    );
    let entries = search(&["harbor", "--kind", "entry"]);
    assert!(hit(&entries, &rent) && !hit(&entries, &memo), "{entries}");
    assert_eq!(field(&documents, "records"), Some("1"), "{documents}");
    let all = search(&["harbor", "--kind", "all"]);
    assert_eq!(field(&all, "index_digest"), field(&both, "index_digest"));
    assert_eq!(field(&all, "total"), field(&both, "total"), "{all}");
    let frontier = field(&both, "known_at").unwrap().to_string();

    // A PDF's raw bytes are never indexed; the text extracted from it is.
    let stream = b"BT /F1 12 Tf (ACME SUPPLIES INC.) Tj T* (TOTAL DUE: 1,234.56 USD) Tj ET";
    let mut pdf = format!(
        "%PDF-1.7\n1 0 obj\n<< /Length {} >>\nstream\n",
        stream.len()
    )
    .into_bytes();
    pdf.extend_from_slice(stream);
    pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
    let invoice = add("invoice.pdf", &pdf, "application/pdf");
    let unextracted = search(&["acme"]);
    assert_eq!(field(&unextracted, "total"), Some("0"), "{unextracted}");
    let out = ok(&book, &["document", "extract", &invoice, "--json"]);
    let derived = field(&out, "oid").unwrap().to_string();
    let found = search(&["acme", "--kind", "document"]);
    assert!(hit(&found, &derived) && !hit(&found, &invoice), "{found}");
    assert!(
        found.contains("[ACME] SUPPLIES"),
        "the snippet is the extracted text: {found}"
    );

    // At the earlier frontier the derived document is not there to be found.
    let early = search(&["acme", "--as-known-at", &frontier]);
    assert_eq!(field(&early, "total"), Some("0"), "{early}");
    // `fa verify search` rebuilds and verifies the full-text index at HEAD
    // and at an earlier frontier, matching `fa search --kind all`'s digest.
    let verified_early = ok(
        &book,
        &["verify", "search", "--as-known-at", &frontier, "--json"],
    );
    assert_eq!(
        field(&verified_early, "event"),
        Some("search_verified"),
        "{verified_early}"
    );
    assert_eq!(
        field(&verified_early, "entries"),
        Some("4"),
        "{verified_early}"
    );
    assert_eq!(
        field(&verified_early, "documents"),
        Some("1"),
        "{verified_early}"
    );
    assert_eq!(
        field(&verified_early, "findings"),
        Some("0"),
        "{verified_early}"
    );
    assert_eq!(
        field(&verified_early, "records"),
        Some("5"),
        "{verified_early}"
    );
    assert_eq!(
        field(&verified_early, "index_digest"),
        field(&both, "index_digest"),
        "{verified_early}"
    );
    let head_all = search(&["harbor", "--kind", "all"]);
    let verified_head = ok(&book, &["verify", "search", "--json"]);
    assert_eq!(
        field(&verified_head, "event"),
        Some("search_verified"),
        "{verified_head}"
    );
    assert_eq!(
        field(&verified_head, "entries"),
        Some("4"),
        "{verified_head}"
    );
    assert_eq!(
        field(&verified_head, "documents"),
        Some("2"),
        "{verified_head}"
    );
    assert_eq!(
        field(&verified_head, "records"),
        Some("6"),
        "{verified_head}"
    );
    assert_eq!(
        field(&verified_head, "index_digest"),
        field(&head_all, "index_digest"),
        "{verified_head}"
    );
    let (code, out, _) = fa(
        &book,
        &["verify", "search", "--period", "FY2026-P03", "--json"],
    );
    assert_eq!(code, 2, "{out}");
    let (code, out, _) = fa(&book, &["search", "harbor", "--kind", "invoice", "--json"]);
    assert_eq!(code, 2, "{out}");
    Ok(())
}

/// fa-lzrn (plan §9.1, fa-646's subprocess graders): `fa document extract
/// --tool focr` OCRs an image through the owner's `focr`, resolved in PATH,
/// over a private copy of the source that is removed afterwards. The derived
/// document records `franken_ocr`, the tool's version and `replayable =
/// false`. Planted: with no focr in PATH the tool did not run (exit 4, an
/// environment failure, never invented text); a focr that fails is
/// FA-REF-193; an unknown tool is a usage error naming the three.
#[cfg(unix)]
#[test]
fn extract_runs_the_owner_ocr_tool_and_refuses_when_it_is_absent() -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp("ocr")?;
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Ocr Co", "--json"]);
    let scan = write(
        &dir,
        "receipt.png",
        b"\x89PNG\r\n\x1a\nscanned-receipt-pixels",
    );
    let added = ok(
        &book,
        &[
            "document",
            "add",
            &scan,
            "--kind",
            "Receipt",
            "--mime",
            "image/png",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    let receipt = field(&added, "oid").unwrap().to_string();

    // A stand-in focr: it checks its argv and that it was handed the
    // source's bytes, then prints robot JSON as `focr ocr --json` does.
    let bin = dir.join("bin");
    std::fs::create_dir(&bin)?;
    let fake = |name: &str, body: &str| -> std::io::Result<()> {
        let path = bin.join(name);
        std::fs::write(&path, body)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
    };
    fake(
        "focr",
        "#!/bin/sh\nPATH=/usr/bin:/bin\nif [ \"$1\" = \"--version\" ]; then echo 'focr 0.3.0-test'; exit 0; fi\n[ \"$1\" = ocr ] && [ \"$2\" = --json ] && [ -f \"$3\" ] || exit 9\ngrep -q scanned-receipt-pixels \"$3\" || exit 8\n# printf, not echo: dash's echo would turn the JSON's \\\\n into a newline.\nprintf '%s\\n' '{\"markdown\":\"CORNER CAFE RECEIPT\\nTOTAL 42.00 USD\",\"tool_version\":\"0.3.0-test\"}'\n",
    )?;
    let run = |path: &str, args: &[&str]| -> (i32, String) {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_fa"))
            .arg("--book")
            .arg(&book)
            .args(args)
            .env_remove("FA_BOOK")
            .env("PATH", path)
            .output()
            .expect("run fa");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let reg = registry().expect("verbs.toml");
        for line in stdout.lines() {
            let checked = reg.check_line(line);
            assert!(checked.is_ok(), "args={args:?}: {checked:?}\n{line}");
        }
        (out.status.code().unwrap_or(-1), stdout)
    };
    let with_focr = bin.display().to_string();
    let extract = [
        "document",
        "extract",
        receipt.as_str(),
        "--tool",
        "focr",
        "--json",
    ];
    let (code, out) = run(&with_focr, &extract);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("document_extracted"), "{out}");
    assert_eq!(field(&out, "source_oid"), Some(receipt.as_str()), "{out}");
    assert_eq!(field(&out, "kind"), Some("Receipt"), "{out}");
    assert_eq!(field(&out, "method"), Some("franken_ocr"), "{out}");
    assert_eq!(field(&out, "tool_name"), Some("focr"), "{out}");
    assert_eq!(field(&out, "tool_version"), Some("0.3.0-test"), "{out}");
    assert_eq!(field(&out, "replayable"), Some("false"), "{out}");
    assert!(
        out.contains("CORNER CAFE RECEIPT\\nTOTAL 42.00 USD"),
        "{out}"
    );
    // Provenance names the source by its handle, never the temporary path.
    assert!(
        out.contains(&format!(
            "\"command_line\":[\"focr\",\"ocr\",\"--json\",\"D:{receipt}\"]"
        )),
        "{out}"
    );
    assert!(!out.contains("fa-extract-"), "{out}");
    // The private copy of the source is gone.
    let leftover: Vec<_> = std::fs::read_dir(std::env::temp_dir())?
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("fa-extract-") && name.contains(&receipt)
        })
        .collect();
    assert!(leftover.is_empty(), "{leftover:?}");

    // No focr in PATH: the tool did not run.
    let empty = dir.join("empty");
    std::fs::create_dir(&empty)?;
    let (code, out) = run(&empty.display().to_string(), &extract);
    assert_eq!(code, 4, "{out}");
    assert_eq!(field(&out, "event"), Some("error"), "{out}");
    assert!(out.contains("did not run"), "{out}");
    // A focr that fails is the extraction refusal.
    fake(
        "focr",
        "#!/bin/sh\necho 'focr: unreadable image' >&2\nexit 2\n",
    )?;
    let (code, out) = run(&with_focr, &extract);
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-193"), "{out}");
    // An unknown tool is a usage error.
    let (code, out) = run(
        &with_focr,
        &[
            "document",
            "extract",
            &receipt,
            "--tool",
            "tesseract",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("pdf-text"), "{out}");
    Ok(())
}

/// The receiver takes over (plan §15.6, scoreboard WF-TRT-02, fa-k07b): `fa book
/// fork receivership` on the appointing order holds everything recorded
/// through the appointment and opens the estate's branch there; a document
/// recorded after it is not held, and the fork is one per book.
#[test]
fn a_receivership_fork_holds_the_pre_appointment_trunk_and_opens_the_estate_branch()
-> std::io::Result<()> {
    let dir = tmp("receivership")?;
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Estate Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        br#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart, "--json"]);
    ok(
        &book,
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, &["period", "open", "FY2026-P03", "--json"]);
    let add = |name: &str, bytes: &[u8], kind: &str| -> (String, i64) {
        let path = write(&dir, name, bytes);
        let out = ok(
            &book,
            &[
                "document",
                "add",
                &path,
                "--kind",
                kind,
                "--grade",
                "HumanUpload",
                "--json",
            ],
        );
        let oid = field(&out, "oid").expect("oid").to_string();
        let at = field(&out, "recorded_at").expect("recorded_at");
        (oid, at.parse().expect("a sequence"))
    };
    let (invoice, _) = add("invoice.txt", b"INVOICE 7001 March rent", "Invoice");
    let rent = write(
        &dir,
        "rent.json",
        format!(r#"{{"idempotency_key":"rent-pre",{RENT}}}"#).as_bytes(),
    );
    ok(
        &book,
        &["post", "--intent", &rent, "--evidence", &invoice, "--json"],
    );
    let (order, appointment) = add(
        "order.txt",
        b"ORDER APPOINTING RECEIVER, Case 26-cv-0042",
        "CourtOrder",
    );

    // Usage: the branch is `receivership`, and it rests on an order.
    let (code, out, _) = fa(&book, &["book", "fork", "receivership", "--json"]);
    assert_eq!(code, 2, "no --authority: {out}");
    assert!(out.contains("--authority"), "{out}");
    let (code, out, _) = fa(
        &book,
        &["book", "fork", "estate", "--authority", &order, "--json"],
    );
    assert_eq!(code, 2, "not a receivership: {out}");
    assert!(out.contains("fa scenario fork"), "{out}");

    // The fork at the head: the hold pins everything through the order's
    // own recording, and the branch forks there on the order.
    let out = ok(
        &book,
        &[
            "book",
            "fork",
            "receivership",
            "--authority",
            &order,
            "--json",
        ],
    );
    eprintln!("k07b receivership: {out}");
    assert_eq!(field(&out, "event"), Some("receivership_forked"), "{out}");
    assert_eq!(
        field(&out, "appointment"),
        Some(appointment.to_string().as_str()),
        "{out}"
    );
    // The envelope's coordinate also names a `branch` (trunk): match the
    // event's own field exactly.
    assert!(out.contains(r#""branch":"receivership""#), "{out}");
    assert_eq!(field(&out, "already_recorded"), Some("false"), "{out}");
    let hold = field(&out, "hold_vid").expect("hold_vid").to_string();
    let out = ok(&book, &["document", "hold", "show", &hold, "--json"]);
    assert_eq!(
        field(&out, "through"),
        Some(appointment.to_string().as_str()),
        "{out}"
    );
    assert_eq!(field(&out, "active"), Some("true"), "{out}");
    for held in [&invoice, &order] {
        let out = ok(
            &book,
            &["document", "hold", "list", "--subject", held, "--json"],
        );
        assert!(out.contains(&hold), "{held} is held: {out}");
    }
    let out = refused(
        &book,
        &["document", "erase", &invoice, "--grant", "erase", "--json"],
        "FA-REF-117",
        7,
    );
    assert!(out.contains(&hold), "{out}");

    // The same fork again is its recorded outcome; another appointment is
    // refused (one receivership per book).
    let out = ok(
        &book,
        &[
            "book",
            "fork",
            "receivership",
            "--authority",
            &order,
            "--json",
        ],
    );
    assert_eq!(field(&out, "already_recorded"), Some("true"), "{out}");
    assert_eq!(field(&out, "hold_vid"), Some(hold.as_str()), "{out}");
    let other = (appointment - 1).to_string();
    let out = refused(
        &book,
        &[
            "book",
            "fork",
            "receivership",
            "--authority",
            &order,
            "--at",
            &other,
            "--json",
        ],
        "FA-REF-032",
        6,
    );
    assert!(out.contains("fa scenario show receivership"), "{out}");

    // After the appointment: the estate posts on its branch, and what trunk
    // records now is not under the hold.
    let estate = write(
        &dir,
        "estate.json",
        format!(r#"{{"idempotency_key":"estate-rent",{RENT}}}"#).as_bytes(),
    );
    let out = ok(
        &book,
        &[
            "post",
            "--intent",
            &estate,
            "--evidence",
            &invoice,
            "--scenario",
            "receivership",
            "--json",
        ],
    );
    assert_eq!(field(&out, "ordinal"), Some("1"), "{out}");
    let out = ok(&book, &["scenario", "show", "receivership", "--json"]);
    assert_eq!(
        field(&out, "fork_at"),
        Some(appointment.to_string().as_str()),
        "{out}"
    );
    assert!(out.contains(&order), "the order is its assumption: {out}");
    let (later, _) = add("later.txt", b"INVOICE 7002 April rent", "Invoice");
    let out = ok(
        &book,
        &["document", "hold", "list", "--subject", &later, "--json"],
    );
    assert!(!out.contains(&hold), "{out}");
    refused(
        &book,
        &["document", "erase", &later, "--grant", "erase", "--json"],
        "FA-REF-088",
        3,
    );

    // A book-scope hold by itself: --through names the sequence, and it
    // cannot also name subjects.
    let out = ok(
        &book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &order,
            "--through",
            "HEAD",
            "--json",
        ],
    );
    assert_eq!(field(&out, "event"), Some("legal_hold_placed"), "{out}");
    assert_eq!(field(&out, "subjects"), Some("[]"), "{out}");
    let through: i64 = field(&out, "through")
        .expect("through")
        .parse()
        .expect("a sequence");
    assert!(through > appointment, "{out}");
    let (code, out, _) = fa(
        &book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &order,
            "--through",
            "HEAD",
            "--subject",
            &invoice,
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");
    refused(
        &book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &order,
            "--through",
            "0",
            "--key",
            "zero",
            "--json",
        ],
        "FA-REF-100",
        2,
    );
    Ok(())
}

/// Retention floor policies as two-person PolicyControl objects honoring legal holds
/// and bounding checkpoint cadences (plan §8.5; beads fa-v6di, fa-9xf9).
#[test]
fn retention_policy_dual_control_cut_cadence_and_verify_end_to_end() -> std::io::Result<()> {
    let dir = tmp("retention")?;
    let book = dir.join("book");
    ok(
        &book,
        &["book", "create", "--name", "Retention Co", "--json"],
    );
    let authority_file = write(
        &dir,
        "retention_schedule.txt",
        b"CORPORATE RECORD RETENTION SCHEDULE v1: 365-day minimum retention floor",
    );
    let out = ok(
        &book,
        &[
            "document",
            "add",
            &authority_file,
            "--kind",
            "Contract",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    let authority = field(&out, "oid").expect("authority oid").to_string();

    let invoice_file = write(&dir, "inv_ret.txt", b"INVOICE 9001: Cloud hosting 500 USD");
    let out = ok(
        &book,
        &[
            "document",
            "add",
            &invoice_file,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    let invoice = field(&out, "oid").expect("invoice oid").to_string();

    // 1. Dry-run retention activation plan under rule_change.
    let plan_path = dir.join("retention.plan").display().to_string();
    let planned = ok(
        &book,
        &[
            "document",
            "retention",
            "activate",
            "--authority",
            &authority,
            "--scope",
            "book",
            "--floor-days",
            "365",
            "--from",
            "2026-01-01",
            "--dry-run",
            "--plan-out",
            &plan_path,
            "--grant",
            "rule_change",
            "--as",
            "operator",
            "--json",
        ],
    );
    assert_eq!(
        field(&planned, "event"),
        Some("retention_policy_planned"),
        "{planned}"
    );
    let policy_oid = field(&planned, "policy_oid")
        .expect("policy_oid")
        .to_string();
    let proposal_digest = field(&planned, "proposal_digest")
        .expect("proposal_digest")
        .to_string();

    // 2. Planted negative: single approval is refused by policy-activate dual control.
    let app1_out = ok(
        &book,
        &[
            "approve",
            "--proposal",
            &proposal_digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
            "--json",
        ],
    );
    let app1 = field(&app1_out, "approval_vid")
        .expect("approval_vid 1")
        .to_string();
    let (single_code, single_out, _) = fa(
        &book,
        &[
            "document",
            "retention",
            "activate",
            "--plan",
            &plan_path,
            "--approval",
            &app1,
            "--grant",
            "rule_change",
            "--as",
            "operator",
            "--json",
        ],
    );
    assert_ne!(
        single_code, 0,
        "single approval must be refused: {single_out}"
    );

    // 3. Second independent Human approval activates the retention policy.
    let app2_out = ok(
        &book,
        &[
            "approve",
            "--proposal",
            &proposal_digest,
            "--as",
            "auditor",
            "--sign-key",
            &signing_key(&book, "auditor"),
            "--json",
        ],
    );
    let app2 = field(&app2_out, "approval_vid")
        .expect("approval_vid 2")
        .to_string();
    let activated = ok(
        &book,
        &[
            "document",
            "retention",
            "activate",
            "--plan",
            &plan_path,
            "--approval",
            &app1,
            "--approval",
            &app2,
            "--grant",
            "rule_change",
            "--as",
            "operator",
            "--json",
        ],
    );
    assert_eq!(
        field(&activated, "event"),
        Some("retention_policy_activated"),
        "{activated}"
    );
    assert_eq!(
        field(&activated, "policy_oid"),
        Some(policy_oid.as_str()),
        "{activated}"
    );
    assert_eq!(
        field(&activated, "already_recorded"),
        Some("false"),
        "{activated}"
    );

    // Idempotent replay returns already_recorded = true.
    let replay = ok(
        &book,
        &[
            "document",
            "retention",
            "activate",
            "--plan",
            &plan_path,
            "--approval",
            &app1,
            "--approval",
            &app2,
            "--grant",
            "rule_change",
            "--as",
            "operator",
            "--json",
        ],
    );
    assert_eq!(field(&replay, "already_recorded"), Some("true"), "{replay}");

    // 4. List + verify retention + verify book.
    let listed = ok(&book, &["document", "retention", "list", "--json"]);
    assert_eq!(
        field(&listed, "event"),
        Some("retention_policies"),
        "{listed}"
    );
    assert_eq!(field(&listed, "count"), Some("1"), "{listed}");
    assert!(listed.contains(&policy_oid), "{listed}");

    let verified = ok(&book, &["verify", "retention", "--json"]);
    assert_eq!(
        field(&verified, "event"),
        Some("retention_verified"),
        "{verified}"
    );
    assert_eq!(
        field(&verified, "policies_checked"),
        Some("1"),
        "{verified}"
    );
    let whole_book = ok(&book, &["verify", "book", "--json"]);
    let retention = whole_book
        .lines()
        .find(|line| field(line, "event") == Some("retention_verified"))
        .expect("whole-book verification checks the active retention policy");
    assert_eq!(
        field(retention, "policies_checked"),
        Some("1"),
        "{retention}"
    );
    assert!(retention.contains(&policy_oid), "{retention}");
    assert!(
        whole_book.contains("\"event\":\"book_verification\"")
            && whole_book.contains("\"green\":true"),
        "{whole_book}"
    );

    // 5. Checkpoint cadence check: 30 days <= 365 days passes; 400 days > 365 days refuses FA-REF-200.
    let cad_ok = ok(
        &book,
        &[
            "document",
            "retention",
            "cadence",
            "--cadence-commits",
            "50",
            "--cadence-days",
            "30",
            "--json",
        ],
    );
    assert_eq!(
        field(&cad_ok, "event"),
        Some("retention_cadence_checked"),
        "{cad_ok}"
    );
    refused(
        &book,
        &[
            "document",
            "retention",
            "cadence",
            "--cadence-commits",
            "50",
            "--cadence-days",
            "400",
            "--json",
        ],
        "FA-REF-200",
        3,
    );

    // 6. Retention cut inside floor refuses FA-REF-199; outside floor succeeds; legal hold overrides with FA-REF-117.
    let floor_refused = refused(
        &book,
        &[
            "document",
            "retention",
            "cut",
            &invoice,
            "--seq",
            "999999",
            "--day",
            "2026-06-01",
            "--grant",
            "erase",
            "--json",
        ],
        "FA-REF-199",
        7,
    );
    assert!(floor_refused.contains(&policy_oid), "{floor_refused}");
    let preview = |subject: &str, day: &str| {
        fa(
            &book,
            &[
                "document",
                "retention",
                "cut",
                subject,
                "--seq",
                "999999",
                "--day",
                day,
                "--grant",
                "erase",
                "--dry-run",
                "--json",
            ],
        )
    };
    let before = ok(&book, &["book", "info", "--json"]);
    let (code, missing, _) = preview("ffffffffffffffffffffffffffffffff", "2028-01-02");
    assert_eq!(code, 3, "{missing}");
    assert_eq!(field(&missing, "refusal_id"), Some("FA-REF-141"));
    let (code, denied, _) = preview(&invoice, "2026-06-01");
    assert_eq!(code, 7, "{denied}");
    assert_eq!(field(&denied, "refusal_id"), Some("FA-REF-199"));
    let observer = fa_cli::authority::LaunchAuthority::new(
        book.clone(),
        None,
        "retention-observer",
        fa_cli::authority::LaunchProfile::Preparer,
        &["read"],
    )
    .unwrap();
    let preview_args = [
        "document",
        "retention",
        "cut",
        &invoice,
        "--seq",
        "999999",
        "--day",
        "2028-01-02",
        "--dry-run",
        "--json",
    ]
    .map(str::to_owned);
    let (code, denied) = fa_cli::entry::fa_with_authority(
        &preview_args,
        fa_cli::cli::Files::default(),
        &observer,
        true,
    );
    assert_eq!(code, 7, "{denied:?}");
    assert_eq!(field(&denied.stdout, "event"), Some("error"));
    let (code, allowed, _) = preview(&invoice, "2028-01-02");
    assert_eq!(code, 0, "{allowed}");
    assert_eq!(field(&allowed, "event"), Some("retention_cut_evaluated"));
    assert_eq!(field(&allowed, "admissible"), Some("true"));
    assert_eq!(field(&allowed, "cut_day"), Some("2028-01-02"));
    assert_eq!(field(&allowed, "cut_seq"), Some("999999"));
    let after = ok(&book, &["book", "info", "--json"]);
    assert_eq!(field(&before, "known_at"), field(&after, "known_at"));

    // Erasure check without corroborated tick past floor also hits FA-REF-199 before FA-REF-088.
    refused(
        &book,
        &["document", "erase", &invoice, "--grant", "erase", "--json"],
        "FA-REF-199",
        7,
    );

    // Once the retention floor clears (2028-01-02 > 2026-01-01 + 365d), `retention_cut`
    // clears `FA-REF-199` and reaches Appendix H R-ERASE (`FA-REF-088`, exit 3).
    refused(
        &book,
        &[
            "document",
            "retention",
            "cut",
            &invoice,
            "--seq",
            "999999",
            "--day",
            "2028-01-02",
            "--grant",
            "erase",
            "--json",
        ],
        "FA-REF-088",
        3,
    );

    let hold_out = ok(
        &book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &authority,
            "--subject",
            &invoice,
            "--json",
        ],
    );
    let hold_vid = field(&hold_out, "hold_vid").expect("hold_vid").to_string();
    let hold_refused = refused(
        &book,
        &[
            "document",
            "retention",
            "cut",
            &invoice,
            "--seq",
            "999999",
            "--day",
            "2028-01-02",
            "--grant",
            "erase",
            "--json",
        ],
        "FA-REF-117",
        7,
    );
    assert!(
        hold_refused.contains(&hold_vid) && hold_refused.contains(&policy_oid),
        "legal hold refusal must cite both active hold and active retention policy: {hold_refused}"
    );
    let (code, held_preview, _) = preview(&invoice, "2028-01-02");
    assert_eq!(code, 7, "{held_preview}");
    assert_eq!(field(&held_preview, "refusal_id"), Some("FA-REF-117"));
    Ok(())
}

/// Doctrine 8 (authorization precedes observation): read-only CLI commands
/// (`document hold show`, `document custody`, `document attest register-equals
/// <vid>`, `checkpoint list`, and `case approve <n> --dry-run`) must refuse a
/// token without `read` authority BEFORE observing the book, returning the
/// same safety refusal whether the target exists or not.
#[test]
fn read_only_cli_commands_refuse_unauthorized_tokens_before_observation() -> std::io::Result<()> {
    let dir = tmp("read-auth-gate")?;
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", "Gate Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        br#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart, "--json"]);
    ok(
        &book,
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, &["period", "open", "FY2026-P03", "--json"]);
    let file = write(&dir, "invoice.txt", b"march rent invoice");
    let doc_out = ok(&book, &["document", "add", &file, "--json"]);
    let doc_oid = field(&doc_out, "oid").expect("doc oid").to_string();
    let order_file = write(&dir, "hold-order.txt", b"preservation order");
    let order_out = ok(&book, &["document", "add", &order_file, "--json"]);
    let order_oid = field(&order_out, "oid").expect("order oid").to_string();
    let hold_out = ok(
        &book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &order_oid,
            "--subject",
            &doc_oid,
            "--json",
        ],
    );
    let hold_vid = field(&hold_out, "hold_vid").expect("hold_vid").to_string();
    let att_out = ok(
        &book,
        &[
            "document",
            "attest",
            "register-equals",
            "--account",
            "1000",
            "--period",
            "FY2026-P03",
            "--evidence",
            &doc_oid,
            "--json",
        ],
    );
    let att_vid = field(&att_out, "attestation_vid")
        .expect("attestation_vid")
        .to_string();
    ok(
        &book,
        &["checkpoint", "create", "--grant", "witness", "--json"],
    );

    let post_only = dir.join("post-only.token").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "poster-no-read",
            "--op",
            "post",
            "--grant",
            "issue_capability",
            "--grant",
            "post",
            "--out",
            &post_only,
            "--json",
        ],
    );
    let reader = dir.join("reader.token").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "whole-reader",
            "--op",
            "read",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--out",
            &reader,
            "--json",
        ],
    );

    let missing_vid = "ffffffffffffffffffffffffffffffff";
    let missing_oid = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    let gated_pairs: Vec<(Vec<&str>, Vec<&str>)> = vec![
        (
            vec![
                "--token", &post_only, "document", "hold", "show", &hold_vid, "--json",
            ],
            vec![
                "--token",
                &post_only,
                "document",
                "hold",
                "show",
                missing_vid,
                "--json",
            ],
        ),
        (
            vec![
                "--token", &post_only, "document", "custody", &doc_oid, "--json",
            ],
            vec![
                "--token",
                &post_only,
                "document",
                "custody",
                missing_oid,
                "--json",
            ],
        ),
        (
            vec![
                "--token",
                &post_only,
                "document",
                "attest",
                "register-equals",
                &att_vid,
                "--json",
            ],
            vec![
                "--token",
                &post_only,
                "document",
                "attest",
                "register-equals",
                missing_vid,
                "--json",
            ],
        ),
        (
            vec![
                "--token",
                &post_only,
                "case",
                "approve",
                "1",
                "--dry-run",
                "--json",
            ],
            vec![
                "--token",
                &post_only,
                "case",
                "approve",
                "999",
                "--dry-run",
                "--json",
            ],
        ),
    ];
    for (existing, missing) in gated_pairs {
        let existing_out = refused(&book, &existing, "FA-REF-011", 7);
        let missing_out = refused(&book, &missing, "FA-REF-011", 7);
        assert_eq!(
            field(&existing_out, "refusal_id"),
            field(&missing_out, "refusal_id"),
            "existence oracle leaked between {existing:?} and {missing:?}"
        );
    }
    refused(
        &book,
        &["--token", &post_only, "checkpoint", "list", "--json"],
        "FA-REF-011",
        7,
    );

    // An authorized whole-book reader succeeds on each read path.
    let hold_shown = ok(
        &book,
        &[
            "--token", &reader, "document", "hold", "show", &hold_vid, "--json",
        ],
    );
    assert_eq!(field(&hold_shown, "hold_vid"), Some(hold_vid.as_str()));
    let custody_shown = ok(
        &book,
        &[
            "--token", &reader, "document", "custody", &doc_oid, "--json",
        ],
    );
    assert_eq!(field(&custody_shown, "event"), Some("custody_chain"));
    let att_shown = ok(
        &book,
        &[
            "--token",
            &reader,
            "document",
            "attest",
            "register-equals",
            &att_vid,
            "--json",
        ],
    );
    assert_eq!(field(&att_shown, "holds"), Some("true"));
    let checkpoints = ok(&book, &["--token", &reader, "checkpoint", "list", "--json"]);
    assert_eq!(field(&checkpoints, "event"), Some("checkpoints"));

    // Wave 7 Doctrine-8 regressions:
    // 1. `fa document import receipt <run_vid>` must refuse tokens without read
    //    authority identically for existing vs missing runs (zero existence oracle).
    let import_file = write(&dir, "batch-item.txt", b"imported batch evidence");
    let imported = ok(
        &book,
        &[
            "document",
            "import",
            "run",
            "--source",
            "Connector",
            "--file",
            &import_file,
            "--json",
        ],
    );
    let run_vid = field(&imported, "run_vid").expect("run_vid").to_string();
    let existing_receipt_err = refused(
        &book,
        &[
            "--token", &post_only, "document", "import", "receipt", &run_vid, "--json",
        ],
        "FA-REF-011",
        7,
    );
    let missing_receipt_err = refused(
        &book,
        &[
            "--token",
            &post_only,
            "document",
            "import",
            "receipt",
            missing_vid,
            "--json",
        ],
        "FA-REF-011",
        7,
    );
    assert_eq!(
        field(&existing_receipt_err, "refusal_id"),
        field(&missing_receipt_err, "refusal_id")
    );
    let receipt_shown = ok(
        &book,
        &[
            "--token", &reader, "document", "import", "receipt", &run_vid, "--json",
        ],
    );
    assert_eq!(field(&receipt_shown, "run_vid"), Some(run_vid.as_str()));

    // 2. `fa principal key add` must refuse tokens without `approve` BEFORE
    //    reading existing key generations (must not leak key-chain count).
    let key1 = dir.join("p1.key").display().to_string();
    let key2 = dir.join("p2.key").display().to_string();
    ok(
        &book,
        &["principal", "key", "new", "--out", &key1, "--json"],
    );
    ok(
        &book,
        &["principal", "key", "new", "--out", &key2, "--json"],
    );
    ok(
        &book,
        &["principal", "key", "add", "--sign-key", &key1, "--json"],
    );
    refused(
        &book,
        &[
            "--token",
            &post_only,
            "principal",
            "key",
            "add",
            "--sign-key",
            &key2,
            "--json",
        ],
        "FA-REF-011",
        7,
    );

    // 3. `fa bundle produce` without `--certificate` must admit book scope &
    //    current authority BEFORE `bundle_request` inspects registered units.
    let other_book = dir.join("other-book");
    ok(
        &other_book,
        &["book", "create", "--name", "Other Co", "--json"],
    );
    let foreign_producer = dir.join("foreign-producer.token").display().to_string();
    ok(
        &other_book,
        &[
            "capability",
            "issue",
            "--holder",
            "foreign-producer",
            "--op",
            "read",
            "--op",
            "produce",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "produce",
            "--out",
            &foreign_producer,
            "--json",
        ],
    );
    let (bundle_code, bundle_out, bundle_err) = fa(
        &book,
        &[
            "--token",
            &foreign_producer,
            "bundle",
            "produce",
            "--balance",
            "1000:NO_SUCH_UNIT",
            "--json",
        ],
    );
    assert_eq!(
        bundle_code, 7,
        "foreign token must refuse before observing registered units: {bundle_out}\n{bundle_err}"
    );
    assert_eq!(field(&bundle_out, "event"), Some("error"));

    // Wave 8 Doctrine-8 regressions:
    // 1. `fa bundle produce` without `--certificate` with a SCOPED read+produce
    //    token must refuse exit 7 BEFORE `bundle_request` probes registered units.
    let scoped_producer = dir.join("scoped-producer.token").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "scoped-producer",
            "--op",
            "read",
            "--op",
            "produce",
            "--effective-through",
            "2026-01-31",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "produce",
            "--out",
            &scoped_producer,
            "--json",
        ],
    );
    let (scoped_bundle_code, scoped_bundle_out, scoped_bundle_err) = fa(
        &book,
        &[
            "--token",
            &scoped_producer,
            "bundle",
            "produce",
            "--balance",
            "1000:NO_SUCH_UNIT",
            "--json",
        ],
    );
    assert_eq!(
        scoped_bundle_code, 7,
        "scoped read+produce token must refuse before observing registered units: {scoped_bundle_out}\n{scoped_bundle_err}"
    );
    assert_eq!(field(&scoped_bundle_out, "event"), Some("error"));

    // 2. `fa proof evidence-disclosure` and `fa proof balance` must refuse
    //    foreign and scoped read+produce tokens BEFORE `book.read_entry` or
    //    unit-registry lookup (zero entry-existence or unit-registry oracle).
    for tok in [&foreign_producer, &scoped_producer] {
        let (ex_code, ex_out, ex_err) = fa(
            &book,
            &[
                "--token",
                tok,
                "proof",
                "evidence-disclosure",
                "--entry",
                &hold_vid,
                "--document",
                &doc_oid,
                "--json",
            ],
        );
        let (miss_code, miss_out, miss_err) = fa(
            &book,
            &[
                "--token",
                tok,
                "proof",
                "evidence-disclosure",
                "--entry",
                missing_vid,
                "--document",
                &doc_oid,
                "--json",
            ],
        );
        assert_eq!(
            ex_code, 7,
            "proof evidence-disclosure must refuse before read_entry (existing): {ex_out}\n{ex_err}"
        );
        assert_eq!(
            miss_code, 7,
            "proof evidence-disclosure must refuse before read_entry (missing): {miss_out}\n{miss_err}"
        );
        assert_eq!(
            field(&ex_out, "refusal_id"),
            field(&miss_out, "refusal_id"),
            "proof evidence-disclosure leaked entry existence"
        );
        let (bal_code, bal_out, bal_err) = fa(
            &book,
            &[
                "--token",
                tok,
                "proof",
                "balance",
                "--account",
                "1000",
                "--unit",
                "NO_SUCH_UNIT",
                "--json",
            ],
        );
        assert_eq!(
            bal_code, 7,
            "proof balance must refuse before unit lookup: {bal_out}\n{bal_err}"
        );
        assert_eq!(field(&bal_out, "event"), Some("error"));
    }

    // 3. `fa produce --bundle` must refuse foreign and scoped read+produce
    //    tokens BEFORE `control_date` or `bundle_request` probes book state.
    for (idx, tok) in [&foreign_producer, &scoped_producer]
        .into_iter()
        .enumerate()
    {
        let out_dir = dir.join(format!("unauth-prod-{idx}")).display().to_string();
        let (prod_code, prod_out, prod_err) = fa(
            &book,
            &[
                "--token",
                tok,
                "produce",
                "--matter",
                "M1",
                "--bundle",
                "--balance",
                "1000:NO_SUCH_UNIT",
                "--out",
                &out_dir,
                "--json",
            ],
        );
        assert_eq!(
            prod_code, 7,
            "produce --bundle must refuse before unit/control_date lookup: {prod_out}\n{prod_err}"
        );
        assert_eq!(field(&prod_out, "event"), Some("error"));
    }

    // 4. `fa hold release <hold_vid> --dry-run` must refuse tokens without
    //    `hold` authority identically for existing vs missing holds.
    for tok in [&post_only, &reader] {
        let ex_hold = refused(
            &book,
            &[
                "--token",
                tok,
                "hold",
                "release",
                &hold_vid,
                "--dry-run",
                "--json",
            ],
            "FA-REF-011",
            7,
        );
        let miss_hold = refused(
            &book,
            &[
                "--token",
                tok,
                "hold",
                "release",
                missing_vid,
                "--dry-run",
                "--json",
            ],
            "FA-REF-011",
            7,
        );
        assert_eq!(
            field(&ex_hold, "refusal_id"),
            field(&miss_hold, "refusal_id"),
            "hold release --dry-run leaked hold existence"
        );
    }

    // 5. `fa statement issue --dry-run` must admit `IssuanceControl::Issue`
    //    BEFORE `control_date` observes ticks or periods.
    refused(
        &book,
        &[
            "--token",
            &post_only,
            "statement",
            "issue",
            "--dry-run",
            "--certificate",
            missing_oid,
            "--for",
            "FY2026-P03",
            "--issued-to",
            "Public",
            "--json",
        ],
        "FA-REF-011",
        7,
    );

    // Wave 9 Doctrine-8 regressions:
    // 1. `fa doctor` must require whole-book Read authority BEFORE opening the
    //    book or leaking book_id, head, period count, or account count.
    for tok in [&post_only, &foreign_producer, &scoped_producer] {
        let (doc_code, doc_out, doc_err) = fa(&book, &["--token", tok, "doctor", "--json"]);
        assert_eq!(
            doc_code, 7,
            "doctor must refuse unauthorized/foreign/scoped token: {doc_out}\n{doc_err}"
        );
        assert_eq!(field(&doc_out, "event"), Some("error"));
        assert!(
            !doc_out.contains("opens at head"),
            "doctor leaked book summary: {doc_out}"
        );
    }
    let doctor_ok = ok(&book, &["--token", &reader, "doctor", "--json"]);
    assert_eq!(field(&doctor_ok, "event"), Some("doctor"));

    // 2. `fa statement issue --dry-run` requires BOTH `close` and whole-book `read`
    //    BEFORE `control_date`; `fa statement issue --plan` requires `close` BEFORE
    //    reading the plan file.
    let close_only = dir.join("close-only.token").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "close-only",
            "--profile",
            "human",
            "--op",
            "close",
            "--grant",
            "issue_capability",
            "--grant",
            "close",
            "--out",
            &close_only,
            "--json",
        ],
    );
    refused(
        &book,
        &[
            "--token",
            &close_only,
            "statement",
            "issue",
            "--dry-run",
            "--certificate",
            missing_oid,
            "--for",
            "FY2026-P03",
            "--issued-to",
            "Public",
            "--json",
        ],
        "FA-REF-011",
        7,
    );
    let absent_file = dir.join("does-not-exist.bin").display().to_string();
    refused(
        &book,
        &[
            "--token",
            &post_only,
            "statement",
            "issue",
            "--plan",
            &absent_file,
            "--approval",
            missing_vid,
            "--json",
        ],
        "FA-REF-011",
        7,
    );

    // 3. `fa document attest confirmed` & `represented` must admit authority BEFORE
    //    unit-registry lookup or reading `--sign-key`.
    for tok in [&post_only, &foreign_producer] {
        let (att_code, att_out, att_err) = fa(
            &book,
            &[
                "--token",
                tok,
                "document",
                "attest",
                "confirmed",
                &doc_oid,
                "--party",
                "ACME",
                "--balance",
                "100 NO_SUCH_UNIT",
                "--as-of",
                "2026-03-01",
                "--json",
            ],
        );
        assert_eq!(
            att_code, 7,
            "document attest confirmed must refuse before unit lookup: {att_out}\n{att_err}"
        );
        assert_eq!(field(&att_out, "event"), Some("error"));
    }
    refused(
        &book,
        &[
            "--token",
            &post_only,
            "document",
            "attest",
            "represented",
            &doc_oid,
            "--claim",
            "complete",
            "--as-of",
            "2026-03-01",
            "--sign-key",
            &absent_file,
            "--json",
        ],
        "FA-REF-011",
        7,
    );

    // 4. `fa case rehearse` & `disclose` must refuse BEFORE reading file inputs
    //    (`--certificate`, `--equity-request`), and all `fa case` control writes
    //    must refuse BEFORE `control_date`.
    for tok in [&post_only, &foreign_producer] {
        let (reh_code, reh_out, reh_err) = fa(
            &book,
            &[
                "--token",
                tok,
                "case",
                "rehearse",
                "1",
                "--certificate",
                &absent_file,
                "--json",
            ],
        );
        assert_eq!(
            reh_code, 7,
            "case rehearse must refuse before reading --certificate file: {reh_out}\n{reh_err}"
        );
        let (dis_code, dis_out, dis_err) = fa(
            &book,
            &[
                "--token",
                tok,
                "case",
                "disclose",
                "1",
                "--document",
                &doc_oid,
                "--equity-certificate",
                missing_oid,
                "--equity-request",
                &absent_file,
                "--json",
            ],
        );
        assert_eq!(
            dis_code, 7,
            "case disclose must refuse before reading --equity-request file: {dis_out}\n{dis_err}"
        );
    }
    for argv in [
        vec![
            "--token",
            &post_only,
            "case",
            "open",
            "--kind",
            "Restatement",
            "--periods",
            "FY2026-P03",
            "--json",
        ],
        vec![
            "--token",
            &post_only,
            "case",
            "determine",
            "1",
            "--on",
            "2026-03-01",
            "--authority",
            &doc_oid,
            "--json",
        ],
        vec![
            "--token",
            &post_only,
            "case",
            "approve",
            "1",
            "--approval",
            missing_vid,
            "--json",
        ],
        vec!["--token", &post_only, "case", "post", "1", "--json"],
        vec!["--token", &post_only, "case", "close", "1", "--json"],
    ] {
        refused(&book, &argv, "FA-REF-011", 7);
    }

    // 5. `fa scenario fork|discard`, `fa book fork receivership`, and
    //    `fa production open` (including revoked `produce` tokens) must refuse
    //    BEFORE `control_date`.
    for argv in [
        vec!["--token", &reader, "scenario", "fork", "whatif", "--json"],
        vec![
            "--token", &reader, "scenario", "discard", "whatif", "--json",
        ],
        vec![
            "--token",
            &post_only,
            "book",
            "fork",
            "receivership",
            "--authority",
            &doc_oid,
            "--json",
        ],
        vec![
            "--token",
            &post_only,
            "production",
            "open",
            "M1",
            "--bates-prefix",
            "EX",
            "--json",
        ],
    ] {
        refused(&book, &argv, "FA-REF-011", 7);
    }
    let revoked_producer = dir.join("revoked-producer.token").display().to_string();
    let issued_prod = ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "revoked-producer",
            "--profile",
            "human",
            "--op",
            "produce",
            "--grant",
            "issue_capability",
            "--grant",
            "produce",
            "--out",
            &revoked_producer,
            "--json",
        ],
    );
    let prod_commitment = field(&issued_prod, "commitment").unwrap().to_string();
    ok(
        &book,
        &[
            "capability",
            "revoke",
            "--commitment",
            &prod_commitment,
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--yes",
            "--json",
        ],
    );
    refused(
        &book,
        &[
            "--token",
            &revoked_producer,
            "production",
            "open",
            "M1",
            "--bates-prefix",
            "EX",
            "--json",
        ],
        "FA-REF-023",
        7,
    );

    // Wave 10 Doctrine-8 pre-file-read & revocation regressions:
    // Run from `dir` with an existing relative garbage file `bogus-input.bin`
    // so tokens holding the launch op (`scoped_witness`, `revoked_producer`,
    // `revoked_controls`, and agent `post_only`) pass both the launch op gate
    // and launch path confinement (`resolve_in_files_root`); if any handler
    // read/parsed the file before admitting authority it would fail with exit 2
    // instead of refusing with exit 7.
    let _ = write(&dir, "bogus-input.bin", b"not valid plan/review/key/json");
    let bogus_rel = "bogus-input.bin";
    let revoked_controls = dir.join("revoked-controls.token").display().to_string();
    let issued_ctrl = ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "revoked-controls",
            "--profile",
            "human",
            "--op",
            "rule_change",
            "--op",
            "hold",
            "--op",
            "approve",
            "--op",
            "reconcile",
            "--grant",
            "issue_capability",
            "--grant",
            "rule_change",
            "--grant",
            "hold",
            "--grant",
            "approve",
            "--grant",
            "reconcile",
            "--out",
            &revoked_controls,
            "--json",
        ],
    );
    let ctrl_commitment = field(&issued_ctrl, "commitment").unwrap().to_string();
    ok(
        &book,
        &[
            "capability",
            "revoke",
            "--commitment",
            &ctrl_commitment,
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--yes",
            "--json",
        ],
    );

    // 1. `fa rule activate --plan` must refuse BEFORE reading `--plan`.
    for tok in [&post_only, &foreign_producer, &revoked_controls] {
        let (code, out, err) = fa_in_dir(
            &book,
            &dir,
            &[
                "--token",
                tok,
                "rule",
                "activate",
                "--plan",
                bogus_rel,
                "--approval",
                missing_vid,
                "--json",
            ],
        );
        assert_eq!(
            code, 7,
            "rule activate --plan must refuse before reading --plan: {out}\n{err}"
        );
        assert_eq!(field(&out, "event"), Some("error"));
    }

    // 2. `fa checkpoint witness` must refuse unauthorized, foreign, and scoped
    //    witness tokens BEFORE reading `--key` (or `--previous` / `--onto`).
    let scoped_witness = dir.join("scoped-witness.token").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "scoped-witness",
            "--profile",
            "human",
            "--op",
            "read",
            "--op",
            "witness",
            "--effective-through",
            "2026-01-31",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "witness",
            "--out",
            &scoped_witness,
            "--json",
        ],
    );
    for tok in [&post_only, &foreign_producer, &scoped_witness] {
        let (code, out, err) = fa_in_dir(
            &book,
            &dir,
            &[
                "--token",
                tok,
                "checkpoint",
                "witness",
                "--key",
                bogus_rel,
                "--out",
                "witness-unauth.bin",
                "--json",
            ],
        );
        assert_eq!(
            code, 7,
            "checkpoint witness must refuse before reading --key: {out}\n{err}"
        );
        assert_eq!(field(&out, "event"), Some("error"));
        assert!(!dir.join("witness-unauth.bin").exists());
    }

    // 3. `fa exhibit mark` must refuse unauthorized, foreign, and revoked
    //    `produce` tokens BEFORE reading `--sign-key`.
    for tok in [&post_only, &foreign_producer] {
        let (code, out, err) = fa_in_dir(
            &book,
            &dir,
            &[
                "--token",
                tok,
                "exhibit",
                "mark",
                &doc_oid,
                "--label",
                "EX-1",
                "--matter",
                "M1",
                "--sign-key",
                bogus_rel,
                "--json",
            ],
        );
        assert_eq!(
            code, 7,
            "exhibit mark must refuse before reading --sign-key: {out}\n{err}"
        );
        assert_eq!(field(&out, "event"), Some("error"));
    }
    let (ex_rev_code, ex_rev_out, ex_rev_err) = fa_in_dir(
        &book,
        &dir,
        &[
            "--token",
            &revoked_producer,
            "exhibit",
            "mark",
            &doc_oid,
            "--label",
            "EX-1",
            "--matter",
            "M1",
            "--sign-key",
            bogus_rel,
            "--json",
        ],
    );
    assert_eq!(
        ex_rev_code, 7,
        "revoked produce token must refuse exhibit mark before reading --sign-key: {ex_rev_out}\n{ex_rev_err}"
    );
    assert_eq!(field(&ex_rev_out, "refusal_id"), Some("FA-REF-023"));

    // 4. `fa hold release --plan` must refuse BEFORE reading `--plan`.
    for (tok, expected_ref) in [
        (&post_only, "FA-REF-011"),
        (&reader, "FA-REF-011"),
        (&revoked_controls, "FA-REF-023"),
    ] {
        let (code, out, err) = fa_in_dir(
            &book,
            &dir,
            &[
                "--token",
                tok,
                "hold",
                "release",
                &hold_vid,
                "--plan",
                bogus_rel,
                "--approval",
                missing_vid,
                "--json",
            ],
        );
        assert_eq!(
            code, 7,
            "hold release --plan must refuse before reading --plan: {out}\n{err}"
        );
        assert_eq!(field(&out, "refusal_id"), Some(expected_ref));
    }

    // 5. `fa document attest review` and `register-equals` must refuse BEFORE
    //    reading `--sign-key`.
    for tok in [&post_only, &foreign_producer, &revoked_controls] {
        let (rev_code, rev_out, rev_err) = fa_in_dir(
            &book,
            &dir,
            &[
                "--token",
                tok,
                "document",
                "attest",
                "review",
                &doc_oid,
                "--sign-key",
                bogus_rel,
                "--json",
            ],
        );
        assert_eq!(
            rev_code, 7,
            "document attest review must refuse before reading --sign-key: {rev_out}\n{rev_err}"
        );
        assert_eq!(field(&rev_out, "event"), Some("error"));

        let (reg_code, reg_out, reg_err) = fa_in_dir(
            &book,
            &dir,
            &[
                "--token",
                tok,
                "document",
                "attest",
                "register-equals",
                "--account",
                "1000",
                "--period",
                "FY2026-P03",
                "--sign-key",
                bogus_rel,
                "--json",
            ],
        );
        assert_eq!(
            reg_code, 7,
            "document attest register-equals must refuse before reading --sign-key: {reg_out}\n{reg_err}"
        );
        assert_eq!(field(&reg_out, "event"), Some("error"));
    }

    // 6. `fa document attest manual --review` and `--intent` must refuse
    //    unauthorized, foreign, and Agent-profile tokens BEFORE reading
    //    `--review`, `--intent`, or `--sign-key`.
    for tok in [&reader, &foreign_producer, &post_only] {
        let (rev_code, rev_out, rev_err) = fa_in_dir(
            &book,
            &dir,
            &[
                "--token",
                tok,
                "document",
                "attest",
                "manual",
                "--review",
                bogus_rel,
                "--digest",
                missing_oid,
                "--reason",
                "NoDocumentIssued",
                "--statement",
                "test",
                "--sign-key",
                bogus_rel,
                "--json",
            ],
        );
        assert_eq!(
            rev_code, 7,
            "document attest manual --review must refuse before reading --review/--sign-key: {rev_out}\n{rev_err}"
        );
        assert_eq!(field(&rev_out, "event"), Some("error"));

        let (int_code, int_out, int_err) = fa_in_dir(
            &book,
            &dir,
            &[
                "--token",
                tok,
                "document",
                "attest",
                "manual",
                "--intent",
                bogus_rel,
                "--reason",
                "NoDocumentIssued",
                "--statement",
                "test",
                "--sign-key",
                bogus_rel,
                "--json",
            ],
        );
        assert_eq!(
            int_code, 7,
            "document attest manual --intent must refuse before reading --intent/--sign-key: {int_out}\n{int_err}"
        );
        assert_eq!(field(&int_out, "event"), Some("error"));
    }

    // Wave 11 zero-coordinate-leak (`open_admitted`) regressions:
    // Unauthorized, scoped, Agent-profile, or revoked tokens on commands
    // converted from `ctx.books.open(args)` to `open_admitted` must exit 7
    // with `"book":null` and `"coordinate":null` (no book_id or head disclosure).
    let no_coord_cases: Vec<(&str, Vec<&str>)> = vec![
        (
            "document read (scoped)",
            vec![
                "--token",
                &scoped_producer,
                "document",
                "read",
                &doc_oid,
                "--json",
            ],
        ),
        (
            "document read (post_only)",
            vec![
                "--token", &post_only, "document", "read", &doc_oid, "--json",
            ],
        ),
        (
            "document redact (reader)",
            vec!["--token", &reader, "document", "redact", &doc_oid, "--json"],
        ),
        (
            "document disclose (scoped)",
            vec![
                "--token",
                &scoped_producer,
                "document",
                "disclose",
                &doc_oid,
                "--chunk",
                "0",
                "--json",
            ],
        ),
        (
            "document custody --to (agent post_only)",
            vec![
                "--token",
                &post_only,
                "document",
                "custody",
                &doc_oid,
                "--to",
                "custodian",
                "--json",
            ],
        ),
        (
            "document erase (reader)",
            vec!["--token", &reader, "document", "erase", &doc_oid, "--json"],
        ),
        (
            "hold place (post_only)",
            vec![
                "--token",
                &post_only,
                "hold",
                "place",
                "--authority",
                &doc_oid,
                "--subject",
                &doc_oid,
                "--json",
            ],
        ),
        (
            "document add (reader)",
            vec![
                "--token", &reader, "document", "add", bogus_rel, "--kind", "Receipt", "--json",
            ],
        ),
        (
            "document import run (reader)",
            vec![
                "--token",
                &reader,
                "document",
                "import",
                "run",
                "--source",
                "Connector",
                bogus_rel,
                "--json",
            ],
        ),
        (
            "rule activate --dry-run (revoked)",
            vec![
                "--token",
                &revoked_controls,
                "rule",
                "activate",
                missing_oid,
                "--from",
                "2026-04-01",
                "--dry-run",
                "--json",
            ],
        ),
        (
            "checkpoint create (scoped_witness)",
            vec!["--token", &scoped_witness, "checkpoint", "create", "--json"],
        ),
        (
            "sweep now (post_only)",
            vec!["--token", &post_only, "sweep", "now", "--json"],
        ),
        // Wave 12 pre-file-read & zero-coordinate-leak regressions: every command
        // receives an existing relative garbage file (`bogus_rel`) that fails with
        // exit 2 if read/parsed before capability admission.
        (
            "bank reconcile --sign-key (post_only)",
            vec![
                "--token",
                &post_only,
                "bank",
                "reconcile",
                "--import",
                missing_oid,
                "--source-known-at",
                "1",
                "--sign-key",
                bogus_rel,
                "--json",
            ],
        ),
        (
            "principal key add --sign-key (reader)",
            vec![
                "--token",
                &reader,
                "principal",
                "key",
                "add",
                "--sign-key",
                bogus_rel,
                "--json",
            ],
        ),
        (
            "assert-balance --sign-key (reader)",
            vec![
                "--token",
                &reader,
                "assert-balance",
                "--account",
                "1000",
                "--period",
                "FY2026-P01",
                "--balance",
                "0.00 USD",
                "--sign-key",
                bogus_rel,
                "--json",
            ],
        ),
        (
            "statement lint --file (post_only)",
            vec![
                "--token",
                &post_only,
                "statement",
                "lint",
                "--file",
                bogus_rel,
                "--json",
            ],
        ),
        (
            "statement define --file (reader)",
            vec![
                "--token",
                &reader,
                "statement",
                "define",
                "--file",
                bogus_rel,
                "--from",
                "2026-01-01",
                "--key",
                "stmt-k1",
                "--json",
            ],
        ),
        (
            "statement activate --plan (revoked)",
            vec![
                "--token",
                &revoked_controls,
                "statement",
                "activate",
                "--plan",
                bogus_rel,
                "--json",
            ],
        ),
        (
            "rule check (post_only)",
            vec!["--token", &post_only, "rule", "check", bogus_rel, "--json"],
        ),
        (
            "rule propose (reader)",
            vec!["--token", &reader, "rule", "propose", bogus_rel, "--json"],
        ),
        (
            "rule eval (post_only)",
            vec![
                "--token", &post_only, "rule", "eval", bogus_rel, "--event", "e1", "--json",
            ],
        ),
        (
            "rule backtest (post_only)",
            vec![
                "--token", &post_only, "rule", "backtest", bogus_rel, "--json",
            ],
        ),
        (
            "rule test --golden (post_only)",
            vec![
                "--token", &post_only, "rule", "test", bogus_rel, "--golden", bogus_rel, "--json",
            ],
        ),
        (
            "produce --privilege (reader)",
            vec![
                "--token",
                &reader,
                "produce",
                "--matter",
                "M1",
                "--document",
                &doc_oid,
                "--privilege",
                bogus_rel,
                "--out",
                "fresh-prod-dir",
                "--json",
            ],
        ),
        (
            "party add (reader)",
            vec!["--token", &reader, "party", "add", bogus_rel, "--json"],
        ),
        (
            "instrument add (reader)",
            vec!["--token", &reader, "instrument", "add", bogus_rel, "--json"],
        ),
        (
            "instrument profile (reader)",
            vec![
                "--token",
                &reader,
                "instrument",
                "profile",
                bogus_rel,
                "--json",
            ],
        ),
        (
            "entity add (reader)",
            vec!["--token", &reader, "entity", "add", bogus_rel, "--json"],
        ),
        (
            "scenario run --intent (reader)",
            vec![
                "--token", &reader, "scenario", "run", "s1", "--intent", bogus_rel, "--json",
            ],
        ),
        (
            "recon post --intent (reader)",
            vec![
                "--token",
                &reader,
                "recon",
                "post",
                "--reason-code",
                "M1-PERM-MEALS",
                "--intent",
                bogus_rel,
                "--json",
            ],
        ),
        // Wave 13 fresh-eyes regressions: Agent trunk refusal before file read
        // in recon post, export verify (standard/part370/warehouse), and close
        // start/run/step pre-file-read & zero-coordinate-leak admission.
        (
            "recon post --intent (agent post_only)",
            vec![
                "--token",
                &post_only,
                "recon",
                "post",
                "--reason-code",
                "M1-PERM-MEALS",
                "--intent",
                bogus_rel,
                "--json",
            ],
        ),
        (
            "verify export csv-gl (reader without verify)",
            vec![
                "--token", &reader, "verify", "export", "csv-gl", bogus_rel, "--json",
            ],
        ),
        (
            "verify export part370 (reader without verify)",
            vec![
                "--token", &reader, "verify", "export", "part370", bogus_rel, "--json",
            ],
        ),
        (
            "verify export warehouse (reader without verify)",
            vec![
                "--token",
                &reader,
                "verify",
                "export",
                "warehouse",
                bogus_rel,
                "--json",
            ],
        ),
        (
            "close start --tasks (reader without close)",
            vec![
                "--token",
                &reader,
                "close",
                "start",
                "--run",
                "dec",
                "--period",
                "FY2026-P01",
                "--tasks",
                bogus_rel,
                "--json",
            ],
        ),
        (
            "close run --plan (reader without close)",
            vec![
                "--token", &reader, "close", "run", "--run", "dec", "--task", "t1", "--plan",
                bogus_rel, "--json",
            ],
        ),
        (
            "close step --plan (reader without close)",
            vec![
                "--token", &reader, "close", "step", "--run", "dec", "--task", "t1", "--plan",
                bogus_rel, "--json",
            ],
        ),
    ];
    for (label, argv) in no_coord_cases {
        let (code, out, err) = fa_in_dir(&book, &dir, &argv);
        assert_eq!(
            code, 7,
            "{label} must refuse with exit 7 before stamping book/coordinate: {out}\n{err}"
        );
        assert_eq!(field(&out, "event"), Some("error"), "{label}: {out}");
        assert!(
            out.contains("\"book\":null"),
            "{label} leaked book_id before admission: {out}"
        );
        assert!(
            out.contains("\"coordinate\":null"),
            "{label} leaked coordinate/head before admission: {out}"
        );
    }
    Ok(())
}

#[test]
fn external_evidence_policy_cli_lifecycle_by_reference_and_doctrine8_pins() -> std::io::Result<()> {
    let dir = tmp("ext-ev-policy")?;
    let book = dir.join("book");
    ok(
        &book,
        &["book", "create", "--name", "Ext Evidence CLI", "--json"],
    );

    let auth_path = write(
        &dir,
        "board-resolution.txt",
        b"Board authorizes ByReferenceOnly storage.",
    );
    let auth_out = ok(
        &book,
        &[
            "document",
            "add",
            &auth_path,
            "--kind",
            "Contract",
            "--mime",
            "text/plain",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    let authority_oid = field(&auth_out, "oid").expect("authority oid").to_string();

    // 1. Default posture: RetainCanonicalBytes; add-by-reference refuses FA-REF-212 (exit 3).
    let show_default = ok(&book, &["document", "external-policy-show", "--json"]);
    assert_eq!(field(&show_default, "found"), Some("false"));
    assert_eq!(
        field(&show_default, "effective_mode"),
        Some("RetainCanonicalBytes")
    );

    let ext_file = write(
        &dir,
        "external-invoice.pdf",
        b"%PDF-1.4\nby-reference-sample\n",
    );
    let (code, refused_by_ref, err) = fa(
        &book,
        &[
            "document",
            "add-by-reference",
            &ext_file,
            "--kind",
            "Invoice",
            "--mime",
            "application/pdf",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    assert_eq!(
        code, 3,
        "must refuse without ByReferenceOnly: {refused_by_ref}\n{err}"
    );
    assert_eq!(field(&refused_by_ref, "refusal_id"), Some("FA-REF-212"));

    // 2. external-policy-set without --grant rule_change refuses exit 7 (FA-REF-011).
    let (code, no_grant, err) = fa(
        &book,
        &[
            "document",
            "external-policy-set",
            "--mode",
            "ByReferenceOnly",
            "--authority",
            &authority_oid,
            "--reason",
            "unauthorized attempt",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(
        code, 7,
        "missing rule_change must refuse exit 7: {no_grant}\n{err}"
    );
    assert_eq!(field(&no_grant, "refusal_id"), Some("FA-REF-011"));

    // 3. Plan gen-0 ByReferenceOnly, dual Human approve, activate.
    let plan0_path = dir.join("ext-p0.plan").display().to_string();
    let plan0 = ok(
        &book,
        &[
            "document",
            "external-policy-set",
            "--mode",
            "ByReferenceOnly",
            "--authority",
            &authority_oid,
            "--reason",
            "archive large PDFs externally per board resolution",
            "--dry-run",
            "--plan-out",
            &plan0_path,
            "--grant",
            "rule_change",
            "--as",
            "steward",
            "--json",
        ],
    );
    assert_eq!(field(&plan0, "generation"), Some("0"));
    assert_eq!(field(&plan0, "mode"), Some("ByReferenceOnly"));
    let p0_digest = field(&plan0, "proposal_digest").unwrap().to_string();
    let p0_policy_digest = field(&plan0, "policy_digest").unwrap().to_string();

    let app_a = ok(
        &book,
        &[
            "approve",
            "--proposal",
            &p0_digest,
            "--as",
            "approver-a",
            "--sign-key",
            &signing_key(&book, "approver-a"),
            "--json",
        ],
    );
    let app_b = ok(
        &book,
        &[
            "approve",
            "--proposal",
            &p0_digest,
            "--as",
            "approver-b",
            "--sign-key",
            &signing_key(&book, "approver-b"),
            "--json",
        ],
    );
    let act0 = ok(
        &book,
        &[
            "document",
            "external-policy-set",
            "--plan",
            &plan0_path,
            "--approval",
            field(&app_a, "approval_vid").unwrap(),
            "--approval",
            field(&app_b, "approval_vid").unwrap(),
            "--grant",
            "rule_change",
            "--as",
            "steward",
            "--json",
        ],
    );
    assert_eq!(field(&act0, "generation"), Some("0"));
    assert_eq!(field(&act0, "mode"), Some("ByReferenceOnly"));
    assert_eq!(
        field(&act0, "policy_digest"),
        Some(p0_policy_digest.as_str())
    );
    assert_eq!(field(&act0, "already_recorded"), Some("false"));
    let seq0 = field(&act0, "recorded_at").unwrap().to_string();

    // 4. add-by-reference now succeeds both by local file hash and by explicit --doc-commit --size.
    let by_ref1 = ok(
        &book,
        &[
            "document",
            "add-by-reference",
            &ext_file,
            "--kind",
            "Invoice",
            "--mime",
            "application/pdf",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    assert_eq!(field(&by_ref1, "size"), Some("29"));
    assert_eq!(field(&by_ref1, "already_recorded"), Some("false"));

    let synthetic_commit = "aa".repeat(32);
    let by_ref2 = ok(
        &book,
        &[
            "document",
            "add-by-reference",
            "--doc-commit",
            &synthetic_commit,
            "--size",
            "4096",
            "--store",
            "book-blobs",
            "--kind",
            "Contract",
            "--mime",
            "application/pdf",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    assert_eq!(
        field(&by_ref2, "doc_commit"),
        Some(synthetic_commit.as_str())
    );
    assert_eq!(field(&by_ref2, "size"), Some("4096"));

    // 5. Restore RetainCanonicalBytes (gen-1): add-by-reference refuses FA-REF-212 again,
    //    bitemporal --as-known-at <seq0> returns gen-0, beyond-head refuses FA-REF-103,
    //    and Doctrine-8 pinned Auditor token reads seq0 and refuses HEAD (FA-REF-011).
    let plan1_path = dir.join("ext-p1.plan").display().to_string();
    let plan1 = ok(
        &book,
        &[
            "document",
            "external-policy-set",
            "--mode",
            "RetainCanonicalBytes",
            "--authority",
            &authority_oid,
            "--reason",
            "restore full canonical byte retention",
            "--dry-run",
            "--plan-out",
            &plan1_path,
            "--grant",
            "rule_change",
            "--as",
            "steward",
            "--json",
        ],
    );
    assert_eq!(field(&plan1, "generation"), Some("1"));
    let p1_digest = field(&plan1, "proposal_digest").unwrap().to_string();
    let app1_a = ok(
        &book,
        &[
            "approve",
            "--proposal",
            &p1_digest,
            "--as",
            "approver-a",
            "--sign-key",
            &signing_key(&book, "approver-a"),
            "--json",
        ],
    );
    let app1_b = ok(
        &book,
        &[
            "approve",
            "--proposal",
            &p1_digest,
            "--as",
            "approver-b",
            "--sign-key",
            &signing_key(&book, "approver-b"),
            "--json",
        ],
    );
    let act1 = ok(
        &book,
        &[
            "document",
            "external-policy-set",
            "--plan",
            &plan1_path,
            "--approval",
            field(&app1_a, "approval_vid").unwrap(),
            "--approval",
            field(&app1_b, "approval_vid").unwrap(),
            "--grant",
            "rule_change",
            "--as",
            "steward",
            "--json",
        ],
    );
    assert_eq!(field(&act1, "generation"), Some("1"));
    assert_eq!(field(&act1, "mode"), Some("RetainCanonicalBytes"));

    let (code, refused_again, err) = fa(
        &book,
        &[
            "document",
            "add-by-reference",
            "--doc-commit",
            &"bb".repeat(32),
            "--size",
            "128",
            "--kind",
            "Invoice",
            "--mime",
            "application/pdf",
            "--grade",
            "HumanUpload",
            "--json",
        ],
    );
    assert_eq!(
        code, 3,
        "restored RetainCanonicalBytes must refuse: {refused_again}\n{err}"
    );
    assert_eq!(field(&refused_again, "refusal_id"), Some("FA-REF-212"));

    let hist = ok(
        &book,
        &[
            "document",
            "external-policy-show",
            "--as-known-at",
            &seq0,
            "--json",
        ],
    );
    assert_eq!(field(&hist, "generation"), Some("0"));
    assert_eq!(field(&hist, "effective_mode"), Some("ByReferenceOnly"));

    let head_seq: u64 = field(&act1, "recorded_at").unwrap().parse().unwrap();
    let future = (head_seq + 50).to_string();
    let (code, beyond, err) = fa(
        &book,
        &[
            "document",
            "external-policy-show",
            "--as-known-at",
            &future,
            "--json",
        ],
    );
    assert_eq!(code, 3, "beyond-head must refuse exit 3: {beyond}\n{err}");
    assert_eq!(field(&beyond, "refusal_id"), Some("FA-REF-103"));

    let token_path = dir.join("auditor-ext.token").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "auditor-ext",
            "--profile",
            "human",
            "--op",
            "read",
            "--known-at-most",
            &seq0,
            "--out",
            &token_path,
            "--as",
            "steward",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--json",
        ],
    );

    let pinned_ok = ok(
        &book,
        &[
            "--token",
            &token_path,
            "document",
            "external-policy-show",
            "--as-known-at",
            &seq0,
            "--json",
        ],
    );
    assert_eq!(field(&pinned_ok, "generation"), Some("0"));
    assert_eq!(field(&pinned_ok, "effective_mode"), Some("ByReferenceOnly"));

    let (code, pinned_head, err) = fa(
        &book,
        &[
            "--token",
            &token_path,
            "document",
            "external-policy-show",
            "--json",
        ],
    );
    assert_eq!(
        code, 7,
        "pinned token at HEAD must refuse exit 7: {pinned_head}\n{err}"
    );
    assert_eq!(field(&pinned_head, "refusal_id"), Some("FA-REF-011"));
    assert!(pinned_head.contains("\"coordinate\":null"), "{pinned_head}");
    Ok(())
}

/// Real-binary E2E proof for `fa-81lu` (plan §9.3, Appendix A `TrustAnchorSet`):
/// - Activating a journaled `WitnessPolicy` (`TrustAnchorSet`) via CLI;
/// - Importing a `BankStatement` signed with real RFC 8032 Ed25519 by a trusted
///   key grades `ThirdPartySigned` (`self_sourced: false`);
/// - Importing with an unknown Ed25519 key refuses `FA-REF-084` (exit 3);
/// - Importing with `--connector ... --transcript ...` refuses `FA-REF-084`
///   (exit 3) until authenticated connector transcripts land (`fa-r8zg.16`);
/// - Posting an entry citing only the `ThirdPartySigned` bank statement shows
///   `ThirdPartySigned` in `fa explain evidence` and produces 0 findings in
///   `fa procedure run jet.self_sourced_evidence`.
#[test]
fn signed_bank_statement_and_connector_provenance_round_trip() -> std::io::Result<()> {
    let dir = tmp("third-party-signed")?;
    let book = dir.join("book");
    ok(
        &book,
        &["book", "create", "--name", "Signed Bank Co", "--json"],
    );
    let chart = write(
        &dir,
        "chart.json",
        br#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart, "--json"]);
    ok(
        &book,
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, &["period", "open", "FY2026-P03", "--json"]);

    let info = ok(&book, &["book", "info", "--json"]);
    let book_id_hex = field(&info, "book_id").expect("book_id");
    let book_id_bytes: [u8; 16] = (0..16)
        .map(|i| u8::from_str_radix(&book_id_hex[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .expect("16-byte book_id");
    let book_id = fa_model::Id128(book_id_bytes);

    let to_hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };

    let trusted_sk = fa_notary::sign::ed25519::SigningKey::from_seed(&[0x51; 32]);
    let trusted_pk = trusted_sk.public_key();
    let trusted_pk_hex = to_hex(&trusted_pk);
    let unknown_sk = fa_notary::sign::ed25519::SigningKey::from_seed(&[0x52; 32]);
    let unknown_pk = unknown_sk.public_key();
    let unknown_pk_hex = to_hex(&unknown_pk);

    // Activate TrustAnchorSet (WitnessPolicy) containing trusted_pk enrolled
    // strictly as a `document_signer` for BankStatement / first-national-bank
    // under dual Human control (quorum = 0 checkpoint witnesses).
    let wp_plan = dir.join("wp.plan").display().to_string();
    let witness_spec = format!(
        "{trusted_pk_hex}:bank-signer|purposes=document_signer|kinds=BankStatement|party=first-national-bank"
    );
    let planned = ok(
        &book,
        &[
            "checkpoint",
            "policy-set",
            "--witness",
            &witness_spec,
            "--quorum",
            "0",
            "--reason",
            "admit bank signing key",
            "--dry-run",
            "--plan-out",
            &wp_plan,
            "--grant",
            "rule_change",
            "--as",
            "operator",
            "--json",
        ],
    );
    let wp_digest = field(&planned, "proposal_digest").expect("wp proposal_digest");
    let app1 = ok(
        &book,
        &[
            "approve",
            "--proposal",
            wp_digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
            "--json",
        ],
    );
    let app2 = ok(
        &book,
        &[
            "approve",
            "--proposal",
            wp_digest,
            "--as",
            "auditor",
            "--sign-key",
            &signing_key(&book, "auditor"),
            "--json",
        ],
    );
    let v1 = field(&app1, "approval_vid").expect("approval 1");
    let v2 = field(&app2, "approval_vid").expect("approval 2");
    ok(
        &book,
        &[
            "checkpoint",
            "policy-set",
            "--plan",
            &wp_plan,
            "--approval",
            v1,
            "--approval",
            v2,
            "--grant",
            "rule_change",
            "--as",
            "operator",
            "--json",
        ],
    );

    let bank_bytes = b"date,memo,amount\n2026-03-15,March rent,-1500.00\n";
    let bank_path = write(&dir, "bank.csv", bank_bytes);
    let policy = fa_registry::evidence_policy::EvidencePolicy::embedded().unwrap();
    let bank_kind = policy.kind_by_name("BankStatement").unwrap().tag;
    let commit = fa_journal::evidence::doc_commit(bank_kind, bank_bytes);
    let msg = fa::document_signature_message(book_id, &commit);

    // Planted negative 1: missing --signature reports the exact signing payload (exit 2).
    let (missing_sig_code, missing_sig_out, _) = fa(
        &book,
        &[
            "document",
            "add",
            &bank_path,
            "--kind",
            "BankStatement",
            "--mime",
            "text/csv",
            "--signer-key",
            &trusted_pk_hex,
            "--json",
        ],
    );
    assert_eq!(missing_sig_code, 2, "{missing_sig_out}");
    assert!(
        missing_sig_out.contains(&to_hex(&msg)),
        "usage error should include exact fa:document-signature:v1 payload: {missing_sig_out}"
    );

    // Planted negative 2: signature by an unknown Ed25519 key refuses FA-REF-084 (exit 3).
    let unknown_sig_hex = to_hex(&unknown_sk.sign(&msg));
    refused(
        &book,
        &[
            "document",
            "add",
            &bank_path,
            "--kind",
            "BankStatement",
            "--mime",
            "text/csv",
            "--signer-key",
            &unknown_pk_hex,
            "--signature",
            &unknown_sig_hex,
            "--json",
        ],
        "FA-REF-084",
        3,
    );

    // Positive: signature by active TrustAnchorSet document_signer key for
    // matching kind + party grades ThirdPartySigned.
    let trusted_sig_hex = to_hex(&trusted_sk.sign(&msg));
    let trusted_signer_arg = format!("{trusted_pk_hex}@first-national-bank");
    let signed_doc = ok(
        &book,
        &[
            "document",
            "add",
            &bank_path,
            "--kind",
            "BankStatement",
            "--mime",
            "text/csv",
            "--signer-key",
            &trusted_signer_arg,
            "--signature",
            &trusted_sig_hex,
            "--json",
        ],
    );
    assert_eq!(
        field(&signed_doc, "grade"),
        Some("ThirdPartySigned"),
        "{signed_doc}"
    );
    assert_eq!(
        field(&signed_doc, "self_sourced"),
        Some("false"),
        "{signed_doc}"
    );
    let bank_oid = field(&signed_doc, "oid")
        .expect("signed bank oid")
        .to_string();

    // Connector provenance (fa-r8zg.16): caller-supplied transcripts ALWAYS fail
    // closed with FA-REF-084 (even for a registered connector) until authenticated
    // external connector keys exist (fa-r8zg.25).
    let feed_path = write(
        &dir,
        "feed.csv",
        b"date,memo,amount\n2026-03-16,Connector pull,250.00\n",
    );
    refused(
        &book,
        &[
            "document",
            "add",
            &feed_path,
            "--kind",
            "BankStatement",
            "--mime",
            "text/csv",
            "--connector",
            "unregistered-feed:1",
            "--transcript",
            "batch=1",
            "--json",
        ],
        "FA-REF-084",
        3,
    );
    let conn_refused = refused(
        &book,
        &[
            "document",
            "add",
            &feed_path,
            "--kind",
            "BankStatement",
            "--mime",
            "text/csv",
            "--connector",
            "fa-import:1",
            "--transcript",
            "batch=2026-03-16T00:00Z",
            "--json",
        ],
        "FA-REF-084",
        3,
    );
    assert!(
        conn_refused.contains("HumanUpload") && conn_refused.contains("AgentUpload"),
        "Connector refusal must direct caller to honest upload grades: {conn_refused}"
    );

    // Post an Original entry citing ONLY the ThirdPartySigned bank statement;
    // verify `fa explain evidence` reports ThirdPartySigned and
    // `jet.self_sourced_evidence` produces zero findings.
    let intent_path = write(
        &dir,
        "rent.json",
        format!(r#"{{"idempotency_key":"signed-bank-rent",{RENT}}}"#).as_bytes(),
    );
    let posted = ok(
        &book,
        &[
            "post",
            "--intent",
            &intent_path,
            "--evidence",
            &bank_oid,
            "--json",
        ],
    );
    let entry_vid = field(&posted, "vid").expect("posted entry vid").to_string();
    let explained = ok(&book, &["explain", "evidence", &entry_vid, "--json"]);
    assert!(
        explained.contains("\"grade\":\"ThirdPartySigned\""),
        "{explained}"
    );
    let jet = ok(
        &book,
        &["procedure", "run", "jet.self_sourced_evidence", "--json"],
    );
    assert!(
        jet.contains("\"finding_count\":0"),
        "ThirdPartySigned evidence must not be flagged as self-sourced: {jet}"
    );
    Ok(())
}

/// Real-binary acceptance test for `fa-r8zg.16`: an agent token attempting
/// `fa document add self.txt --connector fa-import:1 --transcript x` is refused
/// FA-REF-084; uploading the same bytes honestly grades `AgentUpload`, fails
/// `FA-REF-086` until a Human records a `Reviewed` attestation, and then posts
/// cleanly. Meanwhile real `fa bank import` keeps recording `fa-import` as the
/// custody source while preserving the session's upload grade.
#[test]
fn agent_connector_upload_is_refused_and_still_needs_review() -> std::io::Result<()> {
    let dir = tmp("r8zg16-agent-connector")?;
    let book = dir.join("book");
    ok(
        &book,
        &["book", "create", "--name", "Connector Gate Co", "--json"],
    );
    let chart = write(
        &dir,
        "chart.json",
        br#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart, "--json"]);
    ok(
        &book,
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, &["period", "open", "FY2026-P03", "--json"]);

    let agent_token = dir.join("agent.token").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "agent-bot",
            "--profile",
            "agent",
            "--op",
            "post",
            "--op",
            "read",
            "--grant",
            "issue_capability",
            "--grant",
            "post",
            "--grant",
            "read",
            "--out",
            &agent_token,
            "--json",
        ],
    );

    // 1. Agent attempting to self-certify Connector grade refuses FA-REF-084.
    let _self_doc = write(&dir, "self.txt", b"INVOICE 999 self-created by agent");
    let (conn_code, conn_refused, conn_err) = fa_in_dir(
        &book,
        &dir,
        &[
            "--token",
            &agent_token,
            "document",
            "add",
            "self.txt",
            "--kind",
            "Invoice",
            "--mime",
            "text/plain",
            "--connector",
            "fa-import:1",
            "--transcript",
            "x",
            "--json",
        ],
    );
    assert_eq!(conn_code, 3, "out={conn_refused}\nerr={conn_err}");
    assert_eq!(
        field(&conn_refused, "code"),
        Some("FA-REF-084"),
        "{conn_refused}"
    );
    assert!(
        conn_refused.contains("HumanUpload") && conn_refused.contains("AgentUpload"),
        "{conn_refused}"
    );

    // 2. Uploading the same bytes honestly grades AgentUpload (self_sourced = true).
    let (up_code, uploaded, up_err) = fa_in_dir(
        &book,
        &dir,
        &[
            "--token",
            &agent_token,
            "document",
            "add",
            "self.txt",
            "--kind",
            "Invoice",
            "--mime",
            "text/plain",
            "--json",
        ],
    );
    assert_eq!(up_code, 0, "out={uploaded}\nerr={up_err}");
    assert_eq!(field(&uploaded, "grade"), Some("AgentUpload"), "{uploaded}");
    assert_eq!(field(&uploaded, "self_sourced"), Some("true"), "{uploaded}");
    let doc_oid = field(&uploaded, "oid").expect("oid").to_string();

    // 3. Citing the unreviewed AgentUpload document refuses FA-REF-086.
    let intent = write(
        &dir,
        "agent-rent.json",
        format!(r#"{{"idempotency_key":"r8zg16-rent",{RENT}}}"#).as_bytes(),
    );
    refused(
        &book,
        &[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &doc_oid,
            "--json",
        ],
        "FA-REF-086",
        3,
    );

    // 4. Independent Human Reviewed attestation then admits the posting.
    ok(
        &book,
        &[
            "document",
            "attest",
            "review",
            "--document",
            &doc_oid,
            "--as",
            "human-reviewer",
            "--grant",
            "approve",
            "--json",
        ],
    );
    let posted = ok(
        &book,
        &[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &doc_oid,
            "--json",
        ],
    );
    assert_eq!(field(&posted, "event"), Some("posted"), "{posted}");

    // 5. Positive controls: real `fa bank import` keeps the session's upload
    //    grade (never `Connector`), and `fa import run --source fa-import`
    //    records `fa-import` as its custody source while keeping the session's
    //    upload grade (`HumanUpload`).
    let csv = write(
        &dir,
        "stmt.csv",
        b"sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n1,BANK-123,USD,2026-03-31,0.00,10.00,2026-03-05,2026-03-05,CRDT,10.00,Acme,SALE-1\n",
    );
    let imported = ok(
        &book,
        &[
            "bank",
            "import",
            &csv,
            "--account",
            "1000",
            "--bank-format",
            "csv",
            "--json",
        ],
    );
    let stmt_oid = field(&imported, "statement_oid")
        .expect("bank import statement_oid")
        .to_string();
    let shown_bank = ok(&book, &["document", "show", &stmt_oid, "--json"]);
    assert_eq!(
        field(&shown_bank, "grade"),
        Some("HumanUpload"),
        "bank import must keep session upload grade, not Connector: {shown_bank}"
    );

    let batch_doc = write(&dir, "connector-source.txt", b"BATCH INVOICE 101");
    let run_out = ok(
        &book,
        &[
            "document",
            "import",
            "run",
            "--source",
            "fa-import",
            "--file",
            &batch_doc,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
            "--date",
            "2026-03-15",
            "--description",
            "Connector custody source control",
            "--key",
            "r8zg16-conn-src",
            "--json",
        ],
    );
    assert_eq!(
        field(&run_out, "source_kind"),
        Some("Connector"),
        "{run_out}"
    );
    let run_vid = field(&run_out, "run_vid").expect("run_vid").to_string();
    let run_json = fa_cli::json::parse(run_out.lines().last().unwrap()).expect("import_recorded");
    let batch_oid = run_json
        .get("data")
        .and_then(|d| d.get("recorded"))
        .and_then(fa_cli::json::Json::as_arr)
        .and_then(|a| a.first())
        .and_then(fa_cli::json::Json::as_str)
        .expect("recorded oid")
        .to_string();
    let shown_batch = ok(&book, &["document", "show", &batch_oid, "--json"]);
    assert_eq!(
        field(&shown_batch, "grade"),
        Some("HumanUpload"),
        "document import run with fa-import source must keep session upload grade: {shown_batch}"
    );
    let receipt_out = ok(
        &book,
        &[
            "document",
            "import",
            "receipt",
            &run_vid,
            "--evidence",
            &batch_oid,
            "--json",
        ],
    );
    assert_eq!(
        field(&receipt_out, "source_kind"),
        Some("Connector"),
        "import receipt must preserve Connector custody source: {receipt_out}"
    );
    assert_eq!(
        field(&receipt_out, "verified"),
        Some("true"),
        "import receipt must verify recorded document oid: {receipt_out}"
    );
    Ok(())
}

/// Real-binary acceptance test for `fa-r8zg.22`: enroll an external audit firm
/// as `checkpoint_witness` and a bank as `document_signer` for
/// `(BankStatement, acme-bank)`, confirm human-readable plan/activate/show text
/// displays key purposes, import the bank's signed statement, prove the witness
/// key cannot mint `ThirdPartySigned` and the bank key cannot sign another
/// party/kind or count toward checkpoint quorum online or offline in `fa-verify`.
#[test]
fn bank_signer_key_does_not_count_toward_checkpoint_quorum() -> std::io::Result<()> {
    let dir = tmp("key-purpose-separation")?;
    let book = dir.join("book");
    ok(
        &book,
        &[
            "book",
            "create",
            "--name",
            "Purpose Separation Co",
            "--json",
        ],
    );
    let chart = write(
        &dir,
        "chart.json",
        br#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart, "--json"]);
    ok(
        &book,
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, &["period", "open", "FY2026-P03", "--json"]);

    let info = ok(&book, &["book", "info", "--json"]);
    let book_id_hex = field(&info, "book_id").expect("book_id");
    let book_id_bytes: [u8; 16] = (0..16)
        .map(|i| u8::from_str_radix(&book_id_hex[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .expect("16-byte book_id");
    let book_id = fa_model::Id128(book_id_bytes);
    let to_hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };

    let audit_key_file = dir.join("audit.key").display().to_string();
    let bank_key_file = dir.join("bank.key").display().to_string();
    let audit_created = ok(
        &book,
        &[
            "checkpoint",
            "witness-key",
            "--out",
            &audit_key_file,
            "--json",
        ],
    );
    let bank_created = ok(
        &book,
        &[
            "checkpoint",
            "witness-key",
            "--out",
            &bank_key_file,
            "--json",
        ],
    );
    let audit_pk_hex = field(&audit_created, "public_key")
        .expect("audit public_key")
        .to_string();
    let bank_pk_hex = field(&bank_created, "public_key")
        .expect("bank public_key")
        .to_string();
    let load_sk = |path: &str| -> fa_notary::sign::ed25519::SigningKey {
        let text = std::fs::read_to_string(path).expect("read witness key file");
        let hex_seed = text.trim();
        let seed: [u8; 32] = (0..32)
            .map(|i| u8::from_str_radix(&hex_seed[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .expect("32-byte key seed");
        fa_notary::sign::ed25519::SigningKey::from_seed(&seed)
    };
    let audit_sk = load_sk(&audit_key_file);
    let bank_sk = load_sk(&bank_key_file);

    let audit_spec = format!("{audit_pk_hex}:audit-firm|purposes=checkpoint_witness");
    let bank_spec = format!(
        "{bank_pk_hex}:acme-bank|purposes=document_signer|kinds=BankStatement|party=acme-bank"
    );

    // 1. Planted negative: setting --quorum 2 when only 1 anchor is a
    //    checkpoint_witness MUST refuse (bank_signer does not expand quorum).
    let (bad_q_code, bad_q_out, bad_q_err) = fa(
        &book,
        &[
            "checkpoint",
            "policy-set",
            "--witness",
            &audit_spec,
            "--witness",
            &bank_spec,
            "--quorum",
            "2",
            "--reason",
            "attempt to count bank signer toward quorum",
            "--dry-run",
            "--grant",
            "rule_change",
            "--as",
            "operator",
            "--json",
        ],
    );
    assert_eq!(bad_q_code, 2, "out={bad_q_out} err={bad_q_err}");

    // 2. Plan in human mode first to prove approvers see explicit key purposes,
    //    kinds, and party before approving.
    let wp_plan = dir.join("purpose.plan").display().to_string();
    let (plan_human_code, plan_human_out, plan_human_err) = fa(
        &book,
        &[
            "checkpoint",
            "policy-set",
            "--witness",
            &audit_spec,
            "--witness",
            &bank_spec,
            "--quorum",
            "1",
            "--reason",
            "separate audit checkpoint witness from acme-bank signer",
            "--dry-run",
            "--plan-out",
            &wp_plan,
            "--grant",
            "rule_change",
            "--as",
            "operator",
        ],
    );
    assert_eq!(
        plan_human_code, 0,
        "out={plan_human_out} err={plan_human_err}"
    );
    assert!(
        plan_human_out.contains("purposes=[checkpoint_witness]")
            && plan_human_out.contains("purposes=[document_signer]")
            && plan_human_out.contains("kinds=[BankStatement]")
            && plan_human_out.contains("party=acme-bank"),
        "human plan text must print key purposes, kinds, and party: {plan_human_out}"
    );
    let plan_digest = plan_human_out
        .split("bind proposal ")
        .nth(1)
        .and_then(|rest| rest.split('.').next())
        .expect("proposal digest in human plan output")
        .to_string();

    let app1 = ok(
        &book,
        &[
            "approve",
            "--proposal",
            &plan_digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
            "--json",
        ],
    );
    let app2 = ok(
        &book,
        &[
            "approve",
            "--proposal",
            &plan_digest,
            "--as",
            "auditor",
            "--sign-key",
            &signing_key(&book, "auditor"),
            "--json",
        ],
    );
    let v1 = field(&app1, "approval_vid").expect("approval 1");
    let v2 = field(&app2, "approval_vid").expect("approval 2");

    let (act_code, act_human_out, act_human_err) = fa(
        &book,
        &[
            "checkpoint",
            "policy-set",
            "--plan",
            &wp_plan,
            "--approval",
            v1,
            "--approval",
            v2,
            "--grant",
            "rule_change",
            "--as",
            "operator",
        ],
    );
    assert_eq!(act_code, 0, "out={act_human_out} err={act_human_err}");
    assert!(
        act_human_out.contains("purposes=[checkpoint_witness]")
            && act_human_out.contains("purposes=[document_signer]")
            && act_human_out.contains("party=acme-bank"),
        "human activation text must print key purposes: {act_human_out}"
    );

    let policy_file = dir.join("policy.bin").display().to_string();
    let (show_code, show_human_out, show_human_err) =
        fa(&book, &["checkpoint", "policy-show", "--out", &policy_file]);
    assert_eq!(show_code, 0, "out={show_human_out} err={show_human_err}");
    assert!(
        show_human_out.contains("purposes=[checkpoint_witness]")
            && show_human_out.contains("purposes=[document_signer]")
            && show_human_out.contains("kinds=[BankStatement]")
            && show_human_out.contains("party=acme-bank"),
        "human policy-show text must print key purposes: {show_human_out}"
    );

    // 3. Document signing checks:
    let stmt_bytes = b"date,memo,amount\n2026-03-15,ACH Deposit,2500.00\n";
    let stmt_path = write(&dir, "acme_stmt.csv", stmt_bytes);
    let policy = fa_registry::evidence_policy::EvidencePolicy::embedded().unwrap();
    let bank_kind = policy.kind_by_name("BankStatement").unwrap().tag;
    let inv_kind = policy.kind_by_name("Invoice").unwrap().tag;
    let stmt_commit = fa_journal::evidence::doc_commit(bank_kind, stmt_bytes);
    let stmt_msg = fa::document_signature_message(book_id, &stmt_commit);

    // Planted negative A: checkpoint_witness key signing BankStatement refuses FA-REF-084.
    let audit_doc_sig = to_hex(&audit_sk.sign(&stmt_msg));
    let audit_signer = format!("{audit_pk_hex}@acme-bank");
    refused(
        &book,
        &[
            "document",
            "add",
            &stmt_path,
            "--kind",
            "BankStatement",
            "--mime",
            "text/csv",
            "--signer-key",
            &audit_signer,
            "--signature",
            &audit_doc_sig,
            "--json",
        ],
        "FA-REF-084",
        3,
    );

    // Planted negative B: bank_signer signing for another bank refuses FA-REF-084.
    let bank_doc_sig = to_hex(&bank_sk.sign(&stmt_msg));
    let wrong_party = format!("{bank_pk_hex}@other-bank");
    refused(
        &book,
        &[
            "document",
            "add",
            &stmt_path,
            "--kind",
            "BankStatement",
            "--mime",
            "text/csv",
            "--signer-key",
            &wrong_party,
            "--signature",
            &bank_doc_sig,
            "--json",
        ],
        "FA-REF-084",
        3,
    );

    // Planted negative C: bank_signer signing an Invoice refuses FA-REF-084.
    let inv_commit = fa_journal::evidence::doc_commit(inv_kind, stmt_bytes);
    let inv_msg = fa::document_signature_message(book_id, &inv_commit);
    let bank_inv_sig = to_hex(&bank_sk.sign(&inv_msg));
    let right_party = format!("{bank_pk_hex}@acme-bank");
    refused(
        &book,
        &[
            "document",
            "add",
            &stmt_path,
            "--kind",
            "Invoice",
            "--mime",
            "text/csv",
            "--signer-key",
            &right_party,
            "--signature",
            &bank_inv_sig,
            "--json",
        ],
        "FA-REF-084",
        3,
    );

    // Positive: bank_signer signing BankStatement for acme-bank grades ThirdPartySigned.
    let imported = ok(
        &book,
        &[
            "document",
            "add",
            &stmt_path,
            "--kind",
            "BankStatement",
            "--mime",
            "text/csv",
            "--signer-key",
            &right_party,
            "--signature",
            &bank_doc_sig,
            "--json",
        ],
    );
    assert_eq!(
        field(&imported, "grade"),
        Some("ThirdPartySigned"),
        "{imported}"
    );
    assert_eq!(
        field(&imported, "self_sourced"),
        Some("false"),
        "{imported}"
    );

    // 4. Checkpoint cosigning checks: bank_signer MUST NOT cosign checkpoints,
    //    while audit_witness cosigns cleanly and verifies offline via fa-verify.
    let cp_created = ok(
        &book,
        &["checkpoint", "create", "--grant", "witness", "--json"],
    );
    let publisher_pk_hex = field(&cp_created, "public_key")
        .expect("checkpoint publisher public_key")
        .to_string();
    let bank_cp_out = dir.join("bank.cp").display().to_string();
    refused(
        &book,
        &[
            "checkpoint",
            "witness",
            "--key",
            &bank_key_file,
            "--out",
            &bank_cp_out,
            "--grant",
            "witness",
            "--json",
        ],
        "FA-REF-011",
        7,
    );

    let audit_cp_out = dir.join("audit.cp").display().to_string();
    ok(
        &book,
        &[
            "checkpoint",
            "witness",
            "--key",
            &audit_key_file,
            "--out",
            &audit_cp_out,
            "--grant",
            "witness",
            "--json",
        ],
    );

    // 5. Offline verification in fa-verify enforces purpose separation too!
    let policy_bytes = std::fs::read(&policy_file)?;
    let cp_bytes = std::fs::read(&audit_cp_out)?;
    let publisher_pk: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&publisher_pk_hex[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .expect("32-byte publisher pk");
    let (recipient_policy, decoded) =
        fa_verify::checkpoint::witness::RecipientWitnessPolicy::from_policy_record(
            &policy_bytes,
            book_id_bytes,
            [0u8; 16],
            publisher_pk,
            None,
        )
        .expect("fa-verify decodes exported v2 policy");
    assert_eq!(decoded.version, 2);
    assert_eq!(decoded.anchors.len(), 2);
    assert_eq!(decoded.checkpoint_witness_count(), 1);
    assert_eq!(decoded.quorum, 1);
    let verified =
        fa_verify::checkpoint::witness::verify_witnessed_checkpoint(&cp_bytes, &recipient_policy)
            .expect("audit-firm cosigned checkpoint satisfies 1-of-1 quorum");
    assert_eq!(
        verified.witnesses(),
        &[fa_verify::checkpoint::signer_key_id(&audit_sk.public_key())]
    );
    Ok(())
}

/// Real-binary acceptance test for `fa-r8zg.25`: two people enrol a bank
/// feed's key for one connector, kind, account and two parties. The feed's
/// signed transcript then makes an agent's upload outside evidence: citable
/// without a review, no forensic finding, and provable from the bundle
/// offline. Whatever the key or the signature does not cover is refused and
/// leaves nothing behind.
#[test]
fn external_connector_statement_is_citable_without_review() -> std::io::Result<()> {
    use fa_journal::evidence::{
        connector_transcript_digest, connector_transcript_signature_message, doc_commit,
    };
    use fa_notary::sign::ed25519::SigningKey;

    #[derive(Clone, Copy)]
    struct Claim<'a> {
        file: &'a str,
        bytes: &'a [u8],
        kind: &'a str,
        transcript: &'a str,
        party: &'a str,
        account: &'a str,
        sequence: u64,
    }
    const RETRIEVED_AT: &str = "2026-03-31T18:00:00Z";
    const RETRIEVED_AT_UNIX_SECS: i64 = 1_774_980_000;
    const MARCH: &[u8] = b"date,memo,amount\n2026-03-15,March rent,-1500.00\n";
    const APRIL: &[u8] = b"date,memo,amount\n2026-04-15,April rent,-1500.00\n";

    let dir = tmp("signed-connector")?;
    let book = dir.join("book");
    ok(
        &book,
        &["book", "create", "--name", "Connected Co", "--json"],
    );
    let chart = write(
        &dir,
        "chart.json",
        br#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart, "--json"]);
    ok(
        &book,
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, &["period", "open", "FY2026-P03", "--json"]);
    let agent_token = dir.join("agent.token").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "agent-bot",
            "--profile",
            "agent",
            "--op",
            "post",
            "--op",
            "read",
            "--grant",
            "issue_capability",
            "--grant",
            "post",
            "--grant",
            "read",
            "--out",
            &agent_token,
            "--json",
        ],
    );

    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let info = ok(&book, &["book", "info", "--json"]);
    let book_id = field(&info, "book_id").expect("book_id");
    let book_id = fa_model::Id128(
        u128::from_str_radix(book_id, 16)
            .expect("32 hex digits")
            .to_be_bytes(),
    );
    let feed = SigningKey::from_seed(&[0x61; 32]);
    let stranger = SigningKey::from_seed(&[0x62; 32]);
    let bank = SigningKey::from_seed(&[0x63; 32]);

    // Enrolment. A connector key without its scope would be recorded and then
    // refused every transcript it signs, so the proposal is refused instead.
    let plan = dir.join("policy.plan").display().to_string();
    let propose = |feed_scope: &str| {
        let feed_key = format!("{}:bank-feed|{feed_scope}", hex(&feed.public_key()));
        let bank_key = format!(
            "{}:bank|purposes=document_signer|kinds=BankStatement|party=first-national-bank",
            hex(&bank.public_key())
        );
        fa(
            &book,
            &[
                "checkpoint",
                "policy-set",
                "--witness",
                &feed_key,
                "--witness",
                &bank_key,
                "--quorum",
                "0",
                "--reason",
                "enrol the bank feed",
                "--dry-run",
                "--plan-out",
                &plan,
                "--grant",
                "rule_change",
                "--as",
                "operator",
                "--json",
            ],
        )
    };
    for (scope, says) in [
        ("purposes=connector", "to scope its connector key"),
        (
            "purposes=connector|connector=fa-import|kinds=BankStatement|party=first-national-bank",
            "to scope its connector key",
        ),
        (
            "purposes=checkpoint_witness|connector=fa-import|accounts=1000",
            "without the connector purpose",
        ),
    ] {
        let (code, out, _) = propose(scope);
        assert_eq!(code, 2, "{scope}: {out}");
        assert!(out.contains(says), "{scope}: {out}");
    }
    let (code, planned, err) = propose(
        "purposes=connector|connector=fa-import|kinds=BankStatement|party=second-bank|party=first-national-bank|accounts=1000",
    );
    assert_eq!(code, 0, "{planned}\n{err}");
    // Its approvers read what the key may vouch for.
    assert!(
        planned.contains(
            r#""connector_scope":{"accounts":["1000"],"connector":"fa-import","kinds":["BankStatement"],"parties":["first-national-bank","second-bank"]}"#
        ),
        "{planned}"
    );
    let proposal = field(&planned, "proposal_digest").expect("proposal_digest");
    let approvals: Vec<String> = ["controller", "auditor"]
        .into_iter()
        .map(|who| {
            let approved = ok(
                &book,
                &[
                    "approve",
                    "--proposal",
                    proposal,
                    "--as",
                    who,
                    "--sign-key",
                    &signing_key(&book, who),
                    "--json",
                ],
            );
            field(&approved, "approval_vid")
                .expect("approval_vid")
                .to_string()
        })
        .collect();
    ok(
        &book,
        &[
            "checkpoint",
            "policy-set",
            "--plan",
            &plan,
            "--approval",
            &approvals[0],
            "--approval",
            &approvals[1],
            "--grant",
            "rule_change",
            "--as",
            "operator",
            "--json",
        ],
    );

    write(&dir, "march.csv", MARCH);
    write(&dir, "april.csv", APRIL);
    let policy = fa_registry::evidence_policy::EvidencePolicy::embedded().unwrap();
    let message = |book_id: fa_model::Id128, c: &Claim<'_>| {
        let kind = policy.kind_by_name(c.kind).unwrap().tag;
        let commit = doc_commit(kind, c.bytes);
        let transcript = connector_transcript_digest(
            book_id,
            "fa-import",
            "1",
            &commit,
            c.transcript.as_bytes(),
        );
        connector_transcript_signature_message(
            book_id,
            "fa-import",
            "1",
            kind,
            c.party,
            c.account,
            &commit,
            &transcript,
            RETRIEVED_AT_UNIX_SECS,
            c.sequence,
        )
    };
    let upload = |key: &SigningKey, c: &Claim<'_>, signature: Option<&str>| {
        let signer = format!("{}@{}", hex(&key.public_key()), c.party);
        let sequence = c.sequence.to_string();
        let mut args = vec![
            "--token",
            &agent_token,
            "document",
            "add",
            c.file,
            "--kind",
            c.kind,
            "--mime",
            "text/csv",
            "--connector",
            "fa-import:1",
            "--transcript",
            c.transcript,
            "--signer-key",
            &signer,
            "--account",
            c.account,
            "--sequence",
            &sequence,
            "--retrieved-at",
            RETRIEVED_AT,
            "--json",
        ];
        if let Some(signature) = signature {
            args.extend(["--signature", signature]);
        }
        fa_in_dir(&book, &dir, &args)
    };
    let march = Claim {
        file: "march.csv",
        bytes: MARCH,
        kind: "BankStatement",
        transcript: "GET /statements/2026-03 200",
        party: "first-national-bank",
        account: "1000",
        sequence: 1,
    };

    // Without a signature the answer is the exact message to sign.
    let (code, unsigned, _) = upload(&feed, &march, None);
    assert_eq!(code, 2, "{unsigned}");
    assert!(
        unsigned.contains(&hex(&message(book_id, &march))),
        "{unsigned}"
    );

    // Each refusal has its own cause: only one thing is wrong in each.
    let other_book = fa_model::Id128([0x77; 16]);
    let altered = Claim {
        transcript: "GET /statements/2026-03 201",
        ..march
    };
    let invoice = Claim {
        kind: "Invoice",
        ..march
    };
    let third_bank = Claim {
        party: "third-bank",
        ..march
    };
    let rent = Claim {
        account: "6000",
        ..march
    };
    for (case, key, signed, sent, signed_for, says) in [
        (
            "a key nobody enrolled",
            &stranger,
            &march,
            &march,
            book_id,
            "is not authorized by the book's active TrustAnchorSet",
        ),
        (
            "a document signer's key",
            &bank,
            &march,
            &march,
            book_id,
            "is not authorized by the book's active TrustAnchorSet",
        ),
        (
            "a signature for another book",
            &feed,
            &march,
            &march,
            other_book,
            "did not verify",
        ),
        (
            "a transcript changed after signing",
            &feed,
            &march,
            &altered,
            book_id,
            "did not verify",
        ),
        (
            "a kind outside the scope",
            &feed,
            &invoice,
            &invoice,
            book_id,
            "is not scoped for document kind",
        ),
        (
            "a party outside the scope",
            &feed,
            &third_bank,
            &third_bank,
            book_id,
            "is not scoped for party",
        ),
        (
            "an account outside the scope",
            &feed,
            &rent,
            &rent,
            book_id,
            "is not scoped for account",
        ),
    ] {
        let signature = hex(&key.sign(&message(signed_for, signed)));
        let (code, out, _) = upload(key, sent, Some(&signature));
        assert_eq!(code, 3, "{case}: {out}");
        assert_eq!(
            field(&out, "refusal_id"),
            Some("FA-REF-084"),
            "{case}: {out}"
        );
        assert!(out.contains(says), "{case}: {out}");
    }
    let listed = ok(&book, &["document", "list", "--json"]);
    assert_eq!(field(&listed, "count"), Some("0"), "{listed}");

    let signature = hex(&feed.sign(&message(book_id, &march)));
    for already_recorded in ["false", "true"] {
        let (code, added, err) = upload(&feed, &march, Some(&signature));
        assert_eq!(code, 0, "{added}\n{err}");
        assert_eq!(field(&added, "grade"), Some("Connector"), "{added}");
        assert_eq!(field(&added, "self_sourced"), Some("false"), "{added}");
        assert_eq!(
            field(&added, "already_recorded"),
            Some(already_recorded),
            "{added}"
        );
    }
    // A used sequence number does not carry a second document.
    let april = Claim {
        file: "april.csv",
        bytes: APRIL,
        ..march
    };
    let replayed = hex(&feed.sign(&message(book_id, &april)));
    let (code, out, _) = upload(&feed, &april, Some(&replayed));
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("replay refused"), "{out}");

    let listed = ok(&book, &["document", "list", "--json"]);
    assert_eq!(field(&listed, "count"), Some("1"), "{listed}");
    let oid = field(&listed, "oid").expect("the statement's oid");
    let intent = write(
        &dir,
        "rent.json",
        format!(r#"{{"idempotency_key":"connector-rent",{RENT}}}"#).as_bytes(),
    );
    let posted = ok(
        &book,
        &["post", "--intent", &intent, "--evidence", oid, "--json"],
    );
    let entry = field(&posted, "vid").expect("posted entry vid");

    let explained = ok(&book, &["explain", "evidence", entry, "--json"]);
    assert_eq!(field(&explained, "satisfied"), Some("true"), "{explained}");
    assert!(
        explained.contains(
            r#""connector_attestation":{"account":"1000","connector":"fa-import","key_id":""#
        ) && explained.contains("does not prove that the remote system was honest"),
        "{explained}"
    );
    assert!(!explained.contains("self-asserted"), "{explained}");
    let human = ok(&book, &["explain", "evidence", entry]);
    assert!(human.contains("vouched for these bytes"), "{human}");
    let jet = ok(
        &book,
        &["procedure", "run", "jet.self_sourced_evidence", "--json"],
    );
    assert_eq!(field(&jet, "finding_count"), Some("0"), "{jet}");

    // The recipient of a bundle checks the grade without the book.
    let checkpoint = ok(
        &book,
        &["checkpoint", "create", "--grant", "witness", "--json"],
    );
    let public_key = field(&checkpoint, "public_key").expect("public_key");
    let key: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&public_key[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .expect("32-byte key");
    // The statement shows account numbers (redaction contract
    // `statement-account-block`), so a bundle cites it through its redacted
    // view, which the owner derives once.
    ok(&book, &["document", "redact", oid, "--json"]);
    // Both bundles hold only the citing entry. A bundle of the whole prefix
    // carries every journal record, the witness policy's among them, so it
    // names every enrolled party whether asked or not.
    // Unasked, it says what it left out and names no party.
    let quiet = dir.join("quiet.fab");
    let quiet_receipt = dir.join("quiet.receipt");
    let produced = ok(
        &book,
        &[
            "bundle",
            "produce",
            "--entry",
            entry,
            "--out",
            quiet.to_str().unwrap(),
            "--receipt-out",
            quiet_receipt.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        produced.contains("1 cited document(s) carry a connector's signature"),
        "{produced}"
    );
    let quiet = std::fs::read(&quiet)?;
    let names = |bytes: &[u8], party: &str| {
        bytes
            .windows(party.len())
            .any(|window| window == party.as_bytes())
    };
    for party in ["first-national-bank", "second-bank"] {
        assert!(!names(&quiet, party), "{party} was disclosed unasked");
    }
    let report = fa_verify::verify_bundle(&quiet, &[key], Some(&std::fs::read(&quiet_receipt)?))
        .expect("a well-formed bundle");
    assert!(report.verified(), "{:#?}", report.checks);

    let fab = dir.join("march.fab");
    let receipt = dir.join("march.receipt");
    let produced = ok(
        &book,
        &[
            "bundle",
            "produce",
            "--entry",
            entry,
            "--with-connector-proofs",
            "--out",
            fab.to_str().unwrap(),
            "--receipt-out",
            receipt.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(produced.contains(r#""warnings":[]"#), "{produced}");
    let fab = std::fs::read(&fab)?;
    // What the switch's help says it discloses, even for the other bank.
    for party in ["first-national-bank", "second-bank"] {
        assert!(names(&fab, party), "{party} is not in the bundle");
    }
    let report = fa_verify::verify_bundle(&fab, &[key], Some(&std::fs::read(&receipt)?))
        .expect("a well-formed bundle");
    assert!(report.verified(), "{:#?}", report.checks);
    let proofs: Vec<_> = report
        .checks
        .iter()
        .filter(|c| c.check == "connector_provenance")
        .collect();
    assert_eq!(proofs.len(), 1, "{:#?}", report.checks);
    assert!(
        matches!(proofs[0].grade, fa_verify::bundle::Grade::Pass),
        "{:?}",
        proofs[0]
    );
    Ok(())
}

/// The signature a bank made on its own statement travels in a bundle only
/// when asked, and the recipient checks it there without the book: the key
/// was the bank's document signer when the citing entry was recorded, and
/// the signature is over this book and this document (fa-r8zg.22).
#[test]
fn a_bank_signed_statement_is_checked_offline_in_a_bundle() -> std::io::Result<()> {
    use fa_notary::sign::ed25519::SigningKey;
    use fa_verify::bundle::Grade;

    let (dir, book, _token) = book_with_an_enrolled_connector("signer-proof-bundle")?;
    let chart = write(
        &dir,
        "chart.json",
        br#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&book, &["chart", "import", &chart, "--json"]);
    ok(
        &book,
        &["period", "create", "--fiscal-year", "2026", "--json"],
    );
    ok(&book, &["period", "open", "FY2026-P03", "--json"]);
    let info = ok(&book, &["book", "info", "--json"]);
    let book_id = field(&info, "book_id").expect("book_id");
    let book_id = fa_model::Id128(
        (0..16)
            .map(|i| u8::from_str_radix(&book_id[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .expect("16-byte book_id"),
    );
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };

    // The bank signs its statement's commitment with its enrolled key.
    let bank = SigningKey::from_seed(&[0x63; 32]);
    let statement = b"date,memo,amount\n2026-03-15,ACH Deposit,2500.00\n";
    let path = write(&dir, "march.csv", statement);
    let policy = fa_registry::evidence_policy::EvidencePolicy::embedded().unwrap();
    let kind = policy.kind_by_name("BankStatement").unwrap().tag;
    let commit = fa_journal::evidence::doc_commit(kind, statement);
    let signature = bank.sign(&fa::document_signature_message(book_id, &commit));
    let signer = format!("{}@first-national-bank", hex(&bank.public_key()));
    let added = ok(
        &book,
        &[
            "document",
            "add",
            &path,
            "--kind",
            "BankStatement",
            "--mime",
            "text/csv",
            "--signer-key",
            &signer,
            "--signature",
            &hex(&signature),
            "--json",
        ],
    );
    assert_eq!(field(&added, "grade"), Some("ThirdPartySigned"), "{added}");
    let listed = ok(&book, &["document", "list", "--json"]);
    let oid = field(&listed, "oid").expect("the statement's oid");
    let intent = write(
        &dir,
        "rent.json",
        format!(r#"{{"idempotency_key":"signed-rent",{RENT}}}"#).as_bytes(),
    );
    ok(
        &book,
        &["post", "--intent", &intent, "--evidence", oid, "--json"],
    );
    let checkpoint = ok(
        &book,
        &["checkpoint", "create", "--grant", "witness", "--json"],
    );
    let public_key = field(&checkpoint, "public_key").expect("public_key");
    let key: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&public_key[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .expect("32-byte key");
    // A statement is cited through its redacted view (redaction contract
    // `statement-account-block`), which the owner derives once.
    ok(&book, &["document", "redact", oid, "--json"]);
    let produce = |name: &str, extra: &[&str]| -> std::io::Result<(String, Vec<u8>, Vec<u8>)> {
        let fab = dir.join(format!("{name}.fab"));
        let receipt = dir.join(format!("{name}.receipt"));
        let mut args = vec![
            "bundle",
            "produce",
            "--out",
            fab.to_str().unwrap(),
            "--receipt-out",
            receipt.to_str().unwrap(),
            "--json",
        ];
        args.extend_from_slice(extra);
        let produced = ok(&book, &args);
        Ok((produced, std::fs::read(&fab)?, std::fs::read(&receipt)?))
    };
    let carries = |bytes: &[u8]| bytes.windows(64).position(|w| w == &signature[..]);

    // Unasked, the bundle leaves the signature out and says so.
    let (produced, quiet, quiet_receipt) = produce("quiet", &[])?;
    assert!(
        produced.contains("1 cited document(s) carry a document signer's signature"),
        "{produced}"
    );
    assert_eq!(carries(&quiet), None);
    let report = fa_verify::verify_bundle(&quiet, &[key], Some(&quiet_receipt))
        .expect("a well-formed bundle");
    assert!(report.verified(), "{:#?}", report.checks);
    assert!(
        report.checks.iter().all(|c| c.check != "signer_provenance"),
        "{:#?}",
        report.checks
    );

    // Asked, it carries the signature (format 1.5) and the recipient checks it.
    let (produced, signed, receipt) = produce("signed", &["--with-signer-proofs"])?;
    assert!(produced.contains(r#""warnings":[]"#), "{produced}");
    let at = carries(&signed).expect("the bundle carries the bank's signature");
    let report =
        fa_verify::verify_bundle(&signed, &[key], Some(&receipt)).expect("a well-formed bundle");
    assert!(report.verified(), "{:#?}", report.checks);
    assert_eq!(report.summary.format, (1, 5), "{:#?}", report.summary);
    let proofs: Vec<_> = report
        .checks
        .iter()
        .filter(|c| c.check == "signer_provenance")
        .collect();
    assert_eq!(proofs.len(), 1, "{:#?}", report.checks);
    assert!(matches!(proofs[0].grade, Grade::Pass), "{:?}", proofs[0]);

    // One changed bit of the signature fails that check, and only that one.
    let mut forged = signed.clone();
    forged[at] ^= 0x01;
    let report = fa_verify::verify_bundle(&forged, &[key], None).expect("a well-formed bundle");
    let failed: Vec<&str> = report
        .checks
        .iter()
        .filter(|c| matches!(c.grade, Grade::Fail(_)))
        .map(|c| c.check)
        .collect();
    assert_eq!(failed, ["signer_provenance"], "{:#?}", report.checks);
    Ok(())
}

/// A book whose witness policy in force enrols the bank feed's connector key
/// (seed 0x61…) and the bank's own document-signer key (seed 0x63…), and an
/// agent token in `dir`: (dir, book, token path).
fn book_with_an_enrolled_connector(name: &str) -> std::io::Result<(PathBuf, PathBuf, String)> {
    use fa_notary::sign::ed25519::SigningKey;

    let dir = tmp(name)?;
    let book = dir.join("book");
    ok(
        &book,
        &["book", "create", "--name", "Connected Co", "--json"],
    );
    let token = dir.join("agent.token").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "agent-bot",
            "--profile",
            "agent",
            "--op",
            "post",
            "--op",
            "read",
            "--grant",
            "issue_capability",
            "--grant",
            "post",
            "--grant",
            "read",
            "--out",
            &token,
            "--json",
        ],
    );
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let feed = format!(
        "{}:bank-feed|purposes=connector|connector=fa-import|kinds=BankStatement|party=first-national-bank|accounts=1000",
        hex(&SigningKey::from_seed(&[0x61; 32]).public_key())
    );
    let bank = format!(
        "{}:bank|purposes=document_signer|kinds=BankStatement|party=first-national-bank",
        hex(&SigningKey::from_seed(&[0x63; 32]).public_key())
    );
    let plan = dir.join("policy.plan").display().to_string();
    let planned = ok(
        &book,
        &[
            "checkpoint",
            "policy-set",
            "--witness",
            &feed,
            "--witness",
            &bank,
            "--quorum",
            "0",
            "--reason",
            "enrol the bank feed",
            "--dry-run",
            "--plan-out",
            &plan,
            "--grant",
            "rule_change",
            "--as",
            "operator",
            "--json",
        ],
    );
    let proposal = field(&planned, "proposal_digest").expect("proposal_digest");
    let approvals: Vec<String> = ["controller", "auditor"]
        .into_iter()
        .map(|who| {
            let approved = ok(
                &book,
                &[
                    "approve",
                    "--proposal",
                    proposal,
                    "--as",
                    who,
                    "--sign-key",
                    &signing_key(&book, who),
                    "--json",
                ],
            );
            field(&approved, "approval_vid")
                .expect("approval_vid")
                .to_string()
        })
        .collect();
    ok(
        &book,
        &[
            "checkpoint",
            "policy-set",
            "--plan",
            &plan,
            "--approval",
            &approvals[0],
            "--approval",
            &approvals[1],
            "--grant",
            "rule_change",
            "--as",
            "operator",
            "--json",
        ],
    );
    Ok((dir, book, token))
}

/// `fa doctor`'s `connector_keys` check, as `{"name":…,"status":…,"detail":…`.
/// The `connector_keys` check of `fa doctor --json`, as its status and detail;
/// `None` when the report has no such check.
fn connector_keys_check(out: &str) -> Option<(String, String)> {
    let line = out
        .lines()
        .find_map(|line| fa_cli::json::parse(line.trim()).ok())?;
    let checks = line
        .get("data")
        .and_then(|data| data.get("checks"))
        .and_then(fa_cli::json::Json::as_arr)?;
    let check = checks.iter().find(|check| {
        check.get("name").and_then(fa_cli::json::Json::as_str) == Some("connector_keys")
    })?;
    let text = |key: &str| {
        check
            .get(key)
            .and_then(fa_cli::json::Json::as_str)
            .unwrap_or_default()
            .to_string()
    };
    Some((text("status"), text("detail")))
}

/// fa-unfy: the bank feed's private key sits in the folder of the agent's
/// token, so the agent could sign the feed's statements. `fa doctor` warns,
/// names the file and the connector, and never prints the seed. The bank's
/// own document-signer key beside it is not a connector key and is not named.
#[test]
fn doctor_flags_a_connector_key_beside_the_agent_token() -> std::io::Result<()> {
    let (dir, book, token) = book_with_an_enrolled_connector("doctor-connector-beside")?;
    let feed_seed = "61".repeat(32);
    let bank_seed = "63".repeat(32);
    write(&dir, "bank-feed.key", format!("{feed_seed}\n").as_bytes());
    write(&dir, "bank.key", format!("{bank_seed}\n").as_bytes());

    let (_, out, err) = fa(&book, &["--token", &token, "doctor", "--json"]);
    let (status, detail) = connector_keys_check(&out).unwrap_or_else(|| panic!("{out}\n{err}"));
    assert_eq!(status, "warn", "{detail}");
    assert!(
        detail.contains("bank-feed.key holds the private key of connector fa-import (key "),
        "{detail}"
    );
    assert!(!detail.contains("bank.key holds"), "{detail}");
    assert!(detail.contains("agent.token"), "{detail}");
    // Robot mode carries the warning in the envelope's `warnings`, not on stderr.
    let envelope = out
        .lines()
        .find_map(|line| fa_cli::json::parse(line.trim()).ok())
        .unwrap_or_else(|| panic!("{out}\n{err}"));
    let warnings = envelope
        .get("warnings")
        .and_then(fa_cli::json::Json::as_arr)
        .unwrap_or_default();
    assert!(
        warnings
            .iter()
            .filter_map(fa_cli::json::Json::as_str)
            .any(|warning| warning.starts_with("connector_keys: ")),
        "{out}"
    );
    for seed in [&feed_seed, &bank_seed] {
        assert!(
            !out.contains(seed.as_str()) && !err.contains(seed.as_str()),
            "{out}\n{err}"
        );
    }

    // Named by its bare file name from its own folder, the token is found
    // too: fa resolves the token's path before the check lists its folder.
    let (_, out, err) = fa_in_dir(&book, &dir, &["--token", "agent.token", "doctor", "--json"]);
    let (status, detail) = connector_keys_check(&out).unwrap_or_else(|| panic!("{out}\n{err}"));
    assert_eq!(status, "warn", "{detail}");
    assert!(
        detail.contains("bank-feed.key holds the private key of connector fa-import (key "),
        "{detail}"
    );
    Ok(())
}

/// fa-unfy: the same key kept in a folder of its own passes, and a session
/// without a token (the book's owner) has no such check: no token, no folder
/// to look in.
#[test]
fn doctor_passes_when_the_connector_key_is_kept_elsewhere() -> std::io::Result<()> {
    let (dir, book, token) = book_with_an_enrolled_connector("doctor-connector-elsewhere")?;
    let connector = dir.join("connector");
    std::fs::create_dir(&connector)?;
    write(
        &connector,
        "bank-feed.key",
        format!("{}\n", "61".repeat(32)).as_bytes(),
    );

    let (_, out, err) = fa(&book, &["--token", &token, "doctor", "--json"]);
    let (status, detail) = connector_keys_check(&out).unwrap_or_else(|| panic!("{out}\n{err}"));
    assert_eq!(status, "ok", "{detail}");
    assert!(
        detail.contains("1 enrolled connector key(s), none stored beside the token "),
        "{detail}"
    );
    assert!(!err.contains("connector_keys"), "{err}");

    let (_, owner, _) = fa(&book, &["doctor", "--json"]);
    assert!(connector_keys_check(&owner).is_none(), "{owner}");
    Ok(())
}
