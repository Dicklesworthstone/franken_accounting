//! CLI integration tests for Canon rules, REA events, draft promotion,
//! token sessions, consolidation, GQL query profile, search/diff, roles,
//! and automatic rule derivation (split from `tests/cli.rs`, fa-r8zg.5).
#![forbid(unsafe_code)]

#[path = "cli_rules_query/audit_scope.rs"]
mod audit_scope;
mod cli_support;
use cli_support::*;

fn book_head(book: &fa::Book) -> fgdb_types::CommitSeq {
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    book.head(&read_cap).unwrap().unwrap()
}

/// fa-c34: `fa rule check` compiles a Canon rule against the book's units
/// and proves it balances in every unit; `fa rule eval` derives its legs
/// from a recorded event and writes nothing. An unbalanced rule, a rule for
/// another event kind, a missing or undeclared input and an unknown event
/// are refused.
#[test]
fn a_canon_rule_is_checked_against_the_book_and_derives_legs_from_a_recorded_event()
-> std::io::Result<()> {
    let (book, ev, dir) = envelope_book("canon-rule")?;
    let run = |args: &[&str]| fa(Some(&book), args);
    let (code, out, err) = run(&[
        "event",
        "record",
        "--code",
        "EV-7",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-03-12",
        "--evidence",
        &ev,
        "--resource",
        "net:100.50 USD",
        "--json",
    ]);
    assert_eq!(code, 0, "{out}{err}");
    let rule = write(
        &dir,
        "sale.rule",
        r#"rule sale_with_tax v1 for event Sale {
  inputs { as_of: date }
  let net = event.resource("net", "USD")
  let tax = net * 7 / 100 round HalfEven   # 7.035 is a tie: HalfEven gives 7.04
  debit  "1000" net + tax dims { cost_center = "CC1" }
  credit "6000" net
  credit "2300" tax
  effective as_of
}"#,
    );
    let strs = |j: &Json, key: &str| -> Vec<String> {
        arr(j, key)
            .iter()
            .map(|v| v.as_str().unwrap_or_default().to_string())
            .collect()
    };

    let (code, out, _) = run(&["rule", "check", &rule, "--json"]);
    assert_eq!(code, 0, "{out}");
    let checked = doc(&out);
    assert!(out.contains("\"event\":\"rule_checked\""), "{out}");
    assert_eq!(text(&checked, "rule"), "sale_with_tax");
    assert_eq!(text(&checked, "event_kind"), "sale");
    assert_eq!(text(&checked, "authority"), "legacy_unbounded");
    assert_eq!(checked.get("authority_grants"), Some(&Json::Null));
    let digest = text(&checked, "ir_digest").to_string();
    assert_eq!(digest.len(), 64, "{out}");
    assert_eq!(strs(&checked, "accounts"), ["1000", "2300", "6000"]);
    assert_eq!(strs(&checked, "laws"), ["HalfEven"]);
    assert_eq!(strs(&checked, "inputs"), ["as_of: date"]);
    assert_eq!(strs(&checked, "resources"), ["net:USD"]);
    assert_eq!(strs(&checked, "dimensions"), ["cost_center=CC1"]);

    let (_, before, _) = run(&["tb", "--period", "FY2026-P03", "--json"]);
    let (code, out, _) = run(&[
        "rule",
        "eval",
        &rule,
        "--event",
        "EV-7",
        "--input",
        "as_of=2026-03-31",
        "--json",
    ]);
    assert_eq!(code, 0, "{out}");
    let derived = doc(&out);
    assert_eq!(text(&derived, "ir_digest"), digest);
    assert_eq!(text(&derived, "event_code"), "EV-7");
    assert_eq!(text(&derived, "effective"), "2026-03-31");
    let legs: Vec<(String, String, String, Vec<String>)> = arr(&derived, "legs")
        .iter()
        .map(|leg| {
            (
                text(leg, "side").to_string(),
                text(leg, "account").to_string(),
                text(leg, "amount").to_string(),
                strs(leg, "dimensions"),
            )
        })
        .collect();
    let leg = |side: &str, account: &str, amount: &str, dims: &[&str]| {
        (
            side.to_string(),
            account.to_string(),
            amount.to_string(),
            dims.iter().map(|d| (*d).to_string()).collect::<Vec<_>>(),
        )
    };
    assert_eq!(
        legs,
        [
            leg("debit", "1000", "107.54 USD", &["cost_center=CC1"]),
            leg("credit", "6000", "100.50 USD", &[]),
            leg("credit", "2300", "7.04 USD", &[]),
        ],
        "{out}"
    );
    // Evaluation posts nothing: the trial balance is unchanged.
    let (_, after, _) = run(&["tb", "--period", "FY2026-P03", "--json"]);
    assert_eq!(arr(&doc(&after), "rows"), arr(&doc(&before), "rows"));

    // Refusals: each names its law or the usage that fixes it.
    let unbalanced = write(
        &dir,
        "unbalanced.rule",
        r#"rule short v1 for event Sale {
  let net = event.resource("net", "USD")
  debit "1000" net + net * 7 / 100 round HalfEven
  credit "6000" net
}"#,
    );
    let (code, out, _) = run(&["rule", "check", &unbalanced, "--json"]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-196")),
        "{out}"
    );
    assert!(out.contains("does not balance in USD"), "{out}");
    let purchase = write(
        &dir,
        "purchase.rule",
        r#"rule bill v1 for event Purchase { debit "6000" "1.00 USD" credit "1000" "1.00 USD" }"#,
    );
    let (code, out, _) = run(&["rule", "eval", &purchase, "--event", "EV-7", "--json"]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-196")),
        "{out}"
    );
    assert!(out.contains("purchase events"), "{out}");
    for args in [
        vec!["rule", "eval", rule.as_str(), "--event", "EV-7"],
        vec![
            "rule",
            "eval",
            rule.as_str(),
            "--event",
            "EV-7",
            "--input",
            "as_of=2026-03-31",
            "--input",
            "today=2026-03-31",
        ],
        vec![
            "rule",
            "eval",
            rule.as_str(),
            "--event",
            "EV-404",
            "--input",
            "as_of=2026-03-31",
        ],
        vec!["rule", "lint", rule.as_str()],
    ] {
        let mut argv = args.clone();
        argv.push("--json");
        let (code, out, _) = run(&argv);
        assert_eq!(code, 2, "{args:?}: {out}");
    }
    Ok(())
}

#[test]
fn declared_rule_authority_is_visible_and_refuses_outputs_above_its_ceiling() -> std::io::Result<()>
{
    let (book, ev, dir) = envelope_book("canon-authority")?;
    let run = |args: &[&str]| fa(Some(&book), args);
    for (event, amount) in [("AT-LIMIT", "40.00 USD"), ("OVER-LIMIT", "40.01 USD")] {
        let resource = format!("net:{amount}");
        let (code, out, err) = run(&[
            "event",
            "record",
            "--code",
            event,
            "--kind",
            "sale",
            "--occurred-on",
            "2026-03-12",
            "--evidence",
            &ev,
            "--resource",
            &resource,
            "--json",
        ]);
        assert_eq!(code, 0, "{out}{err}");
    }
    let source = r#"rule bounded_sale v1 for event Sale {
  authority {
    debit "1000" upto "40.00 USD"
    credit "6000" upto "40.00 USD"
  }
  let net = event.resource("net", "USD")
  debit "1000" net
  credit "6000" net / 4 round HalfEven
  credit "6000" net - net / 4 round HalfEven
}"#;
    let rule = write(&dir, "bounded.rule", source);
    let (code, out, _) = run(&["rule", "check", &rule, "--json"]);
    assert_eq!(code, 0, "{out}");
    let checked = doc(&out);
    assert_eq!(text(&checked, "authority"), "declared");
    let grants = arr(&checked, "authority_grants");
    assert_eq!(grants.len(), 2, "{out}");
    for grant in grants {
        assert_eq!(text(grant, "ceiling"), "40.00 USD");
        assert!(arr(grant, "dimensions").is_empty());
        assert!(matches!(
            (text(grant, "side"), text(grant, "account")),
            ("debit", "1000") | ("credit", "6000")
        ));
    }
    let digest = text(&checked, "ir_digest").to_string();
    let (code, out, _) = run(&["rule", "propose", &rule, "--json"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(text(&doc(&out), "authority"), "declared");
    let (code, out, _) = run(&["rule", "show", &digest, "--json"]);
    assert_eq!(code, 0, "{out}");
    let shown = doc(&out);
    assert_eq!(text(&shown, "source"), source);
    assert_eq!(arr(&shown, "authority_grants"), grants);
    let (_, before, _) = run(&["tb", "--period", "FY2026-P03", "--json"]);
    for selector in [vec![rule.as_str()], vec!["--rule", digest.as_str()]] {
        let mut args = vec!["rule", "eval"];
        args.extend(selector);
        args.extend(["--event", "AT-LIMIT", "--json"]);
        let (code, out, _) = run(&args);
        assert_eq!(code, 0, "{out}");
        assert_eq!(text(&doc(&out), "authority"), "declared");
        assert_eq!(arr(&doc(&out), "legs").len(), 3);
        let event_index = args.len() - 2;
        args[event_index] = "OVER-LIMIT";
        let (code, out, _) = run(&args);
        assert_eq!(
            (code, field(&out, "refusal_id")),
            (3, Some("FA-REF-196")),
            "{out}"
        );
        assert!(out.contains("authority"), "{out}");
    }
    let (_, after, _) = run(&["tb", "--period", "FY2026-P03", "--json"]);
    assert_eq!(arr(&doc(&after), "rows"), arr(&doc(&before), "rows"));
    assert_eq!(
        robot_line(&after).get("coordinate"),
        robot_line(&before).get("coordinate")
    );
    Ok(())
}

/// fa-c34: `fa rule propose` journals a rule version addressed by its IR
/// digest under rule_change; the same IR again writes nothing whatever its
/// key; `fa rule list|show` read the versions and `fa rule eval --rule`
/// evaluates the journaled version exactly as its source file evaluates. A
/// refused source journals nothing, and proposing needs rule_change.
#[test]
fn a_rule_version_is_journaled_by_its_content_and_evaluates_from_the_journal() -> std::io::Result<()>
{
    let (book, ev, dir) = envelope_book("canon-propose")?;
    let run = |args: &[&str]| fa(Some(&book), args);
    let (code, out, err) = run(&[
        "event",
        "record",
        "--code",
        "EV-8",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-03-12",
        "--evidence",
        &ev,
        "--resource",
        "net:40.00 USD",
        "--json",
    ]);
    assert_eq!(code, 0, "{out}{err}");
    let source = r#"rule fee_split v2 for event Sale {
  let net = event.resource("net", "USD")
  debit "1000" net
  credit "6000" net / 4 round HalfEven
  credit "6000" net - net / 4 round HalfEven
}"#;
    let rule = write(&dir, "split.rule", source);
    let head = |out: &str| -> i128 {
        let envelope = robot_line(out);
        let coordinate = envelope.get("coordinate").expect("book coordinate");
        int(coordinate, "known_at").expect("coordinate known_at")
    };

    let (code, out, _) = run(&["rule", "propose", &rule, "--json"]);
    assert_eq!(code, 0, "{out}");
    let proposed = doc(&out);
    assert!(out.contains("\"event\":\"rule_proposed\""), "{out}");
    assert_eq!(proposed.get("already_recorded"), Some(&Json::Bool(false)));
    let digest = text(&proposed, "ir_digest").to_string();
    let (_, checked, _) = run(&["rule", "check", &rule, "--json"]);
    assert_eq!(
        text(&doc(&checked), "ir_digest"),
        digest,
        "check and propose agree"
    );
    let (_, tb_after_propose, _) = run(&["tb", "--period", "FY2026-P03", "--json"]);

    // The same text again is a retry of its default key; the same IR under
    // another key (reformatted source) is the same version: nothing written.
    let (code, out, _) = run(&["rule", "propose", &rule, "--json"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(doc(&out).get("already_recorded"), Some(&Json::Bool(true)));
    let reflowed = write(&dir, "reflowed.rule", &source.replace('\n', " "));
    let (code, out, _) = run(&["rule", "propose", &reflowed, "--key", "other", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(doc(&out).get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(text(&doc(&out), "ir_digest"), digest);
    assert_eq!(doc(&out).get("control_entry"), Some(&Json::Null), "{out}");

    let (code, out, _) = run(&["rule", "list", "--json"]);
    assert_eq!(code, 0, "{out}");
    let listed = doc(&out);
    assert_eq!(int(&listed, "count"), Some(1), "{out}");
    let row = &arr(&listed, "versions")[0];
    assert_eq!(
        (
            text(row, "rule"),
            int(row, "version"),
            text(row, "ir_digest")
        ),
        ("fee_split", Some(2), digest.as_str())
    );
    let (code, out, _) = run(&["rule", "show", &digest, "--json"]);
    assert_eq!(code, 0, "{out}");
    let shown = doc(&out);
    assert_eq!(text(&shown, "source"), source);
    assert_eq!(
        arr(&shown, "laws")
            .iter()
            .filter_map(Json::as_str)
            .collect::<Vec<_>>(),
        ["HalfEven"]
    );

    // From the journal or from the file: the same derivation.
    let (code, from_file, _) = run(&["rule", "eval", &rule, "--event", "EV-8", "--json"]);
    assert_eq!(code, 0, "{from_file}");
    let (code, from_journal, _) = run(&[
        "rule", "eval", "--rule", &digest, "--event", "EV-8", "--json",
    ]);
    assert_eq!(code, 0, "{from_journal}");
    assert_eq!(
        arr(&doc(&from_journal), "legs"),
        arr(&doc(&from_file), "legs")
    );
    assert_eq!(arr(&doc(&from_journal), "legs").len(), 3);

    // Proposing posts nothing.
    let (_, tb_now, _) = run(&["tb", "--period", "FY2026-P03", "--json"]);
    assert_eq!(
        arr(&doc(&tb_now), "rows"),
        arr(&doc(&tb_after_propose), "rows")
    );

    // A refused source journals nothing.
    let (_, before, _) = run(&["rule", "list", "--json"]);
    let bad = write(
        &dir,
        "bad.rule",
        r#"rule bad v1 for event Sale { debit "1000" "1.00 USD" credit "6000" "2.00 USD" }"#,
    );
    let (code, out, _) = run(&["rule", "propose", &bad, "--json"]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-196")),
        "{out}"
    );
    let (_, after, _) = run(&["rule", "list", "--json"]);
    assert_eq!(
        head(&after),
        head(&before),
        "a refused proposal writes nothing"
    );

    // Unknown and malformed addresses are usage errors.
    for args in [
        vec!["rule", "show", "00"],
        vec![
            "rule",
            "show",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ],
        vec![
            "rule",
            "eval",
            "--rule",
            digest.as_str(),
            rule.as_str(),
            "--event",
            "EV-8",
        ],
    ] {
        let mut argv = args.clone();
        argv.push("--json");
        let (code, out, _) = run(&argv);
        assert_eq!(code, 2, "{args:?}: {out}");
    }
    Ok(())
}

/// fa-c34: `fa rule activate` plans binding a proposed version's rule name
/// to it from a date, writing nothing; two independent Human approvers
/// approve its proposal; the commit journals the PolicyControl and the
/// name's binding, which `fa rule list` reports. The planner's own approval,
/// one approval alone and the version already in force are refused. Another
/// version from the same date or an earlier one is planned, and its plan names
/// the activation it takes back (fa-w0nf).
#[test]
fn a_rule_version_is_activated_from_a_date_under_dual_control() -> std::io::Result<()> {
    let (book, _ev, dir) = envelope_book("canon-activate")?;
    let run = |args: &[&str]| fa(Some(&book), args);
    let head = |out: &str| -> i128 {
        let envelope = robot_line(out);
        let coordinate = envelope.get("coordinate").expect("book coordinate");
        int(coordinate, "known_at").expect("coordinate known_at")
    };
    let propose = |name: &str, text: &str| -> String {
        let file = write(&dir, name, text);
        let (code, out, _) = run(&["rule", "propose", &file, "--json"]);
        assert_eq!(code, 0, "{out}");
        text_of(&out, "ir_digest")
    };
    let v1 = propose(
        "fee1.rule",
        r#"rule fee v1 for event Sale { debit "1000" "1.00 USD" credit "6000" "1.00 USD" }"#,
    );
    let v2 = propose(
        "fee2.rule",
        r#"rule fee v2 for event Sale { debit "1000" "2.00 USD" credit "6000" "2.00 USD" }"#,
    );
    let plan_for = |digest: &str, from: &str| -> (i32, String) {
        let (code, out, _) = run(&[
            "rule",
            "activate",
            digest,
            "--from",
            from,
            "--dry-run",
            "--json",
        ]);
        (code, out)
    };
    // Keys first, so the head below counts the approvals alone.
    for who in ["operator", "controller-a", "controller-b"] {
        signing_key(&book, who);
    }
    let (_, before, _) = run(&["rule", "list", "--json"]);
    let (code, out) = plan_for(v1.as_str(), "2026-04-01");
    assert_eq!(code, 0, "{out}");
    let planned = doc(&out);
    assert_eq!(text(&planned, "rule"), "fee");
    assert_eq!(text(&planned, "effective_from"), "2026-04-01");
    let proposal = text(&planned, "proposal_digest").to_string();
    let plan = write(&dir, "fee1.plan", text(&planned, "bytes"));
    let (_, after_plan, _) = run(&["rule", "list", "--json"]);
    assert_eq!(head(&after_plan), head(&before), "planning writes nothing");
    assert!(arr(&doc(&after_plan), "bindings").is_empty());

    let approve = |who: Option<&str>, digest: &str| -> String {
        let key = signing_key(&book, who.unwrap_or("operator"));
        let mut argv = vec!["approve", "--proposal", digest, "--sign-key", &key];
        if let Some(who) = who {
            argv.extend(["--as", who]);
        }
        argv.push("--json");
        let (code, out, _) = run(&argv);
        assert_eq!(code, 0, "{out}");
        text_of(&out, "approval_vid")
    };
    let own = approve(None, proposal.as_str());
    let a = approve(Some("controller-a"), proposal.as_str());
    let b = approve(Some("controller-b"), proposal.as_str());
    // Each approval is a journaled record of its own.
    let (_, approved, _) = run(&["rule", "list", "--json"]);
    assert_eq!(head(&approved), head(&after_plan) + 3, "three approvals");
    let commit = |plan: &str, approvals: &[&str]| -> (i32, String) {
        let mut argv = vec!["rule", "activate", "--plan", plan];
        for approval in approvals {
            argv.extend(["--approval", approval]);
        }
        argv.push("--json");
        let (code, out, _) = run(&argv);
        (code, out)
    };
    // The planner's own approval and one approval alone are refused.
    let (code, out) = commit(plan.as_str(), &[own.as_str(), a.as_str()]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (7, Some("FA-REF-008")),
        "{out}"
    );
    let (code, out) = commit(plan.as_str(), &[a.as_str()]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (7, Some("FA-REF-012")),
        "{out}"
    );
    let (_, unchanged, _) = run(&["rule", "list", "--json"]);
    assert_eq!(head(&unchanged), head(&approved), "refusals write nothing");

    // Two independent approvers: the activation commits, and a retry of the
    // same plan returns it.
    let (code, out) = commit(plan.as_str(), &[a.as_str(), b.as_str()]);
    assert_eq!(code, 0, "{out}");
    let activated = doc(&out);
    assert!(out.contains("\"event\":\"rule_activated\""), "{out}");
    assert_eq!(int(&activated, "approvals"), Some(2));
    assert_eq!(activated.get("already_recorded"), Some(&Json::Bool(false)));
    let (code, out) = commit(plan.as_str(), &[a.as_str(), b.as_str()]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(doc(&out).get("already_recorded"), Some(&Json::Bool(true)));
    let (_, listed, _) = run(&["rule", "list", "--json"]);
    let bindings = arr(&doc(&listed), "bindings").to_vec();
    assert_eq!(bindings.len(), 1, "{listed}");
    assert_eq!(
        (
            text(&bindings[0], "rule"),
            text(&bindings[0], "effective_from"),
            text(&bindings[0], "ir_digest")
        ),
        ("fee", "2026-04-01", v1.as_str())
    );

    // The same version again, while it is in force, changes nothing.
    for from in ["2026-04-01", "2026-05-01"] {
        let (code, out) = plan_for(v1.as_str(), from);
        assert_eq!(
            (code, field(&out, "refusal_id")),
            (3, Some("FA-REF-196")),
            "from {from}: {out}"
        );
        assert!(
            out.contains("already in force at this version from 2026-04-01"),
            "from {from}: {out}"
        );
    }
    // Another version plans from any date. At or before the first one's date it
    // takes that activation back; after it, the activation is only cut short.
    for (from, displaces) in [("2026-03-01", 1), ("2026-04-01", 1), ("2026-05-01", 0)] {
        let (code, out) = plan_for(v2.as_str(), from);
        assert_eq!(code, 0, "from {from}: {out}");
        let planned = doc(&out);
        let displaced = arr(&planned, "displaces");
        assert_eq!(displaced.len(), displaces, "from {from}: {out}");
        for binding in displaced {
            assert_eq!(
                (text(binding, "effective_from"), text(binding, "ir_digest")),
                ("2026-04-01", v1.as_str())
            );
        }
    }
    // An unknown version is a usage error.
    let (code, out) = plan_for("0".repeat(64).as_str(), "2026-06-01");
    assert_eq!(code, 2, "{out}");
    Ok(())
}

/// fa-r8zg.37: a rule leaves force under the same two approvals it entered
/// with. The plan lists the recorded events that would lose their rule. From
/// the withdrawal date `fa rule derive` refuses, naming the rule, the date
/// and the reason, and entries already posted stay. The version can return,
/// and `--until` ends it without a withdrawal.
#[test]
fn a_withdrawn_rule_stops_deriving_and_the_refusal_names_it() -> std::io::Result<()> {
    let (book, ev, dir) = envelope_book("canon-withdraw")?;
    let run = |args: &[&str]| fa(Some(&book), args);
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = run(args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let refused = |args: &[&str], expected: (i32, &str), needles: &[&str]| {
        let (code, out, err) = run(args);
        assert_eq!(
            (code, field(&out, "refusal_id")),
            (expected.0, Some(expected.1)),
            "{args:?}\n{out}\n{err}"
        );
        for needle in needles {
            assert!(out.contains(needle), "{needle}: {out}");
        }
    };
    let head = || -> i128 {
        let envelope = robot_line(&ok(&["rule", "list", "--json"]));
        let coordinate = envelope.get("coordinate").expect("book coordinate");
        int(coordinate, "known_at").expect("coordinate known_at")
    };
    let approve = |who: &str, proposal: &str| -> String {
        let key = signing_key(&book, who);
        text_of(
            &ok(&[
                "approve",
                "--proposal",
                proposal,
                "--as",
                who,
                "--sign-key",
                &key,
                "--json",
            ]),
            "approval_vid",
        )
    };
    // `rule <argv> --dry-run --plan-out`: the plan, and the file it saved. A
    // file that exists is not overwritten, and without --dry-run there is no
    // plan to save.
    let plan = |file: &str, argv: &[&str]| -> (Json, String) {
        let path = dir.join(file).display().to_string();
        let mut line = vec!["rule"];
        line.extend(argv);
        line.extend(["--plan-out", &path, "--json"]);
        let (code, out, err) = run(&line);
        assert_eq!(code, 2, "{line:?}\n{out}\n{err}");
        assert!(!Path::new(&path).exists(), "{path}");
        line.push("--dry-run");
        let planned = doc(&ok(&line));
        let saved = std::fs::read(&path).unwrap();
        assert_eq!(fa_journal::evidence::hex(&saved), text(&planned, "bytes"));
        assert_eq!(run(&line).0, 2, "{path} was overwritten");
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        (planned, path)
    };
    let commit_line = |mode: &str, path: &str, approvals: &[&str]| -> Vec<String> {
        let mut line = vec!["rule", mode, "--plan", path];
        for approval in approvals {
            line.extend(["--approval", approval]);
        }
        line.push("--json");
        line.into_iter().map(str::to_string).collect()
    };
    let commit = |mode: &str, path: &str, approvals: &[&str]| -> Json {
        let line = commit_line(mode, path, approvals);
        doc(&ok(&line.iter().map(String::as_str).collect::<Vec<_>>()))
    };
    let activate = |file: &str, argv: &[&str]| {
        let (planned, path) = plan(file, argv);
        let proposal = text(&planned, "proposal_digest");
        let (a, b) = (
            approve("controller-a", proposal),
            approve("controller-b", proposal),
        );
        commit("activate", &path, &[&a, &b]);
    };
    for (code, day) in [
        ("EV-1", "2026-03-12"),
        ("EV-2", "2026-03-25"),
        ("EV-3", "2026-03-29"),
        ("EV-4", "2026-03-31"),
    ] {
        ok(&[
            "event",
            "record",
            "--code",
            code,
            "--kind",
            "sale",
            "--occurred-on",
            day,
            "--evidence",
            &ev,
            "--resource",
            "net:40.00 USD",
            "--json",
        ]);
    }
    let source = write(
        &dir,
        "sale.rule",
        r#"rule sale v1 for event Sale {
  let net = event.resource("net", "USD")
  debit "1000" net
  credit "6000" net
}"#,
    );
    let digest = text_of(&ok(&["rule", "propose", &source, "--json"]), "ir_digest");
    let withdraw = [
        "withdraw",
        "sale",
        "--from",
        "2026-03-20",
        "--reason",
        "tax rate repealed",
    ];
    let mut early = vec!["rule"];
    early.extend(withdraw);
    early.extend(["--dry-run", "--json"]);
    refused(&early, (3, "FA-REF-196"), &["never been activated"]);
    activate("sale.plan", &["activate", &digest, "--from", "2026-03-01"]);
    let entry = |code: &str| -> (String, bool) {
        let out = doc(&ok(&["rule", "derive", "--event", code, "--json"]));
        let derived = &arr(&out, "derived")[0];
        (
            text(derived, "vid").to_string(),
            derived.get("already_recorded") == Some(&Json::Bool(true)),
        )
    };
    let (posted, retried) = entry("EV-1");
    assert!(!retried);

    // Each mode's options stay with it, and nothing is written on the way.
    let before = head();
    for (argv, needle) in [
        (
            vec![
                "rule",
                "withdraw",
                "sale",
                "--from",
                "2026-03-20",
                "--dry-run",
            ],
            "--reason is required",
        ),
        (
            vec!["rule", "withdraw", "sale", "--reason", "x", "--dry-run"],
            "needs --from",
        ),
        (
            vec![
                "rule",
                "withdraw",
                "sale",
                "--from",
                "2026-03-20",
                "--reason",
                "x",
                "--until",
                "2026-03-30",
                "--dry-run",
            ],
            "--until is not a flag of `fa rule withdraw`; it belongs to rule activate",
        ),
        (
            vec![
                "rule",
                "activate",
                &digest,
                "--from",
                "2026-03-20",
                "--reason",
                "x",
                "--dry-run",
            ],
            "--reason is not a flag of `fa rule activate`; it belongs to rule withdraw",
        ),
        (vec!["rule", "withdraw", "sale"], "--dry-run"),
    ] {
        let mut argv = argv;
        argv.push("--json");
        let (code, out, err) = run(&argv);
        assert_eq!(code, 2, "{argv:?}\n{out}\n{err}");
        assert!(out.contains(needle), "{needle}: {out}");
    }
    // A withdrawal cannot take back an activation that has derived an entry:
    // it names the entry and the first date it can take effect from.
    refused(
        &[
            "rule",
            "withdraw",
            "sale",
            "--from",
            "2026-03-01",
            "--reason",
            "x",
            "--dry-run",
            "--json",
        ],
        (3, "FA-REF-196"),
        &[posted.as_str(), "can take effect from is 2026-03-02"],
    );
    assert_eq!(head(), before, "planning and refusals write nothing");

    let (planned, path) = plan("withdraw.plan", &withdraw);
    assert_eq!(
        (
            text(&planned, "rule"),
            text(&planned, "ir_digest"),
            text(&planned, "event_kind"),
            text(&planned, "effective_from"),
            text(&planned, "reason"),
        ),
        (
            "sale",
            digest.as_str(),
            "sale",
            "2026-03-20",
            "tax rate repealed"
        )
    );
    assert!(arr(&planned, "covered_by").is_empty());
    let uncovered: Vec<(&str, &str)> = arr(&planned, "events_without_rule")
        .iter()
        .map(|event| (text(event, "event_code"), text(event, "occurred_on")))
        .collect();
    assert_eq!(
        uncovered,
        [
            ("EV-2", "2026-03-25"),
            ("EV-3", "2026-03-29"),
            ("EV-4", "2026-03-31")
        ]
    );

    // One approval, and the planner's own beside another's, are not enough.
    // Two others are, and the same plan again is the recorded withdrawal.
    let proposal = text(&planned, "proposal_digest");
    let (own, a, b) = (
        approve("operator", proposal),
        approve("controller-a", proposal),
        approve("controller-b", proposal),
    );
    let before = head();
    for (approvals, refusal) in [
        (vec![a.as_str()], "FA-REF-012"),
        (vec![own.as_str(), a.as_str()], "FA-REF-008"),
    ] {
        let line = commit_line("withdraw", &path, &approvals);
        let line: Vec<&str> = line.iter().map(String::as_str).collect();
        refused(&line, (7, refusal), &[]);
    }
    assert_eq!(head(), before);
    let done = commit("withdraw", &path, &[&a, &b]);
    assert_eq!(int(&done, "approvals"), Some(2));
    assert_eq!(done.get("already_recorded"), Some(&Json::Bool(false)));
    assert_eq!(text(&done, "ir_digest"), digest);
    // The journal itself says why, not only a digest of the reason.
    let control = ok(&["entry", "show", text(&done, "control_entry"), "--json"]);
    assert!(
        control.contains("rule withdrawn from 2026-03-20: tax rate repealed"),
        "{control}"
    );
    assert_eq!(head(), before + 1, "one withdrawal, one commit");
    let again = commit("withdraw", &path, &[&a, &b]);
    assert_eq!(again.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(text(&again, "control_entry"), text(&done, "control_entry"));
    assert_eq!(head(), before + 1);

    // Out of force from that date, by either way of deriving. The refusal
    // says which rule, since when and why; the posted entry stays.
    let why = ["`sale`", "withdrawn from 2026-03-20", "tax rate repealed"];
    let before = head();
    refused(
        &["rule", "derive", "--event", "EV-2", "--json"],
        (3, "FA-REF-196"),
        &why,
    );
    refused(
        &[
            "rule", "derive", "--rule", &digest, "--event", "EV-2", "--json",
        ],
        (3, "FA-REF-196"),
        &why[1..],
    );
    assert_eq!(entry("EV-1"), (posted, true));
    assert_eq!(head(), before);

    // The same version comes back, this time with a last date.
    activate(
        "again.plan",
        &[
            "activate",
            &digest,
            "--from",
            "2026-03-28",
            "--until",
            "2026-03-30",
        ],
    );
    assert!(!entry("EV-3").1);
    refused(
        &["rule", "derive", "--event", "EV-4", "--json"],
        (3, "FA-REF-196"),
        &["`sale`", "ended on 2026-03-30"],
    );
    let listed = doc(&ok(&["rule", "list", "--json"]));
    let bindings: Vec<(&str, Option<&str>, Option<&str>, bool)> = arr(&listed, "bindings")
        .iter()
        .map(|binding| {
            let optional = |key: &str| binding.get(key).and_then(Json::as_str);
            (
                text(binding, "effective_from"),
                optional("effective_until"),
                optional("ir_digest"),
                binding.get("withdrawn") == Some(&Json::Bool(true)),
            )
        })
        .collect();
    assert_eq!(
        bindings,
        [
            ("2026-03-01", None, Some(digest.as_str()), false),
            ("2026-03-20", None, None, true),
            (
                "2026-03-28",
                Some("2026-03-30"),
                Some(digest.as_str()),
                false
            ),
        ]
    );
    let human = ok(&["rule", "list"]);
    for line in [
        "sale withdrawn from 2026-03-20: tax rate repealed",
        "sale in force from 2026-03-28 through 2026-03-30 at version",
    ] {
        assert!(human.contains(line), "{line}: {human}");
    }
    Ok(())
}

/// fa-r8zg.24: approvers see what they allow. The activation plan states a
/// rule's own ceilings, and says plainly when a rule declares none.
#[test]
fn activation_plan_discloses_unbounded_authority_to_approvers() -> std::io::Result<()> {
    let (book, _, dir) = envelope_book("canon-disclosed")?;
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let limits = r#"  authority {
    debit "1000" upto "40.00 USD"
    credit "6000" upto "40.00 USD"
  }
"#;
    for (name, authority, posture, ceilings, sentence) in [
        (
            "open_sale",
            "",
            "legacy_unbounded",
            None,
            "This rule has no amount limit of its own",
        ),
        (
            "bounded_sale",
            limits,
            "declared",
            Some(["debit 1000 40.00 USD", "credit 6000 40.00 USD"]),
            "this rule may post at most: debit 1000 up to 40.00 USD; credit 6000 up to 40.00 USD.",
        ),
    ] {
        let source = write(
            &dir,
            &format!("{name}.rule"),
            &format!(
                "rule {name} v1 for event Sale {{\n{authority}  let net = event.resource(\"net\", \"USD\")\n  debit \"1000\" net\n  credit \"6000\" net\n}}"
            ),
        );
        let digest = text_of(&ok(&["rule", "propose", &source, "--json"]), "ir_digest");
        let mut plan = vec![
            "rule",
            "activate",
            &digest,
            "--from",
            "2026-03-01",
            "--dry-run",
        ];
        let human = ok(&plan);
        assert!(human.contains(sentence), "{sentence}: {human}");
        plan.push("--json");
        let planned = doc(&ok(&plan));
        assert_eq!(text(&planned, "authority"), posture);
        let shown = planned
            .get("authority_grants")
            .and_then(Json::as_arr)
            .map(|grants| {
                grants
                    .iter()
                    .map(|grant| {
                        ["side", "account", "ceiling"]
                            .map(|key| text(grant, key))
                            .join(" ")
                    })
                    .collect::<Vec<_>>()
            });
        assert_eq!(
            shown,
            ceilings.map(|ceilings| ceilings.map(str::to_string).to_vec()),
            "{}",
            planned.render()
        );
    }
    Ok(())
}

/// Propose `source` and activate it from 2026-03-01 under two approvals.
fn activated_rule(book: &Path, dir: &Path, name: &str, source: &str) -> String {
    activated_rule_from(book, dir, name, source, "2026-03-01")
}

fn activated_rule_from(book: &Path, dir: &Path, name: &str, source: &str, from: &str) -> String {
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let source = write(dir, &format!("{name}.rule"), source);
    let digest = text_of(&ok(&["rule", "propose", &source, "--json"]), "ir_digest");
    approved_rule_change(book, dir, name, &["activate", &digest, "--from", from]);
    digest
}

/// Plan `rule <argv>`, an activation or a withdrawal, and commit it under two
/// approvals. The plan that was committed.
fn approved_rule_change(book: &Path, dir: &Path, name: &str, argv: &[&str]) -> Json {
    committed_rule_change(book, dir, name, argv).0
}

/// As [`approved_rule_change`]: the plan, and what its commit answered.
fn committed_rule_change(book: &Path, dir: &Path, name: &str, argv: &[&str]) -> (Json, Json) {
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let mut line = vec!["rule"];
    line.extend_from_slice(argv);
    line.extend(["--dry-run", "--json"]);
    let planned = doc(&ok(&line));
    let plan = write(dir, &format!("{name}.plan"), text(&planned, "bytes"));
    let approve = |who: &str| -> String {
        text_of(
            &ok(&[
                "approve",
                "--proposal",
                text(&planned, "proposal_digest"),
                "--as",
                who,
                "--sign-key",
                &signing_key(book, who),
                "--json",
            ]),
            "approval_vid",
        )
    };
    let (a, b) = (approve("controller-a"), approve("controller-b"));
    let committed = doc(&ok(&[
        "rule",
        argv[0],
        "--plan",
        &plan,
        "--approval",
        &a,
        "--approval",
        &b,
        "--json",
    ]));
    (planned, committed)
}

/// The warnings of a robot line.
fn warnings_of(line: &Json) -> Vec<String> {
    arr(line, "warnings")
        .iter()
        .filter_map(Json::as_str)
        .map(str::to_string)
        .collect()
}

/// The books of fa-r8zg.38's rule tests: `sale` v1 books event EV-1 to cash
/// against `credit`, and anyone may derive.
fn sale_rule_book(name: &str, credit: &str) -> std::io::Result<(PathBuf, PathBuf, String)> {
    let (book, ev, dir) = envelope_book(name)?;
    let ok = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
    };
    for (code, account) in [("4000", "Sales"), ("4100", "Other income")] {
        let opened = write(
            &dir,
            &format!("{code}.json"),
            &format!(r#"{{"code":"{code}","name":"{account}","type":"Revenue","unit":"USD"}}"#),
        );
        ok(&["chart", "open", &opened, "--opened", "2026-01-01", "--json"]);
    }
    ok(&[
        "event",
        "record",
        "--code",
        "EV-1",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-03-12",
        "--evidence",
        &ev,
        "--resource",
        "net:40.00 USD",
        "--json",
    ]);
    let digest = activated_rule(&book, &dir, "sale-v1", &sale_rule(1, credit));
    Ok((book, dir, digest))
}

fn sale_rule(version: u32, credit: &str) -> String {
    format!(
        "rule sale v{version} for event Sale {{\n  let net = event.resource(\"net\", \"USD\")\n  debit \"1000\" net\n  credit \"{credit}\" net\n}}"
    )
}

/// fa-r8zg.32: a rule cannot name the day's rate yet, so everything it derived
/// in foreign money would be refused. Its activation is, before anyone signs
/// it, and the way the refusal names books the sale.
#[test]
fn a_rule_on_a_foreign_event_carries_its_declared_rate_or_is_refused_at_activation()
-> std::io::Result<()> {
    let (book, ev, dir) = envelope_book("rule-foreign")?;
    let ok = |args: &[&str]| -> Json {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        doc(&out)
    };
    for (code, name, kind) in [
        ("1200", "Euro receivable", "Asset"),
        ("4000", "Euro sales", "Revenue"),
    ] {
        let opened = write(
            &dir,
            &format!("{code}.json"),
            &format!(r#"{{"code":"{code}","name":"{name}","type":"{kind}","unit":"EUR"}}"#),
        );
        ok(&["chart", "open", &opened, "--opened", "2026-01-01", "--json"]);
    }
    ok(&[
        "event",
        "record",
        "--code",
        "EV-1",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-03-12",
        "--evidence",
        &ev,
        "--resource",
        "net:40.00 EUR",
        "--json",
    ]);
    let source = write(
        &dir,
        "sale.rule",
        "rule sale v1 for event Sale {\n  let net = event.resource(\"net\", \"EUR\")\n  debit \"1200\" net\n  credit \"4000\" net\n}",
    );
    let proposed = ok(&["rule", "propose", &source, "--json"]);
    let plan = dir.join("sale.plan").display().to_string();
    let activation = [
        "rule",
        "activate",
        text(&proposed, "ir_digest"),
        "--from",
        "2026-03-01",
        "--dry-run",
        "--plan-out",
        &plan,
        "--json",
    ];
    let (code, out, err) = fa(Some(&book), &activation);
    assert_eq!(code, 3, "{out}{err}");
    let refused = doc(&out);
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-222", "{out}");
    for needle in [
        "leg 0 is in EUR",
        "an entry derived by a rule does not take foreign amounts yet",
    ] {
        assert!(text(&refused, "message").contains(needle), "{out}");
    }
    for command in [
        "`fa fx rate add --from-json <rate.json>`",
        "`fa post --intent <entry.json>`",
    ] {
        assert!(text(&refused, "fix").contains(command), "{out}");
    }
    assert!(
        !std::path::Path::new(&plan).exists(),
        "there is no plan to sign"
    );

    let rate = write(
        &dir,
        "rate.json",
        r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"11","rate_den":"10","rounding":"HalfEven","as_of":"2026-03-12","retrieved_at_ns":1767571200000000000,"purpose":"spot_close","source":"ECB reference rate"}"#,
    );
    let rate = ok(&["fx", "rate", "add", "--from-json", &rate, "--json"]);
    let entry = write(
        &dir,
        "entry.json",
        &format!(
            r#"{{"effective_date":"2026-03-12","idempotency_key":"EV-1","legs":[{{"side":"debit","account":"1200","amount":"40.00 EUR"}},{{"side":"credit","account":"4000","amount":"40.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{}"]}}}}"#,
            text(&rate, "oid")
        ),
    );
    ok(&["post", "--intent", &entry, "--evidence", &ev, "--json"]);
    let report = ok(&["tb", "--functional", "--period", "FY2026-P03", "--json"]);
    let totals = report.get("totals").unwrap_or(&Json::Null);
    assert_eq!(
        (text(totals, "debits"), text(totals, "credits")),
        ("44.00 USD", "44.00 USD"),
        "40.00 EUR at 1.10: {}",
        report.render()
    );
    Ok(())
}

/// One binding of a plan's `displaces` or of `rule list`: its date, whether it
/// is a withdrawal, and the version or the reason it names.
fn binding_row(binding: &Json) -> (String, bool, String) {
    let withdrawn = binding.get("withdrawn") == Some(&Json::Bool(true));
    let says = if withdrawn { "reason" } else { "ir_digest" };
    assert_eq!(text(binding, "rule"), "sale");
    (
        text(binding, "effective_from").to_string(),
        withdrawn,
        text(binding, says).to_string(),
    )
}

/// fa-w0nf: a rule change dated 2062 by mistake is corrected by one dated
/// 2026. The plan its approvers read lists what it takes back, the journal
/// says so too, and the same change made again later is a change of its own.
#[test]
fn a_rule_plan_lists_the_bindings_it_displaces() -> std::io::Result<()> {
    let (book, dir, v1) = sale_rule_book("rule-displaces", "4000")?;
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let displaced = |plan: &Json| -> Vec<(String, bool, String)> {
        arr(plan, "displaces").iter().map(binding_row).collect()
    };
    let row =
        |from: &str, withdrawn: bool, says: &str| (from.to_string(), withdrawn, says.to_string());
    let source = write(&dir, "sale-v2.rule", &sale_rule(2, "4100"));
    let v2 = text_of(&ok(&["rule", "propose", &source, "--json"]), "ir_digest");
    let planned = approved_rule_change(
        &book,
        &dir,
        "mistyped",
        &["activate", &v2, "--from", "2062-04-01"],
    );
    assert!(displaced(&planned).is_empty(), "{}", planned.render());

    let corrected = ["activate", v2.as_str(), "--from", "2026-04-01"];
    let mut line = vec!["rule"];
    line.extend(corrected);
    line.push("--dry-run");
    let human = ok(&line);
    for needle in [
        "It takes back these recorded changes of the rule",
        "  sale in force from 2062-04-01 at version",
    ] {
        assert!(human.contains(needle), "{needle}: {human}");
    }
    let (planned, committed) = committed_rule_change(&book, &dir, "corrected", &corrected);
    assert_eq!(displaced(&planned), [row("2062-04-01", false, &v2)]);
    let control = ok(&["entry", "show", text(&committed, "control_entry"), "--json"]);
    assert!(
        control.contains("takes back 1 recorded change(s) from 2062-04-01 on"),
        "{control}"
    );

    // Paused, resumed on the same day, and paused again: the third change says
    // what the first said, and it is not the first one's record.
    let pause = [
        "withdraw",
        "sale",
        "--from",
        "2026-04-10",
        "--reason",
        "paused",
    ];
    let (planned, first) = committed_rule_change(&book, &dir, "pause", &pause);
    assert!(displaced(&planned).is_empty(), "{}", planned.render());
    let planned = approved_rule_change(
        &book,
        &dir,
        "resume",
        &["activate", &v2, "--from", "2026-04-10"],
    );
    assert_eq!(displaced(&planned), [row("2026-04-10", true, "paused")]);
    let (planned, again) = committed_rule_change(&book, &dir, "pause-again", &pause);
    assert_eq!(displaced(&planned), [row("2026-04-10", false, &v2)]);
    assert_eq!(again.get("already_recorded"), Some(&Json::Bool(false)));
    assert_ne!(text(&again, "control_entry"), text(&first, "control_entry"));

    let listed = doc(&ok(&["rule", "list", "--json"]));
    let bindings: Vec<_> = arr(&listed, "bindings").iter().map(binding_row).collect();
    assert_eq!(
        bindings,
        [
            row("2026-03-01", false, &v1),
            row("2026-04-01", false, &v2),
            row("2026-04-10", true, "paused"),
        ]
    );
    let verified = doc(&ok(&["verify", "rules", "--json"]));
    assert_eq!(
        (int(&verified, "rules"), int(&verified, "changes")),
        (Some(1), Some(6))
    );
    Ok(())
}

/// fa-w0nf: once its entry is reversed a version can be taken back. The entry
/// does not come back afterwards; the refusal names the command that derives
/// the event under the version in force now, and that command works.
#[test]
fn an_entry_of_a_rule_version_taken_back_does_not_come_back() -> std::io::Result<()> {
    let (book, dir, _) = sale_rule_book("rule-revival", "4000")?;
    let (code, derived) = derive_as(&book, "ann", &[]);
    assert_eq!(code, 0, "{}", derived.render());
    let entry = text(&arr(derived.get("data").unwrap(), "derived")[0], "vid").to_string();
    let reverse = |target: &str| {
        fa(
            Some(&book),
            &[
                "reverse",
                target,
                "--reason",
                "WrongAccount",
                "--as",
                "ann",
                "--json",
            ],
        )
    };
    let (code, out, err) = reverse(&entry);
    assert_eq!(code, 0, "{out}\n{err}");
    let reversal = text_of(&out, "vid");
    let v2 = activated_rule(&book, &dir, "sale-v2", &sale_rule(2, "4100"));

    let (code, out, err) = reverse(&reversal);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-196")),
        "{out}\n{err}"
    );
    let refusal = doc(&out).get("refusal").cloned().unwrap();
    let command = text(refusal.get("fix").unwrap(), "command").to_string();
    assert!(
        command.contains(&v2) && command.ends_with(&format!("--after-reversal {reversal}")),
        "{command}"
    );
    let mut args: Vec<&str> = command.split_whitespace().skip(1).collect();
    args.extend(["--as", "ann", "--json"]);
    let (code, out, err) = fa(Some(&book), &args);
    assert_eq!(code, 0, "{command}\n{out}\n{err}");
    let again = text_of(&out, "vid");
    let shown = fa(Some(&book), &["entry", "show", &again, "--json"]);
    assert!(shown.1.contains("40.00 USD"), "{}\n{}", shown.1, shown.2);

    // A version that declares an input needs its value, so the command says
    // where it goes.
    let (code, out, err) = reverse(&again);
    assert_eq!(code, 0, "{out}\n{err}");
    let reversal = text_of(&out, "vid");
    let v3 = activated_rule(
        &book,
        &dir,
        "sale-v3",
        r#"rule sale v3 for event Sale {
  inputs { booked: date }
  let net = event.resource("net", "USD")
  debit "1000" net
  credit "4000" net
  effective booked
}"#,
    );
    let (code, out, err) = reverse(&reversal);
    assert_eq!(code, 3, "{out}\n{err}");
    let refusal = doc(&out).get("refusal").cloned().unwrap();
    let fix = text(refusal.get("fix").unwrap(), "text");
    assert!(
        fix.contains(&format!("fa rule derive --rule {v3} --event "))
            && fix.contains(&format!(
                "--after-reversal {reversal} --input booked=<value>`"
            )),
        "{fix}"
    );
    let (code, out, err) = fa(Some(&book), &["verify", "book", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    Ok(())
}

/// fa-w0nf: the clock's reversal of an accrual says nothing against it. The
/// activation the accrual was derived under stays on the timeline; it can be
/// cut short.
#[test]
fn an_accrual_whose_reversal_is_posted_still_holds_its_activation() -> std::io::Result<()> {
    let dir = tmp("rule-accrual-swept")?;
    let book = dir.join("book");
    let run = |args: &[&str]| fa(Some(&book), args);
    let ok = |args: &[&str]| -> Json {
        let (code, out, err) = run(args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        doc(&out)
    };
    ok(&[
        "book",
        "create",
        "--name",
        "Accrual Co",
        "--time-zone",
        "UTC",
        "--opening-date",
        "2026-01-01",
        "--json",
    ]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    ok(&["period", "open", "FY2026-P04", "--json"]);
    let ev = source_doc(&dir, &book);
    ok(&[
        "event",
        "record",
        "--code",
        "EV-RENT",
        "--kind",
        "accrual",
        "--occurred-on",
        "2026-03-31",
        "--evidence",
        &ev,
        "--resource",
        "rent:100.00 USD",
        "--json",
    ]);
    let accrue = activated_rule(
        &book,
        &dir,
        "accrue-rent",
        r#"rule accrue_rent v1 for event Accrual produces Adjusting {
  inputs { back: date }
  let rent = event.resource("rent", "USD")
  debit "6000" rent
  credit "1000" rent
  reverses back
}"#,
    );
    let posted = ok(&[
        "rule",
        "derive",
        "--rule",
        &accrue,
        "--event",
        "EV-RENT",
        "--input",
        "back=2026-04-01",
        "--json",
    ]);
    let swept = ok(&["sweep", "now", "--json"]);
    assert_eq!(
        int(&swept, "reversals_minted"),
        Some(1),
        "{}",
        swept.render()
    );

    let withdraw = |from: &str| {
        run(&[
            "rule",
            "withdraw",
            "accrue_rent",
            "--from",
            from,
            "--reason",
            "the lease ended",
            "--dry-run",
            "--json",
        ])
    };
    let (code, out, err) = withdraw("2026-03-01");
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-196")),
        "{out}\n{err}"
    );
    // An entry has one reversal, and the clock has made it. So the refusal does
    // not send anybody to reverse the accrual.
    for needle in [
        text(&posted, "vid"),
        "the first date this change can take effect from is 2026-03-02",
        "its scheduled reversal is posted",
    ] {
        assert!(out.contains(needle), "{needle}: {out}");
    }
    assert!(!out.contains("reverse it first"), "{out}");
    let withdrawal = [
        "withdraw",
        "accrue_rent",
        "--from",
        "2026-03-02",
        "--reason",
        "the lease ended",
    ];
    approved_rule_change(&book, &dir, "lease-ended", &withdrawal);

    // The accrual's own version is out of force on its date now. The scheduled
    // reversal can be undone all the same: the activation is still listed.
    let accrual = ok(&["explain", "entry", text(&posted, "vid"), "--json"]);
    let reversal = text(&arr(&accrual, "superseded_by")[0], "entry").to_string();
    let undone = ok(&[
        "reverse",
        &reversal,
        "--reason",
        "Other",
        "--description",
        "the bill has still not come",
        "--json",
    ]);
    assert_eq!(text(&undone, "target"), reversal);
    Ok(())
}

/// fa-w0nf: a unit gets a new version once no rule posts the old one from then
/// on. A change that takes the withdrawal back cannot reach past that day.
#[test]
fn a_rule_is_not_activated_past_the_version_of_its_unit() -> std::io::Result<()> {
    let (book, _, dir) = envelope_book("rule-unit-version")?;
    let run = |args: &[&str]| fa(Some(&book), args);
    let ok = |args: &[&str]| {
        let (code, out, err) = run(args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
    };
    ok(&[
        "unit",
        "add",
        "XAU",
        "--scale",
        "2",
        "--kind",
        "commodity",
        "--json",
    ]);
    for (code, kind) in [("1300", "Asset"), ("4300", "Revenue")] {
        let opened = write(
            &dir,
            &format!("{code}.json"),
            &format!(r#"{{"code":"{code}","name":"Gold {kind}","type":"{kind}","unit":"XAU"}}"#),
        );
        ok(&["chart", "open", &opened, "--opened", "2026-01-01", "--json"]);
    }
    let gold = activated_rule(
        &book,
        &dir,
        "gold-sale",
        r#"rule gold_sale v1 for event Sale {
  let metal = event.resource("metal", "XAU")
  debit "1300" metal
  credit "4300" metal
}"#,
    );
    approved_rule_change(
        &book,
        &dir,
        "gold-ends",
        &[
            "withdraw",
            "gold_sale",
            "--from",
            "2026-04-01",
            "--reason",
            "the unit gets more digits",
        ],
    );
    ok(&[
        "unit",
        "version",
        "XAU",
        "--scale",
        "4",
        "--effective-from",
        "2026-04-01",
        "--json",
    ]);

    let resume = ["activate", gold.as_str(), "--from", "2026-03-15"];
    let mut line = vec!["rule"];
    line.extend(resume);
    line.extend(["--dry-run", "--json"]);
    let (code, out, err) = run(&line);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-196")),
        "{out}\n{err}"
    );
    for needle in ["was superseded on 2026-04-01", "--until"] {
        assert!(out.contains(needle), "{needle}: {out}");
    }
    let mut to_the_end = resume.to_vec();
    to_the_end.extend(["--until", "2026-03-31"]);
    approved_rule_change(&book, &dir, "gold-to-the-end", &to_the_end);
    Ok(())
}

/// fa-w0nf: which version is in force is a stored projection. Someone with the
/// store and its keys who moves an activation by one day is found by `fa verify
/// rules`, and so by `fa verify book`, from the recorded activations alone.
#[test]
fn verify_book_reports_a_rule_timeline_that_differs_from_its_controls() -> std::io::Result<()> {
    use asupersync::runtime::RuntimeBuilder;
    use asupersync::types::Budget;
    use fa_model::symbols::{property, relation};
    use fgdb::{Database, DatabaseKeys, WriteBatch};
    use fgdb_types::CanonicalScalar;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    let (book, _, digest) = sale_rule_book("rule-timeline-forged", "4000")?;
    let rules = |book: &Path| -> (String, String) {
        let (_, out, err) = fa(Some(book), &["verify", "book", "--json"]);
        let line = out
            .lines()
            .find(|line| line.contains("\"event\":\"book_verification\""))
            .unwrap_or_else(|| panic!("no verdict: {out}\n{err}"));
        let verdict = robot_line(line).get("data").cloned().unwrap();
        let rules = arr(&verdict, "targets")
            .iter()
            .find(|target| text(target, "target") == "rules")
            .unwrap_or_else(|| panic!("rules were not verified: {out}"));
        (
            text(rules, "verdict").to_string(),
            text(rules, "detail").to_string(),
        )
    };
    assert_eq!(rules(&book).0, "pass");

    let key_file = std::fs::read_to_string(book.join("book.keys"))?;
    let keys: Vec<[u8; 32]> = key_file
        .lines()
        .map(|line| {
            std::array::from_fn(|at| u8::from_str_radix(&line[2 * at..2 * at + 2], 16).unwrap())
        })
        .collect();
    let [k_oid, namespace, dek] = keys[..] else {
        panic!("a key file holds three keys");
    };
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let mut db = runtime
        .block_on(Database::open(
            &cx.commit(),
            &book.join("store"),
            DatabaseKeys::new(k_oid, DatabaseSecurityNamespaceId(namespace), dek),
        ))
        .unwrap();
    let name = db
        .vertices()
        .unwrap()
        .into_iter()
        .find(|row| row.labels.contains(&fa_model::symbols::label::RULE_NAME))
        .expect("the activated rule's name");
    let mut timeline = fa_journal::rows::bytes(&name, property::FA_PAYLOAD, "timeline").unwrap();
    // The one binding ends the row: its first day, then the version.
    let day = timeline.len() - 36;
    assert_eq!(fa_journal::evidence::hex(&timeline[day + 4..]), digest);
    timeline[day] -= 1;
    let mut forged = WriteBatch::new(relation::IN_BOOK);
    forged.set_vertex_property(
        name.vid,
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(timeline).unwrap()),
    );
    runtime.block_on(db.write(&cx.commit(), forged)).unwrap();
    drop(db);

    let listed = doc(&fa(Some(&book), &["rule", "list", "--json"]).1);
    assert_eq!(
        text(&arr(&listed, "bindings")[0], "effective_from"),
        "2026-02-28",
        "the forged timeline is what the book answers with"
    );
    let (code, out, err) = fa(Some(&book), &["verify", "rules", "--json"]);
    assert_eq!(code, 8, "{out}\n{err}");
    let said = ["rule sale: at record", "2026-02-28", "2026-03-01"];
    for needle in said {
        assert!(out.contains(needle), "{needle}: {out}");
    }
    let (verdict, detail) = rules(&book);
    assert_eq!(verdict, "fail");
    assert!(detail.contains(said[0]), "{detail}");
    assert_eq!(fa(Some(&book), &["verify", "book", "--json"]).0, 8);
    Ok(())
}

/// `fa rule derive … --as who`: the exit code and the whole result line.
fn derive_as(book: &Path, who: &str, more: &[&str]) -> (i32, Json) {
    let mut args = vec!["rule", "derive", "--event", "EV-1"];
    args.extend_from_slice(more);
    args.extend(["--as", who, "--json"]);
    let (code, out, _) = fa(Some(book), &args);
    eprintln!("{who}: {args:?} exit={code}\n{out}");
    (code, robot_line(&out))
}

/// The claim refusal of a derivation that must be refused.
fn derivation_refused(book: &Path, who: &str, more: &[&str]) -> Json {
    let (code, line) = derive_as(book, who, more);
    assert_eq!(code, 6, "{}", line.render());
    let refusal = line
        .get("data")
        .and_then(|data| data.get("refusal"))
        .cloned()
        .unwrap_or(Json::Null);
    assert_eq!(text(&refusal, "code"), "FA-REF-032", "{}", refusal.render());
    refusal
}

/// The second reproduction of fa-r8zg.38: two people derived one event, both
/// with exit 0, and the sale stood in the books twice.
#[test]
fn one_event_derives_once_whoever_runs_it() -> std::io::Result<()> {
    let (book, dir, first_version) = sale_rule_book("canon-one-event", "4000")?;
    let (code, derived) = derive_as(&book, "ann", &[]);
    assert_eq!(code, 0, "{}", derived.render());
    let entry = text(&arr(derived.get("data").unwrap(), "derived")[0], "vid").to_string();
    let shows = format!("fa entry show {entry}");
    let alone = ["--rule", first_version.as_str()];
    let own_key = ["--rule", first_version.as_str(), "--key", "mine"];
    for more in [&[][..], &alone, &own_key] {
        let refusal = derivation_refused(&book, "ben", more);
        let fix = refusal.get("fix").unwrap();
        assert_eq!(text(fix, "command"), shows, "{}", refusal.render());
        assert_eq!(fix.get("rerun_with"), Some(&Json::Null));
    }
    // The person who derived it may repeat the command.
    let (code, again) = derive_as(&book, "ann", &[]);
    assert_eq!(code, 0, "{}", again.render());
    let member = &arr(again.get("data").unwrap(), "derived")[0];
    assert_eq!(text(member, "vid"), entry);
    assert_eq!(member.get("already_recorded"), Some(&Json::Bool(true)));

    // A new version is the same rule: it does not derive the event again.
    let second_version =
        activated_rule_from(&book, &dir, "sale-v2", &sale_rule(2, "4100"), "2026-03-05");
    for (who, more) in [
        ("ann", &[][..]),
        ("ben", &["--rule", second_version.as_str()]),
    ] {
        let refusal = derivation_refused(&book, who, more);
        assert_eq!(
            text(refusal.get("fix").unwrap(), "command"),
            shows,
            "{}",
            refusal.render()
        );
    }
    // Another rule on the event is another entry, as revenue and cost are.
    let cost = activated_rule(
        &book,
        &dir,
        "cost",
        "rule cost v1 for event Sale {\n  let net = event.resource(\"net\", \"USD\")\n  debit \"6000\" net\n  credit \"1000\" net\n}",
    );
    let (code, other) = derive_as(&book, "ben", &["--rule", &cost]);
    assert_eq!(code, 0, "{}", other.render());
    let (code, out, err) = fa(Some(&book), &["verify", "documents", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    Ok(())
}

/// fa-r8zg.38: someone may have entered by hand what a rule derives. The rule
/// computes its entry whole, so nobody can be asked for a reason; every way
/// into a draft or onto trunk names the entry it looks like.
#[test]
fn a_derivation_names_the_entry_that_was_made_by_hand() -> std::io::Result<()> {
    let (book, dir, rule) = sale_rule_book("canon-by-hand", "4000")?;
    let ok = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let slip = write(&dir, "slip.txt", "cash slip 12 March");
    let added = ok(&[
        "document",
        "add",
        &slip,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
        "--json",
    ]);
    let slip = text_of(&added, "oid");
    let by_hand = write(
        &dir,
        "by-hand.json",
        &format!(
            r#"{{"effective_date":"2026-03-12","idempotency_key":"by-hand","evidence":["{slip}"],"legs":[{{"side":"debit","account":"1000","amount":"40.00 USD"}},{{"side":"credit","account":"4000","amount":"40.00 USD"}}]}}"#
        ),
    );
    let by_hand = text_of(&ok(&["post", "--intent", &by_hand, "--json"]), "vid");

    let rule = ["--rule", rule.as_str()];
    for draft in ["one-rule", "all-rules"] {
        ok(&["draft", "new", draft, "--as", "ann", "--json"]);
    }
    let named = |more: &[&str]| {
        let (code, line) = derive_as(&book, "ann", more);
        assert_eq!(code, 0, "{}", line.render());
        assert!(
            warnings_of(&line)
                .iter()
                .any(|said| said.contains(&by_hand)),
            "{more:?}: {}",
            line.render()
        );
    };
    named(&[rule[0], rule[1], "--draft", "one-rule"]);
    named(&["--draft", "all-rules"]);
    named(&rule);

    // The rule's own entry, derived again, only finds itself.
    let (code, again) = derive_as(&book, "ann", &rule);
    assert_eq!(code, 0, "{}", again.render());
    assert!(
        !warnings_of(&again)
            .iter()
            .any(|said| said.contains(&by_hand)),
        "{}",
        again.render()
    );

    // The whole matching set, posted for a second event of the day.
    ok(&[
        "event",
        "record",
        "--code",
        "EV-2",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-03-12",
        "--evidence",
        &slip,
        "--resource",
        "net:40.00 USD",
        "--json",
    ]);
    let second = robot_line(&ok(&[
        "rule", "derive", "--event", "EV-2", "--as", "ann", "--json",
    ]));
    assert!(
        warnings_of(&second)
            .iter()
            .any(|said| said.contains(&by_hand)),
        "{}",
        second.render()
    );
    Ok(())
}

/// Without a way back, a derivation that was wrong and then reversed could
/// never be done again by the corrected rule.
#[test]
fn a_reversed_derivation_can_be_done_again_once_by_a_corrected_rule() -> std::io::Result<()> {
    let (book, dir, wrong) = sale_rule_book("canon-derive-again", "4100")?;
    let (code, derived) = derive_as(&book, "ann", &["--rule", &wrong]);
    assert_eq!(code, 0, "{}", derived.render());
    let first = text(derived.get("data").unwrap(), "vid").to_string();
    let (code, out, err) = fa(
        Some(&book),
        &[
            "reverse",
            &first,
            "--reason",
            "WrongAccount",
            "--as",
            "ann",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let reversal = text_of(&out, "vid");

    // Repeating the derivation says that its entry was reversed since.
    let (code, again) = derive_as(&book, "ann", &["--rule", &wrong]);
    assert_eq!(code, 0, "{}", again.render());
    assert!(
        arr(&again, "warnings")
            .iter()
            .filter_map(Json::as_str)
            .any(|said| said.contains("nothing was posted") && said.contains(&reversal)),
        "{}",
        again.render()
    );

    let corrected =
        activated_rule_from(&book, &dir, "sale-v2", &sale_rule(2, "4000"), "2026-03-05");
    let plain = ["--rule", corrected.as_str()];
    let refusal = derivation_refused(&book, "ben", &plain);
    assert_eq!(
        arr(refusal.get("fix").unwrap(), "rerun_with"),
        [json::s("--after-reversal"), json::s(&reversal)],
        "{}",
        refusal.render()
    );
    // Deriving with every rule names no place, so it is not offered the flag.
    let refusal = derivation_refused(&book, "ben", &[]);
    let fix = refusal.get("fix").unwrap();
    assert_eq!(fix.get("rerun_with"), Some(&Json::Null), "{}", fix.render());
    assert_eq!(text(fix, "command"), "fa rule list", "{}", fix.render());
    assert!(
        text(fix, "text").contains(&format!("--rule <ir_digest> --after-reversal {reversal}")),
        "{}",
        fix.render()
    );
    let place = [
        "--rule",
        corrected.as_str(),
        "--after-reversal",
        reversal.as_str(),
    ];
    let (code, derived) = derive_as(&book, "ben", &place);
    assert_eq!(code, 0, "{}", derived.render());
    let second = text(derived.get("data").unwrap(), "vid").to_string();
    // Once, whoever asks; and its own command finds it again.
    for who in ["ann", "cat"] {
        let refusal = derivation_refused(&book, who, &place);
        assert_eq!(
            text(refusal.get("fix").unwrap(), "command"),
            format!("fa entry show {second}"),
            "{}",
            refusal.render()
        );
    }
    let (code, repeated) = derive_as(&book, "ben", &place);
    assert_eq!(code, 0, "{}", repeated.render());
    assert_eq!(text(repeated.get("data").unwrap(), "vid"), second);

    let trial = report(&book, &["tb", "--period", "FY2026-P03", "--json"]);
    let net = |account: &str| {
        arr(&doc(&trial), "rows")
            .iter()
            .find(|row| text(row, "code") == account)
            .map(|row| text(row, "net").to_string())
    };
    assert_eq!(net("1000").as_deref(), Some("40.00 USD"), "{trial}");
    assert_eq!(net("4000").as_deref(), Some("-40.00 USD"), "{trial}");
    assert_eq!(net("4100").as_deref(), Some("0.00 USD"), "{trial}");
    let (code, out, err) = fa(Some(&book), &["verify", "documents", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    Ok(())
}

/// fa-w0nf: a rule cannot be in force on a day one of its accounts is closed.
/// Activating it without an end is refused in the reader's terms, with the
/// account and its closing day; with the last day before that it is activated.
/// An event after that day is refused as one of a rule that has ended, and
/// nothing is written.
#[test]
fn a_rule_ends_before_the_account_it_posts_to_closes() -> std::io::Result<()> {
    let (book, ev, dir) = envelope_book("canon-account-named")?;
    let run = |args: &[&str]| fa(Some(&book), args);
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = run(args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let grants = write(
        &dir,
        "grants.json",
        r#"{"code":"4100","name":"Grant income","type":"Revenue","unit":"USD"}"#,
    );
    ok(&[
        "chart",
        "open",
        &grants,
        "--opened",
        "2026-01-01",
        "--closed",
        "2026-03-20",
        "--json",
    ]);
    let source = write(
        &dir,
        "grant.rule",
        r#"rule grant v1 for event Sale {
  let net = event.resource("net", "USD")
  debit "1000" net
  credit "4100" net
}"#,
    );
    let digest = text_of(&ok(&["rule", "propose", &source, "--json"]), "ir_digest");
    let mut activation = vec!["activate", digest.as_str(), "--from", "2026-03-01"];
    for until in [None, Some("2026-03-20")] {
        let mut line = vec!["rule"];
        line.extend(&activation);
        if let Some(until) = until {
            line.extend(["--until", until]);
        }
        line.extend(["--dry-run", "--json"]);
        let (code, out, err) = run(&line);
        assert_eq!(
            (code, field(&out, "refusal_id")),
            (3, Some("FA-REF-196")),
            "{until:?}: {out}\n{err}"
        );
        for needle in [
            "account `4100` (Grant income) is closed from 2026-03-20",
            "--until",
        ] {
            assert!(out.contains(needle), "{until:?}, {needle}: {out}");
        }
        assert!(!out.contains("`1000`"), "only the account at fault: {out}");
    }
    activation.extend(["--until", "2026-03-19"]);
    approved_rule_change(&book, &dir, "grant", &activation);
    for (code, day) in [("GRANT-1", "2026-03-12"), ("GRANT-2", "2026-03-25")] {
        ok(&[
            "event",
            "record",
            "--code",
            code,
            "--kind",
            "sale",
            "--occurred-on",
            day,
            "--evidence",
            &ev,
            "--resource",
            "net:40.00 USD",
            "--json",
        ]);
    }
    ok(&["rule", "derive", "--event", "GRANT-1", "--json"]);
    let head = || -> i128 {
        let envelope = robot_line(&ok(&["rule", "list", "--json"]));
        let coordinate = envelope.get("coordinate").expect("book coordinate");
        int(coordinate, "known_at").expect("coordinate known_at")
    };
    let before = head();
    let all = ["rule", "derive", "--event", "GRANT-2", "--json"];
    let alone = [
        "rule", "derive", "--rule", &digest, "--event", "GRANT-2", "--json",
    ];
    for args in [&all[..], &alone[..]] {
        let (code, out, err) = run(args);
        assert_eq!(
            (code, field(&out, "refusal_id")),
            (3, Some("FA-REF-196")),
            "{out}\n{err}"
        );
        for needle in ["grant", "ended on 2026-03-19", "2026-03-25"] {
            assert!(out.contains(needle), "{needle}: {out}");
        }
    }
    assert_eq!(head(), before);
    Ok(())
}

/// fa-ghl7: a book of two companies needs one sales rule. Each entry posts
/// for the company its event names, however it is derived; an event that
/// names none is refused with the command that records one, and nothing is
/// posted for a company somebody guessed.
#[test]
fn one_rule_posts_for_each_company_its_events_name() -> std::io::Result<()> {
    let dir = tmp("rule-companies")?;
    let book = dir.join("book");
    let run = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        eprintln!("{args:?} exit={code}\n{out}{err}");
        (code, out)
    };
    let ok = |args: &[&str]| -> String {
        let (code, out) = run(args);
        assert_eq!(code, 0, "{args:?}\n{out}");
        out
    };
    ok(&[
        "book",
        "create",
        "--name",
        "Two Companies",
        "--entity",
        "MAIN:Main Inc.",
        "--entity",
        "WEST:West LLC",
    ]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    let ev = source_doc(&dir, &book);
    let digest = activated_rule(&book, &dir, "sale", &sale_rule(1, "4000"));
    let sale = |code: &str, amount: &str, more: &[&str]| {
        let net = format!("net:{amount} USD");
        let mut args = vec![
            "event",
            "record",
            "--code",
            code,
            "--kind",
            "sale",
            "--occurred-on",
            "2026-03-12",
            "--evidence",
            &ev,
            "--resource",
            &net,
        ];
        args.extend_from_slice(more);
        run(&args)
    };

    // A company the book does not have is refused before the event exists.
    let (code, out) = sale("S-0", "1.00", &["--entity", "EAST"]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-104")),
        "{out}"
    );
    assert!(out.contains("MAIN, WEST"), "{out}");
    let listed = doc(&ok(&["event", "list"]));
    assert_eq!(int(&listed, "count"), Some(0));

    for (event, amount, company) in [
        ("S-1", "40.00", "MAIN"),
        ("S-2", "7.00", "WEST"),
        ("S-3", "2.00", "WEST"),
    ] {
        let (code, out) = sale(event, amount, &["--entity", company]);
        assert_eq!(code, 0, "{out}");
        let shown = doc(&ok(&["event", "show", event]));
        let detail = shown.get("detail").cloned().unwrap_or(Json::Null);
        let named: Vec<_> = arr(&detail, "entities")
            .iter()
            .filter_map(Json::as_str)
            .collect();
        assert_eq!(named, [company], "{}", detail.render());
    }
    assert_eq!(sale("S-4", "3.00", &[]).0, 0);

    // Every rule of the event, one chosen rule, a plan and a draft.
    ok(&["rule", "derive", "--event", "S-1"]);
    ok(&["rule", "derive", "--rule", &digest, "--event", "S-2"]);
    ok(&["rule", "derive", "--event", "S-3", "--dry-run"]);
    ok(&["draft", "new", "west", "--as", "preparer"]);
    ok(&[
        "rule", "derive", "--rule", &digest, "--event", "S-3", "--draft", "west", "--as",
        "preparer",
    ]);

    let head = || {
        int(
            robot_line(&ok(&["rule", "list"]))
                .get("coordinate")
                .unwrap(),
            "known_at",
        )
    };
    let before = head();
    for args in [
        &["rule", "derive", "--event", "S-4"][..],
        &["rule", "derive", "--event", "S-4", "--dry-run"],
        &["rule", "derive", "--rule", &digest, "--event", "S-4"],
    ] {
        let (code, out) = run(args);
        assert_eq!(
            (code, field(&out, "refusal_id")),
            (3, Some("FA-REF-196")),
            "{args:?}: {out}"
        );
        for needle in [
            "event S-4 does not say which of this book's companies it happened to (MAIN, WEST)",
            "--entity <MAIN|WEST>",
        ] {
            assert!(out.contains(needle), "{args:?}: {needle}: {out}");
        }
    }
    assert_eq!(head(), before);

    let march = doc(&ok(&[
        "tb",
        "--functional",
        "--activity",
        "--period",
        "FY2026-P03",
    ]));
    let mut rows: Vec<_> = arr(&march, "rows")
        .iter()
        .map(|row| {
            (
                text(row, "entity"),
                text(row, "account"),
                text(row, "debits"),
                text(row, "credits"),
            )
        })
        .collect();
    rows.sort_unstable();
    assert_eq!(
        rows,
        [
            ("MAIN", "1000", "40.00 USD", "0.00 USD"),
            ("MAIN", "4000", "0.00 USD", "40.00 USD"),
            ("WEST", "1000", "7.00 USD", "0.00 USD"),
            ("WEST", "4000", "0.00 USD", "7.00 USD"),
        ]
    );
    let verified = doc(&ok(&["verify", "entities", "--period", "FY2026-P03"]));
    assert_eq!(
        int(&arr(&verified, "periods")[0], "entries_checked"),
        Some(2)
    );
    ok(&["verify", "book"]);
    Ok(())
}

/// fa-r8zg.37: a full discount is a normal event with no entry. The run is
/// recorded once, by either way of deriving; the other rules of the event
/// still post together; planning and drafting write no record and name the
/// command that does; and offline verification accepts the book.
#[test]
fn a_zero_result_is_recorded_once_and_is_not_corruption() -> std::io::Result<()> {
    let (book, ev, dir) = envelope_book("canon-no-entry")?;
    let run = |args: &[&str]| fa(Some(&book), args);
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = run(args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let head = || -> i128 {
        let envelope = robot_line(&ok(&["rule", "list", "--json"]));
        let coordinate = envelope.get("coordinate").expect("book coordinate");
        int(coordinate, "known_at").expect("coordinate known_at")
    };
    let activate = |name: &str, source: &str| activated_rule(&book, &dir, name, source);
    for code in ["FREE-1", "FREE-2", "FREE-3"] {
        ok(&[
            "event",
            "record",
            "--code",
            code,
            "--kind",
            "sale",
            "--occurred-on",
            "2026-03-12",
            "--evidence",
            &ev,
            "--resource",
            "gross:10.00 USD",
            "--resource",
            "discount:10.00 USD",
            "--json",
        ]);
    }
    let sale = activate(
        "sale",
        r#"rule sale v1 for event Sale {
  let net = event.resource("gross", "USD") - event.resource("discount", "USD")
  debit "1000" net
  credit "6000" net
}"#,
    );
    // (entries, already_recorded and recorded_at of the one run without an entry)
    let outcome = |args: &[&str]| -> (i128, bool, Option<i128>) {
        let out = doc(&ok(args));
        let runs = arr(&out, "without_entry");
        assert_eq!(runs.len(), 1, "{}", out.render());
        assert_eq!(
            (text(&runs[0], "rule"), text(&runs[0], "ir_digest")),
            ("sale", sale.as_str())
        );
        assert!(text(&runs[0], "reason").contains("comes to zero"));
        let entries = int(&out, "entries").expect("entries");
        assert_eq!(i128::try_from(arr(&out, "derived").len()), Ok(entries));
        (
            entries,
            runs[0].get("already_recorded") == Some(&Json::Bool(true)),
            int(&runs[0], "recorded_at"),
        )
    };

    // A dry run says so and writes nothing; the first derivation records it.
    let all = |code: &'static str| ["rule", "derive", "--event", code, "--json"];
    let before = head();
    let dry = ["rule", "derive", "--event", "FREE-1", "--dry-run", "--json"];
    assert_eq!(outcome(&dry), (0, false, None));
    assert_eq!(head(), before);
    let at = Some(before + 1);
    assert_eq!(outcome(&all("FREE-1")), (0, false, at));
    assert_eq!(head(), before + 1, "one run, one commit");
    // The same run again, by either way of deriving, is that record.
    let alone = [
        "rule", "derive", "--rule", &sale, "--event", "FREE-1", "--json",
    ];
    assert_eq!(outcome(&all("FREE-1")), (0, true, at));
    assert_eq!(outcome(&alone), (0, true, at));
    assert_eq!(head(), before + 1);
    let human = ok(&["rule", "derive", "--event", "FREE-1"]);
    assert!(
        human.contains("no entry: every leg of rule sale v1 comes to zero"),
        "{human}"
    );

    // Beside a rule that posts: a plan of the incomplete group is refused
    // with the command that records the run, which then makes it complete.
    activate(
        "list",
        r#"rule list v1 for event Sale {
  let gross = event.resource("gross", "USD")
  debit "1000" gross
  credit "6000" gross
}"#,
    );
    let before = head();
    let dry = ["rule", "derive", "--event", "FREE-2", "--dry-run", "--json"];
    let (code, out, err) = run(&dry);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-196")),
        "{out}\n{err}"
    );
    assert!(
        out.contains(&format!("fa rule derive --rule {sale} --event FREE-2")),
        "{out}"
    );
    assert_eq!(head(), before);
    let (entries, already, _) = outcome(&all("FREE-2"));
    assert_eq!((entries, already), (1, false));
    assert_eq!(head(), before + 2, "the run, then the entry");
    let (entries, already, _) = outcome(&all("FREE-2"));
    assert_eq!((entries, already), (1, true));
    assert_eq!(head(), before + 2);
    let alone = [
        "rule", "derive", "--rule", &sale, "--event", "FREE-3", "--json",
    ];
    assert_eq!(outcome(&alone).0, 0);
    let plan = doc(&ok(&[
        "rule",
        "derive",
        "--event",
        "FREE-3",
        "--dry-run",
        "--json",
    ]));
    assert_eq!(arr(&plan, "members").len(), 1, "{}", plan.render());

    // The records are ordinary history: the book verifies, its commits replay
    // into a fresh one, and a report over it verifies without the book.
    ok(&["verify", "book", "--json"]);
    ok(&["verify", "replay", "--json"]);
    let path = |name: &str| dir.join(name).display().to_string();
    let (certificate, bundle, receipt) = (path("tb.cert"), path("tb.fab"), path("tb.receipt"));
    ok(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--certify",
        "--certificate-out",
        &certificate,
        "--json",
    ]);
    ok(&["checkpoint", "create", "--grant", "witness", "--json"]);
    let produced = ok(&[
        "bundle",
        "produce",
        "--certificate",
        &certificate,
        "--out",
        &bundle,
        "--receipt-out",
        &receipt,
        "--json",
    ]);
    let key = text_of(&produced, "checkpoint_public_key");
    let argv = [
        "report",
        &bundle,
        "--key",
        &key,
        "--receipt",
        &receipt,
        "--json",
    ]
    .map(str::to_string);
    let offline = fa_verify::cli::run(&argv, &|file| std::fs::read(file));
    assert_eq!(offline.exit, 0, "{}{}", offline.stdout, offline.stderr);
    Ok(())
}

/// fa-r8zg.37: two rules read one kind of event and one of them leaves
/// force. The plan says who still derives those events, and every later
/// derivation names the rule that posts nothing, instead of leaving a person
/// to notice that an entry is missing.
#[test]
fn a_rule_that_left_force_is_named_beside_the_rule_that_still_posts() -> std::io::Result<()> {
    let (book, ev, dir) = envelope_book("canon-left-force")?;
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    for (code, day, discount) in [
        ("OLD", "2026-03-12", "discount:2.00 USD"),
        ("NEW", "2026-03-25", "discount:2.00 USD"),
        ("FREE", "2026-03-26", "discount:10.00 USD"),
    ] {
        ok(&[
            "event",
            "record",
            "--code",
            code,
            "--kind",
            "sale",
            "--occurred-on",
            day,
            "--evidence",
            &ev,
            "--resource",
            "gross:10.00 USD",
            "--resource",
            discount,
            "--json",
        ]);
    }
    let sale = activated_rule(
        &book,
        &dir,
        "sale",
        r#"rule sale v1 for event Sale {
  let net = event.resource("gross", "USD") - event.resource("discount", "USD")
  debit "1000" net
  credit "6000" net
}"#,
    );
    let gross = r#"rule list v1 for event Sale {
  let gross = event.resource("gross", "USD")
  debit "1000" gross
  credit "6000" gross
}"#;
    activated_rule(&book, &dir, "list", gross);
    let derive = |code: &str| doc(&ok(&["rule", "derive", "--event", code, "--json"]));
    let old = derive("OLD");
    assert_eq!(int(&old, "entries"), Some(2));
    assert!(arr(&old, "skipped").is_empty(), "{}", old.render());

    let withdraw = [
        "withdraw",
        "sale",
        "--from",
        "2026-03-20",
        "--reason",
        "tax rate repealed",
    ];
    let mut human = vec!["rule"];
    human.extend(withdraw);
    human.push("--dry-run");
    let said = ok(&human);
    for line in [
        "From that date sale posts nothing for sale events; they keep the entries of list.",
        "2 recorded event(s) can no longer be derived with sale",
        "each keeps another rule.",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
    let planned = approved_rule_change(&book, &dir, "withdraw", &withdraw);
    assert_eq!(
        arr(&planned, "covered_by"),
        [json::s("list")],
        "{}",
        planned.render()
    );
    assert_eq!(int(&planned, "events_losing_rule"), Some(2));
    assert!(arr(&planned, "events_without_rule").is_empty());

    // A plan says it in a warning, the derivation in its result.
    let left = "withdrawn from 2026-03-20 (reason: tax rate repealed)";
    let sentence = format!("rule `sale` {left}, so it posts nothing for event NEW");
    let dry = robot_line(&ok(&[
        "rule",
        "derive",
        "--event",
        "NEW",
        "--dry-run",
        "--json",
    ]));
    assert_eq!(
        warnings_of(&dry),
        std::slice::from_ref(&sentence),
        "{}",
        dry.render()
    );
    let new = derive("NEW");
    assert_eq!(int(&new, "entries"), Some(1), "{}", new.render());
    let skipped = arr(&new, "skipped");
    assert_eq!(skipped.len(), 1, "{}", new.render());
    assert_eq!(
        (
            text(&skipped[0], "rule"),
            text(&skipped[0], "ir_digest"),
            text(&skipped[0], "reason")
        ),
        ("sale", sale.as_str(), left)
    );
    let human = ok(&["rule", "derive", "--event", "NEW"]);
    assert!(human.contains(&sentence), "{human}");

    // The withdrawn rule comes to zero for FREE. A dry run promises no record
    // that the kernel would then refuse.
    for more in [&["--dry-run"][..], &[]] {
        let mut args = vec!["rule", "derive", "--rule", &sale, "--event", "FREE"];
        args.extend_from_slice(more);
        args.push("--json");
        let (code, out, err) = fa(Some(&book), &args);
        assert_eq!(
            (code, field(&out, "refusal_id")),
            (3, Some("FA-REF-196")),
            "{args:?}\n{out}\n{err}"
        );
        assert!(out.contains("withdrawn from 2026-03-20"), "{out}");
    }

    // A version with a last date ends whatever it replaced for good.
    let source = write(
        &dir,
        "list-v2.rule",
        &gross.replace("rule list v1", "rule list v2"),
    );
    let second = text_of(&ok(&["rule", "propose", &source, "--json"]), "ir_digest");
    let planned = robot_line(&ok(&[
        "rule",
        "activate",
        &second,
        "--from",
        "2026-04-01",
        "--until",
        "2026-04-30",
        "--dry-run",
        "--json",
    ]));
    let warned = warnings_of(&planned);
    assert!(
        warned
            .iter()
            .any(|said| said.contains("after 2026-04-30 no version of rule list is in force")),
        "{}",
        planned.render()
    );
    Ok(())
}

/// fa-r8zg.37: a run that comes to zero says the event has no entry, so it is
/// refused while the rule's entry for that event stands. And when the entries
/// beside such a run are refused, the refusal does not hide that the run was
/// recorded.
#[test]
fn a_run_without_an_entry_never_stands_beside_the_entry() -> std::io::Result<()> {
    let (book, dir, _) = sale_rule_book("canon-zero-beside-entry", "4000")?;
    let head = || -> i128 {
        let (code, out, err) = fa(Some(&book), &["rule", "list", "--json"]);
        assert_eq!(code, 0, "{out}\n{err}");
        int(robot_line(&out).get("coordinate").unwrap(), "known_at").unwrap()
    };
    let (code, derived) = derive_as(&book, "ann", &[]);
    assert_eq!(code, 0, "{}", derived.render());
    let entry = text(&arr(derived.get("data").unwrap(), "derived")[0], "vid").to_string();
    let nothing = r#"rule sale v2 for event Sale {
  let net = event.resource("net", "USD") - event.resource("net", "USD")
  debit "1000" net
  credit "4000" net
}"#;
    let second = activated_rule_from(&book, &dir, "sale-v2", nothing, "2026-03-05");
    let before = head();
    for more in [
        &[][..],
        &["--dry-run"],
        &["--rule", &second],
        &["--rule", &second, "--dry-run"],
    ] {
        let refusal = derivation_refused(&book, "ann", more);
        assert_eq!(
            text(refusal.get("fix").unwrap(), "command"),
            format!("fa entry show {entry}"),
            "{}",
            refusal.render()
        );
    }
    assert_eq!(head(), before, "a refused run leaves no record");

    // Once the entry is reversed, the event has none, and the run says so.
    // Another rule's entry for the same event is refused in the same command,
    // because ann derived it before: the run stays, and the command says so.
    let gross = r#"rule list v1 for event Sale {
  let net = event.resource("net", "USD")
  debit "1000" net
  credit "4100" net
}"#;
    let list = activated_rule(&book, &dir, "list", gross);
    let (code, derived) = derive_as(&book, "ann", &["--rule", &list]);
    assert_eq!(code, 0, "{}", derived.render());
    let (code, out, err) = fa(
        Some(&book),
        &[
            "reverse",
            &entry,
            "--reason",
            "WrongAmount",
            "--as",
            "ann",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let before = head();
    let (code, refused) = derive_as(&book, "ben", &[]);
    assert_eq!(code, 6, "{}", refused.render());
    assert_eq!(head(), before + 1, "the run, and no entry");
    assert!(
        warnings_of(&refused).iter().any(|said| {
            said.contains(&format!("one run is on record at sequence {}", before + 1))
                && said.contains("rule sale v2 comes to zero")
        }),
        "{}",
        refused.render()
    );
    let (code, out, err) = fa(Some(&book), &["verify", "book", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    Ok(())
}

/// fa-c34, FA-INV-05 `rule-reproduction`: `fa rule derive` posts the entry
/// an activated version derives from a recorded event, and the kernel
/// re-runs the derivation inside the commit. A version not in force on the
/// entry's date, legs other than the derivation's (posted through the
/// library) and recorded inputs that do not digest to the entry's
/// inputs_digest are refused, and none of them writes.
#[test]
fn a_rule_derived_entry_posts_only_what_its_active_version_reproduces() -> std::io::Result<()> {
    use fa::{Book, BookKeys, Entropy};
    let (book, ev, dir) = envelope_book("canon-derive")?;
    let run = |args: &[&str]| fa(Some(&book), args);
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = run(args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    ok(&[
        "event",
        "record",
        "--code",
        "EV-9",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-03-12",
        "--evidence",
        &ev,
        "--resource",
        "net:40.00 USD",
        "--json",
    ]);
    let source = write(
        &dir,
        "sale.rule",
        r#"rule sale v1 for event Sale {
  let net = event.resource("net", "USD")
  debit "1000" net
  credit "6000" net
}"#,
    );
    let digest = text(
        &doc(&ok(&["rule", "propose", &source, "--json"])),
        "ir_digest",
    )
    .to_string();
    // Proposed is not active: the kernel refuses the derivation.
    let (code, out, _) = run(&[
        "rule", "derive", "--rule", &digest, "--event", "EV-9", "--json",
    ]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-196")),
        "{out}"
    );
    assert!(out.contains("not in force"), "{out}");
    // Automatic derivation refuses an empty matching set without publishing.
    let head = || {
        let keys = BookKeys::load(&book.join("book.keys")).unwrap();
        book_head(&Book::open_dir(&book, keys, Entropy::deterministic(0xc34)).unwrap())
    };
    let before_empty = head();
    let (code, out, err) = run(&["rule", "derive", "--event", "EV-9", "--json"]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-196")),
        "{out}\n{err}"
    );
    assert!(out.contains("no activated rule"), "{out}");
    assert_eq!(head(), before_empty);
    let planned = doc(&ok(&[
        "rule",
        "activate",
        &digest,
        "--from",
        "2026-03-01",
        "--dry-run",
        "--json",
    ]));
    let plan = write(&dir, "sale.plan", text(&planned, "bytes"));
    let proposal = text(&planned, "proposal_digest").to_string();
    let approval = |who: &str| -> String {
        let out = ok(&[
            "approve",
            "--proposal",
            &proposal,
            "--as",
            who,
            "--sign-key",
            &signing_key(&book, who),
            "--json",
        ]);
        field(&out, "approval_vid").unwrap_or_default().to_string()
    };
    let (a, b) = (approval("controller-a"), approval("controller-b"));
    ok(&[
        "rule",
        "activate",
        "--plan",
        &plan,
        "--approval",
        &a,
        "--approval",
        &b,
        "--json",
    ]);

    // Every active rule in force on the event's date derives its entry.
    let all = doc(&ok(&["rule", "derive", "--event", "EV-9", "--json"]));
    let derived = arr(&all, "derived");
    assert_eq!(
        (derived.len(), arr(&all, "skipped").len()),
        (1, 0),
        "{}",
        all.render()
    );
    assert_eq!(text(&derived[0], "rule"), "sale");
    assert_eq!(text(&derived[0], "ir_digest"), digest);
    assert_eq!(derived[0].get("already_recorded"), Some(&Json::Bool(false)));
    let entry = text(&derived[0], "vid").to_string();
    // Deriving it by version is a retry of the same derivation: one key.
    let posted = ok(&[
        "rule", "derive", "--rule", &digest, "--event", "EV-9", "--json",
    ]);
    assert!(posted.contains("\"event\":\"recorded\""), "{posted}");
    assert_eq!(text(&doc(&posted), "vid"), entry);
    let shown = ok(&["entry", "show", &entry, "--json"]);
    assert!(shown.contains("40.00 USD"), "{shown}");
    let again = doc(&ok(&["rule", "derive", "--event", "EV-9", "--json"]));
    assert_eq!(text(&arr(&again, "derived")[0], "vid"), entry);
    assert_eq!(
        arr(&again, "derived")[0].get("already_recorded"),
        Some(&Json::Bool(true))
    );
    // Its lineage: GENERATED_BY to the version that derived it.
    let lineage = doc(&ok(&[
        "query",
        "MATCH (e:Entry)-[:GENERATED_BY]->(r:RuleVersion) RETURN r.name",
        "--json",
    ]));
    assert_eq!(int(&lineage, "row_count"), Some(1), "{}", lineage.render());

    // Backtest (plan §10.6): v2 adds a dollar to both legs. EV-8 precedes
    // v1's activation and carries no `net` resource.
    let v2 = write(
        &dir,
        "sale2.rule",
        r#"rule sale v2 for event Sale {
  let net = event.resource("net", "USD") + "1.00 USD"
  debit "1000" net
  credit "6000" net
}"#,
    );
    ok(&[
        "event",
        "record",
        "--code",
        "EV-8",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-02-20",
        "--evidence",
        &ev,
        "--resource",
        "gross:9.00 USD",
        "--json",
    ]);
    let tested = doc(&ok(&["rule", "backtest", &v2, "--json"]));
    let counts =
        |j: &Json| ["events", "same", "differs", "refused", "no_baseline"].map(|key| int(j, key));
    assert_eq!(
        counts(&tested),
        [Some(2), Some(0), Some(1), Some(0), Some(1)],
        "{}",
        tested.render()
    );
    let rows = arr(&tested, "rows");
    assert_eq!(
        (text(&rows[0], "event_code"), text(&rows[0], "outcome")),
        ("EV-8", "no_baseline")
    );
    assert!(
        text(&rows[0], "detail").contains("`net`"),
        "{}",
        tested.render()
    );
    assert_eq!(
        (text(&rows[1], "event_code"), text(&rows[1], "outcome")),
        ("EV-9", "differs")
    );
    assert_eq!(text(&rows[1], "baseline"), digest);
    assert_eq!(text(&arr(&rows[1], "legs")[1], "amount"), "41.00 USD");
    assert_eq!(
        text(&arr(&rows[1], "baseline_legs")[1], "amount"),
        "40.00 USD"
    );
    // The version in force against itself changes nothing; --from narrows.
    let itself = doc(&ok(&[
        "rule",
        "backtest",
        "--rule",
        &digest,
        "--from",
        "2026-03-01",
        "--json",
    ]));
    assert_eq!(
        counts(&itself),
        [Some(1), Some(1), Some(0), Some(0), Some(0)],
        "{}",
        itself.render()
    );
    assert!(arr(&itself, "rows").is_empty());
    // --compare names the baseline on every date, active or not.
    let compared = doc(&ok(&[
        "rule",
        "backtest",
        &v2,
        "--compare",
        &digest,
        "--to",
        "2026-02-28",
        "--json",
    ]));
    assert_eq!(
        counts(&compared),
        [Some(1), Some(0), Some(0), Some(1), Some(0)],
        "{}",
        compared.render()
    );
    assert_eq!(text(&arr(&compared, "rows")[0], "outcome"), "both_refused");
    let (code, out, _) = run(&[
        "rule",
        "backtest",
        &v2,
        "--from",
        "2026-04-01",
        "--to",
        "2026-03-01",
        "--json",
    ]);
    assert_eq!(code, 2, "{out}");

    // Lantern reads the derivations' origin: with three rule-derived
    // entries on 1000 and 6000, a manual entry on them is a
    // jet.manual_vs_rule finding (3 of 4 postings = 7500 bps >= 6000).
    for (code, day) in [("EV-10", "2026-03-14"), ("EV-11", "2026-03-16")] {
        ok(&[
            "event",
            "record",
            "--code",
            code,
            "--kind",
            "sale",
            "--occurred-on",
            day,
            "--evidence",
            &ev,
            "--resource",
            "net:12.00 USD",
            "--json",
        ]);
        let all = doc(&ok(&["rule", "derive", "--event", code, "--json"]));
        assert_eq!(arr(&all, "derived").len(), 1, "{}", all.render());
    }
    let manual = write(
        &dir,
        "manual.json",
        r#"{"effective_date":"2026-03-20","idempotency_key":"manual-sale","legs":[{"side":"debit","account":"1000","amount":"5.00 USD"},{"side":"credit","account":"6000","amount":"5.00 USD"}],"description":"hand-keyed sale"}"#,
    );
    let manual = field(
        &ok(&["post", "--intent", &manual, "--evidence", &ev, "--json"]),
        "vid",
    )
    .unwrap_or_default()
    .to_string();
    let jet = doc(&ok(&["procedure", "run", "jet.manual_vs_rule", "--json"]));
    let findings = arr(&jet, "findings");
    assert_eq!(findings.len(), 1, "only the manual entry: {}", jet.render());
    let statistic = findings[0].get("statistic").expect("statistic");
    assert_eq!(
        (int(statistic, "value"), int(statistic, "population")),
        (Some(7500), Some(4)),
        "{}",
        jet.render()
    );
    assert!(
        findings[0]
            .get("cites")
            .and_then(Json::as_arr)
            .is_some_and(|cites| cites
                .iter()
                .any(|c| c.get("entry").and_then(Json::as_str) == Some(manual.as_str()))),
        "the finding cites the manual entry: {}",
        jet.render()
    );

    // A live rule's account cannot be closed out from under it (plan §10.3).
    let (code, out, _) = run(&["chart", "close", "6000", "--on", "2026-12-31", "--json"]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-196")),
        "{out}"
    );
    assert!(out.contains("rule sale v1"), "{out}");

    // Through the library: what the kernel re-derives is what posts. The
    // event has no entry yet. For one that has, the refusal is that the
    // event is already entered, whatever the second entry says.
    ok(&[
        "event",
        "record",
        "--code",
        "EV-12",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-03-17",
        "--evidence",
        &ev,
        "--resource",
        "net:12.00 USD",
        "--json",
    ]);
    let keys = BookKeys::load(&book.join("book.keys")).unwrap();
    let mut lib = Book::open_dir(&book, keys, Entropy::deterministic(0xc3)).unwrap();
    let operator = fa_model::principal_vid("operator");
    let cap = fa::Capability::embedded(operator, &["read", "post"]).unwrap();
    let mut ir = [0u8; 32];
    for (i, byte) in ir.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest[i * 2..i * 2 + 2], 16).unwrap();
    }
    let rule = lib
        .rule_version(&ir, None, &cap)
        .unwrap()
        .unwrap()
        .1
        .unwrap()
        .rule;
    let event = lib
        .read_event(
            &cap,
            fa_model::event_vid(lib.context().book_id, "EV-12"),
            None,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    let inputs = fa::rule::Inputs::new();
    let inputs_bytes = fa::rule::encode_inputs(&rule, &inputs).unwrap();
    let derivation = fa::rule::evaluate(&rule, &event.spec, &inputs).unwrap();
    let propose = |derivation: &fa::rule::Derivation, key: &[u8]| {
        let description = fa_model::Erasable::seal(
            &"tampered".to_string(),
            None,
            &lib.context().seal_key,
            [1u8; 32],
            [2u8; 24],
        );
        fa::rule::rule_derived_proposal(
            lib.context(),
            &fa::rule::RuleDerivation {
                rule: &rule,
                event: event.vid,
                entity: None,
                inputs: &inputs_bytes,
                derivation,
                evidence: &event.spec.evidence,
            },
            operator,
            key,
            description,
        )
        .unwrap()
    };
    // Planted: both legs moved by one cent, still balanced.
    let mut tampered = derivation.clone();
    for leg in &mut tampered.legs {
        leg.amount.mantissa += 1;
    }
    let moved = propose(&tampered, b"tampered-legs");
    // Planted: the derivation's legs, with inputs that do not digest to the
    // entry's inputs_digest.
    let mut relabeled = propose(&derivation, b"tampered-inputs");
    relabeled.extensions = vec![(fa_model::entry::RULE_INPUTS_EXTENSION, vec![0])];
    // Planted: the derivation's legs and inputs, posted as Adjusting by a
    // rule that produces Original entries.
    let mut reclassed = propose(&derivation, b"tampered-class");
    reclassed.class = fa_model::EntryClass::ADJUSTING;
    // Planted: the exact derivation with a document date the rule does not
    // derive, and with no evidence where the event cites some. (An
    // auto-reversal on an Original is refused earlier, at step 1f.)
    let mut dated = propose(&derivation, b"tampered-date");
    dated.document_date = Some(derivation.effective);
    let mut cited = propose(&derivation, b"tampered-evidence");
    cited.evidence.clear();
    // Planted: the exact derivation, said to be another rule's or nobody's.
    // This rule could then derive the event a second time (fa-r8zg.38).
    let mut misnamed = propose(&derivation, b"tampered-rule-name");
    let mut claim = misnamed.document_claim().unwrap().unwrap();
    claim.identity = fa_model::DocumentIdentity::RuleDerivation {
        event: event.vid,
        rule: fa_model::rule_name_vid(lib.context().book_id, "another_rule"),
    };
    misnamed.set_document_claim(&claim).unwrap();
    let mut unnamed = propose(&derivation, b"tampered-no-claim");
    unnamed
        .extensions
        .retain(|(tag, _)| *tag == fa_model::entry::RULE_INPUTS_EXTENSION);
    let before = book_head(&lib);
    for (what, proposal) in [
        ("legs", moved),
        ("inputs", relabeled),
        ("class", reclassed),
        ("document date", dated),
        ("evidence", cited),
        ("rule name", misnamed),
        ("no claim", unnamed),
    ] {
        let refused = lib
            .post(fa_journal::PostRequest {
                proposal,
                approvals: Vec::new(),
                capability: cap.clone(),
                plan_certificate: None,
            })
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, "FA-REF-196", "{what}: {refused:?}");
    }
    assert_eq!(book_head(&lib), before, "the refusals write nothing");
    Ok(())
}

/// fa-c34: a rule that `produces Adjusting` (plan §10.2's adjusting family)
/// derives Adjusting entries. The admissibility matrix admits those into a
/// soft-closed period and refuses the same derivation as an Original.
#[test]
fn an_adjusting_rule_derives_into_a_soft_closed_period() -> std::io::Result<()> {
    // A book that declares its civil-day policy, so an entry can schedule
    // its reversal (plan §7.7).
    let dir = tmp("canon-adjusting")?;
    let book = dir.join("book");
    for args in [
        &[
            "book",
            "create",
            "--name",
            "Accrual Co",
            "--time-zone",
            "UTC",
            "--json",
        ][..],
        &["period", "create", "--fiscal-year", "2026", "--json"],
        &["period", "open", "FY2026-P03", "--json"],
    ] {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        if args[0] == "book" {
            let chart = write(
                &dir,
                "chart.json",
                r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
            );
            let (code, out, err) = fa(Some(&book), &["chart", "import", &chart, "--json"]);
            assert_eq!(code, 0, "{out}\n{err}");
        }
    }
    let ev = source_doc(&dir, &book);
    let run = |args: &[&str]| fa(Some(&book), args);
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = run(args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    // The second event gets no entry; the forged derivation below is for it.
    for code in ["EV-RENT", "EV-RENT-2"] {
        ok(&[
            "event",
            "record",
            "--code",
            code,
            "--kind",
            "accrual",
            "--occurred-on",
            "2026-03-31",
            "--evidence",
            &ev,
            "--resource",
            "rent:100.00 USD",
            "--json",
        ]);
    }
    let activate = |name: &str, header: &str, reverses: &str| -> (String, String) {
        let source = write(
            &dir,
            &format!("{name}.rule"),
            &format!(
                r#"rule {name} v1 for event Accrual {header} {{
  inputs {{ back: date }}
  let rent = event.resource("rent", "USD")
  debit "6000" rent
  credit "1000" rent
  {reverses}
}}"#
            ),
        );
        let checked = doc(&ok(&["rule", "check", &source, "--json"]));
        let digest = text(
            &doc(&ok(&["rule", "propose", &source, "--json"])),
            "ir_digest",
        )
        .to_string();
        let planned = doc(&ok(&[
            "rule",
            "activate",
            &digest,
            "--from",
            "2026-03-01",
            "--dry-run",
            "--json",
        ]));
        let plan = write(&dir, &format!("{name}.plan"), text(&planned, "bytes"));
        let proposal = text(&planned, "proposal_digest").to_string();
        let approval = |who: &str| -> String {
            let out = ok(&[
                "approve",
                "--proposal",
                &proposal,
                "--as",
                who,
                "--sign-key",
                &signing_key(&book, who),
                "--json",
            ]);
            field(&out, "approval_vid").unwrap_or_default().to_string()
        };
        let (a, b) = (approval("controller-a"), approval("controller-b"));
        ok(&[
            "rule",
            "activate",
            "--plan",
            &plan,
            "--approval",
            &a,
            "--approval",
            &b,
            "--json",
        ]);
        (text(&checked, "produces").to_string(), digest)
    };
    let (accrue_class, accrue) = activate("accrue_rent", "produces Adjusting", "reverses back");
    let (plain_class, plain) = activate("plain_rent", "", "");
    assert_eq!(
        (accrue_class.as_str(), plain_class.as_str()),
        ("Adjusting", "Original")
    );
    let listed = ok(&["rule", "list", "--json"]);
    assert!(listed.contains("\"produces\":\"Adjusting\""), "{listed}");

    ok(&["period", "soft-close", "FY2026-P03", "--json"]);
    // The Original derivation is the period law's refusal (exit 7), not
    // Canon's.
    let (code, out, _) = run(&[
        "rule",
        "derive",
        "--rule",
        &plain,
        "--event",
        "EV-RENT",
        "--input",
        "back=2026-04-01",
        "--json",
    ]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (7, Some("FA-REF-011")),
        "{out}"
    );
    assert!(out.contains("SoftClosed"), "{out}");
    // A reversal date on or before the effective date is Canon's refusal.
    let (code, out, _) = run(&[
        "rule",
        "derive",
        "--rule",
        &accrue,
        "--event",
        "EV-RENT",
        "--input",
        "back=2026-03-31",
        "--json",
    ]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-196")),
        "{out}"
    );
    let posted = ok(&[
        "rule",
        "derive",
        "--rule",
        &accrue,
        "--event",
        "EV-RENT",
        "--input",
        "back=2026-04-01",
        "--json",
    ]);
    assert!(posted.contains("\"event\":\"posted\""), "{posted}");
    assert_eq!(text(&doc(&posted), "class"), "Adjusting");
    let entry = text(&doc(&posted), "vid").to_string();
    let shown = ok(&["entry", "show", &entry, "--json"]);
    assert!(
        shown.contains("Adjusting") && shown.contains("100.00 USD"),
        "{shown}"
    );

    // The entry carries the exact-negation reversal the rule scheduled, and
    // the kernel refuses a derivation whose reversal was moved.
    let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
    let mut lib = fa::Book::open_dir(&book, keys, fa::Entropy::deterministic(0xad)).unwrap();
    let operator = fa_model::principal_vid("operator");
    let cap = fa::Capability::embedded(operator, &["read", "post"]).unwrap();
    let vid = fgdb_types::VId(u128::from_str_radix(&entry, 16).unwrap());
    let (posted_entry, _) = lib.read_entry(&cap, vid).unwrap().unwrap().unwrap();
    let april = fa_time::DateDay::parse("2026-04-01").unwrap();
    assert_eq!(
        fa_journal::schedule::auto_reverse(&posted_entry.proposal).unwrap(),
        Some((april, fa_journal::schedule::RULE_EXACT_NEGATION))
    );
    let mut ir = [0u8; 32];
    for (i, byte) in ir.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&accrue[i * 2..i * 2 + 2], 16).unwrap();
    }
    let rule = lib
        .rule_version(&ir, None, &cap)
        .unwrap()
        .unwrap()
        .1
        .unwrap()
        .rule;
    let event = lib
        .read_event(
            &cap,
            fa_model::event_vid(lib.context().book_id, "EV-RENT-2"),
            None,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    let mut inputs = fa::rule::Inputs::new();
    inputs.set("back", fa::rule::InputValue::Date(april));
    let inputs_bytes = fa::rule::encode_inputs(&rule, &inputs).unwrap();
    let mut moved = fa::rule::evaluate(&rule, &event.spec, &inputs).unwrap();
    moved.reverse_on = fa_time::DateDay::parse("2026-04-15").ok();
    let description = fa_model::Erasable::seal(
        &"moved".to_string(),
        None,
        &lib.context().seal_key,
        [3u8; 32],
        [4u8; 24],
    );
    let proposal = fa::rule::rule_derived_proposal(
        lib.context(),
        &fa::rule::RuleDerivation {
            rule: &rule,
            event: event.vid,
            entity: None,
            inputs: &inputs_bytes,
            derivation: &moved,
            evidence: &event.spec.evidence,
        },
        operator,
        b"moved-reversal",
        description,
    )
    .unwrap();
    let before = book_head(&lib);
    let refused = lib
        .post(fa_journal::PostRequest {
            proposal,
            approvals: Vec::new(),
            capability: cap,
            plan_certificate: None,
        })
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, "FA-REF-196", "{refused:?}");
    assert_eq!(book_head(&lib), before);
    Ok(())
}

/// fa-c34 slice 8: `fa rule test` runs a rule over its golden corpus (plan
/// §10.5). Every case holding is `rule_tested`; a case that does not hold is
/// a verification failure (exit 8) naming the case and the difference; a
/// malformed case is a usage error naming it.
#[test]
fn a_rule_golden_corpus_holds_or_fails_verification() -> std::io::Result<()> {
    let (book, _ev, dir) = envelope_book("canon-golden")?;
    let run = |args: &[&str]| fa(Some(&book), args);
    let source = write(
        &dir,
        "sale.rule",
        r#"rule sale v1 for event Sale {
  let net = event.resource("net", "USD")
  debit "1000" net
  credit "6000" net
}"#,
    );
    let golden = dir.join("golden");
    std::fs::create_dir_all(&golden)?;
    write(
        &golden,
        "a_sale.toml",
        "[event]\nkind = \"sale\"\noccurred_on = \"2026-03-12\"\nresources = [\"net:40.00 USD\"]\n\n[expect]\neffective = \"2026-03-12\"\n# Legs compare in any order.\nlegs = [\"credit 6000 40.00 USD\", \"debit 1000 40.00 USD\"]\n",
    );
    write(
        &golden,
        "b_no_net.toml",
        "[event]\nkind = \"sale\"\noccurred_on = \"2026-03-12\"\nresources = [\"gross:9.00 USD\"]\n\n[expect]\nrefused = \"no resource labeled `net`\"\n",
    );
    write(&golden, "notes.txt", "not a case");
    let corpus = golden.display().to_string();
    let (code, out, err) = run(&["rule", "test", &source, "--golden", &corpus, "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(out.contains("\"event\":\"rule_tested\""), "{out}");
    let tested = doc(&out);
    assert_eq!(
        ["cases", "passed", "failed"].map(|key| int(&tested, key)),
        [Some(2), Some(2), Some(0)],
        "{}",
        tested.render()
    );
    let rows = arr(&tested, "rows");
    assert_eq!(arr(&rows[0], "legs").len(), 2);
    assert!(
        text(&rows[1], "refusal").contains("`net`"),
        "{}",
        tested.render()
    );

    // A case that does not hold fails verification, naming it and the difference.
    let wrong = write(
        &dir,
        "c_wrong.toml",
        "[event]\nkind = \"sale\"\noccurred_on = \"2026-03-12\"\nresources = [\"net:40.00 USD\"]\n\n[expect]\nlegs = [\"debit 1000 41.00 USD\", \"credit 6000 41.00 USD\"]\n",
    );
    let (code, out, _) = run(&[
        "rule", "test", &source, "--golden", &corpus, "--golden", &wrong, "--json",
    ]);
    assert_eq!(code, 8, "{out}");
    assert!(
        out.contains("c_wrong.toml") && out.contains("where the golden expects"),
        "{out}"
    );
    // A malformed case is a usage error naming it.
    let malformed = write(&dir, "d_bad.toml", "[event]\nkind = \"sale\"\n");
    let (code, out, _) = run(&["rule", "test", &source, "--golden", &malformed, "--json"]);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("d_bad.toml") && out.contains("occurred_on"),
        "{out}"
    );
    // A misspelled expectation is refused; ignored, the case would hold
    // although its entry is not effective on the day it names.
    let event =
        "[event]\nkind = \"sale\"\noccurred_on = \"2026-03-12\"\nresources = [\"net:40.00 USD\"]\n";
    let legs = "legs = [\"debit 1000 40.00 USD\", \"credit 6000 40.00 USD\"]\n";
    for (case, body, wanted) in [
        (
            "e_expect.toml",
            format!("{event}\n[expect]\nefective = \"2026-03-13\"\n{legs}"),
            "[expect] has an unknown `efective`; did you mean `effective`?",
        ),
        (
            "f_table.toml",
            format!("{event}\n[input]\nfee = \"1.00 USD\"\n\n[expect]\n{legs}"),
            "it has an unknown `input`; did you mean `inputs`?",
        ),
        (
            "g_refused.toml",
            format!("{event}\n[expect]\nrefused = \"`net`\"\neffective = \"2026-03-12\"\n"),
            "[expect] with refused has an unknown `effective`",
        ),
    ] {
        let file = write(&dir, case, &body);
        let (code, out, _) = run(&["rule", "test", &source, "--golden", &file, "--json"]);
        assert_eq!(code, 2, "{case}: {out}");
        let message = text_of(&out, "message");
        assert!(
            message.contains(case) && message.contains(wanted),
            "{case}: {message}"
        );
    }
    Ok(())
}

/// fa-f3bo: `fa event record|show|list` journals and queries REA `Event`
/// vertices, `fa post --event` links entries via `DERIVED_FROM` and inherits
/// the event's evidence closure, `fa explain entry` reports the cited event,
/// and citing a missing event refuses with `FA-REF-030` (exit 3).
#[test]
fn rea_event_cli_record_show_list_and_post_provenance() -> std::io::Result<()> {
    let (book, ev, dir) = envelope_book("rea-event-cli")?;
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };

    let recorded = doc(&ok(&[
        "event",
        "record",
        "--code",
        "EV-SALE-42",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-03-12",
        "--evidence",
        &ev,
        "--resource",
        "cash_inflow:250.00 USD",
        "--external-id",
        "stripe:ch_42",
        "--description",
        "Customer sale #42",
        "--json",
    ]));
    assert_eq!(text(&recorded, "code"), "EV-SALE-42");
    assert_eq!(text(&recorded, "kind"), "sale");
    assert_eq!(recorded.get("already_recorded"), Some(&Json::Bool(false)));
    let ev_vid = text(&recorded, "event_vid").to_string();

    let shown = doc(&ok(&["event", "show", "EV-SALE-42", "--json"]));
    let ev_obj = shown.get("detail").expect("event detail");
    assert_eq!(text(ev_obj, "vid"), ev_vid);
    assert_eq!(text(ev_obj, "code"), "EV-SALE-42");
    assert_eq!(text(ev_obj, "description"), "Customer sale #42");
    assert_eq!(arr(ev_obj, "resources").len(), 1);
    assert_eq!(arr(ev_obj, "external_ids").len(), 1);

    let listed = doc(&ok(&["event", "list", "--json"]));
    assert_eq!(listed.get("count"), Some(&Json::Int(1)));

    // Post an entry citing EV-SALE-42 without explicit `--evidence`: it inherits EV-SALE-42's evidence!
    let intent_path = write(
        &dir,
        "sale42.json",
        r#"{"effective_date":"2026-03-12","description":"Sale #42","idempotency_key":"sale-42","legs":[{"side":"debit","account":"1000","amount":"250.00 USD"},{"side":"credit","account":"6000","amount":"250.00 USD"}]}"#,
    );
    let posted = doc(&ok(&[
        "post",
        "--intent",
        &intent_path,
        "--event",
        "EV-SALE-42",
        "--json",
    ]));
    let entry_vid = text(&posted, "vid").to_string();

    let explained = doc(&ok(&["explain", "entry", &entry_vid, "--json"]));
    let cited_ev = explained
        .get("cited_event")
        .expect("cited_event field on entry_explained");
    assert_eq!(text(cited_ev, "vid"), ev_vid);
    assert_eq!(text(cited_ev, "code"), "EV-SALE-42");

    // Citing a nonexistent event is refused with FA-REF-030 (exit 3).
    let bad_intent = write(
        &dir,
        "bad_sale.json",
        r#"{"effective_date":"2026-03-12","description":"Missing event","idempotency_key":"bad-sale","legs":[{"side":"debit","account":"1000","amount":"50.00 USD"},{"side":"credit","account":"6000","amount":"50.00 USD"}]}"#,
    );
    let (bad_code, bad_out, _) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &bad_intent,
            "--event",
            "EV-NO-SUCH-EVENT",
            "--evidence",
            &ev,
            "--json",
        ],
    );
    assert_eq!(bad_code, 3, "{bad_out}");
    let bad_err = doc(&bad_out);
    assert_eq!(text(&bad_err, "refusal_id"), "FA-REF-080", "{bad_out}");

    Ok(())
}

#[test]
fn book_create_entity_functional_unit_guard_e2e() -> std::io::Result<()> {
    let dir = tmp("book-entity-functional-unit")?;
    let bad_book = dir.join("bad-book");

    // 1. `fa book create` with an entity whose functional unit differs from base_unit exits 3
    // with FA-REF-003 naming the separate book's `fa book create` and creates no
    // directory or key file.
    let (code, out, _) = fa(
        Some(&bad_book),
        &[
            "book",
            "create",
            "--name",
            "Multi Currency Attempt",
            "--base-unit",
            "USD",
            "--entity",
            "HOLDCO:HoldCo Inc.:USD",
            "--entity",
            "SUB-EU:Sub EU GmbH:EUR",
            "--json",
        ],
    );
    assert_eq!(code, 3, "{out}");
    let err = doc(&out);
    assert_eq!(text(&err, "refusal_id"), "FA-REF-003", "{out}");
    assert_eq!(text(&err, "class"), "refusal", "{out}");
    let fix = text(&err, "fix");
    assert!(
        fix.contains("fa book create")
            && fix.contains("--base-unit EUR")
            && !fix.contains("Concordat"),
        "expected fix to name `fa book create --base-unit EUR`, got: {fix}"
    );
    assert!(
        !bad_book.exists(),
        "refused book create must not leave a book directory behind"
    );

    // 2. `fa book create` with entities sharing the book's base_unit succeeds and `book info`
    // lists the registered legal entity codes.
    let good_book = dir.join("good-book");
    let (ok_code, ok_out, _) = fa(
        Some(&good_book),
        &[
            "book",
            "create",
            "--name",
            "Single Functional Currency Group",
            "--base-unit",
            "USD",
            "--entity",
            "HOLDCO:HoldCo Inc.:USD",
            "--entity",
            "SUB-US:Sub US LLC",
            "--json",
        ],
    );
    assert_eq!(ok_code, 0, "{ok_out}");
    let (info_code, info_out, _) = fa(Some(&good_book), &["book", "info", "--json"]);
    assert_eq!(info_code, 0, "{info_out}");
    let info = doc(&info_out);
    let entities = arr(&info, "entities");
    assert_eq!(entities.len(), 2, "{info_out}");

    Ok(())
}

/// fa-s7x: a draft's intents reach trunk only through another principal's
/// promotion. Planning journals the rehearsed intent and posts nothing; the
/// owner cannot promote it (FA-REF-008) and an unconfirmed promotion is
/// refused (FA-REF-007); a controller's confirmed promotion posts the exact
/// planned entry, its retry is the recorded promotion, and the promoted
/// draft takes no further intents (FA-REF-158).
#[test]
fn atomic_batches_enter_drafts_together_and_promote_with_retained_order() -> std::io::Result<()> {
    use fa::{Book, BookKeys, Entropy};

    let dir = tmp("atomic-batch-draft")?;
    let path = dir.join("book");
    let run = |args: &[&str]| {
        let mut argv = vec!["--book", "book"];
        argv.extend_from_slice(args);
        argv.push("--json");
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&dir)
            .args(&argv)
            .env_remove("FA_BOOK")
            .output()
            .expect("run fa");
        let code = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        check_robot_output(&argv, code, &stdout);
        eprintln!(
            "$ fa {} -> {code}\n{}{}",
            argv.join(" "),
            stdout,
            String::from_utf8_lossy(&output.stderr)
        );
        (code, stdout)
    };
    assert_eq!(run(&["book", "create", "--name", "Atomic Draft Co"]).0, 0);
    write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    assert_eq!(run(&["chart", "import", "chart.json"]).0, 0);
    assert_eq!(run(&["period", "create", "--fiscal-year", "2026"]).0, 0);
    assert_eq!(run(&["period", "open", "FY2026-P03"]).0, 0);
    let evidence = source_doc(&dir, &path);
    let keys = BookKeys::load(&path.join("book.keys")).unwrap();
    let open = || Book::open_dir(&path, keys.clone(), Entropy::production()).unwrap();
    let actor = "batch-agent";
    let invoice_vid = fa_model::entry_vid(
        open().context().book_id,
        &fa_model::principal_vid(actor).0.to_le_bytes(),
        b"draft-invoice",
    );
    let invoice_hex = format!("{:032x}", invoice_vid.0);
    let invoice = format!(
        r#"{{"effective_date":"2026-03-15","idempotency_key":"draft-invoice","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1200","amount":"50.00 USD"}},{{"side":"credit","account":"4000","amount":"50.00 USD"}}]}}"#
    );
    let receipt = format!(
        r#"{{"effective_date":"2026-03-16","idempotency_key":"draft-receipt","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"20.00 USD"}},{{"side":"credit","account":"1200","amount":"20.00 USD","settles":[{{"entry":"{invoice_hex}","ordinal":0,"amount":"20.00 USD"}}]}}]}}"#
    );
    write(
        &dir,
        "batch.json",
        &format!(r#"{{"idempotency_key":"atomic-agent","intents":[{invoice},{receipt}]}}"#),
    );
    let (code, issued) = run(&[
        "capability",
        "issue",
        "--holder",
        actor,
        "--profile",
        "agent",
        "--op",
        "read",
        "--op",
        "post",
        "--out",
        "agent.token",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "post",
    ]);
    assert_eq!(code, 0, "{issued}");
    assert_eq!(
        run(&["--token", "agent.token", "draft", "new", "invoices"]).0,
        0
    );
    let before = book_head(&open());
    let (code, rehearsal) = run(&["--token", "agent.token", "batch", "--intent", "batch.json"]);
    assert_eq!(code, 0, "{rehearsal}");
    assert_eq!(field(&rehearsal, "event"), Some("batch_plan"));
    assert_eq!(
        book_head(&open()),
        before,
        "Agent trunk rehearsal publishes nothing"
    );
    let append = [
        "--token",
        "agent.token",
        "batch",
        "--intent",
        "batch.json",
        "--draft",
        "invoices",
    ];
    let (code, planned) = run(&append);
    assert_eq!(code, 0, "{planned}");
    let rows: Vec<_> = planned.lines().map(doc).collect();
    assert_eq!(rows.len(), 2, "{planned}");
    assert_eq!(text(&rows[0], "entry"), invoice_hex);
    assert_eq!(
        text(&rows[0], "control_entry"),
        text(&rows[1], "control_entry")
    );
    assert_eq!(int(&rows[0], "recorded_at"), int(&rows[1], "recorded_at"));
    assert_eq!(
        book_head(&open()).0,
        before.0 + 1,
        "the append is one publication"
    );
    let view = open()
        .draft(
            &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
            "invoices",
        )
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(view.intents.len(), 2);
    let held = view.intents[0].resolved_entry.as_ref().unwrap();
    assert_eq!(
        view.intents[1].intent.proposal().legs[1].settles[0]
            .target
            .entry_digest,
        held.entry_digest
    );
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    assert!(
        open()
            .read_entry(&read_cap, invoice_vid)
            .unwrap()
            .unwrap()
            .is_none()
    );
    let before = book_head(&open());
    let (code, retry) = run(&append);
    assert_eq!(code, 0, "{retry}");
    assert!(
        retry
            .lines()
            .all(|line| field(line, "already_recorded") == Some("true"))
    );
    assert_eq!(
        book_head(&open()),
        before,
        "fresh sealing salts preserve the original retry"
    );
    write(
        &dir,
        "reordered.json",
        &format!(r#"{{"idempotency_key":"atomic-agent","intents":[{receipt},{invoice}]}}"#),
    );
    let (code, refusal) = run(&[
        "--token",
        "agent.token",
        "batch",
        "--intent",
        "reordered.json",
        "--draft",
        "invoices",
    ]);
    assert_eq!(code, 6, "{refusal}");
    assert!(
        refusal.contains(fa_journal::refusal::code::IDEMPOTENCY_CONFLICT),
        "{refusal}"
    );
    assert_eq!(book_head(&open()), before);
    let invalid = invoice
        .replace("50.00 USD", "60.00 USD")
        .replace("draft-invoice", "new-invoice");
    let unbalanced = receipt
        .replace("draft-receipt", "invalid-receipt")
        .replace("20.00 USD", "999.00 USD");
    write(
        &dir,
        "invalid.json",
        &format!(r#"{{"idempotency_key":"invalid-batch","intents":[{invalid},{unbalanced}]}}"#),
    );
    let (code, refusal) = run(&[
        "--token",
        "agent.token",
        "batch",
        "--intent",
        "invalid.json",
        "--draft",
        "invoices",
    ]);
    assert_eq!(code, 3, "{refusal}");
    assert_eq!(book_head(&open()), before);
    assert_eq!(
        open()
            .draft(
                &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                "invoices",
            )
            .unwrap()
            .unwrap()
            .unwrap(),
        view,
        "no member of a refused batch enters the draft"
    );
    let (code, review) = run(&[
        "close",
        "dry-run",
        "--period",
        "FY2026-P03",
        "--draft",
        "invoices",
        "--certificate-out",
        "batch-draft.cert",
    ]);
    assert_eq!(code, 0, "{review}");
    let reviewed = doc(review.lines().next().unwrap());
    assert_eq!(int(&reviewed, "plans"), Some(2));
    assert_eq!(arr(&reviewed, "entries").len(), 2);
    let certificate =
        fa::DraftDiffCertificate::decode(&std::fs::read(dir.join("batch-draft.cert"))?).unwrap();
    assert_eq!(
        certificate.source().plans.len(),
        1,
        "one source control binds both members"
    );
    let before_denial = book_head(&open());
    let draft_before_denial = open()
        .draft(
            &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
            "invoices",
        )
        .unwrap()
        .unwrap()
        .unwrap();
    // An Agent cannot supply host confirmation. Leave that forbidden override
    // out so this valid request reaches the actual promotion authority guard.
    let (code, refusal) = run(&["--token", "agent.token", "draft", "promote", "invoices"]);
    assert_eq!(code, 7, "{refusal}");
    assert!(refusal.contains(fa_journal::refusal::code::CAPABILITY));
    assert_eq!(book_head(&open()), before_denial);
    assert_eq!(
        open()
            .draft(
                &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                "invoices",
            )
            .unwrap()
            .unwrap()
            .unwrap(),
        draft_before_denial
    );
    let (code, promoted) = run(&[
        "draft",
        "promote",
        "invoices",
        "--as",
        "controller",
        "--yes",
    ]);
    assert_eq!(code, 0, "{promoted}");
    let stored = open()
        .read_entry(&read_cap, invoice_vid)
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(stored.0, *held);
    let after = book_head(&open());
    let (code, retry) = run(&append);
    assert_eq!(code, 0, "{retry}");
    assert!(
        retry
            .lines()
            .all(|line| field(line, "already_recorded") == Some("true"))
    );
    assert_eq!(book_head(&open()), after);
    let (code, replayed) = run(&["replay", "batch-draft.cert"]);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(
        doc(&replayed),
        reviewed,
        "historical batch review survives promotion"
    );
    assert_eq!(book_head(&open()), after);
    let (code, tb) = run(&["tb", "--period", "FY2026-P03"]);
    assert_eq!(code, 0, "{tb}");
    let tb = doc(&tb);
    let receivable = arr(&tb, "rows")
        .iter()
        .find(|row| text(row, "code") == "1200")
        .unwrap();
    assert_eq!(text(receivable, "debits"), "50.00 USD");
    assert_eq!(text(receivable, "credits"), "20.00 USD");
    Ok(())
}

#[test]
fn a_draft_reaches_trunk_only_through_another_principals_promotion() -> std::io::Result<()> {
    let dir = tmp("draft-flow")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String, String) {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(book.as_path()), &argv);
        eprintln!("$ fa {} -> {code}\n{out}{err}", argv.join(" "));
        (code, out, err)
    };
    assert_eq!(run(&["book", "create", "--name", "Draft Co"]).0, 0);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","leaf":true,"unit":"USD"}]}"#,
    );
    assert_eq!(run(&["chart", "import", &chart]).0, 0);
    assert_eq!(run(&["period", "create", "--fiscal-year", "2026"]).0, 0);
    assert_eq!(run(&["period", "open", "FY2026-P03"]).0, 0);
    let source = write(&dir, "invoice.txt", "INVOICE 1 (draft flow)");
    let (code, out, _) = run(&[
        "document",
        "add",
        &source,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
    ]);
    assert_eq!(code, 0, "{out}");
    let ev = field(&out, "oid").unwrap_or_default().to_string();
    let intent = |key: &str| {
        format!(
            r#"{{"effective_date":"2026-03-15","idempotency_key":"{key}","evidence":["{ev}"],"legs":[{{"side":"debit","account":"6000","amount":"25.00 USD"}},{{"side":"credit","account":"1000","amount":"25.00 USD"}}]}}"#
        )
    };
    let rent = write(&dir, "rent.json", &intent("draft-flow-rent"));
    let (code, out, _) = run(&["draft", "new", "march", "--as", "preparer"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("draft_opened"));
    let (code, out, _) = run(&[
        "post", "--intent", &rent, "--draft", "march", "--as", "preparer",
    ]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("draft_planned"));
    let entry = field(&out, "entry").unwrap_or_default().to_string();
    assert_eq!(entry.len(), 32, "{out}");
    let (code, out, _) = run(&["entry", "show", &entry]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        field(&out, "found"),
        Some("false"),
        "a planned intent is not a trunk entry: {out}"
    );
    // FA-INV-07.branch: --branch draft:<name> reads the draft's rehearsal
    // (trunk with its planned intents posted) and names it in the
    // coordinate; trunk reads never see the planned entry.
    let rent_debits = |argv: &[&str]| {
        let (code, out, _) = run(argv);
        assert_eq!(code, 0, "{argv:?}: {out}");
        let line = json::parse(out.lines().last().unwrap_or_default()).unwrap_or(Json::Null);
        let branch = line
            .get("coordinate")
            .and_then(|c| c.get("branch"))
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string();
        let debits = arr(&doc(&out), "rows")
            .iter()
            .find(|r| text(r, "code") == "6000")
            .map_or_else(String::new, |r| text(r, "debits").to_string());
        (branch, debits)
    };
    assert_eq!(
        rent_debits(&["tb", "--period", "FY2026-P03", "--branch", "draft:march"]),
        ("draft:march".to_string(), "25.00 USD".to_string())
    );
    let (trunk_branch, trunk_debits) = rent_debits(&["tb", "--period", "FY2026-P03"]);
    assert_eq!(trunk_branch, "trunk");
    assert!(
        trunk_debits.is_empty() || trunk_debits == "0.00 USD",
        "trunk never sees the draft: {trunk_debits}"
    );
    let legs = |argv: &[&str]| {
        let (code, out, _) = run(argv);
        assert_eq!(code, 0, "{argv:?}: {out}");
        Json::Arr(arr(&doc(&out), "rows").to_vec()).render()
    };
    let count = "MATCH (l:Leg) RETURN COUNT(*) AS legs";
    let in_draft = format!("{count} AT BRANCH 'draft:march'");
    assert_eq!(legs(&["query", &in_draft]), "[[2]]");
    assert_eq!(legs(&["query", count, "--branch", "draft:march"]), "[[2]]");
    assert_eq!(legs(&["query", count]), "[[0]]");

    let (code, out, _) = run(&["draft", "promote", "march", "--as", "preparer", "--yes"]);
    assert_eq!(code, 7, "{out}");
    assert!(
        out.contains("FA-REF-008"),
        "the owner never promotes: {out}"
    );
    let (code, out, _) = run(&["draft", "promote", "march", "--as", "controller"]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("FA-REF-007"), "promotion is confirmed: {out}");
    let (code, out, _) = run(&["draft", "promote", "march", "--as", "controller", "--yes"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("draft_promoted"));
    assert!(
        out.contains(&entry),
        "the planned entry is the promoted one: {out}"
    );
    assert_eq!(field(&out, "already_recorded"), Some("false"));
    let (code, out, _) = run(&["entry", "show", &entry]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "found"), Some("true"), "promoted: {out}");
    let (code, out, _) = run(&["draft", "promote", "march", "--as", "controller", "--yes"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "already_recorded"), Some("true"));
    let late = write(&dir, "late.json", &intent("draft-flow-late"));
    let (code, out, _) = run(&[
        "post", "--intent", &late, "--draft", "march", "--as", "preparer",
    ]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("FA-REF-158"), "{out}");
    let (code, out, _) = run(&["draft", "show", "march"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"state\":\"promoted\""), "{out}");
    Ok(())
}

/// fa-r3q: `fa --token <file>` without a daemon binds the command to the
/// token's principal and journaled capability: the envelope says
/// `issued-token`, an Agent token cannot post to trunk but can plan into its
/// own draft, `--as`/`--grant` beside a token are refused, and a revoked
/// token's next write is FA-REF-023.
#[test]
fn a_token_session_binds_the_cli_to_its_issued_capability() -> std::io::Result<()> {
    let dir = tmp("token-cli")?;
    // A token session confines host paths to its working directory
    // (relative paths only), so every command runs in `dir`.
    let run = |args: &[&str]| -> (i32, String, String) {
        let mut argv = vec!["--book", "book"];
        argv.extend_from_slice(args);
        argv.push("--json");
        let out = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&dir)
            .args(&argv)
            .env_remove("FA_BOOK")
            .output()
            .expect("run fa");
        let code = out.status.code().unwrap_or(-1);
        let (out, err) = (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        );
        check_robot_output(&argv, code, &out);
        eprintln!("$ fa {} -> {code}\n{out}{err}", argv.join(" "));
        (code, out, err)
    };
    assert_eq!(run(&["book", "create", "--name", "Token Co"]).0, 0);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","leaf":true,"unit":"USD"}]}"#,
    );
    assert_eq!(run(&["chart", "import", &chart]).0, 0);
    assert_eq!(run(&["period", "create", "--fiscal-year", "2026"]).0, 0);
    assert_eq!(run(&["period", "open", "FY2026-P03"]).0, 0);
    assert_eq!(
        run(&[
            "dimension",
            "add",
            "cost_center",
            "AUDIT",
            "--name",
            "Audit"
        ])
        .0,
        0
    );
    let source = write(&dir, "invoice.txt", "INVOICE 9 (token session)");
    let (code, out, _) = run(&[
        "document",
        "add",
        &source,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
    ]);
    assert_eq!(code, 0, "{out}");
    let ev = field(&out, "oid").unwrap_or_default().to_string();
    let token = dir.join("agent-9.token").display().to_string();
    let (code, out, _) = run(&[
        "capability",
        "issue",
        "--holder",
        "agent-9",
        "--profile",
        "agent",
        "--op",
        "read",
        "--op",
        "post",
        "--out",
        &token,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "post",
    ]);
    assert_eq!(code, 0, "{out}");
    let commitment = field(&out, "commitment").unwrap_or_default().to_string();

    let (code, out, _) = run(&["--token", &token, "tb", "--period", "FY2026-P03"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"posture\":\"issued-token\""), "{out}");
    assert!(out.contains("\"principal\":\"agent-9\""), "{out}");
    write(
        &dir,
        "rent.json",
        &format!(
            r#"{{"effective_date":"2026-03-15","idempotency_key":"token-cli-rent","evidence":["{ev}"],"legs":[{{"side":"debit","account":"6000","amount":"4.00 USD"}},{{"side":"credit","account":"1000","amount":"4.00 USD"}}]}}"#
        ),
    );
    let (code, out, _) = run(&["--token", "agent-9.token", "post", "--intent", "rent.json"]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("FA-REF-013"), "{out}");
    assert_eq!(run(&["--token", &token, "draft", "new", "agent-9"]).0, 0);
    let (code, out, _) = run(&[
        "--token",
        &token,
        "post",
        "--intent",
        "rent.json",
        "--draft",
        "agent-9",
    ]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("draft_planned"), "{out}");
    for flag in ["--as", "--grant"] {
        let (code, out, _) = run(&["--token", &token, flag, "post", "draft", "list"]);
        assert_eq!(code, 2, "{flag}: {out}");
    }
    let (code, out, _) = run(&[
        "capability",
        "revoke",
        "--commitment",
        &commitment,
        "--grant",
        "issue_capability",
        "--yes",
    ]);
    assert_eq!(code, 0, "{out}");
    let (code, out, _) = run(&["--token", &token, "draft", "new", "after"]);
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("FA-REF-023"), "{out}");

    // fa-5npo: Auditor profile template requires redaction caveat and pins known_at <= S,
    // refusing reads at later frontiers.
    let (code, out, _) = run(&[
        "capability",
        "issue",
        "--holder",
        "auditor-missing-redaction",
        "--profile",
        "auditor",
        "--out",
        "auditor-bad.token",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "verify",
        "--grant",
        "produce",
        "--grant",
        "witness",
    ]);
    assert_eq!(
        code, 2,
        "Auditor without --redaction must be refused: {out}"
    );
    let (_, info, _) = run(&["book", "info"]);
    let pin_seq = field(&info, "known_at").unwrap_or("1").to_string();
    let auditor_path = "auditor-pinned.token";
    let (code, out, _) = run(&[
        "capability",
        "issue",
        "--holder",
        "auditor-1",
        "--profile",
        "auditor",
        "--op",
        "read",
        "--op",
        "verify",
        "--op",
        "produce",
        "--redaction",
        "1",
        "--known-at-most",
        &pin_seq,
        "--out",
        auditor_path,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "verify",
        "--grant",
        "produce",
    ]);
    assert_eq!(code, 0, "Auditor issuance: {out}");
    // Post a new entry after the pin, then verify the pinned Auditor token can read at <= pin_seq
    // and is refused at the new head.
    write(
        &dir,
        "after-pin.json",
        &format!(
            r#"{{"effective_date":"2026-03-16","idempotency_key":"after-auditor-pin","evidence":["{ev}"],"legs":[{{"side":"debit","account":"6000","amount":"5.00 USD"}},{{"side":"credit","account":"1000","amount":"5.00 USD"}}]}}"#
        ),
    );
    let (code, out, _) = run(&["post", "--intent", "after-pin.json", "--grant", "post"]);
    assert_eq!(code, 0, "{out}");
    let (code, out, _) = run(&[
        "--token",
        auditor_path,
        "tb",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &pin_seq,
    ]);
    assert_eq!(code, 0, "pinned Auditor reads at pin_seq: {out}");
    let (code, out, _) = run(&["--token", auditor_path, "tb", "--period", "FY2026-P03"]);
    assert_eq!(code, 7, "pinned Auditor refused at later head: {out}");
    assert!(out.contains("FA-REF-011"), "{out}");
    assert!(out.contains("the token is pinned at <="), "{out}");
    let refused_head = json::parse(out.trim_end()).unwrap();
    assert_eq!(refused_head.get("book"), Some(&Json::Null));
    assert_eq!(refused_head.get("coordinate"), Some(&Json::Null));
    let (instant_exit, instant_out, _) = run(&[
        "--token",
        auditor_path,
        "tb",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        "2026-03-15T00:00:00Z",
    ]);
    let (summary_exit, summary_out, _) = run(&[
        "--token",
        auditor_path,
        "tb",
        "--summary",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &pin_seq,
    ]);
    assert!(
        instant_exit == 7 && instant_out.contains("FA-REF-011") && summary_exit == 0,
        "instant exit {instant_exit}: {instant_out}\nsummary exit {summary_exit}: {summary_out}",
    );
    let refused_instant = json::parse(instant_out.trim_end()).unwrap();
    assert_eq!(refused_instant.get("book"), Some(&Json::Null));
    assert_eq!(refused_instant.get("coordinate"), Some(&Json::Null));
    assert_eq!(field(&summary_out, "event"), Some("summary_trial_balance"));
    assert_eq!(field(&summary_out, "known_at"), Some(pin_seq.as_str()));

    assert_eq!(run(&["period", "create", "--fiscal-year", "2027"]).0, 0);
    let (year_exit, year_out, _) = run(&[
        "--token",
        auditor_path,
        "tb",
        "--fiscal-year",
        "2026",
        "--as-known-at",
        &pin_seq,
    ]);
    assert_eq!(year_exit, 0, "{year_out}");
    assert_eq!(field(&year_out, "known_at"), Some(pin_seq.as_str()));
    let (later_year_exit, later_year_out, _) = run(&[
        "--token",
        auditor_path,
        "tb",
        "--fiscal-year",
        "2027",
        "--as-known-at",
        &pin_seq,
    ]);
    assert_eq!(later_year_exit, 2, "{later_year_out}");
    assert!(
        later_year_out.contains("no periods selected"),
        "{later_year_out}"
    );
    let scoped = |args: &[&str], selection: &[&str]| {
        let mut argv = vec!["--token", auditor_path];
        argv.extend(args);
        argv.extend(selection);
        run(&argv)
    };
    let dimensional = ["tb", "--dimension", "cost_center=AUDIT"];
    let registers = ["verify", "registers", "--functional"];
    let fixed_year = ["--fiscal-year", "2026", "--as-known-at", &pin_seq];
    let (dimension_exit, dimension_out, _) = scoped(&dimensional, &fixed_year);
    let (register_exit, register_out, _) = scoped(&registers, &fixed_year);
    assert!(
        dimension_exit == 0 && register_exit == 0,
        "dimension exit {dimension_exit}: {dimension_out}\nregister exit {register_exit}: {register_out}"
    );
    assert_eq!(field(&dimension_out, "known_at"), Some(pin_seq.as_str()));
    assert_eq!(field(&register_out, "known_at"), Some(pin_seq.as_str()));
    for flags in [&dimensional[..], &registers[..]] {
        let (exit, out, _) = scoped(flags, &["--fiscal-year", "2027", "--as-known-at", &pin_seq]);
        assert_eq!(exit, 2, "{out}");
        assert!(out.contains("no periods selected"), "{out}");
    }
    for flags in [
        &dimensional[..],
        &registers[..],
        &["tb", "--functional"][..],
    ] {
        let (exit, out, _) = scoped(flags, &["--period", "FY2026-P03"]);
        assert_eq!(exit, 7, "{out}");
        assert!(out.contains("FA-REF-011"), "{out}");
        let refused = json::parse(out.trim_end()).unwrap();
        assert_eq!(refused.get("book"), Some(&Json::Null), "{out}");
        assert_eq!(refused.get("coordinate"), Some(&Json::Null), "{out}");
    }
    Ok(())
}

/// FA-INV-01 per-entity: in a multi-entity book `fa verify entities`
/// refolds each period's per-legal-entity register and proves it against
/// the journal; the kernel already refuses a leg without a declared entity
/// at commit, so the verification is the derived-state half.
#[test]
fn verify_entities_proves_each_legal_entitys_register_by_refold() -> std::io::Result<()> {
    let dir = tmp("entities")?;
    let book = dir.join("book");
    let run = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.push("--json");
        fa(Some(&book), &argv)
    };
    let (code, out, _) = run(&[
        "book",
        "create",
        "--name",
        "Two Entities",
        "--base-unit",
        "USD",
        "--entity",
        "HOLDCO:HoldCo Inc.:USD",
        "--entity",
        "SUB-US:Sub US LLC",
    ]);
    assert_eq!(code, 0, "{out}");
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"}]}"#,
    );
    assert_eq!(run(&["chart", "import", &chart]).0, 0);
    assert_eq!(run(&["period", "create", "--fiscal-year", "2026"]).0, 0);
    assert_eq!(run(&["period", "open", "FY2026-P03"]).0, 0);
    let source = write(&dir, "sales.txt", "Sales of both entities");
    let (code, out, _) = run(&[
        "document",
        "add",
        &source,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
    ]);
    assert_eq!(code, 0, "{out}");
    let evidence = text(&doc(&out), "oid").to_string();
    let post = |key: &str, entity: Option<&str>, amount: &str| {
        let entity = entity.map_or(String::new(), |code| format!(r#","entity":"{code}""#));
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"idempotency_key":"{key}","effective_date":"2026-03-10","legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"{entity}}},{{"side":"credit","account":"4000","amount":"{amount} USD"{entity}}}]}}"#
            ),
        );
        run(&["post", "--intent", &intent, "--evidence", &evidence])
    };
    assert_eq!(post("holdco-sale", Some("HOLDCO"), "10.00").0, 0);
    assert_eq!(post("sub-sale", Some("SUB-US"), "4.00").0, 0);
    // The commit-time half: a leg naming no entity is refused.
    let (code, out, _) = post("no-entity", None, "1.00");
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("names no legal entity"), "{out}");

    let (code, out, _) = run(&["verify", "entities", "--period", "FY2026-P03"]);
    assert_eq!(code, 0, "{out}");
    let line = json::parse(out.lines().last().unwrap_or_default()).unwrap_or(Json::Null);
    assert_eq!(text(&line, "event"), "entities_verified", "{out}");
    let periods = arr(&doc(&out), "periods").to_vec();
    assert_eq!(periods.len(), 1, "{out}");
    let check = &periods[0];
    assert_eq!(text(check, "period"), "FY2026-P03");
    assert_eq!(check.get("green"), Some(&Json::Bool(true)), "{out}");
    assert_eq!(int(check, "entries_checked"), Some(2), "{out}");
    // Two accounts in two entities.
    assert_eq!(int(check, "cells_checked"), Some(4), "{out}");
    assert!(arr(check, "findings").is_empty(), "{out}");
    assert_eq!(text(check, "fold_digest").len(), 64, "{out}");

    // The whole year in one call says of March what March alone said, and of
    // every other period that it holds no entry.
    let (code, out, _) = run(&["verify", "entities", "--fiscal-year", "2026"]);
    assert_eq!(code, 0, "{out}");
    let year = arr(&doc(&out), "periods").to_vec();
    assert!(year.len() >= 12, "{out}");
    for period in &year {
        if text(period, "period") == "FY2026-P03" {
            assert_eq!(period, check, "{out}");
        } else {
            assert_eq!(int(period, "entries_checked"), Some(0), "{out}");
            assert_eq!(period.get("green"), Some(&Json::Bool(true)), "{out}");
        }
    }

    // An unknown period is refused, not an empty green.
    let (code, out, _) = run(&["verify", "entities", "--period", "FY2099-P01"]);
    assert_eq!(code, 7, "{out}");
    Ok(())
}

/// fa-76hy, plan §12.3: `fa consolidate` over a three-entity book. P owns
/// 80% of S1 and all of S2 (journaled OWNS edges); the accounts are read by
/// role. The intercompany fee eliminates, each subsidiary's capital
/// eliminates against the one investment account, and the NCI takes 20% of
/// S1's capital and of its 40.00 of unclosed earnings on the balance sheet.
/// The income statement is March's activity alone (S1's February sale stays
/// out of it), with 20% of S1's 30.00 of March earnings charged to the NCI,
/// and consolidated equity is proved. A missing role, a one-sided charge, a
/// one-entity book and an unknown period are refused; the earlier prefix
/// reruns to the same digest.
#[test]
fn consolidate_eliminates_a_groups_intercompany_and_investments_and_allocates_the_nci()
-> std::io::Result<()> {
    let dir = tmp("consolidate")?;
    let book = dir.join("book");
    let run = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        eprintln!("$ fa {} -> {code}\n{out}{err}", argv.join(" "));
        (code, out)
    };
    let (code, out) = run(&[
        "book",
        "create",
        "--name",
        "Group Co",
        "--base-unit",
        "USD",
        "--entity",
        "P:Parent Co",
        "--entity",
        "S1:Sub One",
        "--entity",
        "S2:Sub Two",
    ]);
    assert_eq!(code, 0, "{out}");
    // Every consolidation role but the NCI income allocation, which is
    // assigned after the first run is refused for it.
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
{"code":"1300","name":"Due from affiliates","type":"Asset","unit":"USD","roles":["intercompany"]},
{"code":"1500","name":"Investments in subsidiaries","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},
{"code":"2300","name":"Due to affiliates","type":"Liability","unit":"USD","roles":["intercompany"]},
{"code":"3000","name":"Share capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},
{"code":"3200","name":"Noncontrolling interest","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},
{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
{"code":"4300","name":"Intercompany fees","type":"Revenue","unit":"USD","roles":["intercompany_activity"]},
{"code":"5000","name":"Operating expense","type":"Expense","unit":"USD"},
{"code":"5300","name":"Intercompany fee expense","type":"Expense","unit":"USD","roles":["intercompany_activity"]},
{"code":"5900","name":"Net income attributable to NCI","type":"Expense","unit":"USD"}]}"#,
    );
    let (code, out) = run(&["chart", "import", &chart]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(run(&["period", "create", "--fiscal-year", "2026"]).0, 0);
    assert_eq!(run(&["period", "open", "FY2026-P02"]).0, 0);
    assert_eq!(run(&["period", "open", "FY2026-P03"]).0, 0);
    let source = write(&dir, "group.txt", "Group capital, investments and fees");
    let (code, out) = run(&[
        "document",
        "add",
        &source,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
    ]);
    assert_eq!(code, 0, "{out}");
    let evidence = text(&doc(&out), "oid").to_string();
    // legs: (side, account, amount, entity)
    let post = |key: &str, date: &str, legs: &[(&str, &str, &str, &str)]| {
        let legs: Vec<String> = legs
            .iter()
            .map(|(side, account, amount, entity)| {
                format!(
                    r#"{{"side":"{side}","account":"{account}","amount":"{amount} USD","entity":"{entity}"}}"#
                )
            })
            .collect();
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{date}","legs":[{}]}}"#,
                legs.join(",")
            ),
        );
        run(&["post", "--intent", &intent, "--evidence", &evidence])
    };
    for (key, legs) in [
        (
            "p-capital",
            vec![
                ("debit", "1000", "1000.00", "P"),
                ("credit", "3000", "1000.00", "P"),
            ],
        ),
        // P pays 400.00 for 80% of S1; outside holders pay 100.00.
        (
            "s1-formed",
            vec![
                ("debit", "1500", "400.00", "P"),
                ("credit", "1000", "400.00", "P"),
                ("debit", "1000", "500.00", "S1"),
                ("credit", "3000", "500.00", "S1"),
            ],
        ),
        (
            "s2-formed",
            vec![
                ("debit", "1500", "200.00", "P"),
                ("credit", "1000", "200.00", "P"),
                ("debit", "1000", "200.00", "S2"),
                ("credit", "3000", "200.00", "S2"),
            ],
        ),
        (
            "s1-trade",
            vec![
                ("debit", "1000", "60.00", "S1"),
                ("debit", "5000", "40.00", "S1"),
                ("credit", "4000", "100.00", "S1"),
            ],
        ),
        // P charges S1 a 30.00 fee, booked by both.
        (
            "ic-fee",
            vec![
                ("debit", "1300", "30.00", "P"),
                ("credit", "4300", "30.00", "P"),
                ("debit", "5300", "30.00", "S1"),
                ("credit", "2300", "30.00", "S1"),
            ],
        ),
        (
            "s2-loss",
            vec![
                ("debit", "5000", "25.00", "S2"),
                ("credit", "1000", "25.00", "S2"),
            ],
        ),
    ] {
        let (code, out) = post(key, "2026-03-10", &legs);
        assert_eq!(code, 0, "{key}: {out}");
    }
    // S1's February sale: on the balance sheet, not in March's income.
    let (code, out) = post(
        "s1-february",
        "2026-02-15",
        &[
            ("debit", "1000", "10.00", "S1"),
            ("credit", "4000", "10.00", "S1"),
        ],
    );
    assert_eq!(code, 0, "{out}");
    for (owned, pct) in [("S1", "8000/10000"), ("S2", "10000/10000")] {
        let (code, out) = run(&[
            "party",
            "relate",
            "P",
            owned,
            "--kind",
            "owns",
            "--basis",
            "equity_voting",
            "--valid-from",
            "2026-01-01",
            "--pct",
            pct,
        ]);
        assert_eq!(code, 0, "{out}");
    }

    // Planted: S1 is partly owned and no account holds the NCI income role.
    let (code, out) = run(&["consolidate", "--period", "FY2026-P03"]);
    assert_eq!(code, 3, "{out}");
    let refused = doc(&out);
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-194", "{out}");
    assert!(
        out.contains("noncontrolling_interest_income")
            && text(&refused, "fix").contains("fa chart role"),
        "{out}"
    );
    let (code, out) = run(&["chart", "role", "5900", "noncontrolling_interest_income"]);
    assert_eq!(code, 0, "{out}");

    let (code, out) = run(&["consolidate", "--period", "FY2026-P03"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(r#""event":"consolidation_run""#), "{out}");
    let group = doc(&out);
    let at = int(&group, "known_at").unwrap_or_default();
    let digest = text(&group, "run_digest").to_string();
    assert_eq!(digest.len(), 64, "{out}");
    assert_eq!(text(&group, "effective_through"), "2026-03-31");
    assert_eq!(text(&group, "rounding_law"), "HalfEven");
    let members: Vec<(String, String, Option<i128>)> = arr(&group, "members")
        .iter()
        .map(|m| {
            (
                text(m, "code").to_string(),
                text(m, "parent").to_string(),
                int(m, "ownership_bps"),
            )
        })
        .collect();
    assert_eq!(
        members,
        vec![
            ("P".into(), String::new(), None),
            ("S1".into(), "P".into(), Some(8000)),
            ("S2".into(), "P".into(), Some(10000)),
        ]
    );
    let eliminations = arr(&group, "eliminations");
    let legs = |prefix: &str| -> Vec<(String, String, String, String)> {
        eliminations
            .iter()
            .find(|e| text(e, "code").starts_with(prefix))
            .map(|e| {
                arr(e, "legs")
                    .iter()
                    .map(|l| {
                        (
                            text(l, "entity").to_string(),
                            text(l, "code").to_string(),
                            text(l, "debits").to_string(),
                            text(l, "credits").to_string(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let leg = |e: &str, a: &str, d: &str, c: &str| {
        (e.to_string(), a.to_string(), d.to_string(), c.to_string())
    };
    // A group entry's legs follow Concordat's canonical order by entity id,
    // which derives from the book's id: compare them as sets.
    let sorted = |mut legs: Vec<(String, String, String, String)>| {
        legs.sort();
        legs
    };
    assert_eq!(eliminations.len(), 4, "{out}");
    assert_eq!(
        sorted(legs("ELIM-IC-GROUP-")),
        sorted(vec![
            leg("P", "1300", "0.00 USD", "30.00 USD"),
            leg("S1", "2300", "30.00 USD", "0.00 USD"),
            leg("P", "4300", "30.00 USD", "0.00 USD"),
            leg("S1", "5300", "0.00 USD", "30.00 USD"),
        ])
    );
    let s1 = |kind: &str| {
        eliminations
            .iter()
            .filter(|e| text(e, "code").starts_with(kind))
            .map(|e| text(e, "code").to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(s1("ELIM-EQ-").len(), 2, "{out}");
    assert_eq!(s1("ELIM-NCI-").len(), 1, "only S1 is partly owned: {out}");
    // S1's 500.00 of capital: 400.00 against P's investment, 100.00 NCI.
    let capital: Vec<_> = eliminations
        .iter()
        .filter(|e| text(e, "code").starts_with("ELIM-EQ-"))
        .map(|e| {
            arr(e, "legs")
                .iter()
                .map(|l| {
                    (
                        text(l, "entity").to_string(),
                        text(l, "code").to_string(),
                        text(l, "debits").to_string(),
                        text(l, "credits").to_string(),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(
        capital.contains(&vec![
            leg("S1", "3000", "500.00 USD", "0.00 USD"),
            leg("P", "1500", "0.00 USD", "400.00 USD"),
            leg("S1", "3200", "0.00 USD", "100.00 USD"),
        ]),
        "{out}"
    );
    assert!(
        capital.contains(&vec![
            leg("S2", "3000", "200.00 USD", "0.00 USD"),
            leg("P", "1500", "0.00 USD", "200.00 USD"),
        ]),
        "{out}"
    );
    // 20% of S1's 40.00 of unclosed earnings is the NCI's.
    assert_eq!(
        legs("ELIM-NCI-"),
        vec![
            leg("S1", "5900", "8.00 USD", "0.00 USD"),
            leg("S1", "3200", "0.00 USD", "8.00 USD"),
        ]
    );
    // March's income carries the fee both ways and 20% of S1's 30.00.
    let income: Vec<Vec<(String, String, String, String)>> = arr(&group, "income_eliminations")
        .iter()
        .map(|e| {
            arr(e, "legs")
                .iter()
                .map(|l| {
                    (
                        text(l, "entity").to_string(),
                        text(l, "code").to_string(),
                        text(l, "debits").to_string(),
                        text(l, "credits").to_string(),
                    )
                })
                .collect()
        })
        .map(sorted)
        .collect();
    assert_eq!(
        income,
        vec![
            sorted(vec![
                leg("P", "4300", "30.00 USD", "0.00 USD"),
                leg("S1", "5300", "0.00 USD", "30.00 USD"),
            ]),
            sorted(vec![
                leg("S1", "5900", "6.00 USD", "0.00 USD"),
                leg("S1", "3200", "0.00 USD", "6.00 USD"),
            ]),
        ],
        "{out}"
    );
    let equity = &arr(&group, "equity")[0];
    for (key, value) in [
        ("parent_total_equity", "1030.00 USD"),
        ("subsidiaries_total_equity", "715.00 USD"),
        ("equity_eliminations", "-708.00 USD"),
        ("non_controlling_interest_equity", "108.00 USD"),
        ("controlling_interest_equity", "1037.00 USD"),
        ("consolidated_total_equity", "1145.00 USD"),
    ] {
        assert_eq!(text(equity, key), value, "{key}: {out}");
    }
    let line = |statement: &str, code: &str| {
        group
            .get(statement)
            .map(|s| arr(s, "lines"))
            .unwrap_or_default()
            .iter()
            .find(|l| text(l, "code") == code)
            .and_then(|l| arr(l, "amounts").first())
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string()
    };
    // Cash 400.00 + 570.00 + 175.00; the intercompany balances and the
    // investments eliminate.
    assert_eq!(line("balance_sheet", "assets"), "1145.00 USD", "{out}");
    assert_eq!(line("balance_sheet", "liabilities"), "0.00 USD", "{out}");
    assert_eq!(
        line("balance_sheet", "total_equity"),
        "1145.00 USD",
        "{out}"
    );
    assert_eq!(line("balance_sheet", "balance_check"), "0.00 USD", "{out}");
    // March alone: S1's 100.00, without its February 10.00.
    assert_eq!(line("income_statement", "revenue"), "100.00 USD", "{out}");
    // 40.00 + 25.00 of operating expense and the NCI's 6.00: 29.00 is the parent's.
    assert_eq!(line("income_statement", "expense"), "71.00 USD", "{out}");
    assert_eq!(line("income_statement", "net_income"), "29.00 USD", "{out}");
    assert_eq!(
        group
            .get("balance_sheet")
            .map(|s| text(s, "scope").to_string()),
        Some("multi-entity-book-consolidated".to_string())
    );
    let column = group
        .get("income_statement")
        .map(|s| arr(s, "columns").to_vec())
        .unwrap_or_default();
    assert_eq!(
        column
            .iter()
            .map(|c| (
                text(c, "mode").to_string(),
                text(c, "effective_from").to_string(),
                text(c, "effective_through").to_string()
            ))
            .collect::<Vec<_>>(),
        vec![(
            "activity".to_string(),
            "2026-03-01".to_string(),
            "2026-03-31".to_string()
        )],
        "{out}"
    );

    // The same prefix reruns to the same run.
    let (code, again) = run(&["consolidate", "--period", "FY2026-P03"]);
    assert_eq!(code, 0, "{again}");
    assert_eq!(text(&doc(&again), "run_digest"), digest);

    // Certified (slice 2): the run is retained under a report certificate,
    // replays to its complete robot line byte for byte, and is Current until
    // a later contribution supersedes it.
    let earlier = at.to_string();
    let file = dir.join("consolidation.cert");
    let file_arg = file.display().to_string();
    let (code, certified) = run(&[
        "consolidate",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &earlier,
        "--certify",
        "--certificate-out",
        &file_arg,
    ]);
    assert_eq!(code, 0, "{certified}");
    let lines: Vec<&str> = certified.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "the run and its retained certificate: {certified}"
    );
    assert_eq!(field(lines[0], "event"), Some("consolidation_run"));
    assert_eq!(field(lines[1], "event"), Some("report_certificate"));
    let certificate = doc(lines[1]);
    let oid = text(&certificate, "oid").to_string();
    assert_eq!(oid.len(), 64, "{certified}");
    assert_eq!(field(lines[0], "certificate"), Some(oid.as_str()));
    assert_eq!(text(&certificate, "output_format"), "fa:consolidation:v1");
    assert_eq!(int(&certificate, "known_at"), Some(at));
    assert_eq!(text(&certificate, "file"), file_arg);
    assert_eq!(text(&doc(lines[0]), "run_digest"), digest);
    let original = format!("{}\n", lines[0]);
    let cert = format!("C:{oid}");
    let bytes = std::fs::read(&file)?;
    assert!(bytes.starts_with(fa::certificate::DECLARED_CONSOLIDATION_CERTIFICATE_FORMAT));
    assert_consolidation_certificate_replay_laws(&book, &bytes);
    let (code, replayed) = run(&["replay", &cert]);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed, original, "the complete robot line replays");
    let (code, replayed) = run(&["replay", &file_arg]);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed, original, "a new process replays the saved file");
    // Retention advanced HEAD. A fresh process must hydrate this explicit
    // earlier prefix before re-certifying, without changing a single byte.
    let (code, repeated) = run(&[
        "consolidate",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &earlier,
        "--certify",
    ]);
    assert_eq!(code, 0, "{repeated}");
    let repeated: Vec<&str> = repeated.lines().collect();
    assert_eq!(repeated.len(), 2);
    assert_eq!(format!("{}\n", repeated[0]), original);
    assert_eq!(
        text(&doc(repeated[1]), "bytes"),
        text(&certificate, "bytes"),
        "fixed-prefix certification is byte deterministic after reopening"
    );
    let (code, status) = run(&["certificate", "status", &cert]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(text(&doc(&status), "status"), "Current", "{status}");
    // Without a retained clock observation the instant must refuse.
    let (code, out) = run(&[
        "consolidate",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        "2026-03-31T00:00:00Z",
        "--certify",
    ]);
    assert_eq!(code, 3, "{out}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-151");

    // A reader can inspect the group, but publishing a certificate needs
    // Produce. The token session confines host files to its working directory.
    let token = dir.join("group-reader.token").display().to_string();
    let (code, out) = run(&[
        "capability",
        "issue",
        "--holder",
        "group-reader",
        "--profile",
        "human",
        "--op",
        "read",
        "--out",
        &token,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
    ]);
    assert_eq!(code, 0, "{out}");
    let token_run = |extra: &[&str]| {
        let mut argv = vec![
            "--book",
            "book",
            "--token",
            "group-reader.token",
            "consolidate",
            "--period",
            "FY2026-P03",
            "--json",
        ];
        argv.extend_from_slice(extra);
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&dir)
            .args(&argv)
            .env_remove("FA_BOOK")
            .output()
            .expect("run token-bound consolidation");
        let code = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        check_robot_output(&argv, code, &stdout);
        (code, stdout)
    };
    let (code, out) = token_run(&[]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("consolidation_run"));
    for flags in [
        vec!["--certify"],
        vec!["--certificate-out", "reader-must-not-write.cert"],
    ] {
        let (code, out) = token_run(&flags);
        assert_eq!(code, i32::from(fa_journal::exit::SAFETY), "{out}");
        assert_eq!(out.lines().count(), 1, "no report is disclosed: {out}");
        assert!(!dir.join("reader-must-not-write.cert").exists());
    }

    // These journaled controls do not contribute to March's consolidation:
    // the OWNS edge starts after March, cash is not a consolidation role,
    // and the economic event has not generated any accounting entry.
    let (code, out) = run(&[
        "party",
        "relate",
        "S1",
        "S2",
        "--kind",
        "owns",
        "--basis",
        "equity_voting",
        "--valid-from",
        "2026-04-01",
        "--pct",
        "10000/10000",
    ]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(&["chart", "role", "1000", "cash"]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(&[
        "event",
        "record",
        "--code",
        "UNPOSTED-SALE",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-03-12",
        "--evidence",
        &evidence,
        "--resource",
        "net:40.00 USD",
    ]);
    assert_eq!(code, 0, "{out}");
    let (code, status) = run(&["certificate", "status", &cert]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(text(&doc(&status), "status"), "Current", "{status}");
    assert!(arr(&doc(&status), "later_entries").is_empty());

    // Planted: a charge P books alone leaves the group's balances 5.00 out.
    let (code, out) = post(
        "p-alone",
        "2026-03-10",
        &[
            ("debit", "1300", "5.00", "P"),
            ("credit", "4300", "5.00", "P"),
        ],
    );
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(&["consolidate", "--period", "FY2026-P03"]);
    assert_eq!(code, 3, "{out}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-194", "{out}");
    assert!(
        out.contains("5.00 USD out of balance") && out.contains("P carries 35.00 USD on 1300"),
        "the refusal names the entity and the account: {out}"
    );
    // The charge is dated in the period: the certificate is superseded by it,
    // and still replays at its own prefix.
    let (code, status) = run(&["certificate", "status", &cert]);
    assert_eq!(code, 0, "{status}");
    let status = doc(&status);
    assert_eq!(text(&status, "status"), "SupersededBy", "{status:?}");
    assert_eq!(arr(&status, "later_entries").len(), 1, "{status:?}");
    let (code, replayed) = run(&["replay", &cert]);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed, original);
    // Reopen with the delta window retired. The old prefix still consolidates
    // to the original group even though the new charge prevents a HEAD report.
    {
        use fa::{Book, BookKeys, Entropy};
        let keys = BookKeys::load(&book.join("book.keys")).unwrap();
        let selected = fgdb_types::CommitSeq(u64::try_from(at).unwrap());
        let mut handle = Book::open_dir(&book, keys.clone(), Entropy::production()).unwrap();
        let head = book_head(&handle);
        assert!(selected < head);
        handle.compact_storage().unwrap();
        drop(handle);
        let reopened = Book::open_dir(&book, keys, Entropy::production()).unwrap();
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        assert!(
            !reopened
                .has_delta_since(&read_cap, selected)
                .unwrap()
                .unwrap()
        );
        assert_eq!(book_head(&reopened), head);
    }
    let (code, out) = run(&[
        "consolidate",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &earlier,
    ]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(text(&doc(&out), "run_digest"), digest, "{out}");

    // Complete the counterparty side and certify a new, balanced group.
    let (code, out) = post(
        "s1-counterparty",
        "2026-03-10",
        &[
            ("debit", "5300", "5.00", "S1"),
            ("credit", "2300", "5.00", "S1"),
        ],
    );
    assert_eq!(code, 0, "{out}");
    let (code, second) = run(&["consolidate", "--period", "FY2026-P03", "--certify"]);
    assert_eq!(code, 0, "{second}");
    let second: Vec<&str> = second.lines().collect();
    assert_eq!(second.len(), 2);
    let second_report = format!("{}\n", second[0]);
    let second_cert = format!("C:{}", text(&doc(second[1]), "oid"));
    assert_ne!(text(&doc(second[0]), "run_digest"), digest);
    let (code, status) = run(&["certificate", "status", &second_cert]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(text(&doc(&status), "status"), "Current", "{status}");

    // Removing an account role is a later contribution even if current
    // consolidation now refuses. Replay still uses the role at its prefix.
    let (code, out) = run(&[
        "chart",
        "role",
        "5900",
        "noncontrolling_interest_income",
        "--remove",
    ]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(&["consolidate", "--period", "FY2026-P03"]);
    assert_eq!(code, 3, "{out}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-194");
    let (code, status) = run(&["certificate", "status", &second_cert]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(text(&doc(&status), "status"), "SupersededBy", "{status}");
    assert_eq!(arr(&doc(&status), "later_entries").len(), 1);
    let (code, replayed) = run(&["replay", &second_cert]);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed, second_report);
    let (code, out) = run(&["chart", "role", "5900", "noncontrolling_interest_income"]);
    assert_eq!(code, 0, "{out}");
    let (code, status) = run(&["certificate", "status", &second_cert]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(text(&doc(&status), "status"), "SupersededBy", "{status}");
    assert_eq!(
        arr(&doc(&status), "later_entries").len(),
        2,
        "restoring the role does not erase either later contributing entry"
    );

    let (code, third) = run(&["consolidate", "--period", "FY2026-P03", "--certify"]);
    assert_eq!(code, 0, "{third}");
    let third: Vec<&str> = third.lines().collect();
    assert_eq!(third.len(), 2);
    let third_report = format!("{}\n", third[0]);
    let third_cert = format!("C:{}", text(&doc(third[1]), "oid"));
    // Unlike the future edge, this second parent is active in March and
    // invalidates current consolidation without invalidating retained replay.
    let (code, out) = run(&[
        "party",
        "relate",
        "S1",
        "S2",
        "--kind",
        "owns",
        "--basis",
        "equity_voting",
        "--valid-from",
        "2026-03-01",
        "--valid-to",
        "2026-04-01",
        "--pct",
        "10000/10000",
    ]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(&["consolidate", "--period", "FY2026-P03"]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("owned by several group entities"), "{out}");
    let (code, status) = run(&["certificate", "status", &third_cert]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(text(&doc(&status), "status"), "SupersededBy", "{status}");
    assert_eq!(arr(&doc(&status), "later_entries").len(), 1);
    let (code, replayed) = run(&["replay", &third_cert]);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed, third_report);
    let (code, replayed) = run(&["replay", &file_arg]);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed, original);
    let (code, repeated) = run(&[
        "consolidate",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &earlier,
        "--certify",
    ]);
    assert_eq!(code, 0, "{repeated}");
    let repeated: Vec<&str> = repeated.lines().collect();
    assert_eq!(repeated.len(), 2);
    assert_eq!(format!("{}\n", repeated[0]), original);
    assert_eq!(
        text(&doc(repeated[1]), "bytes"),
        text(&certificate, "bytes")
    );

    // Planted: an unknown period, a missing --period, and a one-entity book.
    let (code, out) = run(&[
        "consolidate",
        "--period",
        "FY2099-P01",
        "--as-known-at",
        &earlier,
    ]);
    assert_eq!(code, 7, "{out}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-021", "{out}");
    assert_eq!(run(&["consolidate"]).0, 2);
    let solo = dir.join("solo");
    let (code, out, _) = fa(Some(&solo), &["book", "create", "--name", "Solo", "--json"]);
    assert_eq!(code, 0, "{out}");
    let (code, out, _) = fa(
        Some(&solo),
        &["consolidate", "--period", "FY2026-P03", "--json"],
    );
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("needs a group"), "{out}");
    // Its fix names both ways to a group (fa-7ib0): one book with an
    // --entity per company, or `fa consolidate --input` over a book each.
    let fix = text(&doc(&out), "fix").to_string();
    assert!(
        fix.contains("fa book create --entity")
            && fix.contains("fa consolidate --period <code> --input <members.json>")
            && !fix.contains("not available"),
        "{fix}"
    );
    Ok(())
}

/// The native v14 artifact must refold the whole group, even when a supplied
/// certificate's hashes have been recomputed after changing its claims.
fn assert_consolidation_certificate_replay_laws(path: &Path, bytes: &[u8]) {
    use fa::{ReportArtifactExpectation, ReportCertificate, ReportOutput, ReportSelection};
    use fa_verify::blake3::hash_parts;

    let certificate = ReportCertificate::decode(bytes).unwrap();
    assert_eq!(certificate.canonical_bytes().unwrap(), bytes);
    assert_eq!(
        certificate.selection,
        ReportSelection::DeclaredConsolidation {
            period: "FY2026-P03".to_string()
        }
    );
    let principal = fa_model::principal_vid("operator");
    let reader = fa_policy::Capability::embedded(principal, &["read"]).unwrap();
    let producer = fa_policy::Capability::embedded(principal, &["read", "produce"]).unwrap();
    let keys = fa::BookKeys::load(&path.join("book.keys")).unwrap();
    let mut book = fa::Book::open_dir(path, keys, fa::Entropy::deterministic(227)).unwrap();
    let head = book_head(&book);
    let replayed = book
        .replay_report_artifact_for_with_history(
            principal,
            &reader,
            bytes,
            Some(&certificate.digest),
            ReportArtifactExpectation::AsSupplied,
        )
        .unwrap()
        .unwrap();
    assert_eq!(replayed.family, fa::ReportArtifactFamily::Native);
    assert_eq!(replayed.output, certificate.output);
    let historical = book.replay_report(&reader, &certificate).unwrap().unwrap();
    assert!(matches!(historical, ReportOutput::Consolidation(_)));
    assert_eq!(historical.canonical_bytes().unwrap(), certificate.output);
    let repeated = book
        .certify_report(
            &reader,
            certificate.selection.clone(),
            Some(certificate.known_at),
        )
        .unwrap()
        .unwrap();
    assert_eq!(repeated.report, historical);
    assert_eq!(repeated.certificate.canonical_bytes().unwrap(), bytes);
    assert_eq!(book_head(&book), head, "certification is a read");

    // Existing v6 artifacts retain their original role-aggregate computation.
    // This fixture has no declarations, so the residual role law still agrees
    // with it while the selected algorithm and certificate identity differ.
    let legacy = book
        .certify_report(
            &reader,
            ReportSelection::Consolidation {
                period: "FY2026-P03".to_string(),
            },
            Some(certificate.known_at),
        )
        .unwrap()
        .unwrap();
    let legacy_bytes = legacy.certificate.canonical_bytes().unwrap();
    assert!(legacy_bytes.starts_with(fa::certificate::CONSOLIDATION_CERTIFICATE_FORMAT));
    assert_ne!(legacy_bytes, bytes);
    assert_eq!(legacy.certificate.output, certificate.output);
    assert_eq!(
        book.replay_report(&reader, &ReportCertificate::decode(&legacy_bytes).unwrap())
            .unwrap()
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        legacy.certificate.output
    );

    for authority in [
        fa_policy::Capability::embedded(principal, &["produce"]).unwrap(),
        reader.clone().for_accounts(&["1000"]).unwrap(),
        reader.clone().expiring_at(head),
    ] {
        let refusal = book
            .replay_report_artifact(principal, &authority, b"malformed", None)
            .unwrap()
            .unwrap_err();
        assert_eq!(
            refusal.exit,
            fa_journal::exit::SAFETY,
            "current whole-book authority is checked before artifact decoding"
        );
    }
    assert_eq!(
        book.retain_report_artifact(principal, &reader, b"malformed", None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY,
        "generic retention needs Produce before decoding supplied bytes"
    );
    assert_eq!(
        book.replay_report_artifact(principal, &reader, bytes, Some(&[0; 32]))
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::VERIFICATION,
        "an independently expected digest binds the delivery"
    );

    // Hash independently with the portable verifier, using the native format's
    // raw domain concatenation rather than fa_model's length-prefixed identity.
    let reseal = |mut forged: ReportCertificate| {
        forged.output_digest = hash_parts(b"fa:report-output:v1", &[&forged.output]);
        let encoded = forged.canonical_bytes().unwrap();
        forged.digest = hash_parts(
            fa::certificate::DECLARED_CONSOLIDATION_CERTIFICATE_FORMAT,
            &[&encoded[..encoded.len() - 32]],
        );
        forged.canonical_bytes().unwrap()
    };
    assert_eq!(
        reseal(certificate.clone()),
        bytes,
        "independent format witness"
    );
    let mut false_member = certificate.clone();
    let name = false_member
        .output
        .windows(b"Sub One".len())
        .position(|slice| slice == b"Sub One")
        .expect("the complete certificate binds displayed entity names");
    false_member.output[name..name + b"Sub One".len()].copy_from_slice(b"Sub Xne");
    let mut false_nci = certificate.clone();
    let amount = false_nci
        .output
        .windows(16)
        .position(|slice| slice == 10_800_i128.to_le_bytes())
        .expect("the real 108.00 NCI equity is encoded exactly");
    false_nci.output[amount..amount + 16].copy_from_slice(&10_801_i128.to_le_bytes());
    let mut false_period = certificate.clone();
    false_period.selection = ReportSelection::DeclaredConsolidation {
        period: "FY2026-P02".to_string(),
    };
    for forged in [false_member, false_nci, false_period] {
        let forged = reseal(forged);
        let decoded = fa::ReportArtifact::decode(&forged).unwrap();
        assert_ne!(decoded.digest(), &certificate.digest);
        assert_eq!(
            book.replay_report_artifact(principal, &reader, &forged, Some(decoded.digest()))
                .unwrap()
                .unwrap_err()
                .exit,
            fa_journal::exit::VERIFICATION,
            "rehashed false membership, financial output or period fails full replay"
        );
        assert_eq!(
            book.retain_report_artifact(principal, &producer, &forged, Some(decoded.digest()))
                .unwrap()
                .unwrap_err()
                .exit,
            fa_journal::exit::VERIFICATION
        );
        assert_eq!(book_head(&book), head, "a forgery never publishes");
    }
    for length in [0, 1, bytes.len() - 1] {
        assert!(ReportCertificate::decode(&bytes[..length]).is_err());
    }
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert!(ReportCertificate::decode(&trailing).is_err());
    assert_eq!(book_head(&book), head);
}

/// A role's `verbs` (registries/account_roles.toml) name registered verbs,
/// and the roles that list `consolidate` are exactly the roles its code
/// reads, as Lantern's role populations are held to `consumers`.
#[test]
fn roles_read_by_a_verb_are_the_roles_its_code_reads() {
    let reg = registry().expect("verbs.toml");
    let roles = fa_registry::account_roles::AccountRoles::embedded().expect("account_roles.toml");
    for role in &roles.rows {
        for verb in &role.verbs {
            assert!(
                reg.verbs.iter().any(|v| &v.name == verb),
                "role `{}` names unregistered verb `{verb}`",
                role.name
            );
        }
    }
    let mut listed: Vec<&str> = roles
        .rows
        .iter()
        .filter(|r| r.verbs.iter().any(|v| v == "consolidate"))
        .map(|r| r.name.as_str())
        .collect();
    listed.sort_unstable();
    assert_eq!(listed, fa::consolidation::CONSOLIDATION_ROLES);
}

/// Explaining a summary account names the command that answers it: the
/// summary trial balance rooted at that account, which runs as given.
#[test]
fn explaining_a_summary_account_points_at_its_roll_up_which_runs() -> std::io::Result<()> {
    let dir = tmp("summary-explain")?;
    let book = dir.join("book");
    let run = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.push("--json");
        fa(Some(&book), &argv)
    };
    assert_eq!(run(&["book", "create", "--name", "Summary Co"]).0, 0);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1","name":"Assets","type":"Asset","leaf":false,"unit":"USD"},{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD","parent":"1"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"}]}"#,
    );
    assert_eq!(run(&["chart", "import", &chart]).0, 0);
    assert_eq!(run(&["period", "create", "--fiscal-year", "2026"]).0, 0);
    assert_eq!(run(&["period", "open", "FY2026-P03"]).0, 0);

    let (code, out, _) = run(&["explain", "balance", "1", "--period", "FY2026-P03"]);
    assert_eq!(code, 2, "{out}");
    let error = doc(&out);
    assert!(
        text(&error, "message").contains("is a summary account"),
        "{out}"
    );
    let fix = text(&error, "fix");
    let suggested = "fa tb --period FY2026-P03 --summary --root 1 --json";
    assert!(fix.starts_with(suggested), "{fix}");
    // The suggestion is a working command, not prose.
    let argv: Vec<&str> = suggested.split(' ').skip(1).collect();
    let (code, out, _) = fa(Some(&book), &argv);
    assert_eq!(code, 0, "{out}");
    Ok(())
}

/// fa-5c1: `fa query` runs a profile statement over the book's graph.
/// - Sums are grouped per unit and side; FOR PERIOD selects the period
///   each entry posted to, EFFECTIVE BETWEEN the legs' effective days.
/// - AS KNOWN AT reads an earlier sequence: an entry recorded later is
///   absent there, and the same statement at the same sequence gives the
///   same result digest.
/// - CALL fa.trial_balance is `fa tb` itself.
/// - Refused before anything runs: a sum across units (FA-REF-189), a
///   write, a period the book does not hold and a malformed native
///   statement (FA-REF-188), all exit 3.
#[test]
fn query_runs_the_profile_over_the_books_graph() -> std::io::Result<()> {
    let dir = tmp("query")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String) {
        let (code, out, err) = fa(Some(&book), args);
        (code, format!("{out}{err}"))
    };
    let ok = |args: &[&str]| -> String {
        let (code, out) = run(args);
        assert_eq!(code, 0, "args={args:?}\n{out}");
        out
    };
    ok(&["book", "create", "--name", "Query Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"},{"code":"1200","name":"EUR receivable","type":"Asset","unit":"EUR"},{"code":"4000","name":"EUR revenue","type":"Revenue","unit":"EUR"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    ok(&["period", "open", "FY2026-P04", "--json"]);
    let evidence = source_doc(&dir, &book);
    let post = |name: &str, intent: &str| {
        let path = write(&dir, name, intent);
        let out = ok(&["post", "--intent", &path, "--evidence", &evidence, "--json"]);
        int(&doc(&out), "recorded_at").expect("recorded_at")
    };
    post(
        "march-rent.json",
        r#"{"effective_date":"2026-03-10","idempotency_key":"march-rent","legs":[{"side":"debit","account":"6000","amount":"1000.00 USD"},{"side":"credit","account":"1000","amount":"1000.00 USD"}]}"#,
    );
    let rate = write(
        &dir,
        "rate.json",
        r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"11","rate_den":"10","rounding":"HalfEven","as_of":"2026-03-05","retrieved_at_ns":1772668800000000000,"purpose":"spot_close","source":"query fixture quote"}"#,
    );
    let rate = doc(&ok(&["fx", "rate", "add", "--from-json", &rate, "--json"]));
    let march = post(
        "march-invoice.json",
        &format!(
            r#"{{"effective_date":"2026-03-05","idempotency_key":"march-invoice","legs":[{{"side":"debit","account":"1200","amount":"100.00 EUR"}},{{"side":"credit","account":"4000","amount":"100.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{}"]}}}}"#,
            text(&rate, "oid")
        ),
    );
    post(
        "april-rent.json",
        r#"{"effective_date":"2026-04-10","idempotency_key":"april-rent","legs":[{"side":"debit","account":"6000","amount":"250.00 USD"},{"side":"credit","account":"1000","amount":"250.00 USD"}]}"#,
    );
    let query = |statement: &str| doc(&ok(&["query", statement, "--json"]));
    let rows = |data: &Json| Json::Arr(arr(data, "rows").to_vec()).render();

    let grouped = "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN u.code AS unit, l.side AS side, SUM(l.amount) AS total ORDER BY unit, side FOR PERIOD 'FY2026-P03'";
    let march_totals = query(grouped);
    assert_eq!(
        rows(&march_totals),
        r#"[["EUR",0,"100"],["EUR",1,"100"],["USD",0,"1000"],["USD",1,"1000"]]"#,
        "{march_totals:?}"
    );
    assert_eq!(text(&march_totals, "period"), "FY2026-P03");
    assert!(
        text(&march_totals, "native").contains("FOR SYSTEM_TIME AS OF SEQ"),
        "{march_totals:?}"
    );
    let april = query(
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) RETURN a.code AS account, COUNT(*) AS legs ORDER BY account EFFECTIVE BETWEEN '2026-04-01' AND '2026-04-30'",
    );
    assert_eq!(rows(&april), r#"[["1000",1],["6000",1]]"#, "{april:?}");
    // fa-5c1, plan §7.4: EFFECTIVE AT a day keeps every leg effective on or
    // before it, the stock `fa tb --as-of` reads: March's rent and the EUR
    // invoice, not April's rent. The coordinate names each selection.
    let coordinate = |out: &str| -> Json {
        let line = out.lines().last().unwrap_or_default();
        json::parse(line)
            .unwrap_or(Json::Null)
            .get("coordinate")
            .and_then(|c| c.get("effective"))
            .cloned()
            .unwrap_or(Json::Null)
    };
    let stock = ok(&[
        "query",
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) RETURN a.code AS account, COUNT(*) AS legs ORDER BY account EFFECTIVE AT '2026-03-31'",
        "--json",
    ]);
    assert_eq!(
        rows(&doc(&stock)),
        r#"[["1000",1],["1200",1],["4000",1],["6000",1]]"#,
        "{stock}"
    );
    assert_eq!(coordinate(&stock), Json::Str("as-of:2026-03-31".into()));
    let april_line = ok(&[
        "query",
        "MATCH (l:Leg) RETURN COUNT(*) AS legs EFFECTIVE BETWEEN '2026-04-01' AND '2026-04-30'",
        "--json",
    ]);
    assert_eq!(
        coordinate(&april_line),
        Json::Str("between:2026-04-01..2026-04-30".into())
    );
    let march_line = ok(&[
        "query",
        "MATCH (l:Leg) RETURN COUNT(*) AS legs FOR PERIOD 'FY2026-P03' EFFECTIVE AT '2026-03-05'",
        "--json",
    ]);
    assert_eq!(rows(&doc(&march_line)), "[[2]]", "{march_line}");
    assert_eq!(
        coordinate(&march_line),
        Json::Str("period:FY2026-P03;as-of:2026-03-05".into())
    );
    assert_eq!(
        coordinate(&ok(&["query", "MATCH (a:Account) RETURN a.code", "--json"])),
        Json::Str("all".into())
    );
    // fa-5c1, plan §7.4: FOR PERIOD '<from>'..'<through>' selects every
    // period between its ends, here March's and April's legs together; the
    // native read is bound to their days.
    let range = "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN u.code AS unit, l.side AS side, SUM(l.amount) AS total ORDER BY unit, side FOR PERIOD 'FY2026-P03'..'FY2026-P04'";
    let spring = query(range);
    assert_eq!(
        rows(&spring),
        r#"[["EUR",0,"100"],["EUR",1,"100"],["USD",0,"1250"],["USD",1,"1250"]]"#,
        "{spring:?}"
    );
    assert_eq!(text(&spring, "period"), "FY2026-P03..FY2026-P04");
    assert!(
        text(&spring, "native").contains("__fa_period.period_start >="),
        "{spring:?}"
    );
    // Certified, the range replays the same rows.
    let certified = ok(&["query", range, "--certify", "--json"]);
    let oid = certified
        .lines()
        .filter(|line| field(line, "event") == Some("report_certificate"))
        .map(|line| text(&doc(line), "oid").to_string())
        .next()
        .expect("a retained query certificate");
    let replayed = doc(&ok(&["replay", &format!("C:{oid}"), "--json"]));
    assert_eq!(rows(&replayed), rows(&spring), "{replayed:?}");
    // Planted: a range that ends before it starts, and one whose end the
    // book does not hold, are refused.
    for (statement, exit) in [
        (
            "MATCH (l:Leg) RETURN COUNT(*) AS legs FOR PERIOD 'FY2026-P04'..'FY2026-P03'",
            3,
        ),
        (
            "MATCH (l:Leg) RETURN COUNT(*) AS legs FOR PERIOD 'FY2026-P03'..'FY2099-P01'",
            7,
        ),
    ] {
        let (code, out) = run(&["query", statement, "--json"]);
        assert_eq!(code, exit, "{statement}: {out}");
    }

    // At the invoice's sequence the April rent is not yet recorded.
    let counted = format!("MATCH (l:Leg) RETURN COUNT(*) AS legs AS KNOWN AT {march}");
    let then = query(&counted);
    assert_eq!(rows(&then), "[[4]]", "{then:?}");
    assert_eq!(int(&then, "known_at"), Some(march));
    assert_eq!(
        rows(&query("MATCH (l:Leg) RETURN COUNT(*) AS legs")),
        "[[6]]"
    );
    assert_eq!(
        text(&query(&counted), "result_digest"),
        text(&then, "result_digest"),
        "the same statement at the same sequence"
    );

    // CALL fa.trial_balance is fa tb.
    let tb = doc(&ok(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &march.to_string(),
        "--json",
    ]));
    let called = query(&format!(
        "CALL fa.trial_balance FOR PERIOD 'FY2026-P03' AS KNOWN AT {march}"
    ));
    assert_eq!(called.render(), tb.render());
    // So are CALL fa.explain_balance and CALL fa.open_items (fa-5c1).
    let explained = doc(&ok(&[
        "explain",
        "balance",
        "6000",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &march.to_string(),
        "--json",
    ]));
    let called = query(&format!(
        "CALL fa.explain_balance('6000') FOR PERIOD 'FY2026-P03' AS KNOWN AT {march}"
    ));
    assert_eq!(called.render(), explained.render());
    // CALL fa.statement('<definition>') is fa statement <definition> --for.
    let stated = doc(&ok(&[
        "statement",
        "income-statement",
        "--for",
        "FY2026-P03",
        "--as-known-at",
        &march.to_string(),
        "--json",
    ]));
    let called = query(&format!(
        "CALL fa.statement('income-statement') FOR PERIOD 'FY2026-P03' AS KNOWN AT {march}"
    ));
    assert_eq!(called.render(), stated.render());
    // Planted: a definition the book does not register is fa statement's own
    // refusal, and a statement workflow is the profile's.
    let (exit, out) = run(&[
        "query",
        "CALL fa.statement('no-such-statement') FOR PERIOD 'FY2026-P03'",
        "--json",
    ]);
    let (direct, direct_out) = run(&[
        "statement",
        "no-such-statement",
        "--for",
        "FY2026-P03",
        "--json",
    ]);
    assert_eq!(exit, direct, "{out}\n{direct_out}");
    assert_ne!(exit, 0, "{out}");
    let (exit, out) = run(&[
        "query",
        "CALL fa.statement('diff') FOR PERIOD 'FY2026-P03'",
        "--json",
    ]);
    assert_eq!(exit, 3, "{out}");
    assert!(out.contains("FA-REF-188"), "{out}");
    // CALL fa.<family>('<name>') is fa procedure run <family>.<name>, with
    // EFFECTIVE AT as its --effective-through and AS KNOWN AT as --known-at.
    let direct = doc(&ok(&["procedure", "run", "jet.round_amounts", "--json"]));
    assert_eq!(
        query("CALL fa.jet('round_amounts')").render(),
        direct.render()
    );
    let aged = doc(&ok(&[
        "procedure",
        "run",
        "aging.open_items",
        "--effective-through",
        "2026-03-31",
        "--known-at",
        &march.to_string(),
        "--json",
    ]));
    let called = query(&format!(
        "CALL fa.aging('open_items') EFFECTIVE AT '2026-03-31' AS KNOWN AT {march}"
    ));
    assert_eq!(called.render(), aged.render());
    // Planted: an unregistered procedure exits as fa procedure run does;
    // certification never substitutes an unavailable version, and a parameter
    // is an integer.
    let (exit, out) = run(&["query", "CALL fa.jet('no_such_test')", "--json"]);
    let (direct, direct_out) = run(&["procedure", "run", "jet.no_such_test", "--json"]);
    assert_eq!(exit, direct, "{out}\n{direct_out}");
    assert_ne!(exit, 0, "{out}");
    for argv in [
        &[
            "query",
            "CALL fa.jet('round_amounts@65535')",
            "--certify",
            "--json",
        ][..],
        &[
            "query",
            "CALL fa.jet('round_amounts', {round_power: 'two'})",
            "--json",
        ][..],
    ] {
        let (exit, out) = run(argv);
        assert_eq!(exit, 2, "{argv:?}: {out}");
    }
    let open = doc(&ok(&[
        "open-items",
        "--as-known-at",
        &march.to_string(),
        "--json",
    ]));
    let called = query(&format!("CALL fa.open_items AS KNOWN AT {march}"));
    assert_eq!(called.render(), open.render());
    let receivable = doc(&ok(&["open-items", "--account", "1200", "--json"]));
    assert_eq!(
        query("CALL fa.open_items('1200')").render(),
        receivable.render()
    );

    for (statement, code) in [
        ("MATCH (l:Leg) RETURN SUM(l.amount) AS total", "FA-REF-189"),
        (
            "MATCH (l:Leg) WHERE l.unit_id = 1 AND l.amount > 100 RETURN l",
            "FA-REF-189",
        ),
        ("MATCH (a:Account) SET a.name = 'x' RETURN a", "FA-REF-188"),
        ("MATCH (l:Leg RETURN l", "FA-REF-188"),
        (
            "MATCH (l:Leg) RETURN l AS ORIGINALLY REPORTED",
            "FA-REF-188",
        ),
    ] {
        let (exit, out) = run(&["query", statement, "--json"]);
        assert_eq!(exit, 3, "{statement}: {out}");
        assert!(out.contains(code), "{statement}: {out}");
    }
    // A period the book lacks refuses as it does for every other verb.
    let missing = "MATCH (l:Leg) RETURN COUNT(*) AS legs FOR PERIOD 'FY2031-P01'";
    let (exit, out) = run(&["query", missing, "--json"]);
    assert_eq!(exit, 7, "{out}");
    assert!(out.contains(r#""code":"FA-REF-021""#), "{out}");
    let (exit, out) = run(&["query", "--json"]);
    assert_eq!(exit, 2, "{out}");
    // Human mode is a plain table.
    let (exit, out) = run(&["query", grouped]);
    assert_eq!(exit, 0, "{out}");
    assert!(out.starts_with("unit  side  total\nEUR  0  100"), "{out}");
    Ok(())
}

/// fa-5c1: every `fa query` line `fa robot-docs examples` teaches runs, exit
/// 0, on the book its own chart.json and entry.json build, so the in-tool
/// examples cannot drift from the profile.
#[test]
fn robot_docs_query_examples_run_on_the_example_book() -> std::io::Result<()> {
    let (code, examples, _) = fa(None, &["robot-docs", "examples"]);
    assert_eq!(code, 0, "{examples}");
    let dir = tmp("examples-query")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}{err}");
        out
    };
    let section = |name: &str| -> String {
        examples
            .split(&format!("# {name}\n"))
            .nth(1)
            .and_then(|rest| rest.split("\n\n").next())
            .unwrap_or_else(|| panic!("no {name} in the examples"))
            .to_string()
    };
    ok(&["book", "create", "--name", "My Co", "--json"]);
    let chart = write(&dir, "chart.json", &section("chart.json"));
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let entry = write(&dir, "entry.json", &section("entry.json"));
    let evidence = source_doc(&dir, &book);
    ok(&[
        "post",
        "--intent",
        &entry,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let statements: Vec<&str> = examples
        .lines()
        .filter_map(|line| line.strip_prefix("fa query \""))
        .filter_map(|rest| rest.split("\" --book").next())
        .collect();
    assert!(statements.len() >= 7, "{examples}");
    for statement in statements {
        let out = ok(&["query", statement, "--json"]);
        assert!(!out.trim().is_empty(), "{statement}");
    }
    Ok(())
}

#[test]
fn period_lineage_replays_the_open_control_and_original_after_reversal() -> std::io::Result<()> {
    let (book, evidence, dir) = envelope_book("lineage-replay")?;
    let ok = |args: &[&str]| {
        let (exit, out, err) = fa(Some(&book), args);
        assert_eq!(exit, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let intent = write(
        &dir,
        "rent.json",
        r#"{"effective_date":"2026-03-01","idempotency_key":"rent","legs":[{"side":"debit","account":"6000","amount":"9.00 USD"},{"side":"credit","account":"1000","amount":"9.00 USD"}]}"#,
    );
    let posted = doc(&ok(&[
        "post",
        "--intent",
        &intent,
        "--evidence",
        &evidence,
        "--json",
    ]));
    let vid = text(&posted, "vid");
    let controls = doc(&ok(&[
        "query",
        &format!(
            "MATCH (e:Entry) WHERE e.class = {} RETURN e FOR PERIOD 'FY2026-P03'",
            fa_model::EntryClass::PERIOD_CONTROL.0
        ),
        "--json",
    ]));
    let openings = arr(&controls, "rows");
    assert_eq!(openings.len(), 1, "{controls:?}");
    let control = &openings[0].as_arr().unwrap()[0];
    assert_ne!(control, &json::s(vid));
    let statement = "MATCH (e:Entry) CALL fa.lineage_net(e) YIELD net_legs RETURN e, net_legs FOR PERIOD 'FY2026-P03' EFFECTIVE AT '2026-03-01'";
    let file = dir.join("lineage.cert").display().to_string();
    let out = ok(&[
        "query",
        statement,
        "--certify",
        "--certificate-out",
        &file,
        "--json",
    ]);
    let lines = out.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 2);
    let certified = doc(lines[0]);
    let oid = text(&doc(lines[1]), "oid").to_owned();
    let check = |result: &Json, expected: [&str; 2]| {
        let records = arr(result, "rows");
        assert_eq!(records.len(), 2);
        assert!(records.contains(&Json::Arr(vec![control.clone(), Json::Arr(Vec::new())])));
        let monetary = records
            .iter()
            .filter_map(Json::as_arr)
            .find(|row| row[0] == json::s(vid))
            .unwrap();
        let legs = monetary[1].as_arr().unwrap();
        assert_eq!(legs.len(), 2);
        let mut positions = [text(&legs[0], "net"), text(&legs[1], "net")];
        positions.sort_unstable();
        assert_eq!(positions, expected);
    };
    check(&certified, ["-9.00 USD", "9.00 USD"]);
    ok(&[
        "reverse",
        vid,
        "--reason",
        "Duplicate",
        "--effective",
        "2026-03-25",
        "--json",
    ]);
    let before = ok(&["book", "info", "--json"]);
    check(
        &doc(&ok(&["query", statement, "--json"])),
        ["0.00 USD", "0.00 USD"],
    );
    for source in [format!("C:{oid}"), file] {
        assert_eq!(doc(&ok(&["replay", &source, "--json"])), certified);
    }
    let (exit, refused, _) = fa(
        Some(&book),
        &[
            "query",
            "MATCH (l:Leg) CALL fa.lineage_net(l) YIELD net_legs RETURN l, net_legs",
            "--certify",
            "--json",
        ],
    );
    assert_eq!(exit, 3, "{refused}");
    assert_eq!(field(&refused, "event"), Some("error"));
    assert_eq!(
        text(&doc(&refused), "refusal_id"),
        "FA-REF-188",
        "{refused}"
    );
    assert_eq!(refused.lines().count(), 1);
    assert_eq!(ok(&["book", "info", "--json"]), before);
    Ok(())
}

/// fa-5c1 slice 2: `fa query --certify` retains the result's certificate.
/// `fa replay` replays the native read and reproduces the rows byte for byte
/// after later postings, from the store and from the saved file; `fa
/// certificate status` is Current while the statement answers the same at
/// HEAD and Changed after; an altered certificate is exit 8.
#[test]
fn a_certified_query_replays_its_rows_byte_for_byte() -> std::io::Result<()> {
    let dir = tmp("query-certificate")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String) {
        let (code, out, err) = fa(Some(&book), args);
        (code, format!("{out}{err}"))
    };
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Certified Query Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let post = |key: &str, amount: &str| {
        let path = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-10","idempotency_key":"{key}","legs":[{{"side":"debit","account":"6000","amount":"{amount} USD"}},{{"side":"credit","account":"1000","amount":"{amount} USD"}}]}}"#
            ),
        );
        ok(&["post", "--intent", &path, "--evidence", &evidence, "--json"]);
    };
    post("rent", "1000.00");
    let statement = "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN u.code AS unit, l.side AS side, SUM(l.amount) AS total ORDER BY unit, side FOR PERIOD 'FY2026-P03'";
    let file = dir.join("query.cert").display().to_string();
    let out = ok(&[
        "query",
        statement,
        "--certify",
        "--certificate-out",
        &file,
        "--json",
    ]);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert_eq!(field(lines[0], "event"), Some("query_rows"));
    assert_eq!(field(lines[1], "event"), Some("report_certificate"));
    let certified = doc(lines[0]);
    let certificate = doc(lines[1]);
    let oid = text(&certificate, "oid").to_string();
    assert_eq!(oid.len(), 64, "{out}");
    assert_eq!(field(lines[0], "certificate"), Some(oid.as_str()));
    assert_eq!(text(&certificate, "output_format"), "fa:query-result:v1");
    assert_eq!(
        int(&certificate, "known_at"),
        int(&certified, "known_at"),
        "the source trial balance is at the query's sequence"
    );
    assert_eq!(
        Json::Arr(arr(&certified, "rows").to_vec()).render(),
        r#"[["USD",0,"1000"],["USD",1,"1000"]]"#,
        "{out}"
    );
    let status = |oid: &str| {
        let out = ok(&["certificate", "status", &format!("C:{oid}"), "--json"]);
        text(&doc(&out), "status").to_string()
    };
    // Retaining the certificate wrote metadata, not legs.
    assert_eq!(status(&oid), "Current");

    post("rent-2", "250.00");
    for source in [format!("C:{oid}"), file.clone()] {
        let out = ok(&["replay", &source, "--json"]);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 1, "{out}");
        assert_eq!(field(lines[0], "event"), Some("query_rows"), "{out}");
        assert_eq!(field(lines[0], "certificate"), Some(oid.as_str()));
        assert_eq!(
            doc(lines[0]).render(),
            certified.render(),
            "a later posting never moves the certified rows: {source}"
        );
    }
    assert_eq!(status(&oid), "Changed");
    let now = doc(&ok(&["query", statement, "--json"]));
    assert_eq!(
        Json::Arr(arr(&now, "rows").to_vec()).render(),
        r#"[["USD",0,"1250"],["USD",1,"1250"]]"#
    );

    // One altered byte of the certified result is refused, never replayed.
    let mut bytes = std::fs::read(&file)?;
    let at = bytes.len() - 40;
    bytes[at] ^= 1;
    let altered = dir.join("altered.cert");
    std::fs::write(&altered, &bytes)?;
    let (exit, out) = run(&["replay", &altered.display().to_string(), "--json"]);
    assert_eq!(exit, 8, "{out}");
    // A certificate binds a sequence; a CALL is certified as the trial
    // balance it is.
    let (exit, out) = run(&[
        "query",
        "CALL fa.trial_balance FOR PERIOD 'FY2026-P03'",
        "--certify",
        "--json",
    ]);
    assert_eq!(exit, 0, "{out}");
    assert!(out.contains("\"event\":\"report_certificate\""), "{out}");
    // EXPLAIN (CERTIFICATE) is --certify written in the statement.
    let explained = ok(&[
        "query",
        &format!("EXPLAIN (CERTIFICATE) {statement}"),
        "--json",
    ]);
    let lines: Vec<&str> = explained.lines().collect();
    assert_eq!(lines.len(), 2, "{explained}");
    assert_eq!(field(lines[1], "event"), Some("report_certificate"));
    let explained_oid = text(&doc(lines[1]), "oid").to_string();
    assert_ne!(explained_oid, oid, "a later sequence, another certificate");
    let replayed = doc(&ok(&["replay", &format!("C:{explained_oid}"), "--json"]));
    assert_eq!(replayed.render(), doc(lines[0]).render());
    assert_eq!(
        Json::Arr(arr(&replayed, "rows").to_vec()).render(),
        r#"[["USD",0,"1250"],["USD",1,"1250"]]"#
    );
    Ok(())
}

/// A saved two-stage query proves its historical residuals after the CLI
/// reopens the book. Future settlements do not move the effective cutoff;
/// backdated settlements change status, but never the retained answer.
#[test]
fn a_certified_open_amount_pipeline_replays_after_reopening_and_later_settlements()
-> std::io::Result<()> {
    let dir = tmp("query-pipeline-certificate")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&[
        "book",
        "create",
        "--name",
        "Certified Receivables",
        "--json",
    ]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivable","type":"Asset","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let invoice = write(
        &dir,
        "invoice.json",
        r#"{"effective_date":"2026-03-01","idempotency_key":"invoice","legs":[{"side":"debit","account":"1200","amount":"100.00 USD"},{"side":"credit","account":"4000","amount":"100.00 USD"}]}"#,
    );
    let posted = ok(&[
        "post",
        "--intent",
        &invoice,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let invoice_vid = text(&doc(&posted), "vid").to_string();
    let settle = |key: &str, date: &str, amount: &str| {
        let path = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"1200","amount":"{amount} USD","settles":[{{"entry":"{invoice_vid}","ordinal":0,"amount":"{amount} USD"}}]}}]}}"#
            ),
        );
        ok(&["post", "--intent", &path, "--evidence", &evidence, "--json"]);
    };
    settle("first-receipt", "2026-03-10", "40.00");
    let statement = "MATCH (l:Leg)-[:POSTS_TO]->(a:Account {code:'1200'}), (l)-[:IN_UNIT]->(u:Unit) CALL fa.open_amount(l) YIELD open, age_days WHERE open IS NOT NULL RETURN u.code AS unit, SUM(open) AS total ORDER BY unit EFFECTIVE AT '2026-03-20'";
    let file = dir.join("pipeline.cert").display().to_string();
    let out = ok(&[
        "query",
        statement,
        "--certify",
        "--certificate-out",
        &file,
        "--json",
    ]);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert_eq!(field(lines[0], "event"), Some("query_rows"));
    assert_eq!(field(lines[1], "event"), Some("report_certificate"));
    let certified = doc(lines[0]);
    let certificate = doc(lines[1]);
    let oid = text(&certificate, "oid").to_string();
    assert_eq!(field(lines[0], "certificate"), Some(oid.as_str()));
    assert_eq!(text(&certificate, "output_format"), "fa:query-result:v1");
    assert_eq!(int(&certificate, "known_at"), int(&certified, "known_at"));
    assert_eq!(
        Json::Arr(arr(&certified, "rows").to_vec()).render(),
        r#"[["USD","60"]]"#
    );
    let decoded = fa::QueryCertificate::decode(&std::fs::read(&file)?).unwrap();
    assert_eq!(decoded.format(), fa::QUERY_CERTIFICATE_FORMAT_V2);
    assert_eq!(
        decoded.pipeline_source().unwrap().plan.snapshot_seq,
        decoded.known_at()
    );
    assert_eq!(decoded.native().plan.snapshot_seq, decoded.known_at());
    assert!(decoded.parameters_digest().is_some());
    let status = |oid: &str| {
        let out = ok(&["certificate", "status", &format!("C:{oid}"), "--json"]);
        text(&doc(&out), "status").to_string()
    };
    assert_eq!(status(&oid), "Current");
    settle("future-receipt", "2026-03-25", "10.00");
    assert_eq!(status(&oid), "Current", "the effective cutoff is fixed");
    settle("backdated-receipt", "2026-03-15", "20.00");
    assert_eq!(status(&oid), "Changed");
    let current = doc(&ok(&["query", statement, "--json"]));
    assert_eq!(
        Json::Arr(arr(&current, "rows").to_vec()).render(),
        r#"[["USD","40"]]"#
    );
    // Every invocation starts a fresh process and opens the persisted book.
    for source in [format!("C:{oid}"), file] {
        let replayed = ok(&["replay", &source, "--json"]);
        assert_eq!(replayed.lines().count(), 1, "{replayed}");
        assert_eq!(field(&replayed, "event"), Some("query_rows"));
        assert_eq!(field(&replayed, "certificate"), Some(oid.as_str()));
        assert_eq!(doc(&replayed).render(), certified.render());
    }
    let explained = ok(&[
        "query",
        &format!("EXPLAIN (CERTIFICATE) {statement}"),
        "--json",
    ]);
    let lines: Vec<&str> = explained.lines().collect();
    assert_eq!(lines.len(), 2, "{explained}");
    assert_eq!(field(lines[1], "event"), Some("report_certificate"));
    let explained_oid = text(&doc(lines[1]), "oid").to_string();
    assert_ne!(explained_oid, oid);
    assert_eq!(status(&explained_oid), "Current");
    let replayed = doc(&ok(&["replay", &format!("C:{explained_oid}"), "--json"]));
    assert_eq!(replayed.render(), doc(lines[0]).render());
    assert_eq!(
        Json::Arr(arr(&replayed, "rows").to_vec()).render(),
        r#"[["USD","40"]]"#
    );
    Ok(())
}

/// fa-5c1: the profile's exact sums are a differential against the register
/// fold. Each account's debits and credits in a period, summed by a query
/// over its legs, equal `fa tb --activity` for that period, and a posting in
/// the next period counts in neither.
#[test]
fn query_sums_per_account_equal_the_trial_balance_activity() -> std::io::Result<()> {
    let dir = tmp("query-differential")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Differential Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    ok(&["period", "open", "FY2026-P04", "--json"]);
    let evidence = source_doc(&dir, &book);
    for (key, date, debit, credit, amount) in [
        ("rent", "2026-03-01", "6000", "1000", "1000.00"),
        ("sale", "2026-03-12", "1000", "4000", "400.00"),
        ("fee", "2026-03-20", "6000", "1000", "75.50"),
        ("april", "2026-04-02", "6000", "1000", "30.00"),
    ] {
        let path = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount} USD"}},{{"side":"credit","account":"{credit}","amount":"{amount} USD"}}]}}"#
            ),
        );
        ok(&["post", "--intent", &path, "--evidence", &evidence, "--json"]);
    }
    // An amount column as the query writes a decimal: no unit, no
    // trailing zeros.
    let exact = |amount: &str| -> String {
        let number = amount.strip_suffix(" USD").unwrap_or(amount);
        match number.split_once('.') {
            Some((whole, fraction)) => match fraction.trim_end_matches('0') {
                "" => whole.to_string(),
                fraction => format!("{whole}.{fraction}"),
            },
            None => number.to_string(),
        }
    };
    let tb = doc(&ok(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--activity",
        "--json",
    ]));
    let mut folded = Vec::new();
    for row in arr(&tb, "rows") {
        for (side, column) in [(0, "debits"), (1, "credits")] {
            let total = exact(text(row, column));
            if total != "0" {
                folded.push(format!(r#"["{}",{side},"{total}"]"#, text(row, "code")));
            }
        }
    }
    let queried = doc(&ok(&[
        "query",
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account), (l)-[:IN_UNIT]->(u:Unit {code: 'USD'}) RETURN a.code AS account, l.side AS side, SUM(l.amount) AS total ORDER BY account, side FOR PERIOD 'FY2026-P03'",
        "--json",
    ]));
    let summed = Json::Arr(arr(&queried, "rows").to_vec()).render();
    assert_eq!(summed, format!("[{}]", folded.join(",")), "{tb:?}");
    assert_eq!(
        summed,
        r#"[["1000",0,"400"],["1000",1,"1075.5"],["4000",1,"400"],["6000",0,"1075.5"]]"#
    );
    Ok(())
}

/// `fa search` ranks entries by their description and leg memos, from an
/// index rebuilt from the journal at the selected frontier: an entry
/// recorded later is not found at an earlier frontier, the same prefix
/// rebuilds the same index, and a query nothing matches is an empty
/// success.
#[test]
fn search_finds_entries_by_their_text_at_a_recorded_frontier() -> std::io::Result<()> {
    let dir = tmp("search")?;
    let book = dir.join("book");
    let run = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.push("--json");
        fa(Some(&book), &argv)
    };
    assert_eq!(run(&["book", "create", "--name", "Search Co"]).0, 0);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(run(&["chart", "import", &chart]).0, 0);
    assert_eq!(run(&["period", "create", "--fiscal-year", "2026"]).0, 0);
    assert_eq!(run(&["period", "open", "FY2026-P03"]).0, 0);
    let source = write(&dir, "evidence.txt", "Lease and sales evidence");
    let (code, out, _) = run(&[
        "document",
        "add",
        &source,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
    ]);
    assert_eq!(code, 0, "{out}");
    let evidence = text(&doc(&out), "oid").to_string();
    let post = |key: &str, description: &str, memo: &str, debit: &str, credit: &str| {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"idempotency_key":"{key}","effective_date":"2026-03-10","description":"{description}","legs":[{{"side":"debit","account":"{debit}","amount":"9.00 USD","memo":"{memo}"}},{{"side":"credit","account":"{credit}","amount":"9.00 USD"}}]}}"#
            ),
        );
        let (code, out, _) = run(&["post", "--intent", &intent, "--evidence", &evidence]);
        assert_eq!(code, 0, "{out}");
        text(&doc(&out), "vid").to_string()
    };
    let rent = post(
        "rent",
        "Office rent for March",
        "Harbor Street lease",
        "6000",
        "1000",
    );
    let (_, info, _) = run(&["book", "info"]);
    let before_sale = json::parse(info.lines().last().unwrap_or_default())
        .ok()
        .and_then(|line| line.get("coordinate").and_then(|c| int(c, "known_at")))
        .unwrap_or_default()
        .to_string();
    let sale = post(
        "sale",
        "Consulting sale to Acme",
        "Invoice A-17",
        "1000",
        "4000",
    );

    let search = |args: &[&str]| -> Json {
        let mut argv = vec!["search"];
        argv.extend_from_slice(args);
        let (code, out, _) = run(&argv);
        assert_eq!(code, 0, "{argv:?}: {out}");
        doc(&out)
    };
    let ids = |found: &Json| -> Vec<String> {
        arr(found, "hits")
            .iter()
            .map(|hit| text(hit, "id").to_string())
            .collect()
    };
    // A description and a leg memo are both searchable, and each entry is
    // found by its own text only (control entries may carry text too).
    let found = search(&["rent"]);
    let hits = ids(&found);
    assert_eq!(hits.first(), Some(&rent), "{found:?}");
    assert!(!hits.contains(&sale), "{found:?}");
    for (query, wanted, other) in [
        ("harbor", &rent, &sale),
        ("acme", &sale, &rent),
        ("A-17", &sale, &rent),
    ] {
        let hits = ids(&search(&[query]));
        assert!(hits.contains(wanted), "{query}: {hits:?}");
        assert!(!hits.contains(other), "{query}: {hits:?}");
    }
    // The same journal prefix rebuilds the same index.
    assert_eq!(
        text(&search(&["acme"]), "index_digest"),
        text(&found, "index_digest")
    );
    // At a frontier before the sale, the sale is not there to be found.
    let early = search(&["acme", "--as-known-at", &before_sale]);
    assert!(!ids(&early).contains(&sale), "{early:?}");
    assert_eq!(
        int(&found, "records").unwrap_or_default() - int(&early, "records").unwrap_or_default(),
        1,
        "exactly the sale was recorded after the earlier frontier"
    );
    // A query nothing matches is an empty success; a bad request is usage.
    assert!(ids(&search(&["zeppelin"])).is_empty());
    assert_eq!(run(&["search"]).0, 2);
    assert_eq!(run(&["search", "rent", "--limit", "0"]).0, 2);
    Ok(())
}

/// `fa diff --from … --to …` (plan §15.3): one trial-balance selection at
/// two recorded frontiers. An entry dated into February but recorded after
/// the frontier is listed in the window it was recorded in and moves
/// February's activity; an empty window changes nothing; `--limit` caps
/// the listed entries, never the total. A missing `--from` or selection,
/// and `--from` after `--to`, are usage.
#[test]
fn diff_shows_what_changed_between_two_recorded_frontiers() -> std::io::Result<()> {
    use fa::book::{Book, BookKeys, Entropy};
    use fgdb_types::CommitSeq;

    let dir = tmp("ledger-diff")?;
    let book = dir.join("book");
    let run = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.push("--json");
        fa(Some(&book), &argv)
    };
    assert_eq!(run(&["book", "create", "--name", "Diff Co"]).0, 0);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(run(&["chart", "import", &chart]).0, 0);
    assert_eq!(run(&["period", "create", "--fiscal-year", "2026"]).0, 0);
    assert_eq!(run(&["period", "open", "FY2026-P02"]).0, 0);
    assert_eq!(run(&["period", "open", "FY2026-P03"]).0, 0);
    let source = write(&dir, "evidence.txt", "Diff evidence");
    let (code, out, _) = run(&[
        "document",
        "add",
        &source,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
    ]);
    assert_eq!(code, 0, "{out}");
    let evidence = text(&doc(&out), "oid").to_string();
    let post = |key: &str, date: &str, debit: &str, credit: &str, amount: &str| {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{date}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount}"}},{{"side":"credit","account":"{credit}","amount":"{amount}"}}]}}"#
            ),
        );
        let (code, out, _) = run(&["post", "--intent", &intent, "--evidence", &evidence]);
        assert_eq!(code, 0, "{out}");
        text(&doc(&out), "vid").to_string()
    };
    post("rent", "2026-03-10", "6000", "1000", "9.00 USD");
    let (_, info, _) = run(&["book", "info"]);
    let frontier = json::parse(info.lines().last().unwrap_or_default())
        .ok()
        .and_then(|line| line.get("coordinate").and_then(|c| int(c, "known_at")))
        .unwrap_or_default()
        .to_string();
    let sale = post("sale", "2026-03-12", "1000", "4000", "25.00 USD");
    let late = post("late", "2026-02-20", "6000", "1000", "4.00 USD");

    let diff = |args: &[&str]| -> Json {
        let mut argv = vec!["diff"];
        argv.extend_from_slice(args);
        let (code, out, _) = run(&argv);
        assert_eq!(code, 0, "{argv:?}: {out}");
        doc(&out)
    };
    let deltas = |found: &Json| -> Vec<(String, String)> {
        arr(found, "changes")
            .iter()
            .map(|row| {
                (
                    text(row, "code").to_string(),
                    text(row, "delta").to_string(),
                )
            })
            .collect()
    };
    let owned = |rows: &[(&str, &str)]| -> Vec<(String, String)> {
        rows.iter()
            .map(|(code, delta)| ((*code).to_string(), (*delta).to_string()))
            .collect()
    };
    // March's stock moves by both later entries; both are listed, in
    // recorded order, the late one under the period it is dated in.
    let march = diff(&["--from", &frontier, "--period", "FY2026-P03"]);
    assert_eq!(
        deltas(&march),
        owned(&[
            ("1000", "21.00 USD"),
            ("4000", "-25.00 USD"),
            ("6000", "4.00 USD")
        ]),
        "{march:?}"
    );
    let entries = arr(&march, "entries");
    let listed: Vec<&str> = entries.iter().map(|e| text(e, "vid")).collect();
    assert_eq!(listed, [sale.as_str(), late.as_str()], "{march:?}");
    assert_eq!(text(&entries[1], "period"), "FY2026-P02");
    assert_eq!(text(&entries[1], "effective_date"), "2026-02-20");
    assert_eq!(int(&march, "entries_total"), Some(2));
    assert!(int(&march, "to") > int(&march, "from"), "{march:?}");
    // February's activity moves by the late entry alone, recorded after
    // the frontier although it is dated before it.
    let february = diff(&["--from", &frontier, "--period", "FY2026-P02", "--activity"]);
    assert_eq!(
        deltas(&february),
        owned(&[("1000", "-4.00 USD"), ("6000", "4.00 USD")]),
        "{february:?}"
    );
    // An empty window changes nothing and lists nothing.
    let empty = diff(&[
        "--from",
        &frontier,
        "--to",
        &frontier,
        "--period",
        "FY2026-P03",
    ]);
    assert!(arr(&empty, "changes").is_empty(), "{empty:?}");
    assert_eq!(int(&empty, "entries_total"), Some(0));
    // --limit caps the listing, never the total.
    let limited = diff(&[
        "--from",
        &frontier,
        "--period",
        "FY2026-P03",
        "--limit",
        "1",
    ]);
    assert_eq!(arr(&limited, "entries").len(), 1);
    assert_eq!(int(&limited, "entries_total"), Some(2));
    // The recorded window includes controls, but a legacy date on a
    // book-scoped control must not acquire a posting period.
    let controls = diff(&["--from", "1", "--to", &frontier, "--as-of", "2026-03-31"]);
    let control_rows = arr(&controls, "entries");
    let schema: Vec<_> = control_rows
        .iter()
        .filter(|row| text(row, "class") == "SchemaControl")
        .collect();
    assert_eq!(schema.len(), 2, "{controls:?}");
    assert!(
        schema
            .iter()
            .all(|row| row.get("period") == Some(&Json::Null)),
        "{controls:?}"
    );
    let opened: Vec<_> = control_rows
        .iter()
        .filter(|row| text(row, "class") == "PeriodControl")
        .map(|row| text(row, "period"))
        .collect();
    assert_eq!(opened, ["FY2026-P02", "FY2026-P03"], "{controls:?}");
    // Usage: no --from, no selection, --from after --to, a bad --limit.
    let head = int(&march, "to").unwrap_or_default().to_string();
    assert_eq!(run(&["diff", "--period", "FY2026-P03"]).0, 2);
    assert_eq!(run(&["diff", "--from", &frontier]).0, 2);
    assert_eq!(
        run(&[
            "diff",
            "--from",
            &head,
            "--to",
            &frontier,
            "--period",
            "FY2026-P03"
        ])
        .0,
        2
    );
    assert_eq!(
        run(&[
            "diff",
            "--from",
            &frontier,
            "--period",
            "FY2026-P03",
            "--limit",
            "0"
        ])
        .0,
        2
    );

    // A year declared after both endpoints cannot enter the cohort. A year
    // declared between them held nothing at the lower one, where its stock
    // is what the books held then and its activity is empty.
    let (code, created, _) = run(&["period", "create", "--fiscal-year", "2027"]);
    assert_eq!(code, 0, "{created}");
    let declared_at = int(&doc(&created), "recorded_at").unwrap().to_string();
    let historical = ["--from", &frontier, "--to", &head, "--fiscal-year", "2026"];
    let year = diff(&historical);
    assert_eq!(deltas(&year), deltas(&march), "{year:?}");
    assert_eq!(arr(&year, "entries"), entries, "{year:?}");
    assert_eq!(int(&year, "to"), int(&march, "to"), "{year:?}");

    let (absent_exit, absent, _) = run(&[
        "diff",
        "--from",
        &frontier,
        "--to",
        &head,
        "--fiscal-year",
        "2027",
    ]);
    let mut crossing = vec!["--from", &frontier, "--to", &declared_at];
    crossing.extend(["--fiscal-year", "2027"]);
    let stock = diff(&crossing);
    assert_eq!(deltas(&stock), deltas(&march), "{stock:?}");
    assert_eq!(int(&stock, "entries_total"), Some(3), "{stock:?}");
    crossing.push("--activity");
    let activity = diff(&crossing);
    assert!(arr(&activity, "changes").is_empty(), "{activity:?}");
    // Sequence 1 precedes every period: all of February's activity is new.
    let since_birth = diff(&["--from", "1", "--period", "FY2026-P02", "--activity"]);
    assert_eq!(deltas(&since_birth), deltas(&february), "{since_birth:?}");
    // A period unknown at the upper endpoint is still refused.
    let (unknown_exit, unknown, _) = run(&["diff", "--from", "1", "--period", "FY2028-P01"]);
    assert_eq!(unknown_exit, 7, "{unknown}");
    let refused = format!("this book has no period `FY2028-P01` as known at {declared_at}");
    assert!(unknown.contains(&refused), "{unknown}");
    let empty_year = diff(&[
        "--from",
        &declared_at,
        "--to",
        &declared_at,
        "--fiscal-year",
        "2027",
    ]);
    assert!(arr(&empty_year, "changes").is_empty(), "{empty_year:?}");
    assert_eq!(int(&empty_year, "entries_total"), Some(0));

    let keys = BookKeys::load(&book.join("book.keys")).unwrap();
    let live_head = CommitSeq(declared_at.parse().unwrap());
    {
        let mut opened = Book::open_dir(&book, keys.clone(), Entropy::production()).unwrap();
        opened.compact_storage().unwrap();
        assert_eq!(book_head(&opened), live_head);
    }
    {
        let reopened = Book::open_dir(&book, keys, Entropy::production()).unwrap();
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        assert!(
            !reopened
                .has_delta_since(&read_cap, CommitSeq(frontier.parse().unwrap()))
                .unwrap()
                .unwrap()
        );
    }
    assert_eq!(diff(&historical), year);
    assert_eq!(absent_exit, 2, "{absent}");
    assert!(absent.contains("no periods selected"), "{absent}");
    Ok(())
}

/// fa-kxc4: account roles are journaled per account, by `fa chart role` or
/// by a chart import's `"roles"`, and listed with the procedures that read
/// them. A role-selected procedure tests the accounts holding its role
/// whatever their names: an account merely named "Unallocated suspense" is
/// not in the population, and a procedure whose role no account holds is
/// refused with the command that assigns it. Planted refusals write nothing.
#[test]
fn account_roles_choose_lantern_populations_by_role_not_by_name() -> std::io::Result<()> {
    let dir = tmp("account-roles")?;
    let book = dir.join("book");
    let run = |args: &[&str]| -> (i32, String, String) {
        let mut argv = args.to_vec();
        argv.push("--json");
        fa(Some(&book), &argv)
    };
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = run(args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let known_at = || {
        field(&ok(&["book", "info"]), "known_at")
            .unwrap_or_default()
            .to_owned()
    };
    ok(&["book", "create", "--name", "Roles Co"]);

    // Planted: a role the registry does not list, or one the account's type
    // does not admit, refuses the whole import before anything is written.
    let head = known_at();
    for (name, chart, expected) in [
        (
            "unregistered.json",
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD","roles":["revenue"]}]}"#,
            "not a registered account role",
        ),
        (
            "mistyped.json",
            r#"{"accounts":[{"code":"6000","name":"Rent","type":"Expense","unit":"USD","roles":["suspense"]}]}"#,
            "needs a posting leaf of type Asset or Liability",
        ),
    ] {
        let path = write(&dir, name, chart);
        let (code, out, err) = run(&["chart", "import", &path]);
        assert_eq!(code, 2, "{name}: {out}\n{err}");
        assert!(out.contains(expected), "{name}: {out}");
        assert_eq!(known_at(), head, "{name}: a refused import writes nothing");
    }

    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"1950","name":"Payments in transit","type":"Asset","unit":"USD","roles":["suspense"]},
            {"code":"9999","name":"Unallocated suspense","type":"Asset","unit":"USD"},
            {"code":"1600","name":"Due from subsidiary","type":"Asset","unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}
        ]}"#,
    );
    let installed = doc(&ok(&["chart", "import", &chart]));
    let seeded = arr(&installed, "roles");
    assert_eq!(seeded.len(), 1, "{installed:?}");
    assert_eq!(text(&seeded[0], "account"), "1950");
    assert_eq!(text(&seeded[0], "role"), "suspense");
    assert_eq!(seeded[0].get("assigned"), Some(&Json::Bool(true)));
    let in_transit = text(&seeded[0], "account_vid").to_string();
    // A retried import finds the recorded chart and the recorded role.
    let again = doc(&ok(&["chart", "import", &chart]));
    assert_eq!(
        text(&arr(&again, "roles")[0], "control_entry"),
        text(&seeded[0], "control_entry")
    );

    let listing = doc(&ok(&["chart", "roles"]));
    let role_row = |listing: &Json, role: &str| -> Json {
        arr(listing, "roles")
            .iter()
            .find(|row| text(row, "role") == role)
            .cloned()
            .unwrap_or(Json::Null)
    };
    let holders = |row: &Json| -> Vec<String> {
        arr(row, "accounts")
            .iter()
            .map(|a| text(a, "account").to_string())
            .collect()
    };
    let suspense = role_row(&listing, "suspense");
    assert_eq!(holders(&suspense), vec!["1950"], "{listing:?}");
    assert!(
        arr(&suspense, "consumers")
            .iter()
            .any(|c| c.as_str() == Some("jet.suspense_aging")),
        "{listing:?}"
    );
    assert!(holders(&role_row(&listing, "intercompany")).is_empty());

    // Planted: each refused role change writes nothing.
    let head = known_at();
    for (args, expected) in [
        (
            vec!["chart", "role", "4000", "suspense"],
            "admits Asset or Liability",
        ),
        (
            vec!["chart", "role", "1000", "revenue"],
            "not a registered account role",
        ),
        (
            vec!["chart", "role", "1600", "intercompany", "--remove"],
            "nothing to remove",
        ),
        (vec!["chart", "role", "1000"], "one account and one role"),
        (
            vec!["chart", "list", "--remove"],
            "--remove is not a flag of `fa chart list`; it belongs to chart role",
        ),
    ] {
        let (code, out, err) = run(&args);
        assert_eq!(code, 2, "{args:?}: {out}\n{err}");
        assert!(out.contains(expected), "{args:?}: {out}");
        assert_eq!(known_at(), head, "{args:?}");
    }

    // An account opened later carries its roles the same way.
    let opened = write(
        &dir,
        "clearing.json",
        r#"{"code":"1960","name":"Lockbox clearing","type":"Asset","unit":"USD","roles":["suspense"]}"#,
    );
    let opened = doc(&ok(&["chart", "open", &opened, "--opened", "2026-01-01"]));
    let opened_roles = arr(&opened, "roles");
    assert_eq!(opened_roles.len(), 1, "{opened:?}");
    assert_eq!(text(&opened_roles[0], "account"), "1960");
    assert_eq!(
        holders(&role_row(&doc(&ok(&["chart", "roles"])), "suspense")),
        vec!["1950", "1960"]
    );

    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P01"]);
    let evidence = source_doc(&dir, &book);
    let post = |key: &str, debit: &str| -> String {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-01-05","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"40.00 USD"}},{{"side":"credit","account":"4000","amount":"40.00 USD"}}]}}"#
            ),
        );
        field(
            &ok(&["post", "--intent", &intent, "--evidence", &evidence]),
            "vid",
        )
        .unwrap_or_default()
        .to_owned()
    };
    let in_transit_entry = post("in-transit", "1950");
    let named_suspense_entry = post("named-suspense", "9999");

    // The role, not the name: 1950 aged 26 days is a finding; 9999, named
    // "Unallocated suspense" without the role, is outside the population.
    let aging = doc(&ok(&[
        "procedure",
        "run",
        "jet.suspense_aging",
        "--effective-through",
        "2026-01-31",
    ]));
    assert_eq!(int(&aging, "version"), Some(3), "{aging:?}");
    let findings = arr(&aging, "findings");
    assert_eq!(findings.len(), 1, "{aging:?}");
    let cites = arr(&findings[0], "cites");
    let accounts: Vec<&str> = cites
        .iter()
        .filter(|c| text(c, "kind") == "account")
        .map(|c| text(c, "account"))
        .collect();
    assert_eq!(accounts, vec![in_transit.as_str()], "{aging:?}");
    let entries: Vec<&str> = cites
        .iter()
        .filter(|c| text(c, "kind") == "entry")
        .map(|c| text(c, "entry"))
        .collect();
    assert!(entries.contains(&in_transit_entry.as_str()), "{aging:?}");
    assert!(
        !entries.contains(&named_suspense_entry.as_str()),
        "{aging:?}"
    );

    // No account holds intercompany: refused with the command that assigns
    // it, never an empty population reported as nothing found.
    let head = known_at();
    let (code, out, err) = run(&["procedure", "run", "jet.intercompany_unmatched"]);
    assert_eq!(code, 3, "{out}\n{err}");
    assert!(out.contains("fa chart role"), "{out}");
    assert!(out.contains("intercompany"), "{out}");
    assert_eq!(known_at(), head);

    // Assigned, it runs; removed, the earlier prefix still reads it, and a
    // repeated removal writes nothing.
    let assigned = doc(&ok(&["chart", "role", "1600", "intercompany"]));
    assert_eq!(assigned.get("already_recorded"), Some(&Json::Bool(false)));
    let held_at = int(assigned.get("role").unwrap_or(&Json::Null), "recorded_at")
        .unwrap_or_default()
        .to_string();
    ok(&["procedure", "run", "jet.intercompany_unmatched"]);
    let removed = doc(&ok(&["chart", "role", "1600", "intercompany", "--remove"]));
    assert_eq!(removed.get("already_recorded"), Some(&Json::Bool(false)));
    let removed_role = removed.get("role").cloned().unwrap_or(Json::Null);
    assert_eq!(removed_role.get("assigned"), Some(&Json::Bool(false)));
    let repeat = doc(&ok(&["chart", "role", "1600", "intercompany", "--remove"]));
    assert_eq!(repeat.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(
        text(repeat.get("role").unwrap_or(&Json::Null), "control_entry"),
        text(&removed_role, "control_entry")
    );
    let now = doc(&ok(&["chart", "roles"]));
    assert!(
        holders(&role_row(&now, "intercompany")).is_empty(),
        "{now:?}"
    );
    let then = doc(&ok(&["chart", "roles", "--as-known-at", &held_at]));
    assert_eq!(
        holders(&role_row(&then, "intercompany")),
        vec!["1600"],
        "{then:?}"
    );
    Ok(())
}

/// fa-waow / fa-kxc4: `fa aging ar|ap` (plan §15.3) ages the one account
/// holding the receivable or payable role, the same aging as naming it with
/// --account. Planted: an explicit account or a reconciliation beside the
/// role, an unknown word, a second account holding the role (both named), and
/// a book where no account holds it are each refused with the way out. A
/// pinned token keeps the original role selection after those roles change.
#[test]
fn aging_ar_and_ap_age_the_account_holding_the_role() -> std::io::Result<()> {
    let dir = tmp("aging-roles")?;
    let book = dir.join("book");
    let run = |book: &Path, args: &[&str]| -> (i32, String, String) {
        let mut argv = args.to_vec();
        argv.push("--json");
        fa(Some(book), &argv)
    };
    let ok = |book: &Path, args: &[&str]| -> String {
        let (code, out, err) = run(book, args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    ok(&book, &["book", "create", "--name", "Aging Roles Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"1200","name":"Trade debtors","type":"Asset","unit":"USD","roles":["receivable"]},
            {"code":"2000","name":"Trade creditors","type":"Liability","unit":"USD","roles":["payable"]},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"Rent","type":"Expense","unit":"USD"}
        ]}"#,
    );
    ok(&book, &["chart", "import", &chart]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P03"]);
    let evidence = source_doc(&dir, &book);
    for (key, debit, credit) in [("sale", "1200", "4000"), ("bill", "6000", "2000")] {
        let intent = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-02","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"40.00 USD"}},{{"side":"credit","account":"{credit}","amount":"40.00 USD"}}]}}"#
            ),
        );
        ok(
            &book,
            &["post", "--intent", &intent, "--evidence", &evidence],
        );
    }

    let pin = field(&ok(&book, &["book", "info"]), "known_at")
        .expect("book head")
        .to_owned();
    let token = dir.join("aging-role-reader.token").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "aging-role-reader",
            "--profile",
            "human",
            "--op",
            "read",
            "--op",
            "produce",
            "--known-at-most",
            &pin,
            "--out",
            &token,
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "produce",
        ],
    );

    for (kind, code) in [("ar", "1200"), ("ap", "2000")] {
        let by_role = doc(&ok(&book, &["aging", kind, "--as-of", "2026-03-31"]));
        assert_eq!(text(&by_role, "account"), code, "{kind}: {by_role:?}");
        assert!(!arr(&by_role, "items").is_empty(), "{kind}: {by_role:?}");
        let by_code = doc(&ok(
            &book,
            &["gl", "aging", "--account", code, "--as-of", "2026-03-31"],
        ));
        assert_eq!(by_role, by_code, "{kind} is the aging of {code}");
    }

    // Planted refusals.
    for (args, says) in [
        (
            vec!["aging", "ar", "--account", "1200", "--as-of", "2026-03-31"],
            "names its account by role",
        ),
        (
            vec!["aging", "ar", "--reconcile", "--as-of", "2026-03-31"],
            "names its account by role",
        ),
        (
            vec!["aging", "receivables", "--as-of", "2026-03-31"],
            "unexpected gl aging argument",
        ),
    ] {
        let (code, out, err) = run(&book, &args);
        assert_eq!(code, 2, "{args:?}: {out}\n{err}");
        assert!(out.contains(says), "{args:?}: {out}");
    }
    let second = write(
        &dir,
        "second.json",
        r#"{"code":"1210","name":"Other debtors","type":"Asset","unit":"USD","roles":["receivable"]}"#,
    );
    ok(&book, &["chart", "open", &second, "--opened", "2026-01-01"]);
    let (code, out, err) = run(&book, &["aging", "ar", "--as-of", "2026-03-31"]);
    assert_eq!(code, 2, "{out}\n{err}");
    assert!(
        out.contains("1200, 1210") && out.contains("--reconcile"),
        "{out}"
    );
    ok(&book, &["chart", "role", "2000", "payable", "--remove"]);
    let (code, out, err) = run(&book, &["aging", "ap", "--as-of", "2026-03-31"]);
    assert_eq!(code, 2, "{out}\n{err}");
    assert!(out.contains("no account holds the payable role"), "{out}");

    let before = field(&ok(&book, &["book", "info"]), "known_at")
        .expect("book head")
        .to_owned();
    for (kind, account) in [("ar", "1200"), ("ap", "2000")] {
        for basis in ["effective-date", "due-date"] {
            let historical = [
                "gl",
                "aging",
                "--account",
                account,
                "--as-of",
                "2026-03-31",
                "--basis",
                basis,
                "--as-known-at",
                &pin,
            ];
            let expected = doc(&ok(&book, &historical));
            let scoped = [
                "--token",
                &token,
                "aging",
                kind,
                "--as-of",
                "2026-03-31",
                "--basis",
                basis,
                "--as-known-at",
                &pin,
            ];
            let actual = doc(&ok(&book, &scoped));
            assert_eq!(actual, expected, "{scoped:?}");
            assert_eq!(text(&actual, "account"), account);
            let items = arr(
                &actual,
                if basis == "due-date" {
                    "unscheduled"
                } else {
                    "items"
                },
            );
            assert_eq!(items.len(), 1, "{actual:?}");
            assert_eq!(text(&items[0], "original"), "40.00 USD");
            eprintln!("pinned-aging-role argv={scoped:?} exit=0 account={account} items=1");
        }
    }
    let access = doc(&ok(&book, &["access", "log", "--since", &before]));
    assert_eq!(int(&access, "count"), Some(4));

    let bare = dir.join("bare");
    ok(&bare, &["book", "create", "--name", "No Roles Co"]);
    let plain = write(
        &dir,
        "plain.json",
        r#"{"accounts":[{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"}]}"#,
    );
    ok(&bare, &["chart", "import", &plain]);
    let (code, out, err) = run(&bare, &["aging", "ar", "--as-of", "2026-03-31"]);
    assert_eq!(code, 2, "{out}\n{err}");
    assert!(
        out.contains("no account holds the receivable role"),
        "{out}"
    );
    assert!(out.contains("fa chart role"), "{out}");
    Ok(())
}

/// `fa jet`, `fa benford` and `fa trace` (plan §15.3 Forensics): a family
/// runs every registered member, each reported as `fa procedure run`
/// reports it, and its procedure_family summary accounts for every member
/// as ran or refused. `fa trace <law>` is exactly `fa procedure run
/// trace.<law>`. Planted: an unknown law, and a benford population scope
/// that is not registered.
#[test]
fn procedure_families_run_every_member_and_trace_is_procedure_run() -> std::io::Result<()> {
    let dir = tmp("procedure-families")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&book), &argv);
        assert_eq!(code, 0, "{argv:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Families Co"]);
    ok(&["chart", "import", "--template", "us-gaap-smb"]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    let evidence = source_doc(&dir, &book);
    let funding = write(
        &dir,
        "funding.json",
        r#"{"effective_date":"2026-03-01","idempotency_key":"funding","legs":[{"side":"debit","account":"1010","amount":"100.00 USD"},{"side":"credit","account":"3000","amount":"100.00 USD"}]}"#,
    );
    let deposit = doc(&ok(&[
        "post",
        "--intent",
        &funding,
        "--evidence",
        &evidence,
    ]));
    let deposit = text(&deposit, "vid").to_string();

    for (family, members) in [("jet", 14), ("benford", 3)] {
        let out = ok(&[family]);
        let lines: Vec<Json> = out
            .lines()
            .map(|l| fa_cli::json::parse(l).expect("one JSON object a line"))
            .collect();
        let event = |l: &Json| text(l, "event").to_string();
        let runs: Vec<&Json> = lines
            .iter()
            .filter(|l| event(l) == "procedure_run")
            .collect();
        let summary = lines.last().expect("a summary");
        assert_eq!(event(summary), "procedure_family", "{out}");
        let data = summary.get("data").expect("data");
        assert_eq!(text(data, "family"), family);
        let ran = arr(data, "ran");
        let refused = arr(data, "refused");
        assert_eq!(ran.len() + refused.len(), members, "{out}");
        assert_eq!(runs.len(), ran.len(), "{out}");
        let prefix = format!("{family}.");
        for run in &runs {
            let procedure = text(run.get("data").expect("data"), "procedure");
            assert!(procedure.starts_with(&prefix), "{procedure}");
        }
        assert!(
            refused.iter().all(
                |r| text(r, "procedure").starts_with(&prefix) && !text(r, "message").is_empty()
            ),
            "{out}"
        );
    }

    let tail = [
        "--account",
        "1010",
        "--source",
        deposit.as_str(),
        "--effective-through",
        "2026-03-31",
    ];
    let traced = doc(&ok(&[&["trace", "libr"][..], &tail[..]].concat()));
    let run = doc(&ok(
        &[&["procedure", "run", "trace.libr"][..], &tail[..]].concat()
    ));
    assert_eq!(traced, run);
    assert_eq!(text(&traced, "procedure"), "trace.libr");

    // Plan §15.6 `fa benford --scope expenses`: each digit test over the
    // Expense type's legs (account_type 5), exactly as procedure run with
    // that parameter reports it, at version 2.
    let scoped = ok(&["benford", "--scope", "expenses"]);
    let runs: Vec<Json> = scoped
        .lines()
        .map(|l| fa_cli::json::parse(l).expect("one JSON object a line"))
        .filter(|l| text(l, "event") == "procedure_run")
        .collect();
    assert_eq!(runs.len(), 3, "{scoped}");
    for run in &runs {
        let data = run.get("data").expect("data");
        let procedure = text(data, "procedure").to_string();
        assert_eq!(int(data, "version"), Some(2), "{procedure}");
        let direct = doc(&ok(&[
            "procedure",
            "run",
            &procedure,
            "--param",
            "account_type=5",
        ]));
        assert_eq!(data, &direct, "{procedure}");
        assert!(
            arr(data, "parameters")
                .iter()
                .any(|p| p.render().contains("\"account_type\"") && p.render().contains('5')),
            "{procedure}: {data:?}"
        );
    }
    assert_eq!(
        ok(&["benford", "--scope", "expense"]),
        scoped,
        "singular and plural name one type"
    );

    // Planted: a law no procedure registers, and a scope that names no
    // registered account type.
    let (code, out, _) = fa(Some(&book), &["trace", "hindsight", "--json"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("restitution-order"), "{out}");
    let (code, out, _) = fa(Some(&book), &["benford", "--scope", "cash", "--json"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("names no registered account type"), "{out}");
    Ok(())
}

/// A Canon derivation uses the native portable plan protocol. A dry-run
/// remains nonpublishing even with --yes, and ignored mode flags cannot
/// turn a planning request into a post or a rule-version publication.
#[test]
fn a_rule_derivation_plan_is_portable_and_dry_run_never_posts() -> std::io::Result<()> {
    let (book, evidence, dir) = envelope_book("canon-portable-plan")?;
    let run = |args: &[&str]| fa(Some(&book), args);
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = run(args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let head = || {
        let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
        book_head(&fa::Book::open_dir(&book, keys, fa::Entropy::deterministic(0xc34)).unwrap())
    };
    for (code, amount) in [("EV-PLAN", "net:40.00 USD"), ("EV-OVER", "net:40.01 USD")] {
        ok(&[
            "event",
            "record",
            "--code",
            code,
            "--kind",
            "sale",
            "--occurred-on",
            "2026-03-12",
            "--evidence",
            &evidence,
            "--resource",
            amount,
            "--json",
        ]);
    }
    let source = write(
        &dir,
        "bounded.rule",
        r#"rule portable_sale v1 for event Sale {
  authority {
    debit "1000" upto "40.00 USD"
    credit "6000" upto "40.00 USD"
  }
  let net = event.resource("net", "USD")
  debit "1000" net
  credit "6000" net
}"#,
    );
    let digest = text(
        &doc(&ok(&["rule", "propose", &source, "--json"])),
        "ir_digest",
    )
    .to_string();
    let activation = doc(&ok(&[
        "rule",
        "activate",
        &digest,
        "--from",
        "2026-03-01",
        "--dry-run",
        "--json",
    ]));
    let activation_file = write(&dir, "activation.plan", text(&activation, "bytes"));
    let proposal = text(&activation, "proposal_digest");
    let approval = |who: &str| {
        text(
            &doc(&ok(&[
                "approve",
                "--proposal",
                proposal,
                "--as",
                who,
                "--sign-key",
                &signing_key(&book, who),
                "--json",
            ])),
            "approval_vid",
        )
        .to_string()
    };
    let (a, b) = (approval("controller-a"), approval("controller-b"));
    ok(&[
        "rule",
        "activate",
        "--plan",
        &activation_file,
        "--approval",
        &a,
        "--approval",
        &b,
        "--json",
    ]);

    let before = head();
    let source_v2 = write(
        &dir,
        "unpublished.rule",
        &std::fs::read_to_string(&source)?.replace(" v1 ", " v2 "),
    );
    let path = dir.join("derivation.plan");
    let path_text = path.to_str().unwrap();
    let invalid_modes = [
        vec![
            "rule",
            "derive",
            "--rule",
            &digest,
            "--rule",
            &digest,
            "--event",
            "EV-PLAN",
            "--dry-run",
            "--yes",
            "--json",
        ],
        vec![
            "rule",
            "propose",
            &source_v2,
            "--dry-run",
            "--yes",
            "--json",
        ],
        vec![
            "rule",
            "derive",
            "--rule",
            &digest,
            "--event",
            "EV-PLAN",
            "--plan-out",
            path_text,
            "--yes",
            "--json",
        ],
        vec![
            "rule",
            "derive",
            "--rule",
            &digest,
            "--event",
            "EV-PLAN",
            "--plan",
            &activation_file,
            "--yes",
            "--json",
        ],
        vec![
            "rule",
            "derive",
            "--rule",
            &digest,
            "--event",
            "EV-PLAN",
            "--approval",
            &a,
            "--yes",
            "--json",
        ],
    ];
    for args in invalid_modes {
        let (code, out, err) = run(&args);
        assert_eq!(code, 2, "{args:?}\n{out}\n{err}");
        assert_eq!(head(), before, "an unsupported mode must not publish");
        assert!(!path.exists());
    }

    // Planning enforces the rule's ceiling before creating the plan file.
    let (code, out, err) = run(&[
        "rule",
        "derive",
        "--rule",
        &digest,
        "--event",
        "EV-OVER",
        "--dry-run",
        "--plan-out",
        path_text,
        "--yes",
        "--json",
    ]);
    assert_eq!(
        (code, field(&out, "refusal_id")),
        (3, Some("FA-REF-196")),
        "{out}\n{err}"
    );
    assert_eq!(head(), before);
    assert!(!path.exists());

    // Inline transport is complete, and planning needs no confirmation.
    let inline = ok(&[
        "rule",
        "derive",
        "--rule",
        &digest,
        "--event",
        "EV-PLAN",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(text(&robot_line(&inline), "event"), "plan");
    let inline_data = doc(&inline);
    assert_eq!(text(&inline_data, "intent_kind"), "RuleDerived");
    assert!(!text(&inline_data, "bytes").is_empty());
    assert_eq!(inline_data.get("file"), Some(&Json::Null));
    assert_eq!(head(), before);

    // --yes must not override --dry-run. A saved artifact is independently
    // decodable and retains the Rule origin, event, exact inputs and evidence.
    let planned = ok(&[
        "rule",
        "derive",
        "--rule",
        &digest,
        "--event",
        "EV-PLAN",
        "--dry-run",
        "--plan-out",
        path_text,
        "--yes",
        "--json",
    ]);
    let data = doc(&planned);
    assert_eq!(text(&data, "intent_kind"), "RuleDerived");
    assert_eq!(int(&data, "snapshot_seq"), Some(i128::from(before.0)));
    assert_eq!(text(&data, "file"), path_text);
    let bytes = std::fs::read(&path)?;
    let decoded = fa::PostPlan::decode(&bytes).unwrap();
    assert_eq!(decoded.canonical_bytes().unwrap(), bytes);
    assert!(matches!(
        &decoded.proposal().origin,
        fa_model::EntryOrigin::Rule { .. }
    ));
    assert_eq!(decoded.proposal().evidence.len(), 1);
    assert_eq!(decoded.proposal().legs.len(), 2);
    assert!(
        decoded
            .proposal()
            .extensions
            .iter()
            .any(|(tag, _)| { *tag == fa_model::entry::RULE_INPUTS_EXTENSION })
    );
    assert_eq!(head(), before);

    // A RuleDerived intent is a native-plan input, not a legacy manual
    // posting or approval review. Even an independent approver cannot
    // publish a receipt by relabeling that intent as an entry review.
    let review_path = dir.join("rule.intent");
    std::fs::write(&review_path, decoded.intent().canonical_bytes().unwrap())?;
    let review_digest: String = decoded
        .intent()
        .digest()
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    for args in [
        vec![
            "approve",
            "--review",
            review_path.to_str().unwrap(),
            "--digest",
            &review_digest,
            "--as",
            "controller-a",
            "--json",
        ],
        vec![
            "post",
            "--review",
            review_path.to_str().unwrap(),
            "--digest",
            &review_digest,
            "--dry-run",
            "--json",
        ],
    ] {
        let (code, out, err) = run(&args);
        assert_eq!(code, 2, "{args:?}\n{out}\n{err}");
        assert!(out.contains("Intent-origin"), "{out}");
        assert_eq!(head(), before, "unsupported reviews must not publish");
    }

    // The suggested next action must preserve the read/post capability.
    let envelope = robot_line(&planned);
    let action = text(&arr(&envelope, "next_actions")[0], "command");
    assert!(action.contains("--grant 'read'"), "{action}");
    let committed = doc(&ok(&[
        "commit", "--plan", path_text, "--grant", "read", "--json",
    ]));
    assert_eq!(committed.get("already_recorded"), Some(&Json::Bool(false)));
    assert_eq!(text(&committed, "plan_digest"), text(&data, "plan_digest"));
    let vid = text(&committed, "vid").to_string();
    let after = head();
    assert!(after > before);
    let shown = ok(&["entry", "show", &vid, "--json"]);
    assert!(shown.contains("40.00 USD"), "{shown}");

    // Each CLI call reopens the book. Lost-acknowledgement retries use the
    // saved bytes and return the same entry without another publication.
    let again = doc(&ok(&[
        "commit", "--plan", path_text, "--grant", "read", "--json",
    ]));
    assert_eq!(again.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(text(&again, "vid"), vid);
    assert_eq!(head(), after);
    Ok(())
}

/// Automatic Canon derivation retains and commits the complete matching set
/// in deterministic rule-name order. A refusal in a later rule leaves every
/// member unpublished, and exact retries preserve the original commit.
#[test]
fn automatic_rule_derivation_is_atomic_reviewable_and_retryable_from_the_cli() -> std::io::Result<()>
{
    let (book, evidence, dir) = envelope_book("canon-automatic-batch")?;
    let run = |args: &[&str]| fa(Some(&book), args);
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = run(args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    let open = || {
        let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
        fa::Book::open_dir(&book, keys, fa::Entropy::deterministic(0xc34)).unwrap()
    };
    let head = || book_head(&open());
    let member_vids = |members: &[Json]| {
        members
            .iter()
            .map(|member| fgdb_types::VId(u128::from_str_radix(text(member, "vid"), 16).unwrap()))
            .collect::<Vec<_>>()
    };
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    let assert_same_commit = |members: &[Json], recorded_at: i128| {
        let handle = open();
        for vid in member_vids(members) {
            let (entry, at) = handle
                .read_entry(&read_cap, vid)
                .unwrap()
                .unwrap()
                .expect("each derived entry was published");
            assert_eq!(i128::from(at.0), recorded_at);
            assert!(matches!(
                entry.proposal.origin,
                fa_model::EntryOrigin::Rule { .. }
            ));
        }
    };
    for (code, amount) in [
        ("EV-BATCH-PLAN", "net:40.00 USD"),
        ("EV-BATCH-DIRECT", "net:40.00 USD"),
        ("EV-BATCH-OVER", "net:40.01 USD"),
    ] {
        ok(&[
            "event",
            "record",
            "--code",
            code,
            "--kind",
            "sale",
            "--occurred-on",
            "2026-03-12",
            "--evidence",
            &evidence,
            "--resource",
            amount,
            "--json",
        ]);
    }

    // Proposal and activation order are deliberately opposite to rule names.
    // At 40.01 USD alpha can derive, but the later zeta rule must refuse.
    let mut versions = Vec::new();
    for (name, ceiling) in [("zeta_sale", "40.00"), ("alpha_sale", "100.00")] {
        let source = write(
            &dir,
            &format!("{name}.rule"),
            &format!(
                r#"rule {name} v1 for event Sale {{
  authority {{
    debit "1000" upto "{ceiling} USD"
    credit "6000" upto "{ceiling} USD"
  }}
  let net = event.resource("net", "USD")
  debit "1000" net
  credit "6000" net
}}"#,
            ),
        );
        let digest = text(
            &doc(&ok(&["rule", "propose", &source, "--json"])),
            "ir_digest",
        )
        .to_string();
        let activation = doc(&ok(&[
            "rule",
            "activate",
            &digest,
            "--from",
            "2026-03-01",
            "--dry-run",
            "--json",
        ]));
        let activation_file = write(
            &dir,
            &format!("{name}.activation.plan"),
            text(&activation, "bytes"),
        );
        let proposal = text(&activation, "proposal_digest");
        let approval = |who: &str| {
            text(
                &doc(&ok(&[
                    "approve",
                    "--proposal",
                    proposal,
                    "--as",
                    who,
                    "--sign-key",
                    &signing_key(&book, who),
                    "--json",
                ])),
                "approval_vid",
            )
            .to_string()
        };
        let (a, b) = (approval("controller-a"), approval("controller-b"));
        ok(&[
            "rule",
            "activate",
            "--plan",
            &activation_file,
            "--approval",
            &a,
            "--approval",
            &b,
            "--json",
        ]);
        versions.push((name, digest));
    }
    versions.sort_by_key(|(name, _)| *name);

    let before = head();
    // Implicit planning must pass the no-confirmation gate without --yes.
    let inline = ok(&[
        "rule",
        "derive",
        "--event",
        "EV-BATCH-PLAN",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(text(&robot_line(&inline), "event"), "batch_plan");
    let inline_data = doc(&inline);
    assert_eq!(text(&inline_data, "intent_kind"), "AutomaticRules");
    assert!(!text(&inline_data, "bytes").is_empty());
    assert_eq!(inline_data.get("file"), Some(&Json::Null));
    assert_eq!(head(), before);

    let path = dir.join("automatic.plan");
    let path_text = path.to_str().unwrap();
    let planned = ok(&[
        "rule",
        "derive",
        "--event",
        "EV-BATCH-PLAN",
        "--dry-run",
        "--plan-out",
        path_text,
        "--yes",
        "--json",
    ]);
    assert_eq!(text(&robot_line(&planned), "event"), "batch_plan");
    let data = doc(&planned);
    assert_eq!(text(&data, "intent_kind"), "AutomaticRules");
    assert_eq!(text(&data, "scope"), "same-snapshot-automatic-rules");
    assert_eq!(int(&data, "snapshot_seq"), Some(i128::from(before.0)));
    assert_eq!(text(&data, "file"), path_text);
    let bytes = std::fs::read(&path)?;
    let decoded = fa::BatchPlan::decode(&bytes).unwrap();
    assert_eq!(decoded.canonical_bytes().unwrap(), bytes);
    let event = fa_model::event_vid(decoded.batch().book_id(), "EV-BATCH-PLAN");
    assert_eq!(decoded.batch().automatic_event(), Some(event));
    let preview = arr(&data, "members");
    assert_eq!(preview.len(), 2);
    assert_eq!(decoded.batch().members().len(), 2);
    for (index, (name, digest)) in versions.iter().enumerate() {
        assert_eq!(*name, ["alpha_sale", "zeta_sale"][index]);
        let derivation = preview[index].get("derivation").expect("rule provenance");
        assert_eq!(text(derivation, "ir_digest"), digest);
        assert_eq!(text(derivation, "event"), format!("{:032x}", event.0));
        let proposal = decoded.batch().members()[index].proposal();
        match &proposal.origin {
            fa_model::EntryOrigin::Rule {
                rule_version_oid,
                event_ref,
                ..
            } => {
                assert_eq!(&hex_of(&rule_version_oid.0), digest);
                assert_eq!(*event_ref, event);
            }
            other => panic!("automatic member lost its Rule origin: {other:?}"),
        }
        assert_eq!(proposal.class, fa_model::EntryClass::ORIGINAL);
        assert_eq!(proposal.evidence.len(), 1);
        assert_eq!(proposal.legs.len(), 2);
    }
    assert_eq!(
        head(),
        before,
        "--yes must not override automatic --dry-run"
    );
    {
        let handle = open();
        for vid in member_vids(preview) {
            assert!(
                handle
                    .read_entry(&read_cap, vid)
                    .unwrap()
                    .unwrap()
                    .is_none()
            );
        }
    }

    let envelope = robot_line(&planned);
    let action = text(&arr(&envelope, "next_actions")[0], "command");
    assert!(action.contains("--grant 'read'"), "{action}");
    let committed = ok(&["commit", "--plan", path_text, "--grant", "read", "--json"]);
    assert_eq!(
        text(&robot_line(&committed), "event"),
        "batch_plan_committed"
    );
    let committed = doc(&committed);
    assert_eq!(committed.get("already_recorded"), Some(&Json::Bool(false)));
    assert_eq!(text(&committed, "plan_digest"), text(&data, "plan_digest"));
    assert_eq!(
        text(&committed, "certificate_digest"),
        text(&data, "certificate_digest")
    );
    let committed_members = arr(&committed, "members");
    assert_eq!(committed_members.len(), 2);
    assert_eq!(member_vids(committed_members), member_vids(preview));
    for (actual, expected) in committed_members.iter().zip(preview) {
        assert_eq!(text(actual, "entry_digest"), text(expected, "entry_digest"));
    }
    let recorded_at = int(&committed, "recorded_at").unwrap();
    assert_same_commit(committed_members, recorded_at);
    let after = head();
    assert!(after > before);

    // A new CLI process retries the unchanged file without publishing again.
    let again = ok(&["commit", "--plan", path_text, "--grant", "read", "--json"]);
    assert_eq!(text(&robot_line(&again), "event"), "batch_plan_committed");
    let again = doc(&again);
    assert_eq!(again.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(int(&again, "recorded_at"), Some(recorded_at));
    assert_eq!(text(&again, "outcome"), text(&committed, "outcome"));
    assert_eq!(member_vids(arr(&again, "members")), member_vids(preview));
    assert_eq!(head(), after);

    // The immediate path has the same all-rule ordering and single commit.
    let immediate = ok(&["rule", "derive", "--event", "EV-BATCH-DIRECT", "--json"]);
    assert_eq!(text(&robot_line(&immediate), "event"), "rule_derivations");
    let immediate = doc(&immediate);
    assert_eq!(text(&immediate, "event_code"), "EV-BATCH-DIRECT");
    assert!(arr(&immediate, "skipped").is_empty());
    let derived = arr(&immediate, "derived");
    assert_eq!(derived.len(), 2);
    let direct_at = int(&derived[0], "recorded_at").unwrap();
    for (member, (name, digest)) in derived.iter().zip(&versions) {
        assert_eq!(text(member, "rule"), *name);
        assert_eq!(text(member, "ir_digest"), digest);
        assert_eq!(int(member, "recorded_at"), Some(direct_at));
        assert_eq!(member.get("already_recorded"), Some(&Json::Bool(false)));
    }
    assert_same_commit(derived, direct_at);
    let after_direct = head();
    assert!(after_direct > after);
    let replay = doc(&ok(&[
        "rule",
        "derive",
        "--event",
        "EV-BATCH-DIRECT",
        "--json",
    ]));
    let replayed = arr(&replay, "derived");
    assert_eq!(member_vids(replayed), member_vids(derived));
    for member in replayed {
        assert_eq!(int(member, "recorded_at"), Some(direct_at));
        assert_eq!(member.get("already_recorded"), Some(&Json::Bool(true)));
    }
    assert!(arr(&replay, "skipped").is_empty());
    assert_eq!(head(), after_direct);

    // Failure after alpha has derived must not post alpha or save a plan.
    let refused_path = dir.join("refused.plan");
    for args in [
        vec![
            "rule",
            "derive",
            "--event",
            "EV-BATCH-OVER",
            "--dry-run",
            "--plan-out",
            refused_path.to_str().unwrap(),
            "--yes",
            "--json",
        ],
        vec![
            "rule",
            "derive",
            "--event",
            "EV-BATCH-OVER",
            "--yes",
            "--json",
        ],
    ] {
        let (code, out, err) = run(&args);
        assert_eq!(
            (code, field(&out, "refusal_id")),
            (3, Some("FA-REF-196")),
            "{args:?}\n{out}\n{err}"
        );
        assert!(
            out.contains("zeta_sale") && out.contains("authority"),
            "{out}"
        );
        assert_eq!(head(), after_direct, "no earlier member may be published");
        assert!(!refused_path.exists());
    }
    Ok(())
}

/// Accrue and Defer may derive their complete Adjusting proposal from an
/// activated Canon rule. Portable review and immediate posting share the
/// native RuleDerived path, retained inputs, reversal schedule and retry key.
#[test]
fn accrue_and_defer_derive_reviewed_adjustments_from_recorded_events() -> std::io::Result<()> {
    let dir = tmp("canon-adjusting-intents")?;
    let book = dir.join("book");
    let run = |args: &[&str]| fa(Some(&book), args);
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = run(args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    ok(&[
        "book",
        "create",
        "--name",
        "Rule Adjustments",
        "--time-zone",
        "UTC",
        "--json",
    ]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"2100","name":"Accrued liabilities","type":"Liability","unit":"USD"},{"code":"2400","name":"Unearned revenue","type":"Liability","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6100","name":"Utilities","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    let open = || {
        let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
        fa::Book::open_dir(&book, keys, fa::Entropy::deterministic(0xacde)).unwrap()
    };
    let head = || book_head(&open());
    for (code, kind, amount) in [
        ("EV-ACCRUE", "accrual", "charge:40.00 USD"),
        ("EV-DEFER", "sale", "charge:60.00 USD"),
        ("EV-DIRECT", "accrual", "charge:30.00 USD"),
        ("EV-ACCRUE-OVER", "accrual", "charge:100.01 USD"),
        ("EV-DEFER-OVER", "sale", "charge:100.01 USD"),
    ] {
        ok(&[
            "event",
            "record",
            "--code",
            code,
            "--kind",
            kind,
            "--occurred-on",
            "2026-03-31",
            "--evidence",
            &evidence,
            "--resource",
            amount,
            "--json",
        ]);
    }
    let activate = |name: &str, event: &str, adjusting: bool, debit: &str, credit: &str| {
        let class = if adjusting { "produces Adjusting" } else { "" };
        let reversal = if adjusting { "reverses back" } else { "" };
        let source = write(
            &dir,
            &format!("{name}.rule"),
            &format!(
                r#"rule {name} v1 for event {event} {class} {{
  inputs {{ back: date }}
  authority {{
    debit "{debit}" upto "100.00 USD"
    credit "{credit}" upto "100.00 USD"
  }}
  let charge = event.resource("charge", "USD")
  debit "{debit}" charge
  credit "{credit}" charge
  {reversal}
}}"#,
            ),
        );
        let digest = text(
            &doc(&ok(&["rule", "propose", &source, "--json"])),
            "ir_digest",
        )
        .to_string();
        let planned = doc(&ok(&[
            "rule",
            "activate",
            &digest,
            "--from",
            "2026-03-01",
            "--dry-run",
            "--json",
        ]));
        let file = write(&dir, &format!("{name}.activation"), text(&planned, "bytes"));
        let proposal = text(&planned, "proposal_digest");
        let approve = |who: &str| {
            text(
                &doc(&ok(&[
                    "approve",
                    "--proposal",
                    proposal,
                    "--as",
                    who,
                    "--sign-key",
                    &signing_key(&book, who),
                    "--json",
                ])),
                "approval_vid",
            )
            .to_string()
        };
        let (a, b) = (approve("controller-a"), approve("controller-b"));
        ok(&[
            "rule",
            "activate",
            "--plan",
            &file,
            "--approval",
            &a,
            "--approval",
            &b,
            "--json",
        ]);
        digest
    };
    let accrue = activate("utilities_accrual", "Accrual", true, "6100", "2100");
    let defer = activate("revenue_deferral", "Sale", true, "4000", "2400");
    let original = activate("original_charge", "Accrual", false, "6100", "2100");
    ok(&["period", "soft-close", "FY2026-P03", "--json"]);
    let verbs = [
        (
            "accrue",
            accrue.as_str(),
            "EV-ACCRUE",
            "EV-ACCRUE-OVER",
            "6100",
            "2100",
            "40.00 USD",
        ),
        (
            "defer",
            defer.as_str(),
            "EV-DEFER",
            "EV-DEFER-OVER",
            "4000",
            "2400",
            "60.00 USD",
        ),
    ];
    let before = head();
    let refused_path = dir.join("refused.plan");
    for (verb, digest, event, over, _, _, _) in verbs {
        // The family is checked before period admission: Original is not
        // silently changed into Adjusting, even in a SoftClosed period.
        let (code, out, err) = run(&[
            verb,
            "--rule",
            &original,
            "--event",
            "EV-ACCRUE",
            "--input",
            "back=2026-04-01",
            "--dry-run",
            "--json",
        ]);
        assert_eq!(
            (code, field(&out, "refusal_id")),
            (3, Some("FA-REF-196")),
            "{out}\n{err}"
        );
        assert!(
            out.contains("Adjusting") && out.contains("Original"),
            "{out}"
        );
        assert_eq!(head(), before);
        let (code, out, err) = run(&[
            verb,
            "--rule",
            digest,
            "--event",
            event,
            "--key",
            "missing-rule-input",
            "--dry-run",
            "--plan-out",
            refused_path.to_str().unwrap(),
            "--yes",
            "--json",
        ]);
        assert_eq!(
            (code, field(&out, "refusal_id")),
            (3, Some("FA-REF-196")),
            "{out}\n{err}"
        );
        assert!(out.contains("back"), "{out}");
        assert_eq!(head(), before);
        assert!(!refused_path.exists());
        let (code, out, err) = run(&[
            verb,
            "--rule",
            digest,
            "--event",
            over,
            "--input",
            "back=2026-04-01",
            "--dry-run",
            "--plan-out",
            refused_path.to_str().unwrap(),
            "--yes",
            "--json",
        ]);
        assert_eq!(
            (code, field(&out, "refusal_id")),
            (3, Some("FA-REF-196")),
            "{out}\n{err}"
        );
        assert!(out.contains("authority"), "{out}");
        assert_eq!(head(), before);
        assert!(!refused_path.exists());
    }
    // These fields belong to the rule and event. A nonexistent intent or
    // branch also proves rejection happens before trying that input path.
    for (index, (flag, value)) in [
        ("--intent", "must-not-read.json"),
        ("--date", "2026-03-30"),
        ("--debit", "6100"),
        ("--credit", "2100"),
        ("--amount", "1.00 USD"),
        ("--reverse-on", "2026-04-02"),
        ("--evidence", evidence.as_str()),
        ("--description", "manual override"),
        ("--draft", "must-not-open"),
        ("--scenario", "must-not-open"),
        ("--allow-duplicate", "another event"),
    ]
    .into_iter()
    .enumerate()
    {
        let (verb, digest, event, _, _, _, _) = verbs[index % verbs.len()];
        let (code, out, err) = run(&[
            verb,
            "--rule",
            digest,
            "--event",
            event,
            "--input",
            "back=2026-04-01",
            flag,
            value,
            "--dry-run",
            "--yes",
            "--json",
        ]);
        assert_eq!(code, 2, "{verb} {flag}\n{out}\n{err}");
        assert_eq!(head(), before, "a manual override cannot publish");
    }
    for verb in ["accrue", "defer"] {
        let (code, out, err) = run(&[
            verb,
            "--date",
            "2026-03-31",
            "--debit",
            "6100",
            "--credit",
            "2100",
            "--amount",
            "1.00 USD",
            "--evidence",
            &evidence,
            "--input",
            "back=2026-04-01",
            "--json",
        ]);
        assert_eq!(code, 2, "{out}\n{err}");
        assert_eq!(
            head(),
            before,
            "rule inputs cannot be ignored by the manual path"
        );
    }

    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    let april = fa_time::DateDay::parse("2026-04-01").unwrap();
    for (verb, digest, event, _, debit, credit, amount) in verbs {
        let before_plan = head();
        // No confirmation flag is needed to prepare a read-only review.
        let inline = ok(&[
            verb,
            "--rule",
            digest,
            "--event",
            event,
            "--input",
            "back=2026-04-01",
            "--dry-run",
            "--json",
        ]);
        assert_eq!(text(&robot_line(&inline), "event"), "plan");
        let inline_data = doc(&inline);
        assert_eq!(text(&inline_data, "intent_kind"), "RuleDerived");
        assert_eq!(inline_data.get("file"), Some(&Json::Null));
        assert!(!text(&inline_data, "bytes").is_empty());
        assert_eq!(head(), before_plan);
        let path = dir.join(format!("{verb}.plan"));
        let path_text = path.to_str().unwrap();
        let planned = ok(&[
            verb,
            "--rule",
            digest,
            "--event",
            event,
            "--input",
            "back=2026-04-01",
            "--dry-run",
            "--plan-out",
            path_text,
            "--yes",
            "--json",
        ]);
        assert_eq!(text(&robot_line(&planned), "event"), "plan");
        let data = doc(&planned);
        assert_eq!(text(&data, "intent_kind"), "RuleDerived");
        assert_eq!(text(&data, "class"), "Adjusting");
        assert_eq!(text(&data, "reverse_on"), "2026-04-01");
        let preview_origin = data
            .get("derivation")
            .expect("review names its rule origin");
        assert_eq!(text(preview_origin, "ir_digest"), digest);
        assert_eq!(int(&data, "snapshot_seq"), Some(i128::from(before_plan.0)));
        let bytes = std::fs::read(&path)?;
        let plan = fa::PostPlan::decode(&bytes).unwrap();
        assert_eq!(plan.canonical_bytes().unwrap(), bytes);
        let proposal = plan.proposal();
        assert_eq!(proposal.class, fa_model::EntryClass::ADJUSTING);
        let event_vid = fa_model::event_vid(proposal.book_id, event);
        assert_eq!(
            text(preview_origin, "event"),
            format!("{:032x}", event_vid.0)
        );
        let retained_event = open()
            .read_event(&read_cap, event_vid, None)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(proposal.evidence, retained_event.spec.evidence);
        assert_eq!(proposal.effective_date, retained_event.spec.occurred_on);
        let inputs = proposal
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::RULE_INPUTS_EXTENSION)
            .expect("the rule's exact inputs remain in the proposal");
        match &proposal.origin {
            fa_model::EntryOrigin::Rule {
                rule_version_oid,
                event_ref,
                inputs_digest,
            } => {
                assert_eq!(hex_of(&rule_version_oid.0), digest);
                assert_eq!(*event_ref, event_vid);
                assert_eq!(text(preview_origin, "inputs_digest"), hex_of(inputs_digest));
                assert_eq!(
                    *inputs_digest,
                    fa_model::domain_digest(fa::rule::CANON_INPUTS_DOMAIN, &[inputs.1.as_slice()]),
                );
            }
            other => panic!("typed adjustment lost Rule origin: {other:?}"),
        }
        assert_eq!(
            fa_journal::schedule::auto_reverse(proposal).unwrap(),
            Some((april, fa_journal::schedule::RULE_EXACT_NEGATION)),
        );
        let legs = arr(&data, "legs");
        assert_eq!(legs.len(), 2);
        assert_eq!(text(&legs[0], "account"), debit);
        assert_eq!(text(&legs[0], "side"), "debit");
        assert_eq!(text(&legs[0], "amount"), amount);
        assert_eq!(text(&legs[1], "account"), credit);
        assert_eq!(text(&legs[1], "side"), "credit");
        assert_eq!(text(&legs[1], "amount"), amount);
        assert_eq!(
            head(),
            before_plan,
            "--yes cannot turn rehearsal into publication"
        );

        let committed = doc(&ok(&[
            "commit", "--plan", path_text, "--grant", "read", "--json",
        ]));
        assert_eq!(committed.get("already_recorded"), Some(&Json::Bool(false)));
        assert_eq!(text(&committed, "plan_digest"), text(&data, "plan_digest"));
        let vid = text(&committed, "vid");
        let native_vid = fgdb_types::VId(u128::from_str_radix(vid, 16).unwrap());
        let (entry, recorded_at) = open()
            .read_entry(&read_cap, native_vid)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(entry.entry_digest, plan.prepared_entry().entry_digest);
        assert_eq!(entry.proposal.origin, proposal.origin);
        assert_eq!(entry.proposal.extensions, proposal.extensions);
        assert_eq!(entry.proposal.evidence, proposal.evidence);
        assert_eq!(
            fa_journal::schedule::auto_reverse(&entry.proposal).unwrap(),
            Some((april, fa_journal::schedule::RULE_EXACT_NEGATION)),
        );
        assert_eq!(
            int(&committed, "recorded_at"),
            Some(i128::from(recorded_at.0))
        );
        let after = head();
        assert!(after > before_plan);
        let again = doc(&ok(&[
            "commit", "--plan", path_text, "--grant", "read", "--json",
        ]));
        assert_eq!(again.get("already_recorded"), Some(&Json::Bool(true)));
        assert_eq!(text(&again, "vid"), vid);
        assert_eq!(int(&again, "recorded_at"), Some(i128::from(recorded_at.0)));
        assert_eq!(head(), after);

        // A typed spelling does not create a second logical derivation.
        for args in [
            vec![
                verb,
                "--rule",
                digest,
                "--event",
                event,
                "--input",
                "back=2026-04-01",
                "--json",
            ],
            vec![
                "rule",
                "derive",
                "--rule",
                digest,
                "--event",
                event,
                "--input",
                "back=2026-04-01",
                "--json",
            ],
        ] {
            let retry = ok(&args);
            assert_eq!(text(&robot_line(&retry), "event"), "recorded");
            assert_eq!(text(&doc(&retry), "vid"), vid);
            assert_eq!(head(), after);
        }
    }

    // The immediate typed path also posts a fresh event, with an explicit
    // caller key shared by its typed and generic retry spellings.
    let before_direct = head();
    let direct_args = [
        "accrue",
        "--rule",
        &accrue,
        "--event",
        "EV-DIRECT",
        "--input",
        "back=2026-04-01",
        "--key",
        "custom-accrual",
        "--json",
    ];
    let direct = ok(&direct_args);
    assert_eq!(text(&robot_line(&direct), "event"), "posted");
    let direct_data = doc(&direct);
    let vid = text(&direct_data, "vid");
    let native_vid = fgdb_types::VId(u128::from_str_radix(vid, 16).unwrap());
    let (entry, _) = open()
        .read_entry(&read_cap, native_vid)
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(entry.proposal.class, fa_model::EntryClass::ADJUSTING);
    assert!(matches!(
        &entry.proposal.origin,
        fa_model::EntryOrigin::Rule { .. }
    ));
    assert_eq!(entry.proposal.idempotency_key.as_slice(), b"custom-accrual");
    assert_eq!(
        fa_journal::schedule::auto_reverse(&entry.proposal).unwrap(),
        Some((april, fa_journal::schedule::RULE_EXACT_NEGATION)),
    );
    let after_direct = head();
    assert!(after_direct > before_direct);
    for args in [
        direct_args.to_vec(),
        vec![
            "rule",
            "derive",
            "--rule",
            &accrue,
            "--event",
            "EV-DIRECT",
            "--input",
            "back=2026-04-01",
            "--key",
            "custom-accrual",
            "--json",
        ],
    ] {
        let retry = ok(&args);
        assert_eq!(text(&robot_line(&retry), "event"), "recorded");
        assert_eq!(text(&doc(&retry), "vid"), vid);
        assert_eq!(head(), after_direct);
    }
    Ok(())
}

/// Large source and IR bodies must survive real book reopenings throughout
/// the rule lifecycle, including the control Entry and derived plan storage.
#[test]
fn large_canon_rule_survives_reopen_activation_posting_and_certified_replay() -> std::io::Result<()>
{
    let dir = tmp("large-canon-rule")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}\n{out}\n{err}");
        out
    };
    ok(&[
        "book",
        "create",
        "--name",
        "Large Canon Rule",
        "--time-zone",
        "UTC",
        "--json",
    ]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let evidence = source_doc(&dir, &book);
    ok(&[
        "event",
        "record",
        "--code",
        "EV-LARGE-RULE",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-03-15",
        "--evidence",
        &evidence,
        "--resource",
        "net:40.00 USD",
        "--json",
    ]);
    let open = || {
        let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
        fa::Book::open_dir(&book, keys, fa::Entropy::deterministic(0xc340)).unwrap()
    };
    let head = || book_head(&open());
    let mut source = String::from(
        "rule volume_sale v1 for event Sale {\n\
         authority { debit \"1000\" upto \"100000.00 USD\"\n\
         credit \"4000\" upto \"100000.00 USD\" }\n",
    );
    for _ in 0..160 {
        source.push_str(
            "debit \"1000\" event.resource(\"net\", \"USD\") / 2 round HalfEven\n\
             credit \"4000\" event.resource(\"net\", \"USD\") / 2 round HalfEven\n",
        );
    }
    source.push('}');
    let compiled = fa::rule::compile_rule(open().context(), &source).unwrap();
    assert!(source.len() > 16_384, "source alone exceeds a native row");
    assert!(
        compiled.ir().len() > 16_384,
        "IR alone exceeds a native row"
    );
    let file = write(&dir, "large.rule", &source);
    let before = head();
    let proposed = doc(&ok(&[
        "rule",
        "propose",
        &file,
        "--key",
        "large-rule-version",
        "--json",
    ]));
    let digest = text(&proposed, "ir_digest").to_string();
    assert_eq!(proposed.get("already_recorded"), Some(&Json::Bool(false)));
    let retained = head();
    assert_eq!(retained.0, before.0 + 1, "all fragments publish together");
    let shown = doc(&ok(&["rule", "show", &digest, "--json"]));
    assert_eq!(text(&shown, "source"), source);
    assert_eq!(text(&shown, "ir_digest"), digest);
    let listed = doc(&ok(&["rule", "list", "--json"]));
    assert_eq!(arr(&listed, "versions").len(), 1);
    for key in ["large-rule-version", "same-rule-another-key"] {
        let retry = doc(&ok(&["rule", "propose", &file, "--key", key, "--json"]));
        assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
        assert_eq!(text(&retry, "ir_digest"), digest);
        assert_eq!(head(), retained);
    }

    let activation = doc(&ok(&[
        "rule",
        "activate",
        &digest,
        "--from",
        "2026-03-01",
        "--dry-run",
        "--json",
    ]));
    let activation_file = write(&dir, "activation.plan", text(&activation, "bytes"));
    let proposal = text(&activation, "proposal_digest");
    let approval = |who: &str| {
        text(
            &doc(&ok(&[
                "approve",
                "--proposal",
                proposal,
                "--as",
                who,
                "--sign-key",
                &signing_key(&book, who),
                "--json",
            ])),
            "approval_vid",
        )
        .to_string()
    };
    let (a, b) = (approval("controller-a"), approval("controller-b"));
    ok(&[
        "rule",
        "activate",
        "--plan",
        &activation_file,
        "--approval",
        &a,
        "--approval",
        &b,
        "--json",
    ]);
    let before_post = head();
    let plan_file = dir.join("derived.plan");
    let plan_path = plan_file.to_str().unwrap();
    ok(&[
        "rule",
        "derive",
        "--rule",
        &digest,
        "--event",
        "EV-LARGE-RULE",
        "--key",
        "large-rule-post",
        "--dry-run",
        "--plan-out",
        plan_path,
        "--json",
    ]);
    assert_eq!(head(), before_post, "dry-run never publishes");
    let plan = fa::PostPlan::decode(&std::fs::read(&plan_file)?).unwrap();
    assert_eq!(plan.proposal().legs.len(), 320);
    // Rule derivation prepares the plan with read and post authority.
    let commit = ["commit", "--plan", plan_path, "--grant", "read", "--json"];
    let posted = doc(&ok(&commit));
    let vid = text(&posted, "vid").to_string();
    let native_vid = fgdb_types::VId(u128::from_str_radix(&vid, 16).unwrap());
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    let (entry, _) = open()
        .read_entry(&read_cap, native_vid)
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(entry.proposal.legs.len(), 320);
    assert!(
        entry
            .proposal
            .legs
            .iter()
            .all(|leg| leg.amount.mantissa == 2_000)
    );
    let after_post = head();
    let retry = doc(&ok(&commit));
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(text(&retry, "vid"), vid);
    assert_eq!(head(), after_post);
    ok(&["verify", "projections", "--json"]);

    let certificate_file = dir.join("large-rule.cert");
    let certificate_path = certificate_file.to_str().unwrap();
    let certified = ok(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--certificate-out",
        certificate_path,
        "--json",
    ]);
    let report_line = certified.lines().next().unwrap();
    let report = doc(report_line);
    let rows = arr(&report, "rows");
    assert_eq!(rows.len(), 2);
    assert_eq!(text(&rows[0], "code"), "1000");
    assert_eq!(text(&rows[0], "debits"), "3200.00 USD");
    assert_eq!(text(&rows[1], "code"), "4000");
    assert_eq!(text(&rows[1], "credits"), "3200.00 USD");
    assert_eq!(report.get("balanced"), Some(&Json::Bool(true)));
    assert_eq!(
        ok(&["replay", certificate_path, "--json"]),
        format!("{report_line}\n"),
        "certified output replays byte-for-byte after reopening",
    );
    Ok(())
}
