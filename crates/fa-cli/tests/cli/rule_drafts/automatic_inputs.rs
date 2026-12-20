//! Qualified inputs enter the complete automatic request through CLI boundaries.

use super::*;

const INPUT_FEE: &str = r#"rule private_draft_fee v1 for event Sale produces Adjusting {
  inputs { as_of: date, fee: amount("USD") }
  authority {
    debit "1000" upto "3.00 USD"
    credit "6000" upto "3.00 USD"
  }
  debit "1000" fee
  credit "6000" fee
  effective as_of
}"#;

#[test]
fn automatic_qualified_inputs_survive_portable_plan_commit_and_exact_retry() -> std::io::Result<()>
{
    let (book, dir, _) = fixture("canon-automatic-input-plan")?;
    activate_source(&book, &dir, 1, "2026-03-01", INPUT_FEE);
    let path = dir.join("automatic-input.plan").display().to_string();
    let before = book_head(&book);
    let plan = doc(&ok(
        &book,
        &[
            "rule",
            "derive",
            "--event",
            "EV-DRAFT",
            "--input",
            "private_draft_fee.fee=2.00 USD",
            "--input",
            "private_draft_fee.as_of=2026-03-15",
            "--dry-run",
            "--plan-out",
            &path,
            "--json",
        ],
    ));
    assert_eq!(arr(&plan, "members").len(), 2);
    assert_eq!(text(&plan, "scope"), "same-snapshot-automatic-rules");
    assert!(std::fs::metadata(&path)?.len() > 0);
    assert_eq!(book_head(&book), before);
    let commit = ["commit", "--plan", &path, "--grant", "read", "--json"];
    let posted = doc(&ok(&book, &commit));
    assert_eq!(arr(&posted, "members").len(), 2);
    assert_eq!(posted.get("already_recorded"), Some(&Json::Bool(false)));
    assert_eq!(
        cash_debits(&ok(&book, &["tb", "--period", "FY2026-P03", "--json"])),
        "42.00 USD"
    );
    let committed = book_head(&book);
    let retry = doc(&ok(&book, &commit));
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(retry.get("members"), posted.get("members"));
    assert_eq!(retry.get("recorded_at"), posted.get("recorded_at"));
    assert_eq!(book_head(&book), committed);

    let immediate = doc(&ok(
        &book,
        &[
            "rule",
            "derive",
            "--event",
            "EV-DRAFT",
            "--input",
            "private_draft_fee.as_of=2026-03-15",
            "--input",
            "private_draft_fee.fee=2.00 USD",
            "--json",
        ],
    ));
    assert_eq!(arr(&immediate, "derived").len(), 2);
    assert!(
        arr(&immediate, "derived")
            .iter()
            .all(|member| member.get("already_recorded") == Some(&Json::Bool(true)))
    );
    assert_eq!(book_head(&book), committed);
    Ok(())
}

#[test]
fn confined_automatic_qualified_inputs_rehearse_retry_and_promote_exact_effects()
-> std::io::Result<()> {
    let (book, dir, _) = fixture("canon-confined-automatic-inputs")?;
    activate_source(&book, &dir, 1, "2026-03-01", INPUT_FEE);
    let name = "explicit-event-inputs";
    let authority = post_only_authority(&book, "qualified-input-agent", Some(name));
    let (code, out) = bound_rule(&authority, &["draft", "new", name, "--json"]);
    assert_eq!(code, 0, "{out:?}");
    let command = [
        "rule",
        "derive",
        "--event",
        "EV-DRAFT",
        "--draft",
        name,
        "--input",
        "private_draft_fee.fee=2.00 USD",
        "--input",
        "private_draft_fee.as_of=2026-03-15",
        "--json",
    ];
    let (code, out) = bound_rule(&authority, &command);
    assert_eq!(code, 0, "{out:?}");
    for source in ["private_draft_fee", "draft_accrual"] {
        assert!(!out.stdout.contains(source), "{out:?}");
    }
    let recorded = receipts(&out.stdout);
    assert_eq!(recorded.len(), 2);
    assert_eq!(
        recorded[0].get("control_entry"),
        recorded[1].get("control_entry")
    );
    let retained = open(&book)
        .draft(
            &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
            name,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    let reviewed = retained
        .intents
        .iter()
        .map(|member| member.resolved_entry.clone().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        reviewed
            .iter()
            .map(|entry| entry.proposal.legs[0].amount.mantissa)
            .collect::<Vec<_>>(),
        [4_000, 200]
    );
    assert_eq!(reviewed[1].proposal.effective_date.render(), "2026-03-15");
    let planned_at = book_head(&book);
    let (code, retry) = bound_rule(&authority, &command);
    assert_eq!(code, 0, "{retry:?}");
    for (original, retry) in recorded.iter().zip(receipts(&retry.stdout)) {
        assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
        assert_eq!(retry.get("entry"), original.get("entry"));
        assert_eq!(retry.get("control_entry"), original.get("control_entry"));
    }
    assert_eq!(book_head(&book), planned_at);
    let rehearsal = ok(
        &book,
        &[
            "tb",
            "--period",
            "FY2026-P03",
            "--branch",
            "draft:explicit-event-inputs",
            "--as",
            "independent-reviewer",
            "--json",
        ],
    );
    assert_eq!(cash_debits(&rehearsal), "42.00 USD");
    let promoted = doc(&ok(
        &book,
        &[
            "draft",
            "promote",
            name,
            "--as",
            "controller",
            "--yes",
            "--json",
        ],
    ));
    assert_eq!(arr(&promoted, "entries").len(), 2);
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    for (receipt, expected) in recorded.iter().zip(&reviewed) {
        let vid = fgdb_types::VId(u128::from_str_radix(text(receipt, "entry"), 16).unwrap());
        let (actual, at) = open(&book)
            .read_entry(&read_cap, vid)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&actual, expected);
        assert_eq!(int(&promoted, "recorded_at"), Some(i128::from(at.0)));
    }
    Ok(())
}

/// The text with every run of 16 or more hex digits removed. The envelope
/// names the book and any digest by a random hex identifier, which can spell a
/// hidden word such as "fee" (book `32053410adfee4b4...` did); the disclosure
/// checks apply to everything else.
fn without_hex_identifiers(text: &str) -> String {
    let mut kept = String::with_capacity(text.len());
    let mut run = String::new();
    for c in text.chars() {
        if c.is_ascii_hexdigit() {
            run.push(c);
            continue;
        }
        if run.len() < 16 {
            kept.push_str(&run);
        }
        run.clear();
        kept.push(c);
    }
    if run.len() < 16 {
        kept.push_str(&run);
    }
    kept
}

#[test]
fn hex_identifiers_are_masked_but_words_are_kept() {
    let masked =
        without_hex_identifiers(r#"{"book":"32053410adfee4b44bf4be854dab4967","x":"fee"}"#);
    assert_eq!(masked, r#"{"book":"","x":"fee"}"#);
    assert!(without_hex_identifiers("a decaf fee").contains("fee"));
}

#[test]
fn automatic_input_refusals_are_atomic_and_private_and_duplicates_never_overwrite()
-> std::io::Result<()> {
    let (book, dir, _) = fixture("canon-automatic-input-boundaries")?;
    let digest = activate_source(&book, &dir, 1, "2026-03-01", INPUT_FEE);
    let name = "invalid-event-inputs";
    let authority = post_only_authority(&book, "invalid-input-agent", Some(name));
    let (code, out) = bound_rule(&authority, &["draft", "new", name, "--json"]);
    assert_eq!(code, 0, "{out:?}");
    let before = book_head(&book);
    let retained = open(&book)
        .draft(
            &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
            name,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    for inputs in [
        vec!["private_draft_fee.fee=2.00 USD"],
        vec!["private_draft_fee.as_of=2026-03-15"],
        vec![
            "private_draft_fee.as_of=2026-03-15",
            "private_draft_fee.fee=2026-03-15",
        ],
        vec![
            "private_draft_fee.as_of=2026-03-15",
            "private_draft_fee.fee=4.00 USD",
        ],
        vec![
            "private_draft_fee.as_of=2026-03-15",
            "private_draft_fee.fee=2.00 USD",
            "unknown_rule.fee=1.00 USD",
        ],
        vec![
            "private_draft_fee.as_of=2026-03-15",
            "private_draft_fee.fee=2.00 USD",
            "private_draft_fee.unknown=1.00 USD",
        ],
    ] {
        let mut command = vec![
            "rule", "derive", "--event", "EV-DRAFT", "--draft", name, "--json",
        ];
        for input in inputs {
            command.extend(["--input", input]);
        }
        let (code, out) = bound_rule(&authority, &command);
        assert_eq!(code, 3, "{command:?}: {out:?}");
        assert_eq!(field(&out.stdout, "refusal_id"), Some("FA-REF-196"));
        let disclosed = without_hex_identifiers(&out.stdout);
        for hidden in ["private_draft_fee", "unknown_rule", "as_of", "fee"] {
            assert!(!disclosed.contains(hidden), "{out:?}");
        }
        assert_eq!(book_head(&book), before);
        assert_eq!(
            open(&book)
                .draft(
                    &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                    name,
                )
                .unwrap()
                .unwrap()
                .unwrap(),
            retained
        );
    }

    for inputs in [
        vec!["fee=2.00 USD"],
        vec![".fee=2.00 USD"],
        vec!["private_draft_fee.=2.00 USD"],
        vec!["private_draft_fee.fee.extra=2.00 USD"],
        vec![
            "private_draft_fee.fee=2.00 USD",
            "private_draft_fee.fee=2.00 USD",
        ],
        vec![
            "private_draft_fee.fee=2.00 USD",
            "private_draft_fee.fee=3.00 USD",
        ],
    ] {
        let mut command = vec![
            "rule", "derive", "--event", "EV-DRAFT", "--draft", name, "--json",
        ];
        for input in inputs {
            command.extend(["--input", input]);
        }
        let (code, out) = bound_rule(&authority, &command);
        assert_eq!(code, 2, "{command:?}: {out:?}");
        assert_eq!(book_head(&book), before);
        assert_eq!(
            open(&book)
                .draft(
                    &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                    name,
                )
                .unwrap()
                .unwrap()
                .unwrap(),
            retained
        );
    }

    // The selected-rule spelling must also reject duplicate assignments.
    let command = [
        "rule",
        "derive",
        "--rule",
        &digest,
        "--event",
        "EV-DRAFT",
        "--input",
        "as_of=2026-03-15",
        "--input",
        "fee=2.00 USD",
        "--input",
        "fee=3.00 USD",
        "--draft",
        name,
        "--json",
    ];
    let (code, out) = bound_rule(&authority, &command);
    assert_eq!(code, 2, "{out:?}");
    assert!(out.stdout.contains("supplied more than once"), "{out:?}");
    let (code, out, err) = fa(
        Some(&book),
        &[
            "rule",
            "derive",
            "--rule",
            &digest,
            "--event",
            "EV-DRAFT",
            "--input",
            "as_of=2026-03-15",
            "--input",
            "fee=2.00 USD",
            "--input",
            "fee=3.00 USD",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}\n{err}");
    assert!(out.contains("supplied more than once"), "{out}");
    assert_eq!(book_head(&book), before);
    assert_eq!(
        open(&book)
            .draft(
                &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                name,
            )
            .unwrap()
            .unwrap()
            .unwrap(),
        retained
    );
    Ok(())
}
