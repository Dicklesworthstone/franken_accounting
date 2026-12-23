//! fa-3vg1: an issued Human token's class caveat governs control writes and
//! approvals as well as postings. Use actual CLI issuance/serialization;
//! the MCP launch ceiling would reject these operations independently.

use super::*;
use fa_model::EntryClass;

fn issue(f: &mut Fixture, holder: &str, op: &str, class: Option<&str>) -> LaunchAuthority {
    let output = format!("{holder}.token");
    let mut words = vec![
        "capability",
        "issue",
        "--holder",
        holder,
        "--profile",
        "human",
        "--op",
        op,
        "--out",
        &output,
        "--grant",
        "issue_capability",
        "--grant",
        op,
    ];
    if let Some(class) = class {
        words.extend(["--class", class]);
    }
    if op == "close" {
        words.extend(["--op", "read", "--grant", "read"]);
    }
    let issued = f.owner(&words);
    assert_eq!(text(&issued, "event"), "capability_issued");
    let token = CapabilityToken::decode(&std::fs::read(f.dir.join(&output)).unwrap()).unwrap();
    assert_eq!(token.capability().profile(), Profile::Human);
    assert_eq!(
        token.capability().classes().cloned(),
        class.map(|name| std::collections::BTreeSet::from([EntryClass::from_name(name).unwrap()])),
        "the issued token must retain the CLI's actual class restriction"
    );
    f.authority(&token)
}

fn state(f: &Fixture) -> fa_time::PeriodState {
    f.book
        .periods(&fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap())
        .unwrap()
        .unwrap()
        .into_iter()
        .find(|period| period.code == PERIOD)
        .unwrap()
        .state
}

fn denied_for_classes(f: &mut Fixture, authority: &LaunchAuthority, words: &[&str]) -> Json {
    // The existing helper checks FA-REF-011, exit 7, and an unchanged head.
    // Assert the actual caveat too, so a missing op or launch ceiling cannot
    // stand in for enforcement of the class boundary.
    let refused = f.refused(authority, words, "FA-REF-011");
    assert!(
        text(&refused, "message").contains("`classes`"),
        "{}",
        refused.render()
    );
    assert_eq!(
        field(&refused, "authority")
            .get("profile")
            .and_then(Json::as_str),
        Some("Human")
    );
    refused
}

#[test]
fn a_class_scoped_token_writes_no_control_of_another_class() {
    let mut f = Fixture::new(0xe1);
    let original = issue(
        &mut f,
        "original-only-controller",
        "close",
        Some("Original"),
    );
    assert_eq!(state(&f), fa_time::PeriodState::Open);
    for ending in ["--dry-run", "--yes"] {
        for _ in 0..2 {
            let refused = denied_for_classes(
                &mut f,
                &original,
                &["period", "close", PERIOD, "--reason", "Scheduled", ending],
            );
            assert!(
                text(&refused, "message").contains("PeriodControl"),
                "{}",
                refused.render()
            );
            assert_eq!(state(&f), fa_time::PeriodState::Open);
        }
    }

    // The same real operation succeeds with its matching class and with no
    // class caveat. Fresh books ensure each positive actually publishes a
    // new control instead of returning a previously recorded close.
    let journal = |book: &fa::Book| {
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
    for (seed, class, holder) in [
        (0xe2, Some("PeriodControl"), "period-only-controller"),
        (0xe3, None, "unscoped-controller"),
    ] {
        let mut f = Fixture::new(seed);
        let authority = issue(&mut f, holder, "close", class);
        let before = book_head(&f.book);
        let entries = journal(&f.book);
        let periods = f
            .book
            .periods(&fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap())
            .unwrap()
            .unwrap();
        let plan = f.ok(
            &authority,
            &[
                "period",
                "close",
                PERIOD,
                "--reason",
                "Scheduled",
                "--dry-run",
            ],
            None,
        );
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        let access = f.book.access_log(&read_cap, before).unwrap().unwrap();
        assert_eq!(
            access.len(),
            1,
            "delivering the plan owes one access receipt"
        );
        assert_eq!(access[0].record.command, "period close");
        assert_eq!(access[0].record.principal, authority.principal_vid());
        assert_eq!(access[0].record.principal_name, holder);
        assert_eq!(
            access[0].record.capability_commitment,
            authority.capability().commitment().unwrap()
        );
        assert_eq!(access[0].observed_at, before);
        assert_eq!(access[0].recorded_at.0, before.0 + 1);
        assert_eq!(
            book_head(&f.book),
            access[0].recorded_at,
            "the plan publishes only its access receipt"
        );
        assert_eq!(
            journal(&f.book),
            entries,
            "the plan changes no journal entry"
        );
        assert_eq!(
            f.book.periods(&read_cap).unwrap().unwrap(),
            periods,
            "the plan changes no period"
        );
        assert!(!text(&plan, "proposal_digest").is_empty());
        let closed = f.ok(
            &authority,
            &["period", "close", PERIOD, "--reason", "Scheduled", "--yes"],
            None,
        );
        assert_eq!(text(&closed, "to"), "Closed");
        assert_eq!(state(&f), fa_time::PeriodState::Closed);
        assert!(book_head(&f.book) > before);
    }

    // Exercise whole-book control admission via admit_within_class / admit_class
    // (`SchemaControl` chart open): a token scoped to `Original` is refused
    // naming the target control class, while a token scoped to `SchemaControl`
    // succeeds.
    let mut schema_f = Fixture::new(0xe5);
    let account_file = schema_f.dir.join("new-account.json");
    std::fs::write(
        &account_file,
        r#"{"code":"6250","name":"Supplies","type":"Expense","unit":"USD"}"#,
    )
    .unwrap();
    let open_args = [
        "chart",
        "open",
        "new-account.json",
        "--opened",
        "2026-03-01",
        "--key",
        "class-scoped-schema-open",
    ];
    let wrong_schema = issue(
        &mut schema_f,
        "original-only-schema",
        "schema_change",
        Some("Original"),
    );
    let schema_refused = denied_for_classes(&mut schema_f, &wrong_schema, &open_args);
    assert!(
        text(&schema_refused, "message").contains("SchemaControl"),
        "{}",
        schema_refused.render()
    );

    let right_schema = issue(
        &mut schema_f,
        "schema-only-controller",
        "schema_change",
        Some("SchemaControl"),
    );
    let added = schema_f.ok(&right_schema, &open_args, None);
    assert_eq!(text(&added, "action"), "open");
}

#[test]
fn class_scoped_rule_proposal_and_activation_use_distinct_control_classes() {
    let mut f = Fixture::new(0xe6);
    std::fs::write(
        f.dir.join("rule-chart.json"),
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"}]}"#,
    )
    .unwrap();
    f.owner(&["chart", "import", "rule-chart.json"]);
    let schema = issue(&mut f, "rule-author", "rule_change", Some("SchemaControl"));
    let policy = issue(
        &mut f,
        "rule-reviewer",
        "rule_change",
        Some("PolicyControl"),
    );

    let propose = ["rule", "propose", "-"];
    let refused = denied_for_classes(&mut f, &policy, &propose);
    assert!(text(&refused, "message").contains("SchemaControl"));
    let source = r#"rule scoped_sale v1 for event Sale {
  authority {
    debit "1000" upto "40.00 USD"
    credit "4000" upto "40.00 USD"
  }
  let net = event.resource("net", "USD")
  debit "1000" net
  credit "4000" net
}"#;
    let proposed = f.ok(&schema, &propose, Some(source));
    assert_eq!(text(&proposed, "event"), "rule_proposed");
    let control =
        fgdb_types::VId(u128::from_str_radix(text(&proposed, "control_entry"), 16).unwrap());
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    let (entry, _) = f
        .book
        .read_entry(&read_cap, control)
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(entry.proposal.class, EntryClass::SCHEMA_CONTROL);

    let digest = text(&proposed, "ir_digest");
    let activate = [
        "rule",
        "activate",
        digest,
        "--from",
        "2026-03-15",
        "--dry-run",
    ];
    let refused = denied_for_classes(&mut f, &schema, &activate);
    assert!(text(&refused, "message").contains("PolicyControl"));
    let planned = f.ok(&policy, &activate, None);
    assert_eq!(text(&planned, "event"), "rule_activation_plan");
    assert_eq!(text(&planned, "ir_digest"), digest);
}

#[test]
fn a_class_scoped_approver_cannot_approve_another_class_through_an_opaque_digest() {
    let mut f = Fixture::new(0xe4);
    let original = issue(
        &mut f,
        "original-only-approver",
        "approve",
        Some("Original"),
    );
    let period = issue(
        &mut f,
        "period-only-approver",
        "approve",
        Some("PeriodControl"),
    );
    let unscoped = issue(&mut f, "unscoped-approver", "approve", None);
    f.owner(&["period", "close", PERIOD, "--reason", "Scheduled", "--yes"]);
    // A genuine PeriodControl proposal, not a fabricated digest. The opaque
    // approval endpoint has only its digest, so even a matching class caveat
    // cannot be satisfied there without the canonical proposal payload.
    let plan = f.owner(&[
        "period",
        "lock",
        PERIOD,
        "--reason",
        "AuditComplete",
        "--dry-run",
    ]);
    let digest = text(&plan, "proposal_digest").to_string();
    let words = ["approve", "--proposal", digest.as_str()];
    for authority in [&original, &period] {
        for _ in 0..2 {
            denied_for_classes(&mut f, authority, &words);
        }
    }
    let key = f.signing_key("unscoped-approver");
    let mut words = words.to_vec();
    words.extend(["--sign-key", key.as_str()]);
    let before = book_head(&f.book);
    let approved = f.ok(&unscoped, &words, None);
    assert_eq!(text(&approved, "event"), "approved");
    assert_eq!(text(&approved, "approved_digest"), digest);
    assert_eq!(field(&approved, "already_recorded"), &Json::Bool(false));
    assert!(book_head(&f.book) > before);
}
