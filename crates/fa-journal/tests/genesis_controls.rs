//! Genesis account-role, class-scoped, intercompany, migration, prior-period, and register-capacity tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

#[path = "genesis/account_role.rs"]
mod account_role_tests;
#[path = "genesis/class_scoped_posting.rs"]
mod class_scoped_posting;
#[path = "genesis/intercompany.rs"]
mod intercompany_tests;
#[path = "genesis/large_control_storage.rs"]
mod large_control_storage;
#[path = "genesis/migration_limits.rs"]
mod migration_limit_tests;
#[path = "genesis/prior_period_adjustment.rs"]
mod prior_period_adjustment_tests;
#[path = "genesis/register_capacity.rs"]
mod register_capacity;

mod rule_lifecycle_helpers {
    use super::*;
    use fa_journal::chart::close_account;
    use fa_journal::rea::record_event;
    use fa_journal::rule::{
        RuleActivated, RuleActivationPlan, RuleBindings, RuleNameRow, RuleWithdrawalPlan,
        RuleWithdrawn, activate_rule_version, plan_rule_activation, plan_rule_activation_until,
        plan_rule_withdrawal, propose_rule_version, rule_names_at, withdraw_rule_name,
    };
    use fa_model::{EventKind, EventResource, EventSpec, rule_name_vid};

    pub(super) fn ymd(y: i32, m: u8, d: u8) -> DateDay {
        DateDay::from_ymd(y, m, d).unwrap()
    }

    pub(super) fn seal(h: &Harness, text: &str, tag: u8) -> Erasable<String> {
        Erasable::seal(
            &text.to_string(),
            None,
            &h.book.seal_key,
            [tag; 32],
            [tag; 24],
        )
    }

    pub(super) fn rule_cap() -> Capability {
        Capability::embedded(PRINCIPAL, &["rule_change", "schema_change", "read"]).unwrap()
    }

    pub(super) fn propose(h: &mut Harness, source: &str, key: &[u8]) -> [u8; 32] {
        let cx = h.ctx();
        let desc = seal(h, "propose rule", 11);
        let cap = rule_cap();
        h.runtime
            .block_on(propose_rule_version(
                &mut h.db, &cx, &h.book, source, PRINCIPAL, key, desc, &cap,
            ))
            .expect("kernel")
            .expect("propose admitted")
            .version
            .rule
            .ir_digest()
    }

    pub(super) fn plan_activate(
        h: &Harness,
        digest: &[u8; 32],
        from: DateDay,
        until: Option<DateDay>,
        key: &[u8],
    ) -> Result<RuleActivationPlan, Refusal> {
        let desc = seal(h, "activate rule", 12);
        let cap = rule_cap();
        if until.is_some() {
            plan_rule_activation_until(&h.db, &h.book, &cap, digest, from, until, key, desc)
                .expect("kernel")
        } else {
            plan_rule_activation(&h.db, &h.book, &cap, digest, from, key, desc).expect("kernel")
        }
    }

    pub(super) fn commit_activate(
        h: &mut Harness,
        plan: RuleActivationPlan,
    ) -> Result<RuleActivated, Refusal> {
        let digest = plan.proposal_digest(&h.book).unwrap();
        let a1 = h.approve_digest(APPROVER, digest).unwrap();
        let a2 = h.approve_digest(RELEASE_APPROVER, digest).unwrap();
        let cx = h.ctx();
        let cap = rule_cap();
        h.runtime
            .block_on(activate_rule_version(
                &mut h.db,
                &cx,
                &h.book,
                &cap,
                plan,
                vec![a1, a2],
            ))
            .expect("kernel")
    }

    pub(super) fn activate(
        h: &mut Harness,
        digest: &[u8; 32],
        from: DateDay,
        until: Option<DateDay>,
        key: &[u8],
    ) -> RuleActivated {
        let plan = plan_activate(h, digest, from, until, key).expect("plan admitted");
        let encoded = plan.encode().unwrap();
        let decoded = RuleActivationPlan::decode(&encoded).unwrap();
        assert_eq!(decoded, plan);
        commit_activate(h, plan).expect("activation admitted")
    }

    pub(super) fn withdraw(
        h: &mut Harness,
        rule_name: &str,
        from: DateDay,
        reason: &str,
        key: &[u8],
    ) -> Result<RuleWithdrawn, Refusal> {
        let plan = plan_withdraw(h, rule_name, from, reason, key)?;
        commit_withdraw(h, plan)
    }

    pub(super) fn plan_withdraw(
        h: &Harness,
        rule_name: &str,
        from: DateDay,
        reason: &str,
        key: &[u8],
    ) -> Result<RuleWithdrawalPlan, Refusal> {
        let desc = seal(h, reason, 13);
        let cap = rule_cap();
        let plan = plan_rule_withdrawal(&h.db, &h.book, &cap, rule_name, from, reason, key, desc)
            .expect("kernel")?;
        let encoded = plan.encode().unwrap();
        let decoded = RuleWithdrawalPlan::decode(&encoded).unwrap();
        assert_eq!(decoded, plan);
        Ok(plan)
    }

    pub(super) fn commit_withdraw(
        h: &mut Harness,
        plan: RuleWithdrawalPlan,
    ) -> Result<RuleWithdrawn, Refusal> {
        let cap = rule_cap();
        let digest = plan.proposal_digest(&h.book).unwrap();
        let a1 = h.approve_digest(APPROVER, digest).unwrap();
        let a2 = h.approve_digest(RELEASE_APPROVER, digest).unwrap();
        let cx = h.ctx();
        h.runtime
            .block_on(withdraw_rule_name(
                &mut h.db,
                &cx,
                &h.book,
                &cap,
                plan,
                vec![a1, a2],
            ))
            .expect("kernel")
    }

    pub(super) fn close_acct(
        h: &mut Harness,
        code_str: &str,
        closed_on: DateDay,
        key: &[u8],
    ) -> Result<AccountLifecycleRecorded, Refusal> {
        let cx = h.ctx();
        let desc = seal(h, "close account", 14);
        let cap = Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap();
        h.runtime
            .block_on(close_account(
                &mut h.db, &cx, &h.book, code_str, closed_on, PRINCIPAL, closed_on, key, desc, &cap,
            ))
            .expect("kernel")
    }

    pub(super) fn bindings_of(h: &Harness, name: &str) -> RuleBindings {
        let row =
            h.db.vertex(rule_name_vid(h.book.book_id, name))
                .unwrap()
                .expect("rule name row");
        RuleNameRow::decode(&row).unwrap().unwrap().bindings
    }

    pub(super) fn record_sale_event(h: &mut Harness, code_str: &str, occurred_on: DateDay) -> VId {
        let cx = h.ctx();
        let spec = EventSpec {
            code: code_str.into(),
            kind: EventKind::Sale,
            occurred_on,
            description: seal(h, code_str, 15),
            participants: Vec::new(),
            resources: vec![EventResource {
                label: "net".into(),
                amount: Amount::new(h.usd, 5_000),
                instrument: None,
            }],
            evidence: h.evidence.clone(),
            external_ids: Vec::new(),
        };
        let desc = seal(h, "event", 16);
        let cap = Capability::embedded(PRINCIPAL, &["schema_change", "post"]).unwrap();
        h.runtime
            .block_on(record_event(
                &mut h.db,
                &cx,
                &h.book,
                &spec,
                PRINCIPAL,
                occurred_on,
                format!("ev-{code_str}").as_bytes(),
                desc,
                &cap,
            ))
            .expect("kernel")
            .expect("event admitted")
            .target_vid
    }

    pub(super) fn all_rule_names(h: &Harness) -> Vec<RuleNameRow> {
        rule_names_at(&h.db, h.db.frontier().unwrap()).unwrap()
    }
}

#[test]
fn activation_lists_every_missing_account_unit_and_dimension() {
    use fa_journal::refusal::code;
    use rule_lifecycle_helpers::*;

    let mut h = harness();
    // Close account 6000 before the planned activation date 2026-03-01 so
    // it triggers the "not open on start date" check alongside the others.
    close_acct(&mut h, "6000", ymd(2026, 2, 1), b"close-6000").unwrap();

    // Propose a rule that simultaneously names:
    // - missing account "1234567"
    // - summary (non-leaf) account "1"
    // - closed account "6000" (closed 2026-02-01, activating 2026-03-01)
    // - unit mismatch: EUR posted to "1000" (which is Single(USD))
    // - missing dimension value: cost_center = "GHOST"
    let bad_source = r#"rule broken_rule v1 for event Sale {
  let usd_amt = event.resource("net", "USD")
  let eur_amt = event.resource("fx", "EUR")
  debit "1234567" usd_amt dims { cost_center = "GHOST" }
  credit "6000" usd_amt
  debit "1000" eur_amt
  credit "1" eur_amt
}"#;
    let bad_digest = propose(&mut h, bad_source, b"propose-broken-rule");
    let refusal = plan_activate(&h, &bad_digest, ymd(2026, 3, 1), None, b"act-broken")
        .expect_err("activation must refuse missing accounts, closed/summary accounts, unit mismatch, and missing dimension");
    assert_eq!(
        (refusal.code, refusal.exit),
        (code::CANON_RULE, exit::REFUSAL)
    );
    assert!(
        refusal.message.contains("1234567"),
        "missing account not named: {}",
        refusal.message
    );
    assert!(
        refusal.message.contains("`1`"),
        "non-leaf account not named: {}",
        refusal.message
    );
    assert!(
        refusal.message.contains("`6000`"),
        "closed account not named: {}",
        refusal.message
    );
    assert!(
        refusal.message.contains("`1000`") && refusal.message.contains("EUR"),
        "unit mismatch not named: {}",
        refusal.message
    );
    assert!(
        refusal.message.contains("cost_center=GHOST"),
        "missing dimension not named: {}",
        refusal.message
    );

    // Commit-time race check: plan a valid rule on 1200/4000, close 4000
    // before committing the approved plan -> commit-time dependency check refuses!
    let valid_source = r#"rule race_rule v1 for event Sale {
  let net = event.resource("net", "USD")
  debit "1200" net
  credit "4000" net
}"#;
    let valid_digest = propose(&mut h, valid_source, b"propose-race-rule");
    let plan = plan_activate(&h, &valid_digest, ymd(2026, 3, 1), None, b"act-race")
        .expect("plan succeeds while 4000 is open");
    close_acct(&mut h, "4000", ymd(2026, 2, 15), b"close-4000-race").unwrap();
    let commit_refusal = commit_activate(&mut h, plan)
        .expect_err("commit-time check must catch account closed between plan and commit");
    assert_eq!(commit_refusal.code, code::CANON_RULE);
    assert!(
        commit_refusal.message.contains("`4000`"),
        "{}",
        commit_refusal.message
    );
}

#[test]
fn at_most_one_rule_is_in_force_per_event_kind_and_date() {
    use fa_journal::rule::automatic_rules_at;
    use rule_lifecycle_helpers::*;

    let mut h = harness();
    let v1_src = r#"rule tax_sale v1 for event Sale {
  let net = event.resource("net", "USD")
  debit "1200" net
  credit "4000" net
}"#;
    let v2_src = r#"rule tax_sale v2 for event Sale {
  let net = event.resource("net", "USD")
  debit "1000" net
  credit "4000" net
}"#;
    let v1 = propose(&mut h, v1_src, b"propose-ts-v1");
    let v2 = propose(&mut h, v2_src, b"propose-ts-v2");

    // Chronological sequence:
    // 1. Activate v1 from 2026-01-10 through 2026-02-20 (--until)
    // 2. Activate v2 from 2026-03-01 (open-ended)
    // 3. Withdraw from 2026-04-01 (reason: "rate retired")
    // 4. Re-activate v1 from 2026-05-01 through 2026-05-31
    // 5. Replace with v2 from 2026-05-20 (cuts off v1 on 2026-05-20)
    activate(
        &mut h,
        &v1,
        ymd(2026, 1, 10),
        Some(ymd(2026, 2, 20)),
        b"act-1",
    );
    activate(&mut h, &v2, ymd(2026, 3, 1), None, b"act-2");
    withdraw(&mut h, "tax_sale", ymd(2026, 4, 1), "rate retired", b"wd-3").unwrap();
    activate(
        &mut h,
        &v1,
        ymd(2026, 5, 1),
        Some(ymd(2026, 5, 31)),
        b"act-4",
    );
    activate(&mut h, &v2, ymd(2026, 5, 20), None, b"act-5");
    // Another rule for the same kind of event, in force for part of that time.
    let fee = propose(
        &mut h,
        r#"rule fee_sale v1 for event Sale {
  let net = event.resource("net", "USD")
  debit "1000" net
  credit "4000" net
}"#,
        b"propose-fee",
    );
    activate(
        &mut h,
        &fee,
        ymd(2026, 2, 1),
        Some(ymd(2026, 4, 10)),
        b"act-fee",
    );

    // Independent naive reference model of the active version on any date.
    let reference = |day: DateDay| -> Option<[u8; 32]> {
        if day < ymd(2026, 1, 10) {
            None
        } else if day <= ymd(2026, 2, 20) {
            Some(v1)
        } else if day < ymd(2026, 3, 1) {
            None
        } else if day < ymd(2026, 4, 1) {
            Some(v2)
        } else if day < ymd(2026, 5, 1) {
            None
        } else if day < ymd(2026, 5, 20) {
            Some(v1)
        } else {
            Some(v2)
        }
    };

    let fee_on = |day: DateDay| (day >= ymd(2026, 2, 1) && day <= ymd(2026, 4, 10)).then_some(fee);

    // Each name has one timeline, and one name's changes never touch
    // another's. Check every day across Jan..Jun 2026 against the models.
    assert_eq!(all_rule_names(&h).len(), 2);
    let (bindings, fee_bindings) = (bindings_of(&h, "tax_sale"), bindings_of(&h, "fee_sale"));
    let start = ymd(2026, 1, 1);
    let end = ymd(2026, 6, 30);
    for day_ord in start.0..=end.0 {
        let d = DateDay(day_ord);
        assert_eq!(
            (bindings.in_force(d), fee_bindings.in_force(d)),
            (reference(d), fee_on(d)),
            "mismatch on {}",
            d.render()
        );
    }

    // The automatic selection for an event is one version of each name in
    // force on its date, and it says which names left force before that.
    let cap = Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap();
    for (code, day, left) in [
        ("SALE-JAN", ymd(2026, 1, 15), None),
        ("SALE-FEB", ymd(2026, 2, 10), None),
        (
            "SALE-GAP",
            ymd(2026, 2, 25),
            Some(("tax_sale", v1, "ended on 2026-02-20")),
        ),
        ("SALE-MAR", ymd(2026, 3, 15), None),
        (
            "SALE-APR",
            ymd(2026, 4, 5),
            Some((
                "tax_sale",
                v2,
                "withdrawn from 2026-04-01 (reason: rate retired)",
            )),
        ),
        (
            "SALE-MAY",
            ymd(2026, 5, 25),
            Some(("fee_sale", fee, "ended on 2026-04-10")),
        ),
    ] {
        let event = record_sale_event(&mut h, code, day);
        let head = h.db.frontier().unwrap();
        let selected = automatic_rules_at(&h.db, &h.book, &cap, event, head)
            .expect("kernel")
            .unwrap_or_else(|refusal| panic!("{code}: {}", refusal.message));
        let mut versions: Vec<(String, [u8; 32])> = selected
            .versions
            .iter()
            .map(|version| (version.rule.name().to_string(), version.rule.ir_digest()))
            .collect();
        versions.sort();
        let mut expected = Vec::new();
        expected.extend(fee_on(day).map(|digest| ("fee_sale".to_string(), digest)));
        expected.extend(reference(day).map(|digest| ("tax_sale".to_string(), digest)));
        assert_eq!(versions, expected, "{code}");
        let lapsed: Vec<(&str, [u8; 32], &str)> = selected
            .lapsed
            .iter()
            .map(|rule| (rule.name.as_str(), rule.ir_digest, rule.how.as_str()))
            .collect();
        assert_eq!(lapsed, Vec::from_iter(left), "{code}");
    }

    // Automatic derivation on a withdrawn date refuses with "no rule in force",
    // naming the withdrawn rule, its withdrawal date, and its reason.
    let ev_vid = record_sale_event(&mut h, "SALE-WD-01", ymd(2026, 4, 15));
    let head = h.db.frontier().unwrap();
    let refused = automatic_rules_at(&h.db, &h.book, &cap, ev_vid, head)
        .expect("kernel")
        .expect_err("withdrawn date must refuse automatic rule selection");
    assert!(
        refused.message.contains("no rule in force"),
        "{}",
        refused.message
    );
    assert!(refused.message.contains("tax_sale"), "{}", refused.message);
    assert!(
        refused.message.contains("2026-04-01"),
        "{}",
        refused.message
    );
    assert!(
        refused.message.contains("rate retired"),
        "{}",
        refused.message
    );
}

#[test]
fn an_account_can_close_after_the_rule_that_named_it_is_withdrawn() {
    use fa_journal::refusal::code;
    use rule_lifecycle_helpers::*;

    let mut h = harness();
    let src = r#"rule rent_sale v1 for event Sale {
  let net = event.resource("net", "USD")
  debit "1200" net
  credit "6000" net
}"#;
    let digest = propose(&mut h, src, b"propose-rent-sale");
    activate(&mut h, &digest, ymd(2026, 1, 1), None, b"act-rent-sale");

    // While the rule is live, closing account 6000 is refused naming the rule.
    let blocked = close_acct(&mut h, "6000", ymd(2026, 3, 1), b"close-6000-early")
        .expect_err("live rule must block closing 6000");
    assert_eq!(blocked.code, code::CANON_RULE);
    assert!(blocked.message.contains("rent_sale"), "{}", blocked.message);

    // Withdraw the rule effective 2026-03-01 under two approvals.
    let withdrawn = withdraw(
        &mut h,
        "rent_sale",
        ymd(2026, 3, 1),
        "discontinued account",
        b"wd-rent-sale",
    )
    .expect("withdrawal succeeds");
    assert!(!withdrawn.already_recorded);
    assert_eq!(withdrawn.approvals, 2);

    // Closing on 2026-02-15 (before withdrawal date) is STILL refused.
    let still_blocked = close_acct(&mut h, "6000", ymd(2026, 2, 15), b"close-6000-before-wd")
        .expect_err("rule is still live before 2026-03-01");
    assert_eq!(still_blocked.code, code::CANON_RULE);

    // Closing on 2026-03-01 (on/after withdrawal date) SUCCEEDS!
    let closed = close_acct(&mut h, "6000", ymd(2026, 3, 1), b"close-6000-after-wd")
        .expect("account closes once rule is withdrawn");
    assert!(!closed.already_recorded);

    // Also verify inclusive --until allows closing on the day after --until.
    let exp_src = r#"rule limited_sale v1 for event Sale {
  let net = event.resource("net", "USD")
  debit "1200" net
  credit "4000" net
}"#;
    let exp_digest = propose(&mut h, exp_src, b"propose-limited-sale");
    activate(
        &mut h,
        &exp_digest,
        ymd(2026, 1, 1),
        Some(ymd(2026, 2, 28)),
        b"act-limited-sale",
    );
    assert!(
        close_acct(&mut h, "4000", ymd(2026, 2, 28), b"close-4000-on-until").is_err(),
        "rule is still in force on inclusive --until date"
    );
    close_acct(&mut h, "4000", ymd(2026, 3, 1), b"close-4000-after-until")
        .expect("account closes on day after inclusive --until");
}

#[test]
fn a_withdrawn_version_can_be_activated_again() {
    use fa_journal::refusal::code;
    use rule_lifecycle_helpers::*;

    let mut h = harness();
    let src = r#"rule seasonal_sale v1 for event Sale {
  let net = event.resource("net", "USD")
  debit "1200" net
  credit "4000" net
}"#;
    let digest = propose(&mut h, src, b"propose-seasonal");
    activate(&mut h, &digest, ymd(2026, 1, 1), None, b"act-seasonal-1");

    // Re-activating the same version while it is already in force is refused.
    let dup = plan_activate(&h, &digest, ymd(2026, 1, 15), None, b"act-seasonal-dup")
        .expect_err("already-active version must not reactivate without withdrawal");
    assert_eq!(dup.code, code::CANON_RULE);

    // Withdraw from 2026-02-01.
    withdraw(
        &mut h,
        "seasonal_sale",
        ymd(2026, 2, 1),
        "off-season pause",
        b"wd-seasonal",
    )
    .expect("withdrawal succeeds");
    assert_eq!(
        bindings_of(&h, "seasonal_sale").in_force(ymd(2026, 2, 15)),
        None
    );

    // Re-activate the exact same version digest from 2026-03-01 -> SUCCEEDS!
    let reactivated = activate(&mut h, &digest, ymd(2026, 3, 1), None, b"act-seasonal-2");
    assert!(!reactivated.already_recorded);
    assert_eq!(reactivated.binding.ir_digest, digest);

    let b = bindings_of(&h, "seasonal_sale");
    assert_eq!(b.in_force(ymd(2026, 1, 15)), Some(digest));
    assert_eq!(b.in_force(ymd(2026, 2, 15)), None);
    assert_eq!(b.in_force(ymd(2026, 3, 1)), Some(digest));
    assert_eq!(b.in_force(ymd(2026, 6, 1)), Some(digest));

    // A date without a rule names the version that left force before it, never
    // one activated later, and an end date explains itself as a withdrawal does.
    let july = r#"rule seasonal_sale v2 for event Sale {
  let net = event.resource("net", "USD") + "1.00 USD"
  debit "1200" net
  credit "4000" net
}"#;
    let v2 = propose(&mut h, july, b"propose-seasonal-july");
    activate(
        &mut h,
        &v2,
        ymd(2026, 7, 1),
        Some(ymd(2026, 7, 31)),
        b"act-seasonal-july",
    );
    let b = bindings_of(&h, "seasonal_sale");
    assert_eq!(
        b.lapsed(ymd(2026, 2, 15)),
        Some((
            digest,
            "withdrawn from 2026-02-01 (reason: off-season pause)".into()
        ))
    );
    assert_eq!(
        b.lapsed(ymd(2026, 8, 1)),
        Some((v2, "ended on 2026-07-31".into()))
    );
    for covered in [ymd(2026, 1, 15), ymd(2026, 3, 1), ymd(2026, 7, 31)] {
        assert_eq!(b.lapsed(covered), None, "{}", covered.render());
    }
    assert_eq!(b.lapsed(ymd(2025, 12, 31)), None, "never activated by then");
}

/// The approvers of a withdrawal approve one version leaving force. When the
/// name has moved to another version since, the approved plan is refused and
/// the version now in force stays (bead fa-r8zg.37).
#[test]
fn a_withdrawal_approved_for_one_version_never_withdraws_its_replacement() {
    use fa_journal::refusal::code;
    use rule_lifecycle_helpers::*;

    let mut h = harness();
    let v1_src = r#"rule fee_sale v1 for event Sale {
  let net = event.resource("net", "USD")
  debit "1200" net
  credit "4000" net
}"#;
    let v2_src = r#"rule fee_sale v2 for event Sale {
  let net = event.resource("net", "USD")
  debit "1000" net
  credit "4000" net
}"#;
    let v1 = propose(&mut h, v1_src, b"propose-fee-v1");
    let v2 = propose(&mut h, v2_src, b"propose-fee-v2");
    activate(&mut h, &v1, ymd(2026, 1, 1), None, b"act-fee-1");

    let stale = plan_withdraw(
        &h,
        "fee_sale",
        ymd(2026, 4, 1),
        "wrong receivable account",
        b"wd-fee",
    )
    .expect("v1 is in force and can be withdrawn");
    assert_eq!(stale.ir_digest, v1);
    activate(&mut h, &v2, ymd(2026, 3, 1), None, b"act-fee-2");

    let refused = commit_withdraw(&mut h, stale).expect_err("the approved version was replaced");
    assert_eq!(refused.code, code::CANON_RULE);
    for version in [&v1, &v2] {
        assert!(
            refused
                .message
                .contains(&fa_journal::evidence::hex(version)),
            "{}",
            refused.message
        );
    }
    let bindings = bindings_of(&h, "fee_sale");
    assert_eq!(bindings.0.len(), 2);
    assert_eq!(bindings.in_force(ymd(2026, 4, 1)), Some(v2));

    // Planned again, the same withdrawal takes the current version out.
    withdraw(
        &mut h,
        "fee_sale",
        ymd(2026, 4, 1),
        "wrong receivable account",
        b"wd-fee-again",
    )
    .expect("the current version is withdrawn");
    assert_eq!(bindings_of(&h, "fee_sale").in_force(ymd(2026, 4, 1)), None);
}
