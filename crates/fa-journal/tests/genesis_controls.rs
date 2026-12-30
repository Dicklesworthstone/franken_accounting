//! Genesis account-role, class-scoped, intercompany, migration, prior-period, and register-capacity tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

#[path = "genesis/account_role.rs"]
mod account_role_tests;
#[path = "genesis/case_reopen.rs"]
mod case_reopen;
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
        RuleActivated, RuleActivationPlan, RuleBindings, RuleDerivation, RuleNameRow,
        RuleTimelineVerification, RuleWithdrawalPlan, RuleWithdrawn, activate_rule_version,
        automatic_rules_at, plan_rule_activation, plan_rule_activation_until, plan_rule_withdrawal,
        propose_rule_version, rule_derived_proposal, rule_names_at, verify_rule_timelines,
        withdraw_rule_name,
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

    /// Post the entry the one rule in force derives from `event`.
    pub(super) fn derive(h: &mut Harness, event: VId, key: &[u8]) -> EntryRef {
        let ops = ["read", "post"];
        let cap = Capability::embedded(PRINCIPAL, &ops).unwrap();
        let head = h.db.frontier().unwrap();
        let selected = automatic_rules_at(&h.db, &h.book, &cap, event, head)
            .expect("kernel")
            .expect("a rule is in force");
        assert_eq!(selected.versions.len(), 1, "one rule is in force");
        let version = &selected.versions[0];
        let inputs = fa_canon::Inputs::new();
        let encoded = fa_canon::encode_inputs(&version.rule, &inputs).unwrap();
        let derivation =
            fa_canon::evaluate(&version.rule, &selected.event.spec, &inputs).expect("derivation");
        let proposal = rule_derived_proposal(
            &h.book,
            &RuleDerivation {
                rule: &version.rule,
                event,
                entity: None,
                inputs: &encoded,
                derivation: &derivation,
                evidence: &selected.event.spec.evidence,
            },
            PRINCIPAL,
            key,
            seal(h, "derived sale", 17),
        )
        .expect("a derived proposal");
        let request = h.request(proposal, &ops);
        let posted = h.post(request).expect("the derived entry is admitted");
        committed(&posted).expect("a new entry").0
    }

    pub(super) fn reverse(
        h: &mut Harness,
        target: EntryRef,
        key: &[u8],
    ) -> Result<EntryRef, Refusal> {
        let request = h.request(h.reversal_of_entry(target, key), &["post"]);
        h.post(request)
            .map(|posted| committed(&posted).expect("a new entry").0)
    }

    pub(super) fn verify_timelines(h: &Harness) -> Result<RuleTimelineVerification, KernelError> {
        verify_rule_timelines(&h.db, &h.ctx(), &h.book, h.db.frontier().unwrap())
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

    // The withdrawal let the account close. A change that takes it back puts
    // the rule in force on the closed account, so it must end before the
    // account does (bead fa-w0nf).
    let from = ymd(2026, 2, 15);
    for until in [None, Some(ymd(2026, 3, 1))] {
        let past_close = plan_activate(&h, &digest, from, until, b"act-past-close")
            .expect_err("account 6000 closes on 2026-03-01");
        assert_eq!(past_close.code, code::CANON_RULE);
        assert!(
            past_close.message.contains("account `6000`")
                && past_close.message.contains("closed from 2026-03-01"),
            "{past_close:?}"
        );
        assert!(past_close.fix.contains("--until"), "{past_close:?}");
    }
    let last_open_day = Some(ymd(2026, 2, 28));
    plan_activate(&h, &digest, from, last_open_day, b"act-to-close")
        .expect("the account is open to the end");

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

/// Two versions of one rule that post different amounts.
const MISDATED_V1: &str = r#"rule rent_sale v1 for event Sale {
  let net = event.resource("net", "USD")
  debit "6000" net
  credit "1000" net
}"#;
const MISDATED_V2: &str = r#"rule rent_sale v2 for event Sale {
  let net = event.resource("net", "USD") + "1.00 USD"
  debit "6000" net
  credit "1000" net
}"#;

/// Someone types 2062 for 2026. Every later change of the rule had to be dated
/// after 2062 until the change that corrects it could take it back; its two
/// approvals bind what it takes back, and the journal keeps the mistake (bead
/// fa-w0nf).
#[test]
fn a_mistyped_future_rule_date_can_be_corrected_before_anything_was_derived() {
    use fa_journal::refusal::code;
    use fa_journal::rule::{RuleActivationPlan, RuleBindings, RuleWithdrawalPlan};
    use rule_lifecycle_helpers::*;

    let mut h = harness();
    let v1 = propose(&mut h, MISDATED_V1, b"propose-v1");
    let v2 = propose(&mut h, MISDATED_V2, b"propose-v2");
    activate(&mut h, &v1, ymd(2026, 1, 1), None, b"act-v1");
    activate(&mut h, &v2, ymd(2062, 3, 1), None, b"act-v2-mistyped");
    withdraw(
        &mut h,
        "rent_sale",
        ymd(2062, 6, 1),
        "contract ends",
        b"wd-mistyped",
    )
    .expect("the withdrawal is mistyped as well");
    let mistyped = bindings_of(&h, "rent_sale").0;
    assert_eq!(mistyped.len(), 3);

    // The corrected activation names what it takes back, in its plan and in
    // the bytes its approvers sign.
    let plan = plan_activate(&h, &v2, ymd(2026, 3, 1), None, b"act-v2").expect("planned");
    assert_eq!(plan.displaces.0, mistyped[1..]);
    let mut silent = plan.clone();
    silent.displaces = RuleBindings::default();
    assert_ne!(
        silent.proposal_digest(&h.book).unwrap(),
        plan.proposal_digest(&h.book).unwrap()
    );
    assert_eq!(
        RuleActivationPlan::decode(&plan.encode().unwrap()).unwrap(),
        plan
    );
    let mut overreaching = plan.clone();
    overreaching.displaces = RuleBindings(mistyped.clone());
    assert!(
        RuleActivationPlan::decode(&overreaching.encode().unwrap()).is_err(),
        "a plan cannot name a binding from before its own date"
    );
    let refused = commit_activate(&mut h, silent)
        .expect_err("a plan that hides what it takes back is not committed");
    assert_eq!(refused.code, code::CANON_RULE);
    assert!(
        refused
            .fix
            .contains("plan the same change again, read what it takes back now"),
        "{refused:?}"
    );
    assert_eq!(bindings_of(&h, "rent_sale").0, mistyped);

    let activated = commit_activate(&mut h, plan.clone()).expect("the correction is admitted");
    assert!(!activated.already_recorded);
    let bindings = bindings_of(&h, "rent_sale");
    assert_eq!(
        bindings
            .0
            .iter()
            .map(|binding| (binding.effective_from, binding.ir_digest))
            .collect::<Vec<_>>(),
        [(ymd(2026, 1, 1), v1), (ymd(2026, 3, 1), v2)]
    );
    assert_eq!(bindings.in_force(ymd(2026, 2, 28)), Some(v1));
    assert_eq!(bindings.in_force(ymd(2062, 6, 1)), Some(v2));

    // The same plan again returns its record and changes nothing.
    let again = commit_activate(&mut h, plan).expect("a retry of the recorded plan");
    assert!(again.already_recorded);
    assert_eq!(again.recorded_at, activated.recorded_at);
    assert_eq!(bindings_of(&h, "rent_sale"), bindings);

    // A withdrawal takes back a mistyped activation in the same way, and with
    // nothing left in force before it, it names the version it stops.
    withdraw(
        &mut h,
        "rent_sale",
        ymd(2026, 4, 1),
        "contract ends",
        b"wd-april",
    )
    .expect("withdrawn from April");
    activate(&mut h, &v1, ymd(2062, 5, 1), None, b"act-v1-mistyped");
    let plan = plan_withdraw(
        &h,
        "rent_sale",
        ymd(2026, 5, 1),
        "the year was mistyped",
        b"wd-mistype",
    )
    .expect("planned");
    assert_eq!((plan.ir_digest, plan.displaces.0.len()), (v1, 1));
    assert_eq!(
        RuleWithdrawalPlan::decode(&plan.encode().unwrap()).unwrap(),
        plan
    );
    commit_withdraw(&mut h, plan).expect("the mistyped activation is taken back");
    let bindings = bindings_of(&h, "rent_sale");
    assert_eq!(bindings.in_force(ymd(2062, 5, 1)), None);
    // Both withdrawals stand; the first is the one that took v2 out of force.
    assert_eq!(
        bindings.lapsed(ymd(2026, 7, 1)),
        Some((
            v2,
            "withdrawn from 2026-04-01 (reason: contract ends)".into()
        ))
    );
    let nothing_left = plan_withdraw(&h, "rent_sale", ymd(2026, 6, 1), "again", b"wd-june")
        .expect_err("no version is in force on or after June");
    assert!(
        nothing_left.message.contains("already out of force"),
        "{}",
        nothing_left.message
    );

    // Every change stays recorded, and the timeline rebuilds from them.
    let verified = verify_timelines(&h).expect("the stored timeline is what the changes give");
    assert_eq!((verified.names, verified.changes), (1, 7));
}

/// The timeline must go on saying why a version ran. So a change never takes
/// back a version that has derived an entry which still stands, or has run
/// without one; it names the first such thing and the first date it can take
/// effect from (bead fa-w0nf).
#[test]
fn a_rule_change_that_displaces_a_version_with_entries_is_refused_and_names_one() {
    use fa_journal::refusal::code;
    use fa_journal::rule::{RuleNoEntrySpec, record_rule_no_entry};
    use rule_lifecycle_helpers::*;

    let mut h = harness();
    let v1 = propose(&mut h, MISDATED_V1, b"propose-v1");
    let v2 = propose(&mut h, MISDATED_V2, b"propose-v2");
    let v3 = propose(
        &mut h,
        r#"rule rent_sale v3 for event Sale {
  let net = event.resource("net", "USD") - "50.00 USD"
  debit "6000" net
  credit "1000" net
}"#,
        b"propose-v3",
    );
    activate(&mut h, &v1, ymd(2026, 1, 1), None, b"act-v1");
    let early = record_sale_event(&mut h, "SALE-EARLY", ymd(2026, 3, 3));
    let by_v1 = derive(&mut h, early, b"derive-early");
    activate(&mut h, &v2, ymd(2026, 3, 10), None, b"act-v2");

    // Planned while v2 had done nothing: v1's entry is not in the way.
    let stale = plan_withdraw(&h, "rent_sale", ymd(2026, 3, 5), "wrong date", b"wd-stale")
        .expect("no entry of v2 yet");
    assert_eq!(stale.displaces.0.len(), 1);

    let sales: Vec<(VId, EntryRef)> = [("SALE-12", 12), ("SALE-14", 14)]
        .into_iter()
        .map(|(code, day)| {
            let event = record_sale_event(&mut h, code, ymd(2026, 3, day));
            (
                event,
                derive(&mut h, event, format!("derive-{code}").as_bytes()),
            )
        })
        .collect();
    let timeline = bindings_of(&h, "rent_sale");
    let in_the_way = |refusal: &Refusal, named: &[&str]| {
        assert_eq!(
            (refusal.code, refusal.exit),
            (code::CANON_RULE, exit::REFUSAL)
        );
        for needle in named {
            assert!(refusal.message.contains(needle), "{needle}: {refusal:?}");
        }
        assert!(
            !refusal.message.contains(&format!("{:032x}", by_v1.vid.0)),
            "{refusal:?}"
        );
    };
    let first = format!("derived entry {:032x}", sales[0].1.vid.0);
    let blocked = [
        first.as_str(),
        "event SALE-12 on 2026-03-12 (and 1 more)",
        "the first date this change can take effect from is 2026-03-11",
    ];
    for from in [ymd(2026, 3, 5), ymd(2026, 3, 10)] {
        let refused = plan_activate(&h, &v3, from, None, b"act-v3-early")
            .expect_err("v2 has derived entries");
        in_the_way(&refused, &blocked);
        assert!(
            refused
                .fix
                .contains(&format!("fa entry show {:032x}", sales[0].1.vid.0)),
            "{refused:?}"
        );
        let refused = plan_withdraw(&h, "rent_sale", from, "wrong", b"wd-early")
            .expect_err("v2 has derived entries");
        in_the_way(&refused, &blocked);
    }
    // The commit looks again: the approved plan is older than the entries.
    let refused = commit_withdraw(&mut h, stale).expect_err("v2 has derived entries since");
    in_the_way(&refused, &blocked);
    assert_eq!(bindings_of(&h, "rent_sale"), timeline);

    // The date it names is lawful, and the version keeps its first day.
    let plan = plan_activate(&h, &v3, ymd(2026, 3, 11), None, b"act-v3-lawful").expect("planned");
    assert!(plan.displaces.0.is_empty());

    // A reversal of the reversal makes the entry stand, and it counts again.
    let reversed = reverse(&mut h, sales[0].1, b"reverse-12").expect("the entry is reversed");
    let restored = reverse(&mut h, reversed, b"restore-12").expect("v2 is in force on its date");
    let refused = plan_activate(&h, &v3, ymd(2026, 3, 5), None, b"act-v3-restored")
        .expect_err("the entry for SALE-12 stands again");
    in_the_way(&refused, &blocked);

    // Once every entry is reversed the version has done nothing that stands.
    let last = [
        reverse(&mut h, restored, b"reverse-12-again").expect("the entry is reversed again"),
        reverse(&mut h, sales[1].1, b"reverse-14").expect("the entry is reversed"),
    ];
    activate(&mut h, &v3, ymd(2026, 3, 5), None, b"act-v3");
    let bindings = bindings_of(&h, "rent_sale");
    assert_eq!(bindings.0.len(), 2);
    assert_eq!(bindings.in_force(ymd(2026, 3, 12)), Some(v3));

    // From then on neither entry comes back: the timeline no longer says that
    // v2 was in force on its date.
    for (n, reversal) in last.into_iter().enumerate() {
        let head = h.db.frontier().unwrap();
        let refused = reverse(&mut h, reversal, format!("revive-{n}").as_bytes())
            .expect_err("v2 was taken back");
        assert_eq!(
            (refused.code, refused.exit),
            (code::CANON_RULE, exit::REFUSAL)
        );
        assert!(
            refused.message.contains("stand again") && refused.message.contains("rent_sale"),
            "{refused:?}"
        );
        assert!(
            refused
                .fix
                .contains(&format!("--after-reversal {:032x}", reversal.vid.0)),
            "{refused:?}"
        );
        assert_eq!(h.db.frontier().unwrap(), head, "nothing is written");
    }

    // A run that produced no entry is on record as well: v3 gives nothing for
    // a sale of exactly 50.00, and that answer was given under it.
    let nothing = record_sale_event(&mut h, "SALE-ZERO", ymd(2026, 3, 20));
    let head = h.db.frontier().unwrap();
    let rule = &fa_journal::rule::rule_version_at(&h.db, &h.book, &v3, head)
        .unwrap()
        .expect("v3 is proposed")
        .rule;
    let run = RuleNoEntrySpec {
        event: nothing,
        ir_digest: v3,
        inputs: fa_canon::encode_inputs(rule, &fa_canon::Inputs::new()).unwrap(),
    };
    let cap = Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap();
    let (cx, sealed) = (h.ctx(), seal(&h, "nothing to post", 18));
    h.runtime
        .block_on(record_rule_no_entry(
            &mut h.db,
            &cx,
            &h.book,
            &run,
            b"run-zero",
            sealed,
            &cap,
        ))
        .expect("kernel")
        .expect("the run is recorded");
    let refused =
        plan_activate(&h, &v1, ymd(2026, 3, 5), None, b"act-v1-again").expect_err("v3 has run");
    in_the_way(
        &refused,
        &[
            "run without an entry for event SALE-ZERO on 2026-03-20",
            "2026-03-06",
        ],
    );
    let verified = verify_timelines(&h).expect("the stored timeline is what the changes give");
    assert_eq!((verified.names, verified.changes), (1, 3));
}

/// On any day the change recorded last among those effective by then decides.
/// A log of changes answers that question without a timeline: the kernel must
/// give the same answer after each of a long mix of changes, refuse only what
/// would change nothing, and rebuild its timeline from the journal at the end
/// (bead fa-w0nf).
#[test]
fn the_rule_change_recorded_last_decides_every_day_it_reaches() {
    use rule_lifecycle_helpers::*;

    /// From, through, and the version: `None` for a withdrawal.
    type Change = (u8, Option<u8>, Option<[u8; 32]>);
    fn on(log: &[Change], day: u8) -> Option<[u8; 32]> {
        let (_, until, version) = log.iter().rev().find(|(from, ..)| *from <= day)?;
        version.filter(|_| until.is_none_or(|until| day <= until))
    }

    let mut h = harness();
    let versions = [
        propose(&mut h, MISDATED_V1, b"propose-v1"),
        propose(&mut h, MISDATED_V2, b"propose-v2"),
    ];
    let mut log: Vec<Change> = Vec::new();
    let mut timelines = Vec::new();
    let mut dice = 0x2026_1225_u64;
    let mut roll = |sides: u64| {
        dice = dice
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (dice >> 33) % sides
    };
    let mut refused = 0;
    for step in 0..48 {
        let from = 1 + u8::try_from(roll(8)).unwrap();
        let day = ymd(2026, 3, from);
        let key = format!("change-{step}");
        let change: Change = match roll(3) {
            0 => (from, None, None),
            n => {
                let until = (roll(3) == 0).then(|| from + u8::try_from(roll(3)).unwrap());
                (from, until, Some(versions[usize::from(n == 1)]))
            }
        };
        let recorded = match change {
            (_, _, None) => withdraw(&mut h, "rent_sale", day, "pause", key.as_bytes()).is_ok(),
            (_, until, Some(version)) => {
                let until = until.map(|until| ymd(2026, 3, until));
                match plan_activate(&h, &version, day, until, key.as_bytes()) {
                    Ok(plan) => {
                        commit_activate(&mut h, plan).expect("a planned activation is admitted");
                        true
                    }
                    Err(_) => false,
                }
            }
        };
        // The earlier changes this one takes back: those from its day on that
        // no change recorded after them had taken back already.
        let ahead: Vec<Change> = log
            .iter()
            .enumerate()
            .filter(|(at, (start, ..))| {
                *start >= from && log[at + 1..].iter().all(|(later, ..)| later > start)
            })
            .map(|(_, change)| *change)
            .collect();
        let expected = match change.2 {
            None => (from..=10).any(|day| on(&log, day).is_some()),
            // An activation is refused when it would change nothing: with
            // nothing ahead its version is in force already, or all it takes
            // back is an activation that says the same.
            Some(version) if ahead.is_empty() => on(&log, from) != Some(version),
            Some(_) => ahead != [change],
        };
        assert_eq!(recorded, expected, "{step}: {change:?} after {log:?}");
        if recorded {
            log.push(change);
            timelines.push(bindings_of(&h, "rent_sale"));
        } else {
            refused += 1;
        }
        if let Some(stored) = timelines.last() {
            assert_eq!(&bindings_of(&h, "rent_sale"), stored);
            for day in 1..=10 {
                assert_eq!(
                    stored.in_force(ymd(2026, 3, day)),
                    on(&log, day),
                    "{step}: day {day} after {log:?}"
                );
            }
        }
    }
    assert!(log.len() > 24 && refused > 2, "{} and {refused}", log.len());
    let verified = verify_timelines(&h).expect("the stored timeline is what the changes give");
    assert_eq!((verified.names, verified.changes), (1, log.len()));

    // A stored timeline that says anything else is found, although every
    // earlier one was once right.
    let last = timelines.last().unwrap().clone();
    let old = timelines.iter().rev().find(|old| **old != last).unwrap();
    let vid = fa_model::rule_name_vid(h.book.book_id, "rent_sale");
    let earlier = (0..h.db.frontier().unwrap().0)
        .rev()
        .map(|at| h.db.vertex_at(vid, fgdb_types::CommitSeq(at)).unwrap())
        .map(|row| row.expect("the name is stored since its first activation"))
        .find(|row| {
            let name = fa_journal::rule::RuleNameRow::decode(row).unwrap();
            name.unwrap().bindings == *old
        })
        .expect("the older timeline was stored");
    let truth = h.db.vertex(vid).unwrap().expect("the name is stored");
    // Putting the right timeline back does not hide that it was another.
    for (row, says) in [
        (&earlier, "rule rent_sale: at record"),
        (&truth, "rule rent_sale: its timeline was written at record"),
    ] {
        let (_, timeline) = scalar_props(&row.props)
            .unwrap()
            .into_iter()
            .find(|(key, _)| *key == property::FA_PAYLOAD)
            .expect("a rule name carries its timeline");
        let mut written = fgdb::WriteBatch::new(relation::IN_BOOK);
        written.set_vertex_property(vid, property::FA_PAYLOAD, Some(timeline));
        h.write_raw(written);
        let found = verify_timelines(&h).expect_err("no change wrote this timeline");
        assert!(found.to_string().contains(says), "{found}");
    }
}

/// The start of a version moves to an earlier day although the version has
/// derived entries: it stays in force on the date of each. A change that takes
/// it out of force there is refused, and names no first date when there is none
/// (bead fa-w0nf).
#[test]
fn a_rule_version_that_has_entries_can_start_earlier() {
    use rule_lifecycle_helpers::*;

    let mut h = harness();
    let v1 = propose(&mut h, MISDATED_V1, b"propose-v1");
    let v2 = propose(&mut h, MISDATED_V2, b"propose-v2");
    activate(&mut h, &v1, ymd(2026, 1, 1), None, b"act-v1");
    activate(&mut h, &v2, ymd(2026, 3, 10), None, b"act-v2-late");
    let sale = record_sale_event(&mut h, "SALE-12", ymd(2026, 3, 12));
    let entry = derive(&mut h, sale, b"derive-12");

    let plan = plan_activate(&h, &v2, ymd(2026, 3, 5), None, b"act-v2").expect("planned");
    assert_eq!(plan.displaces.0.len(), 1);
    commit_activate(&mut h, plan).expect("v2 stays in force on 2026-03-12");
    let bindings = bindings_of(&h, "rent_sale");
    assert_eq!(bindings.0.len(), 2);
    assert_eq!(bindings.in_force(ymd(2026, 3, 5)), Some(v2));

    // The same version from the day before, ending before the entry's date.
    // From the day after its start on, v2 is in force already.
    let until = Some(ymd(2026, 3, 11));
    let refused = plan_activate(&h, &v2, ymd(2026, 3, 4), until, b"act-v2-short")
        .expect_err("v2 would be out of force on 2026-03-12");
    let named = format!("{:032x}", entry.vid.0);
    assert!(
        refused.message.contains(&named) && !refused.message.contains("the first date"),
        "{refused:?}"
    );
    assert!(
        refused
            .fix
            .starts_with(&format!("`fa entry show {named}` shows the entry")),
        "{refused:?}"
    );

    // The entry was recorded before the start moved. It rests on the moved
    // start now, so that one is not erased either.
    let refused = plan_activate(&h, &v1, ymd(2026, 3, 5), None, b"act-v1-over")
        .expect_err("v2 has derived an entry that stands");
    assert!(
        refused.message.contains(&named)
            && refused
                .message
                .contains("the first date this change can take effect from is 2026-03-06"),
        "{refused:?}"
    );

    // Only the very same activation changes nothing. One with a last day does.
    let refused = plan_activate(&h, &v2, ymd(2026, 3, 5), None, b"act-v2-same")
        .expect_err("nothing would change");
    assert!(
        refused
            .message
            .contains("already in force at this version from 2026-03-05"),
        "{refused:?}"
    );
    let until = Some(ymd(2026, 4, 30));
    let plan = plan_activate(&h, &v2, ymd(2026, 3, 5), until, b"act-v2-ends").expect("planned");
    assert_eq!(plan.displaces.0.len(), 1);
    let verified = verify_timelines(&h).expect("the stored timeline is what the changes give");
    assert_eq!((verified.names, verified.changes), (1, 3));
}

/// An entry rests on the activations that covered its date while it was
/// recorded. One of the same version that was typed wrong later is not among
/// what it needs, so that one can be corrected. A reversal is undone as long as
/// one of them is on the timeline, also when it has been cut short; when none
/// is, the entry stays reversed (bead fa-w0nf).
#[test]
fn an_entry_rests_on_the_activations_that_covered_it() {
    use fa_journal::refusal::code;
    use rule_lifecycle_helpers::*;

    let mut h = harness();
    let v1 = propose(&mut h, MISDATED_V1, b"propose-v1");
    let v2 = propose(&mut h, MISDATED_V2, b"propose-v2");
    activate(&mut h, &v1, ymd(2026, 1, 1), None, b"act-v1");
    let sale = record_sale_event(&mut h, "SALE-10", ymd(2026, 3, 10));
    let by_v1 = derive(&mut h, sale, b"derive-10");
    activate(&mut h, &v2, ymd(2026, 3, 5), None, b"act-v2");

    // v1 instead of v2, and then the correction. v1 derived its entry under the
    // activation from January, which stays.
    activate(&mut h, &v1, ymd(2026, 3, 8), None, b"act-v1-by-mistake");
    activate(&mut h, &v2, ymd(2026, 3, 8), None, b"act-v2-corrected");
    let bindings = bindings_of(&h, "rent_sale");
    let starts: Vec<_> = bindings
        .0
        .iter()
        .map(|binding| (binding.effective_from, binding.ir_digest))
        .collect();
    assert_eq!(
        starts,
        [
            (ymd(2026, 1, 1), v1),
            (ymd(2026, 3, 5), v2),
            (ymd(2026, 3, 8), v2)
        ]
    );
    let refused = plan_activate(&h, &v2, ymd(2026, 1, 1), None, b"act-v2-over-all")
        .expect_err("the entry rests on the activation from January");
    for needle in [
        format!("derived entry {:032x}", by_v1.vid.0),
        "activated from 2026-01-01".into(),
        "the first date this change can take effect from is 2026-01-02".into(),
    ] {
        assert!(refused.message.contains(&needle), "{needle}: {refused:?}");
    }

    // v1 is out of force on 2026-03-10, and its entry stands all the same. So a
    // reversal made by mistake can be undone.
    let reversed = reverse(&mut h, by_v1, b"reverse-10").expect("the entry is reversed");
    let restored =
        reverse(&mut h, reversed, b"restore-10").expect("the activation was only cut short");
    // The entry has had its one reversal, so the refusal names the entry whose
    // reversal takes it back now.
    let over_all = |h: &Harness| plan_activate(h, &v2, ymd(2026, 1, 1), None, b"act-v2-over-all");
    let refused = over_all(&h).expect_err("the entry stands again");
    let needle = format!(
        "undone by entry {:032x}; if the first entry is wrong, reverse that one first",
        restored.vid.0
    );
    assert!(refused.fix.contains(&needle), "{refused:?}");
    reverse(&mut h, restored, b"take-back-10").expect("the last entry of the row is reversed");
    over_all(&h).expect("nothing that v1 derived stands any more");

    // Everything v2 did is reversed, and then v2 is taken back. Nothing is in
    // force in its place, so there is no version to derive the event again with.
    let sale = record_sale_event(&mut h, "SALE-12", ymd(2026, 3, 12));
    let by_v2 = derive(&mut h, sale, b"derive-12");
    let reversed = reverse(&mut h, by_v2, b"reverse-12").expect("the entry is reversed");
    withdraw(
        &mut h,
        "rent_sale",
        ymd(2026, 3, 5),
        "the lease ended",
        b"wd-v2",
    )
    .expect("v2 has derived nothing that stands");
    let refused =
        reverse(&mut h, reversed, b"restore-12").expect_err("v2 is not on the timeline any more");
    assert_eq!(
        (refused.code, refused.exit),
        (code::CANON_RULE, exit::REFUSAL)
    );
    assert!(refused.message.contains("taken back"), "{refused:?}");
    let no_version = "none puts a version for sale events in force on 2026-03-12";
    assert!(
        refused.fix.contains(no_version) && !refused.fix.contains("--after-reversal"),
        "{refused:?}"
    );
    // A version that reads purchases cannot derive the sale either.
    let v3 = propose(
        &mut h,
        r#"rule rent_sale v3 for event Purchase {
  let net = event.resource("net", "USD")
  debit "6000" net
  credit "1000" net
}"#,
        b"propose-v3",
    );
    activate(&mut h, &v3, ymd(2026, 3, 5), None, b"act-v3");
    let refused = reverse(&mut h, reversed, b"restore-12-later")
        .expect_err("v2 is still not on the timeline");
    assert!(
        refused.fix.contains(no_version) && !refused.fix.contains("--after-reversal"),
        "{refused:?}"
    );
    let verified = verify_timelines(&h).expect("the stored timeline is what the changes give");
    assert_eq!((verified.names, verified.changes), (1, 6));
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

/// fa-udh9: a rule in force on the promotion date or later keeps the
/// accounts it posts to posting leaves (plan §10.3); withdrawn from that
/// date on, it no longer does.
#[test]
fn an_account_a_live_rule_posts_to_cannot_become_a_summary() {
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

    let blocked = h
        .try_promote("6000", "2026-03-01")
        .expect_err("a live rule posts to 6000");
    assert_eq!(blocked.code, code::NOT_A_LEAF, "{blocked:?}");
    assert!(
        blocked
            .message
            .contains("rule rent_sale v1 in force from 2026-01-01"),
        "{}",
        blocked.message
    );
    assert!(
        blocked
            .fix
            .contains("fa rule withdraw rent_sale --from 2026-03-01"),
        "{}",
        blocked.fix
    );

    withdraw(
        &mut h,
        "rent_sale",
        ymd(2026, 3, 1),
        "the account becomes a summary",
        b"wd-rent-sale",
    )
    .expect("withdrawal succeeds");
    h.try_promote("6000", "2026-03-01")
        .expect("the rule is withdrawn from the promotion date on");
}
