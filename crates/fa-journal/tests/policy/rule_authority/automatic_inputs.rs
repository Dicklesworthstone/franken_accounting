//! Explicit inputs remain part of each native automatic member's proof.

use super::*;
use fa_canon::InputValue;
use fa_journal::rule::{RuleBatchInputs, automatic_rules_with_inputs_at, default_derivation_key};

const INPUT_RULE: &str = r#"rule omega_fee v1 for event Sale {
  inputs { as_of: date, fee: amount("USD") }
  authority {
    debit "1000" upto "3.00 USD"
    credit "6000" upto "3.00 USD"
  }
  debit "1000" fee
  credit "6000" fee
  effective as_of
}"#;

fn fee_rule(h: &mut Harness) -> CompiledRule {
    let rule = propose_source(h, INPUT_RULE, b"propose-automatic-inputs");
    activate_with_key(h, &rule, b"activate-automatic-inputs");
    rule
}

fn fee_inputs(h: &Harness, event: &EventSpec, cents: i128) -> Inputs {
    let mut inputs = Inputs::new();
    inputs
        .set("as_of", InputValue::Date(event.occurred_on))
        .set("fee", InputValue::Amount(Amount::new(h.usd, cents)));
    inputs
}

fn member(h: &Harness, rule: &CompiledRule, event: &EventSpec, inputs: &Inputs) -> PostIntent {
    let event_vid = fa_model::event_vid(h.book.book_id, &event.code);
    let encoded = fa_canon::encode_inputs(rule, inputs).unwrap();
    let derived = fa_canon::evaluate(rule, event, inputs).unwrap();
    let key = default_derivation_key(rule, event_vid, inputs).unwrap();
    PostIntent::rule_derived(
        rule_derived_proposal(
            &h.book,
            &RuleDerivation {
                rule,
                event: event_vid,
                entity: None,
                inputs: &encoded,
                derivation: &derived,
                evidence: &event.evidence,
            },
            PREPARER,
            key.as_bytes(),
            h.period_description(),
        )
        .unwrap(),
        Vec::new(),
    )
    .unwrap()
}

#[test]
fn automatic_inputs_require_exact_selected_names_and_declared_values() {
    let mut h = harness();
    automatic_rule(&mut h, "alpha_sale", "6000");
    let rule = fee_rule(&mut h);
    let event = event(&mut h, "EXPLICIT-GROUP-INPUTS", 4_000);
    let event_vid = fa_model::event_vid(h.book.book_id, &event.code);
    let capability = automatic_capability();
    let inputs = fee_inputs(&h, &event, 200);
    let supplied = RuleBatchInputs::from([(rule.name().to_string(), inputs.clone())]);
    let at = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    let selected =
        automatic_rules_with_inputs_at(&h.db, &h.book, &capability, event_vid, &supplied, at)
            .unwrap()
            .unwrap();
    assert_eq!(
        selected
            .versions
            .iter()
            .map(|version| version.rule.name())
            .collect::<Vec<_>>(),
        ["alpha_sale", "omega_fee"]
    );

    let mut missing = Inputs::new();
    missing.set("fee", InputValue::Amount(Amount::new(h.usd, 200)));
    let mut unknown_input = inputs.clone();
    unknown_input.set("extra", InputValue::Date(event.occurred_on));
    let mut wrong_type = inputs.clone();
    wrong_type.set("fee", InputValue::Date(event.occurred_on));
    let mut unknown_rule = supplied.clone();
    unknown_rule.insert("not_selected".into(), Inputs::new());
    let mut input_free_extra = supplied.clone();
    input_free_extra.insert("alpha_sale".into(), inputs.clone());
    let invalid = [
        RuleBatchInputs::new(),
        RuleBatchInputs::from([(rule.name().into(), missing)]),
        RuleBatchInputs::from([(rule.name().into(), unknown_input)]),
        RuleBatchInputs::from([(rule.name().into(), wrong_type)]),
        unknown_rule,
        input_free_extra,
    ];
    for supplied in invalid {
        let refused =
            automatic_rules_with_inputs_at(&h.db, &h.book, &capability, event_vid, &supplied, at)
                .unwrap()
                .unwrap_err();
        assert_eq!(refused.code, code::CANON_RULE, "{refused:?}");
        assert_eq!(h.db.frontier().unwrap(), at);
        assert_eq!(h.db.vertices().unwrap(), rows);
    }

    let post_only = human(PREPARER, &["post"]);
    let denied =
        automatic_rules_with_inputs_at(&h.db, &h.book, &post_only, event_vid, &supplied, at)
            .unwrap()
            .unwrap_err();
    let absent = automatic_rules_with_inputs_at(
        &h.db,
        &h.book,
        &post_only,
        VId(0xfafa),
        &RuleBatchInputs::new(),
        at,
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(
        denied, absent,
        "admission precedes input and source observations"
    );
    assert_eq!(denied.code, code::CAPABILITY);
}

#[test]
fn automatic_input_members_are_atomic_reproduced_portable_and_retryable() {
    let mut h = harness();
    let alpha = automatic_rule(&mut h, "alpha_sale", "6000");
    let omega = fee_rule(&mut h);
    let event = event(&mut h, "PORTABLE-INPUT-GROUP", 4_000);
    let event_vid = fa_model::event_vid(h.book.book_id, &event.code);
    let inputs = fee_inputs(&h, &event, 200);
    let first = member(&h, &alpha, &event, &Inputs::new());
    let second = member(&h, &omega, &event, &inputs);
    let batch = PostBatch::automatic_rules(
        event_vid,
        b"complete-input-group".to_vec(),
        vec![first.clone(), second.clone()],
    )
    .unwrap();
    let capability = automatic_capability();
    let ctx = h.ctx();
    let at = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();

    let omitted = PostBatch::automatic_rules(
        event_vid,
        b"omitted-input-group".to_vec(),
        vec![first.clone()],
    )
    .unwrap();
    let refused = h
        .runtime
        .block_on(post_batch(
            &mut h.db,
            &ctx,
            &h.book,
            capability.clone(),
            omitted,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, code::CANON_RULE);
    assert!(
        refused.message.contains("complete activated selection"),
        "{refused:?}"
    );

    // Changing encoded inputs cannot preserve the old reviewed effects.
    let changed = fee_inputs(&h, &event, 300);
    let mut forged = member(&h, &omega, &event, &changed).proposal().clone();
    assert_ne!(forged.idempotency_key, second.proposal().idempotency_key);
    forged.legs = second.proposal().legs.clone();
    forged.unit_totals = EntryPayload::fold_unit_totals(&forged.legs).unwrap();
    let forged = PostBatch::automatic_rules(
        event_vid,
        b"forged-input-group".to_vec(),
        vec![first, PostIntent::rule_derived(forged, Vec::new()).unwrap()],
    )
    .unwrap();
    let refused = h
        .runtime
        .block_on(post_batch(
            &mut h.db,
            &ctx,
            &h.book,
            capability.clone(),
            forged,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, code::CANON_RULE);
    assert_eq!(h.db.frontier().unwrap(), at);
    assert_eq!(h.db.vertices().unwrap(), rows);

    let plan = plan_batch(
        &mut h.db,
        &ctx,
        &h.book,
        capability.clone(),
        batch.clone(),
        None,
    )
    .unwrap()
    .unwrap();
    let bytes = plan.canonical_bytes().unwrap();
    let decoded = BatchPlan::decode(&bytes).unwrap();
    assert_eq!(decoded, plan);
    assert_eq!(decoded.batch(), &batch);
    assert_eq!(h.db.frontier().unwrap(), at);
    let posted = h
        .runtime
        .block_on(commit_batch_plan(
            &mut h.db,
            &ctx,
            &h.book,
            capability.clone(),
            decoded,
            None,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(posted.entries.len(), 2);
    assert!(!posted.already_recorded);
    for (reference, expected) in posted.entries.iter().zip(batch.members()) {
        let (actual, sequence) = read_entry(&h.db, reference.vid).unwrap().unwrap();
        assert_eq!(&actual.proposal, expected.proposal());
        assert_eq!(sequence, posted.recorded_at);
    }
    let committed = h.db.frontier().unwrap();
    let retry = h
        .runtime
        .block_on(commit_batch_plan(
            &mut h.db,
            &ctx,
            &h.book,
            capability,
            BatchPlan::decode(&bytes).unwrap(),
            None,
        ))
        .unwrap()
        .unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.entries, posted.entries);
    assert_eq!(retry.recorded_at, posted.recorded_at);
    assert_eq!(h.db.frontier().unwrap(), committed);
}
