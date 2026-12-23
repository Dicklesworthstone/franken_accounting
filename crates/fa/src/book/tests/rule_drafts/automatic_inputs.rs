//! Complete automatic drafts accept explicit inputs without expanding source access.

use super::*;
use crate::rule::RuleBatchInputs;

#[test]
fn private_automatic_inputs_preserve_member_identity_replay_and_exact_promotion() {
    let mut f = fixture();
    let input_free = activate(&mut f.book, AUTOMATIC_RULE, f.day, "mixed-input-free-rule");
    let supplied = RuleBatchInputs::from([(f.rule.name().to_string(), f.inputs.clone())]);
    let before = book_head(&f.book);
    let batch = f
        .book
        .prepare_rule_batch_with_inputs_in_draft(&f.planner, NAME, f.event, &supplied)
        .unwrap()
        .unwrap();
    assert_eq!(batch.automatic_event(), Some(f.event));
    assert_eq!(batch.members().len(), 2);
    let ordinary = f
        .book
        .prepare_rule_batch_with_inputs(
            &Capability::embedded(OWNER, &["read", "post"]).unwrap(),
            f.event,
            &supplied,
        )
        .unwrap()
        .unwrap();
    let ordinary_batch = ordinary.batch.as_ref().expect("derived batch");
    assert_eq!(batch.idempotency_key(), ordinary_batch.idempotency_key());
    for ((member, ordinary), (rule, inputs)) in batch
        .members()
        .iter()
        .zip(ordinary_batch.members())
        .zip([(&input_free, Inputs::new()), (&f.rule, f.inputs.clone())])
    {
        let proposal = member.proposal();
        assert_eq!(proposal.origin, ordinary.proposal().origin);
        assert_eq!(proposal.legs, ordinary.proposal().legs);
        assert_eq!(
            proposal.idempotency_key,
            crate::rule::default_derivation_key(rule, f.event, &inputs)
                .unwrap()
                .into_bytes()
        );
    }
    assert_eq!(
        batch
            .members()
            .iter()
            .map(|member| member.proposal().legs[0].amount.mantissa)
            .collect::<Vec<_>>(),
        [4_000, 4_300]
    );

    let mut changed = f.inputs.clone();
    changed.set("fee", InputValue::Amount(Amount::new(f.usd, 299)));
    let changed = RuleBatchInputs::from([(f.rule.name().to_string(), changed)]);
    let different = f
        .book
        .prepare_rule_batch_with_inputs_in_draft(&f.planner, NAME, f.event, &changed)
        .unwrap()
        .unwrap();
    assert_ne!(different.idempotency_key(), batch.idempotency_key());
    assert_eq!(
        different.members()[0].proposal().idempotency_key,
        batch.members()[0].proposal().idempotency_key
    );
    assert_ne!(
        different.members()[1].proposal().idempotency_key,
        batch.members()[1].proposal().idempotency_key
    );
    assert_eq!(book_head(&f.book), before);

    let planned = f
        .book
        .plan_batch_into_draft(f.planner.clone(), NAME, batch)
        .unwrap()
        .unwrap();
    let reviewed = planned
        .plan
        .unwrap()
        .members()
        .iter()
        .map(|member| member.entry.clone())
        .collect::<Vec<_>>();
    let planned_at = book_head(&f.book);
    f.book.preview_draft(&f.planner, NAME).unwrap().unwrap();
    let retry = f
        .book
        .prepare_rule_batch_with_inputs_in_draft(&f.planner, NAME, f.event, &supplied)
        .unwrap()
        .unwrap();
    let retry = f
        .book
        .plan_batch_into_draft(f.planner.clone(), NAME, retry)
        .unwrap()
        .unwrap();
    assert!(retry.recorded.already_recorded);
    assert_eq!(book_head(&f.book), planned_at);
    let promoted = f
        .book
        .promote_draft(
            Capability::embedded(VId(1), &["approve", "read"]).unwrap(),
            NAME,
            f.day,
            "Review the complete event and its explicit inputs",
        )
        .unwrap()
        .unwrap();
    assert_eq!(promoted.entries.len(), 2);
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    for (published, expected) in promoted.entries.iter().zip(&reviewed) {
        let (entry, at) = f
            .book
            .read_entry(&reader, published.vid)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&entry, expected);
        assert_eq!(at, promoted.recorded_at);
    }
}

#[test]
fn private_automatic_inputs_refuse_unknown_missing_mistyped_or_unauthorized_effects() {
    let mut f = fixture();
    activate(
        &mut f.book,
        AUTOMATIC_RULE,
        f.day,
        "invalid-group-input-free-rule",
    );
    let valid = RuleBatchInputs::from([(f.rule.name().to_string(), f.inputs.clone())]);
    let mut missing = Inputs::new();
    missing.set("as_of", InputValue::Date(f.day));
    let mut wrong_type = f.inputs.clone();
    wrong_type.set("fee", InputValue::Date(f.day));
    let mut extra = f.inputs.clone();
    extra.set("undeclared", InputValue::Date(f.day));
    let mut above_grant = f.inputs.clone();
    above_grant.set("fee", InputValue::Amount(Amount::new(f.usd, 9_999)));
    let mut unknown = valid.clone();
    unknown.insert("not_selected".into(), Inputs::new());
    let invalid = [
        RuleBatchInputs::new(),
        RuleBatchInputs::from([(f.rule.name().into(), missing)]),
        RuleBatchInputs::from([(f.rule.name().into(), wrong_type)]),
        RuleBatchInputs::from([(f.rule.name().into(), extra)]),
        RuleBatchInputs::from([(f.rule.name().into(), above_grant)]),
        unknown,
    ];
    let before = book_head(&f.book);
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let retained = f.book.draft(&reader, NAME).unwrap().unwrap().unwrap();
    for supplied in invalid {
        let refused = f
            .book
            .prepare_rule_batch_with_inputs_in_draft(&f.planner, NAME, f.event, &supplied)
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, code::CANON_RULE);
        assert_automatic_private(&refused);
        for secret in ["fee", "as_of", "not_selected", "undeclared"] {
            assert!(!format!("{refused:?}").contains(secret), "{refused:?}");
        }
        assert_eq!(book_head(&f.book), before);
        assert_eq!(
            f.book.draft(&reader, NAME).unwrap().unwrap().unwrap(),
            retained
        );
    }

    let lower_ceiling = f.planner.clone().with_ceiling(f.usd, 4_299).unwrap();
    let refused = f
        .book
        .prepare_rule_batch_with_inputs_in_draft(&lower_ceiling, NAME, f.event, &valid)
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, fa_policy::denial::code::CEILING);
    assert_automatic_private(&refused);
    assert_eq!(book_head(&f.book), before);
    assert!(
        f.book
            .draft(&reader, NAME)
            .unwrap()
            .unwrap()
            .unwrap()
            .intents
            .is_empty()
    );
}
