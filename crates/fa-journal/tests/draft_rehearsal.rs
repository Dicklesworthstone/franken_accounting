//! A draft review uses the real ordered batch and retained planner authority in
//! an isolated scratch book. Source history is admitted before it is copied.

use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::{Budget, Cx};
use fa_journal::post::read_entry;
use fa_journal::refusal::{Outcome, code};
use fa_journal::rows::{edge_id, prop, reversal_vid};
use fa_journal::*;
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ApprovalRef, EntryClass, EntryOrigin, EntryPayload, EntryRef, Erasable, EvidenceRef, Id128,
    LegPayload, Oid, SealKey, Supersession, SupersessionKind, SymbolTable, account_vid, entry_vid,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_policy::{Op, Profile};
use fa_time::{DateDay, FiscalCalendar, PeriodKind, PeriodTransition};
use fgdb::{Database, DatabaseKeys, MemVfs, WriteBatch};
use fgdb_types::context::PurposeContexts;
use fgdb_types::ids::DatabaseSecurityNamespaceId;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

#[path = "draft_rehearsal/fixture.rs"]
mod fixture;
use fixture::*;

#[path = "draft_rehearsal/close_run.rs"]
mod close_run_tests;

#[path = "support/signed_approval.rs"]
mod signed_approval;

#[test]
fn opening_comparison_requires_the_complete_open_at_the_authorized_prefix() {
    let mut h = Harness::new(None);
    let name = "march-opening";
    let before = h.head();
    let recorded = h.open(name, agent());
    let at = h.head();
    let opening = |h: &Harness, cap: &Capability, known_at| {
        draft::empty_draft_opening(
            &h.db,
            &h.ctx(),
            &h.book,
            cap,
            &DraftRehearsalRequest {
                name: name.to_owned(),
                known_at,
            },
        )
    };
    assert_eq!(
        opening(&h, &reader(), before).unwrap().unwrap_err().code,
        code::DRAFT_UNKNOWN
    );
    let post_only = Capability::new(AGENT, Profile::Agent, &[Op::Post], OWNER).unwrap();
    for prefix in [before, at] {
        let refused = opening(&h, &post_only, prefix).unwrap().unwrap_err();
        assert_eq!(refused.exit, exit::SAFETY);
        assert_ne!(refused.code, code::DRAFT_UNKNOWN);
    }
    let original = opening(&h, &reader(), at).unwrap().unwrap().unwrap();
    assert_eq!(original.0.owner, AGENT);
    assert_eq!(original.0.vid(), recorded.draft);
    assert_eq!(original.1.entry_ref.vid, recorded.control_entry);
    assert_eq!(original.1.recorded_at, at);
    let (target, _) = h.target();
    assert_eq!(
        lawful_refusal(h.rehearse(target, &reader(), name, at)).code,
        code::STRUCTURE
    );
    assert!(
        DraftRehearsalSource {
            known_at: at,
            body: original.0.clone(),
            open: original.1.clone(),
            plans: Vec::new(),
        }
        .canonical_bytes()
        .is_err()
    );
    assert!(h.try_promote(name).is_err());
    assert_eq!(h.head(), at);

    let intent = PostIntent::new(
        h.proposal(100, b"first", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    let planned = h.plan(name, agent(), intent);
    assert_eq!(opening(&h, &reader(), h.head()).unwrap().unwrap(), None);
    assert_eq!(opening(&h, &reader(), at).unwrap().unwrap(), Some(original));

    // Losing the Plan membership makes the index look like an Open alone.
    // The underlying Plan still exists and must prevent a false baseline.
    let mut damage = WriteBatch::new(relation::IN_CASE);
    damage.delete_edge(edge_id(
        relation::IN_CASE,
        planned.recorded.control_entry,
        recorded.draft,
    ));
    h.write(damage);
    assert!(matches!(
        opening(&h, &reader(), h.head()),
        Err(KernelError::Corrupt(_))
    ));
}

#[test]
fn single_append_cannot_return_an_earlier_member_outside_the_current_grant() {
    let mut h = Harness::new(None);
    let name = "reduced-grant";
    h.open(name, agent());
    let intent = |key: &[u8], amount| {
        PostIntent::new(
            h.proposal(amount, key, EntryClass::ORIGINAL, AGENT),
            Vec::new(),
        )
        .unwrap()
    };
    let large = intent(b"earlier", 250);
    let small = intent(b"later", 25);
    h.plan(name, agent(), large);
    let at = h.head();
    let narrow = agent().with_ceiling(h.usd, 100).unwrap();
    let denied = h.preview(name, &narrow).unwrap_err();
    assert_eq!(denied.code, fa_policy::denial::code::CEILING);
    assert_eq!(h.try_plan(name, narrow, small.clone()).err(), Some(denied));
    assert_eq!(h.head(), at);
    let added = h.plan(name, agent(), small.clone());
    assert_eq!(added.plan.unwrap().members().len(), 2);
    let retry = h.plan(name, agent(), small);
    assert!(retry.recorded.already_recorded);
    assert_eq!(retry.recorded.control_entry, added.recorded.control_entry);
    assert!(retry.plan.is_none());
    assert_eq!(h.head(), CommitSeq(at.0 + 1));
}

#[test]
fn a_missing_plan_edge_cannot_promote_only_the_remaining_entries() {
    let mut h = Harness::new(None);
    let name = "partial-promotion";
    let draft = h.open(name, agent()).draft;
    let mut entries = Vec::new();
    for amount in [100_i128, 250] {
        let intent = PostIntent::new(
            h.proposal(amount, &amount.to_le_bytes(), EntryClass::ORIGINAL, AGENT),
            Vec::new(),
        )
        .unwrap();
        entries.push(member_ref(&intent));
        let plan = h.plan(name, agent(), intent);
        if amount == 250 {
            let mut damage = WriteBatch::new(relation::IN_CASE);
            damage.delete_edge(edge_id(
                relation::IN_CASE,
                plan.recorded.control_entry,
                draft,
            ));
            h.write(damage);
        }
    }
    let at = h.head();
    let ctx = h.ctx();
    let request = h.request(Capability::embedded(APPROVER, &["approve", "read"]).unwrap());
    let promoted = h
        .runtime
        .block_on(promote_draft(&mut h.db, &ctx, &h.book, name, request));
    assert!(
        matches!(promoted, Err(KernelError::Corrupt(_))),
        "{promoted:?}"
    );
    assert_eq!(h.head(), at);
    for entry in entries {
        assert!(read_entry(&h.db, entry.vid).unwrap().is_none());
    }
    assert_eq!(cash_balance(&h.db, h.cash), 0);
}

#[test]
fn a_closed_draft_preserves_targets_but_cannot_hide_a_member_on_retry() {
    for promote in [false, true] {
        let mut h = Harness::new(None);
        let name = "closed-membership";
        let draft = h.open(name, agent()).draft;
        let intent = PostIntent::new(
            h.proposal(130, b"retained", EntryClass::ORIGINAL, AGENT),
            Vec::new(),
        )
        .unwrap();
        let plan = h.plan(name, agent(), intent);
        let expected = h.retained_entries(name, &agent()).unwrap();
        assert_eq!(expected.len(), 1);
        if promote {
            h.promote(name);
        } else {
            h.discard(name);
        }
        assert_eq!(h.retained_entries(name, &agent()).unwrap(), expected);
        let mut damage = WriteBatch::new(relation::IN_CASE);
        damage.delete_edge(edge_id(
            relation::IN_CASE,
            plan.recorded.control_entry,
            draft,
        ));
        h.write(damage);
        let at = h.head();
        let ctx = h.ctx();
        let retained = h
            .runtime
            .block_on(draft_entries(&mut h.db, &ctx, &h.book, &agent(), name));
        assert!(matches!(retained, Err(KernelError::Corrupt(_))));
        if promote {
            let request = h.request(Capability::embedded(APPROVER, &["approve", "read"]).unwrap());
            let retry = h
                .runtime
                .block_on(promote_draft(&mut h.db, &ctx, &h.book, name, request));
            assert!(matches!(retry, Err(KernelError::Corrupt(_))));
        }
        assert_eq!(h.head(), at);
    }
}

#[test]
fn branch_confined_draft_batch_is_rehearsed_and_promoted_with_its_original_authority() {
    let mut h = Harness::new(None);
    let name = "confined-batch";
    let capability = Capability::new(AGENT, Profile::Agent, &[Op::Post], OWNER)
        .unwrap()
        .on_branch(fa_model::draft_branch(h.book.book_id, name))
        .unwrap();
    h.open(name, capability.clone());
    let intents = [100, 250]
        .into_iter()
        .enumerate()
        .map(|(i, amount)| {
            PostIntent::new(
                h.proposal(
                    amount,
                    format!("confined-{i}").as_bytes(),
                    EntryClass::ORIGINAL,
                    AGENT,
                ),
                Vec::new(),
            )
            .unwrap()
        })
        .collect();
    let batch = PostBatch::new(b"confined-batch-key".to_vec(), intents).unwrap();
    let expected = batch.members().iter().map(member_ref).collect::<Vec<_>>();
    let planned = h
        .plan_batch(name, capability.clone(), batch.clone())
        .unwrap();
    assert_eq!(planned.plan.unwrap().members().len(), 2);
    let basis = h.head();
    let rows = h.db.vertices().unwrap();
    let narrower = capability.clone().with_ceiling(h.usd, 150).unwrap();
    let denied = h.preview(name, &narrower).unwrap_err();
    assert_eq!(denied.code, fa_policy::denial::code::CEILING);
    assert!(!denied.message.contains("250"));
    assert!(denied.detail.is_none());
    let blocked = h.retained_entries(name, &narrower).unwrap_err();
    assert_eq!(blocked, denied);
    let restricted = capability.clone().for_accounts(&["1000"]).unwrap();
    assert_eq!(h.preview(name, &restricted).unwrap_err().exit, exit::SAFETY);
    assert_eq!(
        h.retained_entries(name, &restricted).unwrap_err().exit,
        exit::SAFETY
    );
    let sufficient = capability.clone().with_ceiling(h.usd, 300).unwrap();
    assert_eq!(h.retained_entries(name, &sufficient).unwrap().len(), 2);
    assert_eq!(
        h.preview(name, &sufficient)
            .unwrap()
            .unwrap()
            .members()
            .len(),
        2
    );
    assert_eq!(h.head(), basis);
    assert_eq!(h.db.vertices().unwrap(), rows);
    let (target, _) = h.target();
    let (scratch, replay) = h.rehearse(target, &reader(), name, basis).unwrap().unwrap();
    assert_eq!(replay.batch.entries, expected);
    assert_eq!(cash_balance(&scratch, h.cash), -350);
    assert_eq!(h.head(), basis);
    assert_eq!(h.db.vertices().unwrap(), rows);
    assert_eq!(cash_balance(&h.db, h.cash), 0);
    let promoted = h.promote(name);
    assert_eq!(promoted.entries, expected);
    assert_eq!(cash_balance(&h.db, h.cash), -350);
    let retry = h.plan_batch(name, capability, batch).unwrap();
    assert!(retry.recorded.already_recorded);
}

#[test]
fn atomic_draft_batch_preserves_dependencies_replay_and_retry_after_promotion() {
    let mut h = Harness::new(None);
    h.open("atomic-order", agent());
    let prior = PostIntent::new(
        h.proposal(100, b"prior", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    h.plan("atomic-order", agent(), prior);
    let mut pending = h.proposal(500, b"pending", EntryClass::PENDING, AGENT);
    pending.pending = Some(fa_model::Pending {
        timeout_ns: None,
        resolution_of: None,
        disposition: None,
    });
    let pending = PostIntent::new(pending, Vec::new()).unwrap();
    let hold = member_ref(&pending);
    let mut resolution = h.proposal(250, b"resolve", EntryClass::RESOLUTION, AGENT);
    resolution.pending = Some(fa_model::Pending {
        timeout_ns: None,
        resolution_of: Some(hold),
        disposition: Some(fa_model::Disposition::Posts {
            source_ordinals: vec![0, 1],
        }),
    });
    let resolution = PostIntent::new(resolution, Vec::new()).unwrap();
    let tail = PostIntent::new(
        h.proposal(50, b"tail", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    let batch = PostBatch::new(b"atomic".to_vec(), vec![pending, resolution, tail]).unwrap();
    let before = h.head();
    let planned = h
        .plan_batch("atomic-order", agent(), batch.clone())
        .unwrap();
    assert_eq!(planned.recorded.recorded_at, CommitSeq(before.0 + 1));
    let view = h.draft("atomic-order");
    assert_eq!(view.intents.len(), 4);
    for (retained, original) in view.intents[1..].iter().zip(batch.members()) {
        assert_eq!(&retained.intent, original);
        assert_eq!(retained.record, planned.recorded.control_entry);
        assert_eq!(retained.recorded_at, planned.recorded.recorded_at);
        assert!(retained.resolved_entry.is_some());
    }
    assert_eq!(cash_balance(&h.db, h.cash), 0);
    let reviewed = planned.plan.unwrap();
    let expected = reviewed
        .members()
        .iter()
        .map(|member| {
            let vid = if member.entry.proposal.class == EntryClass::RESOLUTION {
                fa_journal::rows::resolution_vid(hold.vid)
            } else {
                member_ref(&member.intent).vid
            };
            member.entry.entry_ref(vid)
        })
        .collect::<Vec<_>>();
    for entry in &expected {
        assert!(read_entry(&h.db, entry.vid).unwrap().is_none());
    }
    let basis = h.head();
    let rows = h.db.vertices().unwrap();
    let (target, _) = h.target();
    let (scratch, replay) = h
        .rehearse(target, &reader(), "atomic-order", basis)
        .unwrap()
        .unwrap();
    assert_eq!(
        replay.source.plans.len(),
        2,
        "one source record binds all three incoming members"
    );
    assert_eq!(replay.view, view);
    assert_eq!(replay.batch.entries, expected);
    assert_eq!(cash_balance(&scratch, h.cash), -400);
    let retry = h
        .plan_batch("atomic-order", agent(), batch.clone())
        .unwrap();
    assert!(retry.recorded.already_recorded && retry.plan.is_none());
    assert_eq!(retry.recorded.control_entry, planned.recorded.control_entry);
    assert_eq!(h.head(), basis);
    assert_eq!(h.db.vertices().unwrap(), rows);

    let promoted = h.promote("atomic-order");
    assert_eq!(promoted.entries, expected);
    assert_eq!(cash_balance(&h.db, h.cash), -400);
    let after = h.head();
    let retry = h.plan_batch("atomic-order", agent(), batch).unwrap();
    assert!(retry.recorded.already_recorded && retry.plan.is_none());
    assert_eq!(h.head(), after);
    let (target, _) = h.target();
    let (_, historical) = h
        .rehearse(target, &reader(), "atomic-order", basis)
        .unwrap()
        .unwrap();
    assert_eq!(historical.source, replay.source);
    assert_eq!(historical.batch.entries, expected);
}

#[test]
fn atomic_draft_batch_refuses_partial_append_changed_order_and_reused_members() {
    let mut h = Harness::new(Some(BalanceLimit {
        lower: Some(-1_000),
        upper: None,
        scope: LimitScope::Lifetime,
    }));
    h.open("atomic-refusal", agent());
    let make = |h: &Harness, amount, key: &[u8]| {
        PostIntent::new(
            h.proposal(amount, key, EntryClass::ORIGINAL, AGENT),
            Vec::new(),
        )
        .unwrap()
    };
    h.plan("atomic-refusal", agent(), make(&h, 200, b"existing"));
    let before = h.head();
    let rows = h.db.vertices().unwrap();
    let first = make(&h, 500, b"first");
    let invalid = PostBatch::new(
        b"batch".to_vec(),
        vec![first.clone(), make(&h, 500, b"second")],
    )
    .unwrap();
    let refusal = h
        .plan_batch("atomic-refusal", agent(), invalid)
        .unwrap_err();
    assert_eq!(refusal.code, code::AVAILABILITY_LOWER);
    assert_eq!(h.head(), before);
    assert_eq!(h.db.vertices().unwrap(), rows);
    assert_eq!(h.draft("atomic-refusal").intents.len(), 1);
    let second = make(&h, 300, b"second");
    let batch = PostBatch::new(b"batch".to_vec(), vec![first.clone(), second.clone()]).unwrap();
    h.plan_batch("atomic-refusal", agent(), batch.clone())
        .unwrap();
    let before = h.head();
    let rows = h.db.vertices().unwrap();
    for changed in [
        PostBatch::new(b"batch".to_vec(), vec![second, first.clone()]).unwrap(),
        PostBatch::new(b"batch".to_vec(), vec![first.clone()]).unwrap(),
        PostBatch::new(
            b"batch".to_vec(),
            vec![first.clone(), make(&h, 299, b"second")],
        )
        .unwrap(),
    ] {
        assert_eq!(
            h.plan_batch("atomic-refusal", agent(), changed)
                .unwrap_err()
                .code,
            code::IDEMPOTENCY_CONFLICT
        );
    }
    let duplicate = PostBatch::new(b"new-batch".to_vec(), vec![first]).unwrap();
    assert!(h.plan_batch("atomic-refusal", agent(), duplicate).is_err());
    assert_eq!(h.head(), before);
    assert_eq!(h.db.vertices().unwrap(), rows);
    h.discard("atomic-refusal");
    let before = h.head();
    assert!(
        h.plan_batch("atomic-refusal", agent(), batch)
            .unwrap()
            .recorded
            .already_recorded
    );
    assert_eq!(h.head(), before);
    assert_eq!(cash_balance(&h.db, h.cash), 0);
}

#[test]
fn atomic_draft_batch_requires_current_authority_before_draft_or_outcome_lookup() {
    let mut h = Harness::new(None);
    h.open("atomic-private", agent());
    let batch = PostBatch::new(
        b"batch".to_vec(),
        vec![
            PostIntent::new(
                h.proposal(100, b"first", EntryClass::ORIGINAL, AGENT),
                Vec::new(),
            )
            .unwrap(),
            PostIntent::new(
                h.proposal(200, b"second", EntryClass::ORIGINAL, AGENT),
                Vec::new(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    h.plan_batch("atomic-private", agent(), batch.clone())
        .unwrap();
    let revoked = agent().with_ceiling(h.usd, 500).unwrap();
    h.revoke(&revoked, b"batch-revoke");
    let basis = h.head();
    let rows = h.db.vertices().unwrap();
    for capability in [
        Capability::new(AGENT, Profile::Agent, &[Op::Read], OWNER).unwrap(),
        agent().for_books(&[Id128([99; 16])]).unwrap(),
        agent().for_accounts(&["1000"]).unwrap(),
        agent().known_at_most(basis),
        agent().expiring_at(basis),
        revoked,
    ] {
        let existing = h
            .plan_batch("atomic-private", capability.clone(), batch.clone())
            .unwrap_err();
        let absent = h
            .plan_batch("missing", capability, batch.clone())
            .unwrap_err();
        assert_eq!(existing.exit, exit::SAFETY, "{existing}");
        assert_ne!(existing.code, code::DRAFT_UNKNOWN);
        assert_eq!(existing.code, absent.code);
    }
    assert_eq!(h.head(), basis);
    assert_eq!(h.db.vertices().unwrap(), rows);
}

#[test]
fn atomic_draft_batch_size_refusal_leaves_no_member_or_control() {
    let mut h = Harness::new(None);
    h.open("atomic-size", agent());
    let mut members = Vec::new();
    for index in 0..12 {
        let mut proposal = h.proposal(
            1,
            format!("large-{index}").as_bytes(),
            EntryClass::ORIGINAL,
            AGENT,
        );
        proposal.description = Erasable::seal(
            &"x".repeat(fa_model::limits::MAX_DESCRIPTION_BYTES),
            None,
            &h.book.seal_key,
            [31; 32],
            [32; 24],
        );
        members.push(PostIntent::new(proposal, Vec::new()).unwrap());
    }
    let batch = PostBatch::new(b"large".to_vec(), members).unwrap();
    let before = h.head();
    let rows = h.db.vertices().unwrap();
    let refusal = h.plan_batch("atomic-size", agent(), batch).unwrap_err();
    assert_eq!(refusal.code, code::STRUCTURE, "{refusal}");
    assert!(refusal.message.contains("native storage"), "{refusal}");
    assert_eq!(h.head(), before);
    assert_eq!(h.db.vertices().unwrap(), rows);
    assert!(h.draft("atomic-size").intents.is_empty());
    assert_eq!(cash_balance(&h.db, h.cash), 0);
}

#[test]
fn agent_rehearsal_matches_atomic_promotion_without_touching_trunk() {
    let mut h = Harness::new(None);
    let planner = agent().with_ceiling(h.usd, 20_000).unwrap();
    let before_open = h.head();
    let opened = h.open("close-march", planner.clone());
    let first = h.proposal(12_345, b"rent", EntryClass::ORIGINAL, AGENT);
    let second = h.proposal(500, b"fees", EntryClass::ORIGINAL, AGENT);
    let approvals = [h.approve(&first, APPROVER), h.approve(&second, APPROVER)];
    let first_intent = PostIntent::new(first.clone(), vec![approvals[0]]).unwrap();
    let second_intent = PostIntent::new(second.clone(), vec![approvals[1]]).unwrap();
    let first_plan = h.plan("close-march", planner.clone(), first_intent.clone());
    let second_plan = h.plan("close-march", planner.clone(), second_intent.clone());
    h.maintenance(1);
    let basis = h.head();
    let before_rows = h.db.vertices().unwrap();
    let before_edges = h.db.edges_at(basis).unwrap();
    let before_view = h.draft("close-march");
    let before_cash = cash_balance(&h.db, h.cash);
    let expected = vec![member_ref(&first_intent), member_ref(&second_intent)];
    let (target, _) = h.target();
    let (scratch, review) = h
        .rehearse(target, &reader(), "close-march", basis)
        .unwrap()
        .unwrap();

    assert_eq!(review.source.known_at, basis);
    assert_eq!(review.source.body, before_view.body);
    assert_eq!(
        review.source.open.entry_ref,
        recorded_ref(&h.db, opened.control_entry)
    );
    assert_eq!(review.source.open.recorded_at, opened.recorded_at);
    assert_eq!(
        review
            .source
            .plans
            .iter()
            .map(|p| p.entry_ref)
            .collect::<Vec<_>>(),
        vec![
            recorded_ref(&h.db, first_plan.recorded.control_entry),
            recorded_ref(&h.db, second_plan.recorded.control_entry),
        ]
    );
    assert_eq!(
        review
            .source
            .plans
            .iter()
            .map(|p| p.recorded_at)
            .collect::<Vec<_>>(),
        vec![
            first_plan.recorded.recorded_at,
            second_plan.recorded.recorded_at
        ]
    );
    let source_bytes = review.source.canonical_bytes().unwrap();
    assert_eq!(
        DraftRehearsalSource::decode(&source_bytes).unwrap(),
        review.source
    );
    assert_eq!(review.view, before_view);
    assert!(review.view.intents.iter().all(|p| p.capability == planner));
    assert_eq!(review.view.intents[0].intent, first_intent);
    assert_eq!(review.view.intents[1].intent, second_intent);
    assert_eq!(review.seq_map.source_prefix, basis);
    assert!(
        review
            .seq_map
            .pairs
            .iter()
            .all(|p| p.source_seq == p.scratch_seq)
    );
    assert_eq!(review.batch.entries, expected);
    assert_eq!(review.batch.recorded_at, CommitSeq(basis.0 + 1));
    assert_eq!(scratch.frontier().unwrap(), review.batch.recorded_at);
    assert!(!review.batch.already_recorded);
    assert_eq!(
        review.batch.periods,
        vec![h.period.clone(), h.period.clone()]
    );
    assert_eq!(cash_balance(&scratch, h.cash), before_cash - 12_845);
    assert!(scratch.vertex(maintenance_vid(1)).unwrap().is_none());
    assert_eq!(
        read_draft(&scratch, &h.ctx().query(), &h.book, "close-march")
            .unwrap()
            .unwrap(),
        before_view
    );
    for (member, approval) in review.batch.entries.iter().zip(approvals) {
        let (entry, recorded_at) = read_entry(&scratch, member.vid).unwrap().unwrap();
        assert_eq!(recorded_at, review.batch.recorded_at);
        assert_eq!(entry.proposal.principal_ref, AGENT);
        assert_eq!(entry.approvals, vec![approval]);
        assert_eq!(entry.entry_digest, member.entry_digest);
        assert!(read_entry(&h.db, member.vid).unwrap().is_none());
    }
    assert_eq!(h.head(), basis);
    assert_eq!(h.db.vertices().unwrap(), before_rows);
    assert_eq!(h.db.edges_at(basis).unwrap(), before_edges);
    assert_eq!(h.draft("close-march"), before_view);
    assert_eq!(cash_balance(&h.db, h.cash), before_cash);

    let promoted = h.promote("close-march");
    assert_eq!(promoted.entries, review.batch.entries);
    assert_eq!(promoted.recorded_at, review.batch.recorded_at);
    assert_eq!(promoted.outcome, review.batch.outcome);
    for member in &promoted.entries {
        assert_eq!(
            read_entry(&h.db, member.vid).unwrap(),
            read_entry(&scratch, member.vid).unwrap()
        );
    }
    assert_eq!(cash_balance(&h.db, h.cash), cash_balance(&scratch, h.cash));
    assert_eq!(h.draft("close-march").state, DraftState::Promoted);

    let promoted_at = h.head();
    for (prefix, code, fix) in [
        (
            before_open,
            code::DRAFT_UNKNOWN,
            "select a retained prefix containing the draft's Open record",
        ),
        (
            promoted_at,
            code::DRAFT_NOT_OPEN,
            "select a retained prefix where the draft was open and had planned intents",
        ),
    ] {
        let (target, storage) = h.target();
        let refusal = lawful_refusal(h.rehearse(target, &reader(), "close-march", prefix));
        assert_eq!(refusal.code, code, "{refusal}");
        assert_eq!(refusal.fix, fix, "{refusal}");
        assert_eq!(h.reopen(&storage).frontier().unwrap(), CommitSeq(0));
        assert_eq!(h.head(), promoted_at);
    }

    // A subsequent live promotion does not reinterpret the captured review.
    let (target, _) = h.target();
    let (historical, replay) = h
        .rehearse(target, &reader(), "close-march", basis)
        .unwrap()
        .unwrap();
    assert_eq!(
        replay.source.canonical_bytes().unwrap(),
        review.source.canonical_bytes().unwrap()
    );
    assert_eq!(
        replay.source.digest().unwrap(),
        review.source.digest().unwrap()
    );
    assert_eq!(replay.seq_map, review.seq_map);
    assert_eq!(replay.batch.entries, review.batch.entries);
    assert_eq!(historical.frontier().unwrap(), scratch.frontier().unwrap());
    assert_eq!(
        cash_balance(&historical, h.cash),
        cash_balance(&scratch, h.cash)
    );
    assert_eq!(h.head(), promoted_at);
}

#[test]
fn individually_valid_plans_share_one_limit_and_cannot_publish_a_partial_batch() {
    let mut h = Harness::new(Some(BalanceLimit {
        lower: Some(-1_000),
        upper: None,
        scope: LimitScope::Lifetime,
    }));
    let planner = agent();
    h.open("overdraft", planner.clone());
    let mut members = Vec::new();
    for key in [b"first".as_slice(), b"second".as_slice()] {
        let proposal = h.proposal(600, key, EntryClass::ORIGINAL, AGENT);
        let intent = PostIntent::new(proposal, Vec::new()).unwrap();
        members.push(member_ref(&intent));
        // The historical writer admitted each request against unchanged
        // trunk. Current writers reject the second append earlier, below.
        h.legacy_plan("overdraft", planner.clone(), intent);
    }
    let basis = h.head();
    let before = h.db.vertices().unwrap();
    let (target, storage) = h.target();
    let refusal = lawful_refusal(h.rehearse(target, &reader(), "overdraft", basis));
    assert!(refusal.message.starts_with("batch member 1:"), "{refusal}");
    assert_eq!(
        refusal.code,
        code::AVAILABILITY_LOWER,
        "the second member sees the first cash outflow"
    );
    assert_eq!(h.head(), basis);
    assert_eq!(h.db.vertices().unwrap(), before);
    assert_eq!(h.draft("overdraft").state, DraftState::Open);
    assert_eq!(cash_balance(&h.db, h.cash), 0);

    let scratch = h.reopen(&storage);
    assert_eq!(
        scratch.frontier().unwrap(),
        basis,
        "only the source prefix was copied"
    );
    assert_eq!(cash_balance(&scratch, h.cash), 0);
    for member in members {
        assert!(read_entry(&scratch, member.vid).unwrap().is_none());
        assert!(read_entry(&h.db, member.vid).unwrap().is_none());
    }
    let outcome_rows = |rows: Vec<fgdb::VertexRow>| {
        let mut rows: Vec<_> = rows
            .into_iter()
            .filter(|row| row.labels.contains(&label::INTENT_OUTCOME))
            .collect();
        rows.sort_by_key(|row| row.vid);
        rows
    };
    assert_eq!(
        outcome_rows(scratch.vertices().unwrap()),
        outcome_rows(before),
        "only source outcomes were copied; no member or batch claim survived the refusal"
    );
}

#[test]
fn ordered_draft_resolves_balancing_after_earlier_members_and_promotes_exactly() {
    let mut h = Harness::new(Some(BalanceLimit {
        lower: Some(-1_000),
        upper: None,
        scope: LimitScope::Lifetime,
    }));
    h.open("ordered-cap", agent());
    let first = PostIntent::new(
        h.proposal(600, b"first", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    h.plan("ordered-cap", agent(), first.clone());
    let capped = PostIntent::new(
        balancing_proposal(h.proposal(1_000, b"capped", EntryClass::ORIGINAL, AGENT), 1).unwrap(),
        Vec::new(),
    )
    .unwrap();
    let planned = h.plan("ordered-cap", agent(), capped.clone());
    let preview = planned.plan.unwrap();
    assert_eq!(preview.members().len(), 2);
    assert_eq!(
        preview.members()[0].entry.proposal.legs[1].amount.mantissa,
        600
    );
    assert_eq!(
        preview.members()[1].intent.proposal().legs[1]
            .amount
            .mantissa,
        1_000
    );
    assert_eq!(
        preview.members()[1].entry.proposal.legs[1].amount.mantissa,
        400
    );
    let expected = vec![
        member_ref(&first),
        EntryRef {
            vid: member_ref(&capped).vid,
            entry_digest: preview.members()[1].entry.entry_digest,
        },
    ];
    let view = h.draft("ordered-cap");
    for (planned, resolved) in view.intents.iter().zip(&expected) {
        assert_eq!(planned.resolved_entry_digest, Some(resolved.entry_digest));
        assert!(read_entry(&h.db, resolved.vid).unwrap().is_none());
    }
    let basis = h.head();
    assert_eq!(cash_balance(&h.db, h.cash), 0);
    let retry = h.plan("ordered-cap", agent(), capped);
    assert!(retry.recorded.already_recorded);
    assert!(retry.plan.is_none());
    let changed = PostIntent::new(
        balancing_proposal(h.proposal(999, b"capped", EntryClass::ORIGINAL, AGENT), 1).unwrap(),
        Vec::new(),
    )
    .unwrap();
    assert_eq!(
        h.try_plan("ordered-cap", agent(), changed)
            .unwrap_err()
            .code,
        code::IDEMPOTENCY_CONFLICT
    );
    assert_eq!(h.head(), basis);

    let (target, _) = h.target();
    let (scratch, review) = h
        .rehearse(target, &reader(), "ordered-cap", basis)
        .unwrap()
        .unwrap();
    assert_eq!(review.batch.entries, expected);
    assert_eq!(cash_balance(&scratch, h.cash), -1_000);
    assert_eq!(h.head(), basis);
    let promoted = h.promote("ordered-cap");
    assert_eq!(promoted.entries, expected);
    assert_eq!(promoted.recorded_at, CommitSeq(basis.0 + 1));
    assert_eq!(cash_balance(&h.db, h.cash), -1_000);
    for entry in &promoted.entries {
        assert_eq!(
            read_entry(&h.db, entry.vid).unwrap(),
            read_entry(&scratch, entry.vid).unwrap()
        );
    }
}

#[test]
fn owner_preview_resolves_capped_pending_targets_for_later_draft_members() {
    let mut h = Harness::new(Some(BalanceLimit {
        lower: Some(-1_000),
        upper: None,
        scope: LimitScope::Lifetime,
    }));
    h.open("pending-target", agent());
    let empty_at = h.head();
    let empty_rows = h.db.vertices().unwrap();
    assert_eq!(h.preview("pending-target", &agent()).unwrap(), None);
    assert_eq!(h.head(), empty_at);
    assert_eq!(h.db.vertices().unwrap(), empty_rows);

    let first = PostIntent::new(
        h.proposal(600, b"first", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    h.plan("pending-target", agent(), first);
    let mut pending = h.proposal(1_000, b"hold", EntryClass::PENDING, AGENT);
    pending.pending = Some(fa_model::Pending {
        timeout_ns: None,
        resolution_of: None,
        disposition: None,
    });
    let pending = PostIntent::new(balancing_proposal(pending, 1).unwrap(), Vec::new()).unwrap();
    let requested = member_ref(&pending);
    h.plan("pending-target", agent(), pending);
    let basis = h.head();
    let rows = h.db.vertices().unwrap();
    let edges = h.db.edges_at(basis).unwrap();
    let view = h.draft("pending-target");
    let preview = h.preview("pending-target", &agent()).unwrap().unwrap();
    assert_eq!(preview.snapshot_seq(), basis);
    assert_eq!(preview.draft(), view.vid);
    assert_eq!(preview.principal(), AGENT);
    assert_eq!(preview.members().len(), 2);
    let held = &preview.members()[1].entry;
    assert_eq!(held.proposal.legs[1].amount.mantissa, 400);
    assert_ne!(held.entry_digest, requested.entry_digest);
    assert_eq!(
        Some(held.entry_digest),
        view.intents[1].resolved_entry_digest
    );
    assert_eq!(
        h.preview("pending-target", &agent()).unwrap().unwrap(),
        preview
    );
    assert_eq!(h.head(), basis);
    assert_eq!(h.db.vertices().unwrap(), rows);
    assert_eq!(h.db.edges_at(basis).unwrap(), edges);
    assert_eq!(h.draft("pending-target"), view);
    assert!(read_entry(&h.db, requested.vid).unwrap().is_none());

    // The resolved digest, not the request's larger amount, authenticates
    // the reservation. A partial post releases the complete original hold.
    let target = EntryRef {
        vid: requested.vid,
        entry_digest: held.entry_digest,
    };
    let mut resolution = h.proposal(250, b"resolve", EntryClass::RESOLUTION, AGENT);
    resolution.pending = Some(fa_model::Pending {
        timeout_ns: None,
        resolution_of: Some(target),
        disposition: Some(fa_model::Disposition::Posts {
            source_ordinals: vec![0, 1],
        }),
    });
    h.plan(
        "pending-target",
        agent(),
        PostIntent::new(resolution, Vec::new()).unwrap(),
    );
    let reviewed = h.preview("pending-target", &agent()).unwrap().unwrap();
    assert_eq!(reviewed.members().len(), 3);
    assert_eq!(reviewed.members()[1].entry, *held);
    let promoted = h.promote("pending-target");
    assert_eq!(promoted.entries[1], target);
    assert_eq!(
        promoted.entries[2].vid,
        fa_journal::rows::resolution_vid(target.vid)
    );
    for (entry_ref, expected) in promoted.entries.iter().zip(reviewed.members()) {
        let (entry, recorded_at) = read_entry(&h.db, entry_ref.vid).unwrap().unwrap();
        assert_eq!(entry, expected.entry);
        assert_eq!(recorded_at, promoted.recorded_at);
    }
    assert_eq!(cash_balance(&h.db, h.cash), -850);
    assert_eq!(
        h.preview("pending-target", &agent()).unwrap_err().code,
        code::DRAFT_NOT_OPEN
    );
}

#[test]
fn owner_preview_requires_current_whole_book_planning_authority_before_draft_lookup() {
    let mut h = Harness::new(None);
    h.open("private-preview", agent());
    let revoked = agent().with_ceiling(h.usd, 500).unwrap();
    h.revoke(&revoked, b"revoke-preview");
    let basis = h.head();
    let rows = h.db.vertices().unwrap();
    let refused = [
        Capability::new(AGENT, Profile::Agent, &[Op::Read], OWNER).unwrap(),
        agent().for_books(&[Id128([99; 16])]).unwrap(),
        agent().for_accounts(&["1000"]).unwrap(),
        agent().for_periods(&[&h.period]).unwrap(),
        agent().known_at_most(basis),
        agent().expiring_at(basis),
        revoked,
    ];
    for capability in refused {
        let existing = h.preview("private-preview", &capability).unwrap_err();
        let absent = h.preview("no-such-draft", &capability).unwrap_err();
        assert_eq!(existing.exit, exit::SAFETY, "{existing}");
        assert_ne!(existing.code, code::DRAFT_UNKNOWN);
        assert_eq!(existing.code, absent.code);
        assert_eq!(h.head(), basis);
        assert_eq!(h.db.vertices().unwrap(), rows);
    }
    let non_owner = Capability::embedded(REVIEWER, &["post", "read"]).unwrap();
    assert_eq!(
        h.preview("private-preview", &non_owner).unwrap_err().code,
        code::CAPABILITY
    );
    assert_eq!(h.preview("private-preview", &agent()).unwrap(), None);
    assert_eq!(
        h.preview("no-such-draft", &agent()).unwrap_err().code,
        code::DRAFT_UNKNOWN
    );
    assert_eq!(h.head(), basis);
    assert_eq!(h.db.vertices().unwrap(), rows);
}

#[test]
fn retained_draft_targets_preserve_dependent_retries_after_discard_or_amount_drift() {
    for discard in [false, true] {
        let mut h = Harness::new(Some(BalanceLimit {
            lower: Some(-1_000),
            upper: None,
            scope: LimitScope::Lifetime,
        }));
        h.open("retry-target", agent());
        let mut hold = h.proposal(1_500, b"hold", EntryClass::PENDING, AGENT);
        hold.pending = Some(fa_model::Pending {
            timeout_ns: None,
            resolution_of: None,
            disposition: None,
        });
        let hold = PostIntent::new(balancing_proposal(hold, 1).unwrap(), Vec::new()).unwrap();
        let hold_vid = member_ref(&hold).vid;
        h.plan("retry-target", agent(), hold);
        let retained = h.retained_entries("retry-target", &agent()).unwrap();
        assert_eq!(retained[0].proposal.legs[1].amount.mantissa, 1_000);
        let target = retained[0].entry_ref(hold_vid);
        let mut resolution = h.proposal(200, b"resolution", EntryClass::RESOLUTION, AGENT);
        resolution.pending = Some(fa_model::Pending {
            timeout_ns: None,
            resolution_of: Some(target),
            disposition: Some(fa_model::Disposition::Posts {
                source_ordinals: vec![0, 1],
            }),
        });
        let resolution = PostIntent::new(resolution, Vec::new()).unwrap();
        let first = h.plan("retry-target", agent(), resolution.clone());
        let original_entries = h.retained_entries("retry-target", &agent()).unwrap();
        if discard {
            h.discard("retry-target");
        } else {
            h.post(h.proposal(100, b"outside", EntryClass::ORIGINAL, OWNER));
        }
        let basis = h.head();
        let rows = h.db.vertices().unwrap();
        let view = h.draft("retry-target");
        let targets = h.retained_entries("retry-target", &agent()).unwrap();
        assert_eq!(targets, original_entries);
        assert_eq!(targets[0].entry_ref(hold_vid), target);
        assert!(read_entry(&h.db, hold_vid).unwrap().is_none());
        assert!(h.preview("retry-target", &agent()).is_err());
        let retry = h.plan("retry-target", agent(), resolution.clone());
        assert!(retry.recorded.already_recorded);
        assert_eq!(retry.recorded.control_entry, first.recorded.control_entry);
        assert_eq!(retry.recorded.recorded_at, first.recorded.recorded_at);
        assert!(retry.plan.is_none());
        let mut changed = resolution.proposal().clone();
        for leg in &mut changed.legs {
            leg.amount.mantissa = 201;
        }
        changed.unit_totals = EntryPayload::fold_unit_totals(&changed.legs).unwrap();
        assert_eq!(
            h.try_plan(
                "retry-target",
                agent(),
                PostIntent::new(changed, Vec::new()).unwrap(),
            )
            .unwrap_err()
            .code,
            code::IDEMPOTENCY_CONFLICT
        );
        let new = PostIntent::new(
            h.proposal(1, b"new-member", EntryClass::ORIGINAL, AGENT),
            Vec::new(),
        )
        .unwrap();
        let refused = h.try_plan("retry-target", agent(), new).unwrap_err();
        assert_eq!(
            refused.code,
            if discard {
                code::DRAFT_NOT_OPEN
            } else {
                // Amount drift changes the staged Pending's digest. Its
                // dependent Resolution rejects the retained EntryRef before
                // the complete batch reaches resolved-member comparison.
                code::RESOLUTION_TARGET
            },
            "{refused}"
        );
        assert_eq!(h.head(), basis);
        assert_eq!(h.db.vertices().unwrap(), rows);
        assert_eq!(h.draft("retry-target"), view);
        let stranger = Capability::embedded(REVIEWER, &["post", "read"]).unwrap();
        assert_eq!(
            h.retained_entries("retry-target", &stranger)
                .unwrap_err()
                .code,
            code::CAPABILITY
        );
    }
}

#[test]
fn historical_v2_draft_entries_use_verified_preview_without_changing_original_records() {
    let mut h = Harness::new(None);
    h.open("legacy-digest", agent());
    let intent = PostIntent::new(
        h.proposal(100, b"legacy-member", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    let expected = member_ref(&intent);
    let recorded = h.legacy_digest_plan("legacy-digest", agent(), intent);
    let before = read_entry(&h.db, recorded.control_entry).unwrap().unwrap();
    let basis = h.head();
    let original = h.draft("legacy-digest");
    assert_eq!(
        original.intents[0].resolved_entry_digest,
        Some(expected.entry_digest)
    );
    assert!(original.intents[0].resolved_entry.is_none());
    let entries = h.retained_entries("legacy-digest", &agent()).unwrap();
    assert_eq!(entries[0].entry_ref(expected.vid), expected);
    let (target, _) = h.target();
    let (_, replay) = h
        .rehearse(target, &reader(), "legacy-digest", basis)
        .unwrap()
        .unwrap();
    assert_eq!(replay.view, original);
    assert_eq!(replay.batch.entries, vec![expected]);
    assert_eq!(h.head(), basis);
    assert_eq!(
        read_entry(&h.db, recorded.control_entry).unwrap().unwrap(),
        before
    );
}

#[test]
fn ordered_append_refuses_cumulative_overdraft_without_recording_the_candidate() {
    let mut h = Harness::new(Some(BalanceLimit {
        lower: Some(-1_000),
        upper: None,
        scope: LimitScope::Lifetime,
    }));
    h.open("early-refusal", agent());
    let first = PostIntent::new(
        h.proposal(600, b"first", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    h.plan("early-refusal", agent(), first);
    let before = h.head();
    let rows = h.db.vertices().unwrap();
    let second = PostIntent::new(
        h.proposal(600, b"second", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    let refusal = h.try_plan("early-refusal", agent(), second).unwrap_err();
    assert_eq!(refusal.code, code::AVAILABILITY_LOWER, "{refusal}");
    assert!(refusal.message.starts_with("batch member 1:"), "{refusal}");
    assert_eq!(h.head(), before);
    assert_eq!(h.db.vertices().unwrap(), rows);
    assert_eq!(h.draft("early-refusal").intents.len(), 1);
    assert_eq!(cash_balance(&h.db, h.cash), 0);
    let corrected = PostIntent::new(
        h.proposal(400, b"second", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    h.plan("early-refusal", agent(), corrected);
    h.promote("early-refusal");
    assert_eq!(cash_balance(&h.db, h.cash), -1_000);
}

#[test]
fn reviewed_draft_amount_drift_refuses_append_review_and_promotion_atomically() {
    let mut h = Harness::new(Some(BalanceLimit {
        lower: Some(-1_000),
        upper: None,
        scope: LimitScope::Lifetime,
    }));
    h.open("drift", agent());
    let first = PostIntent::new(
        h.proposal(200, b"first", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    h.plan("drift", agent(), first);
    let capped = PostIntent::new(
        balancing_proposal(h.proposal(1_000, b"capped", EntryClass::ORIGINAL, AGENT), 1).unwrap(),
        Vec::new(),
    )
    .unwrap();
    let planned = h.plan("drift", agent(), capped);
    assert_eq!(
        planned.plan.unwrap().members()[1].entry.proposal.legs[1]
            .amount
            .mantissa,
        800
    );
    let captured = h.head();
    h.post(h.proposal(100, b"outside-spend", EntryClass::ORIGINAL, OWNER));
    let basis = h.head();
    let rows = h.db.vertices().unwrap();
    let view = h.draft("drift");
    let refusal = h.preview("drift", &agent()).unwrap_err();
    assert_eq!(refusal.code, code::PLAN_INVALIDATED, "{refusal}");
    let refusal = h.try_promote("drift").unwrap_err();
    assert_eq!(refusal.code, code::PLAN_INVALIDATED, "{refusal}");

    let (target, storage) = h.target();
    let refusal = lawful_refusal(h.rehearse(target, &reader(), "drift", basis));
    assert_eq!(refusal.code, code::PLAN_INVALIDATED, "{refusal}");
    let scratch = h.reopen(&storage);
    assert_eq!(scratch.frontier().unwrap(), basis);
    assert_eq!(cash_balance(&scratch, h.cash), -100);

    // A non-competing new inflow lets every member pass its current law,
    // so the append must still reject the older member's changed amount.
    let mut inflow = h.proposal(1, b"new-inflow", EntryClass::ORIGINAL, AGENT);
    inflow.legs[0].side = Side::Credit;
    inflow.legs[1].side = Side::Debit;
    inflow.unit_totals = EntryPayload::fold_unit_totals(&inflow.legs).unwrap();
    let refusal = h
        .try_plan(
            "drift",
            agent(),
            PostIntent::new(inflow, Vec::new()).unwrap(),
        )
        .unwrap_err();
    assert_eq!(refusal.code, code::PLAN_INVALIDATED, "{refusal}");
    assert_eq!(h.head(), basis);
    assert_eq!(h.db.vertices().unwrap(), rows);
    assert_eq!(h.draft("drift"), view);

    let (target, _) = h.target();
    let (historical, review) = h
        .rehearse(target, &reader(), "drift", captured)
        .unwrap()
        .unwrap();
    assert_eq!(cash_balance(&historical, h.cash), -1_000);
    let (entry, _) = read_entry(&historical, review.batch.entries[1].vid)
        .unwrap()
        .unwrap();
    assert_eq!(entry.proposal.legs[1].amount.mantissa, 800);
    assert_eq!(h.head(), basis);
}

#[test]
fn historical_fixed_intents_keep_their_bytes_and_join_reviewed_drafts() {
    let mut h = Harness::new(Some(BalanceLimit {
        lower: Some(-1_000),
        upper: None,
        scope: LimitScope::Lifetime,
    }));
    h.open("mixed-versions", agent());
    let first = PostIntent::new(
        h.proposal(200, b"v1", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    let legacy = h.legacy_plan("mixed-versions", agent(), first);
    let old_bytes = read_entry(&h.db, legacy.control_entry)
        .unwrap()
        .unwrap()
        .0
        .encode()
        .unwrap();
    assert_eq!(
        h.draft("mixed-versions").intents[0].resolved_entry_digest,
        None
    );
    let capped = PostIntent::new(
        balancing_proposal(h.proposal(1_000, b"v2", EntryClass::ORIGINAL, AGENT), 1).unwrap(),
        Vec::new(),
    )
    .unwrap();
    let planned = h.plan("mixed-versions", agent(), capped);
    assert_eq!(
        planned.plan.unwrap().members()[1].entry.proposal.legs[1]
            .amount
            .mantissa,
        800
    );
    let basis = h.head();
    let (target, _) = h.target();
    let (scratch, review) = h
        .rehearse(target, &reader(), "mixed-versions", basis)
        .unwrap()
        .unwrap();
    assert_eq!(
        read_entry(&scratch, legacy.control_entry)
            .unwrap()
            .unwrap()
            .0
            .encode()
            .unwrap(),
        old_bytes
    );
    assert_eq!(h.promote("mixed-versions").entries, review.batch.entries);
    assert_eq!(
        read_entry(&h.db, legacy.control_entry)
            .unwrap()
            .unwrap()
            .0
            .encode()
            .unwrap(),
        old_bytes
    );
    assert_eq!(cash_balance(&h.db, h.cash), -1_000);
}

#[test]
fn historical_balancing_intents_without_reviewed_effects_cannot_be_published() {
    let mut h = Harness::new(Some(BalanceLimit {
        lower: Some(-1_000),
        upper: None,
        scope: LimitScope::Lifetime,
    }));
    h.open("unbound", agent());
    let capped = PostIntent::new(
        balancing_proposal(
            h.proposal(1_000, b"legacy-cap", EntryClass::ORIGINAL, AGENT),
            1,
        )
        .unwrap(),
        Vec::new(),
    )
    .unwrap();
    h.legacy_plan("unbound", agent(), capped);
    let basis = h.head();
    let rows = h.db.vertices().unwrap();
    assert_eq!(
        h.try_promote("unbound").unwrap_err().code,
        code::PLAN_INVALIDATED
    );
    let (target, storage) = h.target();
    let refusal = lawful_refusal(h.rehearse(target, &reader(), "unbound", basis));
    assert_eq!(refusal.code, code::PLAN_INVALIDATED, "{refusal}");
    assert_eq!(h.reopen(&storage).frontier().unwrap(), basis);
    assert_eq!(h.head(), basis);
    assert_eq!(h.db.vertices().unwrap(), rows);
    assert_eq!(h.draft("unbound").state, DraftState::Open);
    assert_eq!(cash_balance(&h.db, h.cash), 0);
}

#[test]
fn scratch_admission_cannot_be_reused_on_an_existing_database() {
    let mut h = Harness::new(None);
    h.open("isolated", agent());
    let intent = PostIntent::new(
        h.proposal(100, b"isolated", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    h.plan("isolated", agent(), intent);
    let basis = h.head();
    let (target, storage) = h.target();
    let (scratch, review) = h
        .rehearse(target, &reader(), "isolated", basis)
        .unwrap()
        .unwrap();
    let rows = scratch.vertices().unwrap();
    let refusal = lawful_refusal(h.rehearse(scratch, &reader(), "isolated", basis));
    assert_eq!(refusal.code, code::STRUCTURE, "{refusal}");
    let reopened = h.reopen(&storage);
    assert_eq!(reopened.frontier().unwrap(), review.batch.recorded_at);
    assert_eq!(reopened.vertices().unwrap(), rows);
    assert_eq!(h.head(), basis);
    assert_eq!(h.draft("isolated").state, DraftState::Open);
}

#[test]
fn maintenance_coordinates_cannot_revive_expired_planner_authority() {
    let mut h = Harness::new(None);
    h.open("expiry", agent());
    h.maintenance(1);
    h.maintenance(2);
    let expiry = CommitSeq(h.head().0 + 2);
    let planner = agent().expiring_at(expiry);
    let intent = PostIntent::new(
        h.proposal(100, b"expires", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    let expected = member_ref(&intent);
    h.plan("expiry", planner.clone(), intent);
    let captured = h.head();
    assert_eq!(captured.0 + 1, expiry.0);
    h.maintenance(3);
    assert_eq!(h.head(), expiry);

    // Fresh caller authority cannot replace the expired capability retained
    // with the original member when preparing further dependent intents.
    let refusal = h.preview("expiry", &agent()).unwrap_err();
    assert!(refusal.message.contains("expired"), "{refusal}");
    assert_eq!(h.head(), expiry);

    let (target, storage) = h.target();
    let refusal = lawful_refusal(h.rehearse(target, &reader(), "expiry", expiry));
    assert!(refusal.message.contains("expired"), "{refusal}");
    let scratch = h.reopen(&storage);
    assert_eq!(scratch.frontier().unwrap(), expiry);
    assert!(read_entry(&scratch, expected.vid).unwrap().is_none());
    assert_eq!(h.head(), expiry);

    // The original prefix remains a valid historical rehearsal. Keeping all
    // source sequences also keeps its stored planner's expiry unchanged.
    let (target, _) = h.target();
    let (scratch, review) = h
        .rehearse(target, &reader(), "expiry", captured)
        .unwrap()
        .unwrap();
    assert_eq!(review.view.intents[0].capability, planner);
    assert_eq!(review.batch.entries, vec![expected]);
    assert_eq!(review.batch.recorded_at, expiry);
    assert_eq!(scratch.frontier().unwrap(), expiry);
    assert_eq!(review.seq_map.source_prefix, captured);
    assert!(
        review
            .seq_map
            .pairs
            .iter()
            .all(|pair| pair.source_seq == pair.scratch_seq)
    );
    for ordinal in [1, 2, 3] {
        assert!(scratch.vertex(maintenance_vid(ordinal)).unwrap().is_none());
    }
    assert_eq!(h.head(), expiry);
}

#[test]
fn revoked_planner_is_rejected_at_head_and_historical_review_keeps_its_old_basis() {
    let mut h = Harness::new(None);
    let planner = agent();
    h.open("revocation", planner.clone());
    let intent = PostIntent::new(
        h.proposal(100, b"revoked", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    let expected = member_ref(&intent);
    h.plan("revocation", planner.clone(), intent);
    let captured = h.head();
    h.revoke(&planner, b"revoke-planner");
    let revoked_at = h.head();
    let (target, storage) = h.target();
    let refusal = lawful_refusal(h.rehearse(target, &reader(), "revocation", revoked_at));
    assert_eq!(refusal.code, "FA-REF-023", "{refusal}");
    assert!(
        read_entry(&h.reopen(&storage), expected.vid)
            .unwrap()
            .is_none()
    );
    assert_eq!(h.head(), revoked_at);
    let (target, _) = h.target();
    let (_, historical) = h
        .rehearse(target, &reader(), "revocation", captured)
        .unwrap()
        .unwrap();
    assert_eq!(historical.source.known_at, captured);
    assert_eq!(historical.batch.entries, vec![expected]);
    assert_eq!(h.head(), revoked_at);
}

#[test]
fn reviewed_promotion_requires_current_authority_before_lookup_and_receipt_replay() {
    let mut h = Harness::new(None);
    let name = "reviewed";
    h.open(name, agent());
    let proposal = h.proposal(100, b"reviewed", EntryClass::ORIGINAL, AGENT);
    h.plan(
        name,
        agent(),
        PostIntent::new(proposal, Vec::new()).unwrap(),
    );
    let basis = h.head();
    let (target, _) = h.target();
    let (_, review) = h.rehearse(target, &reader(), name, basis).unwrap().unwrap();
    let digest = review.source.digest().unwrap();
    let promote = |h: &mut Harness, draft: &str, capability: Capability| {
        let ctx = h.ctx();
        let request = h.request(capability);
        h.runtime
            .block_on(fa_journal::draft::promote_reviewed_draft(
                &mut h.db, &ctx, &h.book, draft, request, digest,
            ))
    };
    let controller = Capability::embedded(APPROVER, &["read", "approve"]).unwrap();
    let denied = |h: &mut Harness, capability: Capability| {
        let before = h.head();
        let existing = lawful_refusal(promote(h, name, capability.clone()));
        let absent = lawful_refusal(promote(h, "absent", capability));
        assert_eq!(existing.exit, exit::SAFETY, "{existing}");
        assert_eq!(existing.code, absent.code);
        assert_ne!(existing.code, code::DRAFT_UNKNOWN);
        assert_eq!(h.head(), before);
    };
    denied(
        &mut h,
        Capability::embedded(APPROVER, &["approve"]).unwrap(),
    );
    denied(&mut h, reader());
    denied(&mut h, controller.clone().for_accounts(&["1000"]).unwrap());
    denied(&mut h, controller.clone().known_at_most(basis));
    assert_eq!(cash_balance(&h.db, h.cash), 0);
    let posted = promote(&mut h, name, controller.clone()).unwrap().unwrap();
    assert_eq!(posted.entries, review.batch.entries);
    assert_eq!(posted.recorded_at, review.batch.recorded_at);
    h.revoke(&controller, b"reviewed-revoke");
    denied(&mut h, controller);
    assert_eq!(cash_balance(&h.db, h.cash), -100);
}

#[test]
fn current_whole_book_read_is_required_before_draft_existence_or_copying() {
    let mut h = Harness::new(None);
    h.open("private", agent());
    let intent = PostIntent::new(
        h.proposal(100, b"private", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    h.plan("private", agent(), intent);
    let captured = h.head();
    let revoked = Capability::embedded(VId(94), &["read"]).unwrap();
    h.revoke(&revoked, b"revoke-reviewer");
    let head = h.head();
    let readers = [
        Capability::embedded(REVIEWER, &["post"]).unwrap(),
        reader().for_books(&[Id128([99; 16])]).unwrap(),
        reader().for_accounts(&["1000"]).unwrap(),
        reader().expiring_at(head),
        revoked,
    ];
    for capability in readers {
        let mut refused_code = None;
        for name in ["private", "does-not-exist"] {
            let (target, storage) = h.target();
            let refusal = lawful_refusal(h.rehearse(target, &capability, name, captured));
            assert_eq!(refusal.exit, exit::SAFETY, "{refusal}");
            assert_ne!(refusal.code, code::DRAFT_UNKNOWN);
            if let Some(previous) = refused_code {
                assert_eq!(refusal.code, previous, "existence cannot change admission");
            }
            refused_code = Some(refusal.code);
            let scratch = h.reopen(&storage);
            assert_eq!(scratch.frontier().unwrap(), CommitSeq(0));
            assert!(scratch.vertices().unwrap().is_empty());
            assert_eq!(h.head(), head);
        }
    }
}

#[test]
fn period_close_rechecks_the_original_agent_and_independent_human_approval() {
    for approved in [false, true] {
        let mut h = Harness::new(None);
        let original = h.proposal(1_000, b"original", EntryClass::ORIGINAL, OWNER);
        let original = h.post(original);
        let planner = Capability::new(
            AGENT,
            Profile::Human,
            &[Op::Read, Op::Post, Op::PostClosed],
            OWNER,
        )
        .unwrap()
        .with_operator_kind(fa_policy::OperatorKind::Agent)
        .unwrap();
        h.open("closed-reversal", planner.clone());
        let mut reversal = h.proposal(1_000, b"undo", EntryClass::REVERSAL, AGENT);
        for leg in &mut reversal.legs {
            leg.side = match leg.side {
                Side::Debit => Side::Credit,
                Side::Credit => Side::Debit,
            };
        }
        reversal.unit_totals = EntryPayload::fold_unit_totals(&reversal.legs).unwrap();
        reversal.supersession = vec![Supersession {
            target: original,
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }];
        let approvals = if approved {
            vec![h.approve(&reversal, APPROVER)]
        } else {
            Vec::new()
        };
        let intent = PostIntent::new(reversal, approvals.clone()).unwrap();
        h.plan("closed-reversal", planner.clone(), intent);
        h.transition(PeriodTransition::SoftClose, b"soft-close");
        h.transition(PeriodTransition::Close, b"close");
        let basis = h.head();
        let (target, storage) = h.target();
        let result = h.rehearse(target, &reader(), "closed-reversal", basis);
        if approved {
            let (scratch, review) = result.unwrap().unwrap();
            assert_eq!(review.view.intents[0].capability, planner);
            assert_eq!(review.batch.entries.len(), 1);
            assert_eq!(review.batch.entries[0].vid, reversal_vid(original.vid));
            let (entry, _) = read_entry(&scratch, review.batch.entries[0].vid)
                .unwrap()
                .unwrap();
            assert_eq!(entry.approvals, approvals);
            assert_eq!(entry.proposal.principal_ref, AGENT);
            assert_eq!(cash_balance(&scratch, h.cash), 0);
        } else {
            let refusal = lawful_refusal(result);
            assert_eq!(refusal.exit, exit::SAFETY, "{refusal}");
            assert!(
                refusal.message.contains("Human") || refusal.message.contains("human"),
                "{refusal}"
            );
            let scratch = h.reopen(&storage);
            assert_eq!(scratch.frontier().unwrap(), basis);
            assert!(
                read_entry(&scratch, reversal_vid(original.vid))
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(h.head(), basis);
        assert_eq!(cash_balance(&h.db, h.cash), -1_000);
        assert_eq!(h.draft("closed-reversal").state, DraftState::Open);
    }
}

#[test]
fn original_plan_cannot_rehearse_after_its_period_closes() {
    let mut h = Harness::new(None);
    h.open("closed-original", agent());
    let intent = PostIntent::new(
        h.proposal(100, b"closed-original", EntryClass::ORIGINAL, AGENT),
        Vec::new(),
    )
    .unwrap();
    let member = member_ref(&intent);
    h.plan("closed-original", agent(), intent);
    h.transition(PeriodTransition::SoftClose, b"soft-close");
    h.transition(PeriodTransition::Close, b"close");
    let basis = h.head();
    let (target, storage) = h.target();
    let refusal = lawful_refusal(h.rehearse(target, &reader(), "closed-original", basis));
    assert_eq!(refusal.code, code::PERIOD_LAW, "{refusal}");
    assert_eq!(h.head(), basis);
    let scratch = h.reopen(&storage);
    assert_eq!(scratch.frontier().unwrap(), basis);
    assert!(read_entry(&scratch, member.vid).unwrap().is_none());
}

#[test]
fn incomplete_extra_or_rewritten_draft_sources_fail_before_any_scratch_publication() {
    for attack in [
        "missing-membership",
        "foreign-plan-membership",
        "plan-rewrite-restored",
        "body-rewrite-restored",
        "plan-maintenance-relabel",
    ] {
        let mut h = Harness::new(None);
        h.open("reviewed", agent());
        let intent = PostIntent::new(
            h.proposal(100, b"reviewed", EntryClass::ORIGINAL, AGENT),
            Vec::new(),
        )
        .unwrap();
        let planned = h.plan("reviewed", agent(), intent);
        let draft = h.draft("reviewed").vid;
        let plan = planned.recorded.control_entry;
        match attack {
            "missing-membership" => {
                let mut change = WriteBatch::new(relation::IN_CASE);
                change.delete_edge(edge_id(relation::IN_CASE, plan, draft));
                h.write(change);
            }
            "foreign-plan-membership" => {
                h.open("another", agent());
                let other = PostIntent::new(
                    h.proposal(1, b"another", EntryClass::ORIGINAL, AGENT),
                    Vec::new(),
                )
                .unwrap();
                let other = h.plan("another", agent(), other).recorded.control_entry;
                let mut change = WriteBatch::new(relation::IN_CASE);
                change.add_edge(
                    edge_id(relation::IN_CASE, other, draft),
                    other,
                    draft,
                    vec![],
                );
                h.write(change);
            }
            "plan-rewrite-restored" | "body-rewrite-restored" => {
                let vid = if attack == "plan-rewrite-restored" {
                    plan
                } else {
                    draft
                };
                let original = h.db.vertex(vid).unwrap().unwrap();
                let payload = prop(&original, property::FA_PAYLOAD).unwrap().clone();
                let mut change = WriteBatch::new(relation::IN_CASE);
                change.set_vertex_property(
                    vid,
                    property::FA_PAYLOAD,
                    Some(CanonicalScalar::bytes(vec![0]).unwrap()),
                );
                h.write(change);
                let mut restore = WriteBatch::new(relation::IN_CASE);
                restore.set_vertex_property(vid, property::FA_PAYLOAD, Some(payload));
                h.write(restore);
                let restored = h.db.vertex(vid).unwrap().unwrap();
                assert_eq!(restored.props, original.props);
                assert_eq!(restored.labels, original.labels);
            }
            "plan-maintenance-relabel" => {
                let mut change = WriteBatch::new(relation::IN_CASE);
                change.set_vertex_label(plan, label::REGISTER, true);
                h.write(change);
            }
            _ => unreachable!(),
        }
        let basis = h.head();
        let before = h.db.vertices().unwrap();
        let ctx = h.ctx();
        let preview = h.runtime.block_on(preview_draft(
            &mut h.db,
            &ctx,
            &h.book,
            &agent(),
            "reviewed",
        ));
        assert!(
            matches!(preview, Err(KernelError::Corrupt(_))),
            "{attack}: {preview:?}"
        );
        let retained = h.runtime.block_on(draft_entries(
            &mut h.db,
            &ctx,
            &h.book,
            &agent(),
            "reviewed",
        ));
        assert!(matches!(retained, Err(KernelError::Corrupt(_))), "{attack}");
        let intent = PostIntent::new(
            h.proposal(25, b"extra", EntryClass::ORIGINAL, AGENT),
            Vec::new(),
        )
        .unwrap();
        let request = h.request(agent());
        let append = h.runtime.block_on(plan_into_draft(
            &mut h.db,
            &ctx,
            &h.book,
            "reviewed",
            intent.clone(),
            request.clone(),
        ));
        assert!(matches!(append, Err(KernelError::Corrupt(_))), "{attack}");
        let batch = PostBatch::new(b"extra-batch".to_vec(), vec![intent]).unwrap();
        let append_batch = h.runtime.block_on(plan_batch_into_draft(
            &mut h.db,
            &ctx,
            &h.book,
            "reviewed",
            batch,
            request.clone(),
        ));
        assert!(
            matches!(append_batch, Err(KernelError::Corrupt(_))),
            "{attack}"
        );
        let discard = h
            .runtime
            .block_on(discard_draft(&mut h.db, &ctx, &h.book, "reviewed", request));
        assert!(matches!(discard, Err(KernelError::Corrupt(_))), "{attack}");
        let (target, storage) = h.target();
        match h.rehearse(target, &reader(), "reviewed", basis) {
            Err(KernelError::Corrupt(_)) => {}
            Err(error) => panic!("{attack}: unexpected foundation failure: {error}"),
            Ok(Err(refusal)) => {
                panic!("{attack}: native history damage must be corruption: {refusal}")
            }
            Ok(Ok(_)) => panic!("{attack}: damaged draft was rehearsed"),
        }
        let scratch = h.reopen(&storage);
        assert_eq!(scratch.frontier().unwrap(), CommitSeq(0), "{attack}");
        assert!(scratch.vertices().unwrap().is_empty(), "{attack}");
        assert_eq!(h.head(), basis, "{attack}");
        assert_eq!(h.db.vertices().unwrap(), before, "{attack}");
    }
}
