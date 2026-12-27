use super::*;
use fa_journal::draft::{
    DraftSequenceRehearsalRequest, RecurringDraftRehearsal, rehearse_recurring_and_drafts_into,
};
use fa_journal::recurring::*;
use fa_journal::refusal::code;
use fa_time::MonthEndPolicy;
use fgdb_types::CommitSeq;
use std::num::NonZeroUsize;

fn capability() -> Capability {
    Capability::embedded(PRINCIPAL, &["post", "read"]).unwrap()
}

fn spec(h: &Harness, name: &str, anchor: &str, end: &str) -> RecurringSpec {
    let mut template = h.proposal(
        h.rent_legs(12_345),
        b"recurring-template",
        EntryClass::ORIGINAL,
    );
    template.effective_date = DateDay::parse(anchor).unwrap();
    RecurringSpec {
        name: name.into(),
        template,
        every_months: 1,
        month_end: MonthEndPolicy::ClampToMonthEnd,
        end: Some(DateDay::parse(end).unwrap()),
    }
}

fn plan(h: &Harness, spec: RecurringSpec, cap: &Capability) -> RecurringPlan {
    plan_recurring(&h.db, &h.ctx(), &h.book, cap, spec)
        .unwrap()
        .unwrap()
}

fn create(
    h: &mut Harness,
    plan: RecurringPlan,
    cap: &Capability,
    approvals: Vec<fa_model::ApprovalRef>,
) -> Result<RecurringRecorded, Refusal> {
    let ctx = h.ctx();
    h.runtime
        .block_on(create_recurring(
            &mut h.db, &ctx, &h.book, cap, plan, approvals,
        ))
        .unwrap()
}

fn approved(h: &mut Harness, spec: RecurringSpec, cap: &Capability) -> RecurringRecorded {
    let plan = plan(h, spec, cap);
    let approval = h.approve_transition(plan.proposal_digest().unwrap());
    create(h, plan, cap, vec![approval]).unwrap()
}

fn sweep(h: &mut Harness, max_batch: usize) -> Option<RecurringBatch> {
    let system = fa_journal::rows::system_principal(h.book.book_id);
    let req = SweepRequest {
        principal_ref: system,
        capability: Capability::new(system, Profile::System, &[Op::Post], system).unwrap(),
        max_batch,
    };
    let ctx = h.ctx();
    h.runtime
        .block_on(sweep_recurring_batch(&mut h.db, &ctx, &h.book, &req))
        .unwrap()
        .unwrap()
}

fn full_sweep(h: &mut Harness, max_batch: usize) -> fa_journal::Swept {
    let system = fa_journal::rows::system_principal(h.book.book_id);
    let capability = Capability::new(system, Profile::System, &[Op::Post], system).unwrap();
    full_sweep_as(h, capability, max_batch)
}

fn full_sweep_as(h: &mut Harness, capability: Capability, max_batch: usize) -> fa_journal::Swept {
    let ctx = h.ctx();
    h.runtime
        .block_on(fa_journal::sweep::sweep(
            &mut h.db,
            &ctx,
            &h.book,
            &SweepRequest {
                principal_ref: capability.holder(),
                capability,
                max_batch,
            },
            &mut |_| panic!("no hold or reversal to describe"),
        ))
        .unwrap()
        .unwrap()
}

fn sweep_with_history(
    h: &mut Harness,
    max_batch: usize,
    history: &mut Option<RecurringHistory>,
) -> fa_journal::refusal::Outcome<Option<RecurringBatch>> {
    let system = fa_journal::rows::system_principal(h.book.book_id);
    let req = SweepRequest {
        principal_ref: system,
        capability: Capability::new(system, Profile::System, &[Op::Post], system).unwrap(),
        max_batch,
    };
    let ctx = h.ctx();
    h.runtime.block_on(sweep_recurring_batch_with_history(
        &mut h.db, &ctx, &h.book, &req, history,
    ))
}

fn tick_on(h: &mut Harness, date: &str) {
    let day = DateDay::parse(date).unwrap();
    let ns = u64::try_from(day.0)
        .unwrap()
        .checked_mul(86_400_000_000_000)
        .unwrap();
    h.tick(ns, date.as_bytes(), 91);
}

fn close_inputs(
    h: &Harness,
    cap: &Capability,
    period: &str,
    at: CommitSeq,
    limit: usize,
) -> Result<RecurringCloseInputs, Refusal> {
    discover_recurring_close_inputs(
        &h.db,
        &h.ctx(),
        &h.book,
        cap,
        period,
        at,
        NonZeroUsize::new(limit).unwrap(),
    )
    .expect("discovery kernel")
}

fn rehearse_close(
    h: &mut Harness,
    period: &str,
    at: CommitSeq,
) -> Result<(Database<MemVfs>, RecurringCloseRehearsal), Refusal> {
    // The reviewer has read authority. Only the approved schedule's own
    // creator has posting authority in the copied prefix.
    let reviewer = Capability::embedded(VId(73), &["read"]).unwrap();
    let ctx = h.ctx();
    let target = scratch_target(h);
    h.runtime
        .block_on(rehearse_recurring_close_into(
            &mut h.db, target, &ctx, &h.book, &reviewer, period, at,
        ))
        .expect("rehearsal kernel")
}

fn scratch_target(h: &Harness) -> Database<MemVfs> {
    let keys = DatabaseKeys::new([62; 32], DatabaseSecurityNamespaceId([63; 32]), [64; 32]);
    h.runtime
        .block_on(Database::open_memory(&h.ctx().commit(), keys))
        .unwrap()
}

fn rehearsal_rent_draft(h: &mut Harness, name: &str, cents: i128) -> EntryRef {
    let planner = h.agent_capability();
    h.open_draft(planner.clone(), name).unwrap();
    let proposal = h.agent_rent(cents, name.as_bytes());
    let entry = h.member_ref(&proposal);
    h.plan_draft(planner, name, proposal).unwrap();
    entry
}

fn mixed_rehearsal(
    h: &mut Harness,
    at: CommitSeq,
    names: &[&str],
) -> Result<(Database<MemVfs>, RecurringDraftRehearsal), Refusal> {
    let target = scratch_target(h);
    let ctx = h.ctx();
    let reviewer = Capability::embedded(VId(73), &["read"])
        .unwrap()
        .known_at_most(at);
    h.runtime
        .block_on(rehearse_recurring_and_drafts_into(
            &mut h.db,
            target,
            &ctx,
            &h.book,
            &reviewer,
            &h.march,
            DraftSequenceRehearsalRequest {
                names: names.iter().map(|name| (*name).to_string()).collect(),
                known_at: at,
            },
        ))
        .expect("mixed rehearsal kernel")
}

#[test]
fn recurring_close_rehearsal_applies_drafts_after_occurrences_in_the_requested_order() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let definition = spec(&h, "month-rent", "2026-03-31", "2026-03-31");
    let schedule = approved(&mut h, definition, &capability());
    let first = rehearsal_rent_draft(&mut h, "z-first", 3_456);
    let second = rehearsal_rent_draft(&mut h, "a-second", 789);
    tick_on(&mut h, "2026-03-31");
    let at = h.db.frontier().unwrap();
    let source_rows = h.db.vertices().unwrap();
    let (scratch, mixed) = mixed_rehearsal(&mut h, at, &["z-first", "a-second"]).unwrap();
    assert_eq!(mixed.recurring.inputs.known_at, at);
    assert_eq!(mixed.recurring.seq_map.translate(at), Some(at));
    assert_eq!(mixed.recurring.entries.len(), 1);
    assert_eq!(
        mixed.recurring.inputs.occurrences[0].creation,
        schedule.control_entry
    );
    assert_eq!(mixed.drafts.len(), 2);
    for (i, (step, (name, expected))) in mixed
        .drafts
        .iter()
        .zip([("z-first", first), ("a-second", second)])
        .enumerate()
    {
        let previous = at.0 + 1 + u64::try_from(i).unwrap();
        assert_eq!(step.source.body.name, name);
        assert_eq!(step.source.known_at, CommitSeq(previous));
        assert_eq!(step.batch.recorded_at, CommitSeq(previous + 1));
        assert_eq!(step.batch.entries.as_slice(), &[expected]);
    }
    assert_eq!(scratch.frontier().unwrap(), CommitSeq(at.0 + 3));
    for entry in mixed.recurring.entries.iter().chain([&first, &second]) {
        assert!(read_entry(&scratch, entry.vid).unwrap().is_some());
        assert!(read_entry(&h.db, entry.vid).unwrap().is_none());
    }
    assert_eq!(h.db.frontier().unwrap(), at);
    assert_eq!(h.db.vertices().unwrap(), source_rows);
}

#[test]
fn recurring_close_rehearsal_rechecks_draft_limits_after_the_recurring_effect() {
    let mut h = harness_configured(
        Vec::new(),
        Some(TimeZonePolicy::Utc),
        Some(BalanceLimit {
            lower: Some(-15_000),
            upper: None,
            scope: LimitScope::Lifetime,
        }),
    );
    let definition = spec(&h, "limited-rent", "2026-03-31", "2026-03-31");
    let schedule = approved(&mut h, definition, &capability());
    let draft = rehearsal_rent_draft(&mut h, "limited-draft", 3_456);
    tick_on(&mut h, "2026-03-31");
    let at = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    let period = h.march.clone();
    assert_eq!(
        rehearse_close(&mut h, &period, at).unwrap().1.entries.len(),
        1
    );
    let target = scratch_target(&h);
    let ctx = h.ctx();
    let standalone_reader = Capability::embedded(VId(73), &["read"]).unwrap();
    let (_, standalone) = h
        .runtime
        .block_on(rehearse_draft_into(
            &mut h.db,
            target,
            &ctx,
            &h.book,
            &standalone_reader,
            DraftRehearsalRequest {
                name: "limited-draft".into(),
                known_at: at,
            },
        ))
        .unwrap()
        .unwrap();
    assert_eq!(standalone.batch.entries, vec![draft]);

    let Err(refusal) = mixed_rehearsal(&mut h, at, &["limited-draft"]) else {
        panic!("the combined rehearsal must refuse the availability breach");
    };
    assert_eq!(refusal.code, code::AVAILABILITY_LOWER);
    assert!(
        refusal
            .detail
            .unwrap()
            .at
            .contains(&("draft_index", 0u64.into()))
    );
    assert!(read_entry(&h.db, draft.vid).unwrap().is_none());
    assert!(
        read_entry(&h.db, recurring_occurrence_vid(schedule.schedule, 0))
            .unwrap()
            .is_none()
    );
    assert_eq!(h.db.frontier().unwrap(), at);
    assert_eq!(h.db.vertices().unwrap(), rows);
}

#[test]
fn recurring_close_inputs_match_native_mint_and_retain_the_pre_progress_prefix() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let cap = capability();
    h.transition(
        &h.april.clone(),
        PeriodTransition::Open,
        b"close-input-april",
    )
    .unwrap();
    let definition = spec(&h, "close-rent", "2026-03-31", "2026-05-31");
    let created = approved(&mut h, definition, &cap);
    tick_on(&mut h, "2026-04-30");
    let head = h.db.frontier().unwrap();
    let march = close_inputs(&h, &cap, &h.march, head, 1).unwrap();
    assert_eq!(march.through, DateDay::parse("2026-03-31").unwrap());
    assert_eq!(march.occurrences.len(), 1);
    let april = close_inputs(&h, &cap, &h.april, head, 2).unwrap();
    assert_eq!(april.known_at, head);
    assert_eq!(april.period, h.april);
    assert_eq!(april.through, DateDay::parse("2026-04-30").unwrap());
    assert_eq!(april.occurrences[0], march.occurrences[0]);
    assert_eq!(april.occurrences.len(), 2);
    for (index, input) in april.occurrences.iter().enumerate() {
        let i = u64::try_from(index).unwrap();
        assert_eq!(input.schedule_name, "close-rent");
        assert_eq!(input.creation, created.control_entry);
        assert_eq!(input.index, i);
        assert_eq!(
            input.occurrence,
            recurring_occurrence_vid(created.schedule, i)
        );
    }
    assert_eq!(april.occurrences[1].date, april.through);
    let limited = close_inputs(&h, &cap, &h.april, head, 1).unwrap_err();
    assert_eq!(limited.code, code::STRUCTURE);
    assert!(limited.message.contains("more than 1"));
    assert_eq!(h.db.frontier().unwrap(), head);

    let source_rows = h.db.vertices().unwrap();
    let april_code = h.april.clone();
    let (scratch, rehearse) = rehearse_close(&mut h, &april_code, head).unwrap();
    assert_eq!(rehearse.inputs, april);
    assert_eq!(rehearse.seq_map.translate(head), Some(head));
    let batch_at = CommitSeq(head.0 + 1);
    assert_eq!(scratch.frontier().unwrap(), batch_at);
    assert_eq!(rehearse.entries.len(), 2);
    for (entry_ref, input) in rehearse.entries.iter().zip(&april.occurrences) {
        assert_eq!(entry_ref.vid, input.occurrence);
        let (entry, recorded_at) = read_entry(&scratch, entry_ref.vid).unwrap().unwrap();
        assert_eq!(recorded_at, batch_at);
        assert_eq!(
            entry.proposal.proposal_digest().unwrap(),
            input.proposal_digest
        );
        assert_eq!(entry.proposal.legs, h.rent_legs(12_345));
        assert!(read_entry(&h.db, entry_ref.vid).unwrap().is_none());
    }
    assert_eq!(h.db.vertices().unwrap(), source_rows);
    assert_eq!(h.db.frontier().unwrap(), head);

    let posted = sweep(&mut h, 1).unwrap();
    let first = &april.occurrences[0];
    assert_eq!(posted.tick, april.time_evidence.unwrap().vid);
    assert_eq!(posted.posted[0].vid, first.occurrence);
    assert_eq!(posted.posted[0], rehearse.entries[0]);
    let (entry, _) = read_entry(&h.db, posted.posted[0].vid).unwrap().unwrap();
    assert_eq!(
        entry.proposal.proposal_digest().unwrap(),
        first.proposal_digest
    );
    let after_mint = h.db.frontier().unwrap();
    let remaining = close_inputs(&h, &cap, &h.april, after_mint, 1).unwrap();
    assert_eq!(remaining.occurrences, april.occurrences[1..]);

    cancel(&mut h, "close-rent");
    let after_cancel = h.db.frontier().unwrap();
    let cancelled = close_inputs(&h, &cap, &h.april, after_cancel, 1).unwrap();
    assert!(cancelled.occurrences.is_empty());
    assert_eq!(cancelled.time_evidence, None);
    assert_eq!(close_inputs(&h, &cap, &h.april, head, 2).unwrap(), april);
    assert_eq!(h.db.frontier().unwrap(), after_cancel);
}

#[test]
fn recurring_close_open_requires_the_exact_entry_digests() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let schedule = spec(&h, "close-rent", "2026-03-31", "2026-03-31");
    let planner = capability();
    approved(&mut h, schedule, &planner);
    tick_on(&mut h, "2026-03-31");
    let at = h.db.frontier().unwrap();
    let period = h.march.clone();
    let (_, rehearsal) = rehearse_close(&mut h, &period, at).unwrap();
    let [entry] = rehearsal.entries.as_slice() else {
        panic!("one due occurrence");
    };
    let mut changed = *entry;
    changed.entry_digest[0] ^= 1;
    let cap = Capability::embedded(PRINCIPAL, &["read", "close"]).unwrap();
    let description = h.statement("Close with the reviewed rent", 131);
    let ctx = h.ctx();
    let start = |h: &mut Harness, name: &str, expected_entry| {
        let definition = CloseRunDefinition {
            name: name.into(),
            period: period.clone(),
            tasks: vec![CloseTaskDefinition {
                id: "rent".into(),
                depends_on: Vec::new(),
                action: CloseTaskAction::PostRecurring {
                    source_known_at: at,
                    expected_entries: vec![expected_entry],
                },
            }],
        };
        let result = h
            .runtime
            .block_on(create_close_run(
                &mut h.db,
                &ctx,
                &h.book,
                &definition,
                &cap,
                description.clone(),
            ))
            .unwrap();
        (result, h.db.frontier().unwrap())
    };
    let (refused, frontier) = start(&mut h, "rent-close", changed);
    assert_eq!(refused.unwrap_err().code, code::PLAN_INVALIDATED);
    assert_eq!(frontier, at);
    let (opened, frontier) = start(&mut h, "rent-close", *entry);
    let opened = opened.unwrap();
    assert_eq!(opened.opened_at, CommitSeq(at.0 + 1));
    assert_eq!(frontier, CommitSeq(at.0 + 1));

    h.revoke(&planner, 98);
    let after_revocation = h.db.frontier().unwrap();
    let (refused, frontier) = start(&mut h, "revoked-rent-close", *entry);
    assert_eq!(refused.unwrap_err().code, fa_policy::denial::code::REVOKED);
    assert_eq!(frontier, after_revocation);
    let (recovered, frontier) = start(&mut h, "rent-close", *entry);
    assert_eq!(recovered.unwrap(), opened);
    assert_eq!(frontier, after_revocation);
}

#[test]
fn recurring_close_rehearsal_refuses_an_inadmissible_member_without_publishing_any_source_effect() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let cap = capability();
    let definition = spec(&h, "close-future-rent", "2026-03-31", "2026-04-30");
    approved(&mut h, definition, &cap);
    tick_on(&mut h, "2026-04-30");
    let at = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    let april = h.april.clone();
    let march = h.march.clone();
    assert_eq!(h.period_state(&april), PeriodState::Future);
    assert_eq!(
        close_inputs(&h, &cap, &april, at, 2)
            .unwrap()
            .occurrences
            .len(),
        2
    );
    // The first member can run independently through the original period.
    assert_eq!(
        rehearse_close(&mut h, &march, at).unwrap().1.entries.len(),
        1
    );
    let Err(refused) = rehearse_close(&mut h, &april, at) else {
        panic!("the rehearsal must refuse the second occurrence in a future period");
    };
    assert!(
        refused
            .detail
            .unwrap()
            .at
            .contains(&("occurrence_index", 1u64.into()))
    );
    assert_eq!(h.db.frontier().unwrap(), at);
    assert_eq!(h.db.vertices().unwrap(), rows);
}

#[test]
fn recurring_close_inputs_refuse_missing_stale_and_uncorroborated_time() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let cap = capability();
    let definition = spec(&h, "close-clock", "2026-03-15", "2026-04-15");
    approved(&mut h, definition, &cap);
    let before_tick = h.db.frontier().unwrap();
    let missing = close_inputs(&h, &cap, &h.march, before_tick, 1).unwrap_err();
    assert_eq!(missing.code, code::PLAN_INVALIDATED);
    let future = close_inputs(&h, &cap, &h.march, CommitSeq(before_tick.0 + 1), 1).unwrap_err();
    assert_eq!(future.code, code::STRUCTURE);
    let no_read = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    assert_eq!(
        close_inputs(&h, &no_read, &h.march, before_tick, 1).unwrap_err(),
        close_inputs(&h, &no_read, "absent", before_tick, 1).unwrap_err(),
    );
    let absent = close_inputs(&h, &cap, "absent", before_tick, 1).unwrap_err();
    assert_eq!(absent.code, code::PERIOD_UNKNOWN);
    assert!(absent.message.contains("no period `absent`"), "{absent}");

    tick_on(&mut h, "2026-03-30");
    let before_cutoff = h.db.frontier().unwrap();
    assert_eq!(
        close_inputs(&h, &cap, &h.march, before_cutoff, 1)
            .unwrap_err()
            .code,
        code::PLAN_INVALIDATED
    );
    tick_on(&mut h, "2026-03-31");
    let admitted_at = h.db.frontier().unwrap();
    let expected = close_inputs(&h, &cap, &h.march, admitted_at, 1).unwrap();
    assert_eq!(expected.occurrences.len(), 1);

    let original = fa_journal::sweep::latest_tick(&h.db).unwrap().unwrap();
    let request = TickRequest {
        observed_utc_ns: original.observed_utc_ns + 1,
        source: fa_journal::sweep::SOURCE_DAEMON_CLOCK,
        monotonic_ok: false,
        principal_ref: PRINCIPAL,
        capability: Capability::embedded(PRINCIPAL, &["witness"]).unwrap(),
        idempotency_key: b"uncorroborated-close-clock".to_vec(),
        description: h.statement("uncorroborated close tick", 96),
    };
    let ctx = h.ctx();
    let uncorroborated = h
        .runtime
        .block_on(record_tick(&mut h.db, &ctx, &h.book, request))
        .unwrap()
        .unwrap();
    let current = close_inputs(&h, &cap, &h.march, uncorroborated.recorded_at, 1).unwrap_err();
    assert_eq!(current.code, code::TICK_UNCORROBORATED);
    assert_eq!(
        close_inputs(&h, &cap, &h.march, admitted_at, 1).unwrap(),
        expected
    );
    assert_eq!(h.db.frontier().unwrap(), uncorroborated.recorded_at);
}

#[test]
fn recurring_close_inputs_reject_a_latest_tick_projection_rolled_back_to_an_original_tick() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let cap = capability();
    let definition = spec(&h, "close-tick-root", "2026-03-31", "2026-03-31");
    approved(&mut h, definition, &cap);
    tick_on(&mut h, "2026-03-31");
    let first = h.db.frontier().unwrap();
    let root = h.db.vertex(book_root()).unwrap().unwrap();
    let original = fa_journal::rows::prop(&root, property::LATEST_TICK)
        .unwrap()
        .clone();
    tick_on(&mut h, "2026-04-01");
    let clean = h.db.frontier().unwrap();
    assert_ne!(
        close_inputs(&h, &cap, &h.march, first, 1)
            .unwrap()
            .time_evidence,
        close_inputs(&h, &cap, &h.march, clean, 1)
            .unwrap()
            .time_evidence,
    );
    let mut damage = fgdb::WriteBatch::new(relation::IN_BOOK);
    damage.set_vertex_property(book_root(), property::LATEST_TICK, Some(original));
    h.write_raw(damage);
    let changed = h.db.frontier().unwrap();
    let error = discover_recurring_close_inputs(
        &h.db,
        &h.ctx(),
        &h.book,
        &cap,
        &h.march,
        changed,
        NonZeroUsize::MIN,
    )
    .unwrap_err();
    assert!(
        matches!(error, KernelError::Corrupt(why) if why.contains("differs from its journal fold"))
    );
    assert_eq!(h.db.frontier().unwrap(), changed);
}

#[test]
fn recurring_close_cutoff_keeps_an_invalid_future_month_out_of_the_population() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let cap = capability();
    let mut definition = spec(&h, "close-day-31", "2026-03-31", "2026-05-31");
    definition.month_end = MonthEndPolicy::PreserveDay;
    approved(&mut h, definition, &cap);
    tick_on(&mut h, "2026-04-30");
    let head = h.db.frontier().unwrap();
    assert_eq!(
        close_inputs(&h, &cap, &h.march, head, 1)
            .unwrap()
            .occurrences
            .len(),
        1
    );
    let refused = close_inputs(&h, &cap, &h.april, head, 2).unwrap_err();
    assert_eq!(refused.code, code::STRUCTURE);
    assert!(
        refused
            .detail
            .unwrap()
            .at
            .contains(&("occurrence_index", 1u64.into()))
    );
    assert_eq!(h.db.frontier().unwrap(), head);
}

fn cancel(h: &mut Harness, name: &str) -> RecurringRecorded {
    let ctx = h.ctx();
    let description = h.statement("stop future rent", 93);
    h.runtime
        .block_on(cancel_recurring(
            &mut h.db,
            &ctx,
            &h.book,
            &capability(),
            name,
            description,
        ))
        .unwrap()
        .unwrap()
}

fn cancel_request(
    h: &mut Harness,
    name: &str,
    cap: &Capability,
    description: Erasable<String>,
) -> fa_journal::refusal::Outcome<RecurringRecorded> {
    let ctx = h.ctx();
    h.runtime.block_on(cancel_recurring(
        &mut h.db,
        &ctx,
        &h.book,
        cap,
        name,
        description,
    ))
}

fn lifecycle_key(h: &Harness, name: &str, cancelled: bool) -> Vec<u8> {
    let schedule = recurring_schedule_vid(h.book.book_id, name);
    let domain = if cancelled {
        b"fa:recurring-cancel-key:v1".as_slice()
    } else {
        b"fa:recurring-create-key:v1".as_slice()
    };
    fa_model::domain_digest(domain, &[&schedule.0.to_le_bytes()]).to_vec()
}

#[test]
fn recurring_creation_retries_bind_the_complete_ordered_approval_envelope() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let cap = capability();
    let planned = plan(
        &h,
        spec(&h, "reviewed-rent", "2026-03-31", "2026-04-30"),
        &cap,
    );
    let first = h
        .approve_digest(VId(70), planned.proposal_digest().unwrap())
        .unwrap();
    let second = h
        .approve_digest(VId(71), planned.proposal_digest().unwrap())
        .unwrap();
    let approved = vec![first, second];
    let recorded = create(&mut h, planned.clone(), &cap, approved.clone()).unwrap();
    let head = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    for changed in [vec![], vec![first], vec![second], vec![second, first]] {
        let refused = create(&mut h, planned.clone(), &cap, changed).unwrap_err();
        assert_eq!((refused.code, refused.exit), ("FA-REF-032", exit::CONFLICT));
        assert_eq!(h.db.frontier().unwrap(), head);
        assert_eq!(h.db.vertices().unwrap(), rows);
    }
    let retried = create(&mut h, planned, &cap, approved).unwrap();
    assert!(retried.already_recorded);
    assert_eq!(retried.control_entry, recorded.control_entry);
    assert_eq!(retried.recorded_at, recorded.recorded_at);
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn recurring_cancellation_retries_bind_the_principal_and_reason_but_not_sealing_entropy() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let definition = spec(&h, "cancel-binding", "2026-03-31", "2026-04-30");
    approved(&mut h, definition, &capability());
    let stopped = cancel(&mut h, "cancel-binding");
    let head = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    let another = Capability::embedded(VId(72), &["post", "read", "approve"]).unwrap();
    for (cap, reason) in [
        (
            capability(),
            h.statement("a different cancellation reason", 93),
        ),
        (another, h.statement("stop future rent", 93)),
    ] {
        let refused = cancel_request(&mut h, "cancel-binding", &cap, reason)
            .unwrap()
            .unwrap_err();
        assert_eq!((refused.code, refused.exit), ("FA-REF-032", exit::CONFLICT));
        assert_eq!(h.db.frontier().unwrap(), head);
        assert_eq!(h.db.vertices().unwrap(), rows);
    }
    let resealed = h.statement("stop future rent", 94);
    let retry = cancel_request(&mut h, "cancel-binding", &capability(), resealed)
        .unwrap()
        .unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.control_entry, stopped.control_entry);
    assert_eq!(retry.recorded_at, stopped.recorded_at);
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn recurring_lifecycle_and_batches_reserve_the_same_principal_key_in_both_orders() {
    for cancelled in [false, true] {
        for batch_first in [false, true] {
            let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
            let name = "shared-recurring-key";
            let cap = capability();
            let planned = plan(&h, spec(&h, name, "2026-03-31", "2026-04-30"), &cap);
            let approval = h.approve_transition(planned.proposal_digest().unwrap());
            if cancelled {
                create(&mut h, planned.clone(), &cap, vec![approval]).unwrap();
            }
            let key = lifecycle_key(&h, name, cancelled);
            let member = h.proposal(h.rent_legs(321), b"batch-member", EntryClass::ORIGINAL);
            let batch = h.batch(&key, vec![member]);
            if batch_first {
                h.post_batch(batch).unwrap();
                let head = h.db.frontier().unwrap();
                let rows = h.db.vertices().unwrap();
                let refused = if cancelled {
                    let reason = h.statement("stop future rent", 93);
                    cancel_request(&mut h, name, &cap, reason)
                        .unwrap()
                        .unwrap_err()
                } else {
                    create(&mut h, planned, &cap, vec![approval]).unwrap_err()
                };
                assert_eq!((refused.code, refused.exit), ("FA-REF-032", exit::CONFLICT));
                assert_eq!(h.db.frontier().unwrap(), head);
                assert_eq!(h.db.vertices().unwrap(), rows);
            } else {
                let recorded = if cancelled {
                    cancel(&mut h, name)
                } else {
                    create(&mut h, planned, &cap, vec![approval]).unwrap()
                };
                let claim =
                    h.db.vertex(fa_model::intent_outcome_vid(
                        h.book.book_id,
                        &PRINCIPAL.0.to_le_bytes(),
                        &key,
                    ))
                    .unwrap()
                    .unwrap();
                assert_eq!(claim.created_at, recorded.recorded_at);
                assert_eq!(
                    fa_journal::rows::prop(&claim, property::TARGET_REF),
                    Some(
                        &CanonicalScalar::bytes(
                            recorded.control_entry.vid.0.to_le_bytes().to_vec()
                        )
                        .unwrap()
                    )
                );
                let head = h.db.frontier().unwrap();
                let rows = h.db.vertices().unwrap();
                let refused = h.post_batch(batch).unwrap_err();
                assert_eq!((refused.code, refused.exit), ("FA-REF-032", exit::CONFLICT));
                assert_eq!(h.db.frontier().unwrap(), head);
                assert_eq!(h.db.vertices().unwrap(), rows);
                // The common key is still confined to its original principal.
                let mut other =
                    h.proposal(h.rent_legs(654), b"other-principal", EntryClass::ORIGINAL);
                other.principal_ref = VId(73);
                h.post_batch(h.batch(&key, vec![other])).unwrap();
            }
        }
    }
}

#[test]
fn recurring_lifecycle_refuses_rewritten_restored_and_missing_outcome_records() {
    for cancelled in [false, true] {
        for damage in ["entry", "claim", "deleted claim"] {
            let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
            let name = "retained-recurring";
            let cap = capability();
            let planned = plan(&h, spec(&h, name, "2026-03-31", "2026-04-30"), &cap);
            let approval = h.approve_transition(planned.proposal_digest().unwrap());
            let created = create(&mut h, planned.clone(), &cap, vec![approval]).unwrap();
            let recorded = if cancelled {
                cancel(&mut h, name)
            } else {
                created
            };
            tick_on(&mut h, "2026-03-15");
            let mut history = None;
            assert_eq!(
                sweep_with_history(&mut h, 1, &mut history)
                    .unwrap()
                    .unwrap(),
                None
            );
            let key = lifecycle_key(&h, name, cancelled);
            let target = if damage == "entry" {
                recorded.control_entry.vid
            } else {
                fa_model::intent_outcome_vid(h.book.book_id, &PRINCIPAL.0.to_le_bytes(), &key)
            };
            let original = h.db.vertex(target).unwrap().unwrap();
            let mut write = fgdb::WriteBatch::new(relation::IN_CASE);
            if damage == "deleted claim" {
                write.delete_vertex(target);
                h.write_raw(write);
            } else {
                write.set_vertex_property(
                    target,
                    property::FA_PAYLOAD,
                    Some(CanonicalScalar::Int(0)),
                );
                h.write_raw(write);
                let mut restore = fgdb::WriteBatch::new(relation::IN_CASE);
                for (key, value) in fa_journal::rows::scalar_props(&original.props).unwrap() {
                    restore.set_vertex_property(target, key, Some(value));
                }
                h.write_raw(restore);
                let restored = h.db.vertex(target).unwrap().unwrap();
                assert_eq!(restored.props, original.props);
                assert!(restored.created_at > original.created_at);
            }
            let head = h.db.frontier().unwrap();
            let rows = h.db.vertices().unwrap();
            assert!(
                !verify_recurring(&h.db, &h.ctx(), &h.book)
                    .unwrap()
                    .is_green(),
                "{cancelled}/{damage}"
            );
            let (prefix, historical) =
                recurring_schedules_at(&h.db, &h.ctx(), &h.book, &cap, Some(recorded.recorded_at))
                    .unwrap()
                    .unwrap();
            assert_eq!(prefix, recorded.recorded_at);
            assert_eq!(historical.len(), 1);
            assert_eq!(historical[0].name, name);
            assert_eq!(
                historical[0].cancelled_at,
                cancelled.then_some(recorded.recorded_at),
                "{cancelled}/{damage}"
            );
            let retry = if cancelled {
                let reason = h.statement("stop future rent", 93);
                cancel_request(&mut h, name, &cap, reason)
            } else {
                let ctx = h.ctx();
                h.runtime.block_on(create_recurring(
                    &mut h.db,
                    &ctx,
                    &h.book,
                    &cap,
                    planned,
                    vec![approval],
                ))
            };
            assert!(!matches!(retry, Ok(Ok(_))), "{cancelled}/{damage}");
            // Cached discovery cannot hide an altered common claim.
            let carried = sweep_with_history(&mut h, 1, &mut history).unwrap_err();
            let literal = sweep_with_history(&mut h, 1, &mut None).unwrap_err();
            assert_eq!(carried.to_string(), literal.to_string());
            assert!(history.is_none());
            assert_eq!(h.db.frontier().unwrap(), head);
            assert_eq!(h.db.vertices().unwrap(), rows);
        }
    }
}

/// Reproduce the original dedicated writer, publishing no common claim in
/// the first place. Deleting a modern claim would not be historical evidence.
fn write_legacy_recurring(
    h: &mut Harness,
    planned: &RecurringPlan,
    approval: fa_model::ApprovalRef,
    cancelled: bool,
) -> (EntryRef, Option<EntryRef>) {
    let encoded = planned.encode().unwrap();
    let mut reader = fa_model::Reader::new(&encoded);
    assert_eq!(
        reader.fixed::<13>("plan magic").unwrap(),
        *b"FA-RECURRING\0"
    );
    assert_eq!(reader.u16("plan version").unwrap(), 1);
    let template = fa_model::Entry::decode(reader.bytes(65_536, "plan").unwrap()).unwrap();
    reader.finish().unwrap();
    let creation = template.proposal.seal(vec![approval], None).unwrap();
    let proposal = &creation.proposal;
    let evid = entry_vid(
        h.book.book_id,
        &PRINCIPAL.0.to_le_bytes(),
        &proposal.idempotency_key,
    );
    let schedule = recurring_schedule_vid(h.book.book_id, &planned.spec().name);
    let blob = |bytes: Vec<u8>| CanonicalScalar::bytes(bytes).unwrap();
    let mut props = vec![
        (property::FA_PAYLOAD, blob(planned.encode().unwrap())),
        (
            property::FA_DIGEST,
            blob(planned.proposal_digest().unwrap().to_vec()),
        ),
        (property::BOOK_ID, blob(h.book.book_id.0.to_vec())),
        (
            property::CODE,
            CanonicalScalar::ucs_basic_text(&planned.spec().name).unwrap(),
        ),
        (property::TARGET_REF, blob(evid.0.to_le_bytes().to_vec())),
        (property::STATE, CanonicalScalar::Int(1)),
        (property::ORDINAL, CanonicalScalar::Int(0)),
    ];
    props.sort_by_key(|(key, _)| key.0);
    let mut stage = fgdb::WriteBatch::new(relation::IN_CASE);
    stage.create_vertex(
        evid,
        vec![fa_model::symbols::label::ENTRY],
        fa_model::entry_mirrors(&creation).unwrap(),
    );
    stage.create_vertex(
        schedule,
        vec![fa_model::symbols::label::RECURRING_SCHEDULE],
        props,
    );
    stage.add_edge(
        edge_id(relation::IN_CASE, evid, schedule),
        evid,
        schedule,
        vec![],
    );
    h.write_raw(stage);
    let creation_ref = creation.entry_ref(evid);
    if !cancelled {
        return (creation_ref, None);
    }
    let mut proposal = creation.proposal;
    proposal.idempotency_key = lifecycle_key(h, &planned.spec().name, true);
    proposal.description = h.statement("stop future rent", 93);
    proposal.extensions.clear();
    proposal.control = Some(ControlPayload::ScheduleCancelled {
        schedule_ref: schedule,
        cause_ref: evid,
    });
    let cancelled = proposal.seal(Vec::new(), None).unwrap();
    let digest =
        fa_model::domain_digest(b"fa:vid:recurring-cancel:v1", &[&schedule.0.to_le_bytes()]);
    let cancel_vid = VId(u128::from_le_bytes(digest[..16].try_into().unwrap()));
    let mut stage = fgdb::WriteBatch::new(relation::IN_CASE);
    stage.create_vertex(
        cancel_vid,
        vec![fa_model::symbols::label::ENTRY],
        fa_model::entry_mirrors(&cancelled).unwrap(),
    );
    stage.set_vertex_property(schedule, property::STATE, Some(CanonicalScalar::Int(2)));
    stage.add_edge(
        edge_id(relation::IN_CASE, cancel_vid, schedule),
        cancel_vid,
        schedule,
        vec![],
    );
    h.write_raw(stage);
    (creation_ref, Some(cancelled.entry_ref(cancel_vid)))
}

#[test]
fn original_legacy_recurring_controls_remain_readable_and_retryable_after_durable_reopen() {
    for cancelled in [false, true] {
        let mut h = harness_configured_coverage(Vec::new(), Some(TimeZonePolicy::Utc), None, false);
        let cap = capability();
        let name = "legacy-recurring";
        let planned = plan(&h, spec(&h, name, "2026-03-31", "2026-04-30"), &cap);
        let approval = h.historical_approval(APPROVER, planned.proposal_digest().unwrap());
        let (creation, cancellation) =
            write_legacy_recurring(&mut h, &planned, approval, cancelled);
        let ctx = h.ctx();
        let (vfs, keys) = h.legacy_storage.clone().unwrap();
        let empty = h
            .runtime
            .block_on(Database::open_memory(&ctx.commit(), keys.clone()))
            .unwrap();
        drop(std::mem::replace(&mut h.db, empty));
        h.db = h
            .runtime
            .block_on(Database::open_with_vfs(
                &ctx.commit(),
                vfs.clone(),
                vfs.database_dir(),
                keys,
            ))
            .unwrap();
        assert!(matches!(
            h.db.delta_since(fgdb_types::CommitSeq(0)),
            Err(fgdb::ReadError::DeltaCursorRetired { .. })
        ));
        let head = h.db.frontier().unwrap();
        let rows = h.db.vertices().unwrap();
        // Read-only verification must work before any writer hydrates history.
        let read = recurring_schedules(&h.db, &ctx, &h.book, &cap)
            .unwrap()
            .unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].cancelled_at.is_some(), cancelled);
        assert!(verify_recurring(&h.db, &ctx, &h.book).unwrap().is_green());
        let retry = create(&mut h, planned, &cap, vec![approval]).unwrap();
        assert!(retry.already_recorded);
        assert_eq!(retry.control_entry, creation);
        if let Some(cancellation) = cancellation {
            let retry = cancel(&mut h, name);
            assert!(retry.already_recorded);
            assert_eq!(retry.control_entry, cancellation);
        }
        assert_eq!(h.db.frontier().unwrap(), head);
        assert_eq!(h.db.vertices().unwrap(), rows);
        for is_cancel in [false, true] {
            let key = lifecycle_key(&h, name, is_cancel);
            assert!(
                h.db.vertex(fa_model::intent_outcome_vid(
                    h.book.book_id,
                    &PRINCIPAL.0.to_le_bytes(),
                    &key,
                ))
                .unwrap()
                .is_none()
            );
        }
    }
}

#[test]
fn monthly_rent_mints_twelve_exact_occurrences_with_bounded_restart_and_no_duplicates() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    for period in h.book.calendar.periods_for_year(2026).unwrap() {
        if period.kind == PeriodKind::Normal && h.period_state(&period.code) == PeriodState::Future
        {
            h.transition(
                &period.code,
                PeriodTransition::Open,
                format!("open-{}", period.code).as_bytes(),
            )
            .unwrap();
        }
    }
    let definition = spec(&h, "monthly-rent", "2026-01-31", "2026-12-31");
    let created = approved(&mut h, definition, &capability());
    tick_on(&mut h, "2026-12-31");
    let mut posted = Vec::new();
    while let Some(batch) = sweep(&mut h, 2) {
        assert!(batch.blocked.is_empty(), "{:?}", batch.blocked);
        assert!(batch.posted.len() <= 2);
        let more = batch.more;
        posted.extend(batch.posted);
        if !more {
            break;
        }
    }
    let expected = [
        "2026-01-31",
        "2026-02-28",
        "2026-03-31",
        "2026-04-30",
        "2026-05-31",
        "2026-06-30",
        "2026-07-31",
        "2026-08-31",
        "2026-09-30",
        "2026-10-31",
        "2026-11-30",
        "2026-12-31",
    ];
    assert_eq!(posted.len(), expected.len());
    for (index, (entry_ref, date)) in posted.iter().zip(expected).enumerate() {
        assert_eq!(
            entry_ref.vid,
            recurring_occurrence_vid(created.schedule, index as u64)
        );
        let (entry, _) = read_entry(&h.db, entry_ref.vid).unwrap().unwrap();
        assert_eq!(entry.proposal.effective_date.render(), date);
        assert_eq!(entry.proposal.legs, h.rent_legs(12_345));
        assert_eq!(entry.proposal.principal_ref, PRINCIPAL);
        // Every month counts the schedule's row on; the evidence of each entry
        // still names the commit that recorded the schedule.
        let closure = fa_journal::explain_entry_evidence(&h.db, &h.book, entry_ref.vid)
            .unwrap()
            .unwrap()
            .closure;
        let schedule = closure
            .members
            .iter()
            .find(|member| member.vid == Some(created.schedule))
            .expect("the schedule is the entry's origin");
        assert_eq!(schedule.recorded_at, Some(created.recorded_at), "{date}");
        assert_eq!(closure.original_digest, closure.digest, "{date}");
    }
    let before_retry = h.db.frontier().unwrap();
    assert_eq!(sweep(&mut h, 2), None);
    assert_eq!(h.db.frontier().unwrap(), before_retry);
    let view = recurring_schedules(&h.db, &h.ctx(), &h.book, &capability())
        .unwrap()
        .unwrap();
    assert_eq!(view.len(), 1);
    assert_eq!(view[0].next_index, 12);
    assert_eq!(view[0].next_date, None);
    assert!(
        verify_recurring(&h.db, &h.ctx(), &h.book)
            .unwrap()
            .is_green()
    );
}

#[test]
fn recurring_creation_requires_an_independent_approval_and_binds_all_effects() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let planned = plan(
        &h,
        spec(&h, "rent", "2026-03-15", "2026-03-15"),
        &capability(),
    );
    let head = h.db.frontier().unwrap();
    assert!(create(&mut h, planned.clone(), &capability(), vec![]).is_err());
    assert_eq!(h.db.frontier().unwrap(), head);
    let self_approval = h
        .approve_digest(PRINCIPAL, planned.proposal_digest().unwrap())
        .unwrap();
    let head = h.db.frontier().unwrap();
    assert!(create(&mut h, planned.clone(), &capability(), vec![self_approval]).is_err());
    assert_eq!(h.db.frontier().unwrap(), head);
    let approval = h.approve_transition(planned.proposal_digest().unwrap());
    let mut changed = planned.spec().clone();
    changed.template.legs = h.rent_legs(50_000);
    changed.template.unit_totals = EntryPayload::fold_unit_totals(&changed.template.legs).unwrap();
    let changed = plan(&h, changed, &capability());
    let head = h.db.frontier().unwrap();
    assert!(create(&mut h, changed, &capability(), vec![approval]).is_err());
    assert_eq!(h.db.frontier().unwrap(), head);
    let encoded = planned.encode().unwrap();
    assert_eq!(RecurringPlan::decode(&encoded).unwrap(), planned);
    let recorded = create(&mut h, planned.clone(), &capability(), vec![approval]).unwrap();
    assert!(!recorded.already_recorded);
    assert!(
        create(&mut h, planned, &capability(), vec![approval])
            .unwrap()
            .already_recorded
    );
    let agent = Capability::new(PRINCIPAL, Profile::Agent, &[Op::Post, Op::Read], VId(1)).unwrap();
    assert!(
        plan_recurring(
            &h.db,
            &h.ctx(),
            &h.book,
            &agent,
            spec(&h, "agent-rent", "2026-03-15", "2026-03-15")
        )
        .unwrap()
        .is_err()
    );
}

#[test]
fn cancellation_stops_unminted_backlog_and_is_a_journaled_idempotent_lineage() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    h.transition(&h.april.clone(), PeriodTransition::Open, b"recurring-april")
        .unwrap();
    let definition = spec(&h, "rent", "2026-03-31", "2026-04-30");
    let created = approved(&mut h, definition, &capability());
    tick_on(&mut h, "2026-04-30");
    let first = sweep(&mut h, 1).unwrap();
    assert_eq!(first.posted.len(), 1);
    assert!(first.more);
    let stopped = cancel(&mut h, "rent");
    assert!(!stopped.already_recorded);
    let (entry, _) = read_entry(&h.db, stopped.control_entry.vid)
        .unwrap()
        .unwrap();
    assert_eq!(
        entry.proposal.control,
        Some(ControlPayload::ScheduleCancelled {
            schedule_ref: created.schedule,
            cause_ref: created.control_entry.vid
        })
    );
    let head = h.db.frontier().unwrap();
    assert!(cancel(&mut h, "rent").already_recorded);
    assert_eq!(sweep(&mut h, 1), None);
    assert_eq!(h.db.frontier().unwrap(), head);
    let view = recurring_schedules(&h.db, &h.ctx(), &h.book, &capability())
        .unwrap()
        .unwrap();
    assert_eq!(view[0].next_index, 1);
    assert!(view[0].cancelled_at.is_some());
    assert!(
        verify_recurring(&h.db, &h.ctx(), &h.book)
            .unwrap()
            .is_green()
    );
    assert!(verify_schedules(&h.db, &h.book).unwrap().is_green());
}

/// fa-r8zg.32: a schedule cannot name the rate of a day to come, so every
/// occurrence in foreign money would be refused. The schedule is. One that an
/// older book already holds is still answered, and it stops nothing but
/// itself.
#[test]
fn a_recurring_entry_in_foreign_money_is_refused_when_it_is_planned() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let euro = h.book.units.lookup("EUR").unwrap();
    let accounts = [("6088", 5), ("1288", 1)].map(|(code, account_type)| AccountSpec {
        code: code.into(),
        name: code.into(),
        account_type,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(euro),
        parent_code: None,
        limit: None,
    });
    let (ctx, day) = (h.ctx(), h.day());
    let description = h.statement("Euro accounts", 94);
    h.runtime
        .block_on(install_chart(
            &mut h.db,
            &ctx,
            &h.book,
            &accounts,
            PRINCIPAL,
            day,
            b"recurring-euro-chart",
            description,
            &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
        ))
        .unwrap()
        .unwrap();
    let mut rent = spec(&h, "euro-rent", "2026-03-20", "2026-03-20");
    for (leg, account) in rent.template.legs.iter_mut().zip(&accounts) {
        leg.account_ref = account_vid(h.book.book_id, &account.code);
        leg.amount.unit = euro;
    }
    rent.template.unit_totals = EntryPayload::fold_unit_totals(&rent.template.legs).unwrap();

    let cap = capability();
    let head = h.db.frontier().unwrap();
    let refused = plan_recurring(&h.db, &h.ctx(), &h.book, &cap, rent.clone())
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.exit),
        (code::FOREIGN_UNVALUED, exit::REFUSAL),
        "{refused}"
    );
    for word in ["leg 0", "EUR", "USD", "a recurring entry"] {
        assert!(refused.message.contains(word), "{refused}");
    }
    assert!(
        refused.fix.contains("`fa post --intent <entry.json>`"),
        "{refused}"
    );

    // The same schedule as an older kernel planned it. Nothing new starts from
    // the old plan either, approved or not.
    let mut older = h.book.clone();
    older.units = foreign_money::as_quantities(&h.book.units, h.usd);
    let planned = plan_recurring(&h.db, &h.ctx(), &older, &cap, rent)
        .unwrap()
        .unwrap();
    assert_eq!(h.db.frontier().unwrap(), head, "a plan records nothing");
    let approval = h.approve_transition(planned.proposal_digest().unwrap());
    let refused = create(&mut h, planned.clone(), &cap, vec![approval]).unwrap_err();
    assert_eq!(refused.code, code::FOREIGN_UNVALUED, "{refused}");

    // Recorded by the older kernel, it is answered when it is asked for again.
    let recorded = h
        .runtime
        .block_on(create_recurring(
            &mut h.db,
            &ctx,
            &older,
            &cap,
            planned.clone(),
            vec![approval],
        ))
        .unwrap()
        .unwrap();
    let again = create(&mut h, planned, &cap, vec![approval]).unwrap();
    assert!(again.already_recorded);
    assert_eq!(again.control_entry, recorded.control_entry);

    // Whoever looks at the schedules learns before the day that it cannot post
    // and what ends it.
    let end =
        "end the schedule with `fa schedule recurring cancel 'euro-rent' --reason <why>`, then ";
    let waits = |h: &Harness| {
        let rows = recurring_schedules(&h.db, &h.ctx(), &h.book, &cap)
            .unwrap()
            .unwrap();
        let euro = rows
            .into_iter()
            .find(|row| row.name == "euro-rent")
            .unwrap();
        euro.blocked
    };
    let blocked = waits(&h).unwrap();
    assert_eq!(blocked.code, code::FOREIGN_UNVALUED, "{blocked}");
    assert!(blocked.fix.starts_with(end), "{blocked}");

    // Its occurrence waits with the reason; the dollar rent is posted.
    let dollars = spec(&h, "rent", "2026-03-20", "2026-03-20");
    approved(&mut h, dollars, &cap);
    tick_on(&mut h, "2026-03-31");
    let swept = sweep(&mut h, 8).unwrap();
    assert_eq!(swept.posted.len(), 1);
    assert_eq!(swept.blocked.len(), 1);
    assert_eq!(swept.blocked[0].name, "euro-rent");
    assert_eq!(swept.blocked[0].refusal.code, code::FOREIGN_UNVALUED);
    assert!(swept.blocked[0].refusal.fix.starts_with(end));

    // Once it is ended, it blocks nothing.
    cancel(&mut h, "euro-rent");
    assert_eq!(waits(&h), None);
}

#[test]
fn closed_due_schedule_remains_blocked_without_starving_an_open_schedule() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    h.transition(&h.april.clone(), PeriodTransition::Open, b"recurring-april")
        .unwrap();
    let open_name = "open-rent";
    let open_id = recurring_schedule_vid(h.book.book_id, open_name);
    let blocked_name = (0..1000)
        .map(|n| format!("closed-rent-{n}"))
        .find(|n| recurring_schedule_vid(h.book.book_id, n) < open_id)
        .unwrap();
    let blocked = spec(&h, &blocked_name, "2026-03-15", "2026-03-15");
    approved(&mut h, blocked, &capability());
    let open = spec(&h, open_name, "2026-04-15", "2026-04-15");
    approved(&mut h, open, &capability());
    h.transition(
        &h.march.clone(),
        PeriodTransition::SoftClose,
        b"recurring-soft-close",
    )
    .unwrap();
    h.transition(
        &h.march.clone(),
        PeriodTransition::Close,
        b"recurring-close",
    )
    .unwrap();
    tick_on(&mut h, "2026-04-30");
    let result = sweep(&mut h, 1).unwrap();
    assert_eq!(result.posted.len(), 1);
    assert_eq!(result.blocked.len(), 1);
    assert_eq!(result.blocked[0].name, blocked_name);
    assert!(!result.more);
    let head = h.db.frontier().unwrap();
    let retry = sweep(&mut h, 1).unwrap();
    assert!(retry.posted.is_empty());
    assert_eq!(retry.blocked.len(), 1);
    assert!(!retry.more);
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn full_sweep_reports_one_blocked_occurrence_while_draining_multiple_batches() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let month_end = "month-end-rent";
    let open = "open-rent";
    let first_open = [month_end, open]
        .map(|name| recurring_schedule_vid(h.book.book_id, name))
        .into_iter()
        .min()
        .unwrap();
    let future = (0..1000)
        .map(|n| format!("future-rent-{n}"))
        .find(|name| recurring_schedule_vid(h.book.book_id, name) < first_open)
        .unwrap();
    let future_spec = spec(&h, &future, "2026-04-15", "2026-04-15");
    approved(&mut h, future_spec, &capability());
    let open_spec = spec(&h, open, "2026-03-15", "2026-03-15");
    approved(&mut h, open_spec, &capability());
    let mut end_spec = spec(&h, month_end, "2026-03-31", "2026-04-30");
    end_spec.month_end = MonthEndPolicy::PreserveDay;
    approved(&mut h, end_spec, &capability());
    tick_on(&mut h, "2026-04-30");

    let first = full_sweep(&mut h, 1);
    assert_eq!(first.recurring.len(), 2);
    assert!(first.recurring.iter().all(|batch| batch.posted.len() == 1));
    assert_ne!(first.recurring[0].posted, first.recurring[1].posted);
    let blocked: Vec<_> = first
        .recurring
        .iter()
        .flat_map(|batch| &batch.blocked)
        .collect();
    assert_eq!(blocked.len(), 2, "{blocked:?}");
    assert_eq!(blocked[0].name, future);
    assert_eq!(blocked[0].index, 0);
    assert_eq!(blocked[0].date, Some(DateDay::parse("2026-04-15").unwrap()));
    assert!(blocked[0].refusal.cite.contains("Future"));
    assert_eq!(blocked[1].name, month_end);
    assert_eq!(blocked[1].index, 1);
    assert_eq!(blocked[1].date, None);
    assert_eq!(blocked[1].refusal.code, code::STRUCTURE);

    let head = h.db.frontier().unwrap();
    let retry = full_sweep(&mut h, 1);
    let [batch] = retry.recurring.as_slice() else {
        panic!("expected only the retried blockers: {retry:?}");
    };
    assert!(batch.posted.is_empty());
    assert_eq!(batch.blocked.iter().collect::<Vec<_>>(), blocked);
    assert_eq!(h.db.frontier().unwrap(), head);

    h.transition(
        &h.april.clone(),
        PeriodTransition::Open,
        b"open-future-rent",
    )
    .unwrap();
    let unblocked = full_sweep(&mut h, 1);
    let [batch] = unblocked.recurring.as_slice() else {
        panic!("expected one scheduled post after opening April: {unblocked:?}");
    };
    assert_eq!(batch.posted.len(), 1);
    assert_eq!(batch.blocked, [(*blocked[1]).clone()]);
    assert!(
        verify_recurring(&h.db, &h.ctx(), &h.book)
            .unwrap()
            .is_green()
    );
}

#[test]
fn full_sweep_retries_a_recurring_occurrence_after_an_independent_post_restores_capacity() {
    let mut h = harness_configured(
        Vec::new(),
        Some(TimeZonePolicy::Utc),
        Some(BalanceLimit {
            lower: Some(0),
            upper: None,
            scope: LimitScope::Lifetime,
        }),
    );
    let mut names = ["capacity-a", "capacity-b", "capacity-c"];
    names.sort_by_key(|name| recurring_schedule_vid(h.book.book_id, name));
    let [spend, fund, later] = names;
    let day = "2026-03-15";
    let spending = spec(&h, spend, day, day);
    approved(&mut h, spending, &capability());
    for name in [fund, later] {
        let mut funding = spec(&h, name, day, day);
        for leg in &mut funding.template.legs {
            leg.side = leg.side.flipped();
        }
        approved(&mut h, funding, &capability());
    }
    tick_on(&mut h, day);

    let swept = full_sweep(&mut h, 1);
    let posted: Vec<_> = swept
        .recurring
        .iter()
        .flat_map(|batch| &batch.posted)
        .map(|entry| entry.vid)
        .collect();
    assert_eq!(
        posted,
        [fund, spend, later].map(|name| {
            recurring_occurrence_vid(recurring_schedule_vid(h.book.book_id, name), 0)
        })
    );
    assert!(swept.recurring.iter().all(|batch| batch.blocked.is_empty()));
    assert!(full_sweep(&mut h, 1).recurring.is_empty());
}

fn schedules_at_a_cash_limit(upper: bool) -> (Harness, VId, VId) {
    let mut h = harness_configured(
        Vec::new(),
        Some(TimeZonePolicy::Utc),
        Some(BalanceLimit {
            lower: (!upper).then_some(0),
            upper: upper.then_some(0),
            scope: LimitScope::Lifetime,
        }),
    );
    let mut names = ["limited-first", "limited-second"];
    names.sort_by_key(|name| recurring_schedule_vid(h.book.book_id, name));
    let [blocked, frees_capacity] = names;
    let day = "2026-03-15";
    for (name, inflow) in [(blocked, upper), (frees_capacity, !upper)] {
        let mut definition = spec(&h, name, day, day);
        if inflow {
            for leg in &mut definition.template.legs {
                leg.side = leg.side.flipped();
            }
        }
        approved(&mut h, definition, &capability());
    }
    tick_on(&mut h, day);
    let occurrence =
        |name| recurring_occurrence_vid(recurring_schedule_vid(h.book.book_id, name), 0);
    let (blocked, frees_capacity) = (occurrence(blocked), occurrence(frees_capacity));
    (h, blocked, frees_capacity)
}

#[test]
fn full_sweep_retries_after_the_last_scheduled_post_restores_capacity() {
    for (upper, max_batch) in [(false, 1), (false, 16), (true, 1), (true, 16)] {
        let (mut h, previously_blocked, restored_capacity) = schedules_at_a_cash_limit(upper);
        let swept = full_sweep(&mut h, max_batch);
        let posted: Vec<_> = swept
            .recurring
            .iter()
            .flat_map(|batch| &batch.posted)
            .map(|entry| entry.vid)
            .collect();
        assert_eq!(posted, [restored_capacity, previously_blocked]);
        assert!(swept.recurring.iter().all(|batch| batch.blocked.is_empty()));
        assert!(
            swept
                .recurring
                .iter()
                .all(|batch| batch.posted.len() <= max_batch)
        );
        let head = h.db.frontier().unwrap();
        assert!(full_sweep(&mut h, max_batch).recurring.is_empty());
        assert_eq!(h.db.frontier().unwrap(), head);
    }
}

#[test]
fn full_sweep_keeps_progress_when_the_executor_expires_before_a_capacity_retry() {
    let (mut h, previously_blocked, restored_capacity) = schedules_at_a_cash_limit(false);
    let head = h.db.frontier().unwrap();
    let system = fa_journal::rows::system_principal(h.book.book_id);
    let cap = Capability::new(system, Profile::System, &[Op::Post], system)
        .unwrap()
        .expiring_at(CommitSeq(head.0 + 1));
    let swept = full_sweep_as(&mut h, cap, 16);
    let [batch] = swept.recurring.as_slice() else {
        panic!("expected the one authorized batch: {swept:?}");
    };
    assert_eq!(batch.posted[0].vid, restored_capacity);
    assert_eq!(batch.posted.len(), 1);
    assert_eq!(batch.blocked.len(), 1);
    assert_eq!(batch.blocked[0].refusal.code, code::AVAILABILITY_LOWER);
    assert_eq!(h.db.frontier().unwrap(), CommitSeq(head.0 + 1));
    assert_eq!(
        swept.stopped.unwrap().code,
        fa_policy::denial::code::EXPIRED
    );

    let resumed = full_sweep(&mut h, 16);
    assert!(resumed.stopped.is_none());
    let [batch] = resumed.recurring.as_slice() else {
        panic!("expected the settled occurrence on retry: {resumed:?}");
    };
    assert_eq!(batch.posted[0].vid, previously_blocked);
    assert_eq!(batch.posted.len(), 1);
    assert!(batch.blocked.is_empty());
}

#[test]
fn full_sweep_preserves_recurring_batches_at_executor_expiry() {
    for max_batch in [1, 16] {
        let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
        let creator = capability();
        let mut schedules = ["rent-a", "rent-b"].map(|name| {
            let definition = spec(&h, name, "2026-03-15", "2026-03-15");
            approved(&mut h, definition, &creator);
            recurring_schedule_vid(h.book.book_id, name)
        });
        schedules.sort_unstable();
        let [first, second] = schedules.map(|id| recurring_occurrence_vid(id, 0));
        tick_on(&mut h, "2026-03-31");
        let head = h.db.frontier().unwrap();
        let stop_at = CommitSeq(head.0 + 1);
        let system = fa_journal::rows::system_principal(h.book.book_id);
        let executor = Capability::new(system, Profile::System, &[Op::Post], system)
            .unwrap()
            .expiring_at(stop_at);
        let swept = full_sweep_as(&mut h, executor, max_batch);
        let [batch] = swept.recurring.as_slice() else {
            panic!("expected one recurring batch: {swept:?}");
        };
        assert!(batch.more);
        assert!(batch.blocked.is_empty());
        assert_eq!(batch.posted.len(), 1);
        assert_eq!(batch.posted[0].vid, first);
        assert_eq!(h.db.frontier().unwrap(), stop_at);
        assert!(h.db.vertex(second).unwrap().is_none());
        assert_eq!(
            swept.stopped.unwrap().code,
            fa_policy::denial::code::EXPIRED
        );

        let resumed = full_sweep(&mut h, max_batch);
        assert!(resumed.stopped.is_none());
        let [batch] = resumed.recurring.as_slice() else {
            panic!("expected one remaining recurring batch: {resumed:?}");
        };
        assert!(!batch.more);
        assert!(batch.blocked.is_empty());
        assert_eq!(batch.posted.len(), 1);
        assert_eq!(batch.posted[0].vid, second);
        assert_eq!(h.db.frontier().unwrap(), CommitSeq(stop_at.0 + 1));
        assert!(full_sweep(&mut h, max_batch).recurring.is_empty());
    }
}

#[test]
fn current_creator_revocation_stops_approved_effects_and_public_post_cannot_forge_occurrences() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let cap = capability();
    let definition = spec(&h, "rent", "2026-03-15", "2026-03-15");
    approved(&mut h, definition, &cap);
    tick_on(&mut h, "2026-03-31");
    let posted = sweep(&mut h, 1).unwrap().posted[0];
    let (entry, _) = read_entry(&h.db, posted.vid).unwrap().unwrap();
    let head = h.db.frontier().unwrap();
    assert!(
        h.post(h.request(entry.proposal, &["post", "read"]))
            .is_err()
    );
    assert_eq!(h.db.frontier().unwrap(), head);
    let mut fake_control = h.proposal(h.rent_legs(12_345), b"fake-schedule", EntryClass::ORIGINAL);
    fake_control.schema_minor = fa_model::entry::SCHEMA_MINOR;
    fake_control.extensions = vec![(fa_model::entry::RECURRING_SCHEDULE_EXTENSION, vec![1])];
    assert!(h.post(h.request(fake_control, &["post", "read"])).is_err());
    assert_eq!(h.db.frontier().unwrap(), head);
    let second = spec(&h, "revoked-rent", "2026-03-15", "2026-03-15");
    approved(&mut h, second, &cap);
    h.revoke(&cap, 99);
    let head = h.db.frontier().unwrap();
    let blocked = sweep(&mut h, 1).unwrap();
    assert!(blocked.posted.is_empty());
    assert_eq!(blocked.blocked.len(), 1);
    assert!(blocked.blocked[0].refusal.message.contains("revoked"));
    assert_eq!(
        blocked.blocked[0].date,
        Some(DateDay::parse("2026-03-15").unwrap())
    );
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn preserve_day_refuses_a_short_month_without_skipping_its_occurrence_index() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    for period in h.book.calendar.periods_for_year(2026).unwrap() {
        if period.kind == PeriodKind::Normal && h.period_state(&period.code) == PeriodState::Future
        {
            h.transition(
                &period.code,
                PeriodTransition::Open,
                format!("preserve-{}", period.code).as_bytes(),
            )
            .unwrap();
        }
    }
    let mut definition = spec(&h, "day-31", "2026-01-31", "2026-03-31");
    definition.month_end = MonthEndPolicy::PreserveDay;
    approved(&mut h, definition, &capability());
    tick_on(&mut h, "2026-03-31");
    let batch = sweep(&mut h, 10).unwrap();
    assert_eq!(batch.posted.len(), 1);
    assert_eq!(batch.blocked.len(), 1);
    assert_eq!(batch.blocked[0].index, 1);
    assert_eq!(batch.blocked[0].date, None);
    let view = recurring_schedules(&h.db, &h.ctx(), &h.book, &capability())
        .unwrap()
        .unwrap();
    assert_eq!(view[0].next_index, 1);
    assert!(view[0].blocked.is_some());
}

#[test]
fn recurring_sweep_only_reports_invalid_cadence_in_reached_months() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let mut definition = spec(&h, "month-end-rent", "2026-03-31", "2026-05-31");
    definition.month_end = MonthEndPolicy::PreserveDay;
    approved(&mut h, definition, &capability());
    let mut history = None;

    tick_on(&mut h, "2026-03-30");
    let before_anchor = h.db.frontier().unwrap();
    assert_eq!(
        sweep_with_history(&mut h, 2, &mut history)
            .unwrap()
            .unwrap(),
        None
    );
    assert_eq!(h.db.frontier().unwrap(), before_anchor);

    tick_on(&mut h, "2026-03-31");
    let before_post = h.db.frontier().unwrap();
    let batch = sweep_with_history(&mut h, 2, &mut history)
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(batch.posted.len(), 1);
    assert!(
        batch.blocked.is_empty(),
        "March sweep reported April: {batch:?}"
    );
    assert!(!batch.more);
    let (entry, _) = read_entry(&h.db, batch.posted[0].vid).unwrap().unwrap();
    assert_eq!(
        entry.proposal.effective_date,
        DateDay::parse("2026-03-31").unwrap()
    );
    let after_post = h.db.frontier().unwrap();
    assert_eq!(after_post.0, before_post.0 + 1);
    assert_eq!(
        sweep_with_history(&mut h, 2, &mut history)
            .unwrap()
            .unwrap(),
        None
    );
    assert_eq!(h.db.frontier().unwrap(), after_post);

    tick_on(&mut h, "2026-04-30");
    let before_refusal = h.db.frontier().unwrap();
    let batch = sweep_with_history(&mut h, 2, &mut history)
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(batch.posted.is_empty());
    assert!(!batch.more);
    let [blocked] = batch.blocked.as_slice() else {
        panic!("expected the one invalid April occurrence: {batch:?}");
    };
    assert_eq!(blocked.name, "month-end-rent");
    assert_eq!(blocked.index, 1);
    assert_eq!(blocked.refusal.code, code::STRUCTURE);
    assert_eq!(h.db.frontier().unwrap(), before_refusal);
}

#[test]
fn completed_finite_schedule_does_not_evaluate_an_invalid_or_unrepresentable_later_month() {
    for (anchor, interval) in [("2026-03-31", 1), ("2026-03-15", u32::MAX)] {
        let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
        let mut definition = spec(&h, "bounded-rent", anchor, anchor);
        definition.month_end = MonthEndPolicy::PreserveDay;
        definition.every_months = interval;
        approved(&mut h, definition, &capability());
        tick_on(&mut h, "2026-03-31");
        let batch = sweep(&mut h, 2).unwrap();
        assert_eq!(batch.posted.len(), 1);
        assert!(batch.blocked.is_empty(), "{:?}", batch.blocked);
        assert!(!batch.more);
        assert_eq!(sweep(&mut h, 2), None);
        let view = recurring_schedules(&h.db, &h.ctx(), &h.book, &capability())
            .unwrap()
            .unwrap();
        assert_eq!(view[0].next_index, 1);
        assert_eq!(view[0].next_date, None);
        assert_eq!(view[0].blocked, None);
    }
}

#[test]
fn recurring_history_carries_ordinary_posts_and_ticks_without_scanning_the_prior_book() {
    let mut tail_work = Vec::new();
    for prior_posts in [1, 33] {
        let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
        for index in 0..prior_posts {
            let proposal = h.proposal(
                h.rent_legs(100),
                format!("prior-{index}").as_bytes(),
                EntryClass::ORIGINAL,
            );
            h.post(h.request(proposal, &["post"])).unwrap();
        }
        tick_on(&mut h, "2026-03-15");
        let mut history = None;
        assert_eq!(
            sweep_with_history(&mut h, 1, &mut history)
                .unwrap()
                .unwrap(),
            None
        );
        let cold = history.as_ref().unwrap().read_work();
        assert_eq!(cold.snapshot_scans, 1);
        assert!(cold.entries_decoded >= prior_posts);
        let head = h.db.frontier().unwrap();
        assert_eq!(
            sweep_with_history(&mut h, 1, &mut history)
                .unwrap()
                .unwrap(),
            None
        );
        assert_eq!(
            history.as_ref().unwrap().read_work(),
            RecurringReadWork::default()
        );
        assert_eq!(history.as_ref().unwrap().verified_at(), head);
        let proposal = h.proposal(h.rent_legs(200), b"new-ordinary", EntryClass::ORIGINAL);
        h.post(h.request(proposal, &["post"])).unwrap();
        tick_on(&mut h, "2026-03-16");
        let head = h.db.frontier().unwrap();
        assert_eq!(
            sweep_with_history(&mut h, 1, &mut history)
                .unwrap()
                .unwrap(),
            None
        );
        assert_eq!(h.db.frontier().unwrap(), head);
        assert_eq!(history.as_ref().unwrap().verified_at(), head);
        let carried = history.as_ref().unwrap().read_work();
        assert_eq!((carried.snapshot_scans, carried.snapshot_rows), (0, 0));
        assert_eq!(carried.entries_decoded, 2);
        assert!(carried.delta_rows > 0);
        tail_work.push(carried);
        // Dropping process state requires a fresh authoritative reconstruction.
        history = None;
        assert_eq!(
            sweep_with_history(&mut h, 1, &mut history)
                .unwrap()
                .unwrap(),
            None
        );
        assert_eq!(history.as_ref().unwrap().read_work().snapshot_scans, 1);
    }
    assert_eq!(
        tail_work[0], tail_work[1],
        "the same tail is independent of prior book size"
    );
}

#[test]
fn recurring_history_refolds_creation_occurrence_and_cancellation() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    h.transition(
        &h.april.clone(),
        PeriodTransition::Open,
        b"recurring-history-april",
    )
    .unwrap();
    tick_on(&mut h, "2026-03-14");
    let mut history = None;
    assert_eq!(
        sweep_with_history(&mut h, 1, &mut history)
            .unwrap()
            .unwrap(),
        None
    );
    let definition = spec(&h, "cached-rent", "2026-03-15", "2026-04-15");
    let created = approved(&mut h, definition, &capability());
    tick_on(&mut h, "2026-03-15");
    let due = sweep_with_history(&mut h, 1, &mut history)
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(due.posted.len(), 1);
    assert_eq!(
        due.posted[0].vid,
        recurring_occurrence_vid(created.schedule, 0)
    );
    assert_eq!(history.as_ref().unwrap().read_work().snapshot_scans, 1);
    assert_eq!(
        sweep_with_history(&mut h, 1, &mut history)
            .unwrap()
            .unwrap(),
        None
    );
    assert_eq!(history.as_ref().unwrap().read_work().snapshot_scans, 1);
    // Once the occurrence is verified, another idle cycle carries the prefix.
    assert_eq!(
        sweep_with_history(&mut h, 1, &mut history)
            .unwrap()
            .unwrap(),
        None
    );
    assert_eq!(history.as_ref().unwrap().read_work().snapshot_scans, 0);
    cancel(&mut h, "cached-rent");
    tick_on(&mut h, "2026-04-15");
    let head = h.db.frontier().unwrap();
    assert_eq!(
        sweep_with_history(&mut h, 1, &mut history)
            .unwrap()
            .unwrap(),
        None
    );
    assert_eq!(history.as_ref().unwrap().read_work().snapshot_scans, 1);
    assert_eq!(h.db.frontier().unwrap(), head);
    assert!(
        h.db.vertex(recurring_occurrence_vid(created.schedule, 1))
            .unwrap()
            .is_none()
    );
    assert!(
        verify_recurring(&h.db, &h.ctx(), &h.book)
            .unwrap()
            .is_green()
    );
}

#[test]
fn recurring_history_cannot_carry_authority_past_creator_revocation() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let cap = capability();
    let definition = spec(&h, "revoked-cache", "2026-03-31", "2026-03-31");
    approved(&mut h, definition, &cap);
    tick_on(&mut h, "2026-03-15");
    let mut history = None;
    assert_eq!(
        sweep_with_history(&mut h, 1, &mut history)
            .unwrap()
            .unwrap(),
        None
    );
    h.revoke(&cap, 99);
    tick_on(&mut h, "2026-03-31");
    let head = h.db.frontier().unwrap();
    let batch = sweep_with_history(&mut h, 1, &mut history)
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(batch.posted.is_empty());
    assert_eq!(batch.blocked.len(), 1);
    assert!(batch.blocked[0].refusal.message.contains("revoked"));
    assert_eq!(history.as_ref().unwrap().read_work().snapshot_scans, 0);
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn recurring_history_keeps_the_literal_fold_verdict_after_projection_or_prior_entry_damage() {
    for damage_schedule in [true, false] {
        let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
        let proposal = h.proposal(h.rent_legs(200), b"prior-entry", EntryClass::ORIGINAL);
        let prior = h.post(h.request(proposal, &["post"])).unwrap().entry_ref();
        let definition = spec(&h, "damage-cache", "2026-03-31", "2026-03-31");
        let created = approved(&mut h, definition, &capability());
        tick_on(&mut h, "2026-03-15");
        let mut history = None;
        assert_eq!(
            sweep_with_history(&mut h, 1, &mut history)
                .unwrap()
                .unwrap(),
            None
        );
        let mut damage = fgdb::WriteBatch::new(relation::IN_BOOK);
        if damage_schedule {
            damage.set_vertex_property(
                created.schedule,
                property::ORDINAL,
                Some(CanonicalScalar::Int(1)),
            );
        } else {
            damage.set_vertex_property(
                prior.vid,
                property::FA_PAYLOAD,
                Some(CanonicalScalar::Int(0)),
            );
        }
        h.write_raw(damage);
        let head = h.db.frontier().unwrap();
        let carried_error = sweep_with_history(&mut h, 1, &mut history).unwrap_err();
        let literal_error = sweep_with_history(&mut h, 1, &mut None).unwrap_err();
        assert_eq!(carried_error.to_string(), literal_error.to_string());
        assert!(
            history.is_none(),
            "failed reconstruction cannot leave a reusable prefix"
        );
        assert_eq!(h.db.frontier().unwrap(), head);
    }
}

#[test]
fn recurring_history_from_a_different_native_prefix_is_rebuilt() {
    let mut producer = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let definition = spec(&producer, "first-book", "2026-03-31", "2026-03-31");
    approved(&mut producer, definition, &capability());
    tick_on(&mut producer, "2026-03-15");
    let mut history = None;
    assert_eq!(
        sweep_with_history(&mut producer, 1, &mut history)
            .unwrap()
            .unwrap(),
        None
    );

    // Same book id and same commit count, but a different schedule history.
    let mut consumer = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let definition = spec(&consumer, "second-book", "2026-03-31", "2026-03-31");
    let created = approved(&mut consumer, definition, &capability());
    tick_on(&mut consumer, "2026-03-15");
    assert_eq!(consumer.book.book_id, producer.book.book_id);
    assert_eq!(
        consumer.db.frontier().unwrap(),
        history.as_ref().unwrap().verified_at()
    );
    assert_eq!(
        sweep_with_history(&mut consumer, 1, &mut history)
            .unwrap()
            .unwrap(),
        None
    );
    assert_eq!(history.as_ref().unwrap().read_work().snapshot_scans, 1);
    tick_on(&mut consumer, "2026-03-31");
    let due = sweep_with_history(&mut consumer, 1, &mut history)
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(due.posted.len(), 1);
    assert_eq!(
        due.posted[0].vid,
        recurring_occurrence_vid(created.schedule, 0)
    );
}

/// fa-udh9: a schedule with an occurrence left keeps the accounts of its
/// template posting leaves; cancelled, it posts nothing more.
#[test]
fn an_account_a_live_recurring_schedule_posts_to_cannot_become_a_summary() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let definition = spec(&h, "office-rent", "2026-03-31", "2026-12-31");
    approved(&mut h, definition, &capability());
    let refused = h
        .try_promote("6000", "2026-02-28")
        .expect_err("an occurrence is left");
    assert_eq!(refused.code, code::NOT_A_LEAF, "{refused:?}");
    assert!(
        refused.message.contains("recurring schedule `office-rent`"),
        "{}",
        refused.message
    );
    assert!(
        refused
            .fix
            .contains("fa schedule recurring cancel office-rent --reason <why>"),
        "{}",
        refused.fix
    );
    cancel(&mut h, "office-rent");
    h.try_promote("6000", "2026-02-28")
        .expect("a cancelled schedule posts nothing");
}

fn refused_plan(h: &Harness, definition: RecurringSpec) -> Refusal {
    plan_recurring(&h.db, &h.ctx(), &h.book, &capability(), definition)
        .unwrap()
        .expect_err("the schedule could never post")
}

/// fa-o48x: a schedule is never created stranded. Its first occurrence must
/// meet the posting law for accounts, and an account that already has a
/// close date must close after the schedule's last occurrence.
#[test]
fn a_schedule_naming_an_account_it_can_never_post_to_is_refused() {
    // An account the book does not have.
    let h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let mut definition = spec(&h, "office-rent", "2026-03-31", "2026-12-31");
    definition.template.legs[0].account_ref = fgdb_types::VId(u128::MAX - 7);
    let refused = refused_plan(&h, definition);
    assert_eq!(refused.code, code::UNKNOWN_ACCOUNT, "{refused:?}");

    // A summary account.
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    h.try_promote("6000", "2026-02-28")
        .expect("no schedule posts to rent yet");
    let definition = spec(&h, "office-rent", "2026-03-31", "2026-12-31");
    let refused = refused_plan(&h, definition);
    assert_eq!(refused.code, code::NOT_A_LEAF, "{refused:?}");
    assert!(
        refused.message.contains("a summary account"),
        "{}",
        refused.message
    );

    // An account closed before the first occurrence.
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    h.try_close("6000", "2026-03-20")
        .expect("nothing posts to rent yet");
    let definition = spec(&h, "office-rent", "2026-03-31", "2026-12-31");
    let refused = refused_plan(&h, definition);
    assert_eq!(refused.code, code::NOT_A_LEAF, "{refused:?}");
    assert!(
        refused.message.contains("outside its effective interval"),
        "{}",
        refused.message
    );

    // An account that closes after the first occurrence but before a later
    // one; the same schedule ending before the close is created.
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    h.try_close("6000", "2026-06-15")
        .expect("nothing posts to rent yet");
    let definition = spec(&h, "office-rent", "2026-03-31", "2026-12-31");
    let refused = refused_plan(&h, definition);
    assert_eq!(refused.code, code::NOT_A_LEAF, "{refused:?}");
    assert!(
        refused.message.contains(
            "closes on 2026-06-15; the schedule's occurrence on 2026-06-30 would post on or after the close"
        ),
        "{}",
        refused.message
    );
    assert!(
        refused.fix.contains("end the schedule before 2026-06-15"),
        "{}",
        refused.fix
    );
    let definition = spec(&h, "office-rent", "2026-03-31", "2026-05-31");
    approved(&mut h, definition, &capability());

    // An account the credit leg names that the book does not have.
    let h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let mut definition = spec(&h, "office-rent", "2026-03-31", "2026-12-31");
    definition.template.legs[1].account_ref = fgdb_types::VId(u128::MAX - 7);
    let refused = refused_plan(&h, definition);
    assert_eq!(refused.code, code::UNKNOWN_ACCOUNT, "{refused:?}");

    // An occurrence on the close day is outside the account's interval; a
    // close the day after the schedule's end strands nothing.
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    h.try_close("6000", "2026-05-31")
        .expect("nothing posts to rent yet");
    let definition = spec(&h, "office-rent", "2026-03-31", "2026-05-31");
    let refused = refused_plan(&h, definition);
    assert!(
        refused
            .message
            .contains("closes on 2026-05-31; the schedule's occurrence on 2026-05-31"),
        "{}",
        refused.message
    );
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    h.try_close("6000", "2026-06-01")
        .expect("nothing posts to rent yet");
    let definition = spec(&h, "office-rent", "2026-03-31", "2026-05-31");
    approved(&mut h, definition, &capability());
}

/// fa-o48x: a finished schedule neither holds its account open nor is
/// refused against an account that closes after its end, even when the
/// calendar cannot place a month past that end: April has no 31st, and a
/// cadence of `u32::MAX` months overflows.
#[test]
fn a_finished_schedule_the_calendar_cannot_extend_strands_nothing() {
    for (anchor, interval) in [("2026-03-31", 1), ("2026-03-15", u32::MAX)] {
        let bounded = |h: &Harness| {
            let mut definition = spec(h, "bounded-rent", anchor, anchor);
            definition.month_end = MonthEndPolicy::PreserveDay;
            definition.every_months = interval;
            definition
        };
        let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
        let definition = bounded(&h);
        approved(&mut h, definition, &capability());
        h.try_close("6000", "2026-04-15")
            .expect("the schedule's only occurrence comes before the close");

        let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
        h.try_close("6000", "2026-04-15")
            .expect("nothing posts to rent yet");
        let definition = bounded(&h);
        approved(&mut h, definition, &capability());
    }
}

/// fa-o48x: recording an approved plan checks the accounts again, so a chart
/// change between planning and recording is refused, not recorded stranded.
/// A retry of a recorded schedule still answers as recorded after its
/// account changed, because the retry answer comes before the account read.
#[test]
fn a_chart_change_after_planning_is_refused_when_the_schedule_is_recorded() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let planned = plan(
        &h,
        spec(&h, "office-rent", "2026-03-31", "2026-12-31"),
        &capability(),
    );
    let approval = h.approve_transition(planned.proposal_digest().unwrap());
    h.try_promote("6000", "2026-02-28")
        .expect("no schedule is recorded yet");
    let refused = create(&mut h, planned, &capability(), vec![approval])
        .expect_err("6000 became a summary after the plan");
    assert_eq!(refused.code, code::NOT_A_LEAF, "{refused:?}");

    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let planned = plan(
        &h,
        spec(&h, "office-rent", "2026-03-31", "2026-12-31"),
        &capability(),
    );
    let approval = h.approve_transition(planned.proposal_digest().unwrap());
    let first = create(&mut h, planned.clone(), &capability(), vec![approval]).unwrap();
    assert!(!first.already_recorded);
    cancel(&mut h, "office-rent");
    h.try_promote("6000", "2026-02-28")
        .expect("a cancelled schedule posts nothing");
    let retried = create(&mut h, planned, &capability(), vec![approval])
        .expect("a retry answers from the record");
    assert!(retried.already_recorded);
    assert_eq!(retried.control_entry, first.control_entry);
}

/// fa-o48x: an account stays open while a live recurring schedule would still
/// post to it on or after the close date. A schedule whose last occurrence
/// comes before the close date, or a cancelled one, does not hold it open.
#[test]
fn an_account_a_live_recurring_schedule_posts_to_cannot_close() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let definition = spec(&h, "office-rent", "2026-03-31", "2026-12-31");
    approved(&mut h, definition, &capability());
    let refused = h
        .try_close("6000", "2026-06-15")
        .expect_err("occurrences fall on and after the close");
    assert_eq!(refused.code, code::NOT_A_LEAF, "{refused:?}");
    assert!(
        refused
            .message
            .contains("recurring schedule `office-rent` would still post to it"),
        "{}",
        refused.message
    );
    assert!(
        refused
            .fix
            .contains("fa schedule recurring cancel office-rent --reason <why>"),
        "{}",
        refused.fix
    );
    // A second live schedule is named too, each with its cancel command.
    let definition = spec(&h, "cleaning", "2026-04-30", "2026-12-31");
    approved(&mut h, definition, &capability());
    let refused = h
        .try_close("6000", "2026-06-15")
        .expect_err("two schedules post after the close");
    assert!(
        refused
            .message
            .contains("recurring schedules `cleaning`, `office-rent` would still post to it"),
        "{}",
        refused.message
    );
    assert!(
        refused.fix.contains(
            "fa schedule recurring cancel cleaning --reason <why>; \
             fa schedule recurring cancel office-rent --reason <why>"
        ),
        "{}",
        refused.fix
    );
    cancel(&mut h, "cleaning");
    cancel(&mut h, "office-rent");
    h.try_close("6000", "2026-06-15")
        .expect("a cancelled schedule posts nothing");

    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    let definition = spec(&h, "office-rent", "2026-03-31", "2026-05-31");
    approved(&mut h, definition, &capability());
    h.try_close("6000", "2026-06-15")
        .expect("the last occurrence comes before the close");
}
