//! A Closed or Locked period reopens only under an Approved restatement case
//! that affects it (plan §7.3, §8.3; fa-75j4): what planning refuses before
//! anyone is asked to approve, what the commit decides in its own
//! transaction, and what the verifier says of a journal that skipped the law,
//! for a reopen and for the case's own entries (fa-dgmi).

use super::large_control_storage::{
    PLANNER, approved_case_of, case_member, case_request, rehearsed_case_of,
};
use super::*;
use fa_model::{ApprovalRef, restatement_case_vid};

/// The one period the approved case affects, and a period it does not.
const DECEMBER: &str = "FY2025-P12";
const NOVEMBER: &str = "FY2025-P11";
const TO_OPEN: PeriodTransition = PeriodTransition::Reopen {
    to: PeriodState::Open,
};

fn plan_with(
    h: &Harness,
    code: &str,
    to: PeriodState,
    case: u32,
    key: &[u8],
    ops: &[&str],
) -> Result<TransitionPlan, Refusal> {
    plan_case_reopen(
        &h.db,
        &h.book,
        code,
        to,
        case,
        PRINCIPAL,
        1,
        key,
        h.statement("Reopen under a case", 61),
        &Capability::embedded(PRINCIPAL, ops).unwrap(),
    )
    .unwrap()
}

fn plan(
    h: &Harness,
    code: &str,
    to: PeriodState,
    case: u32,
    key: &[u8],
) -> Result<TransitionPlan, Refusal> {
    plan_with(h, code, to, case, key, &["reopen", "read"])
}

fn approved_by(h: &mut Harness, plan: &TransitionPlan, who: &[VId]) -> Vec<ApprovalRef> {
    let digest = plan.proposal_digest(&h.book).unwrap().unwrap();
    who.iter()
        .map(|approver| h.approve_digest(*approver, digest).unwrap())
        .collect()
}

fn commit(
    h: &mut Harness,
    plan: &TransitionPlan,
    approvals: &[ApprovalRef],
) -> Result<Transitioned, Refusal> {
    let ctx = h.ctx();
    let capability = Capability::embedded(PRINCIPAL, &["reopen", "read"]).unwrap();
    h.runtime
        .block_on(transition_planned(
            &mut h.db,
            &ctx,
            &h.book,
            plan,
            PeriodTransition::Reopen { to: plan.to },
            &capability,
            approvals,
        ))
        .unwrap()
}

fn drift(h: &Harness) -> Vec<String> {
    verify_periods(&h.db, &h.book, None).unwrap().drift
}

/// A harness whose case 1 is Approved for December, December and November
/// both Closed.
fn closed_year_end() -> Harness {
    let (mut h, _, _) = approved_case_of(1);
    for (code, open, close) in [
        (NOVEMBER, b"nov-open".as_slice(), b"nov-close".as_slice()),
        (DECEMBER, b"dec-open".as_slice(), b"dec-close".as_slice()),
    ] {
        h.transition(code, PeriodTransition::Open, open).unwrap();
        h.transition(code, PeriodTransition::Close, close).unwrap();
        assert_eq!(h.period_state(code), PeriodState::Closed);
    }
    h
}

/// Everything that can be known without an approver is refused while
/// planning, and writes nothing: no case, no such case, a case about another
/// period, a period that needs no case, and a caller who may not read cases.
#[test]
fn planning_refuses_a_reopen_its_case_does_not_authorize() {
    let (mut h, _, _) = approved_case_of(1);
    h.transition(NOVEMBER, PeriodTransition::Open, b"nov-open")
        .unwrap();
    h.transition(NOVEMBER, PeriodTransition::SoftClose, b"nov-soft")
        .unwrap();
    let head = h.db.frontier().unwrap();
    let not_taken = plan(&h, NOVEMBER, PeriodState::Open, 1, b"soft").unwrap_err();
    assert_eq!(not_taken.code, "FA-REF-178");
    assert!(
        not_taken
            .message
            .contains("is not taken under a restatement case"),
        "{not_taken}"
    );
    assert_eq!(h.db.frontier().unwrap(), head);

    let h = closed_year_end();
    let head = h.db.frontier().unwrap();
    let bare = plan_transition(
        &h.db,
        &h.book,
        DECEMBER,
        TO_OPEN,
        PRINCIPAL,
        1,
        b"bare",
        h.statement("Reopen without a case", 62),
    )
    .unwrap()
    .unwrap_err();
    assert_eq!((bare.code, bare.exit), ("FA-REF-008", exit::SAFETY));
    assert_eq!(bare.cite, "sod_policy.toml#period-reopen-closed");

    let unknown = plan(&h, DECEMBER, PeriodState::Open, 2, b"unknown").unwrap_err();
    assert_eq!(unknown.code, "FA-REF-175");

    let elsewhere = plan(&h, NOVEMBER, PeriodState::Open, 1, b"elsewhere").unwrap_err();
    assert_eq!(elsewhere.code, "FA-REF-178");
    assert!(
        elsewhere
            .message
            .contains("case 1 affects FY2025-P12, not FY2025-P11"),
        "{elsewhere}"
    );
    assert!(
        elsewhere
            .fix
            .contains("`fa case open --kind Restatement --periods FY2025-P11`"),
        "{elsewhere}"
    );

    let blind = plan_with(&h, DECEMBER, PeriodState::Open, 1, b"blind", &["reopen"]).unwrap_err();
    assert_eq!((blind.code, blind.exit), ("FA-REF-011", exit::SAFETY));
    assert_eq!(h.db.frontier().unwrap(), head, "a refused plan wrote");
}

/// The case reopens December from Closed and from Locked, each time under
/// two approvals by people who prepared nothing in the case; the entry names
/// the case, and the verifier accepts the history.
#[test]
fn an_approved_case_reopens_its_period_from_closed_and_from_locked() {
    let mut h = closed_year_end();
    let case = restatement_case_vid(h.book.book_id, 1);
    let first = plan(&h, DECEMBER, PeriodState::Open, 1, b"from-closed").unwrap();
    assert_eq!(first.case, Some(1));

    // The case is part of the plan's bytes and of what an approval binds.
    let bytes = first.encode().unwrap();
    assert_eq!(&bytes[14..16], &5_u16.to_le_bytes());
    assert_eq!(TransitionPlan::decode(&bytes).unwrap(), first);
    for other in [None, Some(2)] {
        let mut changed = first.clone();
        changed.case = other;
        assert_eq!(
            changed.proposal_digest(&h.book).unwrap().unwrap_err().code,
            "FA-REF-034",
            "case {other:?}"
        );
    }

    // One approver is not two, and whoever planned an entry of the case
    // approves none of its reopens.
    let alone = approved_by(&mut h, &first, &[REVIEWER]);
    assert_eq!(
        commit(&mut h, &first, &alone).unwrap_err().code,
        "FA-REF-012"
    );
    let preparer = approved_by(&mut h, &first, &[REVIEWER, PLANNER]);
    let refused = commit(&mut h, &first, &preparer).unwrap_err();
    assert_eq!((refused.code, refused.exit), ("FA-REF-008", exit::SAFETY));
    assert_eq!(h.period_state(DECEMBER), PeriodState::Closed);

    let approvals = approved_by(&mut h, &first, &[REVIEWER, OTHER_REVIEWER]);
    let reopened = commit(&mut h, &first, &approvals).unwrap();
    assert_eq!(
        (reopened.from, reopened.to, reopened.already_recorded),
        (PeriodState::Closed, PeriodState::Open, false)
    );
    assert_eq!(h.period_state(DECEMBER), PeriodState::Open);
    let head = h.db.frontier().unwrap();
    let retry = commit(&mut h, &first, &approvals).unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.control_entry, reopened.control_entry);
    assert_eq!(h.db.frontier().unwrap(), head);

    h.transition(DECEMBER, PeriodTransition::Close, b"dec-close-2")
        .unwrap();
    h.transition(DECEMBER, PeriodTransition::Lock, b"dec-lock")
        .unwrap();
    let second = plan(&h, DECEMBER, PeriodState::SoftClosed, 1, b"from-locked").unwrap();
    let approvals = approved_by(&mut h, &second, &[REVIEWER, OTHER_REVIEWER]);
    let reopened = commit(&mut h, &second, &approvals).unwrap();
    assert_eq!(
        (reopened.from, reopened.to),
        (PeriodState::Locked, PeriodState::SoftClosed)
    );

    let named: Vec<_> = period_transitions(&h.db, &h.book, DECEMBER)
        .unwrap()
        .iter()
        .map(|t| (t.from, t.case_ref))
        .collect();
    assert_eq!(
        named,
        [
            (PeriodState::Future, None),
            (PeriodState::Open, None),
            (PeriodState::Closed, Some(case)),
            (PeriodState::Open, None),
            (PeriodState::Closed, None),
            (PeriodState::Locked, Some(case)),
        ]
    );
    assert_eq!(drift(&h), Vec::<String>::new());
}

/// The commit judges the case again: once the case has posted, a reopen
/// planned and approved before that is refused, and no new one is planned.
#[test]
fn a_case_that_has_posted_reopens_nothing() {
    let mut h = closed_year_end();
    let planned = plan(&h, DECEMBER, PeriodState::Open, 1, b"too-late").unwrap();
    let approvals = approved_by(&mut h, &planned, &[REVIEWER, OTHER_REVIEWER]);
    let ctx = h.ctx();
    let request = case_request(&h, b"case-post");
    h.runtime
        .block_on(post_case(&mut h.db, &ctx, &h.book, 1, request))
        .unwrap()
        .unwrap();
    let head = h.db.frontier().unwrap();
    let late = commit(&mut h, &planned, &approvals).unwrap_err();
    assert_eq!(late.code, "FA-REF-176", "{late}");
    let again = plan(&h, DECEMBER, PeriodState::Open, 1, b"again").unwrap_err();
    assert_eq!(again.code, "FA-REF-176", "{again}");
    assert_eq!(h.db.frontier().unwrap(), head);
    assert_eq!(h.period_state(DECEMBER), PeriodState::Closed);
}

/// A reopen written past the kernel is drift: without its case, under a case
/// about another period, under something that is no case, and under a case
/// where the period law takes none.
#[test]
fn the_verifier_reports_a_reopen_its_case_does_not_authorize() {
    let mut h = closed_year_end();
    let case = restatement_case_vid(h.book.book_id, 1);
    assert_eq!(drift(&h), Vec::<String>::new());

    write_transition_raw(&mut h, DECEMBER, TO_OPEN, b"forged-bare", None);
    write_transition_raw(&mut h, NOVEMBER, TO_OPEN, b"forged-elsewhere", Some(case));
    write_transition_raw(
        &mut h,
        NOVEMBER,
        PeriodTransition::SoftClose,
        b"forged-soft",
        Some(case),
    );
    write_transition_raw(
        &mut h,
        DECEMBER,
        PeriodTransition::Close,
        b"forged-close",
        None,
    );
    write_transition_raw(
        &mut h,
        DECEMBER,
        TO_OPEN,
        b"forged-no-case",
        Some(VId(0x51)),
    );
    let drift = drift(&h);
    for wanted in [
        "reopens `FY2025-P12` from Closed without the restatement case that authorizes it",
        "but case 1 affects FY2025-P12",
        "and only a Closed or Locked period reopens under a case",
        "which is no restatement case of this book",
    ] {
        assert_eq!(
            drift.iter().filter(|line| line.contains(wanted)).count(),
            1,
            "{wanted}: {drift:#?}"
        );
    }
}

/// The case's Approve record.
fn approve_record(h: &Harness) -> (VId, fa_model::Entry) {
    h.db.vertices()
        .unwrap()
        .into_iter()
        .filter(|row| row.labels.contains(&fa_model::symbols::label::ENTRY))
        .map(|row| (row.vid, read_entry(&h.db, row.vid).unwrap().unwrap().0))
        .find(|(_, entry)| {
            let extensions = &entry.proposal.extensions;
            extensions
                .iter()
                .any(|(tag, _)| *tag == fa_model::entry::CASE_APPROVAL_EXTENSION)
        })
        .expect("the case's Approve record")
}

/// Write a second Approve record of the case past the kernel, with the first
/// one's manifest as `edit` changes it.
fn plant_second_approval(h: &mut Harness, edit: impl FnOnce(&mut Vec<u8>)) -> VId {
    use fa_model::entry::CASE_APPROVAL_EXTENSION;
    let (vid, entry) = approve_record(h);
    let mut proposal = entry.proposal;
    let (_, manifest) = proposal
        .extensions
        .iter_mut()
        .find(|(tag, _)| *tag == CASE_APPROVAL_EXTENSION)
        .unwrap();
    edit(manifest);
    proposal.idempotency_key = b"second-approval".to_vec();
    let sealed = proposal.seal(entry.approvals, None).unwrap();
    // Behind the genuine record in the order of vertices.
    let planted = VId(vid.0 + 1);
    let mut batch = fgdb::WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(
        planted,
        vec![fa_model::symbols::label::ENTRY],
        fa_model::entry_mirrors(&sealed).unwrap(),
    );
    h.write_raw(batch);
    planted
}

/// A record of the case's approval that cannot be read hides who prepared the
/// case's entries, and the verifier says so. A read that only needs the
/// projections goes on.
#[test]
fn verify_periods_names_a_case_approval_it_cannot_read() {
    let mut h = closed_year_end();
    let record = plant_second_approval(&mut h, Vec::clear);
    let found = periods_and_approvals(&h, None).0.drift;
    let finding = format!(
        "case record {:032x} approves a manifest that cannot be read: ",
        record.0
    );
    assert!(
        found.len() == 1 && found[0].starts_with(&finding),
        "{found:#?}"
    );
    assert_eq!(drift(&h), Vec::<String>::new());
}

/// Under the right case the verifier still asks who approved the reopen
/// (fa-ifea): two people, and none who planned an entry of that case, whatever
/// a second record of the case's approval says.
#[test]
fn verify_periods_names_an_approver_who_planned_an_entry_of_the_case() {
    let planned = format!(
        "principal {:032x} prepared an entry in this case and cannot approve its work",
        PLANNER.0
    );
    for (who, second_record, reason) in [
        (&[REVIEWER, OTHER_REVIEWER][..], false, None),
        (&[REVIEWER, PLANNER][..], false, Some(planned.as_str())),
        (&[REVIEWER, PLANNER][..], true, Some(planned.as_str())),
        (
            &[REVIEWER][..],
            false,
            Some("requires 2 approval(s); 1 valid approval(s) supplied"),
        ),
    ] {
        let mut h = closed_year_end();
        let case = restatement_case_vid(h.book.book_id, 1);
        if second_record {
            // It says that OTHER_REVIEWER planned every entry.
            plant_second_approval(&mut h, |manifest| {
                let mut other = CaseManifest::decode(manifest).unwrap();
                assert_eq!(other.case, case);
                for member in &mut other.entries {
                    member.planner = OTHER_REVIEWER;
                }
                *manifest = other.canonical_bytes().unwrap();
            });
        }
        let entry = write_transition_citing(
            &mut h,
            DECEMBER,
            TO_OPEN,
            b"past-the-kernel",
            Some(case),
            |h, digest| {
                who.iter()
                    .map(|approver| h.approve_digest(*approver, digest).unwrap())
                    .collect()
            },
        );
        let expected: Vec<String> = reason
            .iter()
            .map(|reason| {
                format!(
                    "period transition entry {:032x} takes `{DECEMBER}` Closed -> Open, and the approvals recorded with it do not authorize that: {reason}",
                    entry.0
                )
            })
            .collect();
        let found = periods_and_approvals(&h, None).0.drift;
        assert_eq!(found, expected, "{who:?}, second record: {second_record}");
        assert_eq!(drift(&h), Vec::<String>::new(), "the projections are right");
    }
}

/// A case's entry stands on the approvals of its case (fa-dgmi): none by
/// whoever posts it, and none by whoever planned an entry of that case.
#[test]
fn verify_entry_approvals_names_a_case_entry_approved_by_its_preparer() {
    // The kernel's own: two approvals at the case's Approve, and the same two
    // once more for its entry.
    let (mut h, _, _) = approved_case_of(1);
    let ctx = h.ctx();
    let request = case_request(&h, b"case-post");
    h.runtime
        .block_on(post_case(&mut h.db, &ctx, &h.book, 1, request))
        .unwrap()
        .unwrap();
    let lawful = entry_approvals(&h, None);
    assert!(lawful.is_green(), "{:?}", lawful.drift);
    assert_eq!(
        lawful.approvals,
        ApprovalsJudged {
            checked: 4,
            unissued: 4,
            ..ApprovalsJudged::default()
        }
    );

    // One of the case's approvers posts it.
    let class = "PriorPeriodAdjustment";
    let (mut h, _, _) = approved_case_of(1);
    let member = case_member(&h, REVIEWER);
    let entry = write_entry_citing(&mut h, member, |_, _| Vec::new());
    let reason = format!(
        "principal {:032x} prepared this entry and cannot approve it",
        REVIEWER.0
    );
    assert_unapproved(&h, entry, class, &reason);

    // The entry brings approvals of its own, or names no case.
    let (mut h, _, _) = approved_case_of(1);
    let member = case_member(&h, PRINCIPAL);
    let entry = write_entry_citing(&mut h, member, |h, digest| {
        [REVIEWER, OTHER_REVIEWER]
            .map(|approver| h.approve_digest(approver, digest).unwrap())
            .to_vec()
    });
    let reason = "a case's entry carries its case's approvals, never its own";
    assert_unapproved(&h, entry, class, reason);
    let (mut h, _, _) = approved_case_of(1);
    let alone = h.proposal(
        h.rent_legs(1),
        b"alone",
        EntryClass::PRIOR_PERIOD_ADJUSTMENT,
    );
    let entry = write_entry_citing(&mut h, alone, |_, _| Vec::new());
    let reason = "entry belongs to a restatement case, and this one names none";
    assert_unapproved(&h, entry, class, reason);

    // The case is approved by the person who planned its entry, or again.
    let (_, lawful) = approve_record(&h);
    let mut h = rehearsed_case_of(1);
    let manifest = case_manifest(&h.db, &h.book, 1).unwrap().unwrap();
    let digest = manifest.digest().unwrap();
    assert_eq!(lawful.approvals[0].approved_digest, digest, "the same case");
    let entry = write_entry_citing(&mut h, lawful.proposal, |h, _| {
        [REVIEWER, PLANNER]
            .map(|approver| h.approve_digest(approver, digest).unwrap())
            .to_vec()
    });
    let reason = format!(
        "principal {:032x} prepared an entry in this case and cannot approve its work",
        PLANNER.0
    );
    assert_unapproved(&h, entry, "CaseControl", &reason);
    let (mut h, _, _) = approved_case_of(1);
    let entry = plant_second_approval(&mut h, |_| {});
    let reason = "case 1 is Approved; Approve applies only to a case that is Rehearsed";
    assert_unapproved(&h, entry, "CaseControl", reason);
}
