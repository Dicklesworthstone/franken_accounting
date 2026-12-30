//! Period transitions as journaled control records (plan §7.3, fa-bvx).
//!
//! A transition is one commit carrying a `PeriodControl` entry (legs = [],
//! `ControlPayload::PeriodTransition`) and a compare-and-set on the period's
//! `state` mirror. The compare-and-set is the witness: a post that read the
//! old state in its own transaction and a close that moves it are
//! first-committer-wins rivals, never a cron job's finding.
//!
//! **Authority (plan §14, Appendix C PeriodControl, FA-INV-10).** A
//! transition is a Steward-checked write: before the period is read, the
//! capability must be the preparer's, hold the transition's op (from the
//! `sod_policy.toml` rows: `close` for Open/SoftClose/Close/Lock, `reopen`
//! for Reopen — §14.2 has no `open` op), name this book, and be current at
//! the admission point; an Agent never holds either op. Inside the
//! transaction the capability's revocation and the security policy epoch are
//! point witnesses, and the rule for `(PeriodControl, from, transition)`
//! judges the approvals, which bind [`transition_proposal`]'s digest. Lock
//! and SoftClosed→Reopen need one Human approver; Closed/Locked→Reopen is
//! case-bound: its rules name `case_preparer`, which only a restatement
//! case's records decide. Such a reopen is planned under a case
//! ([`plan_case_reopen`]) that is Approved and affects the period, names it
//! in `case_ref`, and needs two Human approvers of whom none prepared an
//! entry of the case; without a case it refuses before anyone is asked to
//! approve it. A case also corrects such a period without reopening it, by
//! posting into it (`fa case post`).

use fa_model::symbols::{label, property, relation};
use fa_model::{
    ApprovalRef, ControlPayload, DecodeError, EncodeError, EntryClass, EntryOrigin, EntryPayload,
    EntryRef, Erasable, Id128, PeriodRef, Reader, Writer, entry_mirrors, entry_vid, limits,
    period_vid, restatement_case_vid,
};
use fa_policy::{Capability, Intent, Party};
use fa_time::period::transition;
use fa_time::{DateDay, PeriodDef, PeriodKind, PeriodState, PeriodTransition};
use fgdb::{Database, WriteBatch, WriteMismatchPolicy, WriteTxn, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::genesis::BookContext;
use crate::policy;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{edge_id, scalar_props, state_from_scalar};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transitioned {
    pub period: String,
    pub from: PeriodState,
    pub to: PeriodState,
    pub recorded_at: CommitSeq,
    pub control_entry: VId,
    /// An `Open` transition's scheduled reversals (plan §7.6 rule (b)):
    /// `(target, reversal)` minted in this commit.
    pub minted: Vec<(EntryRef, EntryRef)>,
    /// Schedules due in the opened period that the commit examined but did
    /// not mint, with why (live applications, the availability law).
    pub blocked: Vec<(EntryRef, String)>,
    /// True when this is an identical retry's recorded outcome (FA-INV-09):
    /// nothing new was written; scheduled outcomes describe the original Open.
    pub already_recorded: bool,
}

#[derive(Debug)]
struct StagedTransition {
    txn: WriteTxn,
    book: BookContext,
    capability: Capability,
    period: String,
    transition: PeriodTransition,
    from: PeriodState,
    to: PeriodState,
    control_entry: VId,
    proposal: EntryPayload,
    proposal_digest: [u8; 32],
    approvals: Vec<ApprovalRef>,
    minted: Vec<(EntryRef, EntryRef)>,
    blocked: Vec<(EntryRef, String)>,
    opening_tick: Option<VId>,
    template_tracker: crate::batch::TemplateByteTracker,
}

/// An authorized period transition staged against its original witnesses.
/// Its capability and effects cannot be replaced after preparation. Dropping
/// it abandons the staged write and releases the substrate's read pin.
#[derive(Debug)]
enum PreparedTransitionState {
    Staged(Box<StagedTransition>),
    AlreadyRecorded {
        basis: CommitSeq,
        recorded: Transitioned,
    },
}

/// An authorized period transition staged against its original witnesses.
/// Its capability and effects cannot be replaced after preparation. Dropping
/// it abandons the staged write and releases the substrate's read pin.
#[derive(Debug)]
#[must_use]
pub struct PreparedTransition {
    state: PreparedTransitionState,
}

impl PreparedTransition {
    /// The committed prefix from which the transition's witnesses were read.
    #[must_use]
    pub fn basis(&self) -> CommitSeq {
        match &self.state {
            PreparedTransitionState::Staged(staged) => staged.txn.basis(),
            PreparedTransitionState::AlreadyRecorded { basis, .. } => *basis,
        }
    }

    /// Release the prepared transaction without publishing any effects.
    pub fn abort(self) {
        if let PreparedTransitionState::Staged(staged) = self.state {
            staged.txn.abort();
        }
    }

    /// Commit with the original witnesses and fresh checks of the same
    /// acting capability's publication admission and expiry. A changed period,
    /// revocation, approval, or policy epoch is judged by the ordinary
    /// transaction validator.
    pub async fn commit<V: asupersync::fs::Vfs + Clone>(
        self,
        db: &mut Database<V>,
        ctx: &PurposeContexts,
    ) -> Outcome<Transitioned> {
        self.commit_with_crash(db, ctx, None).await
    }

    /// [`Self::commit`] through the substrate's production crash-point seam
    /// (`WriteTxn::commit_with_crash`), for the lab campaign that crashes a
    /// transition's publication at each registered point and checks the book
    /// after reopening (fa-0fl). `None` is `commit`: both run this one path.
    #[doc(hidden)]
    pub async fn commit_with_crash<V: asupersync::fs::Vfs + Clone>(
        self,
        db: &mut Database<V>,
        ctx: &PurposeContexts,
        crash_at: Option<fgdb::CrashPoint>,
    ) -> Outcome<Transitioned> {
        let commit = ctx.commit();
        commit.checkpoint().map_err(WriteTxnError::Interrupted)?;
        let StagedTransition {
            mut txn,
            book,
            capability,
            period,
            transition,
            from,
            to,
            control_entry,
            proposal,
            proposal_digest,
            approvals,
            minted,
            blocked,
            opening_tick: _,
            template_tracker: _,
        } = match self.state {
            PreparedTransitionState::AlreadyRecorded { recorded, .. } => {
                return Ok(Ok(recorded));
            }
            PreparedTransitionState::Staged(staged) => *staged,
        };
        if let Err(denial) = fa_policy::admit_direct_write(&capability) {
            txn.abort();
            return Ok(Err(policy::refusal(&denial)));
        }
        if let Err(d) = fa_policy::current(&capability, db.frontier()?) {
            txn.abort();
            return Ok(Err(policy::refusal(&d)));
        }
        match txn.commit_with_crash(db, &commit, crash_at).await {
            Ok(seq) => Ok(Ok(Transitioned {
                period,
                from,
                to,
                recorded_at: seq,
                control_entry,
                minted,
                blocked,
                already_recorded: false,
            })),
            Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
                Ok(Err(Refusal::new(
                    code::CONFLICT,
                    exit::CONFLICT,
                    format!("a concurrent commit invalidated this transition's witness: {detail}"),
                    "FG-LAW-FCW-01 (first committer wins)",
                    "re-read the period and retry",
                )))
            }
            Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => {
                Ok(Err(Refusal::new(
                    code::PERIOD_MOVED,
                    exit::CONFLICT,
                    format!("period `{period}` is no longer {}", from.name()),
                    "plan §7.3 (state changes are serialized through the period vertex)",
                    "re-read the period state and choose the transition again",
                )))
            }
            Err(WriteTxnError::Write(
                fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
            )) => {
                // A concurrent winner may name a period this capability
                // cannot observe. Its next retry can judge metadata scope;
                // this identity-race fallback must not load its payload.
                if capability.is_scoped() {
                    return Ok(Err(crate::outcome::key_conflict()));
                }
                match db.vertex(control_entry)? {
                    Some(row) => recorded_proposal_or_conflict(
                        db,
                        &book,
                        &row,
                        &period,
                        transition,
                        &proposal,
                        &proposal_digest,
                        &approvals,
                        None,
                    ),
                    None => {
                        let key = fa_model::intent_outcome_vid(
                            book.book_id,
                            &proposal.principal_ref.0.to_le_bytes(),
                            &proposal.idempotency_key,
                        );
                        if db.vertex(key)?.is_some() {
                            Ok(Err(crate::outcome::key_conflict()))
                        } else {
                            Err(KernelError::Corrupt(
                                "identity spent but no live row".into(),
                            ))
                        }
                    }
                }
            }
            Err(e) => Err(e.into()),
        }
    }
}

/// The registered name of a transition (the `transition` key of its
/// `sod_policy.toml` rows).
#[must_use]
pub fn transition_name(t: PeriodTransition) -> &'static str {
    match t {
        PeriodTransition::Open => "Open",
        PeriodTransition::SoftClose => "SoftClose",
        PeriodTransition::Close => "Close",
        PeriodTransition::Lock => "Lock",
        PeriodTransition::Reopen { .. } => "Reopen",
    }
}

/// The `reason_codes.toml` scope a transition's reason is registered in
/// (plan §7.3, fa-cvg): a reopen says why the period reopens
/// (`period_reopen`); every other transition is a step of the period's
/// close (`period_control`).
#[must_use]
pub fn reason_scope(t: PeriodTransition) -> &'static str {
    match t {
        PeriodTransition::Reopen { .. } => "period_reopen",
        _ => "period_control",
    }
}

/// [`reason_scope`] of a recorded `from → to` transition: a reopen is the
/// one transition that moves a period back along the state order.
#[must_use]
pub fn reason_scope_of(from: PeriodState, to: PeriodState) -> &'static str {
    if to < from {
        "period_reopen"
    } else {
        "period_control"
    }
}

/// The refusal for a reason that `t`'s scope does not register (FA-REF-041).
fn reason_refusal(t: PeriodTransition, reason_code: u16) -> Result<Option<Refusal>, KernelError> {
    let reasons = fa_registry::reason_codes::ReasonCodes::embedded()
        .map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let scope = reason_scope(t);
    if reasons.get(scope, reason_code).is_some() {
        return Ok(None);
    }
    Ok(Some(Refusal::new(
        code::PERIOD_REASON,
        exit::REFUSAL,
        format!(
            "{} reason {reason_code} is not registered in reason_codes.toml scope {scope} (zero is not a reason)",
            transition_name(t)
        ),
        "plan §7.3 (every transition is journaled with its principal and reason); reason_codes.toml",
        format!("give a registered reason: {}", reasons.listing(scope)),
    )
    .or_field_change(
        "reason",
        reasons
            .rows
            .iter()
            .filter(|r| r.scope == scope)
            .map(|r| r.name.clone())
            .collect(),
    )))
}

/// The effective date of the `PeriodControl` entry that moves `period` out
/// of `from` (plan §7.3, fa-87r). The period fixes it; no caller supplies
/// it. Opening a `Future` period is dated on the period's first day. Every
/// later transition (soft close, close, lock, reopen) acts at the period's
/// closing boundary and is dated on its last day. Both days lie inside the
/// period, so the control resolves to the period it names.
#[must_use]
pub fn transition_date(period: &PeriodDef, from: PeriodState) -> DateDay {
    if from == PeriodState::Future {
        period.start
    } else {
        period.last_day()
    }
}

/// The `PeriodControl` proposal a transition commits, deterministic in its
/// inputs, so an approver can compute the `proposal_digest` it approves:
/// the same period, from/to states, preparer, reason, key and description
/// bytes the preparer will submit. The date is [`transition_date`]'s.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn transition_proposal(
    book: &BookContext,
    period: &PeriodDef,
    from: PeriodState,
    to: PeriodState,
    principal_ref: VId,
    reason_code: u16,
    idempotency_key: &[u8],
    description: Erasable<String>,
) -> EntryPayload {
    let period_code = period.code.as_str();
    EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::PERIOD_CONTROL,
        effective_date: transition_date(period, from),
        document_date: None,
        description,
        effective_period: Some(PeriodRef {
            calendar: book.calendar.id.clone(),
            code: period_code.to_string(),
        }),
        legs: Vec::new(),
        control: Some(ControlPayload::PeriodTransition {
            period_ref: PeriodRef {
                calendar: book.calendar.id.clone(),
                code: period_code.to_string(),
            },
            from: from.tag(),
            to: to.tag(),
            reason_code,
            case_ref: None,
        }),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: idempotency_key.to_vec(),
        origin: EntryOrigin::Control {
            control_kind: fa_model::ControlKind::PERIOD_TRANSITION,
            spec_body_digest: fgdb_crypto::hash(idempotency_key).0,
        },
        principal_ref,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    }
}

/// A [`transition_proposal`] that names the restatement case it is taken
/// under, so its digest, and with it every approval, binds that case.
fn under_case(mut proposal: EntryPayload, book: &BookContext, case: Option<u32>) -> EntryPayload {
    if let Some(ControlPayload::PeriodTransition { case_ref, .. }) = &mut proposal.control {
        *case_ref = case.map(|ordinal| restatement_case_vid(book.book_id, ordinal));
    }
    proposal
}

/// The fiscal year whose periods include exactly `period_code` in the book's
/// calendar, whether or not the book has created that year.
fn calendar_year_of(book: &BookContext, period_code: &str) -> Option<i32> {
    let (year, _) = period_code.strip_prefix("FY")?.split_once('-')?;
    let year = year.parse().ok()?;
    let periods = book.calendar.periods_for_year(year).ok()?;
    periods
        .iter()
        .any(|period| period.code == period_code)
        .then_some(year)
}

/// A command named a period this book does not have. The advice begins with a
/// read. It adds the command that creates a year only for a code the calendar
/// has, because then only that year is missing.
pub(crate) fn unknown_period(book: &BookContext, period_code: &str) -> Refusal {
    let mut fix = "`fa period list --json` lists the periods".to_string();
    if let Some(year) = calendar_year_of(book, period_code) {
        fix.push_str(&format!(
            "; `fa period create --fiscal-year {year}` adds the year of {period_code}"
        ));
    }
    Refusal::new(
        code::PERIOD_UNKNOWN,
        exit::SAFETY,
        format!(
            "period `{period_code}` does not exist in calendar `{}`",
            book.calendar.id
        ),
        "plan §7.3 (periods are created per fiscal year)",
        fix,
    )
    .at("period", period_code)
}

fn existing_names_transition(
    row: &fgdb::VertexRow,
    book: &BookContext,
    period_code: &str,
    t: PeriodTransition,
) -> Result<bool, KernelError> {
    let stored = match crate::rows::prop(row, property::FA_PAYLOAD) {
        Some(CanonicalScalar::Bytes(b)) => fa_model::Entry::decode(b.as_slice())?,
        other => {
            return Err(KernelError::Corrupt(format!(
                "entry _fa_payload: {other:?}"
            )));
        }
    };
    if stored.proposal.class != EntryClass::PERIOD_CONTROL {
        return Ok(false);
    }
    let Some(ControlPayload::PeriodTransition {
        period_ref,
        from: from_tag,
        to: to_tag,
        ..
    }) = &stored.proposal.control
    else {
        return Ok(false);
    };
    if period_ref.calendar != book.calendar.id || period_ref.code != period_code {
        return Ok(false);
    }
    let (Some(stored_from), Some(stored_to)) = (
        PeriodState::from_tag(*from_tag),
        PeriodState::from_tag(*to_tag),
    ) else {
        return Ok(false);
    };
    Ok(transition(stored_from, t) == Ok(stored_to))
}

#[allow(clippy::too_many_arguments)]
fn recorded_or_conflict<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &fgdb::VertexRow,
    period: &PeriodDef,
    t: PeriodTransition,
    principal_ref: VId,
    reason_code: u16,
    idempotency_key: &[u8],
    description: &Erasable<String>,
    approvals: &[ApprovalRef],
) -> Outcome<Transitioned> {
    let period_code = period.code.as_str();
    let stored = match crate::rows::prop(row, property::FA_PAYLOAD) {
        Some(CanonicalScalar::Bytes(b)) => fa_model::Entry::decode(b.as_slice())?,
        other => {
            return Err(KernelError::Corrupt(format!(
                "entry _fa_payload: {other:?}"
            )));
        }
    };
    let conflict = || {
        Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            format!(
                "idempotency key reused with different content; the recorded entry is {:032x}",
                row.vid.0
            ),
            "plan §4.9 (identity is derived from the key; content is bound by proposal_digest)",
            "resubmit the identical transition to get the recorded outcome, or use a new idempotency key",
        )
    };
    if stored.proposal.class != EntryClass::PERIOD_CONTROL {
        return Ok(Err(conflict()));
    }
    let Some(ControlPayload::PeriodTransition {
        period_ref,
        from: from_tag,
        to: to_tag,
        ..
    }) = &stored.proposal.control
    else {
        return Ok(Err(conflict()));
    };
    if period_ref.calendar != book.calendar.id || period_ref.code != period_code {
        return Ok(Err(conflict()));
    }
    let Some(stored_from) = PeriodState::from_tag(*from_tag) else {
        return Err(KernelError::Corrupt(format!(
            "transition {:032x} carries invalid from state tag {from_tag}",
            row.vid.0
        )));
    };
    let Some(stored_to) = PeriodState::from_tag(*to_tag) else {
        return Err(KernelError::Corrupt(format!(
            "transition {:032x} carries invalid to state tag {to_tag}",
            row.vid.0
        )));
    };
    if transition(stored_from, t) != Ok(stored_to) {
        return Ok(Err(conflict()));
    }
    let candidate = transition_proposal(
        book,
        period,
        stored_from,
        stored_to,
        principal_ref,
        reason_code,
        idempotency_key,
        description.clone(),
    );
    let candidate_digest = candidate.proposal_digest()?;
    recorded_proposal_or_conflict(
        db,
        book,
        row,
        period_code,
        t,
        &candidate,
        &candidate_digest,
        approvals,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn recorded_proposal_or_conflict<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &fgdb::VertexRow,
    period_code: &str,
    t: PeriodTransition,
    proposal: &EntryPayload,
    proposal_digest: &[u8; 32],
    approvals: &[ApprovalRef],
    reviewed_opening: Option<&OpeningEffects>,
) -> Outcome<Transitioned> {
    let stored = match crate::rows::prop(row, property::FA_PAYLOAD) {
        Some(CanonicalScalar::Bytes(b)) => fa_model::Entry::decode(b.as_slice())?,
        other => {
            return Err(KernelError::Corrupt(format!(
                "entry _fa_payload: {other:?}"
            )));
        }
    };
    let conflict = || {
        Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            format!(
                "idempotency key reused with different content; the recorded entry is {:032x}",
                row.vid.0
            ),
            "plan §4.9 (identity is derived from the key; content is bound by proposal_digest)",
            "resubmit the identical transition to get the recorded outcome, or use a new idempotency key",
        )
    };
    if stored.proposal.class != EntryClass::PERIOD_CONTROL || stored.approvals != approvals {
        return Ok(Err(conflict()));
    }
    if !crate::outcome::verify_control_recorded(db, row, &stored)? {
        return Ok(Err(crate::outcome::key_conflict()));
    }
    let Some(ControlPayload::PeriodTransition {
        period_ref,
        from: from_tag,
        to: to_tag,
        ..
    }) = &stored.proposal.control
    else {
        return Ok(Err(conflict()));
    };
    if period_ref.calendar != book.calendar.id || period_ref.code != period_code {
        return Ok(Err(conflict()));
    }
    let Some(stored_from) = PeriodState::from_tag(*from_tag) else {
        return Err(KernelError::Corrupt(format!(
            "transition {:032x} carries invalid from state tag {from_tag}",
            row.vid.0
        )));
    };
    let Some(stored_to) = PeriodState::from_tag(*to_tag) else {
        return Err(KernelError::Corrupt(format!(
            "transition {:032x} carries invalid to state tag {to_tag}",
            row.vid.0
        )));
    };
    if transition(stored_from, t) != Ok(stored_to) {
        return Ok(Err(conflict()));
    }
    let same = if &stored.proposal_digest == proposal_digest {
        true
    } else {
        match (
            stored.proposal.semantic_digest(&book.seal_key),
            proposal.semantic_digest(&book.seal_key),
        ) {
            (Ok(a), Ok(b)) => a == b,
            (Err(fa_model::EntryError::Sealed(_)), _)
            | (_, Err(fa_model::EntryError::Sealed(_))) => {
                return Ok(Err(Refusal::new(
                    code::EQUIVALENCE_UNVERIFIABLE,
                    exit::CONFLICT,
                    format!(
                        "a transition with this identity exists ({:032x}) but a sealed field cannot be opened, so equivalence cannot be verified",
                        row.vid.0
                    ),
                    "plan §8.5 (no plaintext equivalence over destroyed secrets)",
                    "resubmit the exact prepared bytes to get the recorded outcome, or use a new idempotency key",
                )));
            }
            (Err(e), _) | (_, Err(e)) => return Err(e.into()),
        }
    };
    if !same {
        return Ok(Err(conflict()));
    }
    // An exact retry acknowledges the immutable transition at its recorded
    // prefix, including after a later transition changed the period again.
    // Its from/to describe that recorded publication; later transitions govern
    // new requests and replay never stages another period state change.
    let (minted, blocked) = if let Some(effects) = reviewed_opening {
        (effects.minted.clone(), effects.blocked.clone())
    } else if t == PeriodTransition::Open {
        crate::schedule::recorded_open_mints(db, book, period_code, row.vid, row.created_at)?
    } else {
        (Vec::new(), Vec::new())
    };
    Ok(Ok(Transitioned {
        period: period_code.to_string(),
        from: stored_from,
        to: stored_to,
        recorded_at: row.created_at,
        control_entry: row.vid,
        minted,
        blocked,
        already_recorded: true,
    }))
}

/// The refusal for a transition of a period whose born kind has a registered
/// kind row (`admissibility.toml` `[[kind]]`, plan §7.2): a Historical
/// period is born `Locked` and never transitions.
fn kind_refusal(
    row: &fgdb::VertexRow,
    period_code: &str,
    t: PeriodTransition,
    opening_date: Option<fa_time::DateDay>,
) -> Result<Option<Refusal>, KernelError> {
    let period = crate::rows::PeriodRow::decode(row)?;
    let born = period.kind;
    let classes =
        fa_registry::EntryClasses::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let matrix = fa_registry::Admissibility::embedded(&classes)
        .map_err(|e| KernelError::Corrupt(e.to_string()))?;
    // A Historical period (its `[[kind]]` row) or a special period before
    // the book's opening date (`[[pre_opening]]`, ruling 3685) is born
    // Locked and never transitions.
    let (refusal, cite) = if let Some(rule) = matrix.kind_rule(born) {
        (
            rule.transition_refusal.clone(),
            format!(
                "plan §7.2, Appendix C (admissibility.toml kind {born:?}: born Locked, never transitions)"
            ),
        )
    } else if let Some(rule) = matrix
        .pre_opening()
        .filter(|r| r.governs(born, period.end, opening_date))
    {
        (rule.transition_refusal.clone(), rule.cite.clone())
    } else {
        return Ok(None);
    };
    if refusal != code::TRANSITION {
        return Err(KernelError::Corrupt(format!(
            "admissibility.toml refuses a {born:?} transition with `{refusal}`, not {}",
            code::TRANSITION
        )));
    }
    Ok(Some(Refusal::new(
        code::TRANSITION,
        exit::SAFETY,
        format!(
            "period `{period_code}` is {born:?} (before the book's opening date) and cannot take {t:?}"
        ),
        cite,
        "transition a live period; legacy history enters a period before the opening date only through a MigrationRun",
    )))
}

/// The `sod_policy.toml` rule that binds a reopen from `from` to a
/// restatement case, if one does: it names `case_preparer`, which only a
/// case's records decide.
fn case_reopen_rule(
    steward: &fa_policy::Steward,
    from: PeriodState,
    t: PeriodTransition,
) -> Option<&str> {
    matches!(t, PeriodTransition::Reopen { .. })
        .then(|| {
            steward.rule_excluding(
                &fa_policy::sod::control_key("PeriodControl", Some(from), transition_name(t)),
                "case_preparer",
            )
        })
        .flatten()
}

/// What a case-bound reopen without its case is told, planned or not, before
/// its approvals are looked at (`rule` is the [`case_reopen_rule`]).
fn case_required(rule: &str, period_code: &str, from: PeriodState, to: PeriodState) -> Refusal {
    let state = from.name();
    Refusal {
        message: format!(
            "period `{period_code}` is {state}, and a {state} period reopens only under an Approved restatement case that affects it; none of the case's preparers may approve the reopen (`case_preparer`). Nothing was written"
        ),
        fix: format!(
            "open a case for the period with `fa case open --kind Restatement --periods {period_code} --determined-on <YYYY-MM-DD> --authority <document-oid>`, rehearse it and approve it with `fa case approve <case>`; then plan the reopen with `fa period reopen {period_code} --to {} --reason <reason> --case <case> --plan-out <file>`. To correct what the period reports without reopening it, post that case instead (`fa case post <case>`)",
            reopen_target(to)
        ),
        ..policy::refusal(&fa_policy::Denial::UnsupportedExclusion {
            rule: rule.to_string(),
            exclusion: "case_preparer".into(),
        })
    }
    .at("period", period_code)
    .at("state", state)
}

/// `--to`'s word for a reopen's target state.
fn reopen_target(to: PeriodState) -> &'static str {
    if to == PeriodState::SoftClosed {
        "soft-closed"
    } else {
        "open"
    }
}

fn illegal_transition(
    period_code: &str,
    from: PeriodState,
    t: PeriodTransition,
) -> Result<Refusal, KernelError> {
    let steward = policy::steward()?;
    // The transitions this state admits (probed against the one transition
    // table, fa_time::transition), as the commands that take them. Open and
    // soft-close default their reason; the others keep a `<reason>` slot,
    // since the reason is a fact the caller states, never one chosen for it.
    let candidates = [
        (PeriodTransition::Open, "open", ""),
        (PeriodTransition::SoftClose, "soft-close", ""),
        (PeriodTransition::Close, "close", " --reason <reason>"),
        (PeriodTransition::Lock, "lock", " --reason <reason>"),
        (
            PeriodTransition::Reopen {
                to: PeriodState::Open,
            },
            "reopen",
            " --to open --reason <reason>",
        ),
        (
            PeriodTransition::Reopen {
                to: PeriodState::SoftClosed,
            },
            "reopen",
            " --to soft-closed --reason <reason>",
        ),
    ];
    let legal: Vec<String> = candidates
        .iter()
        .filter(|(c, ..)| transition(from, *c).is_ok())
        .map(|(c, verb, rest)| {
            // A case-bound reopen is planned under its case, never run bare.
            let case = case_reopen_rule(steward, from, *c)
                .map_or("", |_| " --case <case> --plan-out <file>");
            format!("`fa period {verb} {period_code}{rest}{case}`")
        })
        .collect();
    let fix = if legal.is_empty() {
        format!("a {} period takes no further transition", from.name())
    } else {
        format!(
            "from {} the legal transitions are {}",
            from.name(),
            legal.join(" or ")
        )
    };
    Ok(Refusal::new(
        code::TRANSITION,
        exit::SAFETY,
        format!(
            "period `{period_code}` is {} and cannot take {t:?}",
            from.name()
        ),
        "plan §7.3 period state machine",
        fix,
    )
    .at("period", period_code)
    .at("state", from.name()))
}

/// The actual scheduled outcomes staged by an authorized Open rehearsal.
/// Minted entry digests bind the exact reversal envelopes, including their
/// sealed descriptions, source targets and date-basis tick. Blocked targets
/// retain the exact reasons returned by that same production transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpeningEffects {
    pub capability_commitment: [u8; 32],
    pub tick: Option<VId>,
    pub minted: Vec<(EntryRef, EntryRef)>,
    pub blocked: Vec<(EntryRef, String)>,
}

impl OpeningEffects {
    fn encode(&self, w: &mut Writer) {
        w.fixed(&self.capability_commitment)
            .opt(self.tick.as_ref(), |w, tick| {
                w.u128(tick.0);
            })
            .list(&self.minted, |w, (target, reversal)| {
                target.encode(w);
                reversal.encode(w);
            })
            .list(&self.blocked, |w, (target, reason)| {
                target.encode(w);
                w.str(reason);
            });
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let capability_commitment = r.fixed("opening.capability")?;
        let tick = r.opt("opening.tick", |r| Ok(VId(r.u128("opening.tick.vid")?)))?;
        let minted = r.list(limits::MAX_BATCH_ENTRIES, "opening.minted", |r| {
            Ok((EntryRef::decode(r)?, EntryRef::decode(r)?))
        })?;
        let blocked = r.list(limits::MAX_BATCH_ENTRIES, "opening.blocked", |r| {
            Ok((
                EntryRef::decode(r)?,
                r.str(limits::MAX_ENTRY_BYTES, "opening.reason")?
                    .to_string(),
            ))
        })?;
        if minted
            .len()
            .checked_add(blocked.len())
            .is_none_or(|n| n > limits::MAX_BATCH_ENTRIES)
        {
            return Err(r.invalid("opening.outcomes"));
        }
        Ok(Self {
            capability_commitment,
            tick,
            minted,
            blocked,
        })
    }
}

/// A book-authenticated transition proposal, with the description sealed
/// once. Approvers bind [`TransitionPlan::proposal_digest`]. Publication
/// through [`transition_planned`] checks the original period, policy and
/// proposal, even when this transition needs no approvals. An Open commits
/// only after [`plan_open_transition`] has also rehearsed its exact scheduled
/// outcomes. Neither form grants authority or independent confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionPlan {
    pub book_id: Id128,
    pub snapshot_seq: CommitSeq,
    pub security_policy_epoch: u64,
    pub period_code: String,
    pub from: PeriodState,
    pub to: PeriodState,
    pub principal_ref: VId,
    pub reason_code: u16,
    pub idempotency_key: Vec<u8>,
    pub description: Erasable<String>,
    /// The restatement case a Closed or Locked period reopens under
    /// ([`plan_case_reopen`]), by its number; `None` for every other
    /// transition. The proposal names it in `case_ref`, so approvers bind it.
    pub case: Option<u32>,
    pub opening_effects: Option<OpeningEffects>,
    prepared_proposal_digest: [u8; 32],
    authentication: [u8; 32],
}

/// The plan file's leading domain tag; the format is versioned after it.
pub const PLAN_DOMAIN: &[u8; 14] = b"fa:period-plan";
/// Version 2 removed the caller-supplied date. Version 3 authenticates the
/// book, reviewed proposal, period basis and policy epoch. Version 4 binds
/// an Open's actual staged outcomes and retains them with its publication.
/// Older ephemeral plans must be replanned; durable journal formats do not change.
const PLAN_VERSION: u16 = 4;
/// Version 5 is version 4 with the restatement case a Closed or Locked
/// period reopens under. Only such a plan is written as version 5, so every
/// plan has one encoding and an opening's retained version-4 plan still
/// reads as it was published.
const CASE_PLAN_VERSION: u16 = 5;
const MAX_PERIOD_PLAN_BYTES: usize = limits::MAX_BATCH_TEMPLATE_BYTES;

fn invalidated_plan(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::PLAN_INVALIDATED,
        exit::CONFLICT,
        message,
        "plan §10.4; fa-we7 (authenticated period-transition proposal)",
        "run the intended period transition with --dry-run again, review its unchanged plan and collect any required approvals before committing",
    )
}

impl TransitionPlan {
    /// The proposal this plan commits, dated by its period
    /// ([`transition_date`]); refused when the book's calendar has no such
    /// period.
    pub fn proposal(&self, book: &BookContext) -> Result<EntryPayload, Refusal> {
        if self.book_id != book.book_id {
            return Err(invalidated_plan("the period plan belongs to another book"));
        }
        let period = policy::calendar_period(book, &self.period_code)
            .ok_or_else(|| unknown_period(book, &self.period_code))?;
        Ok(under_case(
            transition_proposal(
                book,
                &period,
                self.from,
                self.to,
                self.principal_ref,
                self.reason_code,
                &self.idempotency_key,
                self.description.clone(),
            ),
            book,
            self.case,
        ))
    }

    /// The digest an approval of this authenticated plan binds. Changed
    /// bytes, a foreign book or a changed calendar cannot obtain a new
    /// approvable digest from an old artifact.
    pub fn proposal_digest(&self, book: &BookContext) -> Outcome<[u8; 32]> {
        if self.book_id != book.book_id
            || self
                .authentication(book)?
                .iter()
                .zip(self.authentication)
                .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
                != 0
        {
            return Ok(Err(invalidated_plan(
                "the period plan was not issued by this book or its authenticated fields changed",
            )));
        }
        let proposal = match self.proposal(book) {
            Ok(proposal) => proposal,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if proposal.proposal_digest()? != self.prepared_proposal_digest {
            return Ok(Err(invalidated_plan(
                "the book no longer reproduces the reviewed period-transition proposal",
            )));
        }
        Ok(Ok(self.prepared_proposal_digest))
    }

    fn write_body(&self, w: &mut Writer) {
        let version = match self.case {
            Some(_) => CASE_PLAN_VERSION,
            None => PLAN_VERSION,
        };
        w.fixed(PLAN_DOMAIN)
            .u16(version)
            .fixed(&self.book_id.0)
            .u64(self.snapshot_seq.0)
            .u64(self.security_policy_epoch)
            .str(&self.period_code)
            .u8(self.from.tag())
            .u8(self.to.tag())
            .u128(self.principal_ref.0)
            .u16(self.reason_code)
            .bytes(&self.idempotency_key);
        self.description.encode(w);
        if let Some(case) = self.case {
            w.u32(case);
        }
        w.fixed(&self.prepared_proposal_digest)
            .opt(self.opening_effects.as_ref(), |w, effects| {
                effects.encode(w)
            });
    }

    fn authentication(&self, book: &BookContext) -> Result<[u8; 32], EncodeError> {
        let key = fgdb_crypto::derive_key("fa:period-plan-authentication-key:v1", &book.seal_key.0);
        let mut w = Writer::new();
        self.write_body(&mut w);
        Ok(fgdb_crypto::keyed_hash(&key, &w.finish()?).0)
    }

    /// Domain, version, book, basis, policy epoch, period, from/to,
    /// principal, reason, key, sealed description, the case (version 5
    /// only), proposal digest, optional opening outcomes, then a book-key
    /// MAC over all preceding bytes.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        self.write_body(&mut w);
        w.fixed(&self.authentication);
        w.finish()
    }

    /// Decode a plan; refuses another format, an unknown version or state
    /// tag, and trailing bytes. Publication additionally authenticates the
    /// contents and checks the requested transition against the state machine.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if bytes.len() > MAX_PERIOD_PLAN_BYTES {
            return Err(r.invalid("plan.bytes"));
        }
        let domain: [u8; 14] = r.fixed("plan.domain")?;
        if domain != *PLAN_DOMAIN {
            return Err(r.invalid("plan.domain"));
        }
        let under_case = match r.u16("plan.version")? {
            PLAN_VERSION => false,
            CASE_PLAN_VERSION => true,
            _ => return Err(r.invalid("plan.version")),
        };
        let book_id = Id128(r.fixed("plan.book")?);
        let snapshot_seq = CommitSeq(r.u64("plan.snapshot_seq")?);
        let security_policy_epoch = r.u64("plan.security_policy_epoch")?;
        let period_code = r
            .str(limits::MAX_PERIOD_REF_BYTES, "plan.period")?
            .to_string();
        let mut state = |what: &'static str| {
            let tag = r.u8(what)?;
            PeriodState::from_tag(tag).ok_or_else(|| r.bad_tag(what, tag))
        };
        let from = state("plan.from")?;
        let to = state("plan.to")?;
        let plan = Self {
            book_id,
            snapshot_seq,
            security_policy_epoch,
            period_code,
            from,
            to,
            principal_ref: VId(r.u128("plan.principal")?),
            reason_code: r.u16("plan.reason")?,
            idempotency_key: r
                .bytes(limits::MAX_IDEMPOTENCY_KEY_BYTES, "plan.key")?
                .to_vec(),
            description: Erasable::decode(&mut r, limits::MAX_DESCRIPTION_BYTES)?,
            case: if under_case {
                Some(r.u32("plan.case")?)
            } else {
                None
            },
            prepared_proposal_digest: r.fixed("plan.proposal_digest")?,
            opening_effects: r.opt("plan.opening_effects", OpeningEffects::decode)?,
            authentication: r.fixed("plan.authentication")?,
        };
        r.finish()?;
        if plan.opening_effects.is_some() && !plan.is_for(PeriodTransition::Open) {
            return Err(Reader::new(bytes).invalid("plan.opening_effects"));
        }
        if plan.case.is_some() && !plan.is_for(PeriodTransition::Reopen { to: plan.to }) {
            return Err(Reader::new(bytes).invalid("plan.case"));
        }
        Ok(plan)
    }

    /// Whether `t` takes this plan's `from` to its `to`.
    #[must_use]
    pub fn is_for(&self, t: PeriodTransition) -> bool {
        matches!(transition(self.from, t), Ok(to) if to == self.to)
    }
}

/// Plan a transition without committing (R4): the period is read at the
/// head and the same unknown-period and state-machine refusals as
/// [`transition_period`] apply. Authority is not judged here; the commit
/// judges it, before any read. An Open prepared by this read-only function
/// is proposal-only: use [`plan_open_transition`] to obtain the mandatory
/// rehearsal of its monetary effects before publication. A Closed or Locked
/// period reopens only under a case, so its reopen is refused here, before
/// anyone is asked to approve it: use [`plan_case_reopen`].
#[allow(clippy::too_many_arguments)]
pub fn plan_transition<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    t: PeriodTransition,
    principal_ref: VId,
    reason_code: u16,
    idempotency_key: &[u8],
    description: Erasable<String>,
) -> Outcome<TransitionPlan> {
    plan_transition_in(
        db,
        book,
        period_code,
        t,
        principal_ref,
        reason_code,
        idempotency_key,
        description,
        None,
    )
}

/// Plan the reopen of a Closed or Locked period to `to` under restatement
/// case `case` (plan §7.3, §8.3): the case is Approved and affects the
/// period, and the proposal names it, so both approvers bind it. A case is
/// a whole-book record, so its reader must reach the whole book, checked
/// before the period or the case is read. [`transition_planned`] judges the
/// case again when it commits, and refuses an approver who prepared any of
/// the case's entries.
#[allow(clippy::too_many_arguments)]
pub fn plan_case_reopen<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    to: PeriodState,
    case: u32,
    principal_ref: VId,
    reason_code: u16,
    idempotency_key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<TransitionPlan> {
    let t = PeriodTransition::Reopen { to };
    if let Err(denial) = admit_case_read(book, principal_ref, capability) {
        return Ok(Err(policy::refusal(&denial)));
    }
    if let Err(refusal) =
        admit_transition_plan(db, book, period_code, t, principal_ref, capability)?
    {
        return Ok(Err(refusal));
    }
    plan_transition_in(
        db,
        book,
        period_code,
        t,
        principal_ref,
        reason_code,
        idempotency_key,
        description,
        Some(case),
    )
}

/// The authority to observe the restatement case a reopen names.
fn admit_case_read(
    book: &BookContext,
    principal: VId,
    capability: &Capability,
) -> Result<(), fa_policy::Denial> {
    fa_policy::admit_read(capability, principal, book.book_id)?;
    fa_policy::reach_class(
        capability,
        &fa_policy::Reach::whole_book(true),
        None,
        EntryClass::CASE_CONTROL,
    )
}

/// What a case given for a transition that takes none is told.
fn case_not_taken(period_code: &str, from: PeriodState, t: PeriodTransition) -> Refusal {
    Refusal::new(
        code::CASE_MEMBERSHIP,
        exit::REFUSAL,
        format!(
            "period `{period_code}` is {}: its {} is not taken under a restatement case",
            from.name(),
            transition_name(t)
        ),
        "plan §7.3 (only a Closed or Locked period reopens under a case)",
        "plan the transition without a case: `fa period reopen` takes `--case` only for a Closed or Locked period",
    )
    .at("period", period_code)
    .at("state", from.name())
}

#[allow(clippy::too_many_arguments)]
fn plan_transition_in<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    t: PeriodTransition,
    principal_ref: VId,
    reason_code: u16,
    idempotency_key: &[u8],
    description: Erasable<String>,
    case: Option<u32>,
) -> Outcome<TransitionPlan> {
    let Some(row) = db.vertex(period_vid(&book.calendar.id, period_code))? else {
        return Ok(Err(unknown_period(book, period_code)));
    };
    let from = state_from_scalar(crate::rows::prop(&row, property::STATE))
        .ok_or_else(|| KernelError::Corrupt(format!("period `{period_code}` state mirror")))?;
    let opening_date = crate::genesis::read_book_spec(db)?.and_then(|s| s.opening_date);
    if let Some(r) = kind_refusal(&row, period_code, t, opening_date)? {
        return Ok(Err(r));
    }
    let Ok(to) = transition(from, t) else {
        return Ok(Err(illegal_transition(period_code, from, t)?));
    };
    if let Some(r) = reason_refusal(t, reason_code)? {
        return Ok(Err(r));
    }
    match (case_reopen_rule(policy::steward()?, from, t), case) {
        (Some(rule), None) => return Ok(Err(case_required(rule, period_code, from, to))),
        (None, Some(_)) => return Ok(Err(case_not_taken(period_code, from, t))),
        (Some(_), Some(ordinal)) => {
            if let Err(r) = crate::case::reopening_case(db, book, ordinal, period_code)? {
                return Ok(Err(r));
            }
        }
        (None, None) => {}
    }
    let mut plan = TransitionPlan {
        book_id: book.book_id,
        snapshot_seq: db.frontier()?,
        security_policy_epoch: policy::security_policy_epoch(db)?,
        period_code: period_code.to_string(),
        from,
        to,
        principal_ref,
        reason_code,
        idempotency_key: idempotency_key.to_vec(),
        description,
        case,
        opening_effects: None,
        prepared_proposal_digest: [0; 32],
        authentication: [0; 32],
    };
    plan.prepared_proposal_digest = match plan.proposal(book) {
        Ok(proposal) => proposal.proposal_digest()?,
        Err(refusal) => return Ok(Err(refusal)),
    };
    plan.authentication = plan.authentication(book)?;
    Ok(Ok(plan))
}

/// Rehearse an Open and every scheduled reversal it would publish in the
/// same production transaction, then abort. Current whole-book Read, Close
/// and Post authority precede history hydration and every protected read.
/// The result binds the actual admitted monetary envelopes, the corroborated
/// tick, and the actual blocked outcomes; it never forecasts them from a
/// separate candidate scan. The plan itself is retained atomically only when
/// it is later committed through [`transition_planned`].
#[allow(clippy::too_many_arguments)]
pub async fn plan_open_transition<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period_code: &str,
    principal_ref: VId,
    reason_code: u16,
    idempotency_key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<TransitionPlan> {
    ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
    if let Err(denial) = fa_policy::admit_read(capability, principal_ref, book.book_id)
        .and_then(|()| {
            fa_policy::reach_class(
                capability,
                &fa_policy::Reach::whole_book(true),
                None,
                EntryClass::PERIOD_CONTROL,
            )
        })
        .and_then(|()| {
            fa_policy::require(
                capability,
                fa_policy::Op::Post,
                "rehearsing an Open's scheduled effects",
            )
        })
    {
        return Ok(Err(policy::refusal(&denial)));
    }
    if let Err(refusal) = admit_transition(
        db,
        book,
        period_code,
        PeriodTransition::Open,
        principal_ref,
        capability,
    )? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = policy::capability_admitted(db, book, capability)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let mut plan = match plan_transition(
        db,
        book,
        period_code,
        PeriodTransition::Open,
        principal_ref,
        reason_code,
        idempotency_key,
        description.clone(),
    )? {
        Ok(plan) => plan,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let prepared = match prepare_transition_in(
        db,
        ctx,
        book,
        period_code,
        PeriodTransition::Open,
        principal_ref,
        reason_code,
        idempotency_key,
        description,
        capability,
        &[],
        None,
    )? {
        Ok(prepared) => prepared,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let PreparedTransitionState::Staged(mut staged) = prepared.state else {
        return Ok(Err(invalidated_plan(
            "this period Open is already recorded; no new scheduled effects were rehearsed",
        )));
    };
    plan.snapshot_seq = staged.txn.basis();
    plan.opening_effects = Some(OpeningEffects {
        capability_commitment: capability.commitment().map_err(|e| {
            KernelError::Corrupt(format!("opening-plan capability commitment: {e}"))
        })?,
        tick: staged.opening_tick,
        minted: staged.minted.clone(),
        blocked: staged.blocked.clone(),
    });
    plan.authentication = plan.authentication(book)?;
    let bytes = plan.encode()?;
    if bytes.len() > MAX_PERIOD_PLAN_BYTES {
        staged.txn.abort();
        return Ok(Err(invalidated_plan(
            "the complete opening plan exceeds the portable plan byte bound",
        )));
    }
    // The preview also stages the same retention footprint its commit will
    // carry. No certificate, fragment, reversal, or control is published.
    let retention = opening_plan_retention(
        ctx,
        book,
        &plan,
        staged.control_entry,
        &mut staged.template_tracker,
    )?;
    let total_bytes = staged.template_tracker.total_bytes();
    if total_bytes > limits::MAX_BATCH_TEMPLATE_BYTES {
        staged.txn.abort();
        return Ok(Err(crate::batch::batch_byte_budget_refusal(
            total_bytes,
            None,
            staged.minted.len().saturating_add(1),
        )));
    }
    staged.txn.write_ordered(db, vec![retention])?;
    staged.txn.abort();
    Ok(Ok(plan))
}

/// Move one period along the state machine, journaled, under `capability`
/// and the cited `approvals` (see the module docs for the authority law).
#[allow(clippy::too_many_arguments)]
pub async fn transition_period<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period_code: &str,
    t: PeriodTransition,
    principal_ref: VId,
    reason_code: u16,
    idempotency_key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
    approvals: &[ApprovalRef],
) -> Outcome<Transitioned> {
    if let Err(denial) = fa_policy::admit_direct_write(capability) {
        return Ok(Err(policy::refusal(&denial)));
    }
    if let Err(refusal) = admit_transition(db, book, period_code, t, principal_ref, capability)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = policy::capability_admitted(db, book, capability)? {
        return Ok(Err(refusal));
    }
    // Common-key admission verifies a recovered legacy coverage marker.
    // Opening additionally needs the retained cash-reconciliation history
    // for due scheduled reversals. Hydrate only after the caller is admitted.
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    match prepare_transition(
        db,
        ctx,
        book,
        period_code,
        t,
        principal_ref,
        reason_code,
        idempotency_key,
        description,
        capability,
        approvals,
    )? {
        Ok(prepared) => prepared.commit(db, ctx).await,
        Err(refusal) => Ok(Err(refusal)),
    }
}

fn opening_plan_locator(book: &BookContext, bytes: &[u8]) -> (VId, [u8; 32]) {
    let digest = fa_model::domain_digest(b"fa:period-plan:v4", &[bytes]);
    let identity = fa_model::domain_digest(b"fa:vid:period-plan:v1", &[&book.book_id.0, &digest]);
    let mut low = [0; 16];
    low.copy_from_slice(&identity[..16]);
    (VId(u128::from_le_bytes(low)), digest)
}

/// Preserve the reviewed negative outcomes too: they are not monetary
/// entries and cannot be reconstructed by inspecting only minted reversals.
/// Roots and bounded fragments use the existing immutable object machinery.
fn opening_plan_retention(
    ctx: &PurposeContexts,
    book: &BookContext,
    plan: &TransitionPlan,
    control_entry: VId,
    tracker: &mut crate::batch::TemplateByteTracker,
) -> Result<WriteBatch, KernelError> {
    use crate::object::{self, ObjectKind};
    use crate::rows::scalar_bytes;
    let bytes = plan.encode()?;
    let (cvid, digest) = opening_plan_locator(book, &bytes);
    let mut batch = WriteBatch::new(relation::CITES);
    object::stage(
        &ctx.query(),
        &mut batch,
        book.book_id,
        cvid,
        label::CERTIFICATE,
        ObjectKind::PeriodPlan,
        &bytes,
    )?;
    let props = vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes(
                "opening plan",
                object::payload(ObjectKind::PeriodPlan, &bytes)?,
            )?,
        ),
        (
            property::FA_DIGEST,
            scalar_bytes("opening plan digest", digest.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("opening plan book", book.book_id.0.to_vec())?,
        ),
    ];
    tracker.record_object_stage(relation::CITES, &bytes);
    tracker.create_vertex(relation::CITES, cvid, 1, &props);
    tracker.add_edge(relation::CITES, &[]);
    batch.create_vertex(cvid, vec![label::CERTIFICATE], props);
    batch.add_edge(
        edge_id(relation::CITES, control_entry, cvid),
        control_entry,
        cvid,
        vec![],
    );
    Ok(batch)
}

fn recorded_opening_plan<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    plan: &TransitionPlan,
    control_entry: VId,
    recorded_at: CommitSeq,
) -> Result<bool, KernelError> {
    use crate::object::{self, ObjectKind};
    use crate::rows::prop;
    let Some(effects) = &plan.opening_effects else {
        return Ok(false);
    };
    let Some(before) = recorded_at.0.checked_sub(1).map(CommitSeq) else {
        return Ok(false);
    };
    let bytes = plan.encode()?;
    let (cvid, digest) = opening_plan_locator(book, &bytes);
    let Some(row) = db.vertex(cvid)? else {
        return Ok(false);
    };
    if row.labels.as_slice() != [label::CERTIFICATE]
        || row.retired_at.is_some()
        || row.created_at != recorded_at
        || row.props.len() != 3
        || !matches!(prop(&row, property::BOOK_ID), Some(CanonicalScalar::Bytes(value)) if value.as_slice() == book.book_id.0)
        || !matches!(prop(&row, property::FA_DIGEST), Some(CanonicalScalar::Bytes(value)) if value.as_slice() == digest)
        || db.vertex_at(cvid, before)?.is_some()
        || db.vertex_at(cvid, recorded_at)?.as_ref() != Some(&row)
        || object::read(
            db,
            &ctx.query(),
            book.book_id,
            &row,
            label::CERTIFICATE,
            ObjectKind::PeriodPlan,
            db.frontier()?,
            MAX_PERIOD_PLAN_BYTES,
        )? != bytes
    {
        return Ok(false);
    }
    let eid = edge_id(relation::CITES, control_entry, cvid);
    let Some(edge) = db.edge(eid)? else {
        return Ok(false);
    };
    if edge.entry.src != control_entry
        || edge.entry.dst != cvid
        || edge.entry.relation != relation::CITES
        || edge.entry.created_at != recorded_at
        || edge.entry.retired_at.is_some()
        || !edge.props.is_empty()
        || db.edge_at(eid, recorded_at)?.as_ref() != Some(&edge)
    {
        return Ok(false);
    }
    for (target, reversal) in &effects.minted {
        ctx.query()
            .checkpoint()
            .map_err(WriteTxnError::Interrupted)?;
        let Some(row) = db.vertex(reversal.vid)? else {
            return Ok(false);
        };
        let Some((entry, seq)) = crate::post::read_entry(db, reversal.vid)? else {
            return Ok(false);
        };
        if seq != recorded_at
            || row.retired_at.is_some()
            || db.vertex_at(reversal.vid, before)?.is_some()
            || db.vertex_at(reversal.vid, recorded_at)?.as_ref() != Some(&row)
            || entry.entry_ref(reversal.vid) != *reversal
            || entry.proposal.class != EntryClass::REVERSAL
            || !matches!(entry.proposal.origin,
                EntryOrigin::Schedule { trigger: fa_model::ScheduleTrigger::OpenPeriod { transition_ref }, .. }
                if transition_ref == control_entry)
            || entry.proposal.supersession.len() != 1
            || entry.proposal.supersession[0].target != *target
            || entry.proposal.supersession[0].kind != fa_model::SupersessionKind::Reverses
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Commit only the transition this book prepared. Authentication proves
/// preparation, not permission: current scope, principal, revocation,
/// expiry and segregation of duties are still checked by the normal kernel.
/// An approval may be published after preparation without invalidating it.
pub async fn transition_planned<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    plan: &TransitionPlan,
    t: PeriodTransition,
    capability: &Capability,
    approvals: &[ApprovalRef],
) -> Outcome<Transitioned> {
    transition_planned_in(db, ctx, book, plan, t, capability, approvals, None).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn transition_planned_for_close<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    plan: &TransitionPlan,
    t: PeriodTransition,
    capability: &Capability,
    approvals: &[ApprovalRef],
    completion: &crate::close_run::TaskCompletion,
) -> Outcome<Transitioned> {
    transition_planned_in(
        db,
        ctx,
        book,
        plan,
        t,
        capability,
        approvals,
        Some(completion),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn transition_planned_in<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    plan: &TransitionPlan,
    t: PeriodTransition,
    capability: &Capability,
    approvals: &[ApprovalRef],
    completion: Option<&crate::close_run::TaskCompletion>,
) -> Outcome<Transitioned> {
    ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
    if let Err(denial) = fa_policy::admit_direct_write(capability) {
        return Ok(Err(policy::refusal(&denial)));
    }
    if let Err(refusal) = admit_transition(
        db,
        book,
        &plan.period_code,
        t,
        plan.principal_ref,
        capability,
    )? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = policy::capability_admitted(db, book, capability)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = plan.proposal_digest(book)? {
        return Ok(Err(refusal));
    }
    if !plan.is_for(t) {
        return Ok(Err(invalidated_plan(
            "the requested transition is not the transition this plan reviewed",
        )));
    }
    if plan.case.is_some()
        && let Err(denial) = admit_case_read(book, plan.principal_ref, capability)
    {
        return Ok(Err(policy::refusal(&denial)));
    }
    if t == PeriodTransition::Open {
        let Some(effects) = &plan.opening_effects else {
            return Ok(Err(invalidated_plan(
                "this Open plan reviews only the transition proposal; rehearse its scheduled effects with the authorized opening planner before committing",
            )));
        };
        if let Err(denial) = fa_policy::admit_read(capability, plan.principal_ref, book.book_id)
            .and_then(|()| {
                fa_policy::reach_class(
                    capability,
                    &fa_policy::Reach::whole_book(true),
                    None,
                    EntryClass::PERIOD_CONTROL,
                )
            })
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Post,
                    "committing a reviewed Open's scheduled effects",
                )
            })
        {
            return Ok(Err(policy::refusal(&denial)));
        }
        if capability
            .commitment()
            .map_err(|e| KernelError::Corrupt(format!("opening-plan capability commitment: {e}")))?
            != effects.capability_commitment
        {
            return Ok(Err(invalidated_plan(
                "the opening plan was rehearsed under a different capability",
            )));
        }
    }
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    match prepare_transition_in(
        db,
        ctx,
        book,
        &plan.period_code,
        t,
        plan.principal_ref,
        plan.reason_code,
        &plan.idempotency_key,
        plan.description.clone(),
        capability,
        approvals,
        Some(plan),
    )? {
        Ok(mut prepared) => {
            if let Some(completion) = completion {
                let PreparedTransitionState::Staged(staged) = &mut prepared.state else {
                    return Ok(Err(invalidated_plan(
                        "the native transition was already committed outside this close task; completion cannot be attached retrospectively",
                    )));
                };
                if let Err(refusal) = completion.stage(
                    &mut staged.txn,
                    &mut staged.template_tracker,
                    db,
                    ctx,
                    book,
                    (staged.control_entry, None),
                )? {
                    prepared.abort();
                    return Ok(Err(refusal));
                }
            }
            let mut result = prepared.commit(db, ctx).await?;
            if let Ok(recorded) = &mut result
                && recorded.already_recorded
                && let Some(effects) = &plan.opening_effects
            {
                if !recorded_opening_plan(
                    db,
                    ctx,
                    book,
                    plan,
                    recorded.control_entry,
                    recorded.recorded_at,
                )? {
                    return Ok(Err(invalidated_plan(
                        "the recorded Open has no unchanged retained evidence for this exact opening plan",
                    )));
                }
                // The concurrent-winner path uses the ordinary transition
                // retry helper. Its reconstructed candidates are not the
                // retained receipt of which blocked candidates this plan
                // actually examined before its bounded stop.
                recorded.minted.clone_from(&effects.minted);
                recorded.blocked.clone_from(&effects.blocked);
            }
            Ok(result)
        }
        Err(refusal) => Ok(Err(refusal)),
    }
}

/// Check the complete suffix, not just the final state: moving a period
/// and restoring it cannot revive a reviewed plan. Other periods, approvals
/// and access receipts do not change this proposal's period/policy basis.
fn plan_basis_unchanged<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    plan: &TransitionPlan,
    through: CommitSeq,
) -> Result<bool, KernelError> {
    use fgdb_delta_types::{DeltaRow, ElementId};
    if through < plan.snapshot_seq {
        return Ok(false);
    }
    let pvid = period_vid(&book.calendar.id, &plan.period_code);
    let mut covered = plan.snapshot_seq;
    for batch in db.delta_since(plan.snapshot_seq)? {
        let seq = batch.commit_seq();
        if seq > through {
            break;
        }
        if covered.0.checked_add(1) != Some(seq.0) {
            return Ok(false);
        }
        for coordinate in batch.coordinate_entries() {
            for row in &coordinate.rows {
                ctx.query()
                    .checkpoint()
                    .map_err(WriteTxnError::Interrupted)?;
                let changed = match row {
                    DeltaRow::CreateVertex { vid, .. }
                    | DeltaRow::DeleteVertex { vid, .. }
                    | DeltaRow::LabelMembership { vid, .. } => {
                        *vid == pvid || *vid == crate::rows::book_root()
                    }
                    DeltaRow::Property {
                        elem: ElementId::Vertex(vid),
                        property: key,
                        ..
                    } => {
                        *vid == pvid
                            || (*vid == crate::rows::book_root()
                                && matches!(
                                    *key,
                                    property::SECURITY_POLICY_EPOCH | property::FA_PAYLOAD
                                ))
                    }
                    DeltaRow::ValidTime {
                        elem: ElementId::Vertex(vid),
                        ..
                    } => *vid == pvid || *vid == crate::rows::book_root(),
                    DeltaRow::CreateEdge { .. }
                    | DeltaRow::DeleteEdge { .. }
                    | DeltaRow::Property {
                        elem: ElementId::Edge(_),
                        ..
                    }
                    | DeltaRow::ValidTime {
                        elem: ElementId::Edge(_),
                        ..
                    } => false,
                    DeltaRow::Counter { .. }
                    | DeltaRow::Escrow { .. }
                    | DeltaRow::Sketch { .. }
                    | DeltaRow::Schema { .. }
                    | DeltaRow::Constraint { .. } => true,
                };
                if changed {
                    return Ok(false);
                }
            }
        }
        covered = seq;
    }
    Ok(covered == through)
}

/// Capability and coordinate admission shared by preparation and the async
/// history loader. This observes no period payload before scope admission.
fn admit_transition<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    transition: PeriodTransition,
    principal: VId,
    capability: &Capability,
) -> Outcome<Option<PeriodDef>> {
    let steward = policy::steward()?;
    let name = transition_name(transition);
    let op = steward.transition_op("PeriodControl", name).ok_or_else(|| {
        KernelError::Corrupt(format!(
            "sod_policy.toml registers no PeriodControl {name} rule; the transition is refused, never unconstrained"
        ))
    })?;
    let calendar_period = policy::calendar_period(book, period_code);
    let reached = [period_code];
    let through = calendar_period.as_ref().map(PeriodDef::last_day);
    if let Err(denial) = fa_policy::admit_preparation(
        capability,
        &Intent {
            principal,
            trunk: true,
            op,
            book: book.book_id,
            legs: &[],
        },
        &fa_policy::Reach {
            branch: Some(Id128::TRUNK),
            observes: fa_policy::Observes::Head,
            periods: Some(&reached),
            through,
            accounts: None,
        },
        None,
        Some(EntryClass::PERIOD_CONTROL),
    ) {
        return Ok(Err(policy::refusal(&denial)));
    }
    if let Err(refusal) = policy::current_at(db, book, capability)? {
        return Ok(Err(refusal));
    }
    Ok(Ok(calendar_period))
}

/// Capability and coordinate admission for read-only period transition planning
/// ([`plan_transition`], Doctrine 8). Admits either direct transition authority
/// ([`admit_transition`]) or a read-only session authorized for
/// [`EntryClass::PERIOD_CONTROL`] over `period_code` at the current head before
/// observing any period payload.
pub fn admit_transition_plan<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
    transition: PeriodTransition,
    principal: VId,
    capability: &Capability,
) -> Outcome<()> {
    let steward = policy::steward()?;
    let name = transition_name(transition);
    let op = steward.transition_op("PeriodControl", name).ok_or_else(|| {
        KernelError::Corrupt(format!(
            "sod_policy.toml registers no PeriodControl {name} rule; the transition is refused, never unconstrained"
        ))
    })?;
    if capability.holds(op) || !capability.holds(fa_policy::Op::Read) {
        return Ok(
            admit_transition(db, book, period_code, transition, principal, capability)?.map(|_| ()),
        );
    }
    let calendar_period = policy::calendar_period(book, period_code);
    let reached = [period_code];
    let through = calendar_period.as_ref().map(PeriodDef::last_day);
    if let Err(denial) = fa_policy::admit_read(capability, principal, book.book_id).and_then(|()| {
        fa_policy::reach_class(
            capability,
            &fa_policy::Reach {
                branch: Some(Id128::TRUNK),
                observes: fa_policy::Observes::Head,
                periods: Some(&reached),
                through,
                accounts: None,
            },
            None,
            EntryClass::PERIOD_CONTROL,
        )
    }) {
        return Ok(Err(policy::refusal(&denial)));
    }
    if let Err(refusal) = policy::current_at(db, book, capability)? {
        return Ok(Err(refusal));
    }
    Ok(Ok(()))
}

/// Read the selected period version for a transition's generated request key.
/// Apply the same current authority and reach as the transition before reading
/// the period row; direct writes additionally require [`fa_policy::admit_direct_write`]
/// while `plan_only` previews admit `requires_dry_run` preparation capabilities.
#[allow(clippy::too_many_arguments)]
pub fn period_transition_version<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period_code: &str,
    transition: PeriodTransition,
    principal: VId,
    capability: &Capability,
    plan_only: bool,
) -> Outcome<Option<CommitSeq>> {
    ctx.query()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    if !plan_only && let Err(denial) = fa_policy::admit_direct_write(capability) {
        return Ok(Err(policy::refusal(&denial)));
    }
    if let Err(refusal) =
        admit_transition(db, book, period_code, transition, principal, capability)?
    {
        return Ok(Err(refusal));
    }
    let Some(row) = db.vertex(period_vid(&book.calendar.id, period_code))? else {
        return Ok(Ok(None));
    };
    let period = crate::rows::PeriodRow::decode(&row)?;
    if !row.labels.contains(&label::PERIOD)
        || period.calendar_id != book.calendar.id
        || period.code != period_code
    {
        return Err(KernelError::Corrupt(format!(
            "period `{period_code}` identity"
        )));
    }
    Ok(Ok(Some(period.created_at)))
}

/// Stage the production transition without publishing it. Its witnesses
/// remain pinned while another prepared operation is allowed to commit;
/// [`PreparedTransition::commit`] validates those original witnesses.
/// Recovered legacy-key coverage and scheduled reversals require retained
/// native history; [`transition_period`] loads it after authority admission.
#[allow(clippy::too_many_arguments)]
pub fn prepare_transition<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period_code: &str,
    t: PeriodTransition,
    principal_ref: VId,
    reason_code: u16,
    idempotency_key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
    approvals: &[ApprovalRef],
) -> Outcome<PreparedTransition> {
    prepare_transition_in(
        db,
        ctx,
        book,
        period_code,
        t,
        principal_ref,
        reason_code,
        idempotency_key,
        description,
        capability,
        approvals,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_transition_in<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period_code: &str,
    t: PeriodTransition,
    principal_ref: VId,
    reason_code: u16,
    idempotency_key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
    approvals: &[ApprovalRef],
    expected_plan: Option<&TransitionPlan>,
) -> Outcome<PreparedTransition> {
    ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
    let calendar_period =
        match admit_transition(db, book, period_code, t, principal_ref, capability)? {
            Ok(period) => period,
            Err(refusal) => return Ok(Err(refusal)),
        };
    let name = transition_name(t);

    let pvid = period_vid(&book.calendar.id, period_code);
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    // Open rehearsals also stage this exact transaction and then abort it.
    // Witness current authority here; commit checks publication admission
    // against the capability sealed inside StagedTransition.
    if let Err(r) = policy::capability_authority_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    let evid = entry_vid(
        book.book_id,
        &principal_ref.0.to_le_bytes(),
        idempotency_key,
    );
    // Admission above authorizes the requested period, not an existing
    // same-key Entry. Judge its reach from scalar metadata before reading
    // either its outcome claim or its canonical payload.
    if capability.is_scoped()
        && txn.vertex_has_label(db, evid, label::ENTRY)?.is_some()
        && !policy::entry_in_scope_by_metadata(&txn, db, book, capability, None, evid)?
    {
        txn.abort();
        return Ok(Err(crate::outcome::key_conflict()));
    }
    if let Err(refusal) = crate::outcome::witness_named_key(
        &txn,
        db,
        book.book_id,
        principal_ref,
        idempotency_key,
        evid,
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let epoch = policy::epoch_witness(&txn, db)?;

    crate::op_witness::record_point_read(1);
    crate::op_witness::record_witness(1);
    let Some(row) = txn.vertex(db, pvid)? else {
        txn.abort();
        return Ok(Err(unknown_period(book, period_code)));
    };
    let from = state_from_scalar(crate::rows::prop(&row, property::STATE))
        .ok_or_else(|| KernelError::Corrupt(format!("period `{period_code}` state mirror")))?;
    let opening_date = crate::genesis::opening_date_in(&txn, db)?;
    if let Some(r) = kind_refusal(&row, period_code, t, opening_date)? {
        txn.abort();
        return Ok(Err(r));
    }
    // Period creation generates every period a book holds from its
    // calendar, so the calendar dates this control.
    let Some(period) = calendar_period else {
        txn.abort();
        return Err(KernelError::Corrupt(format!(
            "period `{period_code}` is held but calendar `{}` does not define it",
            book.calendar.id
        )));
    };
    if let Some(plan) = expected_plan {
        if let Some(existing) = txn.vertex(db, evid)? {
            let basis = txn.basis();
            txn.abort();
            let Some(before) = existing.created_at.0.checked_sub(1).map(CommitSeq) else {
                return Ok(Err(invalidated_plan(
                    "the planned outcome has no creating prefix",
                )));
            };
            let Some((stored, recorded_at)) = crate::post::read_entry(db, evid)? else {
                return Ok(Err(invalidated_plan("the planned outcome is unavailable")));
            };
            if stored.proposal_digest != plan.prepared_proposal_digest
                || stored.proposal
                    != plan.proposal(book).map_err(|r| {
                        KernelError::Corrupt(format!("authenticated period plan: {}", r.message))
                    })?
                || recorded_at != existing.created_at
                || policy::security_policy_epoch_at(db, before)? != plan.security_policy_epoch
                || !plan_basis_unchanged(db, ctx, book, plan, before)?
                || (plan.opening_effects.is_some()
                    && !recorded_opening_plan(db, ctx, book, plan, evid, recorded_at)?)
            {
                return Ok(Err(invalidated_plan(
                    "the recorded identity is not the unchanged reviewed period transition",
                )));
            }
            return match recorded_proposal_or_conflict(
                db,
                book,
                &existing,
                period_code,
                t,
                &stored.proposal,
                &plan.prepared_proposal_digest,
                approvals,
                plan.opening_effects.as_ref(),
            )? {
                Ok(recorded) => Ok(Ok(PreparedTransition {
                    state: PreparedTransitionState::AlreadyRecorded { basis, recorded },
                })),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        if from != plan.from
            || transition(from, t) != Ok(plan.to)
            || epoch != plan.security_policy_epoch
            || !plan_basis_unchanged(db, ctx, book, plan, txn.basis())?
        {
            txn.abort();
            return Ok(Err(invalidated_plan(
                "the reviewed period or security policy changed after this plan was prepared",
            )));
        }
    }
    let Ok(to) = transition(from, t) else {
        // When `t` is not admissible from the period's current state `from`,
        // check whether `evid` already recorded this `(period_code, t)`
        // transition (FA-INV-09, fa-l93 D13): if so, return the recorded
        // outcome on an identical retry or an idempotency conflict when the
        // retry changed its reason or description; if `evid` is absent or
        // recorded a different transition, the state-machine refusal stands.
        if let Some(existing) = txn.vertex(db, evid)?
            && existing_names_transition(&existing, book, period_code, t)?
        {
            let basis = txn.basis();
            txn.abort();
            return match recorded_or_conflict(
                db,
                book,
                &existing,
                &period,
                t,
                principal_ref,
                reason_code,
                idempotency_key,
                &description,
                approvals,
            )? {
                Ok(recorded) => Ok(Ok(PreparedTransition {
                    state: PreparedTransitionState::AlreadyRecorded { basis, recorded },
                })),
                Err(r) => Ok(Err(r)),
            };
        }
        txn.abort();
        return Ok(Err(illegal_transition(period_code, from, t)?));
    };
    if let Some(existing) = txn.vertex(db, evid)? {
        let basis = txn.basis();
        txn.abort();
        return match recorded_or_conflict(
            db,
            book,
            &existing,
            &period,
            t,
            principal_ref,
            reason_code,
            idempotency_key,
            &description,
            approvals,
        )? {
            Ok(recorded) => Ok(Ok(PreparedTransition {
                state: PreparedTransitionState::AlreadyRecorded { basis, recorded },
            })),
            Err(r) => Ok(Err(r)),
        };
    }

    // A legacy target-derived entry may have no modern claim. Only the
    // authenticated complete recovery can prove this common key was unused;
    // an ordinary transition never scans or rewrites old journal history.
    let outcome = fa_model::intent_outcome_vid(
        book.book_id,
        &principal_ref.0.to_le_bytes(),
        idempotency_key,
    );
    if let Err(refusal) = crate::outcome::require_unused_legacy_key(&txn, db, book, outcome)? {
        txn.abort();
        return Ok(Err(refusal));
    }

    // A fresh transition names a reason its scope registers (fa-cvg).
    // Outcome recognition stays first: an identical retry returns the
    // recorded outcome, including one recorded before this law.
    if let Some(r) = reason_refusal(t, reason_code)? {
        txn.abort();
        return Ok(Err(r));
    }
    // Only a plan carries a case (`transition_planned` admitted its read): the
    // case is judged again here, as this transaction reads it.
    let case = expected_plan.and_then(|plan| plan.case);
    let case_preparers = match (case_reopen_rule(policy::steward()?, from, t), case) {
        (None, None) => None,
        (Some(rule), None) => {
            txn.abort();
            return Ok(Err(case_required(rule, period_code, from, to)));
        }
        (None, Some(_)) => {
            txn.abort();
            return Ok(Err(case_not_taken(period_code, from, t)));
        }
        (Some(_), Some(ordinal)) => {
            match crate::case::witness_reopening_case(&txn, db, book, ordinal, period_code)? {
                Ok(preparers) => Some(preparers),
                Err(r) => {
                    txn.abort();
                    return Ok(Err(r));
                }
            }
        }
    };
    let proposal = under_case(
        transition_proposal(
            book,
            &period,
            from,
            to,
            principal_ref,
            reason_code,
            idempotency_key,
            description,
        ),
        book,
        case,
    );
    if let Some(control) = &proposal.control
        && let Err(r) = policy::validate_control_scope(
            proposal.class,
            control,
            Some(proposal.effective_date),
            proposal.effective_period.as_ref(),
        )
    {
        txn.abort();
        return Ok(Err(r));
    }
    let proposal_digest = proposal.proposal_digest()?;
    // Segregation of duties for this transition from this state (plan §14.3):
    // every cited approval is a witnessed Approval of exactly this proposal
    // under the current epoch, judged by the registered rule. The case's
    // preparers decide `case_preparer`.
    let key = fa_policy::sod::control_key("PeriodControl", Some(from), name);
    let preparer = Party::for_capability(principal_ref, capability);
    if let Err(r) = policy::authorize_approvals_in(
        &txn,
        db,
        book,
        approvals,
        &proposal_digest,
        epoch,
        &key,
        0,
        preparer,
        case_preparers.as_ref(),
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let entry = proposal.clone().seal(approvals.to_vec(), None)?;

    let mut batch = WriteBatch::new(relation::IN_PERIOD);
    batch.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut batch, &entry, evid)?;
    batch.compare_and_set_vertex_property(
        pvid,
        property::STATE,
        Some(CanonicalScalar::Int(i64::from(from.tag()))),
        CanonicalScalar::Int(i64::from(to.tag())),
        WriteMismatchPolicy::AbortWrite,
    );
    batch.add_edge(edge_id(relation::IN_PERIOD, evid, pvid), evid, pvid, vec![]);
    // Plan §7.6 rule (b): opening a period mints, in this commit, the
    // scheduled reversals dated in it whose date the latest committed tick
    // has reached — so a scheduled reversal never meets a Future period.
    let (opening_tick, minted, blocked, mut batches, mut template_tracker) = if t
        == PeriodTransition::Open
    {
        // The trigger is this transition's own control entry; the minted
        // reversals are the book's (its System principal). The executor is
        // this transition, admitted under `close` at the head of this
        // function. Every due effect additionally requires its executor's
        // current Post authority, amount/scope limits and daily budget.
        match crate::schedule::mint_on_open(&mut txn, db, ctx, book, capability, period_code, evid)?
        {
            Ok(mints) => {
                let tracker = mints.template_tracker()?;
                let opening_tick = mints.opening_tick;
                let minted = mints.minted.clone();
                let blocked = mints.blocked.clone();
                (
                    opening_tick,
                    minted,
                    blocked,
                    mints.into_batches()?,
                    tracker,
                )
            }
            Err(r) => {
                txn.abort();
                return Ok(Err(r));
            }
        }
    } else {
        (
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            crate::batch::TemplateByteTracker::default(),
        )
    };
    template_tracker.create_vertex(relation::IN_PERIOD, evid, 1, &entry_mirrors(&entry)?);
    template_tracker.set_vertex_property(
        relation::IN_PERIOD,
        pvid,
        property::STATE,
        Some(CanonicalScalar::Int(i64::from(from.tag()))),
        Some(CanonicalScalar::Int(i64::from(to.tag()))),
    );
    template_tracker.add_edge(relation::IN_PERIOD, &[]);
    if let Some(plan) = expected_plan
        && let Some(effects) = &plan.opening_effects
    {
        if opening_tick != effects.tick || minted != effects.minted || blocked != effects.blocked {
            txn.abort();
            return Ok(Err(invalidated_plan(
                "the opening's actual scheduled reversals, blocked outcomes or corroborated tick changed since review; no transition or reversal was published",
            )));
        }
        batches.push(opening_plan_retention(
            ctx,
            book,
            plan,
            evid,
            &mut template_tracker,
        )?);
    }
    batches.insert(0, batch);
    txn.write_ordered(db, batches)?;
    // Count the canonical control claim from the very overlay that staged
    // it, including any future additive claim fields rather than duplicating
    // the durable codec here.
    let claim = txn.vertex(db, outcome)?.ok_or_else(|| {
        KernelError::Corrupt("a staged period control has no outcome claim".into())
    })?;
    let claim_props = scalar_props(&claim.props).ok_or_else(|| {
        KernelError::Corrupt("a staged period control's outcome claim is not scalar".into())
    })?;
    template_tracker.create_vertex(
        relation::IN_PERIOD,
        outcome,
        claim.labels.len(),
        &claim_props,
    );
    let total_bytes = template_tracker.total_bytes();
    if total_bytes > limits::MAX_BATCH_TEMPLATE_BYTES {
        txn.abort();
        return Ok(Err(crate::batch::batch_byte_budget_refusal(
            total_bytes,
            None,
            minted.len().saturating_add(1),
        )));
    }
    Ok(Ok(PreparedTransition {
        state: PreparedTransitionState::Staged(Box::new(StagedTransition {
            txn,
            book: book.clone(),
            capability: capability.clone(),
            period: period_code.to_string(),
            transition: t,
            from,
            to,
            control_entry: evid,
            proposal,
            proposal_digest,
            approvals: approvals.to_vec(),
            minted,
            blocked,
            opening_tick,
            template_tracker,
        })),
    }))
}

/// One committed `PeriodControl` transition entry on a fiscal period (`fa explain period`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodTransitionRecord {
    pub entry_vid: VId,
    pub entry_digest: [u8; 32],
    pub recorded_at: CommitSeq,
    pub effective_date: DateDay,
    pub from: PeriodState,
    pub to: PeriodState,
    pub reason_code: u16,
    /// The restatement case a Closed or Locked period reopened under.
    pub case_ref: Option<VId>,
    pub principal_ref: VId,
    pub approvals: Vec<ApprovalRef>,
}

/// Read the ordered `PeriodControl` transition entries for `period_code`,
/// sorted by `(recorded_at, entry_vid)`.
pub fn period_transitions<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
) -> Result<Vec<PeriodTransitionRecord>, KernelError> {
    let pvid = period_vid(&book.calendar.id, period_code);
    let mut out = Vec::new();
    for evid in db.in_neighbours(pvid, relation::IN_PERIOD)? {
        let Some(row) = db.vertex(evid)? else {
            continue;
        };
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let Some((entry, recorded_at)) = crate::post::read_entry(db, evid)? else {
            continue;
        };
        if entry.proposal.book_id != book.book_id {
            continue;
        }
        let Some(ControlPayload::PeriodTransition {
            period_ref,
            from,
            to,
            reason_code,
            case_ref,
        }) = &entry.proposal.control
        else {
            continue;
        };
        if period_ref.code != period_code {
            continue;
        }
        let from_state = PeriodState::from_tag(*from).ok_or_else(|| {
            KernelError::Corrupt(format!(
                "period transition entry {:032x} bad from tag",
                evid.0
            ))
        })?;
        let to_state = PeriodState::from_tag(*to).ok_or_else(|| {
            KernelError::Corrupt(format!(
                "period transition entry {:032x} bad to tag",
                evid.0
            ))
        })?;
        out.push(PeriodTransitionRecord {
            entry_vid: evid,
            entry_digest: entry.entry_digest,
            recorded_at,
            effective_date: entry.proposal.effective_date,
            from: from_state,
            to: to_state,
            reason_code: *reason_code,
            case_ref: *case_ref,
            principal_ref: entry.proposal.principal_ref,
            approvals: entry.approvals,
        });
    }
    out.sort_by_key(|r| (r.recorded_at, r.entry_vid));
    Ok(out)
}

/// The `AS ORIGINALLY REPORTED` coordinate of one period (plan §7.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginallyReported {
    pub period: String,
    /// The known-at sequence every read `AS ORIGINALLY REPORTED` pins.
    pub known_at: CommitSeq,
    /// The control entry that fixed it.
    pub basis: ReportedBasis,
}

/// What fixed a period's `AS ORIGINALLY REPORTED` coordinate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportedBasis {
    /// The period's first `StatementIssuance`: the coordinate is the
    /// `certified_at` of the certificate it issued.
    Issuance(Box<crate::issuance::IssuanceRecord>),
    /// No issuance: the period's first `Lock`, at its recorded sequence.
    Lock(PeriodTransitionRecord),
}

/// Where `AS ORIGINALLY REPORTED` pins a period's reads (plan §7.4): the
/// known-at of the certificate the period's first `StatementIssuance`
/// issued and, absent any issuance, its first `Lock` transition, never its
/// first `Close`, because `Closed` admits audit adjustments by design. A
/// period neither issued nor locked was never reported, which is a refusal,
/// not HEAD.
pub fn originally_reported<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period_code: &str,
) -> Outcome<OriginallyReported> {
    if db
        .vertex(period_vid(&book.calendar.id, period_code))?
        .is_none()
    {
        return Ok(Err(unknown_period(book, period_code)));
    }
    if let Some(first) = crate::issuance::first_issuance(db, book, period_code)? {
        return Ok(Ok(OriginallyReported {
            period: period_code.to_string(),
            known_at: first.issuance.certified_at,
            basis: ReportedBasis::Issuance(Box::new(first)),
        }));
    }
    let first_lock = period_transitions(db, book, period_code)?
        .into_iter()
        .find(|t| t.to == PeriodState::Locked);
    Ok(match first_lock {
        Some(lock) => Ok(OriginallyReported {
            period: period_code.to_string(),
            known_at: lock.recorded_at,
            basis: ReportedBasis::Lock(lock),
        }),
        None => Err(Refusal::new(
            code::NOT_ORIGINALLY_REPORTED,
            exit::REFUSAL,
            format!(
                "period `{period_code}` has no Lock transition and no statement issuance, so nothing was originally reported (an opening period born Locked has neither)"
            ),
            "plan §7.4 (AS ORIGINALLY REPORTED pins the first StatementIssuance, else the first Lock; never the first Close)",
            format!(
                "read the period as currently stated (omit --as-originally-reported); record the statements that left the entity with `fa statement issue --certificate C:<oid> --for {period_code} --issued-to <audience> --dry-run`, or lock the period once it is final: fa period lock {period_code} --reason AuditComplete --yes"
            ),
        )),
    })
}

/// One fiscal period's refolded state vs its stored `Period.state` mirror (`fa verify periods`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodCheck {
    pub code: String,
    pub fiscal_year: i32,
    pub ordinal: u16,
    pub kind: PeriodKind,
    pub born_state: PeriodState,
    pub stored_state: Option<PeriodState>,
    pub refolded_state: PeriodState,
    pub transitions: usize,
    pub green: bool,
}

/// Comparison of retained period declarations and transitions with `Period`
/// states and mirrors (`fa verify periods`, plan §7.3, FA-INV-02
/// `lifecycle-by-transition`). Complete journal integrity is a separate check
/// by [`crate::verify_entry_history`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodVerification {
    pub known_at: CommitSeq,
    pub periods_checked: usize,
    /// Version-1 periods checked against the old calendar-derived baseline.
    /// They have no recorded creation principal or independently enumerable
    /// birth declarations; a wholly missing legacy year cannot be discovered.
    pub legacy_periods: usize,
    pub transitions_checked: usize,
    pub periods: Vec<PeriodCheck>,
    pub drift: Vec<String>,
}

impl PeriodVerification {
    #[must_use]
    pub fn is_green(&self) -> bool {
        self.drift.is_empty()
    }
}

/// A recorded transition whose approvals are judged once every record of the
/// journal has been read.
struct RecordedTransition {
    recorded_at: CommitSeq,
    entry: VId,
    code: String,
    from: PeriodState,
    to: PeriodState,
    step: PeriodTransition,
    /// The case it was taken under, where the period law asks for one.
    case: Option<VId>,
    preparer: VId,
    approvals: Vec<fa_model::ApprovalRef>,
    proposal_digest: [u8; 32],
}

/// The one transition that leads from `from` to `to`, if the period law has it.
fn step_between(from: PeriodState, to: PeriodState) -> Option<PeriodTransition> {
    [
        PeriodTransition::Open,
        PeriodTransition::SoftClose,
        PeriodTransition::Close,
        PeriodTransition::Lock,
        PeriodTransition::Reopen {
            to: PeriodState::Open,
        },
        PeriodTransition::Reopen {
            to: PeriodState::SoftClosed,
        },
    ]
    .into_iter()
    .find(|t| transition(from, *t) == Ok(to))
}

/// Refold every `Period` vertex's state from its retained birth declaration
/// and its retained `PeriodControl` transition stream at `known_at` (or HEAD
/// when `None`), comparing it against the stored `Period` mirrors and `IN_BOOK` /
/// `IN_PERIOD` topology (plan §7.3, FA-INV-02 `lifecycle-by-transition`).
/// This validates declaration projections. Complete journal integrity also
/// requires [`crate::verify_entry_history`] at the same prefix: retiring both
/// a fiscal year's control and all its projections can hide that year from
/// this visible-row comparison.
///
/// It does not ask who approved a transition: a state that was reached
/// without approval is still the state the journal records, and the reads that
/// only need the projection must not stop at it. That question is
/// [`verify_periods_and_approvals`].
///
/// Version-1 books retain their original calendar-derived baseline for rows
/// preceding their earliest retained CreatePeriods control. This legacy
/// check cannot prove creation provenance or discover a wholly missing old
/// fiscal year; `legacy_periods` makes that narrower coverage explicit.
pub fn verify_periods<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    known_at: Option<CommitSeq>,
) -> Result<PeriodVerification, KernelError> {
    Ok(check_periods(db, book, known_at, None)?.0)
}

/// [`verify_periods`], and the approvals recorded with each transition judged
/// again as its commit judged them (plan §14.3): a lock or a reopen without
/// the approvals its rule asks for is drift, whoever wrote it. `signatures`
/// computes every approval's signature. Also returns what was judged and what
/// of it the journal alone does not show.
pub fn verify_periods_and_approvals<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    known_at: Option<CommitSeq>,
    signatures: &dyn fa_policy::SignatureVerifier,
) -> Result<(PeriodVerification, policy::ApprovalsJudged), KernelError> {
    check_periods(db, book, known_at, Some(signatures))
}

fn check_periods<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    known_at: Option<CommitSeq>,
    signatures: Option<&dyn fa_policy::SignatureVerifier>,
) -> Result<(PeriodVerification, policy::ApprovalsJudged), KernelError> {
    use std::collections::{BTreeMap, BTreeSet};

    let known_at = known_at.unwrap_or(db.frontier()?);
    let rows: Vec<_> = crate::op_witness::vertices_at(db, known_at)?
        .into_iter()
        .map(|row| row.seen_at(known_at))
        .collect();
    let edges = crate::op_witness::edges_at(db, known_at)?;
    let bvid = crate::rows::book_root();
    let root_row = rows
        .iter()
        .find(|r| r.vid == bvid && r.labels.contains(&label::BOOK))
        .ok_or_else(|| {
            KernelError::Corrupt(format!(
                "periods need a book: no genesis row at sequence {}",
                known_at.0
            ))
        })?;
    let spec_bytes = crate::rows::bytes(root_row, property::FA_PAYLOAD, "book._fa_payload")?;
    let spec = crate::genesis::BookSpec::decode(&spec_bytes)?;
    let legacy_genesis = spec_bytes.starts_with(&1_u16.to_le_bytes());
    let classes =
        fa_registry::EntryClasses::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let matrix = fa_registry::Admissibility::embedded(&classes)
        .map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let pre_opening = matrix
        .pre_opening()
        .ok_or_else(|| KernelError::Corrupt("admissibility.toml has no pre_opening rule".into()))?;

    let mut in_book_periods: BTreeSet<VId> = BTreeSet::new();
    let mut in_period_by_entry: BTreeMap<VId, BTreeSet<VId>> = BTreeMap::new();
    for edge in &edges {
        let e = &edge.entry;
        if e.relation == relation::IN_BOOK
            && e.dst == bvid
            && e.eid == edge_id(relation::IN_BOOK, e.src, bvid)
            && edge.props.is_empty()
        {
            in_book_periods.insert(e.src);
        } else if e.relation == relation::IN_PERIOD
            && e.eid == edge_id(relation::IN_PERIOD, e.src, e.dst)
            && edge.props.is_empty()
        {
            in_period_by_entry.entry(e.src).or_default().insert(e.dst);
        }
    }

    let mut drift: Vec<String> = Vec::new();
    let births = match crate::period_creation::births_from_rows(db, &rows, book, known_at) {
        Ok(births) => births,
        Err(error) => {
            drift.push(error.to_string());
            BTreeMap::new()
        }
    };
    for birth in births.values() {
        if !in_book_periods.contains(&birth.control_entry) {
            drift.push(format!(
                "period creation {:032x} is missing its IN_BOOK edge",
                birth.control_entry.0
            ));
        }
    }
    let steward = policy::steward()?;
    // Every transition with what it was taken on, when each case took each
    // state, and who prepared its entries: a transition's case and, when
    // asked, its approvals are judged once every record has been read.
    let mut recorded: Vec<RecordedTransition> = Vec::new();
    let mut case_steps: BTreeMap<(VId, u8), CommitSeq> = BTreeMap::new();
    let mut case_preparers: BTreeMap<VId, BTreeSet<VId>> = BTreeMap::new();
    let mut transitions_checked: usize = 0;
    let mut transitions_by_period: BTreeMap<
        String,
        Vec<(CommitSeq, VId, PeriodState, PeriodState)>,
    > = BTreeMap::new();

    for row in &rows {
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let entry = match crate::entry_storage::decode_at(db, row, known_at) {
            Ok(e) => e,
            Err(e) => {
                drift.push(format!("entry {:032x} payload: {e}", row.vid.0));
                continue;
            }
        };
        let is_period_control_class = entry.proposal.class == EntryClass::PERIOD_CONTROL;
        match &entry.proposal.control {
            Some(ControlPayload::PeriodTransition {
                period_ref,
                from,
                to,
                case_ref,
                ..
            }) => {
                transitions_checked += 1;
                if !is_period_control_class {
                    drift.push(format!(
                        "entry {:032x} carries PeriodTransition payload under class {:?}",
                        row.vid.0, entry.proposal.class
                    ));
                }
                if entry.proposal.book_id != book.book_id
                    || entry.proposal.branch_id != Id128::TRUNK
                {
                    drift.push(format!(
                        "period transition entry {:032x} coordinate disagrees with trunk book",
                        row.vid.0
                    ));
                }
                if period_ref.calendar != book.calendar.id {
                    drift.push(format!(
                        "period transition entry {:032x} names calendar `{}`, expected `{}`",
                        row.vid.0, period_ref.calendar, book.calendar.id
                    ));
                }
                if entry.proposal.effective_period.as_ref() != Some(period_ref) {
                    drift.push(format!(
                        "period transition entry {:032x} effective_period disagrees with control payload `{}`",
                        row.vid.0, period_ref.code
                    ));
                }
                let expected_evid = entry_vid(
                    book.book_id,
                    &entry.proposal.principal_ref.0.to_le_bytes(),
                    &entry.proposal.idempotency_key,
                );
                if row.vid != expected_evid {
                    drift.push(format!(
                        "period transition entry {:032x} identity disagrees with derived {:032x}",
                        row.vid.0, expected_evid.0
                    ));
                }
                for (key, value) in entry_mirrors(&entry)? {
                    if crate::rows::prop(row, key) != Some(&value) {
                        drift.push(format!(
                            "period transition entry {:032x} mirror {} disagrees with payload",
                            row.vid.0, key.0
                        ));
                    }
                }
                let expected_pvid = period_vid(&book.calendar.id, &period_ref.code);
                let linked = in_period_by_entry.get(&row.vid);
                if !linked.is_some_and(|set| set.len() == 1 && set.contains(&expected_pvid)) {
                    drift.push(format!(
                        "period transition entry {:032x} is missing its IN_PERIOD edge to period `{}` ({:032x})",
                        row.vid.0, period_ref.code, expected_pvid.0
                    ));
                }
                let from_state = PeriodState::from_tag(*from);
                let to_state = PeriodState::from_tag(*to);
                match (from_state, to_state) {
                    (Some(f), Some(t)) => {
                        // The period law dates the control (fa-87r).
                        match policy::calendar_period(book, &period_ref.code) {
                            Some(def)
                                if entry.proposal.effective_date == transition_date(&def, f) => {}
                            Some(def) => drift.push(format!(
                                "period transition entry {:032x} is dated {}; the period law dates `{}` {} -> {} on {}",
                                row.vid.0,
                                entry.proposal.effective_date.render(),
                                period_ref.code,
                                f.name(),
                                t.name(),
                                transition_date(&def, f).render()
                            )),
                            None => drift.push(format!(
                                "period transition entry {:032x} names period `{}`, which calendar `{}` does not define",
                                row.vid.0, period_ref.code, book.calendar.id
                            )),
                        }
                        // Only a Closed or Locked period reopens under a
                        // case, and it never reopens without one (plan §7.3).
                        let reopen = PeriodTransition::Reopen { to: t };
                        let bound = transition(f, reopen) == Ok(t)
                            && case_reopen_rule(steward, f, reopen).is_some();
                        match case_ref {
                            Some(_) if bound => {}
                            Some(case) => drift.push(format!(
                                "period transition entry {:032x} takes `{}` {} -> {} under case {:032x}, and only a Closed or Locked period reopens under a case",
                                row.vid.0,
                                period_ref.code,
                                f.name(),
                                t.name(),
                                case.0
                            )),
                            None if bound => drift.push(format!(
                                "period transition entry {:032x} reopens `{}` from {} without the restatement case that authorizes it",
                                row.vid.0,
                                period_ref.code,
                                f.name()
                            )),
                            None => {}
                        }
                        // Without its case nothing says who may not approve a
                        // reopen, and an illegal step has no rule: both are
                        // drift already.
                        let case = case_ref.filter(|_| bound);
                        if case.is_some() == bound
                            && let Some(step) = step_between(f, t)
                        {
                            recorded.push(RecordedTransition {
                                recorded_at: row.created_at,
                                entry: row.vid,
                                code: period_ref.code.clone(),
                                from: f,
                                to: t,
                                step,
                                case,
                                preparer: entry.proposal.principal_ref,
                                approvals: entry.approvals.clone(),
                                proposal_digest: entry.proposal.proposal_digest()?,
                            });
                        }
                        transitions_by_period
                            .entry(period_ref.code.clone())
                            .or_default()
                            .push((row.created_at, row.vid, f, t));
                    }
                    _ => {
                        drift.push(format!(
                            "period transition entry {:032x} for `{}` has invalid state tags ({from} -> {to})",
                            row.vid.0, period_ref.code
                        ));
                    }
                }
            }
            _ if is_period_control_class => {
                drift.push(format!(
                    "entry {:032x} has class PeriodControl without a PeriodTransition payload",
                    row.vid.0
                ));
            }
            Some(ControlPayload::LifecycleTransition { object_ref, to, .. })
                if entry.proposal.class == EntryClass::CASE_CONTROL =>
            {
                case_steps.insert((*object_ref, *to), row.created_at);
                match crate::case::approved_preparers(&entry) {
                    // A second record can only add someone who may not
                    // approve, never clear the first one's preparers.
                    Ok(Some(preparers)) => case_preparers
                        .entry(*object_ref)
                        .or_default()
                        .extend(preparers),
                    Err(error) if signatures.is_some() => drift.push(format!(
                        "case record {:032x} approves a manifest that cannot be read: {error}",
                        row.vid.0
                    )),
                    // The projections do not depend on who prepared a case.
                    Ok(None) | Err(_) => {}
                }
            }
            _ => {}
        }
    }
    let mut approvals = policy::ApprovalsJudged::default();
    for taken in &recorded {
        if let Some(case) = taken.case
            && let Some(why) = crate::case::reopening_drift(
                rows.iter().find(|row| row.vid == case),
                case,
                &taken.code,
                |state| case_steps.get(&(case, state.tag())).copied(),
                taken.recorded_at,
            )
        {
            // Another case's preparers would decide nothing.
            drift.push(format!(
                "period transition entry {:032x} reopens `{}` under case {:032x}, {why}",
                taken.entry.0, taken.code, case.0
            ));
            continue;
        }
        let Some(signatures) = signatures else {
            continue;
        };
        let key = fa_policy::sod::control_key(
            "PeriodControl",
            Some(taken.from),
            transition_name(taken.step),
        );
        let judged = policy::judge_recorded_approvals(
            db,
            book,
            &policy::RecordedApprovals {
                recorded_at: taken.recorded_at,
                preparer: taken.preparer,
                approvals: &taken.approvals,
                approved_digest: &taken.proposal_digest,
                key: &key,
                matrix_approvals: 0,
                agent_approvals: Some(0),
                case_preparers: taken.case.and_then(|case| case_preparers.get(&case)),
                posting: None,
                lineage_rule: None,
            },
            known_at,
            signatures,
        );
        let why = match judged {
            Ok(Ok(judged)) => {
                approvals.add(judged);
                continue;
            }
            Ok(Err(refusal)) => refusal.message,
            Err(KernelError::Corrupt(what)) => what,
            Err(error @ KernelError::Model(_)) => error.to_string(),
            Err(error) => return Err(error),
        };
        approvals.checked += taken.approvals.len();
        drift.push(format!(
            "period transition entry {:032x} takes `{}` {} -> {}, and the approvals recorded with it do not authorize that: {why}",
            taken.entry.0,
            taken.code,
            taken.from.name(),
            taken.to.name()
        ));
    }

    let mut period_rows: BTreeMap<String, &fgdb::VertexRow> = BTreeMap::new();
    let journal_cutover = births.values().map(|birth| birth.recorded_at).min();
    // A state transition creates a new row version. Membership in the
    // pre-control snapshot, rather than that version's created_at, decides
    // whether an old Period belongs to the version-1 baseline.
    let legacy_members: BTreeSet<_> = if legacy_genesis {
        let basis =
            journal_cutover.map_or(known_at, |cutover| CommitSeq(cutover.0.saturating_sub(1)));
        crate::op_witness::vertices_at(db, basis)?
            .into_iter()
            .filter(|row| row.labels.contains(&label::PERIOD))
            .map(|row| row.vid)
            .collect()
    } else {
        BTreeSet::new()
    };
    let is_legacy_row = |row: &fgdb::VertexRow| legacy_members.contains(&row.vid);
    let mut legacy_years: BTreeSet<i32> = BTreeSet::new();
    for row in &rows {
        if !row.labels.contains(&label::PERIOD) {
            continue;
        }
        let code = match crate::rows::text(row, property::CODE, "period.code") {
            Ok(c) => c,
            Err(e) => {
                drift.push(format!("period vertex {:032x}: {e}", row.vid.0));
                continue;
            }
        };
        if period_rows.insert(code.clone(), row).is_some() {
            drift.push(format!("period `{code}` has multiple Period vertices"));
        }
        if is_legacy_row(row)
            && !births.contains_key(&code)
            && let Ok(year) = crate::rows::int(row, property::FISCAL_YEAR, "period.fiscal_year")
            && let Ok(year) = i32::try_from(year)
        {
            legacy_years.insert(year);
        }
    }

    let mut legacy_definitions = BTreeMap::new();
    for year in legacy_years {
        match crate::period_creation::PeriodCreation::from_spec(&spec, year) {
            Ok(creation) => {
                for (definition, state) in creation.periods {
                    if !period_rows.contains_key(&definition.code) {
                        drift.push(format!(
                            "legacy period `{}` of fiscal year {year} is missing from stored Period vertices",
                            definition.code
                        ));
                    }
                    legacy_definitions.insert(definition.code.clone(), (definition, state));
                }
            }
            Err(error) => drift.push(format!("legacy fiscal year {year}: {error}")),
        }
    }

    for (code, birth) in &births {
        if !period_rows.contains_key(code) {
            drift.push(format!(
                "period `{code}` declared at sequence {} is missing from stored Period vertices",
                birth.recorded_at.0
            ));
        }
    }

    let mut checks: Vec<PeriodCheck> = Vec::with_capacity(period_rows.len());
    let mut legacy_periods = 0;
    for (code, row) in &period_rows {
        let mut period_green = true;
        let mut note_drift = |msg: String| {
            period_green = false;
            drift.push(msg);
        };

        if row.labels.as_slice() != [label::PERIOD] {
            note_drift(format!(
                "period `{code}` ({:032x}) has unexpected labels",
                row.vid.0
            ));
        }
        if row.retired_at.is_some() {
            note_drift(format!(
                "period `{code}` is retired; period projections are retained"
            ));
        }
        let expected_pvid = period_vid(&book.calendar.id, code);
        if row.vid != expected_pvid {
            note_drift(format!(
                "period `{code}` is stored at {:032x}, expected {:032x}",
                row.vid.0, expected_pvid.0
            ));
        }
        if !in_book_periods.contains(&row.vid) {
            note_drift(format!(
                "period `{code}` ({:032x}) is missing its IN_BOOK edge to book root",
                row.vid.0
            ));
        }
        match crate::rows::bytes(row, property::BOOK_ID, "period.book_id") {
            Ok(b) if b.as_slice() == book.book_id.0 => {}
            _ => note_drift(format!(
                "period `{code}` book_id mirror disagrees with book"
            )),
        }
        match crate::rows::text(row, property::CALENDAR_ID, "period.calendar_id") {
            Ok(cid) if cid == book.calendar.id => {}
            _ => note_drift(format!(
                "period `{code}` calendar_id mirror disagrees with `{}`",
                book.calendar.id
            )),
        }

        let stored_fy = crate::rows::int(row, property::FISCAL_YEAR, "period.fiscal_year")
            .ok()
            .and_then(|v| i32::try_from(v).ok());
        let stored_ordinal = crate::rows::int(row, property::ORDINAL, "period.ordinal")
            .ok()
            .and_then(|v| u16::try_from(v).ok());
        let stored_kind =
            crate::rows::kind_from_scalar(crate::rows::prop(row, property::PERIOD_KIND));
        let stored_start = crate::rows::int(row, property::PERIOD_START, "period.period_start")
            .ok()
            .and_then(|v| i32::try_from(v).ok())
            .map(DateDay);
        let stored_end = crate::rows::int(row, property::PERIOD_END, "period.period_end")
            .ok()
            .and_then(|v| i32::try_from(v).ok())
            .map(DateDay);
        let stored_state = match crate::rows::prop(row, property::STATE) {
            Some(CanonicalScalar::Int(i)) => u8::try_from(*i).ok().and_then(PeriodState::from_tag),
            _ => None,
        };

        let (
            expected_fy,
            expected_ordinal,
            expected_kind,
            born_state,
            expected_start,
            expected_end,
        ) = if let Some(birth) = births.get(code) {
            let def = &birth.definition;
            let original = db.vertex_at(expected_pvid, birth.recorded_at)?;
            let existed_before = birth
                .recorded_at
                .0
                .checked_sub(1)
                .map(|sequence| db.vertex_at(expected_pvid, CommitSeq(sequence)))
                .transpose()?
                .flatten()
                .is_some();
            if existed_before
                || original.as_ref().is_none_or(|original| {
                    original.created_at != birth.recorded_at
                        || original.birth_ordinal != row.birth_ordinal
                        || original.labels.as_slice() != [label::PERIOD]
                        || crate::rows::prop(original, property::STATE)
                            != Some(&CanonicalScalar::Int(i64::from(birth.born_state.tag())))
                })
            {
                note_drift(format!(
                    "period `{code}` has no matching native projection birth at declaration sequence {}",
                    birth.recorded_at.0
                ));
            }
            (
                def.fiscal_year,
                def.ordinal,
                def.kind,
                birth.born_state,
                def.start,
                def.end,
            )
        } else if is_legacy_row(row)
            && let Some((def, state)) = legacy_definitions.get(code)
        {
            legacy_periods += 1;
            (
                def.fiscal_year,
                def.ordinal,
                def.kind,
                *state,
                def.start,
                def.end,
            )
        } else {
            note_drift(format!(
                "period `{code}` has no journaled birth declaration in calendar `{}`",
                book.calendar.id
            ));
            (
                stored_fy.unwrap_or(0),
                stored_ordinal.unwrap_or(0),
                stored_kind.unwrap_or(PeriodKind::Normal),
                PeriodState::Future,
                stored_start.unwrap_or(DateDay(0)),
                stored_end.unwrap_or(DateDay(0)),
            )
        };

        if stored_fy != Some(expected_fy) {
            note_drift(format!(
                "period `{code}` fiscal_year mirror is {stored_fy:?}, expected {expected_fy}"
            ));
        }
        if stored_ordinal != Some(expected_ordinal) {
            note_drift(format!(
                "period `{code}` ordinal mirror is {stored_ordinal:?}, expected {expected_ordinal}"
            ));
        }
        if stored_kind != Some(expected_kind) {
            note_drift(format!(
                "period `{code}` period_kind mirror is {stored_kind:?}, expected {expected_kind:?}"
            ));
        }
        if stored_start != Some(expected_start) {
            note_drift(format!(
                "period `{code}` period_start mirror disagrees with calendar definition"
            ));
        }
        if stored_end != Some(expected_end) {
            note_drift(format!(
                "period `{code}` period_end mirror disagrees with calendar definition"
            ));
        }

        let mut transitions = transitions_by_period.get(code).cloned().unwrap_or_default();
        transitions.sort_by_key(|(seq, evid, _, _)| (*seq, *evid));

        let immobile = matrix.kind_rule(expected_kind).is_some()
            || pre_opening.governs(expected_kind, expected_end, spec.opening_date);
        if immobile && !transitions.is_empty() {
            note_drift(format!(
                "period `{code}` ({expected_kind:?}) is born {} and cannot transition, but has {} PeriodControl entry(s)",
                born_state.name(),
                transitions.len()
            ));
        }

        let mut refolded_state = born_state;
        for (seq, evid, from_state, to_state) in &transitions {
            if births
                .get(code)
                .is_some_and(|birth| *seq <= birth.recorded_at)
            {
                note_drift(format!(
                    "period `{code}` transition {:032x} does not follow its birth declaration",
                    evid.0
                ));
            }
            if *from_state != refolded_state {
                note_drift(format!(
                    "period `{code}` transition {:032x} at sequence {} claims from={}, but refolded state was {}",
                    evid.0,
                    seq.0,
                    from_state.name(),
                    refolded_state.name()
                ));
            }
            if step_between(*from_state, *to_state).is_none() {
                note_drift(format!(
                    "period `{code}` transition {:032x} at sequence {} takes illegal step {} -> {}",
                    evid.0,
                    seq.0,
                    from_state.name(),
                    to_state.name()
                ));
            }
            refolded_state = *to_state;
        }

        if stored_state != Some(refolded_state) {
            note_drift(format!(
                "period `{code}` state mirror is {}, but journaled transitions from {} refold to {}",
                stored_state.map_or("missing/corrupt", PeriodState::name),
                born_state.name(),
                refolded_state.name()
            ));
        }

        checks.push(PeriodCheck {
            code: code.clone(),
            fiscal_year: expected_fy,
            ordinal: expected_ordinal,
            kind: expected_kind,
            born_state,
            stored_state,
            refolded_state,
            transitions: transitions.len(),
            green: period_green,
        });
    }

    for (code, ts) in &transitions_by_period {
        if !period_rows.contains_key(code) {
            for (seq, evid, from, to) in ts {
                drift.push(format!(
                    "period transition entry {:032x} at sequence {} ({} -> {}) names non-existent period `{code}`",
                    evid.0,
                    seq.0,
                    from.name(),
                    to.name()
                ));
            }
        }
    }

    checks.sort_by(|a, b| {
        (a.fiscal_year, a.ordinal, a.code.as_str()).cmp(&(
            b.fiscal_year,
            b.ordinal,
            b.code.as_str(),
        ))
    });

    let periods = PeriodVerification {
        known_at,
        periods_checked: checks.len(),
        legacy_periods,
        transitions_checked,
        periods: checks,
        drift,
    };
    Ok((periods, approvals))
}
