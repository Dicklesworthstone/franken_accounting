//! Approved monthly fixed-entry schedules (plan §7.6; fa-0bi).
//!
//! A schedule journals the complete template, cadence and execution capability.
//! Its independent approval authorizes only those fixed effects. Every occurrence
//! passes the ordinary posting pipeline under the creator's *current* capability;
//! a committed, corroborated TimeEvidence tick supplies its only clock input.
//! Cancellation, next-index advancement and occurrence publication have point
//! witnesses in the same transaction. The mutable schedule row is a checked
//! projection of immutable creation, occurrence and cancellation records.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

use asupersync::fs::Vfs;
use fa_model::close_run::{RecurringCloseSelection, close_task_entries_digest};
use fa_model::entry::{RECURRING_OCCURRENCE_EXTENSION, RECURRING_SCHEDULE_EXTENSION};
use fa_model::limits::MAX_BATCH_ENTRIES;
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ApprovalRef, ControlKind, ControlPayload, Entry, EntryClass, EntryOrigin, EntryPayload,
    EntryRef, Erasable, Id128, Reader, ScheduleTrigger, Writer, domain_digest, entry_mirrors,
    entry_vid,
};
use fa_policy::{Capability, Intent, Op, Party, Profile, Reach};
use fa_time::{DateDay, MonthEndPolicy, MonthlyRecurrence, PeriodKind};
use fgdb::{Database, MemVfs, VertexRow, WriteBatch, WriteMismatchPolicy, WriteTxn, WriteTxnError};
use fgdb_delta_types::{DeltaRow, ElementId};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, MarkerRef, VId};

use crate::batch::{AggregateProofs, MemberPreparation, OutcomeBody, TemplateByteTracker};
use crate::genesis::BookContext;
use crate::policy;
use crate::post::{Admission, PostPreparation, PostRequest, Posted};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{ScalarReads, bytes, edge_id, same_props, scalar_bytes, scalar_text};
use crate::sweep::{SweepRequest, Tick, conflict, decode_entry};

const VERSION: u16 = 1;
const ACTIVE: i64 = 1;
const CANCELLED: i64 = 2;
const MAX_BODY_BYTES: usize = 32_768;
const MAX_NAME_BYTES: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecurringSpec {
    pub name: String,
    /// The effective date is the anchor. Description, evidence and ordered
    /// legs are fixed; every occurrence derives its own date, key and origin.
    pub template: EntryPayload,
    pub every_months: u32,
    pub month_end: MonthEndPolicy,
    /// Inclusive final effective date; None is explicitly open-ended.
    pub end: Option<DateDay>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecurringPlan {
    spec: RecurringSpec,
    capability: Capability,
    proposal: EntryPayload,
}

impl RecurringPlan {
    pub const MAGIC: &'static [u8] = b"FA-RECURRING\0";

    #[must_use]
    pub fn spec(&self) -> &RecurringSpec {
        &self.spec
    }

    pub fn proposal_digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(self.proposal.proposal_digest()?)
    }

    pub fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::new();
        w.fixed(Self::MAGIC)
            .u16(VERSION)
            .bytes(&self.proposal.clone().seal(Vec::new(), None)?.encode()?);
        Ok(w.finish()?)
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, KernelError> {
        let bad = |e: fa_model::DecodeError| corrupt(e.to_string());
        let mut r = Reader::new(encoded);
        if r.fixed::<13>("recurring.plan_magic")
            .map_err(bad)?
            .as_slice()
            != Self::MAGIC
            || r.u16("recurring.plan_version").map_err(bad)? != VERSION
        {
            return Err(corrupt("unsupported recurring plan format"));
        }
        let entry = Entry::decode(r.bytes(MAX_BODY_BYTES * 2, "recurring.plan").map_err(bad)?)?;
        r.finish().map_err(bad)?;
        if !entry.approvals.is_empty() || entry.plan_certificate.is_some() {
            return Err(corrupt("a plan cannot carry an approval envelope"));
        }
        Self::from_proposal(entry.proposal)
    }

    fn from_proposal(original: EntryPayload) -> Result<Self, KernelError> {
        let body = extension(&original, RECURRING_SCHEDULE_EXTENSION)
            .ok_or_else(|| corrupt("plan has no recurring body"))?;
        let (spec, capability) = decode_body(body)?;
        let proposal = create_proposal(&spec, &capability)?;
        if proposal != original {
            return Err(corrupt("plan envelope differs from its canonical schedule"));
        }
        checked_spec(&spec, &capability).map_err(|r| corrupt(r.message))?;
        Ok(Self {
            spec,
            capability,
            proposal,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecurringRecorded {
    pub schedule: VId,
    pub control_entry: EntryRef,
    pub recorded_at: CommitSeq,
    pub already_recorded: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecurringView {
    pub schedule: VId,
    pub name: String,
    pub start: DateDay,
    pub end: Option<DateDay>,
    pub every_months: u32,
    pub month_end: MonthEndPolicy,
    pub principal: VId,
    pub created_at: CommitSeq,
    pub cancelled_at: Option<CommitSeq>,
    pub next_index: u64,
    pub next_date: Option<DateDay>,
    /// Why nothing more can be posted until the schedule is cancelled: a
    /// cadence-law refusal (for example PreserveDay in a short month), or a
    /// template in foreign money that an older kernel accepted.
    pub blocked: Option<Refusal>,
}

/// An unminted occurrence derived from one independently approved schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecurringCloseOccurrence {
    pub schedule: VId,
    pub schedule_name: String,
    pub creation: EntryRef,
    pub index: u64,
    pub date: DateDay,
    pub occurrence: VId,
    pub proposal_digest: [u8; 32],
}

/// The complete unminted recurrence input for a normal period at a recorded
/// coordinate, in the sweeper's schedule and occurrence order. Discovery
/// includes any earlier backlog. Posting still requires native execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecurringCloseInputs {
    pub known_at: CommitSeq,
    pub period: String,
    pub through: DateDay,
    /// Original TimeEvidence corroborating the dates in `occurrences`.
    pub time_evidence: Option<EntryRef>,
    pub occurrences: Vec<RecurringCloseOccurrence>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecurringCloseRehearsal {
    pub inputs: RecurringCloseInputs,
    pub seq_map: crate::scratch::SeqMap,
    /// Effects in `inputs.occurrences` order, committed only in scratch.
    pub entries: Vec<EntryRef>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecurringBlocked {
    pub name: String,
    pub index: u64,
    /// A resolved occurrence date, if the calendar could construct one.
    pub date: Option<DateDay>,
    pub refusal: Refusal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecurringBatch {
    pub tick: VId,
    pub posted: Vec<EntryRef>,
    pub blocked: Vec<RecurringBlocked>,
    /// True when the batch bound or executor expiry interrupted discovery,
    /// or a later posting may have cleared an earlier availability refusal.
    pub more: bool,
}

#[derive(Clone, Debug)]
struct Record {
    plan: RecurringPlan,
    creation: EntryRef,
    created_at: CommitSeq,
    cancelled_at: Option<CommitSeq>,
    next_index: u64,
}

/// Reads performed while obtaining a verified recurring-schedule prefix.
/// Counters advance at the actual reads; they exclude ordinary posting work.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecurringReadWork {
    pub snapshot_scans: u64,
    pub snapshot_rows: u64,
    pub delta_rows: u64,
    pub entries_decoded: u64,
}

/// An owned result of the literal recurring lifecycle fold at a native prefix.
///
/// A daemon may carry this across cycles only when the chained native marker
/// still identifies the same prefix and every later delta leaves that fold
/// unchanged. Schedule changes, mutations, retired history and unfamiliar row
/// families take the full-fold path. This is disposable process state, never
/// a durable schedule authority or a substitute for current posting admission.
#[derive(Clone, Debug)]
pub struct RecurringHistory {
    book_id: Id128,
    at: CommitSeq,
    marker: Option<MarkerRef>,
    records: BTreeMap<VId, Record>,
    work: RecurringReadWork,
}

impl RecurringHistory {
    #[must_use]
    pub fn verified_at(&self) -> CommitSeq {
        self.at
    }

    #[must_use]
    pub fn read_work(&self) -> RecurringReadWork {
        self.work
    }
}

/// Only this module constructs the posting token, after admitting the System
/// executor. It grants no accounting authority to the creator.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Executing {
    schedule: VId,
    index: u64,
    tick: Tick,
    reviewed_close: bool,
}

fn corrupt(why: impl Into<String>) -> KernelError {
    KernelError::Corrupt(format!("recurring schedule: {}", why.into()))
}

fn refusal(why: impl Into<String>) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        why,
        "plan §7.6 (approved fixed recurring effects and current execution authority)",
        "inspect `fa schedule recurring list --json`; create an approved monthly Original template, or cancel the blocked schedule",
    )
}

fn extension(p: &EntryPayload, tag: u16) -> Option<&[u8]> {
    p.extensions
        .iter()
        .find(|(t, _)| *t == tag)
        .map(|(_, b)| b.as_slice())
}

fn derive(domain: &[u8], parts: &[&[u8]]) -> VId {
    let digest = domain_digest(domain, parts);
    let mut low = [0; 16];
    low.copy_from_slice(&digest[..16]);
    VId(u128::from_le_bytes(low))
}

#[must_use]
pub fn recurring_schedule_vid(book: Id128, name: &str) -> VId {
    derive(b"fa:vid:recurring-schedule:v1", &[&book.0, name.as_bytes()])
}

#[must_use]
pub fn recurring_occurrence_vid(schedule: VId, index: u64) -> VId {
    derive(
        b"fa:vid:recurring:v1",
        &[&schedule.0.to_le_bytes(), &index.to_le_bytes()],
    )
}

fn cancel_vid(schedule: VId) -> VId {
    derive(b"fa:vid:recurring-cancel:v1", &[&schedule.0.to_le_bytes()])
}

fn policy_tag(policy: MonthEndPolicy) -> u8 {
    match policy {
        MonthEndPolicy::PreserveDay => 0,
        MonthEndPolicy::ClampToMonthEnd => 1,
        MonthEndPolicy::LastDayStaysLast => 2,
    }
}

fn encode_body(spec: &RecurringSpec, capability: &Capability) -> Result<Vec<u8>, KernelError> {
    let template = spec.template.clone().seal(Vec::new(), None)?.encode()?;
    let capability = capability
        .canonical_bytes()
        .map_err(|e| corrupt(e.to_string()))?;
    let mut w = Writer::new();
    w.u16(VERSION)
        .str(&spec.name)
        .u32(spec.every_months)
        .u8(policy_tag(spec.month_end))
        .opt(spec.end.as_ref(), |w, day| {
            w.i32(day.0);
        })
        .bytes(&template)
        .bytes(&capability);
    let bytes = w.finish()?;
    if bytes.len() > MAX_BODY_BYTES {
        return Err(corrupt("recurring body exceeds 32768 bytes"));
    }
    Ok(bytes)
}

pub(crate) fn decode_body(bytes: &[u8]) -> Result<(RecurringSpec, Capability), KernelError> {
    if bytes.len() > MAX_BODY_BYTES {
        return Err(corrupt("body exceeds its bound"));
    }
    let bad = |e: fa_model::DecodeError| corrupt(e.to_string());
    let mut r = Reader::new(bytes);
    if r.u16("recurring.version").map_err(bad)? != VERSION {
        return Err(corrupt("unsupported body version"));
    }
    let name = r
        .str(MAX_NAME_BYTES, "recurring.name")
        .map_err(bad)?
        .to_string();
    let every_months = r.u32("recurring.every_months").map_err(bad)?;
    let month_end = match r.u8("recurring.month_end").map_err(bad)? {
        0 => MonthEndPolicy::PreserveDay,
        1 => MonthEndPolicy::ClampToMonthEnd,
        2 => MonthEndPolicy::LastDayStaysLast,
        _ => return Err(corrupt("unknown month-end law")),
    };
    let end = r
        .opt("recurring.end", |r| Ok(DateDay(r.i32("recurring.end")?)))
        .map_err(bad)?;
    let template = Entry::decode(r.bytes(MAX_BODY_BYTES, "recurring.template").map_err(bad)?)?;
    if !template.approvals.is_empty() || template.plan_certificate.is_some() {
        return Err(corrupt("template carries an approval envelope"));
    }
    let capability = Capability::decode(
        r.bytes(MAX_BODY_BYTES, "recurring.capability")
            .map_err(bad)?,
    )
    .map_err(|e| corrupt(e.to_string()))?;
    r.finish().map_err(bad)?;
    Ok((
        RecurringSpec {
            name,
            template: template.proposal,
            every_months,
            month_end,
            end,
        },
        capability,
    ))
}

/// What `p` holds that belongs to one entry, so that no later month can repeat
/// it. Each is named by the field of the entry file that writes it, or by the
/// proposal's own field when no entry file can.
fn held_by_one_entry(p: &EntryPayload) -> Vec<String> {
    use fa_model::entry as tag;
    let valued = p.base_totals.is_some() || p.legs.iter().any(|leg| leg.base_amount.is_some());
    let settles = p.legs.iter().any(|leg| !leg.settles.is_empty());
    let mut held: Vec<String> = [
        (p.effective_period.is_some(), "effective_period"),
        (p.document_date.is_some(), "document_date"),
        (settles, "settles"),
        (valued, "a value in the book's currency (fx)"),
        (p.session_ref.is_some(), "session_ref"),
        (p.pending.is_some(), "pending"),
        (!p.supersession.is_empty(), "supersession"),
        (!p.external_ids.is_empty(), "external_ids"),
    ]
    .into_iter()
    .filter(|(present, _)| *present)
    .map(|(_, field)| field.to_string())
    .collect();
    held.extend(p.extensions.iter().map(|(number, _)| {
        let field = match *number {
            tag::EVENT_REF_EXTENSION => "event",
            tag::DOCUMENT_CLAIM_EXTENSION => "document",
            tag::EXTERNAL_SUBLEDGER_EXTENSION => "external_subledger",
            tag::OBLIGATION_MATURITY_EXTENSION => {
                "the maturity (obligation_maturity, receivable_maturity)"
            }
            tag::VALUATION_ADJUSTMENT_EXTENSION => "valuation_adjustments",
            tag::PRIOR_PERIOD_ADJUSTMENT_EXTENSION => "relates_to",
            tag::APPLICATION_TERMS_EXTENSION => "application",
            tag::INTERCOMPANY_PAIRS_EXTENSION => "intercompany_pairs",
            other => return format!("extension {other}"),
        };
        field.to_string()
    }));
    held
}

fn checked_spec(spec: &RecurringSpec, capability: &Capability) -> Result<(), Refusal> {
    let p = &spec.template;
    if spec.name.is_empty()
        || spec.name.len() > MAX_NAME_BYTES
        || spec.name.trim() != spec.name
        || spec.name.chars().any(char::is_control)
    {
        return Err(refusal(
            "a schedule name is 1..=128 bytes without surrounding whitespace or control characters",
        ));
    }
    let mut wrong: Vec<String> = [
        (
            capability.sod_profile() != Profile::Human,
            "a person must own a recurring template, and this capability is not a person's",
        ),
        (
            p.principal_ref != capability.holder(),
            "the template names another preparer than the one who plans it",
        ),
        (
            p.branch_id != Id128::TRUNK,
            "the template is on a branch, and a schedule posts to the book itself",
        ),
        (
            p.class != EntryClass::ORIGINAL,
            "only an Original entry recurs, and the template has another class",
        ),
        (
            !matches!(p.origin, EntryOrigin::Intent { .. }),
            "only an entry someone wrote recurs, and a rule or a control made the template",
        ),
    ]
    .into_iter()
    .filter(|(broken, _)| *broken)
    .map(|(_, why)| why.to_string())
    .collect();
    let single = held_by_one_entry(p);
    if !single.is_empty() {
        let (belongs, them) = if single.len() == 1 {
            ("belongs", "it")
        } else {
            ("belong", "them")
        };
        let single = single.join(", ");
        wrong.push(format!(
            "a recurring template posts the same entry every time, and {single} {belongs} to one entry"
        ));
        return Err(Refusal {
            fix: format!(
                "leave {single} out of the template and plan the schedule again (`fa robot-docs examples` shows a plain entry); an entry that needs {them} is posted on its own with `fa post --intent <entry.json>`"
            ),
            ..refusal(wrong.join("; "))
        });
    }
    if !wrong.is_empty() {
        return Err(refusal(wrong.join("; ")));
    }
    p.validate().map_err(|e| refusal(e.to_string()))?;
    if p.unit_totals.iter().any(|sum| sum.debits != sum.credits) {
        return Err(refusal(
            "the recurring template is not balanced in every native unit",
        ));
    }
    if spec.end.is_some_and(|end| end < p.effective_date) {
        return Err(refusal("a recurring end date precedes its anchor"));
    }
    MonthlyRecurrence::new(p.effective_date, spec.every_months, spec.month_end)
        .map_err(|e| refusal(e.to_string()))?;
    Ok(())
}

fn create_proposal(
    spec: &RecurringSpec,
    capability: &Capability,
) -> Result<EntryPayload, KernelError> {
    let encoded = encode_body(spec, capability)?;
    let schedule = recurring_schedule_vid(spec.template.book_id, &spec.name);
    Ok(EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: spec.template.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::SCHEDULE_CONTROL,
        effective_date: DateDay::EPOCH,
        document_date: None,
        description: spec.template.description.clone(),
        effective_period: None,
        legs: Vec::new(),
        control: Some(ControlPayload::LifecycleTransition {
            object_ref: schedule,
            from: 0,
            to: ACTIVE as u8,
            proof_refs: Vec::new(),
            reason_code: 0,
        }),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: domain_digest(b"fa:recurring-create-key:v1", &[&schedule.0.to_le_bytes()])
            .to_vec(),
        origin: EntryOrigin::Control {
            control_kind: ControlKind::RECURRING_SCHEDULE,
            spec_body_digest: domain_digest(b"fa:recurring-schedule:v1", &[&encoded]),
        },
        principal_ref: capability.holder(),
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: vec![(RECURRING_SCHEDULE_EXTENSION, encoded)],
        tags: Vec::new(),
    })
}

fn cancellation_proposal(
    plan: &RecurringPlan,
    creation: VId,
    principal: VId,
    description: Erasable<String>,
) -> EntryPayload {
    let schedule = recurring_schedule_vid(plan.spec.template.book_id, &plan.spec.name);
    let mut proposal = plan.proposal.clone();
    proposal.description = description;
    proposal.principal_ref = principal;
    proposal.idempotency_key =
        domain_digest(b"fa:recurring-cancel-key:v1", &[&schedule.0.to_le_bytes()]).to_vec();
    proposal.extensions.clear();
    proposal.control = Some(ControlPayload::ScheduleCancelled {
        schedule_ref: schedule,
        cause_ref: creation,
    });
    proposal
}

/// The dedicated writer's admitted lifecycle shapes. Cancellation authority
/// and its exact creation binding are checked by the writer and history fold;
/// this predicate keeps the common outcome protocol confined to those shapes.
pub(crate) fn is_lifecycle_control(entry: &Entry, vid: VId) -> bool {
    let proposal = &entry.proposal;
    if entry.plan_certificate.is_some()
        || proposal.class != EntryClass::SCHEDULE_CONTROL
        || !matches!(
            proposal.origin,
            EntryOrigin::Control {
                control_kind: ControlKind::RECURRING_SCHEDULE,
                ..
            }
        )
    {
        return false;
    }
    match &proposal.control {
        Some(ControlPayload::LifecycleTransition { from: 0, to: 1, .. }) => {
            !entry.approvals.is_empty()
                && RecurringPlan::from_proposal(proposal.clone()).is_ok()
                && vid
                    == entry_vid(
                        proposal.book_id,
                        &proposal.principal_ref.0.to_le_bytes(),
                        &proposal.idempotency_key,
                    )
        }
        Some(ControlPayload::ScheduleCancelled { schedule_ref, .. }) => {
            vid == cancel_vid(*schedule_ref)
                && entry.approvals.is_empty()
                && proposal.schema_minor == fa_model::entry::EXTENSIONS_MINOR
                && proposal.branch_id == Id128::TRUNK
                && proposal.effective_date == DateDay::EPOCH
                && proposal.document_date.is_none()
                && proposal.effective_period.is_none()
                && proposal.legs.is_empty()
                && proposal.unit_totals.is_empty()
                && proposal.base_totals.is_none()
                && proposal.session_ref.is_none()
                && proposal.evidence.is_empty()
                && proposal.supersession.is_empty()
                && proposal.pending.is_none()
                && proposal.external_ids.is_empty()
                && proposal.extensions.is_empty()
                && proposal.tags.is_empty()
                && proposal.idempotency_key
                    == domain_digest(
                        b"fa:recurring-cancel-key:v1",
                        &[&schedule_ref.0.to_le_bytes()],
                    )
        }
        _ => false,
    }
}

fn admit<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    write: bool,
    known_at: Option<CommitSeq>,
) -> Outcome<CommitSeq> {
    ctx.query().with_restriction(|| {
        // Whole-book scope is decided before reading any schedule or its template.
        let reach = Reach {
            observes: known_at.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
            ..Reach::whole_book(true)
        };
        if let Err(d) = fa_policy::admit_read(capability, capability.holder(), book.book_id)
            .and_then(|()| fa_policy::reach(capability, &reach, None))
        {
            return Ok(Err(policy::refusal(&d)));
        }
        if write
            && let Err(d) = fa_policy::admit(
                capability,
                &Intent {
                    principal: capability.holder(),
                    trunk: true,
                    op: Op::Post,
                    book: book.book_id,
                    legs: &[],
                },
            )
        {
            return Ok(Err(policy::refusal(&d)));
        }
        let head = match policy::current_at(db, book, capability)? {
            Ok(current) => current.at(),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let at = known_at.unwrap_or(head);
        if at > head {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                format!(
                    "recurring schedule prefix {} exceeds the current head {}",
                    at.0, head.0
                ),
                "plan §7.1 / §7.6 (schedule history uses the recorded journal prefix)",
                format!("select a recorded sequence at or before {}", head.0),
            )));
        }
        Ok(Ok(at))
    })
}

pub fn plan_recurring<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    spec: RecurringSpec,
) -> Outcome<RecurringPlan> {
    let plan = match bound_plan(db, ctx, book, capability, spec)? {
        Ok(plan) => plan,
        Err(r) => return Ok(Err(r)),
    };
    if let Err(r) = refuse_foreign_template(db, book, &plan.spec.template)? {
        return Ok(Err(r));
    }
    // The template's accounts are read only once the capability and its
    // caveats admit the schedule (doctrine 8).
    ctx.query().with_restriction(|| {
        Ok(
            template_accounts_postable(db, book, &plan.spec, |vid| Ok(db.vertex(vid)?))?
                .map(|()| plan),
        )
    })
}

/// Every occurrence in foreign money would be refused, because a schedule
/// cannot name the rate of a day to come, so the schedule is (fa-r8zg.32). A
/// repeat of one that is already recorded still returns it.
fn refuse_foreign_template<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    template: &EntryPayload,
) -> Outcome<()> {
    let base_unit = crate::genesis::read_book_spec(db)?
        .ok_or_else(|| corrupt("the book root has no spec"))?
        .base_unit;
    Ok(crate::fx::refuse_foreign_money(
        template.legs.iter().map(|leg| leg.amount.unit),
        crate::fx::Unvalued::RECURRING,
        base_unit,
        &book.units,
    ))
}

/// The refusal of an occurrence. A template in foreign money is refused every
/// month, and each one that is due keeps the month from closing, so the way out
/// begins with the end of its schedule.
fn end_schedule(name: &str, mut refusal: Refusal) -> Refusal {
    if refusal.code == code::FOREIGN_UNVALUED {
        refusal.fix = format!(
            "end the schedule with `fa schedule recurring cancel '{}' --reason <why>`, then {}",
            name.replace('\'', "'\\''"),
            refusal.fix
        );
    }
    refusal
}

/// The plan `spec` makes for this creator in this book. [`plan_recurring`]
/// then checks the template's money and accounts, which a creation checks
/// again in its own transaction.
fn bound_plan<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    spec: RecurringSpec,
) -> Outcome<RecurringPlan> {
    ctx.query().with_restriction(|| {
        if let Err(r) = admit(db, ctx, book, capability, true, None)? {
            return Ok(Err(r));
        }
        if let Err(r) = checked_spec(&spec, capability) {
            return Ok(Err(r));
        }
        if spec.template.book_id != book.book_id {
            return Ok(Err(refusal("the recurring template names another book")));
        }
        if crate::schedule::book_policy(db)?.is_none() {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                "this book was created without a time zone, and none can be added later: it never knows that the day of a recurring entry has come",
                "plan §7.7 (the book's time_zone_policy governs instant → civil date; always explicit)",
                "post the entry of each month yourself: `fa post --intent <entry.json>`. A new book takes recurring entries when it is created with `--time-zone UTC`",
            )));
        }
        let explicit: Vec<_> = spec
            .template
            .legs
            .iter()
            .map(|l| (l.amount.unit, l.amount.mantissa))
            .collect();
        if let Err(d) = fa_policy::admit(
            capability,
            &Intent {
                principal: capability.holder(),
                trunk: true,
                op: Op::Post,
                book: book.book_id,
                legs: &explicit,
            },
        ) {
            return Ok(Err(policy::refusal_in(book, &d)));
        }
        let proposal = create_proposal(&spec, capability)?;
        proposal.validate()?;
        Ok(Ok(RecurringPlan {
            spec,
            capability: capability.clone(),
            proposal,
        }))
    })
}

fn root_props(
    plan: &RecurringPlan,
    creation: VId,
    index: u64,
    cancelled: bool,
) -> Result<Vec<(fgdb_delta_types::PropertyKeyId, CanonicalScalar)>, KernelError> {
    let mut props = vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes("recurring plan", plan.encode()?)?,
        ),
        (
            property::FA_DIGEST,
            scalar_bytes("recurring digest", plan.proposal_digest()?.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("recurring book", plan.spec.template.book_id.0.to_vec())?,
        ),
        (
            property::CODE,
            scalar_text("recurring name", &plan.spec.name)?,
        ),
        (
            property::TARGET_REF,
            scalar_bytes("recurring creation", creation.0.to_le_bytes().to_vec())?,
        ),
        (
            property::STATE,
            CanonicalScalar::Int(if cancelled { CANCELLED } else { ACTIVE }),
        ),
        (
            property::ORDINAL,
            CanonicalScalar::Int(
                i64::try_from(index).map_err(|_| corrupt("occurrence index exceeds i64"))?,
            ),
        ),
    ];
    props.sort_by_key(|(key, _)| key.0);
    Ok(props)
}

pub async fn create_recurring<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    plan: RecurringPlan,
    approvals: Vec<ApprovalRef>,
) -> Outcome<RecurringRecorded> {
    if let Err(r) = admit(db, ctx, book, capability, true, None)? {
        return Ok(Err(r));
    }
    if plan.capability != *capability || plan.spec.template.book_id != book.book_id {
        return Ok(Err(refusal(
            "the approved schedule is bound to a different creator capability or book",
        )));
    }
    let rebuilt = match bound_plan(db, ctx, book, capability, plan.spec.clone())? {
        Ok(plan) => plan,
        Err(r) => return Ok(Err(r)),
    };
    if rebuilt != plan {
        return Err(corrupt("the supplied plan differs from its bound body"));
    }
    let schedule = recurring_schedule_vid(book.book_id, &plan.spec.name);
    let evid = entry_vid(
        book.book_id,
        &capability.holder().0.to_le_bytes(),
        &plan.proposal.idempotency_key,
    );
    if let Err(r) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(r));
    }
    let mut txn = db.begin(&ctx.txn())?;
    if let Err(r) = policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Err(r) = crate::outcome::witness_named_key(
        &txn,
        db,
        book.book_id,
        capability.holder(),
        &plan.proposal.idempotency_key,
        evid,
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Some(row) = txn.vertex(db, evid)? {
        txn.abort();
        if !crate::entry_storage::has_class_mirror(&row, EntryClass::SCHEDULE_CONTROL) {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let recorded = decode_entry(&row)?;
        if recorded.proposal != plan.proposal
            || recorded.approvals != approvals
            || !same_props(&row.props, &entry_mirrors(&recorded)?)
            || !crate::outcome::verify_recurring_recorded(db, &row, &recorded)?
        {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        return Ok(Ok(RecurringRecorded {
            schedule,
            control_entry: recorded.entry_ref(evid),
            recorded_at: row.created_at,
            already_recorded: true,
        }));
    }
    if let Err(r) = refuse_foreign_template(db, book, &plan.spec.template)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Err(r) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&plan.proposal),
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    if txn.vertex(db, schedule)?.is_some() {
        txn.abort();
        return Ok(Err(conflict(
            "recurring schedule identity",
            "name already exists",
        )));
    }
    // The template's accounts are read here, after the retry answer, so a
    // recorded schedule whose finished account later changed still answers as
    // recorded. Read in the transaction, a close or promotion that commits
    // first is a conflict, not a stranded schedule (fa-o48x).
    let reader: &Database<V> = db;
    if let Err(r) = template_accounts_postable(reader, book, &plan.spec, |vid| {
        crate::op_witness::record_point_read(1);
        Ok(txn.vertex(reader, vid)?)
    })? {
        txn.abort();
        return Ok(Err(r));
    }
    let epoch = policy::epoch_witness(&txn, db)?;
    let key = fa_policy::sod::control_key("ScheduleControl", None, "CreateRecurring");
    if policy::steward()?.preparer_op(&key) != Some(Op::Post) {
        txn.abort();
        return Err(corrupt("missing recurring creation authority row"));
    }
    if let Err(r) = policy::authorize_approvals(
        &txn,
        db,
        book,
        &approvals,
        &plan.proposal_digest()?,
        epoch,
        &key,
        0,
        Party::for_capability(capability.holder(), capability),
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let entry = plan.proposal.clone().seal(approvals, None)?;
    let mut stage = WriteBatch::new(relation::IN_CASE);
    stage.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_recurring_control(&mut stage, &entry, evid)?;
    stage.create_vertex(
        schedule,
        vec![label::RECURRING_SCHEDULE],
        root_props(&plan, evid, 0, false)?,
    );
    stage.add_edge(
        edge_id(relation::IN_CASE, evid, schedule),
        evid,
        schedule,
        vec![],
    );
    txn.write(db, stage)?;
    finish(db, ctx, txn, capability, schedule, entry.entry_ref(evid)).await
}

async fn finish<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    mut txn: WriteTxn,
    capability: &Capability,
    schedule: VId,
    control_entry: EntryRef,
) -> Outcome<RecurringRecorded> {
    if let Err(d) = fa_policy::current(capability, db.frontier()?) {
        txn.abort();
        return Ok(Err(policy::refusal(&d)));
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(recorded_at) => Ok(Ok(RecurringRecorded {
            schedule,
            control_entry,
            recorded_at,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(conflict("recurring lifecycle", detail)))
        }
        Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => Ok(Err(conflict(
            "recurring lifecycle",
            "the schedule state changed concurrently",
        ))),
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => Ok(Err(conflict(
            "recurring lifecycle identity",
            "another writer committed first; repeat the same request",
        ))),
        Err(e) => Err(e.into()),
    }
}

fn marker(p: &EntryPayload) -> Result<Option<(VId, u64, VId)>, KernelError> {
    let Some(bytes) = extension(p, RECURRING_OCCURRENCE_EXTENSION) else {
        return Ok(None);
    };
    let bad = |e: fa_model::DecodeError| corrupt(e.to_string());
    let mut r = Reader::new(bytes);
    if r.u16("occurrence.version").map_err(bad)? != VERSION {
        return Err(corrupt("unsupported occurrence version"));
    }
    let schedule = VId(r.u128("occurrence.schedule").map_err(bad)?);
    let index = r.u64("occurrence.index").map_err(bad)?;
    let tick = VId(r.u128("occurrence.tick").map_err(bad)?);
    r.finish().map_err(bad)?;
    Ok(Some((schedule, index, tick)))
}

fn occurrence(plan: &RecurringPlan, index: u64, tick: Tick) -> Result<EntryPayload, KernelError> {
    let spec = &plan.spec;
    let cadence = MonthlyRecurrence::new(
        spec.template.effective_date,
        spec.every_months,
        spec.month_end,
    )
    .map_err(|e| corrupt(e.to_string()))?;
    let date = cadence
        .occurrence(index)
        .map_err(|e| corrupt(e.to_string()))?
        .date;
    let schedule = recurring_schedule_vid(spec.template.book_id, &spec.name);
    let mut w = Writer::new();
    w.u16(VERSION)
        .u128(schedule.0)
        .u64(index)
        .u128(tick.entry.0);
    let mut p = spec.template.clone();
    p.schema_minor = fa_model::entry::EXTENSIONS_MINOR;
    p.effective_date = date;
    p.idempotency_key = domain_digest(
        b"fa:recurring-occurrence-key:v1",
        &[&schedule.0.to_le_bytes(), &index.to_le_bytes()],
    )
    .to_vec();
    p.origin = EntryOrigin::Schedule {
        schedule_ref: schedule,
        trigger: ScheduleTrigger::Sweep {
            tick_ref: tick.entry,
        },
    };
    p.extensions = vec![(RECURRING_OCCURRENCE_EXTENSION, w.finish()?)];
    Ok(p)
}

fn next_date(record: &Record) -> Result<Option<DateDay>, KernelError> {
    next_date_through(record, record.next_index, None)
}

fn next_date_through(
    record: &Record,
    index: u64,
    through: Option<DateDay>,
) -> Result<Option<DateDay>, KernelError> {
    if record.cancelled_at.is_some() {
        return Ok(None);
    }
    spec_date_through(&record.plan.spec, index, through)
}

/// The date of occurrence `index`, or `None` when the schedule's end (or
/// `through`, if earlier) comes before it.
fn spec_date_through(
    spec: &RecurringSpec,
    index: u64,
    through: Option<DateDay>,
) -> Result<Option<DateDay>, KernelError> {
    let end = spec.end.into_iter().chain(through).min();
    if let Some(end) = end {
        if end < spec.template.effective_date {
            return Ok(None);
        }
        // Do not ask PreserveDay to construct an invalid date in a month
        // beyond the inclusive end, or overflow an already completed cadence.
        let month_number = |date: DateDay| {
            i64::from(date.year())
                .checked_mul(12)
                .and_then(|year| year.checked_add(i64::from(date.month())))
                .ok_or_else(|| corrupt("month coordinate overflow"))
        };
        let last_month = month_number(end)?
            .checked_sub(month_number(spec.template.effective_date)?)
            .and_then(|months| u64::try_from(months).ok())
            .ok_or_else(|| corrupt("end month precedes the anchor"))?;
        if index > last_month / u64::from(spec.every_months) {
            return Ok(None);
        }
    }
    let date = MonthlyRecurrence::new(
        spec.template.effective_date,
        spec.every_months,
        spec.month_end,
    )
    .map_err(|e| corrupt(e.to_string()))?
    .occurrence(index)
    .map_err(|e| corrupt(e.to_string()))?
    .date;
    Ok((!end.is_some_and(|end| date > end)).then_some(date))
}

/// The first occurrence from `index` on that is dated on or after `on` and
/// that the schedule's end still admits, or `None` when every remaining
/// occurrence comes before `on` (fa-o48x).
fn first_remaining_on_or_after(
    spec: &RecurringSpec,
    index: u64,
    on: DateDay,
) -> Result<Option<DateDay>, KernelError> {
    // A schedule that ends before `on` has nothing left there. The calendar
    // is not asked for a month past the end, where PreserveDay may name a
    // day the month lacks and a long cadence may overflow: either error
    // would count a finished schedule as live.
    if spec.end.is_some_and(|end| end < on) {
        return Ok(None);
    }
    let found = MonthlyRecurrence::new(
        spec.template.effective_date,
        spec.every_months,
        spec.month_end,
    )
    .map_err(|e| corrupt(e.to_string()))?
    .first_on_or_after(on)
    .map_err(|e| corrupt(e.to_string()))?;
    spec_date_through(spec, found.index.max(index), None)
}

/// A schedule is never created stranded (fa-o48x). Its first occurrence must
/// meet the whole posting law for accounts and units, the same law the sweep
/// applies when it mints the occurrence. A leg's account that already has a
/// close date must close after the schedule's last occurrence. A later
/// promotion or close is refused while the schedule still posts to the
/// account (fa-udh9, [`schedules_posting_to_on_or_after`]). `read` reads an
/// account row: a plan reads the book, a creation reads its transaction.
fn template_accounts_postable<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    spec: &RecurringSpec,
    mut read: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Outcome<()> {
    let template = &spec.template;
    let first =
        match MonthlyRecurrence::new(template.effective_date, spec.every_months, spec.month_end)
            .map_err(|e| e.to_string())
            .and_then(|cadence| cadence.occurrence(0).map_err(|e| e.to_string()))
        {
            Ok(first) => first.date,
            Err(why) => return Ok(Err(refusal(why))),
        };
    if let Err(r) =
        crate::post::admit_accounts(db, book, template.class, first, &template.legs, &mut read)?
    {
        return Ok(Err(r));
    }
    for (i, leg) in template.legs.iter().enumerate() {
        let row = read(leg.account_ref)?
            .ok_or_else(|| corrupt("an admitted template leg's account is missing"))?;
        let Some(closes) = crate::chart::AccountEffectivity::decode_from_row(&row)?.closed else {
            continue;
        };
        // A remaining date the calendar cannot place counts as stranded.
        let Some(stranded) = first_remaining_on_or_after(spec, 0, closes).unwrap_or(Some(closes))
        else {
            continue;
        };
        let account = crate::rows::AccountRow::decode(&row)?;
        return Ok(Err(Refusal::new(
            code::NOT_A_LEAF,
            exit::REFUSAL,
            format!(
                "leg {i} posts to `{}`, which closes on {closes}; the schedule's occurrence on {stranded} would post on or after the close",
                account.code
            ),
            "FA-INV-01.account-effective (plan §4.3, §5.6, §7.6: every occurrence posts to an open account)",
            format!(
                "end the schedule before {closes} (--end), or post to a leaf account that stays open"
            ),
        )
        .at("leg", i)
        .at("account", account.code)));
    }
    Ok(Ok(()))
}

/// The names of the recurring schedules at `at` whose template posts to
/// `account` and that still have an occurrence to mint on or after `on`:
/// closing the account on `on` would strand them (fa-o48x). A schedule that
/// ends before `on` has none. A remaining date within the end that the
/// calendar cannot place counts, as a blocked schedule is still live
/// (fa-udh9). Names are sorted.
pub(crate) fn schedules_posting_to_on_or_after<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    at: CommitSeq,
    account: VId,
    on: DateDay,
) -> Result<Vec<String>, KernelError> {
    let mut names = Vec::new();
    for record in records_with_work(db, ctx, book, at, &mut RecurringReadWork::default())?.values()
    {
        let spec = &record.plan.spec;
        if record.cancelled_at.is_none()
            && spec
                .template
                .legs
                .iter()
                .any(|leg| leg.account_ref == account)
            && first_remaining_on_or_after(spec, record.next_index, on)
                .unwrap_or(Some(on))
                .is_some()
        {
            names.push(spec.name.clone());
        }
    }
    names.sort();
    Ok(names)
}

/// Refold the immutable lifecycle and occurrence stream and compare every
/// mutable schedule row. No cache cursor can silently skip an occurrence.
fn records<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
) -> Result<BTreeMap<VId, Record>, KernelError> {
    records_with_work(
        db,
        ctx,
        book,
        db.frontier()?,
        &mut RecurringReadWork::default(),
    )
}

fn records_with_work<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    at: CommitSeq,
    work: &mut RecurringReadWork,
) -> Result<BTreeMap<VId, Record>, KernelError> {
    Ok(fold_recurring_history(db, ctx, book, at, work)?.records)
}

struct RecurringFold {
    records: BTreeMap<VId, Record>,
    latest_tick: Option<(CommitSeq, Tick)>,
}

fn fold_recurring_history<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    at: CommitSeq,
    work: &mut RecurringReadWork,
) -> Result<RecurringFold, KernelError> {
    ctx.query().with_restriction(|| {
        let mut records = BTreeMap::new();
        let mut roots = BTreeMap::new();
        let mut cancels = Vec::new();
        let mut occurrences = Vec::new();
        let mut latest_tick: Option<(CommitSeq, Tick)> = None;
        work.snapshot_scans = work.snapshot_scans.saturating_add(1);
        let rows = crate::op_witness::vertices_at(db, at)?;
        work.snapshot_rows = work.snapshot_rows.saturating_add(rows.len() as u64);
        for row in rows {
            ctx.query().checkpoint().map_err(WriteTxnError::Interrupted)?;
            if row.labels.contains(&label::RECURRING_SCHEDULE) { roots.insert(row.vid, row.clone()); }
            if !row.labels.contains(&label::ENTRY) { continue; }
            work.entries_decoded = work.entries_decoded.saturating_add(1);
            let entry = crate::entry_storage::decode_at(db, &row, at)?;
            if entry.proposal.class == EntryClass::TIME_CONTROL
                && let Some(ControlPayload::TimeTick { observed_utc_ns, .. }) = &entry.proposal.control
                && latest_tick.is_none_or(|(seq, tick)| (row.created_at, row.vid) > (seq, tick.entry))
            {
                latest_tick = Some((row.created_at, Tick { observed_utc_ns: *observed_utc_ns, entry: row.vid }));
            }
            if let Some(mark) = marker(&entry.proposal)? {
                if !crate::outcome::original(db, &row)? {
                    return Err(corrupt("occurrence is not its immutable creation record"));
                }
                occurrences.push((row.clone(), entry.clone(), mark));
            }
            if !matches!(entry.proposal.origin, EntryOrigin::Control { control_kind: ControlKind::RECURRING_SCHEDULE, .. }) { continue; }
            if entry.proposal.book_id != book.book_id || entry.proposal.branch_id != Id128::TRUNK
                || entry.proposal.class != EntryClass::SCHEDULE_CONTROL || !same_props(&row.props, &entry_mirrors(&entry)?)
                || !crate::outcome::verify_recurring_recorded_at(db, &row, &entry, at)? {
                return Err(corrupt("lifecycle record coordinate, mirrors or immutable outcome differ"));
            }
            match &entry.proposal.control {
                Some(ControlPayload::LifecycleTransition { from: 0, to: 1, object_ref, .. }) => {
                    let plan = RecurringPlan::from_proposal(entry.proposal.clone())?;
                    let schedule = recurring_schedule_vid(book.book_id, &plan.spec.name);
                    let evid = entry_vid(book.book_id, &plan.capability.holder().0.to_le_bytes(), &plan.proposal.idempotency_key);
                    if *object_ref != schedule || row.vid != evid || entry.approvals.is_empty() {
                        return Err(corrupt("creation identity or bound approval missing"));
                    }
                    if records.insert(schedule, Record { plan, creation: entry.entry_ref(row.vid), created_at: row.created_at, cancelled_at: None, next_index: 0 }).is_some() {
                        return Err(corrupt("duplicate creation"));
                    }
                }
                Some(ControlPayload::ScheduleCancelled { schedule_ref, cause_ref }) => cancels.push((row.clone(), entry.clone(), *schedule_ref, *cause_ref)),
                _ => return Err(corrupt("unknown recurring lifecycle transition")),
            }
        }
        for (row, entry, schedule, cause) in cancels {
            let record = records.get_mut(&schedule).ok_or_else(|| corrupt("cancellation without creation"))?;
            let expected = cancellation_proposal(&record.plan, record.creation.vid, entry.proposal.principal_ref, entry.proposal.description.clone());
            if row.vid != cancel_vid(schedule) || cause != record.creation.vid || row.created_at <= record.created_at || record.cancelled_at.replace(row.created_at).is_some()
                || entry.proposal != expected {
                return Err(corrupt("invalid cancellation lineage"));
            }
        }
        let mut seen = BTreeSet::new();
        occurrences.sort_by_key(|(_, _, (schedule, index, _))| (*schedule, *index));
        for (row, entry, (schedule, index, tick_ref)) in occurrences {
            let record = records.get_mut(&schedule).ok_or_else(|| corrupt("occurrence without creation"))?;
            let tick_row = db.vertex_at(tick_ref, row.created_at)?.ok_or_else(|| corrupt("occurrence tick missing"))?;
            work.entries_decoded = work.entries_decoded.saturating_add(1);
            let tick_entry = decode_entry(&tick_row)?;
            let Some(ControlPayload::TimeTick { observed_utc_ns, monotonic_ok: true, .. }) = tick_entry.proposal.control else { return Err(corrupt("occurrence tick is not corroborated")); };
            let tick = Tick { observed_utc_ns, entry: tick_ref };
            if !seen.insert((schedule, index)) || index != record.next_index
                || row.vid != recurring_occurrence_vid(schedule, index)
                || !crate::entry_storage::mirrors_match(&row, &entry)?
                || row.created_at <= record.created_at || tick_row.created_at >= row.created_at
                || record.cancelled_at.is_some_and(|cancelled| row.created_at >= cancelled)
                || entry.proposal != occurrence(&record.plan, index, tick)? {
                return Err(corrupt("occurrence identity, order, timing or effects differ from the approved schedule"));
            }
            let time_policy = crate::genesis::read_book_spec_at(db, at)?
                .and_then(|spec| spec.time_zone_policy)
                .ok_or_else(|| corrupt("schedule book has no time-zone policy"))?;
            if entry.proposal.effective_date > time_policy.civil_date(observed_utc_ns)
                || record.plan.spec.end.is_some_and(|end| entry.proposal.effective_date > end) {
                return Err(corrupt("occurrence falls outside its tick or scheduled end"));
            }
            record.next_index = record.next_index.checked_add(1).ok_or_else(|| corrupt("occurrence count overflow"))?;
        }
        if roots.len() != records.len() { return Err(corrupt("schedule roots differ from immutable creations")); }
        for (schedule, record) in &records {
            let row = roots.get(schedule).ok_or_else(|| corrupt("missing schedule projection"))?;
            if !same_props(&row.props, &root_props(&record.plan, record.creation.vid, record.next_index, record.cancelled_at.is_some())?) {
                return Err(corrupt("schedule state or next occurrence differs from the journal fold"));
            }
        }
        Ok(RecurringFold { records, latest_tick })
    })
}

fn history_matches<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    history: &RecurringHistory,
) -> Result<bool, KernelError> {
    if history.book_id != book.book_id || history.at > db.frontier()? || history.marker.is_none() {
        return Ok(false);
    }
    Ok(crate::rows::marker_at_if_retained(db, history.at)? == history.marker)
}

/// Prove that the literal fold's inputs are unchanged across the complete tail.
/// Newly created Entry payloads are decoded, just as the full scan decodes
/// them; selection mirrors never decide that a payload is irrelevant. A
/// recurring creation, cancellation or occurrence invalidates the shortcut.
/// Any mutation of a prior Entry, any schedule projection mutation, a change
/// to the book policy, or an unknown row family also invalidates it. The
/// authoritative fold then reaches its original verdict, including corruption.
fn history_unchanged<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    history: &RecurringHistory,
    at: CommitSeq,
    work: &mut RecurringReadWork,
) -> Result<bool, KernelError> {
    ctx.query().with_restriction(|| {
        let mut through = history.at.0;
        let batches = match db.delta_since(history.at) {
            Ok(batches) => batches,
            Err(fgdb::ReadError::DeltaCursorRetired { .. }) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        for batch in batches {
            let seq = batch.commit_seq();
            if seq > at {
                break;
            }
            if through.checked_add(1) != Some(seq.0) {
                return Ok(false);
            }
            for coordinate in batch.coordinate_entries() {
                for delta in &coordinate.rows {
                    ctx.query()
                        .checkpoint()
                        .map_err(WriteTxnError::Interrupted)?;
                    work.delta_rows = work.delta_rows.saturating_add(1);
                    match delta {
                        DeltaRow::CreateVertex {
                            vid,
                            labels,
                            valid_time,
                            ..
                        } => {
                            if valid_time.is_some() || labels.contains(&label::RECURRING_SCHEDULE) {
                                return Ok(false);
                            }
                            if labels.contains(&label::ENTRY) {
                                let Some(row) = db.vertex_at(*vid, seq)? else {
                                    return Ok(false);
                                };
                                work.entries_decoded = work.entries_decoded.saturating_add(1);
                                let Ok(entry) = crate::entry_storage::decode_at(db, &row, seq)
                                else {
                                    return Ok(false);
                                };
                                let Ok(occurrence_marker) = marker(&entry.proposal) else {
                                    return Ok(false);
                                };
                                if occurrence_marker.is_some()
                                    || matches!(
                                        entry.proposal.origin,
                                        EntryOrigin::Control {
                                            control_kind: ControlKind::RECURRING_SCHEDULE,
                                            ..
                                        }
                                    )
                                {
                                    return Ok(false);
                                }
                            }
                        }
                        DeltaRow::CreateEdge { .. }
                        | DeltaRow::DeleteEdge { .. }
                        | DeltaRow::Property {
                            elem: ElementId::Edge(_),
                            ..
                        } => {}
                        DeltaRow::LabelMembership { label: changed, .. }
                            if *changed == label::ENTRY
                                || *changed == label::ENTRY_FRAGMENT
                                || *changed == label::INTENT_OUTCOME
                                || *changed == label::RECURRING_SCHEDULE =>
                        {
                            return Ok(false);
                        }
                        DeltaRow::Property {
                            elem: ElementId::Vertex(vid),
                            property: key,
                            ..
                        } if *vid == crate::rows::book_root() && *key == property::FA_PAYLOAD => {
                            return Ok(false);
                        }
                        DeltaRow::Property {
                            elem: ElementId::Vertex(vid),
                            ..
                        }
                        | DeltaRow::LabelMembership { vid, .. } => {
                            if history.records.contains_key(vid)
                                || db.vertex_at(*vid, at)?.is_some_and(|row| {
                                    row.labels.contains(&label::ENTRY)
                                        || row.labels.contains(&label::ENTRY_FRAGMENT)
                                        || row.labels.contains(&label::INTENT_OUTCOME)
                                        || row.labels.contains(&label::RECURRING_SCHEDULE)
                                })
                            {
                                return Ok(false);
                            }
                        }
                        // Retirements, valid-time changes and other native
                        // row families have no recurring carry law.
                        _ => return Ok(false),
                    }
                }
            }
            through = seq.0;
        }
        Ok(through == at.0)
    })
}

async fn refresh_history<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    history: &mut Option<RecurringHistory>,
) -> Outcome<()> {
    let at = db.frontier()?;
    let mut work = RecurringReadWork::default();
    if let Some(mut previous) = history.take()
        && history_matches(db, book, &previous)?
        && history_unchanged(db, ctx, &previous, at, &mut work)?
    {
        previous.at = at;
        previous.marker = crate::rows::marker_at_if_retained(db, at)?;
        previous.work = work;
        *history = Some(previous);
        return Ok(Ok(()));
    }
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let records = records_with_work(db, ctx, book, at, &mut work)?;
    *history = Some(RecurringHistory {
        book_id: book.book_id,
        at,
        marker: crate::rows::marker_at(db, at)?,
        records,
        work,
    });
    Ok(Ok(()))
}

/// Verify the recurring projection against the immutable journal. The caller
/// admits Verify/Read authority before this low-level whole-book operation.
pub fn verify_recurring<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
) -> Result<crate::schedule::ScheduleVerification, KernelError> {
    let mut verification = crate::schedule::ScheduleVerification::default();
    match records(db, ctx, book) {
        Ok(all) => {
            verification.schedules_checked = all.len();
            verification.executed = all.values().filter(|r| r.next_index > 0).count();
            verification.cancelled = all.values().filter(|r| r.cancelled_at.is_some()).count();
        }
        Err(KernelError::Corrupt(message)) => verification.drift.push(message),
        Err(error) => return Err(error),
    }
    Ok(verification)
}

pub fn recurring_schedules<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<Vec<RecurringView>> {
    Ok(recurring_schedules_at(db, ctx, book, capability, None)?.map(|(_, schedules)| schedules))
}

/// Verify the schedule projection and its lifecycle claims at one recorded
/// prefix. Current read authority still governs access to historical records.
pub fn recurring_schedules_at<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Outcome<(CommitSeq, Vec<RecurringView>)> {
    let at = match admit(db, ctx, book, capability, false, known_at)? {
        Ok(at) => at,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut out = Vec::new();
    for (schedule, record) in
        records_with_work(db, ctx, book, at, &mut RecurringReadWork::default())?
    {
        let spec = &record.plan.spec;
        let (next_date, blocked) = match next_date(&record) {
            Ok(None) => (None, None),
            Ok(date) => (
                date,
                refuse_foreign_template(db, book, &spec.template)?
                    .err()
                    .map(|refusal| end_schedule(&spec.name, refusal)),
            ),
            Err(error) => (None, Some(refusal(error.to_string()))),
        };
        out.push(RecurringView {
            schedule,
            name: spec.name.clone(),
            start: spec.template.effective_date,
            end: spec.end,
            every_months: spec.every_months,
            month_end: spec.month_end,
            principal: record.plan.capability.holder(),
            created_at: record.created_at,
            cancelled_at: record.cancelled_at,
            next_index: record.next_index,
            next_date,
            blocked,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Ok((at, out)))
}

/// The names of the recurring schedules at `at` whose template posts to
/// `account` and that still have an occurrence to mint (fa-udh9). A
/// cancelled or completed schedule names nothing; one whose next date the
/// calendar cannot place is blocked, not finished. Names are sorted.
pub(crate) fn live_schedules_posting_to<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    at: CommitSeq,
    account: VId,
) -> Result<Vec<String>, KernelError> {
    let mut names = Vec::new();
    for record in records_with_work(db, ctx, book, at, &mut RecurringReadWork::default())?.values()
    {
        let spec = &record.plan.spec;
        if spec
            .template
            .legs
            .iter()
            .any(|leg| leg.account_ref == account)
            && !matches!(next_date(record), Ok(None))
        {
            names.push(spec.name.clone());
        }
    }
    names.sort();
    Ok(names)
}

/// Derive the entire set of unminted monthly occurrences through the last
/// civil day of `period` at `known_at`. A size or time refusal leaves the
/// source untouched and never returns a partial set to a close rehearsal.
pub fn discover_recurring_close_inputs<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    period: &str,
    known_at: CommitSeq,
    limit: NonZeroUsize,
) -> Outcome<RecurringCloseInputs> {
    let at = match admit(db, ctx, book, capability, false, Some(known_at))? {
        Ok(at) => at,
        Err(refusal) => return Ok(Err(refusal)),
    };
    Ok(read_close_inputs_at(db, ctx, book, period, at, limit.get(), None)?.map(|plan| plan.inputs))
}

struct RecurringClosePlan {
    inputs: RecurringCloseInputs,
    records: BTreeMap<VId, Record>,
    tick: Option<Tick>,
}

fn read_close_inputs_at<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period: &str,
    at: CommitSeq,
    limit: usize,
    retained_tick: Option<(Tick, EntryRef)>,
) -> Outcome<RecurringClosePlan> {
    ctx.query().with_restriction(|| {
        let Some(period) = crate::period_creation::canonical_period_at(db, book, period, at)?
        else {
            return Ok(Err(Refusal::unknown_period(period, at)));
        };
        if period.kind != PeriodKind::Normal {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                format!("period `{}` is not a normal close period", period.code),
                "plan §7.5 and §7.6 (period close inputs and scheduled effects)",
                "select a normal fiscal period",
            )));
        }
        let through = DateDay(period.end.0 - 1);
        // A snapshot alone cannot prove population completeness if both a
        // schedule control and its projection have disappeared. Check the
        // immutable Entry births before folding the selected records.
        crate::entry_history::verify_entry_history(db, ctx, book, Some(at))?;
        let fold = fold_recurring_history(db, ctx, book, at, &mut RecurringReadWork::default())?;
        let mut time = None;
        let mut occurrences = Vec::new();
        for (&schedule, record) in &fold.records {
            let mut index = record.next_index;
            loop {
                ctx.query().checkpoint().map_err(WriteTxnError::Interrupted)?;
                let date = match next_date_through(record, index, Some(through)) {
                    Ok(Some(date)) => date,
                    Ok(None) => break,
                    Err(error) => {
                        return Ok(Err(refusal(error.to_string())
                            .at("schedule", record.plan.spec.name.as_str())
                            .at("occurrence_index", index)));
                    }
                };
                if occurrences.len() == limit {
                    return Ok(Err(Refusal::new(
                        code::STRUCTURE,
                        exit::USAGE,
                        format!("more than {limit} recurring occurrences remain through {through}"),
                        "plan §7.5 and §7.6 (complete close inputs)",
                        "raise the discovery bound or have the authorized sweeper resolve overdue occurrences before choosing a new prefix",
                    )));
                }
                if time.is_none() {
                    if crate::sweep::latest_tick_at(db, Some(at))? != fold.latest_tick.map(|(_, tick)| tick) {
                        return Err(corrupt("latest TimeEvidence differs from its journal fold"));
                    }
                    let verified = match retained_tick {
                        Some((tick, expected)) => {
                            match authenticate_close_tick(db, at, tick, through, None)? {
                                Ok((_, actual)) if expected != actual => {
                                    return Err(corrupt("retained close tick identity changed"));
                                }
                                result => result,
                            }
                        }
                        None => close_time_evidence(db, at, fold.latest_tick, through)?,
                    };
                    time = match verified {
                        Ok(verified) => Some(verified),
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                }
                let (tick, _) = time.ok_or_else(|| corrupt("close tick was not selected"))?;
                occurrences.push(RecurringCloseOccurrence {
                    schedule,
                    schedule_name: record.plan.spec.name.clone(),
                    creation: record.creation,
                    index,
                    date,
                    occurrence: recurring_occurrence_vid(schedule, index),
                    proposal_digest: occurrence(&record.plan, index, tick)?.proposal_digest()?,
                });
                index = index.checked_add(1).ok_or_else(|| corrupt("index overflow"))?;
            }
        }
        Ok(Ok(RecurringClosePlan {
            inputs: RecurringCloseInputs {
                known_at: at,
                period: period.code,
                through,
                time_evidence: time.map(|(_, entry)| entry),
                occurrences,
            },
            records: fold.records,
            tick: time.map(|(tick, _)| tick),
        }))
    })
}

/// Rehearse all occurrences due through the selected period in one native
/// batch in a fresh memory book. The source reader authorizes the prefix;
/// each occurrence still requires the retained planner's current authority
/// at the simulated publication basis.
pub async fn rehearse_recurring_close_into<V: Vfs + Clone>(
    source: &mut Database<V>,
    mut target: Database<MemVfs>,
    ctx: &PurposeContexts,
    book: &BookContext,
    reviewer: &Capability,
    period: &str,
    known_at: CommitSeq,
) -> Outcome<(Database<MemVfs>, RecurringCloseRehearsal)> {
    let at = match admit(source, ctx, book, reviewer, false, Some(known_at))? {
        Ok(at) => at,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if target.frontier()? != CommitSeq(0)
        || !crate::op_witness::vertices_at(&target, CommitSeq(0))?.is_empty()
    {
        return Ok(Err(refusal(
            "a recurring close rehearsal requires a fresh memory book",
        )));
    }
    if let Err(refusal) = crate::scratch::ensure_history(source, ctx).await? {
        return Ok(Err(refusal));
    }
    let original =
        match read_close_inputs_at(source, ctx, book, period, at, MAX_BATCH_ENTRIES, None)? {
            Ok(plan) => plan.inputs,
            Err(refusal) => return Ok(Err(refusal)),
        };
    let seq_map = match crate::scratch::replay_into_preserving_publications(
        source,
        &mut target,
        ctx,
        book,
        at,
    )
    .await?
    {
        Ok(map) => map,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let copied = read_close_inputs_at(&target, ctx, book, period, at, MAX_BATCH_ENTRIES, None)?
        .map_err(|refusal| {
            corrupt(format!(
                "scratch refused original close inputs: {}",
                refusal.message
            ))
        })?;
    if copied.inputs != original || target.frontier()? != at {
        return Err(corrupt(
            "scratch recurring inputs differ from their original prefix",
        ));
    }
    let entries = if original.occurrences.is_empty() {
        Vec::new()
    } else {
        let mut staged = match stage_close_occurrences(&mut target, ctx, book, &copied)? {
            Ok(staged) => staged,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // An empty run name is invalid on trunk. Reserve that identity for
        // the forecast, where the batch has no persisted close task yet.
        let task = fa_model::close_task_vid(book.book_id, "", &original.period);
        if let Err(refusal) = staged.stage_outcome(&mut target, ctx, book, task)? {
            return Ok(Err(refusal));
        }
        let entries = staged.entries.clone();
        if let Err(refusal) = staged.commit(&mut target, ctx, None).await? {
            return Ok(Err(refusal));
        }
        entries
    };
    Ok(Ok((
        target,
        RecurringCloseRehearsal {
            inputs: original,
            seq_map,
            entries,
        },
    )))
}

fn close_time_evidence<V: Vfs + Clone>(
    db: &Database<V>,
    at: CommitSeq,
    folded: Option<(CommitSeq, Tick)>,
    through: DateDay,
) -> Outcome<(Tick, EntryRef)> {
    let Some((seq, tick)) = folded else {
        return Ok(Err(close_tick_unavailable(at, through)));
    };
    authenticate_close_tick(db, at, tick, through, Some(seq))
}

fn close_tick_unavailable(at: CommitSeq, through: DateDay) -> Refusal {
    Refusal::new(
        code::PLAN_INVALIDATED,
        exit::CONFLICT,
        format!(
            "no latest TimeEvidence certifies the close cutoff {through} at sequence {}",
            at.0
        ),
        "plan §7.1a, §7.5 and §7.6 (committed civil time for scheduled close effects)",
        "journal a corroborated tick covering the final day in the book's time zone and select a prefix containing it",
    )
}

fn authenticate_close_tick<V: Vfs + Clone>(
    db: &Database<V>,
    at: CommitSeq,
    tick: Tick,
    through: DateDay,
    expected_seq: Option<CommitSeq>,
) -> Outcome<(Tick, EntryRef)> {
    let row = db
        .vertex_at(tick.entry, at)?
        .ok_or_else(|| corrupt("selected TimeEvidence is missing"))?;
    let entry = crate::entry_storage::decode_at(db, &row, at)?;
    if expected_seq.is_some_and(|seq| seq != row.created_at)
        || !crate::entry_storage::mirrors_match(&row, &entry)?
        || !crate::outcome::verify_control_recorded_at(db, &row, &entry, at)?
    {
        return Err(corrupt(
            "selected TimeEvidence is not its original control outcome",
        ));
    }
    if !matches!(
        entry.proposal.control,
        Some(ControlPayload::TimeTick {
            observed_utc_ns,
            monotonic_ok: true,
            ..
        }) if observed_utc_ns == tick.observed_utc_ns
    ) {
        return Ok(Err(crate::sweep::no_corroborated_time(db, Some(at), tick)?));
    }
    let time_zone = crate::genesis::read_book_spec_at(db, at)?
        .and_then(|spec| spec.time_zone_policy)
        .ok_or_else(|| corrupt("schedule book has no time-zone policy"))?;
    if time_zone.civil_date(tick.observed_utc_ns) < through {
        return Ok(Err(close_tick_unavailable(at, through)));
    }
    Ok(Ok((tick, entry.entry_ref(row.vid))))
}

pub(crate) fn close_selection_changed(message: &str) -> Refusal {
    Refusal::new(
        code::PLAN_INVALIDATED,
        exit::CONFLICT,
        message,
        "plan §7.5 and §7.6 (exact reviewed recurring close effects)",
        "prepare a new close run from the current recurring inventory and review its complete effects",
    )
}

/// A completed recurring task is still sufficient for the terminal period
/// action only while the current period has no unminted due occurrences.
pub(crate) fn close_cutoff_is_clear<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period: &str,
    at: CommitSeq,
) -> Result<bool, KernelError> {
    let plan = read_close_inputs_at(db, ctx, book, period, at, 1, None)?;
    Ok(plan.is_ok_and(|plan| plan.inputs.occurrences.is_empty()))
}

pub(crate) struct StagedRecurringClose {
    pub(crate) txn: WriteTxn,
    pub(crate) tracker: TemplateByteTracker,
    pub(crate) entries: Vec<EntryRef>,
    planners: BTreeMap<VId, Capability>,
}

pub(crate) fn close_outcome_key(book: &BookContext, task: VId) -> ([u8; 32], VId) {
    let key = domain_digest(
        b"fa:close-recurring-outcome-key:v1",
        &[&task.0.to_le_bytes()],
    );
    let system = crate::rows::system_principal(book.book_id);
    (
        key,
        fa_model::intent_outcome_vid(book.book_id, &system.0.to_le_bytes(), &key),
    )
}

impl StagedRecurringClose {
    pub(crate) fn stage_outcome<V: Vfs + Clone>(
        &mut self,
        db: &mut Database<V>,
        ctx: &PurposeContexts,
        book: &BookContext,
        task: VId,
    ) -> Outcome<VId> {
        let (key, effect) = close_outcome_key(book, task);
        let system = crate::rows::system_principal(book.book_id);
        let legacy = entry_vid(book.book_id, &system.0.to_le_bytes(), &key);
        if self
            .txn
            .vertex_has_label(db, effect, label::INTENT_OUTCOME)?
            .is_some()
            || self
                .txn
                .vertex_has_label(db, legacy, label::ENTRY)?
                .is_some()
        {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        if let Err(refusal) =
            crate::outcome::require_unused_legacy_key(&self.txn, db, book, effect)?
        {
            return Ok(Err(refusal));
        }
        let mut batch = WriteBatch::new(relation::IN_BATCH);
        let members: Vec<_> = self.entries.iter().map(|entry| entry.vid).collect();
        crate::batch::stage_outcome_tracked(
            &ctx.query(),
            &mut batch,
            &mut self.tracker,
            book.book_id,
            effect,
            &OutcomeBody {
                request_digest: crate::batch::request_digest(&key, &members),
                entries: self.entries.clone(),
            },
        )?;
        for member in members {
            self.tracker.add_edge(relation::IN_BATCH, &[]);
            batch.add_edge(
                edge_id(relation::IN_BATCH, member, effect),
                member,
                effect,
                vec![],
            );
        }
        if self.tracker.total_bytes() > fa_model::limits::MAX_BATCH_TEMPLATE_BYTES {
            return Ok(Err(crate::batch::batch_byte_budget_refusal(
                self.tracker.total_bytes(),
                None,
                self.entries.len(),
            )));
        }
        self.txn.write_ordered(db, vec![batch])?;
        Ok(Ok(effect))
    }

    pub(crate) async fn commit<V: Vfs + Clone>(
        self,
        db: &mut Database<V>,
        ctx: &PurposeContexts,
        executor: Option<&Capability>,
    ) -> Outcome<CommitSeq> {
        let frontier = db.frontier()?;
        if let Err(refusal) = crate::post::check_aggregate_basis(self.txn.basis(), frontier) {
            self.txn.abort();
            return Ok(Err(refusal));
        }
        for authority in self.planners.values().chain(executor) {
            if let Err(denial) = fa_policy::current(authority, frontier) {
                self.txn.abort();
                return Ok(Err(policy::refusal(&denial)));
            }
        }
        let mut txn = self.txn;
        match txn.commit(db, &ctx.commit()).await {
            Ok(seq) => Ok(Ok(seq)),
            Err(WriteTxnError::Write(
                fgdb::WriteError::FirstCommitterWins { .. }
                | fgdb::WriteError::AlreadyLive { .. }
                | fgdb::WriteError::IdentitySpent { .. }
                | fgdb::WriteError::CompareAndSetMismatch(_),
            )) => Ok(Err(close_selection_changed(
                "a recurring close witness changed before publication",
            ))),
            Err(error) => Err(error.into()),
        }
    }
}

fn reviewed_close_plan_at<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period: &str,
    selection: &RecurringCloseSelection,
    at: CommitSeq,
) -> Outcome<RecurringClosePlan> {
    if selection.source_known_at.0 == 0 || selection.source_known_at > at {
        return Ok(Err(close_selection_changed(
            "the recurring review does not select a recorded source prefix",
        )));
    }
    let (original, tick) = match read_close_inputs_at(
        db,
        ctx,
        book,
        period,
        selection.source_known_at,
        MAX_BATCH_ENTRIES,
        None,
    )? {
        Ok(RecurringClosePlan { inputs, tick, .. }) => (inputs, tick),
        Err(refusal) => return Ok(Err(refusal)),
    };
    let Some((tick, reference)) = tick.zip(original.time_evidence) else {
        return Ok(Err(close_selection_changed(
            "the reviewed prefix has no due recurring occurrences",
        )));
    };
    if original.occurrences.len() != selection.entry_count as usize {
        return Ok(Err(close_selection_changed(
            "the recorded recurring inventory differs from the reviewed count",
        )));
    }
    let mut current = match read_close_inputs_at(
        db,
        ctx,
        book,
        period,
        at,
        MAX_BATCH_ENTRIES,
        Some((tick, reference)),
    )? {
        Ok(plan) => plan,
        Err(refusal) => return Ok(Err(refusal)),
    };
    current.inputs.known_at = selection.source_known_at;
    if current.inputs != original {
        return Ok(Err(close_selection_changed(
            "the due recurring inventory differs from the reviewed source",
        )));
    }
    Ok(Ok(current))
}

pub(crate) fn validate_close_selection<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period: &str,
    selection: &RecurringCloseSelection,
    at: CommitSeq,
    earliest_execution_basis: CommitSeq,
) -> Outcome<()> {
    let plan = match reviewed_close_plan_at(db, ctx, book, period, selection, at)? {
        Ok(plan) => plan,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // Identical schedules and effects can still be inadmissible now. Run the
    // posting pipeline over the current basis, including the combined effects
    // of earlier occurrences, and discard its staged writes before Open.
    let StagedRecurringClose {
        txn,
        entries,
        planners,
        ..
    } = match stage_close_occurrences(db, ctx, book, &plan)? {
        Ok(staged) => staged,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let basis = txn.basis();
    txn.abort();
    if let Err(refusal) = crate::post::check_aggregate_basis(at, basis) {
        return Ok(Err(refusal));
    }
    if close_task_entries_digest(&entries)? != selection.entries_digest {
        return Ok(Err(close_selection_changed(
            "the reviewed entry digests differ from the selected recurring effects",
        )));
    }
    for (schedule, capability) in planners {
        if fa_policy::current(&capability, earliest_execution_basis).is_err() {
            let record = plan
                .records
                .get(&schedule)
                .ok_or_else(|| corrupt("reviewed close schedule is missing"))?;
            return Ok(Err(close_selection_changed(
                "the recurring planner's capability expires before the new run can execute",
            )
            .at("schedule", record.plan.spec.name.as_str())
            .at("earliest_execution_basis", earliest_execution_basis.0)));
        }
    }
    Ok(Ok(()))
}

/// Stage the complete reviewed set through the same native posting and
/// schedule advancement used by the ordinary sweeper. The caller has already
/// admitted the current System executor or owns a newly replayed scratch book.
pub(crate) fn stage_reviewed_close<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period: &str,
    selection: &RecurringCloseSelection,
) -> Outcome<StagedRecurringClose> {
    let current = match reviewed_close_plan_at(db, ctx, book, period, selection, db.frontier()?)? {
        Ok(plan) => plan,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let staged = match stage_close_occurrences(db, ctx, book, &current)? {
        Ok(staged) => staged,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if close_task_entries_digest(&staged.entries)? != selection.entries_digest {
        staged.txn.abort();
        return Ok(Err(close_selection_changed(
            "the native recurring effects differ from the close review",
        )));
    }
    Ok(Ok(staged))
}

fn stage_close_occurrences<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    plan: &RecurringClosePlan,
) -> Outcome<StagedRecurringClose> {
    let tick = plan
        .tick
        .ok_or_else(|| corrupt("verified close plan has no tick"))?;
    let mut txn = None;
    let mut reconciliation = None;
    let mut tracker = TemplateByteTracker::default();
    let mut entries = Vec::with_capacity(plan.inputs.occurrences.len());
    let mut planners = BTreeMap::new();
    let mut accounts = BTreeSet::new();
    for (index, candidate) in plan.inputs.occurrences.iter().enumerate() {
        let record = plan
            .records
            .get(&candidate.schedule)
            .ok_or_else(|| corrupt("reviewed close schedule is missing"))?;
        let token = Executing {
            schedule: candidate.schedule,
            index: candidate.index,
            tick,
            reviewed_close: true,
        };
        let request = occurrence_request(&record.plan, token)?;
        let admission = Admission::Recurring(token);
        let proofs = AggregateProofs::default();
        let prepared = match crate::post::prepare_member(
            db,
            ctx,
            book,
            request,
            admission,
            MemberPreparation {
                txn: txn.take(),
                proofs,
                asserted: None,
            },
            Some(std::mem::take(&mut tracker)),
            &mut reconciliation,
        )? {
            Ok(PostPreparation::Ready(prepared)) => prepared,
            Ok(PostPreparation::AlreadyRecorded(_)) => {
                return Ok(Err(close_selection_changed(
                    "a reviewed recurring occurrence already exists outside this close task",
                )));
            }
            Err(refusal) => {
                return Ok(Err(end_schedule(&candidate.schedule_name, refusal)
                    .at("schedule", candidate.schedule_name.as_str())
                    .at("occurrence_index", candidate.index)));
            }
        };
        accounts.extend(
            prepared
                .entry()
                .proposal
                .legs
                .iter()
                .map(|leg| leg.account_ref),
        );
        let (staged, member, next_tracker) = prepared.into_member(false, proofs, admission)?;
        if next_tracker.total_bytes() > fa_model::limits::MAX_BATCH_TEMPLATE_BYTES {
            staged.abort();
            return Ok(Err(crate::batch::batch_byte_budget_refusal(
                next_tracker.total_bytes(),
                Some(index),
                plan.inputs.occurrences.len(),
            )));
        }
        if member.entry_ref.vid != candidate.occurrence {
            staged.abort();
            return Err(corrupt(
                "reviewed close minted a different occurrence identity",
            ));
        }
        entries.push(member.entry_ref);
        planners
            .entry(candidate.schedule)
            .or_insert_with(|| record.plan.capability.clone());
        tracker = next_tracker;
        txn = Some(staged);
    }
    let txn = txn.ok_or_else(|| corrupt("verified close staged no recurrence"))?;
    if let Err(refusal) = crate::register_capacity::admit(
        &txn,
        db,
        ctx,
        book.book_id,
        &accounts,
        entries.iter().map(|entry| entry.vid),
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    Ok(Ok(StagedRecurringClose {
        txn,
        tracker,
        entries,
        planners,
    }))
}

/// Authenticate the ordered effects against their original selected schedule
/// and tick and check that the batch linked them at its one publication.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_close_outcome<V: Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    period: &str,
    selection: &RecurringCloseSelection,
    effect: VId,
    entries: &[EntryRef],
    seq: CommitSeq,
) -> Result<(), KernelError> {
    let before = seq
        .0
        .checked_sub(1)
        .map(CommitSeq)
        .ok_or_else(|| corrupt("recurring outcome has no preceding prefix"))?;
    let plan = reviewed_close_plan_at(db, ctx, book, period, selection, before)?
        .map_err(|refusal| corrupt(format!("retained close selection: {}", refusal.message)))?;
    let tick = plan
        .tick
        .ok_or_else(|| corrupt("recurring outcome has no original tick"))?;
    if plan.inputs.occurrences.len() != entries.len() {
        return Err(corrupt(
            "recurring outcome differs from the original occurrence count",
        ));
    }
    for (candidate, expected) in plan.inputs.occurrences.iter().zip(entries) {
        let row = db
            .vertex_at(expected.vid, seq)?
            .ok_or_else(|| corrupt("recurring outcome member is absent at publication"))?;
        let entry = crate::entry_storage::decode_at(db, &row, seq)?;
        let linked = db.edge_at(edge_id(relation::IN_BATCH, expected.vid, effect), seq)?;
        if expected.vid != candidate.occurrence
            || row.created_at != seq
            || entry.entry_ref(row.vid) != *expected
            || entry.proposal.proposal_digest()? != candidate.proposal_digest
            || marker(&entry.proposal)? != Some((candidate.schedule, candidate.index, tick.entry))
            || !crate::entry_storage::mirrors_match(&row, &entry)?
            || linked.is_none_or(|edge| {
                edge.entry.created_at != seq
                    || edge.entry.src != expected.vid
                    || edge.entry.dst != effect
                    || edge.entry.relation != relation::IN_BATCH
            })
        {
            return Err(corrupt(
                "recurring outcome member differs from its exact native publication",
            ));
        }
    }
    Ok(())
}

pub async fn cancel_recurring<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    name: &str,
    description: Erasable<String>,
) -> Outcome<RecurringRecorded> {
    if let Err(r) = admit(db, ctx, book, capability, true, None)? {
        return Ok(Err(r));
    }
    if let Err(r) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(r));
    }
    let schedule = recurring_schedule_vid(book.book_id, name);
    let Some(record) = records(db, ctx, book)?.remove(&schedule) else {
        return Ok(Err(refusal(format!(
            "no recurring schedule named `{name}`"
        ))));
    };
    if capability.holder() != record.plan.capability.holder()
        && let Err(d) = fa_policy::admit(
            capability,
            &Intent {
                principal: capability.holder(),
                trunk: true,
                op: Op::Approve,
                book: book.book_id,
                legs: &[],
            },
        )
    {
        return Ok(Err(policy::refusal(&d)));
    }
    let evid = cancel_vid(schedule);
    let proposal = cancellation_proposal(
        &record.plan,
        record.creation.vid,
        capability.holder(),
        description,
    );
    proposal.validate()?;
    let mut txn = db.begin(&ctx.txn())?;
    if let Err(r) = policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Err(r) = policy::capability_key_witness(&txn, db, &proposal, evid)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Some(row) = txn.vertex(db, evid)? {
        txn.abort();
        if !crate::entry_storage::has_class_mirror(&row, EntryClass::SCHEDULE_CONTROL) {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let entry = decode_entry(&row)?;
        let same = entry.proposal_digest == proposal.proposal_digest()?
            || matches!(
                (entry.proposal.semantic_digest(&book.seal_key), proposal.semantic_digest(&book.seal_key)),
                (Ok(prior), Ok(requested)) if prior == requested
            );
        if !same
            || !same_props(&row.props, &entry_mirrors(&entry)?)
            || !crate::outcome::verify_recurring_recorded(db, &row, &entry)?
        {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        return Ok(Ok(RecurringRecorded {
            schedule,
            control_entry: entry.entry_ref(evid),
            recorded_at: row.created_at,
            already_recorded: true,
        }));
    }
    if let Err(r) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&proposal),
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    if txn.vertex_scalar(db, schedule, property::STATE)? != Some(CanonicalScalar::Int(ACTIVE)) {
        txn.abort();
        return Ok(Err(conflict(
            "recurring cancellation",
            "schedule is no longer active",
        )));
    }
    let epoch = policy::epoch_witness(&txn, db)?;
    let key = fa_policy::sod::control_key("ScheduleControl", None, "CancelRecurring");
    if policy::steward()?.preparer_op(&key) != Some(Op::Post) {
        txn.abort();
        return Err(corrupt("missing recurring cancellation authority row"));
    }
    if let Err(r) = policy::authorize_approvals(
        &txn,
        db,
        book,
        &[],
        &proposal.proposal_digest()?,
        epoch,
        &key,
        0,
        Party::for_capability(capability.holder(), capability),
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let entry = proposal.seal(Vec::new(), None)?;
    let mut stage = WriteBatch::new(relation::IN_CASE);
    stage.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_recurring_control(&mut stage, &entry, evid)?;
    stage.compare_and_set_vertex_property(
        schedule,
        property::STATE,
        Some(CanonicalScalar::Int(ACTIVE)),
        CanonicalScalar::Int(CANCELLED),
        WriteMismatchPolicy::AbortWrite,
    );
    stage.add_edge(
        edge_id(relation::IN_CASE, evid, schedule),
        evid,
        schedule,
        vec![],
    );
    txn.write(db, stage)?;
    finish(db, ctx, txn, capability, schedule, entry.entry_ref(evid)).await
}

pub(crate) fn admission(
    p: &EntryPayload,
    execution: Option<Executing>,
) -> Result<Option<VId>, Refusal> {
    if extension(p, RECURRING_SCHEDULE_EXTENSION).is_some() {
        return Err(refusal(
            "a recurring schedule body belongs only to its approved creation control, never a posted entry",
        ));
    }
    let parsed = marker(p).map_err(|e| refusal(e.to_string()))?;
    match (parsed, execution) {
        (None, None) => Ok(None),
        (Some((schedule, index, tick)), Some(token))
            if schedule == token.schedule && index == token.index && tick == token.tick.entry =>
        {
            Ok(Some(recurring_occurrence_vid(schedule, index)))
        }
        _ => Err(refusal(
            "a recurring occurrence is minted only by the kernel under its approved schedule and committed tick",
        )),
    }
}

/// Native posting calls this after its ordinary capability witness and before
/// reading accounting data. A normal sweep witnesses the latest tick. An
/// explicitly reviewed close carries its authenticated historical tick.
pub(crate) fn witness<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    request: &PostRequest,
    token: Executing,
) -> Outcome<()> {
    let Some(root) = txn.vertex(db, token.schedule)? else {
        return Err(corrupt("executing schedule vanished"));
    };
    let plan = RecurringPlan::decode(&bytes(&root, property::FA_PAYLOAD, "recurring plan")?)?;
    if plan.spec.template.book_id != book.book_id
        || plan.capability != request.capability
        || recurring_schedule_vid(book.book_id, &plan.spec.name) != token.schedule
    {
        return Err(corrupt("executing schedule or capability differs"));
    }
    if txn.vertex_scalar(db, token.schedule, property::STATE)? != Some(CanonicalScalar::Int(ACTIVE))
        || txn.vertex_scalar(db, token.schedule, property::ORDINAL)?
            != Some(CanonicalScalar::Int(
                i64::try_from(token.index).map_err(|_| corrupt("index overflow"))?,
            ))
    {
        return Ok(Err(conflict(
            "recurring occurrence",
            "schedule was cancelled or another sweep advanced it",
        )));
    }
    if !token.reviewed_close {
        let (_, latest) = crate::sweep::tick_witness(txn, db)?;
        if latest != Some(token.tick) {
            return Ok(Err(conflict(
                "recurring tick",
                "the committed tick changed",
            )));
        }
    }
    let Some(tick_row) = txn.vertex(db, token.tick.entry)? else {
        return Err(corrupt("executing tick vanished"));
    };
    if !crate::sweep::tick_corroborated(&tick_row, token.tick)? {
        return Ok(Err(crate::sweep::uncorroborated(token.tick)));
    }
    let time_policy =
        crate::schedule::book_policy(db)?.ok_or_else(|| corrupt("missing time-zone policy"))?;
    if request.proposal != occurrence(&plan, token.index, token.tick)?
        || request.proposal.effective_date > time_policy.civil_date(token.tick.observed_utc_ns)
        || plan
            .spec
            .end
            .is_some_and(|end| request.proposal.effective_date > end)
    {
        return Ok(Err(refusal(
            "the occurrence differs from its approved effects, date, or end bound",
        )));
    }
    Ok(Ok(()))
}

pub(crate) fn stage_progress<V: Vfs + Clone>(
    txn: &mut WriteTxn,
    db: &mut Database<V>,
    tracker: &mut TemplateByteTracker,
    token: Executing,
    entry: VId,
) -> Result<(), KernelError> {
    let before = i64::try_from(token.index).map_err(|_| corrupt("index overflow"))?;
    let after = before
        .checked_add(1)
        .ok_or_else(|| corrupt("index overflow"))?;
    let mut stage = WriteBatch::new(relation::IN_CASE);
    tracker.set_vertex_property(
        relation::IN_CASE,
        token.schedule,
        property::ORDINAL,
        Some(CanonicalScalar::Int(before)),
        Some(CanonicalScalar::Int(after)),
    );
    stage.compare_and_set_vertex_property(
        token.schedule,
        property::ORDINAL,
        Some(CanonicalScalar::Int(before)),
        CanonicalScalar::Int(after),
        WriteMismatchPolicy::AbortWrite,
    );
    stage.add_edge(
        edge_id(relation::IN_CASE, entry, token.schedule),
        entry,
        token.schedule,
        vec![],
    );
    tracker.add_edge(relation::IN_CASE, &[]);
    txn.write(db, stage)?;
    Ok(())
}

/// At most max_batch successful occurrences, each an atomic ordinary post plus schedule
/// advancement. A refused occurrence stays due, is reported with its schedule,
/// and does not prevent another schedule from running.
pub async fn sweep_recurring_batch<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: &SweepRequest,
) -> Outcome<Option<RecurringBatch>> {
    sweep_recurring_batch_with_history(db, ctx, book, req, &mut None).await
}

/// The same sweep, carrying an owned verified prefix between invocations.
/// Ordinary posts and timer ticks examine only their new delta rows. Any
/// recurring lifecycle change takes the literal fold before execution.
pub async fn sweep_recurring_batch_with_history<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: &SweepRequest,
    history: &mut Option<RecurringHistory>,
) -> Outcome<Option<RecurringBatch>> {
    let key = fa_policy::sod::control_key("SweepControl", None, "Recurring");
    if let Err(d) = fa_policy::reach(&req.capability, &Reach::whole_book(true), None) {
        return Ok(Err(policy::refusal(&d)));
    }
    if let Err(r) = ctx
        .query()
        .with_restriction(|| crate::sweep::admit_sweep(db, book, req, &key))?
    {
        return Ok(Err(r));
    }
    let retained = match history.as_ref() {
        Some(previous) => history_matches(db, book, previous)?,
        None => false,
    };
    if !retained {
        // No caller can transplant a cached ordinal into another database
        // or use a retired window to skip the authoritative reconstruction.
        *history = None;
        if let Err(r) = crate::scratch::ensure_history(db, ctx).await? {
            return Ok(Err(r));
        }
    }
    let Some(tick) = ctx
        .query()
        .with_restriction(|| crate::sweep::latest_tick(db))?
    else {
        return Ok(Ok(None));
    };
    if let Err(r) = ctx
        .query()
        .with_restriction(|| crate::sweep::corroborated_at_head(db, tick))?
    {
        return Ok(Err(r));
    }
    let Some(time_policy) = ctx
        .query()
        .with_restriction(|| crate::schedule::book_policy(db))?
    else {
        return Ok(Ok(None));
    };
    let today = time_policy.civil_date(tick.observed_utc_ns);
    let mut batch = RecurringBatch {
        tick: tick.entry,
        posted: Vec::new(),
        blocked: Vec::new(),
        more: false,
    };
    if let Err(refusal) = refresh_history(db, ctx, book, history).await? {
        return Ok(Err(refusal));
    }
    let all = history
        .as_ref()
        .ok_or_else(|| corrupt("verified recurring history missing"))?
        .records
        .clone();
    let mut saw_availability_refusal = false;
    'schedules: for (schedule, mut record) in all {
        loop {
            // The tick bounds discovery before calendar validation, so
            // PreserveDay can only block a month the book has reached.
            let date = match next_date_through(&record, record.next_index, Some(today)) {
                Ok(Some(date)) => date,
                Ok(None) => break,
                Err(error) => {
                    batch.blocked.push(RecurringBlocked {
                        name: record.plan.spec.name.clone(),
                        index: record.next_index,
                        date: None,
                        refusal: refusal(error.to_string()),
                    });
                    break;
                }
            };
            if batch.posted.len() >= req.max_batch {
                batch.more = true;
                break;
            }
            let token = Executing {
                schedule,
                index: record.next_index,
                tick,
                reviewed_close: false,
            };
            let request = occurrence_request(&record.plan, token)?;
            let preparation = crate::post::prepare_recurring(db, ctx, book, request, token)?;
            let result = match preparation {
                Err(r) => Err(r),
                Ok(PostPreparation::AlreadyRecorded(posted)) => Ok(posted),
                Ok(PostPreparation::Ready(prepared)) => {
                    if let Err(r) = crate::post::witness_recurring_executor(
                        &prepared,
                        db,
                        book,
                        &req.capability,
                    )? {
                        prepared.abort();
                        Err(r)
                    } else if let Err(d) = fa_policy::current(&req.capability, db.frontier()?) {
                        prepared.abort();
                        Err(policy::refusal(&d))
                    } else {
                        prepared.commit(db, ctx).await?
                    }
                }
            };
            match result {
                Ok(posted) => {
                    batch.posted.push(posted.entry_ref());
                    if let Posted::Committed { recorded_at, .. } = posted {
                        // This post was authorized at the preceding frontier.
                        // Reaching the expiry boundary ends work on this token
                        // before the next occurrence is prepared.
                        if fa_policy::current(&req.capability, recorded_at).is_err() {
                            batch.more = true;
                            break 'schedules;
                        }
                        batch.more |= saw_availability_refusal;
                    }
                    record.next_index = record
                        .next_index
                        .checked_add(1)
                        .ok_or_else(|| corrupt("index overflow"))?;
                }
                Err(r) => {
                    if matches!(r.code, code::AVAILABILITY_LOWER | code::AVAILABILITY_UPPER) {
                        saw_availability_refusal = true;
                    }
                    batch.blocked.push(RecurringBlocked {
                        name: record.plan.spec.name.clone(),
                        index: record.next_index,
                        date: Some(date),
                        refusal: end_schedule(&record.plan.spec.name, r),
                    });
                    break;
                }
            }
        }
    }
    if batch.posted.is_empty() && batch.blocked.is_empty() && !batch.more {
        Ok(Ok(None))
    } else {
        Ok(Ok(Some(batch)))
    }
}

fn occurrence_request(plan: &RecurringPlan, token: Executing) -> Result<PostRequest, KernelError> {
    Ok(PostRequest {
        proposal: occurrence(plan, token.index, token.tick)?,
        approvals: Vec::new(),
        capability: plan.capability.clone(),
        plan_certificate: None,
    })
}
