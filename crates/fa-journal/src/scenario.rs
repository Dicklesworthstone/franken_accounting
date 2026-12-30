//! Scenarios (plan §15.2 "Drafts, branches, and scenarios", Appendix B
//! `ForkScenario`, Appendix H R-BR interim posture; bead fa-k07b).
//!
//! A scenario is a counterfactual over a fixed trunk prefix. Until substrate
//! branches ship it is "a deterministic replay of the trunk journal plus
//! scenario intents into a scratch book" (plan §15.2), which the facade
//! materializes. Its history is exactly its `ScenarioControl` records (class
//! 26, control kind 12), each a `LifecycleTransition` on the `Scenario`
//! vertex at [`fa_model::scenario_vid`]:
//!
//! - **Open** (`0 → Open`) journals the immutable body (extension 10
//!   `fa:scenario-body:v1`: book, name, owner, the trunk sequence it forks
//!   at and the optional date its counterfactual starts) and names its
//!   assumption documents as proof refs; it creates the vertex with
//!   `state = Open`.
//! - **Plan** (`Open → Open`) journals one counterfactual intent (extension
//!   11 `fa:scenario-intent:v1`: the `PostIntent`'s canonical bytes and the
//!   planner's capability). The kernel checks its shape here: the owner's,
//!   for this book's trunk, a batchable class, effective on or after the
//!   start date, under a key no other intent in the scenario holds. The
//!   facade rehearses it on the scenario's materialization before recording
//!   it, and every materialization posts it again under every posting law.
//!   Version 2 retains an ordered batch of complete version-1 members in
//!   one Plan control. Publication, retry and certified prefixes preserve
//!   the complete group; only scratch replay flattens its members.
//! - **Discard** (`Open → Discarded`) closes the scenario; nothing is
//!   deleted.
//!
//! Nothing in a scenario is a trunk entry and a scenario is never promoted.
//! Its fork sequence fixes the trunk prefix it replays, so later trunk
//! commits never change what it computes.
//!
//! Lifecycle records reserve the ordinary successful-intent key atomically
//! with their effects. A retry authenticates the original control and claim;
//! immutable records written before that protocol remain valid retry anchors.

use std::collections::BTreeMap;

use fa_intents::{PostBatch, PostIntent};
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ControlKind, ControlPayload, EntryClass, EntryOrigin, EntryPayload, Erasable, Id128, Oid,
    Reader, TypedRef, Writer, domain_digest, entry_vid, scenario_vid,
};
use fa_policy::{Capability, Denial, Intent, Op};
use fa_time::DateDay;
use fgdb::{
    Database, EdgeRecord, VertexRow, WriteBatch, WriteMismatchPolicy, WriteTxn, WriteTxnError,
};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::draft::PlannedIntent;
use crate::evidence::document_vid;
use crate::genesis::BookContext;
use crate::policy::{capability_witness, refusal as denial, steward};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{ScalarReads, bytes, edge_id, prop, scalar_bytes, scalar_text};

/// Canonical bytes of a scenario body: `u16 version ‖ book_id[16] ‖ str
/// name ‖ u128 owner_principal ‖ u64 fork_at ‖ bool has_from ‖ [i32
/// from_day]` (extension 10, version 1 = `AsRecorded`; version 2 appends
/// `u8 period_rule`, bead `fa-r8zg.39`).
pub const SCENARIO_BODY_VERSION: u16 = 1;
/// Version 2 of `ScenarioBody`, carrying an explicit [`ScenarioPeriodRule`].
pub const SCENARIO_BODY_VERSION_PERIOD_RULE: u16 = 2;
/// Canonical bytes of a counterfactual intent: `u16 version ‖ bytes
/// post_intent ‖ bytes capability` (extension 11).
pub const SCENARIO_INTENT_VERSION: u16 = 1;
/// A scenario name's bound, in bytes.
pub const MAX_SCENARIO_NAME_BYTES: usize = 128;
/// The most assumption documents one scenario names.
pub const MAX_SCENARIO_ASSUMPTIONS: usize = 256;
const SCENARIO_BODY_DOMAIN: &[u8] = b"fa:scenario-body:v1";
const RECORD_KEY_DOMAIN: &[u8] = b"fa:scenario-record-key:v1";
const CITE: &str = "plan §15.2, Appendix B ForkScenario (bead fa-k07b)";

mod batch;
pub use batch::{admit_scenario_batch, plan_batch_into_scenario};

/// The `state` projection of a `Scenario` (lifecycle-by-transition).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScenarioState {
    Open,
    Discarded,
}

impl ScenarioState {
    /// The `LifecycleTransition` state tag; 0 is "no scenario yet".
    #[must_use]
    pub fn tag(self) -> u8 {
        match self {
            Self::Open => 1,
            Self::Discarded => 2,
        }
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Discarded => "discarded",
        }
    }

    fn scalar(self) -> CanonicalScalar {
        CanonicalScalar::Int(i64::from(self.tag()))
    }

    pub(crate) fn from_scalar(v: Option<&CanonicalScalar>) -> Option<Self> {
        match v {
            Some(CanonicalScalar::Int(1)) => Some(Self::Open),
            Some(CanonicalScalar::Int(2)) => Some(Self::Discarded),
            _ => None,
        }
    }
}

/// Declared period-state rule for a scenario's scratch replay (plan §7.3, §15.6;
/// bead `fa-r8zg.39`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScenarioPeriodRule {
    /// Every period keeps its recorded trunk state.
    #[default]
    AsRecorded,
    /// Periods on or after `--from` are treated as `Open` inside the scenario's
    /// scratch replay only. Trunk periods never change, and a restatement case
    /// cannot be rehearsed from such a scenario.
    OpenForScenario,
}

impl ScenarioPeriodRule {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::AsRecorded => 1,
            Self::OpenForScenario => 2,
        }
    }

    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::AsRecorded),
            2 => Some(Self::OpenForScenario),
            _ => None,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AsRecorded => "as-recorded",
            Self::OpenForScenario => "open-for-scenario",
        }
    }

    #[must_use]
    pub fn from_name(raw: &str) -> Option<Self> {
        match raw {
            "as-recorded" => Some(Self::AsRecorded),
            "open-for-scenario" => Some(Self::OpenForScenario),
            _ => None,
        }
    }

    #[must_use]
    pub const fn opens_periods(self) -> bool {
        matches!(self, Self::OpenForScenario)
    }
}

/// Read every period vertex as recorded at `at` with a day on or after `from`,
/// in calendar order (a period's `end` is the day after its last). Used to state exact recorded trunk period states
/// beside an `open-for-scenario` notice (bead `fa-r8zg.39`).
pub fn recorded_period_states_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    at: CommitSeq,
    from: DateDay,
) -> Result<Vec<(String, fa_time::PeriodState)>, KernelError> {
    Ok(crate::genesis::list_periods_at(db, at)?
        .into_iter()
        .filter(|period| period.end > from)
        .map(|period| (period.code, period.state))
        .collect())
}

/// Human-readable notice required wherever an `open-for-scenario` branch,
/// diff, certificate, or branch read is shown (bead `fa-r8zg.39`).
#[must_use]
pub fn format_period_rule_notice(
    from: DateDay,
    recorded_states: &[(String, fa_time::PeriodState)],
) -> String {
    let base = format!("Periods from {from} are treated as open in this scenario");
    if recorded_states.is_empty() {
        base
    } else {
        let states = recorded_states
            .iter()
            .map(|(code, state)| format!("{code}={}", state.name()))
            .collect::<Vec<_>>()
            .join(", ");
        format!("{base} (recorded states: {states})")
    }
}

/// A scenario's immutable body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioBody {
    pub book_id: Id128,
    pub name: String,
    pub owner: VId,
    /// The trunk commit sequence the scenario replays.
    pub fork_at: CommitSeq,
    /// The effective date its counterfactual starts: every intent is
    /// effective on or after it.
    pub from: Option<DateDay>,
    /// Declared period-state rule for scratch replay (`AsRecorded` keeps v1 bytes).
    pub period_rule: ScenarioPeriodRule,
}

impl ScenarioBody {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let version = match self.period_rule {
            ScenarioPeriodRule::AsRecorded => SCENARIO_BODY_VERSION,
            ScenarioPeriodRule::OpenForScenario => SCENARIO_BODY_VERSION_PERIOD_RULE,
        };
        let mut w = Writer::with_capacity(68 + self.name.len());
        w.u16(version)
            .fixed(&self.book_id.0)
            .str(&self.name)
            .u128(self.owner.0)
            .u64(self.fork_at.0)
            .bool(self.from.is_some());
        if let Some(from) = self.from {
            w.i32(from.0);
        }
        if version == SCENARIO_BODY_VERSION_PERIOD_RULE {
            w.u8(self.period_rule.tag());
        }
        Ok(w.finish()?)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(bytes);
        let version = r.u16("scenario.version").map_err(decode)?;
        if version != SCENARIO_BODY_VERSION && version != SCENARIO_BODY_VERSION_PERIOD_RULE {
            return Err(KernelError::Corrupt(
                "unsupported scenario body version".into(),
            ));
        }
        let book_id = Id128(r.fixed("scenario.book_id").map_err(decode)?);
        let name = r
            .str(MAX_SCENARIO_NAME_BYTES, "scenario.name")
            .map_err(decode)?
            .to_string();
        let owner = VId(r.u128("scenario.owner").map_err(decode)?);
        let fork_at = CommitSeq(r.u64("scenario.fork_at").map_err(decode)?);
        let from = if r.bool("scenario.has_from").map_err(decode)? {
            Some(DateDay(r.i32("scenario.from").map_err(decode)?))
        } else {
            None
        };
        let period_rule = if version == SCENARIO_BODY_VERSION_PERIOD_RULE {
            let tag = r.u8("scenario.period_rule").map_err(decode)?;
            ScenarioPeriodRule::from_tag(tag)
                .ok_or_else(|| KernelError::Corrupt("unsupported scenario period rule".into()))?
        } else {
            ScenarioPeriodRule::AsRecorded
        };
        if period_rule.opens_periods() && from.is_none() {
            return Err(KernelError::Corrupt(
                "open-for-scenario body requires a counterfactual start date".into(),
            ));
        }
        r.finish().map_err(decode)?;
        Ok(Self {
            book_id,
            name,
            owner,
            fork_at,
            from,
            period_rule,
        })
    }

    pub fn digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(domain_digest(
            SCENARIO_BODY_DOMAIN,
            &[&self.canonical_bytes()?],
        ))
    }

    #[must_use]
    pub fn vid(&self) -> VId {
        scenario_vid(self.book_id, &self.name)
    }
}

fn intent_bytes(intent: &PostIntent, capability: &Capability) -> Result<Vec<u8>, KernelError> {
    let intent = intent.canonical_bytes().map_err(intent_error)?;
    let capability = capability
        .canonical_bytes()
        .map_err(|e| KernelError::Corrupt(format!("capability bytes: {e}")))?;
    let mut w = Writer::with_capacity(8 + intent.len() + capability.len());
    w.u16(SCENARIO_INTENT_VERSION)
        .bytes(&intent)
        .bytes(&capability);
    Ok(w.finish()?)
}

fn decode_intent(bytes: &[u8]) -> Result<(PostIntent, Capability), KernelError> {
    let mut r = Reader::new(bytes);
    if r.u16("scenario_intent.version").map_err(decode)? != SCENARIO_INTENT_VERSION {
        return Err(KernelError::Corrupt(
            "unsupported scenario intent version".into(),
        ));
    }
    let intent = PostIntent::decode(
        r.bytes(fa_model::limits::MAX_ENTRY_BYTES, "scenario_intent.intent")
            .map_err(decode)?,
    )
    .map_err(intent_error)?;
    if intent.stages_allocation_driver()
        || !matches!(&intent.proposal().origin, EntryOrigin::Intent { .. })
    {
        return Err(KernelError::Corrupt(
            "scenario intent version 1 requires an Intent-origin PostEntry".into(),
        ));
    }
    let capability = Capability::decode(
        r.bytes(64 * 1024, "scenario_intent.capability")
            .map_err(decode)?,
    )
    .map_err(|e| KernelError::Corrupt(format!("scenario intent capability: {e}")))?;
    r.finish().map_err(decode)?;
    Ok((intent, capability))
}

fn decode(e: fa_model::DecodeError) -> KernelError {
    KernelError::Model(e.into())
}

fn intent_error(e: fa_intents::IntentError) -> KernelError {
    KernelError::Corrupt(format!("scenario intent: {e}"))
}

/// A scenario as its records state it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioView {
    pub vid: VId,
    pub body: ScenarioBody,
    pub state: ScenarioState,
    pub opened_at: CommitSeq,
    /// The Open record's assumption documents, in canonical order.
    pub assumptions: Vec<Oid>,
    /// In planning order: the order every materialization posts them.
    pub intents: Vec<PlannedIntent>,
    /// The Discard record, and the principal who made it.
    pub discarded: Option<ScenarioClosure>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioClosure {
    pub record: VId,
    pub recorded_at: CommitSeq,
    pub by: VId,
}

/// A scenario control request: the acting capability, the record's (undated,
/// book-scoped) effective date and its sealed description.
#[derive(Clone, Debug)]
pub struct ScenarioRequest {
    pub capability: Capability,
    pub effective_date: DateDay,
    pub description: Erasable<String>,
}

/// What an Open names besides the scenario's name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScenarioFork {
    /// The trunk sequence to replay; `None` is the head when the scenario
    /// opens (a retry keeps the recorded sequence).
    pub at: Option<CommitSeq>,
    /// The effective date the counterfactual starts.
    pub from: Option<DateDay>,
    /// Documents the scenario's assumptions rest on; each is held by the
    /// book.
    pub assumptions: Vec<Oid>,
}

/// One recorded scenario control (Open, Plan or Discard).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioRecorded {
    pub scenario: VId,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
    /// The same record was already journaled (FA-INV-09): nothing written.
    pub already_recorded: bool,
    /// Recorded fork coordinate when this outcome comes from `open_scenario`.
    pub fork_at: Option<CommitSeq>,
    /// Recorded counterfactual start date when this outcome comes from `open_scenario`.
    pub from: Option<DateDay>,
    /// Canonical assumption document OIDs when this outcome comes from `open_scenario`.
    pub assumptions: Vec<Oid>,
    /// Declared period-state rule when this outcome comes from `open_scenario`.
    pub period_rule: ScenarioPeriodRule,
}

impl ScenarioRecorded {
    fn new(
        scenario: VId,
        control_entry: VId,
        recorded_at: CommitSeq,
        already_recorded: bool,
    ) -> Self {
        Self {
            scenario,
            control_entry,
            recorded_at,
            already_recorded,
            fork_at: None,
            from: None,
            assumptions: Vec::new(),
            period_rule: ScenarioPeriodRule::AsRecorded,
        }
    }

    fn with_open_details(
        mut self,
        fork_at: CommitSeq,
        from: Option<DateDay>,
        assumptions: Vec<Oid>,
        period_rule: ScenarioPeriodRule,
    ) -> Self {
        self.fork_at = Some(fork_at);
        self.from = from;
        self.assumptions = assumptions;
        self.period_rule = period_rule;
        self
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Open,
    Plan,
    Discard,
    PlanBatch,
}

impl Kind {
    fn transition(self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::Plan | Self::PlanBatch => "Plan",
            Self::Discard => "Discard",
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Open => 0,
            Self::Plan => 1,
            Self::Discard => 2,
            Self::PlanBatch => 3,
        }
    }

    fn states(self) -> (u8, ScenarioState) {
        match self {
            Self::Open => (0, ScenarioState::Open),
            Self::Plan | Self::PlanBatch => (ScenarioState::Open.tag(), ScenarioState::Open),
            Self::Discard => (ScenarioState::Open.tag(), ScenarioState::Discarded),
        }
    }
}

/// A record's idempotency key: `H(domain ‖ kind ‖ scenario ‖
/// discriminator)`, within the key bound whatever the intent's own key.
fn record_key(kind: Kind, scenario: VId, discriminator: &[u8]) -> Vec<u8> {
    domain_digest(
        RECORD_KEY_DOMAIN,
        &[&[kind.tag()], &scenario.0.to_le_bytes(), discriminator],
    )
    .to_vec()
}

/// The immutable Plan record for one complete scenario batch. Source
/// preparation uses the same identity as publication to find the original
/// pre-batch history on a retry, without decoding an independent key format.
#[must_use]
pub fn batch_record_vid(book: Id128, owner: VId, scenario: VId, key: &[u8]) -> VId {
    entry_vid(
        book,
        &owner.0.to_le_bytes(),
        &record_key(Kind::PlanBatch, scenario, key),
    )
}

fn record_vid(book: &BookContext, proposal: &EntryPayload) -> VId {
    entry_vid(
        book.book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    )
}

#[allow(clippy::too_many_arguments)]
fn record_proposal(
    book: &BookContext,
    body: &ScenarioBody,
    kind: Kind,
    principal: VId,
    discriminator: &[u8],
    req: &ScenarioRequest,
    proof_refs: Vec<TypedRef>,
    extensions: Vec<(u16, Vec<u8>)>,
) -> Result<EntryPayload, KernelError> {
    let scenario = body.vid();
    let (from, to) = kind.states();
    Ok(EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::SCENARIO_CONTROL,
        effective_date: req.effective_date,
        document_date: None,
        description: req.description.clone(),
        effective_period: None,
        legs: Vec::new(),
        control: Some(ControlPayload::LifecycleTransition {
            object_ref: scenario,
            from,
            to: to.tag(),
            proof_refs,
            reason_code: 0,
        }),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: record_key(kind, scenario, discriminator),
        origin: EntryOrigin::Control {
            control_kind: ControlKind::SCENARIO_TRANSITION,
            spec_body_digest: body.digest()?,
        },
        principal_ref: principal,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions,
        tags: Vec::new(),
    })
}

/// Only the scenario writer's registered normal-key records participate in
/// the shared successful-intent namespace. Admission and the history fold
/// validate the bodies and their referenced effects.
pub(crate) fn is_lifecycle_control(entry: &fa_model::Entry, vid: VId) -> bool {
    let p = &entry.proposal;
    if p.class != EntryClass::SCENARIO_CONTROL
        || p.branch_id != Id128::TRUNK
        || p.document_date.is_some()
        || p.effective_period.is_some()
        || !p.legs.is_empty()
        || !p.unit_totals.is_empty()
        || p.base_totals.is_some()
        || p.session_ref.is_some()
        || !p.evidence.is_empty()
        || !p.supersession.is_empty()
        || p.pending.is_some()
        || !p.external_ids.is_empty()
        || !p.tags.is_empty()
        || !entry.approvals.is_empty()
        || entry.plan_certificate.is_some()
        || vid
            != entry_vid(
                p.book_id,
                &p.principal_ref.0.to_le_bytes(),
                &p.idempotency_key,
            )
    {
        return false;
    }
    let EntryOrigin::Control {
        control_kind: ControlKind::SCENARIO_TRANSITION,
        spec_body_digest,
    } = &p.origin
    else {
        return false;
    };
    let Some(ControlPayload::LifecycleTransition {
        object_ref,
        from,
        to,
        proof_refs,
        reason_code: 0,
    }) = &p.control
    else {
        return false;
    };
    let (kind, discriminator) = match (*from, *to, p.extensions.as_slice(), proof_refs.as_slice()) {
        (0, 1, [(fa_model::entry::SCENARIO_BODY_EXTENSION, bytes)], proofs) => {
            let Ok(body) = ScenarioBody::decode(bytes) else {
                return false;
            };
            if body.book_id != p.book_id
                || body.owner != p.principal_ref
                || body.vid() != *object_ref
                || body.digest().ok().as_ref() != Some(spec_body_digest)
                || body.canonical_bytes().ok().as_ref() != Some(bytes)
                || !proofs
                    .iter()
                    .all(|proof| matches!(proof, TypedRef::Object(_)))
            {
                return false;
            }
            (Kind::Open, Vec::new())
        }
        (1, 1, [(fa_model::entry::SCENARIO_INTENT_EXTENSION, bytes)], []) => {
            let Ok(record) = batch::decode_plan_record(bytes) else {
                return false;
            };
            if record.members.iter().any(|(intent, capability)| {
                let inner = intent.proposal();
                capability.holder() != p.principal_ref
                    || inner.principal_ref != p.principal_ref
                    || inner.book_id != p.book_id
                    || inner.branch_id != Id128::TRUNK
            }) {
                return false;
            }
            (record.kind, record.discriminator)
        }
        (1, 2, [], []) => (Kind::Discard, Vec::new()),
        _ => return false,
    };
    p.idempotency_key == record_key(kind, *object_ref, &discriminator)
}

/// Retain the scenario's record identity while witnessing its common key
/// in the same transaction that will publish the lifecycle effect.
async fn witness_record<V: asupersync::fs::Vfs + Clone>(
    txn: &mut WriteTxn,
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    evid: VId,
) -> Outcome<Option<VertexRow>> {
    crate::outcome::witness_control_record(
        txn,
        db,
        ctx,
        book,
        proposal.principal_ref,
        &proposal.idempotency_key,
        evid,
        EntryClass::SCENARIO_CONTROL,
    )
    .await
}

/// Authority before any read (doctrine 8): the `ScenarioControl` row's
/// preparer op for `kind`, held by the acting principal, current at the
/// head. A scenario record is not a trunk entry, so an Agent may fork, run
/// and discard its scenario.
fn admit<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    kind: Kind,
) -> Outcome<()> {
    let op = steward()?
        .transition_op("ScenarioControl", kind.transition())
        .ok_or_else(|| {
            KernelError::Corrupt(format!(
                "sod_policy.toml registers no ScenarioControl {} rule; the record is refused, never unconstrained",
                kind.transition()
            ))
        })?;
    if let Err(d) = fa_policy::admit_class(
        capability,
        &Intent {
            principal: capability.holder(),
            trunk: false,
            op,
            book: book.book_id,
            legs: &[],
        },
        fa_model::EntryClass::SCENARIO_CONTROL,
    ) {
        return Ok(Err(denial(&d)));
    }
    if let Err(refusal) = crate::policy::current_at(db, book, capability)? {
        return Ok(Err(refusal));
    }
    Ok(Ok(()))
}

fn usage(message: impl Into<String>, fix: &str) -> Refusal {
    Refusal::new(code::STRUCTURE, exit::USAGE, message.into(), CITE, fix)
}

fn unknown(name: &str) -> Refusal {
    Refusal::new(
        code::SCENARIO_UNKNOWN,
        exit::REFUSAL,
        format!("this book has no scenario named `{name}`"),
        "plan §15.2 (scenarios; bead fa-k07b)",
        format!(
            "list the book's scenarios with `fa scenario list --json`, or fork this one with `fa scenario fork {}`",
            crate::refusal::command_word(name)
        ),
    )
    .at("scenario", name)
}

/// The first `<name>-<n>` (n in 2..=64) that names no scenario yet, within
/// the name bound: the fresh scenario a closed scenario's fix runs in.
fn fresh_name<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    name: &str,
) -> Result<Option<String>, KernelError> {
    for n in 2..=64u32 {
        let candidate = format!("{name}-{n}");
        if candidate.len() > MAX_SCENARIO_NAME_BYTES {
            return Ok(None);
        }
        if db.vertex(scenario_vid(book.book_id, &candidate))?.is_none() {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn not_open(body: &ScenarioBody, state: ScenarioState) -> Refusal {
    Refusal::new(
        code::SCENARIO_NOT_OPEN,
        exit::REFUSAL,
        format!(
            "scenario `{}` is {}: it takes no further records",
            body.name,
            state.name()
        ),
        "plan §15.2 (a discarded scenario is closed; its history is immutable)",
        "fork a new scenario with `fa scenario fork <name>` and run its intents there",
    )
}

fn check_name(name: &str) -> Result<(), Refusal> {
    if name.is_empty()
        || name.len() > MAX_SCENARIO_NAME_BYTES
        || name.trim() != name
        || name.chars().any(char::is_control)
    {
        return Err(usage(
            "a scenario name is 1..=128 bytes with no surrounding whitespace or control characters",
            "fa scenario fork <name>   (for example but-for-breach)",
        ));
    }
    Ok(())
}

fn conflict_with(row: &VertexRow) -> Refusal {
    Refusal::new(
        code::IDEMPOTENCY_CONFLICT,
        exit::CONFLICT,
        format!(
            "this scenario record's identity holds different content; the recorded entry is {:032x}",
            row.vid.0
        ),
        "plan §4.9 (identity is derived; content is bound by proposal_digest)",
        "resubmit the identical record to get its recorded outcome, or use a new name or intent key",
    )
}

/// The caller's key already names another intent of this scenario. The caller
/// knows that intent by its entry, not by the record that holds it.
fn key_in_use(name: &str, planned: &PlannedIntent) -> Refusal {
    let held = planned.intent.proposal();
    let entry = entry_vid(
        held.book_id,
        &held.principal_ref.0.to_le_bytes(),
        &held.idempotency_key,
    );
    Refusal::new(
        code::IDEMPOTENCY_CONFLICT,
        exit::CONFLICT,
        format!(
            "scenario `{name}` already used this key for entry {:032x}, and this intent does not repeat it",
            entry.0
        ),
        "plan §4.9 (identity is derived; content is bound by proposal_digest)",
        format!(
            "`fa scenario show {}` shows that entry; repeat its intent unchanged to get the recorded outcome, or give this intent its own key",
            crate::refusal::command_word(name)
        ),
    )
}

/// The identical record's outcome, or the conflict (plan §4.9: exact bytes,
/// else a seal-aware semantic comparison under the book key).
fn recorded_or_conflict<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &VertexRow,
    proposal: &EntryPayload,
) -> Outcome<CommitSeq> {
    // Monetary entries can reuse the caller's key. Select this writer's
    // control class before resolving any retained Entry fragments.
    if !crate::entry_storage::has_class_mirror(row, EntryClass::SCENARIO_CONTROL) {
        return Ok(Err(conflict_with(row)));
    }
    let stored = crate::entry_storage::decode_at(db, row, db.frontier()?)?;
    let recorded_at = row.created_at;
    if !crate::entry_storage::mirrors_match(row, &stored)?
        || !crate::outcome::verify_control_recorded(db, row, &stored)?
    {
        return Ok(Err(conflict_with(row)));
    }
    if stored.proposal_digest == proposal.proposal_digest()? {
        return Ok(Ok(recorded_at));
    }
    match (
        stored.proposal.semantic_digest(&book.seal_key),
        proposal.semantic_digest(&book.seal_key),
    ) {
        (Ok(a), Ok(b)) if a == b => Ok(Ok(recorded_at)),
        (Ok(_), Ok(_)) => Ok(Err(conflict_with(row))),
        (Err(fa_model::EntryError::Sealed(_)), _) | (_, Err(fa_model::EntryError::Sealed(_))) => {
            Ok(Err(Refusal::new(
                code::EQUIVALENCE_UNVERIFIABLE,
                exit::CONFLICT,
                format!(
                    "the recorded scenario record {:032x} has erased text, so a retry cannot be judged identical",
                    row.vid.0
                ),
                "plan §4.9, §14.6 (erasure leaves identity, not plaintext)",
                "use a new name or intent key",
            )))
        }
        (Err(e), _) | (_, Err(e)) => Err(e.into()),
    }
}

fn scenario_row_body(row: &VertexRow) -> Result<ScenarioBody, KernelError> {
    ScenarioBody::decode(&bytes(row, property::FA_PAYLOAD, "scenario._fa_payload")?)
}

/// Witness the scenario inside `txn` (a property-granular point read of its
/// state): a Discard that commits first makes this transaction a
/// first-committer-wins conflict.
fn witness_open<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    name: &str,
) -> Outcome<ScenarioBody> {
    let vid = scenario_vid(book.book_id, name);
    let Some(row) = txn.vertex(db, vid)? else {
        return Ok(Err(unknown(name)));
    };
    if !row.labels.contains(&label::SCENARIO) {
        return Err(KernelError::Corrupt(format!(
            "scenario identity {:032x} holds a vertex that is not a Scenario",
            vid.0
        )));
    }
    let body = scenario_row_body(&row)?;
    let state =
        ScenarioState::from_scalar(txn.vertex_scalar(db, vid, property::STATE)?.as_ref())
            .ok_or_else(|| KernelError::Corrupt(format!("scenario {:032x} state mirror", vid.0)))?;
    if state != ScenarioState::Open {
        return Ok(Err(not_open(&body, state)));
    }
    Ok(Ok(body))
}

/// Open state does not change when another Plan is appended. Witness the
/// complete prior membership so no concurrent append can move a reviewed
/// disposal's source prefix or its bound position.
fn witness_membership<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    view: &ScenarioView,
) -> Outcome<()> {
    let open = entry_vid(
        book.book_id,
        &view.body.owner.0.to_le_bytes(),
        &record_key(Kind::Open, view.vid, &[]),
    );
    let expected: std::collections::BTreeSet<_> = std::iter::once(open)
        .chain(view.intents.iter().map(|member| member.record))
        .collect();
    let actual: std::collections::BTreeSet<_> = txn
        .in_neighbours(db, view.vid, relation::IN_CASE)?
        .into_iter()
        .collect();
    if actual != expected {
        return Ok(Err(fcw("the scenario's planned membership changed")));
    }
    Ok(Ok(()))
}

fn fcw(detail: &str) -> Refusal {
    Refusal::new(
        code::CONFLICT,
        exit::CONFLICT,
        format!("a concurrent commit invalidated a witness this scenario record read: {detail}"),
        "FG-LAW-FCW-01 (first committer wins)",
        "retry; if the scenario was discarded meanwhile, the retry says so",
    )
}

/// Commit a scenario record's transaction, mapping the substrate's outcomes.
#[allow(clippy::too_many_arguments)]
async fn finish<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    mut txn: WriteTxn,
    capability: &Capability,
    proposal: &EntryPayload,
    scenario: VId,
    control_entry: VId,
) -> Outcome<ScenarioRecorded> {
    if let Err(denial) = fa_policy::current(capability, db.frontier()?) {
        txn.abort();
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(ScenarioRecorded::new(
            scenario,
            control_entry,
            seq,
            false,
        ))),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(fcw(&detail)))
        }
        Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => {
            Ok(Err(fcw("the scenario state changed concurrently")))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => {
            match db.vertex(control_entry)? {
                Some(row) => Ok(recorded_or_conflict(db, book, &row, proposal)?.map(
                    |recorded_at| ScenarioRecorded::new(scenario, control_entry, recorded_at, true),
                )),
                None => Ok(Err(fcw("the scenario record key was claimed concurrently"))),
            }
        }
        Err(e) => Err(e.into()),
    }
}

/// The assumption documents in canonical order, each held by the book.
fn assumptions<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    requested: &[Oid],
) -> Outcome<Vec<Oid>> {
    if requested.len() > MAX_SCENARIO_ASSUMPTIONS {
        return Ok(Err(usage(
            format!("a scenario names at most {MAX_SCENARIO_ASSUMPTIONS} assumption documents"),
            "cite the documents the counterfactual rests on; bundle the rest into one document",
        )));
    }
    let mut sorted = requested.to_vec();
    sorted.sort_unstable_by_key(|o| o.0);
    sorted.dedup();
    if sorted.len() != requested.len() {
        return Ok(Err(usage(
            "an assumption document is named twice",
            "name each assumption document once with --evidence <oid>",
        )));
    }
    for oid in &sorted {
        let held = db
            .vertex(document_vid(oid))?
            .is_some_and(|row| row.labels.contains(&label::DOCUMENT));
        if !held {
            return Ok(Err(Refusal::new(
                code::EVIDENCE_UNKNOWN,
                exit::REFUSAL,
                format!(
                    "assumption document {} is not held by this book",
                    crate::evidence::hex(&oid.0)
                ),
                "plan §15.6.5 (a but-for scenario names every assumption document)",
                "add the document first with `fa document add <file>`, then cite the oid it prints",
            )));
        }
    }
    Ok(Ok(sorted))
}

/// Open the scenario `name` owned by the capability's holder under the default
/// [`ScenarioPeriodRule::AsRecorded`] rule.
pub async fn open_scenario<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    fork: ScenarioFork,
    req: ScenarioRequest,
) -> Outcome<ScenarioRecorded> {
    open_scenario_with_rule(
        db,
        ctx,
        book,
        name,
        fork,
        ScenarioPeriodRule::AsRecorded,
        req,
    )
    .await
}

/// Open the scenario `name` owned by the capability's holder with an explicit
/// [`ScenarioPeriodRule`] (bead `fa-r8zg.39`).
///
/// With [`ScenarioPeriodRule::OpenForScenario`], `--from` is required and at
/// least one assumption document (`--evidence`) must be cited so the expert's
/// counterfactual assumption is recorded in the journal.
pub async fn open_scenario_with_rule<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    fork: ScenarioFork,
    period_rule: ScenarioPeriodRule,
    req: ScenarioRequest,
) -> Outcome<ScenarioRecorded> {
    if let Err(r) = check_name(name) {
        return Ok(Err(r));
    }
    if let Err(r) = admit(db, book, &req.capability, Kind::Open)? {
        return Ok(Err(r));
    }
    if period_rule.opens_periods() {
        if fork.from.is_none() {
            return Ok(Err(usage(
                "--periods open-for-scenario requires --from <YYYY-MM-DD> so the opened range is explicit",
                "fa scenario fork <name> --from <YYYY-MM-DD> --periods open-for-scenario --evidence <oid>",
            )));
        }
        if fork.assumptions.is_empty() {
            return Ok(Err(usage(
                "--periods open-for-scenario requires at least one assumption document (--evidence <oid>)",
                "add the assumption memo with `fa document add <file>`, then pass `--evidence <oid>`",
            )));
        }
    }
    let assumptions = match assumptions(db, &fork.assumptions)? {
        Ok(a) => a,
        Err(r) => return Ok(Err(r)),
    };
    let owner = req.capability.holder();
    let head = db.frontier()?;
    // A retry without --at keeps the sequence its scenario recorded.
    let fork_at = match (fork.at, read_scenario(db, book, name)?) {
        (Some(at), _) => at,
        (None, Some(existing)) if existing.body.owner == owner => existing.body.fork_at,
        (None, _) => head,
    };
    // A reopened directory book holds only its frontier in the delta window;
    // the genesis and every later materialization read history from the
    // start. A store whose history is not retained cannot hold a scenario,
    // so it refuses here rather than at the first run.
    if let Err(r) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(r));
    }
    let genesis = crate::scratch::source_genesis(db)?
        .ok_or_else(|| KernelError::Corrupt("the book has no genesis commit".into()))?;
    if fork_at < genesis || fork_at > head {
        return Ok(Err(usage(
            format!(
                "fork sequence {} is outside this book's history ({}..={})",
                fork_at.0, genesis.0, head.0
            ),
            "fork at HEAD or at a sequence a known-at read printed (fa scenario fork <name> --at <seq>)",
        )));
    }
    let body = ScenarioBody {
        book_id: book.book_id,
        name: name.to_string(),
        owner,
        fork_at,
        from: fork.from,
        period_rule,
    };
    let body_bytes = body.canonical_bytes()?;
    let proposal = record_proposal(
        book,
        &body,
        Kind::Open,
        owner,
        &[],
        &req,
        assumptions.iter().map(|o| TypedRef::Object(*o)).collect(),
        vec![(fa_model::entry::SCENARIO_BODY_EXTENSION, body_bytes.clone())],
    )?;
    if proposal.validate().is_err() {
        return Ok(Err(usage(
            "the Open record is not a valid ScenarioControl entry",
            "fork the scenario with `fa scenario fork <name>`",
        )));
    }
    let scenario = body.vid();
    let evid = record_vid(book, &proposal);
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    // The capability is not revoked (plan §14.2): the first read.
    if let Err(r) = capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    let recorded = match witness_record(&mut txn, db, ctx, book, &proposal, evid).await? {
        Ok(recorded) => recorded,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };
    if let Some(row) = recorded {
        txn.abort();
        return Ok(
            recorded_or_conflict(db, book, &row, &proposal)?.map(|recorded_at| {
                ScenarioRecorded::new(scenario, evid, recorded_at, true).with_open_details(
                    fork_at,
                    fork.from,
                    assumptions,
                    period_rule,
                )
            }),
        );
    }
    if let Some(existing) = txn.vertex(db, scenario)? {
        txn.abort();
        let held = scenario_row_body(&existing)
            .ok()
            .map_or_else(String::new, |b| {
                format!(
                    " (forked at {} by principal {:032x})",
                    b.fork_at.0, b.owner.0
                )
            });
        return Ok(Err(Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            format!("scenario `{name}` already exists{held}"),
            "plan §15.2 (one scenario per name in a book)",
            "choose another name, or inspect it with `fa scenario show <name> --json`",
        )));
    }
    let entry = proposal.clone().seal(Vec::new(), None)?;
    let mut props = vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes("scenario._fa_payload", body_bytes)?,
        ),
        (
            property::FA_DIGEST,
            scalar_bytes("scenario._fa_digest", body.digest()?.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        ),
        (property::CODE, scalar_text("scenario.code", name)?),
        (property::STATE, ScenarioState::Open.scalar()),
    ];
    props.sort_by_key(|(k, _)| k.0);
    let mut in_case = WriteBatch::new(relation::IN_CASE);
    in_case.create_vertex(
        evid,
        vec![label::ENTRY],
        crate::entry_storage::stored_mirrors(&entry)?,
    );
    crate::entry_storage::stage(&ctx.query(), &mut in_case, &entry, evid)?;
    crate::outcome::stage_control(&mut in_case, &entry, evid)?;
    in_case.create_vertex(scenario, vec![label::SCENARIO], props);
    in_case.add_edge(
        edge_id(relation::IN_CASE, evid, scenario),
        evid,
        scenario,
        vec![],
    );
    txn.write(db, in_case)?;
    Ok(finish(
        db,
        ctx,
        book,
        txn,
        &req.capability,
        &proposal,
        scenario,
        evid,
    )
    .await?
    .map(|recorded| recorded.with_open_details(fork_at, fork.from, assumptions, period_rule)))
}

/// Admit `capability` to run an intent in a scenario before anything is read
/// for it (doctrine 8): the ScenarioControl Plan op, current at the head and
/// not revoked there. The facade runs this before it materializes the
/// scenario to rehearse the intent; [`plan_into_scenario`] admits again and
/// witnesses revocation inside its transaction.
pub fn admit_scenario_plan<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<()> {
    admit(db, book, capability, Kind::Plan)
}

/// What a scenario intent's checks found: the recorded outcome of its
/// identical retry, or the open scenario it may be planned into.
enum Checked {
    Recorded(ScenarioRecorded),
    Admitted(ScenarioView),
}

/// Every check a scenario intent meets before anything is read for it,
/// rehearsed or written (doctrine 8), in one place: the facade runs them
/// ([`admit_scenario_intent`]) before it materializes the scenario, and
/// [`plan_into_scenario`] again before it writes. In order: the name; the
/// ScenarioControl Plan op; the intent's holder and coordinates; the
/// planner's authority over the intent itself, admitted as a dry run of it
/// on trunk is (current and not revoked, every leg within its unit's
/// ceiling, the intent within the token's scope caveats); its class; the
/// scenario and its owner; an identical retry, whose recorded outcome stands
/// whatever the scenario's state is now (FA-INV-09); then the scenario's
/// state, start date and intent cap.
fn check_plan_authority<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    name: &str,
    intent: &PostIntent,
    capability: &Capability,
) -> Outcome<()> {
    if let Err(r) = check_name(name) {
        return Ok(Err(r));
    }
    if intent.stages_allocation_driver() {
        return Ok(Err(usage(
            "a scenario cannot stage an allocation driver intake",
            "cite an existing Workpaper in the ordinary scenario intent",
        )));
    }
    if !matches!(&intent.proposal().origin, EntryOrigin::Intent { .. }) {
        return Ok(Err(usage(
            "a scenario accepts only Intent-origin PostEntry requests; rule-derived intents require a single native PostPlan",
            "plan the rule with fa rule derive --rule <digest> --event <code> --dry-run and commit its reviewed plan",
        )));
    }
    if let Err(r) = admit(db, book, capability, Kind::Plan)? {
        return Ok(Err(r));
    }
    let p = intent.proposal();
    if p.principal_ref != capability.holder() {
        return Ok(Err(denial(&Denial::NotHolder {
            holder: capability.holder(),
            principal: p.principal_ref,
        })));
    }
    if p.book_id != book.book_id || p.branch_id != Id128::TRUNK {
        return Ok(Err(usage(
            "a scenario plans intents for this book's trunk coordinates",
            "plan the intent with this book's id and the trunk branch",
        )));
    }
    let rehearsal = crate::post::PostRequest {
        proposal: p.clone(),
        approvals: intent.approvals().to_vec(),
        capability: capability.clone(),
        plan_certificate: None,
    };
    if let Err(r) =
        crate::post::authorize_request(db, book, &rehearsal, crate::post::Admission::Plan)?
    {
        return Ok(Err(r));
    }
    // A Revision or Restatement is rehearsed in a scenario for its case
    // (plan §8.3); it reaches trunk only in that case's own Post.
    let delta = matches!(
        p.class,
        fa_model::EntryClass::REVISION | fa_model::EntryClass::RESTATEMENT
    );
    let closing = p.class == fa_model::EntryClass::CLOSING;
    if closing {
        let opens = read_scenario(db, book, name)?
            .is_some_and(|view| view.body.period_rule.opens_periods());
        let auth = if opens {
            crate::closing::authorize_draft_preparation(db, book, capability)?
        } else {
            crate::closing::authorize_case_preparation(db, book, capability)?
        };
        if let Err(refusal) = auth {
            return Ok(Err(refusal));
        }
        match crate::closing::admit(p) {
            Ok(Some(_)) => {}
            Ok(None) => return Ok(Err(crate::closing::case_scope_refusal())),
            Err(refusal) => return Ok(Err(refusal)),
        }
    }
    if !crate::batch::batchable(p.class) && !delta && !closing {
        return Ok(Err(usage(
            format!(
                "a {} entry cannot join a scenario",
                p.class.name().unwrap_or("?")
            ),
            "plan Original, Adjusting, Reversal, Pending or Resolution entries, a case's Revision or Restatement entries, or one reviewed Locked-period Closing in a dedicated case scenario",
        )));
    }
    Ok(Ok(()))
}

/// Check candidate authority before a facade constructs an isolated scratch
/// prefix. This does not admit a position or authorize a Plan publication:
/// the complete single-intent or batch writer performs those checks again.
pub fn admit_scenario_candidates<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    name: &str,
    intents: &[PostIntent],
    capability: &Capability,
) -> Outcome<()> {
    if intents.len() > fa_model::limits::MAX_BATCH_ENTRIES {
        return Ok(Err(usage(
            "scenario candidates exceed max_batch_entries",
            "prepare a bounded complete counterfactual operation",
        )));
    }
    for (index, intent) in intents.iter().enumerate() {
        if let Err(refusal) = check_plan_authority(db, book, name, intent, capability)? {
            return Ok(Err(refusal.at("member", index)));
        }
    }
    Ok(Ok(()))
}

fn check_plan<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    name: &str,
    intent: &PostIntent,
    capability: &Capability,
) -> Outcome<Checked> {
    if let Err(refusal) = check_plan_authority(db, book, name, intent, capability)? {
        return Ok(Err(refusal));
    }
    let p = intent.proposal();
    let closing = p.class == EntryClass::CLOSING;
    let Some(view) = read_scenario(db, book, name)? else {
        return Ok(Err(unknown(name)));
    };
    if view.body.owner != capability.holder() {
        return Ok(Err(Refusal::new(
            code::CAPABILITY,
            exit::SAFETY,
            format!(
                "scenario `{name}` belongs to principal {:032x}; only its owner plans into it",
                view.body.owner.0
            ),
            "plan §15.2 (a scenario is its owner's counterfactual intent log)",
            "fork your own scenario with `fa scenario fork <name>`",
        )));
    }
    let ordinal = view
        .intents
        .iter()
        .position(|planned| planned.intent.proposal().idempotency_key == p.idempotency_key)
        .unwrap_or(view.intents.len())
        + 1;
    if let Err(refusal) = check_lot_scope(&view, intent, ordinal)? {
        return Ok(Err(refusal));
    }
    // A recorded identity is this Plan's retry, or another intent under the
    // same key, judged by the kernel's retry law (plan §4.9), never by the
    // record's bytes: a resubmitted intent reseals its text with fresh salts.
    let evid = entry_vid(
        book.book_id,
        &view.body.owner.0.to_le_bytes(),
        &record_key(Kind::Plan, view.body.vid(), &p.idempotency_key),
    );
    if let Some(planned) = view
        .intents
        .iter()
        .find(|planned| planned.intent.proposal().idempotency_key == p.idempotency_key)
    {
        if planned.record != evid {
            // A batch planned it; its record carries the batch's identity.
            return Ok(Err(key_in_use(name, planned)));
        }
        let same = planned.capability == *capability
            && planned.intent.approvals() == intent.approvals()
            && match (
                planned.intent.proposal().semantic_digest(&book.seal_key),
                p.semantic_digest(&book.seal_key),
            ) {
                (Ok(a), Ok(b)) => a == b,
                _ => planned.intent.proposal().proposal_digest()? == p.proposal_digest()?,
            };
        if !same {
            return Ok(Err(key_in_use(name, planned)));
        }
        return Ok(Ok(Checked::Recorded(ScenarioRecorded::new(
            view.vid,
            evid,
            planned.recorded_at,
            true,
        ))));
    }
    if view.state != ScenarioState::Open {
        // Running in a discarded scenario: the fix names a fresh scenario to
        // run in instead (which `fa scenario fork` then opens).
        let mut refusal = not_open(&view.body, view.state);
        if let Some(fresh) = fresh_name(db, book, name)? {
            refusal.fix = format!(
                "open `fa scenario fork {}` and repeat this command with --scenario {fresh}",
                crate::refusal::command_word(&fresh)
            );
            refusal = refusal.or_field_change("scenario", vec![fresh]);
        }
        return Ok(Err(refusal));
    }
    if !view.intents.is_empty()
        && !view.body.period_rule.opens_periods()
        && (closing
            || view
                .intents
                .iter()
                .any(|planned| planned.intent.proposal().class == fa_model::EntryClass::CLOSING))
    {
        return Ok(Err(crate::closing::case_scope_refusal()));
    }
    if let Some(from) = view.body.from
        && p.effective_date < from
    {
        return Ok(Err(Refusal::new(
            code::SCENARIO_BEFORE_START,
            exit::REFUSAL,
            format!(
                "the intent is effective {}, before scenario `{name}`'s counterfactual starts on {from}",
                p.effective_date
            ),
            "plan §15.6.5 (a but-for scenario's counterfactual begins at its --from date)",
            "date the intent on or after the scenario's from date, or fork a scenario with an earlier --from",
        )
        .or_field_change("effective_date", vec![from.to_string()])));
    }
    if let Some(row) = db.vertex(evid)? {
        if !crate::entry_storage::has_class_mirror(&row, EntryClass::SCENARIO_CONTROL) {
            return Ok(Err(conflict_with(&row)));
        }
        return Err(KernelError::Corrupt(format!(
            "scenario `{name}` names no Plan record at {:032x}, which is live",
            evid.0
        )));
    }
    if view.intents.len() >= fa_model::limits::MAX_BATCH_ENTRIES {
        return Ok(Err(usage(
            format!(
                "scenario `{name}` already holds {} intents, the most one scenario replays",
                view.intents.len()
            ),
            "fork another scenario for the rest of the counterfactual",
        )));
    }
    Ok(Ok(Checked::Admitted(view)))
}

fn check_lot_scope(view: &ScenarioView, intent: &PostIntent, ordinal: usize) -> Outcome<()> {
    let p = intent.proposal();
    if crate::disposal::has_basis(p) {
        let basis = p
            .lot_disposal_basis()
            .map_err(|error| KernelError::Corrupt(error.to_string()))?
            .ok_or_else(|| KernelError::Corrupt("scenario disposal lost its basis".into()))?;
        if basis.scenario.as_ref().is_none_or(|scope| {
            scope.scenario != view.vid
                || scope.fork_at != view.body.fork_at
                || usize::try_from(scope.ordinal).ok() != Some(ordinal)
        }) || basis.scenario.as_ref().is_some_and(|scope| {
            view.body
                .digest()
                .map_or(true, |digest| scope.body_digest != digest)
        }) {
            return Ok(Err(usage(
                "the disposal does not bind this scenario, fork and intent position",
                "derive it with fa dispose --scenario <name>; ordinary trunk reviews and another scenario's reviews cannot be imported",
            )));
        }
    }
    Ok(Ok(()))
}

/// The token only [`materialize_into`] makes: one Plan record of a
/// scenario, posted into the scenario's own scratch replay.
#[derive(Clone, Copy, Debug)]
pub struct Rehearsing {
    lot_scope: Option<LotScope>,
    open_periods_from: Option<DateDay>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LotScope {
    scenario: VId,
    body_digest: [u8; 32],
    fork_at: CommitSeq,
    ordinal: u32,
}

impl Rehearsing {
    pub(crate) fn admits_lot(&self, scope: &fa_model::lot_disposal::LotDisposalScenario) -> bool {
        self.lot_scope.is_some_and(|expected| {
            expected.scenario == scope.scenario
                && expected.body_digest == scope.body_digest
                && expected.fork_at == scope.fork_at
                && expected.ordinal == scope.ordinal
        })
    }

    /// True when the scenario was forked with `--periods open-for-scenario`
    /// and this period has a day on or after the scenario's `--from` date.
    /// `period_end` is the day after its last.
    pub(crate) fn opens_period(self, period_end: DateDay) -> bool {
        self.open_periods_from.is_some_and(|from| period_end > from)
    }

    pub(crate) fn open_periods_from(self) -> Option<DateDay> {
        self.open_periods_from
    }
}

/// How [`materialize_into`] numbers the replayed prefix: the protected
/// native coordinates every new materialization starts with, the source's own
/// sequences where those refuse an intent, or an older v1 scenario
/// certificate's compressed ones (that certificate's replay only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coordinates {
    Protected,
    /// The immutable scenario body that source-bound intents must retain.
    ProtectedScenario {
        scenario: VId,
        body_digest: [u8; 32],
    },
    /// [`Coordinates::ProtectedScenario`] with every sequence of the source
    /// kept, for an intent that ended in [`MaterializeRefusal::Renumbered`].
    SourceSequences {
        scenario: VId,
        body_digest: [u8; 32],
    },
    LegacyV1,
}

/// Why [`materialize_into`] stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MaterializeRefusal {
    /// The replay of the trunk prefix was refused.
    Replay(Refusal),
    /// The request at this index (from 0) was refused.
    Intent(usize, Refusal),
    /// The same, in a replay that left maintenance commits out and so numbers
    /// its commits otherwise than the source. A year-end closing or a
    /// revaluation, reviewed now or recorded long ago, names the source's
    /// sequences and can be refused for the numbering alone:
    /// [`Coordinates::SourceSequences`] decides.
    Renumbered(usize, Refusal),
}

/// A materialized scenario: the target, the replay's map, and the entry
/// each request posted, in order.
pub type Materialized = (Database<fgdb::MemVfs>, crate::scratch::SeqMap, Vec<VId>);

/// A scenario's materialization (plan §15.2): `target`, an empty memory
/// database, receives the source's accounting objects as known at
/// `fork_at`, then each of `requests` in order through every posting law.
/// A case-bound class, or an Original/Adjusting template carrying a
/// prior-period-adjustment source claim, is rehearsed
/// under [`Rehearsing`], which only this function makes: the period law
/// and the planner's authority hold, the class's case and that case's
/// approvals are not required, and nothing reaches the source.
pub async fn materialize_into<V: asupersync::fs::Vfs + Clone>(
    source: &mut Database<V>,
    mut target: Database<fgdb::MemVfs>,
    ctx: &PurposeContexts,
    book: &BookContext,
    fork_at: CommitSeq,
    coordinates: Coordinates,
    requests: Vec<crate::post::PostRequest>,
) -> Result<Result<Materialized, MaterializeRefusal>, KernelError> {
    if target.frontier()? != CommitSeq(0)
        || !crate::op_witness::vertices_at(&target, CommitSeq(0))?.is_empty()
    {
        return Ok(Err(MaterializeRefusal::Replay(usage(
            "a scenario materializes into an empty memory database at sequence zero",
            "create a fresh open_memory database for the materialization",
        ))));
    }
    let (scenario_scope, open_periods_from) = match coordinates {
        Coordinates::ProtectedScenario {
            scenario,
            body_digest,
        }
        | Coordinates::SourceSequences {
            scenario,
            body_digest,
        } => {
            let Some(row) = source.vertex(scenario)? else {
                return Ok(Err(MaterializeRefusal::Replay(usage(
                    "the scenario materialization has no retained body",
                    "select an existing scenario",
                ))));
            };
            let body = scenario_row_body(&row)?;
            if body.vid() != scenario || body.digest()? != body_digest || body.fork_at != fork_at {
                return Ok(Err(MaterializeRefusal::Replay(usage(
                    "the scenario materialization differs from its retained body or fork",
                    "replay the scenario at its original fork coordinate",
                ))));
            }
            let opened = if body.period_rule.opens_periods() {
                body.from
            } else {
                None
            };
            (Some((scenario, body_digest)), opened)
        }
        Coordinates::Protected | Coordinates::LegacyV1 => (None, None),
    };
    if open_periods_from.is_none()
        && requests.len() != 1
        && let Some(index) = requests
            .iter()
            .position(|request| request.proposal.class == fa_model::EntryClass::CLOSING)
    {
        return Ok(Err(MaterializeRefusal::Intent(
            index,
            crate::closing::case_scope_refusal(),
        )));
    }
    let replayed = match coordinates {
        Coordinates::Protected | Coordinates::ProtectedScenario { .. } => {
            crate::scratch::replay_into(source, &mut target, ctx, book, Some(fork_at)).await?
        }
        Coordinates::SourceSequences { .. } => {
            crate::scratch::replay_into_preserving_publications(
                source,
                &mut target,
                ctx,
                book,
                fork_at,
            )
            .await?
        }
        Coordinates::LegacyV1 => {
            crate::scratch::replay_into_legacy_scenario_v1(
                source,
                &mut target,
                ctx,
                book,
                Some(fork_at),
            )
            .await?
        }
    };
    let map = match replayed {
        Ok(map) => map,
        Err(refusal) => return Ok(Err(MaterializeRefusal::Replay(refusal))),
    };
    let renumbered = matches!(coordinates, Coordinates::ProtectedScenario { .. })
        && target.frontier()? != fork_at;
    let mut entries = Vec::with_capacity(requests.len());
    for (i, req) in requests.into_iter().enumerate() {
        // A reviewed PPA is rehearsed as a plain posting template. Its
        // retained historical-period marker is valid only in this scratch
        // factory until a case derives the committed PPA member.
        let admission = if open_periods_from.is_some()
            || crate::case::case_bound(req.proposal.class)
            || req.proposal.class == fa_model::EntryClass::CLOSING
            || crate::disposal::has_basis(&req.proposal)
            || req
                .proposal
                .extensions
                .iter()
                .any(|(tag, _)| *tag == fa_model::entry::PRIOR_PERIOD_ADJUSTMENT_EXTENSION)
        {
            crate::post::Admission::ScratchScenario(Rehearsing {
                lot_scope: scenario_scope.map(|(scenario, body_digest)| LotScope {
                    scenario,
                    body_digest,
                    fork_at,
                    ordinal: u32::try_from(i + 1).unwrap_or(u32::MAX),
                }),
                open_periods_from,
            })
        } else {
            crate::post::Admission::Commit
        };
        match crate::post::post_admitted(&mut target, ctx, book, req, admission, None).await? {
            Ok(posted) => entries.push(posted.entry_ref().vid),
            Err(refusal) if renumbered => {
                return Ok(Err(MaterializeRefusal::Renumbered(i, refusal)));
            }
            Err(refusal) => return Ok(Err(MaterializeRefusal::Intent(i, refusal))),
        }
    }
    Ok(Ok((target, map, entries)))
}

/// Admit `intent` into the scenario `name` before anything is rehearsed for
/// it: every check of [`plan_into_scenario`] but the write. `Some` is the
/// recorded outcome of an identical retry, which needs no rehearsal.
pub fn admit_scenario_intent<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    name: &str,
    intent: &PostIntent,
    capability: &Capability,
) -> Outcome<Option<ScenarioRecorded>> {
    Ok(
        check_plan(db, book, name, intent, capability)?.map(|checked| match checked {
            Checked::Recorded(recorded) => Some(recorded),
            Checked::Admitted(_) => None,
        }),
    )
}

/// Journal `intent` into the open scenario `name` as one Plan record. Only
/// the scenario's owner plans into it; the intent is the owner's, for this
/// book's trunk, of a batchable class, effective on or after the scenario's
/// start date, under a key no other intent in the scenario holds. The
/// caller rehearses it on the scenario's materialization first; the kernel
/// never posts it.
pub async fn plan_into_scenario<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    intent: PostIntent,
    req: ScenarioRequest,
) -> Outcome<ScenarioRecorded> {
    let view = match check_plan(db, book, name, &intent, &req.capability)? {
        Err(refusal) => return Ok(Err(refusal)),
        Ok(Checked::Recorded(recorded)) => return Ok(Ok(recorded)),
        Ok(Checked::Admitted(view)) => view,
    };
    let p = intent.proposal();
    let extension = intent_bytes(&intent, &req.capability)?;
    let proposal = record_proposal(
        book,
        &view.body,
        Kind::Plan,
        view.body.owner,
        &p.idempotency_key,
        &req,
        Vec::new(),
        vec![(fa_model::entry::SCENARIO_INTENT_EXTENSION, extension)],
    )?;
    if proposal.validate().is_err() {
        return Ok(Err(usage(
            "the Plan record is not a valid ScenarioControl entry",
            "run the intent with `fa scenario run <name> --intent <file>`",
        )));
    }
    append_plan_record(db, ctx, book, name, &view, proposal, &req.capability).await
}

#[allow(clippy::too_many_arguments)]
async fn append_plan_record<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    view: &ScenarioView,
    proposal: EntryPayload,
    capability: &Capability,
) -> Outcome<ScenarioRecorded> {
    let scenario = view.vid;
    let evid = record_vid(book, &proposal);
    let mut txn = db.begin(&ctx.txn())?;
    if let Err(refusal) = capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let recorded = match witness_record(&mut txn, db, ctx, book, &proposal, evid).await? {
        Ok(recorded) => recorded,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };
    if let Some(row) = recorded {
        txn.abort();
        return Ok(recorded_or_conflict(db, book, &row, &proposal)?
            .map(|recorded_at| ScenarioRecorded::new(scenario, evid, recorded_at, true)));
    }
    if let Err(refusal) = witness_open(&txn, db, book, name)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Err(refusal) = witness_membership(&txn, db, book, view)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let entry = proposal.clone().seal(Vec::new(), None)?;
    let mut in_case = WriteBatch::new(relation::IN_CASE);
    in_case.create_vertex(
        evid,
        vec![label::ENTRY],
        crate::entry_storage::stored_mirrors(&entry)?,
    );
    crate::entry_storage::stage(&ctx.query(), &mut in_case, &entry, evid)?;
    crate::outcome::stage_control(&mut in_case, &entry, evid)?;
    in_case.add_edge(
        edge_id(relation::IN_CASE, evid, scenario),
        evid,
        scenario,
        vec![],
    );
    txn.write(db, in_case)?;
    finish(db, ctx, book, txn, capability, &proposal, scenario, evid).await
}

/// Discard the open scenario `name`: its owner, or a reviewer holding
/// `approve`, closes it. Nothing is deleted.
pub async fn discard_scenario<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    req: ScenarioRequest,
) -> Outcome<ScenarioRecorded> {
    if let Err(r) = check_name(name) {
        return Ok(Err(r));
    }
    if let Err(r) = admit(db, book, &req.capability, Kind::Discard)? {
        return Ok(Err(r));
    }
    let Some(view) = read_scenario(db, book, name)? else {
        return Ok(Err(unknown(name)));
    };
    if view.body.owner != req.capability.holder() && !req.capability.holds(Op::Approve) {
        return Ok(Err(denial(&Denial::MissingOp {
            op: Op::Approve,
            what: format!("discarding scenario `{name}`, which another principal owns"),
        })));
    }
    let proposal = record_proposal(
        book,
        &view.body,
        Kind::Discard,
        req.capability.holder(),
        &[],
        &req,
        Vec::new(),
        Vec::new(),
    )?;
    let scenario = view.vid;
    let evid = record_vid(book, &proposal);
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    if let Err(r) = capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    let recorded = match witness_record(&mut txn, db, ctx, book, &proposal, evid).await? {
        Ok(recorded) => recorded,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };
    if let Some(row) = recorded {
        txn.abort();
        return Ok(recorded_or_conflict(db, book, &row, &proposal)?
            .map(|recorded_at| ScenarioRecorded::new(scenario, evid, recorded_at, true)));
    }
    if view.state != ScenarioState::Open {
        txn.abort();
        return Ok(Err(not_open(&view.body, view.state)));
    }
    if let Err(r) = witness_open(&txn, db, book, name)? {
        txn.abort();
        return Ok(Err(r));
    }
    let entry = proposal.clone().seal(Vec::new(), None)?;
    let mut in_case = WriteBatch::new(relation::IN_CASE);
    in_case.create_vertex(
        evid,
        vec![label::ENTRY],
        crate::entry_storage::stored_mirrors(&entry)?,
    );
    crate::entry_storage::stage(&ctx.query(), &mut in_case, &entry, evid)?;
    crate::outcome::stage_control(&mut in_case, &entry, evid)?;
    in_case.compare_and_set_vertex_property(
        scenario,
        property::STATE,
        Some(ScenarioState::Open.scalar()),
        ScenarioState::Discarded.scalar(),
        WriteMismatchPolicy::AbortWrite,
    );
    in_case.add_edge(
        edge_id(relation::IN_CASE, evid, scenario),
        evid,
        scenario,
        vec![],
    );
    txn.write(db, in_case)?;
    finish(
        db,
        ctx,
        book,
        txn,
        &req.capability,
        &proposal,
        scenario,
        evid,
    )
    .await
}

/// The scenario `name` as its records state it at the head.
pub fn read_scenario<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    name: &str,
) -> Result<Option<ScenarioView>, KernelError> {
    read_scenario_at(db, book, name, db.frontier()?)
}

/// [`read_scenario`] over the records retained at `at`.
pub(crate) fn read_scenario_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    name: &str,
    at: CommitSeq,
) -> Result<Option<ScenarioView>, KernelError> {
    let vid = scenario_vid(book.book_id, name);
    match db.vertex_at(vid, at)? {
        Some(row) if row.labels.contains(&label::SCENARIO) => {
            let edges = crate::op_witness::edges_by_relation_at(db, relation::IN_CASE, at)?;
            view_from_memberships(db, &row, at, &edges).map(Some)
        }
        Some(_) => Err(KernelError::Corrupt(format!(
            "scenario identity {:032x} holds a vertex that is not a Scenario",
            vid.0
        ))),
        None => Ok(None),
    }
}

/// Every scenario of the book, in the order they were forked (their Open
/// records).
pub fn list_scenarios<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
) -> Result<Vec<ScenarioView>, KernelError> {
    let seq = db.frontier()?;
    let rows = crate::op_witness::vertices_at(db, seq)?;
    if !rows.iter().any(|row| row.labels.contains(&label::SCENARIO)) {
        return Ok(Vec::new());
    }
    // Read the retained membership relation once for the entire listing.
    // Repeating a whole-book edge scan for each scenario made ordinary
    // counterfactual discovery grow with scenarios times journal size.
    // Keep the native edge records: endpoint, relation and canonical identity
    // checks below must not be replaced by an unchecked neighbour list.
    let edges = crate::op_witness::edges_by_relation_at(db, relation::IN_CASE, seq)?;
    let mut memberships = BTreeMap::<VId, Vec<&EdgeRecord>>::new();
    for edge in &edges {
        memberships.entry(edge.entry.dst).or_default().push(edge);
    }
    let mut out = Vec::new();
    for row in rows {
        if row.labels.contains(&label::SCENARIO) {
            let members = memberships.get(&row.vid).into_iter().flatten().copied();
            let view = view_from_memberships(db, &row, seq, members)?;
            if view.body.book_id == book.book_id {
                out.push(view);
            }
        }
    }
    out.sort_by_key(|v| (v.opened_at, v.vid.0));
    Ok(out)
}

fn view_from_memberships<'a, V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    seq: CommitSeq,
    members: impl IntoIterator<Item = &'a EdgeRecord>,
) -> Result<ScenarioView, KernelError> {
    let scenario = row.vid;
    let body = scenario_row_body(row)?;
    let state = ScenarioState::from_scalar(prop(row, property::STATE)).ok_or_else(|| {
        KernelError::Corrupt(format!("scenario {:032x} state mirror", scenario.0))
    })?;
    let mut intents = Vec::new();
    let mut assumptions = None;
    let mut opened_at = None;
    let mut discarded = None;
    for edge in members {
        let e = &edge.entry;
        if e.dst != scenario
            || e.relation != relation::IN_CASE
            || e.eid != edge_id(relation::IN_CASE, e.src, scenario)
        {
            continue;
        }
        let Some(src) = db.vertex_at(e.src, seq)? else {
            continue;
        };
        if !src.labels.contains(&label::ENTRY) {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, &src, seq)?;
        let recorded_at = src.created_at;
        if entry.proposal.class != EntryClass::SCENARIO_CONTROL {
            return Err(KernelError::Corrupt(format!(
                "scenario {:032x} has a member {:032x} that is not a ScenarioControl record",
                scenario.0, e.src.0
            )));
        }
        if !crate::outcome::verify_control_recorded_at(db, &src, &entry, seq)?
            || entry.proposal.book_id != body.book_id
            || !matches!(
                &entry.proposal.origin,
                EntryOrigin::Control {
                    control_kind: ControlKind::SCENARIO_TRANSITION,
                    spec_body_digest,
                } if *spec_body_digest == body.digest()?
            )
        {
            return Err(KernelError::Corrupt(format!(
                "scenario record {:032x} no longer matches its original control and key claim",
                e.src.0
            )));
        }
        let Some(ControlPayload::LifecycleTransition {
            object_ref,
            from,
            to,
            proof_refs,
            ..
        }) = &entry.proposal.control
        else {
            return Err(KernelError::Corrupt(format!(
                "scenario record {:032x} carries no LifecycleTransition",
                e.src.0
            )));
        };
        if *object_ref != scenario {
            continue;
        }
        let open = ScenarioState::Open.tag();
        match (*from, *to) {
            (0, t) if t == open => {
                let mut oids = Vec::with_capacity(proof_refs.len());
                for r in proof_refs {
                    let TypedRef::Object(oid) = r else {
                        return Err(KernelError::Corrupt(format!(
                            "scenario Open record {:032x} names a proof that is not a document",
                            e.src.0
                        )));
                    };
                    oids.push(*oid);
                }
                assumptions = Some(oids);
                opened_at = Some(recorded_at);
            }
            (f, t) if f == open && t == open => {
                let Some((_, ext)) = entry
                    .proposal
                    .extensions
                    .iter()
                    .find(|(tag, _)| *tag == fa_model::entry::SCENARIO_INTENT_EXTENSION)
                else {
                    return Err(KernelError::Corrupt(format!(
                        "scenario Plan record {:032x} carries no intent",
                        e.src.0
                    )));
                };
                let record = batch::decode_plan_record(ext)?;
                for (intent, capability) in record.members {
                    intents.push(PlannedIntent {
                        record: e.src,
                        recorded_at,
                        intent,
                        capability,
                        resolved_entry_digest: None,
                        resolved_entry: None,
                        balance_source: None,
                    });
                }
            }
            (f, t) if f == open && t == ScenarioState::Discarded.tag() => {
                discarded = Some(ScenarioClosure {
                    record: e.src,
                    recorded_at,
                    by: entry.proposal.principal_ref,
                });
            }
            _ => {
                return Err(KernelError::Corrupt(format!(
                    "scenario record {:032x} names transition {from} -> {to}",
                    e.src.0
                )));
            }
        }
    }
    let (Some(assumptions), Some(opened_at)) = (assumptions, opened_at) else {
        return Err(KernelError::Corrupt(format!(
            "scenario {:032x} has no Open record",
            scenario.0
        )));
    };
    // Stable sorting preserves the encoded order within one atomic record.
    intents.sort_by_key(|i| (i.recorded_at, i.record.0));
    let mut keys = std::collections::BTreeSet::new();
    if intents.len() > fa_model::limits::MAX_BATCH_ENTRIES
        || intents
            .iter()
            .any(|member| !keys.insert(member.intent.proposal().idempotency_key.clone()))
    {
        return Err(KernelError::Corrupt(
            "scenario history exceeds its bound or repeats an intent key".into(),
        ));
    }
    Ok(ScenarioView {
        vid: scenario,
        body,
        state,
        opened_at,
        assumptions,
        intents,
        discarded,
    })
}

// ---------------------------------------------------------------------------
// The receivership (plan §15.6 "The trustee or receiver takes over")
// ---------------------------------------------------------------------------

/// The receivership branch's name (`fa book fork receivership`).
pub const RECEIVERSHIP: &str = "receivership";
/// The idempotency key of the receivership's book-scope hold (one per
/// principal and book: a retry is the recorded hold).
pub const RECEIVERSHIP_HOLD_KEY: &[u8] = b"fa:receivership-hold";

/// The receiver's fork, as recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivershipForked {
    /// The appointment sequence: the trunk prefix the hold pins and the
    /// branch replays.
    pub appointment: CommitSeq,
    /// The book-scope hold over the pre-appointment trunk.
    pub hold: crate::legal_hold::LegalHoldPlaced,
    /// The `receivership` scenario's Open record.
    pub branch: ScenarioRecorded,
}

/// The appointment an earlier fork recorded: the branch's fork sequence,
/// else the principal's receivership hold's; `None` before either exists.
fn recorded_appointment<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    principal: VId,
) -> Result<Option<CommitSeq>, KernelError> {
    if let Some(branch) = read_scenario(db, book, RECEIVERSHIP)? {
        return Ok(Some(branch.body.fork_at));
    }
    let hold = entry_vid(
        book.book_id,
        &principal.0.to_le_bytes(),
        RECEIVERSHIP_HOLD_KEY,
    );
    if let Some(crate::legal_hold::LegalHold {
        through: Some(through),
        ..
    }) = crate::legal_hold::read_legal_hold(db, book.book_id, hold)?
    {
        return Ok(Some(through));
    }
    Ok(None)
}

/// Fork the receivership (plan §15.6; fa-k07b). Refused before anything is
/// read unless the capability holds `receivership` and the ops of both
/// records it writes (the HoldControl Place row's `hold`, the
/// ScenarioControl Open row's `post`). Then, on the appointing order's
/// authority:
///
/// 1. a book-scope legal hold over everything recorded through the
///    appointment sequence: the pre-appointment trunk is pinned against
///    erasure, garbage collection and retention expiry;
/// 2. the `receivership` scenario forked at that same sequence, the order as
///    its assumption document: the estate posts there (`--scenario
///    receivership`) and reads it (`--branch scenario:receivership`) until
///    substrate branches land (Appendix H R-BR).
///
/// Two commits, each idempotent under its own identity, so a retry after a
/// failure between them completes the fork. `at: None` is the head, or the
/// appointment already recorded by an earlier attempt. A different
/// appointment than the recorded one is refused: a book has one
/// receivership.
pub async fn fork_receivership<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    authority: Oid,
    at: Option<CommitSeq>,
    hold_description: Erasable<String>,
    req: ScenarioRequest,
) -> Outcome<ReceivershipForked> {
    let capability = req.capability.clone();
    let holder = capability.holder();
    if let Err(d) = fa_policy::admit(
        &capability,
        &Intent {
            principal: holder,
            trunk: true,
            op: Op::Receivership,
            book: book.book_id,
            legs: &[],
        },
    ) {
        return Ok(Err(denial(&d)));
    }
    if let Err(r) = crate::legal_hold::admit(db, book, &capability, holder, "Place")? {
        return Ok(Err(r));
    }
    if let Err(r) = admit(db, book, &capability, Kind::Open)? {
        return Ok(Err(r));
    }
    // What the Open below would refuse is refused before the hold is
    // written, so a refused fork leaves nothing behind: a `receivership`
    // scenario another principal opened, or one already discarded.
    if let Some(existing) = read_scenario(db, book, RECEIVERSHIP)? {
        if existing.state != ScenarioState::Open {
            return Ok(Err(not_open(&existing.body, existing.state)));
        }
        if existing.body.owner != holder {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                format!(
                    "this book's receivership was forked by principal {:032x}; a book has one receivership",
                    existing.body.owner.0
                ),
                "plan §15.6 (the receivership is one branch at the appointment)",
                format!("inspect it with `fa scenario show {RECEIVERSHIP} --json`"),
            )));
        }
    }
    let appointment = match (at, recorded_appointment(db, book, holder)?) {
        (Some(at), Some(recorded)) if at != recorded => {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                format!(
                    "this book's receivership was forked at sequence {}, not {}; a book has one receivership",
                    recorded.0, at.0
                ),
                "plan §15.6 (the receivership is one branch at the appointment)",
                format!(
                    "inspect it with `fa scenario show {RECEIVERSHIP} --json`, or repeat the fork without --at (or with --at {})",
                    recorded.0
                ),
            )));
        }
        (Some(at), _) => at,
        (None, Some(recorded)) => recorded,
        (None, None) => db.frontier()?,
    };
    let hold = match crate::legal_hold::place_legal_hold(
        db,
        ctx,
        book,
        &capability,
        crate::legal_hold::LegalHoldRequest {
            principal: holder,
            reach: crate::legal_hold::HoldReach::Through(appointment),
            authority,
            effective_date: req.effective_date,
            idempotency_key: RECEIVERSHIP_HOLD_KEY.to_vec(),
            description: hold_description,
        },
    )
    .await?
    {
        Ok(hold) => hold,
        Err(r) => return Ok(Err(r)),
    };
    let fork = ScenarioFork {
        at: Some(appointment),
        from: None,
        assumptions: vec![authority],
    };
    let branch = match open_scenario(db, ctx, book, RECEIVERSHIP, fork, req).await? {
        Ok(branch) => branch,
        Err(r) => return Ok(Err(r)),
    };
    Ok(Ok(ReceivershipForked {
        appointment,
        hold,
        branch,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scenario_intent(rule_derived: bool) -> PostIntent {
        let legs = vec![
            fa_model::LegPayload::simple(
                fa_money::Side::Debit,
                VId(1),
                fa_money::Amount::new(fa_money::UnitId(1), 100),
            ),
            fa_model::LegPayload::simple(
                fa_money::Side::Credit,
                VId(2),
                fa_money::Amount::new(fa_money::UnitId(1), 100),
            ),
        ];
        let inputs = vec![0; 4];
        let proposal = EntryPayload {
            schema_minor: fa_model::entry::EXTENSIONS_MINOR,
            book_id: body().book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: DateDay(20_513),
            document_date: None,
            description: Erasable::seal(
                &"scenario intent profile".to_string(),
                None,
                &fa_model::SealKey([1; 32]),
                [2; 32],
                [3; 24],
            ),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: b"scenario-profile".to_vec(),
            origin: if rule_derived {
                EntryOrigin::Rule {
                    rule_version_oid: Oid([4; 32]),
                    event_ref: VId(5),
                    inputs_digest: domain_digest(b"fa:canon-inputs:v1", &[&inputs]),
                }
            } else {
                EntryOrigin::Intent {
                    intent_oid: Oid([6; 32]),
                    intent_kind: 1,
                }
            },
            principal_ref: body().owner,
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            tags: Vec::new(),
            extensions: if rule_derived {
                vec![(fa_model::entry::RULE_INPUTS_EXTENSION, inputs)]
            } else {
                Vec::new()
            },
        };
        if rule_derived {
            PostIntent::rule_derived(proposal, Vec::new()).unwrap()
        } else {
            PostIntent::new(proposal, Vec::new()).unwrap()
        }
    }

    #[test]
    fn retained_scenario_intents_keep_the_post_entry_profile() {
        let capability = Capability::embedded(body().owner, &["post"]).unwrap();
        let legacy = scenario_intent(false);
        let retained = intent_bytes(&legacy, &capability).unwrap();
        let (decoded, decoded_capability) = decode_intent(&retained).unwrap();
        assert_eq!(decoded, legacy);
        assert_eq!(decoded_capability, capability);

        let rule = scenario_intent(true);
        let wire = rule.canonical_bytes().unwrap();
        assert_eq!(PostIntent::decode(&wire).unwrap(), rule);
        // A new globally valid intent verb does not widen this existing
        // version-1 retained scenario profile.
        let mut hostile = Writer::new();
        hostile
            .u16(SCENARIO_INTENT_VERSION)
            .bytes(&wire)
            .bytes(&capability.canonical_bytes().unwrap());
        assert!(matches!(
            decode_intent(&hostile.finish().unwrap()),
            Err(KernelError::Corrupt(message))
                if message == "scenario intent version 1 requires an Intent-origin PostEntry"
        ));
    }

    fn body() -> ScenarioBody {
        ScenarioBody {
            book_id: Id128([7; 16]),
            name: "but-for-breach".into(),
            owner: VId(42),
            fork_at: CommitSeq(9),
            from: Some(DateDay(20_513)),
            period_rule: ScenarioPeriodRule::AsRecorded,
        }
    }

    #[test]
    fn open_for_scenario_body_uses_version_2_and_requires_from() {
        let opened = ScenarioBody {
            period_rule: ScenarioPeriodRule::OpenForScenario,
            ..body()
        };
        let bytes = opened.canonical_bytes().unwrap();
        assert_eq!(
            &bytes[..2],
            &SCENARIO_BODY_VERSION_PERIOD_RULE.to_le_bytes()
        );
        assert_eq!(ScenarioBody::decode(&bytes).unwrap(), opened);
        assert_ne!(opened.digest().unwrap(), body().digest().unwrap());

        // AsRecorded retains exact v1 wire bytes.
        let v1 = body().canonical_bytes().unwrap();
        assert_eq!(&v1[..2], &SCENARIO_BODY_VERSION.to_le_bytes());

        // OpenForScenario without `from` is rejected on decode.
        let bad = ScenarioBody {
            from: None,
            period_rule: ScenarioPeriodRule::OpenForScenario,
            ..body()
        };
        assert!(ScenarioBody::decode(&bad.canonical_bytes().unwrap()).is_err());

        let notice = format_period_rule_notice(
            DateDay::from_ymd(2025, 7, 1).unwrap(),
            &[
                ("FY2025-P07".into(), fa_time::PeriodState::Closed),
                ("FY2025-P08".into(), fa_time::PeriodState::Locked),
            ],
        );
        assert!(notice.starts_with("Periods from 2025-07-01 are treated as open in this scenario"));
        assert!(notice.contains("FY2025-P07=Closed"));
        assert!(notice.contains("FY2025-P08=Locked"));
    }

    #[test]
    fn scenario_bodies_round_trip_and_bind_every_field() {
        for b in [
            body(),
            ScenarioBody {
                from: None,
                ..body()
            },
        ] {
            let bytes = b.canonical_bytes().unwrap();
            assert_eq!(ScenarioBody::decode(&bytes).unwrap(), b);
            for end in 0..bytes.len() {
                assert!(ScenarioBody::decode(&bytes[..end]).is_err(), "prefix {end}");
            }
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert!(ScenarioBody::decode(&trailing).is_err());
        }
        let b = body();
        for changed in [
            ScenarioBody {
                name: "pro-forma".into(),
                ..b.clone()
            },
            ScenarioBody {
                owner: VId(43),
                ..b.clone()
            },
            ScenarioBody {
                fork_at: CommitSeq(10),
                ..b.clone()
            },
            ScenarioBody {
                from: Some(DateDay(20_514)),
                ..b.clone()
            },
            ScenarioBody {
                from: None,
                ..b.clone()
            },
        ] {
            assert_ne!(changed.digest().unwrap(), b.digest().unwrap());
        }
        let renamed = ScenarioBody {
            name: "pro-forma".into(),
            ..b.clone()
        };
        assert_ne!(renamed.vid(), b.vid());
        let refork = ScenarioBody {
            fork_at: CommitSeq(10),
            ..b.clone()
        };
        assert_eq!(refork.vid(), b.vid(), "one scenario per name in a book");
        assert_ne!(
            b.vid(),
            fa_model::draft_vid(b.book_id, &b.name),
            "a scenario and a draft of one name are distinct objects"
        );
    }

    #[test]
    fn a_has_from_flag_other_than_zero_or_one_is_refused() {
        let mut bytes = ScenarioBody {
            from: None,
            ..body()
        }
        .canonical_bytes()
        .unwrap();
        let last = bytes.len() - 1;
        bytes[last] = 2;
        assert!(ScenarioBody::decode(&bytes).is_err());
    }

    #[test]
    fn record_keys_separate_kinds_scenarios_and_intents_within_the_key_bound() {
        let a = VId(1);
        let b = VId(2);
        let keys = [
            record_key(Kind::Open, a, &[]),
            record_key(Kind::Plan, a, b"k1"),
            record_key(Kind::Plan, a, b"k2"),
            record_key(Kind::Plan, b, b"k1"),
            record_key(Kind::Discard, a, &[]),
        ];
        for (i, k) in keys.iter().enumerate() {
            assert!(k.len() <= fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES);
            for other in &keys[i + 1..] {
                assert_ne!(k, other);
            }
        }
    }

    #[test]
    fn scenario_states_round_trip_through_their_scalars() {
        for s in [ScenarioState::Open, ScenarioState::Discarded] {
            assert_eq!(ScenarioState::from_scalar(Some(&s.scalar())), Some(s));
        }
        for bad in [0, 3] {
            assert_eq!(
                ScenarioState::from_scalar(Some(&CanonicalScalar::Int(bad))),
                None
            );
        }
        assert_eq!(ScenarioState::from_scalar(None), None);
    }
}
