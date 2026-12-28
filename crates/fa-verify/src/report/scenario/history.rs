//! Independently decode the journaled scenario and its assumed postings. The
//! producer's scenario, policy and intent libraries are not dependencies here.

use std::collections::{BTreeMap, BTreeSet};

use super::{Document, ScenarioCertificate, ScenarioExpectation, failed, framed};
use crate::codec::Reader;
use crate::envelope::{
    KIND_ENTRY, LeafEnvelope, Leg, MAX_RECORD_BYTES, check_record, envelope_of_entry,
    proposal_after_legs, proposal_leg_details, skip_erasable,
};
use crate::report::{ReportError, metadata, text};

pub(super) struct AssumedEntry<'a> {
    pub plan_record: u128,
    /// The entry's proposal bytes, which state its value when it has one.
    pub proposal: &'a [u8],
    pub info: metadata::EntryInfo<'a>,
    pub day: i32,
    pub period: String,
    pub legs: Vec<Leg>,
    pub leg_dimensions: Vec<Vec<(u32, u128)>>,
    pub(super) key: &'a [u8],
}

fn identity(domain: &[u8], parts: &[&[u8]]) -> u128 {
    let hash = framed(domain, parts);
    let mut low = [0; 16];
    low.copy_from_slice(&hash[..16]);
    u128::from_le_bytes(low)
}

fn control_key(object: u128, kind: u8, discriminator: &[u8]) -> [u8; 32] {
    framed(
        b"fa:scenario-record-key:v1",
        &[&[kind], &object.to_le_bytes(), discriminator],
    )
}

struct Control<'a> {
    object: u128,
    from: u8,
    to: u8,
    refs: Vec<[u8; 32]>,
    key: &'a [u8],
    body_digest: [u8; 32],
    principal: u128,
    extension: Option<(u16, &'a [u8])>,
}

/// Read only the selected Scenario's controls; unrelated scenarios can retain
/// later semantics without changing a previously certified prefix.
fn control<'a>(proposal: &'a [u8], selected: u128) -> Result<Option<Control<'a>>, ReportError> {
    let mut r = proposal_after_legs(proposal)?;
    if !r.present("scenario.control")? || r.u8("scenario.control.tag")? != 3 {
        return Err(failed(
            "scenario_records",
            "ScenarioControl lacks its lifecycle payload",
        ));
    }
    let object = r.u128("scenario.object")?;
    if object != selected {
        return Ok(None);
    }
    let mut header = Reader::new(proposal);
    let major = header.u16("scenario.major")?;
    if !matches!(
        major,
        crate::envelope::ENTRY_SCHEMA_MAJOR_V1 | crate::envelope::ENTRY_SCHEMA_MAJOR_V2
    ) || header.u16("scenario.minor")? != 1
    {
        return Err(failed(
            "scenario_profile",
            "unsupported ScenarioControl schema",
        ));
    }
    header.fixed::<16>("scenario.book")?;
    header.fixed::<16>("scenario.branch")?;
    header.u16("scenario.class")?;
    crate::envelope::read_entry_effective_date(&mut header, major, "scenario.undated_placeholder")?;
    if header.present("scenario.document_date")? {
        return Err(failed(
            "scenario_records",
            "ScenarioControl has a document date",
        ));
    }
    skip_erasable(&mut header, "scenario.description")?;
    if header.present("scenario.period")? {
        return Err(failed(
            "scenario_records",
            "ScenarioControl has an effective period",
        ));
    }
    let from = r.u8("scenario.from")?;
    let to = r.u8("scenario.to")?;
    let n = r.count(256, 17, "scenario.proof_refs")?;
    let mut refs = Vec::with_capacity(n);
    for _ in 0..n {
        if r.u8("scenario.reference.tag")? != 1 {
            return Err(failed(
                "scenario_records",
                "scenario assumptions must be document identities",
            ));
        }
        let oid = r.fixed("scenario.reference.oid")?;
        if refs.last().is_some_and(|previous| *previous >= oid) {
            return Err(failed(
                "scenario_records",
                "assumption identities are not strictly ascending",
            ));
        }
        refs.push(oid);
    }
    if r.u16("scenario.reason")? != 0 {
        return Err(failed(
            "scenario_records",
            "unsupported scenario reason code",
        ));
    }
    r.count(0, 36, "scenario.unit_totals")?;
    if r.present("scenario.base_totals")? {
        return Err(failed(
            "scenario_records",
            "scenario control has base valuation",
        ));
    }
    let key = r.bytes(64, "scenario.key")?;
    if r.u8("scenario.origin")? != 3 || r.u16("scenario.control_kind")? != 12 {
        return Err(failed(
            "scenario_records",
            "scenario control has an unrelated origin",
        ));
    }
    let body_digest = r.fixed("scenario.body_digest")?;
    let principal = r.u128("scenario.principal")?;
    if r.present("scenario.session")? {
        return Err(failed("scenario_records", "scenario control has a session"));
    }
    r.count(0, 65, "scenario.evidence")?;
    r.count(0, 51, "scenario.supersession")?;
    if r.present("scenario.pending")? {
        return Err(failed(
            "scenario_records",
            "scenario control has pending effects",
        ));
    }
    r.count(0, 65, "scenario.external_ids")?;
    r.count(0, 65, "scenario.tags")?;
    let extension = match r.count(1, 6, "scenario.extensions")? {
        0 => None,
        _ => Some((
            r.u16("scenario.extension")?,
            r.bytes(MAX_RECORD_BYTES, "scenario.extension.bytes")?,
        )),
    };
    r.finish("scenario control")?;
    Ok(Some(Control {
        object,
        from,
        to,
        refs,
        key,
        body_digest,
        principal,
        extension,
    }))
}

/// The retained record is the publication boundary. A v2 Plan wraps one
/// nonempty ordered group of complete v1 member frames; it cannot nest groups
/// or vary its planner declaration between members.
struct PlanMember<'a> {
    intent: &'a [u8],
    capability: &'a [u8],
}

struct PlanRecord<'a> {
    batch_key: Option<&'a [u8]>,
    members: Vec<PlanMember<'a>>,
}

fn plan_member(bytes: &[u8]) -> Result<PlanMember<'_>, ReportError> {
    let mut r = Reader::new(bytes);
    if r.u16("scenario_plan.version")? != 1 {
        return Err(failed(
            "scenario_profile",
            "a scenario Plan member requires version 1 framing",
        ));
    }
    let intent = r.bytes(MAX_RECORD_BYTES, "scenario_plan.intent")?;
    let capability = r.bytes(64 * 1024, "scenario_plan.historical_capability")?;
    r.finish("scenario Plan member")?;
    Ok(PlanMember { intent, capability })
}

fn plan_record(bytes: &[u8]) -> Result<PlanRecord<'_>, ReportError> {
    let mut r = Reader::new(bytes);
    match r.u16("scenario_plan.version")? {
        1 => Ok(PlanRecord {
            batch_key: None,
            members: vec![plan_member(bytes)?],
        }),
        2 => {
            if bytes.len() > 64 * 1024 {
                return Err(failed(
                    "scenario_records",
                    "scenario batch exceeds its 64 KiB extension bound",
                ));
            }
            let key = r.bytes(64, "scenario_batch.key")?;
            if key.is_empty() {
                return Err(failed(
                    "scenario_records",
                    "a scenario batch requires a nonempty key",
                ));
            }
            let n = r.count(super::MAX_INTENTS, 14, "scenario_batch.members")?;
            if n == 0 {
                return Err(failed(
                    "scenario_records",
                    "a scenario batch requires a nonempty ordered member list",
                ));
            }
            let mut members: Vec<PlanMember<'_>> = Vec::with_capacity(n);
            for _ in 0..n {
                let member = plan_member(r.bytes(MAX_RECORD_BYTES, "scenario_batch.member")?)?;
                if members
                    .first()
                    .is_some_and(|first| first.capability != member.capability)
                {
                    return Err(failed(
                        "scenario_records",
                        "one scenario batch cannot declare different planners",
                    ));
                }
                members.push(member);
            }
            r.finish("scenario batch Plan")?;
            Ok(PlanRecord {
                batch_key: Some(key),
                members,
            })
        }
        _ => Err(failed(
            "scenario_profile",
            "unsupported scenario Plan version",
        )),
    }
}

/// A certified prefix selects every member of a retained group, in its
/// recorded order. Repeating a singleton, omitting a group suffix, and adding
/// fictitious members all fail this same complete-record boundary.
fn selected_group(
    selected: &[u128],
    start: usize,
    record: u128,
    members: usize,
) -> Result<(), ReportError> {
    let run = selected
        .get(start..)
        .ok_or_else(|| failed("scenario_intents", "selected Plan prefix is exhausted"))?
        .iter()
        .take_while(|id| **id == record)
        .count();
    if run != members {
        return Err(failed(
            "scenario_intents",
            "selected Plan prefix splits, repeats or omits a retained atomic group",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn plans<'a>(
    cert: &ScenarioCertificate<'_>,
    expected: &ScenarioExpectation,
    envelopes: &[LeafEnvelope],
    records: &[(usize, &'a [u8])],
    fork_schema: &metadata::Schema,
    fork_states: &BTreeMap<String, u8>,
    declarations: &mut Vec<super::ScenarioPlannerDeclaration>,
    allow_dimensions: bool,
    valued: bool,
) -> Result<Vec<AssumedEntry<'a>>, ReportError> {
    let expected_id = identity(
        b"fa:vid:scenario:v1",
        &[&expected.book_id, expected.name.as_bytes()],
    );
    if cert.scenario != expected_id {
        return Err(failed(
            "scenario_records",
            "scenario identity is not derived from the selected book and name",
        ));
    }
    let mut owner = None;
    let mut discarded = false;
    let mut assumed = Vec::with_capacity(cert.intents.len());
    for (envelope, (len, payload)) in envelopes.iter().zip(records) {
        if envelope.kind != KIND_ENTRY || envelope.class != 26 {
            continue;
        }
        let Some(record) = control(&payload[..*len], expected_id)? else {
            continue;
        };
        if record.body_digest != cert.body_digest {
            return Err(failed(
                "scenario_records",
                "scenario control binds another immutable body",
            ));
        }
        match (record.from, record.to, record.extension) {
            (0, 1, Some((10, body))) => {
                if owner.is_some() || envelope.commit_seq <= expected.fork_at {
                    return Err(failed(
                        "scenario_records",
                        "scenario Open is duplicated or does not follow its fork",
                    ));
                }
                let mut r = Reader::new(body);
                // Body version 2 is version 1 and the period rule after it.
                let version = r.u16("scenario_body.version")?;
                if !matches!(version, 1 | 2) {
                    return Err(failed(
                        "scenario_records",
                        "unsupported scenario body version",
                    ));
                }
                if r.fixed::<16>("scenario_body.book")? != expected.book_id
                    || text(&mut r, 128, "scenario_body.name")? != expected.name
                {
                    return Err(failed(
                        "scenario_request",
                        "scenario Open differs from the recipient book/name",
                    ));
                }
                let opened_by = r.u128("scenario_body.owner")?;
                let fork_at = r.u64("scenario_body.fork")?;
                let from = if r.present("scenario_body.from")? {
                    Some(r.i32("scenario_body.from")?)
                } else {
                    None
                };
                let periods_opened = version == 2;
                if periods_opened
                    && (r.u8("scenario_body.period_rule")? != super::OPEN_FOR_SCENARIO
                        || from.is_none())
                {
                    return Err(failed(
                        "scenario_records",
                        "scenario Open names an unknown period rule, or opens periods without a start date",
                    ));
                }
                r.finish("scenario body")?;
                if periods_opened != expected.periods_opened {
                    return Err(failed(
                        "scenario_request",
                        if periods_opened {
                            "the scenario treats closed periods from its start date as open, and the recipient question does not say so"
                        } else {
                            "the recipient question is about a scenario that opens closed periods, and this one keeps their recorded states"
                        },
                    ));
                }
                if fork_at != expected.fork_at
                    || from != expected.from
                    || record.refs != expected.assumptions
                {
                    return Err(failed(
                        "scenario_request",
                        "scenario fork, start date or assumptions differ from the recipient question",
                    ));
                }
                if opened_by != record.principal
                    || framed(b"fa:scenario-body:v1", &[body]) != cert.body_digest
                    || record.key != control_key(record.object, 0, &[]).as_slice()
                {
                    return Err(failed(
                        "scenario_records",
                        "scenario Open body, owner or deterministic record key disagrees",
                    ));
                }
                owner = Some(opened_by);
            }
            (1, 1, Some((11, bytes))) => {
                let owner = owner
                    .ok_or_else(|| failed("scenario_records", "scenario Plan precedes its Open"))?;
                if discarded || !record.refs.is_empty() || record.principal != owner {
                    return Err(failed(
                        "scenario_records",
                        "scenario Plan is not an open owner's record",
                    ));
                }
                // A later Plan is not part of this certificate's pinned prefix.
                // It must not make an older portable computation change scope.
                if assumed.len() == cert.intents.len() {
                    continue;
                }
                let record_id = identity(
                    b"fa:vid:entry:v1",
                    &[
                        &expected.book_id,
                        &record.principal.to_le_bytes(),
                        record.key,
                    ],
                );
                if record_id != cert.intents[assumed.len()] {
                    return Err(failed(
                        "scenario_intents",
                        "selected Plan records are not the exact ordered journal prefix",
                    ));
                }
                let plan = plan_record(bytes)?;
                selected_group(&cert.intents, assumed.len(), record_id, plan.members.len())?;
                if let Some(key) = plan.batch_key
                    && record.key != control_key(record.object, 3, key).as_slice()
                {
                    return Err(failed(
                        "scenario_records",
                        "scenario batch Plan key does not bind its exact batch key",
                    ));
                }
                let mut member_keys = BTreeSet::new();
                for member in plan.members {
                    let assumption = assumed_entry(
                        record_id,
                        member.intent,
                        expected,
                        owner,
                        allow_dimensions,
                        valued,
                        fork_schema,
                    )?;
                    if !member_keys.insert(assumption.key) {
                        return Err(failed(
                            "scenario_intents",
                            "a scenario batch repeats a member's intent key",
                        ));
                    }
                    let (_, period_end, period_kind, born) = fork_schema
                        .period_state(&assumption.period)
                        .ok_or_else(|| failed("scenario_period", "missing fork period"))?;
                    declarations.push(super::planner::check(
                        member.capability,
                        owner,
                        record_id,
                        envelope.commit_seq,
                        &super::planner::Effect {
                            book: expected.book_id,
                            day: assumption.day,
                            period: &assumption.period,
                            period_kind,
                            period_state: fork_states
                                .get(&assumption.period)
                                .copied()
                                .unwrap_or(born),
                            period_opened: expected.opens_period(period_end),
                            legs: &assumption.legs,
                            leg_dimensions: &assumption.leg_dimensions,
                            schema: fork_schema,
                        },
                    )?);
                    if plan.batch_key.is_none()
                        && record.key != control_key(record.object, 1, assumption.key).as_slice()
                    {
                        return Err(failed(
                            "scenario_records",
                            "scenario Plan key does not bind its exact intent key",
                        ));
                    }
                    assumed.push(assumption);
                }
            }
            (1, 2, None) => {
                if discarded
                    || owner != Some(record.principal)
                    || !record.refs.is_empty()
                    || record.key != control_key(record.object, 2, &[]).as_slice()
                {
                    return Err(failed(
                        "scenario_records",
                        "invalid scenario Discard record",
                    ));
                }
                discarded = true;
            }
            _ => {
                return Err(failed(
                    "scenario_profile",
                    "unsupported scenario lifecycle or extension inventory",
                ));
            }
        }
    }
    if owner.is_none() || assumed.len() != cert.intents.len() {
        return Err(failed(
            "scenario_intents",
            "complete checkpoint omits the scenario Open or selected Plan prefix",
        ));
    }
    Ok(assumed)
}

/// An assumed invoice may name its document and its due date. Nothing that
/// computes or moves an amount is additive native mathematics.
fn descriptive_extensions(r: &mut Reader<'_>) -> Result<(), ReportError> {
    let n = r.count(
        metadata::DESCRIPTIVE_EXTENSIONS.len(),
        6,
        "assumption.extensions",
    )?;
    let mut previous = None;
    for _ in 0..n {
        let tag = r.u16("assumption.extension.tag")?;
        if !metadata::DESCRIPTIVE_EXTENSIONS.contains(&tag)
            || previous.is_some_and(|last| last >= tag)
        {
            return Err(failed(
                "scenario_profile",
                "assumed Original carries an extension that does more than describe it",
            ));
        }
        previous = Some(tag);
        r.bytes(MAX_RECORD_BYTES, "assumption.extension.body")?;
    }
    Ok(())
}

fn assumed_entry<'a>(
    plan_record: u128,
    bytes: &'a [u8],
    expected: &ScenarioExpectation,
    owner: u128,
    allow_dimensions: bool,
    valued: bool,
    fork_schema: &metadata::Schema,
) -> Result<AssumedEntry<'a>, ReportError> {
    let mut intent = Reader::new(bytes);
    if &intent.fixed::<10>("intent.magic")? != b"FA-INTENT\0"
        || intent.u16("intent.major")? != 1
        || intent.u16("intent.minor")? != 0
        || intent.u8("intent.verb")? != 0
    {
        return Err(failed(
            "scenario_profile",
            "assumptions require canonical PostEntry v1 intents",
        ));
    }
    let payload = intent.bytes(MAX_RECORD_BYTES, "intent.entry")?;
    intent.finish("scenario PostIntent")?;
    let mut first = Reader::new(payload);
    let major = first.u16("assumption.major")?;
    let minor = first.u16("assumption.minor")?;
    let book = first.fixed::<16>("assumption.book")?;
    let branch = first.fixed::<16>("assumption.branch")?;
    let class = first.u16("assumption.class")?;
    let day = first.i32("assumption.day")?;
    if major != 1
        || minor > 1
        || book != expected.book_id
        || branch != [0; 16]
        || class != 1
        || expected.from.is_some_and(|from| day < from)
    {
        return Err(failed(
            "scenario_profile",
            "assumed entry must be a native Original for the fork book on or after the declared start",
        ));
    }
    let mut r = proposal_after_legs(payload)?;
    if r.present("assumption.control")? {
        return Err(failed(
            "scenario_profile",
            "assumed Original cannot carry a control",
        ));
    }
    let n = r.count(4096, 36, "assumption.unit_totals")?;
    let mut totals = BTreeMap::new();
    let mut previous = None;
    for _ in 0..n {
        let unit = r.u32("assumption.unit")?;
        if previous.is_some_and(|last| last >= unit) {
            return Err(failed(
                "scenario_profile",
                "assumed unit totals are not canonical",
            ));
        }
        previous = Some(unit);
        totals.insert(
            unit,
            [r.i128("assumption.debits")?, r.i128("assumption.credits")?],
        );
    }
    if r.present("assumption.base_totals")? {
        if !valued {
            return Err(failed(
                "scenario_profile",
                "base valuation is outside additive native mathematics",
            ));
        }
        // The valued method recomputes the value from the entry's Rates
        // (fa-9wvf); here it is only read past.
        r.u32("assumption.base_unit")?;
        r.i128("assumption.base_debits")?;
        r.i128("assumption.base_credits")?;
        r.fixed::<32>("assumption.fx_law")?;
        let n = r.count(4096, 32, "assumption.rates")?;
        for _ in 0..n {
            r.fixed::<32>("assumption.rate")?;
        }
        if r.present("assumption.residual")? {
            r.u16("assumption.residual_ordinal")?;
            r.u32("assumption.residual_unit")?;
            r.i128("assumption.residual_amount")?;
        }
    }
    let key = r.bytes(64, "assumption.key")?;
    if key.is_empty() || r.u8("assumption.origin")? != 0 {
        return Err(failed(
            "scenario_profile",
            "assumed Original requires its explicit PostEntry identity",
        ));
    }
    r.fixed::<32>("assumption.intent_oid")?;
    if r.u16("assumption.intent_kind")? != 1 || r.u128("assumption.principal")? != owner {
        return Err(failed(
            "scenario_profile",
            "assumed Original is not the owner's PostEntry",
        ));
    }
    if r.present("assumption.session")? {
        r.u128("assumption.session")?;
    }
    let n = r.count(1024, 65, "assumption.evidence")?;
    let mut previous = None;
    for _ in 0..n {
        let value = (
            r.fixed::<32>("assumption.document")?,
            r.fixed::<32>("assumption.commitment")?,
            r.u8("assumption.role")?,
        );
        if previous.is_some_and(|last| last >= value) {
            return Err(failed(
                "scenario_documents",
                "intent evidence references are not canonical",
            ));
        }
        previous = Some(value);
    }
    r.count(0, 51, "assumption.supersession")?;
    if r.present("assumption.pending")? {
        return Err(failed(
            "scenario_profile",
            "pending and resolution effects are outside additive Original mathematics",
        ));
    }
    let n = r.count(256, 65, "assumption.external_ids")?;
    let mut previous = None;
    for _ in 0..n {
        let system = text(&mut r, 64, "assumption.external_system")?;
        let mut probe = Reader::new(&payload[payload.len() - r.remaining()..]);
        let field_digest = probe.fixed::<32>("assumption.external_digest")?;
        let order = (system, field_digest);
        if system.is_empty() || previous.is_some_and(|last| last >= order) {
            return Err(failed(
                "scenario_profile",
                "assumed external identifiers are not canonical",
            ));
        }
        previous = Some(order);
        skip_erasable(&mut r, "assumption.external_value")?;
    }
    let n = r.count(32, 65, "assumption.tags")?;
    let mut previous = None;
    for _ in 0..n {
        let key = text(&mut r, 64, "assumption.tag")?;
        if key.is_empty() || previous.is_some_and(|last| last >= key) {
            return Err(failed(
                "scenario_profile",
                "assumed tag keys are not canonical",
            ));
        }
        previous = Some(key);
        skip_erasable(&mut r, "assumption.tag.value")?;
    }
    if minor == 1 {
        descriptive_extensions(&mut r)?;
    }
    let proposal_len = payload.len() - r.remaining();
    if r.present("assumption.plan_certificate")? {
        return Err(failed(
            "scenario_profile",
            "PostIntent cannot carry a plan certificate",
        ));
    }
    r.count(0, 48, "assumption.approvals")?;
    r.fixed::<32>("assumption.proposal_digest")?;
    r.fixed::<32>("assumption.entry_digest")?;
    r.finish("assumed entry")?;
    let envelope = envelope_of_entry(payload, proposal_len, 0, 0).map_err(|error| {
        failed(
            "scenario_intents",
            format!("assumed entry framing/digest: {error:?}"),
        )
    })?;
    let legs = check_record(&envelope, payload, proposal_len).map_err(|error| {
        failed(
            "scenario_intents",
            format!("assumed entry derivation: {error:?}"),
        )
    })?;
    let proposal = &payload[..proposal_len];
    let details = proposal_leg_details(proposal)?;
    if legs.len() < 2
        || details.len() != legs.len()
        || details.iter().any(|leg| {
            (!valued && leg.base_amount.is_some())
                || (!allow_dimensions && !leg.dimensions.is_empty())
                || !leg.settlements.is_empty()
        })
    {
        return Err(failed(
            "scenario_profile",
            if valued {
                "assumed Original requires at least two dimensionless legs without settlements"
            } else if allow_dimensions {
                "assumed Original requires at least two native legs without base valuation or settlements"
            } else {
                "assumed Original requires at least two native, dimensionless legs without settlements"
            },
        ));
    }
    let leg_dimensions = details.into_iter().map(|leg| leg.dimensions).collect();
    let mut computed = BTreeMap::<u32, [i128; 2]>::new();
    for leg in &legs {
        if leg.mantissa < 0 {
            return Err(failed("exact_arithmetic", "negative assumed leg"));
        }
        let cell = computed.entry(leg.unit).or_insert([0; 2]);
        let column = usize::from(!leg.debit);
        cell[column] = cell[column]
            .checked_add(leg.mantissa)
            .ok_or_else(super::arithmetic)?;
    }
    if computed != totals || computed.values().any(|total| total[0] != total[1]) {
        return Err(failed(
            "scenario_footing",
            "assumed native legs do not reproduce balanced declared unit totals",
        ));
    }
    let info = metadata::entry_info(proposal, &envelope)?;
    let period = fork_schema.entry_period(&info, day)?;
    Ok(AssumedEntry {
        plan_record,
        proposal,
        info,
        day,
        period,
        legs,
        leg_dimensions,
        key,
    })
}

pub(super) fn seq_map(
    bytes: &[u8],
    cert: &ScenarioCertificate<'_>,
    expected: &ScenarioExpectation,
    envelopes: &[LeafEnvelope],
) -> Result<(), ReportError> {
    if framed(b"fa:seq-map:v1", &[bytes]) != cert.map_digest {
        return Err(failed(
            "scenario_seq_map",
            "native SeqMap differs from the certificate commitment",
        ));
    }
    let fork_head = cert
        .head
        .checked_sub(cert.intents.len() as u64)
        .filter(|head| *head > 0 && *head <= expected.fork_at)
        .ok_or_else(|| {
            failed(
                "scenario_seq_map",
                "scenario head cannot follow the declared additive fork",
            )
        })?;
    let mut r = Reader::new(bytes);
    if r.u16("seq_map.version")? != 1
        || r.fixed::<16>("seq_map.book")? != expected.book_id
        || r.u64("seq_map.prefix")? != expected.fork_at
        || r.u8("seq_map.scope")? != 1
    {
        return Err(failed(
            "scenario_seq_map",
            "SeqMap has another source coordinate or unsupported scope",
        ));
    }
    let n = r.count(super::super::MAX_ROWS, 48, "seq_map.pairs")?;
    let mut sources = BTreeSet::new();
    let mut previous = (0, 0);
    for _ in 0..n {
        let source = r.u64("seq_map.source")?;
        r.fixed::<32>("seq_map.native_marker_not_judged")?;
        let scratch = r.u64("seq_map.scratch")?;
        if source <= previous.0
            || scratch <= previous.1
            || source > expected.fork_at
            || scratch > fork_head
            || scratch > source
        {
            return Err(failed(
                "scenario_seq_map",
                "SeqMap coordinates are nonmonotone or outside the additive fork",
            ));
        }
        previous = (source, scratch);
        sources.insert(source);
    }
    r.finish("scenario SeqMap")?;
    if n == 0
        || envelopes.iter().any(|envelope| {
            envelope.kind == KIND_ENTRY
                && envelope.commit_seq <= expected.fork_at
                && !sources.contains(&envelope.commit_seq)
        })
    {
        return Err(failed(
            "scenario_seq_map",
            "SeqMap omits a journaled publication in the authenticated fork",
        ));
    }
    Ok(())
}

pub(super) fn documents(
    documents: &[Document<'_>],
    expected: &ScenarioExpectation,
    assumed: &[AssumedEntry<'_>],
) -> Result<(), ReportError> {
    let mut needed: BTreeSet<[u8; 32]> = expected.assumptions.iter().copied().collect();
    let mut evidence = BTreeMap::new();
    for assumption in assumed {
        for (oid, commitment, _) in &assumption.info.evidence {
            needed.insert(*oid);
            if evidence
                .insert(*oid, *commitment)
                .is_some_and(|before| before != *commitment)
            {
                return Err(failed(
                    "scenario_documents",
                    "one cited document identity has conflicting commitments",
                ));
            }
        }
    }
    if documents.len() != needed.len() || documents.iter().map(|document| document.oid).ne(needed) {
        return Err(failed(
            "scenario_documents",
            "disclosure is not the exact assumption and selected-intent evidence closure",
        ));
    }
    for document in documents {
        let commitment = crate::document::doc_commit(document.kind, document.bytes);
        let oid = framed(b"fa:oid:document:v1", &[&expected.book_id, &commitment]);
        if oid != document.oid
            || evidence
                .get(&oid)
                .is_some_and(|expected| *expected != commitment)
        {
            return Err(failed(
                "scenario_documents",
                "document kind/bytes do not reproduce the journaled assumption or evidence identity",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Writer;

    fn member(intent: &[u8], capability: &[u8]) -> Vec<u8> {
        let mut w = Writer::default();
        w.u16(1).bytes(intent).bytes(capability);
        w.buf
    }

    fn group(key: &[u8], members: &[Vec<u8>]) -> Vec<u8> {
        let mut w = Writer::default();
        w.u16(2).bytes(key).count(members.len());
        for member in members {
            w.bytes(member);
        }
        w.buf
    }

    /// The producer never exports such a proof, so the bytes are built here.
    #[test]
    fn an_assumed_entry_carries_only_extensions_that_describe_it() {
        let read = |tags: &[u16]| {
            let mut w = Writer::default();
            w.count(tags.len());
            for tag in tags {
                w.u16(*tag).bytes(b"body");
            }
            let mut r = Reader::new(&w.buf);
            descriptive_extensions(&mut r).map(|()| r.remaining())
        };
        for plain in [&[][..], &[48], &[33, 48], &[6, 32, 33, 48]] {
            assert_eq!(read(plain).unwrap(), 0, "{plain:?}");
        }
        // Valued, asset-charging, unknown, repeated and disordered.
        for refused in [&[34][..], &[39, 48], &[33, 47], &[49], &[48, 48], &[48, 33]] {
            assert!(read(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn atomic_plan_frames_preserve_member_order_and_refuse_incomplete_or_nested_groups() {
        // Only framing is tested here. Each assumed entry and capability is
        // independently validated by plans before its arithmetic is used.
        let first = member(b"sale", b"planner");
        let second = member(b"relief", b"planner");
        let single = plan_record(&first).unwrap();
        assert!(single.batch_key.is_none());
        assert_eq!(single.members.len(), 1);
        assert_eq!(single.members[0].intent, b"sale");
        let bytes = group(b"invoice", &[first.clone(), second.clone()]);
        let parsed = plan_record(&bytes).unwrap();
        assert_eq!(parsed.batch_key, Some(b"invoice".as_slice()));
        assert_eq!(parsed.members.len(), 2);
        assert_eq!(parsed.members[0].intent, b"sale");
        assert_eq!(parsed.members[1].intent, b"relief");
        assert_eq!(parsed.members[0].capability, b"planner");
        assert_eq!(parsed.members[1].capability, b"planner");
        for end in 0..bytes.len() {
            assert!(plan_record(&bytes[..end]).is_err(), "prefix {end}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(plan_record(&trailing).is_err());
        assert!(plan_record(&group(b"nested", &[bytes])).is_err());
        assert!(plan_record(&group(b"", std::slice::from_ref(&first))).is_err());
        assert!(plan_record(&group(&[0; 65], std::slice::from_ref(&first))).is_err());
        assert!(plan_record(&group(b"empty", &[])).is_err());
        let oversized = group(b"large", &[member(&vec![0; 64 * 1024], b"planner")]);
        assert!(plan_record(&oversized).is_err());
        assert!(
            plan_record(&group(
                b"mixed-planners",
                &[first, member(b"relief", b"another-planner")],
            ))
            .is_err()
        );
        let mut unknown = second;
        unknown[..2].copy_from_slice(&3_u16.to_le_bytes());
        assert!(plan_record(&unknown).is_err());

        let mut excessive = Writer::default();
        excessive
            .u16(2)
            .bytes(b"too-many")
            .count(super::super::MAX_INTENTS + 1);
        assert!(plan_record(&excessive.buf).is_err());
    }

    #[test]
    fn selected_prefix_keeps_atomic_groups_whole_and_singletons_single() {
        let selected = [7, 7, 7, 11, 13, 13];
        assert!(selected_group(&selected, 0, 7, 3).is_ok());
        assert!(selected_group(&selected, 3, 11, 1).is_ok());
        assert!(selected_group(&selected, 4, 13, 2).is_ok());
        // A prefix that stops within a retained atomic record is not a
        // published scenario state, even when its arithmetic would foot.
        assert!(selected_group(&selected[..2], 0, 7, 3).is_err());
        assert!(selected_group(&selected, 0, 7, 2).is_err());
        assert!(selected_group(&selected, 0, 7, 4).is_err());
        assert!(selected_group(&selected, 0, 7, 1).is_err());
        assert!(selected_group(&selected, 3, 7, 3).is_err());
        assert!(selected_group(&selected, 7, 13, 2).is_err());
        assert!(selected_group(&[11, 11], 0, 11, 1).is_err());
        assert!(selected_group(&[11], 0, 11, 1).is_ok());
    }
}
