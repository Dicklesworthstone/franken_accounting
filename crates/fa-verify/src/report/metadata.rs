//! Metadata reconstructed from authenticated journal controls, never from
//! producer-supplied account or period projections.

mod asset_cost;
mod cash_policy;
#[cfg(test)]
mod cutoff_tests;
pub(super) mod intercompany;
mod stored_identity;
pub(crate) use stored_identity::principal_metadata;
#[cfg(test)]
mod tests;

use super::{ReportError, Selection, failed, text};
use crate::codec::Reader;
use crate::envelope::{
    KeyControlKind, LeafEnvelope, MAX_ENVELOPE_LIST, MAX_RECORD_BYTES, proposal_after_legs,
    skip_control, skip_erasable, skip_origin,
};
use crate::principal_keys::{KeyGeneration, KeyRetirement};
use std::collections::{BTreeMap, BTreeSet};

// Registered fa:entry:v1 TimeTick and derived-identity bounds, independently
// encoded here rather than importing the producer's model or decoder.
const MAX_TICK_UTC_NS: u64 = 9_223_372_036_854_775_807;
const MAX_TICK_KEY_BYTES: usize = 64;

/// Entry extensions that describe an entry and change nothing it posts:
/// 6 source event, 32 rule inputs, 33 due date, 48 document. Every other tag
/// computes or moves something and needs a rule of its own.
pub(super) const DESCRIPTIVE_EXTENSIONS: [u16; 4] = [6, 32, 33, 48];

pub(super) struct EntryInfo<'a> {
    pub schema: Option<(u16, &'a [u8])>,
    pub time_tick: Option<super::temporal::TimeObservation>,
    pub period: Option<(&'a str, &'a str)>,
    /// Literal document date from the authenticated entry, never a finding.
    pub document_date: Option<i32>,
    pub resolution: Option<(u128, [u8; 32])>,
    pub supersession: Vec<(u128, [u8; 32], u8)>,
    pub supersession_reasons: Vec<u16>,
    /// Literal Rule-origin version, authenticated by the entry payload. This
    /// identifies a movement bucket; it does not prove execution of the rule.
    pub rule_version_oid: Option<[u8; 32]>,
    /// Immutable cumulative FX basis; functional replay independently checks
    /// its source population, routes and original observation.
    pub fx_revaluation_basis: Option<&'a [u8]>,
    /// Immutable extension 37. Functional replay reconstructs the historical,
    /// total and valuation relief from the exact preceding item state.
    pub fx_settlement_basis: Option<&'a [u8]>,
    /// Sparse extension 42 declarations. Functional replay verifies every
    /// explicit difference separately from Rate-valued realized FX.
    pub fx_settlement_terms: Option<&'a [u8]>,
    /// Immutable extension 45. Functional replay reconstructs the historical
    /// and valuation amounts a carrying transfer moves.
    pub fx_carrying_transfer: Option<&'a [u8]>,
    /// Authenticated atomic-pair bytes, checked before procedure replay.
    pub intercompany_pairs: Option<&'a [u8]>,
    /// Intrinsic native/carrying YearEndClose source basis, independently
    /// reproduced when functional replay relies on source-bound closing.
    pub year_end_close_basis: Option<&'a [u8]>,
    /// Immutable extension 33 bytes. Due-date reports independently decode
    /// and validate these against the authenticated monetary legs.
    pub obligation_maturity: Option<&'a [u8]>,
    /// Immutable extension 34, independently replayed by valuation solvency.
    pub valuation_terms: Option<&'a [u8]>,
    /// Immutable case-membership (23) and prior-period-adjustment (36)
    /// extensions, independently decoded by the equity report verifier.
    pub case_member: Option<&'a [u8]>,
    pub prior_period_adjustment: Option<&'a [u8]>,
    /// Immutable external detail (30), with its literal source-shape check.
    /// The external-feed verifier separately validates every retained row,
    /// summary leg, evidence commitment and original review citation.
    pub external_subledger: Option<(&'a [u8], bool)>,
    /// Attested book-level ExternalEvidencePolicy control (`PolicyControl`,
    /// `SchemaChange` kind 30): `(control_vid, policy_digest, accepted_by, mode)`.
    pub external_evidence_policy: Option<(u128, [u8; 32], u128, u8)>,
    pub evidence: Vec<([u8; 32], [u8; 32], u8)>,
    pub principal: u128,
    /// Literal registered origin tag; observational procedures distinguish
    /// manual, rule and other sources without claiming rule admission.
    pub origin: u8,
    pub identity: u128,
    /// Before replacement-pair identities were target-derived, the immutable
    /// corrected member used its ordinary key identity. Both encodings name
    /// the same authenticated payload, never an arbitrary producer alias.
    pub(super) legacy_identity: Option<u128>,
}

impl EntryInfo<'_> {
    pub fn identities(&self) -> impl Iterator<Item = u128> + '_ {
        std::iter::once(self.identity).chain(
            self.legacy_identity
                .filter(|legacy| *legacy != self.identity),
        )
    }
    pub fn matches_identity(&self, identity: u128) -> bool {
        self.identity == identity || self.legacy_identity == Some(identity)
    }
}

fn target_identity(domain: &[u8], target: u128) -> u128 {
    let hash = crate::blake3::hash_parts(domain, &[&target.to_le_bytes()]);
    let mut low = [0; 16];
    low.copy_from_slice(&hash[..16]);
    u128::from_le_bytes(low)
}

pub(super) fn framed_identity(domain: &[u8], parts: &[&[u8]]) -> u128 {
    let mut raw = Vec::new();
    for part in parts {
        raw.extend_from_slice(&(part.len() as u32).to_le_bytes());
        raw.extend_from_slice(part);
    }
    let digest = crate::blake3::hash_parts(domain, &[&raw]);
    let mut low = [0; 16];
    low.copy_from_slice(&digest[..16]);
    u128::from_le_bytes(low)
}

/// Period births have one identity per book/calendar/year, independent of
/// the creator. The complete declaration is validated by Schema::apply;
/// this reads only the committed fields that define its native identity.
fn period_creation_identity(book: &[u8; 16], body: &[u8]) -> Result<u128, ReportError> {
    let mut r = Reader::new(body);
    if &r.fixed::<21>("period_creation.domain")? != b"fa:period-creation:v1" {
        return Err(failed("period_metadata", "unsupported period declaration"));
    }
    let calendar = text(&mut r, 128, "period.calendar")?;
    if calendar.is_empty() {
        return Err(failed("period_metadata", "empty period calendar"));
    }
    let year = r.i32("period.year")?;
    Ok(framed_identity(
        b"fa:vid:period-creation:v1",
        &[book, calendar.as_bytes(), &year.to_le_bytes()],
    ))
}

/// Literal source shape decoded from the authenticated canonical proposal.
/// This grants no authority and does not replace the valuation or lineage laws.
#[derive(Default)]
pub(super) struct EntrySourceShape {
    pub lifecycle_free: bool,
    pub aggregate_basis: bool,
    /// Every extension is one of [`DESCRIPTIVE_EXTENSIONS`].
    pub descriptive_only: bool,
    pub valuation_adjustment: bool,
    /// The `ControlPayload` tag, and the origin's registered control kind.
    pub control: Option<(u8, Option<u16>)>,
}

pub(super) fn entry_source_shape(
    proposal: &[u8],
    envelope: &LeafEnvelope,
) -> Result<EntrySourceShape, ReportError> {
    let mut shape = EntrySourceShape::default();
    entry_info_with_shape(proposal, envelope, Some(&mut shape))?;
    Ok(shape)
}

/// How a refusal names an entry: its sequence, class and control kind.
pub(super) fn entry_label(proposal: &[u8], envelope: &LeafEnvelope) -> String {
    let control = entry_source_shape(proposal, envelope)
        .ok()
        .and_then(|shape| shape.control);
    let control = match control {
        None => String::new(),
        Some((tag, None)) => format!(", control payload {tag}"),
        Some((tag, Some(kind))) => format!(", control payload {tag}, control kind {kind}"),
    };
    format!(
        "the entry recorded at sequence {} (class {}{control})",
        envelope.commit_seq, envelope.class
    )
}

pub(super) fn entry_info<'a>(
    proposal: &'a [u8],
    envelope: &LeafEnvelope,
) -> Result<EntryInfo<'a>, ReportError> {
    entry_info_with_shape(proposal, envelope, None)
}

/// The native ID independently determined by a monetary entry's authenticated
/// proposal. Historical replacement keys require additional lineage evidence.
pub(crate) fn extract_entry_id(
    proposal: &[u8],
    envelope: &LeafEnvelope,
) -> Result<u128, ReportError> {
    // New schema versions can introduce new identity rules.
    let mut header = Reader::new(proposal);
    let major = header.u16("entry.major")?;
    if !matches!(
        major,
        crate::envelope::ENTRY_SCHEMA_MAJOR_V1 | crate::envelope::ENTRY_SCHEMA_MAJOR_V2
    ) || header.u16("entry.minor")? > 12
    {
        return Err(failed(
            "entry_identity",
            "unsupported proposal version for native entry identity",
        ));
    }
    let info = entry_info(proposal, envelope)?;
    if !(1..=15).contains(&envelope.class) || info.identities().count() != 1 {
        return Err(failed(
            "entry_identity",
            "the proposal does not establish one supported native entry identity",
        ));
    }
    Ok(info.identity)
}

fn entry_info_with_shape<'a>(
    proposal: &'a [u8],
    envelope: &LeafEnvelope,
    source_shape: Option<&mut EntrySourceShape>,
) -> Result<EntryInfo<'a>, ReportError> {
    let mut first = Reader::new(proposal);
    let major = first.u16("entry.major")?;
    let minor = first.u16("entry.minor")?;
    first.fixed::<16>("entry.book")?;
    first.fixed::<16>("entry.branch")?;
    first.u16("entry.class")?;
    crate::envelope::read_entry_effective_date(&mut first, major, "entry.effective")?;
    let document_date = first
        .present("entry.document_date")?
        .then(|| first.i32("entry.document_date"))
        .transpose()?;
    skip_erasable(&mut first, "entry.description")?;
    let period = if first.present("entry.period")? {
        Some((
            text(&mut first, 128, "entry.calendar")?,
            text(&mut first, 128, "entry.period")?,
        ))
    } else {
        None
    };
    let mut r = proposal_after_legs(proposal)?;
    let mut schema = None;
    let mut principal_key_control = None;
    let mut principal_metadata_raw: Option<&'a [u8]> = None;
    let mut control_payload: Option<&'a [u8]> = None;
    let mut external_evidence_policy_raw: Option<&'a [u8]> = None;
    let mut witness_policy_raw: Option<&'a [u8]> = None;
    let mut time_tick = None;
    let mut cash_policy_control = false;
    let has_control = r.present("entry.control")?;
    if has_control {
        let payload = &proposal[proposal.len() - r.remaining()..];
        control_payload = Some(payload);
        let mut probe = Reader::new(payload);
        let tag = probe.u8("control.tag")?;
        if tag == 1 {
            let kind = probe.u16("control.kind")?;
            let body = probe.bytes(MAX_RECORD_BYTES, "control.body")?;
            match KeyControlKind::from_schema_kind(kind) {
                Some(key_kind) if envelope.class == 18 => {
                    principal_key_control = Some((key_kind, body));
                }
                // Principal metadata (29) is a non-monetary PolicyControl schema control.
                None if envelope.class == 18 && kind == 29 => {
                    principal_metadata_raw = Some(body);
                }
                // ExternalEvidencePolicy (30) is parsed and cross-checked against v16 downgrades.
                None if envelope.class == 18 && kind == 30 => {
                    external_evidence_policy_raw = Some(body);
                }
                // WitnessPolicy (31) is authenticated against its canonical fa:witness-policy:v1 body.
                None if envelope.class == 18 && kind == 31 => {
                    witness_policy_raw = Some(body);
                }
                None if envelope.class == 17 => schema = Some((kind, body)),
                _ => {
                    return Err(failed(
                        "schema_history",
                        "schema payload outside SchemaControl",
                    ));
                }
            }
        } else if tag == 3 && envelope.class == 18 {
            cash_policy_control = cash_policy::has_activation_reason(&mut probe)?;
        } else if tag == 4 {
            let tick = super::temporal::TimeObservation {
                recorded_at: envelope.commit_seq,
                observed_utc_ns: probe.u64("control.observed_utc_ns")?,
                source: probe.u8("control.source")?,
                monotonic_ok: probe.present("control.monotonic_ok")?,
            };
            if tick.source > 4
                || (tick.source == 4 && !tick.monotonic_ok)
                || tick.observed_utc_ns > MAX_TICK_UTC_NS
            {
                return Err(failed(
                    "time_history",
                    "TimeTick source or observed UTC nanoseconds exceeds its registered bound",
                ));
            }
            time_tick = Some(tick);
        }
        skip_control(&mut r)?;
    }
    if (envelope.class == 19) != time_tick.is_some() {
        return Err(failed(
            "time_history",
            "TimeControl class and TimeTick payload disagree",
        ));
    }
    if time_tick.is_some() && (!envelope.account_vids.is_empty() || !envelope.unit_ids.is_empty()) {
        return Err(failed("time_history", "TimeTick carries monetary legs"));
    }
    let n = r.count(MAX_ENVELOPE_LIST, 36, "entry.unit_totals")?;
    if time_tick.is_some() && n != 0 {
        return Err(failed("time_history", "TimeTick carries monetary totals"));
    }
    for _ in 0..n {
        r.fixed::<36>("unit_total")?;
    }
    let has_base_totals = r.present("entry.base_totals")?;
    if has_base_totals {
        r.fixed::<68>("base_totals")?;
        let n = r.count(MAX_ENVELOPE_LIST, 32, "base_totals.rates")?;
        for _ in 0..n {
            r.fixed::<32>("rate")?;
        }
        if r.present("base_totals.residual")? {
            r.fixed::<22>("residual")?;
        }
    }
    let key = r.bytes(MAX_RECORD_BYTES, "entry.idempotency_key")?;
    if time_tick.is_some() && (key.is_empty() || key.len() > MAX_TICK_KEY_BYTES) {
        return Err(failed(
            "time_history",
            "TimeTick identity requires a key of 1..=64 bytes",
        ));
    }
    let origin_source = &proposal[proposal.len() - r.remaining()..];
    let mut probe = Reader::new(origin_source);
    let origin = probe.u8("origin.tag")?;
    let post_intent = if origin == 0 {
        probe.fixed::<32>("origin.intent_oid")?;
        probe.u16("origin.intent_kind")? == 1
    } else {
        false
    };
    let rule_version_oid = if origin == 1 {
        Some(probe.fixed("origin.rule_version_oid")?)
    } else {
        None
    };
    let migration = if origin == 2 {
        Some(probe.u128("origin.run")?)
    } else {
        None
    };
    let schedule = if origin == 5 {
        Some((
            probe.u128("origin.schedule")?,
            probe.u8("origin.trigger")?,
            probe.u128("origin.trigger_ref")?,
        ))
    } else {
        None
    };
    if (origin == 2) != (envelope.class == 12) {
        return Err(failed(
            "migration_visibility",
            "migration origin and class disagree",
        ));
    }
    if let Some((kind, _)) = schema
        && (origin != 3 || probe.u16("origin.control_kind")? != if kind == 13 { 13 } else { 1 })
    {
        return Err(failed(
            "schema_history",
            "schema change has an unrelated control origin",
        ));
    }
    if let Some(tick) = time_tick {
        if origin != 3 || probe.u16("origin.control_kind")? != 4 {
            return Err(failed(
                "time_history",
                "TimeTick has an unrelated control origin",
            ));
        }
        let expected = crate::blake3::hash_parts(b"", &[&tick.observed_utc_ns.to_le_bytes()]);
        if probe.fixed::<32>("origin.spec_body_digest")? != expected {
            return Err(failed(
                "time_history",
                "TimeTick origin digest does not bind its observed UTC nanoseconds",
            ));
        }
    }
    let principal_key_checked = if let Some((kind, body)) = principal_key_control {
        if envelope.branch_id != [0; 16]
            || period.is_some()
            || !envelope.account_vids.is_empty()
            || !envelope.unit_ids.is_empty()
            || n != 0
            || has_base_totals
        {
            return Err(failed(
                "schema_history",
                "principal-key control must be a nonmonetary trunk control without a period",
            ));
        }
        let (book_id, principal, key_id, slot) = match kind {
            KeyControlKind::Registration => KeyGeneration::decode(body)
                .map(|key| (key.book_id, key.principal, key.key_id(), key.entry_vid())),
            KeyControlKind::Retirement => KeyRetirement::decode(body)
                .map(|key| (key.book_id, key.principal, key.key_id, key.entry_vid())),
        }
        .map_err(|error| {
            failed(
                "schema_history",
                format!("malformed principal-key control: {error}"),
            )
        })?;
        if book_id != envelope.book_id
            || origin != 3
            || probe.u16("origin.control_kind")? != 20
            || probe.fixed::<32>("origin.spec_body_digest")? != key_id
        {
            return Err(failed(
                "schema_history",
                "principal-key control has an unrelated book or control origin",
            ));
        }
        Some((principal, slot))
    } else {
        None
    };
    let external_evidence_policy = if let Some(body) = external_evidence_policy_raw {
        if envelope.branch_id != [0; 16]
            || period.is_some()
            || !envelope.account_vids.is_empty()
            || !envelope.unit_ids.is_empty()
            || n != 0
            || has_base_totals
        {
            return Err(failed(
                "schema_history",
                "external evidence policy control must be a nonmonetary trunk control without a period",
            ));
        }
        let mut p = Reader::new(body);
        if p.u16("external_evidence_policy.version")? != 1 {
            return Err(failed(
                "schema_history",
                "unsupported external evidence policy version",
            ));
        }
        let book_id = p.fixed::<16>("external_evidence_policy.book_id")?;
        let mode = p.u8("external_evidence_policy.mode")?;
        if mode > 1 {
            return Err(failed(
                "schema_history",
                "unknown external evidence policy mode",
            ));
        }
        let accepted_by = p.u128("external_evidence_policy.accepted_by")?;
        let _authority = p.fixed::<32>("external_evidence_policy.authority_document")?;
        let justification = text(&mut p, 512, "external_evidence_policy.justification")?;
        let generation = p.u32("external_evidence_policy.generation")?;
        p.finish("external evidence policy")?;
        if justification.is_empty()
            || justification.trim() != justification
            || justification.chars().any(char::is_control)
            || generation >= 64
        {
            return Err(failed(
                "schema_history",
                "malformed external evidence policy justification or generation",
            ));
        }
        let body_len = u32::try_from(body.len())
            .map_err(|_| failed("schema_history", "external evidence policy body too long"))?
            .to_le_bytes();
        let policy_digest =
            crate::blake3::hash_parts(b"fa:external-evidence-policy:v1", &[&body_len, body]);
        if book_id != envelope.book_id
            || origin != 3
            || probe.u16("origin.control_kind")? != 3
            || probe.fixed::<32>("origin.spec_body_digest")? != policy_digest
        {
            return Err(failed(
                "schema_history",
                "external evidence policy control has an unrelated book or control origin",
            ));
        }
        Some((
            stored_identity::external_evidence_policy(&book_id, generation),
            policy_digest,
            accepted_by,
            mode,
        ))
    } else {
        None
    };
    let witness_policy_slot = if let Some(body) = witness_policy_raw {
        if envelope.branch_id != [0; 16]
            || period.is_some()
            || !envelope.account_vids.is_empty()
            || !envelope.unit_ids.is_empty()
            || n != 0
            || has_base_totals
        {
            return Err(failed(
                "schema_history",
                "witness policy control must be a nonmonetary trunk control without a period",
            ));
        }
        let decoded =
            crate::checkpoint::witness::decode_witness_policy_record(body).map_err(|err| {
                failed(
                    "schema_history",
                    format!("malformed witness policy control: {err}"),
                )
            })?;
        if decoded.book_id != envelope.book_id
            || origin != 3
            || probe.u16("origin.control_kind")? != 3
            || probe.fixed::<32>("origin.spec_body_digest")? != decoded.policy_oid
        {
            return Err(failed(
                "schema_history",
                "witness policy control has an unrelated book or control origin",
            ));
        }
        Some(stored_identity::witness_policy(
            &decoded.book_id,
            decoded.generation,
        ))
    } else {
        None
    };
    let principal_metadata_slot = principal_metadata_raw
        .map(|body| principal_metadata(envelope, body, origin_source).map(|g| g.slot))
        .transpose()?;
    skip_origin(&mut r)?;
    let principal = r.u128("entry.principal")?;
    if let Some((expected_principal, _)) = principal_key_checked
        && expected_principal != principal
    {
        return Err(failed(
            "schema_history",
            "principal-key control principal disagrees with entry principal",
        ));
    }
    let key_identity = framed_identity(
        b"fa:vid:entry:v1",
        &[&envelope.book_id, &principal.to_le_bytes(), key],
    );
    if r.present("entry.session")? {
        r.u128("entry.session")?;
    }
    let n = r.count(MAX_ENVELOPE_LIST, 65, "entry.evidence")?;
    let mut evidence = Vec::with_capacity(n);
    for _ in 0..n {
        evidence.push((
            r.fixed("evidence.document_oid")?,
            r.fixed("evidence.doc_commit")?,
            r.u8("evidence.role")?,
        ));
    }
    let n = r.count(MAX_ENVELOPE_LIST, 51, "entry.supersession")?;
    let mut supersession = Vec::with_capacity(n);
    let mut supersession_reasons = Vec::with_capacity(n);
    for _ in 0..n {
        let target = r.u128("supersession.target")?;
        let digest = r.fixed("supersession.digest")?;
        let kind = r.u8("supersession.kind")?;
        supersession_reasons.push(r.u16("supersession.reason")?);
        if !(1..=6).contains(&kind) {
            return Err(failed("entry_lineage", "unknown supersession kind"));
        }
        supersession.push((target, digest, kind));
    }
    let mut resolution = None;
    let has_pending = r.present("entry.pending")?;
    if has_pending {
        if time_tick.is_some() {
            return Err(failed("time_history", "TimeTick carries a pending block"));
        }
        if r.present("pending.timeout")? {
            r.u64("pending.timeout")?;
        }
        if r.present("pending.resolution")? {
            resolution = Some((r.u128("pending.target")?, r.fixed("pending.digest")?));
        }
        if r.present("pending.disposition")? {
            match r.u8("pending.disposition")? {
                1 => {}
                2 => {
                    r.u64("pending.expiry")?;
                }
                3 => {
                    let n = r.count(MAX_ENVELOPE_LIST, 2, "pending.posted_ordinals")?;
                    for _ in 0..n {
                        r.u16("pending.ordinal")?;
                    }
                }
                _ => return Err(failed("pending_resolution", "unknown pending disposition")),
            }
        }
    }
    for field in ["entry.external_ids", "entry.tags"] {
        let n = r.count(if field == "entry.tags" { 32 } else { 256 }, 65, field)?;
        for _ in 0..n {
            r.bytes(64, "entry.key")?;
            skip_erasable(&mut r, "entry.value")?;
        }
    }
    let mut recurring = None;
    let mut fx_revaluation_basis = None;
    let mut fx_settlement_basis = None;
    let mut fx_settlement_terms = None;
    let mut fx_carrying_transfer = None;
    let mut intercompany_pairs = None;
    let mut base_application_terms = false;
    let mut year_end_close_basis = None;
    let mut obligation_maturity = None;
    let mut valuation_terms = None;
    let mut case_member = None;
    let mut prior_period_adjustment = None;
    let mut external_subledger = None;
    let mut cash_policy_body = false;
    let mut hold_scope: Option<&'a [u8]> = None;
    let mut aggregate_basis = false;
    let mut descriptive_only = true;
    let mut valuation_adjustment = false;
    if minor >= 1 {
        let n = r.count(MAX_ENVELOPE_LIST, 6, "entry.extensions")?;
        let mut previous = None;
        for _ in 0..n {
            let tag = r.u16("extension.tag")?;
            let bytes = r.bytes(MAX_RECORD_BYTES, "extension.body")?;
            if previous.is_some_and(|last| last >= tag) {
                return Err(failed(
                    "entry_identity",
                    "extensions are not strictly ordered",
                ));
            }
            previous = Some(tag);
            // Intrinsic close, revaluation, prior-period adjustment, allocated
            // carrying and lot disposal; an asset's charge, disposal and
            // impairment.
            aggregate_basis |= matches!(tag, 12 | 16 | 36..=39 | 46 | 47);
            descriptive_only &= DESCRIPTIVE_EXTENSIONS.contains(&tag);
            valuation_adjustment |= tag == 34;
            if tag == 12 {
                if envelope.class != 8
                    || !matches!(n, 1 | 2)
                    || !post_intent
                    || has_control
                    || has_pending
                    || !supersession.is_empty()
                {
                    return Err(failed(
                        "supported_report",
                        "source-bound Closing permits only its intrinsic PostEntry basis and optional case membership, without lifecycle effects",
                    ));
                }
                year_end_close_basis = Some(bytes);
            }
            if tag == 16 {
                if envelope.class != 10
                    || n != 1
                    || !post_intent
                    || has_control
                    || has_pending
                    || !supersession.is_empty()
                {
                    return Err(failed(
                        "supported_report",
                        "source-bound revaluation requires its sole intrinsic PostEntry extension without lifecycle effects",
                    ));
                }
                fx_revaluation_basis = Some(bytes);
            }
            if tag == 37 {
                if minor < 4 || !matches!(envelope.class, 1 | 4 | 7) || has_control || has_pending {
                    return Err(failed(
                        "supported_report",
                        "allocated settlement requires schema minor 4 and an Original, Adjusting or exact Reversal without lifecycle effects",
                    ));
                }
                fx_settlement_basis = Some(bytes);
            }
            if tag == 41 {
                base_application_terms = true;
            }
            if tag == 42 {
                if minor < 10
                    || !matches!(envelope.class, 1 | 4 | 7)
                    || envelope.class != 4 && origin != 0
                    || has_control
                    || has_pending
                {
                    return Err(failed(
                        "supported_report",
                        "FX settlement terms require schema minor 10 and an Original or Adjusting Intent, or exact Reversal, without lifecycle effects",
                    ));
                }
                fx_settlement_terms = Some(bytes);
            }
            if tag == 45 {
                fx_carrying_transfer = Some(bytes);
            }
            if tag == 4 {
                hold_scope = Some(bytes);
            }
            if tag == 33 {
                obligation_maturity = Some(bytes);
            }
            if tag == 34 {
                valuation_terms = Some(bytes);
            }
            if tag == 23 {
                case_member = Some(bytes);
            }
            if tag == 36 {
                prior_period_adjustment = Some(bytes);
            }
            if tag == 30 {
                external_subledger = Some((
                    bytes,
                    envelope.class == 1
                        && origin == 0
                        && n == 1
                        && !has_control
                        && !has_base_totals
                        && !has_pending
                        && supersession.is_empty(),
                ));
            }
            if tag == 39 {
                asset_cost::charge(bytes, minor, envelope.class)?;
            }
            if tag == 43 {
                cash_policy::activation(proposal, envelope, bytes)?;
                cash_policy_body = true;
            }
            if tag == 44 {
                if minor < 12
                    || !matches!(envelope.class, 1 | 4 | 7)
                    || envelope.class != 4 && origin != 0
                    || has_control
                    || has_pending
                {
                    return Err(failed(
                        "intercompany_pairs",
                        "intercompany pairs require schema minor 12 and an Original/Adjusting Intent or exact Reversal, without control or pending effects",
                    ));
                }
                intercompany::validate(proposal, bytes)?;
                intercompany_pairs = Some(bytes);
            }
            if tag == 31 {
                let mut marker = Reader::new(bytes);
                if marker.u16("recurring.version")? != 1 {
                    return Err(failed(
                        "entry_identity",
                        "unknown recurring occurrence version",
                    ));
                }
                let source = marker.u128("recurring.schedule")?;
                let index = marker.u64("recurring.index")?;
                let tick = marker.u128("recurring.tick")?;
                marker.finish("recurring occurrence")?;
                if envelope.class != 1 || schedule != Some((source, 0, tick)) {
                    return Err(failed(
                        "entry_identity",
                        "recurring marker differs from its schedule origin",
                    ));
                }
                recurring = Some(framed_identity(
                    b"fa:vid:recurring:v1",
                    &[&source.to_le_bytes(), &index.to_le_bytes()],
                ));
            }
        }
        if year_end_close_basis.is_some() && n != 1 + usize::from(case_member.is_some()) {
            return Err(failed(
                "supported_report",
                "source-bound Closing has an unrelated extension",
            ));
        }
        if fx_settlement_terms.is_some() && base_application_terms {
            return Err(failed(
                "supported_report",
                "FX settlement terms cannot reinterpret base-only application differences",
            ));
        }
    }
    if cash_policy_control != cash_policy_body {
        return Err(failed(
            "cash_policy_history",
            "cash-policy activation reason and typed definition must appear together",
        ));
    }
    r.finish("report entry metadata")?;
    let (mut identity, legacy_identity) = match envelope.class {
        4 => match supersession.as_slice() {
            [(target, _, 1)] => (target_identity(b"fa:vid:reversal:v1", *target), None),
            _ => {
                return Err(failed(
                    "entry_identity",
                    "reversal requires one Reverses target",
                ));
            }
        },
        5 => match supersession.as_slice() {
            [(target, _, 2)] => (
                target_identity(b"fa:vid:replacement:v1", *target),
                Some(key_identity),
            ),
            _ => {
                return Err(failed(
                    "entry_identity",
                    "replacement requires one Replaces target",
                ));
            }
        },
        3 => match resolution {
            Some((target, _)) => (target_identity(b"fa:vid:resolution:v1", target), None),
            None => {
                return Err(failed(
                    "entry_identity",
                    "resolution requires a pending target",
                ));
            }
        },
        12 => (
            framed_identity(
                b"fa:vid:migration-entry:v1",
                &[
                    &envelope.book_id,
                    &migration
                        .ok_or_else(|| failed("entry_identity", "migration requires its run"))?
                        .to_le_bytes(),
                    key,
                ],
            ),
            None,
        ),
        17 => match schema {
            Some((13, body)) => (period_creation_identity(&envelope.book_id, body)?, None),
            Some((35, body)) => (
                stored_identity::bank_self_confirmation(&envelope.book_id, body)?,
                None,
            ),
            _ => (key_identity, None),
        },
        _ => {
            let derived = stored_identity::control_identity(
                envelope,
                &stored_identity::ControlSource {
                    payload: control_payload,
                    origin: origin_source,
                    hold_scope,
                    generation_slot: principal_key_checked
                        .map(|(_, slot)| slot)
                        .or(principal_metadata_slot)
                        .or(external_evidence_policy.map(|(slot, ..)| slot))
                        .or(witness_policy_slot),
                },
            )?;
            (derived.unwrap_or(key_identity), None)
        }
    };
    if let Some(occurrence) = recurring {
        identity = occurrence;
    }
    if let Some(shape) = source_shape {
        shape.lifecycle_free = !has_control && !has_pending && supersession.is_empty();
        shape.aggregate_basis = aggregate_basis;
        shape.descriptive_only = descriptive_only;
        shape.valuation_adjustment = valuation_adjustment;
        shape.control = control_payload
            .map(|payload| -> Result<_, ReportError> {
                let mut from = Reader::new(origin_source);
                let kind = (from.u8("origin.tag")? == 3)
                    .then(|| from.u16("origin.control_kind"))
                    .transpose()?;
                Ok((Reader::new(payload).u8("control.tag")?, kind))
            })
            .transpose()?;
    }
    Ok(EntryInfo {
        schema,
        time_tick,
        period,
        document_date,
        resolution,
        supersession,
        supersession_reasons,
        rule_version_oid,
        fx_revaluation_basis,
        fx_settlement_basis,
        fx_settlement_terms,
        fx_carrying_transfer,
        intercompany_pairs,
        year_end_close_basis,
        obligation_maturity,
        valuation_terms,
        case_member,
        prior_period_adjustment,
        external_subledger,
        external_evidence_policy,
        evidence,
        principal,
        origin,
        identity,
        legacy_identity,
    })
}

/// One account the authenticated chart declarations name at a sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeclaredAccount {
    pub code: String,
    pub name: String,
    pub account_type: u8,
    /// 0 debit, 1 credit.
    pub normal_balance: u8,
    pub roles: Vec<String>,
}

/// The chart the authenticated entry records declare through `known_at`
/// (account vid → account), replaying their schema controls in prefix
/// order exactly as a report's recomputation does. The records are the
/// bundle's own: each envelope with its authenticated proposal bytes.
pub(crate) fn declared_chart<'a>(
    records: impl IntoIterator<Item = (&'a LeafEnvelope, &'a [u8])>,
    book: &[u8; 16],
    known_at: u64,
) -> Result<BTreeMap<u128, DeclaredAccount>, ReportError> {
    let mut schema = Schema::default();
    for (envelope, proposal) in records {
        if envelope.kind != crate::envelope::KIND_ENTRY || envelope.commit_seq > known_at {
            continue;
        }
        if let Some((kind, body)) = entry_info(proposal, envelope)?.schema {
            schema.apply(kind, body, book, envelope.commit_seq)?;
        }
    }
    let mut roles: BTreeMap<u128, Vec<String>> = schema
        .held_roles()?
        .into_iter()
        .map(|(id, held)| (id, held.into_iter().map(str::to_string).collect()))
        .collect();
    Ok(schema
        .accounts
        .into_iter()
        .map(|(vid, a)| {
            (
                vid,
                DeclaredAccount {
                    code: a.code,
                    name: a.name,
                    account_type: a.account_type,
                    normal_balance: a.normal_balance,
                    roles: roles.remove(&vid).unwrap_or_default(),
                },
            )
        })
        .collect())
}

#[derive(Clone, Debug)]
pub(super) struct Account {
    pub code: String,
    pub name: String,
    pub account_type: u8,
    pub normal_balance: u8,
    pub is_leaf: bool,
    pub unit_policy: i64,
    pub limit: Option<BalanceLimit>,
    pub created_at: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BalanceLimit {
    pub lower: Option<i128>,
    pub upper: Option<i128>,
    pub period_scoped: bool,
}
#[derive(Clone, Debug)]
struct Period {
    fiscal_year: i32,
    ordinal: u16,
    start: i32,
    end: i32,
    kind: u8,
    state: u8,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EvolvedUnitCutover {
    pub previous_unit_id: u32,
    pub previous_scale: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct EvolvedUnit {
    pub code: String,
    pub version: u16,
    pub scale: u8,
    pub kind: u8,
    pub iso4217: Option<u16>,
    pub rounding_default: u16,
    pub supersedes: Option<EvolvedUnitCutover>,
}

#[derive(Default)]
pub(super) struct Schema {
    pub accounts: BTreeMap<u128, Account>,
    /// Open, close and promotion dates from the same authenticated account
    /// declarations, retained for source-bound computation commitments.
    pub account_effectivity: BTreeMap<u128, [Option<i32>; 3]>,
    /// Parent identities from chart and account-opening controls. Summary
    /// replay validates the complete forest after all controls are applied.
    pub(super) parents: BTreeMap<u128, u128>,
    /// Former posting accounts may retain balances after promotion; their
    /// authenticated lifecycle distinguishes those rows from accounts that
    /// were declared as summaries.
    pub(super) promoted_accounts: BTreeSet<u128>,
    /// Post-genesis units and precision-version cutovers registered through
    /// authenticated `SchemaChange` kind 32 controls (`FA-INV-02.unit-version`).
    pub(super) evolved_units: BTreeMap<u32, EvolvedUnit>,
    evolved_unit_identities: BTreeSet<(String, u16)>,
    evolved_unit_superseded: BTreeSet<u32>,
    calendar: Option<String>,
    periods: BTreeMap<String, Period>,
    native_control_accounts: BTreeSet<u128>,
    native_subledger_codes: BTreeSet<String>,
    /// The latest control for each account and role: its sequence, and whether
    /// it assigned the role or removed it.
    roles: BTreeMap<u128, BTreeMap<String, (u64, bool)>>,
}

fn account(r: &mut Reader<'_>, recorded_at: u64) -> Result<(Account, Option<String>), ReportError> {
    let code = text(r, 64, "account.code")?.to_string();
    let name = text(r, MAX_RECORD_BYTES, "account.name")?.to_string();
    let account_type = r.u8("account.type")?;
    let normal = r.u8("account.normal")?;
    let is_leaf = r.present("account.posting")?;
    let policy = r.i64("account.unit_policy")?;
    let parent = r
        .present("account.parent")?
        .then(|| text(r, 64, "account.parent").map(str::to_string))
        .transpose()?;
    if code.is_empty()
        || !(1..=8).contains(&account_type)
        || normal > 1
        || policy < -2
        || policy > i64::from(u32::MAX)
    {
        return Err(failed(
            "account_metadata",
            "invalid registered account declaration",
        ));
    }
    Ok((
        Account {
            code,
            name,
            account_type,
            normal_balance: normal,
            is_leaf,
            unit_policy: policy,
            limit: None,
            created_at: recorded_at,
        },
        parent,
    ))
}
/// The bounds one side of a limit change names; `None` is "no limit".
fn changed_limit(r: &mut Reader<'_>) -> Result<Option<BalanceLimit>, ReportError> {
    if !r.present("limit_change.limit")? {
        return Ok(None);
    }
    let mut limit = optional_limit(r)?;
    limit.period_scoped = match r.u8("limit.scope")? {
        0 => false,
        1 => true,
        _ => return Err(failed("account_metadata", "unknown limit scope")),
    };
    Ok(Some(limit))
}
fn optional_limit(r: &mut Reader<'_>) -> Result<BalanceLimit, ReportError> {
    let lower = r
        .present("limit.lower")?
        .then(|| r.i128("limit.lower"))
        .transpose()?;
    let upper = r
        .present("limit.upper")?
        .then(|| r.i128("limit.upper"))
        .transpose()?;
    if lower.is_none() && upper.is_none() || matches!((lower, upper), (Some(l), Some(u)) if l > u) {
        return Err(failed("account_metadata", "invalid account balance limit"));
    }
    Ok(BalanceLimit {
        lower,
        upper,
        period_scoped: false,
    })
}
impl Schema {
    pub(super) fn calendar_matches(&self, calendar: &str) -> bool {
        self.calendar
            .as_deref()
            .is_none_or(|declared| declared == calendar)
    }

    pub(super) fn has_historical_periods(&self) -> bool {
        self.periods.values().any(|period| period.kind == 4)
    }

    pub(super) fn native_control_accounts(&self) -> &BTreeSet<u128> {
        &self.native_control_accounts
    }

    fn add(
        &mut self,
        account: Account,
        parent: Option<String>,
        book: &[u8; 16],
    ) -> Result<(), ReportError> {
        let id = crate::ads::account_vid(book, &account.code);
        if self.accounts.insert(id, account).is_some() {
            return Err(failed(
                "account_metadata",
                "an account code is declared more than once",
            ));
        }
        if let Some(parent) = parent {
            self.parents
                .insert(id, crate::ads::account_vid(book, &parent));
        }
        Ok(())
    }
    pub fn apply(
        &mut self,
        kind: u16,
        bytes: &[u8],
        book: &[u8; 16],
        recorded_at: u64,
    ) -> Result<(), ReportError> {
        let mut r = Reader::new(bytes);
        match kind {
            1 => {
                let n = r.count(MAX_ROWS, 20, "chart.accounts")?;
                let mut codes = BTreeSet::new();
                for _ in 0..n {
                    let (a, parent) = account(&mut r, recorded_at)?;
                    codes.insert(a.code.clone());
                    self.add(a, parent, book)?;
                }
                if r.remaining() != 0 {
                    let n = r.count(codes.len(), 6, "chart.limits")?;
                    let mut limited = BTreeSet::new();
                    for _ in 0..n {
                        let code = text(&mut r, 64, "chart.limit_account")?;
                        if !codes.contains(code) || !limited.insert(code.to_string()) {
                            return Err(failed("account_metadata", "invalid chart limit account"));
                        }
                        let limit = optional_limit(&mut r)?;
                        self.accounts
                            .get_mut(&crate::ads::account_vid(book, code))
                            .ok_or_else(|| failed("account_metadata", "absent limited account"))?
                            .limit = Some(limit);
                    }
                    if r.remaining() != 0 {
                        let n = r.count(limited.len(), 4, "chart.period_limits")?;
                        let mut seen = BTreeSet::new();
                        for _ in 0..n {
                            let code = text(&mut r, 64, "chart.period_limit_account")?;
                            if !limited.contains(code) || !seen.insert(code) {
                                return Err(failed(
                                    "account_metadata",
                                    "invalid period limit account",
                                ));
                            }
                            self.accounts
                                .get_mut(&crate::ads::account_vid(book, code))
                                .and_then(|account| account.limit.as_mut())
                                .ok_or_else(|| failed("account_metadata", "absent period limit"))?
                                .period_scoped = true;
                        }
                    }
                }
            }
            2 => {
                let (mut a, parent) = account(&mut r, recorded_at)?;
                if r.present("account.limit")? {
                    let mut limit = optional_limit(&mut r)?;
                    let scope = r.u8("limit.scope")?;
                    if scope > 1 {
                        return Err(failed("account_metadata", "unknown limit scope"));
                    }
                    limit.period_scoped = scope == 1;
                    a.limit = Some(limit);
                }
                let opened = r.i32("account.opened")?;
                let closed = r
                    .present("account.closed")?
                    .then(|| r.i32("account.closed"))
                    .transpose()?;
                if closed.is_some_and(|closed| closed <= opened) {
                    return Err(failed("account_metadata", "empty account effectivity"));
                }
                self.account_effectivity.insert(
                    crate::ads::account_vid(book, &a.code),
                    [Some(opened), closed, None],
                );
                self.add(a, parent, book)?;
            }
            3 | 4 => {
                let code = text(&mut r, 64, "account.code")?;
                if !self
                    .accounts
                    .contains_key(&crate::ads::account_vid(book, code))
                {
                    return Err(failed(
                        "account_metadata",
                        "account lifecycle precedes declaration",
                    ));
                }
                let day = r.i32("account.lifecycle_date")?;
                let id = crate::ads::account_vid(book, code);
                self.account_effectivity.entry(id).or_default()[usize::from(kind - 2)] = Some(day);
                if kind == 4 {
                    let account = self
                        .accounts
                        .get_mut(&id)
                        .ok_or_else(|| failed("account_metadata", "absent promoted account"))?;
                    if !account.is_leaf
                        || account.limit.is_some()
                        || self.native_control_accounts.contains(&id)
                    {
                        return Err(failed(
                            "account_metadata",
                            "account is already a summary, limited, or controls a native subledger",
                        ));
                    }
                    account.is_leaf = false;
                    self.promoted_accounts.insert(id);
                }
                // Native property mutation retires the prior vertex version;
                // both close and promotion advance its created_at sequence.
                self.accounts
                    .get_mut(&id)
                    .ok_or_else(|| failed("account_metadata", "absent lifecycle account"))?
                    .created_at = recorded_at;
            }
            13 => {
                if &r.fixed::<21>("period_creation.domain")? != b"fa:period-creation:v1" {
                    return Err(failed("period_metadata", "unsupported period declaration"));
                }
                let calendar = text(&mut r, 128, "period.calendar")?;
                if calendar.is_empty() || self.calendar.as_deref().is_some_and(|c| c != calendar) {
                    return Err(failed(
                        "period_metadata",
                        "period controls name different calendars",
                    ));
                }
                self.calendar = Some(calendar.into());
                let year = r.i32("period.year")?;
                let n = r.count(59, 4 + 4 + 2 + 1 + 4 + 4 + 1, "period.definitions")?;
                if n == 0 {
                    return Err(failed("period_metadata", "empty period declaration"));
                }
                for _ in 0..n {
                    let code = text(&mut r, 128, "period.code")?.to_string();
                    let fy = r.i32("period.fiscal_year")?;
                    let ordinal = r.u16("period.ordinal")?;
                    let kind = r.u8("period.kind")?;
                    let start = r.i32("period.start")?;
                    let end = r.i32("period.end")?;
                    let state = r.u8("period.state")?;
                    if code.is_empty()
                        || fy != year
                        || kind > 4
                        || start >= end
                        || !matches!(state, 0 | 4)
                        || self
                            .periods
                            .insert(
                                code,
                                Period {
                                    fiscal_year: fy,
                                    ordinal,
                                    start,
                                    end,
                                    kind,
                                    state,
                                },
                            )
                            .is_some()
                    {
                        return Err(failed(
                            "period_metadata",
                            "invalid or duplicate period birth",
                        ));
                    }
                }
            }
            15 => {
                if &r.fixed::<{ b"fa:native-subledger:v1".len() }>("native_subledger.format")?
                    != b"fa:native-subledger:v1"
                {
                    return Err(failed(
                        "account_metadata",
                        "unknown native subledger declaration",
                    ));
                }
                let code = text(&mut r, 64, "native_subledger.code")?;
                let name = text(&mut r, 256, "native_subledger.name")?;
                let kind = r.u8("native_subledger.kind")?;
                let id = r.u128("native_subledger.control_account")?;
                if code.is_empty()
                    || name.is_empty()
                    || !matches!(kind, 1 | 2)
                    || !self.native_subledger_codes.insert(code.into())
                    || !self.native_control_accounts.insert(id)
                {
                    return Err(failed(
                        "account_metadata",
                        "invalid or duplicate native subledger declaration",
                    ));
                }
                let account = self.accounts.get_mut(&id).ok_or_else(|| {
                    failed(
                        "account_metadata",
                        "native subledger control account is absent",
                    )
                })?;
                if !account.is_leaf || account.account_type != kind {
                    return Err(failed(
                        "account_metadata",
                        "native subledger requires a correctly typed posting account",
                    ));
                }
                // The native control_of property changes this account's row
                // version even though its rendered name/type remain unchanged.
                account.created_at = recorded_at;
            }
            21 => {
                // Lot policy is a separate immutable declaration, not an
                // account-row mutation. Validate its supported frame without
                // claiming that this native balance fold proves lot admission.
                if r.bytes(64, "lot_policy.format")? != b"fa:lot-policy:v1" {
                    return Err(failed("schema_history", "unknown lot-policy format"));
                }
                let id = r.u128("lot_policy.account")?;
                let law = r.u16("lot_policy.law")?;
                let law_version = r.u16("lot_policy.law_version")?;
                let regime = r.u8("lot_policy.regime")?;
                let rounding = r.u16("lot_policy.rounding")?;
                let rounding_version = r.u16("lot_policy.rounding_version")?;
                if !(1..=4).contains(&law)
                    || law_version != 1
                    || regime > 2
                    || (law == 2 && regime == 2)
                    || !(1..=9).contains(&rounding)
                    || rounding_version != 1
                {
                    return Err(failed("schema_history", "unsupported lot-policy laws"));
                }
                if !self.accounts.get(&id).is_some_and(|account| {
                    account.is_leaf
                        && account.account_type == 1
                        && account.normal_balance == 0
                        && account.unit_policy == -2
                }) {
                    return Err(failed(
                        "account_metadata",
                        "lot policy requires a debit Asset AnyUnit posting account",
                    ));
                }
            }
            // An asset schedule retains source provenance without changing
            // the chart or periods. Ordinary reports check its frame and
            // fold admitted legs; they do not prove asset-law admission.
            22 => return asset_cost::schedule(bytes),
            // Account dimension constraints affect posting admission only.
            // The authenticated control changes no chart or period facts;
            // ordinary reports do not re-prove the admission policy.
            25 => return Ok(()),
            // An adjustment-layer anchor names a parent snapshot without
            // changing this book's accounts or periods. Validate its exact
            // frame; ordinary native reports do not authenticate the parent
            // book or combine its balances with the layer's own postings.
            26 => {
                if &r.fixed::<{ b"fa:adjustment-layer:v1".len() }>("adjustment_layer.format")?
                    != b"fa:adjustment-layer:v1"
                {
                    return Err(failed(
                        "schema_history",
                        "unknown adjustment-layer anchor format",
                    ));
                }
                let anchored_book = r.fixed::<16>("adjustment_layer.book")?;
                let parent_book = r.fixed::<16>("adjustment_layer.parent")?;
                let parent_known_at = r.u64("adjustment_layer.parent_known_at")?;
                if &anchored_book != book || parent_book == anchored_book || parent_known_at == 0 {
                    return Err(failed(
                        "schema_history",
                        "invalid adjustment-layer parent anchor",
                    ));
                }
            }
            // An acquisition-date purchase price allocation (kind = 28) binds
            // identifiable fair-value and goodwill elimination inputs without
            // mutating the chart or periods. Validate its canonical wire frame
            // here; consolidation replay independently verifies its balance
            // equation, bound evidence commitment, and live ledger balances.
            28 => {
                if &r.fixed::<{ b"fa:acquisition-allocation:v1".len() }>(
                    "acquisition_allocation.format",
                )? != b"fa:acquisition-allocation:v1"
                {
                    return Err(failed(
                        "schema_history",
                        "unknown acquisition-allocation format",
                    ));
                }
                let parent = r.fixed::<16>("acquisition_allocation.parent")?;
                let subsidiary = r.fixed::<16>("acquisition_allocation.subsidiary")?;
                let _acquisition_date = r.i32("acquisition_allocation.date")?;
                let _unit_id = r.u32("acquisition_allocation.unit")?;
                let ownership_bps = r.u16("acquisition_allocation.ownership_bps")?;
                let consideration = r.i128("acquisition_allocation.consideration")?;
                let historical_equity = r.i128("acquisition_allocation.historical_equity")?;
                let goodwill_account = r
                    .present("acquisition_allocation.has_goodwill_account")?
                    .then(|| r.u128("acquisition_allocation.goodwill_account"))
                    .transpose()?;
                let goodwill = r.i128("acquisition_allocation.goodwill")?;
                let evidence_oid = r.fixed::<32>("acquisition_allocation.evidence_oid")?;
                if parent == subsidiary
                    || !(1..=10_000).contains(&ownership_bps)
                    || consideration <= 0
                    || historical_equity <= 0
                    || goodwill < 0
                    || (goodwill > 0 && goodwill_account.is_none())
                    || evidence_oid == [0; 32]
                {
                    return Err(failed(
                        "schema_history",
                        "invalid acquisition-allocation bounds",
                    ));
                }
                let count = r.count(256, 53, "acquisition_allocation.components")?;
                for _ in 0..count {
                    let entity_id = r.fixed::<16>("acquisition_allocation.component.entity")?;
                    let account_id = r.u128("acquisition_allocation.component.account")?;
                    let side = r.u8("acquisition_allocation.component.side")?;
                    let mantissa = r.i128("acquisition_allocation.component.mantissa")?;
                    let label = text(&mut r, 256, "acquisition_allocation.component.label")?;
                    if !matches!(side, 0 | 1)
                        || mantissa <= 0
                        || label.trim().is_empty()
                        || (entity_id != parent && entity_id != subsidiary)
                        || goodwill_account == Some(account_id)
                    {
                        return Err(failed(
                            "schema_history",
                            "invalid acquisition-allocation component",
                        ));
                    }
                }
            }
            // Journaled unit addition or lossless precision-version cutover
            // (`SCHEMA_CHANGE_UNIT_REGISTER` = 32, plan §4.4, FA-INV-02.unit-version).
            // Independently validate the FAUE/FAU canonical frames, lossless
            // ExactPowerOfTen conversion bounds, and append-only uniqueness.
            32 => {
                if &r.fixed::<4>("unit_evolution.magic")? != b"FAUE"
                    || r.u16("unit_evolution.schema_major")? != 1
                    || r.u16("unit_evolution.schema_minor")? != 0
                {
                    return Err(failed(
                        "schema_history",
                        "unsupported unit-evolution control format",
                    ));
                }
                let def_bytes = r.bytes(256, "unit_evolution.definition")?;
                let mut dr = Reader::new(def_bytes);
                if &dr.fixed::<4>("unit.magic")? != b"FAU\0"
                    || dr.u16("unit.schema_major")? != 1
                    || dr.u16("unit.schema_minor")? != 0
                {
                    return Err(failed(
                        "schema_history",
                        "unsupported evolved unit definition format",
                    ));
                }
                let id = dr.u32("unit.id")?;
                let code = text(&mut dr, 64, "unit.code")?.to_string();
                let version = dr.u16("unit.version")?;
                let scale = dr.u8("unit.scale")?;
                let kind = dr.u8("unit.kind")?;
                let iso4217 = dr
                    .present("unit.iso4217")?
                    .then(|| dr.u16("unit.iso4217"))
                    .transpose()?;
                let rounding_default = dr.u16("unit.rounding_default")?;
                dr.finish("unit definition")?;
                if code.is_empty()
                    || code.trim() != code
                    || code.contains(' ')
                    || code.contains("@v")
                    || scale > 38
                    || !(1..=6).contains(&kind)
                    || ((kind == 1) != iso4217.is_some())
                    || !(1..=9).contains(&rounding_default)
                {
                    return Err(failed(
                        "schema_history",
                        "invalid evolved unit definition fields",
                    ));
                }
                let supersedes = if r.present("unit_evolution.supersedes")? {
                    let previous_unit_id = r.u32("unit_evolution.previous_unit_id")?;
                    let previous_scale = r.u8("unit_evolution.previous_scale")?;
                    let _effective_from = r.i32("unit_evolution.effective_from")?;
                    let law = r.u8("unit_evolution.law")?;
                    if version == 0
                        || previous_unit_id == id
                        || law != 1
                        || previous_scale >= scale
                        || 10_i128
                            .checked_pow(u32::from(scale - previous_scale))
                            .is_none()
                    {
                        return Err(failed(
                            "schema_history",
                            "invalid unit-version scale conversion cutover",
                        ));
                    }
                    if !self.evolved_unit_superseded.insert(previous_unit_id) {
                        return Err(failed(
                            "schema_history",
                            "unit version supersedes an already-superseded unit id",
                        ));
                    }
                    if let Some(prev) = self.evolved_units.get(&previous_unit_id)
                        && (prev.code != code
                            || prev.version.checked_add(1) != Some(version)
                            || prev.scale != previous_scale
                            || prev.kind != kind
                            || prev.iso4217 != iso4217)
                    {
                        return Err(failed(
                            "schema_history",
                            "unit version disagrees with its journaled predecessor",
                        ));
                    }
                    Some(EvolvedUnitCutover {
                        previous_unit_id,
                        previous_scale,
                    })
                } else {
                    if version != 0 {
                        return Err(failed(
                            "schema_history",
                            "added unit without cutover must have version 0",
                        ));
                    }
                    None
                };
                if self.evolved_units.len() >= 4096
                    || self.evolved_units.contains_key(&id)
                    || !self.evolved_unit_identities.insert((code.clone(), version))
                {
                    return Err(failed(
                        "schema_history",
                        "duplicate or bounded-exceeding evolved unit registration",
                    ));
                }
                self.evolved_units.insert(
                    id,
                    EvolvedUnit {
                        code,
                        version,
                        scale,
                        kind,
                        iso4217,
                        rounding_default,
                        supersedes,
                    },
                );
            }
            33 => {
                const FORMAT: &[u8; 26] = b"fa:account-limit-change:v1";
                if &r.fixed::<{ FORMAT.len() }>("limit_change.format")? != FORMAT {
                    return Err(failed("account_metadata", "unknown limit change"));
                }
                let id = r.u128("limit_change.account")?;
                let old = changed_limit(&mut r)?;
                let new = changed_limit(&mut r)?;
                if r.present("limit_change.period")? {
                    text(&mut r, 64, "limit_change.period")?;
                }
                r.present("limit_change.allow_existing_breach")?;
                if text(&mut r, 512, "limit_change.reason")?.trim().is_empty() {
                    return Err(failed("account_metadata", "a limit change has no reason"));
                }
                let account = self.accounts.get_mut(&id).ok_or_else(|| {
                    failed("account_metadata", "limit change precedes its account")
                })?;
                if !account.is_leaf || account.unit_policy < 0 || account.limit != old {
                    return Err(failed(
                        "account_metadata",
                        "limit change replaces bounds the account did not carry",
                    ));
                }
                account.limit = new;
                // The bounds are properties of the native account row, so the
                // change retires its prior version like a lifecycle control.
                account.created_at = recorded_at;
            }
            // An account opened with the wrong normal side takes the other one.
            // Its bounds are stated in that side, so it carries none.
            36 => {
                const FORMAT: &[u8; 25] = b"fa:account-side-change:v1";
                if &r.fixed::<{ FORMAT.len() }>("account_side.format")? != FORMAT {
                    return Err(failed("account_metadata", "unknown account-side change"));
                }
                let id = crate::ads::account_vid(book, text(&mut r, 64, "account.code")?);
                let side = r.u8("account.normal_balance")?;
                let account = self.accounts.get_mut(&id).ok_or_else(|| {
                    failed("account_metadata", "a corrected side precedes its account")
                })?;
                if side > 1 || account.normal_balance == side || account.limit.is_some() {
                    return Err(failed(
                        "account_metadata",
                        "a corrected side is the one the account has, or changes how its limit reads",
                    ));
                }
                account.normal_balance = side;
                account.created_at = recorded_at;
            }
            // A role is assigned to an account or removed from it. A chart
            // import journals the roles beside the accounts, in any order, so
            // `held_roles` checks that the account exists.
            16 => {
                const FORMAT: &[u8] = b"fa:account-role:v1";
                if r.fixed::<{ FORMAT.len() }>("account_role.format")?
                    .as_slice()
                    != FORMAT
                {
                    return Err(failed(
                        "account_metadata",
                        "unsupported account-role control",
                    ));
                }
                let account = r.u128("account_role.account")?;
                let role = text(&mut r, 64, "account_role.name")?;
                let assigned = r.present("account_role.assigned")?;
                if role.is_empty() {
                    return Err(failed("account_metadata", "an account role has no name"));
                }
                let latest = self
                    .roles
                    .entry(account)
                    .or_default()
                    .entry(role.to_string())
                    .or_insert((recorded_at, assigned));
                if recorded_at == latest.0 && assigned != latest.1 {
                    return Err(failed(
                        "account_metadata",
                        "one publication both assigns and removes an account role",
                    ));
                }
                if recorded_at > latest.0 {
                    *latest = (recorded_at, assigned);
                }
            }
            // Existing REA controls, closing/FX declarations, dimension values
            // (17), requirements (18) and closes (19), Canon rule versions
            // (20), deposit profiles (23), rule runs without an entry (34) and
            // the bank self-confirmation setting (35) change neither the
            // immutable account labels nor period boundaries.
            5..=12 | 14 | 17..=20 | 23 | 34 | 35 => return Ok(()),
            _ => {
                return Err(failed(
                    "schema_history",
                    format!("schema change {kind} is not supported by this fold version"),
                ));
            }
        }
        r.finish("schema body")?;
        Ok(())
    }

    /// The roles each account holds once every control of the prefix is
    /// applied. Every role ever assigned names an account of this book.
    pub(super) fn held_roles(&self) -> Result<BTreeMap<u128, BTreeSet<&str>>, ReportError> {
        let mut held: BTreeMap<u128, BTreeSet<&str>> = BTreeMap::new();
        for (account, roles) in &self.roles {
            if !self.accounts.contains_key(account) {
                return Err(failed(
                    "account_metadata",
                    "account role names an absent account",
                ));
            }
            for (role, (_, assigned)) in roles {
                if *assigned {
                    held.entry(*account).or_default().insert(role.as_str());
                }
            }
        }
        Ok(held)
    }

    /// A computation's historical period, before any later control can
    /// change its observation. This is a state fold, not an authority proof.
    pub(super) fn period_state(&self, code: &str) -> Option<(i32, i32, u8, u8)> {
        self.periods
            .get(code)
            .map(|p| (p.start, p.end, p.kind, p.state))
    }

    /// Every declared period with a day on or after `from`, in the order the
    /// ledger lists its calendar, with the state it was declared in. A
    /// period's `end` is the day after its last.
    pub(super) fn periods_from(&self, from: i32) -> Vec<(&str, u8)> {
        let mut periods: Vec<_> = self
            .periods
            .iter()
            .filter(|(_, period)| period.end > from)
            .collect();
        periods.sort_by_key(|&(code, period)| (period.fiscal_year, period.ordinal, code));
        periods
            .into_iter()
            .map(|(code, period)| (code.as_str(), period.state))
            .collect()
    }

    pub(super) fn period_fiscal_year(&self, code: &str) -> Option<i32> {
        self.periods.get(code).map(|period| period.fiscal_year)
    }

    pub(super) fn transition_period(
        &mut self,
        calendar: &str,
        code: &str,
        from: u8,
        to: u8,
    ) -> Result<(), ReportError> {
        if !self.calendar_matches(calendar) {
            return Err(failed("period_metadata", "transition changes calendar"));
        }
        let period = self
            .periods
            .get_mut(code)
            .ok_or_else(|| failed("period_metadata", "transition precedes period declaration"))?;
        if period.state != from
            || !matches!(
                (from, to),
                (0, 1) | (1, 2 | 3) | (2, 1 | 3) | (3, 1 | 2 | 4) | (4, 1 | 2)
            )
        {
            return Err(failed(
                "period_metadata",
                "invalid historical period transition",
            ));
        }
        period.state = to;
        Ok(())
    }
    pub fn selection(
        &self,
        selection: &Selection,
    ) -> Result<(Vec<String>, Option<i32>, bool), ReportError> {
        // A complete authenticated prefix can establish that no periods have
        // been declared yet. Native AsOf still folds by the explicit civil
        // cutoff and returns an empty period-code list in that case.
        if self.periods.is_empty() && !matches!(selection, Selection::AsOf(_)) {
            return Err(failed(
                "period_metadata",
                "report requires authenticated period-birth controls",
            ));
        }
        match selection {
            Selection::Statement(_)
            | Selection::CustomStatement(_)
            | Selection::RegulatorySchedule(_)
            | Selection::Consolidation(_)
            | Selection::DeclaredConsolidation(_)
            | Selection::ConsolidationRange(_)
            | Selection::OpenItems(_)
            | Selection::ExplainBalance { .. } => Err(failed(
                "report_selector",
                "report selection requires its authenticated registry closure",
            )),
            Selection::AsOf(day) => Ok((
                self.periods
                    .iter()
                    .filter(|(_, p)| p.start <= *day)
                    .map(|(code, _)| code.clone())
                    .collect(),
                Some(*day),
                false,
            )),
            Selection::Periods(codes) | Selection::Activity(codes) => {
                let mut through = i32::MIN;
                for code in codes {
                    let p = self.periods.get(code).ok_or_else(|| {
                        failed(
                            "period_metadata",
                            format!(
                                "period {code} is absent from the authenticated schema history"
                            ),
                        )
                    })?;
                    through = through.max(
                        p.end
                            .checked_sub(1)
                            .ok_or_else(|| failed("period_metadata", "period-end underflow"))?,
                    );
                }
                let activity = matches!(selection, Selection::Activity(_));
                Ok((codes.clone(), (!activity).then_some(through), activity))
            }
        }
    }
    /// Exactly all historical periods intersecting a complete interval. Even
    /// an overlapping special period is required; no endpoint or gap is hidden
    /// by comparing only minimum and maximum dates.
    pub(super) fn whole_periods_between(
        &self,
        from: i32,
        through: i32,
    ) -> Result<Vec<String>, ReportError> {
        let end = through.checked_add(1).ok_or_else(|| {
            failed(
                "indirect_period_coverage",
                "cash interval has no exclusive end",
            )
        })?;
        let mut selected = Vec::new();
        let mut spans = Vec::new();
        for (name, period) in &self.periods {
            if period.start >= period.end {
                return Err(failed(
                    "indirect_period_coverage",
                    "historical period has invalid bounds",
                ));
            }
            if period.start >= end || period.end <= from {
                continue;
            }
            if period.start < from || period.end > end {
                return Err(failed(
                    "indirect_period_coverage",
                    "cash interval slices a historical income period",
                ));
            }
            selected.push(name.clone());
            spans.push((period.start, period.end));
        }
        spans.sort_unstable();
        let mut covered = from;
        for (start, stop) in spans {
            if start > covered {
                return Err(failed(
                    "indirect_period_coverage",
                    "historical periods leave a gap in the cash interval",
                ));
            }
            covered = covered.max(stop);
        }
        if selected.is_empty() || covered != end {
            return Err(failed(
                "indirect_period_coverage",
                "historical periods do not cover the complete cash interval",
            ));
        }
        Ok(selected)
    }

    pub fn bounds(&self, codes: &[String]) -> Result<(i32, i32), ReportError> {
        if codes.is_empty() {
            return Err(failed(
                "period_metadata",
                "empty statement period selection",
            ));
        }
        let mut first = i32::MAX;
        let mut last = i32::MIN;
        for code in codes {
            let p = self.periods.get(code).ok_or_else(|| {
                failed(
                    "period_metadata",
                    format!("unknown statement period {code}"),
                )
            })?;
            first = first.min(p.start);
            last = last.max(
                p.end
                    .checked_sub(1)
                    .ok_or_else(|| failed("period_metadata", "period-end underflow"))?,
            );
        }
        Ok((first, last))
    }
    pub fn period_kind(&self, code: &str) -> Result<u8, ReportError> {
        self.periods
            .get(code)
            .map(|period| period.kind)
            .ok_or_else(|| failed("period_metadata", "unknown entry period"))
    }
    pub fn entry_period(
        &self,
        info: &EntryInfo<'_>,
        effective: i32,
    ) -> Result<String, ReportError> {
        if let Some((calendar, code)) = info.period {
            if self.calendar.as_deref() != Some(calendar) {
                return Err(failed(
                    "period_metadata",
                    "entry names an unrelated calendar",
                ));
            }
            let p = self
                .periods
                .get(code)
                .ok_or_else(|| failed("period_metadata", "entry names an absent period"))?;
            if p.start <= effective && effective < p.end {
                return Ok(code.into());
            }
            return Err(failed(
                "period_metadata",
                "entry date is outside its named period",
            ));
        }
        let mut selected = self
            .periods
            .iter()
            .filter(|(_, p)| matches!(p.kind, 0 | 4) && p.start <= effective && effective < p.end);
        let (code, _) = selected
            .next()
            .ok_or_else(|| failed("period_metadata", "entry has no containing normal period"))?;
        if selected.next().is_some() {
            return Err(failed(
                "period_metadata",
                "entry has ambiguous normal periods",
            ));
        }
        Ok(code.clone())
    }

    /// Resolve a document against authenticated period declarations. Native
    /// calendars can generate absent years from BookSpec; the portable native
    /// closure does not authenticate that generator, so absence stays None.
    /// The birth law changes only Normal periods to Historical; special
    /// periods retain their kinds, so both 0 and 4 identify calendar normals.
    pub(super) fn document_period(
        &self,
        hint: Option<(&str, &str)>,
        day: i32,
    ) -> Result<Option<String>, ReportError> {
        let hinted = if let Some((calendar, code)) = hint {
            if self.calendar.as_deref() != Some(calendar) {
                return Err(failed(
                    "procedure_period",
                    "document hint names another calendar",
                ));
            }
            Some((
                code,
                self.periods.get(code).ok_or_else(|| {
                    failed("procedure_period", "document hint names an absent period")
                })?,
            ))
        } else {
            None
        };
        let mut normal = self.periods.iter().filter(|(_, period)| {
            matches!(period.kind, 0 | 4) && period.start <= day && day < period.end
        });
        let Some((code, period)) = normal.next() else {
            return Ok(None);
        };
        if normal.next().is_some() {
            return Err(failed(
                "procedure_period",
                "document date has ambiguous normal periods",
            ));
        }
        if let Some((hint_code, hint_period)) = hinted
            && hint_period.start <= day
            && day < hint_period.end
        {
            if hint_period.fiscal_year != period.fiscal_year {
                return Err(failed(
                    "procedure_period",
                    "document hint crosses fiscal years",
                ));
            }
            return Ok(Some(hint_code.into()));
        }
        Ok(Some(code.clone()))
    }
}
const MAX_ROWS: usize = 1 << 20;

#[cfg(test)]
mod account_hierarchy_tests {
    use super::*;
    use crate::codec::Writer;

    fn declaration(code: &str, parent: Option<&str>, is_leaf: bool) -> Writer {
        let mut w = Writer::default();
        w.bytes(code.as_bytes())
            .bytes(code.as_bytes())
            .u8(1)
            .u8(0)
            .u8(u8::from(is_leaf))
            .fixed(&(-1_i64).to_le_bytes())
            .u8(u8::from(parent.is_some()));
        if let Some(parent) = parent {
            w.bytes(parent.as_bytes());
        }
        w
    }

    #[test]
    fn chart_open_and_promotion_preserve_historical_hierarchy() {
        let book = [7; 16];
        let root = crate::ads::account_vid(&book, "100");
        let existing = crate::ads::account_vid(&book, "110");
        let opened = crate::ads::account_vid(&book, "120");
        let mut schema = Schema::default();
        let mut chart = Writer::default();
        // Child-first declarations preserve the parent until the summary
        // verifier checks the completed forest, without an ordering premise.
        chart
            .count(2)
            .fixed(&declaration("110", Some("100"), true).buf)
            .fixed(&declaration("100", None, false).buf);
        schema.apply(1, &chart.buf, &book, 5).unwrap();
        assert_eq!(schema.parents, BTreeMap::from([(existing, root)]));
        assert!(schema.promoted_accounts.is_empty());

        let mut open = declaration("120", Some("100"), true);
        open.u8(0).i32(10).u8(0);
        schema.apply(2, &open.buf, &book, 6).unwrap();
        assert_eq!(
            schema.parents,
            BTreeMap::from([(existing, root), (opened, root)])
        );

        let mut promote = Writer::default();
        promote.bytes(b"110").i32(11);
        schema.apply(4, &promote.buf, &book, 7).unwrap();
        assert!(!schema.accounts[&existing].is_leaf);
        assert_eq!(schema.accounts[&existing].created_at, 7);
        assert_eq!(schema.promoted_accounts, BTreeSet::from([existing]));
        assert_eq!(schema.parents[&existing], root);

        let mut close = Writer::default();
        close.bytes(b"120").i32(12);
        schema.apply(3, &close.buf, &book, 8).unwrap();
        assert!(schema.accounts[&opened].is_leaf);
        assert_eq!(schema.accounts[&opened].created_at, 8);
        assert_eq!(schema.parents[&opened], root);
        assert_eq!(schema.promoted_accounts, BTreeSet::from([existing]));
    }

    fn lot_policy(account: u128, law: u16, regime: u8) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(b"fa:lot-policy:v1")
            .u128(account)
            .u16(law)
            .u16(1)
            .u8(regime)
            .u16(3)
            .u16(1);
        w.buf
    }

    #[test]
    fn lot_policies_preserve_native_report_account_metadata() {
        let book = [19; 16];
        let id = crate::ads::account_vid(&book, "1400");
        let mut chart = Writer::default();
        chart
            .count(1)
            .bytes(b"1400")
            .bytes(b"Inventory")
            .u8(1)
            .u8(0)
            .u8(1)
            .fixed(&(-2_i64).to_le_bytes())
            .u8(0);
        let mut schema = Schema::default();
        schema.apply(1, &chart.buf, &book, 3).unwrap();
        for (law, regime, sequence) in [(1, 0, 4), (4, 2, 5), (3, 1, 6)] {
            schema
                .apply(21, &lot_policy(id, law, regime), &book, sequence)
                .unwrap();
            let account = &schema.accounts[&id];
            assert_eq!(account.created_at, 3, "policy does not rewrite the account");
            assert_eq!(account.name, "Inventory");
            assert_eq!(account.unit_policy, -2);
        }
        assert!(schema.apply(21, &lot_policy(id, 2, 2), &book, 7).is_err());
        assert!(schema.apply(21, &lot_policy(id, 5, 0), &book, 7).is_err());
        assert!(
            schema
                .apply(21, &lot_policy(id + 1, 1, 0), &book, 7)
                .is_err()
        );
        let valid = lot_policy(id, 1, 0);
        for end in 0..valid.len() {
            assert!(
                schema.apply(21, &valid[..end], &book, 7).is_err(),
                "truncation {end}"
            );
        }
        let mut trailing = valid;
        trailing.push(0);
        assert!(schema.apply(21, &trailing, &book, 7).is_err());
    }

    /// `(lower, upper, scope)`, as one side of a limit change names it.
    type Bounds = (Option<i128>, Option<i128>, u8);

    fn limit_change(account: u128, old: Option<Bounds>, new: Option<Bounds>) -> Vec<u8> {
        let mut w = Writer::default();
        w.fixed(b"fa:account-limit-change:v1").u128(account);
        for side in [old, new] {
            w.u8(u8::from(side.is_some()));
            let Some((lower, upper, scope)) = side else {
                continue;
            };
            for bound in [lower, upper] {
                w.u8(u8::from(bound.is_some()));
                if let Some(bound) = bound {
                    w.i128(bound);
                }
            }
            w.u8(scope);
        }
        w.u8(1)
            .bytes(b"FY2026-P03")
            .u8(0)
            .bytes(b"the bank raised the line");
        w.buf
    }

    #[test]
    fn a_limit_change_replaces_the_bounds_and_the_account_row() {
        let book = [23; 16];
        let id = crate::ads::account_vid(&book, "2100");
        let currencies = crate::ads::account_vid(&book, "2200");
        let mut chart = Writer::default();
        chart
            .count(2)
            .bytes(b"2100")
            .bytes(b"Credit line")
            .u8(2)
            .u8(1)
            .u8(1)
            .fixed(&0_i64.to_le_bytes())
            .u8(0)
            .fixed(&declaration("2200", None, true).buf);
        let mut schema = Schema::default();
        schema.apply(1, &chart.buf, &book, 3).unwrap();
        let first = (None, Some(10_000), 0);
        let raised = (Some(-500), Some(25_000), 1);
        for (old, new, sequence) in [
            (None, Some(first), 4),
            (Some(first), Some(raised), 5),
            (Some(raised), None, 6),
        ] {
            schema
                .apply(33, &limit_change(id, old, new), &book, sequence)
                .unwrap();
            let account = &schema.accounts[&id];
            assert_eq!(
                account.limit,
                new.map(|(lower, upper, scope)| BalanceLimit {
                    lower,
                    upper,
                    period_scoped: scope == 1,
                })
            );
            assert_eq!(account.created_at, sequence, "the change is a new row");
            assert_eq!(account.name, "Credit line");
            assert_eq!(schema.accounts[&currencies].created_at, 3);
        }

        // The account carries no limit now, and only a single-unit posting
        // account of this chart can carry one.
        for (account, old, new) in [
            (id, Some(raised), Some(first)),
            (id, None, Some((Some(2), Some(1), 0))),
            (id, None, Some((None, None, 0))),
            (id, None, Some((None, Some(1), 2))),
            (currencies, None, Some(first)),
            (id + 1, None, Some(first)),
        ] {
            assert!(
                schema
                    .apply(33, &limit_change(account, old, new), &book, 7)
                    .is_err(),
                "{account:032x}: {old:?} -> {new:?}"
            );
        }
        let valid = limit_change(id, None, Some(first));
        for end in 0..valid.len() {
            assert!(
                schema.apply(33, &valid[..end], &book, 7).is_err(),
                "truncation {end}"
            );
        }
        let mut unknown = valid.clone();
        unknown[0] ^= 1;
        assert!(schema.apply(33, &unknown, &book, 7).is_err());
        let mut trailing = valid;
        trailing.push(0);
        assert!(schema.apply(33, &trailing, &book, 7).is_err());
    }

    #[test]
    fn a_corrected_side_replaces_the_account_row_and_refuses_every_other_body() {
        let book = [25; 16];
        let id = crate::ads::account_vid(&book, "1590");
        let limited = crate::ads::account_vid(&book, "2100");
        let side_change = |code: &[u8], side: u8| {
            let mut w = Writer::default();
            w.fixed(b"fa:account-side-change:v1").bytes(code).u8(side);
            w.buf
        };
        let mut chart = Writer::default();
        chart
            .count(2)
            .bytes(b"1590")
            .bytes(b"Accumulated depreciation")
            .u8(1)
            .u8(0)
            .u8(1)
            .fixed(&0_i64.to_le_bytes())
            .u8(0)
            .bytes(b"2100")
            .bytes(b"Credit line")
            .u8(2)
            .u8(1)
            .u8(1)
            .fixed(&0_i64.to_le_bytes())
            .u8(0);
        let mut schema = Schema::default();
        schema.apply(1, &chart.buf, &book, 3).unwrap();
        for (side, sequence) in [(1, 4), (0, 5), (1, 6)] {
            schema
                .apply(36, &side_change(b"1590", side), &book, sequence)
                .unwrap();
            let account = &schema.accounts[&id];
            assert_eq!(account.normal_balance, side);
            assert_eq!(account.created_at, sequence, "the correction is a new row");
            assert_eq!(account.name, "Accumulated depreciation");
            assert_eq!(account.account_type, 1);
        }

        // Bounds are stated in the side, so an account with a limit keeps it.
        let first = (None, Some(10_000), 0);
        schema
            .apply(33, &limit_change(limited, None, Some(first)), &book, 7)
            .unwrap();
        for (code, side, why) in [
            (&b"1590"[..], 1, "the side the account has"),
            (b"1590", 2, "no side"),
            (b"2100", 0, "an account with a limit"),
            (b"1595", 1, "an account that does not exist"),
        ] {
            assert!(
                schema
                    .apply(36, &side_change(code, side), &book, 8)
                    .is_err(),
                "{why}"
            );
        }
        assert_eq!(schema.accounts[&limited].normal_balance, 1);
        schema
            .apply(33, &limit_change(limited, Some(first), None), &book, 8)
            .unwrap();
        schema
            .apply(36, &side_change(b"2100", 0), &book, 9)
            .unwrap();
        assert_eq!(schema.accounts[&limited].normal_balance, 0);

        let valid = side_change(b"1590", 0);
        for end in 0..valid.len() {
            assert!(
                schema.apply(36, &valid[..end], &book, 10).is_err(),
                "truncation {end}"
            );
        }
        let mut unknown = valid.clone();
        unknown[0] ^= 1;
        assert!(schema.apply(36, &unknown, &book, 10).is_err());
        assert_eq!(schema.accounts[&id].normal_balance, 1);
        schema.apply(36, &valid, &book, 10).unwrap();
        assert_eq!(schema.accounts[&id].normal_balance, 0);

        let mut trailing = side_change(b"1590", 1);
        trailing.push(0);
        assert!(schema.apply(36, &trailing, &book, 11).is_err());
    }

    #[test]
    fn role_controls_fold_to_the_roles_held_and_refuse_every_other_body() {
        let book = [24; 16];
        let id = crate::ads::account_vid(&book, "4000");
        let control = |role: &[u8], assigned: u8| {
            let mut w = Writer::default();
            w.fixed(b"fa:account-role:v1")
                .u128(id)
                .bytes(role)
                .u8(assigned);
            w.buf
        };
        let mut schema = Schema::default();
        // A chart import may list a role before the account it names.
        schema.apply(16, &control(b"rent", 1), &book, 3).unwrap();
        assert!(schema.held_roles().is_err());
        let mut chart = Writer::default();
        chart.count(1).fixed(&declaration("4000", None, true).buf);
        schema.apply(1, &chart.buf, &book, 3).unwrap();
        assert_eq!(
            schema.held_roles().unwrap(),
            BTreeMap::from([(id, BTreeSet::from(["rent"]))])
        );
        schema
            .apply(16, &control(b"interest", 1), &book, 4)
            .unwrap();
        schema.apply(16, &control(b"rent", 0), &book, 5).unwrap();
        assert_eq!(
            schema.held_roles().unwrap(),
            BTreeMap::from([(id, BTreeSet::from(["interest"]))])
        );
        schema
            .apply(16, &control(b"interest", 0), &book, 6)
            .unwrap();
        assert!(schema.held_roles().unwrap().is_empty());

        // One sequence cannot both assign and remove, and nothing but the
        // exact frame is a role control.
        assert!(schema.apply(16, &control(b"rent", 1), &book, 5).is_err());
        let valid = control(b"rent", 1);
        for end in 0..valid.len() {
            assert!(
                schema.apply(16, &valid[..end], &book, 7).is_err(),
                "truncation {end}"
            );
        }
        let mut unknown = valid.clone();
        unknown[0] ^= 1;
        let mut trailing = valid;
        trailing.push(0);
        for body in [
            unknown,
            trailing,
            control(b"", 1),
            control(b"rent", 2),
            control(&[b'r'; 65], 1),
        ] {
            assert!(schema.apply(16, &body, &book, 7).is_err());
        }
    }

    #[test]
    fn adjustment_layer_anchors_validate_their_frame_without_changing_native_accounts() {
        let book = [21; 16];
        let parent = [22; 16];
        let id = crate::ads::account_vid(&book, "110");
        let mut schema = Schema::default();
        let mut chart = Writer::default();
        chart.count(1).fixed(&declaration("110", None, true).buf);
        schema.apply(1, &chart.buf, &book, 3).unwrap();
        let encode = |book: [u8; 16], parent: [u8; 16], known_at: u64| {
            let mut w = Writer::default();
            w.fixed(b"fa:adjustment-layer:v1")
                .fixed(&book)
                .fixed(&parent)
                .u64(known_at);
            w.buf
        };
        let valid = encode(book, parent, u64::MAX);
        schema.apply(26, &valid, &book, 4).unwrap();
        assert_eq!(schema.accounts.len(), 1);
        assert_eq!(schema.accounts[&id].created_at, 3);
        assert_eq!(schema.accounts[&id].name, "110");
        assert_eq!(schema.accounts[&id].unit_policy, -1);
        assert!(schema.parents.is_empty());
        assert!(schema.periods.is_empty());
        for invalid in [
            encode(parent, book, 1),
            encode(book, book, 1),
            encode(book, parent, 0),
        ] {
            assert!(schema.apply(26, &invalid, &book, 5).is_err());
        }
        for end in 0..valid.len() {
            assert!(
                schema.apply(26, &valid[..end], &book, 5).is_err(),
                "truncation {end}"
            );
        }
        let mut unknown = valid.clone();
        unknown[0] ^= 1;
        assert!(schema.apply(26, &unknown, &book, 5).is_err());
        let mut trailing = valid;
        trailing.push(0);
        assert!(schema.apply(26, &trailing, &book, 5).is_err());
    }
}

#[cfg(test)]
mod indirect_period_tests {
    use super::*;

    fn schema(spans: &[(&str, i32, i32, u8)]) -> Schema {
        Schema {
            periods: spans
                .iter()
                .map(|&(name, start, end, kind)| {
                    (
                        name.to_owned(),
                        Period {
                            fiscal_year: 2026,
                            ordinal: 0,
                            start,
                            end,
                            kind,
                            state: 0,
                        },
                    )
                })
                .collect(),
            ..Schema::default()
        }
    }

    #[test]
    fn complete_period_coverage_includes_specials_and_refuses_hidden_gaps_or_slices() {
        let complete = schema(&[("P1", 0, 31, 0), ("ADJ", 30, 31, 2), ("P2", 31, 59, 0)]);
        assert_eq!(
            complete.whole_periods_between(0, 30).unwrap(),
            ["ADJ", "P1"]
        );
        assert_eq!(
            complete.whole_periods_between(0, 58).unwrap(),
            ["ADJ", "P1", "P2"]
        );
        assert!(complete.whole_periods_between(1, 30).is_err());
        assert!(complete.whole_periods_between(0, 29).is_err());
        assert!(complete.whole_periods_between(0, i32::MAX).is_err());
        assert!(complete.whole_periods_between(31, 30).is_err());
        let gap = schema(&[("P1", 0, 10, 0), ("P2", 11, 31, 0)]);
        assert!(gap.whole_periods_between(0, 30).is_err());
        let reversed = schema(&[("P1", 31, 0, 0)]);
        assert!(reversed.whole_periods_between(0, 30).is_err());
    }
}
