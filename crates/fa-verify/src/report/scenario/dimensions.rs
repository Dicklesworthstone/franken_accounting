//! Independent reconstruction and verification of fork dimension definitions
//! and prefix/plan dimensional associations (`native-original-additive-dimensioned:v1`).
//!
//! Every definition (registered dimension values, closes, account requirements,
//! account value constraints, parties and native subledger control designations)
//! and every prefix association is reconstructed exclusively from the
//! checkpoint-authenticated journal prefix through `fork_at`. The delivered
//! `fa:scenario-dimension-history:v1` closure is checked byte-for-byte against
//! that independent reconstruction and never trusted on its own.

use std::collections::{BTreeMap, BTreeSet};

use super::history::AssumedEntry;
use super::{SCENARIO_DIMENSION_HISTORY_FORMAT, ScenarioExpectation};
use crate::blake3::hash_parts;
use crate::codec::{Reader, Writer};
use crate::envelope::{LeafEnvelope, proposal_leg_details};
use crate::report::{ReportError, dimension, failed, metadata, native_subledger, text};

const REQUIREMENT_FORMAT: &[u8] = b"fa:dimension-requirement:v1";
const CONSTRAINT_FORMAT: &[u8] = b"fa:dimension-constraint:v1";
const MAX_CONSTRAINT_VALUES: usize = 128;
const MAX_CONSTRAINT_BYTES: usize = 8192;
const MAX_CODE_BYTES: usize = 64;
const LEGAL_ENTITY_DIMENSION: u32 = 1;
const PARTY_DIMENSION: u32 = 12;

type AccountDimensionKey = (u128, u32);
type DimensionConstraintLists = (Option<Vec<String>>, Vec<String>);
type DimensionTag = (u32, u128);
type PrefixAssociation = (u64, [u8; 32], u16, Vec<DimensionTag>);
type PlanAssociation = (u128, u16, Vec<DimensionTag>);

/// One authenticated dimensional tag verified on a selected Plan leg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedScenarioDimensionTag {
    pub dimension_id: u32,
    pub dimension_code: String,
    pub value_vid: u128,
    pub value_code: String,
}

/// Verified dimensional coordinates for one dimensioned leg of a selected Plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedScenarioPlanLegDimensions {
    pub plan_record: u128,
    pub leg_ordinal: u16,
    pub account: u128,
    pub account_code: String,
    pub dimensions: Vec<VerifiedScenarioDimensionTag>,
}

pub(crate) fn registered_dimension_closing_rules() -> Vec<(u32, &'static str, &'static str)> {
    dimension::REGISTERED_DIMENSIONS
        .iter()
        .map(|row| (row.id, row.code, row.closing_treatment.as_str()))
        .collect()
}

pub(super) struct VerifiedDimensionHistory {
    pub digest: [u8; 32],
    pub checked_values: usize,
    pub checked_prefix_associations: usize,
    pub plan_dimensions: Vec<VerifiedScenarioPlanLegDimensions>,
}

fn check_code(code: &str, field: &str) -> Result<(), ReportError> {
    if code.is_empty()
        || code.len() > MAX_CODE_BYTES
        || !code.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(failed(
            "dimension_history",
            format!("{field} must be 1..={MAX_CODE_BYTES} printable ASCII bytes without spaces"),
        ));
    }
    Ok(())
}

fn read_constraint_codes(
    r: &mut Reader<'_>,
    field: &'static str,
) -> Result<Vec<String>, ReportError> {
    let count = r.count(MAX_CONSTRAINT_VALUES, 5, field)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let code = text(r, MAX_CODE_BYTES, field)?.to_string();
        check_code(&code, field)?;
        if out.last().is_some_and(|prev: &String| prev >= &code) {
            return Err(failed(
                "dimension_history",
                "dimension constraint codes must be distinct and strictly ascending",
            ));
        }
        out.push(code);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify(
    expected: &ScenarioExpectation,
    envelopes: &[LeafEnvelope],
    records: &[(usize, &[u8])],
    schema: &metadata::Schema,
    historical_infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
    assumed: &[AssumedEntry<'_>],
    delivered: &[u8],
) -> Result<VerifiedDimensionHistory, ReportError> {
    if !delivered.starts_with(SCENARIO_DIMENSION_HISTORY_FORMAT) {
        return Err(failed(
            "scenario_dimension_history",
            "delivered dimension history is missing or has an unknown format",
        ));
    }
    let mut history = dimension::History::default();
    let mut requirements: BTreeSet<AccountDimensionKey> = BTreeSet::new();
    let mut constraints: BTreeMap<AccountDimensionKey, DimensionConstraintLists> = BTreeMap::new();
    let mut parties: BTreeMap<String, (u128, u128)> = BTreeMap::new();
    let mut party_vids = BTreeSet::new();
    let mut party_by_value_vid: BTreeMap<u128, String> = BTreeMap::new();

    // Replay all authenticated SchemaControls recorded <= expected.fork_at in
    // exact prefix order. historical_infos already excludes commit_seq > fork_at.
    for info in historical_infos.values() {
        let Some((kind, body)) = info.schema else {
            continue;
        };
        match kind {
            5 => {
                let code = native_subledger::party_code(body)?;
                let party_vid = metadata::framed_identity(
                    b"fa:vid:party:v1",
                    &[&expected.book_id, code.as_bytes()],
                );
                let value_vid = dimension::value_vid(&expected.book_id, "party", &code);
                if !party_vids.insert(party_vid)
                    || party_by_value_vid.insert(value_vid, code.clone()).is_some()
                    || parties.insert(code, (party_vid, value_vid)).is_some()
                {
                    return Err(failed(
                        "dimension_history",
                        "duplicate party declaration or derived identity at the fork",
                    ));
                }
            }
            17 | 19 => {
                history.apply(kind, body, &expected.book_id)?;
            }
            18 => {
                let mut r = Reader::new(body);
                if r.fixed::<{ REQUIREMENT_FORMAT.len() }>("dimension_requirement.format")?
                    .as_slice()
                    != REQUIREMENT_FORMAT
                {
                    return Err(failed(
                        "dimension_history",
                        "unknown dimension requirement format",
                    ));
                }
                let dim = text(&mut r, MAX_CODE_BYTES, "dimension_requirement.dimension")?;
                let account = r.u128("dimension_requirement.account")?;
                let required = r.present("dimension_requirement.required")?;
                r.finish("dimension requirement")?;
                let Some(dim_id) = dimension::selector_dimension_id(dim) else {
                    return Err(failed(
                        "dimension_history",
                        "dimension requirement names an unregistered dimension",
                    ));
                };
                let dim_declared = if dim == "party" {
                    !parties.is_empty()
                } else {
                    history.has_dimension(dim)
                };
                if !dim_declared || !schema.accounts.contains_key(&account) {
                    return Err(failed(
                        "dimension_history",
                        "dimension requirement names an undeclared dimension or absent account",
                    ));
                }
                if required {
                    requirements.insert((account, dim_id));
                } else {
                    requirements.remove(&(account, dim_id));
                }
            }
            25 => {
                if body.len() > MAX_CONSTRAINT_BYTES {
                    return Err(failed(
                        "dimension_history",
                        "dimension constraint exceeds its encoded byte bound",
                    ));
                }
                let mut r = Reader::new(body);
                if r.fixed::<{ CONSTRAINT_FORMAT.len() }>("dimension_constraint.format")?
                    .as_slice()
                    != CONSTRAINT_FORMAT
                {
                    return Err(failed(
                        "dimension_history",
                        "unknown dimension constraint format",
                    ));
                }
                let dim = text(&mut r, MAX_CODE_BYTES, "dimension_constraint.dimension")?;
                let account = r.u128("dimension_constraint.account")?;
                let allowed = if r.present("dimension_constraint.allowed")? {
                    Some(read_constraint_codes(
                        &mut r,
                        "dimension_constraint.allowed",
                    )?)
                } else {
                    None
                };
                let forbidden = read_constraint_codes(&mut r, "dimension_constraint.forbidden")?;
                r.finish("dimension constraint")?;
                let Some(dim_id) = dimension::dimension_id(dim) else {
                    return Err(failed(
                        "dimension_history",
                        "dimension constraint names an unregistered dimension",
                    ));
                };
                if !schema.accounts.contains_key(&account) {
                    return Err(failed(
                        "dimension_history",
                        "dimension constraint names an absent account",
                    ));
                }
                let allowed_len = allowed.as_deref().map_or(0, <[String]>::len);
                if allowed_len + forbidden.len() > MAX_CONSTRAINT_VALUES {
                    return Err(failed(
                        "dimension_history",
                        "dimension constraint exceeds its combined value bound",
                    ));
                }
                if allowed.as_deref().is_some_and(|list| {
                    list.iter()
                        .any(|code| forbidden.binary_search(code).is_ok())
                }) {
                    return Err(failed(
                        "dimension_history",
                        "dimension constraint both allows and forbids one value",
                    ));
                }
                // Validate every named value code exists in the authenticated
                // dimension history at the time of this control.
                for value_code in allowed.iter().flatten().chain(&forbidden) {
                    if !history.has_value(dim, value_code) {
                        return Err(failed(
                            "dimension_history",
                            "dimension constraint names an undeclared value",
                        ));
                    }
                }
                if allowed.is_none() && forbidden.is_empty() {
                    constraints.remove(&(account, dim_id));
                } else {
                    constraints.insert((account, dim_id), (allowed, forbidden));
                }
            }
            _ => {}
        }
    }

    let declared_values = history.declared_values(&expected.book_id);
    let mut value_by_vid: BTreeMap<u128, &dimension::DeclaredValue<'_>> = BTreeMap::new();
    for value in &declared_values {
        if value_by_vid.insert(value.value_vid, value).is_some() {
            return Err(failed(
                "dimension_history",
                "duplicate registered dimension value identity",
            ));
        }
    }
    let subledger_controls = schema.native_control_accounts();

    // Verify every monetary entry leg in the selected native prefix (<= fork_at)
    // and collect all non-empty prefix dimensional associations.
    let mut prefix_associations: Vec<PrefixAssociation> = Vec::new();
    for &index in historical_infos.keys() {
        let envelope = &envelopes[index];
        if envelope.class >= 16 {
            continue;
        }
        let (len, payload) = records[index];
        let details = proposal_leg_details(&payload[..len])?;
        for (ordinal, detail) in details.into_iter().enumerate() {
            if detail.dimensions.is_empty() {
                continue;
            }
            let leg_ordinal = u16::try_from(ordinal).map_err(|_| {
                failed(
                    "scenario_dimensions",
                    "prefix leg ordinal exceeds u16 bound",
                )
            })?;
            for &(dim_id, value_vid) in &detail.dimensions {
                if dim_id == LEGAL_ENTITY_DIMENSION {
                    return Err(failed(
                        "scenario_dimensions",
                        "legal-entity dimensions rely on genesis BookSpec, outside the authenticated native journal prefix",
                    ));
                } else if (2..=9).contains(&dim_id) {
                    if !value_by_vid
                        .get(&value_vid)
                        .is_some_and(|declared| declared.dimension_id == dim_id)
                    {
                        return Err(failed(
                            "scenario_dimensions",
                            "a prefix posting leg names a dimension value absent from the authenticated fork history",
                        ));
                    }
                } else if dim_id == PARTY_DIMENSION {
                    if !party_by_value_vid.contains_key(&value_vid) {
                        return Err(failed(
                            "scenario_dimensions",
                            "a prefix posting leg names a party absent from the authenticated fork history",
                        ));
                    }
                } else {
                    return Err(failed(
                        "scenario_dimensions",
                        "a prefix posting leg names an unsupported dimension identifier",
                    ));
                }
            }
            prefix_associations.push((
                envelope.commit_seq,
                envelope.record_digest,
                leg_ordinal,
                detail.dimensions,
            ));
        }
    }
    prefix_associations.sort_by_key(|a| (a.0, a.1, a.2));

    // Verify every selected hypothetical Plan's legs against the exact fork
    // dimension history, effectivity windows, requirements, subledger controls
    // and account value constraints, and collect exact dimensional coordinates.
    let mut plan_associations: Vec<PlanAssociation> = Vec::new();
    let mut plan_dimensions: Vec<VerifiedScenarioPlanLegDimensions> = Vec::new();
    for assumption in assumed {
        if assumption.legs.len() != assumption.leg_dimensions.len() {
            return Err(failed(
                "scenario_dimensions",
                "assumed entry monetary legs and dimension sets disagree in count",
            ));
        }
        for (ordinal, (leg, leg_dims)) in assumption
            .legs
            .iter()
            .zip(&assumption.leg_dimensions)
            .enumerate()
        {
            let leg_ordinal = u16::try_from(ordinal).map_err(|_| {
                failed(
                    "scenario_dimensions",
                    "assumed leg ordinal exceeds u16 bound",
                )
            })?;
            let account = schema.accounts.get(&leg.account).ok_or_else(|| {
                failed(
                    "scenario_accounts",
                    "assumed posting account is absent from the authenticated fork chart",
                )
            })?;
            let mut tags = Vec::with_capacity(leg_dims.len());
            for &(dim_id, value_vid) in leg_dims {
                if dim_id == LEGAL_ENTITY_DIMENSION {
                    return Err(failed(
                        "scenario_dimensions",
                        "legal-entity dimensions rely on genesis BookSpec, outside the authenticated native journal prefix",
                    ));
                } else if (2..=9).contains(&dim_id) {
                    let Some(declared) = value_by_vid
                        .get(&value_vid)
                        .filter(|declared| declared.dimension_id == dim_id)
                    else {
                        return Err(failed(
                            "scenario_dimensions",
                            "assumed leg names a dimension value absent from or mismatched in the authenticated fork history",
                        ));
                    };
                    let effective = declared
                        .valid_from
                        .is_none_or(|from| assumption.day >= from)
                        && declared.valid_to.is_none_or(|to| assumption.day < to);
                    if !effective {
                        return Err(failed(
                            "scenario_dimensions",
                            "assumed leg names a dimension value outside its effective window at the fork",
                        ));
                    }
                    if let Some((allowed, forbidden)) = constraints.get(&(leg.account, dim_id)) {
                        let permitted = allowed.as_ref().is_none_or(|list| {
                            list.binary_search_by(|code| code.as_str().cmp(declared.code))
                                .is_ok()
                        }) && forbidden
                            .binary_search_by(|code| code.as_str().cmp(declared.code))
                            .is_err();
                        if !permitted {
                            return Err(failed(
                                "scenario_dimensions",
                                "assumed leg violates an active account dimension constraint at the fork",
                            ));
                        }
                    }
                    let dim_code = dimension::dimension_code(dim_id).ok_or_else(|| {
                        failed("scenario_dimensions", "unknown registered dimension")
                    })?;
                    tags.push(VerifiedScenarioDimensionTag {
                        dimension_id: dim_id,
                        dimension_code: dim_code.to_string(),
                        value_vid,
                        value_code: declared.code.to_string(),
                    });
                } else if dim_id == PARTY_DIMENSION {
                    let Some(party_code) = party_by_value_vid.get(&value_vid) else {
                        return Err(failed(
                            "scenario_dimensions",
                            "assumed leg names a party absent from the authenticated fork history",
                        ));
                    };
                    tags.push(VerifiedScenarioDimensionTag {
                        dimension_id: PARTY_DIMENSION,
                        dimension_code: "party".to_string(),
                        value_vid,
                        value_code: party_code.clone(),
                    });
                } else {
                    return Err(failed(
                        "scenario_dimensions",
                        "assumed leg names an unsupported dimension identifier",
                    ));
                }
            }
            for &(req_account, req_dim) in &requirements {
                if req_account == leg.account && !leg_dims.iter().any(|(id, _)| *id == req_dim) {
                    return Err(failed(
                        "scenario_dimensions",
                        "assumed leg omits a dimension required on its account at the fork",
                    ));
                }
            }
            if subledger_controls.contains(&leg.account)
                && !leg_dims.iter().any(|(id, _)| *id == PARTY_DIMENSION)
            {
                return Err(failed(
                    "scenario_dimensions",
                    "assumed leg on a native subledger control account omits its party dimension at the fork",
                ));
            }
            if !leg_dims.is_empty() {
                plan_associations.push((assumption.plan_record, leg_ordinal, leg_dims.clone()));
                plan_dimensions.push(VerifiedScenarioPlanLegDimensions {
                    plan_record: assumption.plan_record,
                    leg_ordinal,
                    account: leg.account,
                    account_code: account.code.clone(),
                    dimensions: tags,
                });
            }
        }
    }

    // Independently encode the canonical fa:scenario-dimension-history:v1
    // closure and require byte-for-byte equality with the delivered section.
    let mut w = Writer::default();
    w.fixed(SCENARIO_DIMENSION_HISTORY_FORMAT)
        .fixed(&expected.book_id)
        .u64(expected.fork_at)
        .count(declared_values.len());
    for value in &declared_values {
        w.u32(value.dimension_id)
            .bytes(value.dimension.as_bytes())
            .bytes(value.code.as_bytes())
            .bytes(value.name.as_bytes())
            .u128(value.value_vid);
        match value.parent {
            Some(parent) => {
                w.u8(1).bytes(parent.as_bytes());
            }
            None => {
                w.u8(0);
            }
        }
        match value.valid_from {
            Some(day) => {
                w.u8(1).i32(day);
            }
            None => {
                w.u8(0);
            }
        }
        match value.valid_to {
            Some(day) => {
                w.u8(1).i32(day);
            }
            None => {
                w.u8(0);
            }
        }
    }
    w.count(requirements.len());
    for &(account, dim_id) in &requirements {
        w.u128(account).u32(dim_id);
    }
    w.count(constraints.len());
    for (&(account, dim_id), (allowed, forbidden)) in &constraints {
        w.u128(account).u32(dim_id);
        match allowed {
            Some(list) => {
                w.u8(1).count(list.len());
                for code in list {
                    w.bytes(code.as_bytes());
                }
            }
            None => {
                w.u8(0);
            }
        }
        w.count(forbidden.len());
        for code in forbidden {
            w.bytes(code.as_bytes());
        }
    }
    w.count(parties.len());
    for (code, &(party_vid, value_vid)) in &parties {
        w.bytes(code.as_bytes()).u128(party_vid).u128(value_vid);
    }
    w.count(subledger_controls.len());
    for &account in subledger_controls {
        w.u128(account);
    }
    w.count(prefix_associations.len());
    for (commit_seq, entry_digest, leg_ordinal, dims) in &prefix_associations {
        w.u64(*commit_seq)
            .fixed(entry_digest)
            .u16(*leg_ordinal)
            .count(dims.len());
        for &(dim_id, value_vid) in dims {
            w.u32(dim_id).u128(value_vid);
        }
    }
    w.count(plan_associations.len());
    for (plan_record, leg_ordinal, dims) in &plan_associations {
        w.u128(*plan_record).u16(*leg_ordinal).count(dims.len());
        for &(dim_id, value_vid) in dims {
            w.u32(dim_id).u128(value_vid);
        }
    }
    if delivered != w.buf.as_slice() {
        return Err(failed(
            "scenario_dimension_history",
            "delivered dimension history differs from the authenticated fork definitions and prefix/plan associations",
        ));
    }
    Ok(VerifiedDimensionHistory {
        digest: hash_parts(SCENARIO_DIMENSION_HISTORY_FORMAT, &[delivered]),
        checked_values: declared_values.len() + parties.len(),
        checked_prefix_associations: prefix_associations.len(),
        plan_dimensions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{KIND_ENTRY, Leg};

    const BOOK: [u8; 16] = [0x42; 16];
    const PRINCIPAL: u128 = 7;

    fn account_id(code: &str) -> u128 {
        crate::ads::account_vid(&BOOK, code)
    }

    fn schema_entry_info<'a>(identity: u128, kind: u16, body: &'a [u8]) -> metadata::EntryInfo<'a> {
        metadata::EntryInfo {
            schema: Some((kind, body)),
            time_tick: None,
            period: None,
            document_date: None,
            resolution: None,
            supersession: Vec::new(),
            supersession_reasons: Vec::new(),
            rule_version_oid: None,
            fx_revaluation_basis: None,
            fx_settlement_basis: None,
            fx_settlement_terms: None,
            fx_carrying_transfer: None,
            intercompany_pairs: None,
            year_end_close_basis: None,
            obligation_maturity: None,
            valuation_terms: None,
            case_member: None,
            prior_period_adjustment: None,
            external_subledger: None,
            external_evidence_policy: None,
            evidence: Vec::new(),
            principal: PRINCIPAL,
            origin: 3,
            identity,
            legacy_identity: None,
        }
    }

    fn posting_entry_info(identity: u128) -> metadata::EntryInfo<'static> {
        metadata::EntryInfo {
            schema: None,
            time_tick: None,
            period: None,
            document_date: None,
            resolution: None,
            supersession: Vec::new(),
            supersession_reasons: Vec::new(),
            rule_version_oid: None,
            fx_revaluation_basis: None,
            fx_settlement_basis: None,
            fx_settlement_terms: None,
            fx_carrying_transfer: None,
            intercompany_pairs: None,
            year_end_close_basis: None,
            obligation_maturity: None,
            valuation_terms: None,
            case_member: None,
            prior_period_adjustment: None,
            external_subledger: None,
            external_evidence_policy: None,
            evidence: Vec::new(),
            principal: PRINCIPAL,
            origin: 0,
            identity,
            legacy_identity: None,
        }
    }

    fn control_envelope(seq: u64, digest_byte: u8) -> LeafEnvelope {
        LeafEnvelope {
            kind: KIND_ENTRY,
            book_id: BOOK,
            branch_id: [0; 16],
            commit_seq: seq,
            within_commit_ordinal: 0,
            record_digest: [digest_byte; 32],
            class: 17,
            effective_day: None,
            account_vids: Vec::new(),
            unit_ids: Vec::new(),
        }
    }

    fn posting_proposal(
        day: i32,
        debit_dims: &[(u32, u128)],
        credit_dims: &[(u32, u128)],
    ) -> Vec<u8> {
        let mut w = Writer::default();
        w.u16(1)
            .u16(0)
            .fixed(&BOOK)
            .fixed(&[0; 16])
            .u16(1)
            .i32(day)
            .u8(0);
        // Empty erasable description
        w.fixed(&[0; 32]).u8(0).fixed(&[0; 24]).bytes(&[]);
        w.u8(0).count(2);
        for (code, side, dims) in [("1000", 0u8, debit_dims), ("4000", 1u8, credit_dims)] {
            w.u8(side)
                .u128(account_id(code))
                .u32(1)
                .i128(100)
                .u8(0)
                .count(dims.len());
            for &(id, vid) in dims {
                w.u32(id).u128(vid);
            }
            w.u8(0).count(0);
        }
        w.buf
    }

    fn dim_value_body(
        dimension: &str,
        code: &str,
        parent: Option<&str>,
        from: Option<i32>,
        to: Option<i32>,
    ) -> Vec<u8> {
        let mut w = Writer::default();
        w.fixed(b"fa:dimension-value:v1")
            .bytes(dimension.as_bytes())
            .bytes(code.as_bytes())
            .bytes(code.as_bytes());
        match parent {
            Some(p) => {
                w.u8(1).bytes(p.as_bytes());
            }
            None => {
                w.u8(0);
            }
        }
        for day in [from, to] {
            match day {
                Some(d) => {
                    w.u8(1).i32(d);
                }
                None => {
                    w.u8(0);
                }
            }
        }
        w.buf
    }

    fn dim_close_body(dimension: &str, code: &str, closed_on: i32) -> Vec<u8> {
        let mut w = Writer::default();
        w.fixed(b"fa:dimension-close:v1")
            .bytes(dimension.as_bytes())
            .bytes(code.as_bytes())
            .i32(closed_on);
        w.buf
    }

    fn dim_req_body(dimension: &str, account: u128, required: bool) -> Vec<u8> {
        let mut w = Writer::default();
        w.fixed(REQUIREMENT_FORMAT)
            .bytes(dimension.as_bytes())
            .u128(account)
            .u8(u8::from(required));
        w.buf
    }

    fn dim_constraint_body(
        dimension: &str,
        account: u128,
        allowed: Option<&[&str]>,
        forbidden: &[&str],
    ) -> Vec<u8> {
        let mut w = Writer::default();
        w.fixed(CONSTRAINT_FORMAT)
            .bytes(dimension.as_bytes())
            .u128(account);
        match allowed {
            Some(list) => {
                w.u8(1).count(list.len());
                for code in list {
                    w.bytes(code.as_bytes());
                }
            }
            None => {
                w.u8(0);
            }
        }
        w.count(forbidden.len());
        for code in forbidden {
            w.bytes(code.as_bytes());
        }
        w.buf
    }

    fn party_body(code: &str) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(code.as_bytes()).u8(1);
        // Sealed party name
        w.fixed(&[0; 32]).u8(0).fixed(&[0; 24]).bytes(&[]);
        w.count(0).count(0);
        w.buf
    }

    fn chart_schema(with_subledger: bool) -> metadata::Schema {
        let mut schema = metadata::Schema::default();
        let mut chart = Writer::default();
        chart.count(2);
        for (code, kind, normal) in [("1000", 1u8, 0u8), ("4000", 4u8, 1u8)] {
            chart
                .bytes(code.as_bytes())
                .bytes(code.as_bytes())
                .u8(kind)
                .u8(normal)
                .u8(1)
                .fixed(&(-1_i64).to_le_bytes())
                .u8(0);
        }
        schema.apply(1, &chart.buf, &BOOK, 1).unwrap();
        if with_subledger {
            let mut sub = Writer::default();
            sub.fixed(b"fa:native-subledger:v1")
                .bytes(b"AR")
                .bytes(b"Accounts Receivable")
                .u8(1)
                .u128(account_id("1000"));
            schema.apply(15, &sub.buf, &BOOK, 2).unwrap();
        }
        schema
    }

    fn expected_question() -> ScenarioExpectation {
        ScenarioExpectation {
            method: super::super::NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD.into(),
            book_id: BOOK,
            name: "unit-dim".into(),
            fork_at: 10,
            from: Some(10),
            periods: vec!["P1".into()],
            activity: false,
            assumptions: Vec::new(),
            intents: 1,
            intents_digest: [0; 32],
            periods_opened: false,
        }
    }

    fn assumed_plan(
        day: i32,
        debit_dims: Vec<(u32, u128)>,
        credit_dims: Vec<(u32, u128)>,
    ) -> AssumedEntry<'static> {
        AssumedEntry {
            plan_record: 99,
            proposal: &[],
            info: posting_entry_info(999),
            day,
            period: "FY2026-P01".into(),
            legs: vec![
                Leg {
                    debit: true,
                    account: account_id("1000"),
                    unit: 1,
                    mantissa: 100,
                },
                Leg {
                    debit: false,
                    account: account_id("4000"),
                    unit: 1,
                    mantissa: 100,
                },
            ],
            leg_dimensions: vec![debit_dims, credit_dims],
            key: b"plan-key",
        }
    }

    #[test]
    fn scenario_constraints_require_values_declared_earlier_in_the_same_dimension() {
        let ops = dim_value_body("cost_center", "OPS", None, None, None);
        let eng = dim_value_body("department", "ENG", None, None, None);
        let late = dim_value_body("cost_center", "LATE", None, None, None);
        let envelopes: Vec<_> = (2_u8..=5)
            .map(|seq| control_envelope(u64::from(seq), seq))
            .collect();
        let records: Vec<(usize, &[u8])> = vec![(0, &[]); envelopes.len()];
        let schema = chart_schema(false);
        let expected = expected_question();
        for code in ["ENG", "LATE"] {
            let constraint =
                dim_constraint_body("cost_center", account_id("4000"), Some(&[code]), &[]);
            let infos = BTreeMap::from([
                (0, schema_entry_info(1, 17, &ops)),
                (1, schema_entry_info(2, 17, &eng)),
                (2, schema_entry_info(3, 25, &constraint)),
                (3, schema_entry_info(4, 17, &late)),
            ]);
            let error = verify(
                &expected,
                &envelopes,
                &records,
                &schema,
                &infos,
                &[],
                SCENARIO_DIMENSION_HISTORY_FORMAT,
            )
            .err()
            .expect("the constraint may only use values it can resolve at its own record");
            assert_eq!(error.predicate, "dimension_history");
            assert_eq!(
                error.detail,
                "dimension constraint names an undeclared value"
            );
        }
    }

    #[test]
    fn rejects_closed_undeclared_mismatched_constrained_and_missing_required_plan_dimensions() {
        let ops = dimension::value_vid(&BOOK, "cost_center", "OPS");
        let closed = dimension::value_vid(&BOOK, "cost_center", "OLD");
        let forbidden = dimension::value_vid(&BOOK, "cost_center", "BAN");
        let dept = dimension::value_vid(&BOOK, "department", "ENG");
        let acme = dimension::value_vid(&BOOK, "party", "ACME");

        let b_ops = dim_value_body("cost_center", "OPS", None, Some(1), None);
        let b_old = dim_value_body("cost_center", "OLD", None, Some(1), None);
        let b_ban = dim_value_body("cost_center", "BAN", None, Some(1), None);
        let b_dept = dim_value_body("department", "ENG", None, None, None);
        let b_close = dim_close_body("cost_center", "OLD", 20);
        let b_req = dim_req_body("cost_center", account_id("4000"), true);
        let b_con = dim_constraint_body(
            "cost_center",
            account_id("4000"),
            Some(&["OLD", "OPS"]),
            &["BAN"],
        );
        let b_party = party_body("ACME");

        let envelopes = vec![
            control_envelope(3, 3),
            control_envelope(4, 4),
            control_envelope(5, 5),
            control_envelope(6, 6),
            control_envelope(7, 7),
            control_envelope(8, 8),
            control_envelope(9, 9),
            control_envelope(10, 10),
        ];
        let records: Vec<(usize, &[u8])> = vec![
            (0, &[]),
            (0, &[]),
            (0, &[]),
            (0, &[]),
            (0, &[]),
            (0, &[]),
            (0, &[]),
            (0, &[]),
        ];
        let mut infos = BTreeMap::new();
        infos.insert(0, schema_entry_info(1, 17, &b_ops));
        infos.insert(1, schema_entry_info(2, 17, &b_old));
        infos.insert(2, schema_entry_info(3, 17, &b_ban));
        infos.insert(3, schema_entry_info(4, 17, &b_dept));
        infos.insert(4, schema_entry_info(5, 19, &b_close));
        infos.insert(5, schema_entry_info(6, 18, &b_req));
        infos.insert(6, schema_entry_info(7, 25, &b_con));
        infos.insert(7, schema_entry_info(8, 5, &b_party));

        let schema = chart_schema(true);
        let expected = expected_question();
        // Dummy valid-prefix header so we exercise dimension law checks before
        // final byte-for-byte history comparison.
        let stub = SCENARIO_DIMENSION_HISTORY_FORMAT;

        let cases: &[(&str, AssumedEntry<'static>)] = &[
            // 1. Closed value at assumption.day == closed_on (half-open [1, 20))
            (
                "closed_value",
                assumed_plan(20, vec![(12, acme)], vec![(2, closed)]),
            ),
            // 2. Undeclared / post-fork value VID
            (
                "undeclared_value",
                assumed_plan(
                    15,
                    vec![(12, acme)],
                    vec![(2, dimension::value_vid(&BOOK, "cost_center", "POST"))],
                ),
            ),
            // 3. Mismatched dimension kind (department VID tagged under cost_center 2)
            (
                "wrong_kind",
                assumed_plan(15, vec![(12, acme)], vec![(2, dept)]),
            ),
            // 4. Missing kind=18 required dimension on 4000
            (
                "missing_requirement",
                assumed_plan(15, vec![(12, acme)], vec![]),
            ),
            // 5. Violated kind=25 account constraint on 4000
            (
                "violated_constraint",
                assumed_plan(15, vec![(12, acme)], vec![(2, forbidden)]),
            ),
            // 6. Missing kind=15 native subledger party on 1000
            (
                "missing_subledger_party",
                assumed_plan(15, vec![], vec![(2, ops)]),
            ),
            // 7. Undeclared party VID
            (
                "undeclared_party",
                assumed_plan(
                    15,
                    vec![(12, dimension::value_vid(&BOOK, "party", "GHOST"))],
                    vec![(2, ops)],
                ),
            ),
            // 8. Legal-entity dimension (1) is outside journal-only native prefix
            (
                "legal_entity_unsupported",
                assumed_plan(
                    15,
                    vec![
                        (1, dimension::value_vid(&BOOK, "legal_entity", "US")),
                        (12, acme),
                    ],
                    vec![(2, ops)],
                ),
            ),
        ];
        for (label, plan) in cases {
            let err = verify(
                &expected,
                &envelopes,
                &records,
                &schema,
                &infos,
                std::slice::from_ref(plan),
                stub,
            )
            .err()
            .unwrap_or_else(|| panic!("{label} must fail"));
            assert_eq!(err.predicate, "scenario_dimensions", "{label}: {err}");
        }

        // 9. Valid Plan passes all dimension laws and reaches exact byte-for-byte
        //    history check, where stub fails with scenario_dimension_history.
        let valid = assumed_plan(15, vec![(12, acme)], vec![(2, ops)]);
        let err = verify(
            &expected,
            &envelopes,
            &records,
            &schema,
            &infos,
            std::slice::from_ref(&valid),
            stub,
        )
        .err()
        .unwrap();
        assert_eq!(err.predicate, "scenario_dimension_history");

        // 10. Undeclared dimension on a prefix posting leg is also refused.
        let bad_prefix = posting_proposal(
            5,
            &[(2, dimension::value_vid(&BOOK, "cost_center", "MISSING"))],
            &[],
        );
        let mut p_envelopes = envelopes.clone();
        p_envelopes.push(LeafEnvelope {
            kind: KIND_ENTRY,
            book_id: BOOK,
            branch_id: [0; 16],
            commit_seq: 10,
            within_commit_ordinal: 1,
            record_digest: [0xaa; 32],
            class: 1,
            effective_day: Some(5),
            account_vids: vec![account_id("1000"), account_id("4000")],
            unit_ids: vec![1],
        });
        let mut p_records = records.clone();
        p_records.push((bad_prefix.len(), &bad_prefix));
        let mut p_infos = infos;
        p_infos.insert(8, posting_entry_info(888));
        let err = verify(
            &expected,
            &p_envelopes,
            &p_records,
            &schema,
            &p_infos,
            std::slice::from_ref(&valid),
            stub,
        )
        .err()
        .unwrap();
        assert_eq!(err.predicate, "scenario_dimensions");
    }
}
