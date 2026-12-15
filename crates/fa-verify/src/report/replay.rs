//! Historical frontier reconstruction and independent trial-balance replay.

use std::collections::{BTreeMap, BTreeSet};

use crate::codec::{Reader, Writer};
use crate::envelope::{KIND_ENTRY, MAX_RECORD_BYTES};
use crate::tree::{leaf_hash, root_of};

use super::certificate::{
    Certificate, DIMENSION_OUTPUT_FORMAT, MAX_ROWS, OUTPUT_FORMAT, strings, text,
};
use super::{ReportError, ReportRow, VerifiedDimensionSelection, dimension, failed, metadata};

pub(super) struct HistoricalInputs<'a> {
    pub(super) visible_migrations: BTreeSet<u64>,
    pub(super) migration_activations: BTreeMap<u64, u64>,
    pub(super) migration_activation_sources: BTreeMap<u64, usize>,
    pub(super) schema: metadata::Schema,
    pub(super) dimension_history: dimension::History,
    pub(super) infos: BTreeMap<usize, metadata::EntryInfo<'a>>,
    pub(super) by_digest: BTreeMap<[u8; 32], usize>,
    pub(super) resolved: BTreeSet<usize>,
    pub(super) releases: BTreeMap<usize, u64>,
}

/// Reconstruct one source at its exact historical frontier. A comparison must
/// call this for each side: later chart controls, finalized migrations and
/// pending resolutions cannot change the earlier source's meaning.
pub(super) fn historical_inputs<'a>(
    cert: &Certificate<'_>,
    envelopes: &[crate::envelope::LeafEnvelope],
    records: &[(usize, &'a [u8])],
    bodies: &[(u64, &[u8])],
) -> Result<HistoricalInputs<'a>, ReportError> {
    let mut hashes = Vec::new();
    let mut last_seq = None;
    let mut ordinal = 0u32;
    for e in envelopes
        .iter()
        .filter(|e| e.kind == KIND_ENTRY && e.commit_seq <= cert.known_at)
    {
        if last_seq != Some(e.commit_seq) {
            ordinal = 0;
            last_seq = Some(e.commit_seq);
        }
        let mut historical = e.clone();
        historical.within_commit_ordinal = ordinal;
        ordinal = ordinal
            .checked_add(1)
            .ok_or_else(|| failed("historical_prefix", "entry ordinal overflow"))?;
        hashes.push(leaf_hash(&historical.encode()));
    }
    if hashes.len() as u64 != cert.leaves || root_of(&hashes) != cert.journal_root {
        return Err(failed(
            "historical_prefix",
            "the authenticated entries at known-at do not reproduce the certificate's journal root",
        ));
    }
    let crate::migration_balance::ReportVisibility {
        visible: visible_migrations,
        activations: migration_activations,
        activation_sources: migration_activation_sources,
        source_bound,
    } = crate::migration_balance::report_visibility_with_sources(
        envelopes,
        records,
        bodies,
        cert.known_at,
    )
    .map_err(|e| failed("migration_visibility", e.to_string()))?;
    if cert.source_storage != source_bound {
        return Err(failed(
            "certificate_closure",
            "native source storage attestations must match BindSource presence at the certified frontier",
        ));
    }
    let mut schema = metadata::Schema::default();
    let mut dimension_history = dimension::History::default();
    let mut infos = BTreeMap::new();
    let mut by_digest = BTreeMap::new();
    for (index, (envelope, (len, payload))) in envelopes.iter().zip(records).enumerate() {
        if envelope.kind != KIND_ENTRY || envelope.commit_seq > cert.known_at {
            continue;
        }
        let info = metadata::entry_info(&payload[..*len], envelope)?;
        if let Some((kind, body)) = info.schema {
            schema.apply(kind, body, &cert.book, envelope.commit_seq)?;
            if cert.dimension.is_some() {
                dimension_history.apply(kind, body, &cert.book)?;
            }
        }
        if by_digest.insert(envelope.record_digest, index).is_some() {
            return Err(failed(
                "entry_identity",
                "duplicate entry digest in the prefix",
            ));
        }
        infos.insert(index, info);
    }
    if let Some(grade) = &cert.downgraded {
        let authenticated = infos.values().any(|info| {
            info.external_evidence_policy
                == Some((
                    grade.policy_control,
                    grade.policy_digest,
                    grade.accepted_by,
                    1,
                ))
        });
        if !authenticated {
            return Err(failed(
                "completeness_grade",
                "downgraded certificate names an external evidence policy not authenticated in the journal prefix",
            ));
        }
    }
    let mut resolved = BTreeSet::new();
    let mut releases = BTreeMap::new();
    for (index, info) in &infos {
        let e = &envelopes[*index];
        if e.class != 3 {
            continue;
        }
        let target = info
            .resolution
            .ok_or_else(|| failed("pending_resolution", "resolution lacks a pending target"))?;
        let target_index = *by_digest
            .get(&target.1)
            .ok_or_else(|| failed("pending_resolution", "pending target is missing"))?;
        let original = &envelopes[target_index];
        if original.class != 2
            // An atomic batch can publish its Pending and Resolution together.
            // Prefix ordinals order identities, not member execution. The
            // authenticated target digest, derived VId and single resolution
            // establish the snapshot's lifecycle without trusting that order.
            || original.commit_seq > e.commit_seq
            || !infos[&target_index].matches_identity(target.0)
            || !resolved.insert(target_index)
        {
            return Err(failed(
                "pending_resolution",
                "invalid or duplicate pending resolution",
            ));
        }
        releases.insert(target_index, e.commit_seq);
    }
    Ok(HistoricalInputs {
        visible_migrations,
        migration_activations,
        migration_activation_sources,
        schema,
        dimension_history,
        infos,
        by_digest,
        resolved,
        releases,
    })
}

pub(super) struct TrialBalanceReplay {
    pub(super) effective_through: Option<i32>,
    pub(super) activity: bool,
    pub(super) periods: Vec<String>,
    pub(super) rows: Vec<ReportRow>,
    pub(super) output: Vec<u8>,
}

/// The native standalone and reconciliation control reports share the same
/// independent fold and exact output comparison.
#[allow(clippy::too_many_arguments)]
pub(super) fn replay_trial_balance(
    cert: &Certificate<'_>,
    schema: &metadata::Schema,
    dimension: Option<&VerifiedDimensionSelection>,
    dimension_history: &dimension::History,
    envelopes: &[crate::envelope::LeafEnvelope],
    records: &[(usize, &[u8])],
    legs: &[Vec<crate::envelope::Leg>],
    infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
    resolved: &BTreeSet<usize>,
    visible_migrations: &BTreeSet<u64>,
) -> Result<TrialBalanceReplay, ReportError> {
    if cert.functional {
        return Err(failed(
            "supported_report",
            "native compositions cannot reinterpret functional sources",
        ));
    }
    let (periods, through, activity) = schema.selection(&cert.selection)?;
    let dimension_filter = dimension
        .as_ref()
        .map(|selection| dimension::LegFilter::new(&cert.book, selection, dimension_history))
        .transpose()?;
    let mut sums: BTreeMap<(u128, u32), [i128; 4]> = BTreeMap::new();
    for (index, info) in infos {
        let e = &envelopes[*index];
        if legs[*index].is_empty()
            || (e.class == 2 && resolved.contains(index))
            || (e.class == 12 && !visible_migrations.contains(&(*index as u64)))
        {
            continue;
        }
        let effective = e
            .effective_day
            .ok_or_else(|| failed("report_selector", "monetary entry has no effective date"))?;
        let selected = match through {
            Some(cutoff) => effective <= cutoff,
            None => periods
                .binary_search(&schema.entry_period(info, effective)?)
                .is_ok(),
        };
        if !selected {
            continue;
        }
        let selected_legs = dimension_filter
            .as_ref()
            .map(|filter| dimension::selected_legs(&records[*index].1[..records[*index].0], filter))
            .transpose()?;
        if selected_legs
            .as_ref()
            .is_some_and(|mask| mask.len() != legs[*index].len())
        {
            return Err(failed(
                "dimension_tags",
                "dimension and monetary leg counts disagree",
            ));
        }
        for (leg_index, leg) in legs[*index].iter().enumerate() {
            if selected_legs.as_ref().is_some_and(|mask| !mask[leg_index]) {
                continue;
            }
            if leg.mantissa < 0 {
                return Err(failed("exact_arithmetic", "a leg has a negative mantissa"));
            }
            let columns = sums.entry((leg.account, leg.unit)).or_insert([0; 4]);
            let column = usize::from(!leg.debit) + if e.class == 2 { 2 } else { 0 };
            columns[column] = columns[column]
                .checked_add(leg.mantissa)
                .ok_or_else(|| failed("exact_arithmetic", "trial balance column overflow"))?;
        }
    }
    let mut rows = Vec::with_capacity(sums.len());
    let mut totals: BTreeMap<u32, [i128; 4]> = BTreeMap::new();
    for ((account, unit), values) in sums {
        let a = schema.accounts.get(&account).ok_or_else(|| {
            failed(
                "account_metadata",
                format!("account {account:032x} has no authenticated chart declaration"),
            )
        })?;
        if a.account_type <= 5 {
            let t = totals.entry(unit).or_insert([0; 4]);
            for i in 0..4 {
                t[i] = t[i]
                    .checked_add(values[i])
                    .ok_or_else(|| failed("exact_arithmetic", "unit total overflow"))?;
            }
        }
        rows.push(ReportRow {
            account,
            code: a.code.clone(),
            name: a.name.clone(),
            account_type: a.account_type,
            unit,
            debits: values[0],
            credits: values[1],
            debits_pending: values[2],
            credits_pending: values[3],
        });
    }
    rows.sort_by(|a, b| a.code.cmp(&b.code).then(a.unit.cmp(&b.unit)));
    // A dimension view selects individual legs. Its counterpart can be
    // untagged or belong to another value, so its own totals need not balance.
    if dimension.is_none() && totals.values().any(|t| t[0] != t[1] || t[2] != t[3]) {
        return Err(failed(
            "monetary_footing",
            "posted or pending monetary totals do not balance",
        ));
    }
    let trial_balance = output(&periods, cert.known_at, through, activity, &rows, &totals);
    let output = match &dimension {
        None => trial_balance,
        Some(filter) => {
            let mut w = Writer::default();
            w.fixed(DIMENSION_OUTPUT_FORMAT)
                .bytes(filter.dimension.as_bytes())
                .bytes(filter.value.as_bytes())
                .count(filter.values.len());
            for value in &filter.values {
                w.bytes(value.as_bytes());
            }
            w.bytes(&trial_balance);
            w.buf
        }
    };
    if output != cert.output {
        return Err(failed(
            "report_recomputation",
            if dimension.is_some() {
                "dimension filter, authenticated descendants, tagged balances or canonical bytes differ from independent replay".to_string()
            } else {
                mismatch(&rows, cert.output)?
            },
        ));
    }
    Ok(TrialBalanceReplay {
        effective_through: through,
        activity,
        periods,
        rows,
        output,
    })
}

pub(super) fn output(
    periods: &[String],
    known_at: u64,
    through: Option<i32>,
    activity: bool,
    rows: &[ReportRow],
    totals: &BTreeMap<u32, [i128; 4]>,
) -> Vec<u8> {
    let mut w = Writer::default();
    w.fixed(OUTPUT_FORMAT).count(periods.len());
    for p in periods {
        w.bytes(p.as_bytes());
    }
    w.u64(known_at).u8(u8::from(through.is_some()));
    if let Some(day) = through {
        w.i32(day);
    }
    w.u8(u8::from(activity)).count(rows.len());
    for row in rows {
        w.u128(row.account)
            .bytes(row.code.as_bytes())
            .bytes(row.name.as_bytes())
            .u8(row.account_type)
            .u32(row.unit)
            .i128(row.debits)
            .i128(row.credits)
            .i128(row.debits_pending)
            .i128(row.credits_pending);
    }
    for start in [0, 2] {
        w.count(totals.len());
        for (unit, values) in totals {
            w.u32(*unit).i128(values[start]).i128(values[start + 1]);
        }
    }
    w.buf
}

fn mismatch(rows: &[ReportRow], expected: &[u8]) -> Result<String, ReportError> {
    let mut r = Reader::new(expected);
    if &r.fixed::<19>("output.format")? != OUTPUT_FORMAT {
        return Ok("unknown trial balance output format".into());
    }
    strings(&mut r, "output.periods")?;
    r.u64("output.known_at")?;
    if r.present("output.through")? {
        r.i32("output.through")?;
    }
    r.present("output.activity")?;
    let n = r.count(MAX_ROWS, 16 + 4 + 4 + 1 + 4 + 64, "output.rows")?;
    if n != rows.len() {
        return Ok(format!(
            "expected {} complete rows, certificate contains {n}",
            rows.len()
        ));
    }
    for row in rows {
        let claimed = ReportRow {
            account: r.u128("row.account")?,
            code: text(&mut r, 64, "row.code")?.into(),
            name: text(&mut r, MAX_RECORD_BYTES, "row.name")?.into(),
            account_type: r.u8("row.type")?,
            unit: r.u32("row.unit")?,
            debits: r.i128("row.debits")?,
            credits: r.i128("row.credits")?,
            debits_pending: r.i128("row.debits_pending")?,
            credits_pending: r.i128("row.credits_pending")?,
        };
        if claimed != *row {
            return Ok(format!(
                "account {} unit {} differs: independently computed posted ({}, {}), pending ({}, {}) with authenticated labels",
                row.code,
                row.unit,
                row.debits,
                row.credits,
                row.debits_pending,
                row.credits_pending
            ));
        }
    }
    Ok(
        "report coordinate, unit totals, or canonical bytes differ from the independent fold"
            .into(),
    )
}
