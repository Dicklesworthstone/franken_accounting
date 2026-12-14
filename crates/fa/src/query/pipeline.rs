//! Per-row accounting folds over a certified native source, then an ordinary
//! native row continuation. No GQL predicate or projection is evaluated here.
//! A v2 query certificate retains both native reads and commits to the
//! complete derived parameter transcript. Replay regenerates that transcript
//! from the first read and the historical journal fold, never supplied values.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use fa_model::domain_digest;
use fa_money::{Amount, UnitId};
use fa_query::{LineageNet, OpenAmount};
use fgdb_types::CanonicalDecimal;

use super::*;

mod supersession;

/// One native list parameter is bounded by the pinned foundation to 64 KiB.
/// We refuse a larger source rather than truncate it or execute batches with
/// different grouping, ordering or pagination semantics.
const MAX_PARAMETER_BYTES: usize = 64 * 1024;
const PARAMETER_DOMAIN: &[u8] = b"fa:query-open-amount-parameters:v1";
const LINEAGE_PARAMETER_DOMAIN: &[u8] = b"fa:query-lineage-net-parameters:v1";
const LINEAGE_METADATA_PARAMETER_DOMAIN: &[u8] = b"fa:query-lineage-net-supersession-parameters:v1";

/// Both procedures share native row semantics and replay, but their derived
/// values have distinct commitment domains. Existing open-amount transcripts
/// retain their original bytes and domain.
#[derive(Clone, Copy)]
pub(super) enum Procedure<'a> {
    OpenAmount(&'a OpenAmount),
    LineageNet(&'a LineageNet),
}

impl<'a> Procedure<'a> {
    pub(super) fn of(native: &'a Native) -> Option<Self> {
        native
            .open_amount()
            .map(Self::OpenAmount)
            .or_else(|| native.lineage_net().map(Self::LineageNet))
    }

    fn name(self) -> &'static str {
        match self {
            Self::OpenAmount(_) => "open_amount",
            Self::LineageNet(_) => "lineage_net",
        }
    }

    pub(super) fn statement(self, seq: u64) -> String {
        match self {
            Self::OpenAmount(procedure) => procedure.statement(seq),
            Self::LineageNet(procedure) => procedure.statement(seq),
        }
    }

    fn columns(self) -> &'a [String] {
        match self {
            Self::OpenAmount(procedure) => procedure.columns(),
            Self::LineageNet(procedure) => procedure.columns(),
        }
    }

    fn parameters_digest(self, parameters: &GqlParameters) -> [u8; 32] {
        let domain = match self {
            Self::OpenAmount(_) => PARAMETER_DOMAIN,
            Self::LineageNet(procedure) if procedure.supersessions().is_empty() => {
                LINEAGE_PARAMETER_DOMAIN
            }
            Self::LineageNet(_) => LINEAGE_METADATA_PARAMETER_DOMAIN,
        };
        domain_digest(domain, &[&parameters.canonical_bytes()])
    }
}

/// The first native read and every named, typed value passed to the second.
/// The continuation's own native certificate independently binds these values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Evidence {
    pub source: NativeResultCertificate,
    pub parameters_digest: [u8; 32],
}

fn invalid(why: impl Into<String>) -> Refusal {
    Refusal::new(
        code::QUERY_PROFILE,
        exit::REFUSAL,
        why,
        CITE,
        "narrow the MATCH or its pre-CALL WHERE; per-row procedures accept at most 10,000 source rows and one 64 KiB native parameter",
    )
}

fn amount_refusal(why: impl Into<String>) -> Refusal {
    Refusal::new(
        code::QUERY_AMOUNT_LAW,
        exit::REFUSAL,
        why,
        AMOUNT_CITE,
        "use the historical open-items or aging report for exact mantissas outside the native decimal range",
    )
}

fn parameters(
    book: &BookContext,
    procedure: &OpenAmount,
    rows: Vec<Vec<QueryValue>>,
    items: &[fa_registers::open_items::OpenItem],
) -> Result<GqlParameters, Refusal> {
    let items = items
        .iter()
        .map(|item| (fa_journal::rows::leg_vid(item.entry, item.ordinal), item))
        .collect::<BTreeMap<_, _>>();
    let mut values = Vec::with_capacity(rows.len());
    // A conservative framing charge; the foundation checks exact canonical
    // framing again when admitting the complete immutable list parameter.
    let mut parameter_bytes = 16_usize;
    for row in rows {
        if row.len() != procedure.input_columns() {
            return Err(invalid(
                "the native source returned an unexpected column count",
            ));
        }
        let Some(GraphAggregateValue::Value(GraphValue::Vertex(leg))) = row.first() else {
            return Err(invalid("open_amount's source is not a Leg vertex"));
        };
        let (open, age_days) = match items.get(leg) {
            Some(item) => {
                let unit = book.units.get(UnitId(item.unit_id)).ok_or_else(|| {
                    amount_refusal("the historical open item names an unknown unit")
                })?;
                if unit.scale > 18 {
                    return Err(amount_refusal(format!(
                        "unit {} has scale {}; a native decimal carries at most 18 exact places",
                        unit.code, unit.scale
                    )));
                }
                let amount =
                    CanonicalDecimal::from_scaled_half_even(item.open, u32::from(unit.scale))
                        .map_err(|_| {
                            amount_refusal("the open amount exceeds the exact native decimal range")
                        })?;
                let age = i64::from(procedure.effective_through().0)
                    .checked_sub(i64::from(item.effective_date.0))
                    .filter(|age| *age >= 0)
                    .ok_or_else(|| {
                        invalid("the historical fold returned an item after its effective cutoff")
                    })?;
                (CanonicalScalar::Decimal(amount), CanonicalScalar::Int(age))
            }
            // A raw graph query also sees holds, reversals and staged
            // migrations. They have no live posted open item at this prefix.
            // Preserve the row and its inapplicability, not an invented zero.
            None => (CanonicalScalar::Null, CanonicalScalar::Null),
        };
        let mut fields = Vec::with_capacity(row.len() + 2);
        for (i, value) in row.into_iter().enumerate() {
            let GraphAggregateValue::Value(value) = value else {
                return Err(invalid(
                    "the open_amount source unexpectedly aggregated a carried value",
                ));
            };
            fields.push((format!("c{i}").into_boxed_str(), value));
        }
        fields.push(("open".into(), GraphValue::Scalar(open)));
        fields.push(("age_days".into(), GraphValue::Scalar(age_days)));
        let row = GraphValue::map(fields).ok_or_else(|| invalid("duplicate carried row fields"))?;
        let bytes = row
            .canonical_bytes()
            .map_err(|_| invalid("a carried row exceeds native value bounds"))?;
        parameter_bytes = parameter_bytes
            .checked_add(bytes.len())
            .filter(|bytes| *bytes <= MAX_PARAMETER_BYTES)
            .ok_or_else(|| {
                invalid("the open_amount continuation exceeds its 64 KiB parameter bound")
            })?;
        values.push(row);
    }
    let parameters = GqlParameters::new()
        .with_list(procedure.parameter(), values)
        .map_err(|error| {
            invalid(format!(
                "the native continuation refused its bounded parameter: {error}"
            ))
        })?;
    // Include parameter names, type tags and list/map framing in the bound,
    // not just the sum of the carried values' encodings.
    if parameters.canonical_bytes().len() > MAX_PARAMETER_BYTES {
        return Err(invalid(
            "the open_amount continuation exceeds its 64 KiB parameter bound",
        ));
    }
    Ok(parameters)
}

/// Keep every position's unit and dimension identity beside its exact signed
/// amount. Native decimals cannot represent every admitted i128 mantissa, so
/// lineage money uses the same tagged text as the public amount formatter.
/// The profile permits projecting this vector, never arithmetic over it.
fn net_legs(
    book: &BookContext,
    positions: &[fa_palimpsest::NetPosition],
) -> Result<GraphValue, Refusal> {
    let amount = |unit: UnitId, mantissa: i128| {
        let text = Amount::new(unit, mantissa)
            .try_render(&book.units)
            .map_err(|error| invalid(format!("cannot render a lineage amount: {error}")))?;
        CanonicalScalar::ucs_basic_text(&text)
            .map(GraphValue::Scalar)
            .map_err(|error| invalid(format!("cannot encode a lineage amount: {error}")))
    };
    let mut values = Vec::with_capacity(positions.len());
    let mut bytes = 16_usize;
    for position in positions {
        let dimensions = position
            .dimension_set
            .iter()
            .map(|(dimension, value)| {
                GraphValue::map(vec![
                    (
                        "dimension".into(),
                        GraphValue::Scalar(CanonicalScalar::Int(i64::from(*dimension))),
                    ),
                    ("value".into(), GraphValue::Vertex(*value)),
                ])
                .ok_or_else(|| invalid("duplicate lineage dimension fields"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let value = GraphValue::map(vec![
            ("account".into(), GraphValue::Vertex(position.account_ref)),
            (
                "unit_id".into(),
                GraphValue::Scalar(CanonicalScalar::Int(i64::from(position.unit.0))),
            ),
            ("dimensions".into(), GraphValue::List(dimensions.into())),
            ("debits".into(), amount(position.unit, position.debits)?),
            ("credits".into(), amount(position.unit, position.credits)?),
            ("net".into(), amount(position.unit, position.net_debit)?),
        ])
        .ok_or_else(|| invalid("duplicate lineage position fields"))?;
        bytes = bytes
            .checked_add(
                value
                    .canonical_bytes()
                    .map_err(|_| invalid("a lineage position exceeds native value bounds"))?
                    .len(),
            )
            .filter(|bytes| *bytes <= MAX_PARAMETER_BYTES)
            .ok_or_else(|| invalid("the lineage_net vector exceeds its 64 KiB parameter bound"))?;
        values.push(value);
    }
    Ok(GraphValue::List(values.into()))
}

fn lineage_parameters(
    book: &BookContext,
    procedure: &LineageNet,
    rows: Vec<Vec<QueryValue>>,
    entries: &[(VId, fa_model::Entry, CommitSeq)],
    additional_metadata: &BTreeMap<VId, fa_model::Entry>,
    seq: CommitSeq,
) -> Result<GqlParameters, Refusal> {
    if rows.len() as u64 > MAX_QUERY_ROWS {
        return Err(invalid("lineage_net exceeds its 10,000 source row bound"));
    }
    let metadata_entries = if procedure.supersessions().is_empty() {
        BTreeMap::new()
    } else {
        entries
            .iter()
            .map(|(vid, entry, _)| (*vid, entry))
            .chain(additional_metadata.iter().map(|(vid, entry)| (*vid, entry)))
            .collect::<BTreeMap<_, _>>()
    };
    let mut requested = BTreeSet::new();
    for row in &rows {
        if row.len() != procedure.input_columns() {
            return Err(invalid(
                "the native source returned an unexpected column count",
            ));
        }
        let Some(GraphAggregateValue::Value(GraphValue::Vertex(entry))) = row.first() else {
            return Err(invalid("lineage_net's source is not an Entry vertex"));
        };
        requested.insert(*entry);
    }
    let index = fa_palimpsest::LineageIndex::new(entries, Some(seq));
    // A source may select many entries from the same connected lineage.
    // Fold it once, sharing the result only among requested members; source
    // row multiplicity and native continuation order are left intact.
    let mut components: BTreeMap<VId, Rc<GraphValue>> = BTreeMap::new();
    let mut values = Vec::with_capacity(rows.len());
    let mut parameter_bytes = 16_usize;
    for row in rows {
        let GraphAggregateValue::Value(GraphValue::Vertex(entry)) = &row[0] else {
            return Err(invalid("lineage_net's source is not an Entry vertex"));
        };
        let positions = match components.get(entry) {
            Some(value) => Rc::clone(value),
            None => {
                let report = index.explain(*entry).map_err(|error| {
                    invalid(format!("cannot fold the selected lineage: {error}"))
                })?;
                match report {
                    Some(report) => {
                        let value = Rc::new(net_legs(book, &report.net_positions)?);
                        for member in &report.entries {
                            if requested.contains(&member.vid) {
                                components.insert(member.vid, Rc::clone(&value));
                            }
                        }
                        value
                    }
                    // Raw graph rows retain staged, abandoned and summarized
                    // migration chunks. They are absent from the accounting
                    // entry stream at this prefix: absence is not a zero.
                    None => {
                        let value = Rc::new(GraphValue::Scalar(CanonicalScalar::Null));
                        components.insert(*entry, Rc::clone(&value));
                        value
                    }
                }
            }
        };
        let mut fields = Vec::with_capacity(row.len() + 1 + 2 * procedure.supersessions().len());
        for metadata in procedure.supersessions() {
            fields.extend(supersession::fields(metadata, &row, &metadata_entries)?);
        }
        for (i, value) in row.into_iter().enumerate() {
            let GraphAggregateValue::Value(value) = value else {
                return Err(invalid(
                    "the lineage_net source unexpectedly aggregated a carried value",
                ));
            };
            fields.push((format!("c{i}").into_boxed_str(), value));
        }
        fields.push(("net_legs".into(), positions.as_ref().clone()));
        let value =
            GraphValue::map(fields).ok_or_else(|| invalid("duplicate carried row fields"))?;
        parameter_bytes = parameter_bytes
            .checked_add(
                value
                    .canonical_bytes()
                    .map_err(|_| invalid("a carried row exceeds native value bounds"))?
                    .len(),
            )
            .filter(|bytes| *bytes <= MAX_PARAMETER_BYTES)
            .ok_or_else(|| {
                invalid("the lineage_net continuation exceeds its 64 KiB parameter bound")
            })?;
        values.push(value);
    }
    let parameters = GqlParameters::new()
        .with_list(procedure.parameter(), values)
        .map_err(|error| {
            invalid(format!(
                "the native continuation refused its bounded parameter: {error}"
            ))
        })?;
    if parameters.canonical_bytes().len() > MAX_PARAMETER_BYTES {
        return Err(invalid(
            "the lineage_net continuation exceeds its 64 KiB parameter bound",
        ));
    }
    Ok(parameters)
}

fn derive_parameters<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    procedure: Procedure<'_>,
    rows: Vec<Vec<QueryValue>>,
    seq: CommitSeq,
) -> Result<Result<GqlParameters, Refusal>, BookError> {
    match procedure {
        Procedure::OpenAmount(procedure) => {
            let snapshot = fa_registers::open_items::history::open_items_as_of(
                db,
                book,
                None,
                procedure.effective_through(),
                Some(seq),
            )?;
            Ok(parameters(book, procedure, rows, &snapshot.items))
        }
        Procedure::LineageNet(procedure) => {
            crate::certificate::context_at(db, book, seq)?;
            let entries = fa_registers::entries_at(db, book, seq)?;
            let additional_metadata =
                supersession::authenticate_endpoints(db, book, procedure, &rows, &entries, seq)?;
            Ok(lineage_parameters(
                book,
                procedure,
                rows,
                &entries,
                &additional_metadata,
                seq,
            ))
        }
    }
}

pub(super) fn execute<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    native: &Native,
    procedure: Procedure<'_>,
    seq: CommitSeq,
) -> Result<Result<ExecutedQuery, Refusal>, BookError> {
    let source = native.statement(seq.0);
    let (result, source_certificate) = match db.execute_certified(
        cx,
        &source,
        &GqlParameters::new(),
        book.symbols.clone(),
        policy(MAX_QUERY_ROWS),
    ) {
        Ok(executed) => executed,
        Err(QueryError::Read(error)) => {
            return Err(BookError::CertifiedRead(QueryError::Read(error)));
        }
        Err(error) => return Ok(Err(native_refusal(&source, &error))),
    };
    let QueryResult::Rows { rows, .. } = result else {
        return Ok(Err(invalid("the pipeline source is not a native read")));
    };
    let parameters = match derive_parameters(db, book, procedure, rows, seq)? {
        Ok(parameters) => parameters,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let statement = procedure.statement(seq.0);
    let (result, certificate) = match db.execute_certified(
        cx,
        &statement,
        &parameters,
        book.symbols.clone(),
        budget(native),
    ) {
        Ok(executed) => executed,
        Err(QueryError::Read(error)) => {
            return Err(BookError::CertifiedRead(QueryError::Read(error)));
        }
        Err(error) => return Ok(Err(native_refusal(&statement, &error))),
    };
    Ok(
        finish(native, procedure, book, seq, result, &certificate).map(|rows| ExecutedQuery {
            rows,
            native: certificate,
            pipeline: Some(Evidence {
                source: source_certificate,
                parameters_digest: procedure.parameters_digest(&parameters),
            }),
        }),
    )
}

/// Replay both native stages with freshly derived values at the certified
/// recorded/effective coordinate. The caller first replays the whole-prefix
/// ReportCertificate and validates the statements and stage coordinates.
pub(super) fn replay<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    native: &Native,
    seq: CommitSeq,
    evidence: &Evidence,
    continuation: &NativeResultCertificate,
) -> Result<Result<QueryRows, Refusal>, BookError> {
    let Some(procedure) = Procedure::of(native) else {
        return Ok(Err(invalid(
            "pipeline evidence needs a per-row accounting procedure",
        )));
    };
    let result = match db.replay(
        cx,
        &evidence.source,
        &GqlParameters::new(),
        book.symbols.clone(),
        policy(MAX_QUERY_ROWS),
    ) {
        Ok(result) => result,
        Err(error) => {
            return Ok(Err(invalid(format!(
                "the pipeline source read does not replay: {error}"
            ))));
        }
    };
    let QueryResult::Rows { rows, .. } = result else {
        return Ok(Err(invalid(
            "the replayed pipeline source is not a native read",
        )));
    };
    let parameters = match derive_parameters(db, book, procedure, rows, seq)? {
        Ok(parameters) => parameters,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if procedure.parameters_digest(&parameters) != evidence.parameters_digest {
        return Ok(Err(invalid(format!(
            "the regenerated {} parameters differ from their certified commitment",
            procedure.name()
        ))));
    }
    let result = match db.replay(
        cx,
        continuation,
        &parameters,
        book.symbols.clone(),
        budget(native),
    ) {
        Ok(result) => result,
        Err(error) => {
            return Ok(Err(invalid(format!(
                "the pipeline continuation does not replay: {error}"
            ))));
        }
    };
    Ok(finish(native, procedure, book, seq, result, continuation))
}

fn finish(
    native: &Native,
    procedure: Procedure<'_>,
    book: &BookContext,
    seq: CommitSeq,
    result: QueryResult,
    certificate: &NativeResultCertificate,
) -> Result<QueryRows, Refusal> {
    let mut rows = result_of(native, book, seq, result, certificate)?;
    if native.aggregation().is_none() {
        if rows.columns.len() != procedure.columns().len() {
            return Err(invalid(
                "the native continuation returned an unexpected column count",
            ));
        }
        rows.columns = procedure.columns().to_vec();
    }
    rows.statement = format!(
        "{}; {}",
        native.statement(seq.0),
        procedure.statement(seq.0)
    );
    Ok(rows)
}

#[cfg(test)]
pub(super) mod tests;

#[cfg(test)]
mod bounds_tests;

#[cfg(test)]
mod lineage_migration_tests;
