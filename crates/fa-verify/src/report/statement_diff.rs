//! Independently recomputed statement bridges between two recorded frontiers.
//!
//! Both sources are checked against the complete authenticated prefix
//! at their own known-at coordinates. The outer certificate selects the same
//! accounting question twice; it cannot substitute source amounts, omit zero
//! lines, or hide chart changes behind unchanged monetary values. Approval,
//! issuance and the economic meaning of a restatement are not asserted here.

use std::collections::{BTreeMap, BTreeSet};

use super::metadata::EvolvedUnit;
use super::{
    Certificate as NativeCertificate, MAX_REPORT_BUNDLE_BYTES, ReportError, Selection,
    StatementMapping, VerifiedCustomActivation, VerifiedCustomStatement,
    VerifiedPresentedStatement, VerifiedStatement, failed,
};
use crate::blake3::hash_parts;
use crate::codec::{Reader, Writer};

const FORMAT: &[u8] = b"fa:statement-diff-certificate:v1";
const FUNCTIONAL_FORMAT: &[u8] = b"fa:functional-statement-diff-certificate:v1";
const CUSTOM_FORMAT: &[u8] = b"fa:custom-statement-diff-certificate:v1";
const FUNCTIONAL_CUSTOM_FORMAT: &[u8] = b"fa:functional-custom-statement-diff-certificate:v1";
const DIGEST_DOMAIN: &[u8] = b"fa:statement-diff-certificate-digest:v1";
const FUNCTIONAL_DIGEST_DOMAIN: &[u8] = b"fa:functional-statement-diff-certificate-digest:v1";
const CUSTOM_DIGEST_DOMAIN: &[u8] = b"fa:custom-statement-diff-certificate-digest:v1";
const FUNCTIONAL_CUSTOM_DIGEST_DOMAIN: &[u8] =
    b"fa:functional-custom-statement-diff-certificate-digest:v1";
const SOURCE_DOMAIN: &[u8] = b"fa:statement-diff-source:v1";
const FUNCTIONAL_SOURCE_DOMAIN: &[u8] = b"fa:functional-statement-diff-source:v1";
const CUSTOM_SOURCE_DOMAIN: &[u8] = b"fa:custom-statement-diff-source:v1";
const FUNCTIONAL_CUSTOM_SOURCE_DOMAIN: &[u8] = b"fa:functional-custom-statement-diff-source:v1";
const OUTPUT_FORMAT: &[u8] = b"fa:statement-diff:v1";
const FUNCTIONAL_OUTPUT_FORMAT: &[u8] = b"fa:functional-statement-diff:v1";
const CUSTOM_OUTPUT_FORMAT: &[u8] = b"fa:custom-statement-diff:v1";
const FUNCTIONAL_CUSTOM_OUTPUT_FORMAT: &[u8] = b"fa:functional-custom-statement-diff:v1";
const FUNCTIONAL_VALUATION_BASIS: &[u8] = b"retained-base-amounts";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatementDiffValuation {
    Native,
    Functional {
        base_unit: u32,
        /// This remains a certificate-bound premise, not checkpoint proof of genesis.
        book_parameters_source: &'static str,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementLineChange {
    pub code: String,
    pub label: String,
    pub unit: u32,
    pub before: Vec<i128>,
    pub after: Vec<i128>,
    pub delta: Vec<i128>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementMappingChange {
    pub account: u128,
    pub before: Option<StatementMapping>,
    pub after: Option<StatementMapping>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCustomStatementComparison {
    /// Both sources bind the same original activation and reviewed chart.
    /// Historical Human admission remains explicitly unproved.
    pub activation: VerifiedCustomActivation,
    /// Presentations are independently reproduced for both source reports.
    /// Comparison deltas always use the exact, unrounded statement amounts.
    pub before_presented: Option<VerifiedPresentedStatement>,
    pub after_presented: Option<VerifiedPresentedStatement>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedStatementDiff {
    pub valuation: StatementDiffValuation,
    pub custom: Option<VerifiedCustomStatementComparison>,
    pub before_known_at: u64,
    pub after_known_at: u64,
    /// Domain-separated commitments to the complete reconstructed statements.
    pub before_digest: [u8; 32],
    pub after_digest: [u8; 32],
    pub before: VerifiedStatement,
    pub after: VerifiedStatement,
    /// Every line/unit pair, including unchanged and all-zero columns.
    pub lines: Vec<StatementLineChange>,
    /// Every changed mapping, sorted by account identity rather than label.
    pub mapping_changes: Vec<StatementMappingChange>,
}

pub(super) struct Certificate<'a> {
    pub functional: bool,
    pub custom: bool,
    pub before: &'a [u8],
    pub after: &'a [u8],
    pub output: &'a [u8],
    pub digest: [u8; 32],
}

pub(super) fn recognizes(bytes: &[u8]) -> bool {
    Reader::new(bytes)
        .bytes(64, "statement_diff.format")
        .is_ok_and(|format| {
            matches!(
                format,
                FORMAT | FUNCTIONAL_FORMAT | CUSTOM_FORMAT | FUNCTIONAL_CUSTOM_FORMAT
            )
        })
}

pub(super) fn decode(bytes: &[u8]) -> Result<Certificate<'_>, ReportError> {
    if bytes.len() > MAX_REPORT_BUNDLE_BYTES {
        return Err(failed(
            "bounded_input",
            "statement comparison exceeds 64 MiB",
        ));
    }
    let mut r = Reader::new(bytes);
    let (custom, functional) = match r.bytes(64, "statement_diff.format")? {
        FORMAT => (false, false),
        FUNCTIONAL_FORMAT => (false, true),
        CUSTOM_FORMAT => (true, false),
        FUNCTIONAL_CUSTOM_FORMAT => (true, true),
        _ => {
            return Err(failed(
                "supported_report",
                "unsupported statement comparison family",
            ));
        }
    };
    // These fields are retained provenance, not an authorization grant.
    r.u128("statement_diff.producer")?;
    r.fixed::<32>("statement_diff.capability")?;
    let before = r.bytes(MAX_REPORT_BUNDLE_BYTES, "statement_diff.before")?;
    let after = r.bytes(MAX_REPORT_BUNDLE_BYTES, "statement_diff.after")?;
    let source_format: &[u8] = match (custom, functional) {
        (false, false) => super::STATEMENT_CERTIFICATE_FORMAT,
        (false, true) => super::FUNCTIONAL_STATEMENT_CERTIFICATE_FORMAT,
        (true, false) => super::custom_statement::NATIVE_FORMAT,
        (true, true) => super::custom_statement::FUNCTIONAL_FORMAT,
    };
    if !before.starts_with(source_format) || !after.starts_with(source_format) {
        return Err(failed(
            "supported_report",
            "both comparison sources must preserve the outer family's built-in v4/v5 or custom v11/v12 statement measure",
        ));
    }
    let output = r.bytes(MAX_REPORT_BUNDLE_BYTES, "statement_diff.output")?;
    let output_format = output_format(custom, functional);
    if Reader::new(output).bytes(64, "statement_diff.output_format")? != output_format {
        return Err(failed(
            "supported_report",
            "statement comparison has an unrelated output format",
        ));
    }
    let body_len = bytes.len() - r.remaining();
    let digest = r.fixed::<32>("statement_diff.digest")?;
    r.finish("statement comparison certificate")?;
    // Model identities frame each part with its u32 byte length. The
    // accumulator/report-output hashes elsewhere deliberately use raw parts.
    if hash_parts(
        match (custom, functional) {
            (false, false) => DIGEST_DOMAIN,
            (false, true) => FUNCTIONAL_DIGEST_DOMAIN,
            (true, false) => CUSTOM_DIGEST_DOMAIN,
            (true, true) => FUNCTIONAL_CUSTOM_DIGEST_DOMAIN,
        },
        &[&(body_len as u32).to_le_bytes(), &bytes[..body_len]],
    ) != digest
    {
        return Err(failed(
            "certificate_digest",
            "statement comparison digest differs from its exact body",
        ));
    }
    Ok(Certificate {
        functional,
        custom,
        before,
        after,
        output,
        digest,
    })
}

/// The two sources ask the same sequence-selected trunk statement, valuation
/// measure and frontier order. Their registry closures are checked apart: the
/// report's, or an earlier one the bundle carries a units document for
/// (`SourceUnits::units_at`, fa-caud).
pub(super) fn bind(
    before: &NativeCertificate<'_>,
    after: &NativeCertificate<'_>,
) -> Result<(), ReportError> {
    if before.book != after.book
        || before.branch != [0; 16]
        || after.branch != [0; 16]
        || before.known_at > after.known_at
        || before.selection != after.selection
        || !matches!(
            before.selection,
            Selection::Statement(_) | Selection::CustomStatement(_)
        )
        || before.time_selection.is_some()
        || after.time_selection.is_some()
        || before.dimension.is_some()
        || after.dimension.is_some()
        || before.functional != after.functional
    {
        return Err(failed(
            "statement_diff_selection",
            "comparison sources must ask the same sequence-selected trunk statement and valuation measure at ordered frontiers",
        ));
    }
    Ok(())
}

/// The unit universe of each source of a statement comparison or trace
/// (fa-caud). A source with the report's registry closure has the report's
/// authenticated units. An earlier source whose closure differs has the units
/// of the earlier document the bundle carries for that closure
/// (`registry::earlier_units`), which must list exactly the units the journal
/// had registered by that source's frontier.
pub(super) struct SourceUnits<'a> {
    closure: [u8; 32],
    units: Vec<u32>,
    journaled: BTreeMap<u32, EvolvedUnit>,
    earlier: Vec<([u8; 32], Vec<u32>, &'a [u8])>,
}

impl<'a> SourceUnits<'a> {
    /// `closure`, `units` and `journaled` are the report's own: its
    /// authenticated closure and units, and the units the journal registered
    /// by its frontier. `earlier` holds each carried units document with the
    /// closure and units it gives.
    pub(super) fn new(
        closure: [u8; 32],
        units: Vec<u32>,
        journaled: BTreeMap<u32, EvolvedUnit>,
        earlier: Vec<([u8; 32], Vec<u32>, &'a [u8])>,
    ) -> Self {
        Self {
            closure,
            units,
            journaled,
            earlier,
        }
    }

    /// The units of a source whose journal, replayed through its frontier,
    /// registered `journaled`. Whatever its closure, a source lists no unit
    /// the journal registered after its frontier.
    pub(super) fn units_at(
        &self,
        certificate: &NativeCertificate<'_>,
        journaled: &BTreeMap<u32, EvolvedUnit>,
    ) -> Result<&[u32], ReportError> {
        let units = if certificate.registry_digest == self.closure {
            // The report's document already lists every unit the journal
            // registered by the report's later or equal frontier.
            self.units.as_slice()
        } else {
            let Some((_, units, document)) = self
                .earlier
                .iter()
                .find(|(closure, ..)| *closure == certificate.registry_digest)
            else {
                return Err(failed(
                    "registry_closure",
                    "a comparison or trace source has neither the report's registry closure nor an earlier one the bundle carries",
                ));
            };
            // Every unit the journal had registered by the source's frontier
            // is listed as registered.
            super::registry::verify_evolved_units(document, journaled)?;
            units.as_slice()
        };
        let later = |unit: &u32| self.journaled.contains_key(unit) && !journaled.contains_key(unit);
        if let Some(unit) = units.iter().find(|unit| later(unit)) {
            return Err(failed(
                "registry_closure",
                format!(
                    "the units of the source known at {} list unit {unit}, which the journal registered after it",
                    certificate.known_at
                ),
            ));
        }
        if let Some(unit) = self
            .units
            .iter()
            .find(|unit| units.binary_search(unit).is_err() && !later(unit))
        {
            return Err(failed(
                "registry_closure",
                format!(
                    "the units of the source known at {} leave off unit {unit}, which the journal did not register after it",
                    certificate.known_at
                ),
            ));
        }
        Ok(units)
    }
}

/// Each source report and its exact bytes have already been independently
/// replayed against its own historical prefix by the caller.
#[allow(clippy::too_many_arguments)]
pub(super) fn replay(
    request: &Certificate<'_>,
    before_certificate: &NativeCertificate<'_>,
    after_certificate: &NativeCertificate<'_>,
    before: VerifiedStatement,
    before_bytes: &[u8],
    after: VerifiedStatement,
    after_bytes: &[u8],
) -> Result<(VerifiedStatementDiff, Vec<u8>), ReportError> {
    if request.custom != matches!(before_certificate.selection, Selection::CustomStatement(_)) {
        return Err(failed(
            "statement_diff_selection",
            "comparison changes the custom or built-in definition family",
        ));
    }
    let (result, output) = derive(
        request.functional,
        before_certificate,
        after_certificate,
        before,
        before_bytes,
        after,
        after_bytes,
    )?;
    if output != request.output {
        return Err(failed(
            "statement_diff_recomputation",
            "statement source commitments, complete lines, checked deltas, mapping changes or exact canonical bytes differ from independent replay",
        ));
    }
    Ok((result, output))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn replay_custom(
    request: &Certificate<'_>,
    before_certificate: &NativeCertificate<'_>,
    after_certificate: &NativeCertificate<'_>,
    before: VerifiedCustomStatement,
    before_bytes: &[u8],
    after: VerifiedCustomStatement,
    after_bytes: &[u8],
) -> Result<(VerifiedStatementDiff, Vec<u8>), ReportError> {
    if !request.custom {
        return Err(failed(
            "statement_diff_selection",
            "custom sources require the custom comparison family",
        ));
    }
    let (report, output) = derive_custom(
        request.functional,
        before_certificate,
        after_certificate,
        before,
        before_bytes,
        after,
        after_bytes,
    )?;
    if output != request.output {
        return Err(failed(
            "statement_diff_recomputation",
            "custom statement commitments, complete lines, checked deltas, mappings or canonical bytes differ from independent replay",
        ));
    }
    Ok((report, output))
}

/// Share exact custom comparison arithmetic with publication traces while
/// retaining independently checked activation and presentation context.
#[allow(clippy::too_many_arguments)]
pub(super) fn derive_custom(
    functional: bool,
    before_certificate: &NativeCertificate<'_>,
    after_certificate: &NativeCertificate<'_>,
    before: VerifiedCustomStatement,
    before_bytes: &[u8],
    after: VerifiedCustomStatement,
    after_bytes: &[u8],
) -> Result<(VerifiedStatementDiff, Vec<u8>), ReportError> {
    if !matches!(before_certificate.selection, Selection::CustomStatement(_))
        || before.activation != after.activation
        || before.functional_unit != after.functional_unit
        || before.book_parameters_source != after.book_parameters_source
    {
        return Err(failed(
            "statement_diff_selection",
            "custom sources must preserve their original activation and valuation basis",
        ));
    }
    let context = VerifiedCustomStatementComparison {
        activation: before.activation,
        before_presented: before.presented,
        after_presented: after.presented,
    };
    let (mut report, output) = derive(
        functional,
        before_certificate,
        after_certificate,
        before.statement,
        before_bytes,
        after.statement,
        after_bytes,
    )?;
    report.custom = Some(context);
    Ok((report, output))
}

fn output_format(custom: bool, functional: bool) -> &'static [u8] {
    match (custom, functional) {
        (false, false) => OUTPUT_FORMAT,
        (false, true) => FUNCTIONAL_OUTPUT_FORMAT,
        (true, false) => CUSTOM_OUTPUT_FORMAT,
        (true, true) => FUNCTIONAL_CUSTOM_OUTPUT_FORMAT,
    }
}

/// Derive a bridge only from independently reconstructed sources. Publication
/// traces reuse this arithmetic without treating an intermediate output as fact.
#[allow(clippy::too_many_arguments)]
pub(super) fn derive(
    functional: bool,
    before_certificate: &NativeCertificate<'_>,
    after_certificate: &NativeCertificate<'_>,
    before: VerifiedStatement,
    before_bytes: &[u8],
    after: VerifiedStatement,
    after_bytes: &[u8],
) -> Result<(VerifiedStatementDiff, Vec<u8>), ReportError> {
    // Each source's registry closure is checked where its units are resolved
    // (`SourceUnits::units_at`); this checks they ask the same question.
    bind(before_certificate, after_certificate)?;
    let custom = matches!(before_certificate.selection, Selection::CustomStatement(_));
    if functional != before_certificate.functional {
        return Err(failed(
            "statement_diff_selection",
            "comparison family changes its source measure",
        ));
    }
    if before.definition_digest != after.definition_digest
        || before.definition_name != after.definition_name
        || before.definition_version != after.definition_version
        || before.kind != after.kind
        || before.columns != after.columns
    {
        return Err(failed(
            "statement_diff_selection",
            "historical statements differ in their definition or columns",
        ));
    }
    // Units are append-only (fa-caud): the earlier statement's units are the
    // first of the later one's, and each statement lists every definition line
    // once per unit, in unit order. A functional pair has one base unit.
    if before.units.is_empty()
        || !after.units.starts_with(&before.units)
        || (functional && before.units != after.units)
        || !before.lines.len().is_multiple_of(before.units.len())
        || !after.lines.len().is_multiple_of(after.units.len())
        || before.lines.len() / before.units.len() != after.lines.len() / after.units.len()
    {
        return Err(failed(
            "statement_diff_selection",
            "historical statements differ in their unit universe: an earlier unit is not among the later ones, or a functional pair changes its base unit",
        ));
    }
    // A unit registered between the two frontiers held nothing at the earlier
    // one, so its earlier amounts are exact zeros. Only the change rows carry
    // those zeros; `before` stays the statement as it was reported.
    let zeros = vec![0; before.columns.len()];
    let mut lines = Vec::with_capacity(after.lines.len());
    for (old_row, new_row) in before
        .lines
        .chunks(before.units.len())
        .zip(after.lines.chunks(after.units.len()))
    {
        let line = &old_row[0];
        let mut old_row = old_row.iter().peekable();
        for new in new_row {
            let old = old_row.next_if(|old| old.unit == new.unit);
            if new.code != line.code
                || new.label != line.label
                || new.amounts.len() != before.columns.len()
                || old.is_some_and(|old| old.amounts.len() != before.columns.len())
            {
                return Err(failed(
                    "statement_diff_selection",
                    "historical statements have different line identities or amount columns",
                ));
            }
            let old_amounts = old.map_or(&zeros, |old| &old.amounts);
            let delta = old_amounts
                .iter()
                .zip(&new.amounts)
                .map(|(old, new)| {
                    new.checked_sub(*old).ok_or_else(|| {
                        failed(
                            "exact_arithmetic",
                            "statement comparison delta exceeds i128",
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            lines.push(StatementLineChange {
                code: new.code.clone(),
                label: new.label.clone(),
                unit: new.unit,
                before: old_amounts.clone(),
                after: new.amounts.clone(),
                delta,
            });
        }
        if old_row.next().is_some() {
            return Err(failed(
                "statement_diff_selection",
                "an earlier statement row has no row on the later statement",
            ));
        }
    }
    let old: BTreeMap<_, _> = before.mappings.iter().map(|m| (m.account, m)).collect();
    let new: BTreeMap<_, _> = after.mappings.iter().map(|m| (m.account, m)).collect();
    let identities: BTreeSet<_> = old.keys().chain(new.keys()).copied().collect();
    let mapping_changes = identities
        .into_iter()
        .filter_map(|account| {
            let before = old.get(&account).copied();
            let after = new.get(&account).copied();
            (before != after).then(|| StatementMappingChange {
                account,
                before: before.cloned(),
                after: after.cloned(),
            })
        })
        .collect();
    let valuation = if functional {
        let [base_unit] = before.units.as_slice() else {
            return Err(failed(
                "statement_diff_selection",
                "functional comparison must have one retained base unit",
            ));
        };
        StatementDiffValuation::Functional {
            base_unit: *base_unit,
            book_parameters_source: super::functional::BOOK_PARAMETERS_SOURCE,
        }
    } else {
        StatementDiffValuation::Native
    };
    let source_domain = match (custom, functional) {
        (false, false) => SOURCE_DOMAIN,
        (false, true) => FUNCTIONAL_SOURCE_DOMAIN,
        (true, false) => CUSTOM_SOURCE_DOMAIN,
        (true, true) => FUNCTIONAL_CUSTOM_SOURCE_DOMAIN,
    };
    // Functional certificates wrap the canonical statement. The comparison
    // commits that inner statement under its own valuation-specific domain.
    let before_bytes = if custom {
        super::custom_statement::statement_bytes(before_bytes)?
    } else if functional {
        super::functional::statement_bytes(before_bytes)?
    } else {
        before_bytes
    };
    let after_bytes = if custom {
        super::custom_statement::statement_bytes(after_bytes)?
    } else if functional {
        super::functional::statement_bytes(after_bytes)?
    } else {
        after_bytes
    };
    let result = VerifiedStatementDiff {
        valuation,
        custom: None,
        before_known_at: before_certificate.known_at,
        after_known_at: after_certificate.known_at,
        before_digest: hash_parts(
            source_domain,
            &[&(before_bytes.len() as u32).to_le_bytes(), before_bytes],
        ),
        after_digest: hash_parts(
            source_domain,
            &[&(after_bytes.len() as u32).to_le_bytes(), after_bytes],
        ),
        before,
        after,
        lines,
        mapping_changes,
    };
    let output = encode(
        &result,
        &before_certificate.book,
        &before_certificate.branch,
        custom,
    )?;
    Ok((result, output))
}

fn encode(
    report: &VerifiedStatementDiff,
    book: &[u8; 16],
    branch: &[u8; 16],
    custom: bool,
) -> Result<Vec<u8>, ReportError> {
    // Bound the full encoding before allocation. A bridge carries three
    // amount vectors per line and both sides of every mapping change.
    let functional = match report.valuation {
        StatementDiffValuation::Native => None,
        StatementDiffValuation::Functional { base_unit, .. } => Some(base_unit),
    };
    let output_format = output_format(custom, functional.is_some());
    let mut size = 4 + output_format.len() + 16 + 16 + 8 + 8 + 32 * 3 + 4 * 3;
    if functional.is_some() {
        size += 8 + FUNCTIONAL_VALUATION_BASIS.len();
    }
    let mut charge = |bytes: usize| -> Result<(), ReportError> {
        size = size
            .checked_add(bytes)
            .filter(|size| *size <= MAX_REPORT_BUNDLE_BYTES)
            .ok_or_else(|| {
                failed(
                    "bounded_input",
                    "recomputed statement bridge exceeds 64 MiB",
                )
            })?;
        Ok(())
    };
    for column in &report.before.columns {
        charge(4 + column.label.len() + 4 + 1 + 4)?;
        if column.effective_from.is_some() {
            charge(4)?;
        }
        for period in &column.periods {
            charge(4 + period.len())?;
        }
    }
    for line in &report.lines {
        charge(24 + line.code.len() + line.label.len() + line.before.len() * 48)?;
    }
    for change in &report.mapping_changes {
        charge(18)?;
        for mapping in [change.before.as_ref(), change.after.as_ref()]
            .into_iter()
            .flatten()
        {
            charge(30 + mapping.code.len() + mapping.name.len() + mapping.line_code.len())?;
        }
    }
    let mut w = Writer::default();
    w.bytes(output_format);
    if let Some(unit) = functional {
        w.u32(unit).bytes(FUNCTIONAL_VALUATION_BASIS);
    }
    w.fixed(book)
        .fixed(branch)
        .u64(report.before_known_at)
        .u64(report.after_known_at)
        .fixed(&report.before_digest)
        .fixed(&report.after_digest)
        .fixed(&report.before.definition_digest)
        .count(report.before.columns.len());
    for column in &report.before.columns {
        w.bytes(column.label.as_bytes()).count(column.periods.len());
        for period in &column.periods {
            w.bytes(period.as_bytes());
        }
        w.u8(u8::from(column.effective_from.is_some()));
        if let Some(from) = column.effective_from {
            w.i32(from);
        }
        w.i32(column.effective_through);
    }
    w.count(report.lines.len());
    for line in &report.lines {
        w.bytes(line.code.as_bytes())
            .bytes(line.label.as_bytes())
            .u32(line.unit);
        for amounts in [&line.before, &line.after, &line.delta] {
            w.count(amounts.len());
            for amount in amounts {
                w.i128(*amount);
            }
        }
    }
    w.count(report.mapping_changes.len());
    for change in &report.mapping_changes {
        w.u128(change.account);
        for mapping in [&change.before, &change.after] {
            w.u8(u8::from(mapping.is_some()));
            if let Some(mapping) = mapping {
                w.u128(mapping.account)
                    .bytes(mapping.code.as_bytes())
                    .bytes(mapping.name.as_bytes())
                    .u8(mapping.account_type)
                    .u8(u8::from(mapping.is_leaf))
                    .bytes(mapping.line_code.as_bytes());
            }
        }
    }
    if w.buf.len() != size {
        return Err(failed(
            "canonical_encoding",
            "statement bridge length differs from its bounded encoding",
        ));
    }
    Ok(w.buf)
}
