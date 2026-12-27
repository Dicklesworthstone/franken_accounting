//! Native report certificate decoding and canonical format commitments.

use crate::blake3::hash_parts;
use crate::codec::Reader;

use super::{
    MAX_REPORT_BUNDLE_BYTES, ReportError, VerifiedInstantSelection, custom_statement, dimension,
    failed, regulatory, statement,
};

pub(super) const CERTIFICATE_FORMAT: &[u8; 24] = b"fa:report-certificate:v1";
pub(super) const INSTANT_CERTIFICATE_FORMAT: &[u8; 24] = b"fa:report-certificate:v2";
pub(super) const OPEN_ITEMS_CERTIFICATE_FORMAT: &[u8; 24] = b"fa:report-certificate:v3";
pub(super) const STATEMENT_CERTIFICATE_FORMAT: &[u8; 24] = b"fa:report-certificate:v4";
pub(super) const FUNCTIONAL_STATEMENT_CERTIFICATE_FORMAT: &[u8; 24] = b"fa:report-certificate:v5";
pub(super) const CONSOLIDATION_CERTIFICATE_FORMAT: &[u8; 24] = b"fa:report-certificate:v6";
pub(super) const FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT: &[u8; 24] =
    b"fa:report-certificate:v7";
pub(super) const DECLARED_CONSOLIDATION_CERTIFICATE_FORMAT: &[u8; 25] =
    b"fa:report-certificate:v14";
pub(super) const DECLARED_FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT: &[u8; 25] =
    b"fa:report-certificate:v15";
pub(super) const DOWNGRADED_CERTIFICATE_FORMAT: &[u8; 25] = b"fa:report-certificate:v16";
/// A declared group report over a range and its comparative (fa-zynl).
pub(super) const DECLARED_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT: &[u8; 25] =
    b"fa:report-certificate:v17";
pub(super) const DECLARED_FUNCTIONAL_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT: &[u8; 25] =
    b"fa:report-certificate:v18";
/// The most periods one range column folds, as the producer bounds it.
const MAX_RANGE_PERIODS: usize = 240;
pub(super) const DIMENSION_CERTIFICATE_FORMAT: &[u8; 24] = b"fa:report-certificate:v8";
pub(super) const DIMENSION_OUTPUT_FORMAT: &[u8] = b"fa:dimension-trial-balance:v1";
pub(super) const FUNCTIONAL_CERTIFICATE_FORMAT: &[u8; 25] = b"fa:report-certificate:v10";
pub(super) const FUNCTIONAL_DIMENSION_CERTIFICATE_FORMAT: &[u8; 25] = b"fa:report-certificate:v13";
pub(super) const CUSTOM_STATEMENT_CERTIFICATE_FORMAT: &[u8] = custom_statement::NATIVE_FORMAT;
pub(super) const FUNCTIONAL_CUSTOM_STATEMENT_CERTIFICATE_FORMAT: &[u8] =
    custom_statement::FUNCTIONAL_FORMAT;
pub(super) const OUTPUT_FORMAT: &[u8; 19] = b"fa:trial-balance:v1";
pub(super) const MAX_ROWS: usize = 1 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Selection {
    Periods(Vec<String>),
    AsOf(i32),
    Activity(Vec<String>),
    Statement(statement::Selection),
    CustomStatement(Box<custom_statement::Selection>),
    RegulatorySchedule(Box<regulatory::Selection>),
    Consolidation(String),
    DeclaredConsolidation(String),
    /// v17/v18: declared pairs over a range and, if asked for, a
    /// comparative range (fa-zynl).
    ConsolidationRange(Box<ConsolidationRange>),
    OpenItems(Option<u128>),
    ExplainBalance {
        account: u128,
        period: String,
    },
}

/// One column of a range: its label and the periods its income folds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ConsolidationSpan {
    pub(super) label: String,
    pub(super) periods: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ConsolidationRange {
    pub(super) current: ConsolidationSpan,
    pub(super) comparative: Option<ConsolidationSpan>,
}

impl ConsolidationRange {
    pub(super) fn spans(&self) -> impl Iterator<Item = &ConsolidationSpan> {
        std::iter::once(&self.current).chain(&self.comparative)
    }
}

fn consolidation_span(r: &mut Reader<'_>) -> Result<ConsolidationSpan, ReportError> {
    let label = text(r, 128, "certificate.range_label")?.to_string();
    let periods = strings(r, "certificate.range_periods")?;
    if label.is_empty() || periods.is_empty() || periods.len() > MAX_RANGE_PERIODS {
        return Err(failed(
            "report_selector",
            "a consolidation range needs its label and one to 240 periods",
        ));
    }
    Ok(ConsolidationSpan { label, periods })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DowngradedCompleteness {
    pub(super) policy_control: u128,
    pub(super) policy_digest: [u8; 32],
    pub(super) accepted_by: u128,
    pub(super) external_documents: Vec<([u8; 32], [u8; 32], u16)>,
}

pub(super) struct Certificate<'a> {
    pub(super) book: [u8; 16],
    pub(super) branch: [u8; 16],
    pub(super) known_at: u64,
    pub(super) time_selection: Option<VerifiedInstantSelection>,
    pub(super) selection: Selection,
    pub(super) dimension: Option<dimension::Selection>,
    pub(super) functional: bool,
    pub(super) source_storage: bool,
    pub(super) registry_digest: [u8; 32],
    pub(super) journal_root: [u8; 32],
    pub(super) leaves: u64,
    pub(super) output: &'a [u8],
    pub(super) output_digest: [u8; 32],
    #[allow(dead_code)]
    pub(super) downgraded: Option<DowngradedCompleteness>,
    pub(super) digest: [u8; 32],
}

pub(super) fn text<'a>(
    r: &mut Reader<'a>,
    max: usize,
    field: &'static str,
) -> Result<&'a str, ReportError> {
    std::str::from_utf8(r.bytes(max, field)?)
        .map_err(|_| failed("canonical_encoding", format!("{field} is not UTF-8")))
}

pub(super) fn strings(r: &mut Reader<'_>, field: &'static str) -> Result<Vec<String>, ReportError> {
    let n = r.count(65_536, 4, field)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(text(r, 128, field)?.to_string());
    }
    if out.iter().any(String::is_empty) || !out.windows(2).all(|p| p[0] < p[1]) {
        return Err(failed(
            "canonical_encoding",
            "period codes must be nonempty and strictly ordered",
        ));
    }
    Ok(out)
}

/// Identify the additive native EntryFragment selector without treating a
/// native attestation as an outsider proof. The independent journal proof
/// still authenticates complete canonical Entry bytes. Recognizing this exact
/// envelope only keeps an Entry fragment input from being mistaken for one of
/// the older migration storage inputs when checking the source-bound profile.
fn entry_fragment_input(bytes: &[u8], known_at: u64) -> Result<bool, ReportError> {
    const MAGIC: &[u8] = b"fgdb:native-result-certificate:v1";
    if !bytes.starts_with(MAGIC) {
        return Ok(false);
    }
    let mut r = Reader::new(&bytes[MAGIC.len()..]);
    let version = r.u8("native_input.version")?;
    let _plan = r.fixed::<32>("native_input.plan")?;
    let snapshot = u64::from_be_bytes(r.fixed("native_input.snapshot")?);
    let _digests = r.fixed::<128>("native_input.digests")?;
    let facade = r.u8("native_input.facade")?;
    let length = usize::try_from(u64::from_be_bytes(
        r.fixed("native_input.statement_length")?,
    ))
    .map_err(|_| {
        failed(
            "certificate_closure",
            "native statement length exceeds this target",
        )
    })?;
    if length > r.remaining() {
        return Err(failed(
            "certificate_closure",
            "native statement is truncated",
        ));
    }
    let start = bytes.len() - r.remaining();
    let statement = &bytes[start..start + length];
    if !statement.starts_with(b"MATCH (n:EntryFragment)") {
        return Ok(false);
    }
    let expected = format!(
        "MATCH (n:EntryFragment) FOR SYSTEM_TIME AS OF SEQ {known_at} RETURN n,n._fa_payload,n._fa_digest,n.book_id ORDER BY n"
    );
    // Native v1, TemporalPattern, and no procedure section or trailing bytes:
    // the producer's fixed selector has exactly this envelope profile.
    if version != 1
        || facade != 4
        || snapshot != known_at
        || statement != expected.as_bytes()
        || length != r.remaining()
    {
        return Err(failed(
            "certificate_closure",
            "EntryFragment input differs from its fixed historical selector",
        ));
    }
    Ok(true)
}

pub(super) fn certificate(bytes: &[u8]) -> Result<Certificate<'_>, ReportError> {
    let mut r = Reader::new(bytes);
    let downgraded = bytes.starts_with(DOWNGRADED_CERTIFICATE_FORMAT);
    let (digest_domain, format): (&[u8], Vec<u8>) = if downgraded {
        r.fixed::<25>("certificate.format")?;
        let inner = r.bytes(32, "certificate.inner_format")?;
        (DOWNGRADED_CERTIFICATE_FORMAT.as_slice(), inner.to_vec())
    } else {
        let functional_dimension = bytes.starts_with(FUNCTIONAL_DIMENSION_CERTIFICATE_FORMAT);
        let functional_trial_balance =
            bytes.starts_with(FUNCTIONAL_CERTIFICATE_FORMAT) || functional_dimension;
        let custom_statement = bytes.starts_with(CUSTOM_STATEMENT_CERTIFICATE_FORMAT)
            || bytes.starts_with(FUNCTIONAL_CUSTOM_STATEMENT_CERTIFICATE_FORMAT);
        let declared_consolidation = bytes.starts_with(DECLARED_CONSOLIDATION_CERTIFICATE_FORMAT)
            || bytes.starts_with(DECLARED_FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT)
            || bytes.starts_with(DECLARED_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT)
            || bytes.starts_with(DECLARED_FUNCTIONAL_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT);
        let raw = if functional_trial_balance || custom_statement || declared_consolidation {
            r.fixed::<25>("certificate.format")?.to_vec()
        } else {
            r.fixed::<24>("certificate.format")?.to_vec()
        };
        (
            if raw.len() == 25 {
                &bytes[..25]
            } else {
                &bytes[..24]
            },
            raw,
        )
    };
    let functional_dimension = format.as_slice() == FUNCTIONAL_DIMENSION_CERTIFICATE_FORMAT;
    let functional_trial_balance =
        format.as_slice() == FUNCTIONAL_CERTIFICATE_FORMAT || functional_dimension;
    let custom_statement = format.as_slice() == CUSTOM_STATEMENT_CERTIFICATE_FORMAT
        || format.as_slice() == FUNCTIONAL_CUSTOM_STATEMENT_CERTIFICATE_FORMAT;
    let consolidation_range = format.as_slice() == DECLARED_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT
        || format.as_slice() == DECLARED_FUNCTIONAL_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT;
    let declared_consolidation = format.as_slice() == DECLARED_CONSOLIDATION_CERTIFICATE_FORMAT
        || format.as_slice() == DECLARED_FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT
        || consolidation_range;
    let functional_statement = format.as_slice() == FUNCTIONAL_STATEMENT_CERTIFICATE_FORMAT;
    let functional_consolidation = format.as_slice() == FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT
        || format.as_slice() == DECLARED_FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT
        || format.as_slice() == DECLARED_FUNCTIONAL_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT;
    let functional_custom_statement =
        format.as_slice() == FUNCTIONAL_CUSTOM_STATEMENT_CERTIFICATE_FORMAT;
    let consolidation = format.as_slice() == CONSOLIDATION_CERTIFICATE_FORMAT
        || functional_consolidation
        || declared_consolidation;
    let functional = functional_trial_balance
        || functional_statement
        || functional_consolidation
        || functional_custom_statement;
    let statement = format.as_slice() == STATEMENT_CERTIFICATE_FORMAT || functional_statement;
    let regulatory_schedule = format.as_slice() == regulatory::CERTIFICATE_FORMAT;
    let instant = format.as_slice() == INSTANT_CERTIFICATE_FORMAT;
    let dimension = format.as_slice() == DIMENSION_CERTIFICATE_FORMAT || functional_dimension;
    let open_items = format.as_slice() == OPEN_ITEMS_CERTIFICATE_FORMAT;
    if format.as_slice() != CERTIFICATE_FORMAT
        && !statement
        && !instant
        && !dimension
        && !open_items
        && !functional
        && !consolidation
        && !custom_statement
        && !regulatory_schedule
    {
        return Err(failed(
            "supported_report",
            "expected a native v1/v2 trial balance, v3 OpenItems/ExplainBalance, v4 statement, v5 functional statement, v6/v7, v14/v15 or v17/v18 consolidation, v8 dimension trial balance, v9 regulatory schedule, v10 functional trial balance, v11/v12 custom statement, or v13 functional dimension trial balance",
        ));
    }
    for (field, expected) in [
        ("certificate.scope", "fa-fold-over-prefix"),
        ("certificate.authority", "embedded-owner"),
    ] {
        if text(&mut r, 64, field)? != expected {
            return Err(failed("supported_report", field));
        }
    }
    let output_format = text(&mut r, 64, "certificate.output_format")?;
    let book = r.fixed("certificate.book")?;
    let branch = r.fixed("certificate.branch")?;
    let known_at = r.u64("certificate.known_at")?;
    let selector = r.u8("certificate.selector")?;
    let selector = if functional_trial_balance {
        if selector != if functional_dimension { 11 } else { 8 } {
            return Err(failed(
                "supported_report",
                if functional_dimension {
                    "native v13 requires a functional dimension selector"
                } else {
                    "native v10 requires a functional selector"
                },
            ));
        }
        r.u8("certificate.functional.selection")?
    } else if dimension {
        if selector != 6 {
            return Err(failed(
                "supported_report",
                "native v8 requires a dimension selector",
            ));
        }
        r.u8("certificate.dimension.selection")?
    } else {
        selector
    };
    let selection = if regulatory_schedule {
        if selector != 7 {
            return Err(failed(
                "supported_report",
                "native v9 requires its regulatory schedule selector",
            ));
        }
        Selection::RegulatorySchedule(Box::new(regulatory::Selection::read(&mut r)?))
    } else if custom_statement {
        if selector != if functional_custom_statement { 10 } else { 9 } {
            return Err(failed(
                "supported_report",
                "v11/v12 requires its native/functional custom statement selector",
            ));
        }
        Selection::CustomStatement(Box::new(custom_statement::Selection::read(
            &mut r,
            functional_custom_statement,
        )?))
    } else if consolidation_range {
        if selector != if functional_consolidation { 15 } else { 14 } {
            return Err(failed(
                "supported_report",
                "a consolidation range requires the native/functional selector bound to its method version",
            ));
        }
        let current = consolidation_span(&mut r)?;
        let comparative = r
            .present("certificate.range_comparative")?
            .then(|| consolidation_span(&mut r))
            .transpose()?;
        Selection::ConsolidationRange(Box::new(ConsolidationRange {
            current,
            comparative,
        }))
    } else if consolidation {
        let expected_selector = match (declared_consolidation, functional_consolidation) {
            (false, false) => 4,
            (false, true) => 5,
            (true, false) => 12,
            (true, true) => 13,
        };
        if selector != expected_selector {
            return Err(failed(
                "supported_report",
                "consolidation requires the native/functional selector bound to its method version",
            ));
        }
        let period = text(&mut r, 128, "certificate.period")?.to_string();
        if period.is_empty() {
            return Err(failed("report_selector", "consolidation period is empty"));
        }
        if declared_consolidation {
            Selection::DeclaredConsolidation(period)
        } else {
            Selection::Consolidation(period)
        }
    } else if statement {
        if selector != if functional_statement { 3 } else { 2 } {
            return Err(failed(
                "supported_report",
                "native v4/v5 requires its native/functional statement selector",
            ));
        }
        let definition = r.bytes(64 * 1024, "certificate.definition")?;
        let periods = strings(&mut r, "certificate.periods")?;
        let comparative = strings(&mut r, "certificate.comparative")?;
        Selection::Statement(statement::Selection::new(definition, periods, comparative)?)
    } else if open_items {
        match selector {
            0 if output_format == "fa:balance-explanation:v1" => {
                let account = r.u128("certificate.account")?;
                let period = text(&mut r, 128, "certificate.period")?.to_string();
                if period.is_empty() {
                    return Err(failed(
                        "report_selector",
                        "balance explanation period is empty",
                    ));
                }
                Selection::ExplainBalance { account, period }
            }
            1 if output_format == "fa:open-items:v1" => Selection::OpenItems(
                r.present("certificate.account")?
                    .then(|| r.u128("certificate.account"))
                    .transpose()?,
            ),
            _ => {
                return Err(failed(
                    "supported_report",
                    "native v3 selector and output format disagree",
                ));
            }
        }
    } else {
        match selector {
            0 => Selection::Periods(strings(&mut r, "certificate.periods")?),
            1 => Selection::AsOf(r.i32("certificate.as_of")?),
            2 => Selection::Activity(strings(&mut r, "certificate.periods")?),
            _ => return Err(failed("supported_report", "unknown trial-balance selector")),
        }
    };
    let expected_format = match &selection {
        Selection::Consolidation(_) | Selection::DeclaredConsolidation(_) if functional => {
            "fa:functional-consolidation:v1"
        }
        Selection::Consolidation(_) | Selection::DeclaredConsolidation(_) => "fa:consolidation:v1",
        Selection::ConsolidationRange(_) if functional => "fa:functional-consolidation:v2",
        Selection::ConsolidationRange(_) => "fa:consolidation:v2",
        Selection::ExplainBalance { .. } => "fa:balance-explanation:v1",
        Selection::OpenItems(_) => "fa:open-items:v1",
        Selection::Statement(_) if functional => "fa:functional-statement:v1",
        Selection::Statement(_) => "fa:statement:v1",
        Selection::CustomStatement(_) if functional => "fa:functional-custom-statement:v1",
        Selection::CustomStatement(_) => "fa:custom-statement-report:v1",
        Selection::RegulatorySchedule(_) => regulatory::OUTPUT_FORMAT,
        _ if functional_dimension => "fa:functional-dimension-trial-balance:v1",
        _ if dimension => "fa:dimension-trial-balance:v1",
        _ if functional => "fa:functional-trial-balance:v1",
        _ => "fa:trial-balance:v1",
    };
    if output_format != expected_format {
        return Err(failed(
            "supported_report",
            "certificate output format disagrees with its selector",
        ));
    }
    if matches!(&selection, Selection::Periods(p) | Selection::Activity(p) if p.is_empty()) {
        return Err(failed("report_selector", "period selection is empty"));
    }
    let dimension_selection = if dimension {
        Some(dimension::Selection {
            dimension: text(&mut r, 128, "certificate.dimension")?.to_string(),
            value: text(&mut r, 128, "certificate.dimension_value")?.to_string(),
        })
    } else {
        None
    };
    let registry_digest = r.fixed("certificate.registry_digest")?;
    let journal_root = r.fixed("certificate.journal_root")?;
    let leaves = r.u64("certificate.leaves")?;
    let expected_inputs = if custom_statement {
        if functional { 13 } else { 12 }
    } else if functional_dimension {
        9
    } else if dimension || functional {
        8
    } else {
        7
    };
    // Native certificates preserve their original ordered family closure and
    // may append MigrationRunFragment, source root/fragment attestations, and
    // one exact trailing EntryFragment input. The source queries are a pair.
    // Recognize the Entry input before applying the original migration count
    // profile: RunFragment + EntryFragment must not imply BindSource. This reader
    // authenticates the complete canonical run body against its Open control
    // independently below; native query attestations are not outsider proofs.
    let inputs = r.count(expected_inputs + 4, 4, "certificate.native_inputs")?;
    if inputs < expected_inputs {
        return Err(failed(
            "certificate_closure",
            "certificate must retain every native input attestation for its report family",
        ));
    }
    let mut entry_storage = false;
    for index in 0..inputs {
        let input = r.bytes(1024 * 1024, "certificate.native_input")?;
        if entry_fragment_input(input, known_at)? {
            if index < expected_inputs || index + 1 != inputs || entry_storage {
                return Err(failed(
                    "certificate_closure",
                    "EntryFragment input must be the final additive storage selector",
                ));
            }
            entry_storage = true;
        }
    }
    let migration_inputs = inputs - usize::from(entry_storage);
    if migration_inputs > expected_inputs + 3 {
        return Err(failed(
            "certificate_closure",
            "unexpected native storage input count",
        ));
    }
    let output = r.bytes(MAX_REPORT_BUNDLE_BYTES, "certificate.output")?;
    let output_digest = r.fixed("certificate.output_digest")?;
    let time_selection = if instant
        || (statement
            || custom_statement
            || regulatory_schedule
            || consolidation
            || dimension
            || open_items
            || functional)
            && r.present("certificate.time_selection")?
    {
        Some(VerifiedInstantSelection::read(&mut r)?)
    } else {
        None
    };
    let downgraded_grade = if downgraded {
        if r.u8("certificate.completeness_grade")? != 1 {
            return Err(failed(
                "completeness_grade",
                "downgraded certificate must carry completeness grade tag 1 (VerifiableIfArtifactsSupplied)",
            ));
        }
        let policy_control = r.u128("certificate.completeness.policy_control")?;
        let policy_digest = r.fixed::<32>("certificate.completeness.policy_digest")?;
        let accepted_by = r.u128("certificate.completeness.accepted_by")?;
        let dep_count = r.count(65_536, 66, "certificate.completeness.external_documents")?;
        if dep_count == 0 {
            return Err(failed(
                "completeness_grade",
                "VerifiableIfArtifactsSupplied certificate must list at least one external document dependency",
            ));
        }
        let mut external_documents = Vec::with_capacity(dep_count);
        let mut prev: Option<([u8; 32], [u8; 32], u16)> = None;
        for _ in 0..dep_count {
            let oid = r.fixed::<32>("certificate.completeness.document_oid")?;
            let commit = r.fixed::<32>("certificate.completeness.doc_commit")?;
            let store = r.u16("certificate.completeness.store")?;
            if store == 0 {
                return Err(failed(
                    "completeness_grade",
                    "external document dependency names unregistered store 0",
                ));
            }
            let item = (oid, commit, store);
            if prev.is_some_and(|last| last >= item) {
                return Err(failed(
                    "completeness_grade",
                    "external document dependencies must be strictly ordered and unique",
                ));
            }
            prev = Some(item);
            external_documents.push(item);
        }
        Some(DowngradedCompleteness {
            policy_control,
            policy_digest,
            accepted_by,
            external_documents,
        })
    } else {
        None
    };
    let digest = r.fixed("certificate.digest")?;
    r.finish("report certificate")?;
    if hash_parts(b"fa:report-output:v1", &[output]) != output_digest {
        return Err(failed(
            "output_digest",
            "certificate output differs from its commitment",
        ));
    }
    if hash_parts(digest_domain, &[&bytes[..bytes.len() - 32]]) != digest {
        return Err(failed(
            "certificate_digest",
            "certificate bytes differ from their commitment",
        ));
    }
    Ok(Certificate {
        book,
        branch,
        known_at,
        time_selection,
        selection,
        dimension: dimension_selection,
        functional,
        source_storage: migration_inputs >= expected_inputs + 2,
        registry_digest,
        journal_root,
        leaves,
        output,
        output_digest,
        downgraded: downgraded_grade,
        digest,
    })
}

#[cfg(test)]
mod downgraded_tests {
    use super::*;
    use crate::codec::Writer;

    fn build_v16(tag: u8, deps: &[([u8; 32], [u8; 32], u16)]) -> Vec<u8> {
        let output = b"demo-tb-output";
        let output_digest = hash_parts(b"fa:report-output:v1", &[output]);
        let mut w = Writer::default();
        w.fixed(DOWNGRADED_CERTIFICATE_FORMAT)
            .bytes(CERTIFICATE_FORMAT)
            .bytes(b"fa-fold-over-prefix")
            .bytes(b"embedded-owner")
            .bytes(OUTPUT_FORMAT)
            .fixed(&[0x11; 16])
            .fixed(&[0; 16])
            .u64(42)
            .u8(1)
            .i32(20_000)
            .fixed(&[0x22; 32])
            .fixed(&[0x33; 32])
            .u64(5)
            .u32(7);
        for _ in 0..7 {
            w.bytes(b"native-input");
        }
        w.bytes(output)
            .fixed(&output_digest)
            .u8(tag)
            .u128(99)
            .fixed(&[0x44; 32])
            .u128(77)
            .u32(u32::try_from(deps.len()).unwrap());
        for (oid, commit, store) in deps {
            w.fixed(oid).fixed(commit).u16(*store);
        }
        let body = w.buf;
        let digest = hash_parts(DOWNGRADED_CERTIFICATE_FORMAT, &[&body]);
        let mut full = body;
        full.extend_from_slice(&digest);
        full
    }

    #[test]
    fn downgraded_v16_certificate_decodes_and_rejects_malformed_grades() {
        let d1 = ([0x01; 32], [0xA1; 32], 1);
        let d2 = ([0x02; 32], [0xA2; 32], 1);
        let valid = build_v16(1, &[d1, d2]);
        let parsed = certificate(&valid).expect("valid v16 decodes");
        assert_eq!(
            parsed.downgraded,
            Some(DowngradedCompleteness {
                policy_control: 99,
                policy_digest: [0x44; 32],
                accepted_by: 77,
                external_documents: vec![d1, d2],
            })
        );

        // Wrong grade tag is refused.
        assert!(certificate(&build_v16(0, &[d1])).is_err());
        // Empty dependency list is refused.
        assert!(certificate(&build_v16(1, &[])).is_err());
        // Unsorted dependencies are refused.
        assert!(certificate(&build_v16(1, &[d2, d1])).is_err());
        // Store 0 is refused.
        assert!(certificate(&build_v16(1, &[([0x01; 32], [0xA1; 32], 0)])).is_err());
        // Tampered digest is refused.
        let mut tampered = valid;
        *tampered.last_mut().unwrap() ^= 0xff;
        assert!(certificate(&tampered).is_err());
    }
}
