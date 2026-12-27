//! Typed binding of retained statement bytes, without duplicating report folds.
//! The formats are the existing native report and certificate-storage contracts.

use asupersync::fs::Vfs;
use fa_model::symbols::{label, property};
use fa_model::{Id128, Reader, domain_digest, report_certificate_vid};
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteTxnError};
use fgdb_crypto::Hasher;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::BookContext;
use crate::issuance::IssuanceRecord;
use crate::refusal::{KernelError, Outcome, Refusal};
use crate::rows::{PeriodRow, prop};

const MAX_BYTES: usize = 64 * 1024 * 1024;
const CHUNK_BYTES: usize = 12 * 1024;
const MANIFEST: &[u8] = b"fa:certificate-chunks:v1";
const FRAGMENT: &[u8] = b"fa:certificate-fragment:v1";
const CUSTOM_DEFINITION: &[u8] = b"fa:custom-statement-def:v1";
const ROLL_FORWARD_CERT: &[u8] = b"fa:roll-forward-certificate:v1";
const ROLL_FORWARD_DIGEST: &[u8] = b"fa:roll-forward-certificate-digest:v1";
const CASH_FLOW_CERT: &[u8] = b"fa:cash-flow-certificate:v1";
const CASH_FLOW_DIGEST: &[u8] = b"fa:cash-flow-certificate-digest:v1";
const POLICY_CASH_FLOW_CERT: &[u8] = b"fa:cash-flow-policy-certificate:v1";
const POLICY_CASH_FLOW_DIGEST: &[u8] = b"fa:cash-flow-policy-certificate-digest:v1";
/// A policy that divided a cash leg by its counterpart legs: the source is a
/// split certificate.
const DIVIDED_POLICY_CASH_FLOW_CERT: &[u8] = b"fa:cash-flow-policy-certificate:v2";
const DIVIDED_POLICY_CASH_FLOW_DIGEST: &[u8] = b"fa:cash-flow-policy-certificate-digest:v2";
const SPLIT_CASH_FLOW_CERT: &[u8] = b"fa:cash-flow-split-certificate:v1";
const SPLIT_CASH_FLOW_DIGEST: &[u8] = b"fa:cash-flow-split-certificate-digest:v1";
const INDIRECT_CASH_FLOW_CERT_V1: &[u8] = b"fa:indirect-cash-flow-certificate:v1";
const INDIRECT_CASH_FLOW_DIGEST_V1: &[u8] = b"fa:indirect-cash-flow-certificate-digest:v1";
const INDIRECT_CASH_FLOW_CERT_V2: &[u8] = b"fa:indirect-cash-flow-certificate:v2";
const INDIRECT_CASH_FLOW_DIGEST_V2: &[u8] = b"fa:indirect-cash-flow-certificate-digest:v2";
const EQUITY_CERT_V1: &[u8] = b"fa:equity-roll-forward-certificate:v1";
const EQUITY_DIGEST_V1: &[u8] = b"fa:equity-roll-forward-certificate-digest:v1";
const EQUITY_CERT_V2: &[u8] = b"fa:equity-roll-forward-certificate:v2";
const EQUITY_DIGEST_V2: &[u8] = b"fa:equity-roll-forward-certificate-digest:v2";

/// Non-native financial statement families that may be issued and bound inside a
/// completed period-close statement package (`fa-4o0.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupplementaryStatementFamily {
    CashFlow,
    PolicyCashFlow,
    SplitCashFlow,
    IndirectCashFlow,
    EquityRollForward,
}

impl SupplementaryStatementFamily {
    #[must_use]
    pub const fn is_cash_flow(self) -> bool {
        matches!(
            self,
            Self::CashFlow | Self::PolicyCashFlow | Self::SplitCashFlow | Self::IndirectCashFlow
        )
    }

    #[must_use]
    pub const fn definition_name(self) -> &'static str {
        match self {
            Self::CashFlow => "cash-flow",
            Self::PolicyCashFlow => "policy-cash-flow",
            Self::SplitCashFlow => "split-cash-flow",
            Self::IndirectCashFlow => "indirect-cash-flow",
            Self::EquityRollForward => "equity-roll-forward",
        }
    }

    #[must_use]
    pub fn from_definition_name(name: &str) -> Option<Self> {
        match name {
            "cash-flow" => Some(Self::CashFlow),
            "policy-cash-flow" => Some(Self::PolicyCashFlow),
            "split-cash-flow" => Some(Self::SplitCashFlow),
            "indirect-cash-flow" => Some(Self::IndirectCashFlow),
            "equity-roll-forward" => Some(Self::EquityRollForward),
            _ => None,
        }
    }
}

/// Authenticated framing and deterministic issuance metadata extracted directly
/// from a retained cash-flow or equity roll-forward certificate envelope.
///
/// Both `fa` (issuance planning) and `fa-journal` (close-checkpoint binding)
/// call [`parse_supplementary_statement_certificate`] so definition digests and
/// period-range checks can never drift between layers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupplementaryStatementBinding {
    pub family: SupplementaryStatementFamily,
    pub book_id: Id128,
    pub branch_id: Id128,
    pub certified_at: CommitSeq,
    pub effective_from: DateDay,
    pub effective_through: DateDay,
    pub income_periods: Option<Vec<String>>,
    pub definition_name: &'static str,
    pub definition_version: u32,
    pub definition_digest: [u8; 32],
    pub digest: [u8; 32],
}

fn malformed(error: impl std::fmt::Display) -> KernelError {
    super::super::corrupt(format!("issued statement certificate: {error}"))
}

fn payload<'a, V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &'a VertexRow,
    digest: &[u8; 32],
    at: CommitSeq,
) -> Result<&'a [u8], KernelError> {
    if row.labels.as_slice() != [label::CERTIFICATE]
        || row.props.len() != 3
        || row.created_at.0 == 0
        || row.created_at > at
        || row.retired_at.is_some_and(|seq| seq <= at)
        || !matches!(prop(row, property::BOOK_ID), Some(CanonicalScalar::Bytes(b)) if b.as_slice() == book.book_id.0)
        || !matches!(prop(row, property::FA_DIGEST), Some(CanonicalScalar::Bytes(b)) if b.as_slice() == digest)
        || db
            .vertex_at(row.vid, CommitSeq(row.created_at.0 - 1))?
            .is_some()
        || db
            .vertex_at(row.vid, row.created_at)?
            .map(|r| r.seen_at(at))
            != Some(row.clone().seen_at(at))
    {
        return Err(malformed(
            "retained storage differs from its immutable birth or identity",
        ));
    }
    match prop(row, property::FA_PAYLOAD) {
        Some(CanonicalScalar::Bytes(bytes)) => Ok(bytes.as_slice()),
        _ => Err(malformed("retained storage has no payload")),
    }
}

pub(super) fn verify_retained<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    issuance: &IssuanceRecord,
    at: CommitSeq,
) -> Outcome<Vec<VId>> {
    let source = &issuance.issuance;
    let root = report_certificate_vid(book.book_id, &source.certificate);
    let Some(row) = db.vertex_at(root, at)? else {
        return Ok(Err(super::unavailable(
            "the issued statement certificate is no longer retained",
        )));
    };
    if row.created_at <= source.certified_at || row.created_at > issuance.recorded_at {
        return Ok(Err(super::unavailable(
            "the issued certificate was not retained before issuance",
        )));
    }
    let stored = payload(db, book, &row, &source.certificate, at)?;
    let mut retained = vec![root];
    let bytes = if stored.starts_with(MANIFEST) {
        let mut r = Reader::new(stored);
        r.fixed::<{ MANIFEST.len() }>("certificate manifest")
            .map_err(malformed)?;
        let size =
            usize::try_from(r.u64("certificate size").map_err(malformed)?).map_err(malformed)?;
        let width = r.u32("certificate chunk size").map_err(malformed)?;
        let count = r.u32("certificate chunk count").map_err(malformed)?;
        r.finish().map_err(malformed)?;
        if !(CHUNK_BYTES + 1..=MAX_BYTES).contains(&size)
            || width as usize != CHUNK_BYTES
            || count as usize != size.div_ceil(CHUNK_BYTES)
        {
            return Err(malformed("invalid bounded fragment manifest"));
        }
        let mut bytes = Vec::with_capacity(size);
        for index in 0..count {
            cx.query()
                .checkpoint()
                .map_err(WriteTxnError::Interrupted)?;
            let hash = domain_digest(
                b"fa:vid:report-certificate-fragment:v1",
                &[&book.book_id.0, &source.certificate, &index.to_le_bytes()],
            );
            let mut low = [0; 16];
            low.copy_from_slice(&hash[..16]);
            let vid = VId(u128::from_le_bytes(low));
            let Some(part) = db.vertex_at(vid, at)? else {
                return Ok(Err(super::unavailable(
                    "an issued statement certificate fragment is missing",
                )));
            };
            if part.created_at != row.created_at {
                return Err(malformed(
                    "certificate fragments were not published atomically",
                ));
            }
            let mut r = Reader::new(payload(db, book, &part, &source.certificate, at)?);
            if r.fixed::<{ FRAGMENT.len() }>("certificate fragment")
                .map_err(malformed)?
                .as_slice()
                != FRAGMENT
                || r.u32("certificate fragment ordinal").map_err(malformed)? != index
            {
                return Err(malformed("certificate fragment identity differs"));
            }
            let part = r
                .bytes(CHUNK_BYTES, "certificate fragment bytes")
                .map_err(malformed)?;
            r.finish().map_err(malformed)?;
            if part.len() != (size - bytes.len()).min(CHUNK_BYTES) {
                return Err(malformed("certificate fragment length differs"));
            }
            bytes.extend_from_slice(part);
            retained.push(vid);
        }
        bytes
    } else if stored.starts_with(b"fa:certificate-external:v1") {
        return Ok(Err(super::unavailable(
            "this issuance uses legacy external-only certificate storage; certify and issue a current native statement",
        )));
    } else {
        stored.to_vec()
    };
    if let Err(refusal) = verify_binding(db, book, &bytes, issuance)? {
        return Ok(Err(refusal));
    }
    Ok(Ok(retained))
}

struct RollForwardHeader {
    book_id: Id128,
    branch_id: Id128,
    known_at: CommitSeq,
    effective_from: DateDay,
    effective_through: DateDay,
}

fn non_downgraded_report_format(bytes: &[u8]) -> Option<&'static [u8]> {
    // Longest first: v1 is a prefix of every two-digit version.
    const TAGS: [&[u8]; 17] = [
        b"fa:report-certificate:v18",
        b"fa:report-certificate:v17",
        b"fa:report-certificate:v15",
        b"fa:report-certificate:v14",
        b"fa:report-certificate:v13",
        b"fa:report-certificate:v12",
        b"fa:report-certificate:v11",
        b"fa:report-certificate:v10",
        b"fa:report-certificate:v9",
        b"fa:report-certificate:v8",
        b"fa:report-certificate:v7",
        b"fa:report-certificate:v6",
        b"fa:report-certificate:v5",
        b"fa:report-certificate:v4",
        b"fa:report-certificate:v3",
        b"fa:report-certificate:v2",
        b"fa:report-certificate:v1",
    ];
    TAGS.into_iter().find(|tag| bytes.starts_with(tag))
}

fn parse_report_cert_header(bytes: &[u8]) -> Result<(Id128, Id128, CommitSeq), Refusal> {
    let invalid = || super::unavailable("invalid nested native report certificate header");
    let bad = |error: fa_model::DecodeError| {
        super::unavailable(format!("invalid nested native report certificate: {error}"))
    };
    if !(32..=MAX_BYTES).contains(&bytes.len()) {
        return Err(invalid());
    }
    let format = non_downgraded_report_format(bytes).ok_or_else(invalid)?;
    let split = bytes.len() - 32;
    if split < format.len() {
        return Err(invalid());
    }
    let mut hash = Hasher::new();
    hash.update(format);
    hash.update(&bytes[..split]);
    if hash.finalize().0 != bytes[split..] {
        return Err(invalid());
    }
    let mut r = Reader::new(&bytes[format.len()..split]);
    if r.str(64, "report scope").map_err(bad)? != "fa-fold-over-prefix"
        || r.str(64, "report authority").map_err(bad)? != "embedded-owner"
    {
        return Err(invalid());
    }
    let _output_format = r.str(64, "report output format").map_err(bad)?;
    let book_id = Id128(r.fixed::<16>("report book").map_err(bad)?);
    let branch_id = Id128(r.fixed::<16>("report branch").map_err(bad)?);
    let known_at = CommitSeq(r.u64("report prefix").map_err(bad)?);
    Ok((book_id, branch_id, known_at))
}

fn parse_roll_forward_header(bytes: &[u8]) -> Result<RollForwardHeader, Refusal> {
    let invalid = || super::unavailable("invalid nested roll-forward certificate");
    let bad = |error: fa_model::DecodeError| {
        super::unavailable(format!("invalid nested roll-forward certificate: {error}"))
    };
    if !(32..=MAX_BYTES).contains(&bytes.len()) {
        return Err(invalid());
    }
    let split = bytes.len() - 32;
    let body = &bytes[..split];
    if domain_digest(ROLL_FORWARD_DIGEST, &[body]) != bytes[split..] {
        return Err(invalid());
    }
    let mut r = Reader::new(body);
    if r.bytes(64, "roll-forward format").map_err(bad)? != ROLL_FORWARD_CERT {
        return Err(invalid());
    }
    let report = r.bytes(MAX_BYTES, "roll-forward source").map_err(bad)?;
    let (book_id, branch_id, known_at) = parse_report_cert_header(report)?;
    let accounts = r.count(4096, "roll-forward accounts").map_err(bad)?;
    if accounts == 0 || accounts > r.remaining() / 16 {
        return Err(invalid());
    }
    for _ in 0..accounts {
        let _ = r.u128("roll-forward account").map_err(bad)?;
    }
    let units = r.count(4096, "roll-forward units").map_err(bad)?;
    if units == 0 || units > r.remaining() / 4 {
        return Err(invalid());
    }
    for _ in 0..units {
        let _ = r.u32("roll-forward unit").map_err(bad)?;
    }
    let _label = r.str(256, "roll-forward label").map_err(bad)?;
    let effective_from = DateDay(r.i32("roll-forward from").map_err(bad)?);
    let effective_through = DateDay(r.i32("roll-forward through").map_err(bad)?);
    let _output = r.bytes(MAX_BYTES, "roll-forward output").map_err(bad)?;
    r.finish().map_err(bad)?;
    if effective_from > effective_through {
        return Err(invalid());
    }
    Ok(RollForwardHeader {
        book_id,
        branch_id,
        known_at,
        effective_from,
        effective_through,
    })
}

fn check_envelope_digest<'a>(
    bytes: &'a [u8],
    domain: &[u8],
) -> Result<(&'a [u8], [u8; 32]), Refusal> {
    let invalid = || super::unavailable("invalid supplementary statement certificate digest");
    if !(32..=MAX_BYTES).contains(&bytes.len()) {
        return Err(invalid());
    }
    let split = bytes.len() - 32;
    let body = &bytes[..split];
    let digest = domain_digest(domain, &[body]);
    if digest != bytes[split..] {
        return Err(invalid());
    }
    Ok((body, digest))
}

fn parse_cash_flow_cert(bytes: &[u8]) -> Result<SupplementaryStatementBinding, Refusal> {
    let invalid = || super::unavailable("invalid cash-flow certificate");
    let bad = |error: fa_model::DecodeError| {
        super::unavailable(format!("invalid cash-flow certificate: {error}"))
    };
    let (body, digest) = check_envelope_digest(bytes, CASH_FLOW_DIGEST)?;
    let mut r = Reader::new(body);
    if r.bytes(64, "cash-flow format").map_err(bad)? != CASH_FLOW_CERT {
        return Err(invalid());
    }
    let source = parse_roll_forward_header(r.bytes(MAX_BYTES, "cash-flow source").map_err(bad)?)?;
    let def_start = body.len() - r.remaining();
    let _name = r.str(256, "cash-flow definition name").map_err(bad)?;
    let accounts = r.count(4096, "cash accounts").map_err(bad)?;
    if accounts == 0 || accounts > r.remaining() / 16 {
        return Err(invalid());
    }
    for _ in 0..accounts {
        let _ = r.u128("cash account").map_err(bad)?;
    }
    let assignments = r.count(1_000_000, "cash-flow assignments").map_err(bad)?;
    if assignments > r.remaining() / 37 {
        return Err(invalid());
    }
    for _ in 0..assignments {
        let _ = r.fixed::<32>("cash-flow entry digest").map_err(bad)?;
        let _ = r.u32("cash-flow leg index").map_err(bad)?;
        if r.u8("cash-flow activity").map_err(bad)? > 4 {
            return Err(invalid());
        }
    }
    let def_end = body.len() - r.remaining();
    let _output = r.bytes(MAX_BYTES, "cash-flow output").map_err(bad)?;
    r.finish().map_err(bad)?;
    let definition_digest = domain_digest(
        b"fa:statement-issuance-def:cash-flow:v1",
        &[&body[def_start..def_end]],
    );
    Ok(SupplementaryStatementBinding {
        family: SupplementaryStatementFamily::CashFlow,
        book_id: source.book_id,
        branch_id: source.branch_id,
        certified_at: source.known_at,
        effective_from: source.effective_from,
        effective_through: source.effective_through,
        income_periods: None,
        definition_name: SupplementaryStatementFamily::CashFlow.definition_name(),
        definition_version: 1,
        definition_digest,
        digest,
    })
}

fn parse_policy_cash_flow_cert(bytes: &[u8]) -> Result<SupplementaryStatementBinding, Refusal> {
    let invalid = || super::unavailable("invalid policy cash-flow certificate");
    let bad = |error: fa_model::DecodeError| {
        super::unavailable(format!("invalid policy cash-flow certificate: {error}"))
    };
    let divided = Reader::new(bytes)
        .bytes(64, "policy cash-flow format")
        .is_ok_and(|format| format == DIVIDED_POLICY_CASH_FLOW_CERT);
    let (format, domain, last_basis) = if divided {
        (
            DIVIDED_POLICY_CASH_FLOW_CERT,
            DIVIDED_POLICY_CASH_FLOW_DIGEST,
            3,
        )
    } else {
        (POLICY_CASH_FLOW_CERT, POLICY_CASH_FLOW_DIGEST, 2)
    };
    let (body, digest) = check_envelope_digest(bytes, domain)?;
    let mut r = Reader::new(body);
    if r.bytes(64, "policy cash-flow format").map_err(bad)? != format {
        return Err(invalid());
    }
    let source = r.bytes(MAX_BYTES, "policy cash-flow source").map_err(bad)?;
    let source = if divided {
        parse_split_cash_flow_cert(source)?
    } else {
        parse_cash_flow_cert(source)?
    };
    let policy_bytes = r.bytes(MAX_BYTES, "cash-flow policy bytes").map_err(bad)?;
    let decisions = r.count(1_000_000, "policy decisions").map_err(bad)?;
    if decisions > r.remaining() / 38 {
        return Err(invalid());
    }
    for _ in 0..decisions {
        let _ = r.fixed::<32>("policy decision entry").map_err(bad)?;
        let _ = r.u32("policy decision leg").map_err(bad)?;
        if r.u8("policy decision activity").map_err(bad)? > 4
            || r.u8("policy decision basis").map_err(bad)? > last_basis
        {
            return Err(invalid());
        }
    }
    r.finish().map_err(bad)?;
    let definition_digest = domain_digest(
        b"fa:statement-issuance-def:policy-cash-flow:v1",
        &[policy_bytes],
    );
    Ok(SupplementaryStatementBinding {
        family: SupplementaryStatementFamily::PolicyCashFlow,
        book_id: source.book_id,
        branch_id: source.branch_id,
        certified_at: source.certified_at,
        effective_from: source.effective_from,
        effective_through: source.effective_through,
        income_periods: None,
        definition_name: SupplementaryStatementFamily::PolicyCashFlow.definition_name(),
        definition_version: 1,
        definition_digest,
        digest,
    })
}

fn parse_split_cash_flow_cert(bytes: &[u8]) -> Result<SupplementaryStatementBinding, Refusal> {
    let invalid = || super::unavailable("invalid split cash-flow certificate");
    let bad = |error: fa_model::DecodeError| {
        super::unavailable(format!("invalid split cash-flow certificate: {error}"))
    };
    let (body, digest) = check_envelope_digest(bytes, SPLIT_CASH_FLOW_DIGEST)?;
    let mut r = Reader::new(body);
    if r.bytes(64, "split cash-flow format").map_err(bad)? != SPLIT_CASH_FLOW_CERT {
        return Err(invalid());
    }
    let source =
        parse_roll_forward_header(r.bytes(MAX_BYTES, "split cash-flow source").map_err(bad)?)?;
    let def_bytes = r
        .bytes(MAX_BYTES, "split cash-flow definition")
        .map_err(bad)?;
    let _output = r.bytes(MAX_BYTES, "split cash-flow output").map_err(bad)?;
    r.finish().map_err(bad)?;
    let definition_digest = domain_digest(
        b"fa:statement-issuance-def:split-cash-flow:v1",
        &[def_bytes],
    );
    Ok(SupplementaryStatementBinding {
        family: SupplementaryStatementFamily::SplitCashFlow,
        book_id: source.book_id,
        branch_id: source.branch_id,
        certified_at: source.known_at,
        effective_from: source.effective_from,
        effective_through: source.effective_through,
        income_periods: None,
        definition_name: SupplementaryStatementFamily::SplitCashFlow.definition_name(),
        definition_version: 1,
        definition_digest,
        digest,
    })
}

fn parse_indirect_cash_flow_cert(
    bytes: &[u8],
    v2: bool,
) -> Result<SupplementaryStatementBinding, Refusal> {
    let invalid = || super::unavailable("invalid indirect cash-flow certificate");
    let bad = |error: fa_model::DecodeError| {
        super::unavailable(format!("invalid indirect cash-flow certificate: {error}"))
    };
    let (format, domain) = if v2 {
        (INDIRECT_CASH_FLOW_CERT_V2, INDIRECT_CASH_FLOW_DIGEST_V2)
    } else {
        (INDIRECT_CASH_FLOW_CERT_V1, INDIRECT_CASH_FLOW_DIGEST_V1)
    };
    let (body, digest) = check_envelope_digest(bytes, domain)?;
    let mut r = Reader::new(body);
    if r.bytes(64, "indirect cash-flow format").map_err(bad)? != format {
        return Err(invalid());
    }
    let basis_kind = if v2 {
        let kind = r.u8("indirect cash-flow basis kind").map_err(bad)?;
        if kind != 1 && kind != 2 {
            return Err(invalid());
        }
        kind
    } else {
        0
    };
    let basis_bytes = r
        .bytes(MAX_BYTES, "indirect cash-flow basis")
        .map_err(bad)?;
    let basis = match basis_kind {
        0 => parse_cash_flow_cert(basis_bytes)?,
        1 => parse_policy_cash_flow_cert(basis_bytes)?,
        2 => parse_split_cash_flow_cert(basis_bytes)?,
        _ => return Err(invalid()),
    };
    let period_count = r.count(4096, "indirect income periods").map_err(bad)?;
    if period_count == 0 || period_count > r.remaining() / 4 {
        return Err(invalid());
    }
    let mut income_periods = Vec::with_capacity(period_count);
    for _ in 0..period_count {
        income_periods.push(
            r.str(128, "indirect income period")
                .map_err(bad)?
                .to_string(),
        );
    }
    let def_start = body.len() - r.remaining();
    let _name = r.str(256, "indirect definition name").map_err(bad)?;
    let adjustments = r.count(1_000_000, "indirect adjustments").map_err(bad)?;
    if adjustments > r.remaining() / 42 {
        return Err(invalid());
    }
    for _ in 0..adjustments {
        let _ = r.fixed::<32>("indirect entry digest").map_err(bad)?;
        let _ = r.u32("indirect leg index").map_err(bad)?;
        if r.u8("indirect category").map_err(bad)? > 2 || r.u8("indirect sign").map_err(bad)? > 1 {
            return Err(invalid());
        }
        let _ = r.str(256, "indirect reason").map_err(bad)?;
    }
    let def_end = body.len() - r.remaining();
    let _output = r.bytes(MAX_BYTES, "indirect output").map_err(bad)?;
    r.finish().map_err(bad)?;
    let definition_digest = domain_digest(
        b"fa:statement-issuance-def:indirect-cash-flow:v1",
        &[
            format,
            &[basis_kind],
            &basis.definition_digest,
            &body[def_start..def_end],
        ],
    );
    Ok(SupplementaryStatementBinding {
        family: SupplementaryStatementFamily::IndirectCashFlow,
        book_id: basis.book_id,
        branch_id: basis.branch_id,
        certified_at: basis.certified_at,
        effective_from: basis.effective_from,
        effective_through: basis.effective_through,
        income_periods: Some(income_periods),
        definition_name: SupplementaryStatementFamily::IndirectCashFlow.definition_name(),
        definition_version: if v2 { 2 } else { 1 },
        definition_digest,
        digest,
    })
}

fn parse_equity_roll_forward_cert(
    bytes: &[u8],
    v2: bool,
) -> Result<SupplementaryStatementBinding, Refusal> {
    let invalid = || super::unavailable("invalid equity roll-forward certificate");
    let bad = |error: fa_model::DecodeError| {
        super::unavailable(format!("invalid equity roll-forward certificate: {error}"))
    };
    let (format, domain) = if v2 {
        (EQUITY_CERT_V2, EQUITY_DIGEST_V2)
    } else {
        (EQUITY_CERT_V1, EQUITY_DIGEST_V1)
    };
    let (body, digest) = check_envelope_digest(bytes, domain)?;
    let mut r = Reader::new(body);
    if r.bytes(64, "equity certificate format").map_err(bad)? != format {
        return Err(invalid());
    }
    let source = parse_roll_forward_header(r.bytes(MAX_BYTES, "equity source").map_err(bad)?)?;
    let roles_start = body.len() - r.remaining();
    let issuances = r.count(4096, "equity issuance accounts").map_err(bad)?;
    if issuances > r.remaining() / 16 {
        return Err(invalid());
    }
    for _ in 0..issuances {
        let _ = r.u128("equity issuance account").map_err(bad)?;
    }
    let distributions = r.count(4096, "equity distribution accounts").map_err(bad)?;
    if distributions > r.remaining() / 16 {
        return Err(invalid());
    }
    for _ in 0..distributions {
        let _ = r.u128("equity distribution account").map_err(bad)?;
    }
    let roles_end = body.len() - r.remaining();
    let _output = r.bytes(MAX_BYTES, "equity output").map_err(bad)?;
    r.finish().map_err(bad)?;
    let definition_digest = domain_digest(
        b"fa:statement-issuance-def:equity-roll-forward:v1",
        &[format, &body[roles_start..roles_end]],
    );
    Ok(SupplementaryStatementBinding {
        family: SupplementaryStatementFamily::EquityRollForward,
        book_id: source.book_id,
        branch_id: source.branch_id,
        certified_at: source.known_at,
        effective_from: source.effective_from,
        effective_through: source.effective_through,
        income_periods: None,
        definition_name: SupplementaryStatementFamily::EquityRollForward.definition_name(),
        definition_version: if v2 { 2 } else { 1 },
        definition_digest,
        digest,
    })
}

/// Inspect canonical bytes of a retained certificate. Returns `Ok(Some(_))` for
/// the five supplementary close-package statement families (cash flow ×4 and
/// equity roll-forward), `Ok(None)` for any other certificate format, or
/// `Err(_)` if a matching family envelope fails integrity or framing checks.
pub fn parse_supplementary_statement_certificate(
    bytes: &[u8],
) -> Result<Option<SupplementaryStatementBinding>, Refusal> {
    if bytes.starts_with(b"fa:report-certificate:v") || bytes.len() < 36 || bytes.len() > MAX_BYTES
    {
        return Ok(None);
    }
    let mut r = Reader::new(bytes);
    let Ok(format) = r.bytes(64, "certificate format") else {
        return Ok(None);
    };
    if format == CASH_FLOW_CERT {
        parse_cash_flow_cert(bytes).map(Some)
    } else if format == POLICY_CASH_FLOW_CERT || format == DIVIDED_POLICY_CASH_FLOW_CERT {
        parse_policy_cash_flow_cert(bytes).map(Some)
    } else if format == SPLIT_CASH_FLOW_CERT {
        parse_split_cash_flow_cert(bytes).map(Some)
    } else if format == INDIRECT_CASH_FLOW_CERT_V1 {
        parse_indirect_cash_flow_cert(bytes, false).map(Some)
    } else if format == INDIRECT_CASH_FLOW_CERT_V2 {
        parse_indirect_cash_flow_cert(bytes, true).map(Some)
    } else if format == EQUITY_CERT_V1 {
        parse_equity_roll_forward_cert(bytes, false).map(Some)
    } else if format == EQUITY_CERT_V2 {
        parse_equity_roll_forward_cert(bytes, true).map(Some)
    } else {
        Ok(None)
    }
}

/// Whether `binding`'s civil-date window (and `income_periods` for indirect
/// cash flow) matches the declared `period` under `book`'s fiscal calendar.
///
/// Cash-flow statements must cover the exact period `[period.start, period.end - 1]`,
/// and indirect cash flow must additionally list `income_periods == [period.code]`.
/// Equity roll-forward statements must end on `period.end - 1` and start on
/// either `period.start` (period-only) or the fiscal year's first day (YTD/annual).
pub fn supplementary_period_matches(
    book: &BookContext,
    period: &PeriodRow,
    binding: &SupplementaryStatementBinding,
) -> Result<bool, Refusal> {
    let Some(period_end) = period.end.pred().ok() else {
        return Ok(false);
    };
    if binding.effective_through != period_end {
        return Ok(false);
    }
    match binding.family {
        SupplementaryStatementFamily::CashFlow
        | SupplementaryStatementFamily::PolicyCashFlow
        | SupplementaryStatementFamily::SplitCashFlow => Ok(binding.effective_from == period.start),
        SupplementaryStatementFamily::IndirectCashFlow => Ok(binding.effective_from
            == period.start
            && binding
                .income_periods
                .as_deref()
                .is_some_and(|periods| periods.len() == 1 && periods[0] == period.code)),
        SupplementaryStatementFamily::EquityRollForward => {
            if binding.effective_from == period.start {
                return Ok(true);
            }
            let Ok((fy_start, _)) = book.calendar.year_bounds(period.fiscal_year) else {
                return Ok(false);
            };
            Ok(binding.effective_from == fy_start)
        }
    }
}

/// Hash the complete certificate and check its bounded statement framing.
/// Native input and output frames stay opaque here; their authenticated
/// interpretation and mathematical replay are the facade's responsibility.
fn verify_binding<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    bytes: &[u8],
    issuance: &IssuanceRecord,
) -> Outcome<()> {
    let invalid = || {
        super::unavailable(
            "the retained statement does not match its issued book, period, definition or certified prefix",
        )
    };
    if !(32..=MAX_BYTES).contains(&bytes.len()) {
        return Ok(Err(invalid()));
    }
    let source = &issuance.issuance;
    if !bytes.starts_with(b"fa:report-certificate:v") {
        let binding = match parse_supplementary_statement_certificate(bytes) {
            Ok(Some(binding)) => binding,
            Ok(None) => return Ok(Err(invalid())),
            Err(refusal) => return Ok(Err(refusal)),
        };
        if binding.digest != source.certificate
            || binding.book_id != source.book_id
            || binding.branch_id != Id128::TRUNK
            || binding.certified_at != source.certified_at
            || binding.definition_name != source.definition_name
            || binding.definition_version != source.definition_version
            || binding.definition_digest != source.definition_digest
        {
            return Ok(Err(invalid()));
        }
        let Some(period) = crate::period_creation::canonical_period_at(
            db,
            book,
            &source.period,
            source.certified_at,
        )?
        else {
            return Ok(Err(invalid()));
        };
        if !match supplementary_period_matches(book, &period, &binding) {
            Ok(matched) => matched,
            Err(refusal) => return Ok(Err(refusal)),
        } {
            return Ok(Err(invalid()));
        }
        return Ok(Ok(()));
    }
    Ok(verify_native_binding(bytes, source))
}

fn verify_native_binding(
    bytes: &[u8],
    source: &crate::issuance::StatementIssuance,
) -> Result<(), Refusal> {
    let bad = |error: fa_model::DecodeError| {
        super::unavailable(format!("invalid issued statement binding: {error}"))
    };
    let invalid = || {
        super::unavailable(
            "the retained statement does not match its issued book, period, definition or certified prefix",
        )
    };
    let (format, selector, output, custom): (&[u8], u8, &str, bool) =
        if bytes.starts_with(b"fa:report-certificate:v11") {
            (
                b"fa:report-certificate:v11",
                9,
                "fa:custom-statement-report:v1",
                true,
            )
        } else if bytes.starts_with(b"fa:report-certificate:v12") {
            (
                b"fa:report-certificate:v12",
                10,
                "fa:functional-custom-statement:v1",
                true,
            )
        } else if bytes.starts_with(b"fa:report-certificate:v4") {
            (b"fa:report-certificate:v4", 2, "fa:statement:v1", false)
        } else if bytes.starts_with(b"fa:report-certificate:v5") {
            (
                b"fa:report-certificate:v5",
                3,
                "fa:functional-statement:v1",
                false,
            )
        } else {
            return Err(invalid());
        };
    let split = bytes.len() - 32;
    if split < format.len() {
        return Err(invalid());
    }
    let mut hash = Hasher::new();
    hash.update(format);
    hash.update(&bytes[..split]);
    if hash.finalize().0 != source.certificate || bytes[split..] != source.certificate {
        return Err(invalid());
    }
    let mut r = Reader::new(&bytes[format.len()..split]);
    if r.str(64, "statement replay scope").map_err(bad)? != "fa-fold-over-prefix"
        || r.str(64, "statement authority").map_err(bad)? != "embedded-owner"
        || r.str(64, "statement output").map_err(bad)? != output
        || r.fixed::<16>("statement book").map_err(bad)? != source.book_id.0
        || r.fixed::<16>("statement branch").map_err(bad)? != Id128::TRUNK.0
        || r.u64("statement prefix").map_err(bad)? != source.certified_at.0
        || r.u8("statement selector").map_err(bad)? != selector
    {
        return Err(invalid());
    }
    let definition = r.bytes(64 * 1024, "statement definition").map_err(bad)?;
    let mut d = Reader::new(definition);
    let domain = if custom {
        if d.fixed::<{ CUSTOM_DEFINITION.len() }>("custom definition")
            .map_err(bad)?
            .as_slice()
            != CUSTOM_DEFINITION
        {
            return Err(invalid());
        }
        r.u128("statement activation").map_err(bad)?;
        let activated = r.u64("statement activation prefix").map_err(bad)?;
        if activated == 0 || activated > source.certified_at.0 {
            return Err(invalid());
        }
        CUSTOM_DEFINITION
    } else {
        if d.fixed::<17>("statement definition").map_err(bad)? != *b"FA-STATEMENT-DEF\0"
            || d.u16("definition major").map_err(bad)? != 1
            || d.u16("definition minor").map_err(bad)? != 0
        {
            return Err(invalid());
        }
        b"fa:statement-definition:v1"
    };
    let name = d.str(64, "definition name").map_err(bad)?;
    d.str(256, "definition title").map_err(bad)?;
    if name != source.definition_name
        || d.u32("definition version").map_err(bad)? != source.definition_version
        || domain_digest(domain, &[definition]) != source.definition_digest
    {
        return Err(invalid());
    }
    let count = r.count(65_536, "statement primary periods").map_err(bad)?;
    let mut selected = false;
    let mut previous = "";
    for _ in 0..count {
        let period = r.str(128, "statement primary period").map_err(bad)?;
        if period.is_empty() || period <= previous {
            return Err(invalid());
        }
        selected |= period == source.period;
        previous = period;
    }
    if !selected {
        return Err(invalid());
    }
    let count = r
        .count(65_536, "statement comparative periods")
        .map_err(bad)?;
    let mut previous = "";
    for _ in 0..count {
        let period = r.str(128, "statement comparative period").map_err(bad)?;
        if period.is_empty() || period <= previous {
            return Err(invalid());
        }
        previous = period;
    }
    if custom {
        r.opt("statement presentation", |r| {
            r.bytes(1024, "presentation spec")
        })
        .map_err(bad)?;
    }
    r.fixed::<32>("statement registry closure").map_err(bad)?;
    r.fixed::<32>("statement journal root").map_err(bad)?;
    r.u64("statement journal leaves").map_err(bad)?;
    let required_inputs =
        7 + usize::from(selector == 3 || selector == 10) + 5 * usize::from(custom);
    let count = r
        .count(required_inputs + 4, "statement native inputs")
        .map_err(bad)?;
    if count < required_inputs {
        return Err(invalid());
    }
    for _ in 0..count {
        if r.bytes(1024 * 1024, "statement native certificate")
            .map_err(bad)?
            .is_empty()
        {
            return Err(invalid());
        }
    }
    let output = r.bytes(MAX_BYTES, "statement output bytes").map_err(bad)?;
    let mut hash = Hasher::new();
    hash.update(b"fa:report-output:v1");
    hash.update(output);
    if r.fixed::<32>("statement output digest").map_err(bad)? != hash.finalize().0 {
        return Err(invalid());
    }
    if let Some(time) = r
        .opt("statement TimeEvidence", crate::InstantSelection::read)
        .map_err(bad)?
        && (!time.is_canonical() || time.resolution.resolved_seq != source.certified_at.0)
    {
        return Err(invalid());
    }
    r.finish().map_err(bad)?;
    Ok(())
}
