//! Offline CLI verification of filing tie-out certificates
//! (`fa-verify filing-tieout`, plan §12.1, bead `fa-r8zg.47`).

use super::{Args, Check, Json, Read, Usage, Verdict, h, identity_hex, load, n, s, subject};
use crate::report::{
    FilingTieOutExpectation, VerifiedFilingTieOut, verify_filing_tieout_certificate,
};

const SCOPE_FILING_TIEOUT: &str = "filing_tieout_certificate";

pub(super) fn run(args: &Args, read: Read<'_>) -> Result<Vec<Check>, Usage> {
    let path = subject(args, "a filing tie-out certificate artifact")?;
    let expected_certificate_digest = args
        .one("--expect")
        .map(|v| identity_hex::<32>(v, "filing-tieout --expect"))
        .transpose()?;
    let filing_path = args.one("--filing").map(str::to_owned);
    let require_filing_bytes = args.has("--require-filing-bytes");

    let cert_bytes = load(read, path, args.hex)?;
    let external_filing = match filing_path {
        Some(ref p) => Some(load(read, p, false)?),
        None => None,
    };
    let expectation = FilingTieOutExpectation {
        expected_certificate_digest,
        external_filing_bytes: external_filing.as_deref(),
        require_filing_bytes,
    };

    let check = match verify_filing_tieout_certificate(&cert_bytes, &expectation) {
        Ok(verified) => checked(verified),
        Err(err) => Check {
            name: "filing_tieout",
            scope: SCOPE_FILING_TIEOUT,
            verdict: Verdict::Fail,
            detail: vec![("predicate", s(err.predicate))],
            reason: Some(err.to_string()),
        },
    };
    Ok(vec![check])
}

fn checked(v: VerifiedFilingTieOut) -> Check {
    Check::pass(
        "filing_tieout",
        SCOPE_FILING_TIEOUT,
        vec![
            ("book_id", h(&v.book_id)),
            ("branch_id", h(&v.branch_id)),
            (
                "book_known_ats",
                Json::List(v.book_known_ats.iter().copied().map(n).collect()),
            ),
            ("filing_document_oid", h(&v.filing_document_oid)),
            ("filing_doc_commit", h(&v.filing_doc_commit)),
            ("format", s(v.format.as_str())),
            ("verification_scope", s(v.verification_scope.as_str())),
            ("filing_bytes_checked", Json::Bool(v.filing_bytes_checked)),
            ("total_facts", n(v.total_facts)),
            ("mapped_facts", n(v.mapped_facts)),
            ("agrees", n(v.agrees)),
            ("agrees_after_rounding", n(v.agrees_after_rounding)),
            ("differs", n(v.differs)),
            ("not_mapped", n(v.not_mapped)),
            ("no_certified_row", n(v.no_certified_row)),
            ("missing_filed_rows", n(v.missing_filed_rows)),
            ("unreadable_facts", n(v.unreadable_facts)),
            ("conflicting_repeats", n(v.conflicting_repeats)),
            ("tieout_digest", h(&v.tieout_digest)),
            ("certificate_digest", h(&v.certificate_digest)),
        ],
    )
}
