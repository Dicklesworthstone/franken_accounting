//! Controller approval of a complete, independently replayed native review.
//! Nothing in the review can request a write, choose a path or grant authority.

use std::collections::BTreeMap;
use std::io::Read;

use fa::consolidation::native_multi_book::{
    GroupCertificate, GroupCertification, GroupRangeCertificate, GroupRangeCertification,
    GroupRangeMonth, NativeEliminationJournal, NativeMultiBookConsolidation,
    NativeReportingJournal,
};

use super::super::ConsolidationView;
use super::{
    Args, Book, Capability, Fail, Files, JournalView, Json, Oid, RANGE_CERTIFY_HELP, VId,
    parse_json, parse_vid, review, usage,
};
use crate::cli::{hex, write_new_output_file};
use crate::json::{obj, s};

const HELP: &str = "fa consolidate --period <code> --input locations.json --review group.review --digest <review_digest> [--certify --dry-run | --certify --approval <vid> [--certificate-out <file>] | --certificate <file>]";
const LIMIT: usize = 16 * 1024 * 1024;

/// At most 16 MiB of the file at `path`, a certificate this command checks.
fn read_limited(files: &Files, path: &str, what: &str) -> Result<Vec<u8>, Fail> {
    let mut bytes = Vec::new();
    std::fs::File::open(files.resolve(path))
        .and_then(|f| f.take(LIMIT as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| usage(format!("cannot read {what} {path}: {e}"), HELP))?;
    if bytes.len() > LIMIT {
        return Err(review::mismatch(&format!("{what} exceeds 16 MiB")));
    }
    Ok(bytes)
}

/// A range certificate, or a month certificate it lists, that does not
/// match the range's own replay (fa-bfrg).
fn range_mismatch(message: &str) -> Fail {
    Fail::Verification {
        message: format!("group range certificate failed verification: {message}"),
        detail: Json::Null,
        cite: Some("plan §12 (consolidation at retained source coordinates)".into()),
        fix: Some(
            "list in --month-certificates each month's own certificate file, as fa consolidate --period <month> ... --certify --approval <vid> --certificate-out <file> wrote it, and replay the range at the group sequences its months were certified at".into(),
        ),
    }
}

/// One month of a range to certify (fa-bfrg): its period and the movement
/// journals the range's own replay gave it.
pub(super) struct RangeMonthJournals {
    pub(super) period: String,
    pub(super) journal: NativeEliminationJournal,
    pub(super) reporting: NativeReportingJournal,
}

impl RangeMonthJournals {
    /// The journals of the run `report`, whose month follows `previous`'s.
    pub(super) fn of(
        report: &NativeMultiBookConsolidation,
        previous: Option<&NativeMultiBookConsolidation>,
    ) -> Result<Self, Fail> {
        let (journal, reporting) = report.movement_journals(previous)??;
        Ok(Self {
            period: report.group.period.clone(),
            journal,
            reporting,
        })
    }
}

pub(super) enum Request<'a> {
    Plan,
    Certify(VId, Option<&'a str>),
    Verify(&'a str),
}

impl<'a> Request<'a> {
    pub(super) fn parse(args: &'a Args) -> Result<Option<Self>, Fail> {
        let action = match (
            args.switch("--certify"),
            args.switch("--dry-run"),
            args.flag("--approval"),
            args.flag("--certificate-out"),
            args.flag("--certificate"),
        ) {
            (false, false, None, None, None) => return Ok(None),
            (true, true, None, None, None) => Self::Plan,
            (true, false, Some(vid), path, None) if !matches!(path, Some("" | "-")) => {
                Self::Certify(parse_vid(vid, "--approval")?, path)
            }
            (false, false, None, None, Some(path)) if !matches!(path, "" | "-") => {
                Self::Verify(path)
            }
            _ => {
                return Err(usage(
                    "choose one group certificate operation with its required inputs",
                    HELP,
                ));
            }
        };
        // A range is certified from its months' certificates (fa-bfrg,
        // checked in `multi_book::options`), a month from its saved review.
        if args.flag("--for").is_none()
            && (args.flag("--review").is_none() || args.flag("--digest").is_none())
        {
            return Err(usage(
                "a group certificate requires --review and its independently saved --digest",
                HELP,
            ));
        }
        Ok(Some(action))
    }

    pub(super) fn execute(
        self,
        book: &mut Book,
        capability: &Capability,
        journal: &JournalView,
        digest: Oid,
        files: &Files,
        view: &mut ConsolidationView,
    ) -> Result<(), Fail> {
        let (document, _) = journal
            .review
            .ok_or_else(|| review::mismatch("no reviewed Workpaper"))?;
        let (approval, expected) = match self {
            Self::Plan => (None, Vec::new()),
            Self::Certify(vid, _) => (Some(vid), Vec::new()),
            Self::Verify(path) => {
                let expected = read_limited(files, path, "group certificate")?;
                let approval = GroupCertificate::approval_selector(&expected)
                    .ok_or_else(|| review::mismatch("invalid group certificate header"))?;
                (Some(approval), expected)
            }
        };
        let result = book.certify_member_books(
            capability,
            &journal.journal,
            &journal.reporting,
            document,
            digest,
            approval,
        )??;
        if let Some(certificate) = &result.certificate {
            let bytes = certificate.canonical_bytes();
            if bytes.len() > LIMIT {
                return Err(review::mismatch("group certificate exceeds 16 MiB"));
            }
            let verb = match self {
                Self::Verify(_) => {
                    if bytes != expected {
                        return Err(review::mismatch(
                            "group certificate differs from the native review and approval",
                        ));
                    }
                    "verified"
                }
                Self::Certify(_, path) => {
                    if let Some(path) = path {
                        write_new_output_file(
                            files,
                            path,
                            bytes,
                            "group certificate",
                            "--certificate-out",
                        )?;
                    }
                    "produced"
                }
                Self::Plan => {
                    return Err(Fail::Internal(
                        "unexpected approval in group proposal".into(),
                    ));
                }
            };
            view.human.push(format!(
                "  {verb} group certificate {} approved by {:032x} at sequence {}",
                hex(&certificate.digest().0),
                certificate.approver.0,
                certificate.approved_at.0
            ));
        } else if !matches!(self, Self::Plan) {
            // A plan's approval and certificate commands follow the report
            // (fa-y8ou, `multi_book::next_steps`).
            return Err(review::mismatch("missing approval for group certificate"));
        }
        view.group_certificate = output(&result, document, matches!(self, Self::Verify(_)));
        Ok(())
    }

    /// Plan, certify or check the range `label` from the certificates of its
    /// months that `listing` names, one per month (fa-bfrg). Each month's
    /// certificate is regenerated from this range's own replay and compared
    /// with its file byte for byte; the range proposal binds them in order.
    /// Returns the `range_certificate` object and its human lines.
    pub(super) fn execute_range(
        self,
        book: &mut Book,
        capability: &Capability,
        label: &str,
        months: &[RangeMonthJournals],
        listing: &str,
        files: &Files,
    ) -> Result<(Json, Vec<String>), Fail> {
        let paths = month_certificates(label, months, listing, files)?;
        // Read every month before certifying any, naming the first missing.
        let mut certificates = Vec::with_capacity(months.len());
        for month in months {
            let Some(path) = paths.get(month.period.as_str()) else {
                return Err(usage(
                    format!(
                        "{label} needs the certificate of {0}, and --month-certificates names none for {0}",
                        month.period
                    ),
                    format!(
                        "certify {0} first: fa consolidate --period {0} --input locations.json --review <file> --digest <review_digest> --certify --approval <vid> --certificate-out <file> --book <group-dir> --json, then add {{\"period\":\"{0}\",\"certificate\":\"<file>\"}} to --month-certificates",
                        month.period
                    ),
                ));
            };
            let bytes = read_limited(files, path, "group certificate")?;
            let selectors = GroupCertificate::selectors(&bytes).ok_or_else(|| {
                range_mismatch(&format!(
                    "the certificate file of {} is not a group certificate",
                    month.period
                ))
            })?;
            if selectors.run_digest != month.journal.run_digest() {
                return Err(range_mismatch(&format!(
                    "the certificate of {} certifies another run than the one this range replays for it; replay each month at the group sequence it was certified at (its history known_at, and --as-known-at for {label}'s last month)",
                    month.period
                )));
            }
            certificates.push((bytes, selectors));
        }
        let (approval, expected) = match self {
            Self::Plan => (None, Vec::new()),
            Self::Certify(vid, _) => (Some(vid), Vec::new()),
            Self::Verify(path) => {
                let expected = read_limited(files, path, "group range certificate")?;
                let approval = GroupRangeCertificate::approval_selector(&expected)
                    .ok_or_else(|| range_mismatch("invalid group range certificate header"))?;
                (Some(approval), expected)
            }
        };
        let selected: Vec<GroupRangeMonth<'_>> = months
            .iter()
            .zip(&certificates)
            .map(|(month, (_, selectors))| GroupRangeMonth {
                period: &month.period,
                journal: &month.journal,
                reporting: &month.reporting,
                document: selectors.document,
                review_digest: selectors.review_digest,
                approval: selectors.approval,
            })
            .collect();
        let result = book.certify_member_book_range(capability, label, &selected, approval)??;
        let mut checked = Vec::with_capacity(months.len());
        for ((month, (bytes, _)), regenerated) in
            months.iter().zip(&certificates).zip(&result.months)
        {
            match &regenerated.certificate {
                Some(certificate) if certificate.canonical_bytes() == bytes.as_slice() => {
                    checked.push((month, regenerated.uploader, certificate));
                }
                _ => {
                    return Err(range_mismatch(&format!(
                        "the certificate file of {} differs from the certificate its approval gives this range's replay",
                        month.period
                    )));
                }
            }
        }
        if checked.len() != months.len() {
            return Err(Fail::Internal(
                "a range certification omitted a month".into(),
            ));
        }
        let mut human = Vec::new();
        if let Some(certificate) = &result.certificate {
            let bytes = certificate.canonical_bytes();
            if bytes.len() > LIMIT {
                return Err(range_mismatch("group range certificate exceeds 16 MiB"));
            }
            let verb = match self {
                Self::Verify(_) => {
                    if bytes != expected {
                        return Err(range_mismatch(
                            "group range certificate differs from the months' certificates and the approval",
                        ));
                    }
                    "verified"
                }
                Self::Certify(_, path) => {
                    if let Some(path) = path {
                        write_new_output_file(
                            files,
                            path,
                            bytes,
                            "group range certificate",
                            "--certificate-out",
                        )?;
                    }
                    "produced"
                }
                Self::Plan => {
                    return Err(Fail::Internal(
                        "unexpected approval in group range proposal".into(),
                    ));
                }
            };
            human.push(format!(
                "  {verb} group range certificate {} of {label} approved by {:032x} at sequence {}",
                hex(&certificate.digest().0),
                certificate.approver.0,
                certificate.approved_at.0
            ));
        } else if matches!(self, Self::Plan) {
            human.push(format!(
                "  group range proposal {} of {label}: {} certified months",
                hex(&result.proposal_digest.0),
                result.months.len()
            ));
        } else {
            return Err(range_mismatch(
                "missing approval for group range certificate",
            ));
        }
        let verified = matches!(self, Self::Verify(_));
        Ok((range_output(&result, label, &checked, verified), human))
    }
}

/// The month certificate files `listing` names, by period: a JSON array of
/// `{"period","certificate"}`, each a month of `label` named once.
fn month_certificates(
    label: &str,
    months: &[RangeMonthJournals],
    listing: &str,
    files: &Files,
) -> Result<BTreeMap<String, String>, Fail> {
    let document = files.read_text(listing)?;
    let Json::Arr(rows) = parse_json(listing, &document)? else {
        return Err(usage(
            "--month-certificates names a JSON array of {\"period\",\"certificate\"}",
            RANGE_CERTIFY_HELP,
        ));
    };
    let mut paths = BTreeMap::new();
    for row in &rows {
        super::fields(row, &["period", "certificate"], "a month certificate")?;
        let period = super::text(row, "period")?;
        let path = super::text(row, "certificate")?;
        if !months.iter().any(|month| month.period == period) {
            return Err(usage(
                format!("--month-certificates names {period}, which is not a month of {label}"),
                RANGE_CERTIFY_HELP,
            ));
        }
        if paths.insert(period.to_string(), path.to_string()).is_some() {
            return Err(usage(
                format!("--month-certificates names {period} twice"),
                RANGE_CERTIFY_HELP,
            ));
        }
    }
    Ok(paths)
}

/// The `range_certificate` object: the range proposal and, once approved,
/// its certificate, over `months`, each month with its Workpaper's uploader
/// and the certificate its file holds, as checked.
fn range_output(
    result: &GroupRangeCertification,
    label: &str,
    months: &[(&RangeMonthJournals, VId, &GroupCertificate)],
    verified: bool,
) -> Json {
    let certificate = result.certificate.as_ref();
    let vid = |id: VId| s(format!("{:032x}", id.0));
    let rows = months
        .iter()
        .map(|(month, uploader, month_certificate)| {
            obj(vec![
                ("period", s(&month.period)),
                ("run_digest", s(hex(&month.journal.run_digest().0))),
                ("certificate_digest", s(hex(&month_certificate.digest().0))),
                ("approval_vid", vid(month_certificate.approval_vid)),
                ("approver", vid(month_certificate.approver)),
                (
                    "approved_at",
                    Json::Int(month_certificate.approved_at.0.into()),
                ),
                ("uploader", vid(*uploader)),
            ])
        })
        .collect();
    obj(vec![
        ("range", s(label)),
        ("proposal_digest", s(hex(&result.proposal_digest.0))),
        (
            "security_policy_epoch",
            Json::Int(result.security_policy_epoch.into()),
        ),
        ("months", Json::Arr(rows)),
        (
            "approval_vid",
            certificate.map_or(Json::Null, |c| vid(c.approval_vid)),
        ),
        (
            "approver",
            certificate.map_or(Json::Null, |c| vid(c.approver)),
        ),
        (
            "approved_at",
            certificate.map_or(Json::Null, |c| Json::Int(c.approved_at.0.into())),
        ),
        (
            "certificate_digest",
            certificate.map_or(Json::Null, |c| s(hex(&c.digest().0))),
        ),
        (
            "bytes",
            certificate.map_or(Json::Null, |c| s(hex(c.canonical_bytes()))),
        ),
        (
            "verified",
            certificate.map_or(Json::Null, |_| Json::Bool(verified)),
        ),
    ])
}

fn output(result: &GroupCertification, document: Oid, verified: bool) -> Json {
    let certificate = result.certificate.as_ref();
    let vid = |id: VId| s(format!("{:032x}", id.0));
    obj(vec![
        ("proposal_digest", s(hex(&result.proposal_digest.0))),
        (
            "security_policy_epoch",
            Json::Int(result.security_policy_epoch.into()),
        ),
        ("uploader", vid(result.uploader)),
        ("uploaded_at", Json::Int(result.uploaded_at.0.into())),
        ("reviewer", vid(result.review.reviewer)),
        ("reviewed_at", Json::Int(result.review.reviewed_at.0.into())),
        ("document", s(hex(&document.0))),
        (
            "approval_vid",
            certificate.map_or(Json::Null, |c| vid(c.approval_vid)),
        ),
        (
            "approver",
            certificate.map_or(Json::Null, |c| vid(c.approver)),
        ),
        (
            "approved_at",
            certificate.map_or(Json::Null, |c| Json::Int(c.approved_at.0.into())),
        ),
        (
            "certificate_digest",
            certificate.map_or(Json::Null, |c| s(hex(&c.digest().0))),
        ),
        (
            "bytes",
            certificate.map_or(Json::Null, |c| s(hex(c.canonical_bytes()))),
        ),
        (
            "verified",
            certificate.map_or(Json::Null, |_| Json::Bool(verified)),
        ),
    ])
}
