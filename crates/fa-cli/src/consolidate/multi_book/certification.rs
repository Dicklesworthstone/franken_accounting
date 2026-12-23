//! Controller approval of a complete, independently replayed native review.
//! Nothing in the review can request a write, choose a path or grant authority.

use std::io::Read;

use fa::consolidation::native_multi_book::{GroupCertificate, GroupCertification};

use super::super::ConsolidationView;
use super::{
    Args, Book, Capability, Fail, Files, JournalView, Json, Oid, VId, parse_vid, review, usage,
};
use crate::cli::{hex, write_new_output_file};
use crate::json::{obj, s};

const HELP: &str = "fa consolidate --period <code> --input locations.json --review group.review --digest <review_digest> [--certify --dry-run | --certify --approval <vid> [--certificate-out <file>] | --certificate <file>]";
const LIMIT: usize = 16 * 1024 * 1024;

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
        if args.flag("--review").is_none() || args.flag("--digest").is_none() {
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
        let mut expected = Vec::new();
        let approval = match self {
            Self::Plan => None,
            Self::Certify(vid, _) => Some(vid),
            Self::Verify(path) => {
                std::fs::File::open(files.resolve(path))
                    .and_then(|f| f.take(LIMIT as u64 + 1).read_to_end(&mut expected))
                    .map_err(|e| {
                        usage(format!("cannot read group certificate {path}: {e}"), HELP)
                    })?;
                if expected.len() > LIMIT {
                    return Err(review::mismatch("group certificate exceeds 16 MiB"));
                }
                Some(
                    GroupCertificate::approval_selector(&expected)
                        .ok_or_else(|| review::mismatch("invalid group certificate header"))?,
                )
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
        } else if matches!(self, Self::Plan) {
            view.human.push(format!(
                "  approve this statement set with fa approve --proposal {} --sign-key <key file> --as <approver>",
                hex(&result.proposal_digest.0)
            ));
        } else {
            return Err(review::mismatch("missing approval for group certificate"));
        }
        view.group_certificate = output(&result, document, matches!(self, Self::Verify(_)));
        Ok(())
    }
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
