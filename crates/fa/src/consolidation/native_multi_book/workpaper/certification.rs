//! A group certificate is a detached proof over the original book histories.
//! The Workpaper supplies the exact statements and elimination movements. The
//! approval binds that evidence, the translation movements, and the caller's
//! additional review commitment. Only the host can replay a file's locations.
//! This read never publishes a monetary entry or a StatementIssuance.
//!
//! A range certificate (fa-bfrg) binds the certificates of consecutive
//! months, each regenerated from its replayed journals, under one more
//! independent approval: an annual statement is a new statement.

use std::collections::BTreeSet;

use asupersync::fs::Vfs;
use fa_journal::{KernelError, policy};
use fa_model::{ApprovalRef, Oid, Reader, Writer, domain_digest};
use fa_policy::sod::Party;
use fa_policy::{Approval, Capability, Profile};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::super::{NativeEliminationJournal, NativeReportingJournal, encoding};
use super::{EliminationReview, ReviewedJournal, invalid};
use crate::{AsyncBook, Outcome};

const PROPOSAL: &[u8] = b"fa:group-statement-approval:v1";
const CERTIFICATE: &[u8] = b"fa:group-statement-certificate:v1";
const RANGE_PROPOSAL: &[u8] = b"fa:group-range-approval:v1";
const RANGE_CERTIFICATE: &[u8] = b"fa:group-range-certificate:v1";
/// The largest proposal a selector reads from an untrusted file.
const SELECTOR_LIMIT: usize = 16 * 1024 * 1024;

/// Recomputed sign-off proposal. Only an approved proposal has a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupCertification {
    pub proposal_digest: Oid,
    pub security_policy_epoch: u64,
    pub uploader: VId,
    pub uploaded_at: CommitSeq,
    pub review: EliminationReview,
    pub certificate: Option<GroupCertificate>,
}

/// Canonical, source-dependent proof of independent statement approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupCertificate {
    pub approval_vid: VId,
    pub approver: VId,
    pub approved_at: CommitSeq,
    bytes: Vec<u8>,
}

impl GroupCertificate {
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn digest(&self) -> Oid {
        Oid(domain_digest(CERTIFICATE, &[&self.bytes]))
    }

    /// The only selector read from an untrusted file. It proves nothing.
    /// Regenerate and compare *all* bytes, including format and approval.
    #[must_use]
    pub fn approval_selector(bytes: &[u8]) -> Option<VId> {
        let mut reader = Reader::new(bytes.strip_prefix(CERTIFICATE)?);
        reader.u128("group certificate approval").ok().map(VId)
    }

    /// What an untrusted certificate file names, so that a range can
    /// regenerate it without the month's review file (fa-bfrg). It proves
    /// nothing either: regenerate from these and compare every byte.
    #[must_use]
    pub fn selectors(bytes: &[u8]) -> Option<GroupCertificateSelectors> {
        let mut reader = Reader::new(bytes.strip_prefix(CERTIFICATE)?);
        let approval = VId(reader.u128("group certificate approval").ok()?);
        reader.u64("group certificate approval sequence").ok()?;
        let proposal = reader
            .bytes(SELECTOR_LIMIT, "group certificate proposal")
            .ok()?;
        let mut proposal = Reader::new(proposal.strip_prefix(PROPOSAL)?);
        proposal.fixed::<16>("group book").ok()?;
        proposal.u64("group known_at").ok()?;
        let run_digest = Oid(proposal.fixed("group run digest").ok()?);
        proposal.fixed::<32>("elimination journal digest").ok()?;
        proposal.fixed::<32>("reporting journal digest").ok()?;
        let review_digest = Oid(proposal.fixed("review digest").ok()?);
        let document = Oid(proposal.fixed("Workpaper").ok()?);
        Some(GroupCertificateSelectors {
            approval,
            run_digest,
            document,
            review_digest,
        })
    }
}

/// The approval, run, Workpaper and review commitment a group certificate
/// file names (fa-bfrg), read without any check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupCertificateSelectors {
    pub approval: VId,
    pub run_digest: Oid,
    pub document: Oid,
    pub review_digest: Oid,
}

/// One month of a certified range (fa-bfrg): the movement journals the range
/// replayed for it, and what its certificate file names.
pub struct GroupRangeMonth<'a> {
    pub period: &'a str,
    pub journal: &'a NativeEliminationJournal,
    pub reporting: &'a NativeReportingJournal,
    pub document: Oid,
    pub review_digest: Oid,
    pub approval: VId,
}

/// A range's recomputed sign-off proposal, with each month's certificate
/// regenerated from the range's own replay. Only an approved proposal has a
/// certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRangeCertification {
    pub proposal_digest: Oid,
    pub security_policy_epoch: u64,
    pub months: Vec<GroupCertification>,
    pub certificate: Option<GroupRangeCertificate>,
}

/// Canonical proof of the independent approval of a range of certified
/// months. It carries each month's certificate bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRangeCertificate {
    pub approval_vid: VId,
    pub approver: VId,
    pub approved_at: CommitSeq,
    bytes: Vec<u8>,
}

impl GroupRangeCertificate {
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn digest(&self) -> Oid {
        Oid(domain_digest(RANGE_CERTIFICATE, &[&self.bytes]))
    }

    /// The only selector read from an untrusted range file. It proves
    /// nothing: regenerate and compare all bytes.
    #[must_use]
    pub fn approval_selector(bytes: &[u8]) -> Option<VId> {
        let mut reader = Reader::new(bytes.strip_prefix(RANGE_CERTIFICATE)?);
        reader
            .u128("group range certificate approval")
            .ok()
            .map(VId)
    }
}

fn proposal_bytes(
    journal: &NativeEliminationJournal,
    reporting: &NativeReportingJournal,
    document: Oid,
    evidence: &ReviewedJournal,
    review_digest: Oid,
    epoch: u64,
) -> Result<Vec<u8>, crate::BookError> {
    let mut w = Writer::new();
    w.fixed(PROPOSAL)
        .fixed(&journal.book_id().0)
        .u64(journal.known_at().0)
        .fixed(&journal.run_digest().0)
        .fixed(&journal.digest().0)
        .fixed(&reporting.digest().0)
        .fixed(&review_digest.0)
        .fixed(&document.0)
        .u128(evidence.preparer.principal.0)
        .u64(evidence.uploaded_at.0)
        .u128(evidence.review.reviewer.0)
        .u64(evidence.review.reviewed_at.0)
        .bytes(&evidence.attestation)
        .u64(epoch);
    w.finish().map_err(encoding)
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Bind the native statement pair to its retained Workpaper, a separately
    /// replayed review commitment and an independent approval at current policy.
    /// Both journals must have been derived from exactly the same native runs.
    /// Supplying no approval returns only the proposal for a human to approve.
    #[allow(clippy::too_many_arguments)]
    pub async fn certify_member_books(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        journal: &NativeEliminationJournal,
        reporting: &NativeReportingJournal,
        document: Oid,
        review_digest: Oid,
        approval: Option<VId>,
    ) -> Outcome<GroupCertification> {
        Ok(self
            .certify_month(
                cx,
                capability,
                journal,
                reporting,
                document,
                review_digest,
                approval,
            )
            .await?
            .map(|(certification, _)| certification))
    }

    /// [`Self::certify_member_books`], with the Workpaper's preparer, whom a
    /// range's approver must not be either.
    #[allow(clippy::too_many_arguments)]
    async fn certify_month(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        journal: &NativeEliminationJournal,
        reporting: &NativeReportingJournal,
        document: Oid,
        review_digest: Oid,
        approval: Option<VId>,
    ) -> Outcome<(GroupCertification, Party)> {
        if let Err(r) =
            self.admit_functional_report(cx, capability.holder(), capability, None, true)?
        {
            return Ok(Err(r));
        }
        if reporting.run_digest() != journal.run_digest()
            || reporting.previous_run_digest() != journal.previous_run_digest()
            || review_digest.0 == [0; 32]
        {
            return Ok(Err(invalid(
                "the group certificate requires matching native runs and a complete review commitment",
            )));
        }
        let evidence = match self
            .reviewed_eliminations(cx, capability, journal, document)
            .await?
        {
            Ok(evidence) => evidence,
            Err(r) => return Ok(Err(r)),
        };
        let head =
            match self.admit_functional_report(cx, capability.holder(), capability, None, true)? {
                Ok(head) => head,
                Err(r) => return Ok(Err(r)),
            };
        // Reuse the kernel's approval witnesses, including retained capability
        // scope, registered signing keys, immutable rows and preparer exclusion.
        // This transaction is always discarded. No proof read advances head.
        let txn = self.db.begin(&cx.txn()).map_err(KernelError::from)?;
        let result = (|| -> Outcome<GroupCertification> {
            if txn.basis() != head {
                return Ok(Err(invalid(
                    "the reporting book changed during certification",
                )));
            }
            let epoch = policy::epoch_witness(&txn, &self.db)?;
            let bytes = proposal_bytes(
                journal,
                reporting,
                document,
                &evidence,
                review_digest,
                epoch,
            )?;
            let digest = domain_digest(PROPOSAL, &[&bytes]);
            let mut result = GroupCertification {
                proposal_digest: Oid(digest),
                security_policy_epoch: epoch,
                uploader: evidence.preparer.principal,
                uploaded_at: evidence.uploaded_at,
                review: evidence.review,
                certificate: None,
            };
            let Some(approval_vid) = approval else {
                return Ok(Ok(result));
            };
            let cited = ApprovalRef {
                approval_vid,
                approved_digest: digest,
            };
            // Apply the same independent Human approval standard as statement
            // issuance. This certificate alone never changes issuance history.
            let key = fa_policy::sod::control_key("IssuanceControl", None, "Issue");
            if let Err(r) = policy::authorize_approvals(
                &txn,
                &self.db,
                &self.context,
                &[cited],
                &digest,
                epoch,
                &key,
                1,
                evidence.preparer,
            )? {
                return Ok(Err(r));
            }
            let row = txn
                .vertex(&self.db, approval_vid)
                .map_err(KernelError::from)?
                .ok_or_else(|| {
                    KernelError::Corrupt("witnessed group approval disappeared".into())
                })?;
            let record = fa_journal::rows::bytes(
                &row,
                fa_model::symbols::property::FA_PAYLOAD,
                "group statement approval",
            )?;
            let (approval, _) = Approval::decode_record(&record).map_err(|error| {
                KernelError::Corrupt(format!("invalid group statement approval: {error}"))
            })?;
            if row.created_at <= evidence.review.reviewed_at
                || approval.profile != Profile::Human
                || approval.principal == evidence.preparer.principal
                || approval.op != fa_policy::Op::Approve
            {
                return Ok(Err(invalid(
                    "a different Human must approve the exact group proposal after Workpaper review",
                )));
            }
            let mut w = Writer::new();
            w.fixed(CERTIFICATE)
                .u128(approval_vid.0)
                .u64(row.created_at.0)
                .bytes(&bytes)
                .fixed(&digest)
                .bytes(&record);
            result.certificate = Some(GroupCertificate {
                approval_vid,
                approver: approval.principal,
                approved_at: row.created_at,
                bytes: w.finish().map_err(encoding)?,
            });
            Ok(Ok(result))
        })();
        txn.abort();
        Ok(result?.map(|certification| (certification, evidence.preparer)))
    }

    /// Bind a range of consecutive certified months (fa-bfrg). Each month's
    /// certificate is regenerated here from the movement journals the range
    /// replayed and the selectors its file names, so a month is in the range
    /// only as approved. Each month's movements must start from the run of
    /// the month before it. The range itself needs one more independent Human
    /// approval: after every month's approval, and from no one who prepared a
    /// month's Workpaper. Supplying no approval returns only the proposal.
    pub async fn certify_member_book_range(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        label: &str,
        months: &[GroupRangeMonth<'_>],
        approval: Option<VId>,
    ) -> Outcome<GroupRangeCertification> {
        if months.len() < 2 || label.is_empty() {
            return Ok(Err(invalid(
                "a range certificate names its range and binds at least two certified months",
            )));
        }
        for pair in months.windows(2) {
            if pair[1].journal.previous_run_digest() != Some(pair[0].journal.run_digest()) {
                return Ok(Err(invalid(&format!(
                    "the movements of {} do not start from the run of {}, so the months are not consecutive runs",
                    pair[1].period, pair[0].period
                ))));
            }
        }
        let mut regenerated = Vec::with_capacity(months.len());
        let mut preparers = BTreeSet::new();
        let mut last_preparer = None;
        let mut latest_approval = CommitSeq(0);
        for month in months {
            let (certification, preparer) = match self
                .certify_month(
                    cx,
                    capability,
                    month.journal,
                    month.reporting,
                    month.document,
                    month.review_digest,
                    Some(month.approval),
                )
                .await?
            {
                Ok(certified) => certified,
                Err(r) => return Ok(Err(r)),
            };
            let Some(certificate) = &certification.certificate else {
                return Err(KernelError::Corrupt(
                    "an approved month has no group certificate".into(),
                )
                .into());
            };
            latest_approval = latest_approval.max(certificate.approved_at);
            preparers.insert(preparer.principal);
            last_preparer = Some(preparer);
            regenerated.push(certification);
        }
        let Some(preparer) = last_preparer else {
            return Err(KernelError::Corrupt("a range without months".into()).into());
        };
        let head =
            match self.admit_functional_report(cx, capability.holder(), capability, None, true)? {
                Ok(head) => head,
                Err(r) => return Ok(Err(r)),
            };
        let txn = self.db.begin(&cx.txn()).map_err(KernelError::from)?;
        let result = (|| -> Outcome<GroupRangeCertification> {
            if txn.basis() != head {
                return Ok(Err(invalid(
                    "the reporting book changed during certification",
                )));
            }
            let epoch = policy::epoch_witness(&txn, &self.db)?;
            // Each month by its label, its certificate's digest and the
            // sequence of its approval, in the range's order.
            let certified: Vec<(&str, &GroupCertificate)> = months
                .iter()
                .zip(&regenerated)
                .filter_map(|(month, certification)| {
                    certification
                        .certificate
                        .as_ref()
                        .map(|certificate| (month.period, certificate))
                })
                .collect();
            let mut w = Writer::new();
            w.fixed(RANGE_PROPOSAL)
                .fixed(&self.context.book_id.0)
                .str(label)
                .list(&certified, |w, (period, certificate)| {
                    w.str(period)
                        .fixed(&certificate.digest().0)
                        .u64(certificate.approved_at.0);
                })
                .u64(epoch);
            let bytes = w.finish().map_err(encoding)?;
            let digest = domain_digest(RANGE_PROPOSAL, &[&bytes]);
            let mut result = GroupRangeCertification {
                proposal_digest: Oid(digest),
                security_policy_epoch: epoch,
                months: regenerated.clone(),
                certificate: None,
            };
            let Some(approval_vid) = approval else {
                return Ok(Ok(result));
            };
            let cited = ApprovalRef {
                approval_vid,
                approved_digest: digest,
            };
            let key = fa_policy::sod::control_key("IssuanceControl", None, "Issue");
            if let Err(r) = policy::authorize_approvals_in(
                &txn,
                &self.db,
                &self.context,
                &[cited],
                &digest,
                epoch,
                &key,
                1,
                preparer,
                Some(&preparers),
            )? {
                return Ok(Err(r));
            }
            let row = txn
                .vertex(&self.db, approval_vid)
                .map_err(KernelError::from)?
                .ok_or_else(|| {
                    KernelError::Corrupt("witnessed group range approval disappeared".into())
                })?;
            let record = fa_journal::rows::bytes(
                &row,
                fa_model::symbols::property::FA_PAYLOAD,
                "group range approval",
            )?;
            let (approval, _) = Approval::decode_record(&record).map_err(|error| {
                KernelError::Corrupt(format!("invalid group range approval: {error}"))
            })?;
            if row.created_at <= latest_approval
                || approval.profile != Profile::Human
                || preparers.contains(&approval.principal)
                || approval.op != fa_policy::Op::Approve
            {
                return Ok(Err(invalid(
                    "a Human who prepared none of its months' Workpapers must approve the exact range proposal after every month's approval",
                )));
            }
            let mut w = Writer::new();
            w.fixed(RANGE_CERTIFICATE)
                .u128(approval_vid.0)
                .u64(row.created_at.0)
                .bytes(&bytes)
                .fixed(&digest)
                .bytes(&record)
                .list(&certified, |w, (_, certificate)| {
                    w.bytes(certificate.canonical_bytes());
                });
            result.certificate = Some(GroupRangeCertificate {
                approval_vid,
                approver: approval.principal,
                approved_at: row.created_at,
                bytes: w.finish().map_err(encoding)?,
            });
            Ok(Ok(result))
        })();
        txn.abort();
        result
    }
}
