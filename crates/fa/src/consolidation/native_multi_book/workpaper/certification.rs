//! A group certificate is a detached proof over the original book histories.
//! The Workpaper supplies the exact statements and elimination movements. The
//! approval binds that evidence, the translation movements, and the caller's
//! additional review commitment. Only the host can replay a file's locations.
//! This read never publishes a monetary entry or a StatementIssuance.

use asupersync::fs::Vfs;
use fa_journal::{KernelError, policy};
use fa_model::{ApprovalRef, Oid, Reader, Writer, domain_digest};
use fa_policy::{Approval, Capability, Profile};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::super::{NativeEliminationJournal, NativeReportingJournal, encoding};
use super::{EliminationReview, ReviewedJournal, invalid};
use crate::{AsyncBook, Outcome};

const PROPOSAL: &[u8] = b"fa:group-statement-approval:v1";
const CERTIFICATE: &[u8] = b"fa:group-statement-certificate:v1";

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
        result
    }
}
