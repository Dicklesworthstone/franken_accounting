//! Retain and replay a native elimination journal as reporting-book evidence.
//! Accounting stays pinned to the selected group prefix. The upload and the
//! independent review necessarily occur later, so verify them at current head.

mod certification;
pub use certification::{
    GroupCertificate, GroupCertificateSelectors, GroupCertification, GroupRangeCertificate,
    GroupRangeCertification, GroupRangeMonth,
};

use asupersync::fs::Vfs;
use fa_journal::attestation::{Subject, review_vid};
use fa_journal::custody::{custody_chain_at, custody_vid};
use fa_journal::evidence::{doc_commit, document_oid, document_vid, verify_row};
use fa_journal::{
    AttestationClaim, CustodyBody, DocumentAdded, DocumentRead, KernelError, Refusal, UploadRequest,
};
use fa_model::{IntakeSource, Oid};
use fa_policy::sod::Party;
use fa_policy::{Capability, Op, Profile};
use fa_registry::evidence_policy::EvidencePolicy;
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::NativeEliminationJournal;
use crate::statement_definition::original;
use crate::{AsyncBook, BookError, Outcome};

const MIME: &str = "application/vnd.frankenaccounting.consolidation-eliminations.v1";

/// An independent review of the replayed Workpaper, not a posting approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EliminationReview {
    pub reviewer: VId,
    pub reviewed_at: CommitSeq,
}

struct ReviewedJournal {
    preparer: Party,
    uploaded_at: CommitSeq,
    review: EliminationReview,
    attestation: Vec<u8>,
}

fn invalid(detail: &str) -> Refusal {
    super::super::refusal(
        detail,
        "replay the original member and group prefixes, retain that exact elimination Workpaper and have an independent Human run fa document attest review <oid> in the reporting book",
    )
}

fn workpaper_kind() -> Result<u8, BookError> {
    EvidencePolicy::embedded()?
        .kind_by_name("Workpaper")
        .map(|kind| kind.tag)
        .ok_or_else(|| KernelError::Corrupt("Workpaper kind is not registered".into()).into())
}

/// Document identity commits to kind and content. Check MIME, uploader and
/// custody independently at intake, even after a later custody transfer has
/// advanced the current Document row's creation sequence.
fn receipt<V: Vfs + Clone>(
    db: &Database<V>,
    journal: &NativeEliminationJournal,
    oid: Oid,
) -> Outcome<(Party, CommitSeq)> {
    let Some(row) = db
        .vertex(custody_vid(journal.book_id(), &oid, 0))
        .map_err(KernelError::from)?
    else {
        return Ok(Err(invalid(
            "the elimination Workpaper has no custody receipt",
        )));
    };
    let at = row.created_at;
    let Some(birth) = db
        .vertex_at(document_vid(&oid), at)
        .map_err(KernelError::from)?
    else {
        return Ok(Err(invalid(
            "the elimination Workpaper was absent at intake",
        )));
    };
    if at <= journal.known_at()
        || birth.created_at != at
        || !original(db, &row)?
        || !original(db, &birth)?
    {
        return Ok(Err(invalid(
            "the elimination Workpaper requires an immutable intake after the group prefix",
        )));
    }
    let document =
        verify_row(&birth, &EvidencePolicy::embedded()?).map_err(KernelError::Corrupt)?;
    if document.book_id != journal.book_id()
        || document.mime != MIME
        || document.oid() != oid
        || fa_journal::document_record(db, &oid)?.as_ref() != Some(&document)
    {
        return Ok(Err(invalid(
            "the elimination Workpaper metadata differs from its original intake",
        )));
    }
    let chain = custody_chain_at(db, &oid, at)?;
    let [(event, recorded)] = chain.as_slice() else {
        return Ok(Err(invalid(
            "the elimination Workpaper requires a unique initial receipt",
        )));
    };
    let uploader = document.retrieved_by;
    let expected = CustodyBody::Receipt {
        source: IntakeSource::Upload {
            principal: uploader,
        },
        received_by: uploader,
        digest_at_receipt: document.doc_commit,
        run_ref: None,
    };
    if *recorded != at
        || event.book_id != journal.book_id()
        || event.document_oid != oid
        || event.index != 0
        || event.body != expected
    {
        return Ok(Err(invalid(
            "the elimination Workpaper differs from its upload receipt",
        )));
    }
    let policy = EvidencePolicy::embedded()?;
    let profile = if document.grade == fa_journal::upload::upload_grade(&policy, Profile::Human)? {
        Profile::Human
    } else if document.grade == fa_journal::upload::upload_grade(&policy, Profile::Agent)? {
        // Agent and System share the stricter non-human intake grade.
        Profile::Agent
    } else {
        return Ok(Err(invalid(
            "the Workpaper does not have a native upload grade",
        )));
    };
    Ok(Ok((
        Party {
            principal: uploader,
            profile,
        },
        at,
    )))
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    async fn prepare_elimination_evidence(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        journal: &NativeEliminationJournal,
    ) -> Outcome<()> {
        // A reopened book may not yet have loaded the upload and review
        // history. Admit a current whole-book read before hydrating it.
        let head = match self
            .prepare_functional_report(cx, capability.holder(), capability, None, false)
            .await?
        {
            Ok(head) => head,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if journal.book_id() != self.context().book_id || journal.known_at() > head {
            return Ok(Err(invalid(
                "the elimination journal does not belong to this reporting book and history",
            )));
        }
        Ok(Ok(()))
    }

    /// Upload a replay-derived Workpaper through ordinary evidence custody.
    /// Retrying the same selection keeps the original uploader and receipt.
    pub async fn retain_elimination_journal(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        journal: &NativeEliminationJournal,
    ) -> Outcome<DocumentAdded> {
        if let Err(denial) =
            fa_policy::require(capability, Op::Post, "retaining elimination evidence")
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self
            .prepare_elimination_evidence(cx, capability, journal)
            .await?
        {
            return Ok(Err(refusal));
        }
        let request = UploadRequest {
            kind: workpaper_kind()?,
            mime: MIME.into(),
            bytes: journal.canonical_bytes().to_vec(),
            asserted_grade: None,
        };
        let added = match self.upload_document(cx, capability, request).await? {
            Ok(added) => added,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if added.already_recorded {
            // Duplicate intake returns metadata without fetching an external
            // blob. Require the retained bytes to remain reproducible too.
            if let Err(refusal) = self
                .elimination_receipt(cx, capability, journal, added.oid)
                .await?
            {
                return Ok(Err(refusal));
            }
        }
        Ok(Ok(added))
    }

    async fn elimination_receipt(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        journal: &NativeEliminationJournal,
        document: Oid,
    ) -> Outcome<(Party, CommitSeq)> {
        let kind = workpaper_kind()?;
        let expected = doc_commit(kind, journal.canonical_bytes());
        if document_oid(journal.book_id(), &expected) != document {
            return Ok(Err(invalid(
                "the selected Workpaper does not match the replayed elimination journal",
            )));
        }
        let retained = match self.read_document_for(cx, capability, &document).await? {
            Ok(DocumentRead::Full(retained)) => retained,
            Ok(DocumentRead::Redacted(_)) => {
                return Ok(Err(invalid(
                    "a redacted Workpaper cannot verify the complete elimination journal",
                )));
            }
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) =
            self.admit_functional_report(cx, capability.holder(), capability, None, false)?
        {
            return Ok(Err(refusal));
        }
        if retained.book_id != journal.book_id()
            || retained.kind != kind
            || retained.mime != MIME
            || retained.bytes != journal.canonical_bytes()
        {
            return Ok(Err(invalid(
                "the retained elimination Workpaper differs from native replay",
            )));
        }
        self.query(cx, |db, _| receipt(db, journal, document))
    }

    /// Require the complete authorized bytes of the recomputed journal and
    /// an original, subsequent Reviewed attestation by another Human.
    pub async fn verify_elimination_journal(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        journal: &NativeEliminationJournal,
        document: Oid,
    ) -> Outcome<EliminationReview> {
        Ok(self
            .reviewed_eliminations(cx, capability, journal, document)
            .await?
            .map(|evidence| evidence.review))
    }

    async fn reviewed_eliminations(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        journal: &NativeEliminationJournal,
        document: Oid,
    ) -> Outcome<ReviewedJournal> {
        if let Err(refusal) = self
            .prepare_elimination_evidence(cx, capability, journal)
            .await?
        {
            return Ok(Err(refusal));
        }
        let (preparer, uploaded_at) = match self
            .elimination_receipt(cx, capability, journal, document)
            .await?
        {
            Ok(intake) => intake,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.query(cx, |db, book| {
            let vid = review_vid(book.book_id, &document);
            let Some((stored, reviewed_at)) = fa_journal::read_attestation(db, vid)? else {
                return Ok(Err(invalid(
                    "the elimination Workpaper has no independent Reviewed attestation",
                )));
            };
            let Some(row) = db.vertex(vid).map_err(KernelError::from)? else {
                return Ok(Err(invalid("the elimination Workpaper review is missing")));
            };
            let review = &stored.attestation;
            if !original(db, &row)?
                || reviewed_at <= uploaded_at
                || review.book_id != book.book_id
                || review.subject != Subject::Document(document)
                || !matches!(review.claim, AttestationClaim::Reviewed { .. })
                || stored.binding.profile != Profile::Human
                || review.principal == preparer.principal
            {
                return Ok(Err(invalid(
                    "the elimination Workpaper requires an independent Human review of the original upload",
                )));
            }
            Ok(Ok(ReviewedJournal {
                preparer,
                uploaded_at,
                review: EliminationReview { reviewer: review.principal, reviewed_at },
                attestation: stored.canonical_bytes()?,
            }))
        })
    }
}
