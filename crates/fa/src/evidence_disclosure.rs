//! Journal-authenticated, capability-gated evidence disclosure (plan §9/§13).
//!
//! Compose the existing inclusion and protected document producers. The exact
//! entry digest, document identity, citation role and chunk request are caller
//! inputs, never inferred from an untrusted proof. No artifact leaves this
//! operation unless both producers and their binding checks succeed. These are
//! two existing wire formats, not a new bundle, signature or completeness claim.

use asupersync::fs::Vfs;
use fa_journal::{KernelError, Refusal, exit};
use fa_model::{Entry, EvidenceRef, Id128};
use fa_notary::disclosure;
use fa_policy::{Capability, Op};
use fgdb_types::CommitSeq;
use fgdb_types::context::PurposeContexts;

use crate::{
    AsyncBook, Book, BookError, DocumentDisclosureArtifact, Outcome, ProofArtifact, ProofKind,
    ProofRequest,
};

pub use fa_docket::EvidenceDisclosureRequest;

fn proof_request(req: EvidenceDisclosureRequest) -> ProofRequest {
    ProofRequest {
        state: req.state,
        kind: ProofKind::Inclusion {
            entry: req.entry,
            with_record: true,
        },
    }
}

/// Raw entry-inclusion and document-disclosure artifacts for the independent
/// verifier's journal-authenticated document mode. The selected unsigned
/// checkpoint still needs independently established recipient trust.
///
/// The inclusion record reveals the entry's complete committed wire, including
/// its other public evidence citations. This requires whole-book read/produce,
/// not merely permission to read the selected document. The document claim is
/// membership_only; no custody, provenance, authorization or completeness claim
/// is authenticated by these proofs. Debug deliberately omits both wire payloads.
#[derive(Clone, PartialEq, Eq)]
pub struct EvidenceDisclosureArtifact {
    pub entry_digest: [u8; 32],
    pub citation: EvidenceRef,
    pub inclusion: ProofArtifact,
    pub disclosure: DocumentDisclosureArtifact,
}

impl core::fmt::Debug for EvidenceDisclosureArtifact {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EvidenceDisclosureArtifact")
            .field("document", &self.citation.document_oid)
            .field("role", &self.citation.role)
            .field("state", &self.inclusion.checkpoint.oid)
            .field("requested_chunks", &self.disclosure.requested_chunks)
            .field("inclusion_byte_length", &self.inclusion.bytes.len())
            .field("disclosure_byte_length", &self.disclosure.bytes.len())
            .finish_non_exhaustive()
    }
}

fn invalid_request(message: impl Into<String>) -> Refusal {
    Refusal::new(
        fa_journal::refusal::code::STRUCTURE,
        exit::USAGE,
        message,
        "plan §9.1 / §13.1 (exact journal-authenticated evidence selection)",
        "select the expected entry digest and its exact document/role citation, with a nonempty ascending chunk request",
    )
}

fn preflight_authority(book: Id128, capability: &Capability) -> Result<(), Refusal> {
    // Whole-book read and produce authority precedes expiry/revocation checks,
    // request inspection, or any storage observation (plan §9.1 / §13.1,
    // FA-INV-13).
    fa_policy::admit_read(capability, capability.holder(), book)
        .and_then(|()| fa_policy::require(capability, Op::Produce, "exporting cited evidence"))
        .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        .map_err(|denial| fa_journal::policy::refusal(&denial))
}

fn select_citation(
    book: Id128,
    request: EvidenceDisclosureRequest,
    record: Option<(Entry, CommitSeq)>,
    inclusion: &ProofArtifact,
) -> Outcome<EvidenceRef> {
    // The inclusion producer has already admitted this exact entry at the
    // selected checkpoint. Absence or another coordinate is stored corruption,
    // not an invitation to substitute a later entry or another checkpoint.
    let (entry, recorded_at) = record.ok_or_else(|| {
        KernelError::Corrupt("included evidence entry disappeared during export".into())
    })?;
    if entry.proposal.book_id != book || recorded_at > inclusion.checkpoint.state.through_seq {
        return Err(KernelError::Corrupt(
            "evidence entry is outside the selected book/checkpoint".into(),
        )
        .into());
    }
    if entry.entry_digest != request.expected_entry_digest {
        return Ok(Err(invalid_request(
            "the selected entry does not match the expected entry digest",
        )));
    }
    let mut matches = entry.proposal.evidence.iter().filter(|citation| {
        citation.document_oid == request.document && citation.role == request.role
    });
    let Some(citation) = matches.next() else {
        return Ok(Err(invalid_request(
            "the selected entry does not cite this document in the requested role",
        )));
    };
    if matches.next().is_some()
        || fa_journal::evidence::document_oid(book, &citation.doc_commit) != request.document
    {
        return Err(KernelError::Corrupt(
            "evidence citation is duplicated or bound to another book/document".into(),
        )
        .into());
    }
    Ok(Ok(*citation))
}

fn finish(
    request: EvidenceDisclosureRequest,
    citation: EvidenceRef,
    inclusion: ProofArtifact,
    disclosure: DocumentDisclosureArtifact,
) -> Outcome<EvidenceDisclosureArtifact> {
    if disclosure.document != citation.document_oid || disclosure.doc_commit != citation.doc_commit
    {
        return Err(KernelError::Corrupt(
            "protected disclosure does not match the entry's exact document commitment".into(),
        )
        .into());
    }
    Ok(Ok(EvidenceDisclosureArtifact {
        entry_digest: request.expected_entry_digest,
        citation,
        inclusion,
        disclosure,
    }))
}

impl Book {
    /// Produce an entry proof (including its committed record) and exactly the
    /// requested permitted document chunks, bound to the selected citation.
    /// Current read/produce authority is mandatory. Governed evidence continues
    /// to require an existing readable view unless privileged is independently
    /// held; this method never derives a view or upgrades the caller's authority.
    /// Every outcome leaves journal, custody and checkpoint state unchanged.
    pub fn export_evidence_disclosure(
        &mut self,
        capability: &Capability,
        request: EvidenceDisclosureRequest,
        requested_chunks: &[u64],
    ) -> Outcome<EvidenceDisclosureArtifact> {
        let book = self.context().book_id;
        if let Err(refusal) = preflight_authority(book, capability) {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.admit_current(capability)? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = disclosure::validate_request(requested_chunks)
            .map_err(|e| invalid_request(e.to_string()))
        {
            return Ok(Err(refusal));
        }
        let inclusion =
            match self.export_proof(capability.holder(), capability, proof_request(request))? {
                Ok(proof) => proof,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let stored_entry = match self.read_entry(capability, request.entry)? {
            Ok(found) => found,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let citation = match select_citation(book, request, stored_entry, &inclusion)? {
            Ok(citation) => citation,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let disclosed = match self.export_document_disclosure(
            capability,
            &request.document,
            requested_chunks,
        )? {
            Ok(disclosed) => disclosed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        finish(request, citation, inclusion, disclosed)
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// The same operation on the caller's runtime and filesystem. No runtime,
    /// detached task, publication or fresh clock observation is introduced.
    /// Cancellation discards the whole result, including any already prepared
    /// inclusion artifact; neither producer performs a book write.
    pub async fn export_evidence_disclosure(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: EvidenceDisclosureRequest,
        requested_chunks: &[u64],
    ) -> Outcome<EvidenceDisclosureArtifact> {
        let book = self.context().book_id;
        if let Err(refusal) = preflight_authority(book, capability) {
            return Ok(Err(refusal));
        }
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        if let Err(refusal) = self.query(cx, |db, book_ctx| {
            Ok(fa_journal::policy::current_at(db, book_ctx, capability)?.map(|_| ()))
        })? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = disclosure::validate_request(requested_chunks)
            .map_err(|e| invalid_request(e.to_string()))
        {
            return Ok(Err(refusal));
        }
        let inclusion =
            match self.export_proof(cx, capability.holder(), capability, proof_request(request))? {
                Ok(proof) => proof,
                Err(refusal) => return Ok(Err(refusal)),
            };
        query.checkpoint().map_err(BookError::Context)?;
        let citation = match select_citation(
            book,
            request,
            self.read_entry(cx, request.entry)?,
            &inclusion,
        )? {
            Ok(citation) => citation,
            Err(refusal) => return Ok(Err(refusal)),
        };
        query.checkpoint().map_err(BookError::Context)?;
        let disclosed = match self
            .export_document_disclosure(cx, capability, &request.document, requested_chunks)
            .await?
        {
            Ok(disclosed) => disclosed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let artifact = finish(request, citation, inclusion, disclosed);
        query.checkpoint().map_err(BookError::Context)?;
        artifact
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BookKeys, Entropy};
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_journal::BookSpec;
    use fa_model::Oid;
    use fa_money::UnitRegistry;
    use fa_time::{DateDay, FiscalCalendar};
    use fgdb::MemVfs;
    use fgdb_types::VId;
    use std::path::Path;

    const PRINCIPAL: VId = VId(7);

    fn cap(ops: &[&str]) -> Capability {
        Capability::embedded(PRINCIPAL, ops).unwrap()
    }

    fn dummy_request() -> EvidenceDisclosureRequest {
        EvidenceDisclosureRequest {
            state: None,
            entry: VId(1),
            expected_entry_digest: [0x11; 32],
            document: Oid([0x22; 32]),
            role: 1,
        }
    }

    fn spec(book_id: Id128) -> BookSpec {
        BookSpec {
            book_id,
            name: "Evidence disclosure authority".into(),
            base_unit: UnitRegistry::embedded().unwrap().lookup("USD").unwrap(),
            calendar: FiscalCalendar::monthly("disclosure", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        }
    }

    #[test]
    fn scope_expiry_and_revocation_precede_chunk_validation_on_book_and_async_book() {
        let book_id = Id128([92; 16]);
        let req = dummy_request();

        // Sync Book path
        let mut book = Book::create_memory(
            BookKeys::for_development(92),
            spec(book_id),
            Entropy::deterministic(92),
        )
        .unwrap();
        let full = cap(&["read", "produce"]);
        let head = book.head(&full).unwrap().unwrap();
        assert_eq!(
            book.export_evidence_disclosure(&full, req, &[])
                .unwrap()
                .unwrap_err()
                .code,
            fa_journal::refusal::code::STRUCTURE,
            "valid whole-book authority still validates malformed chunk requests"
        );
        for scoped in [
            full.clone().for_accounts(&["1000"]).unwrap(),
            full.clone().on_branch(Id128([3; 16])).unwrap(),
        ] {
            assert_eq!(
                book.export_evidence_disclosure(&scoped, req, &[])
                    .unwrap()
                    .unwrap_err()
                    .code,
                fa_journal::refusal::code::CAPABILITY,
                "whole-book reach refusal precedes malformed chunk requests"
            );
        }
        let expired = full.clone().expiring_at(head);
        for bad_chunks in [&[][..], &[2, 1][..]] {
            assert_eq!(
                book.export_evidence_disclosure(&expired, req, bad_chunks)
                    .unwrap()
                    .unwrap_err()
                    .code,
                "FA-REF-014",
                "expiry refusal precedes malformed chunk requests"
            );
        }
        book.revoke_capability(
            cap(&["issue_capability"]),
            full.commitment().unwrap(),
            DateDay::from_ymd(2026, 1, 1).unwrap(),
            b"revoke-sync-evidence-disclosure",
            "revoke sync evidence disclosure",
        )
        .unwrap()
        .unwrap();
        for bad_chunks in [&[][..], &[2, 1][..]] {
            assert_eq!(
                book.export_evidence_disclosure(&full, req, bad_chunks)
                    .unwrap()
                    .unwrap_err()
                    .code,
                "FA-REF-023",
                "revocation refusal precedes malformed chunk requests"
            );
        }

        // AsyncBook path
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        let mut async_book = runtime
            .block_on(AsyncBook::create_with_vfs(
                &cx,
                vfs,
                Path::new("evidence-disclosure"),
                BookKeys::for_development(93),
                spec(Id128([93; 16])),
                Entropy::deterministic(93),
            ))
            .unwrap();
        let ahead = async_book.head(&cx).unwrap();
        let a_full = cap(&["read", "produce"]);
        assert_eq!(
            runtime
                .block_on(async_book.export_evidence_disclosure(&cx, &a_full, req, &[]))
                .unwrap()
                .unwrap_err()
                .code,
            fa_journal::refusal::code::STRUCTURE
        );
        for scoped in [
            a_full.clone().for_accounts(&["1000"]).unwrap(),
            a_full.clone().on_branch(Id128([4; 16])).unwrap(),
        ] {
            assert_eq!(
                runtime
                    .block_on(async_book.export_evidence_disclosure(&cx, &scoped, req, &[]))
                    .unwrap()
                    .unwrap_err()
                    .code,
                fa_journal::refusal::code::CAPABILITY
            );
        }
        let a_expired = a_full.clone().expiring_at(ahead);
        for bad_chunks in [&[][..], &[2, 1][..]] {
            assert_eq!(
                runtime
                    .block_on(
                        async_book.export_evidence_disclosure(&cx, &a_expired, req, bad_chunks,)
                    )
                    .unwrap()
                    .unwrap_err()
                    .code,
                "FA-REF-014"
            );
        }
        let context = async_book.context().clone();
        let revoke_req = fa_journal::RevocationRequest {
            capability: cap(&["issue_capability"]),
            revoked: a_full.commitment().unwrap(),
            effective_date: DateDay::from_ymd(2026, 1, 1).unwrap(),
            idempotency_key: b"revoke-async-evidence-disclosure".to_vec(),
            description: async_book
                .seal_text(&cx, "revoke async evidence disclosure")
                .unwrap(),
        };
        runtime
            .block_on(fa_journal::revoke_capability(
                &mut async_book.db,
                &cx,
                &context,
                revoke_req,
            ))
            .unwrap()
            .unwrap();
        for bad_chunks in [&[][..], &[2, 1][..]] {
            assert_eq!(
                runtime
                    .block_on(async_book.export_evidence_disclosure(&cx, &a_full, req, bad_chunks))
                    .unwrap()
                    .unwrap_err()
                    .code,
                "FA-REF-023"
            );
        }
    }
}
