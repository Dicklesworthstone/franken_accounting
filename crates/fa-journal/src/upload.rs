//! Capability-bound document uploads (plan §9.3, fa-vwf).
//!
//! Uploads create evidence objects, not monetary or branch-control entries.
//! The uploader and provenance grade come from the session capability. An
//! Agent with `post` may supply evidence; that never permits trunk postings.
//! Machine uploads are conservatively AgentUpload, not a receipt-derived
//! Connector, ThirdPartySigned or Generated claim.
//!
//! Inline and external intake share admission, identity and custody laws.
//! External bytes become durable before the document and receipt publish in
//! one witnessed transaction. Aborting may leave an unreferenced blob, never
//! a committed document whose bytes have not finished writing.
//!
//! The host authenticates the capability; this module enforces it. Legacy raw
//! intake methods remain explicitly trusted embedded-owner entrypoints.

use fa_model::symbols::relation;
use fa_model::{IntakeSource, Oid};
use fa_policy::principal_key::SignatureVerifier;
use fa_policy::{Capability, Op, Profile};
use fa_registry::evidence_policy::EvidencePolicy;
use fgdb::{Database, WriteBatch, WriteTxn, WriteTxnError};
use fgdb_types::CommitSeq;
use fgdb_types::context::PurposeContexts;

use crate::evidence::{
    Document, DocumentAdded, DocumentProvenanceProof, SignedConnectorAttestation,
    derivation_sources, doc_commit, document_vid, drift, intake_check, intake_check_admitting,
    stage_connector_attestation, stage_document, verify_provenance_proof_in_txn, verify_row,
};
use crate::genesis::BookContext;
use crate::policy;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::edge_id;

pub mod external;
pub use external::{
    prepare_external_upload, upload_document_in_store, upload_external_document,
    upload_verified_document_in_store, upload_verified_external_document,
};

/// Bytes supplied by a session. Identity and provenance are derived, not input.
#[derive(Clone, Debug)]
pub struct UploadRequest {
    pub kind: u8,
    pub mime: String,
    pub bytes: Vec<u8>,
    /// An optional assertion, never a choice: it must equal the derived grade.
    pub asserted_grade: Option<u8>,
}

/// A repeat is complete; a new document retains its admission witnesses.
#[derive(Debug)]
#[must_use]
pub enum UploadPreparation {
    AlreadyRecorded(DocumentAdded),
    Ready(Box<PreparedUpload>),
}

#[derive(Debug)]
struct UploadSummary {
    oid: Oid,
    doc_commit: [u8; 32],
    kind: u8,
    grade: u8,
    size: u64,
}

/// The immutable document, receipt, and original capability witnesses.
/// Dropping or aborting publishes neither document nor receipt. An external
/// preparation may already have durably written unreferenced blob bytes.
#[derive(Debug)]
#[must_use]
pub struct PreparedUpload {
    txn: WriteTxn,
    capability: Capability,
    summary: UploadSummary,
}

impl PreparedUpload {
    #[must_use]
    pub fn basis(&self) -> CommitSeq {
        self.txn.basis()
    }

    #[must_use]
    pub fn document_oid(&self) -> Oid {
        self.summary.oid
    }

    pub fn abort(self) {
        self.txn.abort();
    }

    /// Recheck sequence expiry and publish with the original revocation and
    /// policy witnesses. Intervening changes are not refreshed away.
    pub async fn commit<V: asupersync::fs::Vfs + Clone>(
        self,
        db: &mut Database<V>,
        cx: &PurposeContexts,
    ) -> Outcome<DocumentAdded> {
        let commit = cx.commit();
        commit.checkpoint().map_err(WriteTxnError::Interrupted)?;
        let Self {
            mut txn,
            capability,
            summary,
        } = self;
        if let Err(denial) = fa_policy::current(&capability, db.frontier()?) {
            txn.abort();
            return Ok(Err(policy::refusal(&denial)));
        }
        match txn.commit(db, &commit).await {
            Ok(recorded_at) => Ok(Ok(DocumentAdded {
                oid: summary.oid,
                doc_commit: summary.doc_commit,
                vid: document_vid(&summary.oid),
                kind: summary.kind,
                grade: summary.grade,
                size: summary.size,
                recorded_at,
                already_recorded: false,
            })),
            Err(WriteTxnError::Write(
                fgdb::WriteError::FirstCommitterWins { .. }
                | fgdb::WriteError::AlreadyLive { .. }
                | fgdb::WriteError::IdentitySpent { .. },
            )) => Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                "document intake lost an admission or identity witness",
                "FA-INV-05; FA-INV-10; FG-LAW-FCW-01",
                "retry the upload under current session authority; an existing document retains its original provenance and receipt",
            ))),
            Err(error) => Err(error.into()),
        }
    }
}

/// A checked upload before any bytes or graph effects have been staged. The
/// original transaction survives external I/O; it is never opened again at
/// publication. Keeping this private prevents callers from replacing inputs.
struct AdmittedUpload {
    txn: WriteTxn,
    capability: Capability,
    document: Document,
    kind: String,
    source: IntakeSource,
    summary: UploadSummary,
    /// The sources a derived document's `DERIVED_FROM` lineage names,
    /// read in this transaction.
    derived_from: Vec<Oid>,
    /// Verified signed connector attestation to stage atomically alongside
    /// the document and receipt (`fa-r8zg.25`).
    connector_attestation: Option<SignedConnectorAttestation>,
}

enum UploadAdmission {
    AlreadyRecorded(DocumentAdded),
    New(Box<AdmittedUpload>),
}

impl AdmittedUpload {
    fn stage<V: asupersync::fs::Vfs + Clone>(
        mut self,
        db: &mut Database<V>,
        batch: WriteBatch,
    ) -> Result<Box<PreparedUpload>, KernelError> {
        let mut batches = vec![batch];
        if !self.derived_from.is_empty() {
            let child = document_vid(&self.summary.oid);
            let mut lineage = WriteBatch::new(relation::DERIVED_FROM);
            for parent in &self.derived_from {
                let target = document_vid(parent);
                lineage.add_edge(
                    edge_id(relation::DERIVED_FROM, child, target),
                    child,
                    target,
                    vec![],
                );
            }
            batches.push(lineage);
        }
        if let Err(error) = self.txn.write_ordered(db, batches) {
            self.txn.abort();
            return Err(error.into());
        }
        Ok(Box::new(PreparedUpload {
            txn: self.txn,
            capability: self.capability,
            summary: self.summary,
        }))
    }
}

/// The registered grade of an upload, without reading storage or accepting a
/// caller's account of who supplied it. System uploads are self-sourced too.
pub fn upload_grade(policy: &EvidencePolicy, profile: Profile) -> Result<u8, KernelError> {
    let name = match profile {
        Profile::Human => "HumanUpload",
        Profile::Agent | Profile::System => "AgentUpload",
    };
    let grade = policy
        .grade_by_name(name)
        .ok_or_else(|| KernelError::Corrupt(format!("evidence policy has no {name} grade")))?;
    if !grade.intake {
        return Err(KernelError::Corrupt(format!(
            "evidence policy does not admit the derived {name} upload grade"
        )));
    }
    Ok(grade.tag)
}

/// Stage only the Workpaper derived from an already-admitted allocation.
/// The enclosing single-post transaction witnesses the caller, checks the
/// evidence minimum, and either aborts or publishes this intake with the entry.
pub(crate) fn stage_allocation_driver<V: asupersync::fs::Vfs + Clone>(
    txn: &mut WriteTxn,
    db: &mut Database<V>,
    book: &BookContext,
    capability: &Capability,
    policy: &EvidencePolicy,
    basis: &crate::allocation::AllocationPosting,
) -> Outcome<Option<[u8; 32]>> {
    let bytes = match basis.basis_bytes() {
        Ok(bytes) => bytes,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let document = Document {
        book_id: book.book_id,
        kind: crate::allocation::ALLOCATION_DOCUMENT_KIND,
        mime: "application/x-fa-allocation-basis".into(),
        grade: upload_grade(policy, capability.sod_profile())?,
        retrieved_by: capability.holder(),
        bytes,
    };
    if txn.vertex(db, document_vid(&document.oid()))?.is_some() {
        return Ok(Ok(None));
    }
    if let Err(denial) = fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    let kind = match intake_check(
        policy,
        book,
        &document,
        crate::evidence::inline_document_bound(policy),
    ) {
        Ok(kind) => kind,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let source = IntakeSource::Upload {
        principal: capability.holder(),
    };
    if let Err(refusal) = crate::custody::admit_source(&source) {
        return Ok(Err(refusal));
    }
    let mut batch = WriteBatch::new(relation::CUSTODY_OF);
    stage_document(&mut batch, book, &document, &kind)?;
    crate::custody::stage_receipt(
        &mut batch,
        book,
        &document,
        source,
        capability.holder(),
        None,
    )?;
    // This intake version fixes the receipt at index zero with Upload source,
    // no import run, and both actors equal to the document's retrieved_by.
    let digest = fa_model::domain_digest(
        b"fa:allocation-driver-intake:v1",
        &[&document.canonical_bytes()?],
    );
    txn.write_ordered(db, vec![batch])?;
    Ok(Ok(Some(digest)))
}

/// Shared inline/external admission. There is no storage observation before
/// the operation, book and scope checks, and no content hashing or blob access
/// before current expiry and the original revocation witness are checked.
fn admit_upload<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: UploadRequest,
    max_bytes: u64,
) -> Outcome<UploadAdmission> {
    cx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
    if let Err(denial) = fa_policy::require(capability, Op::Post, "uploading evidence")
        .and_then(|()| fa_policy::scope(capability, book.book_id))
        .and_then(|()| fa_policy::admit_direct_write(capability))
        .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
    {
        return Ok(Err(policy::refusal(&denial)));
    }
    let policy =
        EvidencePolicy::embedded().map_err(|error| KernelError::Corrupt(error.to_string()))?;
    let grade = upload_grade(&policy, capability.sod_profile())?;
    if request
        .asserted_grade
        .is_some_and(|asserted| asserted != grade)
    {
        return Ok(Err(Refusal::new(
            code::GRADE_UNVERIFIED,
            exit::REFUSAL,
            format!(
                "the asserted provenance grade does not equal the upload grade derived from the {} session",
                capability.sod_profile().name(),
            ),
            "plan §9.3; FA-INV-05; fa-vwf (provenance is derived from the acquisition path)",
            "omit the grade assertion; a human Reviewed attestation, not relabeling an upload, satisfies the self-sourced evidence gate",
        )));
    }
    let document = Document {
        book_id: book.book_id,
        kind: request.kind,
        mime: request.mime,
        grade,
        retrieved_by: capability.holder(),
        bytes: request.bytes,
    };
    let kind = match intake_check(&policy, book, &document, max_bytes) {
        Ok(kind) => kind,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if let Err(refusal) = policy::current_at(db, book, capability)? {
        return Ok(Err(refusal));
    }
    let source = IntakeSource::Upload {
        principal: capability.holder(),
    };
    if let Err(refusal) = crate::custody::admit_source(&source) {
        return Ok(Err(refusal));
    }
    let txn_cx = cx.txn();
    let txn = db.begin(&txn_cx)?;
    if let Err(refusal) = policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let _epoch = policy::epoch_witness(&txn, db)?;
    let oid = document.oid();
    let vid = document_vid(&oid);
    if let Some(row) = txn.vertex(db, vid)? {
        let receipt = crate::custody::custody_vid(book.book_id, &oid, 0);
        let intake = txn.vertex(db, receipt)?;
        txn.abort();
        let stored = match verify_row(&row, &policy) {
            Ok(stored) => stored,
            Err(why) => return Ok(Err(drift(&oid, &why))),
        };
        let Some(intake) = intake else {
            return Ok(Err(drift(&oid, "its custody receipt (event 0) is missing")));
        };
        // Identity is content based. Storage choice, another uploader, or a
        // new grade assertion never upgrades the original immutable receipt.
        // Report the immutable intake receipt's `created_at`, not the Document
        // vertex's Tier-D `created_at` which advances on custody transfers.
        return Ok(Ok(UploadAdmission::AlreadyRecorded(DocumentAdded {
            oid: stored.oid(),
            doc_commit: stored.doc_commit,
            vid,
            kind: stored.kind,
            grade: stored.grade,
            size: stored.size,
            recorded_at: intake.created_at,
            already_recorded: true,
        })));
    }
    let derived_from = match derivation_sources(&document, &oid, &policy, book, |parent| {
        Ok(txn.vertex(db, parent)?)
    })? {
        Ok(parents) => parents,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };
    let summary = UploadSummary {
        oid,
        doc_commit: document.doc_commit(),
        kind: document.kind,
        grade: document.grade,
        size: u64::try_from(document.bytes.len())
            .map_err(|_| KernelError::Corrupt("document size exceeds u64".into()))?,
    };
    Ok(Ok(UploadAdmission::New(Box::new(AdmittedUpload {
        txn,
        capability: capability.clone(),
        document,
        kind,
        source,
        summary,
        derived_from,
        connector_attestation: None,
    }))))
}

/// Shared inline/external admission for cryptographically verified provenance
/// intake (`ThirdPartySigned` or `Connector`, plan §9.3, bead `fa-81lu`).
///
/// Authorization precedes observation (doctrine 8). The cryptographic proof is
/// verified inside the same `WriteTxn` that witnesses the book's active
/// `TrustAnchorSet` (`WitnessPolicy`), capability revocation, and policy epoch.
/// An already-recorded document retains its original immutable receipt and
/// grade and is never upgraded or laundered.
#[allow(clippy::too_many_arguments)]
fn admit_verified_upload<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: UploadRequest,
    proof: &DocumentProvenanceProof,
    verifier: &dyn SignatureVerifier,
    max_bytes: u64,
) -> Outcome<UploadAdmission> {
    cx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
    if let Err(denial) = fa_policy::require(capability, Op::Post, "uploading verified evidence")
        .and_then(|()| fa_policy::scope(capability, book.book_id))
        .and_then(|()| fa_policy::admit_direct_write(capability))
        .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
    {
        return Ok(Err(policy::refusal(&denial)));
    }
    let policy =
        EvidencePolicy::embedded().map_err(|error| KernelError::Corrupt(error.to_string()))?;
    let session_grade = upload_grade(&policy, capability.sod_profile())?;
    let expected_grade = policy
        .grade_by_name(proof.grade_name())
        .ok_or_else(|| {
            KernelError::Corrupt(format!(
                "evidence policy has no {} grade",
                proof.grade_name()
            ))
        })?
        .tag;
    // Integrity-label monotonicity (plan §9.3; beads fa-r8zg.16, fa-r8zg.25):
    // raising a document above the session's upload grade requires an
    // authenticated external cryptographic signature. Fail closed before
    // storage observation.
    let externally_signed = matches!(
        proof,
        DocumentProvenanceProof::ThirdPartySigned(_) | DocumentProvenanceProof::SignedConnector(_)
    );
    if !crate::evidence::integrity_label_admits(
        &policy,
        session_grade,
        expected_grade,
        externally_signed,
    ) {
        return Ok(Err(Refusal::new(
            code::GRADE_UNVERIFIED,
            exit::REFUSAL,
            format!(
                "a {} session cannot certify the {} provenance grade without a verified external signature",
                capability.sod_profile().name(),
                proof.grade_name(),
            ),
            "plan §9.3; FA-INV-05; bead fa-r8zg.16 (caller-supplied transcripts cannot raise provenance above the session's upload grade)",
            "upload honestly as HumanUpload or AgentUpload (with an independent Human Reviewed attestation where required), or use ThirdPartySigned with an active TrustAnchorSet Ed25519 signature",
        )));
    }
    if request
        .asserted_grade
        .is_some_and(|asserted| asserted != expected_grade)
    {
        return Ok(Err(Refusal::new(
            code::GRADE_UNVERIFIED,
            exit::REFUSAL,
            format!(
                "the asserted provenance grade does not equal the verified {} grade",
                proof.grade_name(),
            ),
            "plan §9.3; FA-INV-05; bead fa-81lu (provenance is derived from the verified receipt proof)",
            "omit the grade assertion or match the supplied cryptographic proof's grade",
        )));
    }
    let tentative = Document {
        book_id: book.book_id,
        kind: request.kind,
        mime: request.mime,
        grade: expected_grade,
        retrieved_by: capability.holder(),
        bytes: request.bytes,
    };
    let kind = match intake_check_admitting(&policy, book, &tentative, max_bytes, true) {
        Ok(kind) => kind,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if let Err(refusal) = policy::current_at(db, book, capability)? {
        return Ok(Err(refusal));
    }
    let txn_cx = cx.txn();
    let txn = db.begin(&txn_cx)?;
    if let Err(refusal) = policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let _epoch = policy::epoch_witness(&txn, db)?;
    let commit = doc_commit(tentative.kind, &tentative.bytes);
    let (verified_grade, proof_source, connector_attestation) =
        match verify_provenance_proof_in_txn(
            &txn,
            db,
            book,
            &policy,
            tentative.kind,
            &commit,
            proof,
            verifier,
        )? {
            Ok(ok) => ok,
            Err(refusal) => {
                txn.abort();
                return Ok(Err(refusal));
            }
        };
    let mut document = tentative;
    document.grade = verified_grade;
    let source = proof_source.unwrap_or(IntakeSource::Upload {
        principal: capability.holder(),
    });
    if let Err(refusal) = crate::custody::admit_source(&source) {
        txn.abort();
        return Ok(Err(refusal));
    }
    let oid = document.oid();
    let vid = document_vid(&oid);
    if let Some(row) = txn.vertex(db, vid)? {
        let receipt = crate::custody::custody_vid(book.book_id, &oid, 0);
        let intake = txn.vertex(db, receipt)?;
        txn.abort();
        let stored = match verify_row(&row, &policy) {
            Ok(stored) => stored,
            Err(why) => return Ok(Err(drift(&oid, &why))),
        };
        let Some(intake) = intake else {
            return Ok(Err(drift(&oid, "its custody receipt (event 0) is missing")));
        };
        return Ok(Ok(UploadAdmission::AlreadyRecorded(DocumentAdded {
            oid: stored.oid(),
            doc_commit: stored.doc_commit,
            vid,
            kind: stored.kind,
            grade: stored.grade,
            size: stored.size,
            recorded_at: intake.created_at,
            already_recorded: true,
        })));
    }
    let derived_from = match derivation_sources(&document, &oid, &policy, book, |parent| {
        Ok(txn.vertex(db, parent)?)
    })? {
        Ok(parents) => parents,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };
    let summary = UploadSummary {
        oid,
        doc_commit: commit,
        kind: document.kind,
        grade: document.grade,
        size: u64::try_from(document.bytes.len())
            .map_err(|_| KernelError::Corrupt("document size exceeds u64".into()))?,
    };
    Ok(Ok(UploadAdmission::New(Box::new(AdmittedUpload {
        txn,
        capability: capability.clone(),
        document,
        kind,
        source,
        summary,
        derived_from,
        connector_attestation,
    }))))
}

/// Upload an inline document with a cryptographically verified provenance proof
/// (`ThirdPartySigned` or `SignedConnector`, plan §9.3, beads `fa-81lu`, `fa-r8zg.25`).
pub async fn upload_verified_document<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: UploadRequest,
    proof: &DocumentProvenanceProof,
    verifier: &dyn SignatureVerifier,
) -> Outcome<DocumentAdded> {
    let max_bytes = crate::evidence::inline_document_bound(
        &EvidencePolicy::embedded().map_err(|error| KernelError::Corrupt(error.to_string()))?,
    );
    let admitted = match admit_verified_upload(
        db, cx, book, capability, request, proof, verifier, max_bytes,
    )? {
        Err(refusal) => return Ok(Err(refusal)),
        Ok(UploadAdmission::AlreadyRecorded(added)) => return Ok(Ok(added)),
        Ok(UploadAdmission::New(admitted)) => admitted,
    };
    let mut batch = WriteBatch::new(relation::CUSTODY_OF);
    stage_document(&mut batch, book, &admitted.document, &admitted.kind)?;
    crate::custody::stage_receipt(
        &mut batch,
        book,
        &admitted.document,
        admitted.source.clone(),
        capability.holder(),
        None,
    )?;
    if let Some(ref att) = admitted.connector_attestation {
        stage_connector_attestation(&mut batch, book, att)?;
    }
    let prepared = admitted.stage(db, batch)?;
    prepared.commit(db, cx).await
}

/// Run every inline intake and authority check without publishing.
/// Unauthorized repeats cannot observe whether the document exists.
pub fn prepare_upload<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: UploadRequest,
) -> Outcome<UploadPreparation> {
    let max_bytes = crate::evidence::inline_document_bound(
        &EvidencePolicy::embedded().map_err(|error| KernelError::Corrupt(error.to_string()))?,
    );
    let admitted = match admit_upload(db, cx, book, capability, request, max_bytes)? {
        Err(refusal) => return Ok(Err(refusal)),
        Ok(UploadAdmission::AlreadyRecorded(added)) => {
            return Ok(Ok(UploadPreparation::AlreadyRecorded(added)));
        }
        Ok(UploadAdmission::New(admitted)) => admitted,
    };
    let mut batch = WriteBatch::new(relation::CUSTODY_OF);
    stage_document(&mut batch, book, &admitted.document, &admitted.kind)?;
    crate::custody::stage_receipt(
        &mut batch,
        book,
        &admitted.document,
        admitted.source.clone(),
        capability.holder(),
        None,
    )?;
    Ok(Ok(UploadPreparation::Ready(admitted.stage(db, batch)?)))
}

/// Upload an inline document and its custody receipt under session authority.
/// Refusals write nothing. A repeat returns the first intake's metadata.
pub async fn upload_document<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: UploadRequest,
) -> Outcome<DocumentAdded> {
    match prepare_upload(db, cx, book, capability, request)? {
        Err(refusal) => Ok(Err(refusal)),
        Ok(UploadPreparation::AlreadyRecorded(added)) => Ok(Ok(added)),
        Ok(UploadPreparation::Ready(prepared)) => prepared.commit(db, cx).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_model::{Id128, SealKey, SymbolTable};
    use fa_money::UnitRegistry;
    use fa_time::FiscalCalendar;
    use fgdb::DatabaseKeys;
    use fgdb_types::VId;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    #[test]
    fn repeat_upload_preserves_original_recorded_at_after_custody_transfer_and_detects_missing_receipt()
     {
        const UPLOADER: VId = VId(91);
        const CUSTODIAN_B: VId = VId(92);

        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let keys = DatabaseKeys::new(
            [0x71; 32],
            DatabaseSecurityNamespaceId([0x72; 32]),
            [0x73; 32],
        );
        let mut db = runtime
            .block_on(Database::open_memory(&ctx.commit(), keys))
            .unwrap();
        let units = UnitRegistry::with_defaults();
        let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
        let symbols = SymbolTable::compiled();
        let spec = crate::genesis::BookSpec {
            book_id: Id128([0x74; 16]),
            name: "Upload receipt recorded_at test".into(),
            base_unit: units.lookup("USD").unwrap(),
            calendar: calendar.clone(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        };
        runtime
            .block_on(crate::genesis::create_book(
                &mut db, &ctx, &spec, &units, &symbols,
            ))
            .unwrap();
        let book = BookContext {
            book_id: spec.book_id,
            calendar,
            units,
            seal_key: SealKey([0x75; 32]),
            symbols,
        };
        let cap = Capability::embedded(UPLOADER, &["post"]).unwrap();
        let policy = EvidencePolicy::embedded().unwrap();
        let other_kind = policy.kind_by_name("Other").unwrap().tag;
        let req = UploadRequest {
            kind: other_kind,
            mime: "text/plain".into(),
            bytes: b"invoice-payload".to_vec(),
            asserted_grade: None,
        };

        let first = runtime
            .block_on(upload_document(&mut db, &ctx, &book, &cap, req.clone()))
            .unwrap()
            .unwrap();
        assert!(!first.already_recorded);

        // Custody transfer advances the Document vertex's Tier-D `created_at`.
        let moved = runtime
            .block_on(crate::custody::transfer_custody(
                &mut db,
                &ctx,
                &book,
                &cap,
                first.oid,
                UPLOADER,
                CUSTODIAN_B,
            ))
            .unwrap()
            .unwrap();
        assert!(moved.recorded_at > first.recorded_at);
        assert!(db.vertex(first.vid).unwrap().unwrap().created_at > first.recorded_at);

        // Positive control: repeat upload MUST report the original intake
        // `recorded_at`, not the later custody transfer commit sequence.
        let repeat = runtime
            .block_on(upload_document(&mut db, &ctx, &book, &cap, req.clone()))
            .unwrap()
            .unwrap();
        assert!(repeat.already_recorded);
        assert_eq!(repeat.recorded_at, first.recorded_at);
        assert_eq!(repeat.oid, first.oid);

        // Negative control: if custody event 0 is missing, repeat upload MUST
        // refuse with DOCUMENT_DRIFT rather than silently trusting `row.created_at`.
        let receipt_vid = crate::custody::custody_vid(book.book_id, &first.oid, 0);
        let mut tamper = WriteBatch::new(relation::CUSTODY_OF);
        tamper.delete_vertex(receipt_vid);
        runtime.block_on(db.write(&ctx.commit(), tamper)).unwrap();
        let err = runtime
            .block_on(upload_document(&mut db, &ctx, &book, &cap, req))
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code, code::DOCUMENT_DRIFT);
        assert_eq!(err.exit, exit::VERIFICATION);
    }
}
