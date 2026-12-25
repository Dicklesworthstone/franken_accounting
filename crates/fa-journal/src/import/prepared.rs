//! Shared import admission and single-transaction publication.
//!
//! The transaction retains its original capability, policy and identity
//! witnesses across external I/O and any caller-controlled preparation delay.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_model::symbols::{label, relation};
use fa_model::{ControlPayload, Entry, entry_mirrors, entry_vid};
use fa_policy::{Capability, Intent, Party};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_registry::sod_policy::SodKey;
use fgdb::{Database, WriteBatch, WriteTxn, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::custody::{custody_vid, stage_receipt};
use crate::evidence::{document_vid, drift, inline_document_bound, stage_document, verify_row};
use crate::genesis::BookContext;
use crate::policy::{authorize_approvals, capability_witness, epoch_witness, refusal, steward};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::edge_id;

use super::{
    BankImportManifest, BankImportWitness, ImportDocument, ImportRecorded, ImportRequest, prepare,
    receipt_of, recorded_or_conflict,
};

/// An exact retry needs no publication; a new run retains all original witnesses.
#[derive(Debug)]
#[must_use]
#[allow(clippy::large_enum_variant)]
pub enum ImportPreparation {
    AlreadyRecorded(ImportRecorded),
    Ready(Box<PreparedImport>),
}

/// A whole import, ready to publish. No document, custody event, import edge
/// or run entry is visible until `commit` succeeds. External bytes may already
/// be durable; dropping/aborting this object can leave only unreferenced blobs.
#[must_use]
pub struct PreparedImport {
    txn: WriteTxn,
    book: BookContext,
    capability: Capability,
    entry: Entry,
    run: VId,
    recorded: Vec<fa_model::Oid>,
    already_held: Vec<fa_model::Oid>,
    document_kinds: Vec<(fa_model::Oid, u8)>,
}

impl core::fmt::Debug for PreparedImport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedImport")
            .field("run", &self.run)
            .field("basis", &self.txn.basis())
            .field("new_documents", &self.recorded.len())
            .finish_non_exhaustive()
    }
}

fn conflict(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::CONFLICT,
        exit::CONFLICT,
        message,
        "FG-LAW-FCW-01 (the original import admission, policy and document identity witnesses)",
        "retry the complete import under current authority; already-held documents keep their first custody receipts",
    )
}

impl PreparedImport {
    #[must_use]
    pub fn basis(&self) -> CommitSeq {
        self.txn.basis()
    }

    #[must_use]
    pub fn run(&self) -> VId {
        self.run
    }

    pub fn abort(self) {
        self.txn.abort();
    }

    /// Bind an already-validated account mapping to this import's original
    /// transaction. A later account change invalidates the retained read witness.
    /// This adds no graph effects and never refreshes publication authority.
    pub fn witness_account<V: Vfs + Clone>(
        &mut self,
        db: &Database<V>,
        expected: &crate::rows::AccountRow,
    ) -> Outcome<()> {
        if expected.vid != fa_model::account_vid(self.book.book_id, &expected.code) {
            return Ok(Err(conflict(
                "the import account mapping belongs to another book",
            )));
        }
        let Some(row) = self.txn.vertex(db, expected.vid)? else {
            return Ok(Err(conflict(
                "the import account disappeared before preparation",
            )));
        };
        if !row.labels.contains(&label::ACCOUNT)
            || crate::rows::AccountRow::decode(&row)? != *expected
        {
            return Ok(Err(conflict(
                "the import account changed before preparation",
            )));
        }
        Ok(Ok(()))
    }

    /// Project content-bound source lists into this import's transaction.
    /// Every child and parent must belong to its receipted document set.
    /// Existing children are checked, never amended. Changing the source list
    /// changes the document identity; callers cannot add unrelated graph edges.
    pub fn with_document_derivations<V: Vfs + Clone>(
        mut self: Box<Self>,
        db: &mut Database<V>,
        cx: &PurposeContexts,
        documents: &[crate::Document],
    ) -> Outcome<Box<Self>> {
        let invalid = super::derived::invalid;
        cx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
        let all: BTreeSet<_> = self
            .recorded
            .iter()
            .chain(&self.already_held)
            .copied()
            .collect();
        let fresh: BTreeSet<_> = self.recorded.iter().copied().collect();
        let policy =
            EvidencePolicy::embedded().map_err(|error| KernelError::Corrupt(error.to_string()))?;
        let mut graph = BTreeMap::new();
        for document in documents {
            let child = document.oid();
            if document.book_id != self.book.book_id || !all.contains(&child) {
                self.txn.abort();
                return Ok(Err(invalid(
                    "derived child is not a document in this import",
                )));
            }
            let parents = match super::derived::sources_with_policy(document, &policy) {
                Ok(decoded) => decoded,
                Err(refusal) => {
                    self.txn.abort();
                    return Ok(Err(refusal));
                }
            };
            if parents
                .iter()
                .any(|parent| *parent == child || !all.contains(parent))
            {
                self.txn.abort();
                return Ok(Err(invalid(
                    "a derivation source is self-referential or outside this import",
                )));
            }
            if graph.insert(child, parents).is_some() {
                self.txn.abort();
                return Ok(Err(invalid(
                    "each derived child must be staged exactly once",
                )));
            }
        }
        if !derivation_acyclic(&graph) {
            self.txn.abort();
            return Ok(Err(invalid("derived-document sources form a cycle")));
        }
        let held_edges = if graph.keys().any(|child| !fresh.contains(child)) {
            crate::op_witness::edges_at(db, self.txn.basis())?
        } else {
            Vec::new()
        };
        let mut batch = WriteBatch::new(relation::DERIVED_FROM);
        for (child, parents) in graph {
            let source = document_vid(&child);
            if !fresh.contains(&child) {
                let expected: BTreeSet<_> = parents.iter().map(document_vid).collect();
                let actual: BTreeSet<_> = held_edges
                    .iter()
                    .filter(|edge| {
                        edge.entry.src == source && edge.entry.relation == relation::DERIVED_FROM
                    })
                    .map(|edge| edge.entry.dst)
                    .collect();
                if actual != expected {
                    self.txn.abort();
                    return Ok(Err(invalid(
                        "an already-held derived document has different or missing source edges; existing lineage cannot be amended",
                    )));
                }
                continue;
            }
            for parent in parents {
                let target = document_vid(&parent);
                batch.add_edge(
                    edge_id(relation::DERIVED_FROM, source, target),
                    source,
                    target,
                    vec![],
                );
            }
        }
        if !batch.is_empty()
            && let Err(error) = self.txn.write(db, batch)
        {
            self.txn.abort();
            return Err(error.into());
        }
        Ok(Ok(self))
    }

    fn bank_authority(&self) -> Result<(), Refusal> {
        fa_policy::admit_read(
            &self.capability,
            self.capability.holder(),
            self.book.book_id,
        )
        .and_then(|()| {
            fa_policy::require(
                &self.capability,
                fa_policy::Op::Reconcile,
                "binding a bank predecessor",
            )
        })
        .and_then(|()| {
            fa_policy::reach(&self.capability, &fa_policy::Reach::whole_book(true), None)
        })
        .map_err(|denial| refusal(&denial))
    }

    /// Retain the exact prior receipt and document rows used when replaying
    /// the source. Every ancestor remains a point witness until publication.
    pub fn witness_bank_import<V: Vfs + Clone>(
        &mut self,
        db: &Database<V>,
        expected: &BankImportWitness,
    ) -> Outcome<()> {
        if let Err(refusal) = self.bank_authority() {
            return Ok(Err(refusal));
        }
        expected.retain(&self.txn, db, self.book.book_id)
    }

    /// Bind this statement's explicit predecessor in the original import
    /// transaction. A matching concurrent publication returns its original
    /// receipt; the caller then aborts this pending import. A different link
    /// refuses. With no predecessor, retain only the native absence witness.
    pub fn bind_bank_statement<V: Vfs + Clone>(
        &mut self,
        db: &mut Database<V>,
        manifest: &BankImportManifest,
        previous: Option<&BankImportWitness>,
    ) -> Outcome<Option<ImportRecorded>> {
        if let Err(refusal) = self.bank_authority() {
            return Ok(Err(refusal));
        }
        let receipt = receipt_of(&self.entry, self.run, CommitSeq(0)).ok_or_else(|| {
            KernelError::Corrupt("prepared bank import has no native receipt".into())
        })?;
        super::bank::bind_statement(
            &mut self.txn,
            db,
            self.book.book_id,
            manifest,
            receipt,
            &self.document_kinds,
            previous,
        )
    }

    /// Recheck expiry and commit the original witnessed transaction. Never
    /// refresh its policy/revocation witnesses after external bytes are written.
    pub async fn commit<V: Vfs + Clone>(
        self,
        db: &mut Database<V>,
        cx: &PurposeContexts,
    ) -> Outcome<ImportRecorded> {
        let Self {
            mut txn,
            book,
            capability,
            entry,
            run,
            recorded,
            already_held,
            document_kinds: _,
        } = self;
        let commit = cx.commit();
        if let Err(error) = commit.checkpoint() {
            txn.abort();
            return Err(WriteTxnError::Interrupted(error).into());
        }
        if let Err(denial) = fa_policy::current(&capability, db.frontier()?) {
            txn.abort();
            return Ok(Err(refusal(&denial)));
        }
        match txn.commit(db, &commit).await {
            Ok(seq) => {
                let receipt = receipt_of(&entry, run, seq).ok_or_else(|| {
                    KernelError::Corrupt("an import run without its receipt".into())
                })?;
                Ok(Ok(ImportRecorded {
                    receipt,
                    recorded,
                    already_held,
                    already_recorded: false,
                }))
            }
            Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
                Ok(Err(conflict(format!(
                    "a concurrent commit invalidated an import witness: {detail}"
                ))))
            }
            Err(WriteTxnError::Write(
                fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
            )) => match db.vertex(run)? {
                Some(row) => {
                    recorded_or_conflict(db, &book, &row, &entry.proposal, &entry.proposal_digest)
                }
                None => Ok(Err(conflict(
                    "a document in this import was recorded concurrently",
                ))),
            },
            Err(error) => Err(error.into()),
        }
    }
}

fn derivation_acyclic(graph: &BTreeMap<fa_model::Oid, Vec<fa_model::Oid>>) -> bool {
    // Iterative topological elimination avoids recursion on caller input.
    let mut pending: BTreeSet<_> = graph.keys().copied().collect();
    while !pending.is_empty() {
        let ready: Vec<_> = pending
            .iter()
            .filter(|child| {
                graph
                    .get(*child)
                    .is_some_and(|parents| parents.iter().all(|p| !pending.contains(p)))
            })
            .copied()
            .collect();
        if ready.is_empty() {
            return false;
        }
        for child in ready {
            pending.remove(&child);
        }
    }
    true
}

#[allow(clippy::large_enum_variant)]
pub(super) enum Admission {
    AlreadyRecorded(ImportRecorded),
    New(Box<AdmittedImport>),
}

pub(super) struct AdmittedImport {
    pub(super) txn: WriteTxn,
    pub(super) book: BookContext,
    capability: Capability,
    entry: Entry,
    run: VId,
    pub(super) documents: Vec<ImportDocument>,
    already_held: Vec<fa_model::Oid>,
    document_kinds: Vec<(fa_model::Oid, u8)>,
}

impl AdmittedImport {
    /// Storage changes only document payload placement; every other row is
    /// constructed once here and is identical for inline and external intake.
    pub(super) fn batches_with(
        &self,
        cx: &PurposeContexts,
        mut stage: impl FnMut(&mut WriteBatch, &ImportDocument) -> Result<(), KernelError>,
    ) -> Result<Vec<WriteBatch>, KernelError> {
        let Some(ControlPayload::ImportRun { source, .. }) = &self.entry.proposal.control else {
            return Err(KernelError::Corrupt(
                "prepared import has no source receipt".into(),
            ));
        };
        let mut custody = WriteBatch::new(relation::CUSTODY_OF);
        custody.create_vertex(self.run, vec![label::ENTRY], entry_mirrors(&self.entry)?);
        crate::outcome::stage_control(&mut custody, &self.entry, self.run)?;
        let mut imported = WriteBatch::new(relation::IMPORTED_BY);
        for doc in &self.documents {
            cx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
            stage(&mut custody, doc)?;
            let receipt = stage_receipt(
                &mut custody,
                &self.book,
                &doc.document,
                source.clone(),
                self.entry.proposal.principal_ref,
                Some(self.run),
            )?;
            debug_assert_eq!(receipt, custody_vid(self.book.book_id, &doc.oid, 0));
            imported.add_edge(
                edge_id(relation::IMPORTED_BY, receipt, self.run),
                receipt,
                self.run,
                vec![],
            );
        }
        let mut batches = vec![custody, imported];
        batches.retain(|batch| !batch.is_empty());
        Ok(batches)
    }

    pub(super) fn stage<V: Vfs + Clone>(
        mut self,
        db: &mut Database<V>,
        batches: Vec<WriteBatch>,
    ) -> Result<Box<PreparedImport>, KernelError> {
        if let Err(error) = self.txn.write_ordered(db, batches) {
            self.txn.abort();
            return Err(error.into());
        }
        Ok(Box::new(PreparedImport {
            txn: self.txn,
            book: self.book,
            capability: self.capability,
            entry: self.entry,
            run: self.run,
            recorded: self.documents.into_iter().map(|doc| doc.oid).collect(),
            already_held: self.already_held,
            document_kinds: self.document_kinds,
        }))
    }
}

/// The authority `principal` needs to record an import run on trunk, admitted
/// before anything the run would read. Returns the rule it is admitted under.
pub(crate) fn admit_run<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    principal: VId,
) -> Outcome<SodKey> {
    let steward = steward()?;
    let key = fa_policy::sod::control_key("ImportControl", None, "Import");
    let Some(op) = steward.preparer_op(&key) else {
        return Err(KernelError::Corrupt(
            "sod_policy.toml has no import-run rule".into(),
        ));
    };
    if let Err(denial) = fa_policy::admit_class(
        capability,
        &Intent {
            principal,
            trunk: true,
            op,
            book: book.book_id,
            legs: &[],
        },
        fa_model::EntryClass::IMPORT_CONTROL,
    ) {
        return Ok(Err(refusal(&denial)));
    }
    Ok(crate::policy::current_at(db, book, capability)?.map(|_| key))
}

/// Admit before hashing, reading document metadata or writing any blob.
/// `None` means the existing inline-only API; a store supplies its own bound.
pub(super) fn admit<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    req: ImportRequest,
    store_bound: Option<u64>,
) -> Outcome<Admission> {
    cx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
    let key = match admit_run(db, book, capability, req.principal)? {
        Ok(key) => key,
        Err(refused) => return Ok(Err(refused)),
    };
    let policy =
        EvidencePolicy::embedded().map_err(|error| KernelError::Corrupt(error.to_string()))?;
    let derived_grade = crate::upload::upload_grade(&policy, capability.sod_profile())?;
    let machine_grade = crate::upload::upload_grade(&policy, fa_policy::Profile::Agent)?;
    let txn_cx = cx.txn();
    let txn = db.begin(&txn_cx)?;
    if let Err(refused) = capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(refused));
    }
    let epoch = epoch_witness(&txn, db)?;
    let limit = store_bound.unwrap_or_else(|| inline_document_bound(&policy));
    let (proposal, docs) = match prepare(
        book,
        &policy,
        capability,
        derived_grade,
        machine_grade,
        req,
        limit,
    ) {
        Ok(prepared) => prepared,
        Err(refused) => {
            txn.abort();
            return Ok(Err(refused));
        }
    };
    let digest = proposal.proposal_digest()?;
    let run = entry_vid(
        book.book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    );
    // Import authority and the complete request are admitted before looking
    // up the shared key. Retain its absence through external I/O and commit.
    if let Err(refused) = crate::outcome::witness_named_key(
        &txn,
        db,
        book.book_id,
        proposal.principal_ref,
        &proposal.idempotency_key,
        run,
    )? {
        txn.abort();
        return Ok(Err(refused));
    }
    if let Some(row) = txn.vertex(db, run)? {
        txn.abort();
        return Ok(recorded_or_conflict(db, book, &row, &proposal, &digest)?
            .map(Admission::AlreadyRecorded));
    }
    // An authentic old import can retry above without a coverage upgrade.
    // A fresh key must prove that no historical posting already consumed it.
    if let Err(refused) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&proposal),
    )? {
        txn.abort();
        return Ok(Err(refused));
    }
    let preparer = Party::for_capability(proposal.principal_ref, capability);
    if let Err(refused) =
        authorize_approvals(&txn, db, book, &[], &digest, epoch, &key, 0, preparer)?
    {
        txn.abort();
        return Ok(Err(refused));
    }
    let entry = proposal.seal(Vec::new(), None)?;
    let mut documents = Vec::new();
    let mut already_held = Vec::new();
    let mut document_kinds = Vec::with_capacity(docs.len());
    for doc in docs {
        document_kinds.push((doc.oid, doc.document.kind));
        cx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
        match txn.vertex(db, document_vid(&doc.oid))? {
            Some(row) => {
                let stored = match verify_row(&row, &policy) {
                    Ok(stored) => stored,
                    Err(why) => {
                        txn.abort();
                        return Ok(Err(drift(&doc.oid, &why)));
                    }
                };
                if stored.oid() != doc.oid || stored.doc_commit != doc.doc_commit {
                    txn.abort();
                    return Ok(Err(drift(
                        &doc.oid,
                        "the full document identity differs from the requested import",
                    )));
                }
                already_held.push(doc.oid);
            }
            None => documents.push(doc),
        }
    }
    Ok(Ok(Admission::New(Box::new(AdmittedImport {
        txn,
        book: book.clone(),
        capability: capability.clone(),
        entry,
        run,
        documents,
        already_held,
        document_kinds,
    }))))
}

/// Prepare an inline import without publishing any graph effects.
/// Exact retries still require current, non-revoked import authority.
pub fn prepare_import<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    req: ImportRequest,
) -> Outcome<ImportPreparation> {
    let admitted = match admit(db, cx, book, capability, req, None)? {
        Err(refused) => return Ok(Err(refused)),
        Ok(Admission::AlreadyRecorded(recorded)) => {
            return Ok(Ok(ImportPreparation::AlreadyRecorded(recorded)));
        }
        Ok(Admission::New(admitted)) => admitted,
    };
    let batches = match admitted.batches_with(cx, |batch, doc| {
        stage_document(batch, &admitted.book, &doc.document, &doc.kind)
    }) {
        Ok(batches) => batches,
        Err(error) => {
            admitted.txn.abort();
            return Err(error);
        }
    };
    Ok(Ok(ImportPreparation::Ready(admitted.stage(db, batches)?)))
}

#[cfg(test)]
mod derivation_tests {
    use super::*;
    use fa_model::Oid;

    #[test]
    fn derivation_dag_refuses_cycles_including_indirect_cycles() {
        let a = Oid([1; 32]);
        let b = Oid([2; 32]);
        let c = Oid([3; 32]);
        assert!(derivation_acyclic(&BTreeMap::from([
            (a, vec![b]),
            (b, vec![c])
        ])));
        assert!(!derivation_acyclic(&BTreeMap::from([(a, vec![a])])));
        assert!(!derivation_acyclic(&BTreeMap::from([
            (a, vec![b]),
            (b, vec![c]),
            (c, vec![a])
        ])));
    }
}
