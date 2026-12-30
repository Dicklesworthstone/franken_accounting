//! A book executed by its caller's runtime and filesystem.
//!
//! This is the shared implementation for the embedded async API and the
//! synchronous production adapter. It owns no runtime or root context.
//! Ordinary books use clones of the same supplied VFS for database and
//! document bytes. Scratch books retain their source's blob store, so a
//! caller can keep both stores on the same lab-controlled I/O plane.

use core::fmt;
use std::path::{Path, PathBuf};

use asupersync::fs::{Vfs, VfsFile};
use fa_journal::blob::DurableDirectory;
use fa_journal::rows::ScalarReads as _;
use fa_journal::{BookContext, BookSpec, KernelError};
use fa_model::{Erasable, SealKey, SymbolTable};
use fgdb::Database;
use fgdb_types::CommitSeq;
use fgdb_types::context::PurposeContexts;

use crate::book::{BookError, BookKeys, Entropy, Outcome};

#[cfg(test)]
#[path = "async_book/accumulator_tests.rs"]
mod accumulator_tests;

mod authority;
pub use authority::{CAPABILITY_ISSUANCE_PLAN_FORMAT, CapabilityIssuancePlan};
mod bundle_export;
mod close_run;
mod drafts_issuance;
mod evidence_registers;
mod governance;
mod posting_sweeps;
mod report_bundles;
mod reports_verify;
mod schema_rea;

pub(crate) const BOOK_BLOB_STORE: u16 = 1;

#[derive(Clone, Copy)]
pub(crate) enum ScratchReplayMode {
    ProtectedCoordinates,
}

/// The journal prefix and the checkpoint a bundle is assembled over.
type BundleBasis = (fa_notary::Journal, fa_notary::StoredCheckpoint);

/// What a bundle against `state` (default: the latest journaled state) is
/// Deterministic per-book totals-index blinding key (`K_book`, `fa-r8zg.55`),
/// domain-separated from the book's seal key and book id so two books never
/// share salts and minor-1 checkpoints reproduce their `totals_index_root`.
pub(crate) fn totals_index_key(book: &BookContext) -> [u8; 32] {
    fa_model::domain_digest(
        b"fa:totals-index-key:v1",
        &[&book.book_id.0, &book.seal_key.0],
    )
}

/// assembled over, or `None` when there is no such state.
fn bundle_basis_at<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    signer: &fa_notary::SigningKey,
    state: Option<fa_model::Oid>,
    pin: Option<CommitSeq>,
) -> Result<Option<Result<BundleBasis, fa_journal::Refusal>>, KernelError> {
    // This pin limits checkpoint selection only. Notary's bundle basis
    // still verifies current journal/checkpoint integrity, so callers must
    // admit whole-book HEAD before entering this helper. Selecting an older
    // state is not a bounded historical read of the complete operation.
    let chain = fa_notary::chain(db, pin)?;
    let stored = match state {
        None => chain.first(),
        Some(oid) => chain.iter().find(|s| s.oid == oid),
    };
    let k_book = totals_index_key(book);
    match (stored, state, pin) {
        (Some(stored), _, _) => {
            fa_notary::bundle_basis_with_totals(db, cx, book, stored, signer, Some(&k_book))
                .map(Some)
        }
        (None, Some(oid), Some(pin)) => Ok(Some(Err(fa_journal::policy::refusal(
            &fa_policy::Denial::OutOfScope {
                caveat: "known_at",
                value: format!(
                    "accumulator state {} as recorded at or before known-at {} (the token's pin)",
                    fa_journal::evidence::hex(&oid.0),
                    pin.0
                ),
            },
        )))),
        (None, _, _) => Ok(None),
    }
}

fn seal(
    cx: &PurposeContexts,
    entropy: &Entropy,
    key: &SealKey,
    text: &str,
) -> Result<Erasable<String>, KernelError> {
    cx.commit()
        .checkpoint()
        .map_err(fgdb::WriteTxnError::Interrupted)?;
    let mut salt = [0; 32];
    let mut nonce = [0; 24];
    entropy.fill(&mut salt)?;
    entropy.fill(&mut nonce)?;
    Ok(Erasable::seal(&text.to_string(), None, key, salt, nonce))
}

fn sweep_request(
    capability: &fa_journal::Capability,
    max_batch: usize,
) -> fa_journal::SweepRequest {
    fa_journal::SweepRequest {
        principal_ref: capability.holder(),
        capability: capability.clone(),
        max_batch,
    }
}

/// One book over caller-supplied filesystems. Ordinary constructors use
/// clones of the same VFS for both stores. The separate blob type permits
/// an in-memory scratch journal to retain its source's external evidence.
/// Each operation preserves the caller's cancellation and budget.
pub struct AsyncBook<V: Vfs + Clone, B: Vfs + Clone = V> {
    pub(crate) db: Database<V>,
    pub(crate) blobs: fa_journal::BlobStore<B>,
    pub(crate) context: BookContext,
    pub(crate) unit_cutovers:
        std::collections::BTreeMap<fa_money::UnitId, fa_journal::UnitVersionCutoverRecord>,
    pub(crate) base_unit: fa_money::UnitId,
    pub(crate) opening_date: Option<fa_time::DateDay>,
    entropy: Entropy,
    /// Signs this book's transparency checkpoints (derived from its keys).
    signer: fa_notary::SigningKey,
    /// The verified history carried between this book's own writes, so each
    /// post checks only the commits since the last (fa-rcw1). Bound to `db`'s
    /// own committed prefix by its Chronicle markers.
    pub(crate) carried: fa_journal::CarriedHistory,
    /// Authenticated Entry history carried only by ordinary functional reads.
    pub(crate) functional_history: fa_journal::entry_history::EntryHistoryMemo,
    /// Disposable handle-owned accumulator prefix carried across sequential
    /// checkpoints on a resident book (`fa-0hs4.6`, `fa-u3zf`).
    pub(crate) accumulator_memo: fa_notary::CarriedAccumulator,
    /// Independently enumerated source metadata for resident native TB and
    /// activity reads. Contended or poisoned disposable state uses the literal
    /// path; a report never waits for this optional optimization.
    pub(crate) report_history: std::sync::Mutex<fa_registers::ReportHistoryMemo>,
    /// Disposable native open-item fold for repeated resident reads. The
    /// canonical prefix and each suffix are authenticated independently of
    /// applied mirrors; contention falls back to the literal reader.
    pub(crate) open_item_history: std::sync::Mutex<fa_registers::open_items::OpenItemMemo>,
    /// The entries this handle's searches for possible duplicates have read,
    /// so that each is decoded once and not at every post (fa-r6ol).
    pub(crate) met_entries: std::sync::Mutex<crate::plan_warnings::MetEntries>,
    /// The client's principal key, when this handle signs every approval and
    /// attestation it records ([`Self::sign_with_principal_key`], plan
    /// §14.5, fa-kae). Held only for the handle's life; never journaled.
    pub(crate) principal_key: Option<crate::book::ClientKey>,
}

/// The handle's principal key as the kernel's attestation signer.
pub(crate) fn signer(
    key: &Option<crate::book::ClientKey>,
) -> Option<&dyn fa_policy::PrincipalSigner> {
    key.as_ref()
        .map(|key| key as &dyn fa_policy::PrincipalSigner)
}

impl<V: Vfs + Clone> AsyncBook<V> {
    /// Create `<dir>/store` and use `<dir>/blobs` for external documents.
    /// The caller supplies the runtime, filesystem, keys and entropy.
    /// Confined filesystems use a namespace-relative `dir`. The resulting
    /// stores retain canonical paths independently of later cwd changes.
    pub async fn create_with_vfs(
        cx: &PurposeContexts,
        vfs: V,
        dir: &Path,
        keys: BookKeys,
        spec: BookSpec,
        entropy: Entropy,
    ) -> Result<Self, BookError> {
        let dir = rooted_path(dir);
        let commit = cx.commit();
        commit.checkpoint().map_err(BookError::Context)?;
        let directory = DurableDirectory::create(&commit, vfs.clone(), &dir)
            .await
            .map_err(|e| BookError::Io(dir.clone(), e))?;
        // Chronicle's process-local writer lease uses a host path. Resolve
        // through the supplied VFS so a memory filesystem's private shadow
        // namespace and the lease identify the same database directory.
        let database_dir = directory.path().join("store");
        let blob_directory = directory
            .child(&commit, "blobs")
            .await
            .map_err(|e| BookError::Io(directory.path().join("blobs"), e))?;
        let mut db =
            Database::create_with_vfs(&commit, vfs.clone(), database_dir, keys.inner.clone())
                .await?;
        let units = fa_money::UnitRegistry::embedded()?;
        let symbols = SymbolTable::compiled();
        fa_journal::create_book(&mut db, cx, &spec, &units, &symbols).await?;
        Ok(Self {
            db,
            blobs: fa_journal::BlobStore::open(BOOK_BLOB_STORE, blob_directory)?,
            context: BookContext {
                book_id: spec.book_id,
                calendar: spec.calendar,
                units,
                seal_key: keys.seal_key(),
                symbols,
            },
            unit_cutovers: std::collections::BTreeMap::new(),
            base_unit: spec.base_unit,
            opening_date: spec.opening_date,
            entropy,
            signer: keys.checkpoint_signing_key(),
            carried: fa_journal::CarriedHistory::default(),
            functional_history: fa_journal::entry_history::EntryHistoryMemo::default(),
            accumulator_memo: fa_notary::CarriedAccumulator::default(),
            report_history: std::sync::Mutex::default(),
            open_item_history: std::sync::Mutex::default(),
            met_entries: std::sync::Mutex::default(),
            principal_key: None,
        })
    }

    /// Reopen the same book through the supplied filesystem, including its
    /// external documents. This does not construct a production runtime.
    /// Confined filesystems use the same namespace-relative `dir` as create.
    pub async fn open_with_vfs(
        cx: &PurposeContexts,
        vfs: V,
        dir: &Path,
        keys: BookKeys,
        entropy: Entropy,
    ) -> Result<Self, BookError> {
        let dir = rooted_path(dir);
        let commit = cx.commit();
        commit.checkpoint().map_err(BookError::Context)?;
        let directory = DurableDirectory::open_existing(&commit, vfs.clone(), &dir)
            .await
            .map_err(|e| BookError::Io(dir.clone(), e))?;
        let database_dir = directory.path().join("store");
        let db =
            Database::open_with_vfs(&commit, vfs.clone(), database_dir, keys.inner.clone()).await?;
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        let spec = query
            .with_restriction(|| fa_journal::genesis::read_book_spec(&db))?
            .ok_or(BookError::NoBook)?;
        let supported_units = fa_money::UnitRegistry::embedded()?;
        let unit_state = query.with_restriction(|| {
            fa_journal::read_unit_evolution(&db, spec.book_id, &supported_units)
        })?;
        let units = unit_state.units;
        let unit_cutovers = unit_state.cutovers;
        if units.get(spec.base_unit).is_none() {
            return Err(KernelError::Corrupt(format!(
                "book.base_unit {} is absent from its journaled unit table",
                spec.base_unit.0
            ))
            .into());
        }
        let blob_directory = directory
            .child(&commit, "blobs")
            .await
            .map_err(|e| BookError::Io(directory.path().join("blobs"), e))?;
        Ok(Self {
            db,
            blobs: fa_journal::BlobStore::open(BOOK_BLOB_STORE, blob_directory)?,
            context: BookContext {
                book_id: spec.book_id,
                calendar: spec.calendar,
                units,
                seal_key: keys.seal_key(),
                symbols: SymbolTable::compiled(),
            },
            unit_cutovers,
            base_unit: spec.base_unit,
            opening_date: spec.opening_date,
            entropy,
            signer: keys.checkpoint_signing_key(),
            carried: fa_journal::CarriedHistory::default(),
            functional_history: fa_journal::entry_history::EntryHistoryMemo::default(),
            accumulator_memo: fa_notary::CarriedAccumulator::default(),
            report_history: std::sync::Mutex::default(),
            open_item_history: std::sync::Mutex::default(),
            met_entries: std::sync::Mutex::default(),
            principal_key: None,
        })
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    #[must_use]
    pub fn context(&self) -> &BookContext {
        &self.context
    }

    /// Journaled precision-version cutovers active in this book (`FA-INV-02.unit-version`).
    #[must_use]
    pub fn unit_cutovers(
        &self,
    ) -> &std::collections::BTreeMap<fa_money::UnitId, fa_journal::UnitVersionCutoverRecord> {
        &self.unit_cutovers
    }

    /// The book's immutable genesis functional currency unit.
    #[must_use]
    pub fn base_unit(&self) -> fa_money::UnitId {
        self.base_unit
    }

    /// The book's immutable genesis opening date, if declared at creation.
    #[must_use]
    pub fn opening_date(&self) -> Option<fa_time::DateDay> {
        self.opening_date
    }

    /// Run `read` under the caller's query context and its restriction:
    /// every facade read, the blocking [`crate::ReadScope`] included, goes
    /// through here.
    pub(crate) fn query<T>(
        &self,
        cx: &PurposeContexts,
        read: impl FnOnce(&Database<V>, &BookContext) -> Result<T, BookError>,
    ) -> Result<T, BookError> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        query.with_restriction(|| read(&self.db, &self.context))
    }

    /// The current committed frontier under the caller's read context.
    pub fn head(&self, cx: &PurposeContexts) -> Result<CommitSeq, BookError> {
        self.query(cx, |db, _| Ok(db.frontier().map_err(KernelError::from)?))
    }

    /// Consolidate a substrate storage checkpoint without discarding historical
    /// facts (plan §16.6). Reopen initially exposes a lazy delta window; retained
    /// commit capsules can be authenticated and loaded by `ensure_delta_window`.
    /// All certified reads remain intact.
    pub async fn compact_storage(&mut self, cx: &PurposeContexts) -> Result<(), BookError> {
        let commit = cx.commit();
        commit.checkpoint().map_err(BookError::Context)?;
        self.db
            .compact(&commit)
            .await
            .map_err(|e| KernelError::Write(fgdb::WriteError::from(e)))?;
        Ok(())
    }

    /// Whether the current resident delta window includes commits since `since`.
    /// A lazy checkpoint open can return `false` until retained capsules are
    /// loaded; this alone does not establish that history was discarded.
    pub fn has_delta_since(
        &self,
        cx: &PurposeContexts,
        since: CommitSeq,
    ) -> Result<bool, BookError> {
        self.query(cx, |db, _| match db.delta_since(since) {
            Ok(_) => Ok(true),
            Err(fgdb::ReadError::DeltaCursorRetired { .. }) => Ok(false),
            Err(e) => Err(KernelError::from(e).into()),
        })
    }

    /// The genesis spec journaled on the book root (base unit, calendar,
    /// opening date, entities): what `fa book info` reports.
    pub fn spec(&self, cx: &PurposeContexts) -> Result<BookSpec, BookError> {
        self.query(cx, |db, _| {
            fa_journal::genesis::read_book_spec(db)?.ok_or(BookError::NoBook)
        })
    }

    /// [`Self::spec`] as the prefix at `at` holds it. The book root is written
    /// by the first commit, so a coordinate outside the recorded range reads
    /// the nearest one inside it; the report that follows judges the range.
    pub fn spec_at(&self, cx: &PurposeContexts, at: CommitSeq) -> Result<BookSpec, BookError> {
        self.query(cx, |db, _| {
            let at = at
                .min(db.frontier().map_err(KernelError::from)?)
                .max(CommitSeq(1));
            fa_journal::genesis::read_book_spec_at(db, at)?.ok_or(BookError::NoBook)
        })
    }

    /// Seal text using this book's explicitly supplied entropy capability.
    pub fn seal_text(
        &self,
        cx: &PurposeContexts,
        text: &str,
    ) -> Result<Erasable<String>, BookError> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(seal(cx, &self.entropy, &self.context.seal_key, text)?)
    }

    /// Seal a binary tag payload using this book's explicitly supplied entropy capability.
    pub fn seal_tag_bytes(
        &self,
        cx: &PurposeContexts,
        bytes: Vec<u8>,
    ) -> Result<Erasable<fa_model::TagValue>, BookError> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let mut salt = [0; 32];
        let mut nonce = [0; 24];
        self.entropy.fill(&mut salt)?;
        self.entropy.fill(&mut nonce)?;
        Ok(Erasable::seal(
            &fa_model::TagValue::Bytes(bytes),
            None,
            &self.context.seal_key,
            salt,
            nonce,
        ))
    }

    /// Journal the authorized view using the caller's filesystem and context.
    pub async fn derive_redacted_view(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        oid: &fa_model::Oid,
    ) -> Outcome<fa_journal::ViewDerived> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::derive_redacted_view(
            &mut self.db,
            cx,
            &self.context,
            capability,
            &self.blobs,
            *oid,
        )
        .await?)
    }

    /// Read verified full or redacted evidence after capability admission.
    /// Document bytes have no ungated facade method (FA-INV-10, plan §9.6).
    ///
    /// ```
    /// let _ = fa::AsyncBook::<fgdb::MemVfs>::read_document_for;
    /// ```
    ///
    /// ```compile_fail,E0599
    /// let _ = fa::AsyncBook::<fgdb::MemVfs>::read_document;
    /// ```
    pub async fn read_document_for(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        oid: &fa_model::Oid,
    ) -> Outcome<fa_journal::DocumentRead> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        Ok(query
            .with_restriction_async(fa_journal::read_document_for(
                &mut self.db,
                cx,
                &self.context,
                capability,
                &self.blobs,
                *oid,
            ))
            .await?)
    }

    /// Every document the book holds at `known_at`, as public metadata
    /// (plan §9.6: kind, media type, grade, size and commitment); never the
    /// bytes, which only a gated read returns. A row that does not verify is
    /// refused as drift.
    pub fn documents(
        &self,
        cx: &PurposeContexts,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Vec<fa_journal::evidence::DocumentSummary>> {
        self.query(cx, |db, _| {
            let seq = fa_registers::resolve_known_at(db, known_at)?;
            Ok(fa_journal::evidence::list_documents(db, seq)?)
        })
    }

    /// The public commitment mirror, bound to this book and document oid.
    /// Only public label/identity/digest fields are observed; inline bytes
    /// are neither read nor decoded. This does not verify the byte payload.
    ///
    /// ```
    /// let _ = fa::AsyncBook::<fgdb::MemVfs>::document_commitment;
    /// ```
    ///
    /// ```compile_fail,E0599
    /// let _ = fa::AsyncBook::<fgdb::MemVfs>::document_record;
    /// ```
    pub fn document_commitment(
        &mut self,
        cx: &PurposeContexts,
        oid: &fa_model::Oid,
    ) -> Result<Option<[u8; 32]>, BookError> {
        use fa_model::symbols::{label, property};
        use fgdb_types::CanonicalScalar;

        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        query.with_restriction(|| {
            let db = &mut self.db;
            let book = &self.context;
            let txn_cx = cx.txn();
            let txn = db.begin(&txn_cx).map_err(KernelError::from)?;
            let vid = fa_journal::evidence::document_vid(oid);
            let is_document = txn
                .vertex_has_label(db, vid, label::DOCUMENT)
                .map_err(KernelError::from)?;
            if is_document.is_none() {
                txn.abort();
                return Ok(None);
            }
            let book_id = txn.vertex_scalar(db, vid, property::BOOK_ID)?;
            let digest = txn.vertex_scalar(db, vid, property::FA_DIGEST)?;
            txn.abort();
            let malformed = || {
                BookError::Kernel(KernelError::Corrupt(
                    "FA-REF-085 document commitment mirror has invalid identity or digest".into(),
                ))
            };
            if is_document != Some(true)
                || !matches!(book_id, Some(CanonicalScalar::Bytes(b)) if b.as_slice() == book.book_id.0)
            {
                return Err(malformed());
            }
            let Some(CanonicalScalar::Bytes(bytes)) = digest else {
                return Err(malformed());
            };
            let commit: [u8; 32] = bytes.as_slice().try_into().map_err(|_| malformed())?;
            if fa_journal::evidence::document_oid(book.book_id, &commit) != *oid {
                return Err(malformed());
            }
            Ok(Some(commit))
        })
    }
}

/// Give relative paths an explicit current-directory anchor. This keeps
/// directory-entry ownership consistent for fault-injecting VFSes while
/// avoiding an attempt to open the empty path on the host filesystem.
pub(crate) fn rooted_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        Path::new(".").join(path)
    }
}

pub(crate) async fn sync_file<F: VfsFile>(file: &mut F) -> std::io::Result<()> {
    file.sync_all().await
}

impl<V: Vfs + Clone, B: Vfs + Clone> fmt::Debug for AsyncBook<V, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AsyncBook({:?}, calendar {})",
            self.context.book_id, self.context.calendar.id
        )
    }
}
