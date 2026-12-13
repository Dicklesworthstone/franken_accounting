//! A book executed by its caller's runtime and filesystem.
//!
//! This is the shared implementation for the embedded async API and the
//! synchronous production adapter. It owns no runtime or root context.
//! Ordinary books use clones of the same supplied VFS for database and
//! document bytes. Scratch books retain their source's blob store, so a
//! caller can keep both stores on the same lab-controlled I/O plane.

use core::fmt;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use asupersync::fs::{Vfs, VfsFile};
use fa_journal::blob::DurableDirectory;
use fa_journal::rows::{AccountRow, PeriodRow};
use fa_journal::{
    AccountSpec, BookContext, BookSpec, ChartInstalled, KernelError, PostRequest, Posted,
    Transitioned,
};
use fa_model::{Entry, EntryClass, Erasable, SealKey, SymbolTable};
use fa_registers::{
    AvailabilityVerification, BalanceExplanation, Fold, OpenItem, OpenItemVerification,
    TrialBalance, Verification,
};
use fa_time::{DateDay, PeriodDef, PeriodTransition};
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::book::{BookError, BookKeys, Entropy, Outcome, ProducedBundle};

#[cfg(test)]
#[path = "async_book/accumulator_tests.rs"]
mod accumulator_tests;

pub(crate) const BOOK_BLOB_STORE: u16 = 1;

#[derive(Clone, Copy)]
pub(crate) enum ScratchReplayMode {
    ProtectedCoordinates,
}

/// The journal prefix and the checkpoint a bundle is assembled over.
type BundleBasis = (fa_notary::Journal, fa_notary::StoredCheckpoint);

/// What a bundle against `state` (default: the latest journaled state) is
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
    match (stored, state, pin) {
        (Some(stored), _, _) => fa_notary::bundle_basis(db, cx, book, stored, signer).map(Some),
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

/// Borrow the exact certificate being exported while sharing its native
/// source closure. A composed report always keeps its outer bytes and digest.
#[derive(Clone, Copy)]
enum ReportBundleCertificate<'a> {
    Native(&'a crate::ReportCertificate),
    Summary(&'a crate::SummaryCertificate),
    StatementDiff(&'a crate::StatementDiffCertificate),
    StatementTrace(&'a crate::StatementTraceCertificate),
    Aging(&'a crate::AgingCertificate),
    Lots(&'a crate::LotsCertificate),
    Procedure(&'a crate::ProcedureCertificate),
    DueDateAging(&'a crate::DueDateAgingCertificate),
    RollForward(&'a crate::RollForwardCertificate),
    EquityRollForward(&'a crate::EquityRollForwardCertificate),
    EquityRollForwardDiff {
        certificate: &'a crate::EquityRollForwardDiffCertificate,
        expected: &'a crate::EquityRollForwardDiffRequest,
    },
    CashFlow(&'a crate::CashFlowCertificate),
    CashFlowPolicy(&'a crate::cash_flow_policy::CashFlowPolicyCertificate),
    SplitCashFlow {
        certificate: &'a crate::cash_flow_split::CashFlowSplitCertificate,
        expected: &'a crate::RollForwardRequest,
        expected_definition: &'a crate::cash_flow_split::CashFlowSplitDefinition,
    },
    IndirectCashFlow {
        certificate: &'a crate::IndirectCashFlowCertificate,
        expected: &'a crate::IndirectCashFlowRequest,
    },
    AgingReconciliation {
        certificate: &'a crate::AgingReconciliationCertificate,
        expected: &'a crate::AgingReconciliationRequest,
    },
    AgingPortfolio {
        certificate: &'a crate::aging::portfolio::AgingPortfolioCertificate,
        expected: &'a crate::aging::portfolio::AgingPortfolioRequest,
    },
    DueDateAgingReconciliation {
        certificate: &'a crate::DueDateAgingReconciliationCertificate,
        expected: &'a crate::AgingReconciliationRequest,
    },
    NativeSubledger {
        certificate: &'a crate::NativeSubledgerCertificate,
        expected: &'a crate::NativeSubledgerRequest,
    },
    ExternalFeed {
        certificate: &'a crate::ExternalFeedCertificate,
        expected: &'a crate::ExternalFeedRequest,
    },
}

impl<'a> ReportBundleCertificate<'a> {
    fn source(self) -> &'a crate::ReportCertificate {
        match self {
            Self::Native(certificate) => certificate,
            Self::Summary(certificate) => certificate.source_certificate(),
            Self::StatementDiff(certificate) => certificate.sources().1,
            Self::StatementTrace(certificate) => {
                &certificate.sources()[certificate.sources().len() - 1]
            }
            Self::Aging(certificate) => certificate.source(),
            Self::Lots(certificate) => certificate.source(),
            Self::Procedure(certificate) => certificate.source_certificate(),
            Self::DueDateAging(certificate) => certificate.source(),
            Self::RollForward(certificate) => certificate.source_certificate(),
            Self::EquityRollForward(certificate) => {
                certificate.source_certificate().source_certificate()
            }
            Self::EquityRollForwardDiff { certificate, .. } => certificate
                .sources()
                .1
                .source_certificate()
                .source_certificate(),
            Self::CashFlow(certificate) => certificate.source_certificate().source_certificate(),
            Self::CashFlowPolicy(certificate) => certificate
                .source_certificate()
                .source_certificate()
                .source_certificate(),
            Self::SplitCashFlow { certificate, .. } => {
                certificate.source_certificate().source_certificate()
            }
            Self::IndirectCashFlow { certificate, .. } => {
                certificate.source_certificate().native_source_certificate()
            }
            Self::AgingReconciliation { certificate, .. } => certificate.aging_source().source(),
            Self::AgingPortfolio { certificate, .. } => certificate.aging_source().source(),
            Self::DueDateAgingReconciliation { certificate, .. } => {
                certificate.aging_source().source()
            }
            Self::NativeSubledger { certificate, .. } => certificate.source_certificate(),
            Self::ExternalFeed { certificate, .. } => certificate.source_certificate(),
        }
    }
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
            entropy,
            signer: keys.checkpoint_signing_key(),
            carried: fa_journal::CarriedHistory::default(),
            functional_history: fa_journal::entry_history::EntryHistoryMemo::default(),
            accumulator_memo: fa_notary::CarriedAccumulator::default(),
            report_history: std::sync::Mutex::default(),
            open_item_history: std::sync::Mutex::default(),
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
        let units = query.with_restriction(|| {
            fa_journal::genesis::read_units(&db, spec.book_id, &supported_units)
        })?;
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
            entropy,
            signer: keys.checkpoint_signing_key(),
            carried: fa_journal::CarriedHistory::default(),
            functional_history: fa_journal::entry_history::EntryHistoryMemo::default(),
            accumulator_memo: fa_notary::CarriedAccumulator::default(),
            report_history: std::sync::Mutex::default(),
            open_item_history: std::sync::Mutex::default(),
            principal_key: None,
        })
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    #[must_use]
    pub fn context(&self) -> &BookContext {
        &self.context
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

    /// Journal a complete effective-dated Revenue/Expense-to-Equity routing map.
    /// The kernel retains schema, account, capability and policy witnesses in
    /// the same transaction as the immutable SchemaChange control.
    pub async fn set_closing_routes(
        &mut self,
        cx: &PurposeContexts,
        request: fa_journal::chart::ClosingRoutesRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::chart::ClosingRoutesRecorded> {
        Ok(fa_journal::chart::set_closing_routes(
            &mut self.db,
            cx,
            &self.context,
            capability,
            request,
        )
        .await?)
    }

    /// Select the journaled routing version at an explicit effective date and
    /// recorded prefix. Current whole-book authority is checked before history.
    pub fn closing_routes_at(
        &self,
        cx: &PurposeContexts,
        effective_date: DateDay,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<fa_journal::chart::ClosingRoutes>> {
        self.query(cx, |db, book| {
            if let Err(refusal) =
                fa_journal::policy::admit_reads(db, book, capability.holder(), capability)?
            {
                return Ok(Err(refusal));
            }
            let head = db.frontier().map_err(KernelError::from)?;
            let at = known_at.unwrap_or(head);
            if let Err(denial) = fa_policy::reach(
                capability,
                &fa_policy::Reach {
                    branch: Some(fa_model::Id128::TRUNK),
                    observes: known_at.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
                    periods: None,
                    through: None,
                    accounts: None,
                },
                None,
            ) {
                return Ok(Err(fa_journal::policy::refusal(&denial)));
            }
            if at > head {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    "closing routing history cannot select a future recorded sequence",
                    "plan §7.5 (journaled closing routes)",
                    "select HEAD or an existing recorded sequence",
                )));
            }
            Ok(Ok(fa_journal::chart::closing_routes_at(
                db,
                book,
                effective_date,
                at,
            )?))
        })
    }

    /// Derive exact Closing legs from immutable fiscal-year contributions,
    /// including previous Closing legs so a reclose transfers only the delta.
    /// Preparation publishes nothing and grants no approval or posting authority.
    pub async fn prepare_year_end_close(
        &mut self,
        cx: &PurposeContexts,
        request: &fa_journal::closing::YearEndCloseRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::PreparedYearEndClose> {
        // The complete nominal population and its retained carrying values
        // require immutable source history even when the selected prefix is
        // HEAD. Admit current whole-book authority before loading that history.
        if let Err(refusal) =
            fa_journal::closing::authorize(&self.db, &self.context, capability, true)?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        Ok(fa_journal::closing::prepare_year_end_close(
            &self.db,
            cx,
            &self.context,
            capability,
            request,
        )?)
    }

    /// Derive an intrinsic close for a dedicated draft under Read and Post.
    /// This read-only preparation grants neither Close nor trunk authority.
    pub async fn prepare_year_end_close_for_draft(
        &mut self,
        cx: &PurposeContexts,
        request: &fa_journal::closing::YearEndCloseRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::PreparedYearEndClose> {
        if let Err(refusal) =
            fa_journal::closing::authorize_draft_preparation(&self.db, &self.context, capability)?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        Ok(fa_journal::closing::prepare_year_end_close_for_draft(
            &self.db,
            cx,
            &self.context,
            capability,
            request,
        )?)
    }

    /// Prepare a Locked-period reclose for a dedicated correction case.
    /// Read/Post/Restate are admitted before historical source observation.
    pub async fn prepare_year_end_close_for_case(
        &mut self,
        cx: &PurposeContexts,
        request: &fa_journal::closing::YearEndCloseRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::PreparedYearEndClose> {
        if let Err(refusal) =
            fa_journal::closing::authorize_case_preparation(&self.db, &self.context, capability)?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        Ok(fa_journal::closing::prepare_year_end_close_for_case(
            &self.db,
            cx,
            &self.context,
            capability,
            request,
        )?)
    }

    /// Recompute nominal balances at the last Closing and the selected prefix.
    /// A later adjustment is reported separately as a required delta reclose.
    pub async fn verify_year_end_close(
        &mut self,
        cx: &PurposeContexts,
        fiscal_year: i32,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::YearEndCloseVerification> {
        let selected = match self
            .prepare_year_end_verification(cx, known_at, capability)
            .await?
        {
            Ok(selected) => selected,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(fa_journal::closing::verify_year_end_close(
            &self.db,
            cx,
            &self.context,
            capability,
            fiscal_year,
            Some(selected),
        )?)
    }

    /// Authenticate a current, fully closed fiscal-year basis for a close
    /// checkpoint or its hypothetical rehearsal, without recording a task.
    pub async fn verify_year_end_close_checkpoint(
        &mut self,
        cx: &PurposeContexts,
        fiscal_year: i32,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::YearEndCloseCheckpoint> {
        let selected = match self
            .prepare_year_end_verification(cx, known_at, capability)
            .await?
        {
            Ok(selected) => selected,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(fa_journal::closing::verify_year_end_close_checkpoint(
            &self.db,
            cx,
            &self.context,
            capability,
            fiscal_year,
            Some(selected),
        )?)
    }

    async fn prepare_year_end_verification(
        &mut self,
        cx: &PurposeContexts,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<CommitSeq> {
        if let Err(denial) =
            fa_policy::admit_read(capability, capability.holder(), self.context.book_id).and_then(
                |()| {
                    fa_policy::reach(
                        capability,
                        &fa_policy::Reach {
                            observes: known_at
                                .map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
                            ..fa_policy::Reach::whole_book(true)
                        },
                        None,
                    )
                },
            )
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let head = match fa_journal::policy::current_at(&self.db, &self.context, capability)? {
            Ok(current) => current.at(),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let selected = known_at.unwrap_or(head);
        if selected.0 == 0 || selected > head {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::refusal::exit::USAGE,
                "closing verification selects a prefix outside this book's recorded history",
                "plan §7.1 / §7.5 (closing verification uses one retained prefix)",
                format!("select a recorded sequence from 1 through {}", head.0),
            )));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        Ok(Ok(selected))
    }

    pub async fn install_chart(
        &mut self,
        cx: &PurposeContexts,
        accounts: &[AccountSpec],
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<ChartInstalled> {
        let description =
            self.seal_text(cx, &format!("chart install: {} accounts", accounts.len()))?;
        Ok(fa_journal::install_chart(
            &mut self.db,
            cx,
            &self.context,
            accounts,
            principal,
            effective_date,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn open_account(
        &mut self,
        cx: &PurposeContexts,
        spec: &AccountSpec,
        opened: DateDay,
        closed: Option<DateDay>,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::AccountLifecycleRecorded> {
        let description =
            self.seal_text(cx, &format!("open account `{}` on {opened}", spec.code))?;
        Ok(fa_journal::open_account(
            &mut self.db,
            cx,
            &self.context,
            spec,
            opened,
            closed,
            principal,
            effective_date,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn close_account(
        &mut self,
        cx: &PurposeContexts,
        code: &str,
        closed_on: DateDay,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::AccountLifecycleRecorded> {
        let description = self.seal_text(cx, &format!("close account `{code}` on {closed_on}"))?;
        Ok(fa_journal::close_account(
            &mut self.db,
            cx,
            &self.context,
            code,
            closed_on,
            principal,
            effective_date,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn promote_to_summary(
        &mut self,
        cx: &PurposeContexts,
        code: &str,
        promotion_date: DateDay,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::AccountLifecycleRecorded> {
        let description = self.seal_text(
            cx,
            &format!("promote account `{code}` to summary on {promotion_date}"),
        )?;
        Ok(fa_journal::promote_to_summary(
            &mut self.db,
            cx,
            &self.context,
            code,
            promotion_date,
            principal,
            effective_date,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_party(
        &mut self,
        cx: &PurposeContexts,
        spec: &fa_model::PartySpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let description = self.seal_text(cx, &format!("create party `{}`", spec.code))?;
        Ok(fa_journal::create_party(
            &mut self.db,
            cx,
            &self.context,
            spec,
            principal,
            effective_date,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_instrument(
        &mut self,
        cx: &PurposeContexts,
        spec: &fa_model::InstrumentSpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let description = self.seal_text(cx, &format!("create instrument `{}`", spec.code))?;
        Ok(fa_journal::create_instrument(
            &mut self.db,
            cx,
            &self.context,
            spec,
            principal,
            effective_date,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    /// Journal and materialize a `LegalEntity` vertex (plan §4.1, §4.5):
    /// a reporting entity with its jurisdiction and functional unit.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_legal_entity(
        &mut self,
        cx: &PurposeContexts,
        spec: &fa_model::LegalEntityFullSpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let description = self.seal_text(cx, &format!("create legal entity `{}`", spec.code))?;
        Ok(fa_journal::create_legal_entity(
            &mut self.db,
            cx,
            &self.context,
            spec,
            principal,
            effective_date,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    /// Journal an immutable reviewed acquisition-date purchase price allocation
    /// for consolidation (plan §12.3, bead `fa-consolidation-acquisition-allocation-7jbc`).
    pub async fn record_acquisition_allocation(
        &mut self,
        cx: &PurposeContexts,
        spec: &fa_journal::AcquisitionAllocationSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::AcquisitionAllocationRecorded> {
        let description = self.seal_text(
            cx,
            &format!(
                "acquisition allocation {} -> {} ({})",
                spec.parent_entity.to_hex(),
                spec.subsidiary_entity.to_hex(),
                spec.acquisition_date.render()
            ),
        )?;
        Ok(fa_journal::record_acquisition_allocation(
            &mut self.db,
            cx,
            &self.context,
            spec,
            principal,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    /// Read admitted acquisition-date allocation controls at recorded prefix
    /// `known_at` (or HEAD), enforcing whole-book read authority before
    /// storage observation (Doctrine #8).
    pub fn acquisition_allocations_at(
        &self,
        cx: &PurposeContexts,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<Vec<fa_journal::AcquisitionAllocationControl>> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        let _authority = match fa_journal::policy::admit_reads(
            &self.db,
            &self.context,
            capability.holder(),
            capability,
        )? {
            Ok(admitted) => admitted,
            Err(r) => return Ok(Err(r)),
        };
        let mut reach = fa_policy::Reach::whole_book(true);
        if let Some(seq) = known_at {
            reach.observes = fa_policy::Observes::At(seq);
        }
        if let Err(denial) = fa_policy::reach(capability, &reach, None) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let at = match known_at {
            Some(seq) => seq,
            None => self.db.frontier().map_err(fa_journal::KernelError::from)?,
        };
        Ok(Ok(fa_journal::acquisition_allocations_at(
            &self.db,
            &self.context,
            at,
        )?))
    }

    /// Journal an `ExternalId` bound to an existing party, legal entity or
    /// instrument (plan §4.5): the identity another system knows it by.
    #[allow(clippy::too_many_arguments)]
    pub async fn bind_external_id(
        &mut self,
        cx: &PurposeContexts,
        binding: &fa_model::ExternalIdBinding,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let description = self.seal_text(
            cx,
            &format!("bind {} external id", binding.external_id.system),
        )?;
        Ok(fa_journal::bind_external_id(
            &mut self.db,
            cx,
            &self.context,
            binding,
            principal,
            effective_date,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    /// Journal a party's replacement identifier set (plan §4.5); the
    /// identifiers are sealed with the book's key.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_party_identifiers(
        &mut self,
        cx: &PurposeContexts,
        update: &fa_model::PartyIdentifierUpdate,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let description = self.seal_text(cx, "update party identifiers")?;
        Ok(fa_journal::update_party_identifiers(
            &mut self.db,
            cx,
            &self.context,
            update,
            principal,
            effective_date,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    /// Journal a valid-time relationship edge (`OWNS`, `CONTROLS` or
    /// `RELATED_TO`) between two parties or legal entities under a basis
    /// registered in `relationship_bases.toml` (plan §4.5).
    #[allow(clippy::too_many_arguments)]
    pub async fn record_relationship(
        &mut self,
        cx: &PurposeContexts,
        spec: &fa_model::RelationshipSpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let description = self.seal_text(cx, &format!("record relationship `{}`", spec.basis))?;
        Ok(fa_journal::record_relationship(
            &mut self.db,
            cx,
            &self.context,
            spec,
            principal,
            effective_date,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    /// Journal a deposit's Part 370 participant profile from its valid-from
    /// date (plan §15.6 workflow 3, bead `fa-p370`).
    pub async fn record_deposit_profile(
        &mut self,
        cx: &PurposeContexts,
        spec: &fa_model::DepositProfileSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let description = self.seal_text(
            cx,
            &format!(
                "record deposit profile {} {} from {}",
                spec.capacity.code(),
                spec.product.code(),
                spec.valid_from
            ),
        )?;
        Ok(fa_journal::record_deposit_profile(
            &mut self.db,
            cx,
            &self.context,
            spec,
            principal,
            spec.valid_from,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_event(
        &mut self,
        cx: &PurposeContexts,
        spec: &fa_model::EventSpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let description = self.seal_text(
            cx,
            &format!(
                "record event `{}` ({}) on {}",
                spec.code,
                spec.kind.name(),
                spec.occurred_on
            ),
        )?;
        Ok(fa_journal::record_event(
            &mut self.db,
            cx,
            &self.context,
            spec,
            principal,
            effective_date,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    pub fn rea_snapshot(
        &self,
        cx: &PurposeContexts,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_journal::ReaSnapshot, BookError> {
        let seq = match known_at {
            Some(s) => s,
            None => self.head(cx)?,
        };
        self.query(cx, |db, book| Ok(fa_journal::read_rea_at(db, book, seq)?))
    }

    pub fn events(
        &self,
        cx: &PurposeContexts,
        known_at: Option<CommitSeq>,
    ) -> Result<Vec<fa_journal::EventRow>, BookError> {
        let snap = self.rea_snapshot(cx, known_at)?;
        let mut rows: Vec<fa_journal::EventRow> = snap.events.into_values().collect();
        rows.sort_by(|a, b| {
            a.spec
                .occurred_on
                .cmp(&b.spec.occurred_on)
                .then_with(|| a.spec.code.cmp(&b.spec.code))
        });
        Ok(rows)
    }

    pub fn read_event(
        &self,
        cx: &PurposeContexts,
        vid: VId,
        known_at: Option<CommitSeq>,
    ) -> Result<Option<fa_journal::EventRow>, BookError> {
        let mut snap = self.rea_snapshot(cx, known_at)?;
        Ok(snap.events.remove(&vid))
    }

    pub async fn create_periods(
        &mut self,
        cx: &PurposeContexts,
        fiscal_year: i32,
        principal: VId,
        capability: &fa_journal::Capability,
    ) -> Outcome<(CommitSeq, Vec<PeriodDef>)> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let description = self.seal_text(cx, &format!("create fiscal year {fiscal_year}"))?;
        Ok(fa_journal::create_periods(
            &mut self.db,
            cx,
            &self.context,
            fiscal_year,
            principal,
            description,
            capability,
        )
        .await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn transition_period(
        &mut self,
        cx: &PurposeContexts,
        period_code: &str,
        t: PeriodTransition,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<Transitioned> {
        let description = self.seal_text(cx, &format!("period {period_code}: {t:?}"))?;
        Ok(fa_journal::transition_period(
            &mut self.db,
            cx,
            &self.context,
            period_code,
            t,
            principal,
            reason_code,
            idempotency_key,
            description,
            capability,
            &[],
        )
        .await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn plan_transition(
        &self,
        cx: &PurposeContexts,
        period_code: &str,
        t: PeriodTransition,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::TransitionPlan> {
        let description = self.seal_text(cx, &format!("period {period_code}: {t:?}"))?;
        self.query(cx, |db, book| {
            Ok(fa_journal::plan_transition(
                db,
                book,
                period_code,
                t,
                principal,
                reason_code,
                idempotency_key,
                description,
            )?)
        })
    }

    pub fn plan_digest(&self, plan: &fa_journal::TransitionPlan) -> Outcome<[u8; 32]> {
        Ok(plan.proposal_digest(&self.context)?)
    }

    /// Rehearse an opening with the exact scheduled-reversal effects the
    /// current authority can publish. The prepared transaction is aborted.
    pub async fn plan_open_transition(
        &mut self,
        cx: &PurposeContexts,
        period_code: &str,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::TransitionPlan> {
        let description = self.seal_text(cx, &format!("period {period_code}: Open"))?;
        Ok(fa_journal::period::plan_open_transition(
            &mut self.db,
            cx,
            &self.context,
            period_code,
            principal,
            reason_code,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    pub async fn transition_planned(
        &mut self,
        cx: &PurposeContexts,
        plan: &fa_journal::TransitionPlan,
        t: PeriodTransition,
        capability: &fa_journal::Capability,
        approvals: &[fa_model::ApprovalRef],
    ) -> Outcome<Transitioned> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::transition_planned(
            &mut self.db,
            cx,
            &self.context,
            plan,
            t,
            capability,
            approvals,
        )
        .await?)
    }

    pub async fn approve(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        if let Some(key) = self.principal_key.take() {
            let signed = self
                .approve_signed(cx, capability, proposal_digest, &key.0)
                .await;
            self.principal_key = Some(key);
            return signed;
        }
        Ok(fa_journal::record_approval(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::ApprovalRequest {
                capability,
                approved_proposal_digest: proposal_digest,
                role: 0,
            },
        )
        .await?)
    }

    /// Prepare the exact public transcript for an approval signed by an
    /// external client. This performs current approval admission before reading
    /// the policy epoch or registered signing key and publishes nothing.
    ///
    /// The returned body is not an approval or authority. The client must
    /// compare it with its intended book, principal, capability and proposal
    /// before signing `fa_policy::principal_key::approval_message` of its
    /// digest. [`Self::approve_detached`] reconstructs that body and verifies
    /// the signature against the current registered key at publication.
    /// Payload-scoped approvals require their ordinary entry/review route;
    /// an opaque proposal digest cannot establish that scope.
    pub fn prepare_approval_signature(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        proposal_digest: [u8; 32],
    ) -> Outcome<crate::book::ApprovalSigningRequest> {
        self.prepare_approval_signature_for(cx, capability, None, || Ok(proposal_digest))
    }

    /// Prepare a client's signing transcript from the complete entry. The
    /// entry supplies both the digest and the scope admitted before key lookup.
    pub fn prepare_entry_approval_signature(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
    ) -> Outcome<crate::book::ApprovalSigningRequest> {
        self.prepare_approval_signature_for(cx, capability, Some(proposal), || {
            proposal.proposal_digest().map_err(KernelError::from)
        })
    }

    fn prepare_approval_signature_for(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        proposal: Option<&fa_model::EntryPayload>,
        digest: impl FnOnce() -> Result<[u8; 32], KernelError>,
    ) -> Outcome<crate::book::ApprovalSigningRequest> {
        self.query(cx, |db, context| {
            if let Err(refusal) =
                fa_journal::policy::admit_approval(db, context, capability, proposal)?
            {
                return Ok(Err(refusal));
            }
            let proposal_digest = digest()?;
            let current = match fa_journal::principal_key::active_approval_signing_key(
                db,
                context,
                capability.holder(),
            )? {
                Ok(Some(current)) => current,
                Ok(None) => return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::APPROVAL_SIGNATURE,
                    fa_journal::refusal::exit::SAFETY,
                    "the approving principal has no registered signing key",
                    "plan §14.5 (non-repudiation); fa-kae",
                    "register the principal's key with fa principal key add --sign-key <key file> before requesting a detached approval signature",
                ))),
                Err(refusal) => return Ok(Err(refusal)),
            };
            let epoch = fa_journal::security_policy_epoch(db)?;
            let approval = match fa_policy::Approval::by(
                capability,
                fa_policy::Op::Approve,
                context.book_id,
                proposal_digest,
                epoch,
                0,
            )
            .map_err(|error| match error {
                fa_policy::CapabilityError::Encode(error) => KernelError::Model(error.into()),
                fa_policy::CapabilityError::Decode(error) => KernelError::Model(error.into()),
                other => KernelError::Corrupt(format!("capability: {other}")),
            })? {
                Ok(approval) => approval,
                Err(denial) => return Ok(Err(fa_journal::policy::refusal(&denial))),
            };
            Ok(Ok(crate::book::ApprovalSigningRequest {
                approval,
                generation: current.key.generation,
                key_id: current.key.key_id(),
                public_key: current.key.public_key,
            }))
        })
    }

    /// Record a client's detached approval signature. No signing key or
    /// callback is retained on this handle. The native transaction repeats
    /// authority admission, reconstructs the approval from the supplied
    /// capability and proposal digest, and verifies it against the current
    /// policy epoch and registered key before its idempotency lookup.
    pub async fn approve_detached(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        signature: fa_policy::PrincipalSignature,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::record_signed_approval(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::ApprovalRequest {
                capability,
                approved_proposal_digest: proposal_digest,
                role: 0,
            },
            Some(fa_journal::SignedBy {
                signature,
                verifier: &crate::book::PRINCIPAL_SIGNATURES,
            }),
        )
        .await?)
    }

    /// Verify a remote reviewer's signature in the transaction admitting
    /// the full entry, current delegated authority and registered key.
    pub async fn approve_entry_detached(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
        signature: fa_policy::PrincipalSignature,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::record_signed_approval_for(
            &mut self.db,
            cx,
            &self.context,
            capability,
            proposal,
            0,
            Some(fa_journal::SignedBy {
                signature,
                verifier: &crate::book::PRINCIPAL_SIGNATURES,
            }),
        )
        .await?)
    }

    /// Admit an exact entry approval without publishing or reading its
    /// signing key. This checks current authority and the complete payload
    /// scope; recording repeats the checks in the publication transaction.
    pub fn admit_entry_approval(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
    ) -> Outcome<()> {
        self.query(cx, |db, context| {
            Ok(fa_journal::policy::admit_approval(
                db,
                context,
                capability,
                Some(proposal),
            )?)
        })
    }

    /// Approve the exact canonical entry payload. Issued capability
    /// caveats admit its class and, for ordinary Original/Adjusting entries,
    /// every account, period, effective date and leg amount. An opaque
    /// digest alone cannot establish those coordinates or effects.
    pub async fn approve_entry(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        if let Some(key) = self.principal_key.take() {
            let signed = self
                .approve_entry_signed(cx, capability, proposal, &key.0)
                .await;
            self.principal_key = Some(key);
            return signed;
        }
        Ok(fa_journal::record_approval_for(
            &mut self.db,
            cx,
            &self.context,
            capability,
            proposal,
            0,
        )
        .await?)
    }

    /// Sign every approval and attestation this handle records with `key`,
    /// the client's principal key (plan §14.5, fa-kae):
    /// - proposal approvals and every review approval (allocation, balance
    ///   allocation, settlement and settlement group), which all record
    ///   through [`Self::approve`];
    /// - every attestation: review, confirmation, representation, manual
    ///   assertion, RegisterEquals, exhibit marking and bank reconciliation.
    ///
    /// The key lives as long as this handle and is never journaled.
    pub fn sign_with_principal_key(&mut self, key: fa_notary::SigningKey) {
        self.principal_key = Some(crate::book::ClientKey(key));
    }

    /// Record an Appendix A scoped approval binding `proposal_digest` together
    /// with optional `effects_digest` and/or `target_coordinate` branch id.
    /// Configured principal signing applies as it does to [`Self::approve`].
    pub async fn approve_scoped(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        effects_digest: Option<[u8; 32]>,
        target_coordinate: Option<fa_model::Id128>,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        if let Some(key) = self.principal_key.take() {
            let signed = self
                .approve_scoped_signed(
                    cx,
                    capability,
                    proposal_digest,
                    effects_digest,
                    target_coordinate,
                    &key.0,
                )
                .await;
            self.principal_key = Some(key);
            return signed;
        }
        Ok(fa_journal::record_scoped_approval(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::ApprovalRequest {
                capability,
                approved_proposal_digest: proposal_digest,
                role: 0,
            },
            effects_digest,
            target_coordinate,
            None,
        )
        .await?)
    }

    /// [`Self::approve_scoped`] signed with the approver's registered key.
    #[allow(clippy::too_many_arguments)]
    pub async fn approve_scoped_signed(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        effects_digest: Option<[u8; 32]>,
        target_coordinate: Option<fa_model::Id128>,
        key: &fa_notary::SigningKey,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let signature = match self.approval_signature(
            cx,
            &capability,
            proposal_digest,
            None,
            effects_digest,
            target_coordinate,
            key,
        )? {
            Ok(signature) => signature,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(fa_journal::record_scoped_approval(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::ApprovalRequest {
                capability,
                approved_proposal_digest: proposal_digest,
                role: 0,
            },
            effects_digest,
            target_coordinate,
            Some(fa_journal::SignedBy {
                signature,
                verifier: &crate::book::PRINCIPAL_SIGNATURES,
            }),
        )
        .await?)
    }

    /// [`Self::approve`] as a principal that signs with `key` (plan §14.5,
    /// fa-kae). The approval is built at the current policy epoch and its
    /// digest signed here, by the client; the kernel checks the signature
    /// against the principal's current key inside the approval's
    /// transaction. A key the principal has not registered is refused.
    pub async fn approve_signed(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal_digest: [u8; 32],
        key: &fa_notary::SigningKey,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let signature = match self.approval_signature(
            cx,
            &capability,
            proposal_digest,
            None,
            None,
            None,
            key,
        )? {
            Ok(signature) => signature,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(fa_journal::record_signed_approval(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::ApprovalRequest {
                capability,
                approved_proposal_digest: proposal_digest,
                role: 0,
            },
            Some(fa_journal::SignedBy {
                signature,
                verifier: &crate::book::PRINCIPAL_SIGNATURES,
            }),
        )
        .await?)
    }

    /// [`Self::approve_entry`] signed by the approver's registered key.
    /// The entry supplies both its complete approval scope and its digest;
    /// neither can be substituted independently by a caller.
    pub async fn approve_entry_signed(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
        key: &fa_notary::SigningKey,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        if proposal.book_id != self.context.book_id {
            // Keep the kernel's coordinate refusal and avoid reading a key
            // or policy epoch for a proposal belonging to another book.
            return Ok(fa_journal::record_approval_for(
                &mut self.db,
                cx,
                &self.context,
                capability,
                proposal,
                0,
            )
            .await?);
        }
        let proposal_digest = proposal.proposal_digest().map_err(KernelError::from)?;
        let signature = match self.approval_signature(
            cx,
            &capability,
            proposal_digest,
            Some(proposal),
            None,
            None,
            key,
        )? {
            Ok(signature) => signature,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(fa_journal::record_signed_approval_for(
            &mut self.db,
            cx,
            &self.context,
            capability,
            proposal,
            0,
            Some(fa_journal::SignedBy {
                signature,
                verifier: &crate::book::PRINCIPAL_SIGNATURES,
            }),
        )
        .await?)
    }

    /// Admit the approval before reading its signing coordinates. The
    /// kernel repeats these checks in its publication transaction, so a
    /// changed key, policy epoch or authority cannot authorize a stale
    /// signature.
    #[allow(clippy::too_many_arguments)]
    fn approval_signature(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        proposal_digest: [u8; 32],
        proposal: Option<&fa_model::EntryPayload>,
        effects_digest: Option<[u8; 32]>,
        target_coordinate: Option<fa_model::Id128>,
        key: &fa_notary::SigningKey,
    ) -> Outcome<fa_policy::PrincipalSignature> {
        fn capability_error(error: fa_policy::CapabilityError) -> KernelError {
            match error {
                fa_policy::CapabilityError::Encode(error) => KernelError::Model(error.into()),
                fa_policy::CapabilityError::Decode(error) => KernelError::Model(error.into()),
                other => KernelError::Corrupt(format!("capability: {other}")),
            }
        }
        let coordinates = self.query(cx, |db, context| {
            if let Err(refusal) = fa_journal::policy::admit_approval_scoped(
                db,
                context,
                capability,
                proposal,
                target_coordinate,
            )? {
                return Ok(Err(refusal));
            }
            let current = match fa_journal::principal_key::active_approval_signing_key(
                db,
                context,
                capability.holder(),
            )? {
                Ok(current) => current,
                Err(refusal) => return Ok(Err(refusal)),
            };
            Ok(Ok((
                fa_journal::security_policy_epoch(db)?,
                current.map_or(0, |generation| generation.key.generation),
            )))
        })?;
        let (epoch, generation) = match coordinates {
            Ok(coordinates) => coordinates,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut approval = match fa_policy::Approval::by(
            capability,
            fa_policy::Op::Approve,
            self.context.book_id,
            proposal_digest,
            epoch,
            0,
        )
        .map_err(capability_error)?
        {
            Ok(approval) => approval,
            Err(denial) => return Ok(Err(fa_journal::policy::refusal(&denial))),
        };
        if let Some(effects) = effects_digest {
            approval = approval.with_effects_digest(effects);
        }
        if let Some(coord) = target_coordinate {
            approval = approval.with_target_coordinate(coord);
        }
        let digest = approval
            .digest()
            .map_err(|error| KernelError::Model(error.into()))?;
        Ok(Ok(fa_policy::PrincipalSignature {
            scheme: fa_policy::principal_key::SCHEME_ED25519,
            generation,
            key_id: fa_policy::principal_key::key_id(&key.public_key()),
            bytes: key.sign(&fa_policy::principal_key::approval_message(&digest)),
        }))
    }

    /// Register `key` as the next generation of the capability holder's
    /// signing-key chain (plan §14.5, fa-kae), endorsed by `endorse` (the
    /// current key) when the chain already has one.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_principal_key(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        key: &fa_notary::SigningKey,
        endorse: Option<&fa_notary::SigningKey>,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::KeyRegistered> {
        let principal = capability.holder();
        if let Err(refusal) = self.admit_principal_key_control(cx, &capability)? {
            return Ok(Err(refusal));
        }
        let public_key = key.public_key();
        let chain = self.read_principal_key_chain(cx, principal)?;
        // A key the chain already holds is a retry of its own generation,
        // resubmitted with the endorsement it was recorded with; any other
        // key is the chain's next generation.
        let existing = chain.iter().find(|g| g.key.public_key == public_key);
        let generation = match existing {
            Some(g) => g.key.generation,
            None => u32::try_from(chain.len()).map_err(|_| {
                BookError::Kernel(fa_journal::KernelError::Corrupt(
                    "a principal key chain beyond u32".into(),
                ))
            })?,
        };
        let message = fa_policy::principal_key::registration_message(
            self.context.book_id,
            principal,
            generation,
            &public_key,
        );
        let registered = fa_policy::PrincipalKey {
            book_id: self.context.book_id,
            principal,
            generation,
            public_key,
            possession: key.sign(&message),
            endorsement: match (endorse, existing) {
                (Some(current), _) => Some(current.sign(&message)),
                (None, Some(g)) => g.key.endorsement,
                (None, None) => None,
            },
        };
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::register_principal_key(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::PrincipalKeyRequest {
                capability,
                key: registered,
                effective_date,
                idempotency_key: idempotency_key.to_vec(),
                description,
                verifier: &crate::book::PRINCIPAL_SIGNATURES,
            },
        )
        .await?)
    }

    /// Sign and publish retirement of the capability holder's current key.
    /// The native writer rechecks authority and the signed generation at
    /// publication. The signing key is only borrowed for this operation.
    pub async fn retire_principal_key(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        key: &fa_notary::SigningKey,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::principal_key::KeyControlRecorded> {
        use fa_policy::principal_key::{PrincipalKeyRetirement, retirement_message};

        if let Err(refusal) = self.admit_principal_key_control(cx, &capability)? {
            return Ok(Err(refusal));
        }
        let principal = capability.holder();
        let book_id = self.context.book_id;
        // Read retained history so the same signer can recover the outcome
        // of an exact retry after the generation has already been retired.
        let chain = self.read_principal_key_chain(cx, principal)?;
        let public_key = key.public_key();
        let Some(current) = chain.last().filter(|g| g.key.public_key == public_key) else {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::PRINCIPAL_KEY,
                fa_journal::refusal::exit::USAGE,
                "the supplied signer does not hold the principal's latest key generation",
                "plan §14.5 (non-repudiation); fa-668r",
                "supply the principal's current signing key or repeat the exact retirement request",
            )));
        };
        let generation = current.key.generation;
        let key_id = current.key.key_id();
        let retirement = PrincipalKeyRetirement {
            book_id,
            principal,
            generation,
            key_id,
            signature: key.sign(&retirement_message(book_id, principal, generation, &key_id)),
        };
        self.retire_principal_key_detached(
            cx,
            capability,
            retirement,
            effective_date,
            idempotency_key,
            description,
        )
        .await
    }

    /// Publish a client-signed retirement without holding its signing key.
    /// The journal checks the named principal, book, generation and signature
    /// under current authority and returns the existing receipt on exact retry.
    pub async fn retire_principal_key_detached(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        retirement: fa_policy::principal_key::PrincipalKeyRetirement,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::principal_key::KeyControlRecorded> {
        if let Err(refusal) = self.admit_principal_key_control(cx, &capability)? {
            return Ok(Err(refusal));
        }
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::principal_key::retire_principal_key(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::principal_key::PrincipalKeyRetirementRequest {
                capability,
                retirement,
                effective_date,
                idempotency_key: idempotency_key.to_vec(),
                description,
                verifier: &crate::book::PRINCIPAL_SIGNATURES,
            },
        )
        .await?)
    }

    fn admit_principal_key_control(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        if let Err(denial) = self.principal_key_control_scope(capability) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|_| ()))
        })
    }

    fn principal_key_control_scope(
        &self,
        capability: &fa_journal::Capability,
    ) -> Result<(), fa_policy::Denial> {
        fa_policy::admit_class(
            capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Approve,
                book: self.context.book_id,
                legs: &[],
            },
            fa_model::EntryClass::POLICY_CONTROL,
        )
    }

    /// Read `principal`'s key history under current whole-book `Read` or
    /// the principal's own current `Approve` authority for key controls.
    pub fn principal_keys(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        principal: VId,
    ) -> Outcome<Vec<fa_journal::KeyGeneration>> {
        if let Err(read_refusal) = self.admit_whole_book_read(cx, capability)? {
            if principal != capability.holder()
                || self.principal_key_control_scope(capability).is_err()
            {
                return Ok(Err(read_refusal));
            }
            if let Err(refusal) = self.admit_principal_key_control(cx, capability)? {
                return Ok(Err(refusal));
            }
        }
        Ok(Ok(self.read_principal_key_chain(cx, principal)?))
    }

    fn read_principal_key_chain(
        &self,
        cx: &PurposeContexts,
        principal: VId,
    ) -> Result<Vec<fa_journal::KeyGeneration>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_principal_keys(db, context, principal)?)
        })
    }

    pub async fn revoke_capability(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        revoked_commitment: [u8; 32],
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::Revoked> {
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::revoke_capability(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::RevocationRequest {
                capability,
                revoked: revoked_commitment,
                effective_date,
                idempotency_key: idempotency_key.to_vec(),
                description,
            },
        )
        .await?)
    }

    /// Issue a holder-bound capability under `capability` (plan §14.2,
    /// fa-v62): one `PolicyControl` entry carrying `CapabilityEvent { Issue }`
    /// and the issued capability's canonical body.
    pub async fn issue_capability(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        issued: fa_journal::Capability,
        effective_date: DateDay,
        idempotency_key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::Issued> {
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::issue_capability(
            &mut self.db,
            cx,
            &self.context,
            fa_journal::IssuanceRequest {
                capability,
                issued,
                effective_date,
                idempotency_key: idempotency_key.to_vec(),
                description,
            },
        )
        .await?)
    }

    /// Every capability this book issued, from the journal, with its
    /// revocation state.
    pub fn issued_capabilities(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Vec<fa_journal::IssuedCapability>, BookError> {
        self.query(cx, |db, context| Ok(fa_journal::list_issued(db, context)?))
    }

    /// The capability issued at `commitment`, from the journal.
    pub fn issued_capability(
        &self,
        cx: &PurposeContexts,
        commitment: &[u8; 32],
    ) -> Result<Option<fa_journal::IssuedCapability>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_issued(db, context, commitment)?)
        })
    }

    /// Admit a selected task or combined close from declaration/state metadata
    /// before any native history is hydrated. Historical status and exact
    /// completed receipts do not acquire fresh bank-verification requirements.
    pub(crate) fn admit_close_run_bank_sources(
        &self,
        cx: &PurposeContexts,
        name: &str,
        task: Option<&str>,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        self.query(cx, |db, book| {
            Ok(fa_journal::close_run::admit_close_run_bank_sources(
                db, book, capability, name, task, known_at,
            )?)
        })
    }

    async fn prepare_close_history(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        writing: bool,
    ) -> Outcome<()> {
        self.prepare_close_history_at(cx, capability, writing, None)
            .await
    }

    async fn prepare_close_history_at(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        writing: bool,
        known_at: Option<CommitSeq>,
    ) -> Outcome<()> {
        let reach = fa_policy::Reach {
            observes: known_at.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
            ..fa_policy::Reach::whole_book(true)
        };
        if let Err(denial) = fa_policy::reach(capability, &reach, None) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if writing {
            return self
                .prepare_source_history(
                    cx,
                    capability.holder(),
                    capability,
                    fa_policy::Op::Close,
                    &[],
                )
                .await;
        }
        if let Err(denial) =
            fa_policy::admit_read(capability, capability.holder(), self.context.book_id)
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|_| ()))
        })? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|_| ()))
        })
    }

    /// Replay one retained review after current whole-book Read and Close
    /// admission. The caller supplies the certificate identity, never its
    /// result: both the native trunk and the complete scratch output replay.
    async fn replay_close_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        digest: &[u8; 32],
        period: &str,
    ) -> Outcome<(fa_journal::DraftRehearsalSource, Vec<fa_model::EntryRef>)> {
        use crate::draft_review::invalid;
        let artifact = match self
            .read_report_artifact(cx, capability.holder(), capability, digest)
            .await?
        {
            Ok(artifact) => artifact,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if artifact.family() != crate::ReportArtifactFamily::DraftDiff {
            return Ok(Err(invalid(
                "a close draft task requires a retained draft diff certificate",
            )));
        }
        let bytes = match artifact.canonical_bytes() {
            Ok(bytes) => bytes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let certificate = match crate::DraftDiffCertificate::decode(&bytes) {
            Ok(certificate) => certificate,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.replay_close_certificate(cx, capability, &certificate, digest, period)
            .await
    }

    async fn replay_close_certificate(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        certificate: &crate::DraftDiffCertificate,
        digest: &[u8; 32],
        period: &str,
    ) -> Outcome<(fa_journal::DraftRehearsalSource, Vec<fa_model::EntryRef>)> {
        use crate::draft_review::{check_replay, invalid};
        if certificate.digest() != digest
            || certificate.period() != period
            || certificate.source().body.book_id != self.context.book_id
        {
            return Ok(Err(invalid(
                "the draft review does not select this exact book, certificate and close period",
            )));
        }
        let keys = BookKeys::generate(&self.entropy)?;
        let target = Database::open_memory(&cx.commit(), keys.inner.clone()).await?;
        let entropy = match &self.entropy {
            Entropy::Production(_) => Entropy::production(),
            Entropy::Deterministic(_) => {
                let mut seed = [0; 8];
                self.entropy.fill(&mut seed)?;
                Entropy::deterministic(u64::from_le_bytes(seed))
            }
        };
        let (scratch, rehearsal) = match self
            .rehearse_draft_into(
                cx,
                target,
                &keys,
                capability,
                fa_journal::DraftRehearsalRequest {
                    name: certificate.name().into(),
                    known_at: certificate.known_at(),
                },
                entropy,
            )
            .await?
        {
            Ok(rehearsal) => rehearsal,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let trunk = match self.replay_report(cx, certificate.trunk())? {
            Ok(crate::ReportOutput::TrialBalance(trunk)) => trunk,
            Ok(_) => return Ok(Err(invalid("draft source replay is not a trial balance"))),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let draft = scratch.trial_balance_at(cx, &[period.to_string()], None)?;
        let report = match check_replay(certificate, &rehearsal, &trunk, &draft) {
            Ok(report) => report,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((rehearsal.source, report.entries)))
    }

    /// Resolve retained reviews and execute their complete historical replay
    /// before creating one immutable close graph. No monetary task runs here.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_close_run(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        period: &str,
        tasks: Vec<crate::ReviewedCloseTask>,
        description: &str,
    ) -> Outcome<fa_journal::close_run::CloseRunView> {
        let definition = match self
            .reviewed_close_definition(cx, &capability, name, period, tasks, &[])
            .await?
        {
            Ok(definition) => definition,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::create_close_run(
            &mut self.db,
            cx,
            &self.context,
            &definition,
            &capability,
            description,
        )
        .await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn preflight_close_run(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
        period: &str,
        tasks: Vec<crate::ReviewedCloseTask>,
        description: &str,
        reviews: &[crate::DraftDiffCertificate],
    ) -> Outcome<()> {
        let definition = match self
            .reviewed_close_definition(cx, capability, name, period, tasks, reviews)
            .await?
        {
            Ok(definition) => definition,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let digests: Vec<_> = reviews.iter().map(|review| *review.digest()).collect();
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::close_run::preflight_close_run(
            &mut self.db,
            cx,
            &self.context,
            &definition,
            capability,
            description,
            &digests,
        )
        .await?)
    }

    /// Check issued statements at the opening basis. The caller has already
    /// admitted current whole-book Read and Close. On a retry the run's
    /// creation sequence selects the historical check; the journal still
    /// authenticates the opening and compares the complete request.
    async fn verify_close_open_issuances(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
        period: &str,
        ordinals: impl Iterator<Item = u32>,
    ) -> Outcome<()> {
        let mut ordinals = ordinals.peekable();
        if ordinals.peek().is_none() {
            return Ok(Ok(()));
        }
        let known_at = self.query(cx, |db, book| {
            let run = fa_model::ids::close_run_vid(book.book_id, name);
            let Some(row) = db.vertex(run).map_err(KernelError::from)? else {
                return Ok(None);
            };
            let basis = row.created_at.0.checked_sub(1).ok_or_else(|| {
                KernelError::Corrupt("the close run has no recorded opening basis".into())
            })?;
            Ok(Some(CommitSeq(basis)))
        })?;
        for ordinal in ordinals {
            if let Err(refusal) = self
                .verify_statement_issuance_checkpoint(cx, period, ordinal, known_at, capability)
                .await?
            {
                return Ok(Err(refusal));
            }
        }
        Ok(Ok(()))
    }

    async fn reviewed_close_definition(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
        period: &str,
        tasks: Vec<crate::ReviewedCloseTask>,
        reviews: &[crate::DraftDiffCertificate],
    ) -> Outcome<fa_journal::CloseRunDefinition> {
        if tasks.iter().any(|task| {
            matches!(
                task.action,
                crate::ReviewedCloseAction::VerifyBankReconciliation { .. }
                    | crate::ReviewedCloseAction::VerifyBankInstrumentCoverage { .. }
            )
        }) && let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Reconcile,
            "declaring a bank reconciliation close checkpoint",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.prepare_close_history(cx, capability, true).await? {
            return Ok(Err(refusal));
        }
        if tasks.is_empty() || tasks.len() > fa_model::limits::MAX_CLOSE_RUN_TASKS {
            return Ok(Err(crate::draft_review::invalid(format!(
                "a close graph needs 1..={} tasks (max_close_run_tasks={}); received {}",
                fa_model::limits::MAX_CLOSE_RUN_TASKS,
                fa_model::limits::MAX_CLOSE_RUN_TASKS,
                tasks.len(),
            ))));
        }
        let ordinals = tasks.iter().filter_map(|task| match task.action {
            crate::ReviewedCloseAction::RequireCurrentStatementIssuance { ordinal } => {
                Some(ordinal)
            }
            _ => None,
        });
        if let Err(refusal) = self
            .verify_close_open_issuances(cx, capability, name, period, ordinals)
            .await?
        {
            return Ok(Err(refusal));
        }
        let mut definition = fa_journal::CloseRunDefinition {
            name: name.into(),
            period: period.into(),
            tasks: Vec::with_capacity(tasks.len()),
        };
        for task in tasks {
            let action = match task.action {
                crate::ReviewedCloseAction::RequireCurrentStatementIssuance { ordinal } => {
                    fa_journal::CloseTaskAction::RequireCurrentStatementIssuance { ordinal }
                }
                crate::ReviewedCloseAction::VerifyYearEndClose { fiscal_year } => {
                    fa_journal::CloseTaskAction::VerifyYearEndClose { fiscal_year }
                }
                crate::ReviewedCloseAction::VerifyBankReconciliation { manifest_oid } => {
                    fa_journal::CloseTaskAction::VerifyBankReconciliation { manifest_oid }
                }
                crate::ReviewedCloseAction::VerifyBankInstrumentCoverage { manifest_oids } => {
                    fa_journal::CloseTaskAction::VerifyBankInstrumentCoverage { manifest_oids }
                }
                crate::ReviewedCloseAction::PeriodTransition(transition) => {
                    fa_journal::CloseTaskAction::PeriodTransition(transition)
                }
                crate::ReviewedCloseAction::PostRecurring { source_known_at } => {
                    let rehearsal = match self
                        .rehearse_recurring_close(cx, capability, period, source_known_at)
                        .await?
                    {
                        Ok(rehearsal) => rehearsal,
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                    fa_journal::CloseTaskAction::PostRecurring {
                        source_known_at,
                        expected_entries: rehearsal.entries,
                    }
                }
                crate::ReviewedCloseAction::DraftCertificate(digest) => {
                    let reviewed = match reviews.iter().find(|review| review.digest() == &digest) {
                        Some(review) => {
                            self.replay_close_certificate(cx, capability, review, &digest, period)
                                .await?
                        }
                        None => {
                            self.replay_close_draft(cx, capability, &digest, period)
                                .await?
                        }
                    };
                    let (source, expected_entries) = match reviewed {
                        Ok(reviewed) => reviewed,
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                    fa_journal::CloseTaskAction::PromoteDraft {
                        source,
                        certificate_digest: digest,
                        expected_entries,
                    }
                }
            };
            definition.tasks.push(fa_journal::CloseTaskDefinition {
                id: task.id,
                depends_on: task.depends_on,
                action,
            });
        }
        Ok(Ok(definition))
    }

    /// Journal an immutable close graph only after every supplied source and
    /// effect list agrees with the full replay of its retained certificate.
    pub async fn create_close_run(
        &mut self,
        cx: &PurposeContexts,
        definition: &fa_journal::close_run::CloseRunDefinition,
        capability: &fa_journal::Capability,
        description: &str,
    ) -> Outcome<fa_journal::close_run::CloseRunView> {
        if definition.tasks.iter().any(|task| {
            matches!(
                task.action,
                fa_journal::CloseTaskAction::VerifyBankReconciliation { .. }
                    | fa_journal::CloseTaskAction::VerifyBankInstrumentCoverage { .. }
            )
        }) && let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Reconcile,
            "declaring a bank reconciliation close checkpoint",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.prepare_close_history(cx, capability, true).await? {
            return Ok(Err(refusal));
        }
        if definition.tasks.is_empty()
            || definition.tasks.len() > fa_model::limits::MAX_CLOSE_RUN_TASKS
        {
            return Ok(Err(crate::draft_review::invalid(format!(
                "a close graph needs 1..={} tasks (max_close_run_tasks={}); received {}",
                fa_model::limits::MAX_CLOSE_RUN_TASKS,
                fa_model::limits::MAX_CLOSE_RUN_TASKS,
                definition.tasks.len(),
            ))));
        }
        let ordinals = definition
            .tasks
            .iter()
            .filter_map(|task| match task.action {
                fa_journal::CloseTaskAction::RequireCurrentStatementIssuance { ordinal } => {
                    Some(ordinal)
                }
                _ => None,
            });
        if let Err(refusal) = self
            .verify_close_open_issuances(
                cx,
                capability,
                &definition.name,
                &definition.period,
                ordinals,
            )
            .await?
        {
            return Ok(Err(refusal));
        }
        for task in &definition.tasks {
            if let fa_journal::CloseTaskAction::PostRecurring {
                source_known_at,
                expected_entries,
            } = &task.action
            {
                let rehearsal = match self
                    .rehearse_recurring_close(cx, capability, &definition.period, *source_known_at)
                    .await?
                {
                    Ok(rehearsal) => rehearsal,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                if rehearsal.entries != *expected_entries {
                    return Ok(Err(crate::draft_review::invalid(
                        "the recurring task effects do not match the retained source replay",
                    )));
                }
            }
            if let fa_journal::CloseTaskAction::PromoteDraft {
                source,
                certificate_digest,
                expected_entries,
            } = &task.action
            {
                let (verified_source, verified_entries) = match self
                    .replay_close_draft(cx, capability, certificate_digest, &definition.period)
                    .await?
                {
                    Ok(reviewed) => reviewed,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                if source != &verified_source || expected_entries != &verified_entries {
                    return Ok(Err(crate::draft_review::invalid(
                        "the close task source or effects do not match its fully replayed retained certificate",
                    )));
                }
            }
        }
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::close_run::create_close_run(
            &mut self.db,
            cx,
            &self.context,
            definition,
            capability,
            description,
        )
        .await?)
    }

    /// Read durable completion and dependency readiness under current
    /// whole-book authority, including after reopening the book.
    pub async fn close_run_status(
        &mut self,
        cx: &PurposeContexts,
        name: &str,
        capability: &fa_journal::Capability,
    ) -> Outcome<Option<fa_journal::close_run::CloseRunView>> {
        if let Err(refusal) = self.prepare_close_history(cx, capability, false).await? {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::close_run::close_run_status(
                db, cx, book, name, capability,
            )?)
        })
    }

    pub(crate) async fn verify_close_run_checkpoints(
        &mut self,
        cx: &PurposeContexts,
        name: &str,
        capability: &fa_journal::Capability,
        replay_at: Option<CommitSeq>,
    ) -> Outcome<()> {
        if let Err(refusal) =
            self.admit_close_run_bank_sources(cx, name, None, replay_at, capability)?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.prepare_close_history(cx, capability, false).await? {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::close_run::verify_close_run_checkpoints(
                db, cx, book, name, capability, replay_at,
            )?)
        })
    }

    /// Authenticate a current native issuance and fully replay its retained
    /// statement. Certificate identity alone never supplies the facade's
    /// accounting verdict. This method publishes nothing.
    pub async fn verify_statement_issuance_checkpoint(
        &mut self,
        cx: &PurposeContexts,
        period: &str,
        ordinal: u32,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::StatementIssuanceCheckpoint> {
        Ok(self
            .replay_statement_issuance_checkpoint(cx, period, ordinal, known_at, capability)
            .await?
            .map(|member| member.checkpoint))
    }

    pub(crate) async fn replay_statement_issuance_checkpoint(
        &mut self,
        cx: &PurposeContexts,
        period: &str,
        ordinal: u32,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::CompletedCloseStatement> {
        if let Err(refusal) = self
            .prepare_close_history_at(cx, capability, false, known_at)
            .await?
        {
            return Ok(Err(refusal));
        }
        let checkpoint = match self.query(cx, |db, book| {
            Ok(fa_journal::close_run::verify_statement_issuance_checkpoint(
                db, cx, book, capability, period, ordinal, known_at,
            )?)
        })? {
            Ok(checkpoint) => checkpoint,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let issuance = &checkpoint.issuance().issuance;
        let artifact = match crate::certificate_store::read_artifact_at(
            &self.db,
            &cx.query(),
            &self.context,
            &self.blobs,
            &issuance.certificate,
            checkpoint.known_at(),
        )
        .await?
        {
            Ok(artifact) => artifact,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let source = artifact.source_certificate();
        if artifact.family() != crate::ReportArtifactFamily::Native
            || source.book_id != self.context.book_id
            || source.branch_id != fa_model::Id128::TRUNK
        {
            return Ok(Err(fa_journal::issuance::not_issuable(
                "the close prerequisite is not this book's retained trunk statement",
            )));
        }
        let Some(metadata) = source
            .selection
            .statement_metadata()
            .map_err(KernelError::from)?
        else {
            return Ok(Err(fa_journal::issuance::not_issuable(
                "the close prerequisite is not a statement",
            )));
        };
        if !metadata.periods.iter().any(|selected| selected == period)
            || metadata.definition_digest != issuance.definition_digest
            || metadata.definition_name != issuance.definition_name
            || metadata.definition_version != issuance.definition_version
            || source.known_at != issuance.certified_at
        {
            return Ok(Err(fa_journal::issuance::not_issuable(
                "the retained statement differs from its native issuance",
            )));
        }
        Ok(self
            .replay_report(cx, source)?
            .map(|report| crate::CompletedCloseStatement {
                checkpoint,
                selection: source.selection.clone(),
                report,
                time_selection: source.time_selection.clone(),
                output_digest: source.output_digest,
            }))
    }

    pub(crate) async fn statement_issuance_basis_at(
        &mut self,
        cx: &PurposeContexts,
        period: &str,
        ordinal: u32,
        at: CommitSeq,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::StatementIssuanceCheckpoint> {
        if let Err(refusal) = self
            .prepare_close_history_at(cx, capability, false, Some(at))
            .await?
        {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::close_run::statement_issuance_source_checkpoint(
                db, cx, book, capability, period, ordinal, at,
            )?)
        })
    }

    /// Authenticate a retained bank reconciliation at the selected prefix.
    /// Current whole-book Read and Reconcile precede history hydration. The
    /// statement must end with the close period and its cash and match claims
    /// must still hold; this read does not create or refresh an attestation.
    pub async fn verify_bank_reconciliation_checkpoint(
        &mut self,
        cx: &PurposeContexts,
        manifest_oid: fa_model::Oid,
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::BankReconciliationCheckpoint> {
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Reconcile,
            "verifying a bank reconciliation close checkpoint",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self
            .prepare_close_history_at(cx, capability, false, known_at)
            .await?
        {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            Ok(
                fa_journal::close_run::verify_bank_reconciliation_checkpoint(
                    db,
                    cx,
                    book,
                    capability,
                    manifest_oid,
                    period,
                    known_at,
                )?,
            )
        })
    }

    /// Authenticate complete registered-bank coverage at one recorded prefix.
    /// Current whole-book Read and Reconcile precede source hydration, even
    /// when the explicitly selected manifest list or native inventory is empty.
    pub async fn verify_bank_instrument_coverage_checkpoint(
        &mut self,
        cx: &PurposeContexts,
        manifest_oids: &[fa_model::Oid],
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::BankInstrumentCoverageCheckpoint> {
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Reconcile,
            "verifying complete registered-bank close coverage",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self
            .prepare_close_history_at(cx, capability, false, known_at)
            .await?
        {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            Ok(
                fa_journal::close_run::verify_bank_instrument_coverage_checkpoint(
                    db,
                    cx,
                    book,
                    capability,
                    manifest_oids,
                    period,
                    known_at,
                )?,
            )
        })
    }

    /// Discover the one-to-one period-end manifest set from retained bank
    /// reconciliation history at the admitted recorded prefix.
    pub async fn discover_bank_instrument_coverage(
        &mut self,
        cx: &PurposeContexts,
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::BankInstrumentCoverageCheckpoint> {
        Ok(fa_journal::close_run::discover_bank_instrument_coverage(
            &mut self.db,
            cx,
            &self.context,
            capability,
            period,
            known_at,
        )
        .await?)
    }

    /// Prepare a ready period task's native proposal for independent review.
    #[allow(clippy::too_many_arguments)]
    pub async fn plan_close_task_transition(
        &mut self,
        cx: &PurposeContexts,
        name: &str,
        task: &str,
        capability: &fa_journal::Capability,
        reason_code: u16,
        key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::TransitionPlan> {
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::close_run::admit_close_task_transition_plan(
                db, book, capability, name, task,
            )?)
        })? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.prepare_close_history(cx, capability, false).await? {
            return Ok(Err(refusal));
        }
        let description = self.seal_text(cx, description)?;
        self.query(cx, |db, book| {
            Ok(fa_journal::close_run::plan_close_task_transition(
                db,
                cx,
                book,
                name,
                task,
                capability,
                reason_code,
                key,
                description,
            )?)
        })
    }

    /// Execute one ready task and atomically journal its completion receipt.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_close_task(
        &mut self,
        cx: &PurposeContexts,
        name: &str,
        task: &str,
        capability: fa_journal::Capability,
        description: &str,
        transition_plan: Option<fa_journal::TransitionPlan>,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<fa_journal::close_run::CloseTaskRecorded> {
        self.execute_close_task_with_review(
            cx,
            name,
            task,
            capability,
            description,
            transition_plan,
            approvals,
            None,
        )
        .await
    }

    /// The sync facade has replayed this selected combined review. The native
    /// boundary rechecks its identity/frontier and binds it to the task effect.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_close_task_with_review(
        &mut self,
        cx: &PurposeContexts,
        name: &str,
        task: &str,
        capability: fa_journal::Capability,
        description: &str,
        transition_plan: Option<fa_journal::TransitionPlan>,
        approvals: Vec<fa_model::ApprovalRef>,
        review: Option<fa_journal::close_run::CloseTaskReview>,
    ) -> Outcome<fa_journal::close_run::CloseTaskRecorded> {
        if let Err(refusal) =
            self.admit_close_run_bank_sources(cx, name, Some(task), None, &capability)?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.prepare_close_history(cx, &capability, true).await? {
            return Ok(Err(refusal));
        }
        let view = match self.close_run_status(cx, name, &capability).await? {
            Ok(view) => view,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Some(view) = view {
            let pending = view
                .tasks
                .iter()
                .find(|state| state.id == task)
                .is_some_and(|state| state.completion.is_none());
            let terminal = view
                .body
                .tasks
                .iter()
                .find(|body| body.id == task)
                .is_some_and(|body| {
                    matches!(
                        body.action,
                        fa_model::CloseTaskBodyAction::PeriodTransition { .. }
                    )
                });
            if pending {
                for body in &view.body.tasks {
                    if let fa_model::CloseTaskBodyAction::RequireCurrentStatementIssuance {
                        ordinal,
                    } = body.action
                        && (body.id == task || terminal)
                        && let Err(refusal) = self
                            .verify_statement_issuance_checkpoint(
                                cx,
                                &view.body.period,
                                ordinal,
                                None,
                                &capability,
                            )
                            .await?
                    {
                        return Ok(Err(refusal));
                    }
                }
            }
        }
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::close_run::execute_close_task(
            &mut self.db,
            cx,
            &self.context,
            name,
            task,
            fa_journal::close_run::CloseTaskRequest {
                capability,
                description,
                transition_plan,
                approvals,
                review,
            },
        )
        .await?)
    }

    fn draft_request(
        &self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        effective_date: DateDay,
        description: &str,
    ) -> Result<fa_journal::DraftRequest, BookError> {
        Ok(fa_journal::DraftRequest {
            capability,
            effective_date,
            description: self.seal_text(cx, description)?,
        })
    }

    /// Open the draft `name` owned by the capability's holder (plan §15.2,
    /// fa-s7x): an intent log that touches trunk only when promoted.
    pub async fn open_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::DraftRecorded> {
        let req = self.draft_request(cx, capability, effective_date, description)?;
        Ok(fa_journal::open_draft(&mut self.db, cx, &self.context, name, req).await?)
    }

    /// Rehearse `intent` and journal it into the open draft `name`.
    pub async fn plan_into_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        intent: fa_journal::PostIntent,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let date = intent.proposal().effective_date;
        let description = format!("plan into draft {name}");
        let req = self.draft_request(cx, capability, date, &description)?;
        Ok(fa_journal::plan_into_draft(&mut self.db, cx, &self.context, name, intent, req).await?)
    }

    /// Retain a reviewed allocation and its independent balance witness.
    pub async fn plan_balance_allocation_into_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        intent: fa_journal::PostIntent,
        source: fa_journal::allocation::BalanceSource,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let date = intent.proposal().effective_date;
        let description = format!("plan into draft {name}");
        let req = self.draft_request(cx, capability, date, &description)?;
        Ok(fa_journal::draft::plan_balance_allocation_into_draft(
            &mut self.db,
            cx,
            &self.context,
            name,
            intent,
            req,
            source,
        )
        .await?)
    }

    /// Append a complete ordered batch as one draft Plan record. A refusal
    /// records none of its members; promotion preserves all reviewed effects.
    pub async fn plan_batch_into_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        batch: fa_journal::PostBatch,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let date = batch.members()[0].proposal().effective_date;
        let description = format!("plan batch into draft {name}");
        let req = self.draft_request(cx, capability, date, &description)?;
        Ok(
            fa_journal::plan_batch_into_draft(&mut self.db, cx, &self.context, name, batch, req)
                .await?,
        )
    }

    /// Stage fresh FX adjustments only while the complete reviewed inventory
    /// still applies. An exact retry returns its retained draft receipt.
    pub async fn plan_fx_close_batch_into_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        batch: fa_journal::PostBatch,
        selected: &[crate::PreparedFxRevaluation],
    ) -> Outcome<fa_journal::DraftPlanned> {
        let date = batch.members()[0].proposal().effective_date;
        let description = format!("plan batch into draft {name}");
        let req = self.draft_request(cx, capability, date, &description)?;
        Ok(fa_journal::draft::plan_fx_close_batch_into_draft(
            &mut self.db,
            cx,
            &self.context,
            name,
            batch,
            req,
            selected,
        )
        .await?)
    }

    /// Retain a reviewed Reversal and Replacement as one indivisible draft
    /// operation. The draft must be empty; both members are revalidated and
    /// published together by an independent promoter.
    pub async fn plan_correction_into_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        reversal: fa_journal::PostIntent,
        replacement: fa_journal::PostIntent,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let date = reversal.proposal().effective_date;
        let description = format!("plan correction pair into draft {name}");
        let req = self.draft_request(cx, capability, date, &description)?;
        Ok(fa_journal::plan_correction_into_draft(
            &mut self.db,
            cx,
            &self.context,
            name,
            reversal,
            replacement,
            req,
        )
        .await?)
    }

    /// Admit an exact draft reversal's source and effects without returning
    /// its payload or publishing a journal change. The exclusive handle is
    /// required to open the substrate transaction; the kernel always aborts it.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_draft_reversal_source(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
        vid: VId,
        effective_date: Option<DateDay>,
        effective_period: Option<&str>,
    ) -> Outcome<bool> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        query.with_restriction(|| {
            Ok(fa_journal::draft::admit_reversal_source(
                &mut self.db,
                cx,
                &self.context,
                capability,
                name,
                vid,
                effective_date,
                effective_period,
            )?)
        })
    }

    /// Rehearse this owner's retained draft members without publishing them.
    /// Returns their resolved entries, or `None` for an empty open draft.
    pub async fn preview_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<Option<fa_journal::DraftPreview>> {
        Ok(fa_journal::preview_draft(&mut self.db, cx, &self.context, capability, name).await?)
    }

    /// Original resolved draft entries for dependent request construction.
    /// Retained targets remain readable by the owner after discard or drift;
    /// preparing a new append still revalidates the complete draft.
    pub async fn draft_entries(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<Vec<fa_model::Entry>> {
        Ok(fa_journal::draft_entries(&mut self.db, cx, &self.context, capability, name).await?)
    }

    /// Replay the draft's intents to trunk in one batch under a promoter
    /// holding `approve` who is not its owner.
    pub async fn promote_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::DraftPromoted> {
        let req = self.draft_request(cx, capability, effective_date, description)?;
        Ok(fa_journal::promote_draft(&mut self.db, cx, &self.context, name, req).await?)
    }

    /// Require the exact source digest from the draft diff or bank review.
    /// The independent approver must also hold whole-book read authority.
    pub async fn promote_reviewed_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
        expected_source: [u8; 32],
    ) -> Outcome<fa_journal::DraftPromoted> {
        let req = self.draft_request(cx, capability, effective_date, description)?;
        Ok(fa_journal::draft::promote_reviewed_draft(
            &mut self.db,
            cx,
            &self.context,
            name,
            req,
            expected_source,
        )
        .await?)
    }

    /// Close the open draft `name` without promoting it.
    pub async fn discard_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::DraftRecorded> {
        let req = self.draft_request(cx, capability, effective_date, description)?;
        Ok(fa_journal::discard_draft(&mut self.db, cx, &self.context, name, req).await?)
    }

    /// Pre-observation base admission for `promote_draft` (`FA-INV-10`,
    /// `fa-0hs4.24`).
    pub fn admit_draft_promote(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<()> {
        self.query(cx, |db, context| {
            Ok(fa_journal::admit_promote(db, context, capability, name)?)
        })
    }

    /// Admit and read the draft `name` (`FA-INV-10`, `fa-0hs4.24`).
    pub fn draft_admitted(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<Option<fa_journal::DraftView>> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_draft_admitted(
                db,
                &cx.query(),
                context,
                capability,
                name,
            )?)
        })
    }

    /// Admit and list drafts visible to `capability` (`FA-INV-10`, `fa-0hs4.24`).
    pub fn drafts_admitted(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
    ) -> Outcome<Vec<fa_journal::DraftView>> {
        self.query(cx, |db, context| {
            Ok(fa_journal::list_drafts_admitted(
                db,
                &cx.query(),
                context,
                capability,
            )?)
        })
    }

    /// The draft `name` as its records state it.
    pub fn draft(
        &self,
        cx: &PurposeContexts,
        name: &str,
    ) -> Result<Option<fa_journal::DraftView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_draft(db, &cx.query(), context, name)?)
        })
    }

    /// Every draft of the book.
    pub fn drafts(&self, cx: &PurposeContexts) -> Result<Vec<fa_journal::DraftView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::list_drafts(db, &cx.query(), context)?)
        })
    }

    /// The issuance `certificate` records for `period` to `issued_to` (plan
    /// §12.5, bead fa-wrrw), judged after `close` and whole-book `read` are
    /// admitted (doctrine 8): the certificate must be retained in this book
    /// and be a trunk statement certificate whose columns report `period`,
    /// which may be omitted when it reports exactly one. The ordinal is
    /// assigned when the issuance is planned.
    async fn statement_issuance(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        certificate: &[u8; 32],
        period: Option<&str>,
        issued_to: fa_journal::IssuedTo,
        document: Option<fa_model::Oid>,
    ) -> Outcome<fa_journal::StatementIssuance> {
        use fa_journal::issuance::not_issuable;
        if let Err(r) = self.query(cx, |db, book| {
            Ok(fa_journal::issuance::admit(db, book, capability)?)
        })? {
            return Ok(Err(r));
        }
        let source = match self.trunk_statement(cx, capability, certificate).await? {
            Ok(Ok(found)) => found,
            Ok(Err(why)) => return Ok(Err(not_issuable(why))),
            Err(r) => return Ok(Err(r)),
        };
        let selection = source
            .selection
            .statement_metadata()
            .map_err(KernelError::from)?
            .ok_or_else(|| KernelError::Corrupt("issuable statement metadata vanished".into()))?;
        let digest = fa_journal::evidence::hex(certificate);
        let period = match (period, selection.periods) {
            (Some(p), periods) if periods.iter().any(|q| q == p) => p.to_string(),
            (Some(p), periods) => {
                return Ok(Err(not_issuable(format!(
                    "certificate {digest} reports {}, not period `{p}` (a comparative column is not what a statement reports)",
                    periods.join(", ")
                ))));
            }
            (None, [only]) => only.clone(),
            (None, periods) => {
                return Ok(Err(not_issuable(format!(
                    "certificate {digest} reports {} periods ({}); name the one issued with --for",
                    periods.len(),
                    periods.join(", ")
                ))));
            }
        };
        Ok(Ok(fa_journal::StatementIssuance {
            book_id: self.context.book_id,
            period,
            ordinal: 0,
            definition_digest: selection.definition_digest,
            definition_name: selection.definition_name.to_string(),
            definition_version: selection.definition_version,
            certificate: *certificate,
            certified_at: source.known_at,
            issued_to,
            document,
        }))
    }

    /// The retained trunk statement certificate `digest` of this book, read
    /// under `capability`'s whole-book `read` (fa-wrrw), preserving its complete
    /// selection, or `Ok(Err(why))` saying what it is instead.
    async fn trunk_statement(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        digest: &[u8; 32],
    ) -> Outcome<Result<crate::ReportCertificate, String>> {
        let artifact = match self
            .read_report_artifact(cx, capability.holder(), capability, digest)
            .await?
        {
            Ok(artifact) => artifact,
            Err(r) => return Ok(Err(r)),
        };
        let hex = fa_journal::evidence::hex(digest);
        if artifact.family() != crate::ReportArtifactFamily::Native {
            return Ok(Ok(Err(format!(
                "certificate {hex} is a {} certificate, not a statement certificate",
                artifact.family().name()
            ))));
        }
        let source = artifact.source_certificate();
        if source
            .selection
            .statement_metadata()
            .map_err(KernelError::from)?
            .is_none()
        {
            return Ok(Ok(Err(format!(
                "certificate {hex} certifies a {} report, not a supported native or functional statement",
                source.selection.output_format()
            ))));
        }
        if source.book_id != self.context.book_id || source.branch_id != fa_model::Id128::TRUNK {
            return Ok(Ok(Err(format!(
                "certificate {hex} does not certify this book's trunk"
            ))));
        }
        Ok(Ok(Ok(source.clone())))
    }

    /// Where `AS ISSUED TO <audience>` pins `period`'s reads (plan §7.4,
    /// bead fa-wrrw): the period's first issuance to `audience`, whose
    /// `certified_at` is the coordinate.
    pub fn issued_to(
        &self,
        cx: &PurposeContexts,
        period: &str,
        audience: fa_journal::IssuedTo,
    ) -> Outcome<fa_journal::IssuanceRecord> {
        self.query(cx, |db, book| {
            Ok(fa_journal::first_issued_to(db, book, period, audience)?)
        })
    }

    /// Where `AS REPORTED IN <certificate>` pins `period`'s reads (plan §7.4,
    /// bead fa-wrrw): the known-at of the retained trunk statement
    /// certificate `certificate`, which must report `period` in one of its
    /// columns (current or comparative). Whole-book `read` is admitted
    /// before the certificate is read.
    pub async fn reported_in(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        certificate: &[u8; 32],
        period: &str,
    ) -> Outcome<CommitSeq> {
        self.reported_statement(cx, capability, certificate, period)
            .await
            .map(|result| result.map(|source| source.known_at))
    }

    /// The exact retained question behind `AS REPORTED IN`, including an
    /// approved custom activation, comparative columns and presentation law.
    /// Current whole-book authority is checked before reading the artifact.
    pub async fn reported_statement(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        certificate: &[u8; 32],
        period: &str,
    ) -> Outcome<crate::ReportCertificate> {
        use fa_journal::issuance::not_reported_in;
        let source = match self.trunk_statement(cx, capability, certificate).await? {
            Ok(Ok(found)) => found,
            Ok(Err(why)) => return Ok(Err(not_reported_in(why))),
            Err(r) => return Ok(Err(r)),
        };
        let selection = source
            .selection
            .statement_metadata()
            .map_err(KernelError::from)?
            .ok_or_else(|| KernelError::Corrupt("reported statement metadata vanished".into()))?;
        let columns: Vec<&str> = selection
            .periods
            .iter()
            .chain(selection.comparative)
            .map(String::as_str)
            .collect();
        if !columns.contains(&period) {
            return Ok(Err(not_reported_in(format!(
                "certificate {} reports {}, not period `{period}`",
                fa_journal::evidence::hex(certificate),
                columns.join(", ")
            ))));
        }
        Ok(Ok(source))
    }

    /// Admit `capability` for statement issuance (`IssuanceControl::Issue`)
    /// before observing control dates, ticks, or period state (doctrine 8).
    pub fn admit_statement_issuance(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        self.query(cx, |db, book| {
            Ok(fa_journal::issuance::admit(db, book, capability)?)
        })
    }

    /// Plan the issuance of the retained statement certificate `certificate`
    /// for `period` to `issued_to` (plan §12.5, Appendix B `IssueStatements`,
    /// bead fa-wrrw): the period's next ordinal and a once-sealed
    /// description. Nothing is written; an approver who is not the planner
    /// approves the plan's proposal digest, and [`Self::issue_statements`]
    /// commits the same plan.
    #[allow(clippy::too_many_arguments)]
    pub async fn plan_statement_issuance(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        certificate: &[u8; 32],
        period: Option<&str>,
        issued_to: fa_journal::IssuedTo,
        document: Option<fa_model::Oid>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::IssuancePlan> {
        let issuance = match self
            .statement_issuance(cx, capability, certificate, period, issued_to, document)
            .await?
        {
            Ok(issuance) => issuance,
            Err(r) => return Ok(Err(r)),
        };
        let description = self.seal_text(
            cx,
            &format!(
                "issue {} for {} to {}",
                issuance.definition_name,
                issuance.period,
                issued_to.name()
            ),
        )?;
        self.query(cx, |db, book| {
            Ok(fa_journal::plan_issuance(
                db,
                book,
                capability,
                issuance,
                effective_date,
                idempotency_key,
                description,
            )?)
        })
    }

    /// Commit `plan` under `capability` and `approvals` (plan §12.5, bead
    /// fa-wrrw). The plan's issuance is derived again from its certificate
    /// first, so a plan that names a certificate, coordinate or definition
    /// the certificate does not hold is refused before the kernel sees it.
    pub async fn issue_statements(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        plan: fa_journal::IssuancePlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<fa_journal::StatementsIssued> {
        let planned = &plan.issuance;
        let mut derived = match self
            .statement_issuance(
                cx,
                capability,
                &planned.certificate,
                Some(&planned.period),
                planned.issued_to,
                planned.document,
            )
            .await?
        {
            Ok(issuance) => issuance,
            Err(r) => return Ok(Err(r)),
        };
        derived.ordinal = planned.ordinal;
        if &derived != planned {
            return Ok(Err(fa_journal::issuance::not_issuable(format!(
                "the plan's issuance does not match certificate {}: it states another definition or coordinate",
                fa_journal::evidence::hex(&planned.certificate)
            ))));
        }
        Ok(fa_journal::issue_statements(
            &mut self.db,
            cx,
            &self.context,
            capability,
            plan,
            approvals,
        )
        .await?)
    }

    /// Every statement issuance of `period`, by ordinal, or of the book, by
    /// period then ordinal.
    pub fn statement_issuances(
        &self,
        cx: &PurposeContexts,
        period: Option<&str>,
    ) -> Result<Vec<fa_journal::IssuanceRecord>, BookError> {
        self.query(cx, |db, book| {
            Ok(match period {
                Some(period) => fa_journal::issuances(db, book, period)?,
                None => fa_journal::list_issuances(db, book)?,
            })
        })
    }

    fn case_request(
        &self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        effective_date: DateDay,
        description: &str,
        idempotency_key: &[u8],
    ) -> Result<fa_journal::CaseRequest, BookError> {
        Ok(fa_journal::CaseRequest {
            capability,
            effective_date,
            description: self.seal_text(cx, description)?,
            idempotency_key: idempotency_key.to_vec(),
        })
    }

    /// Open a restatement case (plan §8.3, Appendix B `OpenRestatementCase`,
    /// bead fa-75j4) over `periods`, numbered next among the book's cases.
    #[allow(clippy::too_many_arguments)]
    pub async fn open_case(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        kind: fa_journal::CaseKind,
        periods: Vec<String>,
        narrative: Option<fa_model::Oid>,
        determination: Option<fa_journal::Determination>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        // The kernel sorts and dedups the body's periods; the description
        // names them the same way, so a retry that lists them in another
        // order is the identical request (plan §4.9).
        let mut periods = periods;
        periods.sort();
        periods.dedup();
        let description = format!("open {} case over {}", kind.name(), periods.join(", "));
        let req = self.case_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        let body = fa_journal::CaseBody {
            book_id: self.context.book_id,
            ordinal: 0,
            kind,
            periods,
            narrative,
            determination,
        };
        Ok(fa_journal::open_case(&mut self.db, cx, &self.context, body, req).await?)
    }

    /// Record case `ordinal`'s determination: the day it was made and the
    /// document recording its authority (plan §8.3, bead fa-75j4).
    pub async fn determine_case(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        determination: fa_journal::Determination,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let description = format!("determine case {ordinal} on {}", determination.day.render());
        let req = self.case_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(
            fa_journal::determine_case(
                &mut self.db,
                cx,
                &self.context,
                ordinal,
                determination,
                req,
            )
            .await?,
        )
    }

    /// Rehearse case `ordinal` (Determined → Rehearsed) with `rehearsal`.
    /// Crate-private: [`crate::Book::rehearse_case`] derives the rehearsal
    /// from a diff certificate it has replayed and retained, so no caller
    /// names a scenario, fork or periods the certificate does not state.
    pub(crate) async fn rehearse_case(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        rehearsal: fa_journal::Rehearsal,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let description = format!("rehearse case {ordinal} on scenario {}", rehearsal.scenario);
        let req = self.case_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(
            fa_journal::rehearse_case(&mut self.db, cx, &self.context, ordinal, rehearsal, req)
                .await?,
        )
    }

    /// The effect manifest case `ordinal`'s approvers approve.
    pub fn case_manifest(
        &self,
        cx: &PurposeContexts,
        ordinal: u32,
    ) -> Outcome<fa_journal::CaseManifest> {
        self.query(cx, |db, context| {
            Ok(fa_journal::case_manifest(db, context, ordinal)?)
        })
    }

    /// Approve case `ordinal` (Rehearsed → Approved) citing `approvals` of
    /// its manifest ([`crate::Book::approve_case`] states the contract).
    pub async fn approve_case(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        approvals: Vec<VId>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        let description = format!("approve case {ordinal}");
        let req = self.case_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(
            fa_journal::approve_case(&mut self.db, cx, &self.context, ordinal, approvals, req)
                .await?,
        )
    }

    /// Post case `ordinal` (Approved → Posted): its manifest's entries in
    /// one batch with its Post record ([`crate::Book::post_case`] states the
    /// contract).
    pub async fn post_case(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        self.post_case_with_crash(
            cx,
            capability,
            ordinal,
            effective_date,
            idempotency_key,
            None,
        )
        .await
    }

    /// [`Self::post_case`] through the substrate's production crash-point
    /// seam, for the lab campaign that crashes the Post's one publication
    /// (fa-75j4, fa-0fl). `None` is `post_case`.
    #[doc(hidden)]
    pub async fn post_case_with_crash(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        effective_date: DateDay,
        idempotency_key: &[u8],
        crash_at: Option<fgdb::CrashPoint>,
    ) -> Outcome<fa_journal::CaseRecorded> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let description = format!("post case {ordinal}");
        let req = self.case_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::post_case_with_crash(
            &mut self.db,
            cx,
            &self.context,
            ordinal,
            req,
            crash_at,
        )
        .await?)
    }

    /// Disclose case `ordinal` (Posted → Disclosed) in `document`
    /// ([`crate::Book::disclose_case`] states the contract).
    #[allow(clippy::too_many_arguments)]
    pub async fn disclose_case(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        document: fa_model::Oid,
        comparisons: &[[u8; 32]],
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        self.disclose_case_with_equity(
            cx,
            capability,
            ordinal,
            document,
            comparisons,
            &[],
            effective_date,
            idempotency_key,
        )
        .await
    }

    /// Disclose the mandatory statement questions plus optional independently
    /// selected equity comparisons of current-period prior-period adjustments.
    /// Supplemental evidence cannot replace any mandatory statement question.
    #[allow(clippy::too_many_arguments)]
    pub async fn disclose_case_with_equity(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        document: fa_model::Oid,
        comparisons: &[[u8; 32]],
        equity: &[crate::CaseEquityDisclosureComparison],
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let (post, validated) = match self
            .validate_case_disclosure_comparisons(cx, &capability, ordinal, comparisons, equity)
            .await?
        {
            Ok(validated) => validated,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let description = format!("disclose case {ordinal}");
        let req = self.case_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::disclose_case(
            &mut self.db,
            cx,
            &self.context,
            ordinal,
            document,
            post,
            &validated,
            req,
        )
        .await?)
    }

    /// Close case `ordinal` (Disclosed → Closed).
    pub async fn close_case(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        ordinal: u32,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CaseRecorded> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let description = format!("close case {ordinal}");
        let req = self.case_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::close_case(&mut self.db, cx, &self.context, ordinal, req).await?)
    }

    /// Restatement case `ordinal` as its records state it.
    pub fn case(
        &self,
        cx: &PurposeContexts,
        ordinal: u32,
    ) -> Result<Option<fa_journal::CaseView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_case(db, context, ordinal)?)
        })
    }

    /// Every restatement case of the book, by ordinal.
    pub fn cases(&self, cx: &PurposeContexts) -> Result<Vec<fa_journal::CaseView>, BookError> {
        self.query(cx, |db, context| Ok(fa_journal::list_cases(db, context)?))
    }

    /// Total unmatched bank statement lines across all retained bank imports at
    /// the head, and the first manifest with unmatched lines (in import order).
    pub fn unmatched_bank_lines(
        &self,
        cx: &PurposeContexts,
    ) -> Result<(usize, Option<fa_model::Oid>), BookError> {
        self.query(cx, |db, context| {
            let head = db.frontier().map_err(fa_journal::KernelError::Read)?;
            Ok(fa_journal::import::bank::unmatched_bank_lines_at(
                db,
                context.book_id,
                head,
            )?)
        })
    }

    fn production_request(
        &self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        effective_date: DateDay,
        description: &str,
        idempotency_key: &[u8],
    ) -> Result<fa_journal::ProductionRequest, BookError> {
        Ok(fa_journal::ProductionRequest {
            capability,
            effective_date,
            description: self.seal_text(cx, description)?,
            idempotency_key: idempotency_key.to_vec(),
        })
    }

    /// Open the production profile of `profile.matter` (plan §13.2, bead
    /// fa-6l9): its Bates prefix and first number, journaled once per matter.
    pub async fn open_production(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        profile: fa_journal::ProductionProfile,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::ProductionOpened> {
        let description = format!("open production profile for matter {}", profile.matter);
        let req = self.production_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::open_production(&mut self.db, cx, &self.context, profile, req).await?)
    }

    /// Produce `documents` in `matter`: each document the matter has not
    /// produced receives the next Bates numbers, journaled by one Produce
    /// record; a produced document keeps its range.
    pub async fn produce(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        matter: &str,
        documents: Vec<fa_journal::ProducedDocument>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::Produced> {
        let description = format!("produce {} documents in matter {matter}", documents.len());
        let req = self.production_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::produce(&mut self.db, cx, &self.context, matter, documents, req).await?)
    }

    /// The production profile of `matter` and every range it assigned.
    pub fn production(
        &self,
        cx: &PurposeContexts,
        matter: &str,
    ) -> Result<Option<fa_journal::ProductionView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_production(db, context, matter)?)
        })
    }

    /// Every matter's production profile.
    pub fn productions(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Vec<fa_journal::ProductionView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::list_productions(db, context)?)
        })
    }

    /// Every matter's Bates range for `document` (plan §13.2: a document
    /// produced in two matters carries both ranges).
    pub fn document_bates_ranges(
        &self,
        cx: &PurposeContexts,
        document: &fa_model::Oid,
    ) -> Result<Vec<(fa_journal::ProductionProfile, fa_journal::RecordedRange)>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::document_ranges(db, context, document)?)
        })
    }

    /// Mark `document` as exhibit `label` in `matter` (plan §13.2, Appendix B
    /// `MarkExhibit`).
    pub async fn mark_exhibit(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        matter: &str,
        document: fa_model::Oid,
        label: &str,
    ) -> Outcome<fa_journal::ExhibitMarkedOutcome> {
        Ok(fa_journal::mark_exhibit(
            &mut self.db,
            cx,
            &self.context,
            &capability,
            signer(&self.principal_key),
            matter,
            document,
            label,
        )
        .await?)
    }

    fn engagement_request(
        &self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        effective_date: DateDay,
        description: &str,
        idempotency_key: &[u8],
    ) -> Result<fa_journal::EngagementRequest, BookError> {
        Ok(fa_journal::EngagementRequest {
            capability,
            effective_date,
            description: self.seal_text(cx, description)?,
            idempotency_key: idempotency_key.to_vec(),
        })
    }

    /// Open the engagement `profile.engagement` (plan §11.12, bead fa-zgn):
    /// its kind, scope periods and stated materiality parameters, journaled
    /// once per engagement id.
    pub async fn open_engagement(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        profile: fa_journal::EngagementProfile,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::EngagementOpened> {
        let description = format!("open engagement {}", profile.engagement);
        let req = self.engagement_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::open_engagement(&mut self.db, cx, &self.context, profile, req).await?)
    }

    /// Propose a draft correcting entry in `engagement`; it never posts.
    /// `description` is sealed like an entry's.
    #[allow(clippy::too_many_arguments)]
    pub async fn propose_adjustment(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        effective_date: DateDay,
        legs: Vec<fa_journal::ProposalLeg>,
        description: &str,
        record_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::AdjustmentProposed> {
        let req =
            self.engagement_request(cx, capability, record_date, description, idempotency_key)?;
        Ok(fa_journal::propose_adjustment(
            &mut self.db,
            cx,
            &self.context,
            engagement,
            effective_date,
            legs,
            req,
        )
        .await?)
    }

    /// Book or pass proposal `ordinal` of `engagement`, once.
    #[allow(clippy::too_many_arguments)]
    pub async fn decide_adjustment(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        ordinal: u32,
        decision: fa_journal::AdjustmentDecision,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::AdjustmentDecided> {
        let description = match decision {
            fa_journal::AdjustmentDecision::Book { .. } => {
                format!("book engagement {engagement} proposal {ordinal}")
            }
            fa_journal::AdjustmentDecision::Pass { .. } => {
                format!("pass engagement {engagement} proposal {ordinal}")
            }
        };
        let req = self.engagement_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::decide_adjustment(
            &mut self.db,
            cx,
            &self.context,
            engagement,
            ordinal,
            decision,
            req,
        )
        .await?)
    }

    /// File `document` in `engagement`'s workpaper index, once; after the
    /// documentation completion the filing is an addition after completion.
    pub async fn file_workpaper(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        document: fa_model::Oid,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::WorkpaperFiled> {
        let description = format!("file a workpaper in engagement {engagement}");
        let req = self.engagement_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(
            fa_journal::file_workpaper(&mut self.db, cx, &self.context, engagement, document, req)
                .await?,
        )
    }

    /// File the Lantern finding `finding` in `engagement`'s index, once;
    /// after the documentation completion the filing is an addition after
    /// completion.
    pub async fn file_finding(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        finding: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::FindingFiled> {
        let description = format!("file a finding in engagement {engagement}");
        let req = self.engagement_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(
            fa_journal::file_finding(&mut self.db, cx, &self.context, engagement, finding, req)
                .await?,
        )
    }

    /// Journal `engagement`'s documentation completion, once (AS 1215.15).
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_documentation(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        report_release: Option<DateDay>,
        completion_day: DateDay,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::DocumentationCompleted> {
        let description = format!("complete the documentation of engagement {engagement}");
        let req = self.engagement_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::complete_documentation(
            &mut self.db,
            cx,
            &self.context,
            engagement,
            report_release,
            completion_day,
            req,
        )
        .await?)
    }

    /// Journal `engagement`'s carry-forward of `prior`'s uncorrected
    /// misstatements (plan §11.12, SAB 108).
    #[allow(clippy::too_many_arguments)]
    pub async fn carry_forward(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        prior: &str,
        turned_around: Vec<u32>,
        corrected: Vec<u32>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CarriedForward> {
        self.carry_forward_qualified(
            cx,
            capability,
            engagement,
            prior,
            turned_around,
            corrected,
            Vec::new(),
            Vec::new(),
            effective_date,
            idempotency_key,
        )
        .await
    }

    /// Carry forward an engagement's complete unresolved source ancestry,
    /// optionally disposing of older items by originating engagement/ordinal.
    #[allow(clippy::too_many_arguments)]
    pub async fn carry_forward_qualified(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        engagement: &str,
        prior: &str,
        turned_around: Vec<u32>,
        corrected: Vec<u32>,
        turned_around_sources: Vec<fa_journal::CarryForwardSource>,
        corrected_sources: Vec<fa_journal::CarryForwardSource>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::CarriedForward> {
        let description =
            format!("carry engagement {prior}'s uncorrected misstatements into {engagement}");
        let req = self.engagement_request(
            cx,
            capability,
            effective_date,
            &description,
            idempotency_key,
        )?;
        Ok(fa_journal::carry_forward_qualified(
            &mut self.db,
            cx,
            &self.context,
            engagement,
            prior,
            turned_around,
            corrected,
            turned_around_sources,
            corrected_sources,
            req,
        )
        .await?)
    }

    /// The engagement `engagement` and every proposal it journaled.
    pub fn engagement(
        &self,
        cx: &PurposeContexts,
        engagement: &str,
    ) -> Result<Option<fa_journal::EngagementView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_engagement(db, context, engagement)?)
        })
    }

    /// The complete native SUD source ancestry, with its oldest engagement
    /// first, bounded and checked before monetary replay.
    pub fn uncorrected_engagement_chain(
        &self,
        cx: &PurposeContexts,
        engagement: &str,
    ) -> Result<Option<Vec<fa_journal::EngagementView>>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_uncorrected_engagement_chain(
                db, context, engagement,
            )?)
        })
    }

    /// The standing out-of-period corrections effective in `scope_periods`
    /// (plan §8.2, §11.12): `Adjusting` entries carrying
    /// `fa:prior-period-error:v1` that no reversal or replacement has
    /// superseded, at the head, in journal order.
    pub fn out_of_period_corrections(
        &self,
        cx: &PurposeContexts,
        scope_periods: &[String],
    ) -> Result<Vec<fa_journal::OutOfPeriodCorrection>, BookError> {
        self.query(cx, |db, book| {
            let seq = fa_registers::resolve_known_at(db, None)?;
            let mut corrections = Vec::new();
            for (vid, entry, _) in fa_registers::entries_at(db, book, seq)? {
                let p = &entry.proposal;
                let relates_to = match fa_journal::prior_period_error(p) {
                    Ok(Some(relates_to)) => relates_to,
                    Ok(None) => continue,
                    Err(why) => {
                        return Err(fa_journal::KernelError::Corrupt(format!(
                            "entry {:032x}: {why}",
                            vid.0
                        ))
                        .into());
                    }
                };
                // The period its date resolves to: a posting names its
                // period only when the intent declared one.
                if !scope_periods.contains(&fa_registers::entry_period(book, &entry)?) {
                    continue;
                }
                if fa_journal::superseder_at(db, vid, seq)?.is_some() {
                    continue;
                }
                corrections.push(fa_journal::OutOfPeriodCorrection {
                    entry: vid,
                    effective_date: p.effective_date,
                    relates_to,
                    legs: p
                        .legs
                        .iter()
                        .map(|leg| fa_journal::ProposalLeg {
                            side: leg.side,
                            account: leg.account_ref,
                            amount: leg.amount,
                        })
                        .collect(),
                });
            }
            Ok(corrections)
        })
    }

    /// Every engagement of the book.
    pub fn engagements(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Vec<fa_journal::EngagementView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::list_engagements(db, context)?)
        })
    }

    fn scenario_request(
        &self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        effective_date: DateDay,
        description: &str,
    ) -> Result<fa_journal::ScenarioRequest, BookError> {
        Ok(fa_journal::ScenarioRequest {
            capability,
            effective_date,
            description: self.seal_text(cx, description)?,
        })
    }

    /// Fork the scenario `name` (plan §15.2, Appendix B `ForkScenario`,
    /// fa-k07b): a counterfactual over the trunk prefix at `fork.at` (the
    /// head when absent), owned by the capability's holder.
    pub async fn open_scenario(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        fork: fa_journal::ScenarioFork,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let req = self.scenario_request(cx, capability, effective_date, description)?;
        Ok(fa_journal::open_scenario(&mut self.db, cx, &self.context, name, fork, req).await?)
    }

    /// Fork the receivership (plan §15.6, fa-k07b): a book-scope legal hold
    /// over the trunk recorded through the appointment sequence (`at`, the
    /// head when absent) on the order `authority`, then the `receivership`
    /// scenario forked there with the order as its assumption document.
    pub async fn fork_receivership(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        authority: fa_model::Oid,
        at: Option<CommitSeq>,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::ReceivershipForked> {
        let hold_description = self.seal_text(
            cx,
            &format!("{description}: legal hold on the pre-appointment trunk"),
        )?;
        let req = self.scenario_request(cx, capability, effective_date, description)?;
        Ok(fa_journal::fork_receivership(
            &mut self.db,
            cx,
            &self.context,
            authority,
            at,
            hold_description,
            req,
        )
        .await?)
    }

    /// Admit `capability` to change the REA schema before the change reads
    /// anything (doctrine 8).
    pub fn admit_rea_change(
        &self,
        cx: &PurposeContexts,
        principal_ref: VId,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        self.query(cx, |db, context| {
            Ok(fa_journal::rea::admit_rea_change(
                db,
                context,
                principal_ref,
                capability,
            )?)
        })
    }

    /// Admit `capability` to run an intent in a scenario, before the scenario
    /// is read or materialized (doctrine 8).
    pub fn admit_scenario_plan(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        self.query(cx, |db, context| {
            Ok(fa_journal::scenario::admit_scenario_plan(
                db, context, capability,
            )?)
        })
    }

    /// Admit `intent` into the scenario `name` before anything is rehearsed
    /// for it: every check of the Plan record but the write. `Some` is the
    /// recorded outcome of an identical retry.
    pub fn admit_scenario_intent(
        &self,
        cx: &PurposeContexts,
        name: &str,
        intent: &fa_journal::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<Option<fa_journal::ScenarioRecorded>> {
        self.query(cx, |db, context| {
            Ok(fa_journal::scenario::admit_scenario_intent(
                db, context, name, intent, capability,
            )?)
        })
    }

    pub(crate) fn admit_scenario_candidates(
        &self,
        cx: &PurposeContexts,
        name: &str,
        intents: &[fa_journal::PostIntent],
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        self.query(cx, |db, context| {
            Ok(fa_journal::scenario::admit_scenario_candidates(
                db, context, name, intents, capability,
            )?)
        })
    }

    /// Admit all members before scenario observation; an identical complete
    /// retry returns its original atomic control.
    pub fn admit_scenario_batch(
        &self,
        cx: &PurposeContexts,
        name: &str,
        batch: &fa_journal::PostBatch,
        capability: &fa_journal::Capability,
    ) -> Outcome<Option<fa_journal::ScenarioRecorded>> {
        self.query(cx, |db, context| {
            Ok(fa_journal::scenario::admit_scenario_batch(
                db, context, name, batch, capability,
            )?)
        })
    }

    pub(crate) async fn record_scenario_batch(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        batch: fa_journal::PostBatch,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let date = batch.members()[0].proposal().effective_date;
        let description = format!("plan atomic batch into scenario {name}");
        let req = self.scenario_request(cx, capability, date, &description)?;
        Ok(fa_journal::scenario::plan_batch_into_scenario(
            &mut self.db,
            cx,
            &self.context,
            name,
            batch,
            req,
        )
        .await?)
    }

    /// Journal `intent` into the open scenario `name`. The kernel checks its
    /// authority and shape but cannot rehearse it, so this stays inside the
    /// crate: an unrehearsed intent the
    /// replay refuses would break every later materialization of the
    /// scenario. [`crate::Book::run_in_scenario`] rehearses, then records.
    pub(crate) async fn record_scenario_intent(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        intent: fa_journal::PostIntent,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let date = intent.proposal().effective_date;
        let description = format!("plan into scenario {name}");
        let req = self.scenario_request(cx, capability, date, &description)?;
        Ok(
            fa_journal::plan_into_scenario(&mut self.db, cx, &self.context, name, intent, req)
                .await?,
        )
    }

    /// Close the open scenario `name`; nothing is deleted.
    pub async fn discard_scenario(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::ScenarioRecorded> {
        let req = self.scenario_request(cx, capability, effective_date, description)?;
        Ok(fa_journal::discard_scenario(&mut self.db, cx, &self.context, name, req).await?)
    }

    /// The scenario `name` as its records state it, under current whole-book Read authority.
    pub fn scenario(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        name: &str,
    ) -> Outcome<Option<fa_journal::ScenarioView>> {
        if let Err(refusal) = self.admit_whole_book_read(cx, capability)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(self.scenario_internal(cx, name)?))
    }

    /// Read a single scenario after the calling workflow has admitted its authority.
    pub(crate) fn scenario_internal(
        &self,
        cx: &PurposeContexts,
        name: &str,
    ) -> Result<Option<fa_journal::ScenarioView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_scenario(db, context, name)?)
        })
    }

    /// Every scenario of the book, under current whole-book Read authority.
    pub fn scenarios(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<fa_journal::ScenarioView>> {
        if let Err(refusal) = self.admit_whole_book_read(cx, capability)? {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, context| {
            Ok(Ok(fa_journal::list_scenarios(db, context)?))
        })
    }

    pub async fn post(&mut self, cx: &PurposeContexts, req: PostRequest) -> Outcome<Posted> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(
            fa_journal::post_carrying(&mut self.db, cx, &self.context, req, &mut self.carried)
                .await?,
        )
    }

    /// Post a correction: the exact Reversal of a target and its corrected
    /// Replacement, both or neither, at one commit sequence (plan §8.2,
    /// FA-INV-08.replacement-paired).
    pub async fn post_replacement_pair(
        &mut self,
        cx: &PurposeContexts,
        reversal: PostRequest,
        replacement: PostRequest,
    ) -> Outcome<(Posted, Posted)> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::post_replacement_pair(
            &mut self.db,
            cx,
            &self.context,
            reversal,
            replacement,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Rehearse both correction members under one native transaction, then abort.
    /// Daily quotas need retained creation history already loaded; use
    /// `plan_replacement_with_history` after opening a checkpointed book.
    pub fn plan_replacement(
        &mut self,
        cx: &PurposeContexts,
        reversal: fa_intents::PostIntent,
        replacement: fa_intents::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::ReplacementPlan> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::plan_replacement(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            reversal,
            replacement,
            Some(&mut self.carried),
        )?)
    }

    /// Rehearse the pair after admitted hydration of any daily-quota history.
    /// Both members consume only staged budget, discarded with the rehearsal.
    pub async fn plan_replacement_with_history(
        &mut self,
        cx: &PurposeContexts,
        reversal: fa_intents::PostIntent,
        replacement: fa_intents::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::ReplacementPlan> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::plan_replacement_with_history(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            reversal,
            replacement,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Reproduce and atomically publish a joint correction plan under current authority.
    pub async fn commit_replacement_plan(
        &mut self,
        cx: &PurposeContexts,
        plan: fa_intents::ReplacementPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<(Posted, Posted)> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::commit_replacement_plan(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            plan,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Read the witnessed availability for a balancing approval review. The
    /// result is a sealed-input candidate, never an executable posting plan.
    pub fn review_balancing(
        &mut self,
        cx: &PurposeContexts,
        proposal: fa_model::EntryPayload,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_model::EntryPayload> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::limit::review_balancing(
            &mut self.db,
            cx,
            &self.context,
            proposal,
            capability.clone(),
        )?)
    }

    /// Run the real posting preparation under the caller's transaction
    /// context, then abort it. No runtime or authority is created here.
    pub fn plan(
        &mut self,
        cx: &PurposeContexts,
        intent: fa_intents::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::PostPlan> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::plan_post(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            intent,
            Some(&mut self.carried),
        )?)
    }

    /// Rehearse an intent after loading any retained creation history required
    /// by its daily quota. Admission precedes history loading; no Entry or
    /// usage cell is published by planning.
    pub async fn plan_with_history(
        &mut self,
        cx: &PurposeContexts,
        intent: fa_intents::PostIntent,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::PostPlan> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::plan_post_with_history(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            intent,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Revalidate and atomically publish a portable plan with its retained
    /// graph certificate. Authority is supplied by this caller, never taken
    /// from the artifact, and all I/O retains the caller's purpose contexts.
    pub async fn commit_plan(
        &mut self,
        cx: &PurposeContexts,
        plan: fa_intents::PostPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<Posted> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::commit_plan(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            plan,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Rehearse all batch members in one carried transaction, then abort.
    /// Later members observe earlier staged effects. Daily quota history
    /// must already be available; use `plan_batch_with_history` after open.
    pub fn plan_batch(
        &mut self,
        cx: &PurposeContexts,
        batch: fa_intents::PostBatch,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::BatchPlan> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::plan_batch(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            batch,
            Some(&mut self.carried),
        )?)
    }

    /// Admit and hydrate daily-quota history before a zero-write batch rehearsal.
    pub async fn plan_batch_with_history(
        &mut self,
        cx: &PurposeContexts,
        batch: fa_intents::PostBatch,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_intents::BatchPlan> {
        cx.txn().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::plan_batch_with_history(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            batch,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Authenticate and re-admit an exact batch plan under current authority.
    /// All entries, the outcome and the retaining certificate publish together.
    pub async fn commit_batch_plan(
        &mut self,
        cx: &PurposeContexts,
        plan: fa_intents::BatchPlan,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::BatchPosted> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::commit_batch_plan(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            plan,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Commit an atomic batch (plan §5.8) under the caller's capability:
    /// every member through the posting pipeline in one transaction, with
    /// the batch's IntentOutcome; an identical retry returns that outcome.
    pub async fn post_batch(
        &mut self,
        cx: &PurposeContexts,
        batch: fa_intents::PostBatch,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::BatchPosted> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::post_batch_carrying(
            &mut self.db,
            cx,
            &self.context,
            capability.clone(),
            batch,
            &mut self.carried,
        )
        .await?)
    }

    pub async fn post_balancing(
        &mut self,
        cx: &PurposeContexts,
        req: PostRequest,
        leg: u16,
    ) -> Outcome<fa_journal::Balanced> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::post_balancing(
            &mut self.db,
            cx,
            &self.context,
            req,
            leg,
            Some(&mut self.carried),
        )
        .await?)
    }

    /// Holds due at the latest committed tick, still reserved until a
    /// resolution commits (plan §5.4).
    pub fn due_holds(&self, cx: &PurposeContexts) -> Result<Vec<fa_journal::DueHold>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::due_holds(db, None)?))
    }

    /// Live scheduled reversals and their `Due`, `Waiting`, or `Blocked`
    /// status under the latest committed tick (plan §7.6).
    pub fn due_reversals(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Vec<fa_journal::DueReversal>, BookError> {
        self.query(cx, |db, book| Ok(fa_journal::due_reversals(db, book)?))
    }

    /// The book's latest committed TimeEvidence tick, if any (plan §7.1a).
    pub fn latest_tick(&self, cx: &PurposeContexts) -> Result<Option<fa_journal::Tick>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::latest_tick(db)?))
    }

    /// The latest corroborated TimeEvidence tick known at recorded frontier
    /// `at` (fa-psz): its `TimeControl` entry carries `monotonic_ok`.
    pub fn corroborated_tick_at(
        &self,
        cx: &PurposeContexts,
        at: CommitSeq,
    ) -> Result<Option<fa_journal::Tick>, BookError> {
        self.query(cx, |db, _| {
            Ok(fa_journal::sweep::latest_corroborated_tick(db, Some(at))?)
        })
    }

    /// Journal the caller's daemon-clock observation as TimeEvidence.
    /// The capability's holder is the principal; the kernel enforces the
    /// `witness` authority and monotonicity law. This adapter reads no clock.
    /// Repeating the same observation returns its recorded outcome.
    pub async fn record_tick(
        &mut self,
        cx: &PurposeContexts,
        observed_utc_ns: u64,
        monotonic_ok: bool,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::Ticked> {
        let description = self.seal_text(
            cx,
            &format!(
                "time evidence: the daemon clock observed {observed_utc_ns} ns (monotonic_ok {monotonic_ok})"
            ),
        )?;
        let req = fa_journal::TickRequest {
            observed_utc_ns,
            source: fa_journal::sweep::SOURCE_DAEMON_CLOCK,
            monotonic_ok,
            principal_ref: capability.holder(),
            capability: capability.clone(),
            idempotency_key: format!("tick:{observed_utc_ns}").into_bytes(),
            description,
        };
        Ok(fa_journal::record_tick(&mut self.db, cx, &self.context, req).await?)
    }

    /// Expire at most `max_batch` due holds in one transaction as the
    /// capability's System principal (plan §5.4). `Ok(Ok(None))` means no
    /// tick or nothing due. A sealing failure aborts the transaction.
    pub async fn sweep_expiry(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<Option<fa_journal::SweepBatch>> {
        self.sweep_expiry_with_crash(cx, capability, max_batch, None)
            .await
    }

    /// [`Self::sweep_expiry`] through the substrate's commit crash-point
    /// seam, for the lab campaign that crashes an expiry batch's
    /// publication and reopens the book (fa-0fl). `None` is `sweep_expiry`.
    #[doc(hidden)]
    pub async fn sweep_expiry_with_crash(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
        crash_at: Option<fgdb::CrashPoint>,
    ) -> Outcome<Option<fa_journal::SweepBatch>> {
        self.sweep_expiry_observed(cx, capability, max_batch, crash_at)
            .await
            .map(|outcome| outcome.map(|(batch, _)| batch))
    }

    /// Expire through the ordinary admitted transaction and retain its actual
    /// discovery/validation work. These counts exclude index maintenance,
    /// reversal discovery and recurring-post discovery.
    pub async fn sweep_expiry_with_witness(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<(Option<fa_journal::SweepBatch>, fa_journal::SweepReadWitness)> {
        self.sweep_expiry_observed(cx, capability, max_batch, None)
            .await
    }

    async fn sweep_expiry_observed(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
        crash_at: Option<fgdb::CrashPoint>,
    ) -> Outcome<(Option<fa_journal::SweepBatch>, fa_journal::SweepReadWitness)> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let req = sweep_request(capability, max_batch);
        let book = &self.context;
        let entropy = &self.entropy;
        let mut describe = |text: &str| seal(cx, entropy, &book.seal_key, text);
        Ok(fa_journal::sweep::sweep_batch_with_crash_and_witness(
            &mut self.db,
            cx,
            book,
            &req,
            &mut describe,
            crash_at,
        )
        .await?)
    }

    /// Examine at most `max_batch` reached schedules in one transaction,
    /// minting admissible reversals and reporting blocked ones (plan §7.6).
    /// The kernel requires the System capability; `Ok(Ok(None))` means
    /// nothing reached. A sealing failure aborts the transaction.
    pub async fn sweep_reversals(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<Option<fa_journal::ReversalBatch>> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let req = sweep_request(capability, max_batch);
        let book = &self.context;
        let entropy = &self.entropy;
        let mut describe = |text: &str| seal(cx, entropy, &book.seal_key, text);
        Ok(fa_journal::sweep_reversals_batch(&mut self.db, cx, book, &req, &mut describe).await?)
    }

    /// Execute a bounded batch of approved fixed monthly occurrences under
    /// the latest corroborated journal tick and current creator authority.
    pub async fn sweep_recurring(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<Option<fa_journal::recurring::RecurringBatch>> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let req = sweep_request(capability, max_batch);
        Ok(
            fa_journal::recurring::sweep_recurring_batch(&mut self.db, cx, &self.context, &req)
                .await?,
        )
    }

    /// Execute the same admitted sweep while carrying a verified recurring
    /// prefix. Process state cannot authorize an occurrence or advance a
    /// schedule; every occurrence still uses the ordinary posting pipeline.
    pub async fn sweep_recurring_with_history(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
        history: &mut Option<crate::RecurringHistory>,
    ) -> Outcome<Option<fa_journal::recurring::RecurringBatch>> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let req = sweep_request(capability, max_batch);
        Ok(fa_journal::recurring::sweep_recurring_batch_with_history(
            &mut self.db,
            cx,
            &self.context,
            &req,
            history,
        )
        .await?)
    }

    pub(crate) fn preflight_indexed_sweep(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<bool> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        let req = sweep_request(capability, max_batch);
        Ok(fa_journal::sweep::preflight_indexed_sweep(
            &self.db,
            cx,
            &self.context,
            &req,
        )?)
    }

    /// Sweep expiry, scheduled-reversal, and recurring batches under the
    /// latest tick. Each transaction is bounded by `max_batch`. Executor
    /// expiry after a commit returns completed batches and the stop reason.
    pub async fn sweep(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        max_batch: usize,
    ) -> Outcome<fa_journal::Swept> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let req = sweep_request(capability, max_batch);
        let book = &self.context;
        let entropy = &self.entropy;
        let mut describe = |text: &str| seal(cx, entropy, &book.seal_key, text);
        Ok(fa_journal::sweep(&mut self.db, cx, book, &req, &mut describe).await?)
    }

    /// Advance the disposable paged sweep index over the committed delta stream
    /// to the current head (plan §5.4, §7.6, FA-CFG-02).
    pub async fn advance_sweep_index(
        &mut self,
        cx: &PurposeContexts,
    ) -> Result<fa_journal::SweepIndexState, BookError> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::advance_sweep_index(&mut self.db, cx, &self.context).await?)
    }

    /// Advance the same disposable index, retaining reconstruction provenance.
    pub async fn advance_sweep_index_report(
        &mut self,
        cx: &PurposeContexts,
    ) -> Result<fa_journal::sweep::SweepIndexAdvance, BookError> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::sweep::advance_sweep_index_report(&mut self.db, cx, &self.context).await?)
    }

    /// Rebuild the disposable paged sweep index from the authoritative journal
    /// at the current head (plan §5.4, §7.6, FA-CFG-02).
    pub async fn rebuild_sweep_index(
        &mut self,
        cx: &PurposeContexts,
    ) -> Result<fa_journal::SweepIndexState, BookError> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::rebuild_sweep_index(&mut self.db, cx, &self.context).await?)
    }

    /// Refold the disposable paged sweep index from the authoritative journal
    /// and report any drift without mutating the book (plan §5.4, §7.6).
    pub fn verify_sweep_index(
        &self,
        cx: &PurposeContexts,
    ) -> Result<fa_journal::SweepIndexVerification, BookError> {
        self.query(cx, |db, book| Ok(fa_journal::verify_sweep_index(db, book)?))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_migration_proposal(
        &self,
        principal: VId,
        body: &fa_journal::RunBody,
        citations: Vec<fa_model::EvidenceRef>,
        idempotency_key: &[u8],
        description: Erasable<String>,
    ) -> Result<fa_model::EntryPayload, BookError> {
        Ok(fa_journal::migration::open_proposal(
            &self.context,
            principal,
            body,
            citations,
            idempotency_key,
            description,
        )?)
    }

    pub async fn open_migration_run(
        &mut self,
        cx: &PurposeContexts,
        body: &fa_journal::RunBody,
        req: fa_journal::RunControlRequest,
    ) -> Outcome<fa_journal::RunControlled> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::open_run(&mut self.db, cx, &self.context, body, req).await?)
    }

    /// Prepare the immutable source-population control for an existing run.
    pub fn migration_source_proposal(
        &self,
        principal: VId,
        run: &fa_journal::Run,
        manifest: &fa_model::migration_source::SourceManifest,
        description: Erasable<String>,
    ) -> Result<fa_model::EntryPayload, BookError> {
        Ok(fa_journal::migration::source_binding_proposal(
            &self.context,
            principal,
            run,
            manifest,
            description,
        )?)
    }

    /// Bind every expected source proposal before any chunk can be staged.
    /// The kernel authenticates the package bytes against their retained
    /// Document and checks the complete declared population in one publication.
    pub async fn bind_migration_source(
        &mut self,
        cx: &PurposeContexts,
        manifest: &fa_model::migration_source::SourceManifest,
        package_bytes: &[u8],
        req: fa_journal::RunControlRequest,
    ) -> Outcome<fa_journal::RunControlled> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::migration::bind_source(
            &mut self.db,
            cx,
            &self.context,
            manifest,
            package_bytes,
            req,
        )
        .await?)
    }

    /// The immutable source population at the selected recorded frontier.
    pub fn migration_source_manifest(
        &self,
        cx: &PurposeContexts,
        run: VId,
        known_at: Option<CommitSeq>,
    ) -> Result<Option<fa_model::migration_source::SourceManifest>, BookError> {
        self.query(cx, |db, book| {
            let at = fa_registers::resolve_known_at(db, known_at)?;
            Ok(fa_journal::migration::read_source_manifest_at(
                db,
                book.book_id,
                run,
                at,
            )?)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn plan_migration_transition(
        &self,
        cx: &PurposeContexts,
        run: VId,
        control_kind: u8,
        principal: VId,
        idempotency_key: &[u8],
        description: Erasable<String>,
    ) -> Outcome<fa_model::EntryPayload> {
        self.query(cx, |db, book| {
            Ok(fa_journal::plan_run_transition(
                db,
                book,
                run,
                control_kind,
                principal,
                idempotency_key,
                description,
            )?)
        })
    }

    pub async fn transition_migration_run(
        &mut self,
        cx: &PurposeContexts,
        req: fa_journal::RunControlRequest,
    ) -> Outcome<fa_journal::RunControlled> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::transition_run(&mut self.db, cx, &self.context, req).await?)
    }

    pub fn migration_run(
        &self,
        cx: &PurposeContexts,
        run: VId,
        known_at: Option<CommitSeq>,
    ) -> Result<Option<fa_journal::Run>, BookError> {
        self.query(cx, |db, _| {
            Ok(fa_journal::migration::read_run(db, run, known_at)?)
        })
    }

    pub fn migration_tie_out(
        &self,
        cx: &PurposeContexts,
        run: &fa_journal::Run,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_journal::TieOut, BookError> {
        self.query(cx, |db, book| {
            let seq = fa_registers::resolve_known_at(db, known_at)?;
            Ok(fa_journal::migration::tie_out(db, book, run, seq)?)
        })
    }

    pub(crate) fn admit_whole_book_read(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
    ) -> Outcome<()> {
        let principal = capability.holder();
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::admit_reads(db, book, principal, capability)?.map(|_| ()))
        })
    }

    /// Replay the accounting prefix into a caller-created, empty database
    /// under current whole-book Read authority on the source.
    /// Execution stays on the caller's runtime and context. The scratch
    /// book shares the source's immutable blob store, so its external
    /// documents remain readable while that store is available. Its sealed
    /// fields retain the source book's key; target database keys encrypt
    /// only the new substrate storage. `keys` are the keys `target` was
    /// opened with: the scratch book signs its own checkpoints with their
    /// checkpoint key, never with the source's unless the caller passes the
    /// source's keys, since a checkpoint over a scenario prefix is not the
    /// book's.
    pub async fn replay_into<W: Vfs + Clone>(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        target: Database<W>,
        keys: &BookKeys,
        prefix: Option<CommitSeq>,
        entropy: Entropy,
    ) -> Outcome<(AsyncBook<W, B>, fa_journal::SeqMap)> {
        if let Err(refusal) = self.admit_whole_book_read(cx, capability)? {
            return Ok(Err(refusal));
        }
        self.replay_into_with_mode(
            cx,
            target,
            keys,
            prefix,
            entropy,
            ScratchReplayMode::ProtectedCoordinates,
        )
        .await
    }

    pub(crate) async fn replay_into_with_mode<W: Vfs + Clone>(
        &mut self,
        cx: &PurposeContexts,
        mut target: Database<W>,
        keys: &BookKeys,
        prefix: Option<CommitSeq>,
        entropy: Entropy,
        mode: ScratchReplayMode,
    ) -> Outcome<(AsyncBook<W, B>, fa_journal::SeqMap)> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let replayed = match mode {
            ScratchReplayMode::ProtectedCoordinates => {
                fa_journal::scratch::replay_into(
                    &mut self.db,
                    &mut target,
                    cx,
                    &self.context,
                    prefix,
                )
                .await?
            }
        };
        let map = match replayed {
            Ok(map) => map,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((
            AsyncBook {
                db: target,
                blobs: self.blobs.clone(),
                context: self.context.clone(),
                entropy,
                signer: keys.checkpoint_signing_key(),
                carried: fa_journal::CarriedHistory::default(),
                functional_history: fa_journal::entry_history::EntryHistoryMemo::default(),
                accumulator_memo: fa_notary::CarriedAccumulator::default(),
                report_history: std::sync::Mutex::default(),
                open_item_history: std::sync::Mutex::default(),
                principal_key: None,
            },
            map,
        )))
    }

    /// Materialize an existing draft into an owned, empty memory database.
    /// The native factory admits current source reads, preserves publication
    /// coordinates and rehearses all retained plans in one scratch batch.
    /// Its private admission token cannot authorize a write to this book.
    pub(crate) async fn rehearse_draft_into(
        &mut self,
        cx: &PurposeContexts,
        target: Database<fgdb::MemVfs>,
        keys: &BookKeys,
        reviewer: &fa_journal::Capability,
        request: fa_journal::DraftRehearsalRequest,
        entropy: Entropy,
    ) -> Outcome<(AsyncBook<fgdb::MemVfs, B>, fa_journal::DraftRehearsal)> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let (target, rehearsal) = match fa_journal::rehearse_draft_into(
            &mut self.db,
            target,
            cx,
            &self.context,
            reviewer,
            request,
        )
        .await?
        {
            Ok(rehearsed) => rehearsed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((
            AsyncBook {
                db: target,
                blobs: self.blobs.clone(),
                context: self.context.clone(),
                entropy,
                signer: keys.checkpoint_signing_key(),
                carried: fa_journal::CarriedHistory::default(),
                functional_history: fa_journal::entry_history::EntryHistoryMemo::default(),
                accumulator_memo: fa_notary::CarriedAccumulator::default(),
                report_history: std::sync::Mutex::default(),
                open_item_history: std::sync::Mutex::default(),
                principal_key: None,
            },
            rehearsal,
        )))
    }

    /// Apply the close graph's ordered monetary effects in one owned target. The
    /// current reviewer is admitted on this original source, never on its
    /// historical scratch copy. Each planner still passes native admission.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn rehearse_close_effects_into(
        &mut self,
        cx: &PurposeContexts,
        target: Database<fgdb::MemVfs>,
        keys: &BookKeys,
        reviewer: &fa_journal::Capability,
        request: fa_journal::draft::DraftSequenceRehearsalRequest,
        entropy: Entropy,
        recurring: Option<fa_journal::draft::ReviewedRecurringTask<'_>>,
    ) -> Outcome<(
        AsyncBook<fgdb::MemVfs, B>,
        fa_journal::draft::CloseEffectsRehearsal,
    )> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let (target, rehearsal) = match fa_journal::draft::rehearse_close_effects_into(
            &mut self.db,
            target,
            cx,
            &self.context,
            reviewer,
            request,
            recurring,
        )
        .await?
        {
            Ok(rehearsed) => rehearsed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((
            AsyncBook {
                db: target,
                blobs: self.blobs.clone(),
                context: self.context.clone(),
                entropy,
                signer: keys.checkpoint_signing_key(),
                carried: fa_journal::CarriedHistory::default(),
                functional_history: fa_journal::entry_history::EntryHistoryMemo::default(),
                accumulator_memo: fa_notary::CarriedAccumulator::default(),
                report_history: std::sync::Mutex::default(),
                open_item_history: std::sync::Mutex::default(),
                principal_key: None,
            },
            rehearsal,
        )))
    }

    /// Materialize a scenario into an owned, empty memory database (plan
    /// §15.2): the native factory replays this book at `fork_at` and posts
    /// `requests` in order, rehearsing a case-bound class under its private
    /// scratch admission, which cannot authorize a write to this book.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn materialize_scenario_into(
        &mut self,
        cx: &PurposeContexts,
        target: Database<fgdb::MemVfs>,
        keys: &BookKeys,
        fork_at: CommitSeq,
        coordinates: fa_journal::scenario::Coordinates,
        requests: Vec<fa_journal::PostRequest>,
        entropy: Entropy,
    ) -> Result<
        Result<
            (AsyncBook<fgdb::MemVfs, B>, fa_journal::SeqMap, Vec<VId>),
            fa_journal::scenario::MaterializeRefusal,
        >,
        BookError,
    > {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let (target, map, entries) = match fa_journal::scenario::materialize_into(
            &mut self.db,
            target,
            cx,
            &self.context,
            fork_at,
            coordinates,
            requests,
        )
        .await?
        {
            Ok(materialized) => materialized,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((
            AsyncBook {
                db: target,
                blobs: self.blobs.clone(),
                context: self.context.clone(),
                entropy,
                signer: keys.checkpoint_signing_key(),
                carried: fa_journal::CarriedHistory::default(),
                functional_history: fa_journal::entry_history::EntryHistoryMemo::default(),
                accumulator_memo: fa_notary::CarriedAccumulator::default(),
                report_history: std::sync::Mutex::default(),
                open_item_history: std::sync::Mutex::default(),
                principal_key: None,
            },
            map,
            entries,
        )))
    }

    /// Independently verify a replay's mapped accounting history.
    pub fn verify_replay<W: Vfs + Clone, C: Vfs + Clone>(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        scratch: &AsyncBook<W, C>,
        map: &fa_journal::SeqMap,
    ) -> Outcome<fa_registers::replay::ReplayVerification> {
        if let Err(refusal) = self.admit_whole_book_read(cx, capability)? {
            return Ok(Err(refusal));
        }
        if scratch.context.book_id != self.context.book_id {
            return Ok(Err(fa_journal::policy::refusal(
                &fa_policy::Denial::OutOfScope {
                    caveat: "books",
                    value: "a replay of a different logical book".into(),
                },
            )));
        }
        self.query(cx, |source, book| {
            Ok(fa_registers::replay::verify_replay(
                source,
                &scratch.db,
                book,
                map,
            )?)
        })
    }

    /// Keep the session intake path bound to this book's private blob store.
    /// Sibling facade modules must not accept a caller-selected store or fall
    /// back to the legacy owner-only intake when an upload exceeds inline size.
    pub(crate) async fn upload_in_configured_store(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        request: fa_journal::UploadRequest,
    ) -> Outcome<fa_journal::DocumentAdded> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::upload::upload_document_in_store(
            &mut self.db,
            cx,
            &self.context,
            capability,
            &self.blobs,
            request,
        )
        .await?)
    }

    pub async fn add_document(
        &mut self,
        cx: &PurposeContexts,
        doc: &fa_journal::Document,
    ) -> Outcome<fa_journal::DocumentAdded> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let inline_bound = fa_journal::evidence::inline_document_bound(
            &fa_registry::evidence_policy::EvidencePolicy::embedded()?,
        );
        Ok(
            if u64::try_from(doc.bytes.len()).unwrap_or(u64::MAX) > inline_bound {
                fa_journal::add_document_external(&mut self.db, cx, &self.context, &self.blobs, doc)
                    .await?
            } else {
                fa_journal::add_document(&mut self.db, cx, &self.context, doc).await?
            },
        )
    }

    /// Import a mixed-size evidence batch through this book's configured
    /// private blob store. All document records, custody receipts and the run
    /// entry publish together, after external bytes are durable. Callers do
    /// not select a store or gain authority by choosing larger documents.
    /// An exact retry returns the original receipt; failed or cancelled
    /// imports can leave unreferenced blobs, never a partial recorded run.
    #[allow(clippy::too_many_arguments)]
    pub async fn import_run(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        source: fa_model::IntakeSource,
        idempotency_key: &[u8],
        effective_date: DateDay,
        description: &str,
        documents: Vec<fa_journal::Document>,
    ) -> Outcome<fa_journal::ImportRecorded> {
        let req = fa_journal::ImportRequest {
            principal: capability.holder(),
            source,
            idempotency_key: idempotency_key.to_vec(),
            effective_date,
            description: self.seal_text(cx, description)?,
            documents,
        };
        Ok(fa_journal::import::import_run_in_store(
            &mut self.db,
            cx,
            &self.context,
            capability,
            &self.blobs,
            req,
        )
        .await?)
    }

    pub fn read_run(
        &self,
        cx: &PurposeContexts,
        run: VId,
    ) -> Result<Option<fa_journal::RunReceipt>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::import::read_run(db, run)?))
    }

    pub async fn transfer_custody(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        to: VId,
    ) -> Outcome<fa_journal::CustodyMoved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::transfer_custody(
            &mut self.db,
            cx,
            &self.context,
            capability,
            *document,
            capability.holder(),
            to,
        )
        .await?)
    }

    pub fn custody_chain(
        &self,
        cx: &PurposeContexts,
        document: &fa_model::Oid,
    ) -> Result<Vec<(fa_journal::CustodyEvent, CommitSeq)>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::custody_chain(db, document)?))
    }

    /// Place a legal hold under the caller's commit context and authority.
    #[allow(clippy::too_many_arguments)]
    pub async fn place_legal_hold(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        reach: fa_journal::HoldReach,
        authority: &fa_model::Oid,
        idempotency_key: &[u8],
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::LegalHoldPlaced> {
        let description = self.seal_text(cx, description)?;
        let request = fa_journal::LegalHoldRequest {
            principal: capability.holder(),
            reach,
            authority: *authority,
            effective_date,
            idempotency_key: idempotency_key.to_vec(),
            description,
        };
        Ok(
            fa_journal::place_legal_hold(&mut self.db, cx, &self.context, capability, request)
                .await?,
        )
    }

    /// Plan a release without committing; approvals bind the returned plan.
    pub fn plan_legal_hold_release(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        hold: VId,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::ReleasePlan> {
        let description = self.seal_text(cx, &format!("release of legal hold {:032x}", hold.0))?;
        self.query(cx, |db, book| {
            Ok(fa_journal::plan_release(
                db,
                book,
                capability,
                hold,
                principal,
                effective_date,
                idempotency_key,
                description,
            )?)
        })
    }

    /// Compute the approval digest without observing storage.
    pub fn legal_hold_release_digest(
        &self,
        plan: &fa_journal::ReleasePlan,
    ) -> Result<[u8; 32], BookError> {
        Ok(plan.proposal_digest(&self.context)?)
    }

    /// Commit exactly the approved release under the caller's context.
    pub async fn release_legal_hold(
        &mut self,
        cx: &PurposeContexts,
        plan: &fa_journal::ReleasePlan,
        capability: &fa_journal::Capability,
        approvals: &[fa_model::ApprovalRef],
    ) -> Outcome<fa_journal::LegalHoldReleased> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::release_legal_hold(
            &mut self.db,
            cx,
            &self.context,
            capability,
            plan,
            approvals,
        )
        .await?)
    }

    pub fn legal_hold(
        &self,
        cx: &PurposeContexts,
        hold: VId,
    ) -> Result<Option<fa_journal::LegalHold>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::read_legal_hold(db, book.book_id, hold)?)
        })
    }

    pub fn legal_holds_on(
        &self,
        cx: &PurposeContexts,
        subject: VId,
    ) -> Result<Vec<VId>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::active_legal_holds(db, book.book_id, subject)?)
        })
    }

    /// Build the sealed `PolicyControl` proposal that activates `policy`
    /// without committing; two independent Human approvers bind its
    /// `proposal_digest()` before [`AsyncBook::activate_retention_policy`].
    pub fn prepare_retention_activation(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        policy: &fa_journal::RetentionPolicy,
        idempotency_key: &[u8],
        description: &str,
    ) -> Result<fa_model::EntryPayload, BookError> {
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::retention_activation_proposal(
            &self.context,
            principal,
            policy,
            idempotency_key,
            description,
        )?)
    }

    /// Activate a [`fa_journal::RetentionPolicy`] with dual control (plan §8.5, §14.3).
    pub async fn activate_retention_policy(
        &mut self,
        cx: &PurposeContexts,
        req: fa_journal::RetentionActivationRequest,
    ) -> Outcome<fa_journal::RetentionPolicyActivated> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::activate_retention_policy(&mut self.db, cx, &self.context, req).await?)
    }

    /// Read all active [`fa_journal::RetentionPolicy`] objects recorded in this book.
    pub fn active_retention_policies(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Vec<fa_journal::ActiveRetentionPolicy>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::active_retention_policies(db, book.book_id)?)
        })
    }

    /// Verify all retention policies recorded in this book against their
    /// `PolicyControl` entries, canonical policy bodies, and authority documents.
    /// Calibrate a registered Lantern procedure's threshold parameter on clean
    /// nonconformity scores and labeled evaluation items under this book's
    /// current security policy epoch (plan §11.9, bead fa-4psc), returning a
    /// replay-verified [`fa_lantern::DetectorThresholdCard`].
    #[allow(clippy::too_many_arguments)]
    pub fn calibrate_procedure_threshold(
        &self,
        cx: &PurposeContexts,
        procedure_id: &str,
        parameter_name: &str,
        clean_calibration_scores: &[i128],
        labeled_eval_items: &[(i128, bool)],
        candidate_thresholds: &[i128],
        target_alpha_bps: u32,
        delta_bps: u32,
        requested_policy_epoch: Option<[u8; 32]>,
    ) -> Result<fa_lantern::DetectorThresholdCard, BookError> {
        self.query(cx, |db, book| {
            let epoch = fa_journal::policy::security_policy_epoch(db)?;
            let policy_oid = fa_policy::Steward::embedded()
                .map_err(|e| KernelError::Corrupt(e.to_string()))?
                .policy_oid;
            let enforced_policy_epoch = fa_model::domain_digest(
                b"fa:lantern:policy-epoch:v1",
                &[&policy_oid, &epoch.to_le_bytes()],
            );
            let subject = VId(u128::from_le_bytes(book.book_id.0));
            let card = fa_lantern::calibrate_detector_threshold(
                procedure_id,
                parameter_name,
                clean_calibration_scores,
                labeled_eval_items,
                candidate_thresholds,
                target_alpha_bps,
                delta_bps,
                Some(requested_policy_epoch.unwrap_or(enforced_policy_epoch)),
                enforced_policy_epoch,
                subject,
            )?;
            let replayed = card
                .decision_card
                .verify_replay(enforced_policy_epoch)
                .map_err(|e| KernelError::Corrupt(format!("decision card replay drift: {e:?}")))?;
            if replayed != card.decision_card_digest {
                return Err(KernelError::Corrupt(
                    "calibrated decision card digest differed on replay".into(),
                )
                .into());
            }
            Ok(card)
        })
    }

    pub fn verify_retention_policies(
        &self,
        cx: &PurposeContexts,
    ) -> Result<fa_journal::RetentionVerification, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::verify_retention_policies(db, book.book_id)?)
        })
    }

    /// Check active holds and retention floors for a candidate cut without publishing.
    pub fn evaluate_retention_cut(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        subject: VId,
        cut_at_seq: CommitSeq,
        cut_at_day: DateDay,
    ) -> Outcome<()> {
        self.query(cx, |db, book| {
            Ok(fa_journal::retention::evaluate_retention_cut(
                db, book, capability, subject, cut_at_seq, cut_at_day,
            )?)
        })
    }

    /// Request a retention cut, subject to active holds, floors and substrate support.
    pub fn retention_cut(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        subject: VId,
        cut_at_seq: CommitSeq,
        cut_at_day: DateDay,
    ) -> Outcome<()> {
        self.query(cx, |db, book| {
            Ok(fa_journal::retention_cut(
                db, book, capability, subject, cut_at_seq, cut_at_day,
            )?)
        })
    }

    /// Check that a register checkpoint cadence does not exceed any active
    /// retention floor in this book (plan §8.5, bead fa-9xf9).
    pub fn check_checkpoint_cadence(
        &self,
        cx: &PurposeContexts,
        cadence_commits: u64,
        cadence_days: Option<u32>,
    ) -> Outcome<Vec<fa_journal::ActiveRetentionPolicy>> {
        self.query(cx, |db, book| {
            let verified = fa_journal::verify_retention_policies(db, book.book_id)?;
            if !verified.drifts.is_empty() {
                return Err(KernelError::Corrupt(format!(
                    "retention policy drift prevents cadence check: {}",
                    verified.drifts.join("; ")
                ))
                .into());
            }
            Ok(fa_journal::check_checkpoint_cadence(
                &verified.active_policies,
                cadence_commits,
                cadence_days,
            )
            .map(|()| verified.active_policies))
        })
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
            let is_document = txn.vertex_has_label(db, vid, label::DOCUMENT).map_err(KernelError::from)?;
            if is_document.is_none() {
                txn.abort();
                return Ok(None);
            }
            let book_id = txn.vertex_property(db, vid, property::BOOK_ID).map_err(KernelError::from)?;
            let digest = txn.vertex_property(db, vid, property::FA_DIGEST).map_err(KernelError::from)?;
            txn.abort();
            let malformed = || BookError::Kernel(KernelError::Corrupt(
                "FA-REF-085 document commitment mirror has invalid identity or digest".into(),
            ));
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

    pub async fn record_review(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        against: Vec<fa_model::Oid>,
    ) -> Outcome<fa_journal::Attested> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::record_review(
            &mut self.db,
            cx,
            &self.context,
            capability,
            signer(&self.principal_key),
            capability.holder(),
            *document,
            against,
        )
        .await?)
    }

    /// Record a `Confirmed` attestation over the confirmation response
    /// `document` by the capability's holder (plan §11.12, AS 2310).
    pub async fn record_confirmation(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        by_party: VId,
        balance: fa_money::Amount,
        as_of: DateDay,
    ) -> Outcome<fa_journal::Attested> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_journal::record_confirmation(
            &mut self.db,
            cx,
            &self.context,
            capability,
            signer(&self.principal_key),
            capability.holder(),
            *document,
            by_party,
            balance,
            as_of,
        )
        .await?)
    }

    /// Record management's `Represented` attestation over the representation
    /// letter `document` by the capability's holder (plan §11.12, AS 2805);
    /// each claim is sealed under the book key with fresh entropy.
    pub async fn record_representation(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        document: &fa_model::Oid,
        claims: &[String],
        as_of: DateDay,
    ) -> Outcome<fa_journal::Attested> {
        let claims = claims
            .iter()
            .map(|claim| self.seal_text(cx, claim))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(fa_journal::record_representation(
            &mut self.db,
            cx,
            &self.context,
            capability,
            signer(&self.principal_key),
            capability.holder(),
            *document,
            claims,
            as_of,
        )
        .await?)
    }

    pub async fn record_manual_assertion(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        proposal: &fa_model::EntryPayload,
        reason_code: u16,
        statement: &str,
    ) -> Outcome<fa_journal::Attested> {
        let statement = self.seal_text(cx, statement)?;
        Ok(fa_journal::record_manual_assertion(
            &mut self.db,
            cx,
            &self.context,
            capability,
            signer(&self.principal_key),
            proposal,
            reason_code,
            statement,
        )
        .await?)
    }

    /// `AttachEvidence` (plan §9.2): documents that support a committed
    /// entry, recorded after it as one SupplementalEvidence.
    pub async fn attach_evidence(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        supplement: &fa_journal::evidence::SupplementalEvidence,
    ) -> Outcome<fa_journal::evidence::EvidenceAttached> {
        Ok(fa_journal::evidence::attach_evidence(
            &mut self.db,
            cx,
            &self.context,
            capability,
            supplement,
        )
        .await?)
    }

    pub fn erasure_cut(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        subject: VId,
    ) -> Result<fa_journal::Refusal, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::evidence::erasure_cut(
                db, book, capability, subject,
            )?)
        })
    }

    pub fn evaluate_register_equals(
        &self,
        cx: &PurposeContexts,
        key: &fa_registers::EntityCellKey,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_registers::RegisterEquals, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::register_equals(db, book, key, known_at)?)
        })
    }

    pub async fn record_register_equals(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        claim: &fa_registers::RegisterEquals,
        evidence: Vec<fa_model::Oid>,
    ) -> Outcome<fa_journal::Attested> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(fa_registers::assertion::record_register_equals(
            &mut self.db,
            cx,
            &self.context,
            capability,
            signer(&self.principal_key),
            claim,
            evidence,
        )
        .await?)
    }

    pub fn assertion_holds(
        &self,
        cx: &PurposeContexts,
        vid: VId,
    ) -> Result<Option<bool>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::assertion::assertion_holds(db, book, vid)?)
        })
    }

    pub fn read_entry(
        &self,
        cx: &PurposeContexts,
        vid: VId,
    ) -> Result<Option<(Entry, CommitSeq)>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::post::read_entry(db, vid)?))
    }

    /// Read one complete entry at HEAD under current, holder-bound authority.
    /// Account, period, effective-date and class caveats are checked against
    /// its projected footprint before its payload is read. An entry outside
    /// that footprint is indistinguishable from an absent entry. This grants
    /// neither a wider report read nor access to a referenced document.
    /// Historical and draft-confined capabilities cannot select this HEAD read.
    pub fn read_entry_scoped_at_head(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        vid: VId,
    ) -> Outcome<Option<(Entry, CommitSeq)>> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        query.with_restriction(|| {
            Ok(fa_journal::policy::read_entry_scoped_at_head(
                &mut self.db,
                cx,
                &self.context,
                principal,
                capability,
                vid,
            )?)
        })
    }

    /// Recover one visible monetary entry by its original posting namespace and
    /// key, including corrections whose entry identity derives from their target.
    pub fn lookup_posted_entry_at_head(
        &mut self,
        cx: &PurposeContexts,
        reader: VId,
        capability: &fa_policy::Capability,
        posting_principal: VId,
        key: &[u8],
    ) -> Outcome<Option<(VId, Entry, CommitSeq)>> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        query.with_restriction(|| {
            Ok(fa_journal::policy::lookup_posted_entry_at_head(
                &mut self.db,
                cx,
                &self.context,
                reader,
                capability,
                posting_principal,
                key,
            )?)
        })
    }

    pub fn superseded_by(
        &self,
        cx: &PurposeContexts,
        vid: VId,
    ) -> Result<Vec<fa_model::Supersession>, BookError> {
        self.query(cx, |db, book| Ok(fa_journal::superseded_by(db, book, vid)?))
    }

    pub fn explain_entry_evidence(
        &self,
        cx: &PurposeContexts,
        entry_vid: VId,
    ) -> Result<Option<fa_journal::EvidenceExplanation>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::explain_entry_evidence(db, book, entry_vid)?)
        })
    }

    pub fn explain_entry_lineage(
        &self,
        cx: &PurposeContexts,
        entry_vid: VId,
        known_at: Option<CommitSeq>,
    ) -> Result<Option<fa_journal::LineageReport>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::explain_entry_lineage(
                db, book, entry_vid, known_at,
            )?)
        })
    }

    pub fn periods(&self, cx: &PurposeContexts) -> Result<Vec<PeriodRow>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::genesis::list_periods(db)?))
    }

    pub fn period_transitions(
        &self,
        cx: &PurposeContexts,
        period_code: &str,
    ) -> Result<Vec<fa_journal::PeriodTransitionRecord>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::period_transitions(db, book, period_code)?)
        })
    }

    /// Where `AS ORIGINALLY REPORTED` pins `period_code`'s reads (plan §7.4).
    pub fn originally_reported(
        &self,
        cx: &PurposeContexts,
        period_code: &str,
    ) -> Outcome<fa_journal::OriginallyReported> {
        self.query(cx, |db, book| {
            Ok(fa_journal::originally_reported(db, book, period_code)?)
        })
    }

    pub fn accounts(&self, cx: &PurposeContexts) -> Result<Vec<AccountRow>, BookError> {
        self.query(cx, |db, _| Ok(fa_journal::genesis::list_accounts(db)?))
    }

    /// The journaled chart at one recorded prefix (plan §4.3). Authority
    /// remains current even when the chart observation is pinned to history.
    pub fn chart_at(
        &self,
        cx: &PurposeContexts,
        known_at: CommitSeq,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::chart::ChartSnapshot> {
        self.query(cx, |db, book| {
            if let Err(refusal) =
                fa_journal::policy::admit_reads(db, book, capability.holder(), capability)?
            {
                return Ok(Err(refusal));
            }
            if let Err(denial) = fa_policy::reach(
                capability,
                &fa_policy::Reach {
                    branch: Some(fa_model::Id128::TRUNK),
                    observes: fa_policy::Observes::At(known_at),
                    periods: None,
                    through: None,
                    accounts: None,
                },
                None,
            ) {
                return Ok(Err(fa_journal::policy::refusal(&denial)));
            }
            if known_at > db.frontier().map_err(KernelError::from)? {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    "chart history cannot select a future recorded sequence",
                    "plan §4.3 (journaled chart history)",
                    "select an existing recorded sequence",
                )));
            }
            Ok(Ok(fa_journal::chart::read_at(db, book, known_at)?))
        })
    }

    /// Accounts from one recorded chart prefix, sorted by code, under the
    /// authority [`Self::chart_at`] judges.
    pub fn accounts_at(
        &self,
        cx: &PurposeContexts,
        known_at: CommitSeq,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<AccountRow>> {
        Ok(self.chart_at(cx, known_at, capability)?.map(|chart| {
            let mut accounts: Vec<_> = chart.accounts().values().cloned().collect();
            accounts.sort_by(|left, right| left.code.cmp(&right.code));
            accounts
        }))
    }

    pub fn fold_period(&self, cx: &PurposeContexts, period: &str) -> Result<Fold, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::fold_period(db, book, period)?)
        })
    }

    pub(crate) fn admit_register_maintenance(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<()> {
        // These checks use only the presented capability and in-memory book
        // identity. A missing op or narrow scope observes no stored state.
        let admitted = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(capability, fa_policy::Op::Maintain, "maintaining registers")
            })
            .and_then(|()| {
                fa_policy::require(capability, fa_policy::Op::Verify, "maintaining registers")
            })
            .and_then(|()| {
                fa_policy::admit(
                    capability,
                    &fa_policy::Intent {
                        principal,
                        trunk: true,
                        op: fa_policy::Op::Maintain,
                        book: self.context.book_id,
                        legs: &[],
                    },
                )
            })
            .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
            .and_then(|()| fa_policy::admit_direct_write(capability));
        if let Err(denial) = admitted {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::admit_reads(db, book, principal, capability)?.map(|_| ()))
        })
    }

    pub fn fold_periods(
        &self,
        cx: &PurposeContexts,
        periods: &[&str],
    ) -> Result<Vec<Fold>, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::fold_periods_at(db, book, periods, None)?)
        })
    }

    pub async fn materialize_registers(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
    ) -> Outcome<(Fold, CommitSeq)> {
        if let Err(refusal) = self.admit_register_maintenance(cx, principal, capability)? {
            return Ok(Err(refusal));
        }
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let fold = self.fold_period(cx, period)?;
        let seq = fa_registers::materialize(&mut self.db, cx, &self.context, &fold).await?;
        Ok(Ok((fold, seq)))
    }

    /// [`AsyncBook::materialize_registers`] for each of `periods`, in order,
    /// from one read of the book where that is exact (fa-rbs3); the results
    /// stop after the first error.
    pub async fn materialize_registers_each(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        periods: &[&str],
    ) -> Outcome<Vec<Result<(Fold, CommitSeq), BookError>>> {
        if let Err(refusal) = self.admit_register_maintenance(cx, principal, capability)? {
            return Ok(Err(refusal));
        }
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(fa_registers::materialize_periods(
            &mut self.db,
            cx,
            &self.context,
            periods,
        )
        .await
        .into_iter()
        .map(|result| result.map_err(BookError::from))
        .collect()))
    }

    pub fn verify_registers(
        &self,
        cx: &PurposeContexts,
        period: &str,
    ) -> Result<Verification, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::verify_period_with_context(
                db,
                &cx.query(),
                book,
                period,
            )?)
        })
    }

    /// [`AsyncBook::verify_registers`] for each of `periods`, in order, from
    /// one shared read of the book; the results stop after the first error.
    pub fn verify_registers_each(
        &self,
        cx: &PurposeContexts,
        periods: &[&str],
    ) -> Result<Vec<Result<Verification, BookError>>, BookError> {
        self.query(cx, |db, book| {
            Ok(
                fa_registers::verify_periods_with_context(db, &cx.query(), book, periods)
                    .into_iter()
                    .map(|result| result.map_err(BookError::from))
                    .collect(),
            )
        })
    }

    /// Refold one period's per-legal-entity register at the head and prove
    /// it against the journal (FA-INV-01 `per-entity`): per account and
    /// unit the entity cells sum to the plain fold's cell, every entry
    /// balances per unit and entity, and in a multi-entity book every leg
    /// names a declared entity. Findings are drift, never corrections.
    pub fn verify_entities(
        &self,
        cx: &PurposeContexts,
        period: &str,
    ) -> Result<fa_registers::EntityVerification, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::verify_entities(db, book, period, None)?)
        })
    }

    pub async fn advance_registers(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
    ) -> Outcome<fa_registers::Advance> {
        if let Err(refusal) = self.admit_register_maintenance(cx, principal, capability)? {
            return Ok(Err(refusal));
        }
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(fa_registers::advance(
            &mut self.db,
            cx,
            &self.context,
            period,
        )
        .await?))
    }

    pub async fn rebuild_registers(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
    ) -> Outcome<fa_registers::Advance> {
        if let Err(refusal) = self.admit_register_maintenance(cx, principal, capability)? {
            return Ok(Err(refusal));
        }
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(fa_registers::rebuild(
            &mut self.db,
            cx,
            &self.context,
            period,
        )
        .await?))
    }

    /// [`AsyncBook::rebuild_registers`] for each of `periods`, in order, from
    /// one read of the book where that is exact (fa-rbs3); the results stop
    /// after the first error.
    pub async fn rebuild_registers_each(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        periods: &[&str],
    ) -> Outcome<Vec<Result<fa_registers::Advance, BookError>>> {
        if let Err(refusal) = self.admit_register_maintenance(cx, principal, capability)? {
            return Ok(Err(refusal));
        }
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(fa_registers::rebuild_periods(
            &mut self.db,
            cx,
            &self.context,
            periods,
        )
        .await
        .into_iter()
        .map(|result| result.map_err(BookError::from))
        .collect()))
    }

    pub async fn checkpoint(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_notary::Checkpointed> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        if let Err(denial) = fa_policy::admit(
            capability,
            &fa_policy::Intent {
                principal,
                trunk: true,
                op: fa_policy::Op::Witness,
                book: self.context.book_id,
                legs: &[],
            },
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(denial) = fa_policy::admit_direct_write(capability) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(denial) = fa_policy::current(capability, self.head(cx)?) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        // Not revoked at that frontier, before the journal is read. The
        // exclusive book handle is the single writer, so no revocation can
        // commit between this read and the checkpoint's transaction; with
        // concurrent writers the read moves inside that transaction as a
        // witness, as post's does.
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::policy::capability_admitted(
                db, book, capability,
            )?)
        })? {
            return Ok(Err(refusal));
        }
        let prev_through = match self.accumulator_memo.history_floor_hint() {
            Some(through) => Some(through),
            None => self.query(cx, |db, book| match fa_notary::latest(db, None) {
                Ok(Some(prev))
                    if prev.state.book_id == book.book_id
                        && prev.state.branch_id == fa_model::Id128::TRUNK
                        && prev.recorded_at > prev.state.through_seq =>
                {
                    Ok(Some(prev.state.through_seq))
                }
                Ok(_) | Err(KernelError::Corrupt(_)) => Ok(None),
                Err(error) => Err(error.into()),
            })?,
        };
        if let Some(prev_through) = prev_through
            && let Err(fgdb::RebuildError::Interrupted(error)) = self
                .db
                .ensure_delta_window(&cx.commit(), prev_through)
                .await
        {
            return Err(BookError::Context(error));
        }
        Ok(fa_notary::checkpoint_carried(
            &mut self.db,
            cx,
            &self.context,
            &self.signer,
            &mut self.accumulator_memo,
        )
        .await?)
    }

    /// Recompute every accumulator state from its journal prefix, and every
    /// checkpoint from the same prefix and this book's key.
    pub fn verify_accumulator(
        &self,
        cx: &PurposeContexts,
    ) -> Result<fa_notary::AccumulatorVerification, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_notary::verify_accumulator(db, cx, book, &self.signer)?)
        })
    }

    /// Verify the accumulator after optionally loading the native delta
    /// interval that lets one journal observation serve its entire chain.
    /// Current whole-book Read and Verify authority precede every read.
    /// Loading changes no durable state; unavailable history or a damaged
    /// chain keeps the original literal verification and its diagnostics.
    pub async fn verify_accumulator_with_history(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_notary::AccumulatorVerification> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Verify,
                    "verifying the accumulator",
                )
            })
            .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|_| ()))
        })? {
            return Ok(Err(refusal));
        }
        let oldest = self.query(cx, |db, book| {
            let states = match fa_notary::chain(db, None) {
                Ok(states) => states,
                // Verification reports broken links as findings, so loading
                // an optional window must not turn them into an earlier error.
                Err(KernelError::Corrupt(_)) => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            if states.len() < 2 {
                return Ok(None);
            }
            for (index, stored) in states.iter().enumerate() {
                let state = &stored.state;
                let previous = states.get(index + 1);
                let prior = previous.map(|stored| &stored.state);
                let evidence = match state.evidence_after {
                    None => prior.is_none_or(|state| state.evidence_after.is_none()),
                    Some(boundary) => boundary == fa_notary::state::chained_boundary(prior),
                };
                let access = match state.access_after {
                    None => prior.is_none_or(|state| state.access_after.is_none()),
                    Some(boundary) => {
                        boundary == fa_notary::state::chained_access_boundary(prior)
                            && state
                                .evidence_after
                                .is_some_and(|evidence| evidence <= boundary)
                    }
                };
                if state.book_id != book.book_id
                    || state.branch_id != fa_model::Id128::TRUNK
                    || stored.recorded_at <= state.through_seq
                    || !evidence
                    || !access
                    || previous.is_some_and(|previous| {
                        previous.state.through_seq >= state.through_seq
                            || previous.recorded_at > state.through_seq
                            || previous.state.leaf_count > state.leaf_count
                    })
                {
                    return Ok(None);
                }
            }
            Ok(states.last().map(|stored| stored.state.through_seq))
        })?;
        if let Some(oldest) = oldest
            && let Err(fgdb::RebuildError::Interrupted(error)) =
                self.db.ensure_delta_window(&cx.commit(), oldest).await
        {
            return Err(BookError::Context(error));
        }
        // The delta interval is an optional acceleration witness. Other
        // hydration failures leave the old window intact and the literal
        // verifier decides the result, just as after explicit retirement.
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|_| ()))
        })? {
            return Ok(Err(refusal));
        }
        Ok(Ok(self.verify_accumulator(cx)?))
    }

    /// Every journaled accumulator state, newest first, as `checkpoint`
    /// recorded them ([`crate::Book::checkpoints`] states the contract).
    pub fn checkpoints(
        &self,
        cx: &PurposeContexts,
    ) -> Result<Vec<fa_notary::StoredState>, BookError> {
        self.query(cx, |db, _| Ok(fa_notary::chain(db, None)?))
    }

    /// The public key this book's transparency checkpoints are signed with
    /// (Ed25519, plan §13.2), for an outsider to verify them with.
    #[must_use]
    pub fn checkpoint_public_key(&self) -> [u8; 32] {
        self.signer.public_key()
    }

    /// Export a native or dimension-filtered trial balance, statement, open-item
    /// or balance-explanation certificate with a signed, payload-complete journal prefix. The complete
    /// prefix is disclosed, so account/effective scope caveats cannot be served
    /// by filtering its records. The certificate is replayed before production.
    pub async fn produce_report_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::Native(certificate),
        )
        .await
    }

    /// Export a summary trial balance with its complete native source and
    /// historical chart. The outer certificate binds roots, membership,
    /// uncovered leaves and exact output. Independent verification requires
    /// the original four-registry closure and a complete signed prefix.
    pub async fn produce_summary_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::SummaryCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::Summary(certificate),
        )
        .await
    }

    /// Export an effective-date aging schedule and its native OpenItems source
    /// over one signed complete prefix. The outer certificate binds the cutoff,
    /// bucket boundaries and exact historical output; it is never replaced by
    /// the all-effective-time source certificate. Current whole-book read and
    /// produce authority are required before either history is observed.
    pub async fn produce_aging_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::AgingCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::Aging(certificate),
        )
        .await
    }

    /// Export an authenticated native-cost lot schedule and relief lineage.
    /// Offline recipients must independently supply the expected base unit.
    /// The complete source prefix proves the selected account schedule, not
    /// FIFO/LIFO selection, tax treatment or disposal admission.
    pub async fn produce_lots_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::LotsCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::Lots(certificate),
        )
        .await
    }

    /// Export a jet.round_amounts v1 run for independent replay from a signed
    /// complete journal prefix. The native source, exact procedure output,
    /// canonical procedure definition and decision policy travel together.
    /// This bounded profile requires no effective cutoff or input handles;
    /// other procedure families remain available through native replay.
    pub async fn produce_procedure_report_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::ProcedureCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::Procedure(certificate),
        )
        .await
    }

    /// Export both historical native or functional statements and their complete bridge over
    /// one signed journal prefix. The original registry closure must be
    /// identical on both sides. Replay checks the two recorded frontiers before
    /// the outer certificate is packaged; no issuance or case approval follows
    /// from the comparison alone. Functional comparisons carry the original
    /// six registries, Book parameters and exact Rate closure through the later source.
    pub async fn produce_statement_diff_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::StatementDiffCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::StatementDiff(certificate),
        )
        .await
    }

    /// Export every adjacent native or functional statement publication,
    /// including zero effects, over one complete signed prefix and one registry
    /// epoch. Functional traces retain the original Book parameters, six
    /// registries and exact Rate closure through the final source; each earlier
    /// source is replayed against its own historical subset.
    pub async fn produce_statement_trace_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::StatementTraceCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::StatementTrace(certificate),
        )
        .await
    }

    /// Export contractual-maturity aging over the complete signed prefix.
    /// The outer certificate binds the basis, cutoff, installment relief and
    /// unscheduled items; extension 33 is retained inside its original entries.
    pub async fn produce_due_date_aging_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::DueDateAgingCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::DueDateAging(certificate),
        )
        .await
    }

    /// Export an exact account lead schedule over one authenticated prefix.
    /// Its explicit account/unit/date selection, opening stock, every posted
    /// movement and closing stock remain bound by the outer certificate.
    /// Current whole-book read and produce precede any history observation.
    pub async fn produce_roll_forward_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::RollForwardCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::RollForward(certificate),
        )
        .await
    }

    /// Export classified direct cash flow with its exact original movements,
    /// opening and closing stock, and authenticated historical registry inputs.
    /// The outer certificate binds the complete explicit classification; its
    /// roll-forward source alone cannot authenticate those professional inputs.
    pub async fn produce_cash_flow_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::CashFlowCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::CashFlow(certificate),
        )
        .await
    }

    /// Export the complete Statement of Changes in Equity over its historical
    /// equity/income chart and native lead schedule. The original outer
    /// certificate binds owner role choices as well as every movement and total.
    pub async fn produce_equity_roll_forward_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::EquityRollForwardCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::EquityRollForward(certificate),
        )
        .await
    }

    /// Export both original v2 equity certificates, their complete provenance
    /// and the exact comparison after replay against an independent question.
    #[allow(clippy::too_many_arguments)]
    pub async fn produce_equity_roll_forward_diff_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::EquityRollForwardDiffCertificate,
        expected: &crate::EquityRollForwardDiffRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::EquityRollForwardDiff {
                certificate,
                expected,
            },
        )
        .await
    }

    /// Export policy-classified direct cash flow. Replay derives each decision
    /// from the original complete counterpart entries before the exact policy,
    /// including unused rules and explicit overrides, is signed in the bundle.
    /// This does not journal, activate or approve the caller's policy.
    pub async fn produce_cash_flow_policy_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::cash_flow_policy::CashFlowPolicyCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::CashFlowPolicy(certificate),
        )
        .await
    }

    /// Export exact portions of original cash legs over one signed complete
    /// prefix. The independently fixed request and full split definition are
    /// replayed before export; equal section totals do not substitute for the
    /// recipient's classifications, original citations or reasons.
    #[allow(clippy::too_many_arguments)]
    pub async fn produce_split_cash_flow_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::cash_flow_split::CashFlowSplitCertificate,
        expected: &crate::RollForwardRequest,
        expected_definition: &crate::cash_flow_split::CashFlowSplitDefinition,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::SplitCashFlow {
                certificate,
                expected,
                expected_definition,
            },
        )
        .await
    }

    /// Export an indirect earnings-to-cash workpaper over its original signed
    /// whole-book prefix. Native replay validates the independently selected
    /// cash basis, income periods, adjustment citations and exact output before
    /// any bundle is assembled. Classification judgments remain report inputs.
    pub async fn produce_indirect_cash_flow_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::IndirectCashFlowCertificate,
        expected: &crate::IndirectCashFlowRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::IndirectCashFlow {
                certificate,
                expected,
            },
        )
        .await
    }

    /// Export the original aging/control reconciliation and both native
    /// sources over one signed complete prefix. The recipient must independently
    /// select the account, cutoff, fixed sequence and age bands in `expected`.
    /// Both sources are replayed before export; current whole-book read and
    /// produce authority are required before observing retained history.
    pub async fn produce_aging_reconciliation_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::AgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::AgingReconciliation {
                certificate,
                expected,
            },
        )
        .await
    }

    /// Export the complete historical chart partition and all selected aging
    /// comparisons. Both native sources are replayed against the independently
    /// selected request before their original closure is disclosed.
    pub async fn produce_aging_portfolio_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::aging::portfolio::AgingPortfolioCertificate,
        expected: &crate::aging::portfolio::AgingPortfolioRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::AgingPortfolio {
                certificate,
                expected,
            },
        )
        .await
    }

    /// Export due-date/control reconciliation with both original source
    /// certificates over a complete signed journal and registry closure.
    pub async fn produce_due_date_aging_reconciliation_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::DueDateAgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::DueDateAgingReconciliation {
                certificate,
                expected,
            },
        )
        .await
    }

    /// Export the complete native party-detail/control reconciliation over its
    /// original signed prefix. The recipient independently fixes the subledger
    /// code, control account, civil cutoff and recorded sequence in `expected`.
    pub async fn produce_native_subledger_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::NativeSubledgerCertificate,
        expected: &crate::NativeSubledgerRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::NativeSubledger {
                certificate,
                expected,
            },
        )
        .await
    }

    /// Export reviewed external detail and every selected control-account
    /// effect for a recipient's independently fixed feed, cutoff and prefix.
    pub async fn produce_external_feed_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::ExternalFeedCertificate,
        expected: &crate::ExternalFeedRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::ExternalFeed {
                certificate,
                expected,
            },
        )
        .await
    }

    async fn produce_report_bundle_inner(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        report: ReportBundleCertificate<'_>,
    ) -> Outcome<Option<ProducedBundle>> {
        let certificate = report.source();
        cx.query().checkpoint().map_err(BookError::Context)?;
        // Every bundle verifies current journal/checkpoint integrity, and
        // source replay can also read current registry state. A historical
        // certificate or checkpoint selector does not bound those reads.
        let reach = fa_policy::Reach::whole_book(true);
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Produce,
                    "producing a certified report bundle",
                )
            })
            .and_then(|()| fa_policy::reach(capability, &reach, None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let ReportBundleCertificate::Procedure(procedure) = report
            && let Err(refusal) = procedure.check_offline_profile()
        {
            return Ok(Err(refusal));
        }
        if let ReportBundleCertificate::ExternalFeed { certificate, .. } = report
            && let Err(refusal) = certificate.check_offline_profile()
        {
            return Ok(Err(refusal));
        }
        let consolidation = matches!(
            &certificate.selection,
            crate::ReportSelection::Consolidation { .. }
                | crate::ReportSelection::FunctionalConsolidation { .. }
                | crate::ReportSelection::DeclaredConsolidation { .. }
                | crate::ReportSelection::DeclaredFunctionalConsolidation { .. }
        );
        if certificate.book_id != self.context.book_id
            || !matches!(
                &certificate.selection,
                crate::ReportSelection::TrialBalance(_)
                    | crate::ReportSelection::FunctionalTrialBalance(_)
                    | crate::ReportSelection::FunctionalDimensionTrialBalance { .. }
                    | crate::ReportSelection::FunctionalStatement(_)
                    | crate::ReportSelection::Consolidation { .. }
                    | crate::ReportSelection::FunctionalConsolidation { .. }
                    | crate::ReportSelection::DeclaredConsolidation { .. }
                    | crate::ReportSelection::DeclaredFunctionalConsolidation { .. }
                    | crate::ReportSelection::DimensionTrialBalance { .. }
                    | crate::ReportSelection::Statement(_)
                    | crate::ReportSelection::CustomStatement(_)
                    | crate::ReportSelection::RegulatorySchedule(_)
                    | crate::ReportSelection::OpenItems { .. }
                    | crate::ReportSelection::ExplainBalance { .. }
            )
        {
            return Ok(Err(fa_journal::Refusal::new(
                fa_notary::code::SCOPE_UNSUPPORTED,
                fa_journal::exit::REFUSAL,
                "offline report production requires this book's native or functional trial-balance, built-in, custom or regulatory statement, one-book consolidation, dimension-filtered trial-balance, open-item or balance-explanation certificate",
                "plan §13.1–13.3 (complete authenticated report inputs)",
                "certify fa tb (optionally --functional or --dimension kind=value), fa statement (optionally --functional), fa consolidate (optionally --functional), fa open-items or fa explain balance report, then produce its C:<oid> against a checkpoint covering its sequence and any retained time frontier",
            )));
        }
        if (consolidation
            || matches!(
                &certificate.selection,
                crate::ReportSelection::FunctionalTrialBalance(_)
                    | crate::ReportSelection::FunctionalDimensionTrialBalance { .. }
                    | crate::ReportSelection::FunctionalStatement(_)
                    | crate::ReportSelection::CustomStatement(_)
                    | crate::ReportSelection::RegulatorySchedule(_)
            ))
            && (certificate.branch_id != fa_model::Id128::TRUNK
                || (certificate.time_selection.is_some()
                    && matches!(
                        &certificate.selection,
                        crate::ReportSelection::CustomStatement(_)
                            | crate::ReportSelection::RegulatorySchedule(_)
                    )))
        {
            return Ok(Err(fa_journal::Refusal::new(
                fa_notary::code::SCOPE_UNSUPPORTED,
                fa_journal::exit::REFUSAL,
                "portable functional and group reports require trunk; custom and regulatory statements also require a recorded-sequence selector",
                "plan §5.3 / §13.3 (the independent valuation profile has explicit source coordinates)",
                "certify fa tb --functional, fa statement --functional or fa consolidate on trunk; use a fixed recorded sequence for custom or regulatory statements",
            )));
        }
        let history_start = if let ReportBundleCertificate::StatementTrace(trace) = report {
            let first = &trace.sources()[0];
            if trace
                .sources()
                .iter()
                .any(|source| source.registry_digest != first.registry_digest)
            {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_notary::code::SCOPE_UNSUPPORTED,
                    fa_journal::exit::REFUSAL,
                    "portable statement traces require one original registry closure at every publication",
                    "plan §12.5 / §13.3 (complete independent historical statement reconstruction)",
                    "export a trace within one retained registry epoch; replay cross-epoch traces in the original book",
                )));
            }
            first.known_at
        } else if let ReportBundleCertificate::EquityRollForwardDiff { certificate, .. } = report {
            let (before, after) = certificate.sources();
            let before = before.source_certificate().source_certificate();
            let after = after.source_certificate().source_certificate();
            if before.registry_digest != after.registry_digest {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_notary::code::SCOPE_UNSUPPORTED,
                    fa_journal::exit::REFUSAL,
                    "portable equity comparisons require the same original registry closure on both sources",
                    "plan §8.3 / §12.1 / §13.3 (independent reconstruction of both original equity reports)",
                    "export an equity comparison within one retained registry epoch; replay cross-epoch comparisons in the original book",
                )));
            }
            before.known_at
        } else if let ReportBundleCertificate::StatementDiff(comparison) = report {
            let (before, after) = comparison.sources();
            if before.registry_digest != after.registry_digest {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_notary::code::SCOPE_UNSUPPORTED,
                    fa_journal::exit::REFUSAL,
                    "portable statement comparisons require the same original registry closure on both sources",
                    "plan §8.3 / §12.5 / §13.3 (both sides must be independently recomputed from their authenticated inputs)",
                    "export a native or functional statement diff certified against one historical registry epoch; replay cross-epoch comparisons in the retained book",
                )));
            }
            before.known_at
        } else {
            certificate.known_at
        };
        // Functional replay verifies immutable Entry births and original
        // carrying/Rate evidence even when a source selects HEAD. A cold
        // checkpoint can answer today's rows without having that history
        // loaded; the ordinary report preparation intentionally skips it.
        let prepared = if matches!(report, ReportBundleCertificate::ExternalFeed { .. }) {
            self.prepare_external_feed_history(cx, principal, capability, Some(history_start))
                .await?
        } else if certificate.selection.uses_functional_valuations() {
            self.prepare_functional_report(
                cx,
                principal,
                capability,
                Some(certificate.known_at),
                true,
            )
            .await?
            .map(|_| ())
        } else {
            self.prepare_report_history(cx, principal, capability, Some(history_start))
                .await?
        };
        if let Err(refusal) = prepared {
            return Ok(Err(refusal));
        }
        let replayed = match report {
            ReportBundleCertificate::Summary(certificate) => {
                if let Err(refusal) =
                    self.replay_summary_trial_balance(cx, principal, capability, certificate)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::StatementDiff(comparison) => {
                if let Err(refusal) =
                    self.replay_statement_diff(cx, principal, capability, comparison)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::StatementTrace(trace) => {
                if let Err(refusal) =
                    self.replay_statement_trace(cx, principal, capability, trace)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::Native(certificate) => {
                match self.replay_report(cx, certificate)? {
                    Ok(report) => Some(report),
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::Aging(certificate) => {
                if let Err(refusal) =
                    self.replay_effective_date_aging(cx, principal, capability, certificate)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::Lots(certificate) => {
                if let Err(refusal) = self.replay_lots(cx, principal, capability, certificate)? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::Procedure(certificate) => {
                if let Err(refusal) =
                    self.replay_procedure(cx, principal, capability, certificate)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::DueDateAging(certificate) => {
                if let Err(refusal) =
                    self.replay_due_date_aging(cx, principal, capability, certificate)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::RollForward(certificate) => {
                if let Err(refusal) =
                    self.replay_roll_forward(cx, principal, capability, certificate)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::EquityRollForward(certificate) => {
                if let Err(refusal) = self.replay_equity_roll_forward(
                    cx,
                    principal,
                    capability,
                    certificate,
                    certificate.request(),
                )? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::EquityRollForwardDiff {
                certificate,
                expected,
            } => {
                if let Err(refusal) = self.replay_equity_roll_forward_diff(
                    cx,
                    principal,
                    capability,
                    certificate,
                    expected,
                )? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::CashFlow(certificate) => {
                if let Err(refusal) = self.replay_cash_flow(
                    cx,
                    principal,
                    capability,
                    certificate,
                    certificate.request(),
                    certificate.definition(),
                )? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::CashFlowPolicy(certificate) => {
                if let Err(refusal) = self.replay_cash_flow_with_policy(
                    cx,
                    principal,
                    capability,
                    certificate,
                    certificate.request(),
                    certificate.policy(),
                )? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::SplitCashFlow {
                certificate,
                expected,
                expected_definition,
            } => {
                if let Err(refusal) = self.replay_split_cash_flow(
                    cx,
                    principal,
                    capability,
                    certificate,
                    expected,
                    expected_definition,
                )? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::IndirectCashFlow {
                certificate,
                expected,
            } => {
                if let Err(refusal) = self.replay_indirect_cash_flow(
                    cx,
                    principal,
                    capability,
                    certificate,
                    expected,
                )? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::AgingReconciliation {
                certificate: reconciliation,
                expected,
            } => {
                if let Err(refusal) = self.replay_effective_date_aging_reconciliation(
                    cx,
                    principal,
                    capability,
                    reconciliation,
                    expected,
                )? {
                    return Ok(Err(refusal));
                }
                if reconciliation.control_source().registry_digest != certificate.registry_digest {
                    return Ok(Err(fa_journal::Refusal::new(
                        fa_notary::code::SCOPE_UNSUPPORTED,
                        fa_journal::exit::REFUSAL,
                        "portable aging/control reconciliation requires one original registry closure for both sources",
                        "plan §5.7 / §13.3 (independent reconstruction from the authenticated inputs)",
                        "retain and export aging and AsOf control sources certified against the same historical registry epoch",
                    )));
                }
                None
            }
            ReportBundleCertificate::DueDateAgingReconciliation {
                certificate: reconciliation,
                expected,
            } => {
                if let Err(refusal) = self.replay_due_date_aging_reconciliation(
                    cx,
                    principal,
                    capability,
                    reconciliation,
                    expected,
                )? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::AgingPortfolio {
                certificate: portfolio,
                expected,
            } => {
                if let Err(refusal) =
                    self.replay_aging_portfolio(cx, principal, capability, portfolio, expected)?
                {
                    return Ok(Err(refusal));
                }
                if portfolio.control_source().registry_digest != certificate.registry_digest {
                    return Ok(Err(fa_journal::Refusal::new(
                        fa_notary::code::SCOPE_UNSUPPORTED,
                        fa_journal::exit::REFUSAL,
                        "portable aging portfolios require one original registry closure for both sources",
                        "plan §5.7 / §13.3 (independent chart coverage and native-unit comparisons)",
                        "retain and export whole-book aging and AsOf control sources certified against the same historical registry epoch",
                    )));
                }
                None
            }
            ReportBundleCertificate::NativeSubledger {
                certificate,
                expected,
            } => {
                if let Err(refusal) =
                    self.replay_native_subledger(cx, principal, capability, certificate, expected)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::ExternalFeed {
                certificate,
                expected,
            } => {
                if let Err(refusal) =
                    self.replay_external_feed(cx, principal, capability, certificate, expected)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
        };
        let closure_frontier = certificate
            .time_selection
            .as_ref()
            .map_or(certificate.known_at, |time| {
                CommitSeq(time.resolution.frontier)
            });
        if certificate.time_selection.is_some()
            && self.query(cx, |db, _| {
                Ok(
                    fa_journal::genesis::read_book_spec_at(db, closure_frontier)?
                        .is_some_and(|spec| spec.opening_date.is_some()),
                )
            })?
        {
            return Ok(Err(fa_journal::Refusal::new(
                fa_notary::code::SCOPE_UNSUPPORTED,
                fa_journal::exit::REFUSAL,
                "instant report bundles cannot yet authenticate the book's opening-date admission policy",
                "plan §7.1a, §13.3 (book-genesis policy is outside the checkpoint's record prefix)",
                "certify the report at its resolved recorded sequence before producing an offline report bundle",
            )));
        }
        let requires_registry_closure = matches!(
            report,
            ReportBundleCertificate::Summary(_)
                | ReportBundleCertificate::Procedure(_)
                | ReportBundleCertificate::StatementDiff(_)
                | ReportBundleCertificate::StatementTrace(_)
                | ReportBundleCertificate::RollForward(_)
                | ReportBundleCertificate::EquityRollForward(_)
                | ReportBundleCertificate::EquityRollForwardDiff { .. }
                | ReportBundleCertificate::CashFlow(_)
                | ReportBundleCertificate::CashFlowPolicy(_)
                | ReportBundleCertificate::SplitCashFlow { .. }
                | ReportBundleCertificate::IndirectCashFlow { .. }
                | ReportBundleCertificate::AgingReconciliation { .. }
                | ReportBundleCertificate::AgingPortfolio { .. }
                | ReportBundleCertificate::DueDateAgingReconciliation { .. }
                | ReportBundleCertificate::NativeSubledger { .. }
                | ReportBundleCertificate::ExternalFeed { .. }
        ) || matches!(
            &certificate.selection,
            crate::ReportSelection::OpenItems { .. }
                | crate::ReportSelection::ExplainBalance { .. }
                | crate::ReportSelection::FunctionalTrialBalance(_)
                | crate::ReportSelection::FunctionalDimensionTrialBalance { .. }
                | crate::ReportSelection::FunctionalStatement(_)
                | crate::ReportSelection::CustomStatement(_)
                | crate::ReportSelection::RegulatorySchedule(_)
                | crate::ReportSelection::Consolidation { .. }
                | crate::ReportSelection::FunctionalConsolidation { .. }
                | crate::ReportSelection::DeclaredConsolidation { .. }
                | crate::ReportSelection::DeclaredFunctionalConsolidation { .. }
        );
        let registries = if requires_registry_closure
            || matches!(
                &certificate.selection,
                crate::ReportSelection::Statement(_)
                    | crate::ReportSelection::DimensionTrialBalance { .. }
            ) {
            match crate::certificate::offline_report_registries_at(
                &self.db,
                &cx.query(),
                &self.context,
                certificate,
            )? {
                Ok(registries) => Some(registries),
                Err(refusal)
                    if !requires_registry_closure
                        && (refusal.code == fa_notary::code::SCOPE_UNSUPPORTED
                            || refusal.code
                                == crate::certificate::code::CERTIFICATE_REGISTRY_UNAVAILABLE) =>
                {
                    // Preserve native replay's legacy export for custom book
                    // units and supported historical closures. A v1 statement
                    // verifier must receive the complete recipient unit list;
                    // it never claims an authenticated registry universe.
                    None
                }
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else {
            None
        };
        let registries = match report {
            ReportBundleCertificate::Procedure(procedure) => {
                let Some(registries) = registries else {
                    return Err(KernelError::Corrupt(
                        "procedure proof lost its native registry closure".into(),
                    )
                    .into());
                };
                match procedure.offline_registry_documents(registries) {
                    Ok(registries) => Some(registries),
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::NativeSubledger { certificate, .. } => {
                let Some(registries) = registries else {
                    return Err(KernelError::Corrupt(
                        "native-subledger proof lost its native registry closure".into(),
                    )
                    .into());
                };
                match certificate.offline_registry_documents(registries) {
                    Ok(registries) => Some(registries),
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::ExternalFeed { certificate, .. } => {
                let Some(registries) = registries else {
                    return Err(KernelError::Corrupt(
                        "external-feed proof lost its native registry closure".into(),
                    )
                    .into());
                };
                match certificate.offline_registry_documents(registries) {
                    Ok(registries) => Some(registries),
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            _ => registries,
        };
        if let Some(crate::ReportOutput::ExplainBalance(explanation)) = &replayed
            && let Err(refusal) = crate::certificate::check_explanation_reasons_at(
                &self.db,
                &cx.query(),
                &self.context,
                certificate,
                explanation,
            )?
        {
            return Ok(Err(refusal));
        }
        drop(replayed);
        let at = self.head(cx)?;
        let commitment = capability
            .commitment()
            .map_err(|error| KernelError::Corrupt(format!("capability commitment: {error}")))?;
        let basis = self.query(cx, |db, book| {
            Ok(bundle_basis_at(
                db,
                cx,
                book,
                &self.signer,
                state,
                capability.known_at_pin(),
            )?)
        })?;
        let (journal, checkpoint) = match basis {
            None => return Ok(Ok(None)),
            Some(Err(refusal)) => return Ok(Err(refusal)),
            Some(Ok(basis)) => basis,
        };
        // Functional and group arithmetic use known_at, while the retained
        // time brackets may have been observed later. Their source validators
        // use the monetary prefix; the checkpoint must cover both coordinates.
        if (consolidation || certificate.selection.uses_functional_valuations())
            && journal.through_seq < closure_frontier
        {
            return Ok(Err(fa_journal::Refusal::new(
                fa_notary::code::SCOPE_UNSUPPORTED,
                fa_journal::exit::REFUSAL,
                "the checkpoint predates the report's retained frontier",
                "plan §13.3 (complete authenticated report inputs)",
                "select a checkpoint covering the report's full observation frontier",
            )));
        }
        // The verifier authenticates migration run bodies and activation links.
        // The legacy replacement format still leaves its row alias ambiguous.
        if matches!(report, ReportBundleCertificate::StatementTrace(_))
            && journal.leaves.iter().any(|leaf| {
                leaf.envelope.is_entry()
                    && leaf.envelope.commit_seq > history_start
                    && leaf.envelope.commit_seq <= certificate.known_at
                    && leaf.envelope.class == EntryClass::REPLACEMENT
            })
        {
            return Ok(Err(fa_journal::Refusal::new(
                fa_notary::code::SCOPE_UNSUPPORTED,
                fa_journal::exit::REFUSAL,
                "portable trace attribution does not yet support ambiguous legacy replacement identities",
                "plan §8.3 / §13.3 (authenticate every publication and exact entry identity)",
                "replay this trace in its original book, or export a supported native or functional interval; no partial trace is produced",
            )));
        }
        if matches!(report, ReportBundleCertificate::Procedure(_))
            && let Err(refusal) = crate::procedure_certificate::check_offline_population(
                &journal,
                certificate.known_at,
            )?
        {
            return Ok(Err(refusal));
        }
        if let ReportBundleCertificate::Procedure(procedure) = report
            && let Err(refusal) = procedure.check_offline_source_profile(&journal)?
        {
            return Ok(Err(refusal));
        }
        if let ReportBundleCertificate::Procedure(procedure) = report
            && let Err(refusal) = self.check_offline_procedure_periods(cx, procedure, &journal)?
        {
            return Ok(Err(refusal));
        }
        if let crate::ReportSelection::OpenItems { account } = &certificate.selection
            && let Err(refusal) =
                fa_notary::report::check_open_items_scope(&journal, certificate.known_at, *account)?
        {
            return Ok(Err(refusal));
        }
        if matches!(
            &certificate.selection,
            crate::ReportSelection::ExplainBalance { .. }
        ) && let Err(refusal) =
            fa_notary::report::check_explanation_scope(&journal, certificate.known_at)?
        {
            return Ok(Err(refusal));
        }
        if certificate.time_selection.is_some()
            && journal.leaves.iter().any(|leaf| {
                leaf.envelope.is_entry()
                    && leaf.envelope.commit_seq <= closure_frontier
                    && matches!(
                        leaf.envelope.class,
                        EntryClass::MIGRATION | EntryClass::MIGRATION_CONTROL
                    )
            })
        {
            return Ok(Err(fa_journal::Refusal::new(
                fa_notary::code::SCOPE_UNSUPPORTED,
                fa_journal::exit::REFUSAL,
                "instant report bundles cannot yet authenticate migration-genesis admission",
                "plan §7.1a, §8.6, §13.3 (migration-genesis policy must not be inferred)",
                "certify the report at its resolved recorded sequence before producing an offline report bundle",
            )));
        }
        let book_source = if consolidation || certificate.selection.uses_functional_valuations() {
            let rate_oids = if certificate.selection.uses_functional_valuations() {
                match fa_notary::report::functional_rate_oids(&journal, certificate.known_at)? {
                    Ok(oids) => oids,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            } else {
                // Native group reports retain each unit separately; their
                // BookSpec identifies the group, not a valuation conversion.
                Vec::new()
            };
            // Stock digests bind these exact historical bytes. Re-encoding a
            // legacy BookSpec could silently change the version and digest.
            let book_spec = self.query(cx, |db, _| {
                let row = db
                    .vertex_at(fa_journal::rows::book_root(), certificate.known_at)
                    .map_err(KernelError::from)?
                    .filter(|row| row.labels.contains(&fa_model::symbols::label::BOOK))
                    .ok_or_else(|| {
                        KernelError::Corrupt("report proof has no historical Book root".into())
                    })?;
                Ok(fa_journal::rows::bytes(
                    &row,
                    fa_model::symbols::property::FA_PAYLOAD,
                    "report proof BookSpec",
                )?)
            })?;
            if !book_spec.starts_with(&2u16.to_le_bytes())
                || book_spec.len() > fa_notary::report::MAX_FUNCTIONAL_BOOK_BYTES
            {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_notary::code::SCOPE_UNSUPPORTED,
                    fa_journal::exit::REFUSAL,
                    "portable functional and consolidation reports require the canonical version-2 book basis",
                    "plan §13.3 (preserve the original historical source bytes)",
                    "replay legacy book certificates locally; do not rewrite their genesis metadata",
                )));
            }
            let query = cx.query();
            let mut rates = Vec::with_capacity(rate_oids.len());
            for oid in rate_oids {
                query.checkpoint().map_err(BookError::Context)?;
                // Use the producer's admitted reach, including its known-at
                // caveat. Redaction and current revocation are decided before
                // loading bytes; a redacted quote cannot prove exact arithmetic.
                let read = query
                    .with_restriction_async(fa_journal::read_document_for_with(
                        &mut self.db,
                        cx,
                        &self.context,
                        capability,
                        &reach,
                        &self.blobs,
                        oid,
                        |record| {
                            if record.kind != 11
                                || record.size > fa_notary::report::MAX_FUNCTIONAL_RATE_BYTES as u64
                            {
                                return Err(fa_journal::Refusal::new(
                                    fa_notary::code::SCOPE_UNSUPPORTED,
                                    fa_journal::exit::REFUSAL,
                                    "functional proof requires a bounded canonical Rate document",
                                    "plan §5.2 / §13.3 (exact original valuation evidence)",
                                    "retain the original Rate document cited by the certified journal",
                                ));
                            }
                            Ok(())
                        },
                    ))
                    .await?;
                match read {
                    Ok(fa_journal::DocumentRead::Full(document)) => {
                        rates.push((oid, document.canonical_bytes()?));
                    }
                    Ok(fa_journal::DocumentRead::Redacted(_)) => {
                        return Ok(Err(fa_journal::Refusal::new(
                            fa_notary::code::INLINE_WITHHELD,
                            fa_journal::exit::REFUSAL,
                            "a functional Rate document is withheld by the current disclosure policy",
                            "plan §9.1 / §13.3 (governed exact evidence closure)",
                            "use an authorized full-document capability or replay the certificate within the book",
                        )));
                    }
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            Some((book_spec, rates))
        } else {
            None
        };
        let bodies = match self.query(cx, |db, _| {
            Ok(fa_notary::report::run_bodies(
                db,
                &journal,
                certificate.known_at,
            )?)
        })? {
            Ok(bodies) => bodies,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let bytes = match report {
            ReportBundleCertificate::Summary(certificate) => match certificate.canonical_bytes() {
                Ok(bytes) => bytes,
                Err(refusal) => return Ok(Err(refusal)),
            },
            ReportBundleCertificate::StatementDiff(certificate) => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::StatementTrace(certificate) => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::Native(certificate) => certificate
                .canonical_bytes()
                .map_err(|error| KernelError::Model(error.into()))?,
            ReportBundleCertificate::Aging(certificate) => match certificate.canonical_bytes() {
                Ok(bytes) => bytes,
                Err(refusal) => return Ok(Err(refusal)),
            },
            ReportBundleCertificate::Lots(certificate) => match certificate.canonical_bytes() {
                Ok(bytes) => bytes,
                Err(refusal) => return Ok(Err(refusal)),
            },
            ReportBundleCertificate::Procedure(certificate) => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::DueDateAging(certificate) => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::RollForward(certificate) => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::EquityRollForward(certificate) => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::EquityRollForwardDiff { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::CashFlow(certificate) => match certificate.canonical_bytes() {
                Ok(bytes) => bytes,
                Err(refusal) => return Ok(Err(refusal)),
            },
            ReportBundleCertificate::CashFlowPolicy(certificate) => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::SplitCashFlow { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::IndirectCashFlow { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::AgingReconciliation { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::AgingPortfolio { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::DueDateAgingReconciliation { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::NativeSubledger { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::ExternalFeed { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
        };
        let assembled = if let Some((book_spec, rates)) = &book_source {
            let Some(registries) = registries.as_deref() else {
                return Err(KernelError::Corrupt(
                    "report proof lost its required registry closure".into(),
                )
                .into());
            };
            if consolidation {
                fa_notary::report::assemble_consolidation_with_registries(
                    &journal,
                    &checkpoint,
                    &bytes,
                    certificate.known_at,
                    &bodies,
                    registries,
                    book_spec,
                    rates,
                )
            } else {
                fa_notary::report::assemble_functional_with_registries(
                    &journal,
                    &checkpoint,
                    &bytes,
                    certificate.known_at,
                    &bodies,
                    registries,
                    book_spec,
                    rates,
                )
            }
        } else {
            match (report, registries.as_deref()) {
                (
                    ReportBundleCertificate::AgingReconciliation { .. }
                    | ReportBundleCertificate::DueDateAgingReconciliation { .. },
                    Some(registries),
                ) => fa_notary::report::assemble_reconciliation_with_registries(
                    &journal,
                    &checkpoint,
                    &bytes,
                    closure_frontier,
                    &bodies,
                    registries,
                ),
                (
                    ReportBundleCertificate::AgingReconciliation { .. }
                    | ReportBundleCertificate::DueDateAgingReconciliation { .. },
                    None,
                ) => {
                    return Ok(Err(fa_journal::Refusal::new(
                        fa_notary::code::SCOPE_UNSUPPORTED,
                        fa_journal::exit::REFUSAL,
                        "portable aging/control reconciliation requires the complete original registry closure",
                        "plan §5.7 / §13.3 (independent reconstruction from the authenticated inputs)",
                        "retain the source certificates' original account, entry-class, unit and foundation registries",
                    )));
                }
                (_, Some(registries)) => fa_notary::report::assemble_with_registries(
                    &journal,
                    &checkpoint,
                    &bytes,
                    closure_frontier,
                    &bodies,
                    registries,
                ),
                (_, None) => fa_notary::report::assemble(
                    &journal,
                    &checkpoint,
                    &bytes,
                    closure_frontier,
                    &bodies,
                ),
            }
        }?;
        let bundle = match assembled {
            Ok(bundle) => bundle,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let receipt = fa_notary::ProductionReceipt::sign(
            fa_notary::ReceiptBody {
                bundle_digest: bundle.digest,
                producer_principal: principal,
                produced_at_seq: at,
                capability_commitment: commitment,
                time_evidence_oid: checkpoint.checkpoint.body.time_evidence_oid,
            },
            &self.signer,
        )
        .map_err(|error| KernelError::Corrupt(error.to_string()))?
        .canonical_bytes()
        .map_err(|error| KernelError::Model(error.into()))?;
        Ok(Ok(Some(ProducedBundle {
            bundle,
            receipt,
            checkpoint,
            documents: book_source
                .map(|(_, rates)| rates.into_iter().map(|(oid, _)| oid).collect())
                .unwrap_or_default(),
        })))
    }

    pub(crate) fn scenario_dimension_history_at(
        &self,
        cx: &PurposeContexts,
        fork_at: CommitSeq,
        selected_plans: &[fa_journal::PlannedIntent],
    ) -> Outcome<fa_notary::scenario::ScenarioDimensionHistory> {
        use std::collections::BTreeSet;

        cx.query().checkpoint().map_err(BookError::Context)?;
        self.query(cx, |db, book| {
            let book_id = book.book_id;
            let mut entries = Vec::new();
            for row in
                fa_journal::op_witness::vertices_at(db, fork_at).map_err(KernelError::from)?
            {
                if !row.labels.contains(&fa_model::symbols::label::ENTRY) {
                    continue;
                }
                let entry = fa_journal::entry_storage::decode_at(db, &row, fork_at)?;
                if entry.proposal.book_id != book_id
                    || entry.proposal.branch_id != fa_model::Id128::TRUNK
                {
                    continue;
                }
                entries.push((row.created_at, row.vid, entry));
            }
            entries.sort_by_key(|(created_at, vid, _)| (*created_at, *vid));

            let mut values_by_key: BTreeMap<
                (u32, String),
                fa_notary::scenario::ScenarioDimensionValue,
            > = BTreeMap::new();
            let mut value_vid_to_key: BTreeMap<VId, (u32, String)> = BTreeMap::new();
            let mut requirements: BTreeSet<(VId, u32)> = BTreeSet::new();
            let mut constraints = BTreeMap::new();
            let mut parties: BTreeMap<String, fa_notary::scenario::ScenarioPartyDefinition> =
                BTreeMap::new();
            let mut party_by_value_vid: BTreeMap<VId, String> = BTreeMap::new();
            let mut subledger_controls: BTreeSet<VId> = BTreeSet::new();

            for (_, _, entry) in &entries {
                let Some(fa_model::ControlPayload::SchemaChange {
                    kind,
                    canonical_bytes,
                }) = &entry.proposal.control
                else {
                    continue;
                };
                match *kind {
                    fa_model::rea::SCHEMA_CHANGE_CREATE_PARTY => {
                        let spec = fa_model::rea::PartySpec::decode(canonical_bytes)
                            .map_err(|error| KernelError::Model(error.into()))?;
                        let party_vid = fa_model::party_vid(book_id, &spec.code);
                        let value_vid = fa_model::party_value_vid(book_id, &spec.code);
                        party_by_value_vid.insert(value_vid, spec.code.clone());
                        parties.insert(
                            spec.code.clone(),
                            fa_notary::scenario::ScenarioPartyDefinition {
                                code: spec.code,
                                party_vid,
                                value_vid,
                            },
                        );
                    }
                    fa_journal::subledger::SCHEMA_CHANGE_NATIVE_SUBLEDGER => {
                        let spec =
                            fa_journal::subledger::NativeSubledgerSpec::decode(canonical_bytes)?;
                        subledger_controls.insert(spec.control_account);
                    }
                    fa_journal::dimension::SCHEMA_CHANGE_DIMENSION_VALUE => {
                        let spec =
                            fa_journal::dimension::DimensionValueSpec::decode(canonical_bytes)?;
                        let kind = fa_model::dimension_kind(&spec.dimension).ok_or_else(|| {
                            KernelError::Corrupt(format!(
                                "dimension control names unregistered kind `{}`",
                                spec.dimension
                            ))
                        })?;
                        let value_vid =
                            fa_model::dimension_value_vid(book_id, kind.code, &spec.code);
                        let key = (kind.id, spec.code.clone());
                        value_vid_to_key.insert(value_vid, key.clone());
                        values_by_key.insert(
                            key,
                            fa_notary::scenario::ScenarioDimensionValue {
                                dimension_id: kind.id,
                                dimension: spec.dimension,
                                code: spec.code,
                                name: spec.name,
                                value_vid,
                                parent: spec.parent,
                                valid_from: spec.valid_from.map(|day| day.0),
                                valid_to: spec.valid_to.map(|day| day.0),
                            },
                        );
                    }
                    fa_journal::dimension::SCHEMA_CHANGE_DIMENSION_CLOSE => {
                        let spec =
                            fa_journal::dimension::DimensionCloseSpec::decode(canonical_bytes)?;
                        let kind = fa_model::dimension_kind(&spec.dimension).ok_or_else(|| {
                            KernelError::Corrupt(format!(
                                "dimension close names unregistered kind `{}`",
                                spec.dimension
                            ))
                        })?;
                        let value = values_by_key
                            .get_mut(&(kind.id, spec.code))
                            .ok_or_else(|| {
                                KernelError::Corrupt(
                                    "dimension close names an undeclared value".into(),
                                )
                            })?;
                        value.valid_to = Some(spec.closed_on.0);
                    }
                    fa_journal::dimension::SCHEMA_CHANGE_DIMENSION_REQUIREMENT => {
                        let spec = fa_journal::dimension::DimensionRequirementSpec::decode(
                            canonical_bytes,
                        )?;
                        let kind = fa_model::dimension_kind(&spec.dimension).ok_or_else(|| {
                            KernelError::Corrupt(format!(
                                "dimension requirement names unregistered kind `{}`",
                                spec.dimension
                            ))
                        })?;
                        if spec.required {
                            requirements.insert((spec.account, kind.id));
                        } else {
                            requirements.remove(&(spec.account, kind.id));
                        }
                    }
                    fa_journal::dimension::SCHEMA_CHANGE_DIMENSION_CONSTRAINT => {
                        let spec = fa_journal::dimension::DimensionConstraintSpec::decode(
                            canonical_bytes,
                        )?;
                        let kind = fa_model::dimension_kind(&spec.dimension).ok_or_else(|| {
                            KernelError::Corrupt(format!(
                                "dimension constraint names unregistered kind `{}`",
                                spec.dimension
                            ))
                        })?;
                        if spec.allowed.is_none() && spec.forbidden.is_empty() {
                            constraints.remove(&(spec.account, kind.id));
                        } else {
                            constraints.insert(
                                (spec.account, kind.id),
                                fa_notary::scenario::ScenarioDimensionConstraint {
                                    account: spec.account,
                                    dimension_id: kind.id,
                                    allowed: spec.allowed,
                                    forbidden: spec.forbidden,
                                },
                            );
                        }
                    }
                    _ => {}
                }
            }

            let mut prefix_associations = Vec::new();
            for (created_at, _, entry) in &entries {
                if entry.proposal.legs.is_empty() {
                    continue;
                }
                for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
                    if leg.dimension_set.is_empty() {
                        continue;
                    }
                    let Ok(leg_ordinal) = u16::try_from(ordinal) else {
                        return Ok(Err(crate::scenario::portable::refused(
                            "prefix leg ordinal exceeds u16 bound",
                        )));
                    };
                    for &(dim_id, value_vid) in &leg.dimension_set {
                        if dim_id == fa_model::LEGAL_ENTITY_DIMENSION {
                            return Ok(Err(crate::scenario::portable::refused(
                                "legal-entity dimensions rely on genesis BookSpec, outside native-original-additive-dimensioned:v1",
                            )));
                        } else if fa_model::dimension_kind_of(dim_id).is_some() {
                            if !value_vid_to_key
                                .get(&value_vid)
                                .is_some_and(|(id, _)| *id == dim_id)
                            {
                                return Ok(Err(crate::scenario::portable::refused(
                                    "prefix leg names a dimension value absent at the fork",
                                )));
                            }
                        } else if dim_id == fa_model::PARTY_DIMENSION {
                            if !party_by_value_vid.contains_key(&value_vid) {
                                return Ok(Err(crate::scenario::portable::refused(
                                    "prefix leg names a party absent at the fork",
                                )));
                            }
                        } else {
                            return Ok(Err(crate::scenario::portable::refused(
                                "prefix leg names an unsupported dimension identifier",
                            )));
                        }
                    }
                    prefix_associations.push(
                        fa_notary::scenario::ScenarioPrefixDimensionAssociation {
                            commit_seq: created_at.0,
                            entry_digest: entry.entry_digest,
                            leg_ordinal,
                            dimensions: leg.dimension_set.clone(),
                        },
                    );
                }
            }
            prefix_associations.sort_by(|a, b| {
                (a.commit_seq, a.entry_digest, a.leg_ordinal).cmp(&(
                    b.commit_seq,
                    b.entry_digest,
                    b.leg_ordinal,
                ))
            });

            let mut plan_associations = Vec::new();
            for planned in selected_plans {
                let proposal = planned.intent.proposal();
                let day = proposal.effective_date.0;
                for (ordinal, leg) in proposal.legs.iter().enumerate() {
                    let Ok(leg_ordinal) = u16::try_from(ordinal) else {
                        return Ok(Err(crate::scenario::portable::refused(
                            "planned leg ordinal exceeds u16 bound",
                        )));
                    };
                    for &(dim_id, value_vid) in &leg.dimension_set {
                        if dim_id == fa_model::LEGAL_ENTITY_DIMENSION {
                            return Ok(Err(crate::scenario::portable::refused(
                                "legal-entity dimensions rely on genesis BookSpec, outside native-original-additive-dimensioned:v1",
                            )));
                        } else if fa_model::dimension_kind_of(dim_id).is_some() {
                            let Some(key) = value_vid_to_key
                                .get(&value_vid)
                                .filter(|(id, _)| *id == dim_id)
                            else {
                                return Ok(Err(crate::scenario::portable::refused(
                                    "selected Plan leg names a dimension value absent at the fork",
                                )));
                            };
                            let declared = &values_by_key[key];
                            if declared.valid_from.is_some_and(|from| day < from)
                                || declared.valid_to.is_some_and(|to| day >= to)
                            {
                                return Ok(Err(crate::scenario::portable::refused(
                                    "selected Plan leg names a dimension value outside its effective window at the fork",
                                )));
                            }
                            if let Some(constraint) = constraints.get(&(leg.account_ref, dim_id))
                            {
                                let permitted = constraint
                                    .allowed
                                    .as_ref()
                                    .is_none_or(|list| list.binary_search(&declared.code).is_ok())
                                    && constraint.forbidden.binary_search(&declared.code).is_err();
                                if !permitted {
                                    return Ok(Err(crate::scenario::portable::refused(
                                        "selected Plan leg violates an account dimension constraint at the fork",
                                    )));
                                }
                            }
                        } else if dim_id == fa_model::PARTY_DIMENSION {
                            if !party_by_value_vid.contains_key(&value_vid) {
                                return Ok(Err(crate::scenario::portable::refused(
                                    "selected Plan leg names a party absent at the fork",
                                )));
                            }
                        } else {
                            return Ok(Err(crate::scenario::portable::refused(
                                "selected Plan leg names an unsupported dimension identifier",
                            )));
                        }
                    }
                    for &(req_account, req_dim) in &requirements {
                        if req_account == leg.account_ref
                            && !leg.dimension_set.iter().any(|(id, _)| *id == req_dim)
                        {
                            return Ok(Err(crate::scenario::portable::refused(
                                "selected Plan leg omits a dimension required on its account at the fork",
                            )));
                        }
                    }
                    if subledger_controls.contains(&leg.account_ref)
                        && !leg
                            .dimension_set
                            .iter()
                            .any(|(id, _)| *id == fa_model::PARTY_DIMENSION)
                    {
                        return Ok(Err(crate::scenario::portable::refused(
                            "selected Plan leg on a native subledger control omits its party dimension at the fork",
                        )));
                    }
                    if !leg.dimension_set.is_empty() {
                        plan_associations.push(
                            fa_notary::scenario::ScenarioPlanDimensionAssociation {
                                plan_record: planned.record,
                                leg_ordinal,
                                dimensions: leg.dimension_set.clone(),
                            },
                        );
                    }
                }
            }

            Ok(Ok(fa_notary::scenario::ScenarioDimensionHistory {
                book_id,
                fork_at: fork_at.0,
                values: values_by_key.into_values().collect(),
                requirements: requirements.into_iter().collect(),
                constraints: constraints.into_values().collect(),
                parties: parties.into_values().collect(),
                subledger_controls: subledger_controls.into_iter().collect(),
                prefix_associations,
                plan_associations,
            }))
        })
    }

    pub(crate) fn finish_scenario_math_bundle(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        prepared: crate::scenario::portable::PreparedScenarioMath,
    ) -> Outcome<ProducedBundle> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Produce,
                    "producing conditional scenario mathematics",
                )
            })
            .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let at = match self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|current| current.at()))
        })? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let commitment = capability
            .commitment()
            .map_err(|error| KernelError::Corrupt(format!("capability commitment: {error}")))?;
        Ok(Ok(prepared.sign(
            principal,
            at,
            commitment,
            &self.signer,
        )?))
    }

    /// Produce an evidence bundle against the journaled state `state`
    /// (default: the latest) and its detached production receipt
    /// ([`crate::Book::produce_bundle`] states the contract). `produce`
    /// admission, currency and revocation are checked before the journal is
    /// read; each cited document is read as `capability` may see it,
    /// decided before any read of its bytes.
    pub async fn produce_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        request: &fa_notary::BundleRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        // Admission judges the operation's actual reads, not just its
        // output scope (doctrine 8). Even an account interval or an older
        // state verifies the complete checkpointed journal and checkpoint
        // against HEAD; cited-document reads also inspect current metadata.
        // Until those paths can be bounded, every scope caveat must be
        // judged against whole-book HEAD before any storage observation.
        let reach = fa_policy::Reach::whole_book(true);
        // A production writes nothing, so it is admitted as a read: an
        // Agent-profile capability holding `produce` may produce.
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Produce,
                    "producing a proof bundle",
                )
            })
            .and_then(|()| fa_policy::reach(capability, &reach, None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        // A bundle discloses its scope's entries (every leaf of a Prefix
        // scope), so producing one also needs whole-book read authority, as
        // a proof export does: `produce` alone never discloses the journal.
        let at = self.head(cx)?;
        if let Err(denial) = fa_policy::current(capability, at) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        // Not revoked (fa-bcd), before the journal is read.
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::policy::capability_admitted(
                db, book, capability,
            )?)
        })? {
            return Ok(Err(refusal));
        }
        let commitment = capability
            .commitment()
            .map_err(|e| KernelError::Corrupt(format!("capability commitment: {e}")))?;
        let pin = capability.known_at_pin();
        let basis = self.query(cx, |db, book| {
            Ok(bundle_basis_at(db, cx, book, &self.signer, state, pin)?)
        })?;
        let (journal, checkpoint) = match basis {
            None => return Ok(Ok(None)),
            Some(Err(refusal)) => return Ok(Err(refusal)),
            Some(Ok(basis)) => basis,
        };
        let cited = match fa_notary::bundle::cited_documents(&journal, request)? {
            Ok(cited) => cited,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let cited_order = cited.clone();
        let mut documents = BTreeMap::new();
        let inline_documents = request.inline_documents;
        let query = cx.query();
        for oid in cited {
            query.checkpoint().map_err(BookError::Context)?;
            let read = query
                .with_restriction_async(fa_journal::read_document_for_with(
                    &mut self.db,
                    cx,
                    &self.context,
                    capability,
                    &reach,
                    &self.blobs,
                    oid,
                    |record| {
                        if inline_documents
                            && record.size > fa_notary::MAX_INLINE_DOCUMENT_BYTES as u64
                        {
                            return Err(fa_notary::bundle::inline_document_limit(
                                &oid,
                                record.size,
                            ));
                        }
                        Ok(())
                    },
                ))
                .await?;
            match read {
                Ok(read) => {
                    documents.insert(oid, read);
                }
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        // A balance over migration-run entries is proved in v2, which needs
        // each run's immutable body (fa-e00).
        let run_bodies = match self.query(cx, |db, _book| {
            Ok(fa_notary::migration_balance::bundle_run_bodies(
                db, &journal, request,
            )?)
        })? {
            Ok(bodies) => bodies,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // The approvals the in-scope entries cite ride the bundle (format
        // 1.1, fa-kae): whole-book read, admitted above, covers them.
        let cited_approvals = match fa_notary::bundle::cited_approvals(&journal, request)? {
            Ok(cited) => cited,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let approvals = self.query(cx, |db, _book| {
            Ok(fa_journal::policy::approval_records(db, &cited_approvals)?)
        })?;
        let bundle = match fa_notary::bundle::assemble_with_runs(
            &journal,
            &checkpoint,
            request,
            &documents,
            &run_bodies,
            &approvals,
        )? {
            Ok(bundle) => bundle,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let receipt = fa_notary::ProductionReceipt::sign(
            fa_notary::ReceiptBody {
                bundle_digest: bundle.digest,
                producer_principal: principal,
                produced_at_seq: at,
                capability_commitment: commitment,
                time_evidence_oid: checkpoint.checkpoint.body.time_evidence_oid,
            },
            &self.signer,
        )
        .map_err(|e| KernelError::Corrupt(e.to_string()))?
        .canonical_bytes()
        .map_err(|e| KernelError::Model(e.into()))?;
        Ok(Ok(Some(ProducedBundle {
            bundle,
            receipt,
            checkpoint,
            documents: cited_order,
        })))
    }

    /// Export a portable proof from a supported recorded checkpoint, under
    /// current read and produce authority. Export never mutates the book.
    pub fn export_proof(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        request: crate::ProofRequest,
    ) -> Outcome<crate::ProofArtifact> {
        self.query(cx, |db, book| {
            crate::proof::export(db, cx, book, &self.signer, principal, capability, request)
        })
    }

    /// Derive migration visibility witness cells at an exact recorded state.
    /// [`crate::Book::migration_balance_requests`] states the disclosure and
    /// admission contract; this read never changes the journal.
    pub fn migration_balance_requests(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: fa_model::Oid,
        account: Option<VId>,
        effective_through: fa_time::DateDay,
    ) -> Outcome<Vec<fa_notary::BalanceRequest>> {
        self.query(cx, |db, book| {
            crate::proof::migration_balance_requests(
                db,
                cx,
                book,
                &self.signer,
                principal,
                capability,
                crate::proof::MigrationBalanceSelection {
                    state,
                    account,
                    effective_through,
                },
            )
        })
    }

    /// Export the complete record-bearing suffix between two recorded
    /// states (plan §13.2); [`crate::Book::export_suffix`] states the contract.
    pub fn export_suffix(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        request: crate::SuffixRequest,
    ) -> Outcome<crate::SuffixArtifact> {
        self.query(cx, |db, book| {
            crate::proof::export_suffix(db, cx, book, &self.signer, principal, capability, request)
        })
    }

    /// Cosign a recorded state's signed checkpoint with `witness` (plan
    /// §13.5); [`crate::Book::witness_checkpoint`] states the contract.
    pub fn witness_checkpoint(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        witness: &fa_notary::SigningKey,
        request: crate::WitnessRequest<'_>,
    ) -> Outcome<crate::Witnessed> {
        self.query(cx, |db, book| {
            crate::proof::witness(
                db,
                cx,
                book,
                &self.signer,
                principal,
                capability,
                witness,
                request,
            )
        })
    }

    pub fn open_items(
        &self,
        cx: &PurposeContexts,
        account: Option<VId>,
        known_at: Option<CommitSeq>,
    ) -> Result<Vec<OpenItem>, BookError> {
        self.query(cx, |db, book| {
            if let Ok(mut history) = self.open_item_history.try_lock() {
                return Ok(fa_registers::open_items::open_items_carried(
                    db,
                    &cx.query(),
                    book,
                    account,
                    known_at,
                    &mut history,
                )?);
            }
            Ok(fa_registers::open_items(db, book, account, known_at)?)
        })
    }

    /// Resolve open items and their displayed account metadata at one sequence.
    pub fn open_items_report(
        &self,
        cx: &PurposeContexts,
        account: Option<VId>,
        known_at: Option<CommitSeq>,
    ) -> Result<crate::OpenItemsReport, BookError> {
        self.query(cx, |db, book| {
            if let Ok(mut history) = self.open_item_history.try_lock() {
                return Ok(fa_registers::open_items::open_items_report_carried(
                    db,
                    &cx.query(),
                    book,
                    account,
                    known_at,
                    &mut history,
                )?);
            }
            Ok(fa_registers::open_items::open_items_report(
                db, book, account, known_at,
            )?)
        })
    }

    /// Fold cost-basis lots and `RELIEVES {quantity, cost}` edges for an `AnyUnit` account (plan §6.5, `fa-2ly`).
    pub fn lots(
        &self,
        cx: &PurposeContexts,
        account: VId,
        effective_through: Option<DateDay>,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_registers::LotsReport, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::lots(
                db,
                book,
                account,
                effective_through,
                known_at,
            )?)
        })
    }

    /// Refold shared daily usage from retained native admission history under
    /// current whole-book read and verify authority. Historical selection never
    /// restores a revoked or expired capability.
    pub async fn verify_usage(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::UsageVerification> {
        if let Err(denial) =
            fa_policy::admit_read(capability, capability.holder(), self.context.book_id)
                .and_then(|()| {
                    fa_policy::require(capability, fa_policy::Op::Verify, "verifying daily usage")
                })
                .and_then(|()| {
                    fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None)
                })
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let head = match fa_journal::policy::current_at(&self.db, &self.context, capability)? {
            Ok(current) => current.at(),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let basis = known_at.unwrap_or(head);
        if basis > head {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::refusal::exit::USAGE,
                format!(
                    "usage verification prefix {} exceeds the current head {}",
                    basis.0, head.0
                ),
                "plan §7.1 / §14.2 (usage is checked at one recorded prefix)",
                format!("select a recorded sequence at or before {}", head.0),
            )));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            if let Err(refusal) =
                fa_journal::policy::admit_reads(db, book, capability.holder(), capability)?
            {
                return Ok(Err(refusal));
            }
            Ok(Ok(fa_journal::usage::verify_usage(
                db,
                cx,
                book,
                Some(basis),
            )?))
        })
    }

    /// Verify the immutable leg projection at one committed prefix without writes.
    pub fn verify_projections(
        &self,
        cx: &PurposeContexts,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_journal::ProjectionVerification, BookError> {
        self.query(cx, |db, book| {
            let mut verification = fa_journal::verify_projections(db, book, known_at)?;
            verification
                .drift
                .extend(crate::statement_definition::verify_at(
                    db,
                    &cx.query(),
                    book,
                    verification.known_at,
                )?);
            verification
                .drift
                .extend(crate::cash_flow_policy_activation::verify_at(
                    db,
                    &cx.query(),
                    book,
                    verification.known_at,
                )?);
            Ok(verification)
        })
    }

    pub fn verify_open_items(
        &self,
        cx: &PurposeContexts,
    ) -> Result<OpenItemVerification, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::verify_open_items(db, book, None)?)
        })
    }

    pub fn verify_availability(
        &self,
        cx: &PurposeContexts,
    ) -> Result<AvailabilityVerification, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::verify_availability(db, book, None)?)
        })
    }

    pub fn verify_schedules(
        &self,
        cx: &PurposeContexts,
    ) -> Result<fa_journal::ScheduleVerification, BookError> {
        self.query(cx, |db, book| {
            let mut verification = fa_journal::verify_schedules(db, book)?;
            let recurring = fa_journal::recurring::verify_recurring(db, cx, book)?;
            verification.schedules_checked += recurring.schedules_checked;
            verification.executed += recurring.executed;
            verification.cancelled += recurring.cancelled;
            verification.drift.extend(recurring.drift);
            let assets = fa_journal::asset_cost::verify_asset_schedules(db, cx, book)?;
            verification.schedules_checked += assets.schedules_checked;
            verification.executed += assets.executed;
            verification.drift.extend(assets.drift);
            Ok(verification)
        })
    }

    /// Recompute every FX-valued entry recorded at or before `known_at`
    /// (the head when `None`) from the Rate documents it cites (plan §15.3
    /// `fa verify fx-conversion`). Read-only.
    pub fn verify_fx_conversions(
        &self,
        cx: &PurposeContexts,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_journal::FxConversionVerification, BookError> {
        self.query(cx, |db, book| {
            let at = match known_at {
                Some(at) => at,
                None => db.frontier().map_err(KernelError::from)?,
            };
            Ok(fa_journal::verify_fx_conversions(db, cx, book, at)?)
        })
    }

    /// Compare period projections with retained declarations and transitions.
    /// This does not load or validate complete native Entry history; use
    /// [`Self::verify_periods_with_history`] for complete history verification.
    pub fn verify_periods(
        &self,
        cx: &PurposeContexts,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_journal::PeriodVerification, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_journal::verify_periods(db, book, known_at)?)
        })
    }

    /// Verify native Entry integrity and period projections at one captured
    /// prefix, loading complete retained history under current read authority.
    /// No journal commit or projection repair is performed.
    pub async fn verify_periods_with_history(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::PeriodHistoryVerification> {
        Ok(fa_journal::verify_periods_with_history(
            &mut self.db,
            cx,
            &self.context,
            principal,
            capability,
            known_at,
        )
        .await?)
    }

    pub fn explain_balance(
        &self,
        cx: &PurposeContexts,
        account: VId,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Result<BalanceExplanation, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::explain_balance(
                db, book, account, period, known_at,
            )?)
        })
    }

    /// A registered Lantern procedure over the trunk under the query
    /// context: the snapshot is read once, then the procedure folds it under
    /// its meter alone, with no clock, entropy, network or filesystem
    /// capability. It stops at the first charge past `budget`, or once the
    /// query context is cancelled, and returns no finding (fa-1tvm).
    pub fn run_procedure(
        &self,
        cx: &PurposeContexts,
        procedure: &dyn fa_lantern::Procedure,
        known_at: Option<CommitSeq>,
        effective_through: Option<fa_time::DateDay>,
        budget: Option<u64>,
    ) -> Result<fa_lantern::ProcedureRun, BookError> {
        self.query(cx, |db, book| {
            let snapshot =
                fa_lantern::Snapshot::read(db, &cx.query(), book, known_at, effective_through)?;
            Ok(fa_lantern::run_over_metered(
                &snapshot,
                book,
                procedure,
                budget,
                Some(&cx.query()),
            )?)
        })
    }

    /// Enforce Doctrine #8 (authorization precedes observation) for whole-book
    /// projection-index reads before touching the commit stream or snapshot.
    pub(crate) fn admit_whole_book_projection_read(
        db: &fgdb::Database<V>,
        book: &fa_journal::BookContext,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Result<Result<(), fa_journal::Refusal>, BookError> {
        if let Err(refusal) =
            fa_journal::policy::admit_reads(db, book, capability.holder(), capability)?
        {
            return Ok(Err(refusal));
        }
        if let Err(denial) = fa_policy::reach(
            capability,
            &fa_policy::Reach {
                branch: Some(fa_model::Id128::TRUNK),
                observes: known_at.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
                periods: None,
                through: None,
                accounts: None,
            },
            None,
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        Ok(Ok(()))
    }

    /// Incrementally advance a derived bitemporal Z-set projection index via
    /// `delta_since` through `target` (`fa-r8zg.8`, `FA-INV-04`).
    pub fn advance_projection_index(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        index: &mut fa_registers::BitemporalProjectionIndex,
        target: Option<CommitSeq>,
    ) -> Outcome<fa_registers::ProjectionWork> {
        self.query(cx, |db, book| {
            if let Err(refusal) =
                Self::admit_whole_book_projection_read(db, book, capability, target)?
            {
                return Ok(Err(refusal));
            }
            Ok(Ok(index.advance_from_db(db, book, target)?))
        })
    }

    /// Deterministically rebuild a derived bitemporal Z-set projection index
    /// from the immutable journal through `known_at` (`FA-INV-04`, `fa-r8zg.8`).
    pub fn rebuild_projection_index(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::BitemporalProjectionIndex> {
        self.query(cx, |db, book| {
            if let Err(refusal) =
                Self::admit_whole_book_projection_read(db, book, capability, known_at)?
            {
                return Ok(Err(refusal));
            }
            Ok(Ok(
                fa_registers::BitemporalProjectionIndex::rebuild_from_db(db, book, known_at)?,
            ))
        })
    }

    /// Query active valid-time `CONTROLS` / `OWNS` / `RELATED_TO` edges from
    /// an indexed Z-set projection in `O(log N + |tail| + |output|)`.
    pub fn query_projection_controls(
        index: &fa_registers::BitemporalProjectionIndex,
        branch_id: fa_model::Id128,
        known_at: CommitSeq,
        effective_day: DateDay,
    ) -> Result<
        (
            Vec<fa_registers::IndexedRelationship>,
            fa_registers::ProjectionWork,
        ),
        BookError,
    > {
        Ok(fa_lantern::projection::query_active_controls(
            index,
            branch_id,
            known_at,
            effective_day,
        )?)
    }

    /// Prove bit-for-bit equivalence between an incrementally maintained Z-set
    /// index, a fresh `rebuild_from_db`, and a full `Snapshot::read` refold.
    pub fn verify_projection_index(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        index: &fa_registers::BitemporalProjectionIndex,
        known_at: Option<CommitSeq>,
        effective_from: Option<DateDay>,
        effective_through: Option<DateDay>,
    ) -> Outcome<fa_registers::ProjectionSlice> {
        self.query(cx, |db, book| {
            if let Err(refusal) =
                Self::admit_whole_book_projection_read(db, book, capability, known_at)?
            {
                return Ok(Err(refusal));
            }
            let seq = fa_registers::resolve_known_at(db, known_at)?;
            let _ = index.verify_against_full_refold(
                db,
                book,
                fa_model::Id128::TRUNK,
                seq,
                effective_from,
                effective_through,
            )?;
            let snapshot =
                fa_lantern::Snapshot::read(db, &cx.query(), book, Some(seq), effective_through)?;
            Ok(Ok(fa_lantern::projection::verify_projection_equivalence(
                index,
                &snapshot,
                effective_from,
                effective_through,
            )?))
        })
    }

    /// Build a deterministic flow-of-funds exhibit (Markdown flowchart + zero-float SVG)
    /// over the money-flow projection anchored at `account` and `source` (`fa-cet`, `fa-949`).
    pub fn flow_of_funds_exhibit(
        &self,
        cx: &PurposeContexts,
        account: VId,
        source: VId,
        known_at: Option<CommitSeq>,
        effective_through: Option<fa_time::DateDay>,
    ) -> Result<fa_statements::render::FlowOfFundsExhibit, BookError> {
        self.query(cx, |db, book| {
            let snapshot =
                fa_lantern::Snapshot::read(db, &cx.query(), book, known_at, effective_through)?;
            let mut legs = fa_lantern::projection::flow_legs(&snapshot)?;
            let source_legs: Vec<_> = legs
                .iter()
                .filter(|leg| leg.entry == source && (leg.to == account || leg.from == account))
                .cloned()
                .collect();
            let Some(first_source) = source_legs.first() else {
                return Err(BookError::Lantern(fa_lantern::LanternError::Parameter {
                    procedure: "trace".into(),
                    name: "source".into(),
                    message: "source entry has no flow leg touching the traced account".into(),
                }));
            };
            let unit_id = first_source.unit_id;
            let source_date = first_source.effective_date;
            let unit = book.units.get(fa_money::UnitId(unit_id)).ok_or_else(|| {
                BookError::Lantern(fa_lantern::LanternError::Parameter {
                    procedure: "trace".into(),
                    name: "unit".into(),
                    message: format!("unregistered unit {unit_id}"),
                })
            })?;
            legs.sort_by_key(|leg| {
                (
                    leg.effective_date,
                    leg.recorded,
                    leg.entry,
                    leg.from,
                    leg.to,
                )
            });
            let mut reachable = std::collections::BTreeSet::from([account]);
            for leg in &source_legs {
                reachable.insert(leg.from);
                reachable.insert(leg.to);
            }
            let mut selected = Vec::new();
            for leg in legs {
                if leg.unit_id != unit_id || leg.effective_date < source_date {
                    continue;
                }
                if leg.entry == source || leg.to == account || reachable.contains(&leg.from) {
                    reachable.insert(leg.from);
                    reachable.insert(leg.to);
                    selected.push(leg);
                }
            }
            let code_and_label = |vid: VId| -> (String, String) {
                snapshot
                    .accounts
                    .get(&vid)
                    .map(|row| (row.code.clone(), row.name.clone()))
                    .unwrap_or_else(|| (format!("{:032x}", vid.0), "account".to_string()))
            };
            let mut edge_map: std::collections::BTreeMap<
                (String, String),
                (i128, std::collections::BTreeSet<VId>),
            > = std::collections::BTreeMap::new();
            let mut node_map: std::collections::BTreeMap<String, (String, i128, i128)> =
                std::collections::BTreeMap::new();
            for leg in selected {
                let (from_code, from_label) = code_and_label(leg.from);
                let (to_code, to_label) = code_and_label(leg.to);
                let from_node = node_map
                    .entry(from_code.clone())
                    .or_insert_with(|| (from_label, 0, 0));
                from_node.2 = from_node
                    .2
                    .checked_add(leg.mantissa)
                    .ok_or(BookError::Lantern(fa_lantern::LanternError::Overflow(
                        "flow-of-funds outflow overflow",
                    )))?;
                let to_node = node_map
                    .entry(to_code.clone())
                    .or_insert_with(|| (to_label, 0, 0));
                to_node.1 = to_node
                    .1
                    .checked_add(leg.mantissa)
                    .ok_or(BookError::Lantern(fa_lantern::LanternError::Overflow(
                        "flow-of-funds inflow overflow",
                    )))?;
                let edge = edge_map
                    .entry((from_code, to_code))
                    .or_insert_with(|| (0, std::collections::BTreeSet::new()));
                edge.0 = edge.0.checked_add(leg.mantissa).ok_or(BookError::Lantern(
                    fa_lantern::LanternError::Overflow("flow-of-funds edge overflow"),
                ))?;
                edge.1.insert(leg.entry);
            }
            let nodes: Vec<fa_statements::render::FlowOfFundsNode> = node_map
                .into_iter()
                .map(|(code, (label, total_inflow, total_outflow))| {
                    fa_statements::render::FlowOfFundsNode {
                        code,
                        label,
                        total_inflow,
                        total_outflow,
                    }
                })
                .collect();
            let edges: Vec<fa_statements::render::FlowOfFundsEdge> = edge_map
                .into_iter()
                .map(|((from_code, to_code), (amount_mantissa, entries))| {
                    fa_statements::render::FlowOfFundsEdge {
                        from_code,
                        to_code,
                        amount_mantissa,
                        entry_count: entries.len() as u64,
                    }
                })
                .collect();
            fa_statements::render::render_flow_of_funds_diagram(
                book.book_id,
                snapshot.coordinate.known_at.0,
                &unit.code,
                unit.scale,
                &nodes,
                &edges,
            )
            .map_err(|e| {
                BookError::Lantern(fa_lantern::LanternError::Parameter {
                    procedure: "trace".into(),
                    name: "render".into(),
                    message: e.to_string(),
                })
            })
        })
    }

    pub fn trial_balance(
        &self,
        cx: &PurposeContexts,
        periods: &[String],
    ) -> Result<TrialBalance, BookError> {
        self.trial_balance_at(cx, periods, None)
    }

    /// Load the authoritative source history for a monetary workflow. Both
    /// Read and the actual operation must cover the whole current book before
    /// any frontier or history observation. In particular, a saved review is
    /// not authority, and an approver needs no manufactured Post permission.
    /// Loading a checkpoint-opened delta window changes no journal state.
    pub(crate) async fn prepare_source_history(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        op: fa_policy::Op,
        legs: &[(fa_money::UnitId, i128)],
    ) -> Outcome<()> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::admit_for_post(
                    capability,
                    &fa_policy::Intent {
                        principal,
                        trunk: true,
                        op,
                        book: self.context.book_id,
                        legs,
                    },
                )
            })
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = query.with_restriction(|| {
            fa_journal::policy::current_at(&self.db, &self.context, capability)
                .map(|current| current.map(|_| ()))
        })? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        query.checkpoint().map_err(BookError::Context)?;
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|_| ()))
        })
    }

    /// Prepare retained history for an admitted report without publishing.
    /// An older label registry needs its native Book creation record; an
    /// explicit historical selector may also require loading past a checkpoint.
    /// Current authority to read the whole book at the selected recorded
    /// prefix is checked before observation and again after loading. A
    /// known-at caveat permits an explicit prefix within its bound; account,
    /// period and effective scopes still refuse whole-history hydration.
    /// Selected context integrity remains the report's
    /// responsibility: a later forged mirror cannot invalidate an intact
    /// earlier selected prefix. Current compiled-registry HEAD reads do not
    /// load history.
    pub async fn prepare_report_history(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<()> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::reach(
                    capability,
                    &fa_policy::Reach {
                        observes: known_at
                            .map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
                        ..fa_policy::Reach::whole_book(true)
                    },
                    None,
                )
            })
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let head = match fa_journal::policy::current_at(&self.db, &self.context, capability)? {
            Ok(current) => current.at(),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let selected = known_at.unwrap_or(head);
        if selected > head {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::refusal::exit::USAGE,
                format!(
                    "report prefix {} exceeds the current head {}",
                    selected.0, head.0,
                ),
                "plan §7.1 / §13.6 (reports select one retained prefix)",
                format!("select a recorded sequence at or before {}", head.0),
            )));
        }
        let needs_history = query.with_restriction(|| -> Result<bool, BookError> {
            if selected < head {
                return Ok(true);
            }
            let row = self
                .db
                .vertex_at(fa_journal::rows::book_root(), head)
                .map_err(KernelError::from)?;
            let stored = row.as_ref().and_then(|row| {
                fa_journal::rows::prop(row, fa_model::symbols::property::SYMBOLS_DIGEST)
            });
            Ok(
                !matches!(stored, Some(fgdb_types::CanonicalScalar::Bytes(bytes))
                if bytes.as_slice() == self.context.symbols.digest().0),
            )
        })?;
        if needs_history
            && let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await?
        {
            return Ok(Err(refusal));
        }
        query.checkpoint().map_err(BookError::Context)?;
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|_| ()))
        })
    }

    /// Certify a stock/activity trial balance at a fixed retained snapshot.
    /// The current whole-book embedded-owner authority is explicit in the
    /// certificate. Creating this artifact does not advance the journal.
    pub fn certify_trial_balance(
        &self,
        cx: &PurposeContexts,
        selection: crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedTrialBalance> {
        self.query(cx, |db, book| {
            crate::certificate::certify(db, cx, book, selection, known_at)
        })
    }

    /// Certify against history already resident in this handle. After opening
    /// a checkpoint, use [`Self::certify_report_with_history`] to load it.
    pub fn certify_report(
        &self,
        cx: &PurposeContexts,
        selection: crate::ReportSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        self.query(cx, |db, book| {
            crate::certificate::certify_report(db, cx, book, selection, known_at)
        })
    }

    /// Certify under current whole-book Read and Produce authority. Functional
    /// source verification checks every entry birth, even for a HEAD report
    /// whose compiled symbols are current. A checkpoint can serve the visible
    /// rows without having those births in its resident delta window.
    pub async fn certify_report_with_history(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        selection: crate::ReportSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        if selection.uses_functional_valuations() {
            let at = match self
                .prepare_functional_report(cx, principal, capability, known_at, true)
                .await?
            {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let result = self.certify_report(cx, selection, Some(at))?;
            if let Err(refusal) =
                self.admit_functional_report(cx, principal, capability, Some(at), true)?
            {
                return Ok(Err(refusal));
            }
            return Ok(result);
        }
        if let Err(denial) =
            fa_policy::require(capability, fa_policy::Op::Produce, "certifying a report")
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self
            .prepare_report_history(cx, principal, capability, known_at)
            .await?
        {
            return Ok(Err(refusal));
        }
        let result = self.certify_report(cx, selection, known_at)?;
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.and(result))
        })
    }

    /// Evaluate a registered statement from journal payloads at one snapshot.
    /// Current and comparative columns use the same known-at and definition.
    pub fn statement(
        &self,
        cx: &PurposeContexts,
        selection: crate::StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::Statement> {
        self.query(cx, |db, book| {
            crate::statements::read(db, &cx.query(), book, selection, known_at)
        })
    }

    /// Bind a financial statement's definition, mapping and both columns to
    /// the retained historical journal and native input closure.
    pub fn certify_statement(
        &self,
        cx: &PurposeContexts,
        selection: crate::StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedStatement> {
        Ok(self
            .certify_report(cx, selection.into(), known_at)?
            .and_then(crate::statements::certified))
    }

    pub fn certify_statement_at_instant(
        &self,
        cx: &PurposeContexts,
        selection: crate::StatementSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedStatement> {
        Ok(self
            .certify_report_at_instant(cx, selection.into(), requested_utc_ns)?
            .and_then(crate::statements::certified))
    }

    /// Evaluate a regulatory schedule (plan §12.6) from journal payloads at
    /// one snapshot. Its columns fold as a statement of its kind does.
    pub fn regulatory_schedule(
        &self,
        cx: &PurposeContexts,
        selection: crate::RegulatorySelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::Statement> {
        self.query(cx, |db, book| {
            crate::statements::read_regulatory(db, &cx.query(), book, selection, known_at)
        })
    }

    /// Resolve a UTC instant from the journal's retained TimeEvidence at HEAD.
    /// The returned frontier and brackets describe the precision of the read.
    pub fn resolve_known_at_instant(
        &self,
        cx: &PurposeContexts,
        requested_utc_ns: u64,
    ) -> Outcome<fa_journal::InstantSelection> {
        self.query(cx, |db, book| {
            Ok(fa_journal::resolve_instant_at(
                db,
                &cx.query(),
                book,
                requested_utc_ns,
                None,
            )?)
        })
    }

    /// Certify an instant-selected report, including its original tick brackets.
    pub fn certify_trial_balance_at_instant(
        &self,
        cx: &PurposeContexts,
        selection: crate::TrialBalanceSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedTrialBalance> {
        self.query(cx, |db, book| {
            crate::certificate::certify_instant(db, cx, book, selection, requested_utc_ns)
        })
    }

    /// Certify any supported report with its original TimeEvidence resolution.
    pub fn certify_report_at_instant(
        &self,
        cx: &PurposeContexts,
        selection: crate::ReportSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedReport> {
        self.query(cx, |db, book| {
            crate::certificate::certify_report_instant(db, cx, book, selection, requested_utc_ns)
        })
    }

    /// Replay the exact historical output of any supported certificate family.
    pub fn replay_report(
        &self,
        cx: &PurposeContexts,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<crate::ReportOutput> {
        self.query(cx, |db, book| {
            crate::certificate::replay_report(db, cx, book, certificate)
        })
    }

    /// Replay every native input, then the exact accounting fold.
    pub fn replay_trial_balance(
        &self,
        cx: &PurposeContexts,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<TrialBalance> {
        self.query(cx, |db, book| {
            crate::certificate::replay(db, cx, book, certificate)
        })
    }

    /// Check whether later journal entries affect this report's selector.
    pub fn certificate_status(
        &self,
        cx: &PurposeContexts,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<crate::CertificateStatus> {
        self.query(cx, |db, book| {
            crate::certificate::status(db, cx, book, certificate)
        })
    }

    /// Record one AccessEvent at the current head (plan §9.7, bead fa-7dw):
    /// committed before the read it records observes the book. The caller
    /// decides which sessions are recorded.
    pub async fn record_access(
        &mut self,
        cx: &PurposeContexts,
        record: &crate::access_log::AccessRecord,
    ) -> Outcome<crate::access_log::RecordedAccess> {
        crate::access_log::record(&mut self.db, cx, &self.context, record).await
    }

    /// Every AccessEvent recorded after `since`, in recording order.
    pub async fn access_log(
        &self,
        cx: &PurposeContexts,
        since: CommitSeq,
    ) -> Result<Vec<crate::access_log::RecordedAccess>, BookError> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        crate::access_log::log(&self.db, &self.context, since)
    }

    /// Retain verified canonical certificate bytes under current `read` and
    /// `produce` authority. The presented principal must hold the capability;
    /// admission precedes certificate validation and storage, including retries.
    /// Scope caveats must admit the whole book at the current trunk head.
    ///
    /// This metadata publication has its own sequence but creates no journal
    /// Entry and leaves the report's original known-at coordinate unchanged.
    /// An Agent with explicit production authority may retain a certificate.
    pub async fn retain_certificate(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<crate::RetainedCertificate> {
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Produce,
                    "retaining a report certificate",
                )
            })
            .and_then(|()| fa_policy::admit_direct_write(capability))
            .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let at = self.head(cx)?;
        if let Err(denial) = fa_policy::current(capability, at) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::policy::capability_admitted(
                db, book, capability,
            )?)
        })? {
            return Ok(Err(refusal));
        }
        crate::certificate_store::retain(&mut self.db, cx, &self.context, &self.blobs, certificate)
            .await
    }

    /// Load a retained certificate by its full public content digest.
    /// Loading checks its immutable storage record (and fetches and verifies
    /// externally retained bytes); report replay separately verifies the
    /// historical input closure.
    pub async fn read_certificate(
        &self,
        cx: &PurposeContexts,
        digest: &[u8; 32],
    ) -> Outcome<crate::ReportCertificate> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        query
            .with_restriction_async(crate::certificate_store::read(
                &self.db,
                &query,
                &self.context,
                &self.blobs,
                digest,
            ))
            .await
    }

    /// A read is answered from the selected snapshot's maintained registers
    /// plus its exact bounded tail when available, else by the literal fold.
    /// Both give the same report, including historical reads (fa-715).
    pub fn trial_balance_at(
        &self,
        cx: &PurposeContexts,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Result<TrialBalance, BookError> {
        self.trial_balance_served_at(cx, periods, known_at)
            .map(|(report, _)| report)
    }

    /// Load the committed delta window back to the oldest maintained
    /// register or complete checkpoint cursor (fa-715, fa-9xf9). A store
    /// reopened from a checkpoint holds only its frontier, so without this
    /// a head read in a new process
    /// cannot fold the tail after a cursor and folds the journal literally.
    /// Admitted like [`AsyncBook::prepare_report_history`]: whole-book read
    /// authority, checked before anything is observed. A book without
    /// maintained cells or checkpoints loads nothing; an explicitly retired
    /// interval stays retired, and reads over it keep folding literally.
    pub async fn prepare_head_reads(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
    ) -> Outcome<()> {
        self.prepare_head_reads_through(cx, principal, capability, None)
            .await
    }

    pub(crate) async fn prepare_head_reads_through(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        through: Option<DateDay>,
    ) -> Outcome<()> {
        cx.query().checkpoint().map_err(BookError::Context)?;
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = fa_journal::policy::current_at(&self.db, &self.context, capability)? {
            return Ok(Err(refusal));
        }
        let oldest = self.query(cx, |db, book| {
            let mut periods = fa_journal::genesis::list_periods(db)?;
            if let Some(day) = through {
                periods.retain(|p| p.calendar_id == book.calendar.id && p.start <= day);
                // Period ends are exclusive. An as-of date inside a period
                // uses the literal fold and has no need for a delta window.
                if periods.iter().any(|p| p.end.0 > day.0.saturating_add(1)) {
                    return Ok(None);
                }
            }
            let mut oldest: Option<CommitSeq> = None;
            for period in periods {
                if let Some(cursor) = fa_registers::maintainer::cursor_with_context(
                    db,
                    &cx.query(),
                    book,
                    &period.code,
                )? {
                    oldest = Some(oldest.map_or(cursor, |seen: CommitSeq| seen.min(cursor)));
                }
            }
            Ok(oldest)
        })?;
        let Some(oldest) = oldest else {
            return Ok(Ok(()));
        };
        match self.db.ensure_delta_window(&cx.commit(), oldest).await {
            Ok(())
            | Err(fgdb::RebuildError::Index {
                error: fgdb_delta_types::IndexError::CursorRetired { .. },
                ..
            }) => Ok(Ok(())),
            Err(other) => Err(KernelError::Write(fgdb::WriteError::from(other)).into()),
        }
    }

    /// The period activity at the head and how it was served (plan §17).
    pub fn period_activity_served(
        &self,
        cx: &PurposeContexts,
        periods: &[String],
    ) -> Result<(TrialBalance, fa_registers::Served), BookError> {
        self.period_activity_served_at(cx, periods, None)
    }

    /// The trial balance at the head and how it was served: from
    /// maintained cells with their cursors and tail lengths, or literally
    /// with the reason (plan §17).
    pub fn trial_balance_served(
        &self,
        cx: &PurposeContexts,
        periods: &[String],
    ) -> Result<(TrialBalance, fa_registers::Served), BookError> {
        self.trial_balance_served_at(cx, periods, None)
    }

    /// Called after the facade admits the complete selected book. Metadata
    /// is reused only through its authenticated native prefix; contention
    /// keeps the independent literal source path and never blocks a read.
    pub(crate) fn trial_balance_served_at(
        &self,
        cx: &PurposeContexts,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Result<(TrialBalance, fa_registers::Served), BookError> {
        self.query(cx, |db, book| {
            if let Ok(mut history) = self.report_history.try_lock() {
                return Ok(fa_registers::trial_balance_served_at_carried(
                    db,
                    &cx.query(),
                    book,
                    periods,
                    known_at,
                    &mut history,
                )?);
            }
            Ok(fa_registers::trial_balance_served_at_with_context(
                db,
                &cx.query(),
                book,
                periods,
                known_at,
            )?)
        })
    }

    pub(crate) fn period_activity_served_at(
        &self,
        cx: &PurposeContexts,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Result<(TrialBalance, fa_registers::Served), BookError> {
        self.query(cx, |db, book| {
            if let Ok(mut history) = self.report_history.try_lock() {
                return Ok(fa_registers::period_activity_served_at_carried(
                    db,
                    &cx.query(),
                    book,
                    periods,
                    known_at,
                    &mut history,
                )?);
            }
            Ok(fa_registers::period_activity_served_at_with_context(
                db,
                &cx.query(),
                book,
                periods,
                known_at,
            )?)
        })
    }

    /// Complete periods use checked maintained cells and their exact tails;
    /// an interior civil-date cutoff retains the literal journal fold.
    pub fn balance_as_of(
        &self,
        cx: &PurposeContexts,
        day: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Result<TrialBalance, BookError> {
        self.balance_as_of_served(cx, day, known_at)
            .map(|(report, _)| report)
    }

    pub(crate) fn balance_as_of_served(
        &self,
        cx: &PurposeContexts,
        day: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Result<(TrialBalance, fa_registers::Served), BookError> {
        self.query(cx, |db, book| {
            let mut history = self.report_history.try_lock().ok();
            Ok(fa_registers::balance_as_of_served(
                db,
                &cx.query(),
                book,
                day,
                known_at,
                history.as_deref_mut(),
            )?)
        })
    }

    /// A read is answered from the selected snapshot's maintained registers
    /// plus its exact bounded tail when available, else by the literal fold.
    /// Both give the same report, including historical reads (fa-715).
    pub fn period_activity(
        &self,
        cx: &PurposeContexts,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Result<TrialBalance, BookError> {
        self.period_activity_served_at(cx, periods, known_at)
            .map(|(report, _)| report)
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
