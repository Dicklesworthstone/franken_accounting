//! Book handle sources, branch replay selection, and host file/stdin I/O
//! for the shared CLI and daemon dispatcher (extracted from `cli.rs`, `fa-r8zg.5`).

use core::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use fa::book::{Book, BookError, BookKeys, Entropy};
use fa::{
    RollForwardRequest, Statement, StatementSelection, SummaryRequest, TrialBalanceSelection,
};
use fa_journal::{Capability, Refusal};
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;

use super::{
    Fail, Out, Said, admit_whole_book_read, book_dir, keys_path, known_at_read_flag,
    prepare_native_certificate_history, principal, stamp, usage,
};

/// Where a command's book comes from.
pub enum Books<'a> {
    /// The directory `--book` (or `FA_BOOK`) names, opened for this one
    /// command while the command holds the book's writer lease.
    Dir,
    /// The same directory, with its writer lease taken only when a handler
    /// first opens the book: after the command's authority admission, so a
    /// refused launch-bound command never touches the book (fa-23r,
    /// authorization precedes observation). The lease is then held until the
    /// command ends.
    LeasedOnOpen {
        /// The registry's lease file name.
        lease: String,
        /// The holder note written into the lease.
        note: String,
        held: Option<crate::lease::Lease>,
    },
    /// The book a daemon holds open under its writer lease.
    Held { book: &'a mut Book, dir: PathBuf },
}

/// An open book: owned for one command, or lent by the daemon.
pub(crate) enum BookRef<'a> {
    Owned(Box<Book>),
    Held(&'a mut Book),
    /// Authorize against current trunk while reports read the materialized
    /// draft or scenario.
    Replay {
        source: Box<BookRef<'a>>,
        replay: Box<Book>,
    },
}

impl core::ops::Deref for BookRef<'_> {
    type Target = Book;
    fn deref(&self) -> &Book {
        match self {
            Self::Owned(b) => b,
            Self::Held(b) => b,
            Self::Replay { replay, .. } => replay,
        }
    }
}

impl core::ops::DerefMut for BookRef<'_> {
    fn deref_mut(&mut self) -> &mut Book {
        match self {
            Self::Owned(b) => b,
            Self::Held(b) => b,
            Self::Replay { replay, .. } => replay,
        }
    }
}

impl BookRef<'_> {
    /// The original token is checked against current trunk policy. It is
    /// never reissued, unbound or installed in the historical scratch book.
    pub(crate) fn read_scope(
        &self,
        principal: VId,
        capability: &Capability,
    ) -> fa::Outcome<fa::ReadScope<'_>> {
        match self {
            Self::Replay { source, replay } => {
                source.read_scope_for_replay(replay, principal, capability)
            }
            _ => Book::read_scope(self, principal, capability),
        }
    }

    /// Ordinary disk books may need history hydration. A materialized branch
    /// already has its complete source in memory;
    /// only its current authority and selected frontier need admission here.
    pub(crate) fn prepare_report_history(
        &mut self,
        principal: VId,
        capability: &Capability,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<()> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(principal, capability)? {
                Ok(scope) => Ok(scope.admit_whole_book(known_at)?.map(|_| ())),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::prepare_report_history(self, principal, capability, known_at)
    }

    pub(super) fn prepare_head_reads(
        &mut self,
        principal: VId,
        capability: &Capability,
    ) -> fa::Outcome<()> {
        if matches!(self, Self::Replay { .. }) {
            return self.prepare_report_history(principal, capability, None);
        }
        Book::prepare_head_reads(self, principal, capability)
    }

    pub(super) fn prepare_as_of_head_read(
        &mut self,
        principal: VId,
        capability: &Capability,
        day: DateDay,
    ) -> fa::Outcome<()> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(principal, capability)? {
                Ok(scope) => Ok(scope.admit_as_of(day, None)?.map(|_| ())),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::prepare_as_of_head_read(self, principal, capability, day)
    }

    pub(crate) fn prepare_native_certificate_history(
        &mut self,
        capability: &Capability,
        known_at: Option<CommitSeq>,
    ) -> Result<(), Fail> {
        if matches!(self, Self::Replay { .. }) {
            self.prepare_report_history(capability.holder(), capability, known_at)??;
            return Ok(());
        }
        prepare_native_certificate_history(self, capability, known_at)
    }

    pub(crate) fn functional_trial_balance(
        &mut self,
        capability: &Capability,
        selection: TrialBalanceSelection,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<fa::FunctionalTrialBalance> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.functional_trial_balance(&selection, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::functional_trial_balance(self, capability, selection, known_at)
    }

    pub(crate) fn consolidation(
        &self,
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &Capability,
    ) -> fa::Outcome<fa::consolidation::Consolidation> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.consolidation(period, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::consolidation(self, period, known_at, capability)
    }

    pub(crate) fn functional_consolidation(
        &mut self,
        principal: VId,
        capability: &Capability,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<fa::FunctionalConsolidation> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(principal, capability)? {
                Ok(scope) => scope.functional_consolidation(period, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::functional_consolidation(self, principal, capability, period, known_at)
    }

    pub(super) fn functional_statement(
        &mut self,
        principal: VId,
        capability: &Capability,
        selection: StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<Statement> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(principal, capability)? {
                Ok(scope) => scope.functional_statement(&selection, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::functional_statement(self, principal, capability, selection, known_at)
    }

    pub(crate) fn active_statement_definition(
        &self,
        capability: &Capability,
        name: &str,
        day: DateDay,
        known_at: CommitSeq,
    ) -> fa::Outcome<Option<fa::statement_definition::ActivatedStatementDefinition>> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.active_statement_definition(name, day, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::active_statement_definition(self, capability, name, day, known_at)
    }

    pub(crate) fn custom_statement(
        &self,
        capability: &Capability,
        selection: fa::CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<fa::CustomStatementReport> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.custom_statement(&selection, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::custom_statement(self, capability, selection, known_at)
    }

    pub(crate) fn functional_custom_statement(
        &mut self,
        capability: &Capability,
        mut selection: fa::CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<fa::CustomStatementReport> {
        if matches!(self, Self::Replay { .. }) {
            selection.functional = true;
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.custom_statement(&selection, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::functional_custom_statement(self, capability, selection, known_at)
    }

    pub(super) fn summary_trial_balance(
        &self,
        principal: VId,
        capability: &Capability,
        request: &SummaryRequest,
    ) -> fa::Outcome<fa::SummaryTrialBalance> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(principal, capability)? {
                Ok(scope) => scope.summary_trial_balance(request),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::summary_trial_balance(self, principal, capability, request)
    }

    pub(super) fn roll_forward(
        &self,
        principal: VId,
        capability: &Capability,
        request: &RollForwardRequest,
    ) -> fa::Outcome<fa::RollForward> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(principal, capability)? {
                Ok(scope) => scope.roll_forward(request),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::roll_forward(self, principal, capability, request)
    }

    pub(super) fn general_ledger(
        &self,
        principal: VId,
        capability: &Capability,
        request: &RollForwardRequest,
    ) -> fa::Outcome<fa::GeneralLedger> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(principal, capability)? {
                Ok(scope) => scope.general_ledger(request),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::general_ledger(self, principal, capability, request)
    }

    pub(super) fn explain_balance(
        &self,
        capability: &Capability,
        account: VId,
        period_code: &str,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<fa_registers::BalanceExplanation> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.explain_balance(account, period_code, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::explain_balance(self, capability, account, period_code, known_at)
    }

    pub(super) fn open_items_report(
        &self,
        capability: &Capability,
        account: Option<VId>,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<fa::OpenItemsReport> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.open_items_report(account, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::open_items_report(self, capability, account, known_at)
    }

    pub(super) fn open_items_as_of(
        &self,
        capability: &Capability,
        account: Option<VId>,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<fa::OpenItemSnapshot> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.open_items_as_of(account, effective_through, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::open_items_as_of(self, capability, account, effective_through, known_at)
    }

    pub(super) fn effective_date_aging(
        &self,
        capability: &Capability,
        account: Option<VId>,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
        buckets: &fa::AgingBuckets,
    ) -> fa::Outcome<fa::EffectiveDateAging> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => {
                    scope.effective_date_aging(account, effective_through, known_at, buckets)
                }
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::effective_date_aging(
            self,
            capability,
            account,
            effective_through,
            known_at,
            buckets,
        )
    }

    pub(super) fn due_date_aging(
        &self,
        capability: &Capability,
        account: Option<VId>,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
        buckets: &fa::AgingBuckets,
    ) -> fa::Outcome<fa::DueDateAging> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.due_date_aging(account, effective_through, known_at, buckets),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::due_date_aging(
            self,
            capability,
            account,
            effective_through,
            known_at,
            buckets,
        )
    }

    pub(super) fn lots(
        &self,
        capability: &Capability,
        account: VId,
        effective_through: Option<DateDay>,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<fa_registers::LotsReport> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.lots(account, effective_through, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::lots(self, capability, account, effective_through, known_at)
    }

    pub(super) fn period_transitions(
        &self,
        capability: &Capability,
        period_code: &str,
    ) -> fa::Outcome<Vec<fa_journal::PeriodTransitionRecord>> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.period_transitions(period_code),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::period_transitions(self, capability, period_code)
    }

    pub(super) fn explain_entry_lineage(
        &self,
        capability: &Capability,
        entry_vid: VId,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<Option<fa_journal::LineageReport>> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.explain_entry_lineage(entry_vid, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::explain_entry_lineage(self, capability, entry_vid, known_at)
    }

    pub(super) fn explain_entry_evidence(
        &self,
        capability: &Capability,
        entry_vid: VId,
    ) -> fa::Outcome<Option<fa_journal::EvidenceExplanation>> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.explain_entry_evidence(entry_vid),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::explain_entry_evidence(self, capability, entry_vid)
    }

    pub(crate) fn corroborated_tick_at(
        &self,
        capability: &Capability,
        at: CommitSeq,
    ) -> fa::Outcome<Option<fa_journal::Tick>> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.corroborated_tick_at(at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::corroborated_tick_at(self, capability, at)
    }

    pub(crate) fn query_native(
        &self,
        capability: &Capability,
        native: &fa::NativeQuery,
        known_at: CommitSeq,
        period: Option<&str>,
    ) -> fa::Outcome<fa::QueryRows> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.query_native(native, known_at, period),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::query_native(self, capability, native, known_at, period)
    }

    pub(super) fn verify_registers(
        &self,
        capability: &Capability,
        period_code: &str,
    ) -> fa::Outcome<fa_registers::Verification> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.verify_registers(period_code),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::verify_registers(self, capability, period_code)
    }

    pub(super) fn statement(
        &self,
        capability: &Capability,
        selection: StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<Statement> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.statement(selection, known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::statement(self, capability, selection, known_at)
    }

    pub(crate) fn spec(&self, capability: &Capability) -> fa::Outcome<fa_journal::BookSpec> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.spec(),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::spec(self, capability)
    }

    pub(crate) fn periods(
        &self,
        capability: &Capability,
    ) -> fa::Outcome<Vec<fa_journal::PeriodRow>> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.periods(),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::periods(self, capability)
    }

    pub(crate) fn accounts(
        &self,
        capability: &Capability,
    ) -> fa::Outcome<Vec<fa_journal::AccountRow>> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.accounts(),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::accounts(self, capability)
    }

    pub(crate) fn rea_snapshot(
        &self,
        capability: &Capability,
        known_at: Option<CommitSeq>,
    ) -> fa::Outcome<fa_journal::ReaSnapshot> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.rea_snapshot(known_at),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::rea_snapshot(self, capability, known_at)
    }

    #[allow(dead_code)]
    pub(crate) fn head(&self, capability: &Capability) -> fa::Outcome<CommitSeq> {
        match self {
            Self::Replay { source, replay } => source.head_for_replay(replay, capability),
            _ => Book::head(self, capability),
        }
    }

    pub(crate) fn is_future_recorded_seq(
        &self,
        capability: &Capability,
        seq: CommitSeq,
    ) -> fa::Outcome<bool> {
        match self {
            Self::Replay { .. } => match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.is_future_recorded_seq(seq),
                Err(refusal) => Ok(Err(refusal)),
            },
            _ => Book::is_future_recorded_seq(self, capability, seq),
        }
    }

    pub(crate) fn read_entry(
        &self,
        capability: &Capability,
        vid: VId,
    ) -> fa::Outcome<Option<(fa_model::Entry, CommitSeq)>> {
        if matches!(self, Self::Replay { .. }) {
            return match self.read_scope(capability.holder(), capability)? {
                Ok(scope) => scope.read_entry(vid, None),
                Err(refusal) => Ok(Err(refusal)),
            };
        }
        Book::read_entry(self, capability, vid)
    }
}

/// Helpers that resolve a report's defaults must keep the authorization
/// source attached instead of coercing a replay handle to its scratch Book.
pub(crate) trait ReadSource {
    fn book(&self) -> &Book;
    fn read_scope(&self, principal: VId, capability: &Capability)
    -> fa::Outcome<fa::ReadScope<'_>>;
    fn head(&self, capability: &Capability) -> fa::Outcome<CommitSeq>;
    fn is_future_recorded_seq(&self, capability: &Capability, seq: CommitSeq) -> fa::Outcome<bool>;

    fn report_accounts_at(
        &self,
        known_at: CommitSeq,
        capability: &Capability,
    ) -> Result<Vec<fa_journal::AccountRow>, Fail> {
        let scope = self.read_scope(capability.holder(), capability)??;
        Ok(scope.accounts_at(known_at)??)
    }

    fn corroborated_tick_at(
        &self,
        capability: &Capability,
        at: CommitSeq,
    ) -> fa::Outcome<Option<fa_journal::Tick>> {
        match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope.corroborated_tick_at(at),
            Err(refusal) => Ok(Err(refusal)),
        }
    }
}

impl ReadSource for Book {
    fn book(&self) -> &Book {
        self
    }

    fn read_scope(
        &self,
        principal: VId,
        capability: &Capability,
    ) -> fa::Outcome<fa::ReadScope<'_>> {
        Book::read_scope(self, principal, capability)
    }

    fn head(&self, capability: &Capability) -> fa::Outcome<CommitSeq> {
        Book::head(self, capability)
    }

    fn is_future_recorded_seq(&self, capability: &Capability, seq: CommitSeq) -> fa::Outcome<bool> {
        Book::is_future_recorded_seq(self, capability, seq)
    }
}

impl ReadSource for BookRef<'_> {
    fn book(&self) -> &Book {
        self
    }

    fn read_scope(
        &self,
        principal: VId,
        capability: &Capability,
    ) -> fa::Outcome<fa::ReadScope<'_>> {
        BookRef::read_scope(self, principal, capability)
    }

    fn head(&self, capability: &Capability) -> fa::Outcome<CommitSeq> {
        BookRef::head(self, capability)
    }

    fn is_future_recorded_seq(&self, capability: &Capability, seq: CommitSeq) -> fa::Outcome<bool> {
        BookRef::is_future_recorded_seq(self, capability, seq)
    }
}

/// Whether an explicitly requested recorded sequence exists or lies beyond
/// the book's current head. A `known_at_most`-pinned capability never receives
/// the current head value.
pub(crate) enum RecordedSeqCheck {
    Existing,
    BeyondHead(Option<CommitSeq>),
}

pub(crate) fn check_recorded_seq_not_future(
    book: &impl ReadSource,
    capability: &Capability,
    seq: CommitSeq,
) -> Result<RecordedSeqCheck, Fail> {
    if capability.known_at_pin().is_some() {
        return Ok(if book.is_future_recorded_seq(capability, seq)?? {
            RecordedSeqCheck::BeyondHead(None)
        } else {
            RecordedSeqCheck::Existing
        });
    }
    let head = book.head(capability)??;
    Ok(if seq > head {
        RecordedSeqCheck::BeyondHead(Some(head))
    } else {
        RecordedSeqCheck::Existing
    })
}

impl Books<'_> {
    /// Open the book `args` names, its path (and `--keys`) resolved against
    /// the caller's working directory `cwd` ([`Files::cwd`]): a daemon
    /// compares the client's book, not a path in its own directory, with
    /// the one it holds.
    pub(crate) fn open(&mut self, args: &Args, cwd: Option<&Path>) -> Result<BookRef<'_>, Fail> {
        let dir = self.dir_for(args, cwd)?;
        match self {
            Self::Dir => {
                let keys = BookKeys::load(&keys_path(args, &dir, cwd))?;
                Ok(BookRef::Owned(Box::new(Book::open_dir(
                    &dir,
                    keys,
                    Entropy::production(),
                )?)))
            }
            Self::LeasedOnOpen { lease, note, held } => {
                if held.is_none() {
                    // Lease admission comes first and writes nothing. A lease
                    // another writer holds (a fad, a direct command, a genesis
                    // in progress) is a conflict, exit 6, ahead of every check
                    // that reads the book: the precedence the front door
                    // gives a held book (its key pre-check runs only when
                    // nobody holds the lease).
                    if let Some(holder) = crate::lease::Lease::holder(&dir, lease) {
                        let error = crate::lease::LeaseError::Held {
                            path: dir.join(lease.as_str()),
                            holder,
                        };
                        return Err(Fail::Refusal(leased_on_open_held(&error, &dir)));
                    }
                    // Fail closed: a directory that is not a book (missing,
                    // empty, populated, or reached through a symlink) is never
                    // opened without its lease, and no lease file is written
                    // into it.
                    if !crate::lease::Lease::is_book_dir(&dir) {
                        return Err(Fail::Environment(format!(
                            "cannot take the book's writer lease: {} is not a FrankenAccounting book directory",
                            dir.display()
                        )));
                    }
                }
                // A key file that fails its 0600/owner check is refused
                // (FA-REF-155) before the lease note is rewritten.
                let keys = BookKeys::load(&keys_path(args, &dir, cwd))?;
                if held.is_none() {
                    match crate::lease::Lease::acquire(&dir, lease, note) {
                        Ok(acquired) => *held = Some(acquired),
                        Err(error @ crate::lease::LeaseError::Held { .. }) => {
                            return Err(Fail::Refusal(leased_on_open_held(&error, &dir)));
                        }
                        Err(error @ crate::lease::LeaseError::Io { .. }) => {
                            return Err(Fail::Environment(format!(
                                "cannot acquire the configured book's writer lease: {error}"
                            )));
                        }
                    }
                }
                Ok(BookRef::Owned(Box::new(Book::open_dir(
                    &dir,
                    keys,
                    Entropy::production(),
                )?)))
            }
            Self::Held { book, dir: held } => {
                if !same_dir(&dir, held) {
                    return Err(usage(
                        format!("this fad serves {}, not {}", held.display(), dir.display()),
                        format!(
                            "--book {} (or run the command directly against its own book)",
                            held.display()
                        ),
                    ));
                }
                Ok(BookRef::Held(book))
            }
        }
    }

    /// The book a command names: `--book` (or `FA_BOOK`). A daemon serves
    /// exactly the book it holds, so a held request without `--book` names
    /// that book, never one the daemon's own `FA_BOOK` would.
    fn dir_for(&self, args: &Args, cwd: Option<&Path>) -> Result<PathBuf, Fail> {
        match self {
            Self::Held { dir, .. } if args.flag("--book").is_none() => Ok(dir.clone()),
            _ => book_dir(args, cwd),
        }
    }

    fn is_held(&self) -> bool {
        matches!(self, Self::Held { .. })
    }

    /// Genesis: once `book create` has validated every argument, prepare
    /// `dir` and take its writer lease before any key or store byte is
    /// written, so a refused create leaves no directory, lease note or key.
    /// `Dir` already holds the lease (the front door took it for an existing
    /// directory) and a daemon's `Held` book never reaches genesis.
    fn lease_for_genesis(&mut self, dir: &Path) -> Result<(), Fail> {
        let Self::LeasedOnOpen { lease, note, held } = self else {
            return Ok(());
        };
        if held.is_some() {
            return Ok(());
        }
        if dir.exists()
            && !crate::lease::Lease::is_book_dir(dir)
            && !crate::lease::Lease::is_empty_or_lease_only(dir, lease)
        {
            return Err(Fail::Environment(format!(
                "cannot prepare book directory {} for its writer lease: directory is not a book and is not empty",
                dir.display()
            )));
        }
        std::fs::create_dir_all(dir).map_err(|error| {
            Fail::Environment(format!(
                "cannot prepare book directory {} for its writer lease: {error}",
                dir.display()
            ))
        })?;
        match crate::lease::Lease::acquire(dir, lease, note) {
            Ok(acquired) => {
                *held = Some(acquired);
                Ok(())
            }
            Err(error @ crate::lease::LeaseError::Held { .. }) => {
                Err(Fail::Refusal(error.refusal(dir)))
            }
            Err(error @ crate::lease::LeaseError::Io { .. }) => Err(Fail::Environment(format!(
                "cannot acquire the book's writer lease: {error}"
            ))),
        }
    }
}

/// FA-REF-018 for a lease held while [`Books::LeasedOnOpen`] admits a
/// command: a launch-config binding has no token to present to the fad
/// (a token-bound session is routed to it before this point, fa-r3q), so
/// the fix names the operator's remedies.
fn leased_on_open_held(error: &crate::lease::LeaseError, dir: &Path) -> Refusal {
    let mut refusal = error.refusal(dir);
    refusal
        .message
        .push_str("; a launch-config session has no issued token to present to the book's fad");
    refusal.fix = "ask the operator to release the book's writer lease, or to launch this session with an issued token (fa capability issue …, then --token <file>), which fad binds per request".into();
    refusal
}

/// A command's book source: its [`Books`], stamping the envelope coordinate
/// on every book it opens (plan Appendix D), so no handler can emit a book
/// event without one.
/// `--branch scenario:<name>` (plan §15.2, bead fa-k07b): the command reads
/// the scenario's materialization (a scratch replay of the trunk prefix at
/// its fork plus its intents) instead of trunk. `--branch draft:<name>`
/// (plan §15.2, bead fa-s7x) reads the draft's rehearsal: trunk at the head
/// with every planned intent posted together, exactly as promotion would.
/// Both materializations require the reader's current whole-book read
/// authority (`bound`, else the embedded owner's read) before looking up the
/// named branch. A report's narrower selection does not narrow the complete
/// source history replayed here. Only read verbs register `--branch`, so no write
/// reaches a replay. A branch read is not yet certified, and trunk known-at
/// selectors do not apply to it. Record access after admitting that reach and
/// before replaying the branch.
fn select_branch<'b>(
    args: &Args,
    mut book: BookRef<'b>,
    said: &RefCell<Said>,
    bound: Option<&Capability>,
    access: Option<fa::access_log::AccessRecord>,
) -> Result<BookRef<'b>, Fail> {
    let selector = match args.flag("--branch") {
        None | Some("trunk") => {
            BookSource::record_bound_access(&mut book, access, bound)?;
            return Ok(book);
        }
        Some(selector) => selector,
    };
    let unknown = || {
        usage(
            format!("--branch `{selector}` is neither trunk, scenario:<name> nor draft:<name>"),
            "--branch scenario:<name> (fa scenario list --json) or draft:<name> (fa draft list --json), or omit --branch to read trunk",
        )
    };
    let scenario = selector
        .strip_prefix("scenario:")
        .filter(|name| !name.is_empty());
    let draft = selector
        .strip_prefix("draft:")
        .filter(|name| !name.is_empty());
    if scenario.is_none() && draft.is_none() {
        return Err(unknown());
    }
    let trunk_selector = ["--as-known-at", "--known-at", "--before", "--after"]
        .iter()
        .any(|flag| args.flag(flag).is_some());
    if trunk_selector
        || args.switch("--certify")
        || args.flag("--certificate-out").is_some()
        || crate::issuance::view_flag(args).is_some()
    {
        return Err(usage(
            "a branch read (a scenario or a draft) is not certified yet, and trunk known-at selectors do not apply to its replay",
            "drop --certify, --certificate-out, --as-originally-reported, --as-issued-to, --as-reported-in, --as-currently-stated and any known-at, --before or --after selector, or read trunk without --branch",
        ));
    }
    let reader = match bound {
        Some(capability) => capability.clone(),
        None => {
            let mut ops = vec!["read"];
            ops.extend(args.flag_all("--grant"));
            Capability::embedded(principal(args), &ops).map_err(|e| {
                usage(
                    e.to_string(),
                    "--grant takes a registered op name; `fa capabilities --json` lists them",
                )
            })?
        }
    };
    admit_whole_book_read(&book, &reader, &[], "materializing a branch for reading")?;
    BookSource::record_bound_access(&mut book, access, bound)?;
    let replay = if let Some(name) = draft {
        let head = book.head(&reader)??;
        book.rehearse_draft_at(reader.holder(), &reader, name, head)??
            .0
    } else if let Some(name) = scenario {
        let materialized = book.materialize_scenario(&reader, name)??;
        if let Some(notice) = materialized.period_rule_notice() {
            let mut s = said.borrow_mut();
            s.warnings.push(notice.clone());
            s.branch_notice = Some(notice);
        }
        materialized.book
    } else {
        return Err(unknown());
    };
    said.borrow_mut().branch = Some(selector.to_string());
    Ok(BookRef::Replay {
        source: Box::new(book),
        replay: Box::new(replay),
    })
}

pub(crate) struct BookSource<'a> {
    pub(super) books: Books<'a>,
    pub(super) said: Rc<RefCell<Said>>,
    /// The command's [`Files::cwd`], which its book path is relative to.
    pub(super) cwd: Option<PathBuf>,
    /// The launch-bound session's capability: every book it opens admits
    /// it as current authority before anything is read or stamped.
    pub(super) bound: Option<Capability>,
    /// The AccessEvent a bound session's read or plan delivery owes (plan §9.7,
    /// fa-7dw): committed on the first open, after admission and before the
    /// handler observes anything.
    pub(super) access: Option<fa::access_log::AccessRecord>,
}

impl BookSource<'_> {
    /// The same argv can select entirely different journals through stdin.
    /// Bind the group receipt and the member receipts to this exact request.
    pub(crate) fn bind_member_manifest(&mut self, bytes: &[u8]) -> Result<[u8; 32], Fail> {
        let record = self
            .access
            .as_mut()
            .ok_or_else(|| Fail::Internal("missing consolidation group read receipt".into()))?;
        record.request_digest = fa_model::domain_digest(
            b"fa:consolidation-request:v1",
            &[&record.request_digest, bytes],
        );
        Ok(record.request_digest)
    }

    /// Publication advances the frontier. A token valid during admission can
    /// reach its expiry at that publication, before the handler reads or
    /// stamps any protected data.
    pub(crate) fn record_bound_access(
        book: &mut Book,
        access: Option<fa::access_log::AccessRecord>,
        bound: Option<&Capability>,
    ) -> Result<(), Fail> {
        if let Some(record) = access {
            book.record_access(&record)??;
            if let Some(capability) = bound {
                book.admit_current(capability)??;
            }
        }
        Ok(())
    }

    /// The book directory and key file `args` name, resolved as `open`
    /// resolves them, without opening anything.
    pub(crate) fn locate(&self, args: &Args) -> Result<(PathBuf, PathBuf), Fail> {
        let dir = self.books.dir_for(args, self.cwd.as_deref())?;
        if let Books::Held { dir: held, .. } = &self.books {
            if !same_dir(&dir, held) {
                return Err(usage(
                    format!("this fad serves {}, not {}", held.display(), dir.display()),
                    format!(
                        "--book {} (or run the command directly against its own book)",
                        held.display()
                    ),
                ));
            }
            return Ok((held.clone(), held.join("book.keys")));
        }
        let keys = keys_path(args, &dir, self.cwd.as_deref());
        Ok((dir, keys))
    }

    pub(crate) fn open(&mut self, args: &Args) -> Result<BookRef<'_>, Fail> {
        let book = self.books.open(args, self.cwd.as_deref())?;
        // A bound session's token is current (not expired, not revoked, its
        // `books` caveat admits this book) before the book is read, its
        // coordinate stamped, or a scenario materialized (doctrine 8). The
        // command's own ops and scope are judged where it reads or writes.
        if let Some(capability) = &self.bound {
            book.admit_current(capability)??;
        }
        let book = select_branch(
            args,
            book,
            &self.said,
            self.bound.as_ref(),
            self.access.take(),
        )?;
        stamp(&self.said, &book)?;
        Ok(book)
    }

    /// Admit a bound token before reading process stdin or permitted input paths.
    /// A daemon's existing handle is checked without resolving a book path;
    /// a cold open uses only the trusted launch book and emits no coordinate.
    /// The handler still admits its concrete operation and scope afterward.
    pub(crate) fn admit_current_before_input(
        &mut self,
        args: &Args,
        capability: &Capability,
    ) -> Result<(), Fail> {
        if let Books::Held { book, .. } = &self.books {
            book.admit_current(capability)??;
            return Ok(());
        }
        let book = self.books.open(args, self.cwd.as_deref())?;
        book.admit_current(capability)??;
        Ok(())
    }

    /// The trunk book again, to explain a refusal this command already has:
    /// admitted anew, with nothing stamped or recorded.
    pub(crate) fn open_for_refusal(
        &mut self,
        args: &Args,
        capability: &Capability,
    ) -> Result<BookRef<'_>, Fail> {
        let book = self.books.open(args, self.cwd.as_deref())?;
        book.admit_current(capability)??;
        Ok(book)
    }

    /// Admit a complete-prefix read before even checking a host input's
    /// existence. Keep the pending AccessEvent for the admitted handler open.
    pub(super) fn admit_prefix_before_input(
        &mut self,
        args: &Args,
        capability: &Capability,
        out: &Out,
    ) -> Result<(), Fail> {
        let book = self.books.open(args, self.cwd.as_deref())?;
        book.read_scope(capability.holder(), capability)??;
        let (known_at, _) = known_at_read_flag(args, &book, out, capability)?;
        let mut reach = fa_policy::Reach::whole_book(true);
        if let Some(at) = known_at {
            reach.observes = fa_policy::Observes::At(at);
        }
        fa_policy::reach(capability, &reach, None)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        Ok(())
    }

    /// Open for native admission without first disclosing the book or its
    /// frontier in an error envelope. Only admitted reads receive a coordinate.
    pub(crate) fn open_admitted(
        &mut self,
        args: &Args,
        admit: impl FnOnce(&mut Book) -> Result<(), Fail>,
    ) -> Result<BookRef<'_>, Fail> {
        self.open_admitted_inner(args, admit, true)
    }

    /// Leave the envelope unstamped until the command admits its selected prefix.
    pub(crate) fn open_admitted_unstamped(
        &mut self,
        args: &Args,
        admit: impl FnOnce(&mut Book) -> Result<(), Fail>,
    ) -> Result<BookRef<'_>, Fail> {
        self.open_admitted_inner(args, admit, false)
    }

    fn open_admitted_inner(
        &mut self,
        args: &Args,
        admit: impl FnOnce(&mut Book) -> Result<(), Fail>,
        stamp_head: bool,
    ) -> Result<BookRef<'_>, Fail> {
        let mut book = self.books.open(args, self.cwd.as_deref())?;
        // Authority is admitted on trunk, never on a scenario's replay: a
        // fork never resurrects revoked authority.
        admit(&mut book)?;
        let book = select_branch(
            args,
            book,
            &self.said,
            self.bound.as_ref(),
            self.access.take(),
        )?;
        if stamp_head {
            stamp(&self.said, &book)?;
        }
        Ok(book)
    }

    /// Admit a trunk report at the requested prefix before access recording or
    /// coordinate stamping. Carry the authorized instant resolution across the
    /// stamp, which resets timing evidence for a freshly opened book.
    pub(crate) fn open_whole_book_at(
        &mut self,
        args: &Args,
        out: &Out,
        capability: &Capability,
    ) -> Result<(BookRef<'_>, CommitSeq), Fail> {
        let mut selected = None;
        let book = self.open_admitted_unstamped(args, |book| {
            let scope = book.read_scope(capability.holder(), capability)??;
            let (requested, _) = known_at_read_flag(args, book, out, capability)?;
            let time = out.said.borrow_mut().time_selection.take();
            let at = scope.admit_whole_book(requested)??;
            selected = Some((at, time));
            Ok(())
        })?;
        let (at, time) =
            selected.ok_or_else(|| Fail::Internal("missing admitted whole-book prefix".into()))?;
        out.at_prefix(&book, at);
        out.time_selection(time.as_ref());
        Ok((book, at))
    }

    pub(crate) fn prepare_create(&mut self, dir: &Path) -> Result<(), Fail> {
        match &mut self.books {
            Books::Dir => {
                std::fs::create_dir_all(dir).map_err(|e| BookError::Io(dir.to_path_buf(), e))?;
                Ok(())
            }
            Books::LeasedOnOpen { lease, note, held } => {
                if dir.exists()
                    && !crate::lease::Lease::is_book_dir(dir)
                    && !crate::lease::Lease::is_empty_or_lease_only(dir, lease)
                {
                    return Err(Fail::Environment(format!(
                        "cannot prepare book directory {} for its writer lease: directory is not a book and is not empty",
                        dir.display()
                    )));
                }
                if let Err(error) = std::fs::create_dir_all(dir) {
                    return Err(Fail::Environment(format!(
                        "cannot prepare book directory {} for its writer lease: {error}",
                        dir.display()
                    )));
                }
                if held.is_none() {
                    match crate::lease::Lease::acquire(dir, lease, note) {
                        Ok(acquired) => *held = Some(acquired),
                        Err(error @ crate::lease::LeaseError::Held { .. }) => {
                            return Err(Fail::Refusal(error.refusal(dir)));
                        }
                        Err(error @ crate::lease::LeaseError::Io { .. }) => {
                            return Err(Fail::Environment(format!(
                                "cannot acquire the book's writer lease: {error}"
                            )));
                        }
                    }
                }
                Ok(())
            }
            Books::Held { .. } => Err(usage(
                "`fa book create` makes a new book directory; a daemon serves an existing one",
                "run `fa book create --book <new dir> --name \"My Co\"` without a daemon for that directory",
            )),
        }
    }

    pub(crate) fn is_held(&self) -> bool {
        self.books.is_held()
    }

    pub(crate) fn lease_for_genesis(&mut self, dir: &Path) -> Result<(), Fail> {
        self.books.lease_for_genesis(dir)
    }
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// How a command reads the files and stdin its arguments name, and finds
/// the book (`--book`, `FA_BOOK`) and keys file (`--keys`) it opens:
/// relative to the caller's working directory, which for a daemon request
/// is the client's, never the daemon's.
#[derive(Clone, Debug, Default)]
pub struct Files {
    /// `None`: the process's own working directory.
    pub cwd: Option<PathBuf>,
    pub stdin: Stdin,
}

/// Where an argument `-` reads from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Stdin {
    /// This process's stdin (the `fa` binary).
    #[default]
    Process,
    /// The client's stdin, forwarded in a daemon request.
    Forwarded(Vec<u8>),
    /// A daemon request that forwarded none: a daemon never reads its own
    /// stdin on a client's behalf.
    Missing,
}

/// `path` relative to the caller's working directory `cwd` (`None`: this
/// process's own); an absolute path stays itself. Lexical, reading nothing
/// on disk, so a directory `fa book create` has yet to make resolves like
/// any other. The one resolver for a command's files, book and keys.
pub(super) fn resolve_in(cwd: Option<&Path>, path: &str) -> PathBuf {
    match cwd {
        Some(cwd) => cwd.join(path),
        None => PathBuf::from(path),
    }
}

impl Files {
    pub(crate) fn resolve(&self, path: &str) -> PathBuf {
        resolve_in(self.cwd.as_deref(), path)
    }

    /// The bytes of `path`, or of stdin when `path` is `-`.
    pub(crate) fn read_bytes(&self, path: &str) -> Result<Vec<u8>, Fail> {
        if path == "-" {
            return match &self.stdin {
                Stdin::Forwarded(bytes) => Ok(bytes.clone()),
                Stdin::Missing => Err(usage(
                    "`-` names stdin, but no stdin reached the daemon",
                    "pipe the document into `fa` (stdin was a terminal), or pass a file path",
                )),
                Stdin::Process => {
                    let mut buf = Vec::new();
                    std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf)
                        .map_err(|e| usage(format!("stdin: {e}"), "pipe the document to stdin"))?;
                    Ok(buf)
                }
            };
        }
        std::fs::read(self.resolve(path)).map_err(|e| {
            usage(
                format!("{path}: {e}"),
                "pass a readable file, or `-` for stdin",
            )
        })
    }

    pub(crate) fn read_text(&self, path: &str) -> Result<String, Fail> {
        String::from_utf8(self.read_bytes(path)?).map_err(|_| {
            usage(
                format!("{path}: not UTF-8 text"),
                "pass a UTF-8 JSON document",
            )
        })
    }
}
