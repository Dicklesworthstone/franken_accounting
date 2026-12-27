//! Scoped read adapter methods on [`ReadScope`].

use fa_journal::rows::{AccountRow, PeriodRow};
use fa_journal::{BookSpec, KernelError};
use fa_model::{Entry, EntryRef};
use fa_registers::{BalanceExplanation, TrialBalance};
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

#[cfg(doc)]
use super::Book;
use super::{BookError, Outcome, ReadScope, Store};

impl ReadScope<'_> {
    /// The capability these reads are admitted under.
    #[must_use]
    pub fn capability(&self) -> &fa_policy::Capability {
        self.authority.capability()
    }

    fn checkpoint(&self) -> Result<(), BookError> {
        self.purposes
            .query()
            .checkpoint()
            .map_err(BookError::Context)
    }

    /// Re-admit the original capability on its current source. A historical
    /// replay's issuance and revocation rows never substitute for this check.
    fn admit_current_source(&self) -> Outcome<()> {
        self.checkpoint()?;
        let capability = self.authority.capability();
        Ok(self
            .authority_source
            .read_scope(capability.holder(), capability)?
            .map(|_| ()))
    }

    /// Admit the recorded selector before resolving the observed frontier.
    /// Callers still check the report's remaining reach at that frontier.
    fn frontier(&self, known_at: Option<CommitSeq>) -> Outcome<CommitSeq> {
        self.checkpoint()?;
        let observes = known_at.map_or(fa_policy::Observes::Head, fa_policy::Observes::At);
        if let Err(denial) = fa_policy::admit::reach_recorded(self.capability(), observes) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let seq = match known_at {
            Some(seq) => seq,
            None => with_store!(&self.book.store, core => core.head(&self.purposes))?,
        };
        Ok(Ok(seq))
    }

    /// The observed book's current head under this scope's capability.
    /// When reading a materialized replay, current authority is re-checked on
    /// the live source book before observing the replay's frontier.
    pub fn head(&self) -> Outcome<CommitSeq> {
        if !std::ptr::eq(self.book, self.authority_source)
            && let Err(refusal) = self.admit_current_source()?
        {
            return Ok(Err(refusal));
        }
        self.frontier(None)
    }

    /// Check whether `seq` is beyond the observed book's current head without
    /// exposing head to a `known_at_most`-pinned capability.
    pub fn is_future_recorded_seq(&self, seq: CommitSeq) -> Outcome<bool> {
        if !std::ptr::eq(self.book, self.authority_source)
            && let Err(refusal) = self.admit_current_source()?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.frontier(Some(seq))? {
            return Ok(Err(refusal));
        }
        let head = with_store!(&self.book.store, core => core.head(&self.purposes))?;
        Ok(Ok(seq > head))
    }

    /// Resolve a journal instant at its original observation frontier. A
    /// later tick may close an originally open bucket, so replay must retain
    /// the observed frontier as well as the sequence used for the report.
    /// Pass `None` for a new observation. Reading the ticks and checking their
    /// current integrity requires whole-book reach on the live source.
    pub fn resolve_known_at_instant_at(
        &self,
        requested_utc_ns: u64,
        frontier: Option<CommitSeq>,
    ) -> Outcome<fa_journal::InstantSelection> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let head = match self.admit_whole_book(None)? {
            Ok(head) => head,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let at = frontier.unwrap_or(head);
        if let Err(refusal) = self.admit_whole_book(Some(at))? {
            return Ok(Err(refusal));
        }
        let time = with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            Ok(fa_journal::resolve_instant_at(
                db,
                &self.purposes.query(),
                book,
                requested_utc_ns,
                Some(at),
            )?)
        }))?;
        if let Ok(selection) = &time
            && let Err(refusal) =
                self.admit_whole_book(Some(CommitSeq(selection.resolution.resolved_seq)))?
        {
            return Ok(Err(refusal));
        }
        Ok(time)
    }

    /// Validate `coordinate.branch` and resolve `coordinate.known_at` without
    /// bypassing authorization or observing storage before admission.
    fn resolve_coordinate_known_at(&self, coordinate: &crate::Coordinate) -> Outcome<CommitSeq> {
        self.checkpoint()?;
        if !std::ptr::eq(self.book, self.authority_source)
            && let Err(refusal) = self.admit_current_source()?
        {
            return Ok(Err(refusal));
        }
        if !coordinate.is_trunk() {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::CLASS_NOT_IMPLEMENTED,
                fa_journal::exit::REFUSAL,
                format!(
                    "branch `{}` cannot be read directly from a trunk Book handle in the interim branch posture",
                    coordinate.branch.to_hex()
                ),
                "plan §4.8, Appendix H R-BR (non-trunk coordinates use materialized drafts or scenario replays)",
                "use Id128::TRUNK for trunk reads, or materialize the draft/scenario into a scratch replay book first",
            )));
        }
        match coordinate.known_at {
            crate::SystemSelector::Head => self.frontier(None),
            crate::SystemSelector::AsOfSeq(seq) => self.frontier(Some(seq)),
            crate::SystemSelector::AsOfTime(utc_ns) => Ok(self
                .resolve_known_at_instant_at(utc_ns, None)?
                .map(|sel| CommitSeq(sel.resolution.resolved_seq))),
        }
    }

    /// Read a trial balance or effective-range activity at a bitemporal
    /// [`crate::Coordinate`] (`fa-zc5w`, plan §4.8).
    pub fn trial_balance_at_coordinate(
        &self,
        coordinate: &crate::Coordinate,
    ) -> Outcome<TrialBalance> {
        let seq = match self.resolve_coordinate_known_at(coordinate)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        match &coordinate.effective {
            crate::EffectiveSelector::All => {
                if let Err(refusal) = self.admit_whole_book(Some(seq))? {
                    return Ok(Err(refusal));
                }
                let periods = with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
                    fa_registers::resolve_known_at(db, Some(seq))?;
                    let mut codes = Vec::new();
                    for row in fa_journal::op_witness::vertices_at(db, seq).map_err(KernelError::from)? {
                        self.purposes.query().checkpoint().map_err(BookError::Context)?;
                        if row.labels.contains(&fa_model::symbols::label::PERIOD) {
                            let period = PeriodRow::decode(&row)?;
                            if period.calendar_id == book.calendar.id {
                                codes.push(period.code);
                            }
                        }
                    }
                    codes.sort();
                    Ok(codes)
                }))?;
                if periods.is_empty() {
                    return Ok(Err(fa_journal::Refusal::new(
                        fa_journal::refusal::code::STRUCTURE,
                        fa_journal::exit::USAGE,
                        "the book has no declared periods at the selected coordinate",
                        "plan §4.8 (EffectiveSelector::All spans declared calendar periods)",
                        "create periods first (fa period create) or select an explicit as-of date",
                    )));
                }
                self.trial_balance_at(&periods, Some(seq))
            }
            crate::EffectiveSelector::Period(code) => {
                self.trial_balance_at(std::slice::from_ref(code), Some(seq))
            }
            crate::EffectiveSelector::Periods(codes) => self.trial_balance_at(codes, Some(seq)),
            crate::EffectiveSelector::Activity(codes) => self.period_activity(codes, Some(seq)),
            crate::EffectiveSelector::AsOf(day)
            | crate::EffectiveSelector::InceptionToDate(day) => self.balance_as_of(*day, Some(seq)),
            crate::EffectiveSelector::Range { start, end } => {
                self.activity_range(*start, *end, Some(seq))
            }
            crate::EffectiveSelector::YearToDate(day) => {
                let calendar = &self.book.context().calendar;
                let fy = match calendar.fiscal_year_of(*day) {
                    Ok(fy) => fy,
                    Err(error) => {
                        return Ok(Err(fa_journal::Refusal::new(
                            fa_journal::refusal::code::STRUCTURE,
                            fa_journal::exit::USAGE,
                            format!(
                                "date {} has no fiscal year in this book's calendar: {error}",
                                day.render()
                            ),
                            "plan §4.8 (EffectiveSelector::YearToDate)",
                            "choose a civil date inside the book's fiscal calendar",
                        )));
                    }
                };
                let fy_periods = match calendar.periods_for_year(fy) {
                    Ok(periods) => periods,
                    Err(error) => {
                        return Ok(Err(fa_journal::Refusal::new(
                            fa_journal::refusal::code::STRUCTURE,
                            fa_journal::exit::USAGE,
                            format!("cannot resolve fiscal year {fy} start date: {error}"),
                            "plan §4.8 (EffectiveSelector::YearToDate)",
                            "choose a civil date inside a valid fiscal year",
                        )));
                    }
                };
                let Some(start) = fy_periods.iter().map(|p| p.start).min() else {
                    return Ok(Err(fa_journal::Refusal::new(
                        fa_journal::refusal::code::STRUCTURE,
                        fa_journal::exit::USAGE,
                        format!("fiscal year {fy} defines no periods"),
                        "plan §4.8 (EffectiveSelector::YearToDate)",
                        "choose a fiscal year with defined periods",
                    )));
                };
                let end_exclusive = match day.succ() {
                    Ok(next) => next,
                    Err(error) => {
                        return Ok(Err(fa_journal::Refusal::new(
                            fa_journal::refusal::code::STRUCTURE,
                            fa_journal::exit::USAGE,
                            format!(
                                "date {} has no exclusive end successor: {error}",
                                day.render()
                            ),
                            "plan §4.8 (EffectiveSelector::YearToDate)",
                            "choose a date strictly before DateDay::MAX",
                        )));
                    }
                };
                self.activity_range(start, end_exclusive, Some(seq))
            }
        }
    }

    /// Activity strictly within half-open `[start, end_exclusive)` under the
    /// scope's authority and caller context (`fa-zc5w`).
    pub fn activity_range(
        &self,
        start: DateDay,
        end_exclusive: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<TrialBalance> {
        self.checkpoint()?;
        if start >= end_exclusive {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::exit::USAGE,
                format!(
                    "effective range [{}..{}) must have start < end",
                    start.render(),
                    end_exclusive.render(),
                ),
                "plan §4.8 (EffectiveSelector::Range uses half-open [start, end))",
                "supply a strictly earlier start date than end date",
            )));
        }
        let last_included = match end_exclusive.pred() {
            Ok(day) => day,
            Err(error) => {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    format!("invalid range end {}: {error}", end_exclusive.render()),
                    "plan §4.8 (EffectiveSelector::Range)",
                    "supply a valid civil end date",
                )));
            }
        };
        let seq = match self.admit_as_of(last_included, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = self.authority.as_of(seq, start) {
            return Ok(Err(refusal));
        }
        let report = with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            Ok(fa_registers::activity_range_with_context(
                db,
                &self.purposes.query(),
                book,
                start,
                end_exclusive,
                Some(seq),
            )?)
        }))?;
        Ok(Ok(report))
    }

    /// Explain one leaf account's balance at a bitemporal [`crate::Coordinate`]
    /// (`fa-zc5w`). Requires `EffectiveSelector::Period(code)`.
    pub fn explain_balance_at_coordinate(
        &self,
        account: VId,
        coordinate: &crate::Coordinate,
    ) -> Outcome<BalanceExplanation> {
        let seq = match self.resolve_coordinate_known_at(coordinate)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let crate::EffectiveSelector::Period(code) = &coordinate.effective else {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::exit::USAGE,
                "explain_balance_at_coordinate requires EffectiveSelector::Period(code)",
                "plan §4.8, §15.3 (balance explanations address one named period)",
                "pass Coordinate::period(\"<code>\") (with optional SystemSelector)",
            )));
        };
        self.explain_balance(account, code, Some(seq))
    }

    /// Read one entry at a bitemporal [`crate::Coordinate`] (`fa-zc5w`).
    /// Requires `EffectiveSelector::All` because an entry's effective date is
    /// only known once read.
    pub fn read_entry_at_coordinate(
        &self,
        vid: VId,
        coordinate: &crate::Coordinate,
    ) -> Outcome<Option<(Entry, CommitSeq)>> {
        let seq = match self.resolve_coordinate_known_at(coordinate)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if coordinate.effective != crate::EffectiveSelector::All {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::exit::USAGE,
                "read_entry_at_coordinate requires EffectiveSelector::All",
                "plan §4.8, doctrine 8 (an entry's effective date is only known after observation)",
                "use EffectiveSelector::All with a whole-book read capability",
            )));
        }
        self.read_entry(vid, Some(seq))
    }

    /// [`Book::read_entry`] at a recorded frontier: a `periods` or
    /// `effective` caveat refuses it (the entry's period is known only once
    /// read), and the read goes through the snapshot at the frontier, so an
    /// entry recorded later is never loaded or decoded. Current issuance,
    /// expiry and revocation are rechecked against the authority source before
    /// observing the target, which may be its historical scenario replay.
    pub fn read_entry(
        &self,
        vid: VId,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Option<(Entry, CommitSeq)>> {
        self.checkpoint()?;
        let is_replay = !std::ptr::eq(self.book, self.authority_source);
        if is_replay && let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let seq = match self.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if !is_replay {
            return with_store!(&self.book.store, core => core.query(&self.purposes, |db, _| {
                Ok(self.authority.read_entry(db, vid, seq)?)
            }));
        }
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, _| {
            Ok(Ok(fa_journal::post::read_entry_at(db, vid, seq)?))
        }))
    }

    /// Incoming correction references visible at the requested entry frontier.
    /// A replay's current authority still belongs to its source book.
    pub fn superseded_by_at(
        &self,
        vid: VId,
        at: CommitSeq,
    ) -> Outcome<Vec<fa_model::Supersession>> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.admit_whole_book(Some(at))? {
            return Ok(Err(refusal));
        }
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            Ok(Ok(fa_journal::post::superseded_by_at(db, book, vid, at)?))
        }))
    }

    /// Every entry that ever held the document place `reversal` emptied
    /// ([`fa_journal::outcome::document_claim::document_holders`]).
    pub fn document_holders(&self, reversal: VId) -> Outcome<Vec<EntryRef>> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(None)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            Ok(Ok(fa_journal::outcome::document_claim::document_holders(
                db, book, reversal, at,
            )?))
        }))
    }

    /// The entry whose digest a ledger line, a certificate or a refusal
    /// prints. Finding it reads the whole book, so a narrower capability is
    /// refused before anything is read.
    pub fn entry_by_digest(&self, digest: &[u8; 32]) -> Outcome<Option<VId>> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(None)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, _| {
            Ok(Ok(fa_journal::post::entry_by_digest_at(db, digest, at)?))
        }))
    }

    /// Which of `vids` are recorded and still in force: no standing Reversal
    /// takes them back.
    pub fn standing_entries(&self, vids: &[VId]) -> Outcome<Vec<VId>> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(None)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, _| {
            let mut standing = Vec::new();
            for &vid in vids {
                if fa_journal::outcome::document_claim::stands_at(db, vid, at)? {
                    standing.push(vid);
                }
            }
            Ok(Ok(standing))
        }))
    }

    /// A functional trial balance over resident, authenticated target history.
    /// Current authority belongs to this scope's source, including when the
    /// target is a scenario fork made before the reader's token was issued.
    /// Like an ordinary functional read, this folds retained base amounts;
    /// it neither certifies the replay nor supplies new valuation inputs.
    pub fn functional_trial_balance(
        &self,
        selection: &crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::FunctionalTrialBalance> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let purposes = self.book.purposes();
        with_store!(&self.book.store, core => core.query(&purposes, |db, book| {
            let historical = crate::certificate::context_at(db, book, at)?;
            let book = historical.book();
            fa_journal::entry_history::verify_entry_history(db, &purposes, book, Some(at))?;
            crate::functional_trial_balance::report_at_with_context(
                db, &purposes.query(), book, selection, at,
            )
        }))
    }

    /// Consolidate resident target history under the current source's
    /// whole-book read authority. A scenario contributes its fork's group
    /// structure and its rehearsed entries, never current trunk balances.
    pub fn consolidation(
        &self,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::consolidation::Consolidation> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let purposes = self.book.purposes();
        with_store!(&self.book.store, core => core.query(&purposes, |db, book| {
            let historical = crate::certificate::context_at(db, book, at)?;
            let book = historical.book();
            fa_journal::entry_history::verify_entry_history(db, &purposes, book, Some(at))?;
            crate::consolidation::declared_consolidation_at(db, book, period, at)
        }))
    }

    /// Consolidate resident target history in its shared functional currency.
    /// Every retained valuation is verified before the existing group engine
    /// derives eliminations and noncontrolling interest; no new rate is chosen.
    pub fn functional_consolidation(
        &self,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::consolidation::FunctionalConsolidation> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let purposes = self.book.purposes();
        with_store!(&self.book.store, core => core.query(&purposes, |db, book| {
            let historical = crate::certificate::context_at(db, book, at)?;
            let book = historical.book();
            fa_journal::entry_history::verify_entry_history(db, &purposes, book, Some(at))?;
            if let Err(refusal) = crate::certificate::verify_functional_sources(
                db, &purposes, book, at,
            )? {
                return Ok(Err(refusal));
            }
            crate::consolidation::declared_functional_consolidation_at(db, book, period, at)
        }))
    }

    /// A built-in functional statement over resident target history. The
    /// original capability is admitted on its current source, even when the
    /// target is a scenario that predates the reader's token.
    pub fn functional_statement(
        &self,
        selection: &crate::StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::Statement> {
        let selection = selection.clone().normalize();
        if !selection.is_canonical() {
            return Ok(Err(crate::statements::invalid(
                "select nonempty, bounded statement periods",
            )));
        }
        let selection = crate::CloseStatementSelection::Functional(selection);
        match self.close_statement(&selection, known_at)? {
            Ok(crate::ReportOutput::FunctionalStatement(statement)) => Ok(Ok(*statement)),
            Ok(_) => Err(KernelError::Corrupt(
                "a scoped functional statement returned another report family".into(),
            )
            .into()),
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    /// An approved native or functional company statement over resident
    /// target history, under the current source's whole-book read authority.
    /// This preserves the selected activation and retained valuation evidence;
    /// it neither certifies the replay nor installs authority in it.
    pub fn custom_statement(
        &self,
        selection: &crate::CustomStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CustomStatementReport> {
        let selection = crate::CloseStatementSelection::Custom(selection.clone().normalize());
        match self.close_statement(&selection, known_at)? {
            Ok(crate::ReportOutput::CustomStatement(statement)) => Ok(Ok(*statement)),
            Ok(_) => Err(KernelError::Corrupt(
                "a scoped company statement returned another report family".into(),
            )
            .into()),
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    /// Resolve the target history's approved layout after current-source
    /// admission. A token issued after a scenario fork does not have to occur
    /// in that fork's historical authority rows.
    pub fn active_statement_definition(
        &self,
        name: &str,
        day: DateDay,
        known_at: CommitSeq,
    ) -> Outcome<Option<crate::statement_definition::ActivatedStatementDefinition>> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(Some(known_at))? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let purposes = self.book.purposes();
        with_store!(&self.book.store, core => core.query(&purposes, |db, book| {
            let historical = crate::certificate::context_at(db, book, at)?;
            crate::statement_definition::resolve_at(
                db,
                &purposes.query(),
                historical.book(),
                name,
                day,
                at,
            )
        }))
    }

    /// Evaluate one close-preview question over resident target history.
    /// Current authority always belongs to the source; the selected target
    /// supplies original activation, chart, entry and valuation evidence only.
    pub(crate) fn close_statement(
        &self,
        selection: &crate::CloseStatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::ReportOutput> {
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let purposes = self.book.purposes();
        with_store!(&self.book.store, core => core.query(&purposes, |db, book| {
            let historical = crate::certificate::context_at(db, book, at)?;
            let book = historical.book();
            fa_journal::entry_history::verify_entry_history(db, &purposes, book, Some(at))?;
            if selection.is_functional()
                && let Err(refusal) = crate::certificate::verify_functional_sources(
                    db, &purposes, book, at,
                )?
            {
                return Ok(Err(refusal));
            }
            match selection {
                crate::CloseStatementSelection::Native(selection) => {
                    Ok(crate::statements::report_at(db, book, selection, at)?
                        .map(|report| crate::ReportOutput::Statement(Box::new(report))))
                }
                crate::CloseStatementSelection::Functional(selection) => {
                    Ok(crate::statements::report_functional_at(db, book, selection, at)?
                        .map(|report| crate::ReportOutput::FunctionalStatement(Box::new(report))))
                }
                crate::CloseStatementSelection::Custom(selection) => {
                    Ok(crate::custom_statement::report_at(db, &purposes.query(), book, selection, at)?
                        .map(|report| crate::ReportOutput::CustomStatement(Box::new(report))))
                }
            }
        }))
    }

    /// A complete summary trial balance under this scope's current source
    /// authority. The fold uses only the query target's historical chart and
    /// entries, at the admitted target sequence.
    pub fn summary_trial_balance(
        &self,
        request: &crate::SummaryRequest,
    ) -> Outcome<crate::SummaryTrialBalance> {
        self.checkpoint()?;
        if std::ptr::eq(self.book, self.authority_source) {
            return with_store!(&self.book.store, core => core.summary_trial_balance(
                &self.purposes,
                self.capability().holder(),
                self.capability(),
                request,
            ));
        }
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(request.known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut selected = request.clone();
        selected.known_at = Some(at);
        with_store!(&self.book.store, core => core.summary_trial_balance_admitted(
            &self.purposes, &selected,
        ))
    }

    /// A native roll-forward at the admitted target sequence, using the
    /// unchanged capability's current authority on its source book.
    pub fn roll_forward(&self, request: &crate::RollForwardRequest) -> Outcome<crate::RollForward> {
        self.checkpoint()?;
        if std::ptr::eq(self.book, self.authority_source) {
            return with_store!(&self.book.store, core => core.roll_forward(
                &self.purposes,
                self.capability().holder(),
                self.capability(),
                request,
            ));
        }
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(request.known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut selected = request.clone();
        selected.known_at = Some(at);
        with_store!(&self.book.store, core => core.roll_forward_admitted(&self.purposes, &selected))
    }

    /// Detailed native movements from the target replay under this scope's
    /// current source authority. No scratch issuance is imported or trusted.
    pub fn general_ledger(
        &self,
        request: &crate::RollForwardRequest,
    ) -> Outcome<crate::GeneralLedger> {
        self.checkpoint()?;
        if std::ptr::eq(self.book, self.authority_source) {
            return with_store!(&self.book.store, core => core.general_ledger(
                &self.purposes,
                self.capability().holder(),
                self.capability(),
                request,
            ));
        }
        if let Err(refusal) = self.admit_current_source()? {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(request.known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut selected = request.clone();
        selected.known_at = Some(at);
        with_store!(&self.book.store, core => core.general_ledger_admitted(&self.purposes, &selected))
    }

    /// Classify native cash movements from this scope's admitted ledger.
    pub fn cash_flow(
        &self,
        request: &crate::RollForwardRequest,
        definition: &crate::CashFlowDefinition,
    ) -> Outcome<crate::CashFlow> {
        let source = match self.general_ledger(request)? {
            Ok(source) => source,
            Err(refusal) => return Ok(Err(refusal)),
        };
        source.classify_cash_flow(&self.purposes.query(), definition)
    }

    /// Split native cash movements from this scope's admitted ledger.
    pub fn split_cash_flow(
        &self,
        request: &crate::RollForwardRequest,
        definition: &crate::cash_flow_split::CashFlowSplitDefinition,
    ) -> Outcome<crate::cash_flow_split::SplitCashFlow> {
        let source = match self.general_ledger(request)? {
            Ok(source) => source,
            Err(refusal) => return Ok(Err(refusal)),
        };
        source.split_cash_flow(&self.purposes.query(), definition)
    }

    /// Classify native cash movements with the historical counterpart entries.
    pub fn cash_flow_with_policy(
        &self,
        request: &crate::RollForwardRequest,
        policy: &crate::cash_flow_policy::CashFlowPolicy,
    ) -> Outcome<crate::cash_flow_policy::PolicyCashFlow> {
        let ledger = match self.general_ledger(request)? {
            Ok(ledger) => ledger,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.project_cash_flow_policy(
            &self.purposes, ledger, policy,
        ))
    }

    /// Resolve the applicable policy from this scope's observed history.
    pub fn active_cash_flow_policy(
        &self,
        name: &str,
        from: DateDay,
        through: DateDay,
        at: CommitSeq,
    ) -> Outcome<Option<crate::cash_flow_policy_activation::ActivatedCashFlowPolicy>> {
        self.checkpoint()?;
        if let Err(refusal) = self.admit_whole_book(Some(at))? {
            return Ok(Err(refusal));
        }
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            crate::cash_flow_policy_activation::resolve_at(
                db, &self.purposes.query(), book, name, from, through, at,
            )
        }))
    }

    /// Reconcile income and adjustments from the same observed prefix as cash.
    pub fn indirect_cash_flow(
        &self,
        request: &crate::IndirectCashFlowRequest,
    ) -> Outcome<crate::IndirectCashFlow> {
        self.checkpoint()?;
        if std::ptr::eq(self.book, self.authority_source) {
            return with_store!(&self.book.store, core => core.indirect_cash_flow(
                &self.purposes, self.capability().holder(), self.capability(), request,
            ));
        }
        let ledger = match self.general_ledger(&request.cash)? {
            Ok(ledger) => ledger,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.indirect_cash_flow_from_ledger(
            &self.purposes, ledger, request,
        ))
    }

    /// Admit a native report at its recorded frontier under the scope
    /// caveats, before its query is constructed, and return the frontier.
    /// Stock balances run from inception, so a trial balance reaches every
    /// period through its latest selected one (a `periods` caveat refuses
    /// it; an `effective` caveat admits it only through that period's last
    /// day); period activity and an explanation reach exactly their
    /// periods; open items reach the whole book. A statement's or a
    /// regulatory schedule's columns, current and comparative, reach what
    /// their basis folds: a stock basis
    /// is a balance through the latest of them, an activity basis exactly
    /// their periods.
    pub fn admit_report(
        &self,
        selection: &crate::ReportSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<CommitSeq> {
        use crate::{ReportSelection, TrialBalanceSelection};
        fn codes(periods: &[String]) -> Vec<&str> {
            periods.iter().map(String::as_str).collect()
        }
        let seq = match self.frontier(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let book = self.book.context();
        let admitted = match selection {
            ReportSelection::TrialBalance(TrialBalanceSelection::Periods(periods)) => {
                self.authority.stock_through(book, seq, &codes(periods))
            }
            ReportSelection::TrialBalance(TrialBalanceSelection::Activity(periods)) => {
                self.authority.periods(book, seq, &codes(periods))
            }
            ReportSelection::TrialBalance(TrialBalanceSelection::AsOf(day)) => {
                self.authority.as_of(seq, *day)
            }
            ReportSelection::ExplainBalance { period, .. } => {
                self.authority.periods(book, seq, &[period.as_str()])
            }
            ReportSelection::Statement(_) | ReportSelection::RegulatorySchedule(_) => {
                let Some((kind, periods, comparative)) = selection.statement_columns() else {
                    return Err(BookError::Kernel(fa_journal::KernelError::Corrupt(
                        "a statement selection lacks its statement columns".into(),
                    )));
                };
                let mut reached = codes(periods);
                reached.extend(codes(comparative));
                match kind.basis() {
                    fa_statements::Basis::Stock => {
                        self.authority.stock_through(book, seq, &reached)
                    }
                    fa_statements::Basis::Activity => self.authority.periods(book, seq, &reached),
                }
            }
            // A dimension filter crosses accounts and periods: a scoped
            // capability is refused, never filtered.
            ReportSelection::OpenItems { .. }
            | ReportSelection::CustomStatement(_)
            | ReportSelection::FunctionalStatement(_)
            | ReportSelection::FunctionalTrialBalance(_)
            | ReportSelection::FunctionalDimensionTrialBalance { .. }
            | ReportSelection::Consolidation { .. }
            | ReportSelection::FunctionalConsolidation { .. }
            | ReportSelection::DeclaredConsolidation { .. }
            | ReportSelection::DeclaredFunctionalConsolidation { .. }
            | ReportSelection::DeclaredConsolidationRange(_)
            | ReportSelection::DeclaredFunctionalConsolidationRange(_)
            | ReportSelection::DimensionTrialBalance { .. } => self.authority.whole_book(seq),
        };
        Ok(admitted.map(|()| seq))
    }

    /// Admit a stock read as of civil `day` (every period that starts by
    /// then, such as an open-items snapshot): a `periods` caveat refuses it.
    pub fn admit_as_of(&self, day: DateDay, known_at: Option<CommitSeq>) -> Outcome<CommitSeq> {
        let seq = match self.frontier(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(self.authority.as_of(seq, day).map(|()| seq))
    }

    /// Admit a read of exactly the periods `codes` (a period's history, or
    /// one register in it) at its recorded frontier.
    pub fn admit_periods(&self, codes: &[&str], known_at: Option<CommitSeq>) -> Outcome<CommitSeq> {
        let seq = match self.frontier(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(self
            .authority
            .periods(self.book.context(), seq, codes)
            .map(|()| seq))
    }

    /// One period's metadata at an admitted frontier. The selected period
    /// is judged before its point read; no current or unrelated period rows
    /// are loaded while resolving a historical report's effective boundary.
    pub fn period_at(&self, code: &str, known_at: Option<CommitSeq>) -> Outcome<Option<PeriodRow>> {
        self.checkpoint()?;
        let seq = match self.admit_periods(&[code], known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            let row = db
                .vertex_at(fa_model::period_vid(&book.calendar.id, code), seq)
                .map_err(KernelError::from)?;
            let period = row
                .filter(|row| row.labels.contains(&fa_model::symbols::label::PERIOD))
                .map(|row| PeriodRow::decode(&row))
                .transpose()?;
            Ok(Ok(period))
        }))
    }

    /// The chart at an admitted frontier, judged as a stock read as of civil
    /// `day` (the reach of [`Self::admit_as_of`]): an as-of reader inside an
    /// `effective` caveat sees the account rows its snapshot relies on (an
    /// audit sample's normal side) without being admitted to the whole book.
    pub fn accounts_as_of(
        &self,
        day: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Vec<AccountRow>> {
        self.checkpoint()?;
        let seq = match self.admit_as_of(day, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.chart_accounts_at(seq)
    }

    /// Accounts of the observed book at a whole-book read frontier.
    pub fn accounts_at(&self, known_at: CommitSeq) -> Outcome<Vec<AccountRow>> {
        let seq = match self.admit_whole_book(Some(known_at))? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.chart_accounts_at(seq)
    }

    fn chart_accounts_at(&self, seq: CommitSeq) -> Outcome<Vec<AccountRow>> {
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            if seq > db.frontier().map_err(KernelError::from)? {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    "chart history cannot select a future recorded sequence",
                    "plan §4.3 (journaled chart history)",
                    "select an existing recorded sequence",
                )));
            }
            let chart = fa_journal::chart::read_at(db, book, seq)?;
            let mut accounts: Vec<_> = chart.accounts().values().cloned().collect();
            accounts.sort_by(|left, right| left.code.cmp(&right.code));
            Ok(Ok(accounts))
        }))
    }

    /// Account roles and the frontier they were read at. A replay uses the
    /// roles in its observed history under the authority of its source.
    pub fn account_roles(
        &self,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(CommitSeq, crate::account_role::AccountRoles)> {
        let at = match self.admit_whole_book(known_at)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            let head = db.frontier().map_err(KernelError::from)?;
            if at > head {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    format!("known-at {} is beyond the book head {}", at.0, head.0),
                    "plan §7.5 (recorded/effective report coordinates)",
                    "select a retained known-at frontier at or before the book head",
                )));
            }
            Ok(Ok((at, fa_journal::account_roles_at(db, book, at)?)))
        }))
    }

    /// Admit a read of the whole book at its recorded frontier: an entry,
    /// its lineage or its evidence, whose period is known only once read.
    /// A historical-only capability must select an explicit recorded prefix.
    pub fn admit_whole_book(&self, known_at: Option<CommitSeq>) -> Outcome<CommitSeq> {
        self.checkpoint()?;
        if let Some(seq) = known_at {
            return Ok(self.authority.whole_book(seq).map(|()| seq));
        }
        if let Err(denial) =
            fa_policy::reach(self.capability(), &fa_policy::Reach::whole_book(true), None)
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.frontier(None)
    }

    /// Compare effective-date aging and stock at one frontier of the observed book.
    pub fn reconcile_effective_date_aging(
        &self,
        request: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::AgingReconciliation> {
        let head = match self.admit_whole_book(None)? {
            Ok(head) => head,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core =>
            core.reconcile_effective_date_aging_admitted(&self.purposes, head, request)
        )
    }

    /// Compare contractual aging and stock at one frontier of the observed book.
    pub fn reconcile_due_date_aging(
        &self,
        request: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::DueDateAgingReconciliation> {
        let head = match self.admit_whole_book(None)? {
            Ok(head) => head,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core =>
            core.reconcile_due_date_aging_admitted(&self.purposes, head, request)
        )
    }

    /// Compare all selected leaves against stock at one frontier of the observed book.
    pub fn reconcile_aging_portfolio(
        &self,
        request: &crate::aging::portfolio::AgingPortfolioRequest,
    ) -> Outcome<crate::aging::portfolio::AgingPortfolio> {
        let head = match self.admit_whole_book(None)? {
            Ok(head) => head,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core =>
            core.reconcile_aging_portfolio_admitted(&self.purposes, head, request)
        )
    }

    /// The book's genesis specification at an admitted recorded frontier.
    /// Historical readers use this for defaults such as the base unit instead
    /// of loading the current Book row after admitting an earlier prefix.
    pub fn spec_at(&self, known_at: Option<CommitSeq>) -> Outcome<Option<BookSpec>> {
        self.checkpoint()?;
        let seq = match self.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
            let Some(row) = db
                .vertex_at(fa_journal::rows::book_root(), seq)
                .map_err(KernelError::from)?
                .filter(|row| row.labels.contains(&fa_model::symbols::label::BOOK))
            else {
                return Ok(Ok(None));
            };
            let payload = fa_journal::rows::bytes(
                &row,
                fa_model::symbols::property::FA_PAYLOAD,
                "book._fa_payload",
            )?;
            let spec = BookSpec::decode(&payload)?;
            if spec.book_id != book.book_id {
                return Err(KernelError::Corrupt(
                    "historical Book specification belongs to another book".into(),
                ).into());
            }
            Ok(Ok(Some(spec)))
        }))
    }

    /// [`Book::explain_balance`] under the scope caveats: it reaches its one
    /// period.
    pub fn explain_balance(
        &self,
        account: VId,
        period_code: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<BalanceExplanation> {
        self.checkpoint()?;
        let selection = crate::ReportSelection::ExplainBalance {
            account,
            period: period_code.to_string(),
        };
        let seq = match self.admit_report(&selection, known_at)? {
            Ok(seq) => seq,
            Err(r) => return Ok(Err(r)),
        };
        Ok(Ok(
            with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
                Ok(fa_registers::explain_balance_with_context(
                    db,
                    &self.purposes.query(),
                    book,
                    account,
                    period_code,
                    Some(seq),
                )?)
            }))?,
        ))
    }

    /// [`Book::open_items_report`] under the scope caveats: open items reach
    /// the whole book up to the admitted recorded frontier.
    pub fn open_items_report(
        &self,
        account: Option<VId>,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::OpenItemsReport> {
        self.checkpoint()?;
        let seq =
            match self.admit_report(&crate::ReportSelection::OpenItems { account }, known_at)? {
                Ok(seq) => seq,
                Err(refusal) => return Ok(Err(refusal)),
            };
        Ok(Ok(
            with_store!(&self.book.store, core => core.open_items_report(&self.purposes, account, Some(seq)))?,
        ))
    }

    /// [`Book::open_items_as_of`] under the scope caveats: reaches every period
    /// starting on or before `effective_through` at the admitted frontier.
    pub fn open_items_as_of(
        &self,
        account: Option<VId>,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::OpenItemSnapshot> {
        self.checkpoint()?;
        let seq = match self.admit_as_of(effective_through, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.book.store, core => core.open_items_as_of(
                &self.purposes, account, effective_through, Some(seq)
            ))?,
        ))
    }

    /// [`Book::effective_date_aging`] under the scope caveats.
    pub fn effective_date_aging(
        &self,
        account: Option<VId>,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
        buckets: &crate::AgingBuckets,
    ) -> Outcome<crate::EffectiveDateAging> {
        self.checkpoint()?;
        let seq = match self.admit_as_of(effective_through, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.book.store, core => core.effective_date_aging(
                &self.purposes, account, effective_through, Some(seq), buckets
            ))?,
        ))
    }

    /// [`Book::due_date_aging`] under the scope caveats.
    pub fn due_date_aging(
        &self,
        account: Option<VId>,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
        buckets: &crate::AgingBuckets,
    ) -> Outcome<crate::DueDateAging> {
        self.checkpoint()?;
        let seq = match self.admit_as_of(effective_through, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.book.store, core => core.due_date_aging(
                &self.purposes, account, effective_through, Some(seq), buckets
            ))?,
        ))
    }

    /// [`Book::lots`] under the scope caveats: whole-book reach at the
    /// admitted recorded frontier.
    pub fn lots(
        &self,
        account: VId,
        effective_through: Option<DateDay>,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::LotsReport> {
        self.checkpoint()?;
        let seq = match self.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.book.store, core => core.lots(&self.purposes, account, effective_through, Some(seq)))?,
        ))
    }

    /// [`Book::period_transitions`] under the scope caveats: reaches its one
    /// period at head.
    pub fn period_transitions(
        &self,
        period_code: &str,
    ) -> Outcome<Vec<fa_journal::PeriodTransitionRecord>> {
        self.checkpoint()?;
        if let Err(refusal) = self.admit_periods(&[period_code], None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.period_transitions(&self.purposes, period_code))?,
        ))
    }

    /// [`Book::explain_entry_lineage`] under the scope caveats: whole-book
    /// reach at the admitted recorded frontier.
    pub fn explain_entry_lineage(
        &self,
        entry_vid: VId,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Option<fa_journal::LineageReport>> {
        self.checkpoint()?;
        let seq = match self.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.book.store, core => core.explain_entry_lineage(
                &self.purposes, entry_vid, Some(seq)
            ))?,
        ))
    }

    /// [`Book::explain_entry_evidence`] under the scope caveats: whole-book
    /// reach at head.
    pub fn explain_entry_evidence(
        &self,
        entry_vid: VId,
    ) -> Outcome<Option<fa_journal::EvidenceExplanation>> {
        self.checkpoint()?;
        if let Err(refusal) = self.admit_whole_book(None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.explain_entry_evidence(
                &self.purposes, entry_vid
            ))?,
        ))
    }

    /// [`Book::corroborated_tick_at`] under the scope caveats: `TimeEvidence`
    /// ticks are book-scoped controls without period, account, or effective-date
    /// scope, so admission checks current read authority and any recorded-at
    /// ceiling against `at`.
    pub fn corroborated_tick_at(&self, at: CommitSeq) -> Outcome<Option<fa_journal::Tick>> {
        self.checkpoint()?;
        let seq = match self.frontier(Some(at))? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.book.store, core => core.corroborated_tick_at(&self.purposes, seq))?,
        ))
    }

    /// [`Book::due_holds`] under the scope caveats: whole-book reach at head.
    pub fn due_holds(&self) -> Outcome<Vec<fa_journal::DueHold>> {
        self.checkpoint()?;
        if let Err(refusal) = self.admit_whole_book(None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.due_holds(&self.purposes))?,
        ))
    }

    /// [`Book::due_reversals`] under the scope caveats: whole-book reach at head.
    pub fn due_reversals(&self) -> Outcome<Vec<fa_journal::DueReversal>> {
        self.checkpoint()?;
        if let Err(refusal) = self.admit_whole_book(None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.due_reversals(&self.purposes))?,
        ))
    }

    /// [`Book::reversal_schedules_status`] under the scope caveats.
    pub fn reversal_schedules_status(&self) -> Outcome<Vec<fa_journal::DueReversal>> {
        self.checkpoint()?;
        if let Err(refusal) = self.admit_whole_book(None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.reversal_schedules_status(&self.purposes))?,
        ))
    }

    /// [`Book::clock_day`] under the scope caveats.
    pub fn clock_day(&self) -> Outcome<Result<fa_time::DateDay, fa_journal::ClockWaitReason>> {
        self.checkpoint()?;
        if let Err(refusal) = self.admit_whole_book(None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.clock_day(&self.purposes))?,
        ))
    }

    /// [`Book::open_items`] under the scope caveats: open items reach the
    /// whole book up to the admitted recorded frontier.
    pub fn open_items(
        &self,
        account: Option<VId>,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Vec<fa_registers::OpenItem>> {
        self.checkpoint()?;
        let seq =
            match self.admit_report(&crate::ReportSelection::OpenItems { account }, known_at)? {
                Ok(seq) => seq,
                Err(refusal) => return Ok(Err(refusal)),
            };
        Ok(Ok(
            with_store!(&self.book.store, core => core.open_items(&self.purposes, account, Some(seq)))?,
        ))
    }

    /// [`Book::query_native`] under the scope caveats: whole-book reach at
    /// `known_at`.
    pub fn query_native(
        &self,
        native: &crate::NativeQuery,
        known_at: CommitSeq,
        period: Option<&str>,
    ) -> Outcome<crate::QueryRows> {
        self.checkpoint()?;
        let seq = match self.admit_whole_book(Some(known_at))? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.query_native(&self.purposes, native, seq, period))
    }

    /// [`Book::has_delta_since`] under the scope caveats: whole-book reach at
    /// head.
    pub fn has_delta_since(&self, since: CommitSeq) -> Outcome<bool> {
        self.checkpoint()?;
        if let Err(refusal) = self.admit_whole_book(None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.has_delta_since(&self.purposes, since))?,
        ))
    }

    /// [`Book::verify_registers`] under the scope caveats: reaches its one
    /// period at head.
    pub fn verify_registers(&self, period_code: &str) -> Outcome<fa_registers::Verification> {
        self.checkpoint()?;
        if let Err(refusal) = self.admit_periods(&[period_code], None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.verify_registers(&self.purposes, period_code))?,
        ))
    }

    /// [`Book::fold_period`] under the scope caveats: reaches its one period at
    /// head.
    pub fn fold_period(&self, period_code: &str) -> Outcome<fa_registers::Fold> {
        self.checkpoint()?;
        if let Err(refusal) = self.admit_periods(&[period_code], None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.fold_period(&self.purposes, period_code))?,
        ))
    }

    /// [`Book::statement`] under the scope caveats: stock statements reach from
    /// inception through the latest selected period; activity statements reach
    /// only their selected periods.
    pub fn statement(
        &self,
        selection: crate::StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::Statement> {
        self.checkpoint()?;
        let reach = crate::ReportSelection::Statement(Box::new(selection.clone()));
        let seq = match self.admit_report(&reach, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.statement(&self.purposes, selection, Some(seq)))
    }

    /// [`Book::certify_trial_balance`] under the scope caveats.
    pub fn certify_trial_balance(
        &self,
        selection: crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedTrialBalance> {
        self.checkpoint()?;
        let reach = crate::ReportSelection::TrialBalance(selection.clone());
        let seq = match self.admit_report(&reach, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.certify_trial_balance(
            &self.purposes, selection, Some(seq)
        ))
    }

    /// [`Book::certify_report`] under the scope caveats.
    pub fn certify_report(
        &self,
        selection: crate::ReportSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        self.checkpoint()?;
        let seq = match self.admit_report(&selection, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        with_store!(&self.book.store, core => core.certify_report(&self.purposes, selection, Some(seq)))
    }

    /// [`Book::replay_report`] under the scope caveats: observes both the
    /// certificate's `known_at` and any retained `time_selection` frontier.
    pub fn replay_report(
        &self,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<crate::ReportOutput> {
        self.checkpoint()?;
        let observed_seq = certificate
            .time_selection
            .as_ref()
            .map_or(certificate.known_at, |t| {
                certificate.known_at.max(CommitSeq(t.resolution.frontier))
            });
        if let Err(refusal) = self.admit_report(&certificate.selection, Some(observed_seq))? {
            return Ok(Err(refusal));
        }
        with_store!(&self.book.store, core => core.replay_report(&self.purposes, certificate))
    }

    /// [`Book::spec`] under the scope caveats: book-scoped genesis metadata at
    /// the admitted frontier.
    pub fn spec(&self) -> Outcome<BookSpec> {
        self.checkpoint()?;
        if !std::ptr::eq(self.book, self.authority_source)
            && let Err(refusal) = self.admit_current_source()?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.frontier(None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.spec(&self.purposes))?,
        ))
    }

    /// [`Self::spec`] at the recorded coordinate a report selects (`None`: the
    /// head). A `known_at_most`-pinned capability reads the calendar its
    /// report needs at its own coordinate, never at the head it may not see.
    /// Like [`Self::spec`] it admits a reader of one period or entity;
    /// [`Self::spec_at`] asks for the whole book.
    pub fn genesis_spec_at(&self, known_at: Option<CommitSeq>) -> Outcome<BookSpec> {
        let Some(at) = known_at else {
            return self.spec();
        };
        self.checkpoint()?;
        if !std::ptr::eq(self.book, self.authority_source)
            && let Err(refusal) = self.admit_current_source()?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.frontier(Some(at))? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.spec_at(&self.purposes, at))?,
        ))
    }

    /// [`Book::periods`] under the scope caveats: whole-book reach at head.
    pub fn periods(&self) -> Outcome<Vec<PeriodRow>> {
        self.checkpoint()?;
        if !std::ptr::eq(self.book, self.authority_source)
            && let Err(refusal) = self.admit_current_source()?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.admit_whole_book(None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.periods(&self.purposes))?,
        ))
    }

    /// Every period the book had at `at`, in calendar order and in the state it
    /// was then in, under whole-book reach at `at`.
    pub fn periods_at(&self, at: CommitSeq) -> Outcome<Vec<PeriodRow>> {
        self.checkpoint()?;
        if !std::ptr::eq(self.book, self.authority_source)
            && let Err(refusal) = self.admit_current_source()?
        {
            return Ok(Err(refusal));
        }
        let at = match self.admit_whole_book(Some(at))? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.book.store, core => core.query(&self.purposes, |db, _| {
                Ok(fa_journal::genesis::list_periods_at(db, at)?)
            }))?,
        ))
    }

    /// [`Book::recorded_period_states_at`] under the scope caveats: whole-book
    /// reach at `at`.
    pub fn recorded_period_states_at(
        &self,
        at: CommitSeq,
        from: DateDay,
    ) -> Outcome<Vec<(String, fa_time::PeriodState)>> {
        self.checkpoint()?;
        if !std::ptr::eq(self.book, self.authority_source)
            && let Err(refusal) = self.admit_current_source()?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.admit_whole_book(Some(at))? {
            return Ok(Err(refusal));
        }
        Ok(Ok(with_store!(&self.book.store, core => {
            core.recorded_period_states_at(&self.purposes, at, from)
        })?))
    }

    /// [`Book::accounts`] under the scope caveats: whole-book reach at head.
    pub fn accounts(&self) -> Outcome<Vec<AccountRow>> {
        self.checkpoint()?;
        if !std::ptr::eq(self.book, self.authority_source)
            && let Err(refusal) = self.admit_current_source()?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.admit_whole_book(None)? {
            return Ok(Err(refusal));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.accounts(&self.purposes))?,
        ))
    }

    /// [`Book::rea_snapshot`] under the scope caveats: whole-book reach at the
    /// admitted recorded frontier.
    pub fn rea_snapshot(&self, known_at: Option<CommitSeq>) -> Outcome<fa_journal::ReaSnapshot> {
        self.checkpoint()?;
        if !std::ptr::eq(self.book, self.authority_source)
            && let Err(refusal) = self.admit_current_source()?
        {
            return Ok(Err(refusal));
        }
        let seq = match self.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.book.store, core => core.rea_snapshot(&self.purposes, Some(seq)))?,
        ))
    }

    /// The authorized head trial balance and its actual serving basis.
    /// Admission precedes the maintained read; the scope's immutable book
    /// borrow prevents a publication between those operations. This reads
    /// resident history only and never loads history or repairs a cache.
    /// Inspecting the delta window requires whole-book authority; a narrower
    /// admitted report uses its literal fixed-prefix path instead.
    pub fn trial_balance_served(
        &self,
        periods: &[String],
    ) -> Outcome<(TrialBalance, fa_registers::Served)> {
        self.trial_balance_served_at(periods, None)
    }

    /// An authorized trial balance at one recorded frontier, with its actual
    /// serving basis. Historical metadata, cells, checkpoints and tail all
    /// use the admitted sequence; later cache maintenance cannot change it.
    /// A known-at ceiling permits this historical path without admitting the
    /// current head. Narrower account, period or effective scopes retain the
    /// literal path, which does not inspect the global register window.
    pub fn trial_balance_served_at(
        &self,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<(TrialBalance, fa_registers::Served)> {
        self.checkpoint()?;
        let selection = crate::TrialBalanceSelection::Periods(periods.to_vec());
        let seq = match self.admit_report(&selection.into(), known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = self.authority.whole_book(seq) {
            let report = with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
                Ok(fa_registers::trial_balance_at_with_context(
                    db,
                    &self.purposes.query(),
                    book,
                    periods,
                    Some(seq),
                )?)
            }))?;
            return Ok(Ok((
                report,
                fa_registers::Served::Literal(format!(
                    "this capability cannot inspect the register window ({}: {}); the read folds the journal",
                    refusal.code, refusal.message
                )),
            )));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.trial_balance_served_at(
                &self.purposes, periods, Some(seq),
            ))?,
        ))
    }

    /// [`Book::trial_balance_at`] under the scope caveats (see
    /// [`Self::admit_report`]). Maintained cells or checkpoints at the selected
    /// frontier supply an exact tail when available; otherwise the journal
    /// is folded literally at that same frontier.
    pub fn trial_balance_at(
        &self,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<TrialBalance> {
        Ok(self
            .trial_balance_served_at(periods, known_at)?
            .map(|(report, _)| report))
    }

    /// [`Book::balance_as_of`] under the scope caveats: it reaches every
    /// period that starts by `day`, so a `periods` caveat refuses it.
    pub fn balance_as_of(
        &self,
        day: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<TrialBalance> {
        Ok(self
            .balance_as_of_served(day, known_at)?
            .map(|(report, _)| report))
    }

    /// The authorized civil-date report and its serving basis at the admitted
    /// frontier. Effective-date caveats can permit the literal report while
    /// denying access to the whole-book register window.
    pub fn balance_as_of_served(
        &self,
        day: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(TrialBalance, fa_registers::Served)> {
        self.checkpoint()?;
        let seq = match self.admit_as_of(day, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = self.authority.whole_book(seq) {
            let report = with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
                Ok(fa_registers::balance_as_of_with_context(
                    db,
                    &self.purposes.query(),
                    book,
                    day,
                    Some(seq),
                )?)
            }))?;
            return Ok(Ok((
                report,
                fa_registers::Served::Literal(format!(
                    "this capability cannot inspect the register window ({}: {}); the read folds the journal",
                    refusal.code, refusal.message
                )),
            )));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.balance_as_of_served(&self.purposes, day, Some(seq)))?,
        ))
    }

    /// Authorized activity at HEAD, with the actual cache cursor and tail
    /// or the reason for a literal fallback. Only the selected periods are
    /// admitted. Like [`Self::trial_balance_served`], this loads no history
    /// and cannot repair or advance a cache. A period or effective-date caveat
    /// uses the admitted literal report without inspecting the global window.
    pub fn period_activity_served(
        &self,
        periods: &[String],
    ) -> Outcome<(TrialBalance, fa_registers::Served)> {
        self.period_activity_served_at(periods, None)
    }

    /// Authorized activity at one recorded frontier, including historical
    /// reads admitted by a known-at ceiling. The cache and its exact tail are
    /// pinned to that sequence. Missing or damaged retained cache state uses
    /// the literal fold; reading neither advances nor repairs the cache.
    pub fn period_activity_served_at(
        &self,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<(TrialBalance, fa_registers::Served)> {
        self.checkpoint()?;
        let selection = crate::TrialBalanceSelection::Activity(periods.to_vec());
        let seq = match self.admit_report(&selection.into(), known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = self.authority.whole_book(seq) {
            let report = with_store!(&self.book.store, core => core.query(&self.purposes, |db, book| {
                Ok(fa_registers::period_activity_with_context(
                    db,
                    &self.purposes.query(),
                    book,
                    periods,
                    Some(seq),
                )?)
            }))?;
            return Ok(Ok((
                report,
                fa_registers::Served::Literal(format!(
                    "this capability cannot inspect the register window ({}: {}); the read folds the journal",
                    refusal.code, refusal.message
                )),
            )));
        }
        Ok(Ok(
            with_store!(&self.book.store, core => core.period_activity_served_at(
                &self.purposes, periods, Some(seq),
            ))?,
        ))
    }

    /// [`Book::period_activity`] under the scope caveats: it reaches exactly
    /// the selected periods. Both head and historical reads use exact
    /// maintained state when the authority and retained history permit it.
    pub fn period_activity(
        &self,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<TrialBalance> {
        Ok(self
            .period_activity_served_at(periods, known_at)?
            .map(|(report, _)| report))
    }
}
