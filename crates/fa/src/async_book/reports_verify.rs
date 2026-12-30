//! Open-item/lot reads, journal and projection verifiers, Lantern procedures,
//! Z-set projection indexes, trial balances, statements, report certificates,
//! access logging, and maintained-register head reads for [`AsyncBook`].

use asupersync::fs::Vfs;
use fa_journal::KernelError;
use fa_registers::{
    AvailabilityVerification, BalanceExplanation, OpenItem, OpenItemVerification, TrialBalance,
};
use fa_time::DateDay;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::AsyncBook;
use crate::book::{BookError, Outcome};

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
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
    /// All parts of the check share one read of the journal (fa-1tod).
    pub fn verify_projections(
        &self,
        cx: &PurposeContexts,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_journal::ProjectionVerification, BookError> {
        self.query(cx, |db, book| {
            let at = known_at.unwrap_or(db.frontier().map_err(fa_journal::KernelError::from)?);
            let journal = fa_journal::entry_storage::JournalRead::decoded_at(db, at)?;
            let mut verification =
                fa_journal::projections::verify_projections_in(db, book, &journal)?;
            verification
                .drift
                .extend(crate::statement_definition::verify_in(
                    db,
                    &cx.query(),
                    book,
                    &journal,
                )?);
            verification
                .drift
                .extend(crate::cash_flow_policy_activation::verify_in(
                    db,
                    &cx.query(),
                    book,
                    &journal,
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

    /// Refold every document claim from the entries recorded up to the head
    /// and compare it with the stored one (`fa verify documents`; bead
    /// fa-r8zg.38). The head it was judged at comes first.
    pub fn verify_document_claims(
        &self,
        cx: &PurposeContexts,
    ) -> Result<
        (
            CommitSeq,
            fa_journal::outcome::document_claim::DocumentClaimVerification,
        ),
        BookError,
    > {
        let at = self.head(cx)?;
        self.query(cx, |db, book| {
            Ok((
                at,
                fa_journal::outcome::document_claim::verify_document_claims(db, cx, book, at)?,
            ))
        })
    }

    /// Rebuild every rule's timeline from its activations and withdrawals
    /// recorded up to the head and compare it with the stored one (`fa verify
    /// rules`; bead fa-w0nf). The head it was judged at comes first.
    pub fn verify_rule_timelines(
        &self,
        cx: &PurposeContexts,
    ) -> Result<(CommitSeq, crate::rule::RuleTimelineVerification), BookError> {
        let at = self.head(cx)?;
        self.query(cx, |db, book| {
            Ok((
                at,
                fa_journal::rule::verify_rule_timelines(db, cx, book, at)?,
            ))
        })
    }

    /// [`fa_journal::outcome::document_claim::place_start`] at the head.
    pub(crate) fn document_place_start(
        &self,
        cx: &PurposeContexts,
        named: VId,
    ) -> Result<Option<VId>, BookError> {
        let at = self.head(cx)?;
        self.query(cx, |db, book| {
            Ok(fa_journal::outcome::document_claim::place_start(
                db, book, named, at,
            )?)
        })
    }

    /// What became of the document that `posted`, an entry of `principal`,
    /// entered or took back: [`fa_journal::outcome::document_claim::document_standing`]
    /// at the head. `None` for another principal's entry.
    pub(crate) fn document_standing(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        posted: VId,
    ) -> Result<Option<fa_journal::outcome::document_claim::DocumentStanding>, BookError> {
        let at = self.head(cx)?;
        self.query(cx, |db, book| {
            let Some((entry, _)) = fa_journal::post::read_entry_at(db, posted, at)? else {
                return Ok(None);
            };
            if entry.proposal.principal_ref != principal {
                return Ok(None);
            }
            use fa_journal::outcome::document_claim::document_standing;
            if let Some(standing) = document_standing(db, book, posted, at)? {
                return Ok(Some(standing));
            }
            // A reversal holds no place itself: ask about what it reversed.
            let reversed = entry
                .proposal
                .supersession
                .iter()
                .find(|link| link.kind == fa_model::SupersessionKind::Reverses);
            Ok(match reversed {
                Some(link) => document_standing(db, book, link.target.vid, at)?,
                None => None,
            })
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

    /// The entries that keep a report in the book's currency from being made:
    /// foreign money without its value (fa-r8zg.32). Read-only.
    pub fn unvalued_foreign_entries(
        &self,
        cx: &PurposeContexts,
        known_at: Option<CommitSeq>,
    ) -> Result<fa_registers::UnvaluedForeignEntries, BookError> {
        self.query(cx, |db, book| {
            Ok(fa_registers::unvalued_foreign_entries(db, book, known_at)?)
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

    /// Verify native Entry integrity, period projections and the approvals
    /// recorded with each transition at one captured prefix, loading complete
    /// retained history under current read authority. No journal commit or
    /// projection repair is performed.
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
            &crate::book::PRINCIPAL_SIGNATURES,
        )
        .await?)
    }

    /// Verify native Entry integrity and judge the approvals recorded with
    /// every posting and book control again at one captured prefix, with the
    /// admission and history loading of [`Self::verify_periods_with_history`],
    /// which judges the period transitions.
    pub async fn verify_entry_approvals_with_history(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::EntryApprovalsHistoryVerification> {
        Ok(fa_journal::verify_entry_approvals_with_history(
            &mut self.db,
            cx,
            &self.context,
            principal,
            capability,
            known_at,
            &crate::book::PRINCIPAL_SIGNATURES,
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
        self.run_procedure_detailed(cx, procedure, known_at, effective_through, budget)
            .map(|(run, _)| run)
    }

    /// Keep supporting calculations from the same snapshot and work budget.
    pub fn run_procedure_detailed(
        &self,
        cx: &PurposeContexts,
        procedure: &dyn fa_lantern::Procedure,
        known_at: Option<CommitSeq>,
        effective_through: Option<fa_time::DateDay>,
        budget: Option<u64>,
    ) -> Result<(fa_lantern::ProcedureRun, fa_lantern::ProcedureDetail), BookError> {
        self.query(cx, |db, book| {
            let snapshot =
                fa_lantern::Snapshot::read(db, &cx.query(), book, known_at, effective_through)?;
            Ok(fa_lantern::run_over_detailed(
                &snapshot,
                book,
                procedure,
                budget,
                Some(&cx.query()),
            )?)
        })
    }

    /// Run `procedure` and measure how many planted test schemes it finds
    /// (`fa-r8zg.42`), both over one snapshot. The schemes are planted in
    /// memory only; `budget` bounds the run and each planted run separately.
    pub fn run_procedure_with_power(
        &self,
        cx: &PurposeContexts,
        procedure: &dyn fa_lantern::Procedure,
        known_at: Option<CommitSeq>,
        effective_through: Option<fa_time::DateDay>,
        budget: Option<u64>,
        power: fa_lantern::PowerRequest,
    ) -> Result<(fa_lantern::ProcedureRun, fa_lantern::SeededPowerReport), BookError> {
        self.query(cx, |db, book| {
            let query = cx.query();
            let snapshot =
                fa_lantern::Snapshot::read(db, &query, book, known_at, effective_through)?;
            let run =
                fa_lantern::run_over_metered(&snapshot, book, procedure, budget, Some(&query))?;
            let measured = fa_lantern::measure_seeded_power(
                &snapshot,
                book,
                procedure,
                power,
                budget,
                Some(&query),
            )?;
            Ok((run, measured))
        })
    }

    /// Evaluate a registered Lantern procedure while citing a retained
    /// split-conformal [`fa_lantern::RetainedThresholdCard`] (`fa-r8zg.20`),
    /// refusing cards whose calibration entries overlap `snapshot` or whose
    /// procedure, version, or parameter disagrees.
    pub fn run_procedure_with_threshold_card(
        &self,
        cx: &PurposeContexts,
        procedure: &dyn fa_lantern::Procedure,
        known_at: Option<CommitSeq>,
        effective_through: Option<fa_time::DateDay>,
        budget: Option<u64>,
        threshold_card: &fa_lantern::RetainedThresholdCard,
    ) -> Result<(fa_lantern::ProcedureRun, fa_lantern::ProcedureDetail), BookError> {
        self.query(cx, |db, book| {
            let query = cx.query();
            let snapshot =
                fa_lantern::Snapshot::read(db, &query, book, known_at, effective_through)?;
            Ok(fa_lantern::run_over_with_threshold_card(
                &snapshot,
                book,
                procedure,
                budget,
                Some(&query),
                Some(threshold_card),
            )?)
        })
    }

    /// Load and validate a retained split-conformal
    /// [`fa_lantern::RetainedThresholdCard`] stored as a book document at or
    /// before `known_at` (`fa-r8zg.20`).
    ///
    /// Whole-book read admission precedes any observation; existence at
    /// `known_at` is checked via the intake custody receipt (`index 0`) before
    /// reading document bytes so no post-prefix existence oracle is exposed.
    pub async fn read_threshold_card_document(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        oid: &fa_model::Oid,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(u8, fa_lantern::RetainedThresholdCard)> {
        if let Err(refusal) = self
            .prepare_report_history(cx, capability.holder(), capability, known_at)
            .await?
        {
            return Ok(Err(refusal));
        }
        let seq = self.query(cx, |db, _| {
            Ok(fa_registers::resolve_known_at(db, known_at)?)
        })?;
        let intake_vid = fa_journal::custody::custody_vid(self.context.book_id, oid, 0);
        let retained_at_prefix = self.query(cx, |db, _| {
            let intake = db.vertex_at(intake_vid, seq).map_err(KernelError::from)?;
            Ok(intake.is_some())
        })?;
        if !retained_at_prefix {
            let oid_hex: String = oid.0.iter().map(|b| format!("{b:02x}")).collect();
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::EVIDENCE_UNKNOWN,
                fa_journal::refusal::exit::REFUSAL,
                format!(
                    "threshold card document {oid_hex} was not retained at or before known-at {}",
                    seq.0
                ),
                "plan §11.8 / fa-r8zg.20 (a threshold card must be retained as a book document at or before the procedure coordinate)",
                "retain the threshold card with `fa document add <card> --kind Workpaper` before running at this coordinate, or omit --known-at to run at HEAD",
            )));
        }
        let reach = fa_policy::Reach {
            observes: known_at.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
            ..fa_policy::Reach::whole_book(true)
        };
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        let doc_read = match query
            .with_restriction_async(fa_journal::read_document_for_with(
                &mut self.db,
                cx,
                &self.context,
                capability,
                &reach,
                &self.blobs,
                *oid,
                |_| Ok(()),
            ))
            .await?
        {
            Ok(read) => read,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let doc = match doc_read {
            fa_journal::DocumentRead::Full(doc) => doc,
            fa_journal::DocumentRead::Redacted(_) => {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::CAPABILITY,
                    fa_journal::refusal::exit::SAFETY,
                    "a retained threshold card cannot be decoded from a redacted view",
                    "plan §9.6 / §11.8 (split-conformal threshold cards require verified unredacted bytes)",
                    "retain the threshold card under an unredacted document kind (such as Workpaper) or run with revealing read authority",
                )));
            }
        };
        let card = match fa_lantern::RetainedThresholdCard::decode(&doc.bytes) {
            Ok(card) => card,
            Err(error) => {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::refusal::exit::USAGE,
                    format!("retained document is not a valid threshold card: {error}"),
                    "plan §11.8 / fa-r8zg.20 (canonical fa:threshold-card:v1 artifact required)",
                    "generate the card with `fa procedure calibrate ... --output <file>` and retain it with `fa document add <file> --kind Workpaper`",
                )));
            }
        };
        if let Err(error) = card.validate_conformal_integrity() {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::refusal::exit::REFUSAL,
                format!("retained threshold card failed split-conformal integrity check: {error}"),
                "plan §11.8 / fa-r8zg.20 (threshold card must pass independent split-conformal and Wilson interval checks)",
                "re-generate the card from the exact clean scores and labeled items with `fa procedure calibrate ... --output <file>`",
            )));
        }
        Ok(Ok((doc.kind, card)))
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
    /// It draws the flows that the tracing laws read: effective by
    /// `effective_through`, and neither reversed nor replaced by then.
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
            let mut legs = fa_lantern::projection::flow_legs(&snapshot, effective_through)?;
            let source_legs: Vec<_> = legs
                .iter()
                .filter(|leg| leg.entry == source && (leg.to == account || leg.from == account))
                .cloned()
                .collect();
            let Some(first_source) = source_legs.first() else {
                return Err(BookError::Lantern(fa_lantern::LanternError::Parameter {
                    procedure: "trace".into(),
                    name: "source".into(),
                    message: "the source entry has no live flow on the traced account".into(),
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
            let deposit = (fa_money::UnitId(unit_id), source_date);
            for leg in legs {
                let leg_unit = fa_money::UnitId(leg.unit_id);
                if !book.units.same_family(deposit.0, leg_unit) || leg.effective_date < source_date
                {
                    continue;
                }
                if leg.entry == source || leg.to == account || reachable.contains(&leg.from) {
                    // One exhibit draws amounts of one precision version. A
                    // flow in another one is refused, never left out unsaid.
                    if leg_unit != deposit.0 {
                        let moved = if leg.to == account { leg.to } else { leg.from };
                        return Err(BookError::Lantern(fa_lantern::trace::second_unit_version(
                            "trace",
                            &snapshot,
                            book,
                            deposit,
                            (leg.effective_date, moved, leg_unit),
                        )));
                    }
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
                effective_through,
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
            return Ok(Err(fa_journal::policy::refusal_in(&self.context, &denial)));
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

    /// The prefix a posting is derived from: head, or for a repeat the state
    /// its recorded entry was derived from. Authority is judged at head in
    /// both cases. Load the history first with [`Self::prepare_source_history`].
    pub(crate) fn derivation_basis(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::DerivationBasis> {
        self.query(cx, |db, book| {
            if let Err(refusal) = fa_journal::policy::current_at(db, book, capability)? {
                return Ok(Err(refusal));
            }
            Ok(Ok(fa_journal::derivation_basis(
                db,
                book,
                principal,
                idempotency_key,
            )?))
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
