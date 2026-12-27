//! Foreign-currency valuation from retained Rate evidence (plan §5.2 / §6.4).
//!
//! Rates enter through the authenticated evidence-upload path. Their source
//! and retrieval metadata are the uploader's assertions, not a verified
//! provider transcript. Valuation reads the exact retained documents under
//! current authority and writes nothing; ordinary posting independently
//! re-verifies the resulting amounts and evidence inside its transaction.
//! Functional period activity folds those immutable committed valuations.

use std::collections::BTreeSet;

use asupersync::fs::Vfs;
use fa_journal::fx::RATE_DOCUMENT_KIND;
use fa_journal::refusal::{Refusal, code, exit};
use fa_journal::{DocumentAdded, DocumentRead, UploadRequest};
use fa_model::{EntryPayload, EntryRef, LegPayload, Oid};
use fa_money::rate::ArithmeticBudget;
use fa_money::{Amount, Side, UnitKind, UnitRegistry};
use fa_policy::{Capability, Observes, Op, Reach};
use fa_registers::{FunctionalFold, FunctionalStockFold};
use fa_time::{DateDay, FiscalCalendar};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::{AsyncBook, BookError, IntakeAction, Outcome};

mod settlement_differences;

pub use fa_journal::carrying::{
    FxSettlementDifference, FxSettlementItem, FxSettlementRequest,
    FxSettlementWithDifferencesRequest, MAX_FX_SETTLEMENT_ITEMS, PreparedFxSettlement,
    PreparedFxSettlementGroup,
};
pub use fa_journal::fx::{FxLawId, FxRateDocument, FxRatePurpose, FxRateTerms};
pub use fa_journal::fx_purchase::{
    CustomsBasis, ForeignPrepaymentRequest, ForeignPurchaseRecognitionRequest,
    PlannedForeignPrepayment, PlannedForeignPurchase, PrepaymentApplication,
};

/// The canonical Rate document's media type; its bytes use the native codec.
pub const FX_RATE_MIME: &str = "application/vnd.franken.fx-rate.v1";

fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        message,
        "plan §5.2 / §6.4; registries/fx_laws.toml (rates are retained evidence)",
        "upload a canonical Rate document, then name its D:oid under SpotClose or PeriodAverage; do not supply base amounts or an unretained rate",
    )
}

fn transfer_shape(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::RECLASSIFICATION_SHAPE,
        exit::REFUSAL,
        message,
        "plan §5.2 / §8.2 (a foreign Reclassification moves its source leg's carrying value; law CarryingTransfer)",
        "fa reclass <vid> --from <account> --to <account> --amount \"<foreign amount>\" --reason <name>, once per moved leg; supply no base amount and no rate",
    )
}

/// The one move a foreign Reclassification states in native units.
struct TransferShape {
    target: EntryRef,
    reason_code: u16,
    legs: [LegPayload; 2],
}

impl TransferShape {
    fn of(template: &EntryPayload, book_id: fa_model::Id128) -> Result<Self, Refusal> {
        if template.book_id != book_id {
            return Err(transfer_shape(
                "the Reclassification names a different book",
            ));
        }
        let ([link], [first, second]) =
            (template.supersession.as_slice(), template.legs.as_slice())
        else {
            return Err(transfer_shape(
                "a foreign Reclassification moves one leg of one entry: two legs and one target",
            ));
        };
        if link.kind != fa_model::SupersessionKind::Reclassifies {
            return Err(transfer_shape(
                "a foreign Reclassification names its target with Reclassifies",
            ));
        }
        if first.amount != second.amount || first.side == second.side {
            return Err(transfer_shape(
                "a foreign Reclassification takes an amount out of one account and puts the same amount in another",
            ));
        }
        if template.base_totals.is_some()
            || template.legs.iter().any(|leg| leg.base_amount.is_some())
        {
            return Err(transfer_shape(
                "the functional amount of a foreign Reclassification is its source leg's carrying value; it cannot be supplied",
            ));
        }
        Ok(Self {
            target: link.target,
            reason_code: link.reason_code,
            legs: [first.clone(), second.clone()],
        })
    }

    /// The target leg being relieved, and the leg that opens the amount again.
    /// `fa reclass` states the relieving leg first; an intent's own legs may
    /// come in either order, so the target's legs decide.
    fn resolve(&self, target: &EntryPayload) -> Result<(u16, &LegPayload), Refusal> {
        let relieved_by = |taking: &LegPayload| {
            target
                .legs
                .iter()
                .enumerate()
                .filter(|(_, leg)| {
                    leg.account_ref == taking.account_ref
                        && leg.amount.unit == taking.amount.unit
                        && leg.side != taking.side
                        && leg.dimension_set == taking.dimension_set
                })
                .map(|(ordinal, _)| ordinal)
                .collect::<Vec<_>>()
        };
        let [first, second] = &self.legs;
        let (sources, opened) = match relieved_by(first) {
            sources if sources.is_empty() => (relieved_by(second), first),
            sources => (sources, second),
        };
        let Some(&ordinal) = sources.first() else {
            return Err(transfer_shape(
                "the target has no leg on the account, side and dimensions this Reclassification takes the amount out of",
            ));
        };
        if sources.len() > 1 {
            return Err(transfer_shape(
                "the target has several legs on that account, side and dimensions, each with its own carrying value, so the moved one is ambiguous; reverse the entry and post it again with the right accounts",
            ));
        }
        let ordinal = u16::try_from(ordinal)
            .map_err(|_| transfer_shape("the target leg's ordinal is too large"))?;
        Ok((ordinal, opened))
    }
}

fn currency_units(rate: &FxRateDocument, units: &UnitRegistry) -> Result<(), Refusal> {
    for (name, id) in [
        ("base_unit", rate.base_unit),
        ("quote_unit", rate.quote_unit),
    ] {
        if !units
            .get(id)
            .is_some_and(|unit| matches!(unit.kind, UnitKind::Currency { .. }))
        {
            return Err(invalid(format!(
                "FX rate {name} {} must name a currency in this book's unit table",
                id.0
            )));
        }
    }
    Ok(())
}

fn validate_draft_spot_rate(
    rate: &FxRateDocument,
    effective_date: DateDay,
    foreign_unit: fa_money::UnitId,
    base_unit: fa_money::UnitId,
    require_spot_close_on_date: bool,
    context: &str,
) -> Result<(), Refusal> {
    if foreign_unit == base_unit {
        return Ok(());
    }
    if rate.base_unit != base_unit || rate.quote_unit != foreign_unit {
        return Err(invalid(format!(
            "{context} rate document currencies do not match the book base_unit and foreign currency",
        )));
    }
    if require_spot_close_on_date {
        if rate.purpose != FxRatePurpose::SpotClose {
            return Err(invalid(format!(
                "{context} requires an FxRateDocument with purpose = SpotClose",
            )));
        }
        if rate.as_of != effective_date {
            return Err(invalid(format!(
                "{context} SpotClose rate document as_of does not match entry effective_date",
            )));
        }
    }
    Ok(())
}

fn average_date(proposal: &EntryPayload, calendar: &FiscalCalendar) -> Result<DateDay, Refusal> {
    if proposal
        .effective_period
        .as_ref()
        .is_some_and(|period| period.calendar != calendar.id)
    {
        return Err(invalid("the FX proposal names a different fiscal calendar"));
    }
    let fiscal_year = calendar
        .fiscal_year_of(proposal.effective_date)
        .map_err(|error| {
            invalid(format!(
                "cannot resolve the FX posting fiscal year: {error}"
            ))
        })?;
    let periods = calendar
        .periods_for_year(fiscal_year)
        .map_err(|error| invalid(format!("cannot resolve the FX posting periods: {error}")))?;
    let period = fa_time::resolve_period(
        &periods,
        proposal.effective_date,
        proposal
            .effective_period
            .as_ref()
            .map(|period| period.code.as_str()),
    )
    .map_err(|error| invalid(format!("cannot resolve the FX posting period: {error}")))?;
    period.end.pred().map_err(|error| {
        invalid(format!(
            "cannot resolve the FX period's last civil day: {error}"
        ))
    })
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Recompute retained FX laws at one captured prefix, loading the native
    /// history needed by source-bound carrying and revaluation after reopen.
    /// Current whole-book Read and Verify authority precede that loading and
    /// are checked again before disclosing the result. No journal row changes.
    pub async fn verify_fx_conversions_with_history(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::FxConversionVerification> {
        if let Err(denial) = fa_policy::require(capability, Op::Verify, "verifying FX conversions")
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let selected = match self
            .prepare_functional_report(cx, capability.holder(), capability, known_at, false)
            .await?
        {
            Ok(selected) => selected,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let result = self.verify_fx_conversions(cx, Some(selected))?;
        if let Err(refusal) =
            self.authorize_fx_read(cx, capability, capability.holder(), false, Some(selected))?
        {
            return Ok(Err(refusal));
        }
        Ok(Ok(result))
    }

    /// Work performed by the last successful native Entry-history check for
    /// an ordinary functional trial balance on this handle. A new or reopened
    /// handle starts with zero work; refused admission leaves it unchanged.
    /// These counters cover history authentication, not the complete report
    /// query or independent certification and source verification.
    #[must_use]
    pub fn functional_history_read_work(&self) -> fa_journal::entry_history::EntryHistoryWork {
        self.functional_history.read_work()
    }

    /// Read one functional trial balance with its historical display accounts.
    /// Like the existing functional folds, this uses committed base amounts;
    /// it does not require the original Rate bodies to remain disclosed. Use
    /// certification to independently verify those retained valuation sources.
    pub async fn functional_trial_balance(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        selection: crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::FunctionalTrialBalance> {
        let at = match self
            .prepare_functional_report(cx, capability.holder(), capability, known_at, false)
            .await?
        {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // Keep the ordinary query restriction while borrowing the memo
        // separately. Admission and retained-history loading have already
        // succeeded; verification remains bound to this exact native prefix.
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        let result = query.with_restriction(|| {
            let historical = crate::certificate::context_at(&self.db, &self.context, at)?;
            let book = historical.book();
            fa_journal::entry_history::verify_entry_history_carried(
                &self.db,
                cx,
                book,
                Some(at),
                &mut self.functional_history,
            )?;
            crate::functional_trial_balance::report_at_with_context(
                &self.db, &query, book, &selection, at,
            )
        })?;
        if let Err(refusal) =
            self.admit_functional_report(cx, capability.holder(), capability, Some(at), false)?
        {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    /// Maintain complete functional period activity off the posting path.
    /// Native-only books retain their existing maintenance behavior: callers
    /// explicitly select this projection, which requires valued foreign legs.
    pub async fn advance_functional_registers(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        period: &str,
    ) -> Outcome<fa_registers::functional_maintainer::Advance> {
        if let Err(refusal) = self.admit_register_maintenance(cx, principal, capability)? {
            return Ok(Err(refusal));
        }
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(fa_registers::functional_maintainer::advance(
            &mut self.db,
            cx,
            &self.context,
            period,
        )
        .await?))
    }

    /// Rebuild the functional projection from its independent journal fold.
    pub async fn rebuild_functional_registers(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        period: &str,
    ) -> Outcome<fa_registers::functional_maintainer::Advance> {
        if let Err(refusal) = self.admit_register_maintenance(cx, principal, capability)? {
            return Ok(Err(refusal));
        }
        cx.commit().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(fa_registers::functional_maintainer::rebuild(
            &mut self.db,
            cx,
            &self.context,
            period,
        )
        .await?))
    }

    /// Independently verify a retained functional cache at its own processed
    /// prefix. Absence is ordinary maintenance state; a green cached prefix
    /// does not claim that the projection has consumed every later Entry.
    pub async fn verify_functional_registers(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::functional_maintainer::Verification> {
        match self
            .verify_functional_registers_each(cx, principal, capability, &[period], known_at)
            .await?
        {
            Err(refusal) => Ok(Err(refusal)),
            Ok(verified) => verified.into_iter().next().map(Ok).ok_or_else(|| {
                BookError::Kernel(fa_journal::KernelError::Corrupt(
                    "functional verification omitted its selected period".into(),
                ))
            }),
        }
    }

    /// Verify a selected cohort under one current-authority admission and one
    /// retained observation, sharing its Entry inventory across the periods.
    /// Absence and unread Entry activity remain distinct from cached drift.
    pub async fn verify_functional_registers_each(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        periods: &[&str],
        known_at: Option<CommitSeq>,
    ) -> Outcome<Vec<fa_registers::functional_maintainer::Verification>> {
        if let Err(denial) =
            fa_policy::require(capability, Op::Verify, "verifying functional registers")
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let at = match self
            .prepare_functional_report(cx, principal, capability, known_at, false)
            .await?
        {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let result = self.query(cx, |db, book| {
            fa_journal::entry_history::verify_entry_history(db, cx, book, Some(at))?;
            Ok(fa_registers::functional_maintainer::verify_each(
                db,
                &cx.query(),
                book,
                periods,
                Some(at),
            )?)
        })?;
        if let Err(refusal) =
            self.admit_functional_report(cx, principal, capability, Some(at), false)?
        {
            return Ok(Err(refusal));
        }
        Ok(Ok(result))
    }

    /// Certify one functional stock or activity trial balance under current
    /// whole-book Read and Produce authority. Every original Rate document and
    /// registered valuation is independently replayed before output is sealed.
    pub async fn certify_functional_trial_balance(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        selection: crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        let at = match self
            .prepare_functional_report(cx, capability.holder(), capability, known_at, true)
            .await?
        {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if !crate::functional_trial_balance::supported_selection(&selection) {
            return Ok(Err(crate::functional_trial_balance::invalid_selection()));
        }
        let result = self.certify_report(
            cx,
            crate::ReportSelection::FunctionalTrialBalance(selection),
            Some(at),
        )?;
        if let Err(refusal) =
            self.admit_functional_report(cx, capability.holder(), capability, Some(at), true)?
        {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    /// Certify the original TimeEvidence brackets as well as the resolved
    /// functional trial-balance prefix. Replay never substitutes today's clock.
    pub async fn certify_functional_trial_balance_at_instant(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        selection: crate::TrialBalanceSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedReport> {
        if let Err(refusal) = self
            .prepare_functional_report(cx, capability.holder(), capability, None, true)
            .await?
        {
            return Ok(Err(refusal));
        }
        if !crate::functional_trial_balance::supported_selection(&selection) {
            return Ok(Err(crate::functional_trial_balance::invalid_selection()));
        }
        let result = self.certify_report_at_instant(
            cx,
            crate::ReportSelection::FunctionalTrialBalance(selection),
            requested_utc_ns,
        )?;
        if let Err(refusal) =
            self.admit_functional_report(cx, capability.holder(), capability, None, true)?
        {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    fn authorize_fx_read(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        principal: VId,
        valuation: bool,
        known_at: Option<CommitSeq>,
    ) -> Outcome<CommitSeq> {
        let mut reach = Reach::whole_book(true);
        if let Some(selected) = known_at {
            reach.observes = Observes::At(selected);
        }
        let admission = fa_policy::admit_read(capability, principal, self.context().book_id)
            .and_then(|()| {
                if valuation {
                    fa_policy::require(capability, Op::Post, "preparing an FX-valued posting")
                } else {
                    Ok(())
                }
            })
            .and_then(|()| fa_policy::reach(capability, &reach, None));
        if let Err(denial) = admission {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|current| current.at()))
        })
    }

    /// Upload a typed Rate document as the authenticated session holder.
    /// The existing intake kernel derives HumanUpload or AgentUpload from
    /// that holder's profile and retains the original grade on exact retries.
    /// A source name and retrieval instant never confer connector provenance.
    pub async fn upload_fx_rate(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        rate: &FxRateDocument,
    ) -> Outcome<DocumentAdded> {
        if let Err(refusal) = self.preflight_intake(cx, capability, IntakeAction::Upload)? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = currency_units(rate, &self.context().units) {
            return Ok(Err(refusal));
        }
        let bytes = match rate.canonical_bytes() {
            Ok(bytes) => bytes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.upload_document(
            cx,
            capability,
            UploadRequest {
                kind: RATE_DOCUMENT_KIND,
                mime: FX_RATE_MIME.into(),
                bytes,
                asserted_grade: None,
            },
        )
        .await
    }

    /// Compute base valuations exclusively from fully retained Rate documents.
    /// The caller owns the exact-arithmetic meter and its cancellation context.
    /// This does not post, approve, or reserve authority: `post` and `plan`
    /// still run the ordinary kernel, including transactional rate replay.
    /// Existing base amounts are refused rather than silently overwritten.
    #[allow(clippy::too_many_arguments)]
    pub async fn value_fx_proposal(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        proposal: EntryPayload,
        law: FxLawId,
        rate_oids: &[Oid],
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<EntryPayload> {
        self.value_fx_proposal_with_admission(
            cx, capability, None, proposal, law, rate_oids, budget,
        )
        .await
    }

    /// Derive an FX proposal for an open draft owned by this capability's
    /// holder. The capability must be confined to that exact draft. Source
    /// evidence remains subject to its governing redaction contract; only
    /// the derived proposal is returned, after admitting all generated effects.
    #[allow(clippy::too_many_arguments)]
    pub async fn value_fx_proposal_in_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        proposal: EntryPayload,
        law: FxLawId,
        rate_oids: &[Oid],
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<EntryPayload> {
        let admission = match self.query(cx, |db, book| {
            Ok(fa_journal::draft::admit_sources(
                db, book, capability, name,
            )?)
        })? {
            Ok(admission) => admission,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.value_fx_proposal_with_admission(
            cx,
            capability,
            Some(&admission),
            proposal,
            law,
            rate_oids,
            budget,
        )
        .await
    }

    fn authorize_fx_valuation(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        principal: VId,
        draft: Option<&fa_journal::draft::DraftSourceAdmission>,
    ) -> Outcome<CommitSeq> {
        match draft {
            Some(admission) => self.query(cx, |db, book| Ok(admission.recheck(db, book)?)),
            None => self.authorize_fx_read(cx, capability, principal, true, None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn value_fx_proposal_with_admission(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        draft: Option<&fa_journal::draft::DraftSourceAdmission>,
        proposal: EntryPayload,
        law: FxLawId,
        rate_oids: &[Oid],
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<EntryPayload> {
        if let Err(refusal) =
            self.authorize_fx_valuation(cx, capability, proposal.principal_ref, draft)?
        {
            return Ok(Err(refusal));
        }
        if let Some(admission) = draft
            && let Err(refusal) = self.query(cx, |db, book| {
                Ok(admission.admit_proposal(db, book, &proposal)?)
            })?
        {
            return Ok(Err(refusal));
        }
        if proposal.book_id != self.context().book_id {
            return Ok(Err(invalid("the FX proposal names a different book")));
        }
        if !matches!(
            law,
            FxLawId::SpotClose | FxLawId::PeriodAverage | FxLawId::SettlementSpotCarrying
        ) {
            return Ok(Err(invalid(
                "this valuation path supports SpotClose, PeriodAverage and SettlementSpotCarrying; carrying agreement is checked by the posting kernel",
            )));
        }
        if proposal.base_totals.is_some()
            || proposal.legs.iter().any(|leg| leg.base_amount.is_some())
        {
            return Ok(Err(invalid(
                "an FX proposal must omit caller-supplied base_amount and base_totals",
            )));
        }
        let classes = fa_registry::EntryClasses::embedded()?;
        let laws = fa_registry::FxLaws::embedded(&classes)?;
        let class = proposal.class.name().unwrap_or("unregistered");
        let Some(registered_law) = laws.laws.iter().find(|row| {
            row.id == law.id()
                && row.version == law.version()
                && row.status == "live"
                && row.admitted_classes.iter().any(|allowed| allowed == class)
        }) else {
            return Ok(Err(invalid(format!(
                "FX law {} does not admit entry class {class}",
                law.name()
            ))));
        };
        if rate_oids.is_empty() || rate_oids.len() > fa_model::limits::MAX_RATE_DOCS {
            return Ok(Err(invalid(format!(
                "FX valuation requires between 1 and {} retained Rate documents",
                fa_model::limits::MAX_RATE_DOCS
            ))));
        }
        let unique: BTreeSet<_> = rate_oids.iter().copied().collect();
        if unique.len() != rate_oids.len() {
            return Ok(Err(invalid("a Rate document was selected more than once")));
        }

        // Context compatibility can require the retained Book creation when
        // a book predates additive registry rows. The loader publishes nothing.
        let history = match draft {
            Some(_) => fa_journal::scratch::ensure_history(&mut self.db, cx).await?,
            None => {
                self.prepare_report_history(cx, capability.holder(), capability, None)
                    .await?
            }
        };
        if let Err(refusal) = history {
            return Ok(Err(refusal));
        }
        let selected =
            match self.authorize_fx_valuation(cx, capability, proposal.principal_ref, draft)? {
                Ok(selected) => selected,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let historical = self.query(cx, |db, book| {
            crate::certificate::context_at(db, book, selected)
        })?;
        let spec = self.spec(cx)?;
        let average_as_of = if law == FxLawId::PeriodAverage {
            match average_date(&proposal, &spec.calendar) {
                Ok(date) => Some(date),
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else {
            None
        };
        let mut rates = Vec::with_capacity(unique.len());
        for oid in unique {
            let source = match draft {
                Some(admission) => {
                    let query = cx.query();
                    query.checkpoint().map_err(BookError::Context)?;
                    query
                        .with_restriction_async(
                            fa_journal::redaction::read_document_for_draft_source(
                                &mut self.db,
                                cx,
                                &self.context,
                                admission,
                                &self.blobs,
                                oid,
                                fa_journal::redaction::DraftSourceKind::FxRate,
                            ),
                        )
                        .await?
                }
                None => self.read_document_for(cx, capability, &oid).await?,
            };
            let document = match source {
                Ok(DocumentRead::Full(document)) => document,
                Ok(DocumentRead::Redacted(_)) => {
                    return Ok(Err(Refusal::new(
                        code::CAPABILITY,
                        exit::SAFETY,
                        "FX valuation requires the complete retained Rate document",
                        "plan §6.4 / §9.6 (governed source bytes, never a redacted-rate inference)",
                        "use a capability permitted to read the complete Rate document under its governing redaction contract",
                    )));
                }
                Err(refusal) => return Ok(Err(refusal)),
            };
            if document.book_id != self.context().book_id
                || document.kind != RATE_DOCUMENT_KIND
                || document.mime != FX_RATE_MIME
                || document.oid() != oid
            {
                return Ok(Err(invalid(
                    "the selected document is not this book's canonical Rate evidence",
                )));
            }
            let rate = match FxRateDocument::decode(&document.bytes) {
                Ok(rate) => rate,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if let Err(refusal) = currency_units(&rate, historical.units()) {
                return Ok(Err(refusal));
            }
            if rate.rounding.name() != registered_law.rounding_law {
                return Ok(Err(invalid(format!(
                    "FX law {} requires {} rounding; the selected Rate document uses {}",
                    law.name(),
                    registered_law.rounding_law,
                    rate.rounding.name()
                ))));
            }
            if let Some(expected) = average_as_of
                && rate.as_of != expected
            {
                return Ok(Err(invalid(format!(
                    "PeriodAverage Rate as_of {} must equal the posting period's last included day {}",
                    rate.as_of.render(),
                    expected.render()
                ))));
            }
            match rate.oid(self.context().book_id) {
                Ok(expected) if expected == oid => {}
                Ok(_) => {
                    return Ok(Err(invalid(
                        "Rate evidence has a different canonical identity",
                    )));
                }
                Err(refusal) => return Ok(Err(refusal)),
            }
            rates.push(rate);
        }
        if let Err(refusal) =
            self.authorize_fx_valuation(cx, capability, proposal.principal_ref, draft)?
        {
            return Ok(Err(refusal));
        }
        let evaluation = cx.merge_eval();
        evaluation.checkpoint().map_err(BookError::Context)?;
        let result = evaluation.with_restriction(|| {
            fa_journal::fx::value_proposal(budget, proposal, &spec, historical.units(), law, &rates)
        });
        evaluation.checkpoint().map_err(BookError::Context)?;
        if let Err(refusal) =
            self.authorize_fx_valuation(cx, capability, capability.holder(), draft)?
        {
            return Ok(Err(refusal));
        }
        if let (Some(admission), Ok(proposal)) = (draft, &result)
            && let Err(refusal) = self.query(cx, |db, book| {
                Ok(admission.admit_derived_proposal(db, book, proposal)?)
            })?
        {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    /// Complete a foreign-currency Reclassification from its source leg's
    /// retained carrying value (law `CarryingTransfer`; `fa-r8zg.27`).
    ///
    /// `template` names the target entry and, in the foreign currency, one leg
    /// that relieves a target leg and one that opens the same amount elsewhere.
    /// The functional amounts, totals and source basis are derived here: no
    /// rate is read and no caller-supplied base amount is accepted. The
    /// posting kernel repeats the derivation inside its own transaction.
    ///
    /// The derived basis discloses what remains open on the source leg, so a
    /// draft needs whole-book Read authority as well as its own admission.
    pub async fn prepare_foreign_reclassification(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        draft: Option<&str>,
        mut template: EntryPayload,
    ) -> Outcome<EntryPayload> {
        let admission = match draft {
            Some(name) => {
                match self.query(cx, |db, book| {
                    Ok(fa_journal::draft::admit_sources(
                        db, book, capability, name,
                    )?)
                })? {
                    Ok(admission) => Some(admission),
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            None => None,
        };
        let admission = admission.as_ref();
        if let Err(refusal) =
            self.authorize_carrying_transfer(cx, capability, template.principal_ref, admission)?
        {
            return Ok(Err(refusal));
        }
        if let Some(admission) = admission
            && let Err(refusal) = self.query(cx, |db, book| {
                Ok(admission.admit_proposal(db, book, &template)?)
            })?
        {
            return Ok(Err(refusal));
        }
        let shape = match TransferShape::of(&template, self.context().book_id) {
            Ok(shape) => shape,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // An item revaluation is replayed at its original prefixes, which a
        // freshly opened book may not have loaded yet.
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) =
            self.authorize_carrying_transfer(cx, capability, template.principal_ref, admission)?
        {
            return Ok(Err(refusal));
        }
        let plan = match self.query(cx, |db, book| {
            let Some((target, _)) = fa_journal::post::read_entry(db, shape.target.vid)? else {
                return Ok(Err(transfer_shape(
                    "the entry this Reclassification names is not in the book",
                )));
            };
            let (ordinal, opened) = match shape.resolve(&target.proposal) {
                Ok(resolved) => resolved,
                Err(refusal) => return Ok(Err(refusal)),
            };
            // The target's own Rate documents price the target. A transfer
            // reads no rate, so it does not cite them again; a rate the target
            // does not cite was added by the caller and is refused below.
            let evidence = template
                .evidence
                .iter()
                .filter(|cited| {
                    cited.role != fa_journal::fx::RATE_EVIDENCE_ROLE
                        || !target.proposal.evidence.contains(cited)
                })
                .copied()
                .collect::<Vec<_>>();
            if evidence
                .iter()
                .any(|cited| cited.role == fa_journal::fx::RATE_EVIDENCE_ROLE)
            {
                return Ok(Err(transfer_shape(
                    "a foreign Reclassification reads no exchange rate; remove the Rate document from its evidence",
                )));
            }
            Ok(fa_journal::fx::prepare_foreign_reclassification(
                db,
                book,
                shape.target,
                ordinal,
                opened.account_ref,
                Some(opened.dimension_set.clone()),
                opened.amount.mantissa,
                template.effective_date,
                template.principal_ref,
                &template.idempotency_key,
                template.description.clone(),
                shape.reason_code,
                evidence,
            )?)
        })? {
            Ok(plan) => plan,
            Err(refusal) => return Ok(Err(refusal)),
        };
        template.schema_minor = template.schema_minor.max(plan.proposal.schema_minor);
        template.legs = plan.proposal.legs;
        template.unit_totals = plan.proposal.unit_totals;
        template.base_totals = plan.proposal.base_totals;
        template.evidence = plan.proposal.evidence;
        template.extensions.extend(plan.proposal.extensions);
        template.extensions.sort_by_key(|(tag, _)| *tag);
        if let Some(admission) = admission
            && let Err(refusal) = self.query(cx, |db, book| {
                Ok(admission.admit_derived_proposal(db, book, &template)?)
            })?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) =
            self.authorize_carrying_transfer(cx, capability, capability.holder(), admission)?
        {
            return Ok(Err(refusal));
        }
        Ok(Ok(template))
    }

    fn authorize_carrying_transfer(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        principal: VId,
        draft: Option<&fa_journal::draft::DraftSourceAdmission>,
    ) -> Outcome<CommitSeq> {
        if let Some(admission) = draft
            && let Err(refusal) = self.query(cx, |db, book| Ok(admission.recheck(db, book)?))?
        {
            return Ok(Err(refusal));
        }
        self.authorize_fx_read(cx, capability, principal, draft.is_none(), None)
    }

    /// Prepare a foreign open-item settlement from its retained carrying
    /// history and an explicitly selected Rate document. The cash amount is
    /// an assertion checked against that rate, never a balancing plug.
    /// Current whole-book Read and Post authority precede source observation;
    /// the ordinary posting kernel independently repeats the relief check.
    pub async fn prepare_fx_settlement(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: &FxSettlementRequest,
        template: EntryPayload,
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<PreparedFxSettlement> {
        if let Err(refusal) = self
            .prepare_fx_settlement_source(cx, capability, None, request.rate_document, &template)
            .await?
        {
            return Ok(Err(refusal));
        }
        let result = fa_journal::carrying::prepare_fx_settlement(
            &self.db,
            cx,
            &self.context,
            capability,
            request,
            template,
            budget,
        )?;
        if let Err(refusal) =
            self.authorize_fx_read(cx, capability, capability.holder(), true, None)?
        {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    /// Rehearse several distinct foreign items as one entry, using one
    /// explicitly shared retained rate and each item's exact carrying basis.
    pub async fn prepare_fx_settlement_group(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        requests: &[FxSettlementRequest],
        template: EntryPayload,
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<PreparedFxSettlementGroup> {
        if let Err(refusal) =
            self.authorize_fx_read(cx, capability, template.principal_ref, true, None)?
        {
            return Ok(Err(refusal));
        }
        if requests.is_empty() || requests.len() > MAX_FX_SETTLEMENT_ITEMS {
            return Ok(Err(invalid(
                "FX group is empty or exceeds the entry leg work bound",
            )));
        }
        if requests
            .iter()
            .any(|request| request.rate_document != requests[0].rate_document)
        {
            return Ok(Err(invalid(
                "FX group requires one shared Settlement Rate document",
            )));
        }
        if let Err(refusal) = self
            .prepare_fx_settlement_source(
                cx,
                capability,
                None,
                requests[0].rate_document,
                &template,
            )
            .await?
        {
            return Ok(Err(refusal));
        }
        let result = fa_journal::carrying::prepare_fx_settlement_group(
            &self.db,
            cx,
            &self.context,
            capability,
            requests,
            template,
            budget,
        )?;
        if let Err(refusal) =
            self.authorize_fx_read(cx, capability, capability.holder(), true, None)?
        {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    /// Resolve a source handle for an explicitly confined open draft without
    /// exposing the source entry. Complete target scope is admitted from its
    /// public mirrors before any payload is decoded; missing and out-of-scope
    /// sources return the same `None`.
    pub fn draft_source_entry_ref(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        vid: VId,
    ) -> Outcome<Option<EntryRef>> {
        let admission = match self.query(cx, |db, book| {
            Ok(fa_journal::draft::admit_sources(
                db, book, capability, name,
            )?)
        })? {
            Ok(admission) => admission,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        query.with_restriction(|| {
            Ok(fa_journal::carrying::draft_source_entry_ref(
                &mut self.db,
                cx,
                &self.context,
                &admission,
                vid,
            )?)
        })
    }

    /// Derive one foreign settlement for the capability holder's own open
    /// draft. Only the admitted posting effects are returned; the remaining
    /// native/base balances in an ordinary settlement explanation stay private.
    #[allow(clippy::too_many_arguments)]
    pub async fn prepare_fx_settlement_in_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        request: &FxSettlementRequest,
        template: EntryPayload,
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<EntryPayload> {
        self.prepare_fx_settlement_group_in_draft(
            cx,
            capability,
            name,
            std::slice::from_ref(request),
            template,
            budget,
        )
        .await
    }

    /// Derive a complete group of explicitly named foreign items under one
    /// confined draft admission. Declared amounts, routes and canonical target
    /// legs are admitted before history hydration, and every generated effect
    /// is readmitted after exact carrying and allocated-valuation replay.
    #[allow(clippy::too_many_arguments)]
    pub async fn prepare_fx_settlement_group_in_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        requests: &[FxSettlementRequest],
        template: EntryPayload,
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<EntryPayload> {
        let admission = match self.query(cx, |db, book| {
            Ok(fa_journal::draft::admit_sources(
                db, book, capability, name,
            )?)
        })? {
            Ok(admission) => admission,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        if let Err(refusal) = query.with_restriction(|| {
            fa_journal::carrying::admit_draft_settlement_requests(
                &mut self.db,
                cx,
                &self.context,
                &admission,
                requests,
                &template,
            )
        })? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self
            .prepare_fx_settlement_source(
                cx,
                capability,
                Some(&admission),
                requests[0].rate_document,
                &template,
            )
            .await?
        {
            return Ok(Err(refusal));
        }
        // Both history and document reads may have suspended. The native
        // factory repeats current owned-draft admission before observation.
        let result = query.with_restriction(|| {
            fa_journal::carrying::prepare_fx_settlement_group_in_draft(
                &mut self.db,
                cx,
                &self.context,
                &admission,
                requests,
                template,
                budget,
            )
        })?;
        query.checkpoint().map_err(BookError::Context)?;
        if let Err(refusal) = self.query(cx, |db, book| Ok(admission.recheck(db, book)?))? {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    async fn prepare_fx_settlement_source(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        draft: Option<&fa_journal::draft::DraftSourceAdmission>,
        rate_document: Oid,
        template: &EntryPayload,
    ) -> Outcome<()> {
        if let Err(refusal) =
            self.authorize_fx_valuation(cx, capability, template.principal_ref, draft)?
        {
            return Ok(Err(refusal));
        }
        if template.book_id != self.context().book_id {
            return Ok(Err(invalid(
                "the settlement template names a different book",
            )));
        }
        // Allocated carrying reproduces each revaluation at its original
        // observation and publication prefixes. A current-snapshot report
        // preparation may leave the native delta history unloaded after open.
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) =
            self.authorize_fx_valuation(cx, capability, template.principal_ref, draft)?
        {
            return Ok(Err(refusal));
        }
        let source = match draft {
            Some(admission) => {
                let query = cx.query();
                query.checkpoint().map_err(BookError::Context)?;
                query
                    .with_restriction_async(fa_journal::redaction::read_document_for_draft_source(
                        &mut self.db,
                        cx,
                        &self.context,
                        admission,
                        &self.blobs,
                        rate_document,
                        fa_journal::redaction::DraftSourceKind::FxRate,
                    ))
                    .await?
            }
            None => {
                self.read_document_for(cx, capability, &rate_document)
                    .await?
            }
        };
        let document = match source {
            Ok(DocumentRead::Full(document)) => document,
            Ok(DocumentRead::Redacted(_)) => {
                return Ok(Err(Refusal::new(
                    code::CAPABILITY,
                    exit::SAFETY,
                    "FX settlement requires the complete retained Rate document",
                    "plan §5.7 / §6.4 (governed settlement evidence)",
                    "use a capability permitted to read the complete Settlement Rate document",
                )));
            }
            Err(refusal) => return Ok(Err(refusal)),
        };
        if document.book_id != self.context().book_id
            || document.kind != RATE_DOCUMENT_KIND
            || document.mime != FX_RATE_MIME
            || document.oid() != rate_document
        {
            return Ok(Err(invalid(
                "the settlement source is not this book's canonical Rate document",
            )));
        }
        let rate = match FxRateDocument::decode(&document.bytes) {
            Ok(rate) => rate,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = currency_units(&rate, &self.context().units) {
            return Ok(Err(refusal));
        }
        let selected =
            match self.authorize_fx_valuation(cx, capability, template.principal_ref, draft)? {
                Ok(selected) => selected,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let historical = self.query(cx, |db, book| {
            crate::certificate::context_at(db, book, selected)
        })?;
        if let Err(refusal) = currency_units(&rate, historical.units()) {
            return Ok(Err(refusal));
        }
        Ok(Ok(()))
    }

    /// Functional-currency activity in one period at one retained prefix.
    /// This is activity, not cumulative stock or a replay certificate. It
    /// folds committed base valuations, keeps pending holds separate, and
    /// refuses foreign money without a value unless the period also holds the
    /// entry's exact reversal. It does not assert that source Rate
    /// bytes remain disclosed or currently available to this reporting reader.
    /// Current whole-book Read authority precedes all history observation.
    pub async fn functional_period_activity(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        period_code: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<FunctionalFold> {
        let head =
            match self.authorize_fx_read(cx, capability, capability.holder(), false, known_at)? {
                Ok(head) => head,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let selected = known_at.unwrap_or(head);
        if selected > head {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                format!(
                    "functional activity prefix {} exceeds the current head {}",
                    selected.0, head.0
                ),
                "plan §7.1 (a report selects one retained prefix)",
                format!("select a recorded sequence at or before {}", head.0),
            )));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) =
            self.authorize_fx_read(cx, capability, capability.holder(), false, Some(selected))?
        {
            return Ok(Err(refusal));
        }
        let result = self.query(cx, |db, book| {
            let historical = crate::certificate::context_at(db, book, selected)?;
            let book = historical.book();
            fa_journal::entry_history::verify_entry_history(db, cx, book, Some(selected))?;
            Ok(fa_registers::fold_period_functional(
                db,
                book,
                period_code,
                Some(selected),
            )?)
        })?;
        if let Err(refusal) =
            self.authorize_fx_read(cx, capability, capability.holder(), false, Some(selected))?
        {
            return Ok(Err(refusal));
        }
        Ok(Ok(result))
    }

    /// Cumulative functional-currency balances through a civil date at one
    /// retained prefix. Includes opening history across fiscal years and
    /// preserves the journal's committed valuations. Outstanding holds remain
    /// separate; this read neither revalues entries nor issues a certificate.
    pub async fn functional_balance_as_of(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<FunctionalStockFold> {
        let head =
            match self.authorize_fx_read(cx, capability, capability.holder(), false, known_at)? {
                Ok(head) => head,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let selected = known_at.unwrap_or(head);
        if selected > head {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                format!(
                    "functional stock prefix {} exceeds the current head {}",
                    selected.0, head.0
                ),
                "plan §5.3 / §7.1 (cumulative balances at one retained prefix)",
                format!("select a recorded sequence at or before {}", head.0),
            )));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) =
            self.authorize_fx_read(cx, capability, capability.holder(), false, Some(selected))?
        {
            return Ok(Err(refusal));
        }
        let result = self.query(cx, |db, book| {
            let historical = crate::certificate::context_at(db, book, selected)?;
            let book = historical.book();
            fa_journal::entry_history::verify_entry_history(db, cx, book, Some(selected))?;
            Ok(fa_registers::fold_functional_stock(
                db,
                book,
                effective_through,
                Some(selected),
            )?)
        })?;
        if let Err(refusal) =
            self.authorize_fx_read(cx, capability, capability.holder(), false, Some(selected))?
        {
            return Ok(Err(refusal));
        }
        Ok(Ok(result))
    }

    async fn read_retained_fx_rate(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        draft: Option<&fa_journal::draft::DraftSourceAdmission>,
        rate_oid: Oid,
    ) -> Outcome<FxRateDocument> {
        let source = match draft {
            Some(admission) => {
                let query = cx.query();
                query.checkpoint().map_err(BookError::Context)?;
                query
                    .with_restriction_async(fa_journal::redaction::read_document_for_draft_source(
                        &mut self.db,
                        cx,
                        &self.context,
                        admission,
                        &self.blobs,
                        rate_oid,
                        fa_journal::redaction::DraftSourceKind::FxRate,
                    ))
                    .await?
            }
            None => self.read_document_for(cx, capability, &rate_oid).await?,
        };
        let document = match source {
            Ok(DocumentRead::Full(document)) => document,
            Ok(DocumentRead::Redacted(_)) => {
                return Ok(Err(Refusal::new(
                    code::CAPABILITY,
                    exit::SAFETY,
                    "FX purchase valuation requires the complete retained Rate document",
                    "plan §6.4 / §9.6 (governed source bytes, never a redacted-rate inference)",
                    "use a capability permitted to read the complete Rate document under its governing redaction contract",
                )));
            }
            Err(refusal) => return Ok(Err(refusal)),
        };
        if document.book_id != self.context().book_id
            || document.kind != RATE_DOCUMENT_KIND
            || document.mime != FX_RATE_MIME
            || document.oid() != rate_oid
        {
            return Ok(Err(invalid(
                "the selected document is not this book's canonical Rate evidence",
            )));
        }
        let rate = match FxRateDocument::decode(&document.bytes) {
            Ok(rate) => rate,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = currency_units(&rate, &self.context().units) {
            return Ok(Err(refusal));
        }
        match rate.oid(self.context().book_id) {
            Ok(expected) if expected == rate_oid => Ok(Ok(rate)),
            Ok(_) => Ok(Err(invalid(
                "Rate evidence has a different canonical identity",
            ))),
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    fn admit_fx_plan_amounts(
        &self,
        capability: &Capability,
        principal: VId,
        trunk: bool,
        legs: &[(fa_money::UnitId, i128)],
    ) -> Result<(), Refusal> {
        fa_policy::admit_base_for_plan(
            capability,
            &fa_policy::Intent {
                principal,
                trunk,
                op: Op::Post,
                book: self.context().book_id,
                legs,
            },
        )
        .map_err(|denial| fa_journal::policy::refusal_in(self.context(), &denial))
    }

    fn precheck_leg(
        account: VId,
        side: Side,
        amount: Amount,
        dimensions: &[(u32, VId)],
    ) -> LegPayload {
        let mut leg = LegPayload::simple(side, account, amount);
        leg.dimension_set = dimensions.to_vec();
        leg
    }

    /// Derive the duty-bearing customs valuation basis in `spec.base_unit`
    /// exclusively from a retained official [`FxRateDocument`] (`fa-txgy.4`).
    ///
    /// Never posts or sets book carrying value; intended as an explicit input
    /// to landed-cost / duty rules. Current whole-book Read authority precedes
    /// observation of the retained Rate document.
    pub async fn derive_customs_basis(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        foreign_invoice: Amount,
        customs_rate_oid: Oid,
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<CustomsBasis> {
        if let Err(refusal) =
            self.authorize_fx_read(cx, capability, capability.holder(), false, None)?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self
            .prepare_report_history(cx, capability.holder(), capability, None)
            .await?
        {
            return Ok(Err(refusal));
        }
        let selected =
            match self.authorize_fx_read(cx, capability, capability.holder(), false, None)? {
                Ok(selected) => selected,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let historical = self.query(cx, |db, book| {
            crate::certificate::context_at(db, book, selected)
        })?;
        let rate = match self
            .read_retained_fx_rate(cx, capability, None, customs_rate_oid)
            .await?
        {
            Ok(rate) => rate,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let spec = self.spec(cx)?;
        let evaluation = cx.merge_eval();
        evaluation.checkpoint().map_err(BookError::Context)?;
        let result = evaluation.with_restriction(|| {
            fa_journal::fx_purchase::derive_customs_basis(
                budget,
                foreign_invoice,
                &rate,
                &spec,
                historical.units(),
            )
        });
        evaluation.checkpoint().map_err(BookError::Context)?;
        if let Err(refusal) =
            self.authorize_fx_read(cx, capability, capability.holder(), false, None)?
        {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    /// Plan an advance payment on a foreign-currency purchase at the payment
    /// date's retained `SpotClose` Rate document (`fa-txgy.4`).
    ///
    /// Writes nothing; feed the returned proposal to `plan` / `post`. Current
    /// whole-book Read and Post authority and amount ceilings precede observing
    /// the retained Rate document, and the derived base amount is checked
    /// against ceilings before leaving this boundary.
    pub async fn plan_foreign_prepayment(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        template: EntryPayload,
        request: &ForeignPrepaymentRequest,
        prepay_rate_oid: Oid,
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<PlannedForeignPrepayment> {
        self.plan_foreign_prepayment_with_admission(
            cx,
            capability,
            None,
            template,
            request,
            prepay_rate_oid,
            budget,
        )
        .await
    }

    /// Plan a foreign-currency purchase prepayment inside the holder's own
    /// confined draft without requiring whole-book Read authority (`fa-txgy.4` /
    /// `fa-txgy.7`).
    #[allow(clippy::too_many_arguments)]
    pub async fn plan_foreign_prepayment_in_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        template: EntryPayload,
        request: &ForeignPrepaymentRequest,
        prepay_rate_oid: Oid,
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<PlannedForeignPrepayment> {
        let admission = match self.query(cx, |db, book| {
            Ok(fa_journal::draft::admit_sources(
                db, book, capability, name,
            )?)
        })? {
            Ok(admission) => admission,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.plan_foreign_prepayment_with_admission(
            cx,
            capability,
            Some(&admission),
            template,
            request,
            prepay_rate_oid,
            budget,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn plan_foreign_prepayment_with_admission(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        draft: Option<&fa_journal::draft::DraftSourceAdmission>,
        template: EntryPayload,
        request: &ForeignPrepaymentRequest,
        prepay_rate_oid: Oid,
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<PlannedForeignPrepayment> {
        let principal = template.principal_ref;
        if let Err(refusal) = self.authorize_fx_valuation(cx, capability, principal, draft)? {
            return Ok(Err(refusal));
        }
        if let Some(admission) = draft {
            let mut precheck = template.clone();
            precheck.legs.extend([
                Self::precheck_leg(
                    request.prepayment_account,
                    Side::Debit,
                    request.foreign_amount,
                    &request.dimensions,
                ),
                Self::precheck_leg(
                    request.conversion_account,
                    Side::Debit,
                    request.foreign_amount,
                    &request.dimensions,
                ),
                Self::precheck_leg(
                    request.foreign_cash_account,
                    Side::Credit,
                    request.foreign_amount,
                    &request.dimensions,
                ),
            ]);
            if let Err(refusal) = self.query(cx, |db, book| {
                Ok(admission.admit_proposal(db, book, &precheck)?)
            })? {
                return Ok(Err(refusal));
            }
        } else {
            let declared_legs = [(request.foreign_amount.unit, request.foreign_amount.mantissa)];
            if let Err(refusal) =
                self.admit_fx_plan_amounts(capability, principal, true, &declared_legs)
            {
                return Ok(Err(refusal));
            }
        }
        if template.book_id != self.context().book_id {
            return Ok(Err(invalid("the FX proposal names a different book")));
        }
        let history = match draft {
            Some(_) => fa_journal::scratch::ensure_history(&mut self.db, cx).await?,
            None => {
                self.prepare_report_history(cx, principal, capability, None)
                    .await?
            }
        };
        if let Err(refusal) = history {
            return Ok(Err(refusal));
        }
        let selected = match self.authorize_fx_valuation(cx, capability, principal, draft)? {
            Ok(selected) => selected,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let historical = self.query(cx, |db, book| {
            crate::certificate::context_at(db, book, selected)
        })?;
        let rate = match self
            .read_retained_fx_rate(cx, capability, draft, prepay_rate_oid)
            .await?
        {
            Ok(rate) => rate,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let spec = self.spec(cx)?;
        if draft.is_some()
            && let Err(refusal) = validate_draft_spot_rate(
                &rate,
                template.effective_date,
                request.foreign_amount.unit,
                spec.base_unit,
                true,
                "prepayment",
            )
        {
            return Ok(Err(refusal));
        }
        let evaluation = cx.merge_eval();
        evaluation.checkpoint().map_err(BookError::Context)?;
        let result = evaluation.with_restriction(|| {
            fa_journal::fx_purchase::plan_foreign_prepayment(
                budget,
                template,
                request,
                &rate,
                &spec,
                historical.units(),
            )
        });
        evaluation.checkpoint().map_err(BookError::Context)?;
        if let Err(refusal) = self.authorize_fx_valuation(cx, capability, principal, draft)? {
            return Ok(Err(refusal));
        }
        if let Ok(planned) = &result {
            if let Some(admission) = draft {
                if let Err(refusal) = self.query(cx, |db, book| {
                    Ok(admission.admit_derived_proposal(db, book, &planned.proposal)?)
                })? {
                    return Ok(Err(refusal));
                }
            } else {
                let derived_legs: Vec<_> = planned
                    .proposal
                    .legs
                    .iter()
                    .map(|leg| (leg.amount.unit, leg.amount.mantissa))
                    .collect();
                if let Err(refusal) =
                    self.admit_fx_plan_amounts(capability, principal, true, &derived_legs)
                {
                    return Ok(Err(refusal));
                }
            }
        }
        Ok(result)
    }

    /// Plan a foreign-currency inventory purchase recognition entry (unpaid,
    /// partially prepaid, or fully prepaid) under ASC 830-20 (`fa-txgy.4`).
    ///
    /// Any unpaid foreign portion is valued from the retained `SpotClose` Rate
    /// document named by `recognition_rate_oid`; any prepaid portion carries
    /// its prepayment's historical functional basis with zero FX gain/loss.
    /// Current authority and amount ceilings precede Rate observation and also
    /// check all derived legs before leaving this boundary.
    pub async fn plan_foreign_purchase_recognition(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        template: EntryPayload,
        request: &ForeignPurchaseRecognitionRequest,
        recognition_rate_oid: Option<Oid>,
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<PlannedForeignPurchase> {
        self.plan_foreign_purchase_recognition_with_admission(
            cx,
            capability,
            None,
            template,
            request,
            recognition_rate_oid,
            budget,
        )
        .await
    }

    /// Plan a foreign-currency purchase recognition entry inside the holder's
    /// own confined draft without requiring whole-book Read authority
    /// (`fa-txgy.4` / `fa-txgy.7`).
    #[allow(clippy::too_many_arguments)]
    pub async fn plan_foreign_purchase_recognition_in_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        template: EntryPayload,
        request: &ForeignPurchaseRecognitionRequest,
        recognition_rate_oid: Option<Oid>,
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<PlannedForeignPurchase> {
        let admission = match self.query(cx, |db, book| {
            Ok(fa_journal::draft::admit_sources(
                db, book, capability, name,
            )?)
        })? {
            Ok(admission) => admission,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.plan_foreign_purchase_recognition_with_admission(
            cx,
            capability,
            Some(&admission),
            template,
            request,
            recognition_rate_oid,
            budget,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn plan_foreign_purchase_recognition_with_admission(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        draft: Option<&fa_journal::draft::DraftSourceAdmission>,
        template: EntryPayload,
        request: &ForeignPurchaseRecognitionRequest,
        recognition_rate_oid: Option<Oid>,
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<PlannedForeignPurchase> {
        let principal = template.principal_ref;
        if let Err(refusal) = self.authorize_fx_valuation(cx, capability, principal, draft)? {
            return Ok(Err(refusal));
        }
        let covered = request
            .prepayment
            .as_ref()
            .filter(|p| p.foreign_covered.unit == request.total_foreign_invoice.unit)
            .map_or(0, |p| p.foreign_covered.mantissa);
        let unpaid = request
            .total_foreign_invoice
            .mantissa
            .saturating_sub(covered);
        let has_unpaid = request.prepayment.as_ref().is_none_or(|p| {
            p.foreign_covered.unit != request.total_foreign_invoice.unit
                || p.foreign_covered.mantissa < request.total_foreign_invoice.mantissa
        });
        if let Some(admission) = draft {
            let mut precheck = template.clone();
            if let Some(prepay) = &request.prepayment {
                precheck.legs.push(Self::precheck_leg(
                    request.lot_account,
                    Side::Debit,
                    prepay.historical_base,
                    &request.dimensions,
                ));
                precheck.legs.push(Self::precheck_leg(
                    prepay.prepayment_account,
                    Side::Credit,
                    prepay.historical_base,
                    &request.dimensions,
                ));
            }
            if has_unpaid {
                let unpaid_amount = Amount::new(request.total_foreign_invoice.unit, unpaid);
                if request.prepayment.is_none() {
                    precheck.legs.push(Self::precheck_leg(
                        request.lot_account,
                        Side::Debit,
                        unpaid_amount,
                        &request.dimensions,
                    ));
                }
                precheck.legs.push(Self::precheck_leg(
                    request.conversion_account,
                    Side::Debit,
                    unpaid_amount,
                    &request.dimensions,
                ));
                precheck.legs.push(Self::precheck_leg(
                    request.payable_account,
                    Side::Credit,
                    unpaid_amount,
                    &request.dimensions,
                ));
            }
            if let Err(refusal) = self.query(cx, |db, book| {
                Ok(admission.admit_proposal(db, book, &precheck)?)
            })? {
                return Ok(Err(refusal));
            }
        } else {
            let mut declared_legs = Vec::new();
            if let Some(prepay) = &request.prepayment {
                declared_legs.push((prepay.historical_base.unit, prepay.historical_base.mantissa));
            }
            if has_unpaid {
                declared_legs.push((request.total_foreign_invoice.unit, unpaid));
            }
            if let Err(refusal) =
                self.admit_fx_plan_amounts(capability, principal, true, &declared_legs)
            {
                return Ok(Err(refusal));
            }
        }
        if template.book_id != self.context().book_id {
            return Ok(Err(invalid("the FX proposal names a different book")));
        }
        let history = match draft {
            Some(_) => fa_journal::scratch::ensure_history(&mut self.db, cx).await?,
            None => {
                self.prepare_report_history(cx, principal, capability, None)
                    .await?
            }
        };
        if let Err(refusal) = history {
            return Ok(Err(refusal));
        }
        let selected = match self.authorize_fx_valuation(cx, capability, principal, draft)? {
            Ok(selected) => selected,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let historical = self.query(cx, |db, book| {
            crate::certificate::context_at(db, book, selected)
        })?;
        let spec = self.spec(cx)?;
        let rate = match recognition_rate_oid {
            Some(oid) => match self
                .read_retained_fx_rate(cx, capability, draft, oid)
                .await?
            {
                Ok(rate) => Some(rate),
                Err(refusal) => return Ok(Err(refusal)),
            },
            None => None,
        };
        if draft.is_some()
            && let Some(recog_rate) = &rate
            && request.prepayment.as_ref().is_none_or(|p| {
                p.foreign_covered.unit == request.total_foreign_invoice.unit
                    && p.foreign_covered.mantissa > 0
                    && p.foreign_covered.mantissa <= request.total_foreign_invoice.mantissa
            })
            && let Err(refusal) = validate_draft_spot_rate(
                recog_rate,
                template.effective_date,
                request.total_foreign_invoice.unit,
                spec.base_unit,
                has_unpaid,
                "purchase recognition",
            )
        {
            return Ok(Err(refusal));
        }
        if let Some(prepay) = &request.prepayment
            && prepay.prepayment_rate_evidence.role == fa_journal::fx::RATE_EVIDENCE_ROLE
            && prepay.prepayment_rate_evidence.document_oid != Oid([0u8; 32])
        {
            let prepay_rate = match self
                .read_retained_fx_rate(
                    cx,
                    capability,
                    draft,
                    prepay.prepayment_rate_evidence.document_oid,
                )
                .await?
            {
                Ok(rate) => rate,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let expected_commit = match prepay_rate.doc_commit() {
                Ok(commit) => commit,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if prepay.prepayment_rate_evidence.doc_commit != expected_commit {
                return Ok(Err(invalid(
                    "prepayment Rate evidence doc_commit does not match the retained Rate document",
                )));
            }
            if prepay_rate.purpose != FxRatePurpose::SpotClose {
                return Ok(Err(invalid(
                    "prepayment Rate evidence must be a SpotClose rate document",
                )));
            }
            if prepay_rate.as_of > template.effective_date {
                let message = if draft.is_some() {
                    "prepayment Rate evidence cannot post-date purchase recognition effective_date"
                        .to_string()
                } else {
                    format!(
                        "prepayment Rate evidence as_of {} cannot post-date purchase recognition effective_date {}",
                        prepay_rate.as_of.render(),
                        template.effective_date.render(),
                    )
                };
                return Ok(Err(invalid(message)));
            }
            if request.total_foreign_invoice.unit != spec.base_unit
                && (prepay_rate.base_unit != spec.base_unit
                    || prepay_rate.quote_unit != request.total_foreign_invoice.unit)
            {
                return Ok(Err(invalid(
                    "prepayment Rate evidence does not match the book base_unit and invoice foreign currency",
                )));
            }
            if prepay.foreign_covered.unit == prepay_rate.quote_unit
                && prepay.foreign_covered.mantissa > 0
                && prepay.historical_base.unit == spec.base_unit
                && prepay.historical_base.mantissa > 0
            {
                let eval = cx.merge_eval();
                eval.checkpoint().map_err(BookError::Context)?;
                let expected_base = eval.with_restriction(|| {
                    let rate = prepay_rate.to_rate(budget)?;
                    prepay
                        .foreign_covered
                        .convert(
                            budget,
                            spec.base_unit,
                            &rate,
                            prepay_rate.rounding,
                            historical.units(),
                        )
                        .map_err(|error| invalid(error.to_string()))
                });
                eval.checkpoint().map_err(BookError::Context)?;
                let expected_base = match expected_base {
                    Ok(amount) => amount,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                if prepay.historical_base != expected_base {
                    let message = if draft.is_some() {
                        "prepayment historical_base does not match foreign_covered at the cited prepayment Rate document"
                            .to_string()
                    } else {
                        format!(
                            "prepayment historical_base ({}) does not match foreign_covered converted at prepayment Rate (expected {})",
                            prepay.historical_base.mantissa, expected_base.mantissa,
                        )
                    };
                    return Ok(Err(invalid(message)));
                }
            }
        }
        let evaluation = cx.merge_eval();
        evaluation.checkpoint().map_err(BookError::Context)?;
        let result = evaluation.with_restriction(|| {
            fa_journal::fx_purchase::plan_foreign_purchase_recognition(
                budget,
                template,
                request,
                rate.as_ref(),
                &spec,
                historical.units(),
            )
        });
        evaluation.checkpoint().map_err(BookError::Context)?;
        if let Err(refusal) = self.authorize_fx_valuation(cx, capability, principal, draft)? {
            return Ok(Err(refusal));
        }
        if let Ok(planned) = &result {
            if let Some(admission) = draft {
                if let Err(refusal) = self.query(cx, |db, book| {
                    Ok(admission.admit_derived_proposal(db, book, &planned.proposal)?)
                })? {
                    return Ok(Err(refusal));
                }
            } else {
                let derived_legs: Vec<_> = planned
                    .proposal
                    .legs
                    .iter()
                    .map(|leg| (leg.amount.unit, leg.amount.mantissa))
                    .collect();
                if let Err(refusal) =
                    self.admit_fx_plan_amounts(capability, principal, true, &derived_legs)
                {
                    return Ok(Err(refusal));
                }
            }
        }
        Ok(result)
    }
}
