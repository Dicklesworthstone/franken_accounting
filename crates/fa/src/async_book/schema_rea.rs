//! Schema, closing routes, chart, REA entities/parties/instruments/relationships,
//! and period-lifecycle methods for [`AsyncBook`].

use asupersync::fs::Vfs;
use fa_journal::{AccountSpec, ChartInstalled, KernelError, Transitioned};
use fa_time::{DateDay, PeriodDef, PeriodState, PeriodTransition};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::AsyncBook;
use crate::book::{BookError, Outcome};

/// What a transition's control entry says it did.
fn transition_text(period_code: &str, t: PeriodTransition, note: Option<&str>) -> String {
    match note {
        Some(note) => format!("period {period_code}: {t:?}; {note}"),
        None => format!("period {period_code}: {t:?}"),
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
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

    /// Prepare a derived year-end reclose against a materialized
    /// `open-for-scenario` scratch book (`fa-r8zg.39` item 5).
    pub async fn prepare_year_end_close_for_open_scenario(
        &mut self,
        cx: &PurposeContexts,
        request: &fa_journal::closing::YearEndCloseRequest,
        capability: &fa_policy::Capability,
        open_periods_from: fa_time::DateDay,
    ) -> Outcome<fa_journal::closing::PreparedYearEndClose> {
        if let Err(refusal) =
            fa_journal::closing::authorize_draft_preparation(&self.db, &self.context, capability)?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        Ok(
            fa_journal::closing::prepare_year_end_close_for_open_scenario(
                &self.db,
                cx,
                &self.context,
                capability,
                request,
                open_periods_from,
            )?,
        )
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

    /// Install a chart as an undated Book-scoped v2 `SchemaControl` (`fa-0hs4.18`).
    pub async fn install_chart_undated(
        &mut self,
        cx: &PurposeContexts,
        accounts: &[AccountSpec],
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<ChartInstalled> {
        let description =
            self.seal_text(cx, &format!("chart install: {} accounts", accounts.len()))?;
        Ok(fa_journal::install_chart_undated(
            &mut self.db,
            cx,
            &self.context,
            accounts,
            principal,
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
    pub async fn correct_account_side(
        &mut self,
        cx: &PurposeContexts,
        code: &str,
        side: fa_money::Side,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::AccountLifecycleRecorded> {
        let side_name = match side {
            fa_money::Side::Debit => "debit",
            fa_money::Side::Credit => "credit",
        };
        let description = self.seal_text(
            cx,
            &format!("correct the normal side of account `{code}` to {side_name}"),
        )?;
        Ok(fa_journal::correct_account_side(
            &mut self.db,
            cx,
            &self.context,
            code,
            side,
            principal,
            effective_date,
            idempotency_key,
            description,
            capability,
        )
        .await?)
    }

    /// Journal a new v0 book unit (`fa unit add`, plan §4.4, `fa-thp`/`fa-waow`).
    pub async fn add_unit(
        &mut self,
        cx: &PurposeContexts,
        request: &fa_journal::AddUnitRequest,
        principal: VId,
        idempotency_key: &[u8],
        description: Option<&str>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::UnitRegistered> {
        let default_desc = format!(
            "register unit `{}`@v0 (scale {})",
            request.code, request.scale
        );
        let sealed = self.seal_text(cx, description.unwrap_or(&default_desc))?;
        let outcome = fa_journal::add_unit(
            &mut self.db,
            cx,
            &self.context,
            request,
            principal,
            idempotency_key,
            sealed,
            capability,
        )
        .await?;
        if outcome.is_ok() {
            let query = cx.query();
            query.checkpoint().map_err(BookError::Context)?;
            let updated = query.with_restriction(|| {
                fa_journal::read_unit_evolution(&self.db, self.context.book_id, &self.context.units)
            })?;
            self.context.units = updated.units;
            self.unit_cutovers = updated.cutovers;
        }
        Ok(outcome)
    }

    /// Journal the next lossless precision version of an existing unit
    /// (`fa unit version`, plan §4.4, `fa-thp`).
    pub async fn version_unit(
        &mut self,
        cx: &PurposeContexts,
        request: &fa_journal::VersionUnitRequest,
        principal: VId,
        idempotency_key: &[u8],
        description: Option<&str>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::UnitRegistered> {
        let default_desc = format!(
            "version unit `{}` to scale {} effective {} ({})",
            request.code,
            request.new_scale,
            request.effective_from,
            request.law.name()
        );
        let sealed = self.seal_text(cx, description.unwrap_or(&default_desc))?;
        let outcome = fa_journal::version_unit(
            &mut self.db,
            cx,
            &self.context,
            request,
            principal,
            idempotency_key,
            sealed,
            capability,
        )
        .await?;
        if outcome.is_ok() {
            let query = cx.query();
            query.checkpoint().map_err(BookError::Context)?;
            let updated = query.with_restriction(|| {
                fa_journal::read_unit_evolution(&self.db, self.context.book_id, &self.context.units)
            })?;
            self.context.units = updated.units;
            self.unit_cutovers = updated.cutovers;
        }
        Ok(outcome)
    }

    /// Read the complete journaled unit table and precision-version cutovers at
    /// `known_at` (or HEAD when `None`), admitted under `read` authority
    /// before observation (Doctrine 8).
    pub fn unit_evolution_state_at(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_journal::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::UnitEvolutionState> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let head = match query.with_restriction(|| {
            fa_journal::policy::current_at(&self.db, &self.context, capability)
        })? {
            Ok(current) => current.at(),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let at = known_at.unwrap_or(head);
        if at > head {
            return Ok(Err(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::exit::USAGE,
                format!("known_at {} is beyond book head {}", at.0, head.0),
                "plan §7.1",
                format!("use --as-known-at <= {}", head.0),
            )));
        }
        let state = query.with_restriction(|| {
            fa_journal::read_unit_evolution_at(
                &self.db,
                self.context.book_id,
                &self.context.units,
                at,
            )
        })?;
        Ok(Ok(state))
    }

    /// Read the complete journaled unit evolution state at HEAD.
    pub fn unit_evolution_state(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::UnitEvolutionState> {
        self.unit_evolution_state_at(cx, principal, capability, None)
    }

    /// Audit the book at HEAD for any already-journaled precision cutover that
    /// violates the `fa-r8zg.18` containment rules (used by `fa doctor`).
    pub fn audit_unsupported_unit_cutovers(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
    ) -> Outcome<Vec<fa_journal::unit_evolution::UnsupportedUnitCutover>> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        if let Err(denial) =
            fa_policy::admit_read(capability, capability.holder(), self.context.book_id)
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let head = match query.with_restriction(|| {
            fa_journal::policy::current_at(&self.db, &self.context, capability)
        })? {
            Ok(current) => current.at(),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let findings = query.with_restriction(|| {
            fa_journal::unit_evolution::audit_unsupported_unit_cutovers(
                &self.db,
                &self.context,
                head,
            )
        })?;
        Ok(Ok(findings))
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

    /// The participant that says an event happened to the book's company
    /// `entity`, under the authority [`Self::record_event`] needs.
    pub fn event_company(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_journal::Capability,
        entity: &str,
    ) -> Outcome<VId> {
        self.query(cx, |db, book| {
            Ok(fa_journal::event_company(
                db, book, principal, capability, entity,
            )?)
        })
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
        self.transition_period_noted(
            cx,
            period_code,
            t,
            principal,
            reason_code,
            idempotency_key,
            capability,
            None,
        )
        .await
    }

    /// [`AsyncBook::transition_period`] whose sealed description also carries
    /// `note`, such as the reversals a close leaves out.
    #[allow(clippy::too_many_arguments)]
    pub async fn transition_period_noted(
        &mut self,
        cx: &PurposeContexts,
        period_code: &str,
        t: PeriodTransition,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
        note: Option<&str>,
    ) -> Outcome<Transitioned> {
        let description = self.seal_text(cx, &transition_text(period_code, t, note))?;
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

    /// The note of the transition the holder of `capability` recorded under
    /// `idempotency_key`, when it accepted missing reversals for this very
    /// `reason`. The set it names is the one of that day, so an exact retry
    /// after the close has to say it again. The authority is the
    /// transition's own.
    pub fn recorded_close_note(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        period_code: &str,
        t: PeriodTransition,
        idempotency_key: &[u8],
        reason: &str,
    ) -> Outcome<Option<String>> {
        self.query(cx, |db, book| {
            let who = capability.holder();
            if let Err(refusal) = fa_journal::period::admit_transition_plan(
                db,
                book,
                period_code,
                t,
                who,
                capability,
            )? {
                return Ok(Err(refusal));
            }
            let vid = fa_model::entry_vid(book.book_id, &who.0.to_le_bytes(), idempotency_key);
            let head = db.frontier().map_err(fa_journal::KernelError::from)?;
            let Some((entry, _)) = fa_journal::post::read_entry_at(db, vid, head)? else {
                return Ok(Ok(None));
            };
            if entry.proposal.class != fa_model::EntryClass::PERIOD_CONTROL {
                return Ok(Ok(None));
            }
            // A description that cannot be opened is judged by the kernel.
            let Ok(text) = entry
                .proposal
                .description
                .open(&book.seal_key, fa_model::limits::MAX_DESCRIPTION_BYTES)
            else {
                return Ok(Ok(None));
            };
            Ok(Ok(text
                .strip_prefix(&transition_text(period_code, t, Some("")))
                .filter(|note| note.ends_with(&format!("): {reason}")))
                .map(str::to_owned)))
        })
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
        self.plan_transition_noted(
            cx,
            period_code,
            t,
            principal,
            reason_code,
            idempotency_key,
            None,
        )
    }

    /// [`AsyncBook::plan_transition`] whose sealed description also carries
    /// `note`.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_transition_noted(
        &self,
        cx: &PurposeContexts,
        period_code: &str,
        t: PeriodTransition,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
        note: Option<&str>,
    ) -> Outcome<fa_journal::TransitionPlan> {
        let description = self.seal_text(cx, &transition_text(period_code, t, note))?;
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

    /// Plan the reopen of a Closed or Locked period to `to` under
    /// restatement case `case` ([`fa_journal::plan_case_reopen`]). Its
    /// sealed description names the case by its number.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_case_reopen(
        &self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        period_code: &str,
        to: PeriodState,
        case: u32,
        principal: VId,
        reason_code: u16,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::TransitionPlan> {
        let note = format!("under restatement case {case}");
        let text = transition_text(period_code, PeriodTransition::Reopen { to }, Some(&note));
        let description = self.seal_text(cx, &text)?;
        self.query(cx, |db, book| {
            Ok(fa_journal::plan_case_reopen(
                db,
                book,
                period_code,
                to,
                case,
                principal,
                reason_code,
                idempotency_key,
                description,
                capability,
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
}
