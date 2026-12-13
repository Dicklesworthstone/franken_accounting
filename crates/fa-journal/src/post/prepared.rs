//! `PreparedPost` accessors, batch handoff, and transactional publication
//! (commit / crash-point commit / conflict diagnosis) for [`super::post`].

use fa_model::{Entry, EntryClass, EntryRef};
use fgdb::{Database, WriteBatch, WriteTxn, WriteTxnError};
use fgdb_types::CommitSeq;
use fgdb_types::context::PurposeContexts;

use super::authorize::{
    Admission, BatchMember, Identity, checked_entry, identity_conflict, recorded_or_conflict,
};
use super::lineage::period_state_changed;
use super::{
    Posted, PreparedPost, SettlementWork, check_aggregate_basis, requires_aggregate_basis,
};
use crate::policy;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};

impl PreparedPost {
    /// The committed prefix against which all laws and witnesses were read.
    #[must_use]
    pub fn basis(&self) -> CommitSeq {
        self.txn.basis()
    }

    #[must_use]
    pub fn settlement_work(&self) -> SettlementWork {
        self.settlement_work
    }

    pub(crate) fn compound_carrying_refusal(&self) -> Option<Refusal> {
        self.foreign_application_chain
            .then(crate::carrying::unsupported_reversal_compound)
    }

    pub(crate) fn entry(&self) -> &Entry {
        &self.entry
    }

    pub(crate) fn paired_entry(&self) -> Option<(&Entry, &str)> {
        self.paired_reversal
            .as_ref()
            .map(|member| (&member.entry, member.period.as_str()))
    }

    /// The complete native pair remains one prepared operation when a draft
    /// attaches its outcome and lifecycle record. Neither member is exposed
    /// as an independently publishable batch member.
    pub(crate) fn paired_refs(&self) -> Option<[EntryRef; 2]> {
        self.paired_reversal
            .as_ref()
            .map(|member| [member.entry_ref, self.entry_ref])
    }

    pub(crate) fn transaction(&self) -> &WriteTxn {
        &self.txn
    }

    pub(crate) fn pair_transaction_parts(
        &mut self,
    ) -> Result<(&mut WriteTxn, &mut crate::batch::TemplateByteTracker), KernelError> {
        if self.paired_reversal.is_none() {
            return Err(KernelError::Corrupt(
                "a correction draft requires one complete prepared replacement pair".into(),
            ));
        }
        // The attached draft state CAS is not an append-only journal write.
        self.append_only = false;
        Ok((&mut self.txn, &mut self.template_tracker))
    }

    pub(crate) fn period(&self) -> &str {
        &self.period
    }

    pub(crate) fn security_policy_epoch(&self) -> u64 {
        self.security_policy_epoch
    }

    pub(crate) fn effects_digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(self
            .paired_reversal
            .as_ref()
            .map_or(self.effects_digest, |first| {
                fa_model::domain_digest(
                    b"fa:replacement-effects:v1",
                    &[&first.effects_digest, &self.effects_digest],
                )
            }))
    }

    /// Only the verified planning path appends its immutable graph evidence
    /// after comparing the actual accounting effect. The original witnesses
    /// and exact prepared Entry remain in this same transaction.
    pub(crate) fn retain_plan<V: asupersync::fs::Vfs + Clone>(
        &mut self,
        db: &mut Database<V>,
        batch: WriteBatch,
    ) -> Result<(), KernelError> {
        self.append_only = false;
        self.txn.write_ordered(db, vec![batch])?;
        Ok(())
    }

    /// Release the prepared transaction without publishing any effects.
    pub fn abort(self) {
        self.txn.abort();
    }

    /// Hand a batch member's staged transaction to the next member (plan
    /// §5.8), keeping what the batch commit reports for this member.
    pub(crate) fn into_member(
        self,
        planning: bool,
        proofs: crate::batch::AggregateProofs,
        admission: Admission,
    ) -> Result<(WriteTxn, BatchMember, crate::batch::TemplateByteTracker), KernelError> {
        let aggregate = match requires_aggregate_basis(&self.request.proposal) {
            Ok(aggregate) => aggregate,
            Err(error) => {
                self.txn.abort();
                return Err(error);
            }
        };
        let independent_carrying =
            proofs.carrying.is_some() && crate::carrying::is_source_bound(&self.request.proposal);
        let singleton_carrying_reversal = proofs.carrying_reversal.is_some()
            && crate::carrying::is_application_reversal(&self.request.proposal);
        let independent_disposal =
            proofs.disposal.is_some() && crate::disposal::has_basis(&self.request.proposal);
        let independent_asset_charge =
            proofs.asset_charge.is_some() && crate::asset_cost::has_basis(&self.request.proposal);
        let singleton_closing = (proofs.closing.is_some() || proofs.case_closing.is_some())
            && self.request.proposal.class == EntryClass::CLOSING;
        let independent_revaluation =
            proofs.revaluation.is_some() && self.request.proposal.class == EntryClass::REVALUATION;
        // The posting pipeline has already witnessed the exact side-swap
        // and staged its recorded UNSETTLES effects. Ordinary quoted FX and
        // legacy carrying undos therefore compose through those transactional
        // ancestry and application mirrors, including an earlier staged
        // Original. They never derive a new valuation from another member.
        // Other aggregate protocols still require their own proofs, and
        // stage_batch retains and checks the complete prefix guard.
        let recorded_fx_undo = self.request.proposal.class == EntryClass::REVERSAL
            && !crate::carrying::has_allocated_basis(&self.request.proposal)
            && !crate::revaluation::is_source_bound(&self.request.proposal)
            && !crate::disposal::has_basis(&self.request.proposal)
            && !crate::asset_cost::has_basis(&self.request.proposal)
            && !self.request.proposal.extensions.iter().any(|(tag, _)| {
                *tag == fa_model::entry::PRIOR_PERIOD_ADJUSTMENT_EXTENSION
                    || *tag == fa_model::entry::YEAR_END_CLOSE_EXTENSION
            })
            && self
                .request
                .proposal
                .base_totals
                .as_ref()
                .is_some_and(|total| {
                    matches!(
                        crate::fx::FxLawId::from_oid(&total.fx_law_oid),
                        Some(
                            crate::fx::FxLawId::SpotClose
                                | crate::fx::FxLawId::PeriodAverage
                                | crate::fx::FxLawId::SettlementCarryingBasis
                        )
                    )
                });
        // A case's PPA members have already passed case membership and the
        // retained-earnings role fold in prepare_post_in. They share one
        // committed basis; stage_batch retains the aggregate dependency and
        // checks it again at publication. The unforgeable Case token keeps
        // this exception out of ordinary batches and scenario templates.
        let case_adjustment = matches!(admission, Admission::Case(_))
            && self.request.proposal.class == EntryClass::PRIOR_PERIOD_ADJUSTMENT;
        if self.planning != planning
            || self.paired_reversal.is_some()
            || (aggregate
                && !independent_carrying
                && !singleton_carrying_reversal
                && !independent_disposal
                && !independent_asset_charge
                && !singleton_closing
                && !independent_revaluation
                && !recorded_fx_undo
                && !case_adjustment)
        {
            self.txn.abort();
            return Err(KernelError::Corrupt(
                "a preparation joins only a matching batch execution mode; replacement pairs and fold-derived entries have separate protocols".into(),
            ));
        }
        Ok((
            self.txn,
            BatchMember {
                entry_ref: self.entry_ref,
                period: self.period,
            },
            self.template_tracker,
        ))
    }

    /// Publish once through the ordinary substrate validator. Expiry is
    /// judged again at the current frontier, without refreshing any of the
    /// preparation's revocation, policy, period, or accounting witnesses.
    pub async fn commit<V: asupersync::fs::Vfs + Clone>(
        self,
        db: &mut Database<V>,
        ctx: &PurposeContexts,
    ) -> Outcome<Posted> {
        self.commit_in(db, ctx, None, None).await
    }

    /// [`Self::commit`] through the substrate's production crash-point seam
    /// (`WriteTxn::commit_with_crash`), for the lab campaign that crashes a
    /// post's publication at each registered point and checks the book after
    /// reopening (fa-0fl). `None` is `commit`: both run this one path.
    #[doc(hidden)]
    pub async fn commit_with_crash<V: asupersync::fs::Vfs + Clone>(
        self,
        db: &mut Database<V>,
        ctx: &PurposeContexts,
        crash_at: Option<fgdb::CrashPoint>,
    ) -> Outcome<Posted> {
        self.commit_in(db, ctx, crash_at, None).await
    }

    /// `capacity` is the owner's carried register-capacity summary, which
    /// admits the post without a book scan where it proves the effects fit
    /// (fa-rcw1), or `None` to admit by the book scan alone.
    pub(crate) async fn commit_in<V: asupersync::fs::Vfs + Clone>(
        self,
        db: &mut Database<V>,
        ctx: &PurposeContexts,
        crash_at: Option<fgdb::CrashPoint>,
        capacity: Option<&mut Option<crate::register_capacity::CapacityHistory>>,
    ) -> Outcome<Posted> {
        let commit = ctx.commit();
        commit.checkpoint().map_err(WriteTxnError::Interrupted)?;
        let Self {
            mut txn,
            request,
            entry,
            entry_ref,
            period,
            period_vertex,
            valuation_ancestors,
            foreign_application_chain: _,
            security_policy_epoch: _,
            effects_digest: _,
            identity,
            seal_key,
            paired_reversal,
            template_tracker: _,
            append_only,
            planning,
            settlement_work: _,
        } = self;
        if planning {
            txn.abort();
            return Err(KernelError::Corrupt(
                "a dry-run preparation is never published; commit a plan through commit_plan"
                    .into(),
            ));
        }
        if let Some(member) = &paired_reversal
            && let Err(d) = fa_policy::current(&member.capability, db.frontier()?)
        {
            txn.abort();
            return Ok(Err(policy::refusal(&d)));
        }
        if let Err(d) = fa_policy::current(&request.capability, db.frontier()?) {
            txn.abort();
            return Ok(Err(policy::refusal(&d)));
        }
        let admitted = if txn.basis() != db.frontier()? {
            // A carried summary proves only its prepared prefix. When an
            // intervening publication moved the frontier, recheck the final
            // effects there without refreshing the original witnesses.
            let mut capacity_entries = vec![(entry_ref.vid, &entry)];
            if let Some(member) = &paired_reversal {
                capacity_entries.push((member.entry_ref.vid, &member.entry));
            }
            crate::register_capacity::admit_publication(
                db,
                ctx,
                entry.proposal.book_id,
                &capacity_entries,
            )?
        } else if paired_reversal.is_none() && entry.proposal.class != EntryClass::RESOLUTION {
            match capacity {
                Some(history) => crate::register_capacity::admit_addition_carried(
                    &txn,
                    db,
                    ctx,
                    entry_ref.vid,
                    &entry,
                    history,
                )?,
                None => crate::register_capacity::admit_addition(
                    &txn,
                    db,
                    ctx,
                    std::iter::empty(),
                    entry_ref.vid,
                    &entry,
                )?,
            }
        } else {
            let accounts = crate::register_capacity::accounts(
                std::iter::once(&entry.proposal)
                    .chain(paired_reversal.iter().map(|m| &m.entry.proposal)),
            );
            let staged = paired_reversal
                .iter()
                .map(|m| m.entry_ref.vid)
                .chain(std::iter::once(entry_ref.vid));
            match capacity {
                Some(history) => crate::register_capacity::admit_carried(
                    &txn,
                    db,
                    ctx,
                    entry.proposal.book_id,
                    &accounts,
                    staged,
                    history,
                )?,
                None => crate::register_capacity::admit(
                    &txn,
                    db,
                    ctx,
                    entry.proposal.book_id,
                    &accounts,
                    staged,
                )?,
            }
        };
        if let Err(refusal) = admitted {
            // Two individually fitting preparations may compete for the
            // remaining capacity. Preserve that race's conflict contract;
            // a fresh retry then receives the ordinary capacity refusal.
            let refusal = if refusal.code == code::REGISTER_CAPACITY
                && txn.basis() != db.frontier()?
            {
                Refusal::new(
                    code::CONFLICT,
                    exit::CONFLICT,
                    format!(
                        "a publication after prepared prefix {} exhausted register capacity: {}",
                        txn.basis().0,
                        refusal.message
                    ),
                    "plan §5.2 (register capacity at publication)",
                    "re-plan against the current journal; reduce gross activity or resolve existing holds in the affected period if the fresh plan exceeds register capacity",
                )
            } else {
                refusal
            };
            txn.abort();
            return Ok(Err(refusal));
        }
        let aggregate = requires_aggregate_basis(&request.proposal)?;
        if aggregate && let Err(refusal) = check_aggregate_basis(txn.basis(), db.frontier()?) {
            // A foreign reversal also guards against a newly appended item
            // allocation, which need not mutate its original source. Preserve
            // the older point-witness conflict when an authenticated ancestor
            // itself changed; unchanged ancestors still fail the prefix guard.
            // Neither case refreshes the transaction or publishes its effects.
            for ancestor in &valuation_ancestors {
                commit.checkpoint().map_err(WriteTxnError::Interrupted)?;
                if db.vertex(ancestor.vid)?.as_ref() != Some(ancestor) {
                    let conflict = period_state_changed(db, period_vertex, &period, txn.basis())?
                        .unwrap_or_else(|| Refusal::new(
                            code::CONFLICT,
                            exit::CONFLICT,
                            format!(
                                "a concurrent commit changed the witnessed FX valuation ancestor {:032x}",
                                ancestor.vid.0,
                            ),
                            "FG-LAW-FCW-01 (first committer wins)",
                            "re-plan and retry from the original valuation's current authenticated history",
                        ));
                    txn.abort();
                    return Ok(Err(conflict));
                }
            }
            txn.abort();
            return Ok(Err(refusal));
        }
        let prepared_at = txn.basis();
        let committed = if append_only && !aggregate && crash_at.is_none() {
            txn.commit_append_only_rebased(db, &commit, 65_536).await
        } else {
            txn.commit_with_crash(db, &commit, crash_at).await
        };
        match committed {
            Ok(seq) => Ok(Ok(Posted::Committed {
                entry_ref,
                recorded_at: seq,
                period,
            })),
            Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
                if let Some(changed) =
                    period_state_changed(db, period_vertex, &period, prepared_at)?
                {
                    return Ok(Err(changed));
                }
                Ok(Err(Refusal::new(
                    code::CONFLICT,
                    exit::CONFLICT,
                    format!("a concurrent commit invalidated a witness this post read: {detail}"),
                    "FG-LAW-FCW-01 (first committer wins)",
                    "re-plan and retry; if a close or a policy activation won, the period-law or stale-approval refusal will say so",
                )))
            }
            Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => {
                if let Some(changed) =
                    period_state_changed(db, period_vertex, &period, prepared_at)?
                {
                    return Ok(Err(changed));
                }
                Ok(Err(Refusal::new(
                    code::CONFLICT,
                    exit::CONFLICT,
                    "a concurrent commit modified a guarded ledger state (limit, applied balance, or schedule cursor) before this post committed",
                    "FG-LAW-FCW-01 (first committer wins)",
                    "re-plan and retry against the current frontier",
                )))
            }
            Err(WriteTxnError::Write(
                fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
            )) => {
                // Lost the identity race: the recorded outcome if it is the
                // same intent, a conflict if it is not. A scoped token cannot
                // judge the winner's scope without loading it, so it gets the
                // conflict unread (WhiteCreek 3584); its retry decides from
                // metadata.
                // Recognizing only the last member after a race could
                // accept a different first member. Retry a pair as a pair.
                if request.capability.is_scoped() || paired_reversal.is_some() {
                    return Ok(Err(identity_conflict(identity, entry_ref.vid)));
                }
                match db.vertex(entry_ref.vid)? {
                    Some(row) => {
                        let (recorded, _) = checked_entry(db, &row)?;
                        if matches!(identity, Identity::Reversal | Identity::Resolution)
                            && (recorded.proposal.idempotency_key
                                != request.proposal.idempotency_key
                                || recorded.proposal.principal_ref
                                    != request.proposal.principal_ref)
                        {
                            if crate::outcome::covered_class(request.proposal.class)
                                && db
                                    .vertex(crate::outcome::entry_outcome_vid(&request.proposal))?
                                    .is_some()
                            {
                                return Ok(Err(crate::outcome::key_conflict()));
                            }
                            return Ok(Err(identity_conflict(identity, entry_ref.vid)));
                        }
                        if crate::outcome::covered_class(recorded.proposal.class)
                            && (recorded.approvals != request.approvals
                                || !crate::outcome::verify_atomic_recorded(db, &row, &recorded)?)
                        {
                            return Ok(Err(crate::outcome::key_conflict()));
                        }
                        recorded_or_conflict(
                            &row,
                            &recorded,
                            &request.proposal,
                            &seal_key,
                            identity,
                        )
                    }
                    None if crate::outcome::covered_class(request.proposal.class) => {
                        Ok(Err(crate::outcome::key_conflict()))
                    }
                    None => Err(KernelError::Corrupt(
                        "identity spent but no live row".into(),
                    )),
                }
            }
            Err(e) => Err(e.into()),
        }
    }
}
