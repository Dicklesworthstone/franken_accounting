//! Law-bound inventory and securities disposal through the ordinary posting
//! protocol. Preparation derives native quantity and cost applications from
//! immutable history; it neither reserves lots nor grants posting authority.

use asupersync::fs::Vfs;
use fa_journal::KernelError;
use fa_model::{ApprovalRef, EntryPayload};
use fa_policy::{Capability, Op};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::{AsyncBook, Outcome};

pub use fa_journal::chart::lots::{
    LotPolicy, LotPolicyRecorded, LotPolicyRequest, StoredLotPolicy,
};
pub use fa_journal::disposal::{
    LotDisposalRequest as LotDisposalPostRequest, PreparedLotDisposal,
    capitalized_lot_acquisition_legs,
};

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Install a journaled lot policy, or change it with the required independent
    /// approvals. Policy selection follows recorded time; a backdated disposal
    /// cannot restore a superseded law. Existing entries retain their own basis.
    pub async fn set_lot_policy(
        &mut self,
        cx: &PurposeContexts,
        request: LotPolicyRequest,
        capability: &Capability,
    ) -> Outcome<LotPolicyRecorded> {
        if let Err(refusal) = self
            .prepare_source_history(cx, request.principal, capability, Op::SchemaChange, &[])
            .await?
        {
            return Ok(Err(refusal));
        }
        Ok(fa_journal::chart::lots::set_lot_policy(
            &mut self.db,
            cx,
            &self.context,
            capability,
            request,
        )
        .await?)
    }

    /// Commit the exact previously reviewed policy proposal. The caller supplies
    /// current authority and approvals; the saved bytes supply neither.
    pub async fn set_lot_policy_proposal(
        &mut self,
        cx: &PurposeContexts,
        proposal: EntryPayload,
        approvals: Vec<ApprovalRef>,
        capability: &Capability,
    ) -> Outcome<LotPolicyRecorded> {
        if let Err(refusal) = self
            .prepare_source_history(
                cx,
                proposal.principal_ref,
                capability,
                Op::SchemaChange,
                &[],
            )
            .await?
        {
            return Ok(Err(refusal));
        }
        Ok(fa_journal::chart::lots::set_lot_policy_proposal(
            &mut self.db,
            cx,
            &self.context,
            capability,
            proposal,
            approvals,
        )
        .await?)
    }

    /// Read the policy in force at a recorded prefix under current whole-book
    /// read authority. A historical selector never revives expired authority.
    pub async fn lot_policy_at(
        &mut self,
        cx: &PurposeContexts,
        account: VId,
        known_at: Option<CommitSeq>,
        capability: &Capability,
    ) -> Outcome<Option<StoredLotPolicy>> {
        if let Err(refusal) = self
            .prepare_report_history(cx, capability.holder(), capability, known_at)
            .await?
        {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            if let Err(refusal) =
                fa_journal::policy::admit_reads(db, book, capability.holder(), capability)?
            {
                return Ok(Err(refusal));
            }
            let head = db.frontier().map_err(KernelError::from)?;
            let at = known_at.unwrap_or(head);
            if at > head {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::STRUCTURE,
                    fa_journal::exit::USAGE,
                    "a lot policy cannot select a future recorded sequence",
                    "plan §6.5 (journaled lot policy)",
                    "select HEAD or an existing recorded sequence",
                )));
            }
            Ok(Ok(fa_journal::chart::lots::policy_at(
                db, book, account, at,
            )?))
        })
    }

    /// Derive complete quantity/cost relief against the latest policy and exact
    /// journal basis. Feed the returned proposal to `plan` and `commit_plan`;
    /// the posting kernel independently rederives every leg and application.
    ///
    /// The first profile covers native-cost, dimensionless debit Asset lots on
    /// an AnyUnit account. Native PostPlans require their exact prefix. An Agent
    /// may retain the proposal in a draft; promotion rederives unchanged sources
    /// without changing the reviewed bytes. Preparation grants no trunk authority.
    pub async fn prepare_lot_disposal(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: &LotDisposalPostRequest,
        template: EntryPayload,
    ) -> Outcome<PreparedLotDisposal> {
        // This method derives a proposal and writes nothing. Judge the full
        // explicit request as a plan, so an Agent can review lots without
        // receiving direct trunk authority. Read/Post, ceilings and whole-book
        // scope all precede history hydration; the native factory rechecks
        // current policy after it.
        if let Err(denial) =
            fa_policy::admit_read(capability, template.principal_ref, self.context.book_id)
                .and_then(|()| {
                    fa_policy::admit_base_for_plan(
                        capability,
                        &fa_policy::Intent {
                            principal: template.principal_ref,
                            trunk: true,
                            op: Op::Post,
                            book: self.context.book_id,
                            legs: &[(request.quantity.unit, request.quantity.mantissa)],
                        },
                    )
                })
                .and_then(|()| {
                    fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None)
                })
        {
            return Ok(Err(fa_journal::policy::refusal_in(&self.context, &denial)));
        }
        if let Err(refusal) = self
            .prepare_report_history(cx, template.principal_ref, capability, None)
            .await?
        {
            return Ok(Err(refusal));
        }
        // HEAD report admission can keep Chronicle lazy. Disposal must also
        // authenticate immutable Entry births before deriving quantity/cost.
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        Ok(fa_journal::disposal::prepare_lot_disposal(
            &self.db,
            cx,
            &self.context,
            capability,
            request,
            template,
        )?)
    }

    /// Prepare only the declared lot relief for the holder's own open draft.
    /// Its explicit branch confinement, current Post authority and requested
    /// quantity ceiling precede history hydration. Source reconstruction and
    /// the generated cost effects are checked by the same native disposal law.
    pub async fn prepare_lot_disposal_in_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        request: &LotDisposalPostRequest,
        template: EntryPayload,
    ) -> Outcome<PreparedLotDisposal> {
        self.prepare_draft_disposal(cx, capability, name, request, None, template)
            .await
    }

    /// Resolve explicitly selected acquisition legs inside the owned draft's
    /// source admission, without granting the planner general entry reads.
    pub async fn prepare_lot_disposal_targets_in_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        request: &LotDisposalPostRequest,
        targets: &[(VId, u16)],
        template: EntryPayload,
    ) -> Outcome<PreparedLotDisposal> {
        self.prepare_draft_disposal(cx, capability, name, request, Some(targets), template)
            .await
    }

    async fn prepare_draft_disposal(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        request: &LotDisposalPostRequest,
        targets: Option<&[(VId, u16)]>,
        template: EntryPayload,
    ) -> Outcome<PreparedLotDisposal> {
        let admission = match self.query(cx, |db, book| {
            let admission = match fa_journal::draft::admit_sources(db, book, capability, name)? {
                Ok(admission) => admission,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if let Err(refusal) =
                fa_journal::disposal::admit_draft_request(db, book, &admission, request, &template)?
            {
                return Ok(Err(refusal));
            }
            Ok(Ok(admission))
        })? {
            Ok(admission) => admission,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        // Hydration can suspend. The native factory repeats current draft
        // admission before observing retained policies or acquisition rows.
        if let Some(targets) = targets {
            return Ok(fa_journal::disposal::prepare_lot_disposal_targets_in_draft(
                &self.db,
                cx,
                &self.context,
                &admission,
                request,
                targets,
                template,
            )?);
        }
        Ok(fa_journal::disposal::prepare_lot_disposal_in_draft(
            &self.db,
            cx,
            &self.context,
            &admission,
            request,
            template,
        )?)
    }

    /// Derive complete COGS / inventory quantity and capitalized-cost relief
    /// atomically onto a sales-invoice template carrying revenue / receivable
    /// legs (`fa-txgy.5`).
    ///
    /// Current Read/Post authority, ceilings on both the invoice legs and the
    /// requested disposal quantity, and whole-book reach are enforced before
    /// history hydration. The posting kernel independently rederives every
    /// relief leg at commit and refuses hand-typed relief (`FA-REF-071`).
    pub async fn prepare_invoice_with_lot_relief(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: &LotDisposalPostRequest,
        template: EntryPayload,
    ) -> Outcome<PreparedLotDisposal> {
        let mut intent_legs = Vec::with_capacity(template.legs.len() + 1);
        for leg in &template.legs {
            intent_legs.push((leg.amount.unit, leg.amount.mantissa));
        }
        intent_legs.push((request.quantity.unit, request.quantity.mantissa));
        if let Err(denial) =
            fa_policy::admit_read(capability, template.principal_ref, self.context.book_id)
                .and_then(|()| {
                    fa_policy::admit_base_for_plan(
                        capability,
                        &fa_policy::Intent {
                            principal: template.principal_ref,
                            trunk: true,
                            op: Op::Post,
                            book: self.context.book_id,
                            legs: &intent_legs,
                        },
                    )
                })
                .and_then(|()| {
                    fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None)
                })
        {
            return Ok(Err(fa_journal::policy::refusal_in(&self.context, &denial)));
        }
        if let Err(refusal) = self
            .prepare_report_history(cx, template.principal_ref, capability, None)
            .await?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        Ok(fa_journal::disposal::prepare_invoice_with_lot_relief(
            &self.db,
            cx,
            &self.context,
            capability,
            request,
            template,
        )?)
    }

    /// Derive atomic sales-invoice COGS relief for the holder's own open draft
    /// without requiring whole-book read authority (`fa-txgy.5`).
    pub async fn prepare_invoice_with_lot_relief_in_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        request: &LotDisposalPostRequest,
        template: EntryPayload,
    ) -> Outcome<PreparedLotDisposal> {
        self.prepare_draft_invoice_relief(cx, capability, name, request, None, template)
            .await
    }

    /// Derive SpecificId sales-invoice COGS relief from explicit `(vid, ordinal)`
    /// acquisition targets inside the holder's own open draft (`fa-txgy.5`).
    pub async fn prepare_invoice_with_lot_relief_targets_in_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        request: &LotDisposalPostRequest,
        targets: &[(VId, u16)],
        template: EntryPayload,
    ) -> Outcome<PreparedLotDisposal> {
        self.prepare_draft_invoice_relief(cx, capability, name, request, Some(targets), template)
            .await
    }

    async fn prepare_draft_invoice_relief(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        request: &LotDisposalPostRequest,
        targets: Option<&[(VId, u16)]>,
        template: EntryPayload,
    ) -> Outcome<PreparedLotDisposal> {
        let admission = match self.query(cx, |db, book| {
            let admission = match fa_journal::draft::admit_sources(db, book, capability, name)? {
                Ok(admission) => admission,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if let Err(refusal) = fa_journal::disposal::admit_draft_invoice_relief_request(
                db, book, &admission, request, &template,
            )? {
                return Ok(Err(refusal));
            }
            Ok(Ok(admission))
        })? {
            Ok(admission) => admission,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        if let Some(targets) = targets {
            return Ok(
                fa_journal::disposal::prepare_invoice_with_lot_relief_targets_in_draft(
                    &self.db,
                    cx,
                    &self.context,
                    &admission,
                    request,
                    targets,
                    template,
                )?,
            );
        }
        Ok(
            fa_journal::disposal::prepare_invoice_with_lot_relief_in_draft(
                &self.db,
                cx,
                &self.context,
                &admission,
                request,
                template,
            )?,
        )
    }
}
