//! Allocate an exact, journal-derived period balance (plan §5.3 / §6.3).
//!
//! The selector is one leaf, native unit, period and EXACT dimension set.
//! Only visible posted contributions count, never reservations or a stored
//! register cache. Positive debit balances produce a credit at the source;
//! credit balances produce a debit. This is not an available-cash calculation,
//! an FX conversion, or an assertion that the destination posting period is
//! the source period. The proposal's effective date remains explicit.
//!
//! Preparation writes nothing and does not import or attest a driver. Import
//! the ordinary AllocationPosting basis with its actual provenance, then seal
//! and review the proposal once. Retain the request, source digest and review
//! digest independently. Before planning, re-read the current source: even a
//! same-net replacement of its contributing entries requires a new review.
//! Unrelated publications and approvals may advance HEAD. After attempting
//! publication, commit the original native PostPlan again, or repeat the request
//! under its key: preparation then observes the balance as it was before that
//! entry emptied it, and `AsyncBook::recorded_post` answers with the entry.

use asupersync::fs::Vfs;
use fa_journal::allocation::{BalanceSourceSelector, observe_balance_source};
use fa_journal::{AllocationPosting, AllocationTargetCell, Refusal, exit};
use fa_model::limits::MAX_DIMENSIONS_PER_LEG;
use fa_model::{ApprovalRef, EntryOrigin, EntryPayload, Id128, LegPayload, Oid, domain_digest};
use fa_money::allocation::{AllocationMethod, AllocationRequest, AllocationTarget};
use fa_money::{Amount, Side, UnitId};
use fa_policy::{Capability, Op};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::{AllocationReview, AllocationReviewError, AsyncBook, BookError, Outcome, PostPlan};

/// Bound candidate posted source/unit contributions, before dimension filtering.
/// An oversized source refuses, never truncates its total. The bound applies
/// to candidate legs, while the journal scan still reads the full prefix.
pub use fa_journal::allocation::MAX_BALANCE_ALLOCATION_CONTRIBUTIONS;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalanceAllocationRequest {
    pub source: VId,
    pub period: String,
    pub unit: UnitId,
    /// Exact equality, not a subset filter. Empty means undimensioned only.
    pub dimensions: Vec<(u32, VId)>,
    pub method: AllocationMethod,
    pub targets: Vec<AllocationTarget>,
    /// Empty retains v1 shared dimensions; otherwise one exact cell per target.
    pub target_cells: Vec<AllocationTargetCell>,
}

impl BalanceAllocationRequest {
    fn posting(&self, total: i128, source_side: Side) -> AllocationPosting {
        AllocationPosting {
            source: self.source,
            source_side,
            dimensions: self.dimensions.clone(),
            target_cells: self.target_cells.clone(),
            request: AllocationRequest {
                total: Amount::new(self.unit, total),
                method: self.method.clone(),
                targets: self.targets.clone(),
            },
        }
    }

    fn validate(&self) -> Result<(), Refusal> {
        if self.period.is_empty() || self.period.len() > 256 {
            return Err(structure("source period must contain 1 through 256 bytes"));
        }
        if self.targets.len() > fa_journal::allocation::MAX_POSTING_TARGETS
            || self.dimensions.len() > MAX_DIMENSIONS_PER_LEG
        {
            return Err(structure(
                "source instruction exceeds target or dimension bounds",
            ));
        }
        // Reuse the registered instruction's shape checks, including target
        // identities, source exclusion, law, dimensions and transport bounds.
        // The placeholder is never executed, reviewed, imported or posted.
        self.posting(1, Side::Credit).basis_bytes()?;
        Ok(())
    }
}

/// Current source observations and the resulting explicit instruction. This
/// is a preparation, not a certificate, approval or posting permit.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedBalanceAllocation {
    request: BalanceAllocationRequest,
    known_at: CommitSeq,
    source_digest: [u8; 32],
    debits: i128,
    credits: i128,
    contributions: usize,
    posting: AllocationPosting,
}

impl core::fmt::Debug for PreparedBalanceAllocation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedBalanceAllocation")
            .field("known_at", &self.known_at)
            .field("contributions", &self.contributions)
            .finish_non_exhaustive()
    }
}

impl PreparedBalanceAllocation {
    pub fn request(&self) -> &BalanceAllocationRequest {
        &self.request
    }
    pub fn known_at(&self) -> CommitSeq {
        self.known_at
    }
    pub fn source_digest(&self) -> [u8; 32] {
        self.source_digest
    }
    pub fn debits(&self) -> i128 {
        self.debits
    }
    pub fn credits(&self) -> i128 {
        self.credits
    }
    pub fn contributions(&self) -> usize {
        self.contributions
    }
    pub fn posting(&self) -> &AllocationPosting {
        &self.posting
    }

    /// The template must cite the exact driver, imported separately with its
    /// real grade/uploader. No source attestation or approval is manufactured.
    ///
    /// The instruction states an amount, not where it came from: two periods
    /// can hold the same balance. The proposal's intent id therefore commits
    /// to the observed source, so an approval of one source, or the key of an
    /// entry that allocated it, never stands for another.
    pub fn review(
        &self,
        mut template: EntryPayload,
    ) -> Result<AllocationReview, AllocationReviewError> {
        if let EntryOrigin::Intent { intent_oid, .. } = &mut template.origin {
            *intent_oid = Oid(domain_digest(
                b"fa:balance-allocation-intent:v1",
                &[&intent_oid.0, &self.source_digest],
            ));
        }
        AllocationReview::new(self.posting.clone(), template)
    }
}

fn structure(message: impl core::fmt::Display) -> Refusal {
    Refusal::new(
        fa_journal::refusal::code::STRUCTURE,
        exit::USAGE,
        format!("balance allocation: {message}"),
        "plan §5.3 / §6.3 (explicit native-unit journal-derived allocation)",
        "select a nonzero posted leaf balance in one unit, period and exact dimension set",
    )
}

fn changed() -> Refusal {
    Refusal::new(
        fa_journal::refusal::code::PLAN_INVALIDATED,
        exit::CONFLICT,
        "the allocation source or reviewed instruction has changed",
        "plan §5.3 / §6.3 / §10.4 (exact source observations and reviewed proposal)",
        "if it may be posted already, repeat the same posting command: a posted allocation answers with its entry; otherwise prepare and review the allocation again",
    )
}

fn admit(
    capability: &Capability,
    book: &fa_journal::BookContext,
    principal: VId,
    op: Op,
    legs: &[(UnitId, i128)],
) -> Result<(), Refusal> {
    fa_policy::admit_read(capability, capability.holder(), book.book_id)
        .map_err(|denial| fa_journal::policy::refusal(&denial))?;
    fa_policy::admit_for_post(
        capability,
        &fa_policy::Intent {
            principal,
            trunk: true,
            op,
            book: book.book_id,
            legs,
        },
    )
    .map_err(|denial| fa_journal::policy::refusal_in(book, &denial))
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Derive the instruction from the current immutable journal. Read/Post,
    /// holder, profile and book scope are checked before observation; current
    /// expiry/revocation precede the fold. All computed leg ceilings are then
    /// checked, including signed residuals, not merely the net source amount.
    /// No evidence import, approval, sealing, planning or journal write occurs.
    /// `idempotency_key` is the one the allocation will be posted under: if it
    /// is recorded already, the balance is the one that entry allocated.
    pub async fn prepare_balance_allocation(
        &mut self,
        cx: &PurposeContexts,
        request: &BalanceAllocationRequest,
        idempotency_key: &[u8],
        capability: &Capability,
    ) -> Outcome<PreparedBalanceAllocation> {
        if let Err(refusal) = admit(
            capability,
            self.context(),
            capability.holder(),
            Op::Post,
            &[],
        ) {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self
            .prepare_source_history(cx, capability.holder(), capability, Op::Post, &[])
            .await?
        {
            return Ok(Err(refusal));
        }
        let basis =
            match self.derivation_basis(cx, capability.holder(), idempotency_key, capability)? {
                Ok(basis) => basis,
                Err(refusal) => return Ok(Err(refusal)),
            };
        if let Err(refusal) = request.validate() {
            return Ok(Err(refusal));
        }
        let prepared = match self.observe_balance_allocation(cx, request, capability, basis.at)? {
            Ok(Some(prepared)) => prepared,
            Ok(None) => {
                // In a book of several companies every posting names one. A
                // source without a company is empty for that reason only.
                let mut source =
                    LegPayload::simple(Side::Credit, request.source, Amount::new(request.unit, 1));
                source.dimension_set.clone_from(&request.dimensions);
                let spec = self.spec_at(cx, basis.at)?;
                let refusal = fa_journal::entity::document_entity(&spec, &[source], None)
                    .err()
                    .unwrap_or_else(|| structure("selected posted source balance is zero"));
                return Ok(Err(basis.refused(refusal)));
            }
            Err(refusal) => return Ok(Err(basis.refused(refusal))),
        };
        let outcome = match prepared.posting.request.execute() {
            Ok(outcome) => outcome,
            Err(error) => return Ok(Err(structure(error))),
        };
        let mut legs = vec![(request.unit, prepared.posting.request.total.mantissa)];
        for share in outcome.shares() {
            if share.mantissa != 0 {
                let Some(magnitude) = share.mantissa.checked_abs() else {
                    return Ok(Err(structure("computed leg magnitude exceeds i128")));
                };
                legs.push((share.unit, magnitude));
            }
        }
        if let Err(refusal) = admit(
            capability,
            self.context(),
            capability.holder(),
            Op::Post,
            &legs,
        ) {
            return Ok(Err(refusal));
        }
        Ok(Ok(prepared))
    }

    /// Revalidate a source-bound review and rehearse through the real kernel.
    /// Source digest commits to book, selector and every selected full entry
    /// digest/ordinal/visibility witness, not just its net amount. It deliberately
    /// excludes HEAD, allowing unrelated commits without changing the source.
    /// This digest is a recipient-retained expectation, NOT a signed proof.
    ///
    /// History hydration precedes source validation under the exclusive mutable
    /// handle, keeping validation and planning on the same writer's prefix. The native plan
    /// supplies the ordinary unchanged-prefix check at eventual publication.
    #[allow(clippy::too_many_arguments)]
    pub async fn plan_balance_allocation_review(
        &mut self,
        cx: &PurposeContexts,
        request: &BalanceAllocationRequest,
        expected_source_digest: [u8; 32],
        review: &AllocationReview,
        expected_review_digest: [u8; 32],
        approvals: Vec<ApprovalRef>,
        capability: &Capability,
    ) -> Outcome<PostPlan> {
        self.plan_balance_allocation_review_mode(
            cx,
            request,
            expected_source_digest,
            review,
            expected_review_digest,
            approvals,
            capability,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn plan_balance_allocation_review_mode(
        &mut self,
        cx: &PurposeContexts,
        request: &BalanceAllocationRequest,
        expected_source_digest: [u8; 32],
        review: &AllocationReview,
        expected_review_digest: [u8; 32],
        approvals: Vec<ApprovalRef>,
        capability: &Capability,
        stage_driver: bool,
    ) -> Outcome<PostPlan> {
        let explicit: Vec<_> = review
            .proposal()
            .legs
            .iter()
            .map(|leg| (leg.amount.unit, leg.amount.mantissa))
            .collect();
        if let Err(refusal) = admit(
            capability,
            self.context(),
            review.proposal().principal_ref,
            Op::Post,
            &explicit,
        ) {
            return Ok(Err(refusal));
        }
        if review.proposal().book_id != self.context().book_id
            || review.proposal().branch_id != Id128::TRUNK
            || review.verify_for(&expected_review_digest).is_err()
        {
            return Ok(Err(changed()));
        }
        if let Err(refusal) = self
            .prepare_source_history(
                cx,
                review.proposal().principal_ref,
                capability,
                Op::Post,
                &explicit,
            )
            .await?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) =
            self.revalidate_source(cx, request, expected_source_digest, review, capability)?
        {
            return Ok(Err(refusal));
        }
        self.plan_allocation_review_mode(
            cx,
            review,
            expected_review_digest,
            approvals,
            capability,
            stage_driver,
        )
        .await
    }

    // The reviewed instruction still follows from the current source.
    fn revalidate_source(
        &self,
        cx: &PurposeContexts,
        request: &BalanceAllocationRequest,
        expected_source_digest: [u8; 32],
        review: &AllocationReview,
        capability: &Capability,
    ) -> Outcome<()> {
        if let Err(refusal) = request.validate() {
            return Ok(Err(refusal));
        }
        let head = self.head(cx)?;
        Ok(
            match self.observe_balance_allocation(cx, request, capability, head)? {
                Ok(Some(prepared))
                    if prepared.source_digest == expected_source_digest
                        && prepared.posting == *review.posting() =>
                {
                    Ok(())
                }
                Ok(_) => Err(changed()),
                Err(refusal) => Err(refusal),
            },
        )
    }

    // Read-only shared observation as of `at`: `None` when nothing is left in
    // the source. Callers validate the request and separately admit their
    // actual operation (Post or Approve); none is added to this capability.
    fn observe_balance_allocation(
        &self,
        cx: &PurposeContexts,
        request: &BalanceAllocationRequest,
        capability: &Capability,
        at: CommitSeq,
    ) -> Outcome<Option<PreparedBalanceAllocation>> {
        let book = self.context();
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        query.with_restriction(|| -> Outcome<Option<PreparedBalanceAllocation>> {
            let observed = match observe_balance_source(
                &self.db,
                &query,
                book,
                capability,
                at,
                BalanceSourceSelector {
                    account: request.source,
                    period: &request.period,
                    unit: request.unit,
                    dimensions: &request.dimensions,
                },
            )? {
                Ok(observed) => observed,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let net = observed.net()?;
            if net == 0 {
                return Ok(Ok(None));
            }
            let total = net
                .checked_abs()
                .ok_or(fa_registers::RegisterError::Overflow)?;
            let source_side = if net > 0 { Side::Credit } else { Side::Debit };
            let posting = request.posting(total, source_side);
            if let Err(refusal) = posting.basis_bytes() {
                return Ok(Err(refusal));
            }
            query.checkpoint().map_err(BookError::Context)?;
            Ok(Ok(Some(PreparedBalanceAllocation {
                request: request.clone(),
                known_at: at,
                source_digest: observed.digest,
                debits: observed.debits,
                credits: observed.credits,
                contributions: observed.contributions,
                posting,
            })))
        })
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Approve the exact instruction only while its independently retained
    /// source expectation still holds. Unlike approving a supplied allocation
    /// alone, source inspection requires Read as well as Approve. Post is
    /// neither required nor manufactured. The preparer cannot self-approve.
    ///
    /// Reuse the same authoritative source selection as planning, including
    /// migration visibility and exact dimensions. Then record the ordinary
    /// proposal-bound approval under current native policy. The approval does
    /// not certify the source digest to third parties, attest driver truth,
    /// import evidence, or grant period/limit permissions. Planning revalidates
    /// the source again after approvals and retains all economic admission.
    ///
    /// An exact approval retry is idempotent while the source is unchanged.
    /// After payment publication, retry the original PostPlan instead.
    #[allow(clippy::too_many_arguments)]
    pub async fn approve_balance_allocation_review(
        &mut self,
        cx: &PurposeContexts,
        request: &BalanceAllocationRequest,
        expected_source_digest: [u8; 32],
        review: &AllocationReview,
        expected_review_digest: [u8; 32],
        capability: &Capability,
    ) -> Outcome<fa_journal::Approved> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let explicit: Vec<_> = review
            .proposal()
            .legs
            .iter()
            .map(|leg| (leg.amount.unit, leg.amount.mantissa))
            .collect();
        if let Err(refusal) = admit(
            capability,
            self.context(),
            capability.holder(),
            Op::Approve,
            &explicit,
        ) {
            return Ok(Err(refusal));
        }
        if capability.holder() == review.proposal().principal_ref {
            return Ok(Err(Refusal::new(
                fa_journal::refusal::code::APPROVALS,
                exit::SAFETY,
                "the balance allocation preparer cannot approve their own proposal",
                "plan §14.3 (separation of preparer and approver)",
                "have a distinct principal inspect the source and review using their own read and approve authority",
            )));
        }
        if review.proposal().book_id != self.context().book_id
            || review.proposal().branch_id != Id128::TRUNK
            || review.verify_for(&expected_review_digest).is_err()
        {
            return Ok(Err(changed()));
        }
        if let Err(refusal) = self
            .prepare_source_history(cx, capability.holder(), capability, Op::Approve, &explicit)
            .await?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) =
            self.revalidate_source(cx, request, expected_source_digest, review, capability)?
        {
            return Ok(Err(refusal));
        }
        // The exclusive book handle is retained through native publication.
        // Native approval checks expiry/revocation and policy again; the exact
        // same capability is supplied, with no synthesized Read or Post grant.
        self.approve_allocation_review(cx, review, expected_review_digest, capability)
            .await
    }
}
