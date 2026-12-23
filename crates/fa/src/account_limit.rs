//! Changing an account's balance limit under dual control, with history
//! (plan §5.5, `fa-r8zg.26`). The kernel judges every change; preparing one
//! here shows the reviewer the balance and holds it was judged against.

use asupersync::fs::Vfs;
use fa_journal::limit::{
    AccountLimitChangeRequest, AccountLimitChangeSpec, AccountLimitEvent, BalanceLimit,
    LimitChangePreview, LimitChangeRecorded, SCHEMA_CHANGE_ACCOUNT_LIMIT, account_limit_at,
    account_limit_history_at, limit_change_proposal, preview_account_limit_change,
    record_account_limit_change,
};
use fa_journal::{KernelError, Refusal, exit, refusal::code};
use fa_model::{ApprovalRef, ControlPayload, EntryPayload};
use fa_policy::{Capability, Op};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::{AsyncBook, Outcome};

/// The limit in force on one account at a recorded prefix, and the journaled
/// changes that led to it, oldest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountLimitHistory {
    pub known_at: CommitSeq,
    pub limit: Option<BalanceLimit>,
    pub changes: Vec<AccountLimitEvent>,
}

fn structure(message: &str) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        message,
        "plan §5.5 (AccountLimitChange; fa-r8zg.26)",
        "prepare the change again with `fa chart limit set <code> --review-out <file>` and have that review approved",
    )
}

/// The change a reviewed proposal states, or why it states none.
pub fn reviewed_limit_change(proposal: &EntryPayload) -> Result<AccountLimitChangeSpec, Refusal> {
    match &proposal.control {
        Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_ACCOUNT_LIMIT,
            canonical_bytes,
        }) => AccountLimitChangeSpec::decode(canonical_bytes)
            .map_err(|error| structure(&format!("the reviewed limit change: {error}"))),
        _ => Err(structure("the review is not an account limit change")),
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Prepare a limit change for review: the exact proposal approvers sign,
    /// and what the kernel saw when it judged it. Nothing is written, and a
    /// change the book would refuse is refused here.
    pub async fn review_account_limit_change(
        &mut self,
        cx: &PurposeContexts,
        request: AccountLimitChangeRequest<'_>,
    ) -> Outcome<(EntryPayload, LimitChangePreview)> {
        if let Err(refusal) = self
            .prepare_source_history(
                cx,
                request.principal,
                &request.capability,
                Op::SchemaChange,
                &[],
            )
            .await?
        {
            return Ok(Err(refusal));
        }
        let proposal = limit_change_proposal(
            &self.context,
            &request.spec,
            request.principal,
            request.key,
            request.evidence.clone(),
            request.description.clone(),
        )?;
        Ok(
            preview_account_limit_change(&mut self.db, cx, &self.context, request)?
                .map(|preview| (proposal, preview)),
        )
    }

    /// Record the exact proposal its approvers reviewed. The caller supplies
    /// current authority and the approvals; the saved review supplies neither.
    pub async fn change_account_limit(
        &mut self,
        cx: &PurposeContexts,
        proposal: EntryPayload,
        approvals: Vec<ApprovalRef>,
        capability: &Capability,
    ) -> Outcome<LimitChangeRecorded> {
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
        let spec = match reviewed_limit_change(&proposal) {
            Ok(spec) => spec,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // The kernel builds the proposal from its parts. Anything else the
        // review carried would be approved but never recorded.
        let rebuilt = limit_change_proposal(
            &self.context,
            &spec,
            proposal.principal_ref,
            &proposal.idempotency_key,
            proposal.evidence.clone(),
            proposal.description.clone(),
        )?;
        if rebuilt != proposal {
            return Ok(Err(structure(
                "the review carries more than an account limit change",
            )));
        }
        Ok(record_account_limit_change(
            &mut self.db,
            cx,
            &self.context,
            AccountLimitChangeRequest {
                spec,
                principal: proposal.principal_ref,
                key: &proposal.idempotency_key,
                description: proposal.description.clone(),
                evidence: proposal.evidence.clone(),
                approvals,
                capability: capability.clone(),
            },
        )
        .await?)
    }

    /// The limit in force on `account` at a recorded prefix and its history,
    /// under current whole-book read authority.
    pub async fn account_limit_history(
        &mut self,
        cx: &PurposeContexts,
        account: VId,
        known_at: Option<CommitSeq>,
        capability: &Capability,
    ) -> Outcome<AccountLimitHistory> {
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
                return Ok(Err(Refusal::new(
                    code::STRUCTURE,
                    exit::USAGE,
                    format!("sequence {} is beyond the book head {}", at.0, head.0),
                    "plan §7.5 (recorded/effective report coordinates)",
                    "select HEAD or an existing recorded sequence",
                )));
            }
            Ok(Ok(AccountLimitHistory {
                known_at: at,
                limit: account_limit_at(db, book, account, at)?,
                changes: account_limit_history_at(db, book, account, at)?,
            }))
        })
    }
}
