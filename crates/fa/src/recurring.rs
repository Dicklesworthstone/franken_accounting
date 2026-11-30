//! Governed fixed-entry recurrence over committed TimeEvidence ticks.

use std::num::NonZeroUsize;

use asupersync::fs::Vfs;
use fa_model::ApprovalRef;
use fa_policy::Capability;
use fgdb::Database;
use fgdb_types::CommitSeq;
use fgdb_types::context::PurposeContexts;

use crate::book::Entropy;
use crate::{AsyncBook, BookKeys, Outcome};

pub use fa_journal::recurring::{
    RecurringBatch, RecurringBlocked, RecurringCloseInputs, RecurringCloseOccurrence,
    RecurringCloseRehearsal, RecurringHistory, RecurringPlan, RecurringReadWork, RecurringRecorded,
    RecurringSpec, RecurringView,
};
pub use fa_time::business::{
    AdjustedOccurrence, BusinessCalendar, BusinessDayConvention, BusinessDayError,
};

/// Build an ISO Monday–Friday business calendar with explicit holiday dates.
pub fn weekday_business_calendar(
    holidays: Vec<fa_time::DateDay>,
) -> Result<BusinessCalendar, BusinessDayError> {
    use fa_time::Weekday::{Friday, Monday, Thursday, Tuesday, Wednesday};
    BusinessCalendar::new(&[Monday, Tuesday, Wednesday, Thursday, Friday], holidays)
}

/// Apply `convention` over `calendar` to `view.next_date`, preserving both the
/// contractual unadjusted occurrence date and its adjusted business day.
pub fn adjust_next_occurrence(
    view: &RecurringView,
    calendar: &BusinessCalendar,
    convention: BusinessDayConvention,
) -> Result<Option<AdjustedOccurrence>, BusinessDayError> {
    view.next_date
        .map(|date| {
            Ok(AdjustedOccurrence {
                index: view.next_index,
                unadjusted: date,
                adjusted: calendar.adjust(date, convention)?,
                convention,
            })
        })
        .transpose()
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Bind a fixed template, explicit monthly cadence and current execution
    /// capability for independent approval. This is an approval proposal; each
    /// due occurrence must still satisfy the ordinary current posting laws.
    pub fn plan_recurring(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        spec: RecurringSpec,
    ) -> Outcome<RecurringPlan> {
        Ok(fa_journal::recurring::plan_recurring(
            &self.db,
            cx,
            &self.context,
            capability,
            spec,
        )?)
    }

    /// Journal an approved recurrence once. Approval publications do not alter
    /// its sealed template or its independently reviewed proposal digest.
    pub async fn create_recurring(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        plan: RecurringPlan,
        approvals: Vec<ApprovalRef>,
    ) -> Outcome<RecurringRecorded> {
        Ok(fa_journal::recurring::create_recurring(
            &mut self.db,
            cx,
            &self.context,
            capability,
            plan,
            approvals,
        )
        .await?)
    }

    /// Inspect schedules at the current journal prefix under whole-book read
    /// authority. Their mutable execution state is verified against history.
    pub fn recurring_schedules(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
    ) -> Outcome<Vec<RecurringView>> {
        self.query(cx, |db, book| {
            Ok(fa_journal::recurring::recurring_schedules(
                db, cx, book, capability,
            )?)
        })
    }

    /// Inspect schedules and their verified progress at one retained journal
    /// prefix. The audit checks original publications even for a HEAD request.
    pub async fn recurring_schedules_at(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(CommitSeq, Vec<RecurringView>)> {
        if let Err(refusal) = self
            .prepare_report_history(cx, capability.holder(), capability, known_at)
            .await?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::recurring::recurring_schedules_at(
                db, cx, book, capability, known_at,
            )?)
        })
    }

    /// Discover the exact unminted recurrence inputs through the final civil
    /// day of an installed period at `known_at`, including overdue occurrences.
    /// The result carries their native identities for rehearsal and review.
    pub async fn discover_recurring_close_inputs(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        period: &str,
        known_at: CommitSeq,
        limit: NonZeroUsize,
    ) -> Outcome<RecurringCloseInputs> {
        if let Err(refusal) = self
            .prepare_report_history(cx, capability.holder(), capability, Some(known_at))
            .await?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::recurring::discover_recurring_close_inputs(
                db, cx, book, capability, period, known_at, limit,
            )?)
        })
    }

    /// Run the native posting laws for the period's unminted recurring
    /// occurrences in a fresh memory book. The returned references are
    /// hypothetical effects at the captured source prefix.
    pub async fn rehearse_recurring_close(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        period: &str,
        known_at: CommitSeq,
    ) -> Outcome<RecurringCloseRehearsal> {
        let commit = cx.commit();
        commit.checkpoint().map_err(crate::BookError::Context)?;
        let keys = BookKeys::generate(&Entropy::production())?;
        let target = Database::open_memory(&commit, keys.inner).await?;
        Ok(fa_journal::recurring::rehearse_recurring_close_into(
            &mut self.db,
            target,
            cx,
            &self.context,
            capability,
            period,
            known_at,
        )
        .await?
        .map(|(_, rehearsal)| rehearsal))
    }

    /// Cancel future occurrences by an immutable ScheduleCancelled control.
    /// The creator or an authorized approver may stop the schedule; committed
    /// occurrences remain part of the ledger and require ordinary corrections.
    pub async fn cancel_recurring(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        reason: &str,
    ) -> Outcome<RecurringRecorded> {
        let description = self.seal_text(cx, reason)?;
        Ok(fa_journal::recurring::cancel_recurring(
            &mut self.db,
            cx,
            &self.context,
            capability,
            name,
            description,
        )
        .await?)
    }
}
