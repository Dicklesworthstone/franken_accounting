//! The approvals recorded with postings and book controls, judged again from
//! the journal alone (plan §14.3, FA-INV-10; bead fa-dgmi).
//!
//! The commit that records an entry decides whether it has the approvals it
//! needs, and nothing that only reads the book depends on them afterwards. A
//! record written past the kernel would stay unnoticed. This check decides
//! again for every entry of a prefix, with the functions the commit uses: the
//! admissibility cell of the period as it stood, the rule `sod_policy.toml`
//! names, and the approvals as they were just before the entry was recorded.
//! Cells and rules are those built into this program. An entry that an earlier
//! version recorded under a laxer one is therefore reported.
//!
//! The state a period had is taken from its birth and its recorded
//! transitions, never from the mutable state on its row. The transitions
//! themselves are judged with the period projections
//! ([`crate::period::verify_periods_and_approvals`]).

use std::collections::BTreeMap;
use std::collections::btree_map::Entry as Slot;

use asupersync::fs::Vfs;
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ControlKind, ControlPayload, Disposition, Entry, EntryClass, EntryOrigin, EntryPayload,
    LotPolicy, ScheduleTrigger,
};
use fa_policy::{Capability, Op, SignatureVerifier};
use fa_registry::{Admissibility, ControlScope, Decision, DispositionFamily};
use fa_time::{PeriodDef, PeriodState};
use fgdb::{Database, VertexRow};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::case::CaseState;
use crate::entry_history::EntryHistoryVerification;
use crate::genesis::{BookContext, BookSpec};
use crate::policy::{self, ApprovalsJudged, RecordedApprovals};
use crate::refusal::{KernelError, Outcome};

/// What the approvals recorded with a book's postings and book controls show
/// at one prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryApprovalsVerification {
    pub known_at: CommitSeq,
    /// Postings and book controls read. Period transitions are not counted.
    pub entries_checked: usize,
    pub approvals: ApprovalsJudged,
    /// Entries whose recorded approvals do not authorize them, and entries
    /// whose need cannot be decided.
    pub drift: Vec<String>,
}

impl EntryApprovalsVerification {
    #[must_use]
    pub fn is_green(&self) -> bool {
        self.drift.is_empty()
    }
}

/// [`EntryApprovalsVerification`] of a prefix whose complete Entry history was
/// verified first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryApprovalsHistoryVerification {
    pub history: EntryHistoryVerification,
    pub entries: EntryApprovalsVerification,
}

impl EntryApprovalsHistoryVerification {
    #[must_use]
    pub fn is_green(&self) -> bool {
        self.entries.is_green()
    }
}

/// Load native history, verify Entry integrity and judge the approvals of
/// every posting and book control at the same prefix, without publishing a
/// commit. `signatures` computes the approvals' signatures. Admission is that
/// of [`crate::verify_periods_with_history`].
pub async fn verify_entry_approvals_with_history<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    principal: VId,
    capability: &Capability,
    known_at: Option<CommitSeq>,
    signatures: &dyn SignatureVerifier,
) -> Outcome<EntryApprovalsHistoryVerification> {
    let what = "verifying recorded approvals";
    let prefix = match crate::period_history::admit_prefix(
        db, ctx, book, principal, capability, known_at, what,
    )
    .await?
    {
        Ok(prefix) => prefix,
        Err(refusal) => return Ok(Err(refusal)),
    };
    ctx.query().with_restriction(|| {
        let history = crate::period_history::verify_prefix(db, ctx, book, &prefix)?;
        let entries = verify_entry_approvals(db, book, Some(prefix.basis), signatures)?;
        Ok(Ok(EntryApprovalsHistoryVerification { history, entries }))
    })
}

/// Judge the approvals of every posting and book control recorded up to
/// `known_at`. Rows are taken as stored: that they are the ones the commits
/// wrote is what [`crate::verify_entry_history`] decides.
pub fn verify_entry_approvals<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    known_at: Option<CommitSeq>,
    signatures: &dyn SignatureVerifier,
) -> Result<EntryApprovalsVerification, KernelError> {
    let known_at = known_at.unwrap_or(db.frontier()?);
    let rows: Vec<VertexRow> = crate::op_witness::vertices_at(db, known_at)?
        .into_iter()
        .filter(|row| row.labels.contains(&label::ENTRY))
        .map(|row| row.seen_at(known_at))
        .collect();
    let root = db
        .vertex_at(crate::rows::book_root(), known_at)?
        .ok_or_else(|| {
            KernelError::Corrupt(format!(
                "approvals need a book: no genesis row at sequence {}",
                known_at.0
            ))
        })?;
    let payload = crate::rows::bytes(&root, property::FA_PAYLOAD, "book._fa_payload")?;
    let mut drift = Vec::new();
    let mut judge = Judge {
        db,
        book,
        known_at,
        signatures,
        spec: BookSpec::decode(&payload)?,
        matrix: Admissibility::shared_embedded()
            .map_err(|e| KernelError::Corrupt(e.to_string()))?,
        years: BTreeMap::new(),
        transitions: transitions(db, book, &rows, known_at, &mut drift)?,
        in_case: None,
    };
    let mut entries_checked = 0;
    let mut approvals = ApprovalsJudged::default();
    for row in &rows {
        let entry = match finding(crate::entry_storage::decode_at(db, row, known_at))? {
            Ok(entry) => entry,
            Err(why) => {
                drift.push(format!("entry {:032x} cannot be read: {why}", row.vid.0));
                continue;
            }
        };
        let scope = entry.proposal.class.control_scope();
        if scope == Some(ControlScope::Period) {
            continue;
        }
        entries_checked += 1;
        let judged = if scope.is_some() {
            judge.control(row, &entry)
        } else {
            judge.posting(row, &entry)
        };
        match finding(judged)?.flatten() {
            Ok(judged) => approvals.add(judged),
            Err(why) => {
                approvals.checked += entry.approvals.len();
                drift.push(format!(
                    "{} entry {:032x}, recorded at {}, is not authorized by the approvals recorded with it: {why}",
                    entry.proposal.class.name().unwrap_or("unregistered"),
                    row.vid.0,
                    row.created_at.0
                ));
            }
        }
    }
    Ok(EntryApprovalsVerification {
        known_at,
        entries_checked,
        approvals,
        drift,
    })
}

/// Content that cannot be judged is a finding about its entry. An error of
/// the storage underneath is not, and ends the check.
fn finding<T>(read: Result<T, KernelError>) -> Result<Result<T, String>, KernelError> {
    match read {
        Ok(value) => Ok(Ok(value)),
        Err(KernelError::Corrupt(what)) => Ok(Err(what)),
        Err(error @ (KernelError::Model(_) | KernelError::Date(_))) => Ok(Err(error.to_string())),
        Err(error) => Err(error),
    }
}

/// When each period took which state, by period code, in recorded order.
type Transitions = BTreeMap<String, Vec<(CommitSeq, PeriodState)>>;

fn transitions<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    rows: &[VertexRow],
    known_at: CommitSeq,
    drift: &mut Vec<String>,
) -> Result<Transitions, KernelError> {
    let mut taken = Transitions::new();
    for row in rows {
        if !crate::entry_storage::has_class_mirror(row, EntryClass::PERIOD_CONTROL) {
            continue;
        }
        let Ok(entry) = finding(crate::entry_storage::decode_at(db, row, known_at))? else {
            // Reported when every entry is read.
            continue;
        };
        let Some(ControlPayload::PeriodTransition { period_ref, to, .. }) = &entry.proposal.control
        else {
            continue;
        };
        if period_ref.calendar != book.calendar.id {
            continue;
        }
        let Some(state) = PeriodState::from_tag(*to) else {
            drift.push(format!(
                "period transition entry {:032x} takes `{}` to an unknown state, so what `{}` admitted after it is not decided",
                row.vid.0, period_ref.code, period_ref.code
            ));
            continue;
        };
        taken
            .entry(period_ref.code.clone())
            .or_default()
            .push((row.created_at, state));
    }
    for steps in taken.values_mut() {
        steps.sort_by_key(|(recorded_at, _)| *recorded_at);
    }
    Ok(taken)
}

/// Whether one entry stands on enough approvals. The inner `Err` is why not.
type Verdict = Result<Result<ApprovalsJudged, String>, KernelError>;

struct Judge<'a, V: Vfs + Clone> {
    db: &'a Database<V>,
    book: &'a BookContext,
    known_at: CommitSeq,
    signatures: &'a dyn SignatureVerifier,
    spec: BookSpec,
    matrix: &'static Admissibility,
    /// The periods of each fiscal year with the states they were born in.
    years: BTreeMap<i32, (Vec<PeriodDef>, Vec<PeriodState>)>,
    transitions: Transitions,
    /// What each entry is `IN_CASE` of, read once an entry needs it.
    in_case: Option<BTreeMap<VId, Vec<VId>>>,
}

impl<V: Vfs + Clone> Judge<'_, V> {
    fn posting(&mut self, row: &VertexRow, entry: &Entry) -> Verdict {
        let proposal = &entry.proposal;
        let class = class_name(proposal)?;
        let (period, state) = self.period_of(row.created_at, proposal)?;
        let disposition = proposal
            .pending
            .as_ref()
            .filter(|_| proposal.class == EntryClass::RESOLUTION)
            .and_then(|pending| pending.disposition.as_ref());
        let family = match disposition {
            Some(Disposition::Voids) => DispositionFamily::Voids,
            Some(Disposition::Expires { .. }) => DispositionFamily::Expires,
            Some(Disposition::Posts { .. }) | None => DispositionFamily::Standard,
        };
        let pre_opening = self
            .matrix
            .pre_opening()
            .is_some_and(|rule| rule.governs(period.kind, period.end, self.spec.opening_date));
        let cell = crate::post::decide_admissibility_cell(
            self.matrix,
            class,
            state,
            family,
            period.kind,
            pre_opening,
        );
        let matrix_approvals = match cell {
            Some(Decision::Admit) => 0,
            Some(Decision::With { approvals, .. }) => approvals,
            Some(Decision::Refuse) | None => {
                return Ok(Err(format!(
                    "`{}` was {} then, and admits no {class} entry with any approvals",
                    period.code,
                    state.name()
                )));
            }
        };
        let gate = match crate::case::recorded_member(
            self.db,
            self.book,
            proposal,
            &period.code,
            state,
            row.created_at,
        )? {
            Ok(gate) => gate,
            Err(refusal) => return Ok(Err(refusal.message)),
        };
        if gate.is_some() && !entry.approvals.is_empty() {
            return Ok(Err(
                "a case's entry carries its case's approvals, never its own".into(),
            ));
        }
        // The book itself makes the entries of a sweep and scheduled reversals.
        let agent_approvals =
            if proposal.principal_ref == crate::rows::system_principal(self.book.book_id) {
                None
            } else {
                Some(u8::from(self.names_a_place(row.vid, proposal)?))
            };
        let posts = matches!(disposition, Some(Disposition::Posts { .. }));
        self.approvals(&RecordedApprovals {
            recorded_at: row.created_at,
            preparer: proposal.principal_ref,
            approvals: gate
                .as_ref()
                .map_or(entry.approvals.as_slice(), |gate| gate.approvals.as_slice()),
            approved_digest: gate
                .as_ref()
                .map_or(&entry.proposal_digest, |gate| &gate.digest),
            key: &fa_policy::sod::posting_key(class, state, posts),
            matrix_approvals,
            agent_approvals,
            case_preparers: gate.as_ref().map(|gate| &gate.preparers),
            posting: gate.is_none().then_some(proposal),
            lineage_rule: None,
        })
    }

    fn control(&self, row: &VertexRow, entry: &Entry) -> Verdict {
        let proposal = &entry.proposal;
        let transition = control_transition(self.db, self.book, row, proposal)?;
        let case = if proposal.class == EntryClass::CASE_CONTROL && transition == "Approve" {
            match crate::case::recorded_approval(self.db, self.book, entry, row.created_at)? {
                Ok(case) => Some(case),
                Err(refusal) => return Ok(Err(refusal.message)),
            }
        } else {
            None
        };
        let matrix_approvals = match &proposal.control {
            Some(ControlPayload::SchemaChange {
                kind: crate::limit::SCHEMA_CHANGE_ACCOUNT_LIMIT,
                ..
            }) => crate::limit::LIMIT_CHANGE_APPROVALS,
            _ => 0,
        };
        self.approvals(&RecordedApprovals {
            recorded_at: row.created_at,
            preparer: proposal.principal_ref,
            approvals: &entry.approvals,
            approved_digest: case
                .as_ref()
                .map_or(&entry.proposal_digest, |case| &case.gate.digest),
            key: &fa_policy::sod::control_key(class_name(proposal)?, None, transition),
            matrix_approvals,
            agent_approvals: Some(0),
            case_preparers: case.as_ref().map(|case| &case.gate.preparers),
            posting: None,
            lineage_rule: case.as_ref().and_then(|case| case.lineage_rule),
        })
    }

    fn approvals(&self, recorded: &RecordedApprovals<'_>) -> Verdict {
        Ok(policy::judge_recorded_approvals(
            self.db,
            self.book,
            recorded,
            self.known_at,
            self.signatures,
        )?
        .map_err(|refusal| refusal.message))
    }

    /// The period `proposal` is dated in and the state it had when an entry
    /// was recorded at `recorded_at`.
    fn period_of(
        &mut self,
        recorded_at: CommitSeq,
        proposal: &EntryPayload,
    ) -> Result<(PeriodDef, PeriodState), KernelError> {
        let year = self.book.calendar.fiscal_year_of(proposal.effective_date)?;
        let (periods, born) = match self.years.entry(year) {
            Slot::Occupied(known) => known.into_mut(),
            Slot::Vacant(new) => {
                let born = crate::period_creation::PeriodCreation::from_spec(&self.spec, year)?;
                new.insert(born.periods.into_iter().unzip())
            }
        };
        let hint = proposal.effective_period.as_ref().map(|p| p.code.as_str());
        let period = fa_time::resolve_period(periods, proposal.effective_date, hint)
            .map_err(|e| KernelError::Corrupt(format!("entry period: {e:?}")))?;
        let born = periods
            .iter()
            .position(|p| p.code == period.code)
            .and_then(|at| born.get(at))
            .ok_or_else(|| {
                KernelError::Corrupt(format!("period `{}` has no birth state", period.code))
            })?;
        // Opening a period records the reversals scheduled for it in the same
        // commit; every other commit saw the state before its own.
        let with_opening = matches!(
            proposal.origin,
            EntryOrigin::Schedule {
                trigger: ScheduleTrigger::OpenPeriod { .. },
                ..
            }
        );
        let state = self
            .transitions
            .get(&period.code)
            .into_iter()
            .flatten()
            .rev()
            .find(|(at, _)| *at < recorded_at || (with_opening && *at == recorded_at))
            .map_or(*born, |(_, state)| *state);
        Ok((period.clone(), state))
    }

    /// Whether `proposal` enters its document again beside an earlier entry of
    /// it: a person's decision, so one approval if an agent prepared it.
    /// Whoever promotes a draft decides that for the entries in it.
    fn names_a_place(&mut self, entry: VId, proposal: &EntryPayload) -> Result<bool, KernelError> {
        let claim = proposal.document_claim()?;
        if claim.and_then(|claim| claim.action.named()).is_none() {
            return Ok(false);
        }
        if self.in_case.is_none() {
            let mut in_case = BTreeMap::<VId, Vec<VId>>::new();
            let edges =
                crate::op_witness::edges_by_relation_at(self.db, relation::IN_CASE, self.known_at)?;
            for edge in edges {
                in_case
                    .entry(edge.entry.src)
                    .or_default()
                    .push(edge.entry.dst);
            }
            self.in_case = Some(in_case);
        }
        let of = self.in_case.as_ref().and_then(|edges| edges.get(&entry));
        for target in of.into_iter().flatten() {
            let target = self.db.vertex_at(*target, self.known_at)?;
            if target.is_some_and(|row| row.labels.contains(&label::DRAFT_SET)) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn class_name(proposal: &EntryPayload) -> Result<&'static str, KernelError> {
    let class = proposal.class;
    class
        .name()
        .ok_or_else(|| KernelError::Corrupt(format!("class {} is not registered", class.0)))
}

/// The transition `sod_policy.toml` judges a recorded book control under, as
/// its commit named it. Empty for every control whose rule asks no one, which
/// is the default rule's requirement (`every_control_rule_that_asks_is_known`).
fn control_transition<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &VertexRow,
    proposal: &EntryPayload,
) -> Result<&'static str, KernelError> {
    let Some(control) = &proposal.control else {
        return Ok("");
    };
    Ok(match (proposal.class, control) {
        (
            EntryClass::SCHEMA_CONTROL,
            ControlPayload::SchemaChange {
                kind: crate::chart::lots::SCHEMA_CHANGE_LOT_POLICY,
                canonical_bytes,
            },
        ) => {
            // An account's first lot policy belongs to its installation.
            let account = LotPolicy::decode(canonical_bytes)
                .map_err(|e| KernelError::Model(e.into()))?
                .account;
            let before = CommitSeq(row.created_at.0.saturating_sub(1));
            let current = crate::chart::lots::policy_vid(book.book_id, account);
            match db.vertex_at(current, before)? {
                Some(_) => "ChangeLotPolicy",
                None => "ChartInstall",
            }
        }
        (EntryClass::POLICY_CONTROL, ControlPayload::PolicyActivation { .. })
        | (
            EntryClass::POLICY_CONTROL,
            ControlPayload::SchemaChange {
                kind:
                    crate::SCHEMA_CHANGE_EXTERNAL_EVIDENCE_POLICY | crate::SCHEMA_CHANGE_WITNESS_POLICY,
                ..
            },
        ) => "Activate",
        (EntryClass::POLICY_CONTROL, ControlPayload::LifecycleTransition { .. }) => {
            match proposal.origin {
                EntryOrigin::Control {
                    control_kind: ControlKind::RULE_ACTIVATION,
                    ..
                } => "ActivateRule",
                _ => "ActivateStatement",
            }
        }
        (
            EntryClass::POLICY_CONTROL,
            ControlPayload::CapabilityEvent {
                commitment,
                kind: policy::CAPABILITY_EVENT_ISSUE,
                ..
            },
        ) => {
            let (issued, _) = crate::usage::issued_capability(row, book.book_id, commitment)?;
            if issued.holds(Op::Restate) {
                "IssueCapabilityRestate"
            } else {
                "IssueCapability"
            }
        }
        (
            EntryClass::MIGRATION_CONTROL,
            ControlPayload::MigrationControl {
                kind: crate::migration::kind::FINALIZE,
                ..
            },
        ) => "Finalize",
        (
            EntryClass::HOLD_CONTROL,
            ControlPayload::HoldEvent {
                kind: crate::legal_hold::RELEASE,
                ..
            },
        ) => "Release",
        (EntryClass::ISSUANCE_CONTROL, _) => "Issue",
        (EntryClass::CASE_CONTROL, ControlPayload::LifecycleTransition { to, .. })
            if *to == CaseState::Approved.tag() =>
        {
            "Approve"
        }
        (EntryClass::SCHEDULE_CONTROL, ControlPayload::LifecycleTransition { .. }) => {
            "CreateRecurring"
        }
        _ => "",
    })
}

#[cfg(test)]
mod tests {
    /// [`super::control_transition`] names a control's transition only where
    /// its rule asks for someone. A rule added here has to be named there.
    #[test]
    fn every_control_rule_that_asks_is_known() {
        let policy = &crate::policy::steward().expect("embedded policy").sod;
        let mut asking: Vec<(&str, &str)> = policy
            .rules
            .iter()
            .filter(|rule| rule.key.class != "PeriodControl")
            .filter(|rule| {
                let asks = &rule.requirement;
                asks.approvers.max(asks.agent_prepared_human_approvers) > 0
            })
            .filter_map(|rule| Some((rule.key.class.as_str(), rule.key.transition.as_deref()?)))
            .collect();
        let mut named = [
            ("SchemaControl", "ChangeLotPolicy"),
            ("PolicyControl", "Activate"),
            ("PolicyControl", "ActivateRule"),
            ("PolicyControl", "ActivateStatement"),
            ("PolicyControl", "IssueCapabilityRestate"),
            ("MigrationControl", "Finalize"),
            ("HoldControl", "Release"),
            ("IssuanceControl", "Issue"),
            ("CaseControl", "Approve"),
            ("ScheduleControl", "CreateRecurring"),
        ];
        named.sort_unstable();
        asking.sort_unstable();
        assert_eq!(asking, named);
        assert_eq!(policy.default.approvers, 0);
        assert_eq!(policy.default.agent_prepared_human_approvers, 0);
    }
}
