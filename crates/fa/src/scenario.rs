//! Scenario materialization and ledger diffs (plan §15.2, §15.6.5; bead
//! fa-k07b).
//!
//! Until substrate branches ship, a scenario is materialized exactly as plan
//! §15.2 states: the trunk journal's accounting objects at the scenario's
//! fork sequence are replayed into a scratch book
//! ([`Book::replay_into_scratch`]), then every counterfactual intent is
//! posted, in planning order, through that scratch book's ordinary posting
//! pipeline, so every posting law runs again. Trunk never changes. A diff
//! compares trunk as known at the fork sequence with the materialization
//! over the same periods, per (account, unit).
//!
//! A diff binds the scenario body, its intent records, the fork sequence and
//! the replay's `SeqMap` digest; [`ScenarioDiffCertificate`] makes it a
//! retained, replayable certificate (`fa scenario diff --certify`, `fa
//! replay`). No-claim boundary: a read of the materialization (`--branch
//! scenario:<name>`) is not certified.

use fa_journal::refusal::{Refusal, code, exit};
use fa_journal::{Capability, PostRequest, ScenarioRecorded, ScenarioView, SeqMap};
use fa_model::{Oid, domain_digest};
use fa_registers::TrialBalance;
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use fa_journal::scenario::{Coordinates, MaterializeRefusal};

use crate::{Book, BookError, Outcome};

mod certificate;
pub(crate) mod package;
pub(crate) mod portable;

pub use fa_notary::scenario::{
    NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD, NATIVE_ORIGINAL_ADDITIVE_METHOD,
    NATIVE_ORIGINAL_ADDITIVE_VALUED_METHOD, SCENARIO_DIMENSION_HISTORY_FORMAT,
    SCENARIO_MATH_BUNDLE_FORMAT,
};
pub use fa_notary::scenario_package::{
    CLAIM_CONDITIONAL_ARITHMETIC as SCENARIO_CLAIM_CONDITIONAL_ARITHMETIC,
    PrivilegeManifest as ScenarioPrivilegeManifest, SCENARIO_PACKAGE_FORMAT,
    SCENARIO_PACKAGE_REQUEST_FORMAT, SCENARIO_PRIVILEGE_MANIFEST_FORMAT, ScenarioPackageRequest,
    WithheldFieldPin,
};
pub use package::{
    ProducedScenarioPackage, ScenarioPackageSpec, disclosure_policy_digest,
    validate_scenario_package_spec,
};
pub use portable::{scenario_math_request, scenario_math_request_for_method};

pub use certificate::{
    CERTIFICATE_FORMAT as SCENARIO_DIFF_CERTIFICATE_FORMAT, CertifiedScenarioDiff,
    LEGACY_CERTIFICATE_FORMAT as LEGACY_SCENARIO_DIFF_CERTIFICATE_FORMAT,
    OUTPUT_FORMAT as SCENARIO_DIFF_OUTPUT_FORMAT, ScenarioDiffCertificate,
};

const INTENTS_DOMAIN: &[u8] = b"fa:scenario-intents:v1";

/// The ordinary replay preserves the native coordinates needed by bank
/// closes, and turns to the source's own sequences when an intent is refused
/// for its shorter numbering. Compressed replay exists only to reproduce an
/// older v1 certificate; it never selects the policy for a new scenario
/// result.
#[derive(Clone, Copy)]
enum ScenarioReplay {
    Protected,
    SourceSequences,
    LegacyCertificateV1,
}

#[derive(Clone, Copy)]
enum ScenarioSourceKey<'a> {
    Intent(&'a [u8]),
    Batch(&'a [u8]),
}

/// A scenario's materialization: a scratch replay of its trunk prefix plus
/// its intents.
pub struct ScenarioBook {
    pub book: Book,
    pub map: SeqMap,
    pub view: ScenarioView,
    /// The scratch entry each intent posted, in planning order.
    pub entries: Vec<VId>,
    /// Recorded trunk period states at `view.body.fork_at` for periods on or
    /// after `view.body.from` when `view.body.period_rule.opens_periods()`.
    pub recorded_period_states: Vec<(String, fa_time::PeriodState)>,
}

impl ScenarioBook {
    /// Required notice when this scenario treats closed periods as open (`fa-r8zg.39`).
    #[must_use]
    pub fn period_rule_notice(&self) -> Option<String> {
        if self.view.body.period_rule.opens_periods()
            && let Some(from) = self.view.body.from
        {
            Some(fa_journal::scenario::format_period_rule_notice(
                from,
                &self.recorded_period_states,
            ))
        } else {
            None
        }
    }

    /// `refusal`, met while an entry was derived from this replay before the
    /// scenario runs it (a rate read, a target looked up). Its fix gets the
    /// same words about the fork as the refusal of the run itself.
    #[must_use]
    pub fn refused_at_fork(&self, refusal: Refusal) -> Refusal {
        fixed_at_fork(self.view.body.fork_at, refusal)
    }
}

/// A recorded counterfactual intent and the scratch entry its rehearsal
/// posted (absent on a recorded retry, which rehearses nothing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioRun {
    pub recorded: ScenarioRecorded,
    pub rehearsed: Option<VId>,
    /// The intent's position in the scenario, from 1.
    pub ordinal: usize,
}

/// One atomic ordered scenario operation. Every member shares the recorded
/// control; an exact retry returns its first ordinal and no new rehearsals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioBatchRun {
    pub recorded: ScenarioRecorded,
    pub ordinal: usize,
    pub rehearsed: Vec<VId>,
}

/// One (account, unit) whose balance the scenario changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioDiffRow {
    pub account: VId,
    pub code: String,
    pub name: String,
    pub unit_id: u32,
    pub trunk_debits: i128,
    pub trunk_credits: i128,
    pub scenario_debits: i128,
    pub scenario_credits: i128,
    /// `(scenario debits − credits) − (trunk debits − credits)`.
    pub delta: i128,
    /// Pending (reserved, unposted) amounts, as the trial balance folds
    /// them apart from posted ones.
    pub trunk_debits_pending: i128,
    pub trunk_credits_pending: i128,
    pub scenario_debits_pending: i128,
    pub scenario_credits_pending: i128,
    /// The same signed change over the pending columns.
    pub pending_delta: i128,
}

/// The ledger-level difference a scenario makes (plan §15.6.5: the
/// damages schedule of a but-for scenario).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioDiff {
    pub name: String,
    pub scenario: VId,
    pub body_digest: [u8; 32],
    /// `H("fa:scenario-intents:v1" ‖ each Plan record vid, in order)`.
    pub intents_digest: [u8; 32],
    pub intents: usize,
    pub fork_at: CommitSeq,
    pub from: Option<DateDay>,
    pub period_rule: fa_journal::scenario::ScenarioPeriodRule,
    pub recorded_period_states: Vec<(String, fa_time::PeriodState)>,
    pub assumptions: Vec<Oid>,
    pub periods: Vec<String>,
    pub activity: bool,
    pub seq_map_digest: [u8; 32],
    /// The materialization's head (the scratch book's own sequence).
    pub scenario_known_at: CommitSeq,
    /// Only the rows the scenario changes, by account code then unit.
    pub rows: Vec<ScenarioDiffRow>,
}

impl ScenarioDiff {
    /// The format of this diff's canonical output, as its first field and
    /// `report_certificate.output_format` name it.
    #[must_use]
    pub const fn output_format(&self) -> &'static str {
        if self.period_rule.opens_periods() {
            certificate::OUTPUT_FORMAT_PERIOD_RULE
        } else {
            certificate::OUTPUT_FORMAT
        }
    }

    /// Required notice when this diff's scenario treated closed periods as open (`fa-r8zg.39`).
    #[must_use]
    pub fn period_rule_notice(&self) -> Option<String> {
        if self.period_rule.opens_periods()
            && let Some(from) = self.from
        {
            Some(fa_journal::scenario::format_period_rule_notice(
                from,
                &self.recorded_period_states,
            ))
        } else {
            None
        }
    }
}

fn unknown(name: &str) -> Refusal {
    Refusal::new(
        code::SCENARIO_UNKNOWN,
        exit::REFUSAL,
        format!("this book has no scenario named `{name}`"),
        "plan §15.2 (scenarios; bead fa-k07b)",
        format!(
            "list the book's scenarios with `fa scenario list --json`, or fork this one with `fa scenario fork {}`",
            fa_journal::refusal::command_word(name)
        ),
    )
    .at("scenario", name)
}

/// The replay is fixed at the fork, so a fix that changes trunk (a document
/// added, a period reopened, authority issued) reaches only a scenario
/// forked after that change; the fix says so.
fn fixed_at_fork(fork_at: CommitSeq, refusal: Refusal) -> Refusal {
    Refusal {
        fix: format!(
            "{} (the scenario replays trunk as known at sequence {}: a trunk change after that reaches only a scenario forked after it)",
            refusal.fix, fork_at.0
        ),
        ..refusal
    }
}

/// The refusal of the intent at `ordinal`, which its scenario names.
fn in_scenario(name: &str, fork_at: CommitSeq, ordinal: usize, refusal: Refusal) -> Refusal {
    let refusal = fixed_at_fork(fork_at, refusal);
    Refusal {
        message: format!(
            "scenario `{name}` intent #{ordinal} does not post into the scenario's replay: {}",
            refusal.message
        ),
        ..refusal
    }
}

impl Book {
    fn scenario_for_read(&self, capability: &Capability, name: &str) -> Outcome<ScenarioView> {
        Ok(self
            .scenario(capability, name)?
            .and_then(|view| view.ok_or_else(|| unknown(name))))
    }

    /// Derive the stable idempotency key for a counterfactual invoice in the
    /// owned scenario `name` under `Post` plan authority (without requiring
    /// whole-book `Read` or disclosing any other intent payload).
    ///
    /// Legacy pre-namespace invoices keep their raw key when already retained
    /// in `name` so exact retries and stock/service switches never create a
    /// second sale; new invoices use `H("fa:scenario-invoice-key:v1" ‖ vid ‖ key)`.
    pub fn scope_scenario_invoice_key(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
        key: &[u8],
    ) -> Outcome<Vec<u8>> {
        if let Err(refusal) = self.admit_scenario_plan(capability)? {
            return Ok(Err(refusal));
        }
        let Some(view) = self.scenario_internal(name)? else {
            return Ok(Err(Refusal::new(
                code::SCENARIO_UNKNOWN,
                exit::REFUSAL,
                format!("this book has no scenario named `{name}`"),
                "plan §15.2 (counterfactual invoices)",
                "select an existing owned scenario with --scenario <name>",
            )));
        };
        if view.body.owner != capability.holder() {
            return Ok(Err(Refusal::new(
                code::CAPABILITY,
                exit::SAFETY,
                "only the scenario's owner may prepare its invoices",
                "plan §15.2 (a scenario is its owner's counterfactual intent log)",
                "fork your own scenario with fa scenario fork <name>",
            )));
        }
        if view
            .intents
            .iter()
            .any(|planned| planned.intent.proposal().idempotency_key == key)
        {
            return Ok(Ok(key.to_vec()));
        }
        let digest = domain_digest(
            b"fa:scenario-invoice-key:v1",
            &[&view.vid.0.to_le_bytes(), key],
        );
        let mut hex = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        Ok(Ok(hex.into_bytes()))
    }

    /// Derive a disposal solely from this scenario's fork and prior intents.
    /// Submit its proposal with [`Book::run_in_scenario`]; trunk refuses it.
    pub fn prepare_lot_disposal_in_scenario(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        request: &crate::LotDisposalPostRequest,
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedLotDisposal> {
        self.prepare_scenario_disposal(capability, name, request, None, template, &[])
    }

    /// Resolve SpecificId selectors in the isolated history, including lots
    /// acquired only by earlier scenario intents. Never reads trunk lots.
    pub fn prepare_lot_disposal_targets_in_scenario(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        request: &crate::LotDisposalPostRequest,
        targets: &[(VId, u16)],
        template: fa_model::EntryPayload,
    ) -> Outcome<crate::PreparedLotDisposal> {
        self.prepare_scenario_disposal(capability, name, request, Some(targets), template, &[])
    }

    /// Derive the next member of an atomic scenario operation after its
    /// preceding candidates have passed every posting law in scratch.
    /// Exact retries use the member's original position and source prefix.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_lot_disposal_targets_in_scenario_after(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        request: &crate::LotDisposalPostRequest,
        targets: &[(VId, u16)],
        template: fa_model::EntryPayload,
        preceding: &[fa_journal::PostIntent],
    ) -> Outcome<crate::PreparedLotDisposal> {
        self.prepare_scenario_disposal(
            capability,
            name,
            request,
            Some(targets),
            template,
            preceding,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_scenario_disposal(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        request: &crate::LotDisposalPostRequest,
        targets: Option<&[(VId, u16)]>,
        mut template: fa_model::EntryPayload,
        preceding: &[fa_journal::PostIntent],
    ) -> Outcome<crate::PreparedLotDisposal> {
        use fa_model::{EntryOrigin, EntryRef, Id128};
        use fa_policy::{Op, Reach};

        let book_id = self.context().book_id;
        // Current authority and the explicit effect precede scenario lookup
        // and full fork-history materialization.
        if let Err(denial) = fa_policy::admit_read(capability, template.principal_ref, book_id)
            .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(true), None))
            .and_then(|()| {
                fa_policy::admit_base_for_plan(
                    capability,
                    &fa_policy::Intent {
                        principal: template.principal_ref,
                        trunk: true,
                        op: Op::Post,
                        book: book_id,
                        legs: &[(request.quantity.unit, request.quantity.mantissa)],
                    },
                )
            })
        {
            return Ok(Err(fa_journal::policy::refusal_in(self.context(), &denial)));
        }
        if let Err(refusal) = self.admit_current(capability)? {
            return Ok(Err(refusal));
        }
        let invalid = |message: &str| {
            Refusal::new(
                code::SETTLE_SHAPE,
                exit::REFUSAL,
                message,
                "plan §6.5 / §15.2 (scenario-bound lot relief)",
                "prepare a disposal in your open scenario and run it with the same --scenario name",
            )
        };
        if template.book_id != book_id
            || template.branch_id != Id128::TRUNK
            || template.idempotency_key.is_empty()
            || template.idempotency_key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES
            || request.specific_ids.len() > fa_model::lot_disposal::MAX_SPECIFIC_LOTS
            || targets
                .is_some_and(|targets| targets.len() > fa_model::lot_disposal::MAX_SPECIFIC_LOTS)
            || !matches!(template.origin, EntryOrigin::Intent { .. })
        {
            return Ok(Err(invalid(
                "invalid scenario disposal template or idempotency key",
            )));
        }
        if let Err(refusal) = self.admit_scenario_candidates(name, preceding, capability)? {
            return Ok(Err(refusal));
        }
        let view = match self.scenario_for_read(capability, name)? {
            Ok(view) => view,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if view.body.owner != capability.holder() {
            return Ok(Err(invalid(
                "only the scenario's owner may derive its lot relief",
            )));
        }
        if view
            .body
            .from
            .is_some_and(|from| template.effective_date < from)
        {
            return Ok(Err(invalid(
                "the disposal precedes the scenario's counterfactual start",
            )));
        }
        // Each scenario owns an idempotency namespace. Reusing a user key on
        // trunk or in a second scenario cannot select this hypothetical entry.
        template.idempotency_key = domain_digest(
            b"fa:scenario-lot-key:v1",
            &[&view.vid.0.to_le_bytes(), &template.idempotency_key],
        )
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
        .into_bytes();
        if let EntryOrigin::Intent { intent_oid, .. } = &mut template.origin {
            *intent_oid = Oid(domain_digest(
                b"fa:intent:v1",
                &[
                    &book_id.0,
                    &template.principal_ref.0.to_le_bytes(),
                    &template.idempotency_key,
                ],
            ));
        }
        let prior = view.intents.iter().position(|planned| {
            planned.intent.proposal().idempotency_key == template.idempotency_key
        });
        if prior.is_none()
            && (view.state != fa_journal::scenario::ScenarioState::Open
                || view
                    .intents
                    .len()
                    .checked_add(preceding.len())
                    .is_none_or(|length| length >= fa_model::limits::MAX_BATCH_ENTRIES))
        {
            return Ok(Err(invalid(
                "the scenario is closed or its intent bound is exhausted",
            )));
        }
        let ordinal = prior.unwrap_or(view.intents.len() + preceding.len()) + 1;
        let scope = fa_model::lot_disposal::LotDisposalScenario {
            scenario: view.vid,
            body_digest: view.body.digest()?,
            fork_at: view.body.fork_at,
            ordinal: u32::try_from(ordinal).map_err(|_| {
                BookError::Kernel(fa_journal::KernelError::Corrupt(
                    "scenario ordinal overflow".into(),
                ))
            })?,
        };
        // A retry derives at its original position. Subsequent scenario
        // activity never reprices the previously recorded intent.
        let through = prior.unwrap_or(view.intents.len());
        let mut candidates = Vec::new();
        if prior.is_none() {
            for (index, intent) in preceding.iter().enumerate() {
                match scratch_request(intent.clone(), capability)? {
                    Ok(request) => candidates.push(request),
                    Err(refusal) => {
                        return Ok(Err(in_scenario(
                            name,
                            view.body.fork_at,
                            through + index + 1,
                            refusal,
                        )));
                    }
                }
            }
        }
        let mut scenario =
            match self.materialize_with(view, through, ScenarioReplay::Protected, candidates)? {
                Ok(scenario) => scenario,
                Err(refusal) => return Ok(Err(refusal)),
            };
        // Current planner authority was admitted on source. As in scenario
        // replay, the isolated store uses an embedded rehearsal capability;
        // a delegation issued after the fork need not exist in old history.
        let scratch_capability = scratch_capability(capability, &[Op::Read, Op::Post])?;
        let mut request = request.clone();
        if let Some(targets) = targets {
            request.specific_ids.clear();
            for &(vid, ordinal) in targets {
                let stored = match scenario.book.read_entry(&scratch_capability, vid)? {
                    Ok(stored) => stored,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                let Some((entry, _)) = stored else {
                    return Ok(Err(invalid(
                        "a selected lot is absent from the scenario's isolated history",
                    )));
                };
                request.specific_ids.push((
                    EntryRef {
                        vid,
                        entry_digest: entry.entry_digest,
                    },
                    ordinal,
                ));
            }
        }
        let prepared =
            match scenario
                .book
                .prepare_lot_disposal(&scratch_capability, &request, template)?
            {
                Ok(prepared) => prepared,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let prepared = prepared.bind_scenario(scope).map_err(|error| {
            fa_journal::KernelError::Corrupt(format!("scenario disposal encoding: {error}"))
        })?;
        let intent = fa_journal::PostIntent::new(prepared.proposal().clone(), Vec::new())
            .map_err(|error| fa_journal::KernelError::Corrupt(error.to_string()))?;
        if preceding.is_empty() {
            if let Err(refusal) = self.admit_scenario_intent(name, &intent, capability)? {
                return Ok(Err(refusal));
            }
        } else if let Err(refusal) =
            self.admit_scenario_candidates(name, std::slice::from_ref(&intent), capability)?
        {
            return Ok(Err(refusal));
        }
        Ok(Ok(prepared))
    }

    /// With current whole-book Read authority, materialize the scenario
    /// `name` (plan §15.2): replay the trunk prefix
    /// at its fork sequence into a scratch book, then post its intents in
    /// order under their planners, each through every posting law of the
    /// scratch book. The scratch book keeps this book's seal key (its sealed
    /// text stays readable) under fresh storage keys.
    pub fn materialize_scenario(
        &mut self,
        capability: &Capability,
        name: &str,
    ) -> Outcome<ScenarioBook> {
        let view = match self.scenario_for_read(capability, name)? {
            Ok(view) => view,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let through = view.intents.len();
        self.materialize(view, through)
    }

    /// Prepare a source-derived intent at its original scenario position.
    /// A retry excludes its own effects and every subsequent intent, so an
    /// exhausted open item can still reproduce its original carrying relief.
    /// The retained intent is returned only for semantic retry comparison;
    /// publication must still pass [`Book::run_in_scenario`].
    pub fn materialize_scenario_intent_source(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        key: &[u8],
    ) -> Outcome<(ScenarioBook, Option<fa_journal::PostIntent>)> {
        Ok(self
            .materialize_scenario_source(capability, name, ScenarioSourceKey::Intent(key), &[])?
            .map(|(scenario, mut retained)| (scenario, retained.pop())))
    }

    /// Prepare the next source-derived member of a complete scenario batch.
    /// Retained groups select their original pre-group prefix; new groups
    /// select the current scenario prefix. The supplied predecessors are
    /// admitted on source and posted through the protected scratch factory
    /// before the caller derives the next member. Nothing is journaled here.
    pub fn materialize_scenario_batch_source(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        key: &[u8],
        preceding: &[fa_journal::PostIntent],
    ) -> Outcome<(ScenarioBook, Vec<fa_journal::PostIntent>)> {
        self.materialize_scenario_source(capability, name, ScenarioSourceKey::Batch(key), preceding)
    }

    fn materialize_scenario_source(
        &mut self,
        capability: &fa_journal::Capability,
        name: &str,
        selected: ScenarioSourceKey<'_>,
        preceding: &[fa_journal::PostIntent],
    ) -> Outcome<(ScenarioBook, Vec<fa_journal::PostIntent>)> {
        use fa_policy::{Op, Reach};

        if let Err(denial) =
            fa_policy::admit_read(capability, capability.holder(), self.context().book_id)
                .and_then(|()| {
                    fa_policy::require(capability, Op::Post, "preparing a scenario source")
                })
                .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(true), None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.admit_current(capability)? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.admit_scenario_plan(capability)? {
            return Ok(Err(refusal));
        }
        let (ScenarioSourceKey::Intent(key) | ScenarioSourceKey::Batch(key)) = selected;
        if key.is_empty() || key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                "scenario source preparation requires a bounded nonempty intent or batch key",
                "plan §5.9 / §15.2 (source preparation retains the operation's identity)",
                "supply the original idempotency_key or use a distinct key for a new operation",
            )));
        }
        if let Err(refusal) = self.admit_scenario_candidates(name, preceding, capability)? {
            return Ok(Err(refusal));
        }
        let view = match self.scenario_for_read(capability, name)? {
            Ok(view) => view,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if view.body.owner != capability.holder() {
            return Ok(Err(fa_journal::policy::refusal(
                &fa_policy::Denial::NotHolder {
                    holder: view.body.owner,
                    principal: capability.holder(),
                },
            )));
        }
        let prior = match selected {
            ScenarioSourceKey::Intent(key) => view
                .intents
                .iter()
                .position(|planned| planned.intent.proposal().idempotency_key == key),
            ScenarioSourceKey::Batch(key) => {
                let record = fa_journal::scenario::batch_record_vid(
                    self.context().book_id,
                    view.body.owner,
                    view.vid,
                    key,
                );
                view.intents
                    .iter()
                    .position(|planned| planned.record == record)
            }
        };
        if prior.is_none() && view.state != fa_journal::scenario::ScenarioState::Open {
            return Ok(Err(Refusal::new(
                code::SCENARIO_NOT_OPEN,
                exit::REFUSAL,
                format!("scenario `{name}` is discarded: it takes no further records"),
                "plan §15.2 (a discarded scenario is closed; its history is immutable)",
                "fork a new scenario with `fa scenario fork <name>` and run its intents there",
            )));
        }
        let through = prior.unwrap_or(view.intents.len());
        let retained = prior.map_or_else(Vec::new, |position| match selected {
            ScenarioSourceKey::Intent(_) => vec![view.intents[position].intent.clone()],
            ScenarioSourceKey::Batch(_) => view.intents[position..]
                .iter()
                .take_while(|planned| planned.record == view.intents[position].record)
                .map(|planned| planned.intent.clone())
                .collect(),
        });
        if through
            .checked_add(preceding.len())
            .is_none_or(|length| length > fa_model::limits::MAX_BATCH_ENTRIES)
        {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                "scenario source preparation exceeds max_batch_entries",
                "plan §5.8 / §15.2 (bounded complete scenario history)",
                "fork another scenario for this complete counterfactual operation",
            )));
        }
        let mut candidates = Vec::with_capacity(preceding.len());
        for (index, intent) in preceding.iter().enumerate() {
            match scratch_request(intent.clone(), capability)? {
                Ok(request) => candidates.push(request),
                Err(refusal) => {
                    return Ok(Err(in_scenario(
                        name,
                        view.body.fork_at,
                        through + index + 1,
                        refusal,
                    )));
                }
            }
        }
        Ok(self
            .materialize_with(view, through, ScenarioReplay::Protected, candidates)?
            .map(|scenario| (scenario, retained)))
    }

    /// The scratch replay at the fork plus the scenario's first `through`
    /// intents, in planning order (all of them except when a certificate
    /// replays the prefix it covered).
    fn materialize(&mut self, view: ScenarioView, through: usize) -> Outcome<ScenarioBook> {
        self.materialize_with_replay(view, through, ScenarioReplay::Protected)
    }

    fn materialize_with_replay(
        &mut self,
        view: ScenarioView,
        through: usize,
        replay: ScenarioReplay,
    ) -> Outcome<ScenarioBook> {
        self.materialize_with(view, through, replay, Vec::new())
    }

    /// The materialization, through fa-journal's factory (so a case-bound
    /// class rehearses in scratch and nowhere else), plus `candidate` as
    /// the final requests when given, preserving their declared order.
    fn materialize_with(
        &mut self,
        view: ScenarioView,
        through: usize,
        replay: ScenarioReplay,
        candidates: Vec<PostRequest>,
    ) -> Outcome<ScenarioBook> {
        let mut requests = Vec::with_capacity(through.min(view.intents.len()));
        for (i, planned) in view.intents.iter().take(through).enumerate() {
            match scratch_request(planned.intent.clone(), &planned.capability)? {
                Ok(request) => requests.push(request),
                Err(refusal) => {
                    return Ok(Err(in_scenario(
                        &view.body.name,
                        view.body.fork_at,
                        i + 1,
                        refusal,
                    )));
                }
            }
        }
        requests.extend(candidates);
        let hypothetical: Vec<VId> = requests
            .iter()
            .map(|request| {
                let proposal = &request.proposal;
                fa_model::entry_vid(
                    proposal.book_id,
                    &proposal.principal_ref.0.to_le_bytes(),
                    &proposal.idempotency_key,
                )
            })
            .collect();
        let source_sequences = Coordinates::SourceSequences {
            scenario: view.vid,
            body_digest: view.body.digest()?,
        };
        let coordinates = match replay {
            ScenarioReplay::Protected => Coordinates::ProtectedScenario {
                scenario: view.vid,
                body_digest: view.body.digest()?,
            },
            ScenarioReplay::SourceSequences => source_sequences,
            ScenarioReplay::LegacyCertificateV1 => Coordinates::LegacyV1,
        };
        let fork_at = view.body.fork_at;
        let recorded_period_states = if view.body.period_rule.opens_periods()
            && let Some(from) = view.body.from
        {
            self.recorded_period_states_internal(fork_at, from)?
        } else {
            Vec::new()
        };
        let mut materialized =
            self.materialize_scenario_scratch(fork_at, coordinates, requests.clone())?;
        if let Err(MaterializeRefusal::Renumbered(..)) = &materialized {
            materialized =
                self.materialize_scenario_scratch(fork_at, source_sequences, requests)?;
        }
        let (book, map, entries) = match materialized {
            Ok(materialized) => materialized,
            Err(MaterializeRefusal::Replay(refusal)) => return Ok(Err(refusal)),
            Err(
                MaterializeRefusal::Intent(i, mut refusal)
                | MaterializeRefusal::Renumbered(i, mut refusal),
            ) => {
                // Trunk does not have the scenario's own entries, so the
                // command that shows one of them is the scenario's.
                let name = fa_journal::refusal::command_word(&view.body.name);
                for vid in &hypothetical {
                    refusal.fix = refusal.fix.replace(
                        &format!("`fa entry show {:032x}`", vid.0),
                        &format!("`fa scenario show {name}`"),
                    );
                }
                return Ok(Err(in_scenario(&view.body.name, fork_at, i + 1, refusal)));
            }
        };
        Ok(Ok(ScenarioBook {
            book,
            map,
            view,
            entries,
            recorded_period_states,
        }))
    }

    /// Materialize the scenario's full history into a scratch book and derive
    /// a branch-local year-end close for an `open-for-scenario` branch
    /// (`fa-r8zg.39` item 5). Trunk periods and balances are never modified.
    pub fn prepare_year_end_close_for_open_scenario(
        &mut self,
        name: &str,
        request: &fa_journal::closing::YearEndCloseRequest,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::closing::PreparedYearEndClose> {
        // Authority before observation: an unauthorized caller does not learn
        // whether the scenario exists.
        if let Err(refusal) = self.admit_scenario_plan(capability)? {
            return Ok(Err(refusal));
        }
        let Some(view) = self.scenario_internal(name)? else {
            return Ok(Err(unknown(name)));
        };
        if view.body.owner != capability.holder() {
            return Ok(Err(Refusal::new(
                code::CAPABILITY,
                exit::SAFETY,
                format!(
                    "scenario `{name}` belongs to principal {:032x}; only its owner can derive a branch reclose",
                    view.body.owner.0
                ),
                "plan §15.2 (a scenario is its owner's counterfactual intent log)",
                "fork your own scenario with `fa scenario fork <name> --from <date> --periods open-for-scenario --evidence <oid>`",
            )));
        }
        if view.state != fa_journal::ScenarioState::Open {
            return Ok(Err(Refusal::new(
                code::SCENARIO_NOT_OPEN,
                exit::REFUSAL,
                format!("scenario `{name}` is not open"),
                "plan §15.2 (only an open scenario accepts new intents)",
                "fork a new scenario with `fa scenario fork <name>`",
            )));
        }
        let Some(from) = view
            .body
            .from
            .filter(|_| view.body.period_rule.opens_periods())
        else {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                format!(
                    "scenario `{name}` uses period rule `{}`; branch-derived year-end reclose requires `--periods open-for-scenario`",
                    view.body.period_rule.name()
                ),
                "plan §15.6.5 / fa-r8zg.39 (derived branch reclose runs only in an open-for-scenario branch)",
                "fork with `fa scenario fork <name> --from YYYY-MM-DD --periods open-for-scenario --evidence <oid>`, or for a Locked trunk case pass `--review <file> --digest <hex>`",
            )));
        };
        let through = view.intents.len();
        let mut materialized = match self.materialize(view.clone(), through)? {
            Ok(materialized) => materialized,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let prepared = materialized
            .book
            .prepare_year_end_close_for_open_scenario_db(request, capability, from)?;
        let renumbered = materialized
            .map
            .pairs
            .iter()
            .any(|pair| pair.source_seq != pair.scratch_seq);
        if prepared.is_ok() || !renumbered {
            return Ok(prepared);
        }
        // The preparation also verifies every closing trunk has recorded, and
        // those name trunk's sequences.
        let mut materialized =
            match self.materialize_with_replay(view, through, ScenarioReplay::SourceSequences)? {
                Ok(materialized) => materialized,
                Err(refusal) => return Ok(Err(refusal)),
            };
        materialized
            .book
            .prepare_year_end_close_for_open_scenario_db(request, capability, from)
    }

    /// Run `intent` in the open scenario `name`: rehearse it on the
    /// scenario's materialization (after every earlier intent), then journal
    /// it as the scenario's next Plan record. A refused intent never enters
    /// the scenario; trunk receives the record only, never the entry.
    pub fn run_in_scenario(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        intent: fa_journal::PostIntent,
    ) -> Outcome<ScenarioRun> {
        // Authority before observation, and every other check before any
        // replay: the kernel admits the planner's authority over this intent
        // (as a dry run of it on trunk is admitted), the scenario's owner,
        // state and start date, or finds the identical retry, whose record is
        // the outcome. Nothing is replayed or rehearsed for a refused intent.
        let retry = match self.admit_scenario_intent(name, &intent, &capability)? {
            Ok(retry) => retry,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(view) = self.scenario_internal(name)? else {
            return Ok(Err(unknown(name)));
        };
        let position = |record: VId, view: &ScenarioView| {
            view.intents
                .iter()
                .position(|planned| planned.record == record)
                .map_or(view.intents.len() + 1, |i| i + 1)
        };
        if let Some(recorded) = retry {
            return Ok(Ok(ScenarioRun {
                ordinal: position(recorded.control_entry, &view),
                rehearsed: None,
                recorded,
            }));
        }
        let ordinal = view.intents.len() + 1;
        let through = view.intents.len();
        let candidate = match scratch_request(intent.clone(), &capability)? {
            Ok(candidate) => candidate,
            Err(refusal) => {
                return Ok(Err(in_scenario(name, view.body.fork_at, ordinal, refusal)));
            }
        };
        let scenario = match self.materialize_with(
            view,
            through,
            ScenarioReplay::Protected,
            vec![candidate],
        )? {
            Ok(scenario) => scenario,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let rehearsed = *scenario.entries.last().ok_or_else(|| {
            BookError::Kernel(fa_journal::KernelError::Corrupt(
                "a scenario rehearsal posted no entry for its intent".into(),
            ))
        })?;
        Ok(self
            .record_scenario_intent(capability, name, intent)?
            .map(|recorded| ScenarioRun {
                ordinal,
                rehearsed: (!recorded.already_recorded).then_some(rehearsed),
                recorded,
            }))
    }

    /// Rehearse every batch member against the same ordered scenario history,
    /// then retain all members in one immutable Plan control. A late refusal
    /// publishes neither the invoice nor any of its inventory relief.
    pub fn run_batch_in_scenario(
        &mut self,
        capability: fa_journal::Capability,
        name: &str,
        batch: fa_journal::PostBatch,
    ) -> Outcome<ScenarioBatchRun> {
        let retry = match self.admit_scenario_batch(name, &batch, &capability)? {
            Ok(retry) => retry,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(view) = self.scenario_internal(name)? else {
            return Ok(Err(unknown(name)));
        };
        if let Some(recorded) = retry {
            let ordinal = view
                .intents
                .iter()
                .position(|member| member.record == recorded.control_entry)
                .ok_or_else(|| {
                    fa_journal::KernelError::Corrupt(
                        "a recorded scenario batch is absent from its history".into(),
                    )
                })?
                + 1;
            return Ok(Ok(ScenarioBatchRun {
                recorded,
                ordinal,
                rehearsed: Vec::new(),
            }));
        }
        let through = view.intents.len();
        let ordinal = through + 1;
        let mut candidates = Vec::with_capacity(batch.members().len());
        for (index, member) in batch.members().iter().enumerate() {
            match scratch_request(member.clone(), &capability)? {
                Ok(request) => candidates.push(request),
                Err(refusal) => {
                    return Ok(Err(in_scenario(
                        name,
                        view.body.fork_at,
                        ordinal + index,
                        refusal,
                    )));
                }
            }
        }
        let scenario =
            match self.materialize_with(view, through, ScenarioReplay::Protected, candidates)? {
                Ok(scenario) => scenario,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let rehearsed = scenario.entries[through..].to_vec();
        if rehearsed.len() != batch.members().len() {
            return Err(fa_journal::KernelError::Corrupt(
                "a scenario batch rehearsal did not post every member".into(),
            )
            .into());
        }
        Ok(self
            .record_scenario_batch(capability, name, batch)?
            .map(|recorded| ScenarioBatchRun {
                ordinal,
                rehearsed: if recorded.already_recorded {
                    Vec::new()
                } else {
                    rehearsed
                },
                recorded,
            }))
    }

    /// The ledger-level difference the scenario `name` makes over `periods`:
    /// trunk as known at the fork sequence against the materialization, per
    /// (account, unit), stock balances or (`activity`) period movement.
    /// Requires current whole-book Read. Only changed rows are listed and
    /// amounts are exact.
    pub fn scenario_diff(
        &mut self,
        capability: &Capability,
        name: &str,
        periods: &[String],
        activity: bool,
    ) -> Outcome<ScenarioDiff> {
        let view = match self.scenario_for_read(capability, name)? {
            Ok(view) => view,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let fork_at = view.body.fork_at;
        let trunk = if activity {
            self.period_activity_internal(periods, Some(fork_at))?
        } else {
            self.trial_balance_at_internal(periods, Some(fork_at))?
        };
        let through = view.intents.len();
        self.diff_view(view, through, &trunk, periods, activity)
    }

    /// The diff of `view`'s materialization through its first `through`
    /// intents against `trunk` (trunk as known at the fork, over the same
    /// periods): what [`Book::scenario_diff`] reports and a certificate
    /// replays.
    fn diff_view(
        &mut self,
        view: ScenarioView,
        through: usize,
        trunk: &TrialBalance,
        periods: &[String],
        activity: bool,
    ) -> Outcome<ScenarioDiff> {
        self.diff_view_with_replay(
            view,
            through,
            trunk,
            periods,
            activity,
            ScenarioReplay::Protected,
        )
    }

    fn diff_view_with_replay(
        &mut self,
        view: ScenarioView,
        through: usize,
        trunk: &TrialBalance,
        periods: &[String],
        activity: bool,
        replay: ScenarioReplay,
    ) -> Outcome<ScenarioDiff> {
        let fork_at = view.body.fork_at;
        let scenario = match self.materialize_with_replay(view, through, replay)? {
            Ok(scenario) => scenario,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let other = if activity {
            scenario.book.period_activity_internal(periods, None)?
        } else {
            scenario.book.trial_balance_at_internal(periods, None)?
        };
        let rows = diff_rows(trunk, &other)?;
        let view = &scenario.view;
        let records: Vec<[u8; 16]> = view
            .intents
            .iter()
            .take(through)
            .map(|planned| planned.record.0.to_le_bytes())
            .collect();
        let parts: Vec<&[u8]> = records.iter().map(<[u8; 16]>::as_slice).collect();
        Ok(Ok(ScenarioDiff {
            name: view.body.name.clone(),
            scenario: view.vid,
            body_digest: view.body.digest()?,
            intents_digest: domain_digest(INTENTS_DOMAIN, &parts),
            intents: through,
            fork_at,
            from: view.body.from,
            period_rule: view.body.period_rule,
            recorded_period_states: scenario.recorded_period_states,
            assumptions: view.assumptions.clone(),
            periods: other.periods.clone(),
            activity,
            seq_map_digest: scenario.map.digest()?,
            scenario_known_at: other.known_at,
            rows,
        }))
    }
}

/// An intent as the scratch book posts it: under an embedded capability of
/// its planner holding only the posting operations that planner actually
/// carried: `post`, `post_softclosed`, `post_closed`, `reconcile` and, for a
/// Revision case's Revision entries, `restate`. It keeps `read` exactly when
/// the planner may read the whole book: a refusal then names the entry it
/// is about. A class whose law reads that history, such as a prior-period
/// adjustment's retained-earnings role check, is refused without it. Period
/// exceptions and protected cash therefore retain their native admission
/// without granting close or any unrelated authority. The
/// planner's own authority (ops, ceilings, scope caveats, currency and
/// revocation) was admitted on trunk when the
/// intent was recorded, as a dry run of it is. The scratch book is the
/// scenario's review copy, where an Agent's trunk-write denial (a rule about
/// the real trunk) does not apply; every posting law does, and the intent's
/// own approvals are evaluated there, including the original preparer's
/// profile-dependent separation of duties and an Agent's extra Human
/// approver requirement.
fn scratch_request(
    intent: fa_journal::PostIntent,
    planner: &fa_journal::Capability,
) -> Outcome<PostRequest> {
    let proposal = intent.proposal();
    let principal = proposal.principal_ref;
    let source_bound_fx = proposal.class != fa_model::EntryClass::REVERSAL
        && proposal.base_totals.as_ref().is_some_and(|totals| {
            matches!(
                fa_journal::FxLawId::from_oid(&totals.fx_law_oid),
                Some(
                    fa_journal::FxLawId::SettlementCarryingBasis
                        | fa_journal::FxLawId::SettlementAllocatedCarrying
                        | fa_journal::FxLawId::SettlementSpotCarrying
                        | fa_journal::FxLawId::CarryingTransfer
                )
            )
        });
    let observes_roles = proposal.class == fa_model::EntryClass::CLOSING
        || source_bound_fx
        || proposal.extensions.iter().any(|(tag, _)| {
            matches!(
                *tag,
                fa_model::entry::PRIOR_PERIOD_ADJUSTMENT_EXTENSION
                    | fa_model::entry::LOT_DISPOSAL_EXTENSION
                    | fa_model::entry::FX_REVALUATION_EXTENSION
                    | fa_model::entry::FX_SETTLEMENT_VALUATION_EXTENSION
                    | fa_model::entry::FX_SETTLEMENT_TERMS_EXTENSION
                    | fa_model::entry::ASSET_CHARGE_EXTENSION
            )
        });
    let reads_book = fa_policy::admit_read(planner, principal, proposal.book_id)
        .and_then(|()| fa_policy::reach(planner, &fa_policy::Reach::whole_book(true), None));
    if observes_roles && let Err(denial) = &reads_book {
        return Ok(Err(fa_journal::policy::refusal(denial)));
    }
    // These are the only additional operations used by the batchable
    // posting classes and a Revision case's Revision entries (`restate`).
    // A dedicated Closing scenario is a Locked-period case rehearsal. It
    // retains Read/Restate, never Close or permission to publish on trunk.
    let mut ops: Vec<fa_policy::Op> = [
        fa_policy::Op::Post,
        fa_policy::Op::PostSoftclosed,
        fa_policy::Op::PostClosed,
        fa_policy::Op::Reconcile,
        fa_policy::Op::Restate,
    ]
    .into_iter()
    .filter(|op| planner.ops().contains(op))
    .collect();
    if reads_book.is_ok() {
        ops.push(fa_policy::Op::Read);
    }
    let capability = scratch_capability(planner, &ops)?;
    let approvals = intent.approvals().to_vec();
    Ok(Ok(PostRequest {
        proposal: intent.proposal().clone(),
        approvals,
        capability,
        plan_certificate: None,
    }))
}

/// Rehearse authority already admitted on the source book without losing
/// the preparer's identity for separation of duties. An Agent may write
/// only this isolated store under a Human capability with an Agent operator;
/// its effective SoD profile remains Agent. System capabilities keep their
/// own profile and operations.
fn scratch_capability(
    planner: &fa_journal::Capability,
    ops: &[fa_policy::Op],
) -> Result<fa_journal::Capability, fa_journal::KernelError> {
    let profile = match planner.profile() {
        fa_policy::Profile::Agent => fa_policy::Profile::Human,
        profile => profile,
    };
    fa_journal::Capability::new(planner.holder(), profile, ops, planner.holder())
        .and_then(|capability| {
            if profile == fa_policy::Profile::Human {
                capability.with_operator_kind(planner.operator_kind())
            } else {
                Ok(capability)
            }
        })
        .map_err(|error| fa_journal::KernelError::Corrupt(error.to_string()))
}

/// Every (account, unit) whose debits or credits differ, by account code
/// then unit, with the exact change in its net balance: trunk is the
/// before side and the scenario the after side of
/// [`crate::ledger_diff::trial_balance_changes`].
fn diff_rows(
    trunk: &TrialBalance,
    scenario: &TrialBalance,
) -> Result<Vec<ScenarioDiffRow>, BookError> {
    Ok(crate::ledger_diff::trial_balance_changes(trunk, scenario)?
        .into_iter()
        .map(|change| ScenarioDiffRow {
            account: change.account,
            code: change.code,
            name: change.name,
            unit_id: change.unit_id,
            trunk_debits: change.before_debits,
            trunk_credits: change.before_credits,
            scenario_debits: change.after_debits,
            scenario_credits: change.after_credits,
            delta: change.delta,
            trunk_debits_pending: change.before_debits_pending,
            trunk_credits_pending: change.before_credits_pending,
            scenario_debits_pending: change.after_debits_pending,
            scenario_credits_pending: change.after_credits_pending,
            pending_delta: change.pending_delta,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use fa_model::AccountType;
    use fa_registers::TbRow;

    fn row(code: &str, unit: u32, debits: i128, credits: i128) -> TbRow {
        TbRow {
            account: VId(code.bytes().fold(0u128, |a, b| a * 256 + u128::from(b))),
            code: code.into(),
            name: code.into(),
            account_type: AccountType::ASSET,
            unit_id: unit,
            debits,
            credits,
            debits_pending: 0,
            credits_pending: 0,
        }
    }

    fn tb(rows: Vec<TbRow>) -> TrialBalance {
        TrialBalance {
            periods: vec!["FY2026-P03".into()],
            known_at: CommitSeq(9),
            effective_through: None,
            activity: false,
            rows,
            unit_totals: BTreeMap::new(),
            pending_unit_totals: BTreeMap::new(),
        }
    }

    #[test]
    fn a_diff_lists_exactly_the_changed_cells_with_their_signed_net_change() {
        let trunk = tb(vec![
            row("1000", 1, 500, 100),
            row("4000", 1, 0, 400),
            row("6000", 1, 70, 0),
        ]);
        let scenario = tb(vec![
            row("1000", 1, 750, 100),
            row("4000", 1, 0, 650),
            row("6000", 1, 70, 0),
            row("1000", 2, 5, 0),
        ]);
        let rows = diff_rows(&trunk, &scenario).unwrap();
        let summary: Vec<(&str, u32, i128)> = rows
            .iter()
            .map(|r| (r.code.as_str(), r.unit_id, r.delta))
            .collect();
        assert_eq!(
            summary,
            [("1000", 1, 250), ("1000", 2, 5), ("4000", 1, -250)]
        );
        assert_eq!(
            (rows[1].trunk_debits, rows[1].trunk_credits),
            (0, 0),
            "a cell only the scenario has starts from zero on trunk"
        );
        assert!(
            diff_rows(&trunk, &trunk).unwrap().is_empty(),
            "no intents, no difference"
        );
        let vanished = tb(vec![row("1000", 1, 500, 100), row("4000", 1, 0, 400)]);
        let rows = diff_rows(&trunk, &vanished).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].code.as_str(), rows[0].delta), ("6000", -70));
    }

    #[test]
    fn a_pending_only_change_is_a_changed_row() {
        let trunk = tb(vec![row("1000", 1, 500, 100)]);
        let mut held = row("1000", 1, 500, 100);
        held.debits_pending = 40;
        let scenario = tb(vec![held]);
        let rows = diff_rows(&trunk, &scenario).unwrap();
        assert_eq!(
            rows.len(),
            1,
            "a reservation the scenario makes is a change"
        );
        assert_eq!((rows[0].delta, rows[0].pending_delta), (0, 40));
        assert_eq!(rows[0].scenario_debits_pending, 40);
    }

    #[test]
    fn a_diff_refuses_rather_than_wraps_an_out_of_range_net() {
        let trunk = tb(vec![row("1000", 1, 0, 0)]);
        let scenario = tb(vec![row("1000", 1, i128::MIN, 1)]);
        assert!(diff_rows(&trunk, &scenario).is_err());
    }

    #[test]
    fn open_for_scenario_diff_notice_and_v2_output_bind_recorded_period_states() {
        let base = ScenarioDiff {
            name: "but-for".into(),
            scenario: VId(77),
            body_digest: [1; 32],
            intents_digest: [2; 32],
            intents: 1,
            fork_at: CommitSeq(12),
            from: Some(DateDay::from_ymd(2025, 7, 1).unwrap()),
            period_rule: fa_journal::scenario::ScenarioPeriodRule::AsRecorded,
            recorded_period_states: Vec::new(),
            assumptions: vec![Oid([3; 32])],
            periods: vec!["FY2025-P07".into()],
            activity: false,
            seq_map_digest: [4; 32],
            scenario_known_at: CommitSeq(15),
            rows: Vec::new(),
        };
        assert_eq!(base.period_rule_notice(), None);
        let v1_bytes = certificate::output_bytes(&base).unwrap();
        assert!(
            v1_bytes
                .windows(SCENARIO_DIFF_OUTPUT_FORMAT.len())
                .any(|w| w == SCENARIO_DIFF_OUTPUT_FORMAT.as_bytes())
        );

        let opened = ScenarioDiff {
            period_rule: fa_journal::scenario::ScenarioPeriodRule::OpenForScenario,
            recorded_period_states: vec![
                ("FY2025-P07".into(), fa_time::PeriodState::Closed),
                ("FY2025-P08".into(), fa_time::PeriodState::Locked),
            ],
            ..base
        };
        let notice = opened.period_rule_notice().expect("notice required");
        assert!(notice.starts_with("Periods from 2025-07-01 are treated as open in this scenario"));
        assert!(notice.contains("FY2025-P07=Closed"));
        assert!(notice.contains("FY2025-P08=Locked"));
        let v2_bytes = certificate::output_bytes(&opened).unwrap();
        assert_ne!(v1_bytes, v2_bytes);
        assert!(
            v2_bytes
                .windows(certificate::OUTPUT_FORMAT_PERIOD_RULE.len())
                .any(|w| w == certificate::OUTPUT_FORMAT_PERIOD_RULE.as_bytes())
        );
    }
}
