//! Canon posting rules on the facade (plan §10.3, bead fa-c34). A rule is
//! compiled against the book's unit registry and evaluated over a recorded
//! REA event by [`fa_canon`], which is pure. A rule version is journaled by
//! `fa rule propose` ([`fa_journal::rule`]), addressed by its IR digest.
//!
//! A version is not activated by being proposed: `fa rule activate` plans
//! an activation from a date, two independent Human approvers approve its
//! proposal, and its commit binds the rule's name to the version from that
//! date ([`fa_journal::rule::activate_rule_version`]). A derivation can be
//! prepared for ordinary posting review ([`AsyncBook::prepare_rule_entry`])
//! or posted immediately ([`AsyncBook::derive_rule_entry`]). The kernel
//! re-runs the version in force on the entry's date over the event and its
//! recorded inputs inside the commit, and posts only what it derives
//! (FA-INV-05 `rule-reproduction`).

use asupersync::fs::Vfs;
use fa_journal::genesis::BookContext;
use fa_journal::refusal::Refusal;
use fa_policy::Capability;
use fa_time::DateDay;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::{AsyncBook, BookError, Outcome};

pub use fa_canon::excise_at_entry::{
    CombinedContainerDerivation, CombinedContainerError, ExciseAtEntryDerivation,
    ExciseAtEntryError, ExciseAtEntryInputs, ExciseAtEntryRule, ExciseAtEntryRuleSpec,
    ExciseCreditBasis, ExciseCreditEntitlement, ExciseCreditStatus, ExciseRate, ExciseTreatment,
    LotExciseDeclaration, LotExciseOutcome, LotTaxability,
    evaluate_container_landed_cost_with_excise, evaluate_excise_at_entry,
};
pub use fa_canon::landed_cost::{
    LandedCostAllocationSpec, LandedCostBacktestReport, LandedCostBasis,
    LandedCostComponentAllocation, LandedCostComponentInput, LandedCostComponentKind,
    LandedCostComponentSpec, LandedCostContainer, LandedCostDerivation, LandedCostError,
    LandedCostInputs, LandedCostLot, LandedCostLotShare, LandedCostRule, LandedCostRuleSpec,
    LandedCostValueInput, LandedCostValueSpec, LandedCostVersionBacktest, backtest_container,
    backtest_container_with_inputs, evaluate_landed_cost,
};
pub use fa_canon::{
    AuthorityError, AuthorityGrant, CANON_INPUTS_DOMAIN, CanonError, CompiledRule, Dependencies,
    Derivation, DerivedLeg, EvalError, InputDecl, InputType, InputValue, Inputs, IrError,
    MAX_SOURCE_BYTES, Produces, RuleAuthority, RuleIntentError, RuleIntentKind, decode_inputs,
    encode_inputs, evaluate, validate_authority,
};
pub use fa_journal::refusal::code::CANON_RULE;
pub use fa_journal::rule::{
    RULE_ACTIVATION_PLAN_DOMAIN, RULE_WITHDRAWAL_PLAN_DOMAIN, RuleActivated, RuleActivationPlan,
    RuleBatchInputs, RuleBinding, RuleBindings, RuleDerivation, RuleNameRow,
    RuleTimelineVerification, RuleVersionRecorded, RuleVersionRow, RuleVersionSpec,
    RuleWithdrawalPlan, RuleWithdrawn, derived_legs, evaluation_refusal, rule_derived_proposal,
    rule_refusal,
};

/// What the journal's record of a rule change says of the changes it takes
/// back; `None` when it takes back none.
fn takes_back(displaces: &RuleBindings) -> Option<String> {
    let first = displaces.0.first()?;
    Some(format!(
        "takes back {} recorded change(s) from {} on",
        displaces.0.len(),
        first.effective_from.render()
    ))
}

/// Compile `source` against this book's registered units.
pub fn compile_rule(context: &BookContext, source: &str) -> Result<CompiledRule, Refusal> {
    fa_canon::compile(source, &context.units).map_err(|error| rule_refusal(&error))
}

/// A typed business operation must invoke a rule in its declared family.
/// The rule's immutable produced class is also checked by native reproduction.
pub fn rule_intent_refusal(rule: &CompiledRule, error: &RuleIntentError) -> Refusal {
    Refusal::new(
        fa_journal::refusal::code::CANON_RULE,
        fa_journal::refusal::exit::REFUSAL,
        format!("rule {} v{}: {error}", rule.name(), rule.version()),
        "plan §10.2 / Appendix B (Accrue and Defer use the Adjusting rule family)",
        "select an activated rule declared produces Adjusting; use fa rule show <ir_digest> to inspect its class and declared inputs",
    )
}

/// Display metadata for one member of a prepared automatic derivation.
/// The native batch carries and independently verifies the rule identities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleBatchMember {
    pub name: String,
    pub ir_digest: [u8; 32],
}

/// Every applicable rule over one recorded event with its exact inputs, prepared at
/// one admitted book prefix. No entry has been published. Pass `batch` to
/// native batch planning or posting; the kernel rechecks complete selection,
/// and it accepts a group without a rule only when that rule's run is on
/// record as producing no entry. Record `without_entry` first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedRuleBatch {
    pub event_code: String,
    pub rules: Vec<RuleBatchMember>,
    /// The entries to post, one per member of `rules`; `None` when no
    /// matching rule produces one.
    pub batch: Option<fa_intents::PostBatch>,
    pub without_entry: Vec<RuleWithoutEntry>,
    /// Rules that read this kind of event and left force before its date.
    /// They post nothing for it, so a caller says so.
    pub lapsed: Vec<fa_journal::rule::LapsedRule>,
}

impl PreparedRuleBatch {
    /// Why `batch` cannot be planned or drafted yet: a rule without an entry
    /// whose run is not on record. Planning and drafting write no record.
    #[must_use]
    pub fn unrecorded(&self) -> Option<Refusal> {
        let run = self
            .without_entry
            .iter()
            .find(|run| run.recorded_at.is_none())?;
        Some(Refusal::new(
            fa_journal::refusal::code::CANON_RULE,
            fa_journal::refusal::exit::REFUSAL,
            format!(
                "{}, and its run is not on record yet, so the group for this event is incomplete",
                run.reason()
            ),
            "plan §5.8 / §10.3 (one atomic event derivation over the complete selected rule population)",
            format!(
                "someone who may post records the run with fa rule derive --rule {} --event {} (add its --input values); then plan the rest",
                fa_journal::evidence::hex(&run.run.ir_digest),
                run.event_code
            ),
        ))
    }
}

/// A rule version whose legs all come to zero for an event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleWithoutEntry {
    pub name: String,
    pub version: u32,
    pub event_code: String,
    pub run: fa_journal::rule::RuleNoEntrySpec,
    /// The derivation's key, which its entry would have carried.
    pub key: Vec<u8>,
    /// Where the run is on record; `None` until it is.
    pub recorded_at: Option<CommitSeq>,
}

impl RuleWithoutEntry {
    #[must_use]
    pub fn reason(&self) -> String {
        format!(
            "every leg of rule {} v{} comes to zero for event {}",
            self.name, self.version, self.event_code
        )
    }
}

/// What `rule` derives from the event: its canonical inputs and the result.
fn derive_from(
    book: &BookContext,
    rule: &CompiledRule,
    event: &fa_journal::rea::EventRow,
    inputs: &Inputs,
) -> Result<(Vec<u8>, fa_canon::Derivation), Refusal> {
    encode_inputs(rule, inputs)
        .and_then(|bytes| Ok((bytes, evaluate(rule, &event.spec, inputs)?)))
        .map_err(|error| evaluation_refusal(book, rule, &event.spec.code, &error))
}

/// Stable member identity shared by explicit and automatic derivation.
/// Preserve the existing CLI v1 domain and 64-byte hex keys so adopting
/// atomic derivation cannot duplicate earlier separately recorded entries.
pub fn default_derivation_key(
    rule: &CompiledRule,
    event: VId,
    inputs: &Inputs,
) -> Result<String, EvalError> {
    fa_journal::rule::default_derivation_key(rule, event, inputs)
}

/// A prepared derivation, moved to the place its caller names: after the
/// reversal of an earlier entry of the same rule and event, or beside that
/// entry (bead fa-r8zg.38). The place gives the entry a key of its own, or
/// it would pass for a retry of the first derivation, unless `keep_key` says
/// the caller chose the key. The kernel judges the place when it posts.
pub fn derivation_in_place(
    intent: &fa_intents::PostIntent,
    place: fa_model::DocumentPlaceAction,
    keep_key: bool,
) -> Result<fa_intents::PostIntent, BookError> {
    let corrupt = |error: &dyn std::fmt::Display| {
        fa_journal::KernelError::Corrupt(format!("the place of a rule derivation: {error}"))
    };
    let mut proposal = intent.proposal().clone();
    let mut claim = proposal
        .document_claim()
        .map_err(|error| corrupt(&error))?
        .ok_or_else(|| corrupt(&"the derivation names no event"))?;
    claim.action = place;
    proposal
        .set_document_claim(&claim)
        .map_err(|error| corrupt(&error))?;
    if !keep_key && let Some((name, entry)) = place.named() {
        let key = fa_model::placed_document_key(&proposal.idempotency_key, name, entry);
        proposal.idempotency_key = fa_journal::evidence::hex(&key).into_bytes();
    }
    Ok(
        fa_intents::PostIntent::rule_derived(proposal, intent.approvals().to_vec())
            .map_err(|error| corrupt(&error))?,
    )
}

/// A named-source factory cannot reveal private rule declarations, event
/// values, or evaluated amounts through a failed derivation's diagnostics.
fn draft_derivation_refusal() -> Refusal {
    Refusal::new(
        CANON_RULE,
        fa_journal::refusal::exit::REFUSAL,
        "the selected rule and event cannot produce an admitted draft entry with these inputs",
        "plan §10.3 / §15.2; fa-txgy.7 (named-source derivation discloses only admitted posting effects)",
        "ask an authorized reviewer to verify the selected rule, event, activation and inputs",
    )
}

fn draft_source_corrupt() -> fa_journal::KernelError {
    fa_journal::KernelError::Corrupt(
        "the selected rule or event source failed integrity validation".into(),
    )
}

fn redact_draft_source_error(error: fa_journal::KernelError) -> fa_journal::KernelError {
    match error {
        fa_journal::KernelError::Corrupt(_) => draft_source_corrupt(),
        other => other,
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Admit `capability` to change rules before anything is observed.
    pub fn admit_rule_change(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
    ) -> Outcome<()> {
        self.query(cx, |db, book| {
            Ok(
                match fa_journal::rule::admit_rule_change(db, book, principal, capability)? {
                    Some(refusal) => Err(refusal),
                    None => Ok(()),
                },
            )
        })
    }

    /// Journal a rule version under `rule_change` authority; the kernel
    /// compiles the source itself. A retry of the key, or a source whose IR
    /// the book already holds, writes nothing.
    pub async fn propose_rule_version(
        &mut self,
        cx: &PurposeContexts,
        source: &str,
        principal: VId,
        key: &[u8],
        capability: &Capability,
    ) -> Outcome<RuleVersionRecorded> {
        let description = self.seal_text(cx, "propose rule version")?;
        Ok(fa_journal::rule::propose_rule_version(
            &mut self.db,
            cx,
            &self.context,
            source,
            principal,
            key,
            description,
            capability,
        )
        .await?)
    }

    /// Plan activating the version `ir_digest` from `effective_from` under
    /// `capability`, with the description sealed once. Nothing is written.
    pub fn plan_rule_activation(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        ir_digest: &[u8; 32],
        effective_from: DateDay,
        key: &[u8],
    ) -> Outcome<RuleActivationPlan> {
        let text = format!(
            "activate rule version {} from {}",
            fa_journal::evidence::hex(ir_digest),
            effective_from.render()
        );
        let description = self.seal_text(cx, &text)?;
        let mut planned = self.query(cx, |db, book| {
            Ok(fa_journal::rule::plan_rule_activation(
                db,
                book,
                capability,
                ir_digest,
                effective_from,
                key,
                description,
            )?)
        })?;
        if let Ok(plan) = &mut planned
            && let Some(more) = takes_back(&plan.displaces)
        {
            plan.description = self.seal_text(cx, &format!("{text}; {more}"))?;
        }
        Ok(planned)
    }

    /// The record that last changed the timeline of the rule `name`, read
    /// under the authority that plans the next change; `None` before its first
    /// activation. No two changes of a name follow the same record.
    pub fn rule_changed_at(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
    ) -> Outcome<Option<CommitSeq>> {
        self.query(cx, |db, book| {
            if let Err(refusal) = fa_journal::rule::admit_rule_activation(db, book, capability)? {
                return Ok(Err(refusal));
            }
            let head = db.frontier().map_err(fa_journal::KernelError::from)?;
            Ok(Ok(
                fa_journal::rule::rule_name_at(db, book, name, head)?.map(|(_, changed)| changed)
            ))
        })
    }

    /// The rule a planned activation puts in force, under the authority that
    /// plans it, so the plan can show approvers what they allow.
    pub fn rule_to_activate(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        ir_digest: &[u8; 32],
    ) -> Outcome<CompiledRule> {
        self.query(cx, |db, book| {
            if let Err(refusal) = fa_journal::rule::admit_rule_activation(db, book, capability)? {
                return Ok(Err(refusal));
            }
            let head = db.frontier().map_err(fa_journal::KernelError::from)?;
            Ok(
                fa_journal::rule::rule_version_at(db, book, ir_digest, head)?
                    .map(|version| version.rule)
                    .ok_or_else(|| fa_journal::rule::unknown_version(ir_digest)),
            )
        })
    }

    /// Plan activating the version `ir_digest` from `effective_from` through
    /// `effective_until`, inclusive, as [`Self::plan_rule_activation`] does
    /// without an end date. Approvals bind the whole range.
    pub fn plan_rule_activation_until(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        ir_digest: &[u8; 32],
        effective_from: DateDay,
        effective_until: DateDay,
        key: &[u8],
    ) -> Outcome<RuleActivationPlan> {
        let text = format!(
            "activate rule version {} from {} through {}",
            fa_journal::evidence::hex(ir_digest),
            effective_from.render(),
            effective_until.render()
        );
        let description = self.seal_text(cx, &text)?;
        let mut planned = self.query(cx, |db, book| {
            Ok(fa_journal::rule::plan_rule_activation_until(
                db,
                book,
                capability,
                ir_digest,
                effective_from,
                Some(effective_until),
                key,
                description,
            )?)
        })?;
        if let Ok(plan) = &mut planned
            && let Some(more) = takes_back(&plan.displaces)
        {
            plan.description = self.seal_text(cx, &format!("{text}; {more}"))?;
        }
        Ok(planned)
    }

    /// Plan taking `rule_name` out of force from `effective_from` for the
    /// recorded `reason`, with the description sealed once (bead
    /// fa-r8zg.37). Nothing is written.
    pub fn plan_rule_withdrawal(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        rule_name: &str,
        effective_from: DateDay,
        reason: &str,
        key: &[u8],
    ) -> Outcome<RuleWithdrawalPlan> {
        // The control binds the reason by digest; the journal holds its words
        // here. The name stays out: with a long one the text would not fit.
        let text = format!("rule withdrawn from {}: {reason}", effective_from.render());
        let description = self.seal_text(cx, &text)?;
        let mut planned = self.query(cx, |db, book| {
            Ok(fa_journal::rule::plan_rule_withdrawal(
                db,
                book,
                capability,
                rule_name,
                effective_from,
                reason,
                key,
                description,
            )?)
        })?;
        if let Ok(plan) = &mut planned
            && let Some(more) = takes_back(&plan.displaces)
        {
            plan.description = self.seal_text(cx, &format!("{text}; {more}"))?;
        }
        Ok(planned)
    }

    /// Commit a planned withdrawal under `capability` and the cited
    /// `approvals`, the same `rule-activate` SoD row an activation needs.
    /// The same plan committed again returns its record.
    pub async fn withdraw_rule_name(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        plan: RuleWithdrawalPlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<RuleWithdrawn> {
        Ok(fa_journal::rule::withdraw_rule_name(
            &mut self.db,
            cx,
            &self.context,
            capability,
            plan,
            approvals,
        )
        .await?)
    }

    /// Commit a planned activation under `capability` and the cited
    /// `approvals` (the `rule-activate` SoD row: two independent Human
    /// approvers). The same plan committed again returns its record.
    pub async fn activate_rule_version(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        plan: RuleActivationPlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<RuleActivated> {
        Ok(fa_journal::rule::activate_rule_version(
            &mut self.db,
            cx,
            &self.context,
            capability,
            plan,
            approvals,
        )
        .await?)
    }

    /// Prepare the exact entry the version `ir_digest` derives from the
    /// recorded `event` and `inputs`, under whole-book read authority.
    /// The sealed intent retains the rule's class, event evidence and inputs;
    /// nothing is journaled. Ordinary planning and commit independently check
    /// current posting authority, activation and reproduction of the rule.
    pub fn prepare_rule_entry(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &Inputs,
        key: &[u8],
    ) -> Outcome<fa_intents::PostIntent> {
        self.prepare_rule_entry_for(cx, capability, None, ir_digest, event, inputs, key)
    }

    /// Prepare a Canon derivation for a typed business operation.
    /// Accrue and Defer require the Adjusting family before evaluating any
    /// input or sealing a proposal. The rule owns the legs, effective date,
    /// evidence and reversal schedule; callers cannot override those effects.
    /// The result uses the ordinary RuleDerived bytes and native planning law.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_rule_intent(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        kind: RuleIntentKind,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &Inputs,
        key: &[u8],
    ) -> Outcome<fa_intents::PostIntent> {
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Post,
            "preparing a rule-backed business intent",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.prepare_rule_entry_for(cx, capability, Some(kind), ir_digest, event, inputs, key)
    }

    /// Derive one explicitly named rule and event for the capability holder's
    /// own open draft. An explicit branch caveat and Post authority replace
    /// general Read only inside this factory. It returns admitted effects,
    /// never a rule source, event payload, catalog or reusable read authority.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_rule_entry_in_draft(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &Inputs,
        key: Option<&[u8]>,
    ) -> Outcome<fa_intents::PostIntent> {
        self.prepare_rule_entry_for_draft(cx, capability, name, None, ir_digest, event, inputs, key)
    }

    /// Prepare an Accrue or Defer in the same confined source boundary.
    /// The selected rule must produce Adjusting entries. Omitting `key` uses
    /// the ordinary selected-rule semantic key, computed without disclosing
    /// the rule's declaration or its encoded input schema to the caller.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_rule_intent_in_draft(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        kind: RuleIntentKind,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &Inputs,
        key: Option<&[u8]>,
    ) -> Outcome<fa_intents::PostIntent> {
        self.prepare_rule_entry_for_draft(
            cx,
            capability,
            name,
            Some(kind),
            ir_digest,
            event,
            inputs,
            key,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_rule_entry_for_draft(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        kind: Option<RuleIntentKind>,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &Inputs,
        key: Option<&[u8]>,
    ) -> Outcome<fa_intents::PostIntent> {
        let admission = match self.query(cx, |db, book| {
            Ok(fa_journal::draft::admit_sources(
                db, book, capability, name,
            )?)
        })? {
            Ok(admission) => admission,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if key.is_some_and(|key| {
            key.is_empty() || key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES
        }) {
            return Ok(Err(Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::refusal::exit::USAGE,
                "a selected-rule draft key must contain 1 to 64 bytes",
                "plan §4.9 (bounded semantic idempotency keys)",
                "omit the key to use the selected derivation's stable identity, or supply 1 to 64 bytes",
            )));
        }
        // Description text is returned inside the intent, so do not copy
        // private rule names, event codes or descriptions into this field.
        let description = self.seal_text(cx, "Selected rule derivation for draft review")?;
        self.query(cx, |db, book| {
            use fa_model::symbols::{label, property};

            let at = match admission.recheck(db, book)? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let Some(version) = fa_journal::rule::rule_version_at(db, book, ir_digest, at)
                .map_err(redact_draft_source_error)?
            else {
                return Ok(Err(draft_derivation_refusal()));
            };
            let rule = &version.rule;
            if let Some(kind) = kind
                && kind.validate_rule(rule).is_err()
            {
                return Ok(Err(draft_derivation_refusal()));
            }
            // `read_event` reconstructs the complete REA population. Only
            // this one named materialized Event belongs to the source grant.
            let Some(row) = db
                .vertex_at(event, at)
                .map_err(fa_journal::KernelError::from)?
            else {
                return Ok(Err(draft_derivation_refusal()));
            };
            if !row.labels.contains(&label::EVENT) {
                return Ok(Err(draft_derivation_refusal()));
            }
            let bytes = fa_journal::rows::bytes(&row, property::FA_PAYLOAD, "event payload")
                .map_err(redact_draft_source_error)?;
            let source = fa_model::EventSpec::decode(&bytes).map_err(|_| draft_source_corrupt())?;
            let digest = source.event_digest().map_err(|_| draft_source_corrupt())?;
            if fa_model::event_vid(book.book_id, &source.code) != event
                || fa_journal::rows::bytes(&row, property::BOOK_ID, "event book")
                    .map_err(redact_draft_source_error)?
                    != book.book_id.0
                || fa_journal::rows::bytes(&row, property::FA_DIGEST, "event digest")
                    .map_err(redact_draft_source_error)?
                    != digest
            {
                return Err(draft_source_corrupt().into());
            }
            let (inputs_bytes, derivation) = match encode_inputs(rule, inputs)
                .and_then(|bytes| Ok((bytes, evaluate(rule, &source, inputs)?)))
            {
                Ok(derived) => derived,
                Err(_) => return Ok(Err(draft_derivation_refusal())),
            };
            let Some(binding_row) = db
                .vertex_at(fa_model::rule_name_vid(book.book_id, rule.name()), at)
                .map_err(fa_journal::KernelError::from)?
            else {
                return Ok(Err(draft_derivation_refusal()));
            };
            let Some(binding) =
                RuleNameRow::decode(&binding_row).map_err(redact_draft_source_error)?
            else {
                return Err(draft_source_corrupt().into());
            };
            if binding.name != rule.name() {
                return Err(draft_source_corrupt().into());
            }
            if binding.bindings.in_force(derivation.effective) != Some(*ir_digest) {
                return Ok(Err(draft_derivation_refusal()));
            }
            let default_key;
            let key = match key {
                Some(key) => key,
                None => {
                    default_key = match default_derivation_key(rule, event, inputs) {
                        Ok(key) => key,
                        Err(_) => return Ok(Err(draft_derivation_refusal())),
                    };
                    default_key.as_bytes()
                }
            };
            let declared = fa_journal::genesis::read_book_spec(db)
                .map_err(redact_draft_source_error)?
                .ok_or_else(draft_source_corrupt)?;
            let Ok(entity) = fa_journal::entity::event_posting_entity(&declared, &source) else {
                return Ok(Err(draft_derivation_refusal()));
            };
            let proposal = match rule_derived_proposal(
                book,
                &RuleDerivation {
                    rule,
                    event,
                    entity,
                    inputs: &inputs_bytes,
                    derivation: &derivation,
                    evidence: &source.evidence,
                },
                capability.holder(),
                key,
                description,
            ) {
                Ok(proposal) => proposal,
                Err(_) => return Ok(Err(draft_derivation_refusal())),
            };
            if let Err(refusal) = admission.admit_derived_proposal(db, book, &proposal)? {
                return Ok(Err(refusal));
            }
            Ok(fa_intents::PostIntent::rule_derived(proposal, Vec::new())
                .map_err(|_| draft_derivation_refusal()))
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_rule_entry_for(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        kind: Option<RuleIntentKind>,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &Inputs,
        key: &[u8],
    ) -> Outcome<fa_intents::PostIntent> {
        let (rule, event_row, _) =
            match self.selected_rule_and_event(cx, capability, kind, ir_digest, event)? {
                Ok(selected) => selected,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let (inputs_bytes, derivation) =
            match derive_from(self.context(), &rule, &event_row, inputs) {
                Ok(derived) => derived,
                Err(refusal) => return Ok(Err(refusal)),
            };
        self.prepare_selected_rule_entry(
            cx,
            capability,
            &rule,
            &event_row,
            &inputs_bytes,
            &derivation,
            key,
        )
    }

    /// The named version's run over the event when it produces no entry;
    /// `None` when it derives one. Nothing is written: pass the run to
    /// [`Self::record_rule_no_entry`].
    pub fn rule_without_entry(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &Inputs,
        key: &[u8],
    ) -> Outcome<Option<RuleWithoutEntry>> {
        let (rule, event_row, at) =
            match self.selected_rule_and_event(cx, capability, None, ir_digest, event)? {
                Ok(selected) => selected,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let (inputs, derivation) = match derive_from(self.context(), &rule, &event_row, inputs) {
            Ok(derived) => derived,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if !derivation.legs.is_empty() {
            return Ok(Ok(None));
        }
        let run = fa_journal::rule::RuleNoEntrySpec {
            event,
            ir_digest: *ir_digest,
            inputs,
        };
        // A run on record stays the answer to its own repetition, whatever
        // became of the rule since. A new one must be lawful now, so that a
        // dry run never promises a record the kernel would refuse.
        let recorded_at = self.query(cx, |db, book| {
            let recorded = fa_journal::rule::rule_no_entry_at(db, book, event, ir_digest, at)?
                .filter(|recorded| recorded.spec == run)
                .map(|recorded| recorded.recorded_at);
            if recorded.is_none()
                && let Err(refusal) = fa_journal::rule::admits_no_entry_at(
                    db,
                    book,
                    &rule,
                    &event_row,
                    derivation.effective,
                    at,
                )?
            {
                return Ok(Err(refusal));
            }
            Ok(Ok(recorded))
        })?;
        let recorded_at = match recorded_at {
            Ok(recorded_at) => recorded_at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(Some(RuleWithoutEntry {
            name: rule.name().to_string(),
            version: rule.version(),
            event_code: event_row.spec.code,
            recorded_at,
            run,
            key: key.to_vec(),
        })))
    }

    /// Record that a rule ran over an event and produced no entry (plan
    /// §10.3), under the authority its entry would have needed. The kernel
    /// re-runs the rule; the same run again writes nothing.
    pub async fn record_rule_no_entry(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        run: &RuleWithoutEntry,
    ) -> Outcome<fa_journal::rule::RuleNoEntryRecorded> {
        let description = self.seal_text(cx, &format!("no entry: {}", run.reason()))?;
        Ok(fa_journal::rule::record_rule_no_entry(
            &mut self.db,
            cx,
            &self.context,
            &run.run,
            &run.key,
            description,
            capability,
        )
        .await?)
    }

    /// The named version and the event, under whole-book read authority, with
    /// the prefix the version was read at. A typed business operation also
    /// requires its rule family.
    fn selected_rule_and_event(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        kind: Option<RuleIntentKind>,
        ir_digest: &[u8; 32],
        event: VId,
    ) -> Outcome<(CompiledRule, fa_journal::rea::EventRow, CommitSeq)> {
        let built = self.query(cx, |db, book| {
            let at = match crate::subledger::admitted_at(db, book, capability, None)? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let Some(version) = fa_journal::rule::rule_version_at(db, book, ir_digest, at)? else {
                return Ok(Err(fa_journal::rule::unknown_version(ir_digest)));
            };
            Ok(Ok((version, at)))
        })?;
        let (version, at) = match built {
            Ok(found) => found,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Some(kind) = kind
            && let Err(error) = kind.validate_rule(&version.rule)
        {
            return Ok(Err(rule_intent_refusal(&version.rule, &error)));
        }
        let Some(event_row) = self.read_event(cx, event, None)? else {
            return Ok(Err(fa_journal::refusal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::refusal::exit::USAGE,
                format!("no event {:032x} in this book", event.0),
                "plan §4.1 Event",
                "fa event list names the recorded events",
            )));
        };
        Ok(Ok((version.rule, event_row, at)))
    }

    /// Prepare every matching active rule for an owned open draft using only
    /// its explicit Post source grant. No event code, rule declarations or
    /// catalog metadata are returned; every generated effect must be admitted
    /// before the complete automatic group can be disclosed. A matching rule
    /// requiring explicit inputs refuses the whole request.
    pub fn prepare_rule_batch_in_draft(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        event: VId,
    ) -> Outcome<fa_intents::PostBatch> {
        self.prepare_rule_batch_with_inputs_in_draft(
            cx,
            capability,
            name,
            event,
            &RuleBatchInputs::new(),
        )
    }

    /// Prepare the complete automatic group with explicit inputs scoped by
    /// rule name. Source declarations remain private; unknown scopes, missing
    /// values or any inadmissible member refuse the entire group.
    pub fn prepare_rule_batch_with_inputs_in_draft(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        event: VId,
        inputs: &RuleBatchInputs,
    ) -> Outcome<fa_intents::PostBatch> {
        let admission = match self.query(cx, |db, book| {
            Ok(fa_journal::draft::admit_sources(
                db, book, capability, name,
            )?)
        })? {
            Ok(admission) => admission,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let description = self.seal_text(cx, "Automatic rule derivation for draft review")?;
        self.query(cx, |db, book| {
            Ok(
                fa_journal::rule::prepare_automatic_rules_with_inputs_in_draft(
                    db,
                    book,
                    &admission,
                    event,
                    inputs,
                    description,
                )?,
            )
        })
    }

    /// Prepare all matching active rules as one atomic request. Matching
    /// rules that require explicit inputs refuse the whole request; nothing
    /// is skipped or published. The native selector is shared with batch
    /// verification, so a later activation cannot silently omit a member.
    pub fn prepare_rule_batch(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        event: VId,
    ) -> Outcome<PreparedRuleBatch> {
        self.prepare_rule_batch_selected(cx, capability, event, None)
    }

    /// Prepare the complete active selection with exact per-rule inputs.
    /// Every selected rule must receive all its declared values, and inputs
    /// for unselected rules are refused. The retained members bind these
    /// inputs for native planning, posting and subsequent offline replay.
    pub fn prepare_rule_batch_with_inputs(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        event: VId,
        inputs: &RuleBatchInputs,
    ) -> Outcome<PreparedRuleBatch> {
        self.prepare_rule_batch_selected(cx, capability, event, Some(inputs))
    }

    fn prepare_rule_batch_selected(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        event: VId,
        supplied: Option<&RuleBatchInputs>,
    ) -> Outcome<PreparedRuleBatch> {
        let selected = self.query(cx, |db, book| {
            let at = match crate::subledger::admitted_at(db, book, capability, None)? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            match supplied {
                Some(inputs) => Ok(fa_journal::rule::automatic_rules_with_inputs_at(
                    db, book, capability, event, inputs, at,
                )?),
                None => Ok(fa_journal::rule::automatic_rules_at(
                    db, book, capability, event, at,
                )?),
            }
        })?;
        let selected = match selected {
            Ok(selected) => selected,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let event_code = selected.event.spec.code.clone();
        let mut without_entry: Vec<RuleWithoutEntry> = selected
            .without_entry
            .into_iter()
            .map(|(version, recorded)| RuleWithoutEntry {
                name: version.rule.name().to_string(),
                version: version.rule.version(),
                event_code: event_code.clone(),
                run: recorded.spec,
                key: Vec::new(),
                recorded_at: Some(recorded.recorded_at),
            })
            .collect();
        let empty = Inputs::new();
        let mut members = Vec::with_capacity(selected.versions.len());
        let mut rules = Vec::with_capacity(selected.versions.len());
        let mut key_material = Vec::new();
        for version in &selected.versions {
            let rule = &version.rule;
            let inputs = supplied
                .and_then(|inputs| inputs.get(rule.name()))
                .unwrap_or(&empty);
            let key = match default_derivation_key(rule, selected.event.vid, inputs) {
                Ok(key) => key,
                Err(error) => {
                    return Ok(Err(evaluation_refusal(
                        self.context(),
                        rule,
                        &selected.event.spec.code,
                        &error,
                    )));
                }
            };
            let (inputs_bytes, derivation) =
                match derive_from(self.context(), rule, &selected.event, inputs) {
                    Ok(derived) => derived,
                    Err(refusal) => return Ok(Err(refusal)),
                };
            if derivation.legs.is_empty() {
                let admitted = self.query(cx, |db, book| {
                    Ok(fa_journal::rule::admits_no_entry_at(
                        db,
                        book,
                        rule,
                        &selected.event,
                        derivation.effective,
                        db.frontier().map_err(fa_journal::KernelError::from)?,
                    )?)
                })?;
                if let Err(refusal) = admitted {
                    return Ok(Err(refusal));
                }
                without_entry.push(RuleWithoutEntry {
                    name: rule.name().to_string(),
                    version: rule.version(),
                    event_code: event_code.clone(),
                    run: fa_journal::rule::RuleNoEntrySpec {
                        event,
                        ir_digest: rule.ir_digest(),
                        inputs: inputs_bytes,
                    },
                    key: key.into_bytes(),
                    recorded_at: None,
                });
                continue;
            }
            let intent = match self.prepare_selected_rule_entry(
                cx,
                capability,
                rule,
                &selected.event,
                &inputs_bytes,
                &derivation,
                key.as_bytes(),
            )? {
                Ok(intent) => intent,
                Err(refusal) => return Ok(Err(refusal)),
            };
            // Each component has a fixed width: a 32-byte IR digest and
            // the preserved 64-byte member key. Sealing salts and the
            // observation sequence never change the logical request key.
            key_material.extend_from_slice(&rule.ir_digest());
            key_material.extend_from_slice(key.as_bytes());
            rules.push(RuleBatchMember {
                name: rule.name().to_string(),
                ir_digest: rule.ir_digest(),
            });
            members.push(intent);
        }
        let key = fa_journal::evidence::hex(&fa_model::domain_digest(
            b"fa:automatic-rule-batch-key:v1",
            &[&selected.event.vid.0.to_le_bytes(), &key_material],
        ));
        let batch = if members.is_empty() {
            None
        } else {
            Some(
                fa_intents::PostBatch::automatic_rules(
                    selected.event.vid,
                    key.into_bytes(),
                    members,
                )
                .map_err(|error| {
                    fa_journal::KernelError::Corrupt(format!("automatic rule batch: {error}"))
                })?,
            )
        };
        without_entry.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Ok(PreparedRuleBatch {
            event_code,
            rules,
            batch,
            without_entry,
            lapsed: selected.lapsed,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_selected_rule_entry(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        rule: &CompiledRule,
        event_row: &fa_journal::rea::EventRow,
        inputs_bytes: &[u8],
        derivation: &fa_canon::Derivation,
        key: &[u8],
    ) -> Outcome<fa_intents::PostIntent> {
        let description = self.seal_text(
            cx,
            &format!(
                "rule {} v{} over event {}",
                rule.name(),
                rule.version(),
                event_row.spec.code
            ),
        )?;
        let entity =
            match fa_journal::entity::event_posting_entity(&self.spec(cx)?, &event_row.spec) {
                Ok(entity) => entity,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let proposal = match fa_journal::rule::rule_derived_proposal(
            &self.context,
            &fa_journal::rule::RuleDerivation {
                rule,
                event: event_row.vid,
                entity,
                inputs: inputs_bytes,
                derivation,
                evidence: &event_row.spec.evidence,
            },
            capability.holder(),
            key,
            description,
        ) {
            Ok(proposal) => proposal,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let intent =
            fa_intents::PostIntent::rule_derived(proposal, Vec::new()).map_err(|error| {
                fa_journal::KernelError::Corrupt(format!("rule-derived posting intent: {error}"))
            })?;
        Ok(Ok(intent))
    }

    /// Derive and post the rule's entry over a recorded event, under
    /// `capability` (whole-book read, then post). Preparation is shared with
    /// the review path; the kernel re-runs the derivation in the commit and
    /// refuses a version not in force on the entry's date.
    pub async fn derive_rule_entry(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &Inputs,
        key: &[u8],
    ) -> Outcome<fa_journal::Posted> {
        let intent = match self.prepare_rule_entry(cx, capability, ir_digest, event, inputs, key)? {
            Ok(intent) => intent,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.post_prepared_rule_entry(cx, capability, intent).await
    }

    /// Prepare and post a typed rule-backed Accrue or Defer operation.
    /// Native admission independently rechecks activation, reproduction,
    /// RuleAuthority, the scheduled reversal and the current caller's rights.
    #[allow(clippy::too_many_arguments)]
    pub async fn derive_rule_intent(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        kind: RuleIntentKind,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &Inputs,
        key: &[u8],
    ) -> Outcome<fa_journal::Posted> {
        let intent =
            match self.prepare_rule_intent(cx, capability, kind, ir_digest, event, inputs, key)? {
                Ok(intent) => intent,
                Err(refusal) => return Ok(Err(refusal)),
            };
        self.post_prepared_rule_entry(cx, capability, intent).await
    }

    async fn post_prepared_rule_entry(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        intent: fa_intents::PostIntent,
    ) -> Outcome<fa_journal::Posted> {
        self.post(
            cx,
            fa_journal::PostRequest {
                proposal: intent.proposal().clone(),
                approvals: intent.approvals().to_vec(),
                capability: capability.clone(),
                plan_certificate: None,
            },
        )
        .await
    }

    /// Every rule version at `known_at` (the head when `None`), under current
    /// whole-book read authority, with the prefix they were read at.
    pub fn rule_versions(
        &self,
        cx: &PurposeContexts,
        known_at: Option<CommitSeq>,
        capability: &Capability,
    ) -> Outcome<(CommitSeq, Vec<RuleVersionRow>)> {
        self.query(cx, |db, book| {
            let at = match crate::subledger::admitted_at(db, book, capability, known_at)? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            Ok(Ok((at, fa_journal::rule::rule_versions_at(db, book, at)?)))
        })
    }

    /// Every activated rule name and its bindings at `known_at`, under
    /// current whole-book read authority.
    pub fn rule_names(
        &self,
        cx: &PurposeContexts,
        known_at: Option<CommitSeq>,
        capability: &Capability,
    ) -> Outcome<(CommitSeq, Vec<RuleNameRow>)> {
        self.query(cx, |db, book| {
            let at = match crate::subledger::admitted_at(db, book, capability, known_at)? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            Ok(Ok((at, fa_journal::rule::rule_names_at(db, at)?)))
        })
    }

    /// The rule version addressed by `ir_digest` at `known_at`, if the book
    /// holds it, under current whole-book read authority.
    pub fn rule_version(
        &self,
        cx: &PurposeContexts,
        ir_digest: &[u8; 32],
        known_at: Option<CommitSeq>,
        capability: &Capability,
    ) -> Outcome<(CommitSeq, Option<RuleVersionRow>)> {
        self.query(cx, |db, book| {
            let at = match crate::subledger::admitted_at(db, book, capability, known_at)? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            Ok(Ok((
                at,
                fa_journal::rule::rule_version_at(db, book, ir_digest, at)?,
            )))
        })
    }
}
