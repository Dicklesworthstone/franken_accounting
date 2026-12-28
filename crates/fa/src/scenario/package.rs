//! Privilege-safe counterfactual scenario package producer (`fa-aqt6`,
//! plan §9.6, §13.2–§13.3, §15.2).
//!
//! Joins a registered disclosure policy (`registries/disclosure_policies.toml`)
//! with a supported scenario mathematical method to derive the recipient's
//! permitted closure WITHOUT shipping a private whole-book trunk prefix.
//!
//! Pre-observation law (Doctrine 8): unknown policies, unsupported
//! redaction/method pairings, missing or over-strong claim selections, and
//! conflicting selector combinations are refused BEFORE protected bytes are
//! read. A stronger claim (`native_replay`, `full_prefix_replay`) is never
//! silently downgraded; `conditional_arithmetic` requires explicit selection.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::evidence::{CHUNK_BYTES, chunk_root, commitment, hex as hex_bytes};
use fa_journal::refusal::{KernelError, Refusal, code, exit};
use fa_journal::{DocumentRead, RedactedView, ViewChunk};
use fa_model::{EntryClass, EntryOrigin, Oid, entry_vid};
use fa_money::Side;
use fa_notary::scenario::{
    NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD, NATIVE_ORIGINAL_ADDITIVE_METHOD,
};
use fa_notary::scenario_package::{
    BaselineRow, CLAIM_CONDITIONAL_ARITHMETIC, CONTROL_ROLE_OPEN, CONTROL_ROLE_PLAN,
    MAX_SCENARIO_PACKAGE_DOCUMENTS, MAX_SCENARIO_PACKAGE_PLANS, PackageDocumentDisclosure,
    PrivilegeManifest, RedactedEvidenceCitation, RedactedPlanLeg, RedactedScenarioPlan,
    ScenarioControlInclusion, ScenarioPackage, ScenarioPackageDocument, ScenarioPackageRequest,
    WithheldFieldPin, aggregate_withheld_commitment, hash_domain, report_output_digest,
    withheld_description_commitment,
};
use fa_policy::Capability;
use fa_registry::disclosure_policies::{
    DisclosurePolicies, DisclosurePolicy, POLICY_DIGEST_DOMAIN,
};
use fa_registry::redaction_contracts::RedactionContracts;
use fgdb_types::{CommitSeq, VId};

use super::certificate;
use crate::{Book, BookError, Outcome, ProducedBundle};

/// Typed producer request shared by `fa`, `fa-cli`, `fad`, and `fa-mcp`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioPackageSpec {
    pub scenario: String,
    pub redaction_policy: String,
    pub periods: Vec<String>,
    pub activity: bool,
    /// Explicit recipient claim selection (`conditional-arithmetic` /
    /// `conditional_arithmetic`). Omitting or requesting a stronger claim
    /// under a redacting policy is refused before reading protected bytes.
    pub claim: Option<String>,
    /// Optional explicit scenario method override. Must be permitted by
    /// `redaction_policy` and compatible with the scenario's legs.
    pub method: Option<String>,
    /// Intended recipient identifier bound into the package, manifest, and request.
    pub recipient_id: String,
    /// Optional documents within the scenario closure to withhold in full
    /// (commitment-only, zero bytes).
    pub withhold_documents: Vec<Oid>,
    /// Optional recorded checkpoint state oid (`None` = latest).
    pub state: Option<Oid>,
    /// Optional independently supplied request to enforce against the produced
    /// package before delivery.
    pub expected_request: Option<ScenarioPackageRequest>,
}

/// Complete output of producing a privilege-safe scenario package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProducedScenarioPackage {
    pub bundle: ProducedBundle,
    pub request: ScenarioPackageRequest,
    pub request_bytes: Vec<u8>,
    pub request_digest: [u8; 32],
    pub privilege_manifest: PrivilegeManifest,
    pub privilege_manifest_digest: [u8; 32],
    pub report_digest: [u8; 32],
    pub policy_name: String,
    pub policy_version: u16,
    pub policy_digest: [u8; 32],
    pub method: String,
    pub claim: String,
    pub recipient_id: String,
}

/// Private signing token constructed only after replay, redaction, and
/// manifest validation succeed.
pub(crate) struct PreparedScenarioPackage {
    produced: ProducedBundle,
}

impl PreparedScenarioPackage {
    pub(crate) fn sign(
        mut self,
        principal: VId,
        at: CommitSeq,
        commitment: [u8; 32],
        signer: &fa_notary::SigningKey,
    ) -> Result<ProducedBundle, BookError> {
        self.produced.receipt = fa_notary::ProductionReceipt::sign(
            fa_notary::ReceiptBody {
                bundle_digest: self.produced.bundle.digest,
                producer_principal: principal,
                produced_at_seq: at,
                capability_commitment: commitment,
                time_evidence_oid: self.produced.checkpoint.checkpoint.body.time_evidence_oid,
            },
            signer,
        )
        .map_err(|error| KernelError::Corrupt(error.to_string()))?
        .canonical_bytes()
        .map_err(|error| KernelError::Model(error.into()))?;
        Ok(self.produced)
    }
}

fn refused(message: impl Into<String>, fix: impl Into<String>) -> Refusal {
    Refusal::new(
        fa_notary::code::SCOPE_UNSUPPORTED,
        exit::REFUSAL,
        message,
        "plan §9.6 / §13.2–§13.3 / §15.2 (privilege-safe scenario disclosure; bead fa-aqt6)",
        fix,
    )
}

fn normalize_claim(raw: &str) -> &str {
    match raw {
        "conditional-arithmetic" | "conditional_arithmetic" => CLAIM_CONDITIONAL_ARITHMETIC,
        "native-replay" | "native_replay" => "native_replay",
        "full-prefix-replay" | "full_prefix_replay" => "full_prefix_replay",
        other => other,
    }
}

/// Compute the canonical BLAKE3 policy digest of a registered disclosure policy.
#[must_use]
pub fn disclosure_policy_digest(policy: &DisclosurePolicy) -> [u8; 32] {
    hash_domain(POLICY_DIGEST_DOMAIN, &policy.canonical_bytes())
}

/// Validate selector, disclosure policy, method pairing, and claim strength
/// BEFORE any protected journal or document bytes are observed.
pub fn validate_scenario_package_spec(
    spec: &ScenarioPackageSpec,
) -> Result<(DisclosurePolicy, [u8; 32], Vec<String>), Refusal> {
    if spec.scenario.is_empty() || spec.scenario.len() > 128 {
        return Err(refused(
            "scenario scope must name a non-empty scenario (1..=128 bytes)",
            "pass --scope scenario:<name> naming an open or retained scenario in this book",
        ));
    }
    if spec.recipient_id.is_empty()
        || spec.recipient_id.len() > 128
        || !spec
            .recipient_id
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'\'' && b != b'"' && b != b'\\')
    {
        return Err(refused(
            format!("invalid recipient identifier `{}`", spec.recipient_id),
            "pass --recipient with 1..=128 printable ASCII non-quote characters",
        ));
    }
    if spec.periods.is_empty() || spec.periods.len() > 4096 {
        return Err(refused(
            "privilege-safe scenario production requires at least one --period",
            "pass --period <code> (repeatable) naming the period(s) covered by the scenario schedule",
        ));
    }
    let mut periods = spec.periods.clone();
    periods.sort();
    periods.dedup();
    if periods.len() != spec.periods.len() || periods.iter().any(|p| p.is_empty() || p.len() > 128)
    {
        return Err(refused(
            "scenario package --period list must contain unique non-empty period codes",
            "pass each period code once with --period <code>",
        ));
    }
    let mut seen_withhold = BTreeSet::new();
    for oid in &spec.withhold_documents {
        if !seen_withhold.insert(*oid) {
            return Err(refused(
                format!("duplicate --withhold document {}", hex_bytes(&oid.0)),
                "name each withheld document oid once",
            ));
        }
    }

    let policies = DisclosurePolicies::embedded().map_err(|e| {
        refused(
            format!("disclosure policy registry error: {e}"),
            "check registries/disclosure_policies.toml",
        )
    })?;
    let Some(policy) = policies.by_name(&spec.redaction_policy).cloned() else {
        return Err(refused(
            format!(
                "unknown disclosure redaction policy `{}`; registered policies: {}",
                spec.redaction_policy,
                policies.names().join(", ")
            ),
            "choose a registered --redaction policy from registries/disclosure_policies.toml (for example --redaction privileged-v2); unknown policies never fall back to unredacted production",
        ));
    };
    let policy_digest = disclosure_policy_digest(&policy);

    // Stronger claims or omitted claim under a redacting policy are refused
    // BEFORE reading protected bytes; conditional_arithmetic must be explicit.
    let Some(raw_claim) = spec.claim.as_deref() else {
        return Err(refused(
            format!(
                "redaction policy `{}` (v{}) withholds premises required for full-prefix or native replay (private trunk prefix, descriptions, planner metadata, and privileged document bytes); an explicit weaker claim selection is required",
                policy.name, policy.version
            ),
            "pass --claim conditional-arithmetic to produce a privilege-safe conditional arithmetic package, or drop --redaction with full-disclosure authority and run `fa bundle produce --certificate <scenario-diff-cert>` for full-prefix replay",
        ));
    };
    let claim = normalize_claim(raw_claim);
    if !policy.allows_claim(claim) {
        return Err(refused(
            format!(
                "claim `{raw_claim}` is not permitted under disclosure policy `{}` (v{}): required premises are withheld by redaction and cannot support stronger claims (allowed: {})",
                policy.name,
                policy.version,
                policy.allowed_claims.join(", ")
            ),
            "select --claim conditional-arithmetic explicitly for a privilege-safe package, or produce an unredacted full-prefix bundle under full-disclosure authority",
        ));
    }

    if let Some(explicit_method) = spec.method.as_deref() {
        if explicit_method == super::NATIVE_ORIGINAL_ADDITIVE_VALUED_METHOD {
            return Err(refused(
                format!(
                    "scenario method `{explicit_method}` proves conversions from the Rates and parameters it carries whole; a privilege-safe package cannot carry it"
                ),
                "give the recipient the full scenario bundle from `fa bundle produce <certificate>`, or package a scenario without entries in another currency",
            ));
        }
        let known = explicit_method == NATIVE_ORIGINAL_ADDITIVE_METHOD
            || explicit_method == NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD;
        if !known {
            return Err(refused(
                format!("unsupported scenario method `{explicit_method}`"),
                "use native-original-additive:v1 or native-original-additive-dimensioned:v1",
            ));
        }
        if !policy.supports_method(explicit_method) {
            return Err(refused(
                format!(
                    "disclosure policy `{}` (v{}) does not support scenario method `{explicit_method}` (supported: {})",
                    policy.name,
                    policy.version,
                    policy.supported_methods.join(", ")
                ),
                "select a compatible policy such as --redaction privileged-v2, or a supported method; an unsupported redaction/method pairing never produces an unredacted scenario",
            ));
        }
    }

    if let Some(expected) = &spec.expected_request {
        expected.validate()?;
        let want_scope = format!("scenario:{}", spec.scenario);
        if expected.scope != want_scope
            || expected.recipient_id != spec.recipient_id
            || expected.policy_name != policy.name
            || expected.policy_version != policy.version
            || expected.policy_digest != policy_digest
            || expected.claim != claim
            || expected.periods != periods
            || expected.activity != spec.activity
            || spec.method.as_deref().is_some_and(|m| expected.method != m)
        {
            return Err(refused(
                "supplied --expect-request disagrees with the selected scope, recipient, policy, method, claim, or periods",
                "supply the exact canonical request retained for this recipient, scope, policy, and periods",
            ));
        }
    }

    Ok((policy, policy_digest, periods))
}

fn chunk_count(size: u64) -> u64 {
    size.div_ceil(CHUNK_BYTES as u64).max(1)
}

impl Book {
    /// Produce a privilege-safe counterfactual scenario package
    /// (`fa:scenario-package:v1`) without shipping a private whole-book trunk
    /// prefix. Returns `Ok(Ok(None))` only when the requested checkpoint does
    /// not exist.
    pub fn produce_scenario_package(
        &mut self,
        principal: VId,
        capability: &Capability,
        spec: &ScenarioPackageSpec,
    ) -> Outcome<Option<ProducedScenarioPackage>> {
        // 1. Validate policy, claim, method pairing, and selectors BEFORE
        //    reading any protected journal or document bytes.
        let (policy, policy_digest, periods) = match validate_scenario_package_spec(spec) {
            Ok(valid) => valid,
            Err(refusal) => return Ok(Err(refusal)),
        };

        // 2. Doctrine 8: authorize read + produce + currency + revocation
        //    before observing protected book contents.
        if let Err(refusal) = certificate::authorize(self, principal, capability, true)? {
            return Ok(Err(refusal));
        }

        // 3. Load scenario metadata and check additive profile + method pairing.
        let Some(view) = self.scenario_internal(&spec.scenario)? else {
            return Ok(Err(Refusal::new(
                code::SCENARIO_UNKNOWN,
                exit::REFUSAL,
                format!("this book has no scenario named `{}`", spec.scenario),
                "plan §15.2 (scenarios; bead fa-k07b)",
                format!(
                    "list scenarios with `fa scenario list --json`, or fork this one with `fa scenario fork {}`",
                    fa_journal::refusal::command_word(&spec.scenario)
                ),
            )));
        };
        let through = view.intents.len();
        if through > MAX_SCENARIO_PACKAGE_PLANS {
            return Ok(Err(refused(
                "scenario plan count exceeds package bound",
                "keep scenario plans within the 4096-plan package bound",
            )));
        }

        let has_dimensions = view.intents.iter().any(|planned| {
            planned
                .intent
                .proposal()
                .legs
                .iter()
                .any(|leg| !leg.dimension_set.is_empty())
        });
        let method = match spec.method.as_deref() {
            Some(explicit) => {
                if has_dimensions && explicit == NATIVE_ORIGINAL_ADDITIVE_METHOD {
                    return Ok(Err(refused(
                        "scenario contains dimensioned legs and cannot use dimensionless native-original-additive:v1",
                        "pass --method native-original-additive-dimensioned:v1 with --redaction privileged-v2",
                    )));
                }
                explicit
            }
            None => {
                if has_dimensions {
                    NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD
                } else {
                    NATIVE_ORIGINAL_ADDITIVE_METHOD
                }
            }
        };
        if !policy.supports_method(method) {
            return Ok(Err(refused(
                format!(
                    "disclosure policy `{}` (v{}) does not support scenario method `{method}` (supported: {})",
                    policy.name,
                    policy.version,
                    policy.supported_methods.join(", ")
                ),
                "select a policy supporting this scenario method (for example --redaction privileged-v2); an unsupported redaction/method pairing never falls back to an unredacted scenario",
            )));
        }

        let dimensioned = method == NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD;
        let mut document_oids: BTreeSet<Oid> = view.assumptions.iter().copied().collect();
        for planned in &view.intents {
            let p = planned.intent.proposal();
            if p.base_totals.is_some() {
                return Ok(Err(refused(
                    "a scenario Plan assumes an entry in another currency, and a privilege-safe package cannot prove its conversion",
                    "give the recipient the full scenario bundle from `fa bundle produce <certificate>`, whose method native-original-additive-valued:v1 recomputes each value from its Rates, or package a scenario without the entries in another currency and say which it leaves out",
                )));
            }
            if p.class != EntryClass::ORIGINAL
                || p.schema_minor > 1
                || !matches!(p.origin, EntryOrigin::Intent { intent_kind: 1, .. })
                || !planned.intent.approvals().is_empty()
                || p.control.is_some()
                || p.base_totals.is_some()
                || p.pending.is_some()
                || !p.supersession.is_empty()
                || p.has_effect_extension()
                || p.legs.len() < 2
                || p.unit_totals
                    .iter()
                    .any(|total| total.debits != total.credits)
                || p.legs.iter().any(|leg| {
                    leg.base_amount.is_some()
                        || (!dimensioned && !leg.dimension_set.is_empty())
                        || !leg.settles.is_empty()
                })
            {
                return Ok(Err(refused(
                    format!("a scenario Plan is outside method `{method}`"),
                    "privilege-safe scenario packages support balanced native Original PostEntry intents",
                )));
            }
            document_oids.extend(p.evidence.iter().map(|e| e.document_oid));
            if document_oids.len() > MAX_SCENARIO_PACKAGE_DOCUMENTS {
                return Ok(Err(refused(
                    "scenario document closure exceeds package bound",
                    "keep cited and assumption documents within the 4096-document package bound",
                )));
            }
        }
        // The package leaves the journal out, so its recipient could neither
        // read that closed periods were opened nor check what they were. The
        // full bundle takes the same entries, so only a scenario that passed
        // the checks above is sent there.
        if view.body.period_rule.opens_periods() {
            let name = fa_journal::refusal::command_word(&spec.scenario);
            let selected: String = periods
                .iter()
                .map(|period| {
                    format!(
                        " --period {}",
                        fa_journal::refusal::command_word(period.as_str())
                    )
                })
                .collect();
            let activity = if spec.activity { " --activity" } else { "" };
            return Ok(Err(refused(
                format!(
                    "scenario `{}` was forked to treat closed periods as open, and a package without the journal cannot show its recipient which periods had been closed",
                    spec.scenario
                ),
                format!(
                    "deliver the full bundle, which states the rule and proves the recorded period states: `fa scenario diff {name}{selected}{activity} --certificate-out diff.cert --request-out diff.question`, then `fa checkpoint create --grant witness`, then `fa bundle produce --certificate diff.cert`; it contains the whole journal up to its checkpoint, so settle first whether this recipient may read that"
                ),
            )));
        }
        for oid in &spec.withhold_documents {
            if !document_oids.contains(oid) {
                return Ok(Err(refused(
                    format!(
                        "--withhold document {} is neither an assumption nor cited by this scenario",
                        hex_bytes(&oid.0)
                    ),
                    "name only assumption or cited document oids in --withhold",
                )));
            }
        }

        // 4. Native replay to obtain exact certified diff and canonical report bytes.
        let certified = match self.certify_scenario_diff(
            principal,
            capability,
            &spec.scenario,
            &periods,
            spec.activity,
        )? {
            Ok(certified) => certified,
            Err(refusal) => return Ok(Err(refusal)),
        };

        // 5. Obtain checkpoint and build ONLY individual inclusion proofs for
        //    the scenario's Open and selected Plan leaves (NO whole-book prefix!).
        let Some((journal, checkpoint)) =
            (match self.scenario_package_basis(principal, capability, spec.state)? {
                Ok(basis) => basis,
                Err(refusal) => return Ok(Err(refusal)),
            })
        else {
            return Ok(Ok(None));
        };

        let required_seq = view
            .intents
            .iter()
            .map(|plan| plan.recorded_at)
            .fold(view.opened_at, CommitSeq::max);
        if checkpoint.checkpoint.body.statement.through_seq < required_seq {
            return Ok(Err(refused(
                format!(
                    "checkpoint through {} omits the scenario Open or selected Plan records (requires through >= {})",
                    checkpoint.checkpoint.body.statement.through_seq.0, required_seq.0
                ),
                "publish a newer checkpoint with `fa checkpoint create --grant witness` and retry",
            )));
        }

        let open_idx = journal
            .leaves
            .iter()
            .position(|leaf| leaf.envelope.is_entry() && leaf.envelope.commit_seq == view.opened_at)
            .ok_or_else(|| {
                KernelError::Corrupt(format!(
                    "scenario Open control at seq {} absent from accumulator journal",
                    view.opened_at.0
                ))
            })?;
        let open_leaf = &journal.leaves[open_idx];
        let open_path = journal
            .leaf_path(open_idx)
            .ok_or_else(|| KernelError::Corrupt("scenario Open inclusion path missing".into()))?;
        let mut control_inclusions = vec![ScenarioControlInclusion {
            role: CONTROL_ROLE_OPEN,
            record_vid: open_leaf.vid,
            leaf_index: open_idx as u64,
            commit_seq: open_leaf.envelope.commit_seq.0,
            envelope_bytes: open_leaf.envelope_bytes.clone(),
            merkle_path: open_path,
        }];
        let mut plan_leaf_indices = BTreeSet::new();
        for planned in &view.intents {
            let idx = journal
                .leaves
                .iter()
                .position(|leaf| leaf.envelope.is_entry() && leaf.vid == planned.record)
                .ok_or_else(|| {
                    KernelError::Corrupt(format!(
                        "scenario Plan control {:032x} absent from accumulator journal",
                        planned.record.0
                    ))
                })?;
            plan_leaf_indices.insert(idx);
        }
        for idx in plan_leaf_indices {
            let leaf = &journal.leaves[idx];
            let path = journal.leaf_path(idx).ok_or_else(|| {
                KernelError::Corrupt("scenario Plan inclusion path missing".into())
            })?;
            control_inclusions.push(ScenarioControlInclusion {
                role: CONTROL_ROLE_PLAN,
                record_vid: leaf.vid,
                leaf_index: idx as u64,
                commit_seq: leaf.envelope.commit_seq.0,
                envelope_bytes: leaf.envelope_bytes.clone(),
                merkle_path: path,
            });
        }

        // 6. Affected trunk baseline rows ONLY (zero unrelated accounts!).
        let mut baseline_rows: Vec<BaselineRow> = certified
            .report
            .rows
            .iter()
            .map(|row| BaselineRow {
                account: row.account,
                code: row.code.clone(),
                name: row.name.clone(),
                unit: row.unit_id,
                trunk_debits: row.trunk_debits,
                trunk_credits: row.trunk_credits,
                trunk_debits_pending: row.trunk_debits_pending,
                trunk_credits_pending: row.trunk_credits_pending,
            })
            .collect();
        baseline_rows
            .sort_by(|a, b| (&a.code, a.unit, a.account).cmp(&(&b.code, b.unit, b.account)));

        // 7. Build redacted Plans (exact amounts & account metadata; zero descriptions
        //    or raw planner capability blobs).
        let fork_accounts = match self.accounts_at(view.body.fork_at, capability)? {
            Ok(accounts) => accounts,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let account_map: BTreeMap<VId, (&str, &str)> = fork_accounts
            .iter()
            .map(|a| (a.vid, (a.code.as_str(), a.name.as_str())))
            .collect();
        let all_periods = match self.periods(capability)? {
            Ok(periods) => periods,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let book_id = self.context().book_id;

        let mut plans = Vec::with_capacity(view.intents.len());
        let mut desc_commitments = Vec::with_capacity(view.intents.len());
        let mut planner_commitments = Vec::with_capacity(view.intents.len());

        for planned in &view.intents {
            let p = planned.intent.proposal();
            let period_code = all_periods
                .iter()
                .find(|per| p.effective_date >= per.start && p.effective_date < per.end)
                .map(|per| per.code.clone())
                .ok_or_else(|| {
                    KernelError::Corrupt(format!(
                        "scenario Plan effective date {} falls in no period",
                        p.effective_date.render()
                    ))
                })?;
            let entry_identity = entry_vid(
                book_id,
                &p.principal_ref.0.to_le_bytes(),
                &p.idempotency_key,
            );
            let description_commitment =
                withheld_description_commitment(&p.description.field_digest());
            let planner_commitment = planned
                .capability
                .commitment()
                .map_err(|e| KernelError::Corrupt(format!("planner capability commitment: {e}")))?;
            desc_commitments.push(description_commitment);
            planner_commitments.push(planner_commitment);

            let mut legs = Vec::with_capacity(p.legs.len());
            for leg in &p.legs {
                let &(acc_code, acc_name) = account_map.get(&leg.account_ref).ok_or_else(|| {
                    KernelError::Corrupt(format!(
                        "scenario Plan leg account {:032x} absent from fork chart",
                        leg.account_ref.0
                    ))
                })?;
                let mut dims = leg.dimension_set.clone();
                dims.sort_by_key(|(id, _)| *id);
                legs.push(RedactedPlanLeg {
                    account: leg.account_ref,
                    code: acc_code.to_string(),
                    name: acc_name.to_string(),
                    side: u8::from(leg.side == Side::Credit),
                    unit: leg.amount.unit.0,
                    mantissa: leg.amount.mantissa,
                    dimensions: dims,
                });
            }

            let mut citations: Vec<RedactedEvidenceCitation> = p
                .evidence
                .iter()
                .map(|ev| RedactedEvidenceCitation {
                    document_oid: ev.document_oid,
                    doc_commit: ev.doc_commit,
                    role: ev.role,
                })
                .collect();
            citations.sort_by(|a, b| {
                (a.document_oid, a.role, a.doc_commit).cmp(&(b.document_oid, b.role, b.doc_commit))
            });
            citations.dedup();

            plans.push(RedactedScenarioPlan {
                plan_record: planned.record,
                recorded_at: planned.recorded_at.0,
                effective_date: p.effective_date.0,
                period: period_code,
                entry_identity,
                description_commitment,
                planner_commitment,
                legs,
                evidence_citations: citations,
            });
        }

        // 8. Derive redaction-proven documents & secret-free withheld field pins.
        let contracts = RedactionContracts::embedded()
            .map_err(|e| KernelError::Corrupt(format!("redaction_contracts.toml: {e}")))?;
        let explicit_withhold: BTreeSet<Oid> = spec.withhold_documents.iter().copied().collect();

        let mut documents = Vec::with_capacity(document_oids.len());
        let mut doc_commits: BTreeMap<Oid, [u8; 32]> = BTreeMap::new();
        let mut withheld_fields = Vec::new();

        for oid in &document_oids {
            let read = match self.read_document_for(capability, oid)? {
                Ok(read) => read,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let force_full_withhold =
                policy.withhold_all_document_bytes || explicit_withhold.contains(oid);

            let (kind, doc_commit, disclosure, pin) = match read {
                DocumentRead::Full(doc) => {
                    if doc.book_id != book_id || doc.oid() != *oid {
                        return Ok(Err(refused(
                            "scenario document differs from its committed identity",
                            "run `fa verify book --json` to check document store integrity",
                        )));
                    }
                    let size = doc.bytes.len() as u64;
                    let total = chunk_count(size);
                    let root = chunk_root(&doc.bytes);
                    let commit = doc.doc_commit();
                    if commitment(doc.kind, size, &root) != commit {
                        return Err(KernelError::Corrupt(
                            "document commitment mismatch during scenario package build".into(),
                        )
                        .into());
                    }
                    if force_full_withhold {
                        let pin = WithheldFieldPin {
                            field_kind: "document_full".into(),
                            target: hex_bytes(&oid.0),
                            basis: format!("withheld_in_full:{}", policy.name),
                            commitment: commit,
                            withheld_chunks: (0..total).collect(),
                            total_chunks: total,
                        };
                        (
                            doc.kind,
                            commit,
                            PackageDocumentDisclosure::WithheldCommitmentOnly {
                                size,
                                chunk_root: root,
                                total_chunks: total,
                            },
                            pin,
                        )
                    } else {
                        let mut ranges: Vec<(u64, u64)> = Vec::new();
                        if policy.default_withhold_chunk_zero {
                            ranges.push((0, CHUNK_BYTES as u64));
                        }
                        let governed = contracts.for_kind(doc.kind);
                        if let Some(contract) = governed {
                            ranges.extend_from_slice(&contract.privileged);
                        }
                        let contract_id = governed.map_or(policy.id, |c| c.id);
                        let view = RedactedView::derive(&doc, contract_id, &ranges);
                        view.verify().map_err(KernelError::Corrupt)?;
                        let view_commit = view.view_commit()?;
                        let view_bytes = view.canonical_bytes()?;
                        let withheld_chunks: Vec<u64> = view
                            .chunks
                            .iter()
                            .enumerate()
                            .filter_map(|(i, c)| {
                                matches!(c, ViewChunk::Withheld(_)).then_some(i as u64)
                            })
                            .collect();
                        let pin = WithheldFieldPin {
                            field_kind: "document_chunks".into(),
                            target: hex_bytes(&oid.0),
                            basis: format!("policy:{}:contract:{contract_id}", policy.name),
                            commitment: view_commit,
                            withheld_chunks,
                            total_chunks: total,
                        };
                        (
                            doc.kind,
                            commit,
                            PackageDocumentDisclosure::RedactedView {
                                contract_id,
                                view_bytes,
                            },
                            pin,
                        )
                    }
                }
                DocumentRead::Redacted(mut view) => {
                    if view.original != *oid {
                        return Ok(Err(refused(
                            "redacted view differs from its document identity",
                            "run `fa verify book --json` to check document view integrity",
                        )));
                    }
                    let total = chunk_count(view.size);
                    if force_full_withhold {
                        view.verify().map_err(KernelError::Corrupt)?;
                        let root = view.chunk_root();
                        let commit = view.doc_commit;
                        let pin = WithheldFieldPin {
                            field_kind: "document_full".into(),
                            target: hex_bytes(&oid.0),
                            basis: format!("withheld_in_full:{}", policy.name),
                            commitment: commit,
                            withheld_chunks: (0..total).collect(),
                            total_chunks: total,
                        };
                        (
                            view.kind,
                            commit,
                            PackageDocumentDisclosure::WithheldCommitmentOnly {
                                size: view.size,
                                chunk_root: root,
                                total_chunks: total,
                            },
                            pin,
                        )
                    } else {
                        if policy.default_withhold_chunk_zero
                            && let Some(ViewChunk::Disclosed(bytes)) = view.chunks.first()
                        {
                            view.chunks[0] = ViewChunk::Withheld(chunk_root(bytes));
                        }
                        view.verify().map_err(KernelError::Corrupt)?;
                        let contract_id = view.contract;
                        let view_commit = view.view_commit()?;
                        let view_bytes = view.canonical_bytes()?;
                        let withheld_chunks: Vec<u64> = view
                            .chunks
                            .iter()
                            .enumerate()
                            .filter_map(|(i, c)| {
                                matches!(c, ViewChunk::Withheld(_)).then_some(i as u64)
                            })
                            .collect();
                        let pin = WithheldFieldPin {
                            field_kind: "document_chunks".into(),
                            target: hex_bytes(&oid.0),
                            basis: format!("policy:{}:contract:{contract_id}", policy.name),
                            commitment: view_commit,
                            withheld_chunks,
                            total_chunks: total,
                        };
                        (
                            view.kind,
                            view.doc_commit,
                            PackageDocumentDisclosure::RedactedView {
                                contract_id,
                                view_bytes,
                            },
                            pin,
                        )
                    }
                }
            };
            doc_commits.insert(*oid, doc_commit);
            withheld_fields.push(pin);
            documents.push(ScenarioPackageDocument {
                oid: *oid,
                kind,
                doc_commit,
                disclosure,
            });
        }

        // Bind policy-withheld structural fields into the privilege manifest and request.
        withheld_fields.push(WithheldFieldPin {
            field_kind: "trunk_prefix".into(),
            target: "book".into(),
            basis: format!("policy:{}", policy.name),
            commitment: checkpoint.oid.0,
            withheld_chunks: Vec::new(),
            total_chunks: 0,
        });
        withheld_fields.push(WithheldFieldPin {
            field_kind: "entry_descriptions".into(),
            target: "scenario:plans".into(),
            basis: format!("policy:{}", policy.name),
            commitment: aggregate_withheld_commitment("entry_descriptions", &desc_commitments),
            withheld_chunks: Vec::new(),
            total_chunks: 0,
        });
        withheld_fields.push(WithheldFieldPin {
            field_kind: "planner_metadata".into(),
            target: "scenario:plans".into(),
            basis: format!("policy:{}", policy.name),
            commitment: aggregate_withheld_commitment("planner_metadata", &planner_commitments),
            withheld_chunks: Vec::new(),
            total_chunks: 0,
        });
        withheld_fields.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));

        let scope = format!("scenario:{}", certified.report.name);
        let privilege_manifest = PrivilegeManifest {
            policy_name: policy.name.clone(),
            policy_version: policy.version,
            policy_digest,
            recipient_id: spec.recipient_id.clone(),
            scope: scope.clone(),
            claim: CLAIM_CONDITIONAL_ARITHMETIC.into(),
            withheld_fields: withheld_fields.clone(),
        };
        let privilege_manifest_digest = match privilege_manifest.digest() {
            Ok(d) => d,
            Err(refusal) => return Ok(Err(refusal)),
        };

        let report_bytes = certified.certificate.output().to_vec();
        let report_digest = report_output_digest(&report_bytes);
        let period_windows: Vec<(String, i32, i32)> = certified
            .report
            .periods
            .iter()
            .map(|code| {
                let row = all_periods
                    .iter()
                    .find(|p| p.code == *code)
                    .ok_or_else(|| {
                        KernelError::Corrupt(format!(
                            "selected period `{code}` absent from book calendar"
                        ))
                    })?;
                Ok((row.code.clone(), row.start.0, row.end.0))
            })
            .collect::<Result<Vec<_>, KernelError>>()?;
        let assumptions: Vec<(Oid, [u8; 32])> = certified
            .report
            .assumptions
            .iter()
            .map(|oid| {
                let commit = doc_commits.get(oid).copied().ok_or_else(|| {
                    KernelError::Corrupt(format!(
                        "assumption {} missing from scenario document closure",
                        hex_bytes(&oid.0)
                    ))
                })?;
                Ok((*oid, commit))
            })
            .collect::<Result<Vec<_>, KernelError>>()?;

        let request = ScenarioPackageRequest {
            recipient_id: spec.recipient_id.clone(),
            scope: scope.clone(),
            method: method.into(),
            claim: CLAIM_CONDITIONAL_ARITHMETIC.into(),
            policy_name: policy.name.clone(),
            policy_version: policy.version,
            policy_digest,
            book_id,
            scenario_vid: certified.report.scenario,
            scenario_name: certified.report.name.clone(),
            fork_at: certified.report.fork_at.0,
            from: certified.report.from.map(|d| d.0),
            periods: certified.report.periods.clone(),
            activity: certified.report.activity,
            trunk_certificate_digest: certified.certificate.trunk().digest,
            scenario_certificate_digest: *certified.certificate.digest(),
            scenario_body_digest: certified.report.body_digest,
            intents_count: certified.report.intents as u64,
            intents_digest: certified.report.intents_digest,
            assumptions,
            expected_report_digest: report_digest,
            expected_withheld_fields: withheld_fields,
        };
        let request_bytes = match request.encode() {
            Ok(bytes) => bytes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let request_digest = match request.digest() {
            Ok(d) => d,
            Err(refusal) => return Ok(Err(refusal)),
        };

        if let Some(expected) = &spec.expected_request
            && expected != &request
        {
            return Ok(Err(refused(
                "produced scenario package disagrees with the independently supplied --expect-request (scope, commitments, assumptions, schedule output, or withheld fields differ)",
                "check that the book state, scenario intents, assumptions, disclosure policy, and recipient match the retained request",
            )));
        }

        let checkpoint_bytes = checkpoint
            .checkpoint
            .canonical_bytes()
            .map_err(|e| KernelError::Model(e.into()))?;

        let package = ScenarioPackage {
            recipient_id: spec.recipient_id.clone(),
            scope,
            method: method.into(),
            claim: CLAIM_CONDITIONAL_ARITHMETIC.into(),
            policy_name: policy.name.clone(),
            policy_version: policy.version,
            policy_digest,
            book_id,
            scenario_vid: certified.report.scenario,
            scenario_name: certified.report.name,
            fork_at: certified.report.fork_at.0,
            from: certified.report.from.map(|d| d.0),
            periods: certified.report.periods,
            period_windows,
            activity: certified.report.activity,
            trunk_certificate_digest: certified.certificate.trunk().digest,
            scenario_certificate_digest: *certified.certificate.digest(),
            scenario_body_digest: certified.report.body_digest,
            intents_count: certified.report.intents as u64,
            intents_digest: certified.report.intents_digest,
            seq_map_digest: certified.report.seq_map_digest,
            scenario_head: certified.report.scenario_known_at.0,
            checkpoint_bytes,
            control_inclusions,
            baseline_rows,
            plans,
            documents,
            privilege_manifest: privilege_manifest.clone(),
            report_bytes,
        };
        let bundle = match package.assemble() {
            Ok(bundle) => bundle,
            Err(refusal) => return Ok(Err(refusal)),
        };

        let unsigned = ProducedBundle {
            bundle,
            receipt: Vec::new(),
            checkpoint,
            documents: document_oids.into_iter().collect(),
            connector_proofs_omitted: 0,
            signer_proofs_omitted: 0,
            signer_proofs_unretained: 0,
            certification: None,
        };
        let signed = match self.finish_scenario_package(
            principal,
            capability,
            PreparedScenarioPackage { produced: unsigned },
        )? {
            Ok(signed) => signed,
            Err(refusal) => return Ok(Err(refusal)),
        };

        Ok(Ok(Some(ProducedScenarioPackage {
            bundle: signed,
            request,
            request_bytes,
            request_digest,
            privilege_manifest,
            privilege_manifest_digest,
            report_digest,
            policy_name: policy.name,
            policy_version: policy.version,
            policy_digest,
            method: method.into(),
            claim: CLAIM_CONDITIONAL_ARITHMETIC.into(),
            recipient_id: spec.recipient_id.clone(),
        })))
    }
}
