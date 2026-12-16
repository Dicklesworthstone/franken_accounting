//! Independently specified positive and planted-negative reader cards across
//! all six §15.6 personas (beads fa-91gh, fa-y6eu):
//! 1. March agent close (draft-bound CAMT, 18 exact + 2 proposed, accrual,
//!    ledger diff, Agent refusal on confirm/promote, distinct Human promotion,
//!    March soft-close; fails on April close or trunk-only binding).
//! 2. CPA fiscal engagement (off-calendar FY2025, opening AR + partial relief,
//!    pre-year & post-year exclusions, late backdated correction, Benford
//!    expense digits, seeded MUS; fails when ceiling swaps to moved HEAD).
//! 3. FDIC Part 370 examiner (synthetic bank at 2026-04-10 vs 4 goldens,
//!    3/5/6/1 counts, separate empty-book positive; fails on empty-for-populated,
//!    swapped owners at fixed total, tampered account.txt, wrong checkpoint).
//! 4. Receiver / trustee (order sequence, backdated 75k deposit, appointment
//!    replay, receivership fork + 321.99 estate posting, 180k / 255k / 180321.99
//!    balances, prefix hold reach, appointment cert; fails on HEAD substitution).
//! 5. Litigation expert (privileged scenario package at conditional_arithmetic,
//!    offline standalone fa-verify, zero sentinel disclosure; fails on valid
//!    bundle from different fork or mismatched claim strength).
//! 6. Forensic investigator (party-scoped hold, cited BankLine + leg IDs, own
//!    durable AccessEvent trail, non-accusatory boundary; fails on exchanging
//!    two same-amount paths or substituting a book-wide hold).
//!
//! Also tests the machine-checked transcript/surface grader: missing transcripts,
//! unrun required surfaces, refusal-only credit, coaching/hints, useless errors,
//! and cross-book display-name collisions cannot pass.

use std::collections::{BTreeMap, BTreeSet};

use super::part370::{bank, ok};
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ReaderRole {
    MarchAgent,
    CpaEngagement,
    Examiner,
    Receiver,
    LitigationExpert,
    Investigator,
}

impl ReaderRole {
    const ALL: [Self; 6] = [
        Self::MarchAgent,
        Self::CpaEngagement,
        Self::Examiner,
        Self::Receiver,
        Self::LitigationExpert,
        Self::Investigator,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::MarchAgent => "march_agent",
            Self::CpaEngagement => "cpa_engagement",
            Self::Examiner => "examiner",
            Self::Receiver => "receiver",
            Self::LitigationExpert => "litigation_expert",
            Self::Investigator => "investigator",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Surface {
    Cli,
    HostedMcp,
    Embedded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuthorityLane {
    Owner,
    RestrictedProfile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StepOutcome {
    Passed,
    ExpectedRefusal,
    Failed,
    Unrun,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SanitizedStepLog {
    role: ReaderRole,
    surface: Surface,
    lane: AuthorityLane,
    commit: String,
    tree: String,
    book_id: String,
    evidence_digest: String,
    seed: Option<u64>,
    coordinate: String,
    role_commitment: String,
    expected_count: usize,
    observed_count: usize,
    exit_code: i32,
    mutated: bool,
    outcome: StepOutcome,
    first_diff_id: Option<String>,
    fix_hint: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RoleTranscript {
    role: ReaderRole,
    required_surfaces: BTreeSet<Surface>,
    steps: Vec<SanitizedStepLog>,
    had_coaching_or_private_hint: bool,
    prefilled_transcript: bool,
    producer_selected_answer: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SurfaceReport {
    requested: usize,
    supported: usize,
    attempted: usize,
    passed: usize,
    expected_refusals: usize,
    unexpected_failures: usize,
    unrun: usize,
    useless_errors: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CampaignVerdict {
    Pass,
    Unrun,
    Red,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GraderVerdict {
    verdict: CampaignVerdict,
    by_role_surface: BTreeMap<(ReaderRole, Surface), SurfaceReport>,
    reasons: Vec<String>,
}

fn is_useless_error(step: &SanitizedStepLog) -> bool {
    if step.exit_code == 0 || step.outcome == StepOutcome::Unrun {
        return false;
    }
    let Some(fix) = step.fix_hint.as_deref() else {
        return true;
    };
    let trimmed = fix.trim();
    if trimmed.is_empty() {
        return true;
    }
    // A fix pointing to an unregistered command or vague non-actionable text is a useless_error.
    let reg = registry().expect("verbs.toml");
    if let Some(rest) = trimmed.strip_prefix("fa ")
        && let Some(verb) = rest.split_whitespace().next()
        && !reg.verbs.iter().any(|v| v.name == verb)
        && !reg.aliases.iter().any(|a| a.name == verb)
    {
        return true;
    }
    false
}

fn grade_campaign(
    expected_book_commitments: &BTreeMap<ReaderRole, (String, String)>,
    transcripts: &[RoleTranscript],
) -> GraderVerdict {
    let mut by_role_surface: BTreeMap<(ReaderRole, Surface), SurfaceReport> = BTreeMap::new();
    let mut reasons = Vec::new();
    let mut any_unrun = false;
    let mut any_red = false;

    let by_role: BTreeMap<ReaderRole, &RoleTranscript> =
        transcripts.iter().map(|t| (t.role, t)).collect();

    for role in ReaderRole::ALL {
        let Some(tx) = by_role.get(&role) else {
            any_unrun = true;
            reasons.push(format!(
                "UNRUN role={} reason=missing_transcript",
                role.name()
            ));
            by_role_surface
                .entry((role, Surface::Cli))
                .or_default()
                .unrun += 1;
            continue;
        };

        if tx.had_coaching_or_private_hint {
            any_red = true;
            reasons.push(format!(
                "RED role={} reason=coaching_or_private_hint_prohibited",
                role.name()
            ));
        }
        if tx.prefilled_transcript {
            any_red = true;
            reasons.push(format!(
                "RED role={} reason=prefilled_transcript_prohibited",
                role.name()
            ));
        }
        if tx.producer_selected_answer {
            any_red = true;
            reasons.push(format!(
                "RED role={} reason=producer_selected_answer_prohibited",
                role.name()
            ));
        }

        // Prevent double-counting one invocation across Owner and RestrictedProfile cells.
        let mut seen_invocations: BTreeSet<(Surface, String, String)> = BTreeSet::new();

        for surface in &tx.required_surfaces {
            let entry = by_role_surface.entry((role, *surface)).or_default();
            entry.requested += 1;
            entry.supported += 1;
            let surface_steps: Vec<&SanitizedStepLog> =
                tx.steps.iter().filter(|s| s.surface == *surface).collect();
            if surface_steps.is_empty()
                || surface_steps
                    .iter()
                    .all(|s| s.outcome == StepOutcome::Unrun)
            {
                entry.unrun += 1;
                any_unrun = true;
                reasons.push(format!(
                    "UNRUN role={} surface={surface:?} reason=unrun_required_surface",
                    role.name()
                ));
                continue;
            }
            let mut positive_steps = 0usize;
            for step in surface_steps {
                let dedup_key = (
                    step.surface,
                    step.coordinate.clone(),
                    step.evidence_digest.clone(),
                );
                if !seen_invocations.insert(dedup_key) {
                    any_red = true;
                    reasons.push(format!(
                        "RED role={} surface={surface:?} reason=double_counted_invocation lane={:?}",
                        role.name(),
                        step.lane
                    ));
                    continue;
                }
                if let Some((expected_book_id, expected_role_comm)) =
                    expected_book_commitments.get(&role)
                    && (step.book_id != *expected_book_id
                        || step.role_commitment != *expected_role_comm)
                {
                    any_red = true;
                    entry.unexpected_failures += 1;
                    reasons.push(format!(
                        "RED role={} reason=cross_book_or_role_commitment_mismatch expected_book={} observed_book={}",
                        role.name(),
                        expected_book_id,
                        step.book_id
                    ));
                    continue;
                }
                if is_useless_error(step) {
                    entry.useless_errors += 1;
                    any_red = true;
                    reasons.push(format!(
                        "RED role={} surface={surface:?} reason=useless_error exit={} fix={:?}",
                        role.name(),
                        step.exit_code,
                        step.fix_hint
                    ));
                }
                match step.outcome {
                    StepOutcome::Passed => {
                        entry.attempted += 1;
                        entry.passed += 1;
                        positive_steps += 1;
                    }
                    StepOutcome::ExpectedRefusal => {
                        entry.attempted += 1;
                        entry.expected_refusals += 1;
                    }
                    StepOutcome::Failed => {
                        entry.attempted += 1;
                        entry.unexpected_failures += 1;
                        any_red = true;
                        reasons.push(format!(
                            "RED role={} surface={surface:?} first_diff={:?} expected={} observed={}",
                            role.name(),
                            step.first_diff_id,
                            step.expected_count,
                            step.observed_count
                        ));
                    }
                    StepOutcome::Unrun => {
                        entry.unrun += 1;
                        any_unrun = true;
                    }
                }
            }
            if positive_steps == 0 {
                // Expected refusal alone never earns positive pass credit.
                any_unrun = true;
                reasons.push(format!(
                    "UNRUN role={} surface={surface:?} reason=verified_absence_cannot_earn_positive_credit",
                    role.name()
                ));
            }
        }
    }

    let verdict = if any_red {
        CampaignVerdict::Red
    } else if any_unrun {
        CampaignVerdict::Unrun
    } else {
        CampaignVerdict::Pass
    };
    GraderVerdict {
        verdict,
        by_role_surface,
        reasons,
    }
}

// ============================================================================
// Independent per-role predicates (pure data validation over observed receipts)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct MarchAgentExpected {
    book_id: String,
    final_period: String,
    draft_name: String,
    statement_manifest_oid: String,
    exact_line_count: usize,
    proposed_added_lines: Vec<i128>,
    expected_cash_debits: String,
    expected_expense_debits: String,
    expected_diff_cash: String,
    expected_diff_expense: String,
    agent_principal: String,
    human_promoter: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MarchAgentObserved {
    book_id: String,
    final_soft_closed_period: String,
    review_event: String,
    draft_name: Option<String>,
    statement_manifest_oid: String,
    unchanged_exact_lines: usize,
    added_exact_lines: Vec<i128>,
    closing_difference: String,
    agent_confirm_exit: i32,
    agent_confirm_refusal: String,
    agent_promote_exit: i32,
    agent_promote_refusal: String,
    agent_mutated_trunk: bool,
    promoter_principal: String,
    promote_retry_already_recorded: bool,
    final_cash_debits: String,
    final_expense_debits: String,
    diff_cash_delta: String,
    diff_expense_delta: String,
}

fn check_march_agent(exp: &MarchAgentExpected, obs: &MarchAgentObserved) -> Result<(), String> {
    if obs.book_id != exp.book_id {
        return Err(format!(
            "book_id mismatch: expected={} observed={}",
            exp.book_id, obs.book_id
        ));
    }
    if obs.final_soft_closed_period != exp.final_period {
        return Err(format!(
            "final_period mismatch: expected={} observed={}",
            exp.final_period, obs.final_soft_closed_period
        ));
    }
    if obs.review_event != "bank_draft_matches_proposed"
        || obs.draft_name.as_deref() != Some(exp.draft_name.as_str())
    {
        return Err(format!(
            "statement binding mismatch: expected draft `{}` (bank_draft_matches_proposed), observed event=`{}` draft={:?}",
            exp.draft_name, obs.review_event, obs.draft_name
        ));
    }
    if obs.statement_manifest_oid != exp.statement_manifest_oid {
        return Err(format!(
            "manifest mismatch: expected={} observed={}",
            exp.statement_manifest_oid, obs.statement_manifest_oid
        ));
    }
    if obs.unchanged_exact_lines != exp.exact_line_count
        || obs.added_exact_lines != exp.proposed_added_lines
        || obs.closing_difference != "0.00 USD"
    {
        return Err(format!(
            "line match mismatch: expected exact={} added={:?} diff=0.00 USD, observed exact={} added={:?} diff={}",
            exp.exact_line_count,
            exp.proposed_added_lines,
            obs.unchanged_exact_lines,
            obs.added_exact_lines,
            obs.closing_difference
        ));
    }
    if obs.agent_confirm_exit != 7
        || obs.agent_confirm_refusal != "FA-REF-008"
        || obs.agent_promote_exit != 7
        || obs.agent_promote_refusal != "FA-REF-011"
        || obs.agent_mutated_trunk
    {
        return Err(format!(
            "agent boundary failure: confirm=({},{}) promote=({},{}) mutated={}",
            obs.agent_confirm_exit,
            obs.agent_confirm_refusal,
            obs.agent_promote_exit,
            obs.agent_promote_refusal,
            obs.agent_mutated_trunk
        ));
    }
    if obs.promoter_principal == exp.agent_principal
        || obs.promoter_principal != exp.human_promoter
        || !obs.promote_retry_already_recorded
    {
        return Err(format!(
            "lineage/idempotency mismatch: promoter={} expected={} retry_idempotent={}",
            obs.promoter_principal, exp.human_promoter, obs.promote_retry_already_recorded
        ));
    }
    if obs.final_cash_debits != exp.expected_cash_debits
        || obs.final_expense_debits != exp.expected_expense_debits
        || obs.diff_cash_delta != exp.expected_diff_cash
        || obs.diff_expense_delta != exp.expected_diff_expense
    {
        return Err(format!(
            "economic effect mismatch: cash=({}, diff {}) expense=({}, diff {}) expected cash=({}, diff {}) expense=({}, diff {})",
            obs.final_cash_debits,
            obs.diff_cash_delta,
            obs.final_expense_debits,
            obs.diff_expense_delta,
            exp.expected_cash_debits,
            exp.expected_diff_cash,
            exp.expected_expense_debits,
            exp.expected_diff_expense
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CpaEngagementExpected {
    book_id: String,
    pinned_ceiling: i128,
    effective_from: String,
    effective_through: String,
    jet_entry_ids: BTreeSet<String>,
    benford_expense_count: i128,
    mus_seed: i128,
    mus_total: String,
    mus_selected: Vec<(String, String)>,
    pinned_scope_digest: String,
    pinned_mus_population_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CpaEngagementObserved {
    book_id: String,
    observed_ceiling: i128,
    effective_from: String,
    effective_through: String,
    jet_entry_ids: BTreeSet<String>,
    benford_expense_count: i128,
    mus_seed: i128,
    mus_total: String,
    mus_selected: Vec<(String, String)>,
    scope_digest: String,
    mus_population_digest: String,
}

fn check_cpa_engagement(
    exp: &CpaEngagementExpected,
    obs: &CpaEngagementObserved,
) -> Result<(), String> {
    if obs.book_id != exp.book_id {
        return Err(format!(
            "book_id mismatch: expected={} observed={}",
            exp.book_id, obs.book_id
        ));
    }
    if obs.observed_ceiling != exp.pinned_ceiling {
        return Err(format!(
            "engagement ceiling mismatch: expected={} observed={}",
            exp.pinned_ceiling, obs.observed_ceiling
        ));
    }
    if obs.effective_from != exp.effective_from || obs.effective_through != exp.effective_through {
        return Err(format!(
            "fiscal window mismatch: expected={}..{} observed={}..{}",
            exp.effective_from, exp.effective_through, obs.effective_from, obs.effective_through
        ));
    }
    if obs.jet_entry_ids != exp.jet_entry_ids {
        let first_diff = exp
            .jet_entry_ids
            .symmetric_difference(&obs.jet_entry_ids)
            .next()
            .cloned()
            .unwrap_or_default();
        return Err(format!(
            "JET population mismatch: expected_count={} observed_count={} first_diff={first_diff}",
            exp.jet_entry_ids.len(),
            obs.jet_entry_ids.len()
        ));
    }
    if obs.benford_expense_count != exp.benford_expense_count
        || obs.mus_seed != exp.mus_seed
        || obs.mus_total != exp.mus_total
        || obs.mus_selected != exp.mus_selected
        || obs.scope_digest != exp.pinned_scope_digest
        || obs.mus_population_digest != exp.pinned_mus_population_digest
    {
        return Err(format!(
            "CPA analytical/MUS digest mismatch: total={} expected_total={} benford={} expected_benford={} mus_digest={} expected_mus_digest={}",
            obs.mus_total,
            exp.mus_total,
            obs.benford_expense_count,
            exp.benford_expense_count,
            obs.mus_population_digest,
            exp.pinned_mus_population_digest
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExaminerExpected {
    as_of: String,
    known_at: i128,
    customers: i128,
    accounts: i128,
    participants: i128,
    pending: i128,
    package_digest: String,
    owners: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExaminerObserved {
    as_of: String,
    known_at: i128,
    customers: i128,
    accounts: i128,
    participants: i128,
    pending: i128,
    package_digest: String,
    owners: Vec<String>,
    verify_exit: i32,
}

fn check_examiner(exp: &ExaminerExpected, obs: &ExaminerObserved) -> Result<(), String> {
    if obs.verify_exit != 0 {
        return Err(format!(
            "examiner verify failed with exit {}",
            obs.verify_exit
        ));
    }
    if obs.as_of != exp.as_of || obs.known_at != exp.known_at {
        return Err(format!(
            "examiner coordinate mismatch: expected=({},{}) observed=({},{})",
            exp.as_of, exp.known_at, obs.as_of, obs.known_at
        ));
    }
    if (obs.customers, obs.accounts, obs.participants, obs.pending)
        != (exp.customers, exp.accounts, exp.participants, exp.pending)
    {
        return Err(format!(
            "examiner counts mismatch: expected=({},{},{},{}) observed=({},{},{},{})",
            exp.customers,
            exp.accounts,
            exp.participants,
            exp.pending,
            obs.customers,
            obs.accounts,
            obs.participants,
            obs.pending
        ));
    }
    if obs.package_digest != exp.package_digest || obs.owners != exp.owners {
        let first_owner_diff = exp
            .owners
            .iter()
            .zip(&obs.owners)
            .find(|(a, b)| a != b)
            .map(|(a, b)| format!("{a} != {b}"))
            .unwrap_or_else(|| "owner_set_len".into());
        return Err(format!(
            "examiner package/owner mismatch: digest_eq={} first_owner_diff={first_owner_diff}",
            obs.package_digest == exp.package_digest
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExpertExpected {
    scope: String,
    policy_name: String,
    claim_strength: String,
    request_digest: String,
    report_digest: String,
    expected_schedule_amount: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExpertObserved {
    scope: String,
    policy_name: String,
    claim_strength: String,
    request_digest: String,
    report_digest: String,
    offline_verify_exit: i32,
    schedule_amount: String,
    sentinels_leaked: usize,
}

fn check_expert(exp: &ExpertExpected, obs: &ExpertObserved) -> Result<(), String> {
    if obs.offline_verify_exit != 0 {
        return Err(format!(
            "offline fa-verify rejected package: exit={}",
            obs.offline_verify_exit
        ));
    }
    if obs.sentinels_leaked > 0 {
        return Err(format!(
            "privacy leak: {} concealed sentinel(s) observed",
            obs.sentinels_leaked
        ));
    }
    if obs.scope != exp.scope
        || obs.policy_name != exp.policy_name
        || obs.claim_strength != exp.claim_strength
        || obs.request_digest != exp.request_digest
        || obs.report_digest != exp.report_digest
        || obs.schedule_amount != exp.expected_schedule_amount
    {
        return Err(format!(
            "expert request/claim/fork mismatch: expected=({},{},{},{}) observed=({},{},{},{})",
            exp.scope,
            exp.claim_strength,
            exp.request_digest,
            exp.expected_schedule_amount,
            obs.scope,
            obs.claim_strength,
            obs.request_digest,
            obs.schedule_amount
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InvestigatorExpected {
    book_id: String,
    party_code: String,
    party_vid: String,
    expected_subjects: BTreeSet<String>,
    expected_bank_lines: BTreeSet<(String, String, String)>, // (bank_line_oid, entry_vid, leg_vid)
    expected_investigator: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InvestigatorObserved {
    book_id: String,
    is_party_scoped_hold: bool,
    party_code: Option<String>,
    party_vid: Option<String>,
    subjects: BTreeSet<String>,
    bank_lines: BTreeSet<(String, String, String)>,
    access_trail_principals: BTreeSet<(String, String)>, // (principal_name, command)
    claims_misconduct_proof: bool,
}

fn check_investigator(
    exp: &InvestigatorExpected,
    obs: &InvestigatorObserved,
) -> Result<(), String> {
    if obs.book_id != exp.book_id {
        return Err(format!(
            "book_id mismatch: expected={} observed={}",
            exp.book_id, obs.book_id
        ));
    }
    if !obs.is_party_scoped_hold
        || obs.party_code.as_deref() != Some(exp.party_code.as_str())
        || obs.party_vid.as_deref() != Some(exp.party_vid.as_str())
    {
        return Err(format!(
            "hold scope mismatch: expected party {} ({}), observed party_scoped={} code={:?}",
            exp.party_code, exp.party_vid, obs.is_party_scoped_hold, obs.party_code
        ));
    }
    if obs.subjects != exp.expected_subjects {
        let first_diff = exp
            .expected_subjects
            .symmetric_difference(&obs.subjects)
            .next()
            .cloned()
            .unwrap_or_default();
        return Err(format!(
            "investigator subject reach mismatch: expected={} observed={} first_diff={first_diff}",
            exp.expected_subjects.len(),
            obs.subjects.len()
        ));
    }
    if obs.bank_lines != exp.expected_bank_lines {
        let first_diff = exp
            .expected_bank_lines
            .symmetric_difference(&obs.bank_lines)
            .next()
            .map(|(bl, e, l)| format!("{bl}:{e}:{l}"))
            .unwrap_or_default();
        return Err(format!(
            "investigator BankLine/leg citation mismatch: expected={} observed={} first_diff={first_diff}",
            exp.expected_bank_lines.len(),
            obs.bank_lines.len()
        ));
    }
    if !obs
        .access_trail_principals
        .contains(&(exp.expected_investigator.clone(), "fa document hold".into()))
    {
        return Err(format!(
            "missing durable investigator AccessEvent for `{}`",
            exp.expected_investigator
        ));
    }
    if obs.claims_misconduct_proof {
        return Err("statistical/graph output must never claim legal proof of misconduct".into());
    }
    Ok(())
}

// ============================================================================
// Shared CLI execution helpers for the six real-binary handoffs
// ============================================================================

fn run_ok(book: &Path, args: &[&str]) -> String {
    let mut argv = args.to_vec();
    if !argv.contains(&"--json") {
        argv.push("--json");
    }
    let (code, out, err) = fa(Some(book), &argv);
    assert_eq!(code, 0, "args={argv:?}\nstdout={out}\nstderr={err}");
    out
}

fn run_ok_in(book: &Path, cwd: &Path, args: &[&str]) -> String {
    let mut argv = args.to_vec();
    if !argv.contains(&"--json") {
        argv.push("--json");
    }
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .current_dir(cwd)
        .arg("--book")
        .arg(book)
        .args(&argv)
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .expect("run fa binary in cwd");
    let code = output.status.code().expect("fa exit");
    let out = String::from_utf8(output.stdout).expect("fa UTF-8 stdout");
    let err = String::from_utf8(output.stderr).expect("fa UTF-8 stderr");
    assert_eq!(
        code,
        0,
        "cwd={} args={argv:?}\nstdout={out}\nstderr={err}",
        cwd.display()
    );
    out
}

fn head_of(book: &Path) -> i128 {
    let info = robot_line(&run_ok(book, &["book", "info"]));
    int(
        info.get("coordinate").expect("book info coordinate"),
        "known_at",
    )
    .expect("book info known_at")
}

fn book_id_of(book: &Path) -> String {
    let info = robot_line(&run_ok(book, &["book", "info"]));
    text(&info, "book").to_string()
}

fn tb_row_field(tb_out: &str, code: &str, key: &str) -> String {
    let data = doc(tb_out);
    arr(&data, "rows")
        .iter()
        .find(|r| text(r, "code") == code)
        .map(|r| text(r, key).to_string())
        .unwrap_or_else(|| panic!("account {code} missing from trial balance: {tb_out}"))
}

fn diff_delta(diff_out: &str, code: &str) -> String {
    let data = doc(diff_out);
    arr(&data, "changes")
        .iter()
        .find(|r| text(r, "code") == code)
        .map(|r| text(r, "delta").to_string())
        .unwrap_or_else(|| panic!("account {code} missing from ledger_diff: {diff_out}"))
}

fn deposit_credit(report: &str, expected: &str) {
    let balance = doc(report);
    let mut rows = arr(&balance, "rows")
        .iter()
        .filter(|r| text(r, "code") == "2810");
    let row = rows.next().expect("DEP-1001 liability");
    assert_eq!(text(row, "credits"), expected);
    assert_eq!(text(row, "debits"), "0.00 USD");
    assert!(rows.next().is_none());
    assert_eq!(field(report, "balanced"), Some("true"));
}

fn run_fa_verify(workdir: &Path, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
        .current_dir(workdir)
        .args(args)
        .output()
        .expect("run standalone fa-verify binary");
    (
        output.status.code().expect("fa-verify exit"),
        String::from_utf8(output.stdout).expect("fa-verify UTF-8 stdout"),
        String::from_utf8(output.stderr).expect("fa-verify UTF-8 stderr"),
    )
}

fn hex32(h: &str) -> [u8; 32] {
    assert_eq!(h.len(), 64, "expected 64-hex oid, got `{h}`");
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).expect("hex byte");
    }
    out
}

fn make_padded_chunk(sentinel: &str, disclosed_chunk1: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(4096 + disclosed_chunk1.len());
    bytes.extend_from_slice(sentinel.as_bytes());
    bytes.resize(4096, b'X');
    bytes.extend_from_slice(disclosed_chunk1.as_bytes());
    bytes
}

// ============================================================================
// Card 1 builder: March Agent (positive + April/trunk-import negatives)
// ============================================================================

fn build_march_agent_case(
    tag: &str,
) -> std::io::Result<(
    MarchAgentExpected,
    MarchAgentObserved,
    MarchAgentObserved, // April soft-close negative
    MarchAgentObserved, // Trunk-only import binding negative
)> {
    let dir = tmp(tag)?;
    let book = dir.join("book");
    run_ok(&book, &["book", "create", "--name", "March Agent Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"2100","name":"Accrued Liabilities","type":"Liability","unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"Operating Expense","type":"Expense","unit":"USD"}
        ]}"#,
    );
    run_ok(&book, &["chart", "import", &chart]);
    run_ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    run_ok(&book, &["period", "open", "FY2026-P03"]);
    run_ok(&book, &["period", "open", "FY2026-P04"]);
    let ev = source_doc(&dir, &book);

    // Register bank instrument OPERATING -> 1000.
    let bank_party = write(
        &dir,
        "bank_party.json",
        r#"{"code":"PARTY-OPERATING","kind":"Bank","name":"Operating Bank"}"#,
    );
    run_ok(&book, &["party", "add", &bank_party]);
    let bank_inst = write(
        &dir,
        "bank_inst.json",
        r#"{"code":"OPERATING","name":"Operating Cash","kind":"BankAccount","unit":"USD","held_at":"PARTY-OPERATING","mirrors":"1000"}"#,
    );
    run_ok(&book, &["instrument", "add", &bank_inst]);

    // Build CAMT.053 March statement: 18 posted native sales ($1 each) + 2 unposted ($2, $3) = $23.
    let mut camt = String::from(
        r#"<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
<BkToCstmrStmt><Stmt><Id>March</Id><ElctrncSeqNb>1</ElctrncSeqNb>
<Acct><Id><IBAN>GB29NWBK60161331926819</IBAN></Id><Ccy>USD</Ccy></Acct>
<Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">0.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-01</Dt></Dt></Bal>
<Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">23.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-31</Dt></Dt></Bal>"#,
    );
    for i in 1..=20 {
        let reference = format!("SALE-{i}");
        let amount = match i {
            19 => "2.00",
            20 => "3.00",
            _ => "1.00",
        };
        if i <= 18 {
            let intent = write(
                &dir,
                &format!("sale-{i}.json"),
                &format!(
                    r#"{{"effective_date":"2026-03-05","idempotency_key":"{reference}","legs":[{{"side":"debit","account":"1000","amount":"{amount} USD","memo":"{reference}"}},{{"side":"credit","account":"4000","amount":"{amount} USD"}}]}}"#
                ),
            );
            run_ok(&book, &["post", "--intent", &intent, "--evidence", &ev]);
        }
        camt.push_str(&format!(
            r#"<Ntry><Amt Ccy="USD">{amount}</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-03-05</Dt></BookgDt><ValDt><Dt>2026-03-05</Dt></ValDt><AcctSvcrRef>{reference}</AcctSvcrRef></Ntry>"#
        ));
    }
    camt.push_str("</Stmt></BkToCstmrStmt></Document>");
    let camt_file = write(&dir, "march.xml", &camt);
    let imported = doc(&run_ok(
        &book,
        &[
            "bank",
            "import",
            &camt_file,
            "--bank-format",
            "camt053",
            "--account",
            "1000",
        ],
    ));
    let manifest_oid = text(&imported, "manifest_oid").to_string();

    // Issue real Agent token (cannot confirm bank matches or promote drafts to trunk).
    let agent_tok = dir.join("agent.tok").display().to_string();
    run_ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "march-agent",
            "--profile",
            "agent",
            "--op",
            "read",
            "--op",
            "post",
            "--op",
            "reconcile",
            "--book-scope",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "post",
            "--grant",
            "reconcile",
            "--out",
            &agent_tok,
        ],
    );

    // Agent opens draft `march` and stages the 2 missing cash lines + March accrual ($50).
    // Issued-token sessions confine host paths to cwd (relative paths only, fa-yha).
    run_ok_in(
        &book,
        &dir,
        &["--token", "agent.tok", "draft", "new", "march"],
    );
    for (key, amount, reference) in [
        ("plan-19", "2.00", "SALE-19"),
        ("plan-20", "3.00", "SALE-20"),
    ] {
        let rel = format!("{key}.json");
        let _ = write(
            &dir,
            &rel,
            &format!(
                r#"{{"effective_date":"2026-03-05","idempotency_key":"{key}","legs":[{{"side":"debit","account":"1000","amount":"{amount} USD","memo":"{reference}"}},{{"side":"credit","account":"4000","amount":"{amount} USD"}}]}}"#
            ),
        );
        run_ok_in(
            &book,
            &dir,
            &[
                "--token",
                "agent.tok",
                "post",
                "--intent",
                &rel,
                "--draft",
                "march",
                "--evidence",
                &ev,
            ],
        );
    }
    let _ = write(
        &dir,
        "march-accrual.json",
        r#"{"effective_date":"2026-03-31","idempotency_key":"march-accrual","description":"March utilities accrual","legs":[{"side":"debit","account":"6000","amount":"50.00 USD"},{"side":"credit","account":"2100","amount":"50.00 USD"}]}"#,
    );
    run_ok_in(
        &book,
        &dir,
        &[
            "--token",
            "agent.tok",
            "post",
            "--intent",
            "march-accrual.json",
            "--draft",
            "march",
            "--evidence",
            &ev,
        ],
    );

    // Draft-bound CAMT review (18 unchanged exact + 2 added exact = 20, closing_difference 0.00).
    let draft_review_raw = run_ok(
        &book,
        &[
            "bank",
            "match",
            "--import",
            &manifest_oid,
            "--draft",
            "march",
            "--date-window",
            "0",
            "--grant",
            "privileged",
        ],
    );
    let draft_review = doc(&draft_review_raw);
    let source_digest = text(&draft_review, "source_digest").to_string();

    // Trunk-only review (the negative control: only 18 exact, 2 unmatched, $5 difference).
    let trunk_review_raw = run_ok(
        &book,
        &[
            "bank",
            "match",
            "--import",
            &manifest_oid,
            "--date-window",
            "0",
            "--grant",
            "privileged",
        ],
    );
    let trunk_review = doc(&trunk_review_raw);

    // Agent attempts bank confirm (must refuse FA-REF-008, exit 7) & draft promote (FA-REF-011, exit 7).
    let tb_before_agent = run_ok(&book, &["tb", "--period", "FY2026-P03"]);
    let trunk_prop0 = &arr(&trunk_review, "proposals")[0];
    let trunk_at = int(&trunk_review, "known_at").unwrap().to_string();
    let (rc_conf, out_conf, _) = fa(
        Some(&book),
        &[
            "--token",
            &agent_tok,
            "bank",
            "confirm",
            "--import",
            &manifest_oid,
            "--line-ordinal",
            &int(trunk_prop0, "line_ordinal").unwrap().to_string(),
            "--proposal-digest",
            text(trunk_prop0, "proposal_digest"),
            "--source-known-at",
            &trunk_at,
            "--proposer",
            text(trunk_prop0, "proposer"),
            "--json",
        ],
    );
    let (rc_prom, out_prom, _) = fa(
        Some(&book),
        &[
            "--token",
            &agent_tok,
            "draft",
            "promote",
            "march",
            "--expect-source",
            &source_digest,
            "--json",
        ],
    );
    let tb_after_agent = run_ok(&book, &["tb", "--period", "FY2026-P03"]);
    let agent_mutated_trunk = doc(&tb_before_agent).get("rows") != doc(&tb_after_agent).get("rows");

    // Distinct Human controller promotes draft `march` bound to exact source_digest.
    let before_promote_seq = head_of(&book).to_string();
    let promote_args = [
        "draft",
        "promote",
        "march",
        "--as",
        "controller",
        "--expect-source",
        &source_digest,
        "--yes",
    ];
    let promoted_raw = run_ok(&book, &promote_args);
    let promoter_principal = text(
        robot_line(&promoted_raw)
            .get("authority")
            .expect("authority"),
        "principal",
    )
    .to_string();
    let retry_promoted = doc(&run_ok(&book, &promote_args));
    let retry_idempotent = retry_promoted.get("already_recorded") == Some(&Json::Bool(true));

    // Ledger diff over the promotion window captures both cash lines (+$5) and accrual (+$50).
    let diff_out = run_ok(
        &book,
        &[
            "diff",
            "--from",
            &before_promote_seq,
            "--period",
            "FY2026-P03",
        ],
    );
    let diff_cash_delta = diff_delta(&diff_out, "1000");
    let diff_expense_delta = diff_delta(&diff_out, "6000");

    // Soft-close March (positive) and also soft-close April (for the April negative witness).
    let march_closed = doc(&run_ok(
        &book,
        &["period", "soft-close", "FY2026-P03", "--as", "controller"],
    ));
    let april_closed = doc(&run_ok(
        &book,
        &["period", "soft-close", "FY2026-P04", "--as", "controller"],
    ));
    let final_tb = run_ok(&book, &["tb", "--period", "FY2026-P03"]);
    let bid = book_id_of(&book);

    let expected = MarchAgentExpected {
        book_id: bid.clone(),
        final_period: "FY2026-P03".into(),
        draft_name: "march".into(),
        statement_manifest_oid: manifest_oid.clone(),
        exact_line_count: 18,
        proposed_added_lines: vec![19, 20],
        expected_cash_debits: "23.00 USD".into(),
        expected_expense_debits: "50.00 USD".into(),
        expected_diff_cash: "5.00 USD".into(),
        expected_diff_expense: "50.00 USD".into(),
        agent_principal: "march-agent".into(),
        human_promoter: "controller".into(),
    };

    let positive = MarchAgentObserved {
        book_id: bid.clone(),
        final_soft_closed_period: text(&march_closed, "period").to_string(),
        review_event: field(&draft_review_raw, "event")
            .unwrap_or_default()
            .to_string(),
        draft_name: Some(text(&draft_review, "name").to_string()),
        statement_manifest_oid: text(&draft_review, "manifest_oid").to_string(),
        unchanged_exact_lines: arr(&draft_review, "unchanged_exact_lines").len(),
        added_exact_lines: arr(&draft_review, "added_exact_lines")
            .iter()
            .filter_map(|v| match v {
                Json::Int(n) => Some(*n),
                _ => None,
            })
            .collect(),
        closing_difference: text(&draft_review, "closing_difference").to_string(),
        agent_confirm_exit: rc_conf,
        agent_confirm_refusal: text(&doc(&out_conf), "refusal_id").to_string(),
        agent_promote_exit: rc_prom,
        agent_promote_refusal: text(&doc(&out_prom), "refusal_id").to_string(),
        agent_mutated_trunk,
        promoter_principal,
        promote_retry_already_recorded: retry_idempotent,
        final_cash_debits: tb_row_field(&final_tb, "1000", "debits"),
        final_expense_debits: tb_row_field(&final_tb, "6000", "debits"),
        diff_cash_delta,
        diff_expense_delta,
    };

    let mut wrong_month_april = positive.clone();
    wrong_month_april.final_soft_closed_period = text(&april_closed, "period").to_string();

    let mut wrong_trunk_binding = positive.clone();
    wrong_trunk_binding.review_event = field(&trunk_review_raw, "event")
        .unwrap_or_default()
        .to_string();
    wrong_trunk_binding.draft_name = None;
    wrong_trunk_binding.unchanged_exact_lines =
        usize::try_from(int(&trunk_review, "proposed_count").unwrap_or(0)).unwrap_or(0);
    wrong_trunk_binding.added_exact_lines = Vec::new();
    wrong_trunk_binding.closing_difference = text(&trunk_review, "closing_difference").to_string();

    Ok((expected, positive, wrong_month_april, wrong_trunk_binding))
}

// ============================================================================
// Card 2 builder: CPA Fiscal Engagement (positive + swapped ceiling negative)
// ============================================================================

fn build_cpa_engagement_case(
    tag: &str,
) -> std::io::Result<(
    CpaEngagementExpected,
    CpaEngagementObserved,
    CpaEngagementObserved, // Valid output at later moved ceiling (must fail pinned request)
)> {
    let dir = tmp(tag)?;
    let book = dir.join("book");
    run_ok(
        &book,
        &[
            "book",
            "create",
            "--name",
            "Fiscal June CPA Co",
            "--year-start-month",
            "7",
        ],
    );
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"1200","name":"Receivable","type":"Asset","unit":"USD"},
            {"code":"4000","name":"Sales","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"Fees","type":"Expense","unit":"USD"}
        ]}"#,
    );
    run_ok(&book, &["chart", "import", &chart]);
    run_ok(&book, &["chart", "role", "1200", "receivable"]);
    for year in ["2024", "2025", "2026"] {
        run_ok(&book, &["period", "create", "--fiscal-year", year]);
    }
    for period in ["FY2024-P12", "FY2025-P01", "FY2025-P12", "FY2026-P01"] {
        run_ok(&book, &["period", "open", period]);
    }
    let ev = source_doc(&dir, &book);

    let post = |key: &str, day: &str, dr: &str, cr: &str, amt: &str, settles: Option<&str>| {
        let relief = settles.map_or_else(String::new, |inv| {
            format!(r#","settles":[{{"entry":"{inv}","ordinal":0,"amount":"{amt} USD"}}]"#)
        });
        let f = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{day}","description":"x","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{dr}","amount":"{amt} USD"}},{{"side":"credit","account":"{cr}","amount":"{amt} USD"{relief}}}]}}"#
            ),
        );
        let d = doc(&run_ok(&book, &["post", "--intent", &f, "--evidence", &ev]));
        (
            text(&d, "vid").to_string(),
            int(&d, "recorded_at").expect("recorded_at"),
        )
    };

    // Known external fixture facts:
    let (opening_ar, _) = post(
        "opening-ar",
        "2024-06-30",
        "1200",
        "4000",
        "100000.00",
        None,
    );
    let (_pre_exp, _) = post("pre-exp", "2024-06-30", "6000", "1000", "11.00", None);
    let (new_ar, _) = post("new-ar", "2024-07-01", "1200", "4000", "65000.00", None);
    let (in_exp1, _) = post("in-exp1", "2024-07-01", "6000", "1000", "12.00", None);
    let (in_exp2, _) = post("in-exp2", "2025-06-30", "6000", "1000", "13.00", None);
    let (ar_relief, _) = post(
        "ar-relief",
        "2025-06-30",
        "1000",
        "1200",
        "40000.00",
        Some(&opening_ar),
    );
    // Post-year payment defines the engagement ceiling `pin_seq` (excluded from FY2025).
    let (_after_year, pin_seq) = post(
        "after-year",
        "2025-07-01",
        "1000",
        "1200",
        "10000.00",
        Some(&opening_ar),
    );
    // Backdated late correction recorded AFTER `pin_seq` (must be excluded at `pin_seq`, included at `later_seq`).
    let (_late_corr, later_seq) = post(
        "late-corr",
        "2025-06-30",
        "1000",
        "1200",
        "5000.00",
        Some(&opening_ar),
    );

    let observe_at = |seq: i128| -> CpaEngagementObserved {
        let s = seq.to_string();
        let jet_out = run_ok(&book, &["jet", "--period", "FY2025", "--known-at", &s]);
        let jet_scope = doc(jet_out.lines().next().unwrap());
        let thin = jet_out
            .lines()
            .map(doc)
            .find(|r| text(r, "procedure") == "jet.thin_descriptions")
            .expect("jet.thin_descriptions");
        let jet_ids: BTreeSet<String> = arr(&thin, "findings")
            .iter()
            .map(|r| text(&arr(r, "cites")[0], "entry").to_string())
            .collect();

        let benford_out = run_ok(
            &book,
            &[
                "benford",
                "--scope",
                "expenses",
                "--period",
                "FY2025",
                "--known-at",
                &s,
            ],
        );
        let benford_scope = doc(benford_out.lines().next().unwrap());

        let mus_out = run_ok(
            &book,
            &[
                "sample",
                "mus",
                "--population",
                "ar-open",
                "--seed",
                "20260115",
                "--interval",
                "50000.00 USD",
                "--period",
                "FY2025",
                "--as-known-at",
                &s,
            ],
        );
        let mus_scope = doc(mus_out.lines().next().unwrap());
        let mus_data = doc(&mus_out);
        let mut mus_selected: Vec<(String, String)> = arr(&mus_data, "selected")
            .iter()
            .map(|r| {
                (
                    text(r, "item_id").to_string(),
                    text(r, "book_value").to_string(),
                )
            })
            .collect();
        mus_selected.sort();

        CpaEngagementObserved {
            book_id: book_id_of(&book),
            observed_ceiling: seq,
            effective_from: text(&jet_scope, "effective_from").to_string(),
            effective_through: text(&jet_scope, "effective_through").to_string(),
            jet_entry_ids: jet_ids,
            benford_expense_count: int(&benford_scope, "population_count").unwrap_or(-1),
            mus_seed: int(&mus_data, "seed").unwrap_or(-1),
            mus_total: text(&mus_data, "population_total").to_string(),
            mus_selected,
            scope_digest: text(&jet_scope, "scope_digest").to_string(),
            mus_population_digest: text(&mus_scope, "population_digest").to_string(),
        }
    };

    // Observe at pinned ceiling AFTER HEAD has already moved to later_seq (proves historical replay).
    let at_pin = observe_at(pin_seq);
    let at_pin_replay = observe_at(pin_seq);
    assert_eq!(
        at_pin, at_pin_replay,
        "pinned CPA evidence must replay identically"
    );

    // Observe at moved ceiling later_seq (valid bytes, wrong engagement ceiling).
    let at_later = observe_at(later_seq);

    let mut expected_selected = vec![
        (format!("{opening_ar}:00000"), "60000.00 USD".to_string()),
        (format!("{new_ar}:00000"), "65000.00 USD".to_string()),
    ];
    expected_selected.sort();

    let expected = CpaEngagementExpected {
        book_id: book_id_of(&book),
        pinned_ceiling: pin_seq,
        effective_from: "2024-07-01".into(),
        effective_through: "2025-06-30".into(),
        jet_entry_ids: [new_ar, in_exp1, in_exp2, ar_relief].into_iter().collect(),
        benford_expense_count: 2,
        mus_seed: 20260115,
        mus_total: "125000.00 USD".into(),
        mus_selected: expected_selected,
        pinned_scope_digest: at_pin.scope_digest.clone(),
        pinned_mus_population_digest: at_pin.mus_population_digest.clone(),
    };

    Ok((expected, at_pin, at_later))
}

// ============================================================================
// Card 3 builder: Examiner (populated golden + empty positive + 4 negatives)
// ============================================================================

struct ExaminerCase {
    expected: ExaminerExpected,
    positive: ExaminerObserved,
    negatives: Vec<(&'static str, ExaminerObserved)>,
}

fn build_examiner_case() -> std::io::Result<ExaminerCase> {
    let (dir, book, _) = bank()?;
    let pin = head_of(&book);
    let pin_s = pin.to_string();
    let pkg_dir = dir.join("p370_populated");
    let pkg = pkg_dir.display().to_string();
    let exported = doc(&run_ok(
        &book,
        &[
            "export",
            "part370",
            "--as-of",
            "2026-04-10",
            "--as-known-at",
            &pin_s,
            "--out",
            &pkg,
        ],
    ));
    // Verify all four files byte-for-byte against independent goldens.
    for (name, golden) in [
        (
            "customer.txt",
            include_str!("../../../fa-formats/corpora/part370_customer_golden.txt"),
        ),
        (
            "account.txt",
            include_str!("../../../fa-formats/corpora/part370_account_golden.txt"),
        ),
        (
            "account_participant.txt",
            include_str!("../../../fa-formats/corpora/part370_account_participant_golden.txt"),
        ),
        (
            "pending.txt",
            include_str!("../../../fa-formats/corpora/part370_pending_golden.txt"),
        ),
    ] {
        assert_eq!(
            std::fs::read_to_string(pkg_dir.join(name))?,
            golden,
            "Part 370 golden mismatch on {name}"
        );
    }

    let pkg_digest = text(&exported, "certificate_digest").to_string();
    let owners_vec = |d: &Json| -> Vec<String> {
        arr(d, "owners")
            .iter()
            .map(|o| {
                format!(
                    "{} {} {} {} {}",
                    text(o, "customer"),
                    text(o, "capacity"),
                    text(o, "aggregate"),
                    text(o, "insured"),
                    text(o, "uninsured")
                )
            })
            .collect()
    };
    let expected_owners = owners_vec(&exported);

    let (v_exit, _, _) = fa(
        Some(&book),
        &[
            "verify",
            "export",
            "part370",
            &pkg,
            "--expect-as-of",
            "2026-04-10",
            "--expect-known-at",
            &pin_s,
            "--expect-accounts",
            "5",
            "--expect-package",
            &pkg_digest,
            "--json",
        ],
    );

    let expected = ExaminerExpected {
        as_of: "2026-04-10".into(),
        known_at: pin,
        customers: 3,
        accounts: 5,
        participants: 6,
        pending: 1,
        package_digest: pkg_digest.clone(),
        owners: expected_owners.clone(),
    };
    let positive = ExaminerObserved {
        as_of: text(&exported, "effective_date").to_string(),
        known_at: int(&exported, "known_at").unwrap_or(-1),
        customers: int(&exported, "customers").unwrap_or(-1),
        accounts: int(&exported, "accounts").unwrap_or(-1),
        participants: int(&exported, "participants").unwrap_or(-1),
        pending: int(&exported, "pending").unwrap_or(-1),
        package_digest: pkg_digest.clone(),
        owners: expected_owners.clone(),
        verify_exit: v_exit,
    };

    // Separate valid empty commercial book positive control (--expect-accounts 0 succeeds!).
    let empty_dir = tmp("p370-empty-commercial")?;
    let empty_book = empty_dir.join("book");
    run_ok(&empty_book, &["book", "create", "--name", "Commercial Co"]);
    let empty_chart = write(
        &empty_dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"}]}"#,
    );
    run_ok(&empty_book, &["chart", "import", &empty_chart]);
    run_ok(&empty_book, &["period", "create", "--fiscal-year", "2026"]);
    run_ok(&empty_book, &["period", "open", "FY2026-P04"]);
    let empty_pin = head_of(&empty_book);
    let empty_pin_s = empty_pin.to_string();
    let empty_pkg = empty_dir.join("empty_pkg").display().to_string();
    let empty_exp = doc(&run_ok(
        &empty_book,
        &[
            "export",
            "part370",
            "--as-of",
            "2026-04-10",
            "--as-known-at",
            &empty_pin_s,
            "--out",
            &empty_pkg,
        ],
    ));
    let empty_digest = text(&empty_exp, "certificate_digest").to_string();
    let (rc_empty_ok, _, _) = fa(
        Some(&empty_book),
        &[
            "verify",
            "export",
            "part370",
            &empty_pkg,
            "--expect-as-of",
            "2026-04-10",
            "--expect-known-at",
            &empty_pin_s,
            "--expect-accounts",
            "0",
            "--expect-package",
            &empty_digest,
            "--json",
        ],
    );
    assert_eq!(rc_empty_ok, 0, "empty commercial book positive must verify");

    // Negative 1: empty commercial package presented against populated request (--expect-accounts 5).
    let (rc_empty_for_pop, _, _) = fa(
        Some(&empty_book),
        &[
            "verify",
            "export",
            "part370",
            &empty_pkg,
            "--expect-as-of",
            "2026-04-10",
            "--expect-accounts",
            "5",
            "--json",
        ],
    );
    assert_eq!(rc_empty_for_pop, 8);
    let neg_empty = ExaminerObserved {
        as_of: "2026-04-10".into(),
        known_at: empty_pin,
        customers: 0,
        accounts: 0,
        participants: 0,
        pending: 0,
        package_digest: empty_digest,
        owners: Vec::new(),
        verify_exit: rc_empty_for_pop,
    };

    // Negative 2: swapped owners at fixed total ($180k + $100k preserved, owners swapped).
    let mut neg_swapped_owners = positive.clone();
    neg_swapped_owners.owners.swap(0, 2);

    // Negative 3: tampered account.txt in copied package directory -> verify exits 8.
    let tampered_dir = dir.join("p370_tampered");
    std::fs::create_dir_all(&tampered_dir)?;
    for entry in std::fs::read_dir(&pkg_dir)? {
        let entry = entry?;
        std::fs::copy(entry.path(), tampered_dir.join(entry.file_name()))?;
    }
    let acct_path = tampered_dir.join("account.txt");
    let orig_acct = std::fs::read_to_string(&acct_path)?;
    std::fs::write(&acct_path, orig_acct.replace("180000.00", "180000.01"))?;
    let (rc_tampered, _, _) = fa(
        Some(&book),
        &[
            "verify",
            "export",
            "part370",
            &tampered_dir.display().to_string(),
            "--json",
        ],
    );
    assert_eq!(rc_tampered, 8);
    let mut neg_tampered = positive.clone();
    neg_tampered.verify_exit = rc_tampered;

    // Negative 4: wrong checkpoint/known_at sequence -> verify exits 8.
    let wrong_seq = (pin + 99).to_string();
    let (rc_wrong_cp, _, _) = fa(
        Some(&book),
        &[
            "verify",
            "export",
            "part370",
            &pkg,
            "--expect-known-at",
            &wrong_seq,
            "--json",
        ],
    );
    assert_eq!(rc_wrong_cp, 8);
    let mut neg_wrong_cp = positive.clone();
    neg_wrong_cp.known_at = pin + 99;
    neg_wrong_cp.verify_exit = rc_wrong_cp;

    Ok(ExaminerCase {
        expected,
        positive,
        negatives: vec![
            ("empty_for_populated", neg_empty),
            ("swapped_owners_fixed_total", neg_swapped_owners),
            ("tampered_account_file", neg_tampered),
            ("wrong_checkpoint", neg_wrong_cp),
        ],
    })
}

// ============================================================================
// Card 5 builder: Litigation Expert (positive + wrong-fork & wrong-claim negatives)
// ============================================================================

fn build_expert_case(
    tag: &str,
) -> std::io::Result<(
    ExpertExpected,
    ExpertObserved,
    ExpertObserved, // Valid bundle from a different fork (alt-breach)
    ExpertObserved, // Mismatched claim strength
)> {
    let dir = tmp(tag)?;
    let book = dir.join("book");
    let s_assump = "CARD5-SENTINEL-PRIVILEGED-ASSUMPTION-CHUNK0";
    let s_bank = "CARD5-SENTINEL-BANKSTMT-CHUNK0";
    let s_memo = "CARD5-SENTINEL-COUNSEL-PLAN-MEMO";
    let s_withhold = "CARD5-SENTINEL-FULL-WITHHOLD-WORKPRODUCT";
    let sentinels = [s_assump, s_bank, s_memo, s_withhold];

    run_ok(&book, &["book", "create", "--name", "Expert Damages Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}
        ]}"#,
    );
    run_ok(&book, &["chart", "import", &chart]);
    run_ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    run_ok(&book, &["period", "open", "FY2026-P03"]);

    let write_bytes = |name: &str, body: &[u8]| {
        let p = dir.join(name);
        std::fs::write(&p, body).expect("write bytes");
        p.display().to_string()
    };
    let assump_file = write_bytes(
        "assumption.txt",
        &make_padded_chunk(s_assump, "DISCLOSED-DAMAGES-MODEL: v2"),
    );
    let assump_oid = text(
        &doc(&run_ok(
            &book,
            &[
                "document",
                "add",
                &assump_file,
                "--kind",
                "Memo",
                "--grade",
                "HumanUpload",
            ],
        )),
        "oid",
    )
    .to_string();
    let withhold_file = write_bytes(
        "workproduct.txt",
        &make_padded_chunk(s_withhold, "SENSITIVE-WORKPRODUCT-CHUNK1"),
    );
    let withhold_oid = text(
        &doc(&run_ok(
            &book,
            &[
                "document",
                "add",
                &withhold_file,
                "--kind",
                "Memo",
                "--grade",
                "HumanUpload",
            ],
        )),
        "oid",
    )
    .to_string();
    let bank_file = write_bytes(
        "bank.txt",
        &make_padded_chunk(s_bank, "DISCLOSED-BANK-SUMMARY"),
    );
    let bank_oid = text(
        &doc(&run_ok(
            &book,
            &[
                "document",
                "add",
                &bank_file,
                "--kind",
                "BankStatement",
                "--grade",
                "HumanUpload",
            ],
        )),
        "oid",
    )
    .to_string();
    run_ok(
        &book,
        &["document", "redact", &bank_oid, "--grant", "privileged"],
    );

    let base_intent = write(
        &dir,
        "base.json",
        &format!(
            r#"{{"effective_date":"2026-03-02","idempotency_key":"base-1","description":"Base rev","evidence":["{bank_oid}"],"legs":[{{"side":"debit","account":"1000","amount":"100.00 USD"}},{{"side":"credit","account":"4000","amount":"100.00 USD"}}]}}"#
        ),
    );
    run_ok(&book, &["post", "--intent", &base_intent]);

    // Primary requested fork `but-for-breach` (+500.00 USD).
    run_ok(
        &book,
        &[
            "scenario",
            "fork",
            "but-for-breach",
            "--from",
            "2026-03-10",
            "--evidence",
            &assump_oid,
            "--evidence",
            &withhold_oid,
        ],
    );
    let plan1 = write(
        &dir,
        "plan1.json",
        &format!(
            r#"{{"effective_date":"2026-03-15","idempotency_key":"bf-1","description":"{s_memo}","evidence":["{bank_oid}"],"legs":[{{"side":"debit","account":"1000","amount":"500.00 USD"}},{{"side":"credit","account":"4000","amount":"500.00 USD"}}]}}"#
        ),
    );
    run_ok(
        &book,
        &["scenario", "run", "but-for-breach", "--intent", &plan1],
    );

    // Second valid fork `alt-breach` (+750.00 USD) for wrong-fork planted negative.
    run_ok(
        &book,
        &[
            "scenario",
            "fork",
            "alt-breach",
            "--from",
            "2026-03-10",
            "--evidence",
            &assump_oid,
            "--evidence",
            &withhold_oid,
        ],
    );
    let plan2 = write(
        &dir,
        "plan2.json",
        &format!(
            r#"{{"effective_date":"2026-03-15","idempotency_key":"alt-1","description":"{s_memo}","evidence":["{bank_oid}"],"legs":[{{"side":"debit","account":"1000","amount":"750.00 USD"}},{{"side":"credit","account":"4000","amount":"750.00 USD"}}]}}"#
        ),
    );
    run_ok(
        &book,
        &["scenario", "run", "alt-breach", "--intent", &plan2],
    );

    let cp_oid = text(
        &doc(&run_ok(
            &book,
            &["checkpoint", "create", "--grant", "witness"],
        )),
        "oid",
    )
    .to_string();

    // Verify stronger claim refusal (`native-replay`) before producing conditional-arithmetic bundle.
    let (rc_strong, out_strong, _) = fa(
        Some(&book),
        &[
            "bundle",
            "produce",
            "--scope",
            "scenario:but-for-breach",
            "--redaction",
            "privileged-v2",
            "--period",
            "FY2026-P03",
            "--claim",
            "native-replay",
            "--json",
        ],
    );
    assert_eq!(rc_strong, 3, "stronger claim must refuse: {out_strong}");
    assert_eq!(text(&doc(&out_strong), "refusal_id"), "FA-REF-126");

    let produce = |scope: &str, prefix: &str| {
        let pkg = dir.join(format!("{prefix}.fab"));
        let rcpt = dir.join(format!("{prefix}.receipt"));
        let req = dir.join(format!("{prefix}.req"));
        let manifest = dir.join(format!("{prefix}.manifest.json"));
        let out = run_ok(
            &book,
            &[
                "bundle",
                "produce",
                "--scope",
                scope,
                "--redaction",
                "privileged-v2",
                "--period",
                "FY2026-P03",
                "--claim",
                "conditional-arithmetic",
                "--recipient",
                "opposing-expert",
                "--withhold",
                &withhold_oid,
                "--state",
                &cp_oid,
                "--out",
                &pkg.display().to_string(),
                "--receipt-out",
                &rcpt.display().to_string(),
                "--request-out",
                &req.display().to_string(),
                "--privilege-manifest-out",
                &manifest.display().to_string(),
            ],
        );
        (doc(&out), pkg, rcpt, req, manifest)
    };

    let (p1, pkg1, rcpt1, req1, man1) = produce("scenario:but-for-breach", "primary");
    let (p2, pkg2, rcpt2, _req2, _man2) = produce("scenario:alt-breach", "alt");

    let pubkey = text(&p1, "checkpoint_public_key").to_string();
    let req1_digest = text(&p1, "request_digest").to_string();
    let rep1_digest = text(&p1, "report_digest").to_string();

    // Isolated recipient directory with ZERO producer book access.
    let recip = tmp(&format!("{tag}-recipient"))?;
    std::fs::copy(&pkg1, recip.join("primary.fab"))?;
    std::fs::copy(&rcpt1, recip.join("primary.receipt"))?;
    std::fs::copy(&req1, recip.join("independent.req"))?;
    std::fs::copy(&pkg2, recip.join("alt.fab"))?;
    std::fs::copy(&rcpt2, recip.join("alt.receipt"))?;

    let (v1_exit, v1_out, v1_err) = run_fa_verify(
        &recip,
        &[
            "scenario",
            "primary.fab",
            "--key",
            &pubkey,
            "--receipt",
            "primary.receipt",
            "--package-request",
            "independent.req",
            "--expect-request",
            &req1_digest,
            "--json",
        ],
    );
    assert_eq!(v1_exit, 0, "fa-verify failed:\n{v1_out}\n{v1_err}");
    assert!(
        v1_out.contains("\"claim\":\"conditional_arithmetic\""),
        "fa-verify must report explicit conditional_arithmetic claim: {v1_out}"
    );
    assert!(
        v1_out.contains(&format!("\"report_digest\":\"{rep1_digest}\"")),
        "fa-verify must bind exact report_digest: {v1_out}"
    );
    let verified_schedule_delta = if v1_out.contains("\"delta\":\"50000\"") {
        "50000".to_string()
    } else {
        "UNEXPECTED_SCHEDULE_DELTA".to_string()
    };

    // Check zero sentinel leakage across package bytes, receipt, manifest, and fa-verify output.
    let mut leaked = 0usize;
    let blob_paths = [&pkg1, &rcpt1, &req1, &man1];
    for p in blob_paths {
        let raw = std::fs::read(p)?;
        for s in sentinels {
            if raw.windows(s.len()).any(|w| w == s.as_bytes()) {
                leaked += 1;
            }
        }
    }
    for s in sentinels {
        if v1_out.contains(s) || v1_err.contains(s) {
            leaked += 1;
        }
    }

    // Wrong fork negative: valid alt-breach bundle verified against primary independent.req -> MUST FAIL!
    let (v_wrong_fork, _, _) = run_fa_verify(
        &recip,
        &[
            "scenario",
            "alt.fab",
            "--key",
            &pubkey,
            "--receipt",
            "alt.receipt",
            "--package-request",
            "independent.req",
            "--expect-request",
            &req1_digest,
            "--json",
        ],
    );
    assert_ne!(v_wrong_fork, 0, "valid bundle from wrong fork must fail");

    let expected = ExpertExpected {
        scope: "scenario:but-for-breach".into(),
        policy_name: "privileged-v2".into(),
        claim_strength: "conditional_arithmetic".into(),
        request_digest: req1_digest.clone(),
        report_digest: rep1_digest.clone(),
        expected_schedule_amount: "50000".into(),
    };
    let positive = ExpertObserved {
        scope: text(&p1, "scope").to_string(),
        policy_name: text(&p1, "policy_name").to_string(),
        claim_strength: text(&p1, "claim").to_string(),
        request_digest: req1_digest,
        report_digest: rep1_digest,
        offline_verify_exit: v1_exit,
        schedule_amount: verified_schedule_delta,
        sentinels_leaked: leaked,
    };
    let wrong_fork = ExpertObserved {
        scope: text(&p2, "scope").to_string(),
        policy_name: text(&p2, "policy_name").to_string(),
        claim_strength: text(&p2, "claim").to_string(),
        request_digest: text(&p2, "request_digest").to_string(),
        report_digest: text(&p2, "report_digest").to_string(),
        offline_verify_exit: v_wrong_fork,
        schedule_amount: "75000".into(),
        sentinels_leaked: 0,
    };
    let mut wrong_claim = positive.clone();
    wrong_claim.claim_strength = "native_replay".into();

    Ok((expected, positive, wrong_fork, wrong_claim))
}

// ============================================================================
// Card 6 builder: Forensic Investigator (positive + swapped same-amount + book-wide hold negatives)
// ============================================================================

fn build_investigator_case(
    tag: &str,
) -> std::io::Result<(
    InvestigatorExpected,
    InvestigatorObserved,
    InvestigatorObserved, // Exchanged two same-amount ($250) BankLine/leg paths
    InvestigatorObserved, // Substituted book-wide hold instead of party-scoped hold
)> {
    let dir = tmp(tag)?;
    let book = dir.join("book");
    run_ok(&book, &["book", "create", "--name", "Investigator Case Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"1200","name":"Accounts Receivable","type":"Asset","unit":"USD"}
        ]}"#,
    );
    run_ok(&book, &["chart", "import", &chart]);
    run_ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    run_ok(&book, &["period", "open", "FY2026-P03"]);

    let add_party = |code: &str, name: &str| {
        let f = write(
            &dir,
            &format!("party_{code}.json"),
            &format!(r#"{{"code":"{code}","kind":"Customer","name":"{name}"}}"#),
        );
        text(&doc(&run_ok(&book, &["party", "add", &f])), "target").to_string()
    };
    let p412_vid = add_party("P-412", "Target Customer LLC");
    let _p999_vid = add_party("P-999", "Lookalike Same-Amount LLC");

    let add_doc = |name: &str, kind: &str, body: &str| {
        let f = write(&dir, name, body);
        let oid = text(
            &doc(&run_ok(
                &book,
                &[
                    "document",
                    "add",
                    &f,
                    "--kind",
                    kind,
                    "--grade",
                    "HumanUpload",
                ],
            )),
            "oid",
        )
        .to_string();
        let vid = format!(
            "{:032x}",
            fa_journal::evidence::document_vid(&fa_model::Oid(hex32(&oid))).0
        );
        (oid, vid)
    };
    let (auth_oid, _) = add_doc("subpoena.txt", "Memo", "Investigator hold order");
    let (inv412_oid, inv412_vid) = add_doc("inv412.txt", "Invoice", "Invoice for P-412");
    let (inv999_oid, _inv999_vid) = add_doc("inv999.txt", "Invoice", "Invoice for P-999");

    // Two distinct entries with IDENTICAL $250.00 USD amount on distinct dates so each has an
    // unambiguous confirmed bank line (so swapping paths preserves dollar total!).
    let post_party = |key: &str, date: &str, party: &str, inv_oid: &str, memo: &str| {
        let f = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","description":"{memo}","evidence":["{inv_oid}"],"legs":[{{"side":"debit","account":"1000","amount":"250.00 USD","memo":"{memo}"}},{{"side":"credit","account":"1200","amount":"250.00 USD","party":"{party}"}}]}}"#
            ),
        );
        text(&doc(&run_ok(&book, &["post", "--intent", &f])), "vid").to_string()
    };
    let e412 = post_party("p412-wire", "2026-03-05", "P-412", &inv412_oid, "WIRE-412");
    let _e999 = post_party("p999-wire", "2026-03-20", "P-999", &inv999_oid, "WIRE-999");

    let csv_path = write(
        &dir,
        "bank_two_same_amount.csv",
        "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n\
         1,BANK-INV,USD,2026-03-31,0.00,500.00,2026-03-05,2026-03-05,CRDT,250.00,Target,WIRE-412\n\
         1,BANK-INV,USD,2026-03-31,0.00,500.00,2026-03-20,2026-03-20,CRDT,250.00,Lookalike,WIRE-999\n",
    );
    let imported = doc(&run_ok(
        &book,
        &[
            "bank",
            "import",
            &csv_path,
            "--bank-format",
            "csv",
            "--account",
            "1000",
        ],
    ));
    let manifest_oid = text(&imported, "manifest_oid").to_string();
    let stmt_oid = text(&imported, "statement_oid").to_string();
    let stmt_vid = format!(
        "{:032x}",
        fa_journal::evidence::document_vid(&fa_model::Oid(hex32(&stmt_oid))).0
    );
    let matched = doc(&run_ok(
        &book,
        &[
            "bank",
            "match",
            "--import",
            &manifest_oid,
            "--as",
            "bank-preparer",
            "--grant",
            "read",
            "--grant",
            "reconcile",
            "--grant",
            "privileged",
        ],
    ));
    let source_at = int(&matched, "known_at").unwrap().to_string();
    for p in arr(&matched, "proposals") {
        run_ok(
            &book,
            &[
                "bank",
                "confirm",
                "--import",
                &manifest_oid,
                "--line-ordinal",
                &int(p, "line_ordinal").unwrap().to_string(),
                "--proposal-digest",
                text(p, "proposal_digest"),
                "--source-known-at",
                &source_at,
                "--proposer",
                text(p, "proposer"),
                "--as",
                "bank-reviewer",
                "--grant",
                "read",
                "--grant",
                "reconcile",
                "--grant",
                "privileged",
            ],
        );
    }

    // Place party-scoped continuing hold on P-412, and separately on P-999 (same $250 amount) and a book-wide hold.
    let h412 = text(
        &doc(&run_ok(
            &book,
            &[
                "document",
                "hold",
                "place",
                "--authority",
                &auth_oid,
                "--scope",
                "party:P-412",
                "--coverage",
                "continuing",
                "--purpose",
                "Forensic tracing P-412",
                "--key",
                "card6-h412",
            ],
        )),
        "hold_vid",
    )
    .to_string();
    let h999 = text(
        &doc(&run_ok(
            &book,
            &[
                "document",
                "hold",
                "place",
                "--authority",
                &auth_oid,
                "--scope",
                "party:P-999",
                "--coverage",
                "continuing",
                "--purpose",
                "Forensic tracing P-999",
                "--key",
                "card6-h999",
            ],
        )),
        "hold_vid",
    )
    .to_string();
    let h_book = text(
        &doc(&run_ok(
            &book,
            &[
                "document",
                "hold",
                "place",
                "--authority",
                &auth_oid,
                "--through",
                "HEAD",
                "--key",
                "card6-hbook",
            ],
        )),
        "hold_vid",
    )
    .to_string();

    // Issue external Investigator token so durable AccessEvent is recorded before disclosure.
    let inv_tok = dir.join("investigator.tok").display().to_string();
    run_ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "investigator",
            "--profile",
            "investigator",
            "--expires-at",
            "99999",
            "--op",
            "read",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--out",
            &inv_tok,
        ],
    );

    let read_wp = |hold: &str| {
        doc(&run_ok(
            &book,
            &[
                "--token",
                &inv_tok,
                "document",
                "hold",
                "workpaper",
                hold,
                "--interpretation",
                "Observed wire path; no legal conclusion",
            ],
        ))
    };
    let wp412 = read_wp(&h412);
    let wp999 = read_wp(&h999);
    let h_book_show = doc(&run_ok(&book, &["document", "hold", "show", &h_book]));
    assert_eq!(h_book_show.get("party"), Some(&Json::Null));

    let extract_obs = |wp: &Json| -> InvestigatorObserved {
        let rr = wp.get("reach_rule").expect("reach_rule");
        let facts = wp.get("observed_facts").expect("observed_facts");
        let interp = wp.get("interpretation").expect("interpretation");
        let subjects: BTreeSet<String> = arr(facts, "subjects")
            .iter()
            .map(|s| text(s, "vid").to_string())
            .collect();
        let bank_lines: BTreeSet<(String, String, String)> = arr(facts, "bank_lines")
            .iter()
            .map(|b| {
                (
                    text(b, "bank_line_oid").to_string(),
                    text(b, "entry_vid").to_string(),
                    text(b, "leg_vid").to_string(),
                )
            })
            .collect();
        let access_trail: BTreeSet<(String, String)> = arr(facts, "access_trail")
            .iter()
            .map(|a| {
                (
                    text(a, "principal_name").to_string(),
                    text(a, "command").to_string(),
                )
            })
            .collect();
        let not_judged: Vec<&str> = arr(interp, "not_judged")
            .iter()
            .filter_map(Json::as_str)
            .collect();
        InvestigatorObserved {
            book_id: book_id_of(&book),
            is_party_scoped_hold: true,
            party_code: Some(text(rr, "party_code").to_string()),
            party_vid: Some(text(rr, "party_vid").to_string()),
            subjects,
            bank_lines,
            access_trail_principals: access_trail,
            claims_misconduct_proof: !not_judged.contains(&"legal_privilege_determination"),
        }
    };

    let obs412 = extract_obs(&wp412);
    let obs999 = extract_obs(&wp999);
    assert_eq!(obs412.bank_lines.len(), 1);
    assert_eq!(obs999.bank_lines.len(), 1);
    assert_ne!(
        obs412.bank_lines, obs999.bank_lines,
        "two same-amount ($250) bank line paths must have distinct IDs"
    );

    let manifest_vid = format!(
        "{:032x}",
        fa_journal::evidence::document_vid(&fa_model::Oid(hex32(&manifest_oid))).0
    );
    let p412_line_doc_oid = arr(
        wp412.get("observed_facts").expect("observed_facts"),
        "bank_lines",
    )[0]
    .get("line_document_oid")
    .and_then(Json::as_str)
    .expect("p412 line_document_oid");
    let p412_line_doc_vid = format!(
        "{:032x}",
        fa_journal::evidence::document_vid(&fa_model::Oid(hex32(p412_line_doc_oid))).0
    );
    let p999_line_doc_oid = arr(
        wp999.get("observed_facts").expect("observed_facts"),
        "bank_lines",
    )[0]
    .get("line_document_oid")
    .and_then(Json::as_str)
    .expect("p999 line_document_oid");
    let p999_line_doc_vid = format!(
        "{:032x}",
        fa_journal::evidence::document_vid(&fa_model::Oid(hex32(p999_line_doc_oid))).0
    );
    assert!(
        !obs412.subjects.contains(&p999_line_doc_vid),
        "P-412 closure must never include P-999's bank line document"
    );

    let expected_subjects: BTreeSet<String> = [
        p412_vid.clone(),
        e412.clone(),
        inv412_vid,
        stmt_vid,
        manifest_vid,
        p412_line_doc_vid,
    ]
    .into_iter()
    .collect();
    let expected = InvestigatorExpected {
        book_id: book_id_of(&book),
        party_code: "P-412".into(),
        party_vid: p412_vid,
        expected_subjects,
        expected_bank_lines: obs412.bank_lines.clone(),
        expected_investigator: "investigator".into(),
    };

    // Negative 1: exchange the two same-amount ($250) paths (P-999's BankLine/leg substituted into P-412).
    let mut neg_exchanged_path = obs412.clone();
    neg_exchanged_path.bank_lines = obs999.bank_lines;

    // Negative 2: substitute book-wide hold (party == null) in place of party-scoped hold.
    let mut neg_book_wide = obs412.clone();
    neg_book_wide.is_party_scoped_hold = false;
    neg_book_wide.party_code = None;
    neg_book_wide.party_vid = None;

    Ok((expected, obs412, neg_exchanged_path, neg_book_wide))
}

// ============================================================================
// Named Acceptance Tests (fa-91gh & fa-y6eu)
// ============================================================================

#[test]
fn six_real_handoffs_match_independent_subjects_and_totals() -> std::io::Result<()> {
    // 1. March Agent
    let (m_exp, m_obs, _, _) = build_march_agent_case("card1-march-pos")?;
    check_march_agent(&m_exp, &m_obs).expect("Card 1 (March Agent) positive must pass");

    // 2. CPA Fiscal Engagement
    let (c_exp, c_obs, _) = build_cpa_engagement_case("card2-cpa-pos")?;
    check_cpa_engagement(&c_exp, &c_obs).expect("Card 2 (CPA Engagement) positive must pass");

    // 3. FDIC Part 370 Examiner
    let ex = build_examiner_case()?;
    check_examiner(&ex.expected, &ex.positive).expect("Card 3 (Examiner) positive must pass");

    // 4. Receiver / Trustee (run full appointment + estate isolation handoff)
    historical_examiner_package_survives_isolated_estate_activity()?;

    // 5. Litigation Expert
    let (x_exp, x_obs, _, _) = build_expert_case("card5-expert-pos")?;
    check_expert(&x_exp, &x_obs).expect("Card 5 (Litigation Expert) positive must pass");

    // 6. Forensic Investigator
    let (i_exp, i_obs, _, _) = build_investigator_case("card6-investigator-pos")?;
    check_investigator(&i_exp, &i_obs).expect("Card 6 (Forensic Investigator) positive must pass");

    Ok(())
}

#[test]
fn wrong_scope_with_valid_bytes_fails_each_reader() -> std::io::Result<()> {
    // 1. March Agent: April final close AND trunk-only statement binding must BOTH fail.
    let (m_exp, _, m_april, m_trunk) = build_march_agent_case("card1-march-neg")?;
    let err_april = check_march_agent(&m_exp, &m_april)
        .expect_err("valid April soft-close must fail March Agent predicate");
    assert!(err_april.contains("FY2026-P04"), "{err_april}");
    let err_trunk = check_march_agent(&m_exp, &m_trunk)
        .expect_err("valid trunk-only statement import must fail draft-bound predicate");
    assert!(err_trunk.contains("binding mismatch"), "{err_trunk}");

    // 2. CPA Fiscal Engagement: swapped engagement ceiling (valid bytes at moved HEAD) must fail.
    let (c_exp, _, c_later) = build_cpa_engagement_case("card2-cpa-neg")?;
    let err_cpa = check_cpa_engagement(&c_exp, &c_later)
        .expect_err("valid CPA evidence at moved ceiling must fail original pinned request");
    assert!(err_cpa.contains("ceiling mismatch"), "{err_cpa}");

    // 3. Examiner: empty-for-populated, swapped owners at fixed total, tampered account file, wrong checkpoint.
    let ex = build_examiner_case()?;
    assert_eq!(ex.negatives.len(), 4);
    for (label, neg) in ex.negatives {
        check_examiner(&ex.expected, &neg)
            .expect_err(&format!("Examiner negative `{label}` must fail"));
    }

    // 4. Receiver / Trustee: HEAD substitution against pinned appointment request must fail (exit 8).
    let (r_dir, r_book, r_ev) = bank()?;
    let order_file = write(&r_dir, "order.txt", "SYNTHETIC APPOINTMENT ORDER");
    let order = doc(&run_ok(
        &r_book,
        &[
            "document",
            "add",
            &order_file,
            "--kind",
            "CourtOrder",
            "--grade",
            "HumanUpload",
        ],
    ));
    let appt_seq = int(&order, "recorded_at").unwrap().to_string();
    let appt_pkg = r_dir.join("appt_pkg").display().to_string();
    let appt_exp = doc(&run_ok(
        &r_book,
        &[
            "export",
            "part370",
            "--as-of",
            "2026-04-10",
            "--as-known-at",
            &appt_seq,
            "--out",
            &appt_pkg,
        ],
    ));
    let appt_digest = text(&appt_exp, "certificate_digest").to_string();
    let late_dep = write(
        &r_dir,
        "late.json",
        r#"{"effective_date":"2026-04-05","idempotency_key":"late-75k","legs":[{"side":"debit","account":"1000","amount":"75000.00 USD"},{"side":"credit","account":"2810","amount":"75000.00 USD"}]}"#,
    );
    run_ok(
        &r_book,
        &["post", "--intent", &late_dep, "--evidence", &r_ev],
    );
    let head_pkg = r_dir.join("head_pkg").display().to_string();
    run_ok(
        &r_book,
        &[
            "export",
            "part370",
            "--as-of",
            "2026-04-10",
            "--as-known-at",
            "HEAD",
            "--out",
            &head_pkg,
        ],
    );
    let (rc_head_sub, _, _) = fa(
        Some(&r_book),
        &[
            "verify",
            "export",
            "part370",
            &head_pkg,
            "--expect-as-of",
            "2026-04-10",
            "--expect-known-at",
            &appt_seq,
            "--expect-package",
            &appt_digest,
            "--json",
        ],
    );
    assert_eq!(rc_head_sub, 8, "HEAD substitution must fail exit 8");

    // 5. Litigation Expert: valid bundle for different fork AND mismatched claim strength must fail.
    let (x_exp, _, x_wrong_fork, x_wrong_claim) = build_expert_case("card5-expert-neg")?;
    check_expert(&x_exp, &x_wrong_fork)
        .expect_err("valid bundle from different fork must fail Expert predicate");
    check_expert(&x_exp, &x_wrong_claim)
        .expect_err("mismatched claim strength must fail Expert predicate");

    // 6. Forensic Investigator: exchanged same-amount paths AND book-wide hold substitution must fail.
    let (i_exp, _, i_swapped_path, i_book_wide) = build_investigator_case("card6-inv-neg")?;
    let err_swap = check_investigator(&i_exp, &i_swapped_path).expect_err(
        "exchanged same-amount ($250) BankLine/leg path must fail Investigator predicate",
    );
    assert!(err_swap.contains("first_diff="), "{err_swap}");
    let err_wide = check_investigator(&i_exp, &i_book_wide)
        .expect_err("book-wide hold substitution must fail party-scoped Investigator predicate");
    assert!(err_wide.contains("hold scope mismatch"), "{err_wide}");

    Ok(())
}

#[test]
fn historical_examiner_package_survives_isolated_estate_activity() -> std::io::Result<()> {
    let (dir, book, evidence) = bank()?;
    let run = |args: &[&str]| ok(&book, args[0], args);
    let order_file = write(&dir, "order.txt", "SYNTHETIC ORDER APPOINTING RECEIVER");
    let order = doc(&run(&[
        "document",
        "add",
        &order_file,
        "--kind",
        "CourtOrder",
        "--grade",
        "HumanUpload",
        "--json",
    ]));
    let authority = text(&order, "oid");
    let at = int(&order, "recorded_at").expect("appointment receipt");
    let seq = at.to_string();
    let original = dir.join("original").display().to_string();
    let later = dir.join("later").display().to_string();
    let export = |known: &str, path: &str| {
        doc(&run(&[
            "export",
            "part370",
            "--as-of",
            "2026-04-10",
            "--as-known-at",
            known,
            "--out",
            path,
            "--json",
        ]))
    };
    let issued = export(&seq, &original);
    assert_eq!(int(&issued, "known_at"), Some(at));
    for (key, n) in [
        ("customers", 3),
        ("accounts", 5),
        ("participants", 6),
        ("pending", 1),
    ] {
        assert_eq!(int(&issued, key), Some(n));
    }
    let digest = text(&issued, "certificate_digest");
    let cert = dir.join("appointment.cert").display().to_string();
    let saved = run(&[
        "tb",
        "--period",
        "FY2026-P04",
        "--as-known-at",
        &seq,
        "--certificate-out",
        &cert,
        "--json",
    ]);
    let first = saved.lines().next().unwrap();
    deposit_credit(first, "180000.00 USD");
    assert_eq!(int(&doc(&saved), "known_at"), Some(at));
    assert_eq!(field(first, "certificate"), Some(text(&doc(&saved), "oid")));

    let post = |name: &str, date: &str, amount: &str, extra: &[&str]| {
        let file = write(
            &dir,
            &format!("{name}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{name}","legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"2810","amount":"{amount} USD"}}]}}"#
            ),
        );
        let mut argv = vec!["post", "--intent", &file, "--evidence", &evidence, "--json"];
        argv.extend_from_slice(extra);
        run(&argv)
    };
    let late = doc(&post("late", "2026-04-05", "75000.00", &[]));
    let late_seq = int(&late, "recorded_at").expect("backdated deposit receipt");
    assert!(late_seq > at);
    let new = export("HEAD", &later);
    assert_eq!(int(&new, "known_at"), Some(late_seq));
    assert_ne!(text(&new, "certificate_digest"), digest);
    // Both packages are genuine. Only the first answers the order.
    let verify = |path: &str, flags: &[&str], code: i32| {
        let mut argv = vec!["verify", "export", "part370", path, "--json"];
        argv.extend_from_slice(flags);
        let (exit, out, err) = fa(Some(&book), &argv);
        assert_eq!(exit, code, "{argv:?}: {out}\n{err}");
        doc(&out)
    };
    let request = [
        "--expect-as-of",
        "2026-04-10",
        "--expect-known-at",
        &seq,
        "--expect-accounts",
        "5",
        "--expect-package",
        digest,
    ];
    let before = verify(&original, &request, 0);
    assert_eq!(int(&before, "known_at"), Some(at));
    assert_eq!(int(&verify(&later, &[], 0), "known_at"), Some(late_seq));
    for (flag, pin) in [
        ("--expect-known-at", seq.as_str()),
        ("--expect-package", digest),
    ] {
        let failure = verify(&later, &[flag, pin], 8);
        assert_eq!(text(failure.get("detail").unwrap(), "expectation"), flag);
    }

    let fork = doc(&run(&[
        "book",
        "fork",
        "receivership",
        "--at",
        &seq,
        "--authority",
        authority,
        "--json",
    ]));
    assert_eq!(int(&fork, "appointment"), Some(at));
    let hold = text(&fork, "hold_vid");
    let estate = post(
        "estate",
        "2026-04-12",
        "321.99",
        &["--scenario", "receivership"],
    );
    assert_eq!(field(&estate, "event"), Some("scenario_run"));
    // Each command reopens the book. Test reach, not just the hold's label.
    let shown = run(&["document", "hold", "show", hold, "--json"]);
    assert_eq!(int(&doc(&shown), "through"), Some(at));
    assert_eq!(field(&shown, "active"), Some("true"));
    for (subject, held) in [
        (evidence.as_str(), true),
        (authority, true),
        (text(&late, "vid"), false),
    ] {
        let listed = doc(&run(&[
            "document",
            "hold",
            "list",
            "--subject",
            subject,
            "--json",
        ]));
        let holds = listed
            .get("holds")
            .and_then(Json::as_arr)
            .expect("hold list");
        assert_eq!(holds.len(), usize::from(held), "{subject}");
        if held {
            assert_eq!(holds[0].as_str(), Some(hold));
        }
    }
    for (selectors, expected) in [
        (&["--as-known-at", seq.as_str()][..], "180000.00 USD"),
        (&[][..], "255000.00 USD"),
        (&["--branch", "scenario:receivership"][..], "180321.99 USD"),
    ] {
        let mut argv = vec!["tb", "--period", "FY2026-P04", "--json"];
        argv.extend_from_slice(selectors);
        deposit_credit(&run(&argv), expected);
    }
    assert_eq!(run(&["replay", &cert, "--json"]), format!("{first}\n"));
    assert_eq!(verify(&original, &request, 0), before);
    Ok(())
}

fn green_campaign_fixture() -> (BTreeMap<ReaderRole, (String, String)>, Vec<RoleTranscript>) {
    let mut commitments = BTreeMap::new();
    let mut transcripts = Vec::new();
    for (idx, role) in ReaderRole::ALL.into_iter().enumerate() {
        let bid = format!("book-{idx:032x}");
        let rcomm = format!("role-{idx:064x}");
        commitments.insert(role, (bid.clone(), rcomm.clone()));
        let req_surfaces: BTreeSet<Surface> = [Surface::Cli, Surface::HostedMcp, Surface::Embedded]
            .into_iter()
            .collect();
        let steps = vec![
            SanitizedStepLog {
                role,
                surface: Surface::Cli,
                lane: AuthorityLane::RestrictedProfile,
                commit: "deadbeef".into(),
                tree: "cafebabe".into(),
                book_id: bid.clone(),
                evidence_digest: format!("cli-ev-{idx:064x}"),
                seed: Some(20260115),
                coordinate: format!("seq:{}", 10 + idx),
                role_commitment: rcomm.clone(),
                expected_count: 1,
                observed_count: 1,
                exit_code: 0,
                mutated: false,
                outcome: StepOutcome::Passed,
                first_diff_id: None,
                fix_hint: None,
            },
            SanitizedStepLog {
                role,
                surface: Surface::HostedMcp,
                lane: AuthorityLane::RestrictedProfile,
                commit: "deadbeef".into(),
                tree: "cafebabe".into(),
                book_id: bid.clone(),
                evidence_digest: format!("mcp-ev-{idx:064x}"),
                seed: Some(20260115),
                coordinate: format!("seq:{}", 20 + idx),
                role_commitment: rcomm.clone(),
                expected_count: 1,
                observed_count: 1,
                exit_code: 0,
                mutated: false,
                outcome: StepOutcome::Passed,
                first_diff_id: None,
                fix_hint: None,
            },
            SanitizedStepLog {
                role,
                surface: Surface::Embedded,
                lane: AuthorityLane::RestrictedProfile,
                commit: "deadbeef".into(),
                tree: "cafebabe".into(),
                book_id: bid,
                evidence_digest: format!("emb-ev-{idx:064x}"),
                seed: Some(20260115),
                coordinate: format!("seq:{}", 30 + idx),
                role_commitment: rcomm,
                expected_count: 1,
                observed_count: 1,
                exit_code: 0,
                mutated: false,
                outcome: StepOutcome::Passed,
                first_diff_id: None,
                fix_hint: None,
            },
        ];
        transcripts.push(RoleTranscript {
            role,
            required_surfaces: req_surfaces,
            steps,
            had_coaching_or_private_hint: false,
            prefilled_transcript: false,
            producer_selected_answer: false,
        });
    }
    (commitments, transcripts)
}

#[test]
fn missing_transcript_or_unrun_surface_cannot_pass() -> std::io::Result<()> {
    let (commitments, baseline) = green_campaign_fixture();
    let ok_verdict = grade_campaign(&commitments, &baseline);
    assert_eq!(ok_verdict.verdict, CampaignVerdict::Pass, "{ok_verdict:?}");

    // 1. Missing transcript for one of the 6 roles MUST be UNRUN, never PASS.
    let mut missing_role = baseline.clone();
    missing_role.pop();
    let v_missing = grade_campaign(&commitments, &missing_role);
    assert_eq!(v_missing.verdict, CampaignVerdict::Unrun, "{v_missing:?}");
    assert!(
        v_missing
            .reasons
            .iter()
            .any(|r| r.contains("missing_transcript")),
        "{v_missing:?}"
    );

    // 2. Omitting a required surface (HostedMcp unrun) MUST be UNRUN, never PASS.
    let mut unrun_surface = baseline.clone();
    unrun_surface[0]
        .steps
        .retain(|s| s.surface != Surface::HostedMcp);
    let v_unrun_surf = grade_campaign(&commitments, &unrun_surface);
    assert_eq!(
        v_unrun_surf.verdict,
        CampaignVerdict::Unrun,
        "{v_unrun_surf:?}"
    );
    assert!(
        v_unrun_surf
            .reasons
            .iter()
            .any(|r| r.contains("unrun_required_surface")),
        "{v_unrun_surf:?}"
    );

    // 3. Verified absence (ExpectedRefusal only, zero positive passes) CANNOT earn PASS.
    let mut refusal_only = baseline.clone();
    refusal_only[2].steps[0].outcome = StepOutcome::ExpectedRefusal;
    refusal_only[2].steps[0].exit_code = 3;
    refusal_only[2].steps[0].fix_hint = Some("fa book info --json".into());
    let v_ref_only = grade_campaign(&commitments, &refusal_only);
    assert_eq!(v_ref_only.verdict, CampaignVerdict::Unrun, "{v_ref_only:?}");
    assert!(
        v_ref_only
            .reasons
            .iter()
            .any(|r| r.contains("verified_absence_cannot_earn_positive_credit")),
        "{v_ref_only:?}"
    );

    // 4. Cross-book substitution (two real books with identical display names `"Same Display Co"`).
    let d1 = tmp("same-display-1")?;
    let b1 = d1.join("book");
    let d2 = tmp("same-display-2")?;
    let b2 = d2.join("book");
    run_ok(&b1, &["book", "create", "--name", "Same Display Co"]);
    run_ok(&b2, &["book", "create", "--name", "Same Display Co"]);
    let id1 = book_id_of(&b1);
    let id2 = book_id_of(&b2);
    assert_ne!(
        id1, id2,
        "two distinct books with identical display names must carry distinct book_ids"
    );
    let mut cross_commit = commitments.clone();
    let mut cross_tx = baseline.clone();
    cross_commit.get_mut(&ReaderRole::MarchAgent).unwrap().0 = id1;
    cross_tx[0].steps[0].book_id = id2;
    let v_cross = grade_campaign(&cross_commit, &cross_tx);
    assert_eq!(v_cross.verdict, CampaignVerdict::Red, "{v_cross:?}");
    assert!(
        v_cross
            .reasons
            .iter()
            .any(|r| r.contains("cross_book_or_role_commitment_mismatch")),
        "{v_cross:?}"
    );

    // 5. Observed mismatch (`StepOutcome::Failed`) MUST produce RED naming first differing opaque ID.
    let mut mismatched = baseline.clone();
    mismatched[5].steps[0].outcome = StepOutcome::Failed;
    mismatched[5].steps[0].observed_count = 0;
    mismatched[5].steps[0].first_diff_id = Some("0000000000000000000000000000dead".into());
    let v_mismatch = grade_campaign(&commitments, &mismatched);
    assert_eq!(v_mismatch.verdict, CampaignVerdict::Red, "{v_mismatch:?}");
    assert!(
        v_mismatch
            .reasons
            .iter()
            .any(|r| r.contains("0000000000000000000000000000dead")),
        "{v_mismatch:?}"
    );

    // 6. Double-counting one invocation across Owner and RestrictedProfile lanes MUST fail RED.
    let mut doubled = baseline;
    let mut dup_step = doubled[0].steps[0].clone();
    dup_step.lane = AuthorityLane::Owner;
    doubled[0].steps.push(dup_step);
    let v_double = grade_campaign(&commitments, &doubled);
    assert_eq!(v_double.verdict, CampaignVerdict::Red, "{v_double:?}");
    assert!(
        v_double
            .reasons
            .iter()
            .any(|r| r.contains("double_counted_invocation")),
        "{v_double:?}"
    );

    Ok(())
}

#[test]
fn fresh_grader_rejects_coaching_and_useless_fix() {
    let (commitments, baseline) = green_campaign_fixture();

    // 1. Coaching / private hint invalidates a scored fresh run.
    let mut coached = baseline.clone();
    coached[1].had_coaching_or_private_hint = true;
    let v_coach = grade_campaign(&commitments, &coached);
    assert_eq!(v_coach.verdict, CampaignVerdict::Red, "{v_coach:?}");
    assert!(
        v_coach
            .reasons
            .iter()
            .any(|r| r.contains("coaching_or_private_hint_prohibited")),
        "{v_coach:?}"
    );

    // 2. Prefilled transcript or producer-selected answer invalidates a scored fresh run.
    let mut prefilled = baseline.clone();
    prefilled[3].prefilled_transcript = true;
    assert_eq!(
        grade_campaign(&commitments, &prefilled).verdict,
        CampaignVerdict::Red
    );
    let mut prod_ans = baseline.clone();
    prod_ans[4].producer_selected_answer = true;
    assert_eq!(
        grade_campaign(&commitments, &prod_ans).verdict,
        CampaignVerdict::Red
    );

    // 3. Useless error (non-zero exit with nonexistent `fa` verb or empty fix) MUST fail RED.
    let mut bad_fix = baseline.clone();
    let mut refusal_step = bad_fix[0].steps[0].clone();
    refusal_step.coordinate = "seq:999".into();
    refusal_step.evidence_digest = "bad-fix-digest".into();
    refusal_step.outcome = StepOutcome::ExpectedRefusal;
    refusal_step.exit_code = 3;
    refusal_step.fix_hint = Some("fa nonexistent-verb --magic".into());
    bad_fix[0].steps.push(refusal_step);
    let v_useless = grade_campaign(&commitments, &bad_fix);
    assert_eq!(v_useless.verdict, CampaignVerdict::Red, "{v_useless:?}");
    assert_eq!(
        v_useless.by_role_surface[&(ReaderRole::MarchAgent, Surface::Cli)].useless_errors,
        1
    );

    // 4. Positive control: real actionable `fa` refusal alongside a passing step has 0 useless_errors.
    let mut good_fix = baseline;
    let mut useful_refusal = good_fix[0].steps[0].clone();
    useful_refusal.coordinate = "seq:998".into();
    useful_refusal.evidence_digest = "good-fix-digest".into();
    useful_refusal.outcome = StepOutcome::ExpectedRefusal;
    useful_refusal.exit_code = 7;
    useful_refusal.fix_hint = Some("fa draft promote march --as controller --yes".into());
    good_fix[0].steps.push(useful_refusal);
    let v_ok = grade_campaign(&commitments, &good_fix);
    assert_eq!(v_ok.verdict, CampaignVerdict::Pass, "{v_ok:?}");
    assert_eq!(
        v_ok.by_role_surface[&(ReaderRole::MarchAgent, Surface::Cli)].expected_refusals,
        1
    );
    assert_eq!(
        v_ok.by_role_surface[&(ReaderRole::MarchAgent, Surface::Cli)].useless_errors,
        0
    );
}
