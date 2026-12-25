//! Dry-run warnings (plan §5.1's dry run; bead fa-d5un): what journal-entry
//! testing would later flag about a planned entry, said while its preparer
//! can still change it. A warning is data. It never refuses, and it never
//! changes the plan, its certificate or any amount.
//!
//! Only a preparer's own entries are judged (`Original` and `Adjusting`);
//! derived entries such as closings, revaluations and reversals are not.
//! Everything is read at the plan's snapshot, in work bounded by the plan's
//! legs and by the entries of the periods near its date, never by the book:
//! - `RoundAmount`: legs whose magnitude is a nonzero whole multiple of
//!   `10^round_power` units, with `jet.round_amounts`' registered default.
//! - `SoftClosedPeriod`: the entry posts into a SoftClosed period, which
//!   `jet.post_closing` flags once it is recorded.
//! - `PossibleDuplicate`: a live posting entry with the same legs (account,
//!   side, unit, amount and dimensions, so the same parties) effective at
//!   most `window_days` days away, `duplicates.same_same_different`'s
//!   registered default. Each such entry is cited. Reading other entries
//!   needs a capability that reads the whole book; without one, this check
//!   does not run and is reported as unchecked.
//! - `CutoffDrift`: the entry's document date lies outside the period its
//!   effective date posts to. The plan's `cutoff_tolerance_days` has no
//!   registered value, so a drift within one period is not judged.
//! - `UnusualAccount`: dry-run analogue of `jet.unusual_preparers`
//!   (`max_preparer_count`, `min_account_entries`), bounded per touched
//!   account to at most `MAX_UNUSUAL_ACCOUNT_LEG_SCAN` legs at the plan
//!   snapshot. Requires current whole-book read authority; without it, or
//!   when a touched account exceeds the scan bound, reported as unchecked.
//! - Thresholds are emitted as replayable [`fa_policy::DecisionCard`]s with
//!   pinned `registry_default` fallbacks under the book's enforced policy
//!   epoch.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_intents::PostPlan;
use fa_journal::genesis::BookContext;
use fa_journal::refusal::{Refusal, code, exit};
use fa_journal::{KernelError, PeriodRow};
use fa_model::symbols::{label, relation};
use fa_model::{EntryClass, EntryPayload, LegPayload, SupersessionKind};
use fa_money::{Amount, Side};
use fa_policy::{Capability, DecisionCard, Reach, decide_lantern_threshold};
use fa_time::{DateDay, PeriodState};
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::{AsyncBook, BookError};

/// Maximum number of legs scanned on one touched account for the dry-run
/// `UnusualAccount` check so dry runs remain strictly bounded.
pub const MAX_UNUSUAL_ACCOUNT_LEG_SCAN: usize = 2048;

/// What a dry run noticed (plan §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlanWarningKind {
    RoundAmount,
    SoftClosedPeriod,
    PossibleDuplicate,
    CutoffDrift,
    UnusualAccount,
}

impl PlanWarningKind {
    /// The plan's name for it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RoundAmount => "RoundAmount",
            Self::SoftClosedPeriod => "SoftClosedPeriod",
            Self::PossibleDuplicate => "PossibleDuplicate",
            Self::CutoffDrift => "CutoffDrift",
            Self::UnusualAccount => "UnusualAccount",
        }
    }
}

/// Replayable threshold decision card emitted for one dry-run warning rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanDecisionCard {
    pub procedure: String,
    pub policy_epoch: [u8; 32],
    pub card: DecisionCard,
    pub digest: [u8; 32],
}

/// One warning about a planned entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanWarning {
    pub kind: PlanWarningKind,
    /// The planned legs it concerns, ascending.
    pub legs: Vec<u16>,
    /// The recorded entries it cites, ascending by vid.
    pub entries: Vec<VId>,
    /// What was noticed and what to check, in one sentence.
    pub message: String,
}

/// Every warning about one plan, and the checks that did not run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanWarnings {
    /// In kind order.
    pub warnings: Vec<PlanWarning>,
    /// Each check that did not run, with why.
    pub unchecked: Vec<(PlanWarningKind, String)>,
    /// Deterministic, replayable threshold decision cards with pinned
    /// `registry_default` fallbacks.
    pub decision_cards: Vec<PlanDecisionCard>,
}

/// Structured refusal (`FA-REF-213`, exit 3) when an Agent-profile or
/// Agent-operator posting triggers `PossibleDuplicate` without an explicit
/// `--allow-duplicate <reason>` opt-in (plan §10.4; bead fa-d5un).
#[must_use]
pub fn possible_duplicate_refusal(warning: &PlanWarning) -> Refusal {
    let first_vid = warning
        .entries
        .first()
        .map_or_else(|| "<vid>".to_string(), |v| format!("{:032x}", v.0));
    Refusal::new(
        code::POSSIBLE_DUPLICATE,
        exit::REFUSAL,
        format!(
            "possible duplicate entry detected without --allow-duplicate: {}",
            warning.message
        ),
        "plan §10.4; fa-d5un (possible duplicate posting requires explicit --allow-duplicate <reason> opt-in)",
        // No posting command here: a command that a fix names is offered to
        // agents as their next call.
        format!(
            "inspect the cited entry with `fa entry show {first_vid}`; if this records the same event, reuse its idempotency key; if it is a distinct event, repeat this command with `--allow-duplicate <reason>` (over MCP, the field `allow_duplicate`)"
        ),
    )
}

/// The preparer-authored classes the warnings judge.
fn judged(class: EntryClass) -> bool {
    class == EntryClass::ORIGINAL || class == EntryClass::ADJUSTING
}

/// A leg as duplicate matching compares it: everything but its memo,
/// valuation and applications.
type LegKey = (VId, bool, u32, i128, Vec<(u32, VId)>);

fn leg_keys(legs: &[LegPayload]) -> Vec<LegKey> {
    let mut keys: Vec<LegKey> = legs
        .iter()
        .map(|leg| {
            (
                leg.account_ref,
                leg.side == Side::Debit,
                leg.amount.unit.0,
                leg.amount.mantissa,
                leg.dimension_set.clone(),
            )
        })
        .collect();
    keys.sort();
    keys
}

fn corrupt(what: &str) -> BookError {
    BookError::Kernel(KernelError::Corrupt(what.into()))
}

fn ordinal(i: usize) -> Result<u16, BookError> {
    u16::try_from(i).map_err(|_| corrupt("a planned leg ordinal exceeds u16"))
}

fn round_amounts(
    proposal: &EntryPayload,
    book: &BookContext,
) -> Result<(Option<PlanWarning>, u32), BookError> {
    let power = fa_lantern::Params::defaults("jet.round_amounts")?.get_u32("round_power")?;
    let factor = 10i128
        .checked_pow(power)
        .ok_or_else(|| corrupt("the registered round_power overflows"))?;
    let mut legs = Vec::new();
    let mut bases = BTreeSet::new();
    for (i, leg) in proposal.legs.iter().enumerate() {
        let unit = book
            .units
            .get(leg.amount.unit)
            .ok_or_else(|| corrupt("a planned leg names an unregistered unit"))?;
        // A very high-scale unit whose 10^round_power threshold exceeds i128
        // cannot match any representable i128 mantissa; skip it without
        // aborting evaluation on adjacent legs.
        let Some(step) = unit.one().checked_mul(factor) else {
            continue;
        };
        let m = leg.amount.mantissa;
        if m != 0 && m.checked_rem(step) == Some(0) {
            legs.push(ordinal(i)?);
            bases.insert(Amount::new(leg.amount.unit, step).render(&book.units));
        }
    }
    if legs.is_empty() {
        return Ok((None, power));
    }
    let named: Vec<String> = legs.iter().map(u16::to_string).collect();
    let rendered_bases: Vec<String> = bases.into_iter().collect();
    Ok((
        Some(PlanWarning {
            kind: PlanWarningKind::RoundAmount,
            message: format!(
                "leg {} is a whole multiple of {} (round_power {power}): journal-entry testing flags round amounts (jet.round_amounts); check that the amount is the documented one, not an estimate",
                named.join(", "),
                rendered_bases.join(" / "),
            ),
            legs,
            entries: Vec::new(),
        }),
        power,
    ))
}

/// The entry's period as the plan certified it, at the plan's snapshot.
fn plan_period<V: Vfs + Clone>(
    db: &Database<V>,
    periods: &[PeriodRow],
    code: &str,
    at: CommitSeq,
) -> Result<Option<PeriodRow>, BookError> {
    let Some(listed) = periods.iter().find(|p| p.code == code) else {
        return Ok(None);
    };
    db.vertex_at(listed.vid, at)
        .map_err(KernelError::from)?
        .map(|row| PeriodRow::decode(&row))
        .transpose()
        .map_err(BookError::from)
}

/// Whether `vid` is still in force at `at`: no standing Reversal reverses
/// it. A reversed reversal restores its target, as the kernel judges it; a
/// Replacement's target is reversed by the pair's Reversal.
fn in_force<V: Vfs + Clone>(db: &Database<V>, vid: VId, at: CommitSeq) -> Result<bool, BookError> {
    in_force_on(db, vid, at, &mut BTreeSet::new())
}

fn in_force_on<V: Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    at: CommitSeq,
    path: &mut BTreeSet<VId>,
) -> Result<bool, BookError> {
    if !path.insert(vid) {
        return Err(corrupt("a supersession lineage cycles"));
    }
    for superseder in db
        .in_neighbours_at(vid, relation::SUPERSEDES, at)
        .map_err(KernelError::from)?
    {
        let Some((entry, _)) = fa_journal::post::read_entry_at(db, superseder, at)? else {
            continue;
        };
        let reverses = entry.proposal.class == EntryClass::REVERSAL
            && entry
                .proposal
                .supersession
                .iter()
                .any(|link| link.target.vid == vid && link.kind == SupersessionKind::Reverses);
        if reverses && in_force_on(db, superseder, at, path)? {
            path.remove(&vid);
            return Ok(false);
        }
    }
    path.remove(&vid);
    Ok(true)
}

fn day_distance(lhs: DateDay, rhs: DateDay) -> u32 {
    lhs.0.abs_diff(rhs.0)
}

fn possible_duplicates<V: Vfs + Clone>(
    db: &Database<V>,
    proposal: &EntryPayload,
    periods: &[PeriodRow],
    at: CommitSeq,
) -> Result<Option<PlanWarning>, BookError> {
    let window =
        fa_lantern::Params::defaults("duplicates.same_same_different")?.get_u32("window_days")?;
    let window_i32 = i32::try_from(window).unwrap_or(i32::MAX);
    let date = proposal.effective_date;
    let (from, through) = (
        date.0.saturating_sub(window_i32),
        date.0.saturating_add(window_i32),
    );
    let planned = leg_keys(&proposal.legs);
    let own: BTreeSet<VId> = proposal.supersession.iter().map(|s| s.target.vid).collect();
    let mut cited = BTreeSet::new();
    let mut runs = BTreeMap::new();
    let mut nearest: Option<(u32, DateDay)> = None;
    for period in periods
        .iter()
        .filter(|p| p.start.0 <= through && p.end.0 > from)
    {
        for vid in db
            .in_neighbours_at(period.vid, relation::IN_PERIOD, at)
            .map_err(KernelError::from)?
        {
            if own.contains(&vid) || cited.contains(&vid) {
                continue;
            }
            // A period's IN_PERIOD in-neighbours are its entries and its
            // materialized register cells; only entries are candidates.
            let is_entry = db
                .vertex_at(vid, at)
                .map_err(KernelError::from)?
                .is_some_and(|row| row.labels.contains(&label::ENTRY));
            if !is_entry {
                continue;
            }
            let Some((entry, _)) = fa_journal::post::read_entry_at(db, vid, at)? else {
                continue;
            };
            if !fa_journal::migration::visible_at(db, &entry, at, &mut runs)? {
                continue;
            }
            let candidate = &entry.proposal;
            let distance = day_distance(candidate.effective_date, date);
            if candidate.legs.is_empty()
                || matches!(candidate.class, EntryClass::REVERSAL | EntryClass::PENDING)
                || (candidate.principal_ref == proposal.principal_ref
                    && candidate.idempotency_key == proposal.idempotency_key)
                || distance > window
                || leg_keys(&candidate.legs) != planned
                || !in_force(db, vid, at)?
            {
                continue;
            }
            cited.insert(vid);
            if nearest.is_none_or(|(d, _)| distance < d) {
                nearest = Some((distance, candidate.effective_date));
            }
        }
    }
    let Some((_, on)) = nearest else {
        return Ok(None);
    };
    let entries: Vec<VId> = cited.into_iter().collect();
    let named: Vec<String> = entries.iter().map(|v| format!("{:032x}", v.0)).collect();
    Ok(Some(PlanWarning {
        kind: PlanWarningKind::PossibleDuplicate,
        message: format!(
            "{} recorded entr{} with the same legs and parties, effective within {window} days (nearest {}): {}; if this records the same event, do not post it again (fa entry show <vid>)",
            entries.len(),
            if entries.len() == 1 { "y" } else { "ies" },
            on.render(),
            named.join(", "),
        ),
        legs: Vec::new(),
        entries,
    }))
}

fn build_threshold_decision_card(
    enforced_policy_epoch: [u8; 32],
    procedure: &str,
    version: u16,
    parameters: &[(String, i128)],
) -> Result<PlanDecisionCard, BookError> {
    // Population 0 selects the pinned `registry_default` fallback deterministically,
    // guaranteeing bit-for-bit replay across dry-run and lab verification.
    let card = decide_lantern_threshold(
        Some(enforced_policy_epoch),
        enforced_policy_epoch,
        procedure,
        version,
        parameters,
        0,
    );
    let digest = card
        .digest()
        .map_err(|e| corrupt(&format!("decision card digest for {procedure}: {e}")))?;
    Ok(PlanDecisionCard {
        procedure: procedure.to_string(),
        policy_epoch: enforced_policy_epoch,
        card,
        digest,
    })
}

fn unusual_accounts<V: Vfs + Clone>(
    db: &Database<V>,
    proposal: &EntryPayload,
    at: CommitSeq,
) -> Result<(Option<PlanWarning>, Option<String>, u32, u32), BookError> {
    let params = fa_lantern::Params::defaults("jet.unusual_preparers")?;
    let max_prep_count = params.get_u32("max_preparer_count")?;
    let min_acct_entries = params.get_u32("min_account_entries")?;

    let mut account_legs: BTreeMap<VId, Vec<u16>> = BTreeMap::new();
    for (idx, leg) in proposal.legs.iter().enumerate() {
        account_legs
            .entry(leg.account_ref)
            .or_default()
            .push(ordinal(idx)?);
    }

    let own: BTreeSet<VId> = proposal.supersession.iter().map(|s| s.target.vid).collect();
    let mut runs = BTreeMap::new();
    let mut flagged_legs: BTreeSet<u16> = BTreeSet::new();
    let mut flagged_accounts: Vec<(VId, u64, usize)> = Vec::new();
    let mut capped_account: Option<VId> = None;

    for (&acct, leg_ordinals) in &account_legs {
        let leg_vids = db
            .in_neighbours_at(acct, relation::POSTS_TO, at)
            .map_err(KernelError::from)?;
        if leg_vids.len() > MAX_UNUSUAL_ACCOUNT_LEG_SCAN {
            capped_account.get_or_insert(acct);
            continue;
        }
        let mut seen_entries: BTreeSet<VId> = BTreeSet::new();
        let mut total_existing: u64 = 0;
        let mut this_prep_existing: u64 = 0;
        let mut preparers: BTreeSet<VId> = BTreeSet::new();
        preparers.insert(proposal.principal_ref);

        for leg_vid in leg_vids {
            for evid in db
                .in_neighbours_at(leg_vid, relation::HAS_LEG, at)
                .map_err(KernelError::from)?
            {
                if own.contains(&evid) || !seen_entries.insert(evid) {
                    continue;
                }
                let is_entry = db
                    .vertex_at(evid, at)
                    .map_err(KernelError::from)?
                    .is_some_and(|row| row.labels.contains(&label::ENTRY));
                if !is_entry {
                    continue;
                }
                let Some((entry, _)) = fa_journal::post::read_entry_at(db, evid, at)? else {
                    continue;
                };
                if !fa_journal::migration::visible_at(db, &entry, at, &mut runs)? {
                    continue;
                }
                let candidate = &entry.proposal;
                if candidate.legs.is_empty()
                    || matches!(candidate.class, EntryClass::REVERSAL | EntryClass::PENDING)
                    || (candidate.principal_ref == proposal.principal_ref
                        && candidate.idempotency_key == proposal.idempotency_key)
                    || !in_force(db, evid, at)?
                {
                    continue;
                }
                total_existing = total_existing.saturating_add(1);
                preparers.insert(candidate.principal_ref);
                if candidate.principal_ref == proposal.principal_ref {
                    this_prep_existing = this_prep_existing.saturating_add(1);
                }
            }
        }

        let total_after = total_existing.saturating_add(1);
        let this_prep_after = this_prep_existing.saturating_add(1);
        if total_after >= u64::from(min_acct_entries)
            && preparers.len() >= 2
            && this_prep_after <= u64::from(max_prep_count)
        {
            for &ord in leg_ordinals {
                flagged_legs.insert(ord);
            }
            flagged_accounts.push((acct, total_after, preparers.len()));
        }
    }

    let warning = if flagged_legs.is_empty() {
        None
    } else {
        let legs: Vec<u16> = flagged_legs.into_iter().collect();
        let named: Vec<String> = legs.iter().map(u16::to_string).collect();
        let (_, total_after, distinct_preps) = flagged_accounts[0];
        Some(PlanWarning {
            kind: PlanWarningKind::UnusualAccount,
            message: format!(
                "leg {} posts to an account this preparer rarely or never posts to ({total_after} live postings across {distinct_preps} preparers; jet.unusual_preparers max_preparer_count {max_prep_count}, min_account_entries {min_acct_entries}): check that the account and preparer are intended",
                named.join(", "),
            ),
            legs,
            entries: Vec::new(),
        })
    };

    let unchecked_reason = capped_account.map(|acct| {
        format!(
            "account {:032x} exceeds the bounded dry-run leg scan ({MAX_UNUSUAL_ACCOUNT_LEG_SCAN}); run `fa jet` to evaluate jet.unusual_preparers",
            acct.0
        )
    });
    Ok((warning, unchecked_reason, max_prep_count, min_acct_entries))
}

/// Evaluate `PossibleDuplicate` for an arbitrary `proposal` against recorded
/// trunk entries (and optional staged peer entries, such as earlier draft
/// members) within `duplicates.same_same_different`'s registered `window_days`.
fn possible_duplicates_with_peers<V: Vfs + Clone>(
    db: &Database<V>,
    proposal: &EntryPayload,
    periods: &[PeriodRow],
    at: CommitSeq,
    extra_peers: &[(VId, &EntryPayload)],
) -> Result<(Option<PlanWarning>, u32), BookError> {
    let window =
        fa_lantern::Params::defaults("duplicates.same_same_different")?.get_u32("window_days")?;
    let mut warning = possible_duplicates(db, proposal, periods, at)?;
    if extra_peers.is_empty() {
        return Ok((warning, window));
    }
    let planned = leg_keys(&proposal.legs);
    let date = proposal.effective_date;
    let mut cited: BTreeSet<VId> = warning
        .as_ref()
        .map(|w| w.entries.iter().copied().collect())
        .unwrap_or_default();
    let mut nearest: Option<(u32, DateDay)> = None;
    for &(peer_vid, peer) in extra_peers {
        let distance = day_distance(peer.effective_date, date);
        if peer.legs.is_empty()
            || matches!(peer.class, EntryClass::REVERSAL | EntryClass::PENDING)
            || (peer.principal_ref == proposal.principal_ref
                && peer.idempotency_key == proposal.idempotency_key)
            || distance > window
            || leg_keys(&peer.legs) != planned
        {
            continue;
        }
        cited.insert(peer_vid);
        if nearest.is_none_or(|(d, _)| distance < d) {
            nearest = Some((distance, peer.effective_date));
        }
    }
    if warning.is_none()
        && let Some((_, on)) = nearest
    {
        let entries: Vec<VId> = cited.into_iter().collect();
        let named: Vec<String> = entries.iter().map(|v| format!("{:032x}", v.0)).collect();
        warning = Some(PlanWarning {
            kind: PlanWarningKind::PossibleDuplicate,
            message: format!(
                "{} staged/recorded entr{} with the same legs and parties, effective within {window} days (nearest {}): {}; if this records the same event, do not post it again (fa entry show <vid>)",
                entries.len(),
                if entries.len() == 1 { "y" } else { "ies" },
                on.render(),
                named.join(", "),
            ),
            legs: Vec::new(),
            entries,
        });
    } else if let Some(existing) = warning.as_mut() {
        existing.entries = cited.into_iter().collect();
    }
    Ok((warning, window))
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Check whether `proposal` matches an existing live entry (or staged draft
    /// peer) under `duplicates.same_same_different` at `at` (defaults to head),
    /// gated on current non-revoked whole-book read authority (Doctrine 8).
    pub fn possible_duplicate_warning(
        &self,
        cx: &PurposeContexts,
        proposal: &EntryPayload,
        capability: &Capability,
        at: Option<CommitSeq>,
        extra_peers: &[(VId, &EntryPayload)],
    ) -> Result<Option<PlanWarning>, BookError> {
        if !judged(proposal.class) {
            return Ok(None);
        }
        let reads_book =
            fa_policy::admit_read(capability, proposal.principal_ref, proposal.book_id)
                .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(true), None))
                .is_ok();
        if !reads_book {
            return Ok(None);
        }
        self.query(cx, |db, book| {
            let head = db.frontier().map_err(KernelError::from)?;
            let current_reader = fa_policy::current(capability, head).is_ok()
                && fa_journal::policy::capability_admitted(db, book, capability)?.is_ok();
            if !current_reader {
                return Ok(None);
            }
            let seq = at.unwrap_or(head);
            let periods = fa_journal::genesis::list_periods(db)?;
            let (warning, _) =
                possible_duplicates_with_peers(db, proposal, &periods, seq, extra_peers)?;
            Ok(warning)
        })
    }

    /// The dry-run warnings about `plan`, read at its snapshot. `capability`
    /// is the one that planned it: the duplicate and unusual-account checks
    /// read other entries only when it reads the whole book, and are reported
    /// unchecked otherwise.
    pub fn plan_warnings(
        &self,
        cx: &PurposeContexts,
        plan: &PostPlan,
        capability: &Capability,
    ) -> Result<PlanWarnings, BookError> {
        let proposal = plan.proposal();
        let certificate = plan.certificate();
        let reads_book =
            fa_policy::admit_read(capability, proposal.principal_ref, proposal.book_id)
                .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(true), None))
                .is_ok();
        self.query(cx, |db, book| {
            proposal_warnings(
                db,
                book,
                &WarningSubject {
                    proposal,
                    period: &certificate.period,
                    at: certificate.snapshot_seq,
                    peers: &[],
                },
                capability,
                reads_book,
            )
        })
    }
}

/// The planned entry a dry-run check judges, and where.
pub(crate) struct WarningSubject<'a> {
    pub proposal: &'a EntryPayload,
    /// The code of the period it posts into.
    pub period: &'a str,
    /// The book state it is judged against.
    pub at: CommitSeq,
    /// The entries planned beside it, by the vid each will have.
    pub peers: &'a [(VId, &'a EntryPayload)],
}

/// What the dry run notices about one planned entry. `reads_book` says
/// whether `capability` was found to read the whole book; its expiry and
/// revocation are judged here.
pub(crate) fn proposal_warnings<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    subject: &WarningSubject<'_>,
    capability: &Capability,
    reads_book: bool,
) -> Result<PlanWarnings, BookError> {
    let (proposal, at) = (subject.proposal, subject.at);
    let mut out = PlanWarnings::default();
    if !judged(proposal.class) {
        return Ok(out);
    }
    let epoch = fa_journal::policy::security_policy_epoch(db)?;
    let policy_oid = fa_policy::Steward::embedded()
        .map_err(|e| corrupt(&format!("steward policy: {e}")))?
        .policy_oid;
    let enforced_policy_epoch = fa_model::domain_digest(
        b"fa:plan-warnings-policy-epoch:v1",
        &[&policy_oid, &epoch.to_le_bytes()],
    );

    let (round_warn, round_power) = round_amounts(proposal, book)?;
    out.warnings.extend(round_warn);
    out.decision_cards.push(build_threshold_decision_card(
        enforced_policy_epoch,
        "jet.round_amounts",
        1,
        &[("round_power".into(), i128::from(round_power))],
    )?);

    let window_days =
        fa_lantern::Params::defaults("duplicates.same_same_different")?.get_u32("window_days")?;
    out.decision_cards.push(build_threshold_decision_card(
        enforced_policy_epoch,
        "duplicates.same_same_different",
        1,
        &[("window_days".into(), i128::from(window_days))],
    )?);

    let unusual_params = fa_lantern::Params::defaults("jet.unusual_preparers")?;
    let max_prep_count = unusual_params.get_u32("max_preparer_count")?;
    let min_acct_entries = unusual_params.get_u32("min_account_entries")?;
    out.decision_cards.push(build_threshold_decision_card(
        enforced_policy_epoch,
        "jet.unusual_preparers",
        1,
        &[
            ("max_preparer_count".into(), i128::from(max_prep_count)),
            ("min_account_entries".into(), i128::from(min_acct_entries)),
        ],
    )?);

    let periods = fa_journal::genesis::list_periods(db)?;
    let period = plan_period(db, &periods, subject.period, at)?;
    if let Some(period) = &period
        && period.state == PeriodState::SoftClosed
    {
        out.warnings.push(PlanWarning {
            kind: PlanWarningKind::SoftClosedPeriod,
            legs: Vec::new(),
            entries: Vec::new(),
            message: format!(
                "{} is SoftClosed: an entry posted after its soft close is in the post-closing population journal-entry testing reviews (jet.post_closing)",
                period.code
            ),
        });
    }
    let current_reader = if reads_book {
        let head = db.frontier().map_err(KernelError::from)?;
        fa_policy::current(capability, head).is_ok()
            && fa_journal::policy::capability_admitted(db, book, capability)?.is_ok()
    } else {
        false
    };
    if current_reader {
        let (duplicate, _) =
            possible_duplicates_with_peers(db, proposal, &periods, at, subject.peers)?;
        out.warnings.extend(duplicate);
        let (unusual_warn, unusual_unchecked, _, _) = unusual_accounts(db, proposal, at)?;
        out.warnings.extend(unusual_warn);
        if let Some(reason) = unusual_unchecked {
            out.unchecked
                .push((PlanWarningKind::UnusualAccount, reason));
        }
    } else {
        let reason = if reads_book {
            "the capability is expired or revoked, so other entries are not read"
        } else {
            "the capability does not read the whole book, so other entries are not read"
        };
        out.unchecked
            .push((PlanWarningKind::PossibleDuplicate, reason.into()));
        out.unchecked
            .push((PlanWarningKind::UnusualAccount, reason.into()));
    }
    if let (Some(document), Some(period)) = (proposal.document_date, &period)
        && !(period.start..period.end).contains(&document)
    {
        out.warnings.push(PlanWarning {
            kind: PlanWarningKind::CutoffDrift,
            legs: Vec::new(),
            entries: Vec::new(),
            message: format!(
                "the document date {} is outside {} ({} through {}), where the effective date {} posts: check the cutoff",
                document.render(),
                period.code,
                period.start.render(),
                period
                    .end
                    .add_days(-1)
                    .map_or_else(|_| period.end.render(), DateDay::render),
                proposal.effective_date.render(),
            ),
        });
    }
    out.warnings.sort_by_key(|w| w.kind);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BookKeys, Entropy};
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_intents::PostIntent;
    use fa_journal::{AccountSpec, BookSpec, Document, PostRequest, RevocationRequest, UnitPolicy};
    use fa_model::{AccountType, EntryOrigin, Id128, Oid, account_vid};
    use fa_money::UnitRegistry;
    use fa_time::{FiscalCalendar, PeriodTransition};
    use fgdb::MemVfs;
    use std::path::Path;

    const PRINCIPAL: VId = VId(1);

    fn cap(ops: &[&str]) -> Capability {
        Capability::embedded(PRINCIPAL, ops).unwrap()
    }

    #[test]
    fn day_distance_handles_extreme_i32_dates_without_overflow() {
        assert_eq!(day_distance(DateDay(i32::MIN), DateDay(i32::MAX)), u32::MAX);
        assert_eq!(day_distance(DateDay(i32::MAX), DateDay(i32::MIN)), u32::MAX);
        assert_eq!(
            day_distance(DateDay(i32::MIN), DateDay(0)),
            i32::MIN.unsigned_abs()
        );
        assert_eq!(day_distance(DateDay(10), DateDay(15)), 5);
        assert_eq!(day_distance(DateDay(15), DateDay(10)), 5);
    }

    #[test]
    fn duplicate_scan_requires_current_nonrevoked_whole_book_read_authority() {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let units = UnitRegistry::embedded().unwrap();
        let usd = units.lookup("USD").unwrap();
        let book_id = Id128([119; 16]);
        let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        let mut book = runtime
            .block_on(AsyncBook::create_with_vfs(
                &cx,
                vfs,
                Path::new("plan-warnings-book"),
                BookKeys::for_development(119),
                BookSpec {
                    book_id,
                    name: "Plan warnings authority".into(),
                    base_unit: usd,
                    calendar: FiscalCalendar::monthly("plan-warnings", 1, 1).unwrap(),
                    time_zone_policy: None,
                    entities: Vec::new(),
                    opening_date: None,
                },
                Entropy::deterministic(119),
            ))
            .unwrap();
        let day = DateDay::from_ymd(2026, 1, 10).unwrap();
        let accounts: Vec<_> = [("1000", AccountType::ASSET), ("4000", AccountType::REVENUE)]
            .into_iter()
            .map(|(code, kind)| AccountSpec {
                code: code.into(),
                name: code.into(),
                account_type: kind.0,
                normal_balance: u8::from(kind == AccountType::REVENUE),
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: None,
                limit: None,
            })
            .collect();
        runtime
            .block_on(book.install_chart(
                &cx,
                &accounts,
                PRINCIPAL,
                day,
                b"pw-chart",
                &cap(&["schema_change"]),
            ))
            .unwrap()
            .unwrap();
        runtime
            .block_on(book.create_periods(&cx, 2026, PRINCIPAL, &cap(&["schema_change"])))
            .unwrap()
            .unwrap();
        runtime
            .block_on(book.transition_period(
                &cx,
                "FY2026-P01",
                PeriodTransition::Open,
                PRINCIPAL,
                1,
                b"pw-open",
                &cap(&["close"]),
            ))
            .unwrap()
            .unwrap();
        let doc = Document {
            book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: b"invoice evidence".to_vec(),
        };
        runtime
            .block_on(book.add_document(&cx, &doc))
            .unwrap()
            .unwrap();
        let make_proposal = |key: &[u8]| {
            let amount = Amount::new(usd, 12_345);
            let legs = vec![
                LegPayload::simple(Side::Debit, account_vid(book_id, "1000"), amount),
                LegPayload::simple(Side::Credit, account_vid(book_id, "4000"), amount),
            ];
            EntryPayload {
                schema_minor: 0,
                book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: day,
                document_date: None,
                description: book.seal_text(&cx, "duplicate candidate").unwrap(),
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
                legs,
                control: None,
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([54; 32]),
                    intent_kind: 1,
                },
                principal_ref: PRINCIPAL,
                session_ref: None,
                evidence: vec![doc.evidence_ref(1)],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                tags: Vec::new(),
                extensions: Vec::new(),
            }
        };
        let first_proposal = make_proposal(b"pw-first");
        let second_proposal = make_proposal(b"pw-second");
        let posted = runtime
            .block_on(book.post(
                &cx,
                PostRequest {
                    proposal: first_proposal,
                    approvals: Vec::new(),
                    plan_certificate: None,
                    capability: cap(&["post"]),
                },
            ))
            .unwrap()
            .unwrap();
        let intent = PostIntent::new(second_proposal, Vec::new()).unwrap();
        let plan = runtime
            .block_on(book.plan_with_history(&cx, intent, &cap(&["post"])))
            .unwrap()
            .unwrap();
        let head = book.head(&cx).unwrap();
        let reader = cap(&["read"]);

        // Positive control: current whole-book read detects the duplicate entry.
        let warned = book.plan_warnings(&cx, &plan, &reader).unwrap();
        assert!(
            warned.warnings.iter().any(|w| {
                w.kind == PlanWarningKind::PossibleDuplicate
                    && w.entries == [posted.entry_ref().vid]
            }),
            "current whole-book read detects duplicate entry: {warned:?}"
        );
        assert!(warned.unchecked.is_empty());

        // Expired capability must NOT read other entries to emit PossibleDuplicate.
        let expired = reader.clone().expiring_at(head);
        let warned_expired = book.plan_warnings(&cx, &plan, &expired).unwrap();
        assert!(
            !warned_expired
                .warnings
                .iter()
                .any(|w| w.kind == PlanWarningKind::PossibleDuplicate),
            "expired reader must not disclose sibling entries"
        );
        assert!(
            warned_expired
                .unchecked
                .iter()
                .any(|(kind, _)| *kind == PlanWarningKind::PossibleDuplicate)
        );

        // Revoked capability must NOT read other entries to emit PossibleDuplicate.
        let context = book.context().clone();
        let revoke = RevocationRequest {
            capability: cap(&["issue_capability"]),
            revoked: reader.commitment().unwrap(),
            effective_date: day,
            idempotency_key: b"pw-revoke-reader".to_vec(),
            description: book.seal_text(&cx, "revoke plan warnings reader").unwrap(),
        };
        runtime
            .block_on(fa_journal::revoke_capability(
                &mut book.db,
                &cx,
                &context,
                revoke,
            ))
            .unwrap()
            .unwrap();
        let warned_revoked = book.plan_warnings(&cx, &plan, &reader).unwrap();
        assert!(
            !warned_revoked
                .warnings
                .iter()
                .any(|w| w.kind == PlanWarningKind::PossibleDuplicate),
            "revoked reader must not disclose sibling entries"
        );
        assert!(
            warned_revoked
                .unchecked
                .iter()
                .any(|(kind, _)| *kind == PlanWarningKind::PossibleDuplicate)
        );
        assert!(
            warned_revoked
                .unchecked
                .iter()
                .any(|(kind, _)| *kind == PlanWarningKind::UnusualAccount)
        );
        // Every decision card must replay bit-for-bit under its enforced policy epoch.
        assert_eq!(warned.decision_cards.len(), 3);
        for dc in &warned.decision_cards {
            assert_eq!(dc.card.fallback.action, "registry_default");
            assert_eq!(dc.card.chosen.action, "registry_default");
            dc.card.verify_replay(dc.policy_epoch).unwrap();
        }
    }

    #[test]
    fn unusual_account_warns_only_for_rare_preparer_on_established_account_and_skips_reversals() {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let units = UnitRegistry::embedded().unwrap();
        let usd = units.lookup("USD").unwrap();
        let book_id = Id128([120; 16]);
        let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        let mut book = runtime
            .block_on(AsyncBook::create_with_vfs(
                &cx,
                vfs,
                Path::new("plan-warnings-unusual-book"),
                BookKeys::for_development(120),
                BookSpec {
                    book_id,
                    name: "Unusual account warnings".into(),
                    base_unit: usd,
                    calendar: FiscalCalendar::monthly("pw-unusual", 1, 1).unwrap(),
                    time_zone_policy: None,
                    entities: Vec::new(),
                    opening_date: None,
                },
                Entropy::deterministic(120),
            ))
            .unwrap();
        let day = DateDay::from_ymd(2026, 1, 10).unwrap();
        let accounts: Vec<_> = [("1000", AccountType::ASSET), ("5000", AccountType::EXPENSE)]
            .into_iter()
            .map(|(code, kind)| AccountSpec {
                code: code.into(),
                name: code.into(),
                account_type: kind.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: None,
                limit: None,
            })
            .collect();
        runtime
            .block_on(book.install_chart(
                &cx,
                &accounts,
                PRINCIPAL,
                day,
                b"ua-chart",
                &cap(&["schema_change"]),
            ))
            .unwrap()
            .unwrap();
        runtime
            .block_on(book.create_periods(&cx, 2026, PRINCIPAL, &cap(&["schema_change"])))
            .unwrap()
            .unwrap();
        runtime
            .block_on(book.transition_period(
                &cx,
                "FY2026-P01",
                PeriodTransition::Open,
                PRINCIPAL,
                1,
                b"ua-open",
                &cap(&["close"]),
            ))
            .unwrap()
            .unwrap();
        let doc = Document {
            book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: b"expense voucher".to_vec(),
        };
        runtime
            .block_on(book.add_document(&cx, &doc))
            .unwrap()
            .unwrap();

        let alice = VId(10);
        let bob = VId(20);
        let desc = book.seal_text(&cx, "expense").unwrap();
        let mk_entry = |who: VId, key: &[u8], cents: i128| {
            let amount = Amount::new(usd, cents);
            let legs = vec![
                LegPayload::simple(Side::Debit, account_vid(book_id, "5000"), amount),
                LegPayload::simple(Side::Credit, account_vid(book_id, "1000"), amount),
            ];
            EntryPayload {
                schema_minor: 0,
                book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: day,
                document_date: None,
                description: desc.clone(),
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
                legs,
                control: None,
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([55; 32]),
                    intent_kind: 1,
                },
                principal_ref: who,
                session_ref: None,
                evidence: vec![doc.evidence_ref(1)],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                tags: Vec::new(),
                extensions: Vec::new(),
            }
        };

        // Alice posts 2 live entries to 5000/1000 (establishing account history).
        let alice_cap = Capability::embedded(alice, &["post", "read"]).unwrap();
        for (key, cents) in [(b"a1".as_slice(), 11_111), (b"a2".as_slice(), 22_222)] {
            runtime
                .block_on(book.post(
                    &cx,
                    PostRequest {
                        proposal: mk_entry(alice, key, cents),
                        approvals: Vec::new(),
                        plan_certificate: None,
                        capability: alice_cap.clone(),
                    },
                ))
                .unwrap()
                .unwrap();
        }

        // Alice planning a 3rd entry: single preparer -> NO UnusualAccount warning.
        let alice_plan = runtime
            .block_on(book.plan_with_history(
                &cx,
                PostIntent::new(mk_entry(alice, b"a3", 33_333), Vec::new()).unwrap(),
                &alice_cap,
            ))
            .unwrap()
            .unwrap();
        let alice_warn = book.plan_warnings(&cx, &alice_plan, &alice_cap).unwrap();
        assert!(
            !alice_warn
                .warnings
                .iter()
                .any(|w| w.kind == PlanWarningKind::UnusualAccount),
            "established preparer must not get UnusualAccount: {alice_warn:?}"
        );

        // Bob (never posted to 5000/1000) plans an entry -> UnusualAccount warning fires!
        let bob_cap = Capability::embedded(bob, &["post", "read"]).unwrap();
        let bob_plan = runtime
            .block_on(book.plan_with_history(
                &cx,
                PostIntent::new(mk_entry(bob, b"b1", 44_444), Vec::new()).unwrap(),
                &bob_cap,
            ))
            .unwrap()
            .unwrap();
        let bob_warn = book.plan_warnings(&cx, &bob_plan, &bob_cap).unwrap();
        let ua = bob_warn
            .warnings
            .iter()
            .find(|w| w.kind == PlanWarningKind::UnusualAccount)
            .expect("first-time preparer on established account must emit UnusualAccount");
        assert_eq!(ua.legs, vec![0, 1]);
        assert!(ua.message.contains("jet.unusual_preparers"));

        // PossibleDuplicate refusal cites FA-REF-213 and exit 3.
        let dup_prop = mk_entry(bob, b"b-dup", 11_111);
        let dup_warn = book
            .possible_duplicate_warning(&cx, &dup_prop, &bob_cap, None, &[])
            .unwrap()
            .expect("same legs/amount within window must trigger PossibleDuplicate");
        let refusal = possible_duplicate_refusal(&dup_warn);
        assert_eq!(refusal.code, code::POSSIBLE_DUPLICATE);
        assert_eq!(refusal.exit, exit::REFUSAL);
        assert!(refusal.fix.contains("--allow-duplicate"));
    }
}
