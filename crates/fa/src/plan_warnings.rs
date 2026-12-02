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

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_intents::PostPlan;
use fa_journal::{KernelError, PeriodRow};
use fa_model::symbols::{label, relation};
use fa_model::{EntryClass, EntryPayload, LegPayload, SupersessionKind};
use fa_money::{Amount, Side};
use fa_policy::{Capability, Reach};
use fa_time::{DateDay, PeriodState};
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::{AsyncBook, BookError};

/// What a dry run noticed (plan §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlanWarningKind {
    RoundAmount,
    SoftClosedPeriod,
    PossibleDuplicate,
    CutoffDrift,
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
        }
    }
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
    book: &fa_journal::genesis::BookContext,
) -> Result<Option<PlanWarning>, BookError> {
    let power = fa_lantern::Params::defaults("jet.round_amounts")?.get_u32("round_power")?;
    let factor = 10i128
        .checked_pow(power)
        .ok_or_else(|| corrupt("the registered round_power overflows"))?;
    let mut legs = Vec::new();
    let mut base = None;
    for (i, leg) in proposal.legs.iter().enumerate() {
        let unit = book
            .units
            .get(leg.amount.unit)
            .ok_or_else(|| corrupt("a planned leg names an unregistered unit"))?;
        let step = unit
            .one()
            .checked_mul(factor)
            .ok_or_else(|| corrupt("the round base overflows its unit"))?;
        let m = leg.amount.mantissa;
        if m != 0 && m.checked_rem(step) == Some(0) {
            legs.push(ordinal(i)?);
            base.get_or_insert(Amount::new(leg.amount.unit, step));
        }
    }
    let Some(base) = base else {
        return Ok(None);
    };
    let named: Vec<String> = legs.iter().map(u16::to_string).collect();
    Ok(Some(PlanWarning {
        kind: PlanWarningKind::RoundAmount,
        message: format!(
            "leg {} is a whole multiple of {} (round_power {power}): journal-entry testing flags round amounts (jet.round_amounts); check that the amount is the documented one, not an estimate",
            named.join(", "),
            base.render(&book.units),
        ),
        legs,
        entries: Vec::new(),
    }))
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

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// The dry-run warnings about `plan`, read at its snapshot. `capability`
    /// is the one that planned it: the duplicate check reads other entries
    /// only when it reads the whole book, and is reported unchecked
    /// otherwise.
    pub fn plan_warnings(
        &self,
        cx: &PurposeContexts,
        plan: &PostPlan,
        capability: &Capability,
    ) -> Result<PlanWarnings, BookError> {
        let proposal = plan.proposal();
        let certificate = plan.certificate();
        let at = certificate.snapshot_seq;
        let mut out = PlanWarnings::default();
        if !judged(proposal.class) {
            return Ok(out);
        }
        let reads_book =
            fa_policy::admit_read(capability, proposal.principal_ref, proposal.book_id)
                .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(true), None))
                .is_ok();
        self.query(cx, |db, book| {
            out.warnings.extend(round_amounts(proposal, book)?);
            let periods = fa_journal::genesis::list_periods(db)?;
            let period = plan_period(db, &periods, &certificate.period, at)?;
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
                out.warnings
                    .extend(possible_duplicates(db, proposal, &periods, at)?);
            } else {
                out.unchecked.push((
                    PlanWarningKind::PossibleDuplicate,
                    if reads_book {
                        "the capability is expired or revoked, so other entries are not read"
                    } else {
                        "the capability does not read the whole book, so other entries are not read"
                    }
                    .into(),
                ));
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
            Ok(())
        })?;
        out.warnings.sort_by_key(|w| w.kind);
        Ok(out)
    }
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
    }
}
