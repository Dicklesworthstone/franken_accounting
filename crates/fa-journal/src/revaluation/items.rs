//! Complete item-population proof for the explicit allocated revaluation law.
//! The original source account still carries historical cost. Allocation acts
//! on the closing target, then records each difference on its dedicated contra.

use super::*;
use fa_model::{EntryRef, FxItemRevaluationBasis, FxRevaluationItem, SupersessionKind};
use std::collections::BTreeSet;

pub(super) struct Population {
    pub allocation: Option<FxItemRevaluationBasis>,
    pub legs: Vec<LegPayload>,
    pub totals: Option<BaseTotals>,
    pub work: crate::carrying::CarryingPopulationWork,
}

/// Successful release proofs within exactly one observe call. The caller
/// creates this after fixing the book, source, route and native prefix; it
/// never survives that observation or retains another entry's payload.
#[derive(Default)]
pub(super) struct ReleaseRecognition {
    recognized: BTreeSet<VId>,
    lineage_entries_read: usize,
}

impl ReleaseRecognition {
    pub(super) fn lineage_entries_read(&self) -> usize {
        self.lineage_entries_read
    }
}

// These are the exact source coordinates and checked totals already computed
// by observe; passing them explicitly avoids a second, potentially different fold.
#[allow(clippy::too_many_arguments)]
pub(super) fn population<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    request: &FxRevaluationRequest,
    spec: &BookSpec,
    route: &FxRevaluationRoute,
    at: CommitSeq,
    date: DateDay,
    entity: Option<VId>,
    entries: &[(CommitSeq, VId, Cow<'_, Entry>)],
    unvalued: &UnvaluedPairs,
    shared_index: Option<&std::rc::Rc<crate::carrying::CarryingIndex>>,
    native: i128,
    historical: i128,
    valuation: i128,
    target: i128,
) -> Outcome<Population> {
    let mut reversals = BTreeMap::new();
    let by_id: BTreeMap<_, _> = entries
        .iter()
        .map(|(_, vid, entry)| (*vid, entry))
        .collect();
    for (_, vid, entry) in entries {
        if entry.proposal.class == EntryClass::REVERSAL {
            let [link] = entry.proposal.supersession.as_slice() else {
                return Ok(Err(invalid("item population has an ambiguous reversal")));
            };
            let Some(original) = by_id.get(&link.target.vid) else {
                return Ok(Err(invalid(
                    "item reversal target is outside its effective source population",
                )));
            };
            if link.kind != SupersessionKind::Reverses
                || original.entry_digest != link.target.entry_digest
                || !crate::post::exact_side_swap(&original.proposal, &entry.proposal)
                || reversals.insert(link.target.vid, *vid).is_some()
            {
                return Ok(Err(invalid(
                    "item population contains an invalid exact reversal",
                )));
            }
        }
    }
    let mut work = crate::carrying::CarryingPopulationWork::default();
    let mut live = BTreeMap::new();
    let mut sources = BTreeMap::new();
    for (_, vid, entry) in entries {
        for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
            if leg.account_ref != request.source_account
                || item_entity(spec, leg).map_err(|error| KernelError::Corrupt(error.message))?
                    != entity
            {
                continue;
            }
            // An item recorded without its value is open no longer once it is
            // taken back; the source fold refused any other.
            if entry.proposal.class == EntryClass::REVERSAL || unvalued.cancels(*vid) {
                continue;
            }
            if !leg.settles.is_empty() {
                if !crate::carrying::is_source_bound(&entry.proposal) {
                    return Ok(Err(unsupported(
                        "the source contains an application without a recorded carrying law",
                    )));
                }
                continue;
            }
            if crate::carrying::is_carrying_transfer(&entry.proposal) {
                if ordinal == 0 {
                    // Leg 0 is the authenticated source-relief leg of a Law 12 CarryingTransfer.
                    continue;
                }
                if ordinal != 1 {
                    return Ok(Err(unsupported(
                        "CarryingTransfer only establishes a foreign open item on leg ordinal 1",
                    )));
                }
            } else if !entry.proposal.class.carries_open_items()
                || entry.proposal.base_totals.as_ref().is_none_or(|total| {
                    !matches!(
                        FxLawId::from_oid(&total.fx_law_oid),
                        Some(FxLawId::SpotClose | FxLawId::PeriodAverage)
                    )
                })
            {
                return Ok(Err(unsupported(
                    "the complete source population is not composed of valued original open items and their authenticated applications/undos",
                )));
            }
            let is_live =
                crate::carrying::reversal_liveness(*vid, &reversals, &mut live, cx, &mut work)?
                    .map_err(|detail| KernelError::Corrupt(detail.into()))?;
            if is_live {
                sources.insert(
                    (*vid, ordinal as u16),
                    EntryRef {
                        vid: *vid,
                        entry_digest: entry.entry_digest,
                    },
                );
            }
        }
    }
    let mut carrying = Vec::new();
    let mut sides = BTreeSet::new();
    let mut native_sum = 0;
    let mut historical_sum = 0;
    let mut valuation_sum = 0;
    // The source selector above remains migration/date scoped. The shared
    // carrying observation retains the complete prefix so effects after the
    // requested closing date still make this request refuse, just as the
    // literal single-item fold does.
    let history = if sources.is_empty() {
        None
    } else if let Some(index) = shared_index {
        Some(crate::carrying::CarryingHistory::from_index(
            spec.clone(),
            std::rc::Rc::clone(index),
            at,
            false,
        )?)
    } else {
        Some(crate::carrying::CarryingHistory::read_at(db, cx, book, at)?)
    };
    for ((_, ordinal), reference) in sources {
        let item = match crate::carrying::open_item_carrying_observed(
            db,
            cx,
            book,
            reference,
            ordinal,
            at,
            history.as_ref(),
        )? {
            Ok(item) => item,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if item.latest_effective_date > date {
            return Ok(Err(unsupported(
                "item revaluation would precede an already recorded application, undo, or allocation; use a period ending no earlier than those effects",
            )));
        }
        if item.valuation_route.is_some_and(|prior| prior != *route) {
            return Ok(Err(unsupported(
                "the source's allocated valuation route has changed",
            )));
        }
        if item.open_native.mantissa == 0 {
            if item.historical_open_base.mantissa != 0 || item.valuation_open_base.mantissa != 0 {
                return Ok(Err(invalid(
                    "a closed item retains an unexplained historical or valuation balance",
                )));
            }
            continue;
        }
        sides.insert(item.side == Side::Debit);
        for (sum, amount) in [
            (&mut native_sum, item.open_native.mantissa),
            (&mut historical_sum, item.historical_open_base.mantissa),
            (&mut valuation_sum, item.valuation_open_base.mantissa),
        ] {
            if let Err(refusal) = add_component(sum, item.side, amount) {
                return Ok(Err(refusal));
            }
        }
        carrying.push(item);
    }
    if let Some(history) = &history {
        let source_reversal_links = work.reversal_links_examined;
        work = history.work();
        work.reversal_links_examined += source_reversal_links;
    }
    if sides.len() > 1
        || (native_sum, historical_sum, valuation_sum) != (native, historical, valuation)
    {
        return Ok(Err(unsupported(
            "allocated revaluation requires a complete same-sided item population exactly reproducing the source and valuation accounts",
        )));
    }
    if carrying.len() > fa_model::limits::MAX_LEGS_PER_ENTRY / 2 {
        return Ok(Err(unsupported(
            "complete item population exceeds the registered per-entry leg bound",
        )));
    }
    if carrying.is_empty() {
        return Ok(Ok(Population {
            allocation: None,
            legs: Vec::new(),
            totals: None,
            work,
        }));
    }
    let magnitude = match target.checked_abs() {
        Some(value) => value,
        None => return Ok(Err(invalid("allocated closing target magnitude overflow"))),
    };
    let weights: Vec<_> = carrying
        .iter()
        .map(|item| item.open_native.mantissa as u128)
        .collect();
    let shares = match fa_money::allocation::largest_remainder(
        Amount::new(spec.base_unit, magnitude),
        &weights,
    ) {
        Ok(shares) => shares,
        Err(error) => return Ok(Err(invalid(error))),
    };
    let mut items = Vec::new();
    let mut legs = Vec::new();
    let mut gross = 0i128;
    for (item, target_base) in carrying.into_iter().zip(shares) {
        let delta = target_base
            .checked_sub(item.open_base)
            .map_err(|error| KernelError::Corrupt(error.to_string()))?;
        if delta.mantissa != 0 {
            let magnitude = delta
                .mantissa
                .checked_abs()
                .ok_or_else(|| KernelError::Corrupt("item adjustment magnitude overflow".into()))?;
            let Some(next_gross) = gross.checked_add(magnitude) else {
                return Ok(Err(invalid("item revaluation gross total overflow")));
            };
            gross = next_gross;
            let side = if delta.mantissa > 0 {
                item.side
            } else {
                item.side.flipped()
            };
            let amount = Amount::new(spec.base_unit, magnitude);
            for (account, side) in [
                (route.valuation_account, side),
                (route.unrealized_account, side.flipped()),
            ] {
                let mut leg = LegPayload::simple(side, account, amount);
                leg.base_amount = Some(amount);
                leg.dimension_set = item.dimensions.clone();
                legs.push(leg);
            }
        }
        items.push(FxRevaluationItem {
            target: item.target,
            ordinal: item.ordinal,
            open_native: item.open_native,
            historical_base: item.historical_open_base,
            prior_valuation: item.valuation_open_base,
            target_base,
        });
    }
    let totals = (!legs.is_empty()).then_some(BaseTotals {
        unit_id: spec.base_unit.0,
        debits: gross,
        credits: gross,
        fx_law_oid: FxLawId::PeriodEndItemRevaluation.oid(),
        rate_doc_oids: vec![request.rate_document],
        residual: None,
    });
    Ok(Ok(Population {
        allocation: Some(FxItemRevaluationBasis {
            allocation_law: 1,
            allocation_version: 1,
            items,
        }),
        legs,
        totals,
        work,
    }))
}

pub(super) fn recognized_release<V: Vfs + Clone>(
    db: &Database<V>,
    at: CommitSeq,
    vid: VId,
    entry: &Entry,
    source: VId,
    route: &FxRevaluationRoute,
    recognition: &mut ReleaseRecognition,
) -> Outcome<()> {
    if recognition.recognized.contains(&vid) {
        return Ok(Ok(()));
    }
    let mut original = entry.clone();
    let mut seen = BTreeSet::new();
    let mut path = vec![vid];
    while original.proposal.class == EntryClass::REVERSAL {
        let [link] = original.proposal.supersession.as_slice() else {
            return Ok(Err(invalid(
                "valuation release reversal has an ambiguous target",
            )));
        };
        if link.kind != SupersessionKind::Reverses || !seen.insert(link.target.vid) {
            return Ok(Err(invalid("valuation release reversal lineage cycles")));
        }
        recognition.lineage_entries_read += 1;
        let Some((parent, _)) = crate::post::read_entry_at(db, link.target.vid, at)? else {
            return Ok(Err(invalid("valuation release reversal target is missing")));
        };
        if parent.entry_digest != link.target.entry_digest
            || !crate::post::exact_side_swap(&parent.proposal, &original.proposal)
        {
            return Ok(Err(invalid(
                "valuation release reversal differs from its recorded target",
            )));
        }
        // Even a proved parent must be read to authenticate this new edge's
        // handle and exact side swap. Only its already successful suffix may
        // be reused. Publish the newly proved path only after those checks.
        if recognition.recognized.contains(&link.target.vid) {
            recognition.recognized.extend(path);
            return Ok(Ok(()));
        }
        path.push(link.target.vid);
        original = parent;
    }
    let basis = match crate::carrying::allocated_basis(&original.proposal) {
        Ok(basis) => basis,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut work = crate::carrying::CarryingPopulationWork::default();
    let release_index =
        match crate::carrying::AllocatedReleaseIndex::new(&original.proposal, &mut work) {
            Ok(index) => index,
            Err(refusal) => return Ok(Err(refusal)),
        };
    for release in &basis.items {
        let Some(applying) = original
            .proposal
            .legs
            .get(usize::from(release.applying_ordinal))
        else {
            return Ok(Err(invalid(
                "valuation release applying ordinal is missing",
            )));
        };
        if release.valuation_account == route.valuation_account {
            if applying.account_ref != source
                || release.unrealized_account != route.unrealized_account
            {
                return Ok(Err(invalid(
                    "valuation release differs from the source's dedicated route",
                )));
            }
            if let Err(refusal) =
                release_index.check_release(&original.proposal, release, &mut work)
            {
                return Ok(Err(refusal));
            }
        }
    }
    if let Err(refusal) =
        release_index.covers_valuation_account(&original.proposal, source, route, &mut work)
    {
        return Ok(Err(refusal));
    }
    recognition.recognized.extend(path);
    Ok(Ok(()))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn recognized_carrying_transfer_valuation<V: Vfs + Clone>(
    db: &Database<V>,
    at: CommitSeq,
    vid: VId,
    entry: &Entry,
    source: VId,
    route: &FxRevaluationRoute,
    base_unit: UnitId,
    recognition: &mut ReleaseRecognition,
) -> Outcome<()> {
    if recognition.recognized.contains(&vid) {
        return Ok(Ok(()));
    }
    let mut original = entry.clone();
    let mut seen = BTreeSet::new();
    let mut path = vec![vid];
    while original.proposal.class == EntryClass::REVERSAL {
        let [link] = original.proposal.supersession.as_slice() else {
            return Ok(Err(invalid(
                "carrying-transfer valuation reversal has an ambiguous target",
            )));
        };
        if link.kind != SupersessionKind::Reverses || !seen.insert(link.target.vid) {
            return Ok(Err(invalid(
                "carrying-transfer valuation reversal lineage cycles",
            )));
        }
        recognition.lineage_entries_read += 1;
        let Some((parent, _)) = crate::post::read_entry_at(db, link.target.vid, at)? else {
            return Ok(Err(invalid(
                "carrying-transfer valuation reversal target is missing",
            )));
        };
        if parent.entry_digest != link.target.entry_digest
            || !crate::post::exact_side_swap(&parent.proposal, &original.proposal)
        {
            return Ok(Err(invalid(
                "carrying-transfer valuation reversal differs from its recorded target",
            )));
        }
        if recognition.recognized.contains(&link.target.vid) {
            recognition.recognized.extend(path);
            return Ok(Ok(()));
        }
        path.push(link.target.vid);
        original = parent;
    }
    let valuation_accounts = BTreeSet::from([route.valuation_account]);
    if let Err(refusal) = crate::carrying::carrying_transfer_valuation_shape(
        &original.proposal,
        base_unit,
        source,
        &valuation_accounts,
    ) {
        return Ok(Err(refusal));
    }
    recognition.recognized.extend(path);
    Ok(Ok(()))
}
