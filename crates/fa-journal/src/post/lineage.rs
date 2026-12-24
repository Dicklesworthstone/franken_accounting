//! Period-state conflict diagnosis, reversal/reclassification/revision/restatement
//! admissibility, atomic replacement-pair publication, and supersession lineage
//! explanation.

use std::collections::{BTreeMap, BTreeSet};

use fa_model::symbols::{label, property, relation};
use fa_model::{EntryClass, EntryPayload, EntryRef, Id128, SupersessionKind};
use fa_money::Side;
use fa_time::resolve_period;
use fgdb::{Database, VertexRow, WriteTxn, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use super::accounts::shown;
use super::authorize::{
    Admission, Identity, authorize_request, checked_entry, checked_entry_staged, identity_conflict,
    no_reversal_target, proposal_write_refusal, read_entry_at,
};
use super::{
    CarriedHistory, PostPreparation, PostRequest, Posted, ReplacementBasis, prepare_post_in,
};
use crate::genesis::BookContext;
use crate::migration;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{AccountRow, ScalarReads, prop, state_from_scalar};

/// Plan §7.3: a post whose commit lost first-committer-wins because its
/// period's state moved after `basis` (a close, lock or reopen won) is
/// told so, read after the loss: the state it was planned under, the
/// state now, and the PeriodControl entry that moved it. `None` when the
/// state did not move: another witness lost, and the generic conflict
/// stands.
pub(super) fn period_state_changed<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    period_vertex: VId,
    period: &str,
    basis: CommitSeq,
) -> Result<Option<Refusal>, KernelError> {
    let was = db
        .vertex_at(period_vertex, basis)?
        .and_then(|row| state_from_scalar(prop(&row, property::STATE)));
    let now = db
        .vertex(period_vertex)?
        .and_then(|row| state_from_scalar(prop(&row, property::STATE)));
    let (Some(was), Some(now)) = (was, now) else {
        return Ok(None);
    };
    if was == now {
        return Ok(None);
    }
    // The control entry that moved it: the latest PeriodControl entry in
    // the period recorded after the basis.
    let mut control: Option<(CommitSeq, VId)> = None;
    for vid in db.in_neighbours(period_vertex, relation::IN_PERIOD)? {
        let Some(row) = db.vertex(vid)? else {
            continue;
        };
        if row.created_at <= basis || !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let (recorded, at) = checked_entry(db, &row)?;
        if recorded.proposal.class == EntryClass::PERIOD_CONTROL
            && control.is_none_or(|(latest, _)| at > latest)
        {
            control = Some((at, vid));
        }
    }
    let control = control.map_or_else(
        || "not found".to_string(),
        |(_, vid)| format!("{:032x}", vid.0),
    );
    Ok(Some(Refusal::new(
        code::PERIOD_STATE_CHANGED,
        exit::CONFLICT,
        format!(
            "PeriodStateChanged: period {period} was {} when this post was planned at {} and is now {}; control entry {control} moved it",
            was.name(),
            basis.0,
            now.name()
        ),
        "plan §7.3 (the period's state is a point witness; a post racing a close, lock or reopen loses first-committer-wins)",
        format!(
            "read the period with `fa explain period {period} --json`; if {} still admits this class, re-plan and retry; otherwise post with the class and capability the period law names",
            now.name()
        ),
    )))
}

/// Every committed entry in `book` that supersedes `vid`, in recorded order,
/// returned as [`fa_model::Supersession`] rows whose `target` names the
/// superseding entry (`evid`).
pub fn superseded_by<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    vid: VId,
) -> Result<Vec<fa_model::Supersession>, KernelError> {
    superseded_by_at(db, book, vid, db.frontier()?)
}

/// Incoming corrections at the same recorded frontier as the explained entry.
/// Select the edges before loading any correction payload, including on a
/// historical-only reader's behalf.
pub fn superseded_by_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    vid: VId,
    at: CommitSeq,
) -> Result<Vec<fa_model::Supersession>, KernelError> {
    let mut rows = Vec::new();
    for evid in db.in_neighbours_at(vid, relation::SUPERSEDES, at)? {
        let Some((entry, seq)) = read_entry_at(db, evid, at)? else {
            continue;
        };
        if entry.proposal.book_id != book.book_id {
            continue;
        }
        for link in &entry.proposal.supersession {
            if link.target.vid == vid {
                rows.push((
                    seq,
                    evid,
                    fa_model::Supersession {
                        kind: link.kind,
                        target: entry.entry_ref(evid),
                        reason_code: link.reason_code,
                    },
                ));
            }
        }
    }
    rows.sort_by_key(|(seq, evid, link)| (*seq, *evid, link.kind as u8, link.reason_code));
    Ok(rows.into_iter().map(|(_, _, link)| link).collect())
}

/// The exact monetary negation includes the inherited functional valuation.
/// Every rate used by that valuation retains its original evidence commitment;
/// additional supporting evidence may be cited without changing the quote.
pub(crate) fn exact_side_swap(original: &EntryPayload, reversal: &EntryPayload) -> bool {
    !original.legs.is_empty()
        && original
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::INTERCOMPANY_PAIRS_EXTENSION)
            == reversal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::INTERCOMPANY_PAIRS_EXTENSION)
        && original
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_TERMS_EXTENSION)
            == reversal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_TERMS_EXTENSION)
        && original
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::APPLICATION_TERMS_EXTENSION)
            == reversal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::APPLICATION_TERMS_EXTENSION)
        && original
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::ASSET_CHARGE_EXTENSION)
            == reversal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::ASSET_CHARGE_EXTENSION)
        && original
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::ASSET_DISPOSAL_EXTENSION)
            == reversal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::ASSET_DISPOSAL_EXTENSION)
        && original
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::ASSET_IMPAIRMENT_EXTENSION)
            == reversal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::ASSET_IMPAIRMENT_EXTENSION)
        && original
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::LOT_DISPOSAL_EXTENSION)
            == reversal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::LOT_DISPOSAL_EXTENSION)
        && original
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_VALUATION_EXTENSION)
            == reversal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_VALUATION_EXTENSION)
        && original.base_totals == reversal.base_totals
        && original.base_totals.as_ref().is_none_or(|totals| {
            totals.rate_doc_oids.iter().all(|oid| {
                original
                    .evidence
                    .iter()
                    .find(|evidence| {
                        evidence.document_oid == *oid
                            && evidence.role == crate::fx::RATE_EVIDENCE_ROLE
                    })
                    .is_some_and(|evidence| reversal.evidence.contains(evidence))
            })
        })
        && original.legs.len() == reversal.legs.len()
        && original.legs.iter().zip(&reversal.legs).all(|(o, r)| {
            o.account_ref == r.account_ref
                && o.amount == r.amount
                && o.base_amount == r.base_amount
                && o.dimension_set == r.dimension_set
                && matches!(
                    (o.side, r.side),
                    (Side::Debit, Side::Credit) | (Side::Credit, Side::Debit)
                )
        })
}

pub(super) fn reversal_shape(target: VId) -> Refusal {
    Refusal::new(
        code::REVERSAL_SHAPE,
        exit::REFUSAL,
        format!(
            "the legs are not the exact side-swap of entry {:032x}",
            target.0
        ),
        "plan §4.4, §8.2 (a reversal preserves the original valuation, never reprices it)",
        "post the same accounts, native amounts and retained functional valuations in the same order with debit and credit exchanged; preserve the original typed application terms, FX law, Rate evidence commitments and residual; a different correction is a Replacement",
    )
}

/// An inherited FX valuation is priced at its original source coordinate,
/// never at a reversal's date. Walk actual transaction-witnessed ancestors so
/// a reversal of a reversal keeps the same origin. No caller supplies this
/// context, and every intermediate entry must preserve the exact valuation.
pub(super) fn reversal_fx_origin<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    target: EntryRef,
) -> Outcome<(EntryPayload, fa_time::PeriodDef, Vec<VertexRow>)> {
    let mut child = proposal.clone();
    let mut handle = target;
    let mut first = true;
    let mut seen = BTreeSet::new();
    let mut ancestors = Vec::new();
    loop {
        ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
        if !seen.insert(handle.vid) {
            return Err(KernelError::Corrupt(format!(
                "FX reversal ancestry of {:032x} cycles",
                target.vid.0,
            )));
        }
        let row = match txn.vertex(db, handle.vid)? {
            Some(row) if row.labels.contains(&label::ENTRY) => row,
            _ if first => return Ok(Err(no_reversal_target(handle.vid))),
            _ => {
                return Err(KernelError::Corrupt(format!(
                    "FX reversal ancestry names a missing entry {:032x}",
                    handle.vid.0,
                )));
            }
        };
        let (entry, _) = checked_entry_staged(txn, db, &row)?;
        if entry.entry_digest != handle.entry_digest
            || entry.proposal.book_id != book.book_id
            || entry.proposal.branch_id != proposal.branch_id
        {
            if first {
                return Ok(Err(Refusal::new(
                    code::REVERSAL_TARGET,
                    exit::REFUSAL,
                    "the reversal handle does not bind an entry of this book and branch",
                    "plan §4.9 / §8.2 (self-verifying EntryRef lineage)",
                    "read the target again and retain its exact EntryRef",
                )));
            }
            return Err(KernelError::Corrupt(format!(
                "FX reversal ancestry does not bind entry {:032x}",
                handle.vid.0,
            )));
        }
        if !exact_side_swap(&entry.proposal, &child) {
            if first {
                return Ok(Err(reversal_shape(handle.vid)));
            }
            return Err(KernelError::Corrupt(format!(
                "a retained FX reversal is not the exact valuation-preserving side-swap of entry {:032x}",
                handle.vid.0,
            )));
        }
        ancestors.push(row);
        if entry.proposal.class != EntryClass::REVERSAL {
            let origin = entry.proposal;
            // Period boundaries come from the immutable calendar declaration,
            // not a source period's mutable state or date mirrors. Witness
            // that canonical declaration while preserving the current-period
            // checks above: a historical valuation remains reversible after
            // its source period closes.
            let declared =
                match txn.vertex_scalar(db, crate::rows::book_root(), property::FA_PAYLOAD)? {
                    Some(CanonicalScalar::Bytes(payload)) => {
                        crate::genesis::BookSpec::decode(payload.as_slice())?
                    }
                    other => {
                        return Err(KernelError::Corrupt(format!(
                            "FX valuation origin has no canonical book declaration: {other:?}",
                        )));
                    }
                };
            if declared.book_id != book.book_id || declared.calendar != book.calendar {
                return Err(KernelError::Corrupt(
                    "the FX valuation origin's calendar disagrees with the retained book declaration"
                        .into(),
                ));
            }
            if origin
                .effective_period
                .as_ref()
                .is_some_and(|period| period.calendar != book.calendar.id)
            {
                return Err(KernelError::Corrupt(
                    "the FX valuation origin names a different fiscal calendar".into(),
                ));
            }
            let year = declared.calendar.fiscal_year_of(origin.effective_date)?;
            let periods = declared.calendar.periods_for_year(year)?;
            let period = resolve_period(
                &periods,
                origin.effective_date,
                origin
                    .effective_period
                    .as_ref()
                    .map(|period| period.code.as_str()),
            )
            .map_err(|error| {
                KernelError::Corrupt(format!(
                    "the FX valuation origin has no fiscal period: {error:?}",
                ))
            })?
            .clone();
            return Ok(Ok((origin, period, ancestors)));
        }
        let next = match entry.proposal.supersession.as_slice() {
            [parent] if parent.kind == SupersessionKind::Reverses => parent.target,
            _ => {
                return Err(KernelError::Corrupt(
                    "a retained FX reversal does not name exactly one Reverses target".into(),
                ));
            }
        };
        child = entry.proposal;
        handle = next;
        first = false;
    }
}

/// Post a paired `(Reversal, Replacement)` batch atomically in a single substrate
/// transaction (`FA-INV-08.replacement-paired`, plan §8.2; bead `fa-oz3`).
///
/// Both entries must cite the exact same target `T` (`reversal_req` via
/// `SupersessionKind::Reverses`, `replacement_req` via `SupersessionKind::Replaces`),
/// pass `fa_palimpsest::validate_replacement_pair`, and pass all capability,
/// period-law, leaf-only, unit-policy, balance-law, and evidence-minimum gates.
/// Either both entries commit at the same `CommitSeq`, or neither commits.
/// A resident owner may carry its verified committed history across calls;
/// `None` starts from the literal history and retains no state for the caller.
pub async fn post_replacement_pair<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    reversal_req: PostRequest,
    replacement_req: PostRequest,
    mut carried: Option<&mut CarriedHistory>,
) -> Outcome<(Posted, Posted)> {
    for request in [&reversal_req, &replacement_req] {
        if let Err(refusal) = authorize_request(db, book, request, Admission::Commit)? {
            return Ok(Err(refusal));
        }
    }
    ctx.query()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let (prior, prepared) = match prepare_replacement_pair(
        db,
        ctx,
        book,
        reversal_req,
        replacement_req,
        false,
        carried.as_deref_mut(),
    )? {
        Ok(pair) => pair,
        Err(refusal) => return Ok(Err(refusal)),
    };
    match prepared {
        PostPreparation::AlreadyRecorded(replacement) => {
            let reversal = prior.ok_or_else(|| {
                KernelError::Corrupt(
                    "recorded replacement without a recorded paired reversal".into(),
                )
            })?;
            Ok(Ok((reversal, replacement)))
        }
        PostPreparation::Ready(prepared) => {
            let member = prepared.paired_reversal.clone().ok_or_else(|| {
                KernelError::Corrupt("replacement has no staged paired reversal".into())
            })?;
            match prepared
                .commit_in(db, ctx, None, carried.map(|history| &mut history.capacity))
                .await?
            {
                Err(refusal) => Ok(Err(refusal)),
                Ok(replacement @ Posted::Committed { .. }) => Ok(Ok((
                    Posted::Committed {
                        entry_ref: member.entry_ref,
                        recorded_at: replacement.recorded_at(),
                        period: member.period,
                    },
                    replacement,
                ))),
                Ok(Posted::AlreadyRecorded { .. }) => Err(KernelError::Corrupt(
                    "a raced pair must be retried as a complete pair".into(),
                )),
            }
        }
    }
}

pub(super) fn reclassification_shape(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::RECLASSIFICATION_SHAPE,
        exit::REFUSAL,
        message.into(),
        "plan §8.2 (Reclassifies: a positive part of the target's legs moves to another account or dimension, preserving the released amount separately for each unit and original side; net effect is target plus the delta)",
        "name one live committed target with supersession = [{ target: <EntryRef>, kind: Reclassifies, reason_code }], move out of its legs at most what earlier reclassifications left, and deliver exactly those amounts to new accounts or dimensions in the same unit and original side; omit unrelated balanced pairs: `fa reclass <target> --from <account> --to <account> --amount \"<amount>\" --reason <name>`",
    )
}

/// A refused move in the book's words: which account, and both amounts.
fn reclassification_refusal<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    error: &fa_palimpsest::PalimpsestError,
) -> Result<Refusal, KernelError> {
    use fa_palimpsest::{PalimpsestError, ReclassificationError as Move};
    let PalimpsestError::ReclassificationMove(refused) = error else {
        return Ok(reclassification_shape(error.to_string()));
    };
    // Both accounts named here carry a leg of the committed target.
    let account = |vid: u128| -> Result<AccountRow, KernelError> {
        let row = txn.vertex(db, VId(vid))?.ok_or_else(|| {
            KernelError::Corrupt("a posted leg's account has no account row".into())
        })?;
        AccountRow::decode(&row)
    };
    Ok(match *refused {
        Move::ExceedsSource {
            account: vid,
            unit,
            amount,
            available,
        } => {
            let account = account(vid)?;
            let unit = fa_money::UnitId(unit);
            let (amount, left) = (shown(book, unit, amount), shown(book, unit, available));
            reclassification_shape(format!(
                "{}: {amount} exceeds the {left} this entry has left to move out of it",
                account.shown()
            ))
            .at("account", account.locus())
            .at("amount", amount)
            .at("remaining", left)
        }
        Move::ReturnsToSource { account: vid, unit } => {
            let account = account(vid)?;
            let unit = book.unit_code(fa_money::UnitId(unit));
            reclassification_shape(format!(
                "the {unit} moved out of {} goes back into it with the same dimensions, so nothing moves",
                account.shown()
            ))
            .at("account", account.locus())
            .at("unit", unit)
        }
        Move::NotConserved {
            unit,
            debit,
            released,
            received,
        } => {
            let unit = fa_money::UnitId(unit);
            reclassification_shape(format!(
                "the new {} legs receive {}, but {} leaves the entry's own legs",
                if debit { "debit" } else { "credit" },
                shown(book, unit, received),
                shown(book, unit, released),
            ))
            .at("unit", book.unit_code(unit))
        }
        Move::NoSource | Move::NoDestination | Move::Overflow => {
            reclassification_shape(error.to_string())
        }
    })
}

/// Whether committed entry `vid` stands inside `txn`: no Reversal of it that
/// itself stands supersedes it (a reversed reversal revives its target).
/// Every read is through `txn`, so the SUPERSEDES in-edges are adjacency
/// witnesses and a reversal committed concurrently conflicts.
fn entry_stands<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    vid: VId,
    path: &mut BTreeSet<VId>,
) -> Result<bool, KernelError> {
    if !path.insert(vid) {
        return Err(KernelError::Corrupt(format!(
            "the supersession lineage of {:032x} cycles",
            vid.0
        )));
    }
    let mut stands = true;
    for evid in txn.in_neighbours(db, vid, relation::SUPERSEDES)? {
        let Some(row) = txn.vertex(db, evid)? else {
            continue;
        };
        let (entry, _) = checked_entry_staged(txn, db, &row)?;
        let reverses = entry.proposal.class == EntryClass::REVERSAL
            && entry
                .proposal
                .supersession
                .iter()
                .any(|s| s.kind == SupersessionKind::Reverses && s.target.vid == vid);
        if reverses && entry_stands(txn, db, evid, path)? {
            stands = false;
            break;
        }
    }
    path.remove(&vid);
    Ok(stands)
}

/// Walk `target_vid`'s additive/partial supersession ancestors (`Reclassifies`,
/// `Revises`, `Restates`) inside `txn` and verify via `fa_palimpsest` that
/// neither `target_vid` nor any ancestor in that chain stands reversed.
fn unreversed_ancestry_stands<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    target_vid: VId,
) -> Result<Result<(), VId>, KernelError> {
    let mut nodes = BTreeMap::new();
    let mut reversed_targets = BTreeSet::new();
    let mut cursor = Some(target_vid);
    let mut seen = BTreeSet::new();
    while let Some(vid) = cursor {
        if !seen.insert(vid) {
            return Err(KernelError::Corrupt(format!(
                "the supersession lineage of {:032x} cycles",
                vid.0
            )));
        }
        let Some(row) = txn.vertex(db, vid)? else {
            break;
        };
        let (entry, _) = checked_entry_staged(txn, db, &row)?;
        if !entry_stands(txn, db, vid, &mut BTreeSet::new())? {
            reversed_targets.insert(vid);
        }
        let parent = entry.proposal.supersession.iter().find_map(|s| {
            matches!(
                s.kind,
                SupersessionKind::Reclassifies
                    | SupersessionKind::Revises
                    | SupersessionKind::Restates
            )
            .then_some(s.target.vid)
        });
        nodes.insert(
            vid,
            fa_palimpsest::SupersessionNode {
                vid,
                class: entry.proposal.class,
                supersedes: parent,
            },
        );
        cursor = parent;
    }
    Ok(fa_palimpsest::validate_unreversed_ancestry(
        &nodes,
        &reversed_targets,
        target_vid,
    ))
}

/// A Reclassification of `target` (plan §8.2) against what its earlier live
/// reclassifications left, every read through `txn`.
pub(super) fn reclassification_admissible<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    base_unit: fa_money::UnitId,
    target: EntryRef,
    proposal: &EntryPayload,
) -> Outcome<()> {
    if let Err(refusal) = crate::fx::admit_fresh_reclassification(proposal, base_unit, &book.units)
    {
        return Ok(Err(refusal));
    }
    let Some(row) = txn.vertex(db, target.vid)? else {
        return Ok(Err(reclassification_shape(format!(
            "the Reclassification's target {:032x} is not a committed entry of this book",
            target.vid.0
        ))));
    };
    if !row.labels.contains(&label::ENTRY) {
        return Ok(Err(reclassification_shape(format!(
            "the Reclassification's target {:032x} is not a committed entry of this book",
            target.vid.0
        ))));
    }
    let (original, _) = checked_entry_staged(txn, db, &row)?;
    if original.entry_digest != target.entry_digest
        || original.proposal.book_id != book.book_id
        || original.proposal.branch_id != proposal.branch_id
    {
        return Ok(Err(reclassification_shape(format!(
            "the Reclassification's target {:032x} does not carry the cited digest on this book and branch; cite the committed entry's EntryRef",
            target.vid.0
        ))));
    }
    if let Err(reversed_vid) = unreversed_ancestry_stands(txn, db, target.vid)? {
        let detail = if reversed_vid == target.vid {
            format!(
                "the Reclassification's target {:032x} is reversed: a reversed entry leaves nothing to reclassify",
                target.vid.0
            )
        } else {
            format!(
                "the Reclassification's target {:032x} has reversed supersession ancestor {:032x}: an adjustment whose base entry was reversed leaves nothing to reclassify",
                target.vid.0, reversed_vid.0
            )
        };
        return Ok(Err(reclassification_shape(detail)));
    }
    let mut prior = Vec::new();
    for evid in txn.in_neighbours(db, target.vid, relation::SUPERSEDES)? {
        let Some(row) = txn.vertex(db, evid)? else {
            continue;
        };
        let (entry, _) = checked_entry_staged(txn, db, &row)?;
        let reclassifies =
            entry.proposal.class == EntryClass::RECLASSIFICATION
                && entry.proposal.supersession.iter().any(|s| {
                    s.kind == SupersessionKind::Reclassifies && s.target.vid == target.vid
                });
        if reclassifies && entry_stands(txn, db, evid, &mut BTreeSet::new())? {
            prior.push(entry.proposal);
        }
    }
    // A 4-leg foreign CarryingTransfer carries 2 base-currency valuation-account
    // transfer legs (legs 2..4) in addition to the 2 foreign legs reclassifying
    // the target entry (legs 0..2). Check native foreign leg conservation via
    // fa_palimpsest on the foreign pair while verify_carrying_transfer_in_txn
    // authenticates all 2 or 4 legs and their active FX revaluation routes.
    fn strip_val_legs(p: &EntryPayload) -> Result<std::borrow::Cow<'_, EntryPayload>, Refusal> {
        if crate::carrying::is_carrying_transfer(p) && p.legs.len() == 4 {
            let mut stripped = p.clone();
            stripped.legs.truncate(2);
            stripped.unit_totals = EntryPayload::fold_unit_totals(&stripped.legs).map_err(|e| {
                reclassification_shape(format!("CarryingTransfer foreign legs: {e}"))
            })?;
            Ok(std::borrow::Cow::Owned(stripped))
        } else {
            Ok(std::borrow::Cow::Borrowed(p))
        }
    }
    let mut prior_stripped = Vec::with_capacity(prior.len());
    for p in &prior {
        match strip_val_legs(p) {
            Ok(s) => prior_stripped.push(s),
            Err(r) => return Ok(Err(r)),
        }
    }
    let prior_refs: Vec<&EntryPayload> = prior_stripped.iter().map(|c| c.as_ref()).collect();
    let prop_stripped = match strip_val_legs(proposal) {
        Ok(s) => s,
        Err(r) => return Ok(Err(r)),
    };
    let remaining =
        match fa_palimpsest::remaining_after_reclassifications(&original.proposal, &prior_refs) {
            Ok(remaining) => remaining,
            Err(e) => return Ok(Err(reclassification_shape(e.to_string()))),
        };
    let carrying_transfer = proposal
        .base_totals
        .as_ref()
        .is_some_and(|bt| bt.fx_law_oid == crate::fx::FxLawId::CarryingTransfer.oid());
    match fa_palimpsest::validate_reclassification(&remaining, target, prop_stripped.as_ref()) {
        Ok(()) if carrying_transfer => crate::fx::verify_carrying_transfer_in_txn(
            txn, db, ctx, book, base_unit, target, proposal,
        ),
        Ok(()) => Ok(Ok(())),
        Err(e) => {
            // A transfer prepared before another one took part of the item asks
            // for more than is left. Its amounts follow from what it was
            // prepared on, so it is prepared again; another amount in it would
            // be refused as well.
            if carrying_transfer
                && let Err(stale) = crate::fx::verify_carrying_transfer_in_txn(
                    txn, db, ctx, book, base_unit, target, proposal,
                )?
                && stale.code == code::CONFLICT
            {
                return Ok(Err(stale));
            }
            let mut r = reclassification_refusal(txn, db, book, &e)?
                .at("entry", format!("{:032x}", target.vid.0));
            let mut caps = Vec::new();
            for rleg in &proposal.legs {
                let opposite = match rleg.side {
                    Side::Debit => Side::Credit,
                    Side::Credit => Side::Debit,
                };
                let avail: i128 = remaining
                    .legs
                    .iter()
                    .filter(|t| {
                        t.account_ref == rleg.account_ref
                            && t.amount.unit == rleg.amount.unit
                            && t.side == opposite
                            && t.dimension_set == rleg.dimension_set
                    })
                    .map(|t| t.amount.mantissa)
                    .sum();
                if avail > 0 && rleg.amount.mantissa > avail {
                    let s = shown(book, rleg.amount.unit, avail);
                    if !caps.contains(&s) {
                        caps.push(s);
                    }
                }
            }
            if let Some(first) = caps.first().cloned() {
                r = r.at("remaining", first).or_field_change("amount", caps);
            }
            Ok(Err(r))
        }
    }
}

pub(super) fn revision_shape(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::REVISION_SHAPE,
        exit::REFUSAL,
        message.into(),
        "plan §8.2 (Revises: an immaterial prior-period correction inside an Approved Revision case; net effect is the target plus the revision's delta legs)",
        "plan the revision in the case's scenario with class Revision and supersession = [{ target: <EntryRef of a standing posting>, kind: Revises, reason_code }], then rehearse, approve and post the case: `fa case post <case>`",
    )
}

pub(super) fn restatement_shape(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::RESTATEMENT_SHAPE,
        exit::REFUSAL,
        message.into(),
        "plan §8.2, §8.3 (Restates: a material correction of a Closed or Locked period inside an Approved Restatement or PolicyChangeRetrospective case; net effect is the target plus the restatement's delta legs)",
        "plan the restatement in the case's scenario with class Restatement and supersession = [{ target: <EntryRef of a standing posting>, kind: Restates, reason_code }], then rehearse, approve and post the case: `fa case post <case>`",
    )
}

/// The shape refusal of a delta-law class: Revision or Restatement.
pub(super) fn delta_shape(class: EntryClass, message: impl Into<String>) -> Refusal {
    if class == EntryClass::RESTATEMENT {
        restatement_shape(message)
    } else {
        revision_shape(message)
    }
}

/// A Revision's or Restatement's target (plan §8.2, `Revises` /
/// `Restates`): a committed entry of this book and branch with the cited
/// digest, a posting (legs, no control payload), and standing (no standing
/// Reversal supersedes it).
pub(super) fn revision_admissible<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    target: EntryRef,
    proposal: &EntryPayload,
) -> Outcome<()> {
    let class = proposal.class.name().unwrap_or("?");
    let shape = |message: String| delta_shape(proposal.class, message);
    let at = format!("{:032x}", target.vid.0);
    let Some(row) = txn.vertex(db, target.vid)? else {
        return Ok(Err(shape(format!(
            "the {class}'s target {at} is not a committed entry of this book"
        ))
        .at("target", at)));
    };
    if !row.labels.contains(&label::ENTRY) {
        return Ok(Err(shape(format!(
            "the {class}'s target {at} is not a committed entry of this book"
        ))
        .at("target", at)));
    }
    let (original, _) = checked_entry_staged(txn, db, &row)?;
    if original.entry_digest != target.entry_digest
        || original.proposal.book_id != book.book_id
        || original.proposal.branch_id != proposal.branch_id
    {
        return Ok(Err(shape(format!(
            "the {class}'s target {at} does not carry the cited digest on this book and branch; cite the committed entry's EntryRef"
        ))
        .at("target", at)));
    }
    if original.proposal.legs.is_empty() || original.proposal.control.is_some() {
        return Ok(Err(shape(format!(
            "the {class}'s target {at} is a control record, not a posting: a {} corrects posted amounts",
            class.to_lowercase()
        ))
        .at("target", at)));
    }
    if original.proposal.class == EntryClass::PENDING {
        return Ok(Err(shape(format!(
            "the {class}'s target {at} is a Pending reservation, not a posting: a {} corrects posted amounts",
            class.to_lowercase()
        ))
        .at("target", at)));
    }
    if original.proposal.class == EntryClass::MIGRATION
        && !crate::migration::visible_in(txn, db, &original, &mut BTreeMap::new())?
    {
        return Ok(Err(shape(format!(
            "the {class}'s target {at} is an unfinalized or invisible migration chunk, not a posted entry: a {} corrects posted amounts",
            class.to_lowercase()
        ))
        .at("target", at)));
    }
    if let Err(reversed_vid) = unreversed_ancestry_stands(txn, db, target.vid)? {
        let detail = if reversed_vid == target.vid {
            format!(
                "the {class}'s target {at} is reversed: a reversed entry has nothing left to correct"
            )
        } else {
            format!(
                "the {class}'s target {at} has reversed supersession ancestor {:032x}: an adjustment whose base entry was reversed has nothing left to correct",
                reversed_vid.0
            )
        };
        return Ok(Err(shape(detail).at("target", at)));
    }
    Ok(Ok(()))
}

pub(super) fn replacement_shape() -> Refusal {
    Refusal::new(
        code::REVERSAL_SHAPE,
        exit::REFUSAL,
        "an atomic correction requires a Reversal and a Replacement citing the same target in the same book and branch",
        "plan §8.2, FA-INV-08.replacement-paired",
        "provide an exact side-swap Reversal with Reverses and a corrected Replacement with Replaces targeting the same EntryRef",
    )
}

/// Retain both members' original witnesses and effects until one commit.
/// Kept private so a caller cannot append a replacement to an arbitrary
/// prepared operation or mistake a partial retry for a complete pair.
pub(crate) fn prepare_replacement_pair<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    reversal_req: PostRequest,
    replacement_req: PostRequest,
    planning: bool,
    carried: Option<&mut CarriedHistory>,
) -> Outcome<(Option<Posted>, PostPreparation)> {
    let admission = if planning {
        Admission::Plan
    } else {
        Admission::Commit
    };
    prepare_replacement_pair_admitted(
        db,
        ctx,
        book,
        reversal_req,
        replacement_req,
        admission,
        carried,
    )
}

/// Private admission tokens authorize draft rehearsal, independent promotion,
/// or an authenticated correction plan without weakening the native pair law.
pub(crate) fn prepare_replacement_pair_admitted<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    reversal_req: PostRequest,
    replacement_req: PostRequest,
    admission: Admission,
    carried: Option<&mut CarriedHistory>,
) -> Outcome<(Option<Posted>, PostPreparation)> {
    ctx.txn().checkpoint().map_err(WriteTxnError::Interrupted)?;
    let reversal = &reversal_req.proposal;
    let replacement = &replacement_req.proposal;
    let shape_matches = match (
        reversal.supersession.as_slice(),
        replacement.supersession.as_slice(),
    ) {
        ([rev], [rep]) => {
            reversal.class == EntryClass::REVERSAL
                && replacement.class == EntryClass::REPLACEMENT
                && rev.kind == SupersessionKind::Reverses
                && rep.kind == SupersessionKind::Replaces
                && rev.target == rep.target
                && reversal.book_id == book.book_id
                && replacement.book_id == book.book_id
                && reversal.branch_id == Id128::TRUNK
                && replacement.branch_id == Id128::TRUNK
        }
        _ => false,
    };
    if !shape_matches {
        return Ok(Err(replacement_shape()));
    }
    // Both capabilities precede the first target lookup, even if the
    // other request would otherwise disclose a more specific refusal.
    for request in [&reversal_req, &replacement_req] {
        if let Err(error) = request.proposal.validate_for_write() {
            return Ok(Err(proposal_write_refusal(
                error,
                "Appendix A fa:entry:v1",
                "fix the named field and resubmit",
            )));
        }
        if let Err(refusal) = authorize_request(db, book, request, admission)? {
            return Ok(Err(refusal));
        }
    }
    let mut fresh = None;
    let (reconciliation, capacity) = match carried {
        Some(carried) => (&mut carried.reconciliation, Some(&mut carried.capacity)),
        None => (&mut fresh, None),
    };
    let retry_request = reversal_req.clone();
    let (prior, basis) = match prepare_post_in(
        db,
        ctx,
        book,
        reversal_req,
        None,
        admission,
        None,
        None,
        reconciliation,
        false,
        true,
    )? {
        Err(refusal) => return Ok(Err(refusal)),
        Ok(PostPreparation::AlreadyRecorded(posted)) => {
            // prepare_post has already proved proposal equivalence under
            // the principal-gated semantic retry law. The pair also binds
            // the original approvals and plan certificate exactly.
            let row = db.vertex(posted.entry_ref().vid)?.ok_or_else(|| {
                KernelError::Corrupt("recorded paired reversal disappeared".into())
            })?;
            let (recorded, _) = checked_entry(db, &row)?;
            if recorded.approvals != retry_request.approvals
                || recorded.plan_certificate != retry_request.plan_certificate
            {
                return Ok(Err(identity_conflict(
                    Identity::Reversal,
                    posted.entry_ref().vid,
                )));
            }
            (
                Some(posted.clone()),
                ReplacementBasis::Recorded {
                    request: Box::new(retry_request),
                    posted,
                },
            )
        }
        Ok(PostPreparation::Ready(prepared)) => (None, ReplacementBasis::Staged(prepared)),
    };
    let prepared = prepare_post_in(
        db,
        ctx,
        book,
        replacement_req,
        Some(basis),
        admission,
        None,
        None,
        reconciliation,
        false,
        false,
    )?;
    if let Ok(PostPreparation::Ready(p)) = &prepared {
        let accounts = crate::register_capacity::accounts(
            std::iter::once(&p.entry.proposal)
                .chain(p.paired_reversal.iter().map(|m| &m.entry.proposal)),
        );
        let staged = p
            .paired_reversal
            .iter()
            .map(|m| m.entry_ref.vid)
            .chain(std::iter::once(p.entry_ref.vid));
        let admitted = match capacity {
            Some(history) => crate::register_capacity::admit_carried(
                &p.txn,
                db,
                ctx,
                book.book_id,
                &accounts,
                staged,
                history,
            )?,
            None => {
                crate::register_capacity::admit(&p.txn, db, ctx, book.book_id, &accounts, staged)?
            }
        };
        if let Err(refusal) = admitted {
            if let Ok(PostPreparation::Ready(p)) = prepared {
                p.abort();
            }
            return Ok(Err(refusal));
        }
    }
    Ok(prepared.map(|prepared| (prior, prepared)))
}

/// Explain the complete `SUPERSEDES` lineage component containing `vid` and its
/// net economic effect under `registries/supersession_kinds.toml` (`fa-oz3`).
pub fn explain_entry_lineage<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    vid: VId,
    known_at: Option<CommitSeq>,
) -> Result<Option<fa_palimpsest::LineageReport>, KernelError> {
    let seq = match known_at {
        Some(s) => s,
        None => db.frontier()?,
    };
    let mut entries = Vec::new();
    let all_rows = crate::op_witness::vertices_at(db, seq)?;
    let mut migration_runs = BTreeMap::new();
    for row in all_rows {
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, &row, seq)?;
        let created_at = row.created_at;
        if entry.proposal.book_id == book.book_id
            && migration::visible_at(db, &entry, seq, &mut migration_runs)?
        {
            entries.push((row.vid, entry, created_at));
        }
    }
    fa_palimpsest::explain_lineage(&entries, vid, Some(seq))
        .map_err(|e| KernelError::Corrupt(e.to_string()))
}
