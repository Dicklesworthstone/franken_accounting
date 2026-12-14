//! Cash-flow solvency obligation schedule, evaluator, and unscheduled book screen
//! (plan §11.6, `FA-EVID-L53`, bead `fa-5dpd`).

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::genesis::BookContext;
use fa_model::{AccountType, EncodeError, EntryClass, EvidenceRef, Id128, Oid, Writer};
use fa_money::{Amount, Side, UnitId};
use fa_time::DateDay;
use fgdb_crypto::Hasher;
use fgdb_types::{CommitSeq, VId};

use crate::amount::{amount_difference, amount_magnitude, amount_negated, amount_sum, signed_leg};
use crate::jet::finding;
use crate::{Cite, Finding, LanternError, MAX_CITES, Meter, Severity, Snapshot, Statistic};

use super::liquidity_envelope::{
    LiquidityEnvelope, SameDayOrder, ScheduledCashInflow, ScheduledCashOutflow,
    evaluate_liquidity_envelope,
};
use super::{
    CashFlowPosition, InlineObligationTerms, OBLIGATION_MATURITY_EXT_TAG,
    OBLIGATION_SCHEDULE_DOMAIN, ObligationInstallment, ObligationStatus, SCHEDULE_SCHEMA_VERSION,
    SOLVENCY_CLOSURE_DOMAIN, checked_horizon_end, validate_evidence_refs,
};

/// One authenticated obligation row in an [`AuthenticatedObligationSchedule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledObligation {
    pub entry: VId,
    pub ordinal: u16,
    pub account: VId,
    pub unit: UnitId,
    pub entity: Option<VId>,
    pub status: ObligationStatus,
    /// Contractual installments before or after `as_of`. Live settlements are
    /// applied once in chronological installment order (`due_date` ascending)
    /// when `installments` represent the original schedule, or `installments`
    /// may already equal the exact remaining open amount at `as_of`.
    pub installments: Vec<ObligationInstallment>,
    pub evidence_refs: Vec<EvidenceRef>,
}

/// A declared commitment (off-ledger or linked to an existing liability leg).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredCommitment {
    pub commitment_id: String,
    pub due_date: DateDay,
    pub amount: Amount,
    pub entity: Option<VId>,
    /// When `Some((entry, ordinal))`, this commitment must match the unit,
    /// entity, and exact remaining contractual amount due on `due_date` for
    /// that booked liability leg. The matching installment is counted once;
    /// commitments for distinct due dates of the same leg are allowed.
    pub settles_entry: Option<(VId, u16)>,
    pub evidence_refs: Vec<EvidenceRef>,
}

/// A declared expected cash inflow within the horizon, tracked separately from
/// `liquid_cash` at `as_of`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedInflow {
    pub inflow_id: String,
    pub due_date: DateDay,
    pub amount: Amount,
    pub entity: Option<VId>,
    pub evidence_refs: Vec<EvidenceRef>,
}

/// Versioned, authenticated obligation and commitment schedule bound to a
/// snapshot coordinate (`book_id`, `known_at`, `as_of`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedObligationSchedule {
    pub schema_version: u16,
    pub book_id: Id128,
    pub known_at: CommitSeq,
    pub as_of: DateDay,
    pub unit_filter: Option<UnitId>,
    pub entity_filter: Option<VId>,
    pub obligations: Vec<ScheduledObligation>,
    pub commitments: Vec<DeclaredCommitment>,
    pub expected_inflows: Vec<ExpectedInflow>,
}

impl AuthenticatedObligationSchedule {
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.u16(self.schema_version)
            .fixed(&self.book_id.0)
            .u64(self.known_at.0)
            .i32(self.as_of.0)
            .opt(self.unit_filter.as_ref(), |w, u| {
                w.u32(u.0);
            })
            .opt(self.entity_filter.as_ref(), |w, e| {
                w.u128(e.0);
            })
            .list(&self.obligations, |w, ob| {
                w.u128(ob.entry.0)
                    .u16(ob.ordinal)
                    .u128(ob.account.0)
                    .u32(ob.unit.0)
                    .opt(ob.entity.as_ref(), |w, e| {
                        w.u128(e.0);
                    })
                    .u8(ob.status.tag());
                if let ObligationStatus::Disputed { reason_code } = ob.status {
                    w.u16(reason_code);
                }
                w.list(&ob.installments, |w, inst| {
                    w.i32(inst.due_date.0).i128(inst.amount);
                })
                .list(&ob.evidence_refs, |w, ev| {
                    w.fixed(&ev.document_oid.0)
                        .fixed(&ev.doc_commit)
                        .u8(ev.role);
                });
            })
            .list(&self.commitments, |w, c| {
                w.str(&c.commitment_id)
                    .i32(c.due_date.0)
                    .u32(c.amount.unit.0)
                    .i128(c.amount.mantissa)
                    .opt(c.entity.as_ref(), |w, e| {
                        w.u128(e.0);
                    })
                    .opt(c.settles_entry.as_ref(), |w, (entry, ord)| {
                        w.u128(entry.0).u16(*ord);
                    })
                    .list(&c.evidence_refs, |w, ev| {
                        w.fixed(&ev.document_oid.0)
                            .fixed(&ev.doc_commit)
                            .u8(ev.role);
                    });
            })
            .list(&self.expected_inflows, |w, inf| {
                w.str(&inf.inflow_id)
                    .i32(inf.due_date.0)
                    .u32(inf.amount.unit.0)
                    .i128(inf.amount.mantissa)
                    .opt(inf.entity.as_ref(), |w, e| {
                        w.u128(e.0);
                    })
                    .list(&inf.evidence_refs, |w, ev| {
                        w.fixed(&ev.document_oid.0)
                            .fixed(&ev.doc_commit)
                            .u8(ev.role);
                    });
            });
        w.finish()
    }

    pub fn schedule_digest(&self) -> Result<[u8; 32], EncodeError> {
        let bytes = self.encode()?;
        let mut h = Hasher::new();
        h.update(OBLIGATION_SCHEDULE_DOMAIN);
        h.update(&bytes);
        Ok(h.finalize().0)
    }
}

fn synthetic_obligation_oid(entry: VId, ordinal: u16, due_date: DateDay) -> Oid {
    let mut h = Hasher::new();
    h.update(b"fa:solvency-obligation-oid:v1");
    h.update(&entry.0.to_le_bytes());
    h.update(&ordinal.to_le_bytes());
    h.update(&due_date.0.to_le_bytes());
    Oid(h.finalize().0)
}

fn synthetic_tag_oid(domain: &[u8], tag: &str) -> Oid {
    let mut h = Hasher::new();
    h.update(domain);
    h.update(tag.as_bytes());
    Oid(h.finalize().0)
}

/// Per-(unit, optional entity) cash-flow solvency evaluation result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitCashFlowSolvency {
    pub unit_id: u32,
    pub entity: Option<VId>,
    pub as_of: DateDay,
    pub horizon_days: u32,
    pub horizon_end: DateDay,
    pub liquid_cash: i128,
    pub expected_inflows: i128,
    pub maturing_obligations: i128,
    pub maturing_commitments: i128,
    pub deferred_obligations: i128,
    pub disputed_obligations: i128,
    /// Net amount still unpaid at horizon end. An earlier breach can be larger.
    pub shortfall: i128,
    pub surplus: i128,
    pub selected_obligations: Vec<(VId, u16, DateDay, i128)>,
    /// Entry, leg, contractual due date and remaining amount of the first
    /// unfunded booked installment. External commitments have no booked leg.
    pub triggering_installment: Option<(VId, u16, DateDay, i128)>,
    pub liquidity_envelope: LiquidityEnvelope,
    pub closure_documents: Vec<Oid>,
    pub certificate_digest: [u8; 32],
}

impl UnitCashFlowSolvency {
    #[must_use]
    pub fn log_line(&self) -> String {
        let mut hex = String::with_capacity(64);
        for b in &self.certificate_digest {
            use core::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        format!(
            "solvency_cash_flow unit={} entity={:?} as_of={} horizon_days={} horizon_end={} liquid_cash={} expected_inflows={} maturing_obligations={} maturing_commitments={} deferred_obligations={} disputed_obligations={} shortfall={} same_day_order={} first_breach_day={:?} peak_deficit={} certificate_digest={hex}",
            self.unit_id,
            self.entity.map(|v| v.0),
            self.as_of,
            self.horizon_days,
            self.horizon_end,
            self.liquid_cash,
            self.expected_inflows,
            self.maturing_obligations,
            self.maturing_commitments,
            self.deferred_obligations,
            self.disputed_obligations,
            self.shortfall,
            self.liquidity_envelope.ordering.tag(),
            self.liquidity_envelope.first_breach_date.map(|date| date.0),
            self.liquidity_envelope.peak_deficit_mantissa,
        )
    }
}

/// Complete result of evaluating cash-flow solvency over a snapshot and
/// authenticated maturity schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CashFlowSolvencyReport {
    pub as_of: DateDay,
    pub horizon_days: u32,
    pub horizon_end: DateDay,
    pub schedule_digest: [u8; 32],
    pub units: BTreeMap<(u32, Option<VId>), UnitCashFlowSolvency>,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug)]
struct OpenLiabilityLeg {
    account: VId,
    unit: UnitId,
    entity: Option<VId>,
    original: i128,
    settled: i128,
    open: i128,
}

/// A solvency finding must retain its complete accounting basis. Reaching the
/// citation limit is a scope refusal, never permission to omit the entries or
/// documents that explain a reported shortfall.
fn cash_flow_citations(
    procedure: &str,
    accounts: BTreeSet<VId>,
    entries: BTreeSet<VId>,
    documents: &[Oid],
) -> Result<Vec<Cite>, LanternError> {
    let needed = accounts
        .len()
        .saturating_add(entries.len())
        .saturating_add(documents.len());
    if needed > MAX_CITES {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "scope".into(),
            message: format!(
                "the complete cash-flow solvency basis exceeds {MAX_CITES} citations; narrow the recorded/effective scope; no contributing account, entry, or schedule document is omitted"
            ),
        });
    }
    Ok(accounts
        .into_iter()
        .map(Cite::Account)
        .chain(entries.into_iter().map(Cite::Entry))
        .chain(documents.iter().copied().map(Cite::Document))
        .collect())
}

/// Extract an `AuthenticatedObligationSchedule` from inline
/// `fa:obligation-maturity:v1|v2` entry extensions when present on the snapshot.
/// Debit-side receivable schedules are deliberately excluded: their maturity
/// neither creates a liability nor guarantees an expected cash inflow.
#[cfg(test)]
pub(crate) fn schedule_from_inline_extensions(
    procedure: &str,
    snapshot: &Snapshot,
    as_of: DateDay,
) -> Result<Option<AuthenticatedObligationSchedule>, LanternError> {
    let live = snapshot.live_postings_through(Some(as_of))?;
    inline_obligations(
        procedure,
        snapshot,
        &CashFlowPosition {
            as_of,
            entries: live,
        },
    )
}

pub(crate) fn inline_obligations(
    procedure: &str,
    snapshot: &Snapshot,
    position: &CashFlowPosition<'_>,
) -> Result<Option<AuthenticatedObligationSchedule>, LanternError> {
    let mut any_inline = false;
    let mut obligations = Vec::new();
    let mut live: Vec<_> = position.entries.iter().collect();
    live.sort_by_key(|e| e.vid);
    let scope = crate::projection::entity_scope(live.iter().flat_map(|e| &e.entry.proposal.legs))?;

    for e in live {
        for (tag, bytes) in &e.entry.proposal.extensions {
            if *tag != OBLIGATION_MATURITY_EXT_TAG {
                continue;
            }
            any_inline = true;
            fa_model::obligation::validate_terms(bytes, &e.entry.proposal.legs).map_err(
                |(field, why)| LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "obligation_schedule".into(),
                    message: format!("inline maturity on entry {:032x}: {field} {why}", e.vid.0),
                },
            )?;
            let decoded = InlineObligationTerms::decode_list(bytes)?;
            for item in decoded {
                let idx = usize::from(item.ordinal);
                let Some(leg) = e.entry.proposal.legs.get(idx) else {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "obligation_schedule".into(),
                        message: format!(
                            "inline maturity on entry {:032x} names missing leg ordinal {}",
                            e.vid.0, item.ordinal
                        ),
                    });
                };
                if leg.side != Side::Credit {
                    continue;
                }
                let entity = crate::projection::scoped_entity(&scope, leg)?;
                obligations.push(ScheduledObligation {
                    entry: e.vid,
                    ordinal: item.ordinal,
                    account: leg.account_ref,
                    unit: leg.amount.unit,
                    entity,
                    status: item.status,
                    installments: item.installments,
                    evidence_refs: e.entry.proposal.evidence.clone(),
                });
            }
        }
    }

    if !any_inline {
        return Ok(None);
    }

    Ok(Some(AuthenticatedObligationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: snapshot.coordinate.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of: position.as_of,
        unit_filter: None,
        entity_filter: None,
        obligations,
        commitments: Vec::new(),
        expected_inflows: Vec::new(),
    }))
}

/// Evaluate cash-flow solvency against an authenticated obligation/commitment
/// maturity schedule (`fa-5dpd`).
#[cfg(test)]
pub(crate) fn evaluate_cash_flow_solvency(
    procedure: &str,
    snapshot: &Snapshot,
    book: &BookContext,
    horizon_days: u32,
    schedule: &AuthenticatedObligationSchedule,
    work: &mut Meter<'_>,
) -> Result<CashFlowSolvencyReport, LanternError> {
    let position = CashFlowPosition::select(snapshot, 7)?;
    evaluate_cash_flow_position(
        procedure,
        snapshot,
        book,
        CashFlowHorizon {
            days: horizon_days,
            ordering: Some(SameDayOrder::ConservativeOutflowsFirst),
        },
        schedule,
        work,
        position,
    )
}

pub(crate) struct CashFlowHorizon {
    pub days: u32,
    /// Only the retained v5 and v6 algorithms omit the ordering law.
    pub ordering: Option<SameDayOrder>,
}

pub(crate) fn evaluate_cash_flow_position(
    procedure: &str,
    snapshot: &Snapshot,
    book: &BookContext,
    horizon: CashFlowHorizon,
    schedule: &AuthenticatedObligationSchedule,
    work: &mut Meter<'_>,
    position: CashFlowPosition<'_>,
) -> Result<CashFlowSolvencyReport, LanternError> {
    let horizon_days = horizon.days;
    if schedule.schema_version != SCHEDULE_SCHEMA_VERSION {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "schema_version".into(),
            message: format!(
                "unsupported obligation schedule schema_version {} (expected {})",
                schedule.schema_version, SCHEDULE_SCHEMA_VERSION
            ),
        });
    }
    let as_of = position.as_of;
    // The position is judged as it stood on `as_of`: supersession nets
    // within that window, so a reversal dated later leaves the obligation
    // that was open on the day, and a payment dated later neither relieves
    // an obligation nor spends cash that the fold counted.
    let mut all_live = position.entries;
    all_live.sort_by_key(|e| e.vid);
    if schedule.book_id != snapshot.coordinate.book_id {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "book_id".into(),
            message: "obligation schedule book_id does not match snapshot book_id".into(),
        });
    }
    if schedule.known_at != snapshot.coordinate.known_at {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "known_at".into(),
            message: format!(
                "obligation schedule known_at {} does not match snapshot known_at {}",
                schedule.known_at.0, snapshot.coordinate.known_at.0
            ),
        });
    }
    if schedule.as_of != as_of {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "as_of".into(),
            message: format!(
                "obligation schedule as_of {} does not match snapshot effective date {}",
                schedule.as_of, as_of
            ),
        });
    }

    let horizon_end = checked_horizon_end(procedure, as_of, horizon_days)?;
    let cash_accounts = snapshot.role_population(procedure)?;
    let scope =
        crate::projection::entity_scope(all_live.iter().flat_map(|e| &e.entry.proposal.legs))?;

    // 1. Fold liquid cash at `as_of` and collect booked liability credit legs
    // at `as_of`, plus live settlement applications (`leg.settles`) from
    // non-PENDING entries effective through `as_of`: an obligation is judged
    // open as of the day, as the cash beside it is counted.
    let mut cash_by_scope: BTreeMap<(u32, Option<VId>), i128> = BTreeMap::new();
    let mut scope_accounts: BTreeMap<(u32, Option<VId>), BTreeSet<VId>> = BTreeMap::new();
    let mut scope_entries: BTreeMap<(u32, Option<VId>), BTreeSet<VId>> = BTreeMap::new();
    let mut liability_legs: BTreeMap<(VId, u16), OpenLiabilityLeg> = BTreeMap::new();
    let mut seen_settlement_edges: BTreeSet<(VId, usize, VId, u16)> = BTreeSet::new();
    let mut pending_settlements: Vec<(VId, u16, UnitId, i128)> = Vec::new();
    let mut population = 0u64;

    for e in &all_live {
        work.entry()?;
        // SnapshotEntry::posts() already excludes EntryClass::PENDING, but guard
        // explicitly so a pending reservation never relieves an obligation.
        if e.entry.proposal.class == EntryClass::PENDING {
            continue;
        }
        let eff = e.entry.proposal.effective_date;
        for (idx, leg) in e.entry.proposal.legs.iter().enumerate() {
            work.leg()?;
            let ordinal = u16::try_from(idx).map_err(|_| LanternError::Parameter {
                procedure: procedure.into(),
                name: "ordinal".into(),
                message: "leg index exceeds u16::MAX".into(),
            })?;
            let entity = crate::projection::scoped_entity(&scope, leg)?;
            if let Some(filter_u) = schedule.unit_filter
                && leg.amount.unit != filter_u
            {
                continue;
            }
            if let Some(filter_e) = schedule.entity_filter
                && entity != Some(filter_e)
            {
                continue;
            }
            let Some(acct) = snapshot.accounts.get(&leg.account_ref) else {
                continue;
            };
            let at = AccountType(acct.account_type);
            let signed = signed_leg(leg.side, leg.amount.mantissa)?;
            let key = (leg.amount.unit.0, entity);

            if eff <= as_of && cash_accounts.contains(&leg.account_ref) {
                population = population.saturating_add(1);
                let cell = cash_by_scope.entry(key).or_default();
                *cell = cell
                    .checked_add(signed)
                    .ok_or(LanternError::Overflow("cash_flow_test cash fold"))?;
                scope_accounts
                    .entry(key)
                    .or_default()
                    .insert(leg.account_ref);
                scope_entries.entry(key).or_default().insert(e.vid);
            } else if at == AccountType::LIABILITY {
                if eff <= as_of && leg.side == Side::Credit {
                    population = population.saturating_add(1);
                    let mag = amount_magnitude(leg.amount.mantissa, "liability credit")?;
                    if mag > 0 {
                        liability_legs.insert(
                            (e.vid, ordinal),
                            OpenLiabilityLeg {
                                account: leg.account_ref,
                                unit: leg.amount.unit,
                                entity,
                                original: mag,
                                settled: 0,
                                open: mag,
                            },
                        );
                        scope_accounts
                            .entry(key)
                            .or_default()
                            .insert(leg.account_ref);
                        scope_entries.entry(key).or_default().insert(e.vid);
                    }
                } else if eff <= as_of && leg.side == Side::Debit {
                    // Collect explicit settlement links (`leg.settles`) so each
                    // payment is applied once to its target obligation.
                    for s in &leg.settles {
                        let edge_key = (e.vid, idx, s.target.vid, s.ordinal);
                        if !seen_settlement_edges.insert(edge_key) {
                            return Err(LanternError::Parameter {
                                procedure: procedure.into(),
                                name: "settlements".into(),
                                message: format!(
                                    "duplicate settlement link in entry {:032x} targeting ({:032x}, {})",
                                    e.vid.0, s.target.vid.0, s.ordinal
                                ),
                            });
                        }
                        let take = amount_magnitude(s.amount.mantissa, "settlement amount")?;
                        pending_settlements.push((s.target.vid, s.ordinal, s.amount.unit, take));
                        scope_entries.entry(key).or_default().insert(e.vid);
                    }
                }
            }
        }
    }

    // Apply each live settlement exactly once against its target liability leg.
    for (target_vid, target_ord, settle_unit, take) in pending_settlements {
        work.compare(1)?;
        let Some(target) = liability_legs.get_mut(&(target_vid, target_ord)) else {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "settlements".into(),
                message: format!(
                    "settlement targets unknown or out-of-scope liability leg ({:032x}, {target_ord})",
                    target_vid.0
                ),
            });
        };
        if target.unit != settle_unit {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "settlements".into(),
                message: format!(
                    "settlement unit {} does not match liability leg ({:032x}, {target_ord}) unit {}",
                    settle_unit.0, target_vid.0, target.unit.0
                ),
            });
        }
        let new_settled = amount_sum(target.settled, take, "liability settled sum")?;
        if new_settled > target.original {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "settlements".into(),
                message: format!(
                    "settlements {new_settled} exceed original liability {} on ({:032x}, {target_ord})",
                    target.original, target_vid.0
                ),
            });
        }
        target.settled = new_settled;
        target.open = amount_difference(target.original, new_settled, "liability open amount")?;
    }

    // 2. Validate `schedule.obligations` completeness and uniqueness against
    // open liability legs at `as_of`.
    let mut scheduled_by_leg: BTreeMap<(VId, u16), &ScheduledObligation> = BTreeMap::new();
    for ob in &schedule.obligations {
        work.compare(1)?;
        if let Some(filter_u) = schedule.unit_filter
            && ob.unit != filter_u
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "obligations".into(),
                message: format!(
                    "scheduled obligation ({:032x}, {}) has unit {} outside unit_filter {}",
                    ob.entry.0, ob.ordinal, ob.unit.0, filter_u.0
                ),
            });
        }
        if let Some(filter_e) = schedule.entity_filter
            && ob.entity != Some(filter_e)
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "obligations".into(),
                message: format!(
                    "scheduled obligation ({:032x}, {}) entity {:?} is outside entity_filter {:?}",
                    ob.entry.0, ob.ordinal, ob.entity, filter_e
                ),
            });
        }
        if scheduled_by_leg
            .insert((ob.entry, ob.ordinal), ob)
            .is_some()
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "obligations".into(),
                message: format!(
                    "duplicate scheduled obligation for leg ({:032x}, {})",
                    ob.entry.0, ob.ordinal
                ),
            });
        }
    }

    // Every open liability leg (`open > 0`) must appear in `scheduled_by_leg`.
    for (&leg_key, open_leg) in &liability_legs {
        if open_leg.open > 0 && !scheduled_by_leg.contains_key(&leg_key) {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "obligations".into(),
                message: format!(
                    "incomplete obligation schedule: open liability leg ({:032x}, {}) with remaining amount {} is omitted",
                    leg_key.0.0, leg_key.1, open_leg.open
                ),
            });
        }
    }

    #[derive(Default)]
    struct ScopeAccum {
        maturing_obligations: i128,
        deferred_obligations: i128,
        disputed_obligations: i128,
        maturing_commitments: i128,
        expected_inflows: i128,
        selected_obligations: Vec<(VId, u16, DateDay, i128)>,
        envelope_commitments: Vec<ScheduledCashOutflow>,
        envelope_inflows: Vec<ScheduledCashInflow>,
        docs: BTreeSet<Oid>,
    }

    let mut accum_by_scope: BTreeMap<(u32, Option<VId>), ScopeAccum> = BTreeMap::new();
    // Retain the exact contractual remainder at every due date, including
    // dates beyond this horizon. A linked commitment can duplicate only the
    // payment that this schedule actually represents after settlement relief.
    let mut remaining_installments: BTreeMap<(VId, u16, DateDay), i128> = BTreeMap::new();

    for (&(entry_vid, ordinal), ob) in &scheduled_by_leg {
        work.compare(1)?;
        let Some(open_leg) = liability_legs.get(&(entry_vid, ordinal)) else {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "obligations".into(),
                message: format!(
                    "scheduled obligation ({:032x}, {ordinal}) does not match any liability leg at as_of",
                    entry_vid.0
                ),
            });
        };
        if ob.account != open_leg.account
            || ob.unit != open_leg.unit
            || ob.entity != open_leg.entity
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "obligations".into(),
                message: format!(
                    "scheduled obligation ({:032x}, {ordinal}) metadata (account/unit/entity) mismatches booked leg",
                    entry_vid.0
                ),
            });
        }
        let doc_oids = validate_evidence_refs(
            procedure,
            snapshot,
            "scheduled obligation",
            &ob.evidence_refs,
        )?;
        let key = (ob.unit.0, ob.entity);
        let acc = accum_by_scope.entry(key).or_default();
        acc.docs.extend(doc_oids);

        if open_leg.open == 0 {
            continue;
        }

        match ob.status {
            ObligationStatus::MissingMaturity => {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "obligations".into(),
                    message: format!(
                        "obligation ({:032x}, {ordinal}) has MissingMaturity; cash-flow solvency refuses to assume missing maturity is immediately due",
                        entry_vid.0
                    ),
                });
            }
            ObligationStatus::Disputed { .. } => {
                acc.disputed_obligations = amount_sum(
                    acc.disputed_obligations,
                    open_leg.open,
                    "disputed obligations sum",
                )?;
            }
            ObligationStatus::Contractual => {
                if ob.installments.is_empty() {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "installments".into(),
                        message: format!(
                            "contractual obligation ({:032x}, {ordinal}) has empty installments",
                            entry_vid.0
                        ),
                    });
                }
                // Explicit schedules may split a single due date over several
                // rows. The payment identity is (entry, leg, date), so group
                // before chronological relief and emit one outflow per OID.
                let mut by_date = BTreeMap::new();
                let mut inst_total = 0i128;
                for inst in &ob.installments {
                    if inst.amount <= 0 {
                        return Err(LanternError::Parameter {
                            procedure: procedure.into(),
                            name: "installments".into(),
                            message: "installment amount must be > 0".into(),
                        });
                    }
                    inst_total = amount_sum(inst_total, inst.amount, "installment sum")?;
                    let total = by_date.entry(inst.due_date).or_default();
                    *total = amount_sum(*total, inst.amount, "installments by due date")?;
                }

                // Installments may state either the original schedule (`inst_total == open_leg.original`,
                // from which `open_leg.settled` is relieved once in chronological order) or the exact
                // remaining schedule at `as_of` (`inst_total == open_leg.open`). Any other sum is refused.
                let mut to_relieve = if inst_total == open_leg.open {
                    0i128
                } else if inst_total == open_leg.original {
                    open_leg.settled
                } else {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "installments".into(),
                        message: format!(
                            "obligation ({:032x}, {ordinal}) installments sum to {inst_total}, matching neither open {} nor original {}",
                            entry_vid.0, open_leg.open, open_leg.original
                        ),
                    });
                };

                for (due_date, amount) in by_date {
                    let relieved = to_relieve.min(amount);
                    to_relieve = amount_difference(to_relieve, relieved, "installment relief")?;
                    let remaining = amount_difference(amount, relieved, "installment remaining")?;
                    if remaining == 0 {
                        continue;
                    }
                    remaining_installments.insert((entry_vid, ordinal, due_date), remaining);
                    if due_date <= horizon_end {
                        acc.maturing_obligations = amount_sum(
                            acc.maturing_obligations,
                            remaining,
                            "maturing obligations sum",
                        )?;
                        acc.selected_obligations
                            .push((entry_vid, ordinal, due_date, remaining));
                    } else {
                        acc.deferred_obligations = amount_sum(
                            acc.deferred_obligations,
                            remaining,
                            "deferred obligations sum",
                        )?;
                    }
                }
            }
        }
    }

    // 3. Process declared commitments. A linked commitment is a duplicate only
    // after it matches one exact remaining contractual payment, not merely a
    // liability leg that happens to appear in the schedule.
    let mut seen_commitments: BTreeSet<&str> = BTreeSet::new();
    let mut seen_settled_installments: BTreeSet<(VId, u16, DateDay)> = BTreeSet::new();
    for c in &schedule.commitments {
        work.compare(1)?;
        if c.commitment_id.trim().is_empty() || !seen_commitments.insert(c.commitment_id.as_str()) {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "commitments".into(),
                message: format!("empty or duplicate commitment_id `{}`", c.commitment_id),
            });
        }
        if c.amount.mantissa <= 0 {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "commitments".into(),
                message: format!("commitment `{}` amount must be > 0", c.commitment_id),
            });
        }
        if let Some(filter_u) = schedule.unit_filter
            && c.amount.unit != filter_u
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "commitments".into(),
                message: format!(
                    "commitment `{}` unit {} is outside unit_filter {}",
                    c.commitment_id, c.amount.unit.0, filter_u.0
                ),
            });
        }
        if let Some(filter_e) = schedule.entity_filter
            && c.entity != Some(filter_e)
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "commitments".into(),
                message: format!(
                    "commitment `{}` entity {:?} is outside entity_filter {:?}",
                    c.commitment_id, c.entity, filter_e
                ),
            });
        }
        let doc_oids =
            validate_evidence_refs(procedure, snapshot, "declared commitment", &c.evidence_refs)?;
        let key = (c.amount.unit.0, c.entity);
        let acc = accum_by_scope.entry(key).or_default();
        acc.docs.extend(doc_oids);

        if let Some(target_leg) = c.settles_entry {
            let Some(obligation) = scheduled_by_leg.get(&target_leg) else {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "commitments".into(),
                    message: format!(
                        "commitment `{}` targets unknown or unscheduled liability leg ({:032x}, {})",
                        c.commitment_id, target_leg.0.0, target_leg.1
                    ),
                });
            };
            if c.amount.unit != obligation.unit || c.entity != obligation.entity {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "commitments".into(),
                    message: format!(
                        "commitment `{}` unit/entity do not match scheduled liability leg ({:032x}, {})",
                        c.commitment_id, target_leg.0.0, target_leg.1
                    ),
                });
            }
            if obligation.status != ObligationStatus::Contractual {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "commitments".into(),
                    message: format!(
                        "commitment `{}` targets a non-contractual liability leg ({:032x}, {})",
                        c.commitment_id, target_leg.0.0, target_leg.1
                    ),
                });
            }
            let installment = (target_leg.0, target_leg.1, c.due_date);
            let Some(&remaining) = remaining_installments.get(&installment) else {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "commitments".into(),
                    message: format!(
                        "commitment `{}` has no remaining contractual installment on {} for liability leg ({:032x}, {})",
                        c.commitment_id, c.due_date, target_leg.0.0, target_leg.1
                    ),
                });
            };
            if c.amount.mantissa != remaining {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "commitments".into(),
                    message: format!(
                        "commitment `{}` amount {} does not equal remaining contractual amount {remaining} due on {} for liability leg ({:032x}, {})",
                        c.commitment_id,
                        c.amount.mantissa,
                        c.due_date,
                        target_leg.0.0,
                        target_leg.1
                    ),
                });
            }
            if !seen_settled_installments.insert(installment) {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "commitments".into(),
                    message: format!(
                        "multiple commitments target the same installment on {} for liability leg ({:032x}, {})",
                        c.due_date, target_leg.0.0, target_leg.1
                    ),
                });
            }
            // This exact payment is already included among the liability's
            // maturing or deferred installments; do not count it again.
            continue;
        }
        if c.due_date <= horizon_end {
            acc.maturing_commitments = amount_sum(
                acc.maturing_commitments,
                c.amount.mantissa,
                "maturing commitments sum",
            )?;
            acc.envelope_commitments.push(ScheduledCashOutflow {
                obligation_oid: synthetic_tag_oid(
                    b"fa:solvency-commitment-oid:v1",
                    &c.commitment_id,
                ),
                due_date: c.due_date,
                amount_mantissa: c.amount.mantissa,
            });
        }
    }

    // 4. Process expected inflows (tracked separately from `liquid_cash`).
    let mut seen_inflows: BTreeSet<&str> = BTreeSet::new();
    for inf in &schedule.expected_inflows {
        work.compare(1)?;
        if inf.inflow_id.trim().is_empty() || !seen_inflows.insert(inf.inflow_id.as_str()) {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "expected_inflows".into(),
                message: format!("empty or duplicate inflow_id `{}`", inf.inflow_id),
            });
        }
        if inf.amount.mantissa <= 0 {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "expected_inflows".into(),
                message: format!("expected inflow `{}` amount must be > 0", inf.inflow_id),
            });
        }
        if let Some(filter_u) = schedule.unit_filter
            && inf.amount.unit != filter_u
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "expected_inflows".into(),
                message: format!(
                    "expected inflow `{}` unit {} is outside unit_filter {}",
                    inf.inflow_id, inf.amount.unit.0, filter_u.0
                ),
            });
        }
        if let Some(filter_e) = schedule.entity_filter
            && inf.entity != Some(filter_e)
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "expected_inflows".into(),
                message: format!(
                    "expected inflow `{}` entity {:?} is outside entity_filter {:?}",
                    inf.inflow_id, inf.entity, filter_e
                ),
            });
        }
        let doc_oids =
            validate_evidence_refs(procedure, snapshot, "expected inflow", &inf.evidence_refs)?;
        let key = (inf.amount.unit.0, inf.entity);
        let acc = accum_by_scope.entry(key).or_default();
        acc.docs.extend(doc_oids);
        if inf.due_date >= as_of && inf.due_date <= horizon_end {
            acc.expected_inflows = amount_sum(
                acc.expected_inflows,
                inf.amount.mantissa,
                "expected inflows sum",
            )?;
            acc.envelope_inflows.push(ScheduledCashInflow {
                inflow_oid: synthetic_tag_oid(b"fa:solvency-inflow-oid:v1", &inf.inflow_id),
                due_date: inf.due_date,
                amount_mantissa: inf.amount.mantissa,
            });
        }
    }

    let schedule_digest = schedule.schedule_digest()?;
    let mut all_scopes: BTreeSet<(u32, Option<VId>)> = BTreeSet::new();
    all_scopes.extend(cash_by_scope.keys().copied());
    all_scopes.extend(accum_by_scope.keys().copied());

    let mut units = BTreeMap::new();
    let mut findings = Vec::new();

    for key @ (unit_id, entity) in all_scopes {
        work.compare(1)?;
        let raw_cash = cash_by_scope.get(&key).copied().unwrap_or(0);
        let liquid_cash = raw_cash.max(0);
        let acc = accum_by_scope.remove(&key).unwrap_or_default();
        let total_due = amount_sum(
            acc.maturing_obligations,
            acc.maturing_commitments,
            "total maturing obligations and commitments",
        )?;
        let total_liquidity = amount_sum(
            liquid_cash,
            acc.expected_inflows,
            "total liquidity and inflows",
        )?;
        let (shortfall, surplus) = if total_due > total_liquidity {
            (
                amount_difference(total_due, total_liquidity, "cash_flow shortfall")?,
                0,
            )
        } else {
            (
                0,
                amount_difference(total_liquidity, total_due, "cash_flow surplus")?,
            )
        };

        let closure_documents: Vec<Oid> = acc.docs.into_iter().collect();
        let totals_digest = {
            let mut w = Writer::new();
            w.fixed(&schedule_digest)
                .fixed(&snapshot.inputs_digest)
                .u32(unit_id)
                .opt(entity.as_ref(), |w, e| {
                    w.u128(e.0);
                })
                .i32(as_of.0)
                .u32(horizon_days)
                .i32(horizon_end.0)
                .i128(liquid_cash)
                .i128(acc.expected_inflows)
                .i128(acc.maturing_obligations)
                .i128(acc.maturing_commitments)
                .i128(acc.deferred_obligations)
                .i128(acc.disputed_obligations)
                .i128(shortfall)
                .i128(surplus);
            let bytes = w.finish()?;
            let mut h = Hasher::new();
            h.update(SOLVENCY_CLOSURE_DOMAIN);
            h.update(&bytes);
            h.finalize().0
        };

        // Funding must be available when the obligation clears. A later
        // receipt may cover the closing balance without curing an earlier gap.
        let mut envelope_outflows: Vec<ScheduledCashOutflow> = acc
            .selected_obligations
            .iter()
            .map(|&(entry, ord, due, amt)| ScheduledCashOutflow {
                obligation_oid: synthetic_obligation_oid(entry, ord, due),
                due_date: due,
                amount_mantissa: amt,
            })
            .collect();
        envelope_outflows.extend(acc.envelope_commitments);
        let liquidity_envelope = evaluate_liquidity_envelope(
            procedure,
            as_of,
            horizon_end,
            horizon
                .ordering
                .unwrap_or(SameDayOrder::ConservativeOutflowsFirst),
            liquid_cash,
            &envelope_outflows,
            &acc.envelope_inflows,
            &[],
            &[],
        )?;
        // v5 and v6 identified the input closure and the horizon-end totals.
        // In v7 the order and the path also determine whether a finding exists.
        let certificate_digest = if horizon.ordering.is_some() {
            let mut h = Hasher::new();
            h.update(b"fa:solvency-cash-flow-closure:v2");
            h.update(&totals_digest);
            h.update(&liquidity_envelope.certificate_digest);
            h.finalize().0
        } else {
            totals_digest
        };
        let peak = liquidity_envelope.peak_deficit_mantissa;
        if peak > 0 {
            let cites = cash_flow_citations(
                procedure,
                scope_accounts.remove(&key).unwrap_or_default(),
                scope_entries.remove(&key).unwrap_or_default(),
                &closure_documents,
            )?;
            let scale = crate::unit_scale(book, unit_id)?;
            findings.push(finding(
                procedure,
                Severity::High,
                Statistic {
                    name: "cash_flow_shortfall".into(),
                    value: peak,
                    scale,
                    population: population.max(1),
                },
                cites,
                if peak != shortfall {
                    let first = liquidity_envelope.first_breach_date.ok_or(
                        LanternError::Overflow("positive liquidity gap without a breach date")
                    )?;
                    format!(
                        "unit {unit_id} first funding gap on {first}, peak shortfall={peak}, horizon-end shortfall={shortfall}, horizon-end surplus={surplus} (maturity_basis=authenticated_schedule)"
                    )
                } else { format!(
                    "unit {unit_id} cash-flow insolvent over {horizon_days}-day horizon ({as_of}..={horizon_end}): liquid_cash={liquid_cash}, expected_inflows={}, maturing_obligations={}, maturing_commitments={}, deferred_obligations={}, disputed_obligations={}, shortfall={shortfall} (maturity_basis=authenticated_schedule)",
                    acc.expected_inflows,
                    acc.maturing_obligations,
                    acc.maturing_commitments,
                    acc.deferred_obligations,
                    acc.disputed_obligations,
                ) },
            ));
        }

        // Only the leading selected obligations have journal coordinates.
        // The evaluator sorts its own copy, leaving these pairs intact.
        let triggering_installment = liquidity_envelope
            .triggering_obligation_oid
            .and_then(|oid| {
                envelope_outflows
                    .iter()
                    .zip(&acc.selected_obligations)
                    .find_map(|(outflow, installment)| {
                        (outflow.obligation_oid == oid).then_some(*installment)
                    })
            });
        units.insert(
            key,
            UnitCashFlowSolvency {
                unit_id,
                entity,
                as_of,
                horizon_days,
                horizon_end,
                liquid_cash,
                expected_inflows: acc.expected_inflows,
                maturing_obligations: acc.maturing_obligations,
                maturing_commitments: acc.maturing_commitments,
                deferred_obligations: acc.deferred_obligations,
                disputed_obligations: acc.disputed_obligations,
                shortfall,
                surplus,
                selected_obligations: acc.selected_obligations,
                triggering_installment,
                liquidity_envelope,
                closure_documents,
                certificate_digest,
            },
        );
    }

    Ok(CashFlowSolvencyReport {
        as_of,
        horizon_days,
        horizon_end,
        schedule_digest,
        units,
        findings,
    })
}

/// Unscheduled fallback used only when no authenticated maturity schedule or
/// inline `fa:obligation-maturity:v1|v2` terms are supplied. Explicitly labels the
/// finding `maturity_basis=unscheduled_book_liability_screen` so missing
/// maturity is never presented as a contractual maturity-schedule conclusion.
pub(crate) fn run_unscheduled_book_screen(
    procedure: &str,
    version: u16,
    snapshot: &Snapshot,
    book: &BookContext,
    horizon_days: u32,
    work: &mut Meter<'_>,
    position: CashFlowPosition<'_>,
) -> Result<Vec<Finding>, LanternError> {
    let cash = snapshot.role_population(procedure)?;
    let ref_date = position.as_of;
    checked_horizon_end(procedure, ref_date, horizon_days)?;
    // A balance screen has no contractual maturities from which to project a
    // future position. Judge cash and liabilities at the same effective cutoff:
    // a later payment cannot relieve debt while leaving its spent cash here,
    // and a later reversal or new borrowing cannot change the earlier position.
    let mut visit = position.entries;
    visit.sort_by_key(|e| e.vid);

    // Version 5 deliberately judged the whole book per unit. Preserve that
    // retained interpretation; versions 6 and 7 use the scheduled evaluator's exact
    // entity normalization, so another entity cannot supply this one's cash.
    let entity_scope = if version >= 6 {
        Some(crate::projection::entity_scope(
            visit.iter().flat_map(|entry| &entry.entry.proposal.legs),
        )?)
    } else {
        None
    };
    #[derive(Default)]
    struct Cell {
        cash: BTreeMap<VId, i128>,
        liabilities: BTreeMap<VId, i128>,
        accounts: BTreeSet<VId>,
        entries: BTreeSet<VId>,
        population: u64,
    }
    let mut cells = BTreeMap::<(u32, Option<VId>), Cell>::new();
    let mut population = 0u64;

    // A cash account holds the Asset role only, so no leg is both.
    for e in &visit {
        work.entry()?;
        for leg in &e.entry.proposal.legs {
            work.leg()?;
            let entity = match &entity_scope {
                Some(scope) => crate::projection::scoped_entity(scope, leg)?,
                None => None,
            };
            let Some(acct) = snapshot.accounts.get(&leg.account_ref) else {
                continue;
            };
            let is_cash = cash.contains(&leg.account_ref);
            if !is_cash && AccountType(acct.account_type) != AccountType::LIABILITY {
                continue;
            }
            let cell = cells.entry((leg.amount.unit.0, entity)).or_default();
            let signed = signed_leg(leg.side, leg.amount.mantissa)?;
            if is_cash {
                let c = cell.cash.entry(leg.account_ref).or_default();
                *c = c
                    .checked_add(signed)
                    .ok_or(LanternError::Overflow("cash_flow_test cash fold"))?;
            } else {
                let l = cell.liabilities.entry(leg.account_ref).or_default();
                *l = l
                    .checked_add(signed)
                    .ok_or(LanternError::Overflow("cash_flow_test liability fold"))?;
            }
            population = population.saturating_add(1);
            cell.population = cell.population.saturating_add(1);
            cell.accounts.insert(leg.account_ref);
            cell.entries.insert(e.vid);
        }
    }

    let mut out = Vec::new();
    for ((unit_id, entity), cell) in cells {
        work.compare(1)?;
        let mut liquid_cash = 0i128;
        for net in cell.cash.values() {
            liquid_cash = liquid_cash
                .checked_add(*net)
                .ok_or(LanternError::Overflow("cash_flow_test liquid_cash sum"))?;
        }
        // Net every cash account within this unit and entity before flooring
        // available cash at zero. Dropping overdrafts first overstates cash.
        // This remains an unscheduled screen: it invents no maturity.
        let liquid_cash = liquid_cash.max(0);
        let mut book_liabilities = 0i128;
        for &net in cell.liabilities.values() {
            if net < 0 {
                book_liabilities = book_liabilities
                    .checked_add(amount_negated(net, "cash_flow_test obligation")?)
                    .ok_or(LanternError::Overflow("cash_flow_test obligations sum"))?;
            }
        }
        if book_liabilities > liquid_cash {
            let shortfall = book_liabilities
                .checked_sub(liquid_cash)
                .ok_or(LanternError::Overflow("cash_flow_test shortfall"))?;
            let cites = cash_flow_citations(procedure, cell.accounts, cell.entries, &[])?;
            let scale = crate::unit_scale(book, unit_id)?;
            let subject = if entity_scope.is_some() {
                format!(
                    "unit {unit_id} legal_entity={}",
                    entity.map_or_else(|| "unassigned".into(), |value| format!("{:032x}", value.0)),
                )
            } else {
                format!("unit {unit_id}")
            };
            out.push(finding(
                procedure,
                Severity::High,
                Statistic {
                    name: "cash_flow_shortfall".into(),
                    value: shortfall,
                    scale,
                    population: if entity_scope.is_some() {
                        cell.population.max(1)
                    } else {
                        population.max(1)
                    },
                },
                cites,
                format!(
                    "{subject} as-of liquidity screen at {ref_date}: liquid_cash={liquid_cash}, book_liabilities={book_liabilities}, shortfall={shortfall} (maturity_basis=unscheduled_book_liability_screen; no authenticated maturity schedule declared; no contractual maturity conclusion for the {horizon_days}-day horizon)"
                ),
            ));
        }
    }
    Ok(out)
}
