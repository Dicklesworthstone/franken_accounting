//! Balance-sheet solvency valuation schedule and evaluator (plan §11.6,
//! `FA-EVID-L52`, bead `fa-8j3g`).

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::genesis::{BookContext, UnitPolicy};
use fa_model::valuation::{
    InlineValuationTerms, ValuationApplicabilityLaw, ValuationBasisLaw, ValuationSubject,
};
use fa_model::{AccountType, EncodeError, EvidenceRef, Id128, Oid, Writer};
use fa_money::UnitId;
use fa_time::DateDay;
use fgdb_crypto::Hasher;
use fgdb_types::{CommitSeq, VId};

use crate::amount::{amount_difference, amount_negated, amount_scaled_bps, amount_sum, signed_leg};
use crate::jet::finding;
use crate::{Cite, Finding, LanternError, MAX_CITES, Meter, Severity, Snapshot, Statistic};

use super::{
    BALANCE_SHEET_CLOSURE_DOMAIN, SCHEDULE_SCHEMA_VERSION, VALUATION_ADJUSTMENT_EXT_TAG,
    VALUATION_SCHEDULE_DOMAIN, validate_evidence_refs,
};

/// The day a solvency procedure judges: the coordinate's effective date, or
/// else the latest effective date among the live postings.
fn as_of_day(snapshot: &Snapshot) -> Result<DateDay, LanternError> {
    if let Some(day) = snapshot.coordinate.effective_through {
        return Ok(day);
    }
    Ok(snapshot
        .live_postings()?
        .iter()
        .map(|e| e.entry.proposal.effective_date)
        .max()
        .unwrap_or(DateDay(0)))
}

// ---------------------------------------------------------------------------
// Balance-sheet solvency valuation inputs (plan §11.6, FA-EVID-L52, fa-8j3g)
// ---------------------------------------------------------------------------

/// One typed, attributable, dated valuation input in an [`AuthenticatedValuationSchedule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredValuationInput {
    pub valuation_id: String,
    pub subject: ValuationSubject,
    pub entity: Option<VId>,
    pub unit: UnitId,
    pub basis_law: ValuationBasisLaw,
    pub applicability: ValuationApplicabilityLaw,
    pub signed_amount: i128,
    pub recorded_at: CommitSeq,
    pub authority: VId,
    pub supersedes: Option<String>,
    pub evidence_refs: Vec<EvidenceRef>,
}

/// Versioned, authenticated valuation adjustment schedule bound to a snapshot
/// coordinate (`book_id`, `known_at`, `as_of`) and caller scope (`fa-8j3g`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedValuationSchedule {
    pub schema_version: u16,
    pub book_id: Id128,
    pub known_at: CommitSeq,
    pub as_of: DateDay,
    pub caller_principal: VId,
    pub unit_filter: Option<UnitId>,
    pub entity_filter: Option<VId>,
    pub valuations: Vec<DeclaredValuationInput>,
}

impl AuthenticatedValuationSchedule {
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.u16(self.schema_version)
            .fixed(&self.book_id.0)
            .u64(self.known_at.0)
            .i32(self.as_of.0)
            .u128(self.caller_principal.0)
            .opt(self.unit_filter.as_ref(), |w, u| {
                w.u32(u.0);
            })
            .opt(self.entity_filter.as_ref(), |w, e| {
                w.u128(e.0);
            })
            .list(&self.valuations, |w, v| {
                w.str(&v.valuation_id).u8(v.subject.tag());
                match v.subject {
                    ValuationSubject::Account(acct) => {
                        w.u128(acct.0);
                    }
                    ValuationSubject::Instrument {
                        instrument,
                        carrying_account,
                    } => {
                        w.u128(instrument.0).u128(carrying_account.0);
                    }
                }
                w.opt(v.entity.as_ref(), |w, e| {
                    w.u128(e.0);
                })
                .u32(v.unit.0)
                .u8(v.basis_law.tag())
                .u8(v.applicability.tag());
                match v.applicability {
                    ValuationApplicabilityLaw::ExactAsOf { effective_date } => {
                        w.i32(effective_date.0);
                    }
                    ValuationApplicabilityLaw::EffectiveWindow {
                        effective_from,
                        effective_through,
                    } => {
                        w.i32(effective_from.0).i32(effective_through.0);
                    }
                }
                w.i128(v.signed_amount)
                    .u64(v.recorded_at.0)
                    .u128(v.authority.0)
                    .opt(v.supersedes.as_ref(), |w, s| {
                        w.str(s);
                    })
                    .list(&v.evidence_refs, |w, ev| {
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
        h.update(VALUATION_SCHEDULE_DOMAIN);
        h.update(&bytes);
        Ok(h.finalize().0)
    }
}

/// Exact audit record of an applied valuation input retained in the solvency report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedValuationRecord {
    pub valuation_id: String,
    pub subject: ValuationSubject,
    pub carrying_account: VId,
    pub unit_id: u32,
    pub entity: Option<VId>,
    pub basis_law: ValuationBasisLaw,
    pub applicability: ValuationApplicabilityLaw,
    pub book_signed_basis: i128,
    pub valued_signed_basis: i128,
    pub effective_delta: i128,
    pub recorded_at: CommitSeq,
    pub authority: VId,
    pub superseded_ids: Vec<String>,
    pub evidence_documents: Vec<Oid>,
}

/// Per-(unit, optional entity) balance-sheet solvency evaluation result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitBalanceSheetSolvency {
    pub unit_id: u32,
    pub entity: Option<VId>,
    pub as_of: DateDay,
    pub haircut_bps: i64,
    pub book_asset_basis: i128,
    pub valued_asset_basis: i128,
    pub adjusted_assets: i128,
    pub book_liabilities: i128,
    pub valued_liabilities: i128,
    pub deficit: i128,
    pub surplus: i128,
    pub applied_valuations: Vec<AppliedValuationRecord>,
    pub closure_documents: Vec<Oid>,
    pub certificate_digest: [u8; 32],
}

impl UnitBalanceSheetSolvency {
    #[must_use]
    pub fn log_line(&self) -> String {
        let mut hex = String::with_capacity(64);
        for b in &self.certificate_digest {
            use core::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let ids: Vec<&str> = self
            .applied_valuations
            .iter()
            .map(|v| v.valuation_id.as_str())
            .collect();
        format!(
            "solvency_balance_sheet unit={} entity={:?} as_of={} haircut_bps={} book_asset_basis={} valued_asset_basis={} adjusted_assets={} book_liabilities={} valued_liabilities={} deficit={} surplus={} valuations={:?} certificate_digest={hex}",
            self.unit_id,
            self.entity.map(|v| v.0),
            self.as_of,
            self.haircut_bps,
            self.book_asset_basis,
            self.valued_asset_basis,
            self.adjusted_assets,
            self.book_liabilities,
            self.valued_liabilities,
            self.deficit,
            self.surplus,
            ids,
        )
    }
}

/// Complete result of evaluating balance-sheet solvency over a snapshot and
/// authenticated valuation schedule (`fa-8j3g`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalanceSheetSolvencyReport {
    pub as_of: DateDay,
    pub haircut_bps: i64,
    pub schedule_digest: [u8; 32],
    pub units: BTreeMap<(u32, Option<VId>), UnitBalanceSheetSolvency>,
    pub findings: Vec<Finding>,
}

/// Extract an `AuthenticatedValuationSchedule` from inline
/// `fa:solvency-valuation:v1` entry extensions when present on the snapshot.
pub fn valuation_schedule_from_inline_extensions(
    procedure: &str,
    snapshot: &Snapshot,
) -> Result<Option<AuthenticatedValuationSchedule>, LanternError> {
    let mut any_inline = false;
    let mut valuations = Vec::new();
    let as_of = as_of_day(snapshot)?;
    // Only valuations posted on or before `as_of`, netted within that window:
    // one dated later did not exist on the day the balance sheet is judged.
    let mut all_live = snapshot.live_postings_through(snapshot.coordinate.effective_through)?;
    all_live.sort_by_key(|e| (e.recorded_at, e.vid));
    let mut caller_principal = VId(1);

    for e in &all_live {
        for (tag, bytes) in &e.entry.proposal.extensions {
            if *tag != VALUATION_ADJUSTMENT_EXT_TAG {
                continue;
            }
            any_inline = true;
            caller_principal = e.entry.proposal.principal_ref;
            let decoded = InlineValuationTerms::decode_list(bytes)?;
            let evidence_refs = e.entry.proposal.evidence.clone();
            for item in decoded {
                if item.valuation_id.trim().is_empty() {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "valuation_id".into(),
                        message: "inline valuation_id must be non-empty".into(),
                    });
                }
                valuations.push(DeclaredValuationInput {
                    valuation_id: item.valuation_id,
                    subject: item.subject,
                    entity: item.entity,
                    unit: item.unit,
                    basis_law: item.basis_law,
                    applicability: item.applicability,
                    signed_amount: item.signed_amount,
                    recorded_at: e.recorded_at,
                    authority: e.entry.proposal.principal_ref,
                    supersedes: item.supersedes,
                    evidence_refs: evidence_refs.clone(),
                });
            }
        }
    }

    if !any_inline {
        return Ok(None);
    }

    Ok(Some(AuthenticatedValuationSchedule {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        book_id: snapshot.coordinate.book_id,
        known_at: snapshot.coordinate.known_at,
        as_of,
        caller_principal,
        unit_filter: None,
        entity_filter: None,
        valuations,
    }))
}

/// Evaluate balance-sheet solvency over signed book bases and explicit dated,
/// authenticated valuation adjustments (`fa-8j3g`).
///
/// Ordinary `RegisterEquals` attestations in `snapshot.attestations` are
/// reconciliation records and are never consulted or substituted for balances.
pub fn evaluate_balance_sheet_solvency(
    procedure: &str,
    snapshot: &Snapshot,
    book: &BookContext,
    haircut_bps: i128,
    schedule: &AuthenticatedValuationSchedule,
    work: &mut Meter<'_>,
) -> Result<BalanceSheetSolvencyReport, LanternError> {
    if !(0..=10_000).contains(&haircut_bps) {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "fair_value_haircut_bps".into(),
            message: "must be in 0..=10000".into(),
        });
    }
    let haircut_bps_i64 = i64::try_from(haircut_bps).map_err(|_| LanternError::Parameter {
        procedure: procedure.into(),
        name: "fair_value_haircut_bps".into(),
        message: "must fit in i64".into(),
    })?;
    if schedule.schema_version != SCHEDULE_SCHEMA_VERSION {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "schema_version".into(),
            message: format!(
                "unsupported valuation schedule schema_version {} (expected {})",
                schedule.schema_version, SCHEDULE_SCHEMA_VERSION
            ),
        });
    }
    if schedule.caller_principal == VId(0) {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "caller_principal".into(),
            message: "caller scope must be authenticated before reading protected solvency inputs"
                .into(),
        });
    }
    if schedule.book_id != snapshot.coordinate.book_id {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "book_id".into(),
            message: "valuation schedule book_id does not match snapshot book_id".into(),
        });
    }
    if schedule.known_at != snapshot.coordinate.known_at {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "known_at".into(),
            message: format!(
                "valuation schedule known_at {} does not match snapshot known_at {}",
                schedule.known_at.0, snapshot.coordinate.known_at.0
            ),
        });
    }

    let as_of = as_of_day(snapshot)?;
    if schedule.as_of != as_of {
        return Err(LanternError::Parameter {
            procedure: procedure.into(),
            name: "as_of".into(),
            message: format!(
                "valuation schedule as_of {} does not match snapshot effective date {}",
                schedule.as_of, as_of
            ),
        });
    }

    // 1. Authenticate and validate all declared valuation inputs before folding
    // protected account state.
    let mut by_id: BTreeMap<&str, (usize, VId, Vec<Oid>)> = BTreeMap::new();
    for (idx, v) in schedule.valuations.iter().enumerate() {
        work.compare(1)?;
        if v.valuation_id.trim().is_empty() {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "valuation_id".into(),
                message: "valuation_id must be non-empty".into(),
            });
        }
        if v.authority == VId(0) {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "authority".into(),
                message: format!(
                    "valuation `{}` is missing authorizing principal",
                    v.valuation_id
                ),
            });
        }
        if v.recorded_at > snapshot.coordinate.known_at {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "recorded_at".into(),
                message: format!(
                    "late-recorded valuation input `{}` recorded_at {} exceeds snapshot known_at {}",
                    v.valuation_id, v.recorded_at.0, snapshot.coordinate.known_at.0
                ),
            });
        }
        if let Some(filter_u) = schedule.unit_filter
            && v.unit != filter_u
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "unit".into(),
                message: format!(
                    "valuation `{}` unit {} is outside unit_filter {}",
                    v.valuation_id, v.unit.0, filter_u.0
                ),
            });
        }
        if let Some(filter_e) = schedule.entity_filter
            && v.entity != Some(filter_e)
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "entity".into(),
                message: format!(
                    "valuation `{}` entity {:?} is outside caller entity_filter {:?}",
                    v.valuation_id, v.entity, filter_e
                ),
            });
        }

        let carrying_account = match v.subject {
            ValuationSubject::Account(acct_vid) => acct_vid,
            ValuationSubject::Instrument {
                instrument,
                carrying_account,
            } => {
                let Some(inst) = snapshot.rea.instruments.get(&instrument) else {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "subject".into(),
                        message: format!(
                            "wrong-subject valuation `{}`: unknown instrument {:032x}",
                            v.valuation_id, instrument.0
                        ),
                    });
                };
                if inst.mirrors_account != carrying_account {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "subject".into(),
                        message: format!(
                            "wrong-subject valuation `{}`: instrument `{}` mirrors account {:032x}, not {:032x}",
                            v.valuation_id, inst.code, inst.mirrors_account.0, carrying_account.0
                        ),
                    });
                }
                if inst.unit != v.unit {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "unit".into(),
                        message: format!(
                            "wrong-unit valuation `{}`: unit {} mismatches instrument `{}` unit {}",
                            v.valuation_id, v.unit.0, inst.code, inst.unit.0
                        ),
                    });
                }
                carrying_account
            }
        };

        let Some(acct) = snapshot.accounts.get(&carrying_account) else {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "subject".into(),
                message: format!(
                    "wrong-subject valuation `{}`: account {:032x} does not exist in snapshot",
                    v.valuation_id, carrying_account.0
                ),
            });
        };
        let at = AccountType(acct.account_type);
        if !acct.is_leaf || !matches!(at, AccountType::ASSET | AccountType::LIABILITY) {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "subject".into(),
                message: format!(
                    "wrong-subject valuation `{}`: account `{}` must be a leaf Asset or Liability account",
                    v.valuation_id, acct.code
                ),
            });
        }
        if let UnitPolicy::Single(expected_unit) = acct.unit_policy
            && expected_unit != v.unit
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "unit".into(),
                message: format!(
                    "wrong-unit valuation `{}`: unit {} mismatches account `{}` unit {}",
                    v.valuation_id, v.unit.0, acct.code, expected_unit.0
                ),
            });
        }

        let doc_oids =
            validate_evidence_refs(procedure, snapshot, "valuation input", &v.evidence_refs)?;
        if by_id
            .insert(v.valuation_id.as_str(), (idx, carrying_account, doc_oids))
            .is_some()
        {
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "valuation_id".into(),
                message: format!("duplicate valuation_id `{}`", v.valuation_id),
            });
        }
    }

    // 2. Validate supersession chains and deterministic conflict precedence.
    let mut superseded_by: BTreeMap<&str, &str> = BTreeMap::new();
    for v in &schedule.valuations {
        if let Some(prior_id) = &v.supersedes {
            if prior_id == &v.valuation_id {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "supersedes".into(),
                    message: format!("valuation `{}` cannot supersede itself", v.valuation_id),
                });
            }
            let Some(&(prior_idx, prior_acct, _)) = by_id.get(prior_id.as_str()) else {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "supersedes".into(),
                    message: format!(
                        "valuation `{}` supersedes unknown valuation_id `{prior_id}`",
                        v.valuation_id
                    ),
                });
            };
            let prior_v = &schedule.valuations[prior_idx];
            let curr_acct = v.subject.carrying_account();
            if prior_acct != curr_acct || prior_v.unit != v.unit || prior_v.entity != v.entity {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "supersedes".into(),
                    message: format!(
                        "valuation `{}` cannot supersede `{prior_id}` across different carrying account, unit, or entity",
                        v.valuation_id
                    ),
                });
            }
            if prior_v.recorded_at > v.recorded_at {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "supersedes".into(),
                    message: format!(
                        "valuation `{}` (recorded_at {}) cannot supersede later-recorded `{prior_id}` (recorded_at {})",
                        v.valuation_id, v.recorded_at.0, prior_v.recorded_at.0
                    ),
                });
            }
            if superseded_by
                .insert(prior_id.as_str(), v.valuation_id.as_str())
                .is_some()
            {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "conflict".into(),
                    message: format!(
                        "conflicting valuations supersede the same prior valuation `{prior_id}`"
                    ),
                });
            }
        }
    }

    // Check for supersession cycles and collect active (unsuperseded) valuations.
    type ActiveValuationEntry = (usize, Vec<String>, Vec<Oid>);
    let mut active_by_target: BTreeMap<(VId, u32, Option<VId>), ActiveValuationEntry> =
        BTreeMap::new();
    for (idx, v) in schedule.valuations.iter().enumerate() {
        // Walk forward in `superseded_by` to detect any cycle.
        let mut cursor = v.valuation_id.as_str();
        let mut hops = 0usize;
        while let Some(&next) = superseded_by.get(cursor) {
            hops = hops.saturating_add(1);
            if hops > schedule.valuations.len() {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "supersedes".into(),
                    message: "cycle detected in valuation supersession chain".into(),
                });
            }
            cursor = next;
        }
        if superseded_by.contains_key(v.valuation_id.as_str()) {
            continue;
        }

        // Active valuation must be applicable at `as_of` under its declared law;
        // stale or future-effective valuations are never silently re-dated or applied.
        match v.applicability {
            ValuationApplicabilityLaw::ExactAsOf { effective_date } => {
                if effective_date > as_of {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "applicability".into(),
                        message: format!(
                            "future-effective valuation input `{}` (effective {effective_date} > as_of {as_of})",
                            v.valuation_id
                        ),
                    });
                }
                if effective_date < as_of {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "applicability".into(),
                        message: format!(
                            "stale ExactAsOf valuation input `{}` (effective {effective_date} < as_of {as_of}); no blanket re-dating",
                            v.valuation_id
                        ),
                    });
                }
            }
            ValuationApplicabilityLaw::EffectiveWindow {
                effective_from,
                effective_through,
            } => {
                if effective_from > effective_through {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "applicability".into(),
                        message: format!(
                            "valuation `{}` has invalid window {effective_from}..={effective_through}",
                            v.valuation_id
                        ),
                    });
                }
                if effective_from > as_of {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "applicability".into(),
                        message: format!(
                            "future-effective valuation input `{}` (effective_from {effective_from} > as_of {as_of})",
                            v.valuation_id
                        ),
                    });
                }
                if effective_through < as_of {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "applicability".into(),
                        message: format!(
                            "stale EffectiveWindow valuation input `{}` (effective_through {effective_through} < as_of {as_of})",
                            v.valuation_id
                        ),
                    });
                }
            }
        }

        let (_, carrying_account, ref docs) = by_id[v.valuation_id.as_str()];
        let target_key = (carrying_account, v.unit.0, v.entity);
        if let Some((prev_idx, _, _)) = active_by_target.get(&target_key) {
            let prev_v = &schedule.valuations[*prev_idx];
            let msg = if prev_v.subject.tag() != v.subject.tag() {
                format!(
                    "conflicting valuation inputs `{}` and `{}`: double application to both account and instrument on carrying account {:032x}",
                    prev_v.valuation_id, v.valuation_id, carrying_account.0
                )
            } else {
                format!(
                    "conflicting unsuperseded valuation inputs `{}` and `{}` for carrying account {:032x}",
                    prev_v.valuation_id, v.valuation_id, carrying_account.0
                )
            };
            return Err(LanternError::Parameter {
                procedure: procedure.into(),
                name: "conflict".into(),
                message: msg,
            });
        }

        // Collect the chain of superseded IDs and all their authenticating documents.
        let mut chain_ids = Vec::new();
        let mut chain_docs: BTreeSet<Oid> = docs.iter().copied().collect();
        let mut walk = v.supersedes.as_deref();
        while let Some(pid) = walk {
            chain_ids.push(pid.to_string());
            let (pidx, _, ref pdocs) = by_id[pid];
            chain_docs.extend(pdocs.iter().copied());
            walk = schedule.valuations[pidx].supersedes.as_deref();
        }
        active_by_target.insert(
            target_key,
            (idx, chain_ids, chain_docs.into_iter().collect()),
        );
    }

    // 3. Fold posted book balances through `as_of` (ignoring any `RegisterEquals`
    // reconciliation assertions in `snapshot.attestations`).
    let mut live_through = snapshot.live_postings_through(snapshot.coordinate.effective_through)?;
    live_through.sort_by_key(|e| e.vid);
    let scope =
        crate::projection::entity_scope(live_through.iter().flat_map(|e| &e.entry.proposal.legs))?;

    let mut acct_net: BTreeMap<(VId, u32, Option<VId>), i128> = BTreeMap::new();
    let mut scope_entries: BTreeMap<(u32, Option<VId>), (BTreeSet<VId>, u64)> = BTreeMap::new();

    for e in &live_through {
        work.entry()?;
        let has_inline_val = e
            .entry
            .proposal
            .extensions
            .iter()
            .any(|(t, _)| *t == VALUATION_ADJUSTMENT_EXT_TAG);
        for leg in &e.entry.proposal.legs {
            work.leg()?;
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
            if !matches!(at, AccountType::ASSET | AccountType::LIABILITY) {
                if has_inline_val {
                    scope_entries
                        .entry((leg.amount.unit.0, entity))
                        .or_default()
                        .0
                        .insert(e.vid);
                }
                continue;
            }
            let signed = signed_leg(leg.side, leg.amount.mantissa)?;
            let cell = acct_net
                .entry((leg.account_ref, leg.amount.unit.0, entity))
                .or_default();
            *cell = cell
                .checked_add(signed)
                .ok_or(LanternError::Overflow("solvency balance sheet fold"))?;
            let inputs = scope_entries
                .entry((leg.amount.unit.0, entity))
                .or_default();
            inputs.0.insert(e.vid);
            inputs.1 = inputs.1.saturating_add(1);
        }
    }

    // Ensure every target of an active valuation is represented even if its
    // posted book balance is zero.
    for &target_key in active_by_target.keys() {
        acct_net.entry(target_key).or_default();
    }

    #[derive(Default)]
    struct UnitBalanceAccum {
        book_asset_basis: i128,
        valued_asset_basis: i128,
        book_liabilities: i128,
        valued_liabilities: i128,
        accts: BTreeSet<VId>,
        applied_valuations: Vec<AppliedValuationRecord>,
        docs: BTreeSet<Oid>,
    }

    let mut by_scope: BTreeMap<(u32, Option<VId>), UnitBalanceAccum> = BTreeMap::new();
    for ((acct_vid, unit_id, entity), posted_net) in acct_net {
        work.compare(1)?;
        let Some(acct) = snapshot.accounts.get(&acct_vid) else {
            continue;
        };
        let at = AccountType(acct.account_type);
        let row = by_scope.entry((unit_id, entity)).or_default();
        row.accts.insert(acct_vid);

        let book_signed_basis = match at {
            AccountType::ASSET => posted_net,
            AccountType::LIABILITY => amount_negated(posted_net, "solvency liability book basis")?,
            _ => continue,
        };

        let valued_signed_basis = if let Some((val_idx, superseded_ids, ev_docs)) =
            active_by_target.remove(&(acct_vid, unit_id, entity))
        {
            let v = &schedule.valuations[val_idx];
            let valued = match v.basis_law {
                ValuationBasisLaw::SignedDelta => amount_sum(
                    book_signed_basis,
                    v.signed_amount,
                    "solvency valuation delta",
                )?,
                ValuationBasisLaw::AbsoluteSignedBasis => v.signed_amount,
            };
            let effective_delta =
                amount_difference(valued, book_signed_basis, "solvency valuation delta")?;
            row.docs.extend(ev_docs.iter().copied());
            row.applied_valuations.push(AppliedValuationRecord {
                valuation_id: v.valuation_id.clone(),
                subject: v.subject,
                carrying_account: acct_vid,
                unit_id,
                entity,
                basis_law: v.basis_law,
                applicability: v.applicability,
                book_signed_basis,
                valued_signed_basis: valued,
                effective_delta,
                recorded_at: v.recorded_at,
                authority: v.authority,
                superseded_ids,
                evidence_documents: ev_docs,
            });
            valued
        } else {
            book_signed_basis
        };

        match at {
            AccountType::ASSET => {
                row.book_asset_basis = amount_sum(
                    row.book_asset_basis,
                    book_signed_basis,
                    "solvency signed assets sum",
                )?;
                row.valued_asset_basis = amount_sum(
                    row.valued_asset_basis,
                    valued_signed_basis,
                    "solvency valued assets sum",
                )?;
            }
            AccountType::LIABILITY => {
                row.book_liabilities = amount_sum(
                    row.book_liabilities,
                    book_signed_basis,
                    "solvency liabilities sum",
                )?;
                row.valued_liabilities = amount_sum(
                    row.valued_liabilities,
                    valued_signed_basis,
                    "solvency valued liabilities sum",
                )?;
            }
            _ => {}
        }
    }

    let schedule_digest = schedule.schedule_digest()?;
    let mut units = BTreeMap::new();
    let mut findings = Vec::new();

    for ((unit_id, entity), mut row) in by_scope {
        row.applied_valuations
            .sort_by(|a, b| a.valuation_id.cmp(&b.valuation_id));
        let adjusted_assets = if row.valued_asset_basis > 0 {
            let kept_bps = amount_difference(10_000, haircut_bps, "solvency asset haircut")?;
            amount_scaled_bps(row.valued_asset_basis, kept_bps, "solvency asset haircut")?
        } else {
            row.valued_asset_basis
        };
        let (deficit, surplus) = if row.valued_liabilities > adjusted_assets {
            (
                amount_difference(row.valued_liabilities, adjusted_assets, "solvency deficit")?,
                0,
            )
        } else {
            (
                0,
                amount_difference(adjusted_assets, row.valued_liabilities, "solvency surplus")?,
            )
        };

        let closure_documents: Vec<Oid> = row.docs.into_iter().collect();
        let certificate_digest = {
            let mut w = Writer::new();
            w.fixed(&schedule_digest)
                .fixed(&snapshot.inputs_digest)
                .u32(unit_id)
                .opt(entity.as_ref(), |w, e| {
                    w.u128(e.0);
                })
                .i32(as_of.0)
                .i64(haircut_bps_i64)
                .i128(row.book_asset_basis)
                .i128(row.valued_asset_basis)
                .i128(adjusted_assets)
                .i128(row.book_liabilities)
                .i128(row.valued_liabilities)
                .i128(deficit)
                .i128(surplus)
                .list(&row.applied_valuations, |w, av| {
                    w.str(&av.valuation_id)
                        .u8(av.subject.tag())
                        .u128(av.carrying_account.0)
                        .u8(av.basis_law.tag())
                        .u8(av.applicability.tag());
                    match av.applicability {
                        ValuationApplicabilityLaw::ExactAsOf { effective_date } => {
                            w.i32(effective_date.0);
                        }
                        ValuationApplicabilityLaw::EffectiveWindow {
                            effective_from,
                            effective_through,
                        } => {
                            w.i32(effective_from.0).i32(effective_through.0);
                        }
                    }
                    w.i128(av.book_signed_basis)
                        .i128(av.valued_signed_basis)
                        .i128(av.effective_delta)
                        .u64(av.recorded_at.0)
                        .u128(av.authority.0)
                        .list(&av.superseded_ids, |w, s| {
                            w.str(s);
                        })
                        .list(&av.evidence_documents, |w, d| {
                            w.fixed(&d.0);
                        });
                });
            let bytes = w.finish()?;
            let mut h = Hasher::new();
            h.update(BALANCE_SHEET_CLOSURE_DOMAIN);
            h.update(&bytes);
            h.finalize().0
        };

        if deficit > 0 {
            let mut cites: Vec<Cite> = row.accts.into_iter().map(Cite::Account).collect();
            let mut population = u64::try_from(row.applied_valuations.len()).unwrap_or(1);
            if let Some((entries, count)) = scope_entries.get(&(unit_id, entity)) {
                population = population.saturating_add(*count);
                let needed = cites
                    .len()
                    .saturating_add(entries.len())
                    .saturating_add(closure_documents.len());
                if needed > MAX_CITES {
                    return Err(LanternError::Parameter {
                        procedure: procedure.into(),
                        name: "scope".into(),
                        message: format!(
                            "the complete signed solvency basis exceeds {MAX_CITES} citations; narrow the recorded/effective scope; no contributing account, entry, or valuation document is omitted"
                        ),
                    });
                }
                cites.extend(entries.iter().copied().map(Cite::Entry));
            } else if cites.len().saturating_add(closure_documents.len()) > MAX_CITES {
                return Err(LanternError::Parameter {
                    procedure: procedure.into(),
                    name: "scope".into(),
                    message: format!(
                        "the complete signed solvency basis exceeds {MAX_CITES} citations; narrow the recorded/effective scope; no contributing account, entry, or valuation document is omitted"
                    ),
                });
            }
            cites.extend(closure_documents.iter().copied().map(Cite::Document));

            let prefix = format!(
                "unit {unit_id} signed balance-sheet deficit: book_asset_basis={}, asset_basis={}, adjusted_assets={adjusted_assets}, book_liabilities={}, total_liabilities={}, insolvency_deficit={deficit} (haircut_bps={haircut_bps}; valuations=[",
                row.book_asset_basis,
                row.valued_asset_basis,
                row.book_liabilities,
                row.valued_liabilities,
            );
            let suffix = "]; technical solvency predicate)";
            let budget = crate::MAX_NARRATIVE_BYTES.saturating_sub(prefix.len() + suffix.len());
            let val_summary = if row.applied_valuations.is_empty() {
                "none".to_string()
            } else {
                let items: Vec<String> = row
                    .applied_valuations
                    .iter()
                    .map(|av| {
                        format!(
                            "{}:{}:{}",
                            av.valuation_id,
                            av.basis_law.name(),
                            av.applicability.describe()
                        )
                    })
                    .collect();
                crate::bounded_list(&items, ",", budget)
            };
            let scale = crate::unit_scale(book, unit_id)?;
            findings.push(finding(
                procedure,
                Severity::Critical,
                Statistic {
                    name: "insolvency_deficit".into(),
                    value: deficit,
                    scale,
                    population: population.max(1),
                },
                cites,
                format!("{prefix}{val_summary}{suffix}"),
            ));
        }

        units.insert(
            (unit_id, entity),
            UnitBalanceSheetSolvency {
                unit_id,
                entity,
                as_of,
                haircut_bps: haircut_bps_i64,
                book_asset_basis: row.book_asset_basis,
                valued_asset_basis: row.valued_asset_basis,
                adjusted_assets,
                book_liabilities: row.book_liabilities,
                valued_liabilities: row.valued_liabilities,
                deficit,
                surplus,
                applied_valuations: row.applied_valuations,
                closure_documents,
                certificate_digest,
            },
        );
    }

    Ok(BalanceSheetSolvencyReport {
        as_of,
        haircut_bps: haircut_bps_i64,
        schedule_digest,
        units,
        findings,
    })
}
