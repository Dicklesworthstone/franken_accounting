//! Cumulative, source-bound period-end FX revaluation (plan §5.2, §12.4).
//!
//! Native foreign units remain on the original account. A dedicated valuation
//! leaf records only the delta between the retained closing-rate target and
//! the original committed functional carrying amount plus prior adjustments.
//! Every fresh posting reproduces the original and current source populations;
//! its complete preparation frontier remains guarded until publication. Atomic
//! batches and drafts compose revaluations of independent source populations.
//! Disjoint legal entities may share an account and its dedicated valuation
//! leaf for one period, route and valuation mode. Planning, scratch rehearsal and promotion
//! all reproduce the same source laws before publishing an adjustment.

mod history;
mod items;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

pub use history::RevaluationHistoryWork;

use asupersync::fs::Vfs;
use fa_model::entry::{EXTENSIONS_MINOR, FX_REVALUATION_EXTENSION};
use fa_model::symbols::{label, property};
use fa_model::{
    AccountType, BaseTotals, DecodeError, Entry, EntryClass, EntryOrigin, EntryPayload,
    EvidenceRef, FxRevaluationBasis, Id128, LEGAL_ENTITY_DIMENSION, LegPayload, Oid, Reader,
    Writer, domain_digest, entity_value_vid, period_vid,
};
use fa_money::rate::{ArithmeticBudget, BudgetLimits};
use fa_money::{Amount, Side, UnitId, UnitKind};
use fa_policy::{Capability, Op, Reach};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_registry::{EntryClasses, FxLaws};
use fa_time::{DateDay, PeriodKind, PeriodState};
use fgdb::{Database, WriteTxn};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::chart::{ChartSnapshot, FxRevaluationRoute, fx_revaluation_routes_at};
use crate::evidence::{Storage, document_vid};
use crate::fx::{FxLawId, FxRateDocument, FxRatePurpose, RATE_DOCUMENT_KIND, RATE_EVIDENCE_ROLE};
use crate::genesis::{BookContext, BookSpec, UnitPolicy};
use crate::op_witness::vertices_at;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{AccountRow, PeriodRow, ScalarReads, book_root, bytes};
use crate::unvalued::{
    UnvaluedPairs, UnvaluedReading, has_unvalued_foreign_money, unvalued_refusal,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxRevaluationRequest {
    pub period: String,
    pub source_account: VId,
    pub rate_document: Oid,
    /// A legal-entity dimension value, required when the book has several.
    pub entity: Option<VId>,
    /// Freeze a complete, homogeneous open-item population under the
    /// registered LargestRemainder allocation law. Legacy aggregate
    /// adjustments never acquire an inferred item allocation.
    pub item_allocation: bool,
}

/// Independent accounting scope for one closing-rate selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FxCloseScope {
    pub source_account: VId,
    pub entity: Option<VId>,
}

/// All routed scopes with visible accounting activity through period end.
/// A flat scope can still have offsetting open items. Its selected rate is
/// checked before the native kernel determines whether any effects are due.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxCloseInventory {
    pub known_at: CommitSeq,
    pub closing_date: DateDay,
    pub base_unit: UnitId,
    pub scopes: BTreeMap<FxCloseScope, UnitId>,
}

/// Discover closing-rate scopes from the authenticated journal. The route
/// register identifies the accounts subject to this revaluation law.
pub fn fx_close_inventory_at<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    period: &str,
    at: CommitSeq,
) -> Outcome<FxCloseInventory> {
    let query = cx.query();
    query
        .checkpoint()
        .map_err(fgdb::WriteTxnError::Interrupted)?;
    query.with_restriction(|| {
        if let Err(refusal) = authorize_source(db, book, capability, fa_policy::Observes::At(at))? {
            return Ok(Err(refusal));
        }
        if at.0 == 0 || at > db.frontier()? {
            return Ok(Err(changed(
                "the FX close inventory lies outside the book's recorded history",
            )));
        }
        history::verify_prefix(db, cx, book, at)?;
        crate::migration::verify_run_visibility_at(db, book, at)?;
        let (period, spec) = match period_and_book_at(db, book, period, at)? {
            Ok(source) => source,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let closing_date = period.end.pred()?;
        let mut inventory = FxCloseInventory {
            known_at: at,
            closing_date,
            base_unit: spec.base_unit,
            scopes: BTreeMap::new(),
        };
        let Some(routes) = fx_revaluation_routes_at(db, book, closing_date, at)? else {
            return Ok(Ok(inventory));
        };
        let mut accounts = BTreeMap::new();
        for (source, route) in &routes.routes {
            accounts.insert(*source, *source);
            accounts.insert(route.valuation_account, *source);
        }
        let mut scopes = BTreeSet::new();
        let mut runs = BTreeMap::new();
        for row in vertices_at(db, at)? {
            query
                .checkpoint()
                .map_err(fgdb::WriteTxnError::Interrupted)?;
            if !row.labels.contains(&label::ENTRY) {
                continue;
            }
            let entry = crate::entry_storage::decode_at(db, &row, at)?;
            if entry.proposal.book_id != book.book_id || entry.proposal.branch_id != Id128::TRUNK {
                return Err(KernelError::Corrupt(
                    "revaluation source belongs to another book or branch".into(),
                ));
            }
            if entry.proposal.class == EntryClass::PENDING
                || entry.proposal.class.is_control()
                || entry.proposal.effective_date > closing_date
                || !crate::migration::visible_at(db, &entry, at, &mut runs)?
            {
                continue;
            }
            for leg in &entry.proposal.legs {
                if let Some(source_account) = accounts.get(&leg.account_ref) {
                    let entity = match item_entity(&spec, leg) {
                        Ok(entity) => entity,
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                    scopes.insert(FxCloseScope {
                        source_account: *source_account,
                        entity,
                    });
                }
            }
        }
        let chart = crate::chart::read_at(db, book, at)?;
        for scope in scopes {
            let route = &routes.routes[&scope.source_account];
            let accounts = match route_accounts(
                &chart,
                scope.source_account,
                route,
                spec.base_unit,
                closing_date,
            ) {
                Ok(accounts) => accounts,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let UnitPolicy::Single(native_unit) = accounts[0].unit_policy else {
                return Ok(Err(invalid("the source does not hold one currency")));
            };
            inventory.scopes.insert(scope, native_unit);
        }
        Ok(Ok(inventory))
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedFxRevaluation {
    request: FxRevaluationRequest,
    basis: FxRevaluationBasis,
    route: FxRevaluationRoute,
    native_unit: UnitId,
    base_unit: UnitId,
    source_native_net: i128,
    source_base_net: i128,
    prior_adjustment_net: i128,
    current_carrying_net: i128,
    target_base_net: i128,
    delta: i128,
    legs: Vec<LegPayload>,
    evidence: EvidenceRef,
    base_totals: Option<BaseTotals>,
    population_work: crate::carrying::CarryingPopulationWork,
    history_work: RevaluationHistoryWork,
}

impl PreparedFxRevaluation {
    pub fn request(&self) -> &FxRevaluationRequest {
        &self.request
    }
    /// Work in the selected item population. This excludes the separate
    /// replay of older revaluation publications required by historical audit.
    pub fn population_work(&self) -> crate::carrying::CarryingPopulationWork {
        self.population_work
    }
    /// Shared immutable-index work and remaining source hashing in the audit
    /// of prior publications. Historical metadata verification still runs at
    /// every original cutoff; this is not a whole-request linearity claim.
    pub fn history_work(&self) -> RevaluationHistoryWork {
        self.history_work
    }
    pub fn basis(&self) -> &FxRevaluationBasis {
        &self.basis
    }
    /// Compare source identity across recorded prefixes. The observation
    /// sequence itself belongs to the selected review.
    pub fn reproduces_basis(&self, selected: &FxRevaluationBasis) -> bool {
        let mut basis = self.basis.clone();
        basis.observed_at = selected.observed_at;
        &basis == selected
    }
    pub fn route(&self) -> &FxRevaluationRoute {
        &self.route
    }
    pub fn closing_date(&self) -> DateDay {
        self.basis.closing_date
    }
    pub fn known_at(&self) -> CommitSeq {
        self.basis.observed_at
    }
    pub fn source_digest(&self) -> [u8; 32] {
        self.basis.source_digest
    }
    pub fn native_unit(&self) -> UnitId {
        self.native_unit
    }
    pub fn base_unit(&self) -> UnitId {
        self.base_unit
    }
    pub fn source_native_net(&self) -> Amount {
        Amount::new(self.native_unit, self.source_native_net)
    }
    pub fn source_base_net(&self) -> Amount {
        Amount::new(self.base_unit, self.source_base_net)
    }
    pub fn prior_adjustment_net(&self) -> Amount {
        Amount::new(self.base_unit, self.prior_adjustment_net)
    }
    pub fn current_carrying_net(&self) -> Amount {
        Amount::new(self.base_unit, self.current_carrying_net)
    }
    pub fn target_base_net(&self) -> Amount {
        Amount::new(self.base_unit, self.target_base_net)
    }
    pub fn delta(&self) -> Amount {
        Amount::new(self.base_unit, self.delta)
    }
    pub fn legs(&self) -> &[LegPayload] {
        &self.legs
    }
    pub fn is_noop(&self) -> bool {
        self.legs.is_empty()
    }

    /// Add the verified calculation to an otherwise empty Revaluation intent.
    /// Existing evidence may remain; no caller monetary or computation fields do.
    pub fn proposal(&self, mut template: EntryPayload) -> Result<EntryPayload, Refusal> {
        if template.class != EntryClass::REVALUATION
            || !matches!(&template.origin, EntryOrigin::Intent { intent_kind: 1, .. })
            || !template.legs.is_empty()
            || !template.unit_totals.is_empty()
            || !template.extensions.is_empty()
            || template.base_totals.is_some()
            || template.control.is_some()
            || template.pending.is_some()
            || !template.supersession.is_empty()
        {
            return Err(unsupported(
                "use an empty Revaluation PostEntry template without other computation or lifecycle effects",
            ));
        }
        if self.is_noop() {
            return Err(unsupported(
                "the functional carrying amount already equals the closing-rate target; no revaluation entry is needed",
            ));
        }
        if template.effective_date != self.closing_date()
            || template
                .effective_period
                .as_ref()
                .map(|period| period.code.as_str())
                != Some(self.request.period.as_str())
        {
            return Err(unsupported(
                "the template must name the selected period and its last included date",
            ));
        }
        template.schema_minor = if self.basis.item_allocation.is_some() {
            fa_model::entry::FX_ITEM_CARRYING_SCHEMA_MINOR
        } else {
            EXTENSIONS_MINOR
        };
        template.legs = self.legs.clone();
        template.unit_totals =
            EntryPayload::fold_unit_totals(&template.legs).map_err(unsupported)?;
        template.base_totals = self.base_totals.clone();
        template.evidence.push(self.evidence);
        template.evidence.sort();
        template.evidence.dedup();
        template.extensions = vec![(
            FX_REVALUATION_EXTENSION,
            self.basis.canonical_bytes().map_err(unsupported)?,
        )];
        template.validate().map_err(unsupported)?;
        Ok(template)
    }
}

fn unsupported(detail: impl core::fmt::Display) -> Refusal {
    Refusal::new(
        code::CLASS_NOT_IMPLEMENTED,
        exit::REFUSAL,
        format!("FX revaluation: {detail}"),
        "plan §5.2 / §12.4 (source-bound cumulative revaluation)",
        "use a registered route, a retained PeriodClose rate for the normal period's last included day, and fully valued foreign postings with supported legal-entity dimensions",
    )
}

fn invalid(detail: impl core::fmt::Display) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        format!("FX revaluation: {detail}"),
        "FA-INV-01.base / plan §6.4 (retained rate and computation basis)",
        "prepare a new revaluation from the selected journal source and its canonical retained closing Rate document",
    )
}

fn changed(detail: impl Into<String>) -> Refusal {
    Refusal::new(
        code::PLAN_INVALIDATED,
        exit::CONFLICT,
        detail,
        "plan §5.10 / §12.4 (complete source exposure, carrying basis and routes)",
        "prepare and review the revaluation again; a saved proposal never silently acquires new exposure, adjustments or routes",
    )
}

pub(crate) fn authorize<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<()> {
    authorize_source(db, book, capability, fa_policy::Observes::Head)
}

fn authorize_source<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    observes: fa_policy::Observes,
) -> Outcome<()> {
    let reach = Reach {
        observes,
        ..Reach::whole_book(true)
    };
    if let Err(denial) = fa_policy::admit_read(capability, capability.holder(), book.book_id)
        .and_then(|()| fa_policy::reach(capability, &reach, None))
        .and_then(|()| {
            fa_policy::require(
                capability,
                Op::Post,
                "preparing source-bound FX revaluation",
            )
        })
    {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    Ok(crate::policy::current_at(db, book, capability)?.map(|_| ()))
}

/// Observe the current complete journal. The facade loads native history and
/// performs governed access to the Rate first; this function independently
/// verifies its retained inline bytes and never accepts caller balances.
pub fn prepare_fx_revaluation<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: &FxRevaluationRequest,
    budget: &mut ArithmeticBudget<'_, impl Sized>,
) -> Outcome<PreparedFxRevaluation> {
    prepare_fx_revaluation_at(db, cx, book, capability, request, None, budget)
}

/// Reproduce revaluation at the chosen recorded prefix under current
/// whole-book Read/Post authority. The facade also governs Rate access.
pub fn prepare_fx_revaluation_at<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: &FxRevaluationRequest,
    known_at: Option<CommitSeq>,
    budget: &mut ArithmeticBudget<'_, impl Sized>,
) -> Outcome<PreparedFxRevaluation> {
    let query = cx.query();
    query
        .checkpoint()
        .map_err(fgdb::WriteTxnError::Interrupted)?;
    query.with_restriction(|| {
        if let Err(refusal) = authorize(db, book, capability)? {
            return Ok(Err(refusal));
        }
        let at = match known_at {
            Some(at) => {
                let reach = Reach {
                    observes: fa_policy::Observes::At(at),
                    ..Reach::whole_book(true)
                };
                if let Err(denial) = fa_policy::reach(capability, &reach, None) {
                    return Ok(Err(crate::policy::refusal(&denial)));
                }
                at
            }
            None => db.frontier()?,
        };
        observe_verified(db, cx, book, request, at, budget)
    })
}

/// A complete ordered FX review, including scopes with no posting. The
/// ordinary reviewed members already retain their full native bases.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FxCloseDraftSource {
    period: String,
    observed_at: CommitSeq,
    closing_date: DateDay,
    base_unit: UnitId,
    scopes: Vec<FxCloseDraftScope>,
}

#[derive(Debug, PartialEq, Eq)]
struct FxCloseDraftScope {
    scope: FxCloseScope,
    native_unit: UnitId,
    omitted: Option<FxCloseOmission>,
}

#[derive(Debug, PartialEq, Eq)]
struct FxCloseOmission {
    rate_document: Oid,
    item_allocation: bool,
    basis_digest: [u8; 32],
}

fn close_omission_digest(basis: &FxRevaluationBasis) -> Result<[u8; 32], KernelError> {
    Ok(domain_digest(
        b"fa:fx-close-omission:v1",
        &[&basis.canonical_bytes()?],
    ))
}

impl FxCloseDraftSource {
    pub(crate) fn from_review(
        selected: &[PreparedFxRevaluation],
        members: &[fa_intents::PostIntent],
    ) -> Outcome<Self> {
        let Some(first) = selected.first() else {
            return Ok(Err(invalid("the reviewed FX closing inventory is empty")));
        };
        let omitted_or_adjusted = selected.iter().map(|item| {
            let request = item.request();
            let omitted = if item.is_noop() {
                Some(FxCloseOmission {
                    rate_document: request.rate_document,
                    item_allocation: request.item_allocation,
                    basis_digest: close_omission_digest(item.basis())?,
                })
            } else {
                None
            };
            Ok(FxCloseDraftScope {
                scope: FxCloseScope {
                    source_account: request.source_account,
                    entity: request.entity,
                },
                native_unit: item.native_unit(),
                omitted,
            })
        });
        let source = Self {
            period: first.request().period.clone(),
            observed_at: first.known_at(),
            closing_date: first.closing_date(),
            base_unit: first.base_unit(),
            scopes: omitted_or_adjusted.collect::<Result<_, KernelError>>()?,
        };
        let mut adjustments = selected.iter().filter(|item| !item.is_noop());
        if selected.iter().any(|item| {
            item.known_at() != source.observed_at
                || item.request().period != source.period
                || item.closing_date() != source.closing_date
                || item.base_unit() != source.base_unit
        }) || !members.iter().all(|member| {
            adjustments.next().is_some_and(|item| {
                matches!(admit(member.proposal()), Ok(Some(basis)) if &basis == item.basis())
            })
        }) || adjustments.next().is_some()
            || !source.binds_members(members)
        {
            return Ok(Err(invalid(
                "the draft batch must contain every adjustment from one ordered reviewed FX inventory",
            )));
        }
        Ok(Ok(source))
    }

    pub(crate) fn binds_members(&self, members: &[fa_intents::PostIntent]) -> bool {
        if self.period.is_empty()
            || self.observed_at.0 == 0
            || self
                .scopes
                .windows(2)
                .any(|pair| pair[0].scope >= pair[1].scope)
        {
            return false;
        }
        let mut adjusted = self.scopes.iter().filter(|scope| scope.omitted.is_none());
        members.iter().all(|member| {
            adjusted.next().is_some_and(|expected| {
                matches!(admit(member.proposal()), Ok(Some(basis))
                    if basis.period == self.period
                        && basis.observed_at == self.observed_at
                        && basis.closing_date == self.closing_date
                        && basis.source_account == expected.scope.source_account
                        && basis.entity == expected.scope.entity)
            })
        }) && adjusted.next().is_none()
    }

    pub(crate) fn encode(&self, w: &mut Writer) {
        w.str(&self.period)
            .u64(self.observed_at.0)
            .i32(self.closing_date.0)
            .u32(self.base_unit.0)
            .list(&self.scopes, |w, row| {
                w.u128(row.scope.source_account.0)
                    .opt(row.scope.entity.as_ref(), |w, entity| {
                        w.u128(entity.0);
                    })
                    .u32(row.native_unit.0)
                    .opt(row.omitted.as_ref(), |w, omitted| {
                        w.fixed(&omitted.rate_document.0)
                            .bool(omitted.item_allocation)
                            .fixed(&omitted.basis_digest);
                    });
            });
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        // Account, optional-entity tag, unit, and omission tag are mandatory.
        const MAX_SCOPES: usize = fa_model::limits::MAX_EXTENSION_BYTES / (16 + 1 + 4 + 1);
        Ok(Self {
            period: r.str(64, "fx_close.period")?.to_string(),
            observed_at: CommitSeq(r.u64("fx_close.observed_at")?),
            closing_date: DateDay(r.i32("fx_close.closing_date")?),
            base_unit: UnitId(r.u32("fx_close.base_unit")?),
            scopes: r.list(MAX_SCOPES, "fx_close.scopes", |r| {
                Ok(FxCloseDraftScope {
                    scope: FxCloseScope {
                        source_account: VId(r.u128("fx_close.account")?),
                        entity: r
                            .opt("fx_close.entity", |r| Ok(VId(r.u128("fx_close.entity")?)))?,
                    },
                    native_unit: UnitId(r.u32("fx_close.native_unit")?),
                    omitted: r.opt("fx_close.omission", |r| {
                        Ok(FxCloseOmission {
                            rate_document: Oid(r.fixed("fx_close.rate_document")?),
                            item_allocation: r.bool("fx_close.item_allocation")?,
                            basis_digest: r.fixed("fx_close.basis_digest")?,
                        })
                    })?,
                })
            })?,
        })
    }

    /// Recheck the complete selection at the posting transaction's basis.
    /// Posted members independently reproduce their native monetary effects.
    pub(crate) fn revalidate<'a, V: Vfs + Clone>(
        &self,
        db: &Database<V>,
        cx: &PurposeContexts,
        book: &BookContext,
        capability: &Capability,
        at: CommitSeq,
        companions: impl Iterator<Item = &'a Entry>,
    ) -> Outcome<()> {
        let inventory = match fx_close_inventory_at(db, cx, book, capability, &self.period, at)? {
            Ok(inventory) => inventory,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if inventory.closing_date != self.closing_date
            || inventory.base_unit != self.base_unit
            || !inventory
                .scopes
                .into_iter()
                .eq(self.scopes.iter().map(|row| (row.scope, row.native_unit)))
        {
            return Ok(Err(changed(
                "the FX closing inventory changed since the selected review",
            )));
        }

        cx.query().with_restriction(|| {
        // A sibling effect in the same atomic batch is absent from the
        // committed basis. It cannot introduce an unreviewed routed exposure.
        let prospective: BTreeSet<_> = companions
            .filter(|entry| entry.proposal.effective_date <= self.closing_date)
            .flat_map(|entry| &entry.proposal.legs)
            .map(|leg| leg.account_ref)
            .collect();
        if !prospective.is_empty()
            && fx_revaluation_routes_at(db, book, self.closing_date, at)?.is_some_and(|routes| {
                routes.routes.iter().any(|(source, route)| {
                    prospective.contains(source) || prospective.contains(&route.valuation_account)
                })
            })
        {
            return Ok(Err(changed(
                "another draft member changes a routed FX source in the reviewed closing period",
            )));
        }
        let current = asupersync::Cx::current().ok_or_else(|| {
            KernelError::Corrupt("FX close validation requires the installed caller context".into())
        })?;
        let arithmetic = current.restrict::<asupersync::cx::cap::None>();
        let mut budget =
            ArithmeticBudget::new(&arithmetic, BudgetLimits::uniform(1_000_000, 0), 4096);
        for row in &self.scopes {
            let Some(old) = &row.omitted else { continue };
            let request = FxRevaluationRequest {
                period: self.period.clone(),
                source_account: row.scope.source_account,
                rate_document: old.rate_document,
                entity: row.scope.entity,
                item_allocation: old.item_allocation,
            };
            let mut now = match observe_verified(db, cx, book, &request, at, &mut budget)? {
                Ok(now) => now,
                Err(refusal) => return Ok(Err(refusal)),
            };
            now.basis.observed_at = self.observed_at;
            if !now.is_noop() || close_omission_digest(&now.basis)? != old.basis_digest {
                return Ok(Err(changed(
                    "an omitted FX scope no longer reproduces its zero adjustment and source basis",
                )));
            }
        }
        Ok(Ok(()))
        })
    }
}

fn selected_period<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    code: &str,
    at: CommitSeq,
) -> Outcome<PeriodRow> {
    let Some(definition) = crate::policy::calendar_period(book, code) else {
        return Ok(Err(Refusal::unknown_period(code, at)));
    };
    if definition.kind != PeriodKind::Normal {
        return Ok(Err(unsupported(
            "this workflow requires an explicit normal fiscal period",
        )));
    }
    let Some(row) = db.vertex_at(period_vid(&book.calendar.id, code), at)? else {
        return Ok(Err(Refusal::unknown_period(code, at)));
    };
    let period = PeriodRow::decode(&row)?;
    if !row.labels.contains(&label::PERIOD)
        || period.calendar_id != book.calendar.id
        || period.code != definition.code
        || period.fiscal_year != definition.fiscal_year
        || period.ordinal != definition.ordinal
        || period.kind != definition.kind
        || period.start != definition.start
        || period.end != definition.end
    {
        return Err(KernelError::Corrupt(
            "revaluation period differs from the book calendar".into(),
        ));
    }
    if !matches!(
        period.state,
        PeriodState::Open | PeriodState::SoftClosed | PeriodState::Closed
    ) {
        return Ok(Err(unsupported(
            "revaluation requires an Open, SoftClosed or Closed period; ordinary closed-period authority and approval remain mandatory",
        )));
    }
    Ok(Ok(period))
}

fn selected_entity(spec: &BookSpec, entity: Option<VId>) -> Result<Option<VId>, Refusal> {
    match entity {
        Some(value) if spec.entity_of(value).is_some() => Ok(Some(value)),
        Some(_) => Err(invalid("the selected legal entity is undeclared")),
        None if spec.entities.len() > 1 => Err(invalid(
            "choose one explicit legal entity in a multi-entity book",
        )),
        None => Ok(spec
            .entities
            .first()
            .map(|entity| entity_value_vid(spec.book_id, &entity.code))),
    }
}

fn period_and_book_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    code: &str,
    at: CommitSeq,
) -> Outcome<(PeriodRow, BookSpec)> {
    if !crate::period::verify_periods(db, book, Some(at))?.is_green() {
        return Err(KernelError::Corrupt(
            "revaluation requires period projections that reproduce their retained creation and transition history".into(),
        ));
    }
    let period = match selected_period(db, book, code, at)? {
        Ok(period) => period,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let root = db
        .vertex_at(book_root(), at)?
        .ok_or_else(|| KernelError::Corrupt("revaluation has no book root".into()))?;
    let spec = BookSpec::decode(&bytes(&root, property::FA_PAYLOAD, "revaluation book")?)?;
    if spec.book_id != book.book_id || spec.calendar != book.calendar {
        return Err(KernelError::Corrupt(
            "revaluation book context disagrees with the selected root".into(),
        ));
    }
    Ok(Ok((period, spec)))
}

pub(crate) fn item_entity(spec: &BookSpec, leg: &LegPayload) -> Result<Option<VId>, Refusal> {
    selected_entity(
        spec,
        leg.dimension_set
            .iter()
            .find(|(dimension, _)| *dimension == LEGAL_ENTITY_DIMENSION)
            .map(|(_, value)| *value),
    )
}

fn leg_entity(spec: &BookSpec, leg: &LegPayload) -> Result<Option<VId>, Refusal> {
    // An analytic value is revalued with its account, as it closes with it
    // (fa-ficc); a fund or a party has no revaluation treatment yet.
    if leg.dimension_set.iter().any(|(dimension, _)| {
        *dimension != LEGAL_ENTITY_DIMENSION && !crate::dimension::closes_with_account(*dimension)
    }) {
        return Err(unsupported(
            "an exposure or valuation leg uses a dimension without an implemented revaluation treatment",
        ));
    }
    item_entity(spec, leg)
}

fn route_accounts<'a>(
    chart: &'a ChartSnapshot,
    source: VId,
    route: &FxRevaluationRoute,
    base: UnitId,
    day: DateDay,
) -> Result<[&'a AccountRow; 3], Refusal> {
    let get = |vid| {
        chart
            .accounts()
            .get(&vid)
            .ok_or_else(|| invalid("a route account is absent"))
    };
    let rows = [
        get(source)?,
        get(route.valuation_account)?,
        get(route.unrealized_account)?,
    ];
    for row in rows {
        if !row.is_leaf
            || row.limit.is_some()
            || !chart
                .account_effectivity(row.vid)
                .unwrap_or_default()
                .is_effective_at(day)
        {
            return Err(unsupported(
                "each route account must be an effective posting leaf without balance limits at period end",
            ));
        }
    }
    if !matches!(
        AccountType(rows[0].account_type),
        AccountType::ASSET | AccountType::LIABILITY
    ) || !matches!(rows[0].unit_policy, UnitPolicy::Single(unit) if unit != base)
        || rows[1].account_type != rows[0].account_type
        || rows[1].unit_policy != UnitPolicy::Single(base)
        || !matches!(
            AccountType(rows[2].account_type),
            AccountType::REVENUE | AccountType::EXPENSE
        )
        || rows[2].unit_policy != UnitPolicy::Single(base)
        || source == route.valuation_account
        || source == route.unrealized_account
        || route.valuation_account == route.unrealized_account
    {
        return Err(invalid(
            "the selected route no longer has the declared foreign source, dedicated valuation and unrealized destinations",
        ));
    }
    Ok(rows)
}

fn bind_account(
    hash: &mut fgdb_crypto::Hasher,
    chart: &ChartSnapshot,
    row: &AccountRow,
) -> Result<(), KernelError> {
    let mut w = Writer::new();
    w.u128(row.vid.0)
        .str(&row.code)
        .str(&row.name)
        .u8(row.account_type)
        .u8(row.normal_balance)
        .bool(row.is_leaf)
        .u64(row.created_at.0);
    match row.unit_policy {
        UnitPolicy::Single(unit) => {
            w.u8(0).u32(unit.0);
        }
        UnitPolicy::AnyCurrency => {
            w.u8(1);
        }
        UnitPolicy::AnyUnit => {
            w.u8(2);
        }
    }
    w.bytes(
        &chart
            .account_effectivity(row.vid)
            .unwrap_or_default()
            .encode_payload()?
            .unwrap_or_default(),
    );
    hash.update(&w.finish()?);
    Ok(())
}

fn rate_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    oid: Oid,
    at: CommitSeq,
    native_unit: UnitId,
    base_unit: UnitId,
    date: DateDay,
) -> Outcome<(FxRateDocument, EvidenceRef)> {
    let Some(row) = db.vertex_at(document_vid(&oid), at)? else {
        return Ok(Err(Refusal::new(
            code::EVIDENCE_UNKNOWN,
            exit::REFUSAL,
            "the closing Rate document is not retained at the observation prefix",
            "FA-INV-05 (retained source evidence)",
            "upload the canonical Rate before preparing revaluation",
        )));
    };
    let policy =
        EvidencePolicy::embedded().map_err(|error| KernelError::Corrupt(error.to_string()))?;
    let record = crate::evidence::verify_row(&row, &policy).map_err(KernelError::Corrupt)?;
    if record.oid() != oid
        || record.book_id != book.book_id
        || record.kind != RATE_DOCUMENT_KIND
        || record.mime != "application/vnd.franken.fx-rate.v1"
    {
        return Ok(Err(invalid(
            "the retained closing source is not this book's canonical Rate document",
        )));
    }
    let Storage::Inline(raw) = &record.storage else {
        return Ok(Err(unsupported(
            "canonical closing Rate evidence must be stored inline",
        )));
    };
    let rate = match FxRateDocument::decode(raw) {
        Ok(rate) => rate,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let classes =
        EntryClasses::embedded().map_err(|error| KernelError::Corrupt(error.to_string()))?;
    let registry =
        FxLaws::embedded(&classes).map_err(|error| KernelError::Corrupt(error.to_string()))?;
    let Some(law) = registry.laws.iter().find(|law| {
        law.id == FxLawId::PeriodEndRevaluation.id()
            && law.version == FxLawId::PeriodEndRevaluation.version()
            && law.status == "live"
    }) else {
        return Ok(Err(unsupported(
            "the registered PeriodEndRevaluation law is not live",
        )));
    };
    if !law
        .admitted_classes
        .iter()
        .any(|class| class == "Revaluation")
        || law.rounding_law != rate.rounding.name()
        || rate.base_unit != base_unit
        || rate.quote_unit != native_unit
        || rate.purpose != FxRatePurpose::PeriodClose
        || rate.as_of != date
    {
        return Ok(Err(invalid(
            "the closing Rate must use the live law's rounding, the source and functional currencies, PeriodClose purpose, and the selected period's last included date",
        )));
    }
    Ok(Ok((rate, record.evidence_ref(RATE_EVIDENCE_ROLE))))
}

fn add_signed(net: &mut i128, side: Side, magnitude: i128) -> Result<(), Refusal> {
    if magnitude <= 0 {
        return Err(invalid(
            "a retained monetary contribution has a nonpositive magnitude",
        ));
    }
    add_component(net, side, magnitude)
}

fn add_component(net: &mut i128, side: Side, amount: i128) -> Result<(), Refusal> {
    *net = match side {
        Side::Debit => net.checked_add(amount),
        Side::Credit => net.checked_sub(amount),
    }
    .ok_or_else(|| {
        invalid("the exact cumulative exposure or carrying amount exceeds i128 range")
    })?;
    Ok(())
}

/// The exact Reversal of a recognized item revaluation of this source
/// (fa-pen1). Its legs mirror the target's, so the cumulative adjustment over
/// the pair is zero and the next revaluation starts from the prior valuation.
fn recognized_item_undo<V: Vfs + Clone>(
    db: &Database<V>,
    at: CommitSeq,
    entry: &Entry,
    source: VId,
    route: &FxRevaluationRoute,
    base_unit: UnitId,
) -> Outcome<()> {
    let [link] = entry.proposal.supersession.as_slice() else {
        return Ok(Err(unsupported(
            "an item revaluation's reversal names more than one target",
        )));
    };
    let Some((target, recorded_at)) = crate::post::read_entry_at(db, link.target.vid, at)? else {
        return Ok(Err(invalid(
            "an item revaluation's reversal target is not in the book",
        )));
    };
    if link.kind != fa_model::SupersessionKind::Reverses
        || target.entry_digest != link.target.entry_digest
        || target.proposal.class != EntryClass::REVALUATION
        || !crate::post::exact_side_swap(&target.proposal, &entry.proposal)
    {
        return Ok(Err(unsupported(
            "the dedicated valuation leaf contains a reversal that is not the exact undo of an item revaluation",
        )));
    }
    if let Err(refusal) = recognized_adjustment(&target, recorded_at, source, route, base_unit) {
        return Ok(Err(refusal));
    }
    Ok(Ok(()))
}

fn recognized_adjustment(
    entry: &Entry,
    recorded_at: CommitSeq,
    source: VId,
    route: &FxRevaluationRoute,
    base_unit: UnitId,
) -> Result<FxRevaluationBasis, Refusal> {
    let Some(basis) = admit(&entry.proposal)? else {
        return Err(unsupported(
            "the dedicated valuation leaf contains an unrelated or legacy unbound posting",
        ));
    };
    let legs = &entry.proposal.legs;
    let Some(totals) = &entry.proposal.base_totals else {
        return Err(invalid(
            "a retained valuation adjustment has no functional totals",
        ));
    };
    let item_profile = basis.item_allocation.is_some();
    let expected_law = if item_profile {
        FxLawId::PeriodEndItemRevaluation
    } else {
        FxLawId::PeriodEndRevaluation
    };
    let mut gross = 0i128;
    for pair in legs.chunks(2) {
        if pair.len() != 2
            || pair[0].account_ref != route.valuation_account
            || pair[1].account_ref != route.unrealized_account
            || pair[0].side == pair[1].side
            || pair[0].amount != pair[1].amount
            || pair[0].amount.unit != base_unit
            || pair[0].amount.mantissa <= 0
            || pair[0].dimension_set != pair[1].dimension_set
        {
            return Err(unsupported(
                "retained valuation legs do not form exact ordered source-route pairs",
            ));
        }
        gross = gross
            .checked_add(pair[0].amount.mantissa)
            .ok_or_else(|| invalid("retained valuation gross overflow"))?;
    }
    if basis.source_account != source
        || basis.observed_at >= recorded_at
        || legs.is_empty()
        || (!item_profile && legs.len() != 2)
        || legs.iter().any(|leg| leg.base_amount != Some(leg.amount))
        || totals.unit_id != base_unit.0
        || totals.debits != gross
        || totals.credits != totals.debits
        || totals.fx_law_oid != expected_law.oid()
        || totals.rate_doc_oids != [basis.rate_document]
        || totals.residual.is_some()
        || !entry.proposal.evidence.contains(&EvidenceRef {
            document_oid: basis.rate_document,
            doc_commit: basis.rate_commit,
            role: RATE_EVIDENCE_ROLE,
        })
    {
        return Err(unsupported(
            "the dedicated valuation leaf contains a posting that does not match its source-bound route",
        ));
    }
    Ok(basis)
}

/// The initial literal observation also discovers the exact population used
/// by the historical adjustment collector. This private flag is not part of
/// the monetary result, its source digest, or retained provenance.
struct ObservedRevaluation {
    prepared: PreparedFxRevaluation,
    verified_prefix: history::VerifiedEntryPrefix,
    has_retained_adjustments: bool,
}

fn observe_using<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    request: &FxRevaluationRequest,
    at: CommitSeq,
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    history: Option<&history::AuthenticatedHistory>,
) -> Outcome<ObservedRevaluation> {
    if at.0 == 0 || at > db.frontier()? {
        return Ok(Err(changed(
            "the revaluation observation is outside this book's recorded history",
        )));
    }
    let verified_prefix = match history {
        Some(history) => history.reuse_proof(book, at)?,
        None => history::verify_prefix(db, cx, book, at)?,
    };
    crate::migration::verify_run_visibility_at(db, book, at)?;
    let (period, spec) = match period_and_book_at(db, book, &request.period, at)? {
        Ok(source) => source,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let date = period.end.pred()?;
    let entity = match selected_entity(&spec, request.entity) {
        Ok(entity) => entity,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let chart = crate::chart::read_at(db, book, at)?;
    let selected_routes = match history {
        Some(history) => history.routes_at(db, book, date, at)?,
        None => fx_revaluation_routes_at(db, book, date, at)?.map(std::rc::Rc::new),
    };
    let Some(routes) = selected_routes else {
        return Ok(Err(unsupported(
            "no journaled FX route map applies at period end",
        )));
    };
    let Some(route) = routes.routes.get(&request.source_account).copied() else {
        return Ok(Err(unsupported(
            "the foreign source has no registered revaluation route",
        )));
    };
    let accounts =
        match route_accounts(&chart, request.source_account, &route, spec.base_unit, date) {
            Ok(accounts) => accounts,
            Err(refusal) => return Ok(Err(refusal)),
        };
    let UnitPolicy::Single(native_unit) = accounts[0].unit_policy else {
        return Ok(Err(invalid("the source does not hold one currency")));
    };
    if [native_unit, spec.base_unit].iter().any(|unit| {
        !book
            .units
            .get(*unit)
            .is_some_and(|unit| matches!(unit.kind, UnitKind::Currency { .. }))
    }) {
        return Ok(Err(unsupported(
            "revaluation requires two registered currency units",
        )));
    }
    let (rate, evidence) = match rate_at(
        db,
        book,
        request.rate_document,
        at,
        native_unit,
        spec.base_unit,
        date,
    )? {
        Ok(rate) => rate,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut hash = fgdb_crypto::Hasher::new();
    hash.update(b"fa:fx-revaluation-source:v1");
    let mut selectors = Writer::new();
    selectors
        .fixed(&book.book_id.0)
        .str(&book.calendar.id)
        .str(&request.period)
        .i32(period.start.0)
        .i32(period.end.0)
        .u8(period.state as u8)
        .u128(request.source_account.0)
        .opt(entity.as_ref(), |w, value| {
            w.u128(value.0);
        })
        .u32(native_unit.0)
        .u32(spec.base_unit.0)
        .u128(routes.control_entry.0)
        .fixed(&routes.digest)
        .fixed(&request.rate_document.0)
        .fixed(&evidence.doc_commit);
    hash.update(&selectors.finish()?);
    for account in accounts {
        bind_account(&mut hash, &chart, account)?;
    }
    let mut entries = Vec::new();
    let mut runs = BTreeMap::new();
    let mut release_recognition = items::ReleaseRecognition::default();
    type SourceEntry<'a> = Result<(CommitSeq, VId, Cow<'a, Entry>), KernelError>;
    let candidates: Box<dyn Iterator<Item = SourceEntry<'_>> + '_> = match history {
        Some(history) => Box::new(
            history
                .source_entries(
                    cx,
                    request.source_account,
                    route.valuation_account,
                    at,
                    request.item_allocation,
                )?
                .into_iter()
                .map(|(seq, vid, entry)| Ok((*seq, *vid, Cow::Borrowed(entry)))),
        ),
        None => Box::new(vertices_at(db, at)?.into_iter().filter_map(|row| {
            if let Err(error) = cx.query().checkpoint() {
                return Some(Err(fgdb::WriteTxnError::Interrupted(error).into()));
            }
            if !row.labels.contains(&label::ENTRY) {
                return None;
            }
            Some(
                crate::entry_storage::decode_at(db, &row, at)
                    .map(|entry| (row.created_at, row.vid, Cow::Owned(entry))),
            )
        })),
    };
    let mut has_retained_adjustments = false;
    // Those that hold foreign money without its value, whatever their date.
    let mut unvalued_entries = Vec::new();
    for candidate in candidates {
        cx.query()
            .checkpoint()
            .map_err(fgdb::WriteTxnError::Interrupted)?;
        let (recorded_at, vid, entry) = candidate?;
        if entry.proposal.book_id != book.book_id || entry.proposal.branch_id != Id128::TRUNK {
            return Err(KernelError::Corrupt(
                "revaluation source belongs to another book or branch".into(),
            ));
        }
        // Match adjustment discovery before visibility/effective-date
        // filtering. A later-effective retained publication still requires
        // its historical audit. Other entry classes only need this leg scan
        // if they survive the existing visibility checks below.
        let revaluation_touches_valuation =
            (entry.proposal.class == EntryClass::REVALUATION).then(|| {
                entry
                    .proposal
                    .legs
                    .iter()
                    .any(|leg| leg.account_ref == route.valuation_account)
            });
        has_retained_adjustments |= revaluation_touches_valuation == Some(true);
        if entry.proposal.class == EntryClass::PENDING
            || entry.proposal.class.is_control()
            || !crate::migration::visible_at(db, &entry, at, &mut runs)?
        {
            continue;
        }
        if has_unvalued_foreign_money(&spec, &book.units, &entry) {
            unvalued_entries.push((vid, entry.clone().into_owned(), recorded_at));
        }
        if revaluation_touches_valuation.unwrap_or_else(|| {
            entry
                .proposal
                .legs
                .iter()
                .any(|leg| leg.account_ref == route.valuation_account)
        }) {
            if crate::carrying::has_allocated_basis(&entry.proposal) {
                if let Err(refusal) = items::recognized_release(
                    db,
                    at,
                    vid,
                    &entry,
                    request.source_account,
                    &route,
                    &mut release_recognition,
                )? {
                    return Ok(Err(refusal));
                }
                if entry.proposal.effective_date <= date {
                    entries.push((recorded_at, vid, entry));
                }
                continue;
            }
            if crate::carrying::is_carrying_transfer_or_reversal(db, at, &entry)? {
                if let Err(refusal) = items::recognized_carrying_transfer_valuation(
                    db,
                    at,
                    vid,
                    &entry,
                    request.source_account,
                    &route,
                    spec.base_unit,
                    &mut release_recognition,
                )? {
                    return Ok(Err(refusal));
                }
                if entry.proposal.effective_date <= date {
                    entries.push((recorded_at, vid, entry));
                }
                continue;
            }
            if is_item_reversal(&entry.proposal) {
                if let Err(refusal) = recognized_item_undo(
                    db,
                    at,
                    &entry,
                    request.source_account,
                    &route,
                    spec.base_unit,
                )? {
                    return Ok(Err(refusal));
                }
                if entry.proposal.effective_date <= date {
                    entries.push((recorded_at, vid, entry));
                }
                continue;
            }
            let prior = match recognized_adjustment(
                &entry,
                recorded_at,
                request.source_account,
                &route,
                spec.base_unit,
            ) {
                Ok(prior) => prior,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let old_routes = match history {
                Some(history) => {
                    history.routes_at(db, book, prior.closing_date, prior.observed_at)?
                }
                None => fx_revaluation_routes_at(db, book, prior.closing_date, prior.observed_at)?
                    .map(std::rc::Rc::new),
            };
            let Some(old_routes) = old_routes else {
                return Ok(Err(invalid(
                    "a retained valuation adjustment has no original route map",
                )));
            };
            if old_routes.control_entry != prior.routes_entry
                || old_routes.digest != prior.routes_digest
                || old_routes.routes.get(&request.source_account) != Some(&route)
            {
                return Ok(Err(invalid(
                    "a retained valuation adjustment disagrees with its original routes",
                )));
            }
            for leg in &entry.proposal.legs {
                let prior_entity = match if prior.item_allocation.is_some() {
                    item_entity(&spec, leg)
                } else {
                    leg_entity(&spec, leg)
                } {
                    Ok(entity) => entity,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                if prior_entity != prior.entity {
                    return Ok(Err(invalid(
                        "a retained valuation adjustment differs from its selected entity",
                    )));
                }
            }
        }
        if entry.proposal.effective_date <= date {
            entries.push((recorded_at, vid, entry));
        }
    }
    entries.sort_by_key(|(recorded_at, vid, _)| (*recorded_at, *vid));
    unvalued_entries.sort_by_key(|(vid, _, recorded_at)| (*recorded_at, *vid));
    let covered: Vec<(VId, &Entry)> = unvalued_entries
        .iter()
        .filter(|(_, entry, _)| entry.proposal.effective_date <= date)
        .map(|(vid, entry, _)| (*vid, entry))
        .collect();
    let unvalued = UnvaluedPairs::of(&spec, &book.units, &covered, &unvalued_entries);
    let mut source_native_net = 0_i128;
    let mut source_base_net = 0_i128;
    let mut prior_adjustment_net = 0_i128;
    for (recorded_at, vid, entry) in &entries {
        for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
            if leg.account_ref != request.source_account
                && leg.account_ref != route.valuation_account
            {
                continue;
            }
            let leg_entity = match if request.item_allocation {
                item_entity(&spec, leg)
            } else {
                leg_entity(&spec, leg)
            } {
                Ok(entity) => entity,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if leg_entity != entity {
                continue;
            }
            if let Some(history) = history {
                history.contribution_hashed();
            }
            hash.update(&recorded_at.0.to_le_bytes());
            hash.update(&vid.0.to_le_bytes());
            hash.update(&entry.entry_digest);
            hash.update(&(ordinal as u64).to_le_bytes());
            if leg.account_ref == request.source_account {
                let Some(base) = leg.base_amount else {
                    if unvalued.cancels(*vid) {
                        continue;
                    }
                    let unit = book.units.get(leg.amount.unit).ok_or_else(|| {
                        KernelError::Corrupt("revaluation source names an unknown unit".into())
                    })?;
                    return Ok(Err(unvalued_refusal(
                        UnvaluedReading::Revaluation { through: date },
                        (*vid, entry),
                        (ordinal, unit),
                        (spec.base_unit, &book.units),
                        unvalued.opposite(*vid),
                    )));
                };
                if leg.amount.unit != native_unit
                    || base.unit != spec.base_unit
                    || base.mantissa < 0
                    || entry
                        .proposal
                        .base_totals
                        .as_ref()
                        .is_none_or(|total| total.unit_id != spec.base_unit.0)
                {
                    return Ok(Err(invalid(
                        "a source contribution does not have the route's native and functional units",
                    )));
                }
                if let Err(refusal) =
                    add_signed(&mut source_native_net, leg.side, leg.amount.mantissa)
                        .and_then(|()| add_component(&mut source_base_net, leg.side, base.mantissa))
                {
                    return Ok(Err(refusal));
                }
            } else if let Err(refusal) =
                add_signed(&mut prior_adjustment_net, leg.side, leg.amount.mantissa)
            {
                return Ok(Err(refusal));
            }
        }
    }
    let Some(current_carrying_net) = source_base_net.checked_add(prior_adjustment_net) else {
        return Ok(Err(invalid("functional carrying amount overflow")));
    };
    let Some(native_magnitude) = source_native_net.checked_abs() else {
        return Ok(Err(invalid(
            "foreign exposure magnitude exceeds i128 range",
        )));
    };
    let conversion = match rate.to_rate(budget) {
        Ok(rate) => rate,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let converted = match Amount::new(native_unit, native_magnitude).convert(
        budget,
        spec.base_unit,
        &conversion,
        rate.rounding,
        &book.units,
    ) {
        Ok(amount) => amount,
        Err(error) => return Ok(Err(invalid(error))),
    };
    let target_base_net = if source_native_net < 0 {
        match converted.mantissa.checked_neg() {
            Some(value) => value,
            None => return Ok(Err(invalid("negative target exceeds i128 range"))),
        }
    } else {
        converted.mantissa
    };
    let Some(delta) = target_base_net.checked_sub(current_carrying_net) else {
        return Ok(Err(invalid("revaluation delta exceeds i128 range")));
    };
    let mut legs = Vec::new();
    let mut base_totals = None;
    if delta != 0 {
        let Some(magnitude) = delta.checked_abs() else {
            return Ok(Err(invalid("adjustment magnitude exceeds i128 range")));
        };
        let side = if delta > 0 { Side::Debit } else { Side::Credit };
        let opposite = if delta > 0 { Side::Credit } else { Side::Debit };
        let amount = Amount::new(spec.base_unit, magnitude);
        for (account, side) in [
            (route.valuation_account, side),
            (route.unrealized_account, opposite),
        ] {
            let mut leg = LegPayload::simple(side, account, amount);
            leg.base_amount = Some(amount);
            if let Some(entity) = entity {
                leg.dimension_set = vec![(LEGAL_ENTITY_DIMENSION, entity)];
            }
            legs.push(leg);
        }
        base_totals = Some(BaseTotals {
            unit_id: spec.base_unit.0,
            debits: magnitude,
            credits: magnitude,
            fx_law_oid: FxLawId::PeriodEndRevaluation.oid(),
            rate_doc_oids: vec![request.rate_document],
            residual: None,
        });
    }
    let mut population_work = crate::carrying::CarryingPopulationWork::default();
    let item_allocation = if request.item_allocation {
        match items::population(
            db,
            cx,
            book,
            request,
            &spec,
            &route,
            at,
            date,
            entity,
            &entries,
            &unvalued,
            history.map(history::AuthenticatedHistory::index),
            source_native_net,
            source_base_net,
            prior_adjustment_net,
            target_base_net,
        )? {
            Ok(population) => {
                legs = population.legs;
                base_totals = population.totals;
                population_work = population.work;
                population.allocation
            }
            Err(refusal) => return Ok(Err(refusal)),
        }
    } else {
        None
    };
    population_work.release_lineage_entries_read = release_recognition.lineage_entries_read();
    if let Some(history) = history {
        history.carrying_work(population_work);
    }
    Ok(Ok(ObservedRevaluation {
        prepared: PreparedFxRevaluation {
            request: FxRevaluationRequest {
                entity,
                ..request.clone()
            },
            basis: FxRevaluationBasis {
                period: request.period.clone(),
                closing_date: date,
                observed_at: at,
                source_account: request.source_account,
                entity,
                routes_entry: routes.control_entry,
                routes_digest: routes.digest,
                rate_document: request.rate_document,
                rate_commit: evidence.doc_commit,
                source_digest: hash.finalize().0,
                item_allocation,
            },
            route,
            native_unit,
            base_unit: spec.base_unit,
            source_native_net,
            source_base_net,
            prior_adjustment_net,
            current_carrying_net,
            target_base_net,
            delta,
            legs,
            evidence,
            base_totals,
            population_work,
            history_work: RevaluationHistoryWork::default(),
        },
        verified_prefix,
        has_retained_adjustments,
    }))
}

fn reproduces(
    observed: &PreparedFxRevaluation,
    basis: &FxRevaluationBasis,
    proposal: &EntryPayload,
) -> bool {
    observed.reproduces_basis(basis)
        && observed.legs == proposal.legs
        && observed.base_totals == proposal.base_totals
        && !observed.is_noop()
        && proposal.evidence.contains(&observed.evidence)
}

/// The carrying fold consumes retained allocations only after every allocation
/// for this source independently reproduces both its selected and precommit
/// histories. The observer uses the inner item fold, so this is an ordered
/// audit, not recursive trust in earlier revaluation computations.
pub(crate) fn verify_item_history<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    source: VId,
    at: CommitSeq,
) -> Outcome<()> {
    // Replaying an allocation's earlier input prefixes cannot establish that
    // the caller's selected prefix still preserves every retained Entry.
    // Check that complete prefix as well, including unrelated Entry damage
    // and mutations that were subsequently restored.
    let verified_prefix = history::verify_prefix(db, cx, book, at)?;
    let mut adjustments = Vec::new();
    for row in vertices_at(db, at)? {
        cx.query()
            .checkpoint()
            .map_err(fgdb::WriteTxnError::Interrupted)?;
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let Some((entry, recorded)) = crate::post::read_entry_at(db, row.vid, at)? else {
            continue;
        };
        let Some((_, raw)) = entry
            .proposal
            .extensions
            .iter()
            .find(|(tag, _)| *tag == FX_REVALUATION_EXTENSION)
        else {
            continue;
        };
        let basis = FxRevaluationBasis::decode(raw)
            .map_err(|error| KernelError::Corrupt(error.to_string()))?;
        if basis.source_account == source && basis.item_allocation.is_some() {
            adjustments.push((recorded, row.vid, entry.proposal, basis));
        }
    }
    if adjustments.is_empty() {
        return Ok(Ok(()));
    }
    adjustments.sort_by_key(|(recorded, vid, _, _)| (*recorded, *vid));
    // Every prefix observed below lies inside the one just proven unchanged,
    // so the observations share its decoded entries. Each still checks its own
    // periods, chart, routes and rate.
    let history = history::AuthenticatedHistory::read_verified(db, cx, book, verified_prefix)?;
    let current = asupersync::Cx::current().ok_or_else(|| {
        KernelError::Corrupt("item allocation verification requires caller context".into())
    })?;
    let stripped = current.restrict::<asupersync::cx::cap::None>();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);
    for (recorded, _, proposal, basis) in adjustments {
        let request = FxRevaluationRequest {
            period: basis.period.clone(),
            source_account: source,
            rate_document: basis.rate_document,
            entity: basis.entity,
            item_allocation: true,
        };
        let before = CommitSeq(recorded.0.checked_sub(1).ok_or_else(|| {
            KernelError::Corrupt("item allocation was published at sequence zero".into())
        })?);
        if basis.observed_at > before {
            return Ok(Err(invalid(
                "item allocation observation does not precede publication",
            )));
        }
        for prefix in [basis.observed_at, before] {
            let prepared =
                match observe_using(db, cx, book, &request, prefix, &mut budget, Some(&history))? {
                    Ok(observed) => observed.prepared,
                    Err(refusal) => return Ok(Err(refusal)),
                };
            if !reproduces(&prepared, &basis, &proposal) {
                return Ok(Err(invalid(
                    "retained item allocation does not reproduce its complete original and publication source populations",
                )));
            }
        }
    }
    Ok(Ok(()))
}

/// Verify old source-bound adjustments in recorded order before exposing the
/// new result. Every old observation precedes that old publication. Earlier
/// adjustments in either fold have therefore already passed this loop; no
/// recursive call stack, opaque trusted marker, or caller amount is needed.
fn observe_verified<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    request: &FxRevaluationRequest,
    at: CommitSeq,
    budget: &mut ArithmeticBudget<'_, impl Sized>,
) -> Outcome<PreparedFxRevaluation> {
    let ObservedRevaluation {
        mut prepared,
        verified_prefix,
        has_retained_adjustments,
    } = match observe_using(db, cx, book, request, at, budget, None)? {
        Ok(observed) => observed,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if !has_retained_adjustments {
        cx.query()
            .checkpoint()
            .map_err(fgdb::WriteTxnError::Interrupted)?;
        return Ok(Ok(prepared));
    }
    let history = history::AuthenticatedHistory::read_verified(db, cx, book, verified_prefix)?;
    let mut adjustments = Vec::new();
    for (recorded_at, vid, entry) in
        history.adjustments(cx, prepared.route.valuation_account, at)?
    {
        cx.query()
            .checkpoint()
            .map_err(fgdb::WriteTxnError::Interrupted)?;
        if entry.proposal.class != EntryClass::REVALUATION {
            continue;
        }
        let basis = match recognized_adjustment(
            entry,
            *recorded_at,
            request.source_account,
            &prepared.route,
            prepared.base_unit,
        ) {
            Ok(basis) => basis,
            Err(refusal) => return Ok(Err(refusal)),
        };
        adjustments.push((*recorded_at, *vid, &entry.proposal, basis));
    }
    adjustments.sort_by_key(|(created_at, vid, _, _)| (*created_at, *vid));
    for publication in adjustments.chunk_by(|left, right| left.0 == right.0) {
        if publication.len() == 1 {
            continue;
        }
        let first = &publication[0].3;
        let mut entities = BTreeSet::new();
        if publication.iter().any(|(_, _, _, basis)| {
            basis.period != first.period
                || basis.closing_date != first.closing_date
                || basis.routes_entry != first.routes_entry
                || basis.routes_digest != first.routes_digest
                || basis.item_allocation.is_some() != first.item_allocation.is_some()
                || basis.entity.is_none_or(|entity| !entities.insert(entity))
        }) {
            return Err(KernelError::Corrupt(
                "same-publication adjustments of an FX account do not partition one period, route and valuation mode by entity"
                    .into(),
            ));
        }
    }
    for (recorded_at, _, proposal, basis) in adjustments {
        let prior_request = FxRevaluationRequest {
            period: basis.period.clone(),
            source_account: basis.source_account,
            rate_document: basis.rate_document,
            entity: basis.entity,
            item_allocation: basis.item_allocation.is_some(),
        };
        let before_publication = CommitSeq(recorded_at.0.checked_sub(1).ok_or_else(|| {
            KernelError::Corrupt("a retained revaluation has sequence zero".into())
        })?);
        for prefix in [basis.observed_at, before_publication] {
            let reproduced = match observe_using(
                db,
                cx,
                book,
                &prior_request,
                prefix,
                budget,
                Some(&history),
            )? {
                Ok(reproduced) => reproduced.prepared,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if !reproduces(&reproduced, &basis, proposal) {
                return Err(KernelError::Corrupt(
                    "a retained FX adjustment does not reproduce its original observation and publication basis".into(),
                ));
            }
        }
    }
    prepared.history_work = history.work();
    Ok(Ok(prepared))
}

/// Decode present provenance before any aggregate observation. Missing basis
/// is judged only after exact recorded-outcome recognition, preserving legacy
/// immutable retries without permitting a new caller-supplied revaluation.
pub(crate) fn admit(proposal: &EntryPayload) -> Result<Option<FxRevaluationBasis>, Refusal> {
    let Some((_, raw)) = proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == FX_REVALUATION_EXTENSION)
    else {
        return Ok(None);
    };
    if proposal.class != EntryClass::REVALUATION
        || proposal.schema_minor < EXTENSIONS_MINOR
        || proposal.extensions.len() != 1
        || !matches!(&proposal.origin, EntryOrigin::Intent { intent_kind: 1, .. })
        || proposal.control.is_some()
        || proposal.pending.is_some()
        || !proposal.supersession.is_empty()
        || proposal.legs.iter().any(|leg| !leg.settles.is_empty())
    {
        return Err(invalid(
            "revaluation provenance is valid only on its intrinsic Revaluation PostEntry",
        ));
    }
    let basis = FxRevaluationBasis::decode(raw).map_err(invalid)?;
    if proposal.effective_date != basis.closing_date
        || proposal
            .effective_period
            .as_ref()
            .map(|period| period.code.as_str())
            != Some(basis.period.as_str())
    {
        return Err(invalid(
            "the entry's period or date differs from its retained revaluation basis",
        ));
    }
    Ok(Some(basis))
}

pub(crate) fn missing_basis() -> Refusal {
    unsupported(
        "a new Revaluation requires the native source-bound computation basis; arbitrary caller balances or balanced legs are not admitted",
    )
}

/// A new Revaluation computed from its source. An exact Reversal is not one:
/// it inherits its target's valuation and computes nothing (fa-pen1).
pub(crate) fn is_source_bound(proposal: &EntryPayload) -> bool {
    proposal.class != EntryClass::REVERSAL
        && (proposal
            .base_totals
            .as_ref()
            .is_some_and(|totals| totals.fx_law_oid == FxLawId::PeriodEndRevaluation.oid())
            || proposal
                .base_totals
                .as_ref()
                .is_some_and(|totals| totals.fx_law_oid == FxLawId::PeriodEndItemRevaluation.oid())
            || proposal
                .extensions
                .iter()
                .any(|(tag, _)| *tag == FX_REVALUATION_EXTENSION))
}

/// The exact Reversal of a PeriodEndItemRevaluation (fa-pen1). It inherits
/// its target's law, Rate evidence and item allocation; whether it is
/// admissible depends on the current carrying value of every item it valued.
pub(crate) fn is_item_reversal(proposal: &EntryPayload) -> bool {
    proposal.class == EntryClass::REVERSAL && valued_by_item_law(proposal)
}

/// A PeriodEndItemRevaluation itself: the one Revaluation the Reverses
/// admission lets through to the item checks (fa-pen1).
pub(crate) fn is_item_revaluation(proposal: &EntryPayload) -> bool {
    proposal.class == EntryClass::REVALUATION && valued_by_item_law(proposal)
}

fn valued_by_item_law(proposal: &EntryPayload) -> bool {
    proposal
        .base_totals
        .as_ref()
        .is_some_and(|totals| totals.fx_law_oid == FxLawId::PeriodEndItemRevaluation.oid())
}

/// The exact undo of an item revaluation outside a single direct posting.
pub(crate) fn unsupported_undo_batch() -> Refusal {
    unsupported(
        "the exact Reversal of an item revaluation reads every item it valued and posts on its own, outside a batch, draft or replacement pair; run `fa reverse <vid> --reason DataEntryError` by itself",
    )
}

pub(crate) fn unsupported_batch() -> Refusal {
    unsupported(
        "source-bound revaluations compose only in native batches or drafts of independent intrinsic Revaluation entries; a shared source and valuation account require distinct legal entities under one period, route and valuation mode; nonapplying Original or Adjusting companions must stay outside every source and valuation account, and revaluation offsets must stay outside other sources' protected accounts",
    )
}

pub(crate) fn validate_post<V: Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    basis: &FxRevaluationBasis,
) -> Outcome<()> {
    if basis.observed_at > txn.basis()
        || proposal
            .effective_period
            .as_ref()
            .is_none_or(|period| period.calendar != book.calendar.id)
    {
        return Ok(Err(changed(
            "the retained revaluation basis is outside this period or snapshot",
        )));
    }
    // QueryCx installs the caller's restricted runtime context. The arithmetic
    // meter inherits its cancellation, has no effects and is strictly bounded;
    // no detached context or fresh runtime is created by the kernel.
    cx.query().with_restriction(|| {
        let current = asupersync::Cx::current().ok_or_else(|| KernelError::Corrupt("revaluation arithmetic requires the installed caller context".into()))?;
        let arithmetic = current.restrict::<asupersync::cx::cap::None>();
        let mut budget = ArithmeticBudget::new(&arithmetic, BudgetLimits::uniform(1_000_000, 0), 4096);
        let request = FxRevaluationRequest { period: basis.period.clone(), source_account: basis.source_account, rate_document: basis.rate_document, entity: basis.entity, item_allocation: basis.item_allocation.is_some() };
        for at in [basis.observed_at, txn.basis()] {
            let observed = match observe_verified(db, cx, book, &request, at, &mut budget)? { Ok(observed) => observed, Err(refusal) => return Ok(Err(refusal)) };
            if !reproduces(&observed, basis, proposal) { return Ok(Err(changed("the Revaluation entry does not reproduce its original and current cumulative exposure, carrying basis, rate and routes"))); }
        }
        let _rate = txn.vertex(db, document_vid(&basis.rate_document))?;
        let _routes = txn.vertex(db, basis.routes_entry)?;
        let _root = txn.vertex_scalar(db, book_root(), property::FA_PAYLOAD)?;
        Ok(Ok(()))
    })
}
