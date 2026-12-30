//! Governed journal-derived current-rate FX translation, CTA deconsolidation
//! recycling plans, and temporal-method FX remeasurement (plan §12.4,
//! `ASC 830-30 / IAS 21.39` and `ASC 830-10-45-17 / IAS 21.23`, bead `fa-q3cx`).
//!
//! Every balance is folded directly from immutable journal entries at a fixed
//! `(known_at, period)` coordinate under current whole-book read authority, and
//! every FX rate comes strictly from governed, unredacted `Rate` documents.
//! Every returned statement or remeasurement run is immediately replayed
//! byte-for-byte through [`verify_translation_certificate`] or
//! [`verify_remeasurement_certificate`] before returning.
//!
//! Proposed CTA recycling and remeasurement entries produced by
//! [`plan_cta_deconsolidation_recycling`] and [`plan_remeasurement_entry`] are
//! review calculations only — they publish nothing. Native kernel posting
//! admission for `TranslationCurrentRate` and `RemeasurementTemporal` remains
//! separately gated until the kernel can independently reproduce complete
//! source populations and cumulative carryover state inside a commit.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_journal::DocumentRead;
use fa_journal::refusal::{Refusal, code, exit};
use fa_journal::rows::{AccountRow, PeriodRow};
use fa_model::{
    AccountType, EntryClass, EntryOrigin, EntryPayload, Id128, LEGAL_ENTITY_DIMENSION, Oid,
    PeriodRef, domain_digest, entity_value_vid, limits::MAX_IDEMPOTENCY_KEY_BYTES, period_vid,
};
use fa_money::rate::ArithmeticBudget;
use fa_money::{Amount, Side, UnitId, UnitKind};
use fa_policy::{Capability, Observes, Reach};
use fa_time::{DateDay, PeriodKind};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::{AsyncBook, BookError, FX_RATE_MIME, FxRateDocument, Outcome};

pub use fa_registers::fx::{
    CtaRollForwardSchedule, RemeasurementBasis, RemeasurementInputLine, RemeasurementLineResult,
    RemeasurementRunResult, TranslatedStatement, TranslationInputLine, TranslationItemKind,
    TranslationLineResult, plan_cta_deconsolidation_recycling, plan_remeasurement_entry,
    remeasure_temporal, translate_current_rate, verify_remeasurement_certificate,
    verify_translation_certificate,
};

/// Historical origination metadata for one contributed-equity account under
/// current-rate translation (`ASC 830-30 / IAS 21.39`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EquityLayerSpec {
    pub originating_date: DateDay,
    pub is_current_period_activity: bool,
}

/// Optional review-only CTA deconsolidation recycling plan parameters
/// (`ASC 830-30-40-1 / IAS 21.48`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtaRecyclingPlanSpec {
    pub cta_account: VId,
    pub disposal_gain_loss_account: VId,
    pub idempotency_key: String,
    pub description: Option<String>,
}

/// Governed request for journal-derived current-rate FX translation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxTranslationRequest {
    pub period: String,
    pub reporting_unit: UnitId,
    pub closing_rate_document: Oid,
    pub average_rate_document: Oid,
    pub historical_rate_documents: Vec<Oid>,
    pub entity: Option<String>,
    pub known_at: Option<CommitSeq>,
    pub prior_retained_earnings_functional: i128,
    pub prior_retained_earnings_reporting: i128,
    pub prior_cumulative_cta_credit: i128,
    pub retained_earnings_accounts: BTreeSet<VId>,
    pub equity_dates: BTreeMap<VId, EquityLayerSpec>,
    pub dividend_dates: BTreeMap<VId, DateDay>,
    pub recycle_cta: Option<CtaRecyclingPlanSpec>,
}

/// Self-replayed current-rate FX translation output and optional CTA recycling
/// proposal (review only; publishes nothing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxTranslationOutcome {
    pub known_at: CommitSeq,
    pub entity: Option<String>,
    pub statement: TranslatedStatement,
    pub closing_rate_document: Oid,
    pub average_rate_document: Oid,
    pub historical_rate_documents: Vec<Oid>,
    pub verified: bool,
    pub recycling_proposal: Option<EntryPayload>,
    pub recycling_proposal_digest: Option<[u8; 32]>,
}

/// Optional review-only temporal remeasurement entry plan parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemeasurementEntryPlanSpec {
    pub adjustment_account: VId,
    pub gain_loss_account: VId,
    pub idempotency_key: String,
    pub description: Option<String>,
}

/// Governed request for journal-derived temporal-method FX remeasurement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxRemeasurementRequest {
    pub period: String,
    pub record_unit: UnitId,
    pub closing_rate_document: Oid,
    pub average_rate_document: Oid,
    pub historical_rate_documents: Vec<Oid>,
    pub entity: Option<String>,
    pub known_at: Option<CommitSeq>,
    pub prior_retained_earnings_record: i128,
    pub prior_retained_earnings_functional: i128,
    pub prior_cumulative_remeasurement_gain_credit: i128,
    pub retained_earnings_accounts: BTreeSet<VId>,
    pub non_monetary_dates: BTreeMap<VId, DateDay>,
    pub historical_cost_dates: BTreeMap<VId, DateDay>,
    pub plan_entry: Option<RemeasurementEntryPlanSpec>,
}

/// Self-replayed temporal-method FX remeasurement output and optional proposed
/// gain/loss entry (review only; publishes nothing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxRemeasurementOutcome {
    pub known_at: CommitSeq,
    pub entity: Option<String>,
    pub run: RemeasurementRunResult,
    /// The earlier precision versions of the record unit that balances were
    /// read in, and how each was lifted to it. Empty when there were none.
    pub unit_conversions: Vec<fa_registers::UnitVersionConversion>,
    pub closing_rate_document: Oid,
    pub average_rate_document: Oid,
    pub historical_rate_documents: Vec<Oid>,
    pub verified: bool,
    pub entry_proposal: Option<EntryPayload>,
    pub entry_proposal_digest: Option<[u8; 32]>,
}

fn structure_refusal(message: impl Into<String>, fix: impl Into<String>) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        message.into(),
        "plan §12.4, registries/fx_laws.toml",
        fix.into(),
    )
}

fn overflow_refusal(what: &'static str) -> Refusal {
    Refusal::new(
        code::LIMIT_CEILING,
        exit::REFUSAL,
        format!("FX translation/remeasurement arithmetic overflow in {what}"),
        "plan §4.4, §6.1, FA-INV-06 (every exact amount must fit i128)",
        "narrow the reporting scope so each account balance fits the registered amount range",
    )
}

fn signed_net(debits: i128, credits: i128) -> Result<Option<(Side, i128)>, Refusal> {
    let diff = debits
        .checked_sub(credits)
        .ok_or_else(|| overflow_refusal("account net balance"))?;
    if diff == 0 {
        return Ok(None);
    }
    let mag = diff
        .checked_abs()
        .ok_or_else(|| overflow_refusal("account net magnitude"))?;
    let side = if diff > 0 { Side::Debit } else { Side::Credit };
    Ok(Some((side, mag)))
}

fn accumulate_functional_stock(
    cells: &[fa_registers::fx::FunctionalStockCell],
    entity: Option<&str>,
    unit: UnitId,
) -> Result<BTreeMap<VId, (i128, i128)>, Refusal> {
    let mut totals: BTreeMap<VId, (i128, i128)> = BTreeMap::new();
    for cell in cells {
        if cell.key.unit_id != unit.0 {
            continue;
        }
        if let Some(selected) = entity
            && cell.key.entity.as_deref() != Some(selected)
        {
            continue;
        }
        let slot = totals.entry(cell.key.account).or_insert((0, 0));
        slot.0 = slot
            .0
            .checked_add(cell.debits)
            .ok_or_else(|| overflow_refusal("functional stock debit total"))?;
        slot.1 = slot
            .1
            .checked_add(cell.credits)
            .ok_or_else(|| overflow_refusal("functional stock credit total"))?;
    }
    Ok(totals)
}

fn accumulate_functional_activity(
    cells: &[fa_registers::fx::FunctionalCell],
    entity: Option<&str>,
    unit: UnitId,
) -> Result<BTreeMap<VId, (i128, i128)>, Refusal> {
    let mut totals: BTreeMap<VId, (i128, i128)> = BTreeMap::new();
    for cell in cells {
        if cell.key.unit_id != unit.0 {
            continue;
        }
        if let Some(selected) = entity
            && cell.key.entity.as_deref() != Some(selected)
        {
            continue;
        }
        let slot = totals.entry(cell.key.account).or_insert((0, 0));
        slot.0 = slot
            .0
            .checked_add(cell.debits)
            .ok_or_else(|| overflow_refusal("functional activity debit total"))?;
        slot.1 = slot
            .1
            .checked_add(cell.credits)
            .ok_or_else(|| overflow_refusal("functional activity credit total"))?;
    }
    Ok(totals)
}

/// What each account holds in `unit`. A balance in an earlier precision
/// version of `unit` counts at its journaled scale conversion, which is added
/// to `conversions`, as in a trial balance. One in a later version cannot be
/// stated in `unit`, and is refused rather than left out (plan §4.4).
fn accumulate_entity_balances(
    cells: &[fa_registers::entity::EntityBalance],
    entity: Option<&str>,
    unit: UnitId,
    evolution: &fa_journal::UnitEvolutionState,
    conversions: &mut BTreeMap<UnitId, fa_registers::UnitVersionConversion>,
) -> Outcome<BTreeMap<VId, (i128, i128)>> {
    let version = |id: UnitId| evolution.units.get(id).map(|unit| unit.version);
    let counted: Vec<_> = cells
        .iter()
        .filter(|cell| evolution.units.same_family(UnitId(cell.unit_id), unit))
        .filter(|cell| entity.is_none_or(|selected| cell.entity.as_deref() == Some(selected)))
        .collect();
    // The newest version held is the one that can state them all.
    let newest = counted
        .iter()
        .map(|cell| UnitId(cell.unit_id))
        .max_by_key(|held| version(*held));
    if let Some(held) = newest.filter(|held| version(*held) > version(unit)) {
        return Ok(Err(newer_version_refusal(&evolution.units, held, unit)));
    }
    let mut totals: BTreeMap<VId, (i128, i128)> = BTreeMap::new();
    for cell in counted {
        let held = UnitId(cell.unit_id);
        let factor = if held == unit {
            1
        } else if let Some(known) = conversions.get(&held) {
            known.factor
        } else {
            let conversion = fa_registers::UnitVersionConversion::between(evolution, held, unit)?;
            let factor = conversion.factor;
            conversions.insert(held, conversion);
            factor
        };
        let slot = totals.entry(cell.account).or_insert((0, 0));
        for (total, amount, what) in [
            (&mut slot.0, cell.debits, "entity debit total"),
            (&mut slot.1, cell.credits, "entity credit total"),
        ] {
            let Some(sum) = amount
                .checked_mul(factor)
                .and_then(|lifted| total.checked_add(lifted))
            else {
                return Ok(Err(overflow_refusal(what)));
            };
            *total = sum;
        }
    }
    Ok(Ok(totals))
}

/// The refusal of a remeasurement stated in `unit` while the book holds
/// balances in later precision versions of it, the newest being `held`.
fn newer_version_refusal(units: &fa_money::UnitRegistry, held: UnitId, unit: UnitId) -> Refusal {
    let spelled = |id: UnitId| {
        units.get(id).map_or_else(
            || format!("unit {}", id.0),
            |unit| format!("{}@v{}", unit.code, unit.version),
        )
    };
    let (held, unit) = (spelled(held), spelled(unit));
    Refusal::new(
        code::UNIT_SUPERSEDED,
        exit::REFUSAL,
        format!(
            "the book holds balances in {held} by the end of the period, and {unit} is too coarse to state them"
        ),
        "plan §4.4 (a balance over several precision versions of a unit is stated in the latest); §12.4",
        format!("remeasure with --record-unit {held}"),
    )
    .at("record_unit", unit)
}

fn resolve_entity(
    spec: &fa_journal::genesis::BookSpec,
    requested: Option<&str>,
) -> Result<Option<String>, Refusal> {
    match requested {
        Some(code) => {
            if spec.entities.iter().any(|entity| entity.code == code) {
                Ok(Some(code.to_string()))
            } else {
                Err(structure_refusal(
                    format!("legal entity `{code}` is not registered on this book"),
                    "supply a registered legal entity code with --entity",
                ))
            }
        }
        None => match spec.entities.as_slice() {
            [] => Ok(None),
            [only] => Ok(Some(only.code.clone())),
            _ => Err(structure_refusal(
                "multi-entity book requires an explicit --entity selector for FX translation/remeasurement",
                "supply --entity <legal-entity-code> to select one legal entity",
            )),
        },
    }
}

fn entity_dimensions(book_id: Id128, entity: Option<&str>) -> Vec<(u32, VId)> {
    entity
        .map(|code| vec![(LEGAL_ENTITY_DIMENSION, entity_value_vid(book_id, code))])
        .unwrap_or_default()
}

fn require_leaf_account<'a>(
    chart: &'a BTreeMap<VId, AccountRow>,
    at: CommitSeq,
    vid: VId,
    role: &str,
) -> Result<&'a AccountRow, Refusal> {
    let Some(account) = chart.get(&vid) else {
        return Err(Refusal::unknown_account(vid, at));
    };
    if !account.is_leaf {
        return Err(structure_refusal(
            format!(
                "{role} account `{}` is a summary account, not a leaf",
                account.code
            ),
            "choose a posting leaf account code",
        ));
    }
    Ok(account)
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    fn authorize_fx_translation_read(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<CommitSeq> {
        let mut reach = Reach::whole_book(true);
        if let Some(at) = known_at {
            reach.observes = Observes::At(at);
        }
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context().book_id)
            .and_then(|()| fa_policy::reach(capability, &reach, None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|current| current.at()))
        })
    }

    async fn read_governed_rate_doc(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        selected: CommitSeq,
        oid: Oid,
        label: &str,
    ) -> Outcome<FxRateDocument> {
        let visible = self.query(cx, |db, _book| {
            let exists = db
                .vertex_at(fa_journal::evidence::document_vid(&oid), selected)
                .map_err(fa_journal::KernelError::from)?
                .is_some_and(|row| row.labels.contains(&fa_model::symbols::label::DOCUMENT));
            Ok(exists)
        })?;
        if !visible {
            return Ok(Err(Refusal::new(
                code::EVIDENCE_UNKNOWN,
                exit::REFUSAL,
                format!(
                    "the selected {label} Rate document did not exist at recorded sequence {}",
                    selected.0
                ),
                "plan §7.1 / §12.4 (bitemporal visibility: historical queries cannot observe later-recorded Rate documents)",
                "select a Rate document recorded on or before --as-known-at, or query HEAD",
            )));
        }
        let mut reach = Reach::whole_book(true);
        reach.observes = Observes::At(selected);
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        let document = match query
            .with_restriction_async(fa_journal::read_document_for_with(
                &mut self.db,
                cx,
                &self.context,
                capability,
                &reach,
                &self.blobs,
                oid,
                |_| Ok(()),
            ))
            .await?
        {
            Ok(DocumentRead::Full(document)) => document,
            Ok(DocumentRead::Redacted(_)) => {
                return Ok(Err(Refusal::new(
                    code::CAPABILITY,
                    exit::SAFETY,
                    format!(
                        "FX translation/remeasurement requires the complete retained {label} Rate document"
                    ),
                    "plan §6.4 / §9.6 (governed source bytes)",
                    "use a capability permitted to read the complete Rate under its governing redaction contract",
                )));
            }
            Err(refusal) => return Ok(Err(refusal)),
        };
        if document.book_id != self.context().book_id
            || document.kind != fa_journal::fx::RATE_DOCUMENT_KIND
            || document.mime != FX_RATE_MIME
            || document.oid() != oid
        {
            return Ok(Err(structure_refusal(
                format!("the selected {label} source is not this book's canonical Rate document"),
                "retain a canonical Rate document with `fa fx rate add` and select its D:oid",
            )));
        }
        let rate = match FxRateDocument::decode(&document.bytes) {
            Ok(rate) => rate,
            Err(refusal) => return Ok(Err(refusal)),
        };
        for (field, unit_id) in [
            ("base_unit", rate.base_unit),
            ("quote_unit", rate.quote_unit),
        ] {
            if !self
                .context()
                .units
                .get(unit_id)
                .is_some_and(|unit| matches!(unit.kind, UnitKind::Currency { .. }))
            {
                return Ok(Err(structure_refusal(
                    format!(
                        "{label} FX rate {field} {} must name a registered currency unit",
                        unit_id.0
                    ),
                    "upload a canonical Rate document over registered currency units",
                )));
            }
        }
        match rate.oid(self.context().book_id) {
            Ok(expected) if expected == oid => Ok(Ok(rate)),
            Ok(_) => Ok(Err(structure_refusal(
                format!(
                    "the selected {label} Rate document bytes do not hash to their retained OID"
                ),
                "retain a canonical Rate document with `fa fx rate add` and select its D:oid",
            ))),
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    /// Fold journal-derived balances at `(known_at, period)` and execute
    /// current-rate FX translation (`ASC 830-30 / IAS 21.39`, plan §12.4),
    /// self-replaying the certificate via [`verify_translation_certificate`].
    ///
    /// When `request.recycle_cta` is supplied, also builds a review-only
    /// deconsolidation CTA recycling proposal via
    /// [`plan_cta_deconsolidation_recycling`]. Publishes nothing.
    pub async fn translate_fx_period(
        &mut self,
        cx: &PurposeContexts,
        request: &FxTranslationRequest,
        capability: &Capability,
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<FxTranslationOutcome> {
        let head = match self.authorize_fx_translation_read(
            cx,
            capability.holder(),
            capability,
            request.known_at,
        )? {
            Ok(head) => head,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let selected = request.known_at.unwrap_or(head);
        if selected > head {
            return Ok(Err(structure_refusal(
                "FX translation cannot select a future recorded sequence",
                "select HEAD or an existing recorded sequence",
            )));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) =
            self.authorize_fx_translation_read(cx, capability.holder(), capability, Some(selected))?
        {
            return Ok(Err(refusal));
        }

        let closing_doc = match self
            .read_governed_rate_doc(
                cx,
                capability,
                selected,
                request.closing_rate_document,
                "closing",
            )
            .await?
        {
            Ok(doc) => doc,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let average_doc = match self
            .read_governed_rate_doc(
                cx,
                capability,
                selected,
                request.average_rate_document,
                "average",
            )
            .await?
        {
            Ok(doc) => doc,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut historical_docs = Vec::with_capacity(request.historical_rate_documents.len());
        for oid in &request.historical_rate_documents {
            match self
                .read_governed_rate_doc(cx, capability, selected, *oid, "historical")
                .await?
            {
                Ok(doc) => historical_docs.push(doc),
                Err(refusal) => return Ok(Err(refusal)),
            }
        }

        let computed = self.query(cx, |db, book| {
            let historical = crate::certificate::context_at(db, book, selected)?;
            let book = historical.book();
            fa_journal::entry_history::verify_entry_history(db, cx, book, Some(selected))?;

            let period_row = db
                .vertex_at(period_vid(&book.calendar.id, &request.period), selected)
                .map_err(fa_journal::KernelError::from)?
                .filter(|row| row.labels.contains(&fa_model::symbols::label::PERIOD))
                .map(|row| PeriodRow::decode(&row))
                .transpose()?;
            let Some(period) = period_row else {
                return Ok(Err(Refusal::unknown_period(&request.period, selected)));
            };
            if period.kind != PeriodKind::Normal {
                return Ok(Err(structure_refusal(
                    format!("FX translation requires a Normal fiscal period, but `{}` is {:?}", period.code, period.kind),
                    "select a Normal fiscal period with --period",
                )));
            }
            if period.end <= period.start {
                return Err(BookError::Kernel(fa_journal::KernelError::Corrupt(format!(
                    "period `{}` has non-positive half-open range",
                    period.code
                ))));
            }
            let period_end = period.end.pred().map_err(|err| {
                BookError::Kernel(fa_journal::KernelError::Corrupt(err.to_string()))
            })?;

            let spec = fa_journal::genesis::read_book_spec_at(db, selected)?
                .ok_or_else(|| BookError::Kernel(fa_journal::KernelError::Corrupt(
                    "no book spec on the root".into(),
                )))?;
            let entity = match resolve_entity(&spec, request.entity.as_deref()) {
                Ok(entity) => entity,
                Err(refusal) => return Ok(Err(refusal)),
            };

            let chart = fa_journal::chart::read_at(db, book, selected)?;
            let accounts = chart.accounts();

            for &vid in &request.retained_earnings_accounts {
                let Some(row) = accounts.get(&vid) else {
                    return Ok(Err(Refusal::unknown_account(vid, selected)));
                };
                if AccountType(row.account_type) != AccountType::EQUITY {
                    return Ok(Err(structure_refusal(
                        format!("--retained-earnings account `{}` is not an Equity account", row.code),
                        "only Equity accounts take --retained-earnings",
                    )));
                }
                if request.equity_dates.contains_key(&vid) || request.dividend_dates.contains_key(&vid) {
                    return Ok(Err(structure_refusal(
                        format!(
                            "account `{}` cannot be listed as retained earnings and also given an equity or dividend date",
                            row.code
                        ),
                        "classify each equity account in at most one role",
                    )));
                }
            }
            for &vid in request.equity_dates.keys() {
                let Some(row) = accounts.get(&vid) else {
                    return Ok(Err(Refusal::unknown_account(vid, selected)));
                };
                if AccountType(row.account_type) != AccountType::EQUITY {
                    return Ok(Err(structure_refusal(
                        format!("--equity-date account `{}` is not an Equity account", row.code),
                        "only Equity accounts take --equity-date",
                    )));
                }
                if request.dividend_dates.contains_key(&vid) {
                    return Ok(Err(structure_refusal(
                        format!("account `{}` cannot be both contributed equity and a dividend account", row.code),
                        "classify each equity account once",
                    )));
                }
            }
            for &vid in request.dividend_dates.keys() {
                let Some(row) = accounts.get(&vid) else {
                    return Ok(Err(Refusal::unknown_account(vid, selected)));
                };
                if AccountType(row.account_type) != AccountType::EQUITY {
                    return Ok(Err(structure_refusal(
                        format!("--dividend-account `{}` is not an Equity account", row.code),
                        "only Equity accounts take --dividend-account",
                    )));
                }
            }

            let stock = fa_registers::fx::fold_functional_stock(db, book, period_end, Some(selected))?;
            let activity = fa_registers::fx::fold_period_functional_excluding_classes(
                db,
                book,
                &request.period,
                Some(selected),
                &[EntryClass::CLOSING],
            )?;

            let functional_unit = spec.base_unit;
            let stock_totals = match accumulate_functional_stock(
                &stock.cells,
                entity.as_deref(),
                functional_unit,
            ) {
                Ok(map) => map,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let activity_totals = match accumulate_functional_activity(
                &activity.cells,
                entity.as_deref(),
                functional_unit,
            ) {
                Ok(map) => map,
                Err(refusal) => return Ok(Err(refusal)),
            };

            let mut ordered: Vec<&AccountRow> = accounts.values().collect();
            ordered.sort_by(|left, right| left.code.cmp(&right.code).then(left.vid.cmp(&right.vid)));

            let mut lines: Vec<TranslationInputLine> = Vec::new();
            for row in ordered {
                let kind_type = AccountType(row.account_type);
                match kind_type {
                    AccountType::ASSET => {
                        if let Some(&(dr, cr)) = stock_totals.get(&row.vid)
                            && let Some((side, mag)) = match signed_net(dr, cr) {
                                Ok(v) => v,
                                Err(refusal) => return Ok(Err(refusal)),
                            }
                        {
                            lines.push(TranslationInputLine {
                                account: row.vid,
                                kind: TranslationItemKind::Asset,
                                side,
                                functional_amount: Amount::new(functional_unit, mag),
                                is_current_period_activity: false,
                                transaction_amount: None,
                            });
                        }
                    }
                    AccountType::LIABILITY => {
                        if let Some(&(dr, cr)) = stock_totals.get(&row.vid)
                            && let Some((side, mag)) = match signed_net(dr, cr) {
                                Ok(v) => v,
                                Err(refusal) => return Ok(Err(refusal)),
                            }
                        {
                            lines.push(TranslationInputLine {
                                account: row.vid,
                                kind: TranslationItemKind::Liability,
                                side,
                                functional_amount: Amount::new(functional_unit, mag),
                                is_current_period_activity: false,
                                transaction_amount: None,
                            });
                        }
                    }
                    AccountType::EQUITY => {
                        if request.retained_earnings_accounts.contains(&row.vid) {
                            continue;
                        }
                        if let Some(&declaration_date) = request.dividend_dates.get(&row.vid) {
                            if let Some(&(dr, cr)) = activity_totals.get(&row.vid)
                                && let Some((side, mag)) = match signed_net(dr, cr) {
                                    Ok(v) => v,
                                    Err(refusal) => return Ok(Err(refusal)),
                                }
                            {
                                lines.push(TranslationInputLine {
                                    account: row.vid,
                                    kind: TranslationItemKind::Dividend { declaration_date },
                                    side,
                                    functional_amount: Amount::new(functional_unit, mag),
                                    is_current_period_activity: true,
                                    transaction_amount: None,
                                });
                            }
                        } else if let Some(&(dr, cr)) = stock_totals.get(&row.vid)
                            && let Some((side, mag)) = match signed_net(dr, cr) {
                                Ok(v) => v,
                                Err(refusal) => return Ok(Err(refusal)),
                            }
                        {
                            let Some(layer) = request.equity_dates.get(&row.vid) else {
                                return Ok(Err(structure_refusal(
                                    format!(
                                        "equity account `{}` has a non-zero balance and requires an explicit origination date",
                                        row.code
                                    ),
                                    format!(
                                        "pass --equity-date {}=YYYY-MM-DD[:current], --retained-earnings {}, or --dividend-account {}=YYYY-MM-DD",
                                        row.code, row.code, row.code
                                    ),
                                )));
                            };
                            lines.push(TranslationInputLine {
                                account: row.vid,
                                kind: TranslationItemKind::ContributedEquity {
                                    originating_date: layer.originating_date,
                                },
                                side,
                                functional_amount: Amount::new(functional_unit, mag),
                                is_current_period_activity: layer.is_current_period_activity,
                                transaction_amount: None,
                            });
                        }
                    }
                    AccountType::REVENUE => {
                        if let Some(&(dr, cr)) = activity_totals.get(&row.vid)
                            && let Some((side, mag)) = match signed_net(dr, cr) {
                                Ok(v) => v,
                                Err(refusal) => return Ok(Err(refusal)),
                            }
                        {
                            lines.push(TranslationInputLine {
                                account: row.vid,
                                kind: TranslationItemKind::Revenue,
                                side,
                                functional_amount: Amount::new(functional_unit, mag),
                                is_current_period_activity: true,
                                transaction_amount: None,
                            });
                        }
                    }
                    AccountType::EXPENSE => {
                        if let Some(&(dr, cr)) = activity_totals.get(&row.vid)
                            && let Some((side, mag)) = match signed_net(dr, cr) {
                                Ok(v) => v,
                                Err(refusal) => return Ok(Err(refusal)),
                            }
                        {
                            lines.push(TranslationInputLine {
                                account: row.vid,
                                kind: TranslationItemKind::Expense,
                                side,
                                functional_amount: Amount::new(functional_unit, mag),
                                is_current_period_activity: true,
                                transaction_amount: None,
                            });
                        }
                    }
                    _ => {}
                }
            }

            let statement = match translate_current_rate(
                budget,
                &period.code,
                period_end,
                functional_unit,
                request.reporting_unit,
                &lines,
                &closing_doc,
                &average_doc,
                &historical_docs,
                request.prior_retained_earnings_functional,
                request.prior_retained_earnings_reporting,
                request.prior_cumulative_cta_credit,
                &book.units,
            ) {
                Ok(stmt) => stmt,
                Err(refusal) => return Ok(Err(refusal)),
            };

            if let Err(refusal) = verify_translation_certificate(
                budget,
                &statement,
                &lines,
                &closing_doc,
                &average_doc,
                &historical_docs,
                request.prior_retained_earnings_functional,
                &book.units,
            ) {
                return Ok(Err(refusal));
            }

            if let Some(plan_spec) = &request.recycle_cta {
                if let Err(refusal) =
                    require_leaf_account(accounts, selected, plan_spec.cta_account, "CTA")
                {
                    return Ok(Err(refusal));
                }
                if let Err(refusal) = require_leaf_account(
                    accounts,
                    selected,
                    plan_spec.disposal_gain_loss_account,
                    "disposal gain/loss",
                ) {
                    return Ok(Err(refusal));
                }
                if plan_spec.cta_account == plan_spec.disposal_gain_loss_account {
                    return Ok(Err(structure_refusal(
                        "CTA account and disposal gain/loss account must be distinct",
                        "pass distinct leaf account codes to --cta-account and --disposal-account",
                    )));
                }
                if plan_spec.idempotency_key.trim().is_empty()
                    || plan_spec.idempotency_key.len() > MAX_IDEMPOTENCY_KEY_BYTES
                {
                    return Ok(Err(structure_refusal(
                        format!(
                            "CTA recycling plan --key must be 1..={MAX_IDEMPOTENCY_KEY_BYTES} bytes"
                        ),
                        "supply a non-empty --key within the idempotency key byte ceiling",
                    )));
                }
            }

            Ok(Ok((period, period_end, entity, statement)))
        })?;

        let (period, period_end, entity, statement) = match computed {
            Ok(parts) => parts,
            Err(refusal) => return Ok(Err(refusal)),
        };

        let (recycling_proposal, recycling_proposal_digest) =
            if let Some(plan_spec) = &request.recycle_cta {
                let book_id = self.context().book_id;
                let principal = capability.holder();
                let desc = plan_spec.description.clone().unwrap_or_else(|| {
                    format!("CTA deconsolidation recycling for {}", period.code)
                });
                let sealed = self.seal_text(cx, &desc)?;
                let template = EntryPayload {
                    schema_minor: 0,
                    book_id,
                    branch_id: Id128::TRUNK,
                    class: EntryClass::RECLASSIFICATION,
                    effective_date: period_end,
                    document_date: None,
                    description: sealed,
                    effective_period: Some(PeriodRef {
                        calendar: self.context().calendar.id.clone(),
                        code: period.code.clone(),
                    }),
                    legs: Vec::new(),
                    control: None,
                    unit_totals: Vec::new(),
                    base_totals: None,
                    idempotency_key: plan_spec.idempotency_key.as_bytes().to_vec(),
                    origin: EntryOrigin::Intent {
                        intent_oid: Oid(domain_digest(
                            b"fa:intent:v1",
                            &[
                                &book_id.0,
                                &principal.0.to_le_bytes(),
                                plan_spec.idempotency_key.as_bytes(),
                            ],
                        )),
                        intent_kind: 1,
                    },
                    principal_ref: principal,
                    session_ref: None,
                    evidence: Vec::new(),
                    supersession: Vec::new(),
                    pending: None,
                    external_ids: Vec::new(),
                    extensions: Vec::new(),
                    tags: Vec::new(),
                };
                let dims = entity_dimensions(book_id, entity.as_deref());
                let planned = match plan_cta_deconsolidation_recycling(
                    template,
                    &statement,
                    plan_spec.cta_account,
                    plan_spec.disposal_gain_loss_account,
                    &closing_doc,
                    dims,
                    &self.context().units,
                ) {
                    Ok(proposal) => proposal,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                let digest = planned.proposal_digest().map_err(|err| {
                    BookError::Kernel(fa_journal::KernelError::Corrupt(err.to_string()))
                })?;
                (Some(planned), Some(digest))
            } else {
                (None, None)
            };

        if let Err(refusal) =
            self.authorize_fx_translation_read(cx, capability.holder(), capability, Some(selected))?
        {
            return Ok(Err(refusal));
        }

        Ok(Ok(FxTranslationOutcome {
            known_at: selected,
            entity,
            statement,
            closing_rate_document: request.closing_rate_document,
            average_rate_document: request.average_rate_document,
            historical_rate_documents: request.historical_rate_documents.clone(),
            verified: true,
            recycling_proposal,
            recycling_proposal_digest,
        }))
    }

    /// Fold journal-derived balances in `request.record_unit` at
    /// `(known_at, period)` and execute temporal-method FX remeasurement into
    /// the book's functional currency (`ASC 830-10-45-17 / IAS 21.23`,
    /// plan §12.4), self-replaying via [`verify_remeasurement_certificate`].
    ///
    /// When `request.plan_entry` is supplied, also builds a review-only
    /// remeasurement gain/loss entry proposal via [`plan_remeasurement_entry`].
    /// Publishes nothing.
    pub async fn remeasure_fx_period(
        &mut self,
        cx: &PurposeContexts,
        request: &FxRemeasurementRequest,
        capability: &Capability,
        budget: &mut ArithmeticBudget<'_, impl Sized>,
    ) -> Outcome<FxRemeasurementOutcome> {
        let head = match self.authorize_fx_translation_read(
            cx,
            capability.holder(),
            capability,
            request.known_at,
        )? {
            Ok(head) => head,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let selected = request.known_at.unwrap_or(head);
        if selected > head {
            return Ok(Err(structure_refusal(
                "FX remeasurement cannot select a future recorded sequence",
                "select HEAD or an existing recorded sequence",
            )));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) =
            self.authorize_fx_translation_read(cx, capability.holder(), capability, Some(selected))?
        {
            return Ok(Err(refusal));
        }

        let closing_doc = match self
            .read_governed_rate_doc(
                cx,
                capability,
                selected,
                request.closing_rate_document,
                "closing",
            )
            .await?
        {
            Ok(doc) => doc,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let average_doc = match self
            .read_governed_rate_doc(
                cx,
                capability,
                selected,
                request.average_rate_document,
                "average",
            )
            .await?
        {
            Ok(doc) => doc,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut historical_docs = Vec::with_capacity(request.historical_rate_documents.len());
        for oid in &request.historical_rate_documents {
            match self
                .read_governed_rate_doc(cx, capability, selected, *oid, "historical")
                .await?
            {
                Ok(doc) => historical_docs.push(doc),
                Err(refusal) => return Ok(Err(refusal)),
            }
        }

        let computed = self.query(cx, |db, book| {
            let historical = crate::certificate::context_at(db, book, selected)?;
            let book = historical.book();
            fa_journal::entry_history::verify_entry_history(db, cx, book, Some(selected))?;

            let period_row = db
                .vertex_at(period_vid(&book.calendar.id, &request.period), selected)
                .map_err(fa_journal::KernelError::from)?
                .filter(|row| row.labels.contains(&fa_model::symbols::label::PERIOD))
                .map(|row| PeriodRow::decode(&row))
                .transpose()?;
            let Some(period) = period_row else {
                return Ok(Err(Refusal::unknown_period(&request.period, selected)));
            };
            if period.kind != PeriodKind::Normal {
                return Ok(Err(structure_refusal(
                    format!("FX remeasurement requires a Normal fiscal period, but `{}` is {:?}", period.code, period.kind),
                    "select a Normal fiscal period with --period",
                )));
            }
            if period.end <= period.start {
                return Err(BookError::Kernel(fa_journal::KernelError::Corrupt(format!(
                    "period `{}` has non-positive half-open range",
                    period.code
                ))));
            }
            let period_end = period.end.pred().map_err(|err| {
                BookError::Kernel(fa_journal::KernelError::Corrupt(err.to_string()))
            })?;

            let spec = fa_journal::genesis::read_book_spec_at(db, selected)?
                .ok_or_else(|| BookError::Kernel(fa_journal::KernelError::Corrupt(
                    "no book spec on the root".into(),
                )))?;
            let entity = match resolve_entity(&spec, request.entity.as_deref()) {
                Ok(entity) => entity,
                Err(refusal) => return Ok(Err(refusal)),
            };

            let chart = fa_journal::chart::read_at(db, book, selected)?;
            let accounts = chart.accounts();

            for &vid in &request.retained_earnings_accounts {
                let Some(row) = accounts.get(&vid) else {
                    return Ok(Err(Refusal::unknown_account(vid, selected)));
                };
                if AccountType(row.account_type) != AccountType::EQUITY {
                    return Ok(Err(structure_refusal(
                        format!("--retained-earnings account `{}` is not an Equity account", row.code),
                        "only Equity accounts take --retained-earnings",
                    )));
                }
                if request.non_monetary_dates.contains_key(&vid)
                    || request.historical_cost_dates.contains_key(&vid)
                {
                    return Ok(Err(structure_refusal(
                        format!(
                            "account `{}` cannot be listed as retained earnings and also given a remeasurement basis override",
                            row.code
                        ),
                        "classify each account in at most one role",
                    )));
                }
            }
            for &vid in request.non_monetary_dates.keys() {
                let Some(row) = accounts.get(&vid) else {
                    return Ok(Err(Refusal::unknown_account(vid, selected)));
                };
                if !matches!(
                    AccountType(row.account_type),
                    AccountType::ASSET | AccountType::LIABILITY | AccountType::EQUITY
                ) {
                    return Ok(Err(structure_refusal(
                        format!(
                            "--non-monetary account `{}` must be an Asset, Liability or Equity account",
                            row.code
                        ),
                        "use --historical-cost for Expense cost allocations",
                    )));
                }
            }
            for &vid in request.historical_cost_dates.keys() {
                let Some(row) = accounts.get(&vid) else {
                    return Ok(Err(Refusal::unknown_account(vid, selected)));
                };
                if AccountType(row.account_type) != AccountType::EXPENSE {
                    return Ok(Err(structure_refusal(
                        format!("--historical-cost account `{}` must be an Expense account", row.code),
                        "only Expense accounts take --historical-cost",
                    )));
                }
            }

            let stock = fa_registers::entity::stock_by_entity(db, book, period_end, Some(selected))?;
            let activity = fa_registers::entity::period_activity_by_entity(
                db,
                book,
                std::slice::from_ref(&request.period),
                Some(selected),
                &[EntryClass::CLOSING],
            )?;

            let functional_unit = spec.base_unit;
            let evolution =
                fa_journal::read_unit_evolution_at(db, book.book_id, &book.units, selected)?;
            let mut conversions = BTreeMap::new();
            let stock_totals = match accumulate_entity_balances(
                &stock.cells,
                entity.as_deref(),
                request.record_unit,
                &evolution,
                &mut conversions,
            )? {
                Ok(map) => map,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let activity_totals = match accumulate_entity_balances(
                &activity.cells,
                entity.as_deref(),
                request.record_unit,
                &evolution,
                &mut conversions,
            )? {
                Ok(map) => map,
                Err(refusal) => return Ok(Err(refusal)),
            };

            let mut ordered: Vec<&AccountRow> = accounts.values().collect();
            ordered.sort_by(|left, right| left.code.cmp(&right.code).then(left.vid.cmp(&right.vid)));

            let mut lines: Vec<RemeasurementInputLine> = Vec::new();
            for row in ordered {
                let acct_type = AccountType(row.account_type);
                match acct_type {
                    AccountType::ASSET | AccountType::LIABILITY => {
                        if let Some(&(dr, cr)) = stock_totals.get(&row.vid)
                            && let Some((side, mag)) = match signed_net(dr, cr) {
                                Ok(v) => v,
                                Err(refusal) => return Ok(Err(refusal)),
                            }
                        {
                            let basis = request.non_monetary_dates.get(&row.vid).map_or(
                                RemeasurementBasis::MonetaryClosing,
                                |&acquisition_date| RemeasurementBasis::NonMonetaryHistorical {
                                    acquisition_date,
                                },
                            );
                            lines.push(RemeasurementInputLine {
                                account: row.vid,
                                account_type: acct_type,
                                basis,
                                side,
                                record_amount: Amount::new(request.record_unit, mag),
                            });
                        }
                    }
                    AccountType::EQUITY => {
                        if request.retained_earnings_accounts.contains(&row.vid) {
                            continue;
                        }
                        if let Some(&(dr, cr)) = stock_totals.get(&row.vid)
                            && let Some((side, mag)) = match signed_net(dr, cr) {
                                Ok(v) => v,
                                Err(refusal) => return Ok(Err(refusal)),
                            }
                        {
                            let Some(&acquisition_date) = request.non_monetary_dates.get(&row.vid)
                            else {
                                return Ok(Err(structure_refusal(
                                    format!(
                                        "equity account `{}` has a non-zero balance and requires a historical date under temporal remeasurement",
                                        row.code
                                    ),
                                    format!(
                                        "pass --non-monetary {}=YYYY-MM-DD or --retained-earnings {}",
                                        row.code, row.code
                                    ),
                                )));
                            };
                            lines.push(RemeasurementInputLine {
                                account: row.vid,
                                account_type: acct_type,
                                basis: RemeasurementBasis::NonMonetaryHistorical {
                                    acquisition_date,
                                },
                                side,
                                record_amount: Amount::new(request.record_unit, mag),
                            });
                        }
                    }
                    AccountType::REVENUE => {
                        if let Some(&(dr, cr)) = activity_totals.get(&row.vid)
                            && let Some((side, mag)) = match signed_net(dr, cr) {
                                Ok(v) => v,
                                Err(refusal) => return Ok(Err(refusal)),
                            }
                        {
                            lines.push(RemeasurementInputLine {
                                account: row.vid,
                                account_type: acct_type,
                                basis: RemeasurementBasis::FlowAverage,
                                side,
                                record_amount: Amount::new(request.record_unit, mag),
                            });
                        }
                    }
                    AccountType::EXPENSE => {
                        if let Some(&(dr, cr)) = activity_totals.get(&row.vid)
                            && let Some((side, mag)) = match signed_net(dr, cr) {
                                Ok(v) => v,
                                Err(refusal) => return Ok(Err(refusal)),
                            }
                        {
                            let basis = request.historical_cost_dates.get(&row.vid).map_or(
                                RemeasurementBasis::FlowAverage,
                                |&acquisition_date| {
                                    RemeasurementBasis::HistoricalCostAllocation {
                                        acquisition_date,
                                    }
                                },
                            );
                            lines.push(RemeasurementInputLine {
                                account: row.vid,
                                account_type: acct_type,
                                basis,
                                side,
                                record_amount: Amount::new(request.record_unit, mag),
                            });
                        }
                    }
                    _ => {}
                }
            }

            let run = match remeasure_temporal(
                budget,
                &period.code,
                period_end,
                request.record_unit,
                functional_unit,
                &lines,
                &closing_doc,
                &average_doc,
                &historical_docs,
                request.prior_retained_earnings_record,
                request.prior_retained_earnings_functional,
                request.prior_cumulative_remeasurement_gain_credit,
                &book.units,
            ) {
                Ok(run) => run,
                Err(refusal) => return Ok(Err(refusal)),
            };

            if let Err(refusal) = verify_remeasurement_certificate(
                budget,
                &run,
                &lines,
                &closing_doc,
                &average_doc,
                &historical_docs,
                request.prior_retained_earnings_record,
                &book.units,
            ) {
                return Ok(Err(refusal));
            }

            if let Some(plan_spec) = &request.plan_entry {
                if let Err(refusal) = require_leaf_account(
                    accounts,
                    selected,
                    plan_spec.adjustment_account,
                    "remeasurement adjustment",
                ) {
                    return Ok(Err(refusal));
                }
                if let Err(refusal) = require_leaf_account(
                    accounts,
                    selected,
                    plan_spec.gain_loss_account,
                    "remeasurement gain/loss",
                ) {
                    return Ok(Err(refusal));
                }
                if plan_spec.adjustment_account == plan_spec.gain_loss_account {
                    return Ok(Err(structure_refusal(
                        "remeasurement adjustment and gain/loss accounts must be distinct",
                        "pass distinct leaf account codes to --adjustment-account and --gain-loss-account",
                    )));
                }
                if plan_spec.idempotency_key.trim().is_empty()
                    || plan_spec.idempotency_key.len() > MAX_IDEMPOTENCY_KEY_BYTES
                {
                    return Ok(Err(structure_refusal(
                        format!(
                            "remeasurement entry plan --key must be 1..={MAX_IDEMPOTENCY_KEY_BYTES} bytes"
                        ),
                        "supply a non-empty --key within the idempotency key byte ceiling",
                    )));
                }
            }

            let unit_conversions: Vec<_> = conversions.into_values().collect();
            Ok(Ok((period, period_end, entity, run, unit_conversions)))
        })?;

        let (period, period_end, entity, run, unit_conversions) = match computed {
            Ok(parts) => parts,
            Err(refusal) => return Ok(Err(refusal)),
        };

        let (entry_proposal, entry_proposal_digest) = if let Some(plan_spec) = &request.plan_entry {
            let book_id = self.context().book_id;
            let principal = capability.holder();
            let desc = plan_spec
                .description
                .clone()
                .unwrap_or_else(|| format!("Temporal FX remeasurement for {}", period.code));
            let sealed = self.seal_text(cx, &desc)?;
            let template = EntryPayload {
                schema_minor: 0,
                book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ADJUSTING,
                effective_date: period_end,
                document_date: None,
                description: sealed,
                effective_period: Some(PeriodRef {
                    calendar: self.context().calendar.id.clone(),
                    code: period.code.clone(),
                }),
                legs: Vec::new(),
                control: None,
                unit_totals: Vec::new(),
                base_totals: None,
                idempotency_key: plan_spec.idempotency_key.as_bytes().to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid(domain_digest(
                        b"fa:intent:v1",
                        &[
                            &book_id.0,
                            &principal.0.to_le_bytes(),
                            plan_spec.idempotency_key.as_bytes(),
                        ],
                    )),
                    intent_kind: 1,
                },
                principal_ref: principal,
                session_ref: None,
                evidence: Vec::new(),
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            let dims = entity_dimensions(book_id, entity.as_deref());
            let planned = match plan_remeasurement_entry(
                template,
                &run,
                plan_spec.adjustment_account,
                plan_spec.gain_loss_account,
                &closing_doc,
                &average_doc,
                &historical_docs,
                dims,
                &self.context().units,
            ) {
                Ok(proposal) => proposal,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let digest = planned.proposal_digest().map_err(|err| {
                BookError::Kernel(fa_journal::KernelError::Corrupt(err.to_string()))
            })?;
            (Some(planned), Some(digest))
        } else {
            (None, None)
        };

        if let Err(refusal) =
            self.authorize_fx_translation_read(cx, capability.holder(), capability, Some(selected))?
        {
            return Ok(Err(refusal));
        }

        Ok(Ok(FxRemeasurementOutcome {
            known_at: selected,
            entity,
            run,
            unit_conversions,
            closing_rate_document: request.closing_rate_document,
            average_rate_document: request.average_rate_document,
            historical_rate_documents: request.historical_rate_documents.clone(),
            verified: true,
            entry_proposal,
            entry_proposal_digest,
        }))
    }
}
