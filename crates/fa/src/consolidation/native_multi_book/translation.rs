//! Native historical layers, retained Rate evidence and in-process FX carries.
//!
//! No request supplies monetary openings or equity balances. The first run
//! proves an empty posted opening; later runs use an opaque predecessor and
//! recheck its posted history and historical equity-rate basis. A dedicated
//! dividends role attributes distributions and authenticated reversals at the
//! original declaration's rate, carrying prior distributions in retained
//! earnings. It grants no intragroup dividend-income elimination.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_journal::evidence::{DocumentRecord, document_vid};
use fa_journal::fx::RATE_DOCUMENT_KIND;
use fa_journal::genesis::{BookContext, BookSpec};
use fa_journal::rows::{bytes, text};
use fa_journal::{DocumentRead, FxRateDocument, FxRatePurpose, KernelError, Refusal};
use fa_model::symbols::{label, property};
use fa_model::{
    Entry, EntryClass, EntryOrigin, Id128, Oid, SupersessionKind, Writer, domain_digest,
};
use fa_money::{Side, UnitId, UnitKind};
use fa_policy::Capability;
use fa_statements::Account;
use fa_time::DateDay;
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::super::multi_book::{
    BookSnapshot, CurrentRateMemberTranslation, EquityTranslationLayer, IncomeCloseState,
    IntercompanyTranslationCarry, MemberTranslationResult, TranslationOpening,
};
use super::{
    NativeConsolidationMember, NativeConsolidationSelection, NativeConsolidationSource,
    NativeMultiBookConsolidation, encoding,
};
use crate::{AsyncBook, BookError, Outcome};

const POSTED_HISTORY_DOMAIN: &[u8] = b"fa:native-translation-posted-history:v1";
const OPENING_DOMAIN: &[u8] = b"fa:native-translation-inception:v1";
const CAPITAL_BASIS_DOMAIN: &[u8] = b"fa:native-translation-capital-basis:v1";
const DIVIDEND_BASIS_FORMAT: &[u8] = b"fa:native-translation-dividend-basis:v1";
const EVIDENCE_DOMAIN: &[u8] = b"fa:native-translation-evidence:v1";
const MAX_HISTORICAL_RATES: usize = 65_536;

/// Only retained document identities and account classification are selected.
/// An opening is obtained from a successful native predecessor, never decoded
/// from an envelope containing caller-asserted balances.
#[derive(Clone, Debug)]
pub struct NativeCurrentRateSelection {
    pub reporting_unit: UnitId,
    pub cta_account: String,
    pub closing_rate: Oid,
    pub average_rate: Oid,
    pub historical_rates: Vec<Oid>,
    pub opening: Option<NativeTranslationCarry>,
}

/// A native member's translation before consolidation ownership/NCI effects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeMemberTranslation {
    pub entity_code: String,
    pub book_id: Id128,
    pub retained_earnings_account: String,
    pub cta_account: String,
    pub closing_rate: Oid,
    pub average_rate: Oid,
    pub historical_rates: Vec<Oid>,
    pub result: MemberTranslationResult,
}

/// An authenticated in-process predecessor. All monetary fields are private.
/// Persistence uses replay of the prior native request and retained sources;
/// deserializing an asserted opening cannot create this type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeTranslationCarry {
    source: BookSnapshot,
    group: TranslationGroupCoordinate,
    functional_unit: UnitId,
    reporting_unit: UnitId,
    units_digest: [u8; 32],
    retained_account: u128,
    posted_history_digest: Oid,
    intercompany_basis_digest: Option<Oid>,
    capital_basis_digest: Oid,
    retained_functional_credit: i128,
    retained_reporting_credit: i128,
    cumulative_cta_credit: i128,
    intercompany_carry: Vec<IntercompanyTranslationCarry>,
    pub(super) opening_run: Option<Oid>,
    run_digest: Oid,
}

impl NativeTranslationCarry {
    #[must_use]
    pub fn book_id(&self) -> Id128 {
        self.source.book_id
    }

    #[must_use]
    pub fn known_at(&self) -> CommitSeq {
        CommitSeq(self.source.known_at)
    }

    #[must_use]
    pub fn period(&self) -> &str {
        &self.source.period
    }

    #[must_use]
    pub fn effective_through(&self) -> DateDay {
        self.source.effective_through
    }

    #[must_use]
    pub fn run_digest(&self) -> Oid {
        self.run_digest
    }
}

impl NativeMultiBookConsolidation {
    /// Clone the immutable carry created during this run, independent of any
    /// later edits a caller makes to the publicly displayed report fields.
    #[must_use]
    pub fn translation_carry(&self, book_id: Id128) -> Option<NativeTranslationCarry> {
        self.translation_carries.get(&book_id).cloned()
    }
}

/// The entity identity is derived from the consolidation book ID and entity
/// code. Its journal prefix is independent of the foreign member's prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TranslationGroupCoordinate {
    entity: Id128,
    known_at: CommitSeq,
}

#[derive(Clone, Debug)]
pub(super) struct PreparedTranslation {
    opening_group: Option<TranslationGroupCoordinate>,
    reporting_unit: UnitId,
    retained_account: u128,
    retained_code: String,
    cta_account: String,
    closing_oid: Oid,
    average_oid: Oid,
    historical_oids: Vec<Oid>,
    opening: TranslationOpening,
    intercompany_opening: Vec<IntercompanyTranslationCarry>,
    equity_layers: Vec<EquityTranslationLayer>,
    income_close_state: IncomeCloseState,
    closing_rate: FxRateDocument,
    average_rate: FxRateDocument,
    historical_rates: Vec<FxRateDocument>,
    capital_basis_digest: Oid,
    evidence_digest: Oid,
}

impl PreparedTranslation {
    /// Content commitment of the selected closing rate, which a group balance
    /// held in this member's currency must also be revalued at (`fa-zx30`).
    pub(super) fn closing_rate_commit(&self) -> Result<[u8; 32], Refusal> {
        self.closing_rate.doc_commit()
    }

    /// The selected closing rate itself: a group balance held in the group's
    /// currency is revalued at its exact reciprocal (`fa-zx30`).
    pub(super) fn closing_rate(&self) -> &FxRateDocument {
        &self.closing_rate
    }
}

struct CapitalLayer {
    recorded_at: CommitSeq,
    entry: VId,
    entry_digest: [u8; 32],
    ordinal: u32,
    layer: EquityTranslationLayer,
}

struct NativeBasis {
    retained_account: u128,
    retained_code: String,
    opening: TranslationOpening,
    expected_capital_basis: Option<Oid>,
    layers: Vec<CapitalLayer>,
    income_close_state: IncomeCloseState,
}

fn invalid(message: impl Into<String>) -> Refusal {
    super::super::refusal(
        message,
        "select this member's retained PeriodClose, PeriodAverage and historical SpotClose Rate documents; replay contiguous prior native translations for opening carry; classify distinct equity accounts with contributed_capital, retained_earnings and dividends roles",
    )
}

fn corrupt(message: impl Into<String>) -> BookError {
    KernelError::Corrupt(format!("native translation: {}", message.into())).into()
}

/// This commitment deliberately excludes unposted holds and their releases.
/// It includes every visible posted source, even offsetting gross activity.
pub(super) fn posted_history_digest(
    spec: &BookSpec,
    through: DateDay,
    entries: &[(VId, Entry, CommitSeq)],
) -> Result<Oid, BookError> {
    let mut selected: Vec<_> = entries
        .iter()
        .filter(|(_, entry, _)| {
            entry.proposal.class != EntryClass::PENDING
                && !entry.proposal.legs.is_empty()
                && entry.proposal.effective_date <= through
        })
        .collect();
    selected.sort_by_key(|(vid, _, at)| (*at, *vid));
    let mut writer = Writer::new();
    writer.bytes(&spec.canonical_bytes()?).i32(through.0);
    writer.list(&selected, |writer, (vid, entry, at)| {
        writer.u64(at.0).u128(vid.0).fixed(&entry.entry_digest);
    });
    Ok(Oid(domain_digest(
        POSTED_HISTORY_DOMAIN,
        &[&writer.finish().map_err(encoding)?],
    )))
}

#[derive(Clone, Copy)]
pub(super) struct LineageOrigin {
    pub(super) root: VId,
    pub(super) class: EntryClass,
    pub(super) date: DateDay,
    pub(super) migration: bool,
}

pub(super) fn entry_origin(
    start: VId,
    entries: &BTreeMap<VId, (&Entry, CommitSeq)>,
    cache: &mut BTreeMap<VId, LineageOrigin>,
) -> Result<LineageOrigin, BookError> {
    let mut current = start;
    let mut path = BTreeSet::new();
    let result = loop {
        if let Some(found) = cache.get(&current) {
            break *found;
        }
        if !path.insert(current) {
            return Err(corrupt("equity reversal lineage contains a cycle"));
        }
        let (entry, recorded_at) = entries
            .get(&current)
            .ok_or_else(|| corrupt("equity reversal target is missing"))?;
        if entry.proposal.class != EntryClass::REVERSAL {
            break LineageOrigin {
                root: current,
                class: entry.proposal.class,
                date: entry.proposal.effective_date,
                migration: matches!(&entry.proposal.origin, EntryOrigin::Migration { .. }),
            };
        }
        let [supersession] = entry.proposal.supersession.as_slice() else {
            return Err(corrupt("an equity reversal requires one immutable target"));
        };
        let (target, target_at) = entries
            .get(&supersession.target.vid)
            .ok_or_else(|| corrupt("equity reversal target is missing"))?;
        if supersession.kind != SupersessionKind::Reverses
            || target_at > recorded_at
            || target.entry_digest != supersession.target.entry_digest
            || target.proposal.legs.len() != entry.proposal.legs.len()
            || target
                .proposal
                .legs
                .iter()
                .zip(&entry.proposal.legs)
                .any(|(left, right)| {
                    left.account_ref != right.account_ref
                        || left.amount != right.amount
                        || left.base_amount != right.base_amount
                        || left.dimension_set != right.dimension_set
                        || left.side.flipped() != right.side
                })
        {
            return Err(corrupt(
                "an equity reversal is not its immutable target's exact side-swap",
            ));
        }
        current = supersession.target.vid;
    };
    for id in path {
        cache.insert(id, result);
    }
    Ok(result)
}

fn native_basis<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    source: &NativeConsolidationSource,
    selected: &NativeCurrentRateSelection,
) -> Outcome<NativeBasis> {
    if selected.reporting_unit == source.functional_unit || selected.cta_account.trim().is_empty() {
        return Ok(Err(invalid(
            "translation requires a different reporting currency and a group CTA account",
        )));
    }
    for unit in [source.functional_unit, selected.reporting_unit] {
        if !book
            .units
            .get(unit)
            .is_some_and(|definition| matches!(definition.kind, UnitKind::Currency { .. }))
        {
            return Ok(Err(invalid(
                "translation units must be registered currencies",
            )));
        }
    }
    let at = source.known_at();
    let roles = fa_journal::account_roles_at(db, book, at)?;
    let mut retained_accounts = roles.accounts_with("retained_earnings").into_iter();
    let retained = match (retained_accounts.next(), retained_accounts.next()) {
        (Some(only), None) => only,
        _ => {
            return Ok(Err(super::no_retained_earnings(
                "native translation requires exactly one retained_earnings account in the member chart",
            )));
        }
    };
    if roles.holds(retained, "contributed_capital") || roles.holds(retained, "dividends") {
        return Ok(Err(invalid(
            "retained_earnings, contributed_capital and dividends must name distinct source accounts",
        )));
    }
    let Some(retained_account) = source
        .accounts
        .iter()
        .find(|account| account.id == retained.0 && account.is_leaf && account.account_type == 3)
    else {
        return Ok(Err(invalid(
            "retained_earnings must name a historical member equity leaf",
        )));
    };
    let spec = fa_journal::genesis::read_book_spec_at(db, at)?.ok_or(BookError::NoBook)?;
    let entries = fa_registers::entries_at(db, book, at)?;
    let by_id: BTreeMap<_, _> = entries
        .iter()
        .map(|(vid, entry, recorded)| (*vid, (entry, *recorded)))
        .collect();
    if by_id.len() != entries.len() {
        return Err(corrupt("duplicate entry identity"));
    }
    let opening_day = source
        .effective_from()
        .0
        .checked_sub(1)
        .map(DateDay)
        .ok_or_else(|| corrupt("opening cutoff underflow"))?;
    let opening_stock = match super::member_fold(
        fa_registers::fold_functional_stock(db, book, opening_day, Some(at)),
        (db, book, at),
        (&spec, opening_day),
        |_| Ok(true),
    )? {
        Ok(stock) => stock,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let opening_history = posted_history_digest(&spec, opening_day, &entries)?;
    let units_digest = fa_model::unit::unit_table_digest(&source.units).map_err(encoding)?;
    let chart: BTreeMap<_, _> = source
        .accounts
        .iter()
        .map(|account| (account.id, account))
        .collect();
    if entries.iter().any(|(_, entry, _)| {
        entry.proposal.effective_date <= source.effective_through()
            && (entry.proposal.class == EntryClass::MIGRATION
                || matches!(&entry.proposal.origin, EntryOrigin::Migration { .. }))
            && entry.proposal.legs.iter().any(|leg| {
                chart
                    .get(&leg.account_ref.0)
                    .is_some_and(|account| matches!(account.account_type, 1..=5))
            })
    }) {
        return Ok(Err(invalid(
            "migration financial populations do not establish native translation inception or historical reporting carry; imported opening balances require an authenticated pre-import translation history",
        )));
    }
    let (opening, expected_capital_basis) = match &selected.opening {
        Some(prior) => {
            if prior.source.book_id != source.book_id()
                || prior.source.branch_id != source.snapshot.branch_id
                || prior.source.known_at > source.snapshot.known_at
                || prior.source.effective_through != opening_day
                || prior.functional_unit != source.functional_unit
                || prior.reporting_unit != selected.reporting_unit
                || prior.units_digest != units_digest
                || prior.retained_account != retained.0
            {
                return Ok(Err(invalid(
                    "opening carry requires the same native source, currencies and retained account at a nonregressing prefix and the immediately preceding period",
                )));
            }
            if prior.posted_history_digest != opening_history {
                return Ok(Err(invalid(
                    "posted opening history changed after the prior translation; replay the predecessor from the restated native prefix",
                )));
            }
            if prior.intercompany_basis_digest
                != source
                    .intercompany
                    .association_basis(source.book_id(), opening_day)?
            {
                return Ok(Err(invalid(
                    "historical native intercompany attribution changed after the prior translation; replay the predecessor with the same selected root associations",
                )));
            }
            (
                TranslationOpening {
                    source_digest: prior.run_digest,
                    retained_earnings_functional_credit: prior.retained_functional_credit,
                    retained_earnings_reporting_credit: prior.retained_reporting_credit,
                    cumulative_cta_credit: prior.cumulative_cta_credit,
                },
                Some(prior.capital_basis_digest),
            )
        }
        None => {
            if opening_stock
                .cells
                .iter()
                .any(|cell| cell.debits != 0 || cell.credits != 0)
                || entries.iter().any(|(_, entry, _)| {
                    entry.proposal.class != EntryClass::PENDING
                        && entry.proposal.effective_date <= opening_day
                        && entry.proposal.legs.iter().any(|leg| {
                            leg.amount.mantissa != 0
                                && chart
                                    .get(&leg.account_ref.0)
                                    .is_some_and(|account| matches!(account.account_type, 1..=5))
                        })
                })
            {
                return Ok(Err(invalid(
                    "translation inception requires no prior gross posted activity; replay earlier native periods to derive the opening carry",
                )));
            }
            (
                TranslationOpening {
                    source_digest: Oid(domain_digest(
                        OPENING_DOMAIN,
                        &[&opening_history.0, &units_digest],
                    )),
                    retained_earnings_functional_credit: 0,
                    retained_earnings_reporting_credit: 0,
                    cumulative_cta_credit: 0,
                },
                None,
            )
        }
    };
    let in_scope: Vec<_> = entries
        .iter()
        .filter(|(_, entry, _)| {
            entry.proposal.class != EntryClass::PENDING
                && entry.proposal.effective_date <= source.effective_through()
        })
        .map(|(vid, entry, _)| (*vid, entry))
        .collect();
    let cancelled =
        fa_registers::fx::collect_cancelled_unvalued_pairs(&spec, &source.units, &in_scope);
    let mut layers = Vec::new();
    let mut origins = BTreeMap::new();
    for (vid, entry, recorded_at) in &entries {
        let proposal = &entry.proposal;
        if proposal.class == EntryClass::PENDING
            || proposal.effective_date > source.effective_through()
        {
            continue;
        }
        for (ordinal, leg) in proposal.legs.iter().enumerate() {
            let Some(account) = chart.get(&leg.account_ref.0) else {
                return Err(corrupt(
                    "posted entry names an account outside its historical chart",
                ));
            };
            if account.account_type != 3 {
                continue;
            }
            let amount = match super::functional_carrying(
                (*vid, entry),
                (ordinal, leg),
                (source.functional_unit, &source.units),
                (&cancelled, source.effective_through()),
            ) {
                Ok(Some(amount)) => amount,
                // A share lot's offset, for one, is not money (`fa-j3tm`).
                Ok(None) => continue,
                Err(super::Unfit::Unvalued(refusal)) => return Ok(Err(refusal)),
                Err(super::Unfit::Invalid) => {
                    return Err(corrupt(
                        "equity leg lacks its verified functional carrying amount",
                    ));
                }
            };
            if amount == 0 {
                continue;
            }
            let original = entry_origin(*vid, &by_id, &mut origins)?;
            if original.class == EntryClass::MIGRATION || original.migration {
                return Ok(Err(invalid(
                    "migrated equity does not establish its original issuance or earnings history; native translation requires authenticated historical equity origins",
                )));
            }
            if account.id == retained.0 {
                if original.class != EntryClass::CLOSING {
                    return Ok(Err(invalid(
                        "gross retained-earnings activity must come from authenticated Closing lineage; record dividends on a distinct dividends equity account; imported openings and direct equity adjustments require a distinct native translation basis",
                    )));
                }
                continue;
            }
            let capital = roles.holds(leg.account_ref, "contributed_capital");
            let dividend = roles.holds(leg.account_ref, "dividends");
            if capital && dividend {
                return Ok(Err(invalid(
                    "contributed_capital and dividends must name distinct source accounts",
                )));
            }
            if !capital && !dividend {
                return Ok(Err(invalid(format!(
                    "equity account {} has gross activity without contributed_capital classification or a dedicated dividends role; other equity reserves require a native historical basis",
                    account.code,
                ))));
            }
            if original.class == EntryClass::CLOSING {
                return Ok(Err(invalid(
                    "Closing lineage cannot be reclassified as contributed capital or dividends",
                )));
            }
            let net = match leg.side {
                Side::Debit => amount,
                Side::Credit => amount
                    .checked_neg()
                    .ok_or(fa_registers::RegisterError::Overflow)?,
            };
            layers.push(CapitalLayer {
                recorded_at: *recorded_at,
                entry: *vid,
                entry_digest: entry.entry_digest,
                ordinal: u32::try_from(ordinal)
                    .map_err(|_| corrupt("equity ordinal exceeds format"))?,
                layer: EquityTranslationLayer {
                    account_id: account.id,
                    historical_date: original.date,
                    activity_date: proposal.effective_date,
                    net,
                    dividend,
                },
            });
        }
    }
    layers.sort_by_key(|layer| (layer.recorded_at, layer.entry, layer.ordinal));
    let income_close_state = if !source.intercompany.has_unclosed_income_pairs()
        && source.stock.iter().all(|row| {
            !chart
                .get(&row.account_id)
                .is_some_and(|account| matches!(account.account_type, 4 | 5))
                || row.debits == row.credits
        }) {
        IncomeCloseState::Closed
    } else {
        IncomeCloseState::Unclosed
    };
    Ok(Ok(NativeBasis {
        retained_account: retained.0,
        retained_code: retained_account.code.clone(),
        opening,
        expected_capital_basis,
        layers,
        income_close_state,
    }))
}

fn rate_commitments<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
    selected: &NativeCurrentRateSelection,
) -> Outcome<BTreeMap<Oid, [u8; 32]>> {
    if selected.historical_rates.len() > MAX_HISTORICAL_RATES {
        return Ok(Err(invalid("too many historical translation rates")));
    }
    let mut oids = BTreeSet::from([selected.closing_rate, selected.average_rate]);
    for oid in &selected.historical_rates {
        if !oids.insert(*oid) {
            return Ok(Err(invalid("translation Rate identities must be unique")));
        }
    }
    if selected.closing_rate == selected.average_rate {
        return Ok(Err(invalid(
            "closing and average translation rates require distinct purposes",
        )));
    }
    let mut commitments = BTreeMap::new();
    for oid in oids {
        let Some(row) = db
            .vertex_at(document_vid(&oid), at)
            .map_err(KernelError::from)?
        else {
            return Ok(Err(invalid(format!(
                "translation Rate {} is not retained at the selected member prefix",
                oid.0
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ))));
        };
        let record =
            DocumentRecord::decode(&bytes(&row, property::FA_PAYLOAD, "translation Rate")?)?;
        if !row.labels.contains(&label::DOCUMENT)
            || record.book_id != book.book_id
            || record.kind != RATE_DOCUMENT_KIND
            || record.mime != crate::fx::FX_RATE_MIME
            || record.oid() != oid
            || bytes(&row, property::FA_DIGEST, "translation Rate digest")? != record.doc_commit
            || bytes(&row, property::BOOK_ID, "translation Rate book")? != book.book_id.0
            || text(&row, property::CODE, "translation Rate kind")? != "Rate"
        {
            return Ok(Err(invalid(
                "translation Rate differs from its historical native identity, kind or mirrors",
            )));
        }
        commitments.insert(oid, record.doc_commit);
    }
    Ok(Ok(commitments))
}

fn capital_basis_digest(
    source: &NativeConsolidationSource,
    selected: &NativeCurrentRateSelection,
    basis: &NativeBasis,
    rates: &BTreeMap<DateDay, Oid>,
    through: DateDay,
) -> Outcome<Oid> {
    let layers: Vec<_> = basis
        .layers
        .iter()
        .filter(|layer| layer.layer.activity_date <= through)
        .collect();
    for layer in &layers {
        if !rates.contains_key(&layer.layer.historical_date) {
            return Ok(Err(invalid(format!(
                "missing historical SpotClose Rate for {} originating on {}",
                if layer.layer.dividend {
                    "dividend"
                } else {
                    "capital"
                },
                layer.layer.historical_date.render()
            ))));
        }
    }
    let mut writer = Writer::new();
    writer
        .fixed(&source.book_id().0)
        .u32(source.functional_unit.0)
        .u32(selected.reporting_unit.0)
        .u128(basis.retained_account)
        .i32(through.0);
    writer.list(&layers, |writer, layer| {
        writer
            .u64(layer.recorded_at.0)
            .u128(layer.entry.0)
            .fixed(&layer.entry_digest)
            .u32(layer.ordinal)
            .i32(layer.layer.activity_date.0)
            .u128(layer.layer.account_id)
            .i32(layer.layer.historical_date.0)
            .i128(layer.layer.net)
            .fixed(&rates[&layer.layer.historical_date].0);
    });
    // The original capital-only transcript remains byte-identical. Bind the
    // identity of every dividend leg separately so a later role reassignment
    // cannot reinterpret an authenticated opening, including net-zero gross
    // declarations and reversals.
    let dividends: Vec<_> = layers.iter().filter(|layer| layer.layer.dividend).collect();
    if !dividends.is_empty() {
        writer
            .fixed(DIVIDEND_BASIS_FORMAT)
            .list(&dividends, |writer, layer| {
                writer
                    .u64(layer.recorded_at.0)
                    .u128(layer.entry.0)
                    .fixed(&layer.entry_digest)
                    .u32(layer.ordinal);
            });
    }
    Ok(Ok(Oid(domain_digest(
        CAPITAL_BASIS_DOMAIN,
        &[&writer.finish().map_err(encoding)?],
    ))))
}

fn finish_preparation(
    source: &NativeConsolidationSource,
    selected: &NativeCurrentRateSelection,
    basis: NativeBasis,
    rates: BTreeMap<Oid, FxRateDocument>,
) -> Outcome<PreparedTranslation> {
    let closing = rates
        .get(&selected.closing_rate)
        .ok_or_else(|| corrupt("closing Rate was not loaded"))?;
    let average = rates
        .get(&selected.average_rate)
        .ok_or_else(|| corrupt("average Rate was not loaded"))?;
    for (rate, purpose) in [
        (closing, FxRatePurpose::PeriodClose),
        (average, FxRatePurpose::PeriodAverage),
    ] {
        if rate.base_unit != selected.reporting_unit
            || rate.quote_unit != source.functional_unit
            || rate.purpose != purpose
            || rate.as_of != source.effective_through()
        {
            return Ok(Err(invalid(
                "closing and average Rates must match the selected currencies, period end and registered purposes",
            )));
        }
    }
    let mut historical_by_date = BTreeMap::new();
    let mut historical_oids = selected.historical_rates.clone();
    historical_oids.sort();
    let mut historical = Vec::new();
    for oid in &historical_oids {
        let rate = rates
            .get(oid)
            .ok_or_else(|| corrupt("historical Rate was not loaded"))?;
        if rate.base_unit != selected.reporting_unit
            || rate.quote_unit != source.functional_unit
            || rate.purpose != FxRatePurpose::SpotClose
            || historical_by_date.insert(rate.as_of, *oid).is_some()
        {
            return Ok(Err(invalid(
                "historical Rates require the selected currency pair, SpotClose purpose and a unique originating date",
            )));
        }
        historical.push(rate.clone());
    }
    if let Some(expected) = basis.expected_capital_basis {
        let opening_day = source
            .effective_from()
            .0
            .checked_sub(1)
            .map(DateDay)
            .ok_or_else(|| corrupt("opening cutoff underflow"))?;
        let actual =
            match capital_basis_digest(source, selected, &basis, &historical_by_date, opening_day)?
            {
                Ok(digest) => digest,
                Err(refusal) => return Ok(Err(refusal)),
            };
        if actual != expected {
            return Ok(Err(invalid(
                "historical Rate basis for opening capital changed or the dividend basis differs; replay the predecessor with the newly selected historical evidence and equity classification",
            )));
        }
    }
    let capital_basis_digest = match capital_basis_digest(
        source,
        selected,
        &basis,
        &historical_by_date,
        source.effective_through(),
    )? {
        Ok(digest) => digest,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut writer = Writer::new();
    writer
        .fixed(&source.source_digest().0)
        .u32(selected.reporting_unit.0)
        .u128(basis.retained_account)
        .str(&selected.cta_account)
        .fixed(&basis.opening.source_digest.0)
        .fixed(&capital_basis_digest.0)
        .fixed(&selected.closing_rate.0)
        .fixed(&selected.average_rate.0)
        .list(&historical_oids, |writer, oid| {
            writer.fixed(&oid.0);
        });
    let evidence_digest = Oid(domain_digest(
        EVIDENCE_DOMAIN,
        &[&writer.finish().map_err(encoding)?],
    ));
    Ok(Ok(PreparedTranslation {
        opening_group: selected.opening.as_ref().map(|carry| carry.group),
        reporting_unit: selected.reporting_unit,
        retained_account: basis.retained_account,
        retained_code: basis.retained_code,
        cta_account: selected.cta_account.clone(),
        closing_oid: selected.closing_rate,
        average_oid: selected.average_rate,
        historical_oids,
        opening: basis.opening,
        intercompany_opening: selected
            .opening
            .as_ref()
            .map_or_else(Vec::new, |carry| carry.intercompany_carry.clone()),
        equity_layers: basis.layers.into_iter().map(|layer| layer.layer).collect(),
        income_close_state: basis.income_close_state,
        closing_rate: closing.clone(),
        average_rate: average.clone(),
        historical_rates: historical,
        capital_basis_digest,
        evidence_digest,
    }))
}

pub(super) fn plan_for_member(
    member: &NativeConsolidationMember,
    entity_id: Id128,
    group_known_at: CommitSeq,
    reporting_unit: UnitId,
    group_units: &fa_money::UnitRegistry,
    group_chart: &[Account],
) -> Result<Option<CurrentRateMemberTranslation>, Refusal> {
    let source = &member.source;
    for unit in [source.functional_unit, reporting_unit] {
        if source.units.get(unit).is_none() || source.units.get(unit) != group_units.get(unit) {
            return Err(invalid(
                "a member has a different complete functional or reporting unit definition",
            ));
        }
    }
    let Some(prepared) = &source.translation else {
        if source.functional_unit != reporting_unit {
            return Err(invalid(format!(
                "member {} has a different functional currency; load its retained native translation evidence and opening carry",
                source.book_id().to_hex()
            )));
        }
        return Ok(None);
    };
    if let Some(prior) = prepared.opening_group {
        if prior.entity != entity_id {
            return Err(invalid(
                "the translation carry belongs to a different consolidation book or legal entity; replay the predecessor for this group entity",
            ));
        }
        if prior.known_at > group_known_at {
            return Err(invalid(
                "the predecessor translation uses a later consolidation book prefix than the requested run",
            ));
        }
    }
    if source.functional_unit == reporting_unit || prepared.reporting_unit != reporting_unit {
        return Err(invalid(
            "the native translation reporting currency differs from the group or translates an at-par member",
        ));
    }
    let Some(cta) = group_chart.iter().find(|account| {
        account.code == prepared.cta_account && account.is_leaf && account.account_type == 3
    }) else {
        return Err(invalid(
            "the native translation CTA account must name a historical group equity leaf",
        ));
    };
    Ok(Some(CurrentRateMemberTranslation {
        entity_id,
        retained_earnings_account_id: prepared.retained_account,
        cta_account_id: cta.id,
        income_close_state: prepared.income_close_state,
        opening: prepared.opening.clone(),
        intercompany_opening: prepared.intercompany_opening.clone(),
        transaction_amounts: Vec::new(),
        equity_layers: prepared.equity_layers.clone(),
        closing_rate: prepared.closing_rate.clone(),
        average_rate: prepared.average_rate.clone(),
        historical_rates: prepared.historical_rates.clone(),
    }))
}

pub(super) fn evidence_digest(
    members: &[NativeConsolidationMember],
) -> Result<Option<Oid>, BookError> {
    let mut selected: Vec<_> = members
        .iter()
        .filter_map(|member| {
            member
                .source
                .translation
                .as_ref()
                .map(|prepared| (member.source.book_id(), prepared.evidence_digest))
        })
        .collect();
    if selected.is_empty() {
        return Ok(None);
    }
    selected.sort_by_key(|(book, _)| *book);
    let mut writer = Writer::new();
    writer.list(&selected, |writer, (book, digest)| {
        writer.fixed(&book.0).fixed(&digest.0);
    });
    Ok(Some(Oid(domain_digest(
        EVIDENCE_DOMAIN,
        &[&writer.finish().map_err(encoding)?],
    ))))
}

pub(super) fn reports_and_carries(
    selected: &[NativeConsolidationMember],
    translated: Vec<MemberTranslationResult>,
    entities: &BTreeMap<Id128, String>,
    group_known_at: CommitSeq,
    run_digest: Oid,
) -> Result<
    (
        Vec<NativeMemberTranslation>,
        BTreeMap<Id128, NativeTranslationCarry>,
    ),
    BookError,
> {
    let mut reports = Vec::new();
    let mut carries = BTreeMap::new();
    for result in translated {
        let entity_code = entities
            .get(&result.entity_id)
            .ok_or_else(|| corrupt("translated entity is outside the group"))?;
        let member = selected
            .iter()
            .find(|member| &member.entity_code == entity_code)
            .ok_or_else(|| corrupt("translated member is missing"))?;
        let source = &member.source;
        let prepared = source
            .translation
            .as_ref()
            .ok_or_else(|| corrupt("native translation basis is missing"))?;
        let carry = NativeTranslationCarry {
            group: TranslationGroupCoordinate {
                entity: result.entity_id,
                known_at: group_known_at,
            },
            source: source.snapshot.clone(),
            functional_unit: source.functional_unit,
            reporting_unit: prepared.reporting_unit,
            units_digest: fa_model::unit::unit_table_digest(&source.units).map_err(encoding)?,
            retained_account: prepared.retained_account,
            posted_history_digest: source.posted_history_digest,
            intercompany_basis_digest: source
                .intercompany
                .association_basis(source.book_id(), source.effective_through())?,
            capital_basis_digest: prepared.capital_basis_digest,
            retained_functional_credit: result.ending_retained_earnings_functional_credit,
            retained_reporting_credit: result.statement.ending_retained_earnings_reporting,
            cumulative_cta_credit: result.statement.cta_schedule.ending_cumulative_cta_credit,
            intercompany_carry: result.intercompany_carry.clone(),
            opening_run: prepared
                .opening_group
                .map(|_| prepared.opening.source_digest),
            run_digest,
        };
        carries.insert(source.book_id(), carry);
        reports.push(NativeMemberTranslation {
            entity_code: entity_code.clone(),
            book_id: source.book_id(),
            retained_earnings_account: prepared.retained_code.clone(),
            cta_account: prepared.cta_account.clone(),
            closing_rate: prepared.closing_oid,
            average_rate: prepared.average_oid,
            historical_rates: prepared.historical_oids.clone(),
            result,
        });
    }
    Ok((reports, carries))
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Load posted native stock, retained Rate documents and source-derived
    /// historical equity. No numerical opening balance is accepted.
    pub async fn consolidation_source_with_translation(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        period: &str,
        known_at: Option<CommitSeq>,
        selected: &NativeCurrentRateSelection,
    ) -> Outcome<NativeConsolidationSource> {
        self.consolidation_source_selected(
            cx,
            principal,
            capability,
            period,
            known_at,
            &NativeConsolidationSelection {
                intercompany: Vec::new(),
                translation: Some(selected.clone()),
            },
        )
        .await
    }

    /// Load one authenticated native source, composing explicit report pair
    /// associations with optional retained translation evidence. Read authority
    /// precedes every observation and is rechecked after document hydration.
    pub async fn consolidation_source_selected(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        period: &str,
        known_at: Option<CommitSeq>,
        selection: &NativeConsolidationSelection,
    ) -> Outcome<NativeConsolidationSource> {
        let at = match self
            .prepare_functional_report(cx, principal, capability, known_at, false)
            .await?
        {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let prepared = self.query(cx, |db, book| {
            let source = match super::source_at(
                db,
                cx,
                book,
                capability,
                period,
                at,
                &selection.intercompany,
            )? {
                Ok(source) => source,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let translation = if let Some(selected) = &selection.translation {
                let basis = match native_basis(db, book, &source, selected)? {
                    Ok(basis) => basis,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                let commitments = match rate_commitments(db, book, at, selected)? {
                    Ok(commitments) => commitments,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                Some((basis, commitments))
            } else {
                None
            };
            Ok(Ok((source, translation)))
        })?;
        let (mut source, translation) = match prepared {
            Ok(prepared) => prepared,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Some((basis, commitments)) = translation {
            let selected = selection
                .translation
                .as_ref()
                .ok_or_else(|| corrupt("native translation selection disappeared"))?;
            let mut rates = BTreeMap::new();
            for (oid, commitment) in commitments {
                let document = match self.read_document_for(cx, capability, &oid).await? {
                    Ok(DocumentRead::Full(document)) => document,
                    Ok(DocumentRead::Redacted(_)) => {
                        return Ok(Err(Refusal::new(
                            fa_journal::refusal::code::CAPABILITY,
                            fa_journal::refusal::exit::SAFETY,
                            "native translation requires the complete retained Rate document",
                            "plan §12.4 / §9.6 (governed translation evidence)",
                            "use current Read authority permitted to disclose each complete selected Rate",
                        )));
                    }
                    Err(refusal) => return Ok(Err(refusal)),
                };
                if document.book_id != source.book_id()
                    || document.kind != RATE_DOCUMENT_KIND
                    || document.mime != crate::fx::FX_RATE_MIME
                    || document.oid() != oid
                    || document.doc_commit() != commitment
                {
                    return Ok(Err(invalid(
                        "translation Rate content differs from its selected historical identity",
                    )));
                }
                let rate = match FxRateDocument::decode(&document.bytes) {
                    Ok(rate) => rate,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                rates.insert(oid, rate);
            }
            source.translation = Some(match finish_preparation(&source, selected, basis, rates)? {
                Ok(translation) => translation,
                Err(refusal) => return Ok(Err(refusal)),
            });
        }
        // A selected group balance held in a currency other than this book's
        // names the rate documents of its period-end revaluations; binding
        // compares them with the group's closing rate (`fa-zx30`).
        for (oid, commitment) in source.intercompany.period_end_rate_documents() {
            let document = match self.read_document_for(cx, capability, &oid).await? {
                Ok(DocumentRead::Full(document)) => document,
                Ok(DocumentRead::Redacted(_)) => {
                    return Ok(Err(Refusal::new(
                        fa_journal::refusal::code::CAPABILITY,
                        fa_journal::refusal::exit::SAFETY,
                        "native intercompany binding requires the complete retained Rate document of each period-end revaluation of a group balance",
                        "plan §12.4 / §9.6 (governed translation evidence)",
                        "use current Read authority permitted to disclose each complete Rate those revaluations name",
                    )));
                }
                Err(refusal) => return Ok(Err(refusal)),
            };
            if document.book_id != source.book_id()
                || document.kind != RATE_DOCUMENT_KIND
                || document.mime != crate::fx::FX_RATE_MIME
                || document.oid() != oid
                || document.doc_commit() != commitment
            {
                return Ok(Err(invalid(
                    "revaluation Rate content differs from the document its revaluation names",
                )));
            }
            let rate = match FxRateDocument::decode(&document.bytes) {
                Ok(rate) => rate,
                Err(refusal) => return Ok(Err(refusal)),
            };
            source.intercompany.admit_revaluation_rate(commitment, rate);
        }
        if let Err(refusal) =
            self.admit_functional_report(cx, principal, capability, Some(at), false)?
        {
            return Ok(Err(refusal));
        }
        Ok(Ok(source))
    }
}
