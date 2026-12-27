//! Authenticated native-book inputs for mapped multi-book consolidation.
//!
//! Each source is a complete posted functional stock and income fold at its own
//! independently selected recorded prefix. Private source fields distinguish
//! this native read from the public engine's caller-supplied rows. The group
//! chart, membership, ownership and roles come from the consolidation book.
//! No row, elimination or approval is posted, and the returned commitment is
//! an in-process replay identity, not a portable certificate.
//!
//! Primary single-entity members may share a functional currency or use native
//! current-rate translation from retained Rate documents and historical capital.
//! Translation openings come from an empty posted inception or an opaque native
//! predecessor. Explicit report associations can pair authenticated native legs
//! across books. Independently approved group top-side adjustments enter each
//! entity in reporting currency after translation and before ownership/NCI.
//! Intrinsic fiscal-year Closing is replayed to attribute selected income to
//! its retained-earnings carrying account. Mixed current foreign closing,
//! reversals of Closing entries, unclassified equity and unsupported adjustment
//! layers remain explicit refusals.

mod acquisition;
mod acquisition_binding;
mod adjustments;
mod intercompany;
mod journal;
mod reporting;
mod translation;
mod workpaper;

pub use acquisition::{NativeAcquisition, NativeAcquisitionComponent};
pub use fa_concordat::IntercompanyPairKind;
pub use intercompany::{
    NativeConsolidationSelection, NativeIntercompanyClosingAttribution,
    NativeIntercompanyContribution, NativeIntercompanyPair, NativeIntercompanySelection,
};
pub use journal::NativeEliminationJournal;
pub use reporting::NativeReportingJournal;
pub use translation::{
    NativeCurrentRateSelection, NativeMemberTranslation, NativeTranslationCarry,
};
pub use workpaper::{EliminationReview, GroupCertificate, GroupCertification};

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_concordat::OwnershipSpec;
use fa_journal::genesis::{BookContext, BookSpec};
use fa_journal::rows::PeriodRow;
use fa_journal::{KernelError, Refusal};
use fa_model::symbols::label;
use fa_model::{
    Entry, EntryClass, Id128, LegPayload, Oid, RelationshipKind, Writer, domain_digest,
    legal_entity_vid, period_vid,
};
use fa_money::{UnitId, UnitRegistry};
use fa_policy::Capability;
use fa_registers::fx::{FunctionalUnitRole, unit_functional_role};
use fa_statements::{Account, AccountBalance};
use fa_time::{DateDay, PeriodKind};
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::multi_book::{
    AccountMapping, BookMemberInput, BookSnapshot, ChartMapping, MemberBinding,
    MultiBookConsolidationInput, ReportingConsolidationOptions, TranslatedConsolidation,
    TranslatedConsolidationOptions, consolidate_multi_book_translated,
    consolidate_multi_book_with_closing,
};
use super::{BookKind, CONSOLIDATION_ROUNDING, Consolidation, GroupMember};
use crate::{AsyncBook, BookError, Outcome};

const SOURCE_DOMAIN: &[u8] = b"fa:native-consolidation-source:v1";
const RUN_DOMAIN: &[u8] = b"fa:native-multi-book-consolidation:v1";
const TRANSLATED_INPUT_DOMAIN: &[u8] = b"fa:native-translated-consolidation-input:v1";

/// A complete source obtained from an authorized native book read. It cannot
/// be constructed by decoding an untrusted envelope or by supplying balances.
#[derive(Clone, Debug)]
pub struct NativeConsolidationSource {
    snapshot: BookSnapshot,
    // Authority at extraction belongs to this reader. Group Produce cannot
    // upgrade a read-only source after its member handle has closed.
    producer: Option<VId>,
    functional_unit: UnitId,
    accounts: Vec<Account>,
    stock: Vec<AccountBalance>,
    income: Vec<AccountBalance>,
    units: UnitRegistry,
    posted_history_digest: Oid,
    activity: BTreeMap<u128, acquisition_binding::Activity>,
    intercompany: intercompany::PreparedIntercompany,
    translation: Option<translation::PreparedTranslation>,
}

impl NativeConsolidationSource {
    #[must_use]
    pub fn book_id(&self) -> Id128 {
        self.snapshot.book_id
    }

    #[must_use]
    pub fn known_at(&self) -> CommitSeq {
        CommitSeq(self.snapshot.known_at)
    }

    #[must_use]
    pub fn period(&self) -> &str {
        &self.snapshot.period
    }

    #[must_use]
    pub fn effective_from(&self) -> DateDay {
        self.snapshot.effective_from
    }

    #[must_use]
    pub fn effective_through(&self) -> DateDay {
        self.snapshot.effective_through
    }

    #[must_use]
    pub fn functional_unit(&self) -> UnitId {
        self.functional_unit
    }

    #[must_use]
    pub fn accounts(&self) -> &[Account] {
        &self.accounts
    }

    #[must_use]
    pub fn source_digest(&self) -> Oid {
        self.snapshot.source_digest
    }
}

/// Bind one complete native member book to a declared entity of the group.
/// Chart mappings are explicit source-code/group-code pairs at those books'
/// independently pinned historical charts; their version must be nonzero.
#[derive(Clone, Debug)]
pub struct NativeConsolidationMember {
    pub entity_code: String,
    pub source: NativeConsolidationSource,
    pub mapping_version: u64,
    pub account_mapping: Vec<(String, String)>,
}

/// Select the group investment account for an existing historical ownership
/// edge. Ownership percentages always come from the group's retained OWNS
/// relationship; this selection cannot assert or change an ownership stake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeOwnershipSelection {
    pub parent: String,
    pub subsidiary: String,
    pub investment_account: String,
}

/// Explicit group-level choices over the authenticated member population.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NativeGroupSelection {
    /// `None` infers the existing unambiguous investment account per parent.
    /// `Some` must bind every active in-group OWNS edge exactly once. Several
    /// subsidiaries may share a pooled investment account: the common engine
    /// reconciles their combined controlling capital to that account once.
    pub ownership: Option<Vec<NativeOwnershipSelection>>,
    /// Return the canonical translated computation for offline checking.
    /// Requires Produce in addition to Read. Ordinary reviews and historical
    /// predecessors do not retain a second copy of the run.
    pub export_translation: bool,
    /// Also disclose the original member charts, folds, ownership and
    /// contributions. This implies export_translation and its authority.
    pub export_sources: bool,
}

impl NativeGroupSelection {
    fn exporting(&self) -> bool {
        self.export_translation || self.export_sources
    }
}

/// Exact input to `fa-verify multi-book`. Its digest covers the shared
/// translation engine's bytes. The native report additionally commits to
/// the group specification and retained evidence, and has a different digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeTranslationArtifact {
    pub bytes: Vec<u8>,
    /// Opening values, currency scales and complete Rate payloads. Only
    /// disclose these to recipients authorized for the additional evidence.
    pub plan_bytes: Vec<u8>,
    /// Present only on explicit source disclosure.
    pub source_bytes: Option<Vec<u8>>,
    pub run_digest: Oid,
    pub source_input_digest: Oid,
    pub translation_plan_digest: Oid,
}

/// The resolved investment assignment and journal-derived stake used by a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeOwnershipBinding {
    pub parent: String,
    pub subsidiary: String,
    pub ownership_bps: u16,
    pub investment_account: String,
}

/// A native multi-book computation. The run digest binds the full snapshot
/// vector and chart mappings as well as the financial output. The existing
/// group field retains its ordinary accounting-run digest for rendering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeMultiBookConsolidation {
    pub base_unit: UnitId,
    pub group: Consolidation,
    pub members: Vec<MemberBinding>,
    pub input_digest: Oid,
    pub run_digest: Oid,
    pub translations: Vec<NativeMemberTranslation>,
    pub translation_artifact: Option<NativeTranslationArtifact>,
    pub intercompany: Vec<NativeIntercompanyPair>,
    pub ownership: Vec<NativeOwnershipBinding>,
    /// Independently reviewed group allocations used in this run, ordered by OID.
    acquisitions: Vec<NativeAcquisition>,
    /// Reporting-book top-side source, bound at the same group coordinate.
    /// Absent when the group has no posted adjustments through this period.
    pub group_adjustments: Option<BookSnapshot>,
    // Public presentation fields are mutable. Never accept them as the basis
    // for a retained journal unless the native computation still matches.
    elimination_basis: Oid,
    reporting_stock: reporting::Stock,
    translation_carries: BTreeMap<Id128, NativeTranslationCarry>,
}

/// Why a retained leg has no amount in its member's functional currency.
enum Unfit {
    /// Its stored carrying amount is not one the leg allows.
    Invalid,
    /// A foreign-currency leg without a functional amount whose entry is not
    /// cancelled by its exact reversal: the functional folds refuse it too.
    Unvalued(Refusal),
}

/// A retained leg's amount in its member's functional currency, as the
/// functional folds count it (`fa-r8zg.32`, `fa-j3tm`). `None` for a leg they
/// leave out: a quantity such as hours or shares without a functional amount;
/// an unvalued foreign leg of an entry that `cancelled` pairs with its exact
/// reversal, which cancel at any rate; or one dated after `through`, which no
/// fold of the period reaches. The folds refuse any other unvalued foreign
/// leg before a source is bound; this refuses it as well.
fn functional_carrying(
    (vid, entry): (VId, &Entry),
    (ordinal, leg): (usize, &LegPayload),
    (functional_unit, units): (UnitId, &UnitRegistry),
    (cancelled, through): (&BTreeSet<VId>, DateDay),
) -> Result<Option<i128>, Unfit> {
    match leg.base_amount {
        Some(base)
            if base.unit == functional_unit
                && base.mantissa >= 0
                && (leg.amount.unit != functional_unit || base == leg.amount) =>
        {
            Ok(Some(base.mantissa))
        }
        Some(_) => Err(Unfit::Invalid),
        None if leg.amount.unit == functional_unit => Ok(Some(leg.amount.mantissa)),
        None => {
            let unit = units.get(leg.amount.unit).ok_or(Unfit::Invalid)?;
            match unit_functional_role(unit.kind) {
                FunctionalUnitRole::Quantity => Ok(None),
                FunctionalUnitRole::Monetary
                    if cancelled.contains(&vid) || entry.proposal.effective_date > through =>
                {
                    Ok(None)
                }
                FunctionalUnitRole::Monetary => {
                    let digest: String = entry
                        .entry_digest
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect();
                    let functional = units
                        .get(functional_unit)
                        .map_or_else(|| functional_unit.to_string(), |unit| unit.code.clone());
                    Err(Unfit::Unvalued(super::refusal(
                        format!(
                            "entry {digest} leg {ordinal} is in {} with no amount in {functional}, so the group cannot know what it carries; only its exact reversal cancels it",
                            unit.code
                        ),
                        format!(
                            "reverse entry {digest} in its own period and post it again with a registered FX rate (--fx-rate <rate_oid>); fa entry show {digest} shows it"
                        ),
                    )))
                }
            }
        }
    }
}

/// A member fold refuses an unvalued foreign leg as an invalid selection, a
/// usage error. In a consolidation it is the member's books that are refused, so
/// the refusal is rebuilt from the native sources over the fold's own range,
/// where the same pairs cancel (`fa-j3tm`): exit 3, naming the entry and the
/// fix. Any other invalid selection passes through as it was.
fn member_fold<T, V: Vfs + Clone>(
    fold: Result<T, fa_registers::RegisterError>,
    (db, book, at): (&Database<V>, &BookContext, CommitSeq),
    (spec, through): (&BookSpec, DateDay),
    in_range: impl Fn(&Entry) -> Result<bool, BookError>,
) -> Outcome<T> {
    let message = match fold {
        Ok(value) => return Ok(Ok(value)),
        Err(fa_registers::RegisterError::InvalidSelection(message)) => message,
        Err(error) => return Err(error.into()),
    };
    let entries = fa_registers::entries_at(db, book, at)?;
    let mut scope = Vec::new();
    for (vid, entry, _) in &entries {
        if entry.proposal.class != EntryClass::PENDING
            && entry.proposal.effective_date <= through
            && in_range(entry)?
        {
            scope.push((*vid, entry));
        }
    }
    let cancelled = fa_registers::fx::collect_cancelled_unvalued_pairs(spec, &book.units, &scope);
    for &(vid, entry) in &scope {
        for leg in entry.proposal.legs.iter().enumerate() {
            let unfit = functional_carrying(
                (vid, entry),
                leg,
                (spec.base_unit, &book.units),
                (&cancelled, through),
            );
            if let Err(Unfit::Unvalued(refusal)) = unfit {
                return Ok(Err(refusal));
            }
        }
    }
    Err(fa_registers::RegisterError::InvalidSelection(message).into())
}

fn refused(message: impl Into<String>) -> Refusal {
    super::refusal(
        message,
        "select one primary book per group entity and aligned normal periods; supply an explicit versioned chart mapping for every account with gross activity and native translation evidence for any foreign-functional member",
    )
}

/// A member's book in which not exactly one account is its retained earnings.
fn no_retained_earnings(message: &str) -> Refusal {
    super::refusal(
        message,
        "in that member's book, `fa chart role <account> retained_earnings` marks the equity account its years are closed into, and with --remove takes the role from an account; then select a known_at of the member after that",
    )
}

fn encoding(error: fa_model::EncodeError) -> BookError {
    KernelError::Model(error.into()).into()
}

fn period_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    code: &str,
    at: CommitSeq,
) -> Outcome<PeriodRow> {
    let Some(row) = db
        .vertex_at(period_vid(&book.calendar.id, code), at)
        .map_err(KernelError::from)?
        .filter(|row| row.labels.contains(&label::PERIOD))
    else {
        return Ok(Err(refused(format!(
            "unknown consolidation period {code} at sequence {}",
            at.0,
        ))));
    };
    let row = PeriodRow::decode(&row)?;
    if row.kind != PeriodKind::Normal {
        return Ok(Err(refused(
            "native multi-book consolidation selects a normal period, not a special or historical period",
        )));
    }
    let definitions = book
        .calendar
        .periods_for_year(row.fiscal_year)
        .map_err(|error| KernelError::Corrupt(format!("consolidation calendar: {error}")))?;
    if row.calendar_id != book.calendar.id
        || row.code != code
        || !definitions.iter().any(|definition| {
            definition.code == row.code
                && definition.kind == row.kind
                && definition.ordinal == row.ordinal
                && definition.start == row.start
                && definition.end == row.end
        })
    {
        return Err(KernelError::Corrupt(
            "consolidation period differs from its immutable calendar".into(),
        )
        .into());
    }
    Ok(Ok(row))
}

fn through(period: &PeriodRow) -> Result<DateDay, BookError> {
    period
        .end
        .0
        .checked_sub(1)
        .map(DateDay)
        .filter(|day| *day >= period.start)
        .ok_or_else(|| KernelError::Corrupt("invalid consolidation period interval".into()).into())
}

fn chart_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<Vec<Account>, BookError> {
    let chart = fa_journal::chart::read_at(db, book, at)?;
    Ok(chart
        .accounts()
        .values()
        .map(|account| Account {
            id: account.vid.0,
            code: account.code.clone(),
            name: account.name.clone(),
            account_type: account.account_type,
            is_leaf: account.is_leaf,
        })
        .collect())
}

fn source_at<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    period: &str,
    at: CommitSeq,
    selections: &[NativeIntercompanySelection],
) -> Outcome<NativeConsolidationSource> {
    let historical = crate::certificate::context_at(db, book, at)?;
    let book = historical.book();
    if let Err(refusal) = crate::certificate::verify_functional_sources(db, cx, book, at)? {
        return Ok(Err(refusal));
    }
    if !matches!(super::book_kind_at_db(db, book, at)?, BookKind::Primary) {
        return Ok(Err(refused(
            "an adjustment-layer member contains only its own journal; native multi-book consolidation requires complete inherited stock and income before it can include that member",
        )));
    }
    let spec = fa_journal::genesis::read_book_spec_at(db, at)?.ok_or(BookError::NoBook)?;
    if spec.entities.len() > 1 {
        return Ok(Err(refused(
            "a native multi-book member must contain one legal entity; selecting one entity from a multi-entity book would omit the other entities",
        )));
    }
    if let Err(refusal) = spec.validate_functional_units(&book.units) {
        return Ok(Err(refusal));
    }
    let period_row = match period_at(db, book, period, at)? {
        Ok(period) => period,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let end = through(&period_row)?;
    let accounts = chart_at(db, book, at)?;
    let stock = match member_fold(
        fa_registers::fold_functional_stock(db, book, end, Some(at)),
        (db, book, at),
        (&spec, end),
        |_| Ok(true),
    )? {
        Ok(stock) => stock,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let income_definition = fa_statements::StatementDefinition::embedded("income-statement")
        .map_err(|error| KernelError::Corrupt(format!("income definition: {error}")))?;
    let income = match member_fold(
        fa_registers::fold_period_functional_excluding_classes(
            db,
            book,
            period,
            Some(at),
            income_definition.excluded_classes(),
        ),
        (db, book, at),
        (&spec, end),
        |entry| Ok(fa_registers::entry_period(book, entry)? == period),
    )? {
        Ok(income) => income,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if stock.base_unit != spec.base_unit || income.base_unit != spec.base_unit {
        return Err(KernelError::Corrupt("native member functional unit drift".into()).into());
    }
    let expected_entity = spec.entities.first().map(|entity| entity.code.as_str());
    if stock
        .cells
        .iter()
        .chain(&stock.pending)
        .any(|cell| cell.key.entity.as_deref() != expected_entity)
        || income
            .cells
            .iter()
            .chain(&income.pending)
            .any(|cell| cell.key.entity.as_deref() != expected_entity)
    {
        return Err(KernelError::Corrupt(
            "native member fold names an undeclared legal entity".into(),
        )
        .into());
    }
    let roles = fa_journal::account_roles_at(db, book, at)?;
    let required_accounts: BTreeSet<_> = accounts
        .iter()
        .filter(|account| {
            roles.holds(VId(account.id), "intercompany")
                || roles.holds(VId(account.id), "intercompany_activity")
        })
        .map(|account| account.id)
        .collect();
    let entries = fa_registers::entries_at(db, book, at)?;
    let mut activity = BTreeMap::new();
    for (_, entry, _) in &entries {
        acquisition_binding::observe(&mut activity, entry, end, spec.base_unit);
        if entry.proposal.effective_date <= end
            && entry
                .proposal
                .intercompany_pairs()
                .map_err(|error| KernelError::Corrupt(error.to_string()))?
                .is_some()
        {
            return Ok(Err(refused(
                "native same-book intercompany declarations cannot be reinterpreted as cross-book pair endpoints",
            )));
        }
    }
    let mut writer = Writer::new();
    writer
        .bytes(&spec.canonical_bytes()?)
        .str(period)
        .i32(period_row.start.0)
        .i32(end.0)
        .u64(at.0)
        .fixed(&fa_model::unit::unit_table_digest(&book.units).map_err(encoding)?)
        .fixed(&stock.fold_digest)
        .fixed(&income.fold_digest)
        .list(&accounts, |writer, account| {
            writer
                .u128(account.id)
                .str(&account.code)
                .str(&account.name)
                .u8(account.account_type)
                .bool(account.is_leaf);
        });
    let source_digest = Oid(domain_digest(
        SOURCE_DOMAIN,
        &[&writer.finish().map_err(encoding)?],
    ));
    let closings = match intercompany::income_closings(
        db, cx, book, capability, at, end, &accounts, &roles, &entries, selections,
    )? {
        Ok(closings) => closings,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // The pairs the functional stock fold cancels: both inside its range.
    let in_scope: Vec<_> = entries
        .iter()
        .filter(|(_, entry, _)| {
            entry.proposal.class != EntryClass::PENDING && entry.proposal.effective_date <= end
        })
        .map(|(vid, entry, _)| (*vid, entry))
        .collect();
    let cancelled =
        fa_registers::fx::collect_cancelled_unvalued_pairs(&spec, &book.units, &in_scope);
    let intercompany = match intercompany::prepare(
        &intercompany::PrepareInput {
            book_id: book.book_id,
            functional_unit: spec.base_unit,
            units: &book.units,
            cancelled: &cancelled,
            period,
            through: end,
            source_digest,
            accounts: &accounts,
            required_accounts: &required_accounts,
            entries: &entries,
            selections,
            closings: &closings,
        },
        |entry| Ok(fa_registers::entry_period(book, entry)?),
    )? {
        Ok(prepared) => prepared,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let source_digest = intercompany.source_digest(source_digest)?;
    Ok(Ok(NativeConsolidationSource {
        producer: capability
            .holds(fa_policy::Op::Produce)
            .then_some(capability.holder()),
        snapshot: BookSnapshot {
            book_id: book.book_id,
            branch_id: Id128::TRUNK,
            known_at: at.0,
            period: period.to_string(),
            effective_from: period_row.start,
            effective_through: end,
            source_digest,
        },
        functional_unit: spec.base_unit,
        accounts,
        stock: stock
            .cells
            .into_iter()
            .map(|cell| AccountBalance {
                account_id: cell.key.account.0,
                unit_id: cell.key.unit_id,
                debits: cell.debits,
                credits: cell.credits,
            })
            .collect(),
        income: income
            .cells
            .into_iter()
            .map(|cell| AccountBalance {
                account_id: cell.key.account.0,
                unit_id: cell.key.unit_id,
                debits: cell.debits,
                credits: cell.credits,
            })
            .collect(),
        units: book.units.clone(),
        posted_history_digest: translation::posted_history_digest(&spec, end, &entries)?,
        activity,
        intercompany,
        translation: None,
    }))
}

fn single_role(
    roles: &fa_journal::account_role::AccountRoles,
    name: &str,
) -> Result<Option<u128>, Refusal> {
    let mut accounts = roles.accounts_with(name).into_iter();
    match (accounts.next(), accounts.next()) {
        (None, None) => Ok(None),
        (Some(account), None) => Ok(Some(account.0)),
        _ => Err(super::refusal(
            format!("native multi-book consolidation requires at most one {name} account"),
            format!(
                "in the book that has several, `fa chart role <account> {name} --remove` takes the role from an account, and `fa chart roles` shows which accounts hold it; then select a known_at of that book after that"
            ),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn group_at<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    period: &str,
    at: CommitSeq,
    selected: &[NativeConsolidationMember],
    selection: &NativeGroupSelection,
    acquisitions: Vec<NativeAcquisition>,
) -> Outcome<NativeMultiBookConsolidation> {
    let historical = crate::certificate::context_at(db, book, at)?;
    let book = historical.book();
    if let Err(refusal) = crate::certificate::verify_functional_sources(db, cx, book, at)? {
        return Ok(Err(refusal));
    }
    if !matches!(super::book_kind_at_db(db, book, at)?, BookKind::Primary) {
        return Ok(Err(refused(
            "a consolidation book cannot be an adjustment layer",
        )));
    }
    let spec = fa_journal::genesis::read_book_spec_at(db, at)?.ok_or(BookError::NoBook)?;
    if spec.entities.len() < 2 || selected.len() != spec.entities.len() {
        return Ok(Err(refused(
            "supply exactly one native member book for every declared group entity, with at least two entities in the group",
        )));
    }
    if let Err(refusal) = spec.validate_functional_units(&book.units) {
        return Ok(Err(refusal));
    }
    let period_row = match period_at(db, book, period, at)? {
        Ok(period) => period,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let end = through(&period_row)?;
    let chart = chart_at(db, book, at)?;
    let account_codes: BTreeMap<_, _> = chart
        .iter()
        .map(|account| (account.code.as_str(), account))
        .collect();
    let account_names: BTreeMap<_, _> = chart
        .iter()
        .map(|account| (account.id, (account.code.clone(), account.name.clone())))
        .collect();
    let entity_codes: BTreeMap<_, _> = spec
        .entities
        .iter()
        .map(|entity| (super::entity_id(book, &entity.code), entity.code.clone()))
        .collect();
    let entity_by_code: BTreeMap<_, _> = entity_codes
        .iter()
        .map(|(id, code)| (code.as_str(), *id))
        .collect();
    let roles = fa_journal::account_roles_at(db, book, at)?;
    let mut selected_ownership = BTreeMap::new();
    if let Some(bindings) = &selection.ownership {
        if bindings.len() > spec.entities.len() {
            return Ok(Err(refused(
                "ownership selections cannot outnumber the declared group entities",
            )));
        }
        for binding in bindings {
            let (Some(&parent), Some(&subsidiary)) = (
                entity_by_code.get(binding.parent.as_str()),
                entity_by_code.get(binding.subsidiary.as_str()),
            ) else {
                return Ok(Err(refused(
                    "an ownership selection names an unknown group entity at the selected prefix",
                )));
            };
            let Some(account) = account_codes.get(binding.investment_account.as_str()) else {
                return Ok(Err(refused(format!(
                    "ownership investment account {} is absent from the historical group chart",
                    binding.investment_account,
                ))));
            };
            if !account.is_leaf
                || account.account_type != 1
                || !roles.holds(VId(account.id), "investment_in_subsidiary")
            {
                return Ok(Err(refused(format!(
                    "ownership investment account {} must be an Asset leaf with the investment_in_subsidiary role at the selected group prefix",
                    binding.investment_account,
                ))));
            }
            if selected_ownership
                .insert((parent, subsidiary), account.id)
                .is_some()
            {
                return Ok(Err(refused(format!(
                    "duplicate ownership selection for {} -> {}",
                    binding.parent, binding.subsidiary,
                ))));
            }
        }
    }
    let mut intercompany = match intercompany::bind(
        selected,
        &entity_by_code,
        &intercompany::BindPeriod {
            code: period,
            through: end,
            reporting_unit: spec.base_unit,
        },
    )? {
        Ok(bound) => bound,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut seen = BTreeSet::new();
    let mut members = Vec::with_capacity(selected.len());
    let mut translation_plans = Vec::new();
    let mut mapped_stock = BTreeMap::<(Id128, u128), i128>::new();
    for member in selected {
        let Some(&entity_id) = entity_by_code.get(member.entity_code.as_str()) else {
            return Ok(Err(refused(format!(
                "unknown group entity {} at the group prefix",
                member.entity_code,
            ))));
        };
        if !seen.insert(entity_id) {
            return Ok(Err(refused("a group entity occurs more than once")));
        }
        let source = &member.source;
        match translation::plan_for_member(
            member,
            entity_id,
            at,
            spec.base_unit,
            &book.units,
            &chart,
        ) {
            Ok(Some(mut plan)) => {
                plan.transaction_amounts = intercompany
                    .transaction_amounts
                    .remove(&source.book_id())
                    .unwrap_or_default();
                translation_plans.push(plan);
            }
            Ok(None) => {}
            Err(refusal) => return Ok(Err(refusal)),
        }
        let source_by_code: BTreeMap<_, _> = source
            .accounts
            .iter()
            .map(|account| (account.code.as_str(), account))
            .collect();
        let mut mapping = Vec::with_capacity(member.account_mapping.len());
        let mut destinations = BTreeMap::new();
        for (local_code, group_code) in &member.account_mapping {
            let (Some(local_account), Some(group_account)) = (
                source_by_code.get(local_code.as_str()),
                account_codes.get(group_code.as_str()),
            ) else {
                return Ok(Err(refused(format!(
                    "mapping {local_code} -> {group_code} does not name both historical charts"
                ))));
            };
            mapping.push(AccountMapping {
                source_account_id: local_account.id,
                group_account_id: group_account.id,
            });
            destinations.insert(local_account.id, group_account.id);
        }
        for row in &source.stock {
            if let Some(&destination) = destinations.get(&row.account_id) {
                let net = row
                    .debits
                    .checked_sub(row.credits)
                    .ok_or(fa_registers::RegisterError::Overflow)?;
                let total = mapped_stock.entry((entity_id, destination)).or_default();
                *total = total
                    .checked_add(net)
                    .ok_or(fa_registers::RegisterError::Overflow)?;
            }
        }
        let required_accounts: BTreeSet<_> = destinations
            .iter()
            .filter(|(_, destination)| {
                roles.holds(VId(**destination), "intercompany")
                    || roles.holds(VId(**destination), "intercompany_activity")
            })
            .map(|(source, _)| *source)
            .collect();
        if let Err(mut refusal) = source.intercompany.require_coverage(
            &required_accounts,
            intercompany::PairsRequiredBy::GroupMapping,
        ) {
            // The fix stays: it names the leg or the revaluation to repair.
            refusal.message = format!(
                "member {}: mapped activity reaches a group intercompany-role account without complete native attribution: {}",
                member.entity_code, refusal.message
            );
            return Ok(Err(refusal));
        }
        members.push(BookMemberInput {
            entity_id,
            snapshot: source.snapshot.clone(),
            functional_unit: source.functional_unit.0,
            accounts: source.accounts.clone(),
            mapping: ChartMapping {
                version: member.mapping_version,
                entries: mapping,
            },
            stock: source.stock.clone(),
            income: source.income.clone(),
            intercompany: intercompany
                .inputs
                .remove(&source.book_id())
                .unwrap_or_default(),
        });
    }
    let entity_vertices: BTreeMap<_, _> = spec
        .entities
        .iter()
        .map(|entity| {
            (
                legal_entity_vid(book.book_id, &entity.code),
                entity.code.as_str(),
            )
        })
        .collect();
    let rea = fa_journal::rea::read_rea_at(db, book, at)?;
    let investments: Vec<_> = roles
        .accounts_with("investment_in_subsidiary")
        .into_iter()
        .collect();
    let capital: Vec<_> = roles
        .accounts_with("contributed_capital")
        .into_iter()
        .map(|id| id.0)
        .collect();
    let (nci, nci_income) = match (
        single_role(&roles, "noncontrolling_interest"),
        single_role(&roles, "noncontrolling_interest_income"),
    ) {
        (Ok(equity), Ok(income)) => (equity, income),
        (Err(refusal), _) | (_, Err(refusal)) => return Ok(Err(refusal)),
    };
    let mut ownership = Vec::new();
    let mut ownership_bindings = Vec::new();
    let mut controls = BTreeMap::new();
    let mut parents = BTreeMap::new();
    for edge in &rea.relationships {
        let RelationshipKind::Owns { pct } = edge.spec.kind else {
            continue;
        };
        if !edge.spec.is_active_on(end) {
            continue;
        }
        let (Some(&parent), Some(&child)) = (
            entity_vertices.get(&edge.spec.from),
            entity_vertices.get(&edge.spec.to),
        ) else {
            continue;
        };
        if investments.is_empty() || capital.is_empty() {
            return Ok(Err(refused(
                "the group has an ownership relationship but no investment_in_subsidiary or contributed_capital role",
            )));
        }
        let basis_points = match super::stake_bps(pct.num(), pct.den(), parent, child) {
            Ok(value) => value,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let parent_id = entity_by_code[parent];
        let subsidiary_id = entity_by_code[child];
        controls.insert((parent_id, subsidiary_id), edge);
        let investment = if selection.ownership.is_some() {
            let Some(account) = selected_ownership.remove(&(parent_id, subsidiary_id)) else {
                return Ok(Err(refused(format!(
                    "ownership selections must cover every active group relationship; missing {parent} -> {child}"
                ))));
            };
            account
        } else {
            let carried: Vec<_> = investments
                .iter()
                .filter(|id| {
                    mapped_stock
                        .get(&(parent_id, id.0))
                        .is_some_and(|net| *net != 0)
                })
                .collect();
            match carried.as_slice() {
                [] => investments[0].0,
                [only] => only.0,
                _ => {
                    return Ok(Err(refused(format!(
                        "group parent {parent} carries investments on several investment_in_subsidiary accounts; supply explicit ownership selections for every active group relationship"
                    ))));
                }
            }
        };
        ownership.push(OwnershipSpec {
            parent_entity: parent_id,
            subsidiary_entity: subsidiary_id,
            ownership_bps: basis_points,
            investment_account_id: investment,
            subsidiary_equity_account_ids: capital.clone(),
            nci_equity_account_id: nci,
            nci_income_account_id: nci_income,
            rounding_law: CONSOLIDATION_ROUNDING,
            acquisition_allocation: None,
        });
        let Some((investment_code, _)) = account_names.get(&investment) else {
            return Ok(Err(refused(
                "the selected ownership investment account is absent from the historical group chart",
            )));
        };
        ownership_bindings.push(NativeOwnershipBinding {
            parent: parent.to_string(),
            subsidiary: child.to_string(),
            ownership_bps: basis_points,
            investment_account: investment_code.clone(),
        });
        parents.insert(child.to_string(), (parent.to_string(), basis_points));
    }
    if !selected_ownership.is_empty() {
        return Ok(Err(refused(
            "an ownership selection does not name an active in-group OWNS relationship at the selected group prefix and period end",
        )));
    }
    ownership_bindings.sort_by(|left, right| {
        (&left.parent, &left.subsidiary).cmp(&(&right.parent, &right.subsidiary))
    });
    let adjustments = match adjustments::read(
        db,
        cx,
        book,
        &period_row,
        spec.base_unit,
        end,
        at,
        &entity_by_code,
        &roles,
        &translation_plans
            .iter()
            .map(|plan| plan.cta_account_id)
            .collect(),
    )? {
        Ok(adjustments) => adjustments,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let input = MultiBookConsolidationInput {
        consolidation_book_id: book.book_id,
        branch_id: Id128::TRUNK,
        known_at: at.0,
        period: period.to_string(),
        effective_from: period_row.start,
        effective_through: end,
        reporting_unit: spec.base_unit.0,
        accounts: chart,
        members,
        ownership,
    };
    let evaluated = if translation_plans.is_empty() {
        let allocations = match acquisition_binding::bind(
            db,
            book,
            at,
            &input,
            selected,
            &acquisitions,
            &roles,
            &controls,
            adjustments.as_ref(),
        )? {
            Ok(value) => value,
            Err(refusal) => return Ok(Err(refusal)),
        };
        consolidate_multi_book_with_closing(
            &input,
            ReportingConsolidationOptions {
                closings: &intercompany.closings,
                adjustments: adjustments.as_ref(),
                acquisitions: &allocations,
            },
        )
        .map(|run| (run, None, Vec::new()))
    } else {
        if !acquisitions.is_empty() {
            return Ok(Err(refused(
                "acquisitions require all members to use the group reporting currency",
            )));
        }
        let current = asupersync::Cx::current().ok_or_else(|| {
            KernelError::Corrupt("native translation arithmetic requires the caller context".into())
        })?;
        let arithmetic = current.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(10_000_000, 0),
            4096,
        );
        consolidate_multi_book_translated(
            &mut budget,
            &input,
            &translation_plans,
            &book.units,
            TranslatedConsolidationOptions {
                adjustments: adjustments.as_ref(),
                closings: &intercompany.closings,
            },
        )
        .map(
            |TranslatedConsolidation {
                 run,
                 audit,
                 plan_bytes,
                 reporting_members,
             }| {
                (
                    run.group.clone(),
                    Some((run, audit.run_digest, plan_bytes)),
                    reporting_members,
                )
            },
        )
    };
    let (run, mut translated, prepared) = match evaluated {
        Ok(run) => run,
        Err(error) => {
            return Ok(Err(super::concordat_refusal(
                &error,
                &entity_codes,
                &account_names,
                &book.units,
            )));
        }
    };
    let (shared_digest, translation_artifact) = match &mut translated {
        Some((translated, run_digest, plan_bytes)) if selection.exporting() => {
            // Capture the exact bytes before splitting off the display rows and
            // private predecessor carries. Do not reconstruct them from JSON.
            let bytes = translated.canonical_bytes().map_err(encoding)?;
            let source_bytes = if selection.export_sources {
                match super::multi_book::source_evidence(
                    &input,
                    adjustments.as_ref(),
                    &intercompany.closings,
                ) {
                    Ok(bytes) => Some(bytes),
                    Err(error) => {
                        return Ok(Err(super::concordat_refusal(
                            &error,
                            &entity_codes,
                            &account_names,
                            &book.units,
                        )));
                    }
                }
            } else {
                None
            };
            let artifact = NativeTranslationArtifact {
                bytes,
                plan_bytes: std::mem::take(plan_bytes),
                source_bytes,
                run_digest: *run_digest,
                source_input_digest: translated.source_input_digest,
                translation_plan_digest: translated.translation_plan_digest,
            };
            (*run_digest, Some(artifact))
        }
        Some((_, run_digest, _)) => (*run_digest, None),
        None if selection.exporting() => {
            return Ok(Err(refused(
                "exporting a translated run requires a foreign-functional member",
            )));
        }
        None => (run.digest().map_err(encoding)?, None),
    };
    let financial_digest = run.run.digest().map_err(encoding)?.0;
    let mut group_members: Vec<_> = spec
        .entities
        .iter()
        .map(|entity| GroupMember {
            code: entity.code.clone(),
            name: entity.name.clone(),
            parent: parents.get(&entity.code).map(|(parent, _)| parent.clone()),
            ownership_bps: parents.get(&entity.code).map(|(_, stake)| *stake),
        })
        .collect();
    group_members.sort_by(|left, right| left.code.cmp(&right.code));
    let group = Consolidation {
        period: period.to_string(),
        known_at: at,
        effective_through: end,
        members: group_members,
        rounding_law: CONSOLIDATION_ROUNDING,
        run: run.run,
        run_digest: financial_digest,
        entity_codes,
        accounts: account_names,
    };
    let spec_bytes = spec.canonical_bytes()?;
    let group_bytes = group.canonical_bytes().map_err(encoding)?;
    let evidence_digest = translation::evidence_digest(selected)?;
    let input_digest = match &translated {
        Some((translated, _, _)) => {
            let evidence = evidence_digest.as_ref().ok_or_else(|| {
                KernelError::Corrupt("native translation evidence commitment is missing".into())
            })?;
            Oid(domain_digest(
                TRANSLATED_INPUT_DOMAIN,
                &[
                    &translated.source_input_digest.0,
                    &translated.translation_plan_digest.0,
                    &evidence.0,
                ],
            ))
        }
        None => run.input_digest,
    };
    let mut commitments: Vec<&[u8]> = vec![&shared_digest.0, &spec_bytes, &group_bytes];
    if let Some(evidence) = &evidence_digest {
        commitments.push(&evidence.0);
    }
    let run_digest = Oid(domain_digest(RUN_DOMAIN, &commitments));
    let elimination_basis = journal::basis(
        spec.base_unit,
        input_digest,
        run_digest,
        &run.members,
        &group_bytes,
    )?;
    let (translations, translation_carries) = translation::reports_and_carries(
        selected,
        translated.map_or_else(Vec::new, |(run, _, _)| run.translations),
        &group.entity_codes,
        at,
        run_digest,
    )?;
    let reporting_stock = reporting::Stock::capture(&translations, prepared)?;
    Ok(Ok(NativeMultiBookConsolidation {
        base_unit: spec.base_unit,
        group,
        members: run.members,
        input_digest,
        run_digest,
        translations,
        translation_artifact,
        intercompany: intercompany.reports,
        ownership: ownership_bindings,
        acquisitions,
        group_adjustments: adjustments.map(|adjustments| adjustments.snapshot),
        elimination_basis,
        reporting_stock,
        translation_carries,
    }))
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Load a complete native member source under current whole-book Read
    /// authority. Original history and retained FX valuations are verified;
    /// authority is rechecked after hydration and before returning the source.
    pub async fn consolidation_source(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<NativeConsolidationSource> {
        self.consolidation_source_selected(
            cx,
            principal,
            capability,
            period,
            known_at,
            &NativeConsolidationSelection::default(),
        )
        .await
    }

    /// Consolidate complete native member sources against this group's
    /// historical chart and ownership graph. Source prefixes remain independent
    /// and no posting, certification or production authority is inferred.
    pub async fn consolidate_member_books(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        period: &str,
        known_at: Option<CommitSeq>,
        members: &[NativeConsolidationMember],
    ) -> Outcome<NativeMultiBookConsolidation> {
        self.consolidate_member_books_selected(
            cx,
            principal,
            capability,
            period,
            known_at,
            members,
            &NativeGroupSelection::default(),
        )
        .await
    }

    /// Consolidate using explicit investment bindings for the group's retained
    /// ownership graph. The common engine validates each pooled or separate
    /// investment against its subsidiaries' capital after currency translation.
    #[allow(clippy::too_many_arguments)]
    pub async fn consolidate_member_books_selected(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        period: &str,
        known_at: Option<CommitSeq>,
        members: &[NativeConsolidationMember],
        selection: &NativeGroupSelection,
    ) -> Outcome<NativeMultiBookConsolidation> {
        self.consolidate_member_books_with_acquisitions(
            cx,
            principal,
            capability,
            period,
            known_at,
            members,
            selection,
            &[],
        )
        .await
    }

    /// Read selected allocation Workpapers and their independent reviews at
    /// the same historical group prefix used to select the ownership graph.
    #[allow(clippy::too_many_arguments)]
    pub async fn consolidate_member_books_with_acquisitions(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        period: &str,
        known_at: Option<CommitSeq>,
        members: &[NativeConsolidationMember],
        selection: &NativeGroupSelection,
        documents: &[Oid],
    ) -> Outcome<NativeMultiBookConsolidation> {
        if selection.exporting()
            && members
                .iter()
                .any(|member| member.source.producer != Some(principal))
        {
            return Ok(Err(Refusal::new(
                fa_journal::refusal::code::CAPABILITY,
                fa_journal::refusal::exit::SAFETY,
                "export requires Produce authority on every member source",
                "plan §12.4 (governed translation evidence)",
                "reload every member with Read and Produce for the exporting principal",
            )));
        }
        let at = match self
            .prepare_functional_report(cx, principal, capability, known_at, selection.exporting())
            .await?
        {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if !documents.is_empty() && (documents.len() >= members.len() || documents.len() > 1024) {
            return Ok(Err(refused(
                "too many acquisition Workpapers for the group",
            )));
        }
        let ordered: BTreeSet<_> = documents.iter().copied().collect();
        if ordered.len() != documents.len() {
            return Ok(Err(refused("duplicate acquisition Workpaper")));
        }
        let mut acquisitions = Vec::with_capacity(documents.len());
        let mut remaining = 4096_usize;
        for document in ordered {
            let allocation = match self.read_acquisition(cx, capability, at, document).await? {
                Ok(value) => value,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let Some(left) = remaining.checked_sub(allocation.components.len()) else {
                return Ok(Err(refused(
                    "too many acquisition components for the group",
                )));
            };
            remaining = left;
            acquisitions.push(allocation);
        }
        let result = self.query(cx, |db, book| {
            group_at(db, cx, book, period, at, members, selection, acquisitions)
        })?;
        if let Err(refusal) = self.admit_functional_report(
            cx,
            principal,
            capability,
            Some(at),
            selection.exporting(),
        )? {
            return Ok(Err(refusal));
        }
        Ok(result)
    }
}
