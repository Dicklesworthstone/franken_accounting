//! Report-only attribution of authenticated native legs to cross-book pairs.
//!
//! Selections associate existing source evidence. They do not create a journal
//! declaration, alter postings, or assert a source balance.

use std::collections::{BTreeMap, BTreeSet};

use super::super::multi_book::MemberIntercompanyContribution;
use fa_journal::{KernelError, Refusal};
use fa_model::{Entry, EntryClass, EntryRef, Id128, Oid, Writer, domain_digest};
use fa_money::{Side, UnitId};
use fa_statements::Account;
use fa_statements::concordat::IntercompanyPairKind;
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::{BookError, Outcome};

use super::{NativeConsolidationMember, NativeCurrentRateSelection, encoding, refused};

const MAX_PAIRS: usize = 4096;

const PAIR_DOMAIN: &[u8] = b"fa:native-intercompany-source:v1";
const SOURCE_DOMAIN: &[u8] = b"fa:native-intercompany-selection:v1";
const ASSOCIATION_DOMAIN: &[u8] = b"fa:native-intercompany-carry-basis:v1";

/// A report association between two exact, retained native posting legs.
///
/// Amounts, account types, source identity and reversal descendants are loaded
/// from each book. The association itself is caller-selected report input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeIntercompanySelection {
    pub pair_key: String,
    pub entry: EntryRef,
    pub leg_ordinal: u16,
    pub counterparty_book: Id128,
    pub counterparty_entry: EntryRef,
    pub counterparty_leg_ordinal: u16,
}

/// Optional evidence selections used while loading one native member.
#[derive(Clone, Debug, Default)]
pub struct NativeConsolidationSelection {
    pub intercompany: Vec<NativeIntercompanySelection>,
    pub translation: Option<NativeCurrentRateSelection>,
}

/// An authenticated, functional-currency endpoint before group elimination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeIntercompanyContribution {
    pub book_id: Id128,
    pub entity_code: String,
    pub entry: EntryRef,
    pub leg_ordinal: u16,
    pub account_code: String,
    pub functional_unit: UnitId,
    /// Cumulative debit-positive balance through the selected period end.
    pub stock_net: i128,
    /// Debit-positive movement in the selected period, including stock accounts.
    pub income_net: i128,
    pub source_digest: Oid,
}

/// Both source endpoints of an explicitly selected report association.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeIntercompanyPair {
    pub pair_key: String,
    pub kind: IntercompanyPairKind,
    pub left: NativeIntercompanyContribution,
    pub right: NativeIntercompanyContribution,
}

#[derive(Clone, Debug)]
struct Observation {
    entry: EntryRef,
    root: EntryRef,
    recorded_at: CommitSeq,
    effective_date: DateDay,
    period: String,
    ordinal: u16,
    account_id: u128,
    account_code: String,
    account_type: u8,
    side: Side,
    native_positive: bool,
    functional_mantissa: i128,
    root_class: EntryClass,
    migration: bool,
}

#[derive(Clone, Debug)]
pub(super) struct PreparedPair {
    selection: NativeIntercompanySelection,
    root_date: DateDay,
    account_id: u128,
    account_code: String,
    account_type: u8,
    root_side: Side,
    kind: IntercompanyPairKind,
    stock_net: i128,
    income_net: i128,
    source_digest: Oid,
}

#[derive(Clone, Copy, Debug)]
struct UncoveredLeg {
    entry: EntryRef,
    ordinal: u16,
}

#[derive(Clone, Debug, Default)]
pub(super) struct PreparedIntercompany {
    pairs: Vec<PreparedPair>,
    uncovered: BTreeMap<u128, UncoveredLeg>,
    closing: BTreeMap<u128, UncoveredLeg>,
}

pub(super) struct BoundIntercompany {
    pub inputs: BTreeMap<Id128, Vec<MemberIntercompanyContribution>>,
    pub reports: Vec<NativeIntercompanyPair>,
}

fn corrupt(message: impl Into<String>) -> BookError {
    KernelError::Corrupt(format!("native intercompany: {}", message.into())).into()
}

fn write_entry(writer: &mut Writer, entry: &EntryRef) {
    writer.u128(entry.vid.0).fixed(&entry.entry_digest);
}

fn write_selection(writer: &mut Writer, selection: &NativeIntercompanySelection) {
    writer.str(&selection.pair_key);
    write_entry(writer, &selection.entry);
    writer
        .u16(selection.leg_ordinal)
        .fixed(&selection.counterparty_book.0);
    write_entry(writer, &selection.counterparty_entry);
    writer.u16(selection.counterparty_leg_ordinal);
}

fn pair_kind(account_type: u8) -> Option<IntercompanyPairKind> {
    match account_type {
        1 | 2 => Some(IntercompanyPairKind::ReciprocalReceivablePayable),
        4 | 5 => Some(IntercompanyPairKind::ReciprocalRevenueExpense),
        _ => None,
    }
}

/// Normalize only native, retained evidence. The period resolver is the native
/// calendar resolver, supplied by the source loader to avoid a second calendar.
fn observations(
    functional_unit: UnitId,
    accounts: &[Account],
    entries: &[(VId, Entry, CommitSeq)],
    mut entry_period: impl FnMut(&Entry) -> Result<String, BookError>,
) -> Result<Vec<Observation>, BookError> {
    let accounts: BTreeMap<_, _> = accounts.iter().map(|row| (row.id, row)).collect();
    let by_id: BTreeMap<_, _> = entries
        .iter()
        .map(|(vid, entry, at)| (*vid, (entry, *at)))
        .collect();
    if by_id.len() != entries.len() {
        return Err(corrupt("a retained entry identity occurs more than once"));
    }
    let mut reversed = BTreeSet::new();
    for (_, entry, _) in entries {
        if entry.proposal.class == EntryClass::REVERSAL {
            let [target] = entry.proposal.supersession.as_slice() else {
                return Err(corrupt("a reversal requires one immutable target"));
            };
            if !reversed.insert(target.target.vid) {
                return Err(corrupt(
                    "one immutable entry has multiple reversal descendants",
                ));
            }
        }
    }
    let mut origins = BTreeMap::new();
    let mut rows = Vec::new();
    for (vid, entry, at) in entries {
        if entry.proposal.class == EntryClass::PENDING || entry.proposal.legs.is_empty() {
            continue;
        }
        let origin = super::translation::entry_origin(*vid, &by_id, &mut origins)?;
        if origin.class == EntryClass::PENDING {
            return Err(corrupt("a posted reversal has an unposted Pending origin"));
        }
        let (root, _) = by_id
            .get(&origin.root)
            .ok_or_else(|| corrupt("the immutable posting root is missing"))?;
        let period = entry_period(entry)?;
        for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
            let ordinal =
                u16::try_from(ordinal).map_err(|_| corrupt("a native entry has too many legs"))?;
            let account = accounts.get(&leg.account_ref.0).ok_or_else(|| {
                corrupt("a retained leg does not resolve to the historical native chart")
            })?;
            if !account.is_leaf || leg.amount.mantissa < 0 {
                return Err(corrupt(
                    "a retained leg has an invalid posting account or amount",
                ));
            }
            let functional_mantissa = match leg.base_amount {
                Some(base)
                    if base.unit == functional_unit
                        && base.mantissa >= 0
                        && (leg.amount.unit != functional_unit || base == leg.amount) =>
                {
                    base.mantissa
                }
                None if leg.amount.unit == functional_unit => leg.amount.mantissa,
                _ => {
                    return Err(corrupt(
                        "a retained leg has no authenticated functional carrying amount",
                    ));
                }
            };
            rows.push(Observation {
                entry: entry.entry_ref(*vid),
                root: root.entry_ref(origin.root),
                recorded_at: *at,
                effective_date: entry.proposal.effective_date,
                period: period.clone(),
                ordinal,
                account_id: account.id,
                account_code: account.code.clone(),
                account_type: account.account_type,
                side: leg.side,
                native_positive: leg.amount.mantissa > 0,
                functional_mantissa,
                root_class: origin.class,
                migration: origin.migration || origin.class == EntryClass::MIGRATION,
            });
        }
    }
    rows.sort_by_key(|row| (row.recorded_at, row.entry.vid, row.ordinal));
    Ok(rows)
}

/// Authenticate selected roots, derive their complete reversal closure and prove
/// gross role coverage before returning opaque source state.
pub(super) fn prepare(
    book_id: Id128,
    functional_unit: UnitId,
    period: &str,
    through: DateDay,
    source_digest: Oid,
    accounts: &[Account],
    required_accounts: &BTreeSet<u128>,
    entries: &[(VId, Entry, CommitSeq)],
    selections: &[NativeIntercompanySelection],
    entry_period: impl FnMut(&Entry) -> Result<String, BookError>,
) -> Outcome<PreparedIntercompany> {
    if selections.len() > MAX_PAIRS {
        return Ok(Err(refused("too many native intercompany pair selections")));
    }
    if selections.iter().any(|selection| {
        selection.pair_key.is_empty()
            || selection.pair_key.trim() != selection.pair_key
            || selection.pair_key.contains('\0')
            || selection.pair_key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES
    }) {
        return Ok(Err(refused(
            "native intercompany pair keys must be nonempty, bounded and have no surrounding whitespace",
        )));
    }
    let rows = observations(functional_unit, accounts, entries, entry_period)?;
    let mut by_root: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for row in &rows {
        by_root
            .entry((row.root, row.ordinal))
            .or_default()
            .push(row);
    }
    let by_leg: BTreeMap<_, _> = rows
        .iter()
        .map(|row| ((row.entry.vid, row.ordinal), row))
        .collect();
    let mut selections: Vec<_> = selections.iter().collect();
    selections.sort_by(|left, right| left.pair_key.cmp(&right.pair_key));
    let mut keys = BTreeSet::new();
    let mut roots = BTreeSet::new();
    let mut selected_accounts = BTreeSet::new();
    let mut prepared = PreparedIntercompany::default();
    for selection in selections {
        if !keys.insert(&selection.pair_key) {
            return Ok(Err(refused(format!(
                "intercompany pair {} occurs more than once in one source",
                selection.pair_key
            ))));
        }
        if !roots.insert((selection.entry.vid, selection.leg_ordinal)) {
            return Ok(Err(refused(
                "an intercompany root leg may be selected only once, including a zero-net lineage",
            )));
        }
        if selection.counterparty_book == book_id {
            return Ok(Err(refused(
                "a cross-book intercompany selection requires a different counterparty book",
            )));
        }
        let Some(root) = by_leg.get(&(selection.entry.vid, selection.leg_ordinal)) else {
            return Ok(Err(refused(
                "the selected intercompany root leg is not a retained posted leg at this source prefix",
            )));
        };
        if root.entry != selection.entry {
            return Ok(Err(refused(
                "the selected intercompany entry digest does not match its retained immutable entry",
            )));
        }
        if root.root != root.entry {
            return Ok(Err(refused(
                "select the original intercompany root leg; reversal descendants are included automatically",
            )));
        }
        if root.effective_date > through {
            return Ok(Err(refused(
                "the selected intercompany root is effective after the report period",
            )));
        }
        if root.root_class == EntryClass::CLOSING || root.migration {
            return Ok(Err(refused(
                "intercompany roots require native economic postings, not Closing or Migration aggregates",
            )));
        }
        if !root.native_positive {
            return Ok(Err(refused(
                "an intercompany root must have a positive native posting amount",
            )));
        }
        let Some(kind) = pair_kind(root.account_type) else {
            return Ok(Err(refused(
                "intercompany roots require an Asset, Liability, Revenue or Expense account",
            )));
        };
        let mut stock_net = 0_i128;
        let mut income_net = 0_i128;
        let mut lineage = Vec::new();
        for row in &by_root[&(root.entry, selection.leg_ordinal)] {
            if row.account_id != root.account_id
                || row.functional_mantissa != root.functional_mantissa
                || row.account_type != root.account_type
            {
                return Err(corrupt(
                    "a selected reversal lineage changes its authenticated posting leg",
                ));
            }
            lineage.push(row);
            if row.effective_date <= through {
                let signed = match row.side {
                    Side::Debit => row.functional_mantissa,
                    Side::Credit => row
                        .functional_mantissa
                        .checked_neg()
                        .ok_or(fa_registers::RegisterError::Overflow)?,
                };
                stock_net = stock_net
                    .checked_add(signed)
                    .ok_or(fa_registers::RegisterError::Overflow)?;
                if row.period == period {
                    income_net = income_net
                        .checked_add(signed)
                        .ok_or(fa_registers::RegisterError::Overflow)?;
                }
            }
        }
        let mut writer = Writer::new();
        writer.fixed(&source_digest.0).fixed(&book_id.0);
        write_selection(&mut writer, selection);
        writer
            .i128(stock_net)
            .i128(income_net)
            .list(&lineage, |writer, row| {
                write_entry(writer, &row.entry);
                writer
                    .u64(row.recorded_at.0)
                    .i32(row.effective_date.0)
                    .str(&row.period)
                    .u16(row.ordinal)
                    .bool(row.side == Side::Debit)
                    .i128(row.functional_mantissa);
            });
        let source_digest = Oid(domain_digest(
            PAIR_DOMAIN,
            &[&writer.finish().map_err(encoding)?],
        ));
        selected_accounts.insert(root.account_id);
        prepared.pairs.push(PreparedPair {
            selection: selection.clone(),
            root_date: root.effective_date,
            account_id: root.account_id,
            account_code: root.account_code.clone(),
            account_type: root.account_type,
            root_side: root.side,
            kind,
            stock_net,
            income_net,
            source_digest,
        });
    }
    for row in &rows {
        if row.effective_date > through || !row.native_positive {
            continue;
        }
        let example = UncoveredLeg {
            entry: row.entry,
            ordinal: row.ordinal,
        };
        if row.root_class == EntryClass::CLOSING {
            prepared.closing.entry(row.account_id).or_insert(example);
        }
        if !roots.contains(&(row.root.vid, row.ordinal)) {
            prepared.uncovered.entry(row.account_id).or_insert(example);
        }
    }
    for account in selected_accounts.union(required_accounts) {
        if let Some(leg) = prepared.closing.get(account) {
            return Ok(Err(refused(format!(
                "intercompany account {account:032x} has aggregate Closing lineage at {:032x}/{}; native per-pair closing attribution is not available",
                leg.entry.vid.0, leg.ordinal
            ))));
        }
    }
    if let Err(error) = prepared.require_coverage(required_accounts) {
        return Ok(Err(error));
    }
    Ok(Ok(prepared))
}

impl PreparedIntercompany {
    /// Selected income roots have already passed the aggregate Closing
    /// refusal. A zero net from their reversal lineage is still unclosed
    /// activity, with an independently retained per-pair carrying value.
    pub(super) fn has_income_pairs(&self) -> bool {
        self.pairs
            .iter()
            .any(|pair| pair.kind == IntercompanyPairKind::ReciprocalRevenueExpense)
    }

    /// Preserve the pre-existing source digest exactly when no pairs are selected.
    pub(super) fn source_digest(&self, original: Oid) -> Result<Oid, BookError> {
        if self.pairs.is_empty() {
            return Ok(original);
        }
        let mut writer = Writer::new();
        writer.fixed(&original.0).list(&self.pairs, |writer, pair| {
            writer.fixed(&pair.source_digest.0);
        });
        Ok(Oid(domain_digest(
            SOURCE_DOMAIN,
            &[&writer.finish().map_err(encoding)?],
        )))
    }

    /// Existing historical pair segmentation is part of a foreign source's
    /// opening basis because translating split components changes rounding.
    pub(super) fn association_basis(
        &self,
        book_id: Id128,
        through: DateDay,
    ) -> Result<Option<Oid>, BookError> {
        let pairs: Vec<_> = self
            .pairs
            .iter()
            .filter(|pair| pair.root_date <= through)
            .collect();
        if pairs.is_empty() {
            return Ok(None);
        }
        let mut writer = Writer::new();
        writer.fixed(&book_id.0).list(&pairs, |writer, pair| {
            write_selection(writer, &pair.selection);
        });
        Ok(Some(Oid(domain_digest(
            ASSOCIATION_DOMAIN,
            &[&writer.finish().map_err(encoding)?],
        ))))
    }

    /// Applied both to historical native roles and group-mapped roles. This
    /// checks identities, so offsetting or rounded-to-zero native activity counts.
    pub(super) fn require_coverage(&self, accounts: &BTreeSet<u128>) -> Result<(), Refusal> {
        for account in accounts {
            if let Some(leg) = self.closing.get(account) {
                return Err(refused(format!(
                    "intercompany account {account:032x} has unsupported aggregate Closing lineage at {:032x}/{}",
                    leg.entry.vid.0, leg.ordinal
                )));
            }
            if let Some(leg) = self.uncovered.get(account) {
                return Err(refused(format!(
                    "intercompany-role account {account:032x} has an unselected gross native posting at {:032x}/{}",
                    leg.entry.vid.0, leg.ordinal
                )));
            }
        }
        Ok(())
    }
}

/// Check both real source identities before converting selected contributions
/// to the pure engine's group-entity coordinates.
pub(super) fn bind(
    members: &[NativeConsolidationMember],
    entities: &BTreeMap<&str, Id128>,
) -> Outcome<BoundIntercompany> {
    let mut by_key: BTreeMap<&str, Vec<(&NativeConsolidationMember, &PreparedPair)>> =
        BTreeMap::new();
    let mut books = BTreeSet::new();
    for member in members {
        if !books.insert(member.source.book_id()) {
            return Ok(Err(refused(
                "one native book cannot supply multiple group member identities",
            )));
        }
        for pair in &member.source.intercompany.pairs {
            by_key
                .entry(&pair.selection.pair_key)
                .or_default()
                .push((member, pair));
        }
    }
    let mut bound = BoundIntercompany {
        inputs: BTreeMap::new(),
        reports: Vec::new(),
    };
    for (key, mut endpoints) in by_key {
        endpoints.sort_by_key(|(member, _)| member.source.book_id());
        let [(left, lp), (right, rp)] = endpoints.as_slice() else {
            return Ok(Err(refused(format!(
                "intercompany pair {key} must have exactly two reciprocal native source endpoints"
            ))));
        };
        let reciprocal = lp.selection.counterparty_book == right.source.book_id()
            && rp.selection.counterparty_book == left.source.book_id()
            && lp.selection.counterparty_entry == rp.selection.entry
            && rp.selection.counterparty_entry == lp.selection.entry
            && lp.selection.counterparty_leg_ordinal == rp.selection.leg_ordinal
            && rp.selection.counterparty_leg_ordinal == lp.selection.leg_ordinal;
        if !reciprocal {
            return Ok(Err(refused(format!(
                "intercompany pair {key} does not identify reciprocal native books, entry digests and leg ordinals"
            ))));
        }
        if !matches!(
            (lp.account_type, rp.account_type),
            (1, 2) | (2, 1) | (4, 5) | (5, 4)
        ) || lp.root_side == rp.root_side
        {
            return Ok(Err(refused(format!(
                "intercompany pair {key} requires complementary account types and opposite root posting sides"
            ))));
        }
        let Some(left_entity) = entities.get(left.entity_code.as_str()).copied() else {
            return Ok(Err(refused(format!(
                "unknown group entity {} at the group prefix",
                left.entity_code,
            ))));
        };
        let Some(right_entity) = entities.get(right.entity_code.as_str()).copied() else {
            return Ok(Err(refused(format!(
                "unknown group entity {} at the group prefix",
                right.entity_code,
            ))));
        };
        if left_entity == right_entity {
            return Ok(Err(refused(
                "intercompany counterparties require distinct group entities",
            )));
        }
        for (member, pair, counterparty_entity) in
            [(*left, *lp, right_entity), (*right, *rp, left_entity)]
        {
            bound
                .inputs
                .entry(member.source.book_id())
                .or_default()
                .push(MemberIntercompanyContribution {
                    pair_key: key.to_owned(),
                    kind: pair.kind,
                    account_id: pair.account_id,
                    counterparty_entity,
                    stock_net: pair.stock_net,
                    income_net: pair.income_net,
                });
        }
        let report = |member: &NativeConsolidationMember, pair: &PreparedPair| {
            NativeIntercompanyContribution {
                book_id: member.source.book_id(),
                entity_code: member.entity_code.clone(),
                entry: pair.selection.entry,
                leg_ordinal: pair.selection.leg_ordinal,
                account_code: pair.account_code.clone(),
                functional_unit: member.source.functional_unit(),
                stock_net: pair.stock_net,
                income_net: pair.income_net,
                source_digest: pair.source_digest,
            }
        };
        bound.reports.push(NativeIntercompanyPair {
            pair_key: key.to_owned(),
            kind: lp.kind,
            left: report(left, lp),
            right: report(right, rp),
        });
    }
    Ok(Ok(bound))
}
