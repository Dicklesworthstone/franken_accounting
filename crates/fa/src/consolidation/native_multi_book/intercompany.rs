//! Report-only attribution of authenticated native legs to cross-book pairs.
//!
//! Selections associate existing source evidence. They do not create a journal
//! declaration, alter postings, or assert a source balance.

use std::collections::{BTreeMap, BTreeSet};

use super::super::multi_book::{
    IntercompanyClosingAttribution, IntercompanyValuationPart, MemberIncomeClosing,
    MemberIntercompanyContribution, PairTransactionAmount,
};
use asupersync::fs::Vfs;
use fa_concordat::IntercompanyPairKind;
use fa_journal::account_role::AccountRoles;
use fa_journal::genesis::BookContext;
use fa_journal::{FxRateDocument, KernelError, Refusal};
use fa_model::entry::{FX_REVALUATION_EXTENSION, FX_SETTLEMENT_VALUATION_EXTENSION};
use fa_model::{
    AccountType, Entry, EntryClass, EntryRef, FxRevaluationBasis, FxSettlementValuationBasis,
    Id128, Oid, Settlement, Writer, YearEndCloseBasis, domain_digest,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_policy::Capability;
use fa_statements::Account;
use fa_time::DateDay;
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::{BookError, Outcome};

use super::{NativeConsolidationMember, NativeCurrentRateSelection, encoding, refused};

const MAX_PAIRS: usize = 4096;

const PAIR_DOMAIN: &[u8] = b"fa:native-intercompany-source:v1";
const SOURCE_DOMAIN: &[u8] = b"fa:native-intercompany-selection:v1";
const ASSOCIATION_DOMAIN: &[u8] = b"fa:native-intercompany-carry-basis:v1";
const CLOSING_DOMAIN: &[u8] = b"fa:native-intercompany-closing-attribution:v1";
/// Additive part of a pair's source digest naming its FX valuation legs
/// (`fa-zx30`). Absent when the pair has none, so earlier digests are kept.
const VALUATION_DOMAIN: &[u8] = b"fa:native-intercompany-valuation:v1";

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
    /// Debit-positive amount still carried on the original account.
    pub stock_net: i128,
    /// Debit-positive movement in the selected period, including stock accounts.
    pub income_net: i128,
    /// Authenticated aggregate Closing attribution, separate from nominal stock.
    pub closing: Option<NativeIntercompanyClosingAttribution>,
    pub source_digest: Oid,
}

/// A selected economic lineage's functional amount transferred by intrinsic
/// Closing entries. Reversals of economic entries after a close remain nominal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeIntercompanyClosingAttribution {
    pub retained_earnings_account: String,
    pub closed_net: i128,
    pub current_closed_net: i128,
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
    /// The leg's own amount, in the currency of the transaction.
    native: Amount,
    /// Items this leg applies to. A Reversal carries none; it undoes them.
    settles: Vec<Settlement>,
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
    closing: Option<(u128, NativeIntercompanyClosingAttribution)>,
    unclosed_income: bool,
    source_digest: Oid,
    /// Debit-positive amounts in the transaction's own currency (`fa-zx30`).
    native_unit: UnitId,
    native_stock: i128,
    native_income: i128,
    /// Native amount still open at the period end, after applications.
    /// `None` when an application names the item in another unit.
    open_native: Option<i128>,
    /// FX valuation legs that revalue or release this item.
    valuation: Option<PreparedValuation>,
    /// Unreversed item revaluations of this root.
    revalued: Vec<Revaluation>,
}

/// One unreversed per-item revaluation of a selected item (`fa-zx30`).
#[derive(Clone, Copy, Debug)]
struct Revaluation {
    closing_date: DateDay,
    recorded: CommitSeq,
    rate_commit: [u8; 32],
    rate_document: Oid,
}

#[derive(Clone, Debug)]
struct PreparedValuation {
    account_id: u128,
    stock_net: i128,
    income_net: i128,
}

#[derive(Clone, Debug)]
struct UncoveredLeg {
    /// The original posting: no pair can name a reversal.
    entry: EntryRef,
    ordinal: u16,
    /// The item that this leg revalues or releases. No pair can name the
    /// valuation itself.
    values: Option<(EntryRef, u16)>,
    account_code: String,
    /// The role that makes an account of this type an intercompany one.
    role: &'static str,
    /// It came in with the opening balances, which no pair can name.
    migrated: bool,
    /// Why the leg could not be given to a selected pair, when known.
    cause: Option<UncoveredCause>,
}

/// Why every leg on an account needs a pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PairsRequiredBy {
    /// The member's own chart gives the account an intercompany role.
    MemberRole,
    /// The member maps the account to an intercompany account of the group.
    GroupMapping,
}

impl UncoveredLeg {
    fn of(row: &Observation, item: Option<&Observation>, cause: Option<UncoveredCause>) -> Self {
        Self {
            entry: row.root,
            ordinal: row.ordinal,
            values: item.map(|item| (item.entry, item.ordinal)),
            account_code: row.account_code.clone(),
            role: if AccountType(row.account_type).is_flow() {
                "intercompany_activity"
            } else {
                "intercompany"
            },
            migrated: item.unwrap_or(row).migration,
            cause,
        }
    }

    /// How the account stops needing pairs. Its own role is asked first, so
    /// another mapping alone does not help an account that has one. The command
    /// keeps its placeholder: it belongs to the member's book, not to the
    /// group's, and is never the one next step.
    fn release(&self, required: PairsRequiredBy) -> String {
        let (code, role) = (&self.account_code, self.role);
        let mapped = format!("map account {code} to a group account without an intercompany role");
        match required {
            PairsRequiredBy::GroupMapping => mapped,
            PairsRequiredBy::MemberRole => format!(
                "take the role {role} from account {code} (in this member's book, `fa chart role <account> {role} --remove`), select a known_at of the member after that, and {mapped}"
            ),
        }
    }

    /// A migrated balance can only be paired after an entry has moved it.
    fn migrated_fix(&self, required: PairsRequiredBy) -> String {
        format!(
            "in the books of both companies, move the balance by an ordinary entry, dated no later than the last day of this period, to a new account with the role {}, and name the two legs on the new accounts as a pair. Then free the old account in both books; here, {}",
            self.role,
            self.release(required),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum UncoveredCause {
    /// An FX revaluation without per-item allocation.
    AggregateRevaluation { period: String, source_code: String },
    /// FX valuation legs whose layout does not match their declared items.
    UnmatchedValuation,
}

/// Which item every FX valuation leg belongs to, and each item's unreversed
/// period-end revaluations (`fa-zx30`). Keys are original posting legs
/// `(entry, ordinal)`; a reversal row belongs to what its original belongs to.
#[derive(Debug, Default)]
struct ItemValuations {
    owner: BTreeMap<(EntryRef, u16), (EntryRef, u16)>,
    revalued: BTreeMap<(EntryRef, u16), Vec<Revaluation>>,
    causes: BTreeMap<EntryRef, UncoveredCause>,
    /// Unreversed revaluations without per-item allocation: source account
    /// and period.
    aggregate: BTreeSet<(u128, String)>,
}

/// Attribute item revaluation legs (`fa fx revalue --allocate-open-items`)
/// and settlement valuation releases to the items they value. The kernel
/// writes the k-th item with a nonzero change as legs 2k (valuation) and 2k+1
/// (unrealized), and a release's valuation leg as the first leg on its
/// valuation account after the applying leg; core legs never use that account.
/// An entry whose legs do not match this reading keeps its legs unattributed,
/// so they are refused as uncovered rather than guessed.
fn item_valuations(
    entries: &[(VId, Entry, CommitSeq)],
    rows: &[Observation],
    through: DateDay,
) -> ItemValuations {
    let items: BTreeMap<_, _> = rows
        .iter()
        .filter(|row| row.entry == row.root)
        .map(|row| ((row.entry, row.ordinal), row))
        .collect();
    let mut reversals = BTreeMap::<EntryRef, BTreeSet<EntryRef>>::new();
    for row in rows {
        if row.entry != row.root && row.effective_date <= through {
            reversals.entry(row.root).or_default().insert(row.entry);
        }
    }
    let mut found = ItemValuations::default();
    for (vid, entry, recorded) in entries {
        if entry.proposal.class == EntryClass::REVERSAL
            || entry.proposal.class == EntryClass::PENDING
        {
            continue;
        }
        let reference = entry.entry_ref(*vid);
        let legs = &entry.proposal.legs;
        for (tag, bytes) in &entry.proposal.extensions {
            let owners = if *tag == FX_REVALUATION_EXTENSION {
                let Ok(basis) = FxRevaluationBasis::decode(bytes) else {
                    found
                        .causes
                        .insert(reference, UncoveredCause::UnmatchedValuation);
                    continue;
                };
                let undone = reversals.get(&reference).map_or(0, BTreeSet::len) % 2 == 1;
                let Some(allocation) = &basis.item_allocation else {
                    if entry.proposal.effective_date <= through && !undone {
                        found
                            .aggregate
                            .insert((basis.source_account.0, basis.period.clone()));
                    }
                    let source_code = rows
                        .iter()
                        .find(|row| row.account_id == basis.source_account.0)
                        .map_or_else(
                            || format!("{:032x}", basis.source_account.0),
                            |row| row.account_code.clone(),
                        );
                    found.causes.insert(
                        reference,
                        UncoveredCause::AggregateRevaluation {
                            period: basis.period.clone(),
                            source_code,
                        },
                    );
                    continue;
                };
                if entry.proposal.effective_date <= through && !undone {
                    for item in &allocation.items {
                        found
                            .revalued
                            .entry((item.target, item.ordinal))
                            .or_default()
                            .push(Revaluation {
                                closing_date: basis.closing_date,
                                recorded: *recorded,
                                rate_commit: basis.rate_commit,
                                rate_document: basis.rate_document,
                            });
                    }
                }
                revaluation_owners(reference, legs, &allocation.items, &items)
            } else if *tag == FX_SETTLEMENT_VALUATION_EXTENSION {
                FxSettlementValuationBasis::decode(bytes)
                    .ok()
                    .and_then(|basis| release_owners(reference, legs, &basis))
            } else {
                continue;
            };
            match owners {
                Some(owners) => found.owner.extend(owners),
                None => {
                    found
                        .causes
                        .insert(reference, UncoveredCause::UnmatchedValuation);
                }
            }
        }
    }
    found
}

type LegOwners = Vec<((EntryRef, u16), (EntryRef, u16))>;

fn revaluation_owners(
    reference: EntryRef,
    legs: &[fa_model::LegPayload],
    allocation: &[fa_model::FxRevaluationItem],
    items: &BTreeMap<(EntryRef, u16), &Observation>,
) -> Option<LegOwners> {
    let mut owners = Vec::new();
    let mut next = 0_usize;
    for item in allocation {
        let delta = item
            .target_base
            .mantissa
            .checked_sub(item.historical_base.mantissa)?
            .checked_sub(item.prior_valuation.mantissa)?;
        if delta == 0 {
            continue;
        }
        let key = (item.target, item.ordinal);
        let source = items.get(&key)?;
        let side = if delta > 0 {
            source.side
        } else {
            source.side.flipped()
        };
        let magnitude = delta.checked_abs()?;
        let (valuation, unrealized) = (legs.get(next)?, legs.get(next.checked_add(1)?)?);
        if valuation.side != side
            || unrealized.side != side.flipped()
            || valuation.amount.mantissa != magnitude
            || unrealized.amount.mantissa != magnitude
        {
            return None;
        }
        owners.push(((reference, u16::try_from(next).ok()?), key));
        next = next.checked_add(2)?;
    }
    (next == legs.len()).then_some(owners)
}

fn release_owners(
    reference: EntryRef,
    legs: &[fa_model::LegPayload],
    basis: &FxSettlementValuationBasis,
) -> Option<LegOwners> {
    let mut releases: Vec<_> = basis
        .items
        .iter()
        .filter(|release| release.valuation_relief.mantissa != 0)
        .collect();
    releases.sort_by_key(|release| release.applying_ordinal);
    let mut owners = Vec::new();
    let mut searched_to = BTreeMap::<VId, usize>::new();
    for release in releases {
        let applying_at = usize::from(release.applying_ordinal);
        let applying = legs.get(applying_at)?;
        let [settled] = applying.settles.as_slice() else {
            return None;
        };
        let side = if release.valuation_relief.mantissa > 0 {
            applying.side
        } else {
            applying.side.flipped()
        };
        let start = searched_to
            .get(&release.valuation_account)
            .copied()
            .unwrap_or(0)
            .max(applying_at.checked_add(1)?);
        let at = start.checked_add(
            legs.get(start..)?
                .iter()
                .position(|leg| leg.account_ref == release.valuation_account)?,
        )?;
        let leg = &legs[at];
        if leg.side != side
            || leg.amount.mantissa != release.valuation_relief.mantissa.checked_abs()?
        {
            return None;
        }
        owners.push((
            (reference, u16::try_from(at).ok()?),
            (settled.target, settled.ordinal),
        ));
        searched_to.insert(release.valuation_account, at.checked_add(1)?);
    }
    Some(owners)
}

#[derive(Clone, Debug, Default)]
pub(super) struct PreparedIntercompany {
    pairs: Vec<PreparedPair>,
    uncovered: BTreeMap<u128, UncoveredLeg>,
    closing: BTreeMap<u128, UncoveredLeg>,
    closing_digest: Option<Oid>,
    current_income_was_closed: bool,
    /// Source accounts and periods revalued without per-item allocation.
    aggregate_revalued: BTreeSet<(u128, String)>,
    /// Rate documents of the period-end revaluations of selected items held
    /// in a currency other than this book's, to read before binding.
    period_end_rates: BTreeSet<(Oid, [u8; 32])>,
    /// Their contents, by commit, once read with the source's authority.
    revaluation_rates: BTreeMap<[u8; 32], FxRateDocument>,
}

impl PreparedIntercompany {
    /// Rate documents (identity and commit) that binding compares with the
    /// group's closing rate (`fa-zx30`).
    pub(super) fn period_end_rate_documents(&self) -> Vec<(Oid, [u8; 32])> {
        self.period_end_rates.iter().copied().collect()
    }

    /// Keep one of those documents, read and checked against its commit.
    pub(super) fn admit_revaluation_rate(&mut self, commit: [u8; 32], rate: FxRateDocument) {
        self.revaluation_rates.insert(commit, rate);
    }
}

pub(super) struct BoundIntercompany {
    pub inputs: BTreeMap<Id128, Vec<MemberIntercompanyContribution>>,
    pub reports: Vec<NativeIntercompanyPair>,
    pub closings: Vec<MemberIncomeClosing>,
    /// Per foreign member book: pair amounts already recorded in the
    /// reporting currency by the counterparty's journal (`fa-zx30`).
    pub transaction_amounts: BTreeMap<Id128, Vec<PairTransactionAmount>>,
}

/// The group period a binding is for.
pub(super) struct BindPeriod<'a> {
    pub code: &'a str,
    pub through: DateDay,
    pub reporting_unit: UnitId,
}

#[derive(Clone, Debug)]
struct VerifiedIncomeClose {
    start: DateDay,
    end: DateDay,
    observed_at: CommitSeq,
    routes: BTreeMap<VId, VId>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct IncomeClosings {
    selected_income: bool,
    closes: Vec<VerifiedIncomeClose>,
    roots: BTreeSet<EntryRef>,
    retained: Option<(u128, String)>,
    digest: Option<Oid>,
}

impl IncomeClosings {
    fn covering(&self, row: &Observation) -> Option<&VerifiedIncomeClose> {
        self.closes.iter().find(|close| {
            close.start <= row.effective_date
                && row.effective_date <= close.end
                && row.recorded_at <= close.observed_at
        })
    }
}

/// Reproduce complete intrinsic fiscal-year closes at the admitted source
/// prefix. The latest close includes every economic row at its observed basis;
/// later corrections and their reversals are deliberately left unclosed.
#[allow(clippy::too_many_arguments)]
pub(super) fn income_closings<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    at: CommitSeq,
    through: DateDay,
    accounts: &[Account],
    roles: &AccountRoles,
    entries: &[(VId, Entry, CommitSeq)],
    selections: &[NativeIntercompanySelection],
) -> Outcome<IncomeClosings> {
    if selections.len() > MAX_PAIRS {
        return Ok(Err(refused("too many native intercompany pair selections")));
    }
    let income_accounts: BTreeSet<_> = accounts
        .iter()
        .filter(|account| matches!(account.account_type, 4 | 5))
        .map(|account| account.id)
        .collect();
    let by_entry: BTreeMap<_, _> = entries
        .iter()
        .map(|(vid, entry, _)| (*vid, entry))
        .collect();
    let selected_income = selections.iter().any(|selection| {
        by_entry.get(&selection.entry.vid).is_some_and(|entry| {
            entry
                .proposal
                .legs
                .get(usize::from(selection.leg_ordinal))
                .is_some_and(|leg| income_accounts.contains(&leg.account_ref.0))
        })
    });
    if !selected_income {
        return Ok(Ok(IncomeClosings::default()));
    }
    let mut latest = BTreeMap::<i32, (EntryRef, CommitSeq, YearEndCloseBasis)>::new();
    let mut roots = BTreeSet::new();
    let mut records = Vec::new();
    for (vid, entry, recorded_at) in entries {
        if entry.proposal.class != EntryClass::CLOSING || entry.proposal.effective_date > through {
            continue;
        }
        let Some((_, bytes)) = entry
            .proposal
            .extensions
            .iter()
            .find(|(tag, _)| *tag == fa_model::entry::YEAR_END_CLOSE_EXTENSION)
        else {
            return Ok(Err(refused(
                "a selected income population contains Closing without its intrinsic source basis",
            )));
        };
        let basis = YearEndCloseBasis::decode(bytes).map_err(|error| corrupt(error.to_string()))?;
        let reference = entry.entry_ref(*vid);
        roots.insert(reference);
        records.push((reference, *recorded_at, basis.clone()));
        let replace = latest
            .get(&basis.fiscal_year)
            .is_none_or(|(_, previous_at, _)| recorded_at > previous_at);
        if replace {
            latest.insert(basis.fiscal_year, (reference, *recorded_at, basis));
        }
    }
    if latest.is_empty() {
        return Ok(Ok(IncomeClosings {
            selected_income: true,
            ..IncomeClosings::default()
        }));
    }
    let retained = match super::single_role(roles, "retained_earnings") {
        Ok(Some(account)) => account,
        Ok(None) => {
            return Ok(Err(super::no_retained_earnings(
                "this book has closed a year, and no account of it holds the retained_earnings role, so income inside the group cannot be followed into equity",
            )));
        }
        Err(refusal) => return Ok(Err(refusal)),
    };
    let Some(retained_account) = accounts
        .iter()
        .find(|account| account.id == retained && account.is_leaf && account.account_type == 3)
    else {
        return Ok(Err(refused(
            "Closing attribution requires a retained-earnings equity leaf",
        )));
    };
    if roles.holds(VId(retained), "contributed_capital") || roles.holds(VId(retained), "dividends")
    {
        return Ok(Err(refused(
            "Closing attribution requires retained earnings distinct from capital and dividends",
        )));
    }
    let mut prepared = IncomeClosings {
        selected_income: true,
        roots,
        retained: Some((retained, retained_account.code.clone())),
        ..IncomeClosings::default()
    };
    let mut writer = Writer::new();
    writer
        .fixed(&book.book_id.0)
        .u64(at.0)
        .i32(through.0)
        .u128(retained);
    records.sort_by_key(|(entry, recorded, _)| (*recorded, entry.vid));
    writer.list(&records, |writer, (entry, recorded, _)| {
        write_entry(writer, entry);
        writer.u64(recorded.0);
    });
    for (year, (entry, recorded_at, _)) in latest {
        let verified = match fa_journal::closing::verify_year_end_close(
            db,
            cx,
            book,
            capability,
            year,
            Some(at),
        )? {
            Ok(verified) => verified,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if verified.nominal_zero_at_close != Some(true)
            || verified
                .latest_close
                .as_ref()
                .is_none_or(|record| record.entry_ref != entry || record.recorded_at != recorded_at)
        {
            return Ok(Err(refused(
                "the complete intrinsic Closing source does not reproduce at the selected member prefix",
            )));
        }
    }
    // An incremental reclose cannot reroute an amount already closed by an
    // earlier record. Retain every original route basis, not only the latest.
    for (_, _, basis) in records {
        let Some(routes) =
            fa_journal::chart::closing_routes_at(db, book, basis.closing_date, basis.observed_at)?
        else {
            return Ok(Err(refused(
                "the original Closing route map is unavailable",
            )));
        };
        if routes.control_entry != basis.routes_entry || routes.digest != basis.routes_digest {
            return Ok(Err(refused(
                "the original Closing route map differs from its retained source basis",
            )));
        }
        let (start, end) = book
            .calendar
            .year_bounds(basis.fiscal_year)
            .map_err(|error| corrupt(error.to_string()))?;
        writer
            .i32(basis.fiscal_year)
            .bytes(&basis.canonical_bytes().map_err(encoding)?);
        prepared.closes.push(VerifiedIncomeClose {
            start,
            end,
            observed_at: basis.observed_at,
            routes: routes.routes,
        });
    }
    prepared.digest = Some(Oid(domain_digest(
        CLOSING_DOMAIN,
        &[&writer.finish().map_err(encoding)?],
    )));
    Ok(Ok(prepared))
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

fn debit_positive(side: Side, magnitude: i128) -> Result<i128, BookError> {
    Ok(match side {
        Side::Debit => magnitude,
        Side::Credit => magnitude
            .checked_neg()
            .ok_or(fa_registers::RegisterError::Overflow)?,
    })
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
    ctx: &PrepareInput<'_>,
    mut entry_period: impl FnMut(&Entry) -> Result<String, BookError>,
) -> Result<Result<Vec<Observation>, Refusal>, BookError> {
    let PrepareInput {
        functional_unit,
        units,
        cancelled,
        through,
        accounts,
        entries,
        ..
    } = *ctx;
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
            let functional_mantissa = match super::functional_carrying(
                (*vid, entry),
                (usize::from(ordinal), leg),
                (functional_unit, units),
                (cancelled, through),
            ) {
                Ok(Some(amount)) => amount,
                // The functional folds leave it out (`fa-j3tm`).
                Ok(None) => continue,
                Err(super::Unfit::Unvalued(refusal)) => return Ok(Err(refusal)),
                Err(super::Unfit::Invalid) => {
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
                native: leg.amount,
                settles: leg.settles.clone(),
                functional_mantissa,
                root_class: origin.class,
                migration: origin.migration || origin.class == EntryClass::MIGRATION,
            });
        }
    }
    rows.sort_by_key(|row| (row.recorded_at, row.entry.vid, row.ordinal));
    Ok(Ok(rows))
}

/// Inputs bundled for [`prepare`] to authenticate intercompany selections against
/// one member book's closing and observation history.
pub(super) struct PrepareInput<'a> {
    pub(super) book_id: Id128,
    pub(super) functional_unit: UnitId,
    pub(super) units: &'a UnitRegistry,
    /// Unvalued foreign entries retained with their exact reversals.
    pub(super) cancelled: &'a BTreeSet<VId>,
    pub(super) period: &'a str,
    pub(super) through: DateDay,
    pub(super) source_digest: Oid,
    pub(super) accounts: &'a [Account],
    pub(super) required_accounts: &'a BTreeSet<u128>,
    pub(super) entries: &'a [(VId, Entry, CommitSeq)],
    pub(super) selections: &'a [NativeIntercompanySelection],
    pub(super) closings: &'a IncomeClosings,
}

/// Authenticate selected roots, derive their complete reversal closure and prove
/// gross role coverage before returning opaque source state.
pub(super) fn prepare(
    ctx: &PrepareInput<'_>,
    entry_period: impl FnMut(&Entry) -> Result<String, BookError>,
) -> Outcome<PreparedIntercompany> {
    let PrepareInput {
        book_id,
        functional_unit,
        period,
        through,
        source_digest,
        required_accounts,
        entries,
        selections,
        closings,
        ..
    } = *ctx;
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
    let rows = match observations(ctx, entry_period)? {
        Ok(rows) => rows,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if closings.selected_income
        && rows.iter().any(|row| {
            row.effective_date <= through
                && row.native_positive
                && row.root_class == EntryClass::CLOSING
                && row.entry != row.root
        })
    {
        return Ok(Err(refused(
            "reversals of aggregate Closing entries require separate per-close delta attribution; reverse economic roots or replay an unreversed Closing population",
        )));
    }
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
    let valuations = item_valuations(entries, &rows, through);
    let mut valued_by_item: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for row in &rows {
        if let Some(item) = valuations.owner.get(&(row.root, row.ordinal)) {
            valued_by_item.entry(*item).or_default().push(row);
        }
    }
    // Legs that apply to an item, keyed by the original applying leg. A
    // reversal of the applying entry carries no `settles` and undoes them.
    let mut applying = BTreeMap::<(EntryRef, u16), Vec<&Settlement>>::new();
    for row in &rows {
        if row.entry == row.root {
            for settlement in &row.settles {
                applying
                    .entry((row.root, row.ordinal))
                    .or_default()
                    .push(settlement);
            }
        }
    }
    // `applications` by the item applied to; `applied` by the applying leg,
    // which is itself no open item for what it settles.
    let mut applications: BTreeMap<_, Vec<_>> = BTreeMap::new();
    let mut applied: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for row in &rows {
        if row.effective_date > through {
            continue;
        }
        for settlement in applying.get(&(row.root, row.ordinal)).into_iter().flatten() {
            applications
                .entry((settlement.target, settlement.ordinal))
                .or_default()
                .push((row.side, settlement.amount));
            applied
                .entry((row.root, row.ordinal))
                .or_default()
                .push((row.side, settlement.amount));
        }
    }
    let mut valued_legs = BTreeSet::new();
    let mut selections: Vec<_> = selections.iter().collect();
    selections.sort_by(|left, right| left.pair_key.cmp(&right.pair_key));
    let mut keys = BTreeSet::new();
    let mut roots = BTreeSet::new();
    let mut selected_accounts = BTreeSet::new();
    let mut prepared = PreparedIntercompany {
        closing_digest: closings.digest,
        current_income_was_closed: rows.iter().any(|row| {
            row.effective_date <= through
                && row.period == period
                && row.native_positive
                && matches!(row.account_type, 4 | 5)
                && row.root_class != EntryClass::CLOSING
                && closings.covering(row).is_some()
        }),
        aggregate_revalued: valuations.aggregate.clone(),
        ..PreparedIntercompany::default()
    };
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
        if root.migration {
            let required = if required_accounts.contains(&root.account_id) {
                PairsRequiredBy::MemberRole
            } else {
                PairsRequiredBy::GroupMapping
            };
            return Ok(Err(super::super::refusal(
                format!(
                    "the selected intercompany leg on account {} came in with the opening balances, and no pair can name it",
                    root.account_code
                ),
                UncoveredLeg::of(root, None, None).migrated_fix(required),
            )));
        }
        if root.root_class == EntryClass::CLOSING {
            return Ok(Err(refused(
                "intercompany roots require native economic postings, not Closing aggregates",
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
        let mut closed_net = 0_i128;
        let mut current_closed_net = 0_i128;
        let mut has_closing = false;
        let mut unclosed_income = false;
        let mut lineage = Vec::new();
        let mut native_stock = 0_i128;
        let mut native_income = 0_i128;
        for row in &by_root[&(root.entry, selection.leg_ordinal)] {
            if row.account_id != root.account_id
                || row.functional_mantissa != root.functional_mantissa
                || row.account_type != root.account_type
                || row.native != root.native
            {
                return Err(corrupt(
                    "a selected reversal lineage changes its authenticated posting leg",
                ));
            }
            lineage.push(row);
            if row.effective_date <= through {
                let signed = debit_positive(row.side, row.functional_mantissa)?;
                let native = debit_positive(row.side, row.native.mantissa)?;
                stock_net = stock_net
                    .checked_add(signed)
                    .ok_or(fa_registers::RegisterError::Overflow)?;
                native_stock = native_stock
                    .checked_add(native)
                    .ok_or(fa_registers::RegisterError::Overflow)?;
                if row.period == period {
                    income_net = income_net
                        .checked_add(signed)
                        .ok_or(fa_registers::RegisterError::Overflow)?;
                    native_income = native_income
                        .checked_add(native)
                        .ok_or(fa_registers::RegisterError::Overflow)?;
                }
                if kind == IntercompanyPairKind::ReciprocalRevenueExpense {
                    if closings.covering(row).is_some() {
                        let Some((retained, _)) = &closings.retained else {
                            return Err(corrupt(
                                "verified Closing attribution lost its retained account",
                            ));
                        };
                        if closings.closes.iter().any(|close| {
                            close.start <= row.effective_date
                                && row.effective_date <= close.end
                                && row.recorded_at <= close.observed_at
                                && close.routes.get(&VId(root.account_id)) != Some(&VId(*retained))
                        }) {
                            return Ok(Err(refused(format!(
                                "selected income account {} does not close to the member's retained_earnings account under its original route map",
                                root.account_code,
                            ))));
                        }
                        has_closing = true;
                        closed_net = closed_net
                            .checked_add(signed)
                            .ok_or(fa_registers::RegisterError::Overflow)?;
                        if row.period == period {
                            current_closed_net = current_closed_net
                                .checked_add(signed)
                                .ok_or(fa_registers::RegisterError::Overflow)?;
                        }
                    } else if row.native_positive {
                        unclosed_income = true;
                    }
                }
            }
        }
        let closing = if has_closing {
            let (retained, code) = closings
                .retained
                .as_ref()
                .ok_or_else(|| corrupt("Closing retained account disappeared"))?;
            stock_net = stock_net
                .checked_sub(closed_net)
                .ok_or(fa_registers::RegisterError::Overflow)?;
            Some((
                *retained,
                NativeIntercompanyClosingAttribution {
                    retained_earnings_account: code.clone(),
                    closed_net,
                    current_closed_net,
                },
            ))
        } else {
            None
        };
        let item = (root.entry, selection.leg_ordinal);
        let valued = valued_by_item.get(&item).map_or(&[][..], Vec::as_slice);
        let valuation = match valued {
            [] => None,
            [first, ..] => {
                if kind != IntercompanyPairKind::ReciprocalReceivablePayable
                    || valued.iter().any(|row| row.account_id != first.account_id)
                    || first.account_id == root.account_id
                {
                    return Ok(Err(refused(format!(
                        "intercompany pair {} has FX valuation postings on more than one account or on its own account {}; native consolidation needs one separate valuation account per item",
                        selection.pair_key, root.account_code,
                    ))));
                }
                let mut part = PreparedValuation {
                    account_id: first.account_id,
                    stock_net: 0,
                    income_net: 0,
                };
                for row in valued.iter().filter(|row| row.effective_date <= through) {
                    let signed = debit_positive(row.side, row.functional_mantissa)?;
                    part.stock_net = part
                        .stock_net
                        .checked_add(signed)
                        .ok_or(fa_registers::RegisterError::Overflow)?;
                    if row.period == period {
                        part.income_net = part
                            .income_net
                            .checked_add(signed)
                            .ok_or(fa_registers::RegisterError::Overflow)?;
                    }
                }
                for row in valued {
                    valued_legs.insert((row.root.vid, row.ordinal));
                }
                Some(part)
            }
        };
        let mut open_native = Some(native_stock);
        for (side, amount) in applications.get(&item).into_iter().flatten() {
            open_native = match open_native {
                Some(open) if amount.unit == root.native.unit => open
                    .checked_add(debit_positive(*side, amount.mantissa)?)
                    .map(Some)
                    .ok_or(fa_registers::RegisterError::Overflow)?,
                _ => None,
            };
        }
        for (side, amount) in applied.get(&item).into_iter().flatten() {
            open_native = match open_native {
                Some(open) if amount.unit == root.native.unit => open
                    .checked_sub(debit_positive(*side, amount.mantissa)?)
                    .map(Some)
                    .ok_or(fa_registers::RegisterError::Overflow)?,
                _ => None,
            };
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
        if let Some(digest) = closings.digest {
            writer
                .fixed(CLOSING_DOMAIN)
                .fixed(&digest.0)
                .bool(unclosed_income);
            if let Some((retained, closing)) = &closing {
                writer
                    .bool(true)
                    .u128(*retained)
                    .i128(closing.closed_net)
                    .i128(closing.current_closed_net);
            } else {
                writer.bool(false);
            }
        }
        if let Some(part) = &valuation {
            writer
                .fixed(VALUATION_DOMAIN)
                .u128(part.account_id)
                .i128(part.stock_net)
                .i128(part.income_net)
                .list(valued, |writer, row| {
                    write_entry(writer, &row.entry);
                    writer
                        .u64(row.recorded_at.0)
                        .i32(row.effective_date.0)
                        .str(&row.period)
                        .u16(row.ordinal)
                        .bool(row.side == Side::Debit)
                        .i128(row.functional_mantissa);
                });
            stock_net = stock_net
                .checked_add(part.stock_net)
                .ok_or(fa_registers::RegisterError::Overflow)?;
            income_net = income_net
                .checked_add(part.income_net)
                .ok_or(fa_registers::RegisterError::Overflow)?;
        }
        let source_digest = Oid(domain_digest(
            PAIR_DOMAIN,
            &[&writer.finish().map_err(encoding)?],
        ));
        selected_accounts.insert(root.account_id);
        if let Some(part) = &valuation {
            selected_accounts.insert(part.account_id);
        }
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
            closing,
            unclosed_income,
            source_digest,
            native_unit: root.native.unit,
            native_stock,
            native_income,
            open_native,
            valuation,
            revalued: valuations.revalued.get(&item).cloned().unwrap_or_default(),
        });
    }
    for row in &rows {
        if row.effective_date > through || !row.native_positive {
            continue;
        }
        let item = valuations
            .owner
            .get(&(row.root, row.ordinal))
            .and_then(|(entry, ordinal)| by_leg.get(&(entry.vid, *ordinal)).copied());
        let example = UncoveredLeg::of(row, item, valuations.causes.get(&row.root).cloned());
        if row.root_class == EntryClass::CLOSING {
            if !closings.roots.contains(&row.root) {
                prepared.closing.entry(row.account_id).or_insert(example);
            }
            continue;
        }
        if !roots.contains(&(row.root.vid, row.ordinal))
            && !valued_legs.contains(&(row.root.vid, row.ordinal))
        {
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
    if let Err(error) = prepared.require_coverage(required_accounts, PairsRequiredBy::MemberRole) {
        return Ok(Err(error));
    }
    prepared.period_end_rates = prepared
        .pairs
        .iter()
        .filter(|pair| pair.native_unit != functional_unit)
        .flat_map(|pair| &pair.revalued)
        .filter(|revaluation| revaluation.closing_date == through)
        .map(|revaluation| (revaluation.rate_document, revaluation.rate_commit))
        .collect();
    Ok(Ok(prepared))
}

impl PreparedIntercompany {
    /// A net-zero economic reversal is still unclosed until its complete gross
    /// lineage belongs to an authenticated Closing basis.
    pub(super) fn has_unclosed_income_pairs(&self) -> bool {
        self.pairs.iter().any(|pair| {
            pair.kind == IntercompanyPairKind::ReciprocalRevenueExpense && pair.unclosed_income
        })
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
        if let Some(digest) = self.closing_digest {
            writer
                .fixed(CLOSING_DOMAIN)
                .fixed(&digest.0)
                .bool(self.current_income_was_closed);
        }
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
    pub(super) fn require_coverage(
        &self,
        accounts: &BTreeSet<u128>,
        required: PairsRequiredBy,
    ) -> Result<(), Refusal> {
        for account in accounts {
            if let Some(leg) = self.closing.get(account) {
                return Err(refused(format!(
                    "intercompany account {account:032x} has unsupported aggregate Closing lineage at {:032x}/{}",
                    leg.entry.vid.0, leg.ordinal
                )));
            }
        }
        // An item before its valuation: a pair that names the item covers both.
        let uncovered = accounts
            .iter()
            .filter_map(|account| Some((account, self.uncovered.get(account)?)))
            .min_by_key(|(_, leg)| leg.values.is_some());
        let Some((account, leg)) = uncovered else {
            return Ok(());
        };
        let mut at = format!(
            "intercompany-role account {} ({account:032x}) has an unselected gross native posting at {:032x}/{}",
            leg.account_code, leg.entry.vid.0, leg.ordinal
        );
        if let Some((item, ordinal)) = leg.values {
            at.push_str(&format!(
                ", which values the item {:032x}/{ordinal}",
                item.vid.0
            ));
        }
        Err(match &leg.cause {
            Some(UncoveredCause::AggregateRevaluation {
                period,
                source_code,
            }) => super::super::refusal(
                format!(
                    "{at}: an FX revaluation of account {source_code} for {period} without per-item allocation, so no group balance owns it"
                ),
                format!(
                    "reverse that revaluation and revalue per item: fa fx revalue --period {period} --account {source_code} --rate <closing rate document> --allocate-open-items --yes"
                ),
            ),
            Some(UncoveredCause::UnmatchedValuation) => refused(format!(
                "{at}: its FX valuation legs do not match the items their basis names"
            )),
            None if leg.migrated => super::super::refusal(
                format!("{at}: it came in with the opening balances, and no pair can name it"),
                leg.migrated_fix(required),
            ),
            None => {
                let (entry, ordinal) = leg.values.unwrap_or((leg.entry, leg.ordinal));
                let named = if leg.values.is_some() {
                    "that item"
                } else {
                    "this leg"
                };
                super::super::refusal(
                    format!("{at}: this member's `intercompany` list does not name it"),
                    format!(
                        "if the other side is a company of the group, name {named} and the leg that answers it in the `intercompany` list of both members. Here it is {{\"pair_key\":\"<name>\",\"entry\":\"{:032x}\",\"entry_digest\":\"{}\",\"leg\":{ordinal}}} with the counterparty_* fields of the other leg; a payment inside the group is a pair of its own. If the other side is an outsider, {}. All fields: `fa consolidate --help`",
                        entry.vid.0,
                        hex(&entry.entry_digest),
                        leg.release(required),
                    ),
                )
            }
        })
    }
}

/// Check both real source identities before converting selected contributions
/// to the pure engine's group-entity coordinates.
pub(super) fn bind(
    members: &[NativeConsolidationMember],
    entities: &BTreeMap<&str, Id128>,
    group: &BindPeriod<'_>,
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
        closings: Vec::new(),
        transaction_amounts: BTreeMap::new(),
    };
    let mut member_closings = BTreeMap::<Id128, MemberIncomeClosing>::new();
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
        match recorded_amounts(key, [(*left, *lp), (*right, *rp)], group)? {
            Ok(Some((book, amount))) => bound
                .transaction_amounts
                .entry(book)
                .or_default()
                .push(amount),
            Ok(None) => {}
            Err(refusal) => return Ok(Err(refusal)),
        }
        for (member, pair, entity_id, counterparty_entity) in [
            (*left, *lp, left_entity, right_entity),
            (*right, *rp, right_entity, left_entity),
        ] {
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
                    valuation: pair
                        .valuation
                        .as_ref()
                        .map(|part| IntercompanyValuationPart {
                            account_id: part.account_id,
                            stock_net: part.stock_net,
                            income_net: part.income_net,
                        }),
                });
            if member.source.intercompany.closing_digest.is_some() {
                let closing = member_closings
                    .entry(member.source.book_id())
                    .or_insert_with(|| MemberIncomeClosing {
                        entity_id,
                        source_digest: member.source.source_digest(),
                        current_income_was_closed: member
                            .source
                            .intercompany
                            .current_income_was_closed,
                        pairs: Vec::new(),
                    });
                if let Some((retained_account_id, amounts)) = &pair.closing {
                    closing.pairs.push(IntercompanyClosingAttribution {
                        pair_key: key.to_owned(),
                        source_account_id: pair.account_id,
                        counterparty_entity,
                        retained_account_id: *retained_account_id,
                        closed_net: amounts.closed_net,
                        current_closed_net: amounts.current_closed_net,
                    });
                }
            }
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
                closing: pair.closing.as_ref().map(|(_, closing)| closing.clone()),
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
    bound.closings = member_closings.into_values().collect();
    Ok(Ok(bound))
}

/// Decide whether one member's journal already holds this pair's reporting
/// amounts (`fa-zx30`). Exactly one endpoint must report in the group's
/// currency and both must record the same amount in the same transaction
/// currency. A group balance held in a currency other than its holder's
/// functional currency must first be revalued per item at the period end, at
/// the rate `require_revaluation` names, so its exchange difference stays in
/// consolidated profit or loss.
fn recorded_amounts(
    key: &str,
    endpoints: [(&NativeConsolidationMember, &PreparedPair); 2],
    group: &BindPeriod<'_>,
) -> Outcome<Option<(Id128, PairTransactionAmount)>> {
    let reporting =
        endpoints.map(|(member, _)| member.source.functional_unit() == group.reporting_unit);
    let ((_, local), (foreign_member, foreign)) = match reporting {
        [true, false] => (endpoints[0], endpoints[1]),
        [false, true] => (endpoints[1], endpoints[0]),
        _ => return Ok(Ok(None)),
    };
    if local.kind == IntercompanyPairKind::ReciprocalReceivablePayable
        && let Some(prepared) = &foreign_member.source.translation
    {
        let closing = prepared.closing_rate();
        let commit = match prepared.closing_rate_commit() {
            Ok(commit) => commit,
            Err(refusal) => return Ok(Err(refusal)),
        };
        for (member, pair) in endpoints {
            if let Err(refusal) = require_revaluation(key, member, pair, group, (closing, &commit))
            {
                return Ok(Err(refusal));
            }
        }
    }
    // A foreign member that holds the item in the group's currency and
    // revalues it keeps a valuation part: that line is converted at the
    // closing rate and the item's own line takes the rest of the recorded
    // amount (`consolidate_multi_book_translated`), so the item is translated
    // once and no rounding cent is left between the two books. In a third
    // currency each book measures the item at its own rate, which no group
    // rate ties together: that pair is translated at the closing rate and
    // must eliminate exactly.
    let agree = local.native_unit == foreign.native_unit
        && foreign.native_stock.checked_neg() == Some(local.native_stock)
        && foreign.native_income.checked_neg() == Some(local.native_income);
    if !agree || (foreign.valuation.is_some() && foreign.native_unit != group.reporting_unit) {
        return Ok(Ok(None));
    }
    let negate = |net: i128| {
        net.checked_neg()
            .ok_or(fa_registers::RegisterError::Overflow)
    };
    Ok(Ok(Some((
        foreign_member.source.book_id(),
        PairTransactionAmount {
            pair_key: key.to_owned(),
            kind: local.kind,
            stock_net: negate(local.stock_net)?,
            income_net: negate(local.income_net)?,
            evidence: local.source_digest.0,
        },
    ))))
}

/// Which rate a period-end revaluation of a group balance must use so that
/// both books measure it at the group's closing rate (`fa-zx30`).
enum ClosingRate {
    /// The item is in the translated member's currency: the group's closing
    /// rate document itself.
    Same,
    /// The item is in the group's currency, held by the translated member:
    /// the exact reciprocal of the group's closing rate. A book revalues only
    /// at a rate quoted in its own currency, so it cannot hold the group's
    /// document.
    Reciprocal,
    /// A third currency: no group rate exists, so any per-item revaluation at
    /// the period end. The pair is then translated at the closing rate and
    /// must eliminate exactly (`recorded_amounts`).
    Own,
}

/// `rate` quotes exactly the inverse of `closing`, on the same date and for
/// the same purpose. Both are in lowest terms, so the swap is exact.
fn reciprocal(rate: &FxRateDocument, closing: &FxRateDocument) -> bool {
    rate.base_unit == closing.quote_unit
        && rate.quote_unit == closing.base_unit
        && rate.rate_num == closing.rate_den
        && rate.rate_den == closing.rate_num
        && rate.as_of == closing.as_of
        && rate.purpose == closing.purpose
}

fn require_revaluation(
    key: &str,
    member: &NativeConsolidationMember,
    pair: &PreparedPair,
    group: &BindPeriod<'_>,
    (closing, closing_commit): (&FxRateDocument, &[u8; 32]),
) -> Result<(), Refusal> {
    let functional = member.source.functional_unit();
    if pair.native_unit == functional || pair.open_native == Some(0) {
        return Ok(());
    }
    let expected = if pair.native_unit == closing.quote_unit && functional == closing.base_unit {
        ClosingRate::Same
    } else if pair.native_unit == closing.base_unit && functional == closing.quote_unit {
        ClosingRate::Reciprocal
    } else {
        ClosingRate::Own
    };
    // The latest revaluation at the period end sets the carrying amount.
    let rates = &member.source.intercompany.revaluation_rates;
    let latest = pair
        .revalued
        .iter()
        .filter(|revaluation| revaluation.closing_date == group.through)
        .max_by_key(|revaluation| revaluation.recorded)
        .map(|revaluation| &revaluation.rate_commit);
    if latest.is_some_and(|commit| match expected {
        ClosingRate::Same => commit == closing_commit,
        ClosingRate::Reciprocal => rates
            .get(commit)
            .is_some_and(|rate| reciprocal(rate, closing)),
        ClosingRate::Own => true,
    }) {
        return Ok(());
    }
    let book = member.source.book_id();
    let document = |commit: &[u8; 32]| {
        let oid = fa_journal::evidence::document_oid(book, commit);
        format!("D:{}", hex(&oid.0))
    };
    let code = |unit: UnitId| {
        member
            .source
            .units
            .get(unit)
            .map_or_else(|| unit.to_string(), |unit| unit.code.clone())
    };
    let (entity, account, period) = (&member.entity_code, &pair.account_code, group.code);
    let date = group.through.render();
    // What to add first, and the rate the command names.
    let (first, rate) = match expected {
        ClosingRate::Same => (None, document(closing_commit)),
        ClosingRate::Reciprocal => (
            Some(format!(
                "add the reciprocal of the group's closing rate {} to this book with fa fx rate add --from-json (base_unit {}, quote_unit {}, rate_num {}, rate_den {}, as_of {date}, purpose period_close)",
                document(closing_commit),
                code(closing.quote_unit),
                code(closing.base_unit),
                closing.rate_den,
                closing.rate_num,
            )),
            "D:<that document>".to_owned(),
        ),
        ClosingRate::Own => (
            Some(format!(
                "add a period_close rate document for {} in {} as of {date} with fa fx rate add --from-json",
                code(pair.native_unit),
                code(functional),
            )),
            "D:<that document>".to_owned(),
        ),
    };
    let command = format!(
        "fa fx revalue --period {period} --account {account} --rate {rate} --allocate-open-items --yes"
    );
    let then = |lead: &str| match &first {
        Some(first) => format!("{lead}{first}, then run: {command}"),
        None => format!("{lead}{command}"),
    };
    if member
        .source
        .intercompany
        .aggregate_revalued
        .contains(&(pair.account_id, period.to_owned()))
    {
        return Err(super::super::refusal(
            format!(
                "intercompany pair {key}: {entity} revalued account {account} for {period} without per-item allocation, so no group balance owns its exchange difference"
            ),
            match expected {
                ClosingRate::Same => {
                    format!("reverse that revaluation and revalue per item: {command}")
                }
                _ => then("reverse that revaluation, "),
            },
        ));
    }
    if let Some(other) = latest {
        return Err(match expected {
            ClosingRate::Reciprocal => super::super::refusal(
                format!(
                    "intercompany pair {key}: {entity} revalued account {account} at the end of {period} with rate document {}, which is not the exact reciprocal of the group's closing rate {} ({} per {} {}/{} as of {date}); both books must measure the balance at one rate",
                    document(other),
                    document(closing_commit),
                    code(closing.base_unit),
                    code(closing.quote_unit),
                    closing.rate_num,
                    closing.rate_den,
                ),
                then("reverse that revaluation, "),
            ),
            _ => super::super::refusal(
                format!(
                    "intercompany pair {key}: {entity} revalued account {account} at the end of {period} with rate document {}, but the group translates the counterparty at closing rate {}; both must use the same rate document",
                    document(other),
                    document(closing_commit),
                ),
                format!("reverse that revaluation, then run: {command}"),
            ),
        });
    }
    Err(match expected {
        ClosingRate::Same => super::super::refusal(
            format!(
                "intercompany pair {key}: {entity} holds the group balance on account {account} in a currency other than its functional currency and has not revalued it per item at the group's closing rate for {period}; its exchange difference belongs in consolidated profit or loss (IAS 21.45, ASC 830-20-35-1)"
            ),
            format!(
                "{command} (add the group's closing rate document to this book with fa fx rate add --from-json first if it is missing)"
            ),
        ),
        ClosingRate::Reciprocal => super::super::refusal(
            format!(
                "intercompany pair {key}: {entity} holds the group balance on account {account} in {}, the group's currency, and has not revalued it per item at the reciprocal of the group's closing rate for {period}; its exchange difference belongs in consolidated profit or loss (IAS 21.23, 21.45, ASC 830-20-35-1)",
                code(pair.native_unit),
            ),
            then(""),
        ),
        ClosingRate::Own => super::super::refusal(
            format!(
                "intercompany pair {key}: {entity} holds the group balance on account {account} in {}, which is neither member's currency, and has not revalued it per item at the end of {period}; its exchange difference belongs in consolidated profit or loss (IAS 21.23, 21.45, ASC 830-20-35-1)",
                code(pair.native_unit),
            ),
            then(""),
        ),
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
