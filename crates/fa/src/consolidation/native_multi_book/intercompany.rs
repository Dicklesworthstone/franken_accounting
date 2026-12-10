//! Report-only attribution of authenticated native legs to cross-book pairs.
//!
//! Selections associate existing source evidence. They do not create a journal
//! declaration, alter postings, or assert a source balance.

use std::collections::{BTreeMap, BTreeSet};

use super::super::multi_book::{
    IntercompanyClosingAttribution, MemberIncomeClosing, MemberIntercompanyContribution,
};
use asupersync::fs::Vfs;
use fa_journal::account_role::AccountRoles;
use fa_journal::genesis::BookContext;
use fa_journal::{KernelError, Refusal};
use fa_model::{Entry, EntryClass, EntryRef, Id128, Oid, Writer, YearEndCloseBasis, domain_digest};
use fa_money::{Side, UnitId};
use fa_policy::Capability;
use fa_statements::Account;
use fa_statements::concordat::IntercompanyPairKind;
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
    closing_digest: Option<Oid>,
    current_income_was_closed: bool,
}

pub(super) struct BoundIntercompany {
    pub inputs: BTreeMap<Id128, Vec<MemberIntercompanyContribution>>,
    pub reports: Vec<NativeIntercompanyPair>,
    pub closings: Vec<MemberIncomeClosing>,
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
            return Ok(Err(refused(
                "Closing attribution requires one retained_earnings source account",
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

/// Inputs bundled for [`prepare`] to authenticate intercompany selections against
/// one member book's closing and observation history.
pub(super) struct PrepareInput<'a> {
    pub(super) book_id: Id128,
    pub(super) functional_unit: UnitId,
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
        accounts,
        required_accounts,
        entries,
        selections,
        closings,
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
    let rows = observations(functional_unit, accounts, entries, entry_period)?;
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
        let mut closed_net = 0_i128;
        let mut current_closed_net = 0_i128;
        let mut has_closing = false;
        let mut unclosed_income = false;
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
            closing,
            unclosed_income,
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
            if !closings.roots.contains(&row.root) {
                prepared.closing.entry(row.account_id).or_insert(example);
            }
            continue;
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
        closings: Vec::new(),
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
