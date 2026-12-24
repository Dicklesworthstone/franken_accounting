//! Consolidation over independently pinned member books and mapped charts.
//!
//! Inputs are complete, authenticated journal folds supplied by the caller.
//! This pure engine checks their accounting and mapping contract; it cannot
//! authenticate a snapshot, admit a journal entry, or approve a top-side
//! adjustment. The facade retains the source evidence and applies authority
//! before obtaining these inputs. Every source coordinate and mapping is bound
//! to the output, including sources whose amounts happen to be unchanged.
//!
//! This profile consumes one functional currency. A translation adapter must
//! validate its original sources, derive reporting-currency folds under a
//! registered law, and retain both the original source and rate commitments.
//! Unmatched intercompany contributions are refused, never plugged.
//! Independently admitted group adjustments are a separate reporting-currency
//! source: they join the mapped members before ownership and NCI are computed.
//! They cannot stand in for derived eliminations or change their source accounts.

use std::collections::{BTreeMap, BTreeSet};

use fa_model::limits::{MAX_DESCRIPTION_BYTES, MAX_IDEMPOTENCY_KEY_BYTES, MAX_PERIOD_REF_BYTES};
use fa_model::{AccountType, EncodeError, Id128, Oid, Writer, domain_digest};
use fa_money::wide::U256;
use fa_time::DateDay;

use super::{
    ConcordatError, ConsolidationInput, ConsolidationRun, EntityMemberInput, IncomeInput,
    IntercompanyPairKind, MAX_ENTITIES, MAX_IC_PAIRS, MatchedIntercompanyPair,
    OpeningIntercompanyPair, OwnershipSpec, StockIntercompanyEndpoint, StockIntercompanyPair,
    consolidate_declared_with_acquisitions,
};
use fa_statements::{Account, AccountBalance};

pub(crate) mod acquisition;
pub use acquisition::{AcquisitionAllocation, AcquisitionComponent};

pub const MULTI_BOOK_INPUT_FORMAT: &[u8] = b"fa:multi-book-consolidation-input:v1";
pub const MULTI_BOOK_RUN_FORMAT: &[u8] = b"fa:multi-book-consolidation-run:v1";
const GROUP_ADJUSTMENTS_FORMAT: &[u8] = b"fa:multi-book-group-adjustments:v1";
const ADJUSTED_INPUT_FORMAT: &[u8] = b"fa:multi-book-adjusted-input:v1";
const OPENING_INPUT_FORMAT: &[u8] = b"fa:multi-book-intercompany-openings:v1";
const STOCK_ATTRIBUTION_FORMAT: &[u8] = b"fa:multi-book-intercompany-stock-attribution:v1";
/// Additive suffix of the input naming pair parts on valuation accounts
/// (`fa-zx30`). Absent when no pair has one, so earlier inputs keep their bytes.
pub const INTERCOMPANY_VALUATION_FORMAT: &[u8] = b"fa:multi-book-intercompany-valuation:v1";

// Bound the complete request, not only each member independently. These reuse
// the statement engine's population ceilings and additionally bound the
// canonical transcript before allocating it.
const MAX_SOURCE_RECORDS: usize = 2_000_000;
const MAX_CANONICAL_BYTES: usize = 64 * 1024 * 1024;

/// An independently selected member-book prefix. Commit sequences from
/// different books are unrelated and are never compared with one another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookSnapshot {
    pub book_id: Id128,
    pub branch_id: Id128,
    pub known_at: u64,
    /// The member's period code; group and member codes may differ.
    pub period: String,
    pub effective_from: DateDay,
    pub effective_through: DateDay,
    /// Commitment to the authenticated complete source population.
    pub source_digest: Oid,
}

/// A member-local leaf account's destination in the group chart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountMapping {
    pub source_account_id: u128,
    pub group_account_id: u128,
}

/// Immutable mapping version and complete contents. Many local leaves may
/// map to the same group leaf, preserving their account kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChartMapping {
    pub version: u64,
    pub entries: Vec<AccountMapping>,
}

/// This member's signed contribution to one cross-book pair. Nets are
/// `debits - credits`, in the member's functional currency. The cumulative
/// stock and current-period activity are folded independently, so a reversal
/// can have zero cumulative stock and nonzero income-period movement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberIntercompanyContribution {
    pub pair_key: String,
    pub kind: IntercompanyPairKind,
    pub account_id: u128,
    pub counterparty_entity: Id128,
    pub stock_net: i128,
    pub income_net: i128,
    /// The part of `stock_net` and `income_net` carried on a separate FX
    /// valuation account. Only a receivable/payable pair has one.
    pub valuation: Option<IntercompanyValuationPart>,
}

/// The retained revaluation of a foreign-currency group balance, and its
/// release when the balance is settled, kept on the member's valuation account
/// instead of the item's own account (`fa-zx30`). The pair's totals include
/// it; the valuation account must map to the same group account as the item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntercompanyValuationPart {
    pub account_id: u128,
    pub stock_net: i128,
    pub income_net: i128,
}

impl MemberIntercompanyContribution {
    /// The pair's stock per source account: the item's own account first,
    /// then its valuation account when it has one.
    pub fn stock_parts(&self) -> Result<Vec<(u128, i128)>, ConcordatError> {
        let Some(valuation) = &self.valuation else {
            return Ok(vec![(self.account_id, self.stock_net)]);
        };
        let item = self
            .stock_net
            .checked_sub(valuation.stock_net)
            .ok_or(ConcordatError::Overflow("pair item stock"))?;
        Ok(vec![
            (self.account_id, item),
            (valuation.account_id, valuation.stock_net),
        ])
    }
}

/// A previously earned income-pair contribution at its current stock carrying
/// account. `source_account_id` identifies the unchanged economic endpoint;
/// `carrying_account_id` is either that nominal account or a translated earned
/// equity account. All amounts use the group's reporting currency.
///
/// This is derived source input, not an adjustment or a posting. The matching
/// current pair must remain present, even when its current amount is zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpeningIntercompanyContribution {
    pub entity_id: Id128,
    pub pair_key: String,
    pub source_account_id: u128,
    pub carrying_account_id: u128,
    pub counterparty_entity: Id128,
    pub net: i128,
}

/// A declared income pair's complete stock attribution at one member endpoint.
/// Both amounts are debit-positive in the reporting currency. Account IDs are
/// member-local: the original nominal account and, when present, a distinct
/// earned-equity leaf holding the amount transferred by authenticated Closing
/// or retained by the translation adapter.
///
/// Exactly two reciprocal endpoint rows are required per pair. Its ordinary
/// stock contributions must both be zero; its current income contributions
/// remain unchanged and must match exactly. These portions replace only that
/// pair's stock elimination, never its member balances or NCI basis. An absent
/// retained account requires a zero retained amount. Input provenance and
/// completeness are established by the source adapter, not by this pure type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntercompanyStockAttribution {
    pub entity_id: Id128,
    pub pair_key: String,
    pub source_account_id: u128,
    pub retained_account_id: Option<u128>,
    pub counterparty_entity: Id128,
    pub nominal_net: i128,
    pub retained_net: i128,
}

/// One entity's complete member-book source, before chart mapping. Gross
/// stock includes Closing entries and must balance independently. Income
/// contains complete revenue/expense activity excluding Closing entries and
/// their reversal lineage; non-income counterpart rows are optional, so that
/// projection need not itself balance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookMemberInput {
    pub entity_id: Id128,
    pub snapshot: BookSnapshot,
    pub functional_unit: u32,
    pub accounts: Vec<Account>,
    pub mapping: ChartMapping,
    pub stock: Vec<AccountBalance>,
    pub income: Vec<AccountBalance>,
    pub intercompany: Vec<MemberIntercompanyContribution>,
}

/// Group-book adjustments attributable to one member entity. Accounts use the
/// group chart and amounts are already in the reporting currency. Stock is an
/// independently balanced complete fold; income is the current-period fold
/// excluding Closing entries and their reversal lineage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupAdjustmentMember {
    pub entity_id: Id128,
    pub stock: Vec<AccountBalance>,
    pub income: Vec<AccountBalance>,
}

/// Authenticated group-book activity, supplied separately from member books.
/// The snapshot must match the group's exact coordinate. The source adapter
/// establishes complete journal selection and independent approval; this pure
/// type does not grant posting authority or assert that approval happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupAdjustments {
    pub snapshot: BookSnapshot,
    pub members: Vec<GroupAdjustmentMember>,
}

/// A complete multi-book request. Ownership refers to group entity and
/// group-account identities, after each member chart has been mapped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiBookConsolidationInput {
    pub consolidation_book_id: Id128,
    pub branch_id: Id128,
    pub known_at: u64,
    pub period: String,
    pub effective_from: DateDay,
    pub effective_through: DateDay,
    pub reporting_unit: u32,
    pub accounts: Vec<Account>,
    pub members: Vec<BookMemberInput>,
    pub ownership: Vec<OwnershipSpec>,
}

/// One coordinate in the run's canonical snapshot vector, together with the
/// mapping version and contents used for that source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberBinding {
    pub entity_id: Id128,
    pub snapshot: BookSnapshot,
    pub mapping: ChartMapping,
}

impl MemberBinding {
    /// Encode the exact member vector used by the run commitment, including
    /// historical chart assignments. Paths and input order are immaterial.
    pub fn write_vector(w: &mut Writer, bindings: &[Self]) {
        let mut members: Vec<_> = bindings.iter().collect();
        members.sort_by_key(|member| (member.snapshot.book_id, member.entity_id));
        w.list(&members, |w, member| {
            w.fixed(&member.entity_id.0);
            write_snapshot(w, &member.snapshot);
            write_mapping(w, &member.mapping);
        });
    }
}

/// Shared accounting-engine output, bound to every member and the complete
/// input transcript. This is a computed run, not journal posting authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiBookConsolidationRun {
    pub members: Vec<MemberBinding>,
    pub input_digest: Oid,
    pub run: ConsolidationRun,
}

fn invalid(message: impl Into<String>) -> ConcordatError {
    ConcordatError::Input(format!("multi-book consolidation: {}", message.into()))
}

fn write_snapshot(w: &mut Writer, snapshot: &BookSnapshot) {
    w.fixed(&snapshot.book_id.0)
        .fixed(&snapshot.branch_id.0)
        .u64(snapshot.known_at)
        .str(&snapshot.period)
        .i32(snapshot.effective_from.0)
        .i32(snapshot.effective_through.0)
        .fixed(&snapshot.source_digest.0);
}

fn write_mapping(w: &mut Writer, mapping: &ChartMapping) {
    let mut entries: Vec<_> = mapping.entries.iter().collect();
    entries.sort_by_key(|entry| (entry.source_account_id, entry.group_account_id));
    w.u64(mapping.version).list(&entries, |w, entry| {
        w.u128(entry.source_account_id).u128(entry.group_account_id);
    });
}

fn write_accounts(w: &mut Writer, accounts: &[Account]) {
    let mut accounts: Vec<_> = accounts.iter().collect();
    accounts.sort_by_key(|account| account.id);
    w.list(&accounts, |w, account| {
        w.u128(account.id)
            .str(&account.code)
            .str(&account.name)
            .u8(account.account_type)
            .bool(account.is_leaf);
    });
}

fn write_balances(w: &mut Writer, balances: &[AccountBalance]) {
    let mut balances: Vec<_> = balances.iter().collect();
    balances.sort_by_key(|balance| (balance.account_id, balance.unit_id));
    w.list(&balances, |w, balance| {
        w.u128(balance.account_id)
            .u32(balance.unit_id)
            .i128(balance.debits)
            .i128(balance.credits);
    });
}

impl MultiBookConsolidationInput {
    /// Validate original source books before any mapping or translation can
    /// hide malformed rows. Currency translation and reciprocal cross-book
    /// amount matching are intentionally deferred: each source must use its
    /// own functional unit, while different members may use different units.
    /// Pair contributions are checked against their LOCAL gross populations.
    pub fn validate_sources(&self) -> Result<(), ConcordatError> {
        prepare_sources(self).map(|_| ())
    }

    /// Canonical complete source transcript. Collection order has no semantic
    /// meaning. Bounds are checked, but no currency-equality requirement is
    /// imposed, so a translation adapter can bind its original inputs.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ConcordatError> {
        check_bounds(self)?;
        let mut w = Writer::new();
        w.fixed(MULTI_BOOK_INPUT_FORMAT)
            .fixed(&self.consolidation_book_id.0)
            .fixed(&self.branch_id.0)
            .u64(self.known_at)
            .str(&self.period)
            .i32(self.effective_from.0)
            .i32(self.effective_through.0)
            .u32(self.reporting_unit);
        write_accounts(&mut w, &self.accounts);
        let mut members: Vec<_> = self.members.iter().collect();
        members.sort_by_key(|member| (member.snapshot.book_id, member.entity_id));
        w.list(&members, |w, member| {
            w.fixed(&member.entity_id.0);
            write_snapshot(w, &member.snapshot);
            w.u32(member.functional_unit);
            write_accounts(w, &member.accounts);
            write_mapping(w, &member.mapping);
            write_balances(w, &member.stock);
            write_balances(w, &member.income);
            let mut pairs: Vec<_> = member.intercompany.iter().collect();
            pairs.sort_by(|left, right| left.pair_key.cmp(&right.pair_key));
            w.list(&pairs, |w, pair| {
                w.str(&pair.pair_key)
                    .u8(pair.kind.tag())
                    .u128(pair.account_id)
                    .fixed(&pair.counterparty_entity.0)
                    .i128(pair.stock_net)
                    .i128(pair.income_net);
            });
        });
        let mut ownership: Vec<_> = self.ownership.iter().collect();
        ownership.sort_by_key(|owner| (owner.parent_entity, owner.subsidiary_entity));
        w.list(&ownership, |w, owner| {
            let mut equity_accounts = owner.subsidiary_equity_account_ids.clone();
            equity_accounts.sort_unstable();
            w.fixed(&owner.parent_entity.0)
                .fixed(&owner.subsidiary_entity.0)
                .u16(owner.ownership_bps)
                .u128(owner.investment_account_id)
                .list(&equity_accounts, |w, account| {
                    w.u128(*account);
                })
                .opt(owner.nci_equity_account_id.as_ref(), |w, account| {
                    w.u128(*account);
                })
                .opt(owner.nci_income_account_id.as_ref(), |w, account| {
                    w.u128(*account);
                })
                .u16(owner.rounding_law.id());
        });
        let mut valued = Vec::new();
        for member in &members {
            let mut pairs: Vec<_> = member.intercompany.iter().collect();
            pairs.sort_by(|left, right| left.pair_key.cmp(&right.pair_key));
            for pair in pairs {
                if let Some(valuation) = &pair.valuation {
                    valued.push((member.entity_id, pair.pair_key.as_str(), valuation));
                }
            }
        }
        if !valued.is_empty() {
            w.fixed(INTERCOMPANY_VALUATION_FORMAT)
                .list(&valued, |w, (entity, key, valuation)| {
                    w.fixed(&entity.0)
                        .str(key)
                        .u128(valuation.account_id)
                        .i128(valuation.stock_net)
                        .i128(valuation.income_net);
                });
        }
        w.finish().map_err(|error| invalid(error.to_string()))
    }

    pub fn digest(&self) -> Result<Oid, ConcordatError> {
        Ok(Oid(domain_digest(
            MULTI_BOOK_INPUT_FORMAT,
            &[&self.canonical_bytes()?],
        )))
    }

    /// Bind group adjustments separately from original member-currency folds.
    /// Existing unadjusted inputs retain their v1 bytes and digest.
    pub fn digest_with_adjustments(
        &self,
        adjustments: &GroupAdjustments,
    ) -> Result<Oid, ConcordatError> {
        let bytes = self.canonical_adjustments(adjustments)?;
        Ok(Oid(domain_digest(
            ADJUSTED_INPUT_FORMAT,
            &[&self.digest()?.0, &bytes],
        )))
    }

    /// The second, reporting-currency part of the adjusted input commitment.
    /// Use the same encoder for offline evidence and native consolidation.
    pub fn canonical_adjustments(
        &self,
        adjustments: &GroupAdjustments,
    ) -> Result<Vec<u8>, ConcordatError> {
        check_bounds_with_adjustments(self, Some(adjustments))?;
        let mut w = Writer::new();
        w.fixed(GROUP_ADJUSTMENTS_FORMAT);
        write_snapshot(&mut w, &adjustments.snapshot);
        let mut members: Vec<_> = adjustments.members.iter().collect();
        members.sort_by_key(|member| member.entity_id);
        w.list(&members, |w, member| {
            w.fixed(&member.entity_id.0);
            write_balances(w, &member.stock);
            write_balances(w, &member.income);
        });
        w.finish().map_err(|error| invalid(error.to_string()))
    }
}

impl MultiBookConsolidationRun {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.fixed(MULTI_BOOK_RUN_FORMAT).fixed(&self.input_digest.0);
        MemberBinding::write_vector(&mut w, &self.members);
        w.bytes(&self.run.canonical_bytes()?);
        w.finish()
    }

    pub fn digest(&self) -> Result<Oid, EncodeError> {
        Ok(Oid(domain_digest(
            MULTI_BOOK_RUN_FORMAT,
            &[&self.canonical_bytes()?],
        )))
    }
}

fn bounded_text(value: &str, max: usize, field: &str) -> Result<(), ConcordatError> {
    if value.trim().is_empty() || value.len() > max {
        return Err(invalid(format!(
            "{field} must be nonempty and at most {max} bytes"
        )));
    }
    Ok(())
}

fn consume_budget(remaining: &mut usize, cost: usize) -> Result<(), ConcordatError> {
    *remaining = remaining
        .checked_sub(cost)
        .ok_or_else(|| invalid("the complete source population exceeds its bounded transcript"))?;
    Ok(())
}

fn account_bounds(accounts: &[Account], bytes: &mut usize) -> Result<(), ConcordatError> {
    if accounts.len() > crate::MAX_ACCOUNTS {
        return Err(invalid("too many accounts in a source or group chart"));
    }
    for account in accounts {
        bounded_text(&account.code, MAX_IDEMPOTENCY_KEY_BYTES, "account code")?;
        if account.name.len() > MAX_DESCRIPTION_BYTES {
            return Err(invalid("account name exceeds its description bound"));
        }
        consume_budget(bytes, 32)?;
        consume_budget(bytes, account.code.len())?;
        consume_budget(bytes, account.name.len())?;
    }
    Ok(())
}

fn check_bounds(input: &MultiBookConsolidationInput) -> Result<(), ConcordatError> {
    check_bounds_with_adjustments(input, None)
}

fn check_bounds_with_adjustments(
    input: &MultiBookConsolidationInput,
    adjustments: Option<&GroupAdjustments>,
) -> Result<(), ConcordatError> {
    if input.members.is_empty() || input.members.len() > MAX_ENTITIES {
        return Err(invalid("requires 1..=1024 member books"));
    }
    if input.ownership.len() > MAX_ENTITIES {
        return Err(invalid("ownership graph exceeds the member bound"));
    }
    bounded_text(&input.period, MAX_PERIOD_REF_BYTES, "group period")?;
    let mut bytes = MAX_CANONICAL_BYTES;
    let mut records = MAX_SOURCE_RECORDS;
    let mut endpoints = MAX_IC_PAIRS
        .checked_mul(2)
        .ok_or_else(|| invalid("pair population bound overflow"))?;
    consume_budget(&mut bytes, 512)?;
    consume_budget(&mut records, input.accounts.len())?;
    account_bounds(&input.accounts, &mut bytes)?;
    for member in &input.members {
        bounded_text(
            &member.snapshot.period,
            MAX_PERIOD_REF_BYTES,
            "member period",
        )?;
        consume_budget(&mut bytes, 512)?;
        consume_budget(&mut records, member.accounts.len())?;
        consume_budget(&mut records, member.mapping.entries.len())?;
        consume_budget(&mut records, member.stock.len())?;
        consume_budget(&mut records, member.income.len())?;
        consume_budget(&mut endpoints, member.intercompany.len())?;
        account_bounds(&member.accounts, &mut bytes)?;
        for (count, width) in [
            (member.mapping.entries.len(), 32usize),
            (member.stock.len(), 52),
            (member.income.len(), 52),
        ] {
            consume_budget(
                &mut bytes,
                count
                    .checked_mul(width)
                    .ok_or_else(|| invalid("source population size overflow"))?,
            )?;
        }
        for pair in &member.intercompany {
            bounded_text(&pair.pair_key, MAX_IDEMPOTENCY_KEY_BYTES, "pair key")?;
            consume_budget(&mut bytes, 80)?;
            consume_budget(&mut bytes, pair.pair_key.len())?;
        }
    }
    for owner in &input.ownership {
        consume_budget(&mut records, owner.subsidiary_equity_account_ids.len())?;
        consume_budget(&mut bytes, 128)?;
        consume_budget(
            &mut bytes,
            owner
                .subsidiary_equity_account_ids
                .len()
                .checked_mul(16)
                .ok_or_else(|| invalid("ownership population size overflow"))?,
        )?;
    }
    if let Some(adjustments) = adjustments {
        if adjustments.members.len() > input.members.len() {
            return Err(invalid("more group adjustment entities than member books"));
        }
        bounded_text(
            &adjustments.snapshot.period,
            MAX_PERIOD_REF_BYTES,
            "group adjustment period",
        )?;
        consume_budget(&mut bytes, 512)?;
        for member in &adjustments.members {
            consume_budget(&mut bytes, 64)?;
            for rows in [&member.stock, &member.income] {
                consume_budget(&mut records, rows.len())?;
                consume_budget(
                    &mut bytes,
                    rows.len()
                        .checked_mul(52)
                        .ok_or_else(|| invalid("group adjustment population size overflow"))?,
                )?;
            }
        }
    }
    Ok(())
}

fn chart_index<'a>(
    accounts: &'a [Account],
    label: &str,
) -> Result<BTreeMap<u128, &'a Account>, ConcordatError> {
    let mut by_id = BTreeMap::new();
    let mut codes = BTreeSet::new();
    for account in accounts {
        if !AccountType(account.account_type).is_registered()
            || by_id.insert(account.id, account).is_some()
            || !codes.insert(account.code.as_str())
        {
            return Err(invalid(format!(
                "{label} has a duplicate account identity/code or unknown account kind at `{}`",
                account.code
            )));
        }
    }
    Ok(by_id)
}

fn ownership_accounts(
    ownership: &[OwnershipSpec],
    accounts: &BTreeMap<u128, &Account>,
    entities: &BTreeSet<Id128>,
) -> Result<(), ConcordatError> {
    let mut sorted: Vec<_> = ownership.iter().collect();
    sorted.sort_by_key(|owner| (owner.parent_entity, owner.subsidiary_entity));
    crate::nci::ownership_attribution_order(&sorted, entities)?;
    let nci_accounts: BTreeSet<_> = ownership
        .iter()
        .filter_map(|owner| owner.nci_equity_account_id)
        .collect();
    let require_kind = |id: u128, kind: u8, role: &str| -> Result<(), ConcordatError> {
        match accounts.get(&id) {
            Some(account) if account.is_leaf && account.account_type == kind => Ok(()),
            _ => Err(invalid(format!(
                "ownership {role} account {id:032x} must be a known group leaf of account kind {kind}"
            ))),
        }
    };
    for owner in ownership {
        require_kind(owner.investment_account_id, 1, "investment")?;
        let mut seen = BTreeSet::new();
        for &capital in &owner.subsidiary_equity_account_ids {
            require_kind(capital, 3, "contributed capital")?;
            if !seen.insert(capital) || nci_accounts.contains(&capital) {
                return Err(invalid(
                    "subsidiary capital accounts must be unique and distinct from NCI equity accounts",
                ));
            }
        }
        if let Some(nci) = owner.nci_equity_account_id {
            require_kind(nci, 3, "NCI equity")?;
        }
        if let Some(nci_income) = owner.nci_income_account_id {
            require_kind(nci_income, 5, "NCI income allocation")?;
        }
    }
    Ok(())
}

type Gross = BTreeMap<u128, (i128, i128)>;

fn source_balances(
    book_id: Id128,
    functional_unit: u32,
    rows: &[AccountBalance],
    accounts: &BTreeMap<u128, &Account>,
    mapping: &BTreeMap<u128, u128>,
    label: &str,
) -> Result<(Gross, Vec<AccountBalance>), ConcordatError> {
    let mut source = BTreeMap::new();
    let mut mapped: Gross = BTreeMap::new();
    let mut monetary_debits = U256::ZERO;
    let mut monetary_credits = U256::ZERO;
    for balance in rows {
        let account = accounts.get(&balance.account_id).ok_or_else(|| {
            invalid(format!(
                "book {} {label} names unknown source account {:032x}",
                book_id.to_hex(),
                balance.account_id
            ))
        })?;
        if !account.is_leaf
            || balance.unit_id != functional_unit
            || balance.debits < 0
            || balance.credits < 0
            || source
                .insert(balance.account_id, (balance.debits, balance.credits))
                .is_some()
        {
            return Err(invalid(format!(
                "book {} {label} requires unique leaf-account rows with nonnegative gross amounts in functional unit {}",
                book_id.to_hex(),
                functional_unit
            )));
        }
        if !AccountType(account.account_type).is_memo() {
            monetary_debits = monetary_debits
                .checked_add(U256::from_u128(balance.debits.unsigned_abs()))
                .ok_or(ConcordatError::Overflow("source monetary debits"))?;
            monetary_credits = monetary_credits
                .checked_add(U256::from_u128(balance.credits.unsigned_abs()))
                .ok_or(ConcordatError::Overflow("source monetary credits"))?;
        }
        let Some(group_account) = mapping.get(&balance.account_id) else {
            if balance.debits != 0 || balance.credits != 0 {
                return Err(invalid(format!(
                    "book {} {label} has unmapped account `{}` with gross activity",
                    book_id.to_hex(),
                    account.code
                )));
            }
            continue;
        };
        let gross = mapped.entry(*group_account).or_default();
        gross.0 = gross
            .0
            .checked_add(balance.debits)
            .ok_or(ConcordatError::Overflow("mapped source debits"))?;
        gross.1 = gross
            .1
            .checked_add(balance.credits)
            .ok_or(ConcordatError::Overflow("mapped source credits"))?;
    }
    if label == "stock" && monetary_debits != monetary_credits {
        return Err(invalid(format!(
            "book {} {label} monetary source is not balanced independently",
            book_id.to_hex()
        )));
    }
    Ok((
        source,
        mapped
            .into_iter()
            .map(|(account_id, (debits, credits))| AccountBalance {
                account_id,
                unit_id: functional_unit,
                debits,
                credits,
            })
            .collect(),
    ))
}

fn consume_pair(
    consumption: &mut Gross,
    source: &Gross,
    pair_key: &str,
    account_id: u128,
    net: i128,
    label: &str,
) -> Result<(), ConcordatError> {
    let magnitude = net.checked_abs().ok_or(ConcordatError::Overflow(
        "intercompany contribution magnitude",
    ))?;
    let consumed = consumption.entry(account_id).or_default();
    let slot = if net >= 0 {
        &mut consumed.0
    } else {
        &mut consumed.1
    };
    *slot = slot
        .checked_add(magnitude)
        .ok_or(ConcordatError::Overflow("local intercompany contributions"))?;
    let available = source.get(&account_id).copied().unwrap_or_default();
    if consumed.0 > available.0 || consumed.1 > available.1 {
        return Err(invalid(format!(
            "pair `{pair_key}` exceeds the local source {label} gross population on account {account_id:032x}"
        )));
    }
    Ok(())
}

struct PairEndpoint<'a> {
    member: &'a BookMemberInput,
    contribution: &'a MemberIntercompanyContribution,
    group_account: u128,
    account_type: u8,
}

struct PreparedSources<'a> {
    stock: Vec<EntityMemberInput>,
    income: Vec<EntityMemberInput>,
    pairs: BTreeMap<&'a str, Vec<PairEndpoint<'a>>>,
    bindings: Vec<MemberBinding>,
}

fn prepare_sources(
    input: &MultiBookConsolidationInput,
) -> Result<PreparedSources<'_>, ConcordatError> {
    check_bounds(input)?;
    if input.consolidation_book_id == Id128::TRUNK
        || input.known_at == 0
        || input.effective_from > input.effective_through
    {
        return Err(invalid(
            "the group needs a nonzero book, recorded prefix and valid effective interval",
        ));
    }
    let group_accounts = chart_index(&input.accounts, "group chart")?;
    let mut books = BTreeSet::new();
    let mut entities = BTreeSet::new();
    for member in &input.members {
        if member.entity_id == Id128::TRUNK
            || member.snapshot.book_id == Id128::TRUNK
            || member.snapshot.book_id == input.consolidation_book_id
            || !books.insert(member.snapshot.book_id)
            || !entities.insert(member.entity_id)
        {
            return Err(invalid(
                "members require distinct nonzero book/entity identities outside the consolidation book",
            ));
        }
    }
    ownership_accounts(&input.ownership, &group_accounts, &entities)?;
    let mut ordered: Vec<_> = input.members.iter().collect();
    ordered.sort_by_key(|member| (member.snapshot.book_id, member.entity_id));
    let mut prepared = PreparedSources {
        stock: Vec::with_capacity(ordered.len()),
        income: Vec::with_capacity(ordered.len()),
        pairs: BTreeMap::new(),
        bindings: Vec::with_capacity(ordered.len()),
    };
    for member in ordered {
        if member.snapshot.known_at == 0
            || member.snapshot.source_digest.0 == [0; 32]
            || member.snapshot.effective_from != input.effective_from
            || member.snapshot.effective_through != input.effective_through
            || member.mapping.version == 0
        {
            return Err(invalid(format!(
                "book {} needs a retained nonzero prefix/source digest, aligned effective bounds and nonzero mapping version",
                member.snapshot.book_id.to_hex()
            )));
        }
        let source_accounts = chart_index(&member.accounts, "member chart")?;
        let mut mapping = BTreeMap::new();
        for entry in &member.mapping.entries {
            let source = source_accounts
                .get(&entry.source_account_id)
                .ok_or_else(|| {
                    invalid(format!(
                        "mapping names unknown source account {:032x}",
                        entry.source_account_id
                    ))
                })?;
            let target = group_accounts.get(&entry.group_account_id).ok_or_else(|| {
                invalid(format!(
                    "mapping names unknown group account {:032x}",
                    entry.group_account_id
                ))
            })?;
            if !source.is_leaf
                || !target.is_leaf
                || source.account_type != target.account_type
                || mapping
                    .insert(entry.source_account_id, entry.group_account_id)
                    .is_some()
            {
                return Err(invalid(format!(
                    "mapping for source account `{}` must be unique and preserve its leaf account kind",
                    source.code
                )));
            }
        }
        let (stock_source, stock) = source_balances(
            member.snapshot.book_id,
            member.functional_unit,
            &member.stock,
            &source_accounts,
            &mapping,
            "stock",
        )?;
        let (income_source, income) = source_balances(
            member.snapshot.book_id,
            member.functional_unit,
            &member.income,
            &source_accounts,
            &mapping,
            "income",
        )?;
        let mut local_keys = BTreeSet::new();
        let mut consumed_stock = BTreeMap::new();
        let mut consumed_income = BTreeMap::new();
        for pair in &member.intercompany {
            if !local_keys.insert(pair.pair_key.as_str())
                || pair.counterparty_entity == member.entity_id
                || !entities.contains(&pair.counterparty_entity)
            {
                return Err(invalid(format!(
                    "pair `{}` needs one endpoint per member and a distinct counterparty in the group; endpoint {} -> {} (stock {}, income {})",
                    pair.pair_key,
                    member.entity_id.to_hex(),
                    pair.counterparty_entity.to_hex(),
                    pair.stock_net,
                    pair.income_net
                )));
            }
            let Some(&group_account) = mapping.get(&pair.account_id) else {
                return Err(invalid(format!(
                    "pair `{}` needs an explicitly mapped source account",
                    pair.pair_key
                )));
            };
            let account_type = source_accounts[&pair.account_id].account_type;
            let valid_type = match pair.kind {
                IntercompanyPairKind::ReciprocalReceivablePayable => matches!(account_type, 1 | 2),
                IntercompanyPairKind::ReciprocalRevenueExpense => matches!(account_type, 4 | 5),
            };
            if !valid_type {
                return Err(invalid(format!(
                    "pair `{}` source account kind disagrees with its reciprocal category",
                    pair.pair_key
                )));
            }
            let (item_stock, item_income) = match &pair.valuation {
                None => (pair.stock_net, pair.income_net),
                Some(valuation) => {
                    let source_code = |id: u128| {
                        source_accounts
                            .get(&id)
                            .map_or_else(|| format!("{id:032x}"), |account| account.code.clone())
                    };
                    if pair.kind != IntercompanyPairKind::ReciprocalReceivablePayable
                        || valuation.account_id == pair.account_id
                        || mapping.get(&valuation.account_id) != Some(&group_account)
                        || source_accounts
                            .get(&valuation.account_id)
                            .is_none_or(|account| account.account_type != account_type)
                    {
                        return Err(invalid(format!(
                            "pair `{}` keeps part of its balance on valuation account `{}`, which must be a separate account of the same type mapped to the same group account as `{}`",
                            pair.pair_key,
                            source_code(valuation.account_id),
                            source_code(pair.account_id),
                        )));
                    }
                    consume_pair(
                        &mut consumed_stock,
                        &stock_source,
                        &pair.pair_key,
                        valuation.account_id,
                        valuation.stock_net,
                        "stock",
                    )?;
                    consume_pair(
                        &mut consumed_income,
                        &income_source,
                        &pair.pair_key,
                        valuation.account_id,
                        valuation.income_net,
                        "income",
                    )?;
                    (
                        pair.stock_net
                            .checked_sub(valuation.stock_net)
                            .ok_or(ConcordatError::Overflow("pair item stock"))?,
                        pair.income_net
                            .checked_sub(valuation.income_net)
                            .ok_or(ConcordatError::Overflow("pair item income"))?,
                    )
                }
            };
            consume_pair(
                &mut consumed_stock,
                &stock_source,
                &pair.pair_key,
                pair.account_id,
                item_stock,
                "stock",
            )?;
            consume_pair(
                &mut consumed_income,
                &income_source,
                &pair.pair_key,
                pair.account_id,
                item_income,
                "income",
            )?;
            prepared
                .pairs
                .entry(&pair.pair_key)
                .or_default()
                .push(PairEndpoint {
                    member,
                    contribution: pair,
                    group_account,
                    account_type,
                });
        }
        prepared.stock.push(EntityMemberInput {
            entity_id: member.entity_id,
            book_id: member.snapshot.book_id,
            known_at: member.snapshot.known_at,
            balances: stock,
        });
        prepared.income.push(EntityMemberInput {
            entity_id: member.entity_id,
            book_id: member.snapshot.book_id,
            known_at: member.snapshot.known_at,
            balances: income,
        });
        let mut mapping = member.mapping.clone();
        mapping.entries.sort_by_key(|entry| entry.source_account_id);
        prepared.bindings.push(MemberBinding {
            entity_id: member.entity_id,
            snapshot: member.snapshot.clone(),
            mapping,
        });
    }
    Ok(prepared)
}

fn paired_contributions(
    pairs: &BTreeMap<&str, Vec<PairEndpoint<'_>>>,
    unit: u32,
) -> Result<(Vec<MatchedIntercompanyPair>, Vec<MatchedIntercompanyPair>), ConcordatError> {
    let mut stock_pairs = Vec::with_capacity(pairs.len());
    let mut income_pairs = Vec::new();
    for (key, endpoints) in pairs {
        let [left, right] = endpoints.as_slice() else {
            return Err(invalid(format!(
                "pair `{key}` needs exactly two reciprocal book endpoints, found {}: {}",
                endpoints.len(),
                endpoints
                    .iter()
                    .map(|endpoint| format!(
                        "book {} entity {} -> {} (stock {}, income {})",
                        endpoint.member.snapshot.book_id.to_hex(),
                        endpoint.member.entity_id.to_hex(),
                        endpoint.contribution.counterparty_entity.to_hex(),
                        endpoint.contribution.stock_net,
                        endpoint.contribution.income_net
                    ))
                    .collect::<Vec<_>>()
                    .join("; ")
            )));
        };
        // Economic output orientation follows entity identity, not a source
        // book's opaque identity or the caller's collection order.
        let (left, right) = if left.member.entity_id < right.member.entity_id {
            (left, right)
        } else {
            (right, left)
        };
        let lhs = left.contribution;
        let rhs = right.contribution;
        if lhs.kind != rhs.kind
            || lhs.counterparty_entity != right.member.entity_id
            || rhs.counterparty_entity != left.member.entity_id
            || !matches!(
                (left.account_type, right.account_type),
                (1, 2) | (2, 1) | (4, 5) | (5, 4)
            )
        {
            return Err(invalid(format!(
                "pair `{key}` endpoints disagree on category or reciprocal identities: {} -> {}, {} -> {}",
                left.member.entity_id.to_hex(),
                lhs.counterparty_entity.to_hex(),
                right.member.entity_id.to_hex(),
                rhs.counterparty_entity.to_hex()
            )));
        }
        for (left_net, right_net) in [
            (lhs.stock_net, rhs.stock_net),
            (lhs.income_net, rhs.income_net),
        ] {
            let residual = left_net
                .checked_add(right_net)
                .ok_or(ConcordatError::Overflow("cross-book pair residual"))?;
            if residual != 0 {
                return Err(ConcordatError::UnmatchedIntercompanyPair {
                    pair_code: (*key).to_string(),
                    unit_id: unit,
                    entity_a: left.member.entity_id,
                    entity_b: right.member.entity_id,
                    entity_a_net: left_net,
                    entity_b_net: right_net,
                    residual,
                });
            }
        }
        let pair = MatchedIntercompanyPair {
            pair_code: (*key).to_string(),
            kind: lhs.kind,
            unit_id: unit,
            entity_a: left.member.entity_id,
            account_a: left.group_account,
            entity_a_net: lhs.stock_net,
            entity_b: right.member.entity_id,
            account_b: right.group_account,
            entity_b_net: rhs.stock_net,
            difference_leg: None,
        };
        if pair.kind == IntercompanyPairKind::ReciprocalRevenueExpense {
            income_pairs.push(MatchedIntercompanyPair {
                entity_a_net: lhs.income_net,
                entity_b_net: rhs.income_net,
                ..pair.clone()
            });
        }
        // A zero cumulative pair retains the immutable endpoints needed by
        // a later-period reversal in the independently selected income fold.
        stock_pairs.push(pair);
    }
    Ok((stock_pairs, income_pairs))
}

fn paired_openings(
    input: &MultiBookConsolidationInput,
    sources: &PreparedSources<'_>,
    openings: &[OpeningIntercompanyContribution],
) -> Result<Vec<OpeningIntercompanyPair>, ConcordatError> {
    if openings.is_empty() {
        return Ok(Vec::new());
    }
    if openings.len() > MAX_IC_PAIRS.saturating_mul(2) {
        return Err(invalid("opening intercompany population exceeds bound"));
    }
    // Measure against member sources before approved top-sides are merged.
    // An unrelated adjustment cannot supply coverage for invented carry.
    let gross: BTreeMap<_, _> = input
        .members
        .iter()
        .flat_map(|member| {
            member.stock.iter().map(move |row| {
                (
                    (member.entity_id, row.account_id),
                    (row.debits, row.credits),
                )
            })
        })
        .collect();
    let mut consumed = BTreeMap::<(Id128, u128), (i128, i128)>::new();
    let mut consume = |entity, account, net: i128| -> Result<(), ConcordatError> {
        let row = consumed.entry((entity, account)).or_default();
        let slot = if net >= 0 { &mut row.0 } else { &mut row.1 };
        *slot = slot
            .checked_add(
                net.checked_abs()
                    .ok_or(ConcordatError::Overflow("opening source magnitude"))?,
            )
            .ok_or(ConcordatError::Overflow("opening source population"))?;
        Ok(())
    };
    for member in &input.members {
        for pair in &member.intercompany {
            for (account, net) in pair.stock_parts()? {
                consume(member.entity_id, account, net)?;
            }
        }
    }
    let mut by_key: BTreeMap<&str, Vec<_>> = BTreeMap::new();
    for opening in openings {
        bounded_text(
            &opening.pair_key,
            MAX_IDEMPOTENCY_KEY_BYTES,
            "opening pair key",
        )?;
        let endpoints = sources
            .pairs
            .get(opening.pair_key.as_str())
            .ok_or_else(|| {
                invalid(format!(
                    "opening pair `{}` has no source association",
                    opening.pair_key
                ))
            })?;
        let endpoint = endpoints
            .iter()
            .find(|endpoint| endpoint.member.entity_id == opening.entity_id)
            .ok_or_else(|| {
                invalid("opening pair names an entity outside its original association")
            })?;
        if endpoint.contribution.kind != IntercompanyPairKind::ReciprocalRevenueExpense
            || endpoint.contribution.account_id != opening.source_account_id
            || endpoint.contribution.counterparty_entity != opening.counterparty_entity
        {
            return Err(invalid(
                "opening pair changes its source account, category or counterparty",
            ));
        }
        let carrying = endpoint
            .member
            .mapping
            .entries
            .iter()
            .find(|mapping| mapping.source_account_id == opening.carrying_account_id)
            .ok_or_else(|| invalid("opening pair carrying account is not explicitly mapped"))?
            .group_account_id;
        consume(opening.entity_id, opening.carrying_account_id, opening.net)?;
        by_key.entry(&opening.pair_key).or_default().push((
            opening,
            endpoint.group_account,
            carrying,
        ));
    }
    for (key, (debits, credits)) in consumed {
        let available = gross.get(&key).copied().unwrap_or_default();
        if debits > available.0 || credits > available.1 {
            return Err(invalid(
                "current and opening pair contributions exceed their original member stock",
            ));
        }
    }
    let mut pairs = Vec::with_capacity(by_key.len());
    for (key, mut endpoints) in by_key {
        endpoints.sort_by_key(|(opening, _, _)| opening.entity_id);
        let [
            (left, source_left, carrying_left),
            (right, source_right, carrying_right),
        ] = endpoints.as_slice()
        else {
            return Err(invalid(format!(
                "opening pair `{key}` needs exactly two source endpoints"
            )));
        };
        if left.entity_id == right.entity_id
            || left.counterparty_entity != right.entity_id
            || right.counterparty_entity != left.entity_id
            || left.net.checked_add(right.net) != Some(0)
        {
            return Err(invalid(format!(
                "opening pair `{key}` does not retain exact reciprocal reporting amounts"
            )));
        }
        pairs.push(OpeningIntercompanyPair {
            pair_code: key.to_owned(),
            unit_id: input.reporting_unit,
            entity_a: left.entity_id,
            source_account_a: *source_left,
            account_a: *carrying_left,
            entity_a_net: left.net,
            entity_b: right.entity_id,
            source_account_b: *source_right,
            account_b: *carrying_right,
            entity_b_net: right.net,
        });
    }
    Ok(pairs)
}

fn paired_stock_attributions(
    input: &MultiBookConsolidationInput,
    sources: &PreparedSources<'_>,
    openings: &[OpeningIntercompanyContribution],
    attributions: &[IntercompanyStockAttribution],
) -> Result<Vec<StockIntercompanyPair>, ConcordatError> {
    if attributions.is_empty() {
        return Ok(Vec::new());
    }
    if attributions.len() > MAX_IC_PAIRS.saturating_mul(2) {
        return Err(invalid(
            "intercompany stock attribution population exceeds bound",
        ));
    }
    let opening_keys: BTreeSet<_> = openings.iter().map(|row| row.pair_key.as_str()).collect();
    let gross: BTreeMap<_, _> = input
        .members
        .iter()
        .flat_map(|member| {
            member.stock.iter().map(move |row| {
                (
                    (member.entity_id, row.account_id),
                    (row.debits, row.credits),
                )
            })
        })
        .collect();
    let mut reserved = BTreeSet::new();
    for owner in &input.ownership {
        reserved.insert(owner.investment_account_id);
        reserved.extend(owner.subsidiary_equity_account_ids.iter().copied());
        reserved.extend(owner.nci_equity_account_id);
        reserved.extend(owner.nci_income_account_id);
    }
    let mut consumed = BTreeMap::<(Id128, u128), (i128, i128)>::new();
    let mut consume = |entity, account, net: i128| -> Result<(), ConcordatError> {
        let row = consumed.entry((entity, account)).or_default();
        let slot = if net >= 0 { &mut row.0 } else { &mut row.1 };
        *slot = slot
            .checked_add(net.checked_abs().ok_or(ConcordatError::Overflow(
                "attributed stock source magnitude",
            ))?)
            .ok_or(ConcordatError::Overflow(
                "attributed stock source population",
            ))?;
        Ok(())
    };
    // Reserve the union before any group adjustment can supply unrelated
    // turnover, and before mapping can hide an overdrawn local source leaf.
    for member in &input.members {
        for pair in &member.intercompany {
            for (account, net) in pair.stock_parts()? {
                consume(member.entity_id, account, net)?;
            }
        }
    }
    for opening in openings {
        consume(opening.entity_id, opening.carrying_account_id, opening.net)?;
    }
    let mut by_key: BTreeMap<&str, Vec<_>> = BTreeMap::new();
    for row in attributions {
        bounded_text(
            &row.pair_key,
            MAX_IDEMPOTENCY_KEY_BYTES,
            "stock attribution pair key",
        )?;
        if opening_keys.contains(row.pair_key.as_str()) {
            return Err(invalid(
                "an attributed stock pair cannot also have opening contributions",
            ));
        }
        let endpoints = sources.pairs.get(row.pair_key.as_str()).ok_or_else(|| {
            invalid(format!(
                "attributed stock pair `{}` has no source association",
                row.pair_key
            ))
        })?;
        let endpoint = endpoints
            .iter()
            .find(|endpoint| endpoint.member.entity_id == row.entity_id)
            .ok_or_else(|| {
                invalid("stock attribution names an entity outside its original pair")
            })?;
        if endpoint.contribution.kind != IntercompanyPairKind::ReciprocalRevenueExpense
            || endpoint.contribution.account_id != row.source_account_id
            || endpoint.contribution.counterparty_entity != row.counterparty_entity
            || endpoint.contribution.stock_net != 0
        {
            return Err(invalid(
                "stock attribution requires its original income-pair identity and zero ordinary stock",
            ));
        }
        let retained = match row.retained_account_id {
            Some(account) => {
                let local = endpoint
                    .member
                    .accounts
                    .iter()
                    .find(|candidate| candidate.id == account);
                let mapped = endpoint
                    .member
                    .mapping
                    .entries
                    .iter()
                    .find(|mapping| mapping.source_account_id == account)
                    .map(|mapping| mapping.group_account_id);
                if !local.is_some_and(|local| local.is_leaf && local.account_type == 3)
                    || mapped.is_none_or(|mapped| reserved.contains(&mapped))
                {
                    return Err(invalid(
                        "stock attribution requires an explicitly mapped earned-equity leaf outside capital, investment and minority accounts",
                    ));
                }
                consume(row.entity_id, account, row.retained_net)?;
                mapped
            }
            None if row.retained_net != 0 => {
                return Err(invalid(
                    "an attributed retained amount requires its carrying account",
                ));
            }
            None => None,
        };
        consume(row.entity_id, row.source_account_id, row.nominal_net)?;
        by_key.entry(row.pair_key.as_str()).or_default().push((
            row,
            StockIntercompanyEndpoint {
                entity_id: row.entity_id,
                source_account_id: endpoint.group_account,
                retained_account_id: retained,
                nominal_net: row.nominal_net,
                retained_net: row.retained_net,
            },
        ));
    }
    for (key, (debits, credits)) in consumed {
        let available = gross.get(&key).copied().unwrap_or_default();
        if debits > available.0 || credits > available.1 {
            return Err(invalid(
                "ordinary, opening and attributed intercompany stock exceed their original member stock",
            ));
        }
    }
    let mut pairs = Vec::with_capacity(by_key.len());
    for (key, mut endpoints) in by_key {
        endpoints.sort_by_key(|(row, _)| row.entity_id);
        let [(left, left_mapped), (right, right_mapped)] = endpoints.as_slice() else {
            return Err(invalid(format!(
                "attributed stock pair `{key}` needs exactly two source endpoints"
            )));
        };
        let left_total = left
            .nominal_net
            .checked_add(left.retained_net)
            .ok_or(ConcordatError::Overflow("left source stock attribution"))?;
        let right_total = right
            .nominal_net
            .checked_add(right.retained_net)
            .ok_or(ConcordatError::Overflow("right source stock attribution"))?;
        if left.entity_id == right.entity_id
            || left.counterparty_entity != right.entity_id
            || right.counterparty_entity != left.entity_id
            || left_total.checked_add(right_total) != Some(0)
        {
            return Err(invalid(format!(
                "attributed stock pair `{key}` requires reciprocal identities and exactly opposite complete stock totals",
            )));
        }
        pairs.push(StockIntercompanyPair {
            pair_code: key.to_owned(),
            unit_id: input.reporting_unit,
            endpoints: [left_mapped.clone(), right_mapped.clone()],
        });
    }
    Ok(pairs)
}

fn bind_stock_attributions(
    original: Oid,
    attributions: &[IntercompanyStockAttribution],
) -> Result<Oid, ConcordatError> {
    if attributions.is_empty() {
        return Ok(original);
    }
    let mut ordered: Vec<_> = attributions.iter().collect();
    ordered.sort_by(|left, right| {
        (&left.pair_key, left.entity_id).cmp(&(&right.pair_key, right.entity_id))
    });
    let mut writer = Writer::new();
    writer.fixed(&original.0).list(&ordered, |writer, row| {
        writer
            .fixed(&row.entity_id.0)
            .str(&row.pair_key)
            .u128(row.source_account_id)
            .opt(row.retained_account_id.as_ref(), |writer, account| {
                writer.u128(*account);
            })
            .fixed(&row.counterparty_entity.0)
            .i128(row.nominal_net)
            .i128(row.retained_net);
    });
    let bytes = writer
        .finish()
        .map_err(|error| invalid(error.to_string()))?;
    Ok(Oid(domain_digest(STOCK_ATTRIBUTION_FORMAT, &[&bytes])))
}

fn bind_openings(
    original: Oid,
    openings: &[OpeningIntercompanyContribution],
) -> Result<Oid, ConcordatError> {
    if openings.is_empty() {
        return Ok(original);
    }
    let mut ordered: Vec<_> = openings.iter().collect();
    ordered.sort_by(|left, right| {
        (&left.pair_key, left.entity_id).cmp(&(&right.pair_key, right.entity_id))
    });
    let mut writer = Writer::new();
    writer.fixed(&original.0).list(&ordered, |writer, row| {
        writer
            .fixed(&row.entity_id.0)
            .str(&row.pair_key)
            .u128(row.source_account_id)
            .u128(row.carrying_account_id)
            .fixed(&row.counterparty_entity.0)
            .i128(row.net);
    });
    let bytes = writer
        .finish()
        .map_err(|error| invalid(error.to_string()))?;
    Ok(Oid(domain_digest(OPENING_INPUT_FORMAT, &[&bytes])))
}

fn merge_adjustment_rows(
    destination: &mut Vec<AccountBalance>,
    additions: Vec<AccountBalance>,
) -> Result<(), ConcordatError> {
    let mut rows: BTreeMap<_, _> = destination
        .iter()
        .map(|row| ((row.account_id, row.unit_id), (row.debits, row.credits)))
        .collect();
    for row in additions {
        let gross = rows.entry((row.account_id, row.unit_id)).or_default();
        gross.0 = gross
            .0
            .checked_add(row.debits)
            .ok_or(ConcordatError::Overflow("group-adjusted debits"))?;
        gross.1 = gross
            .1
            .checked_add(row.credits)
            .ok_or(ConcordatError::Overflow("group-adjusted credits"))?;
    }
    *destination = rows
        .into_iter()
        .map(
            |((account_id, unit_id), (debits, credits))| AccountBalance {
                account_id,
                unit_id,
                debits,
                credits,
            },
        )
        .collect();
    Ok(())
}

fn derived_accounts(
    input: &MultiBookConsolidationInput,
    sources: &PreparedSources<'_>,
) -> BTreeSet<u128> {
    let mut reserved = BTreeSet::new();
    for owner in &input.ownership {
        reserved.insert(owner.investment_account_id);
        reserved.extend(owner.subsidiary_equity_account_ids.iter().copied());
        reserved.extend(owner.nci_equity_account_id);
        reserved.extend(owner.nci_income_account_id);
    }
    for endpoints in sources.pairs.values() {
        reserved.extend(endpoints.iter().map(|endpoint| endpoint.group_account));
    }
    reserved
}

fn apply_group_adjustments(
    input: &MultiBookConsolidationInput,
    adjustments: &GroupAdjustments,
    sources: &mut PreparedSources<'_>,
) -> Result<(), ConcordatError> {
    check_bounds_with_adjustments(input, Some(adjustments))?;
    let snapshot = &adjustments.snapshot;
    if snapshot.book_id != input.consolidation_book_id
        || snapshot.branch_id != input.branch_id
        || snapshot.known_at != input.known_at
        || snapshot.period != input.period
        || snapshot.effective_from != input.effective_from
        || snapshot.effective_through != input.effective_through
        || snapshot.source_digest.0 == [0; 32]
    {
        return Err(invalid(
            "group adjustments need the exact group book, branch, prefix and period with a nonzero source digest",
        ));
    }
    let accounts = chart_index(&input.accounts, "group adjustment chart")?;
    let mapping = accounts.keys().map(|&id| (id, id)).collect();
    let reserved = derived_accounts(input, sources);
    let entities: BTreeMap<_, _> = sources
        .stock
        .iter()
        .enumerate()
        .map(|(index, member)| (member.entity_id, index))
        .collect();
    let mut seen = BTreeSet::new();
    let mut ordered: Vec<_> = adjustments.members.iter().collect();
    ordered.sort_by_key(|member| member.entity_id);
    for member in ordered {
        let Some(&index) = entities.get(&member.entity_id) else {
            return Err(invalid(
                "group adjustment names an entity outside the group",
            ));
        };
        if !seen.insert(member.entity_id) {
            return Err(invalid("duplicate group adjustment entity"));
        }
        for row in member.stock.iter().chain(&member.income) {
            if (row.debits != 0 || row.credits != 0) && reserved.contains(&row.account_id) {
                return Err(invalid(format!(
                    "group adjustment account {:032x} participates in intercompany, investment/capital or NCI derivation; retained top-side activity cannot replace derived eliminations",
                    row.account_id
                )));
            }
        }
        // Reuse the member-source contract without treating the group as an
        // additional entity/book. In particular, an unbalanced subsidiary
        // adjustment cannot be concealed by an opposite parent adjustment.
        let (stock_gross, stock) = source_balances(
            snapshot.book_id,
            input.reporting_unit,
            &member.stock,
            &accounts,
            &mapping,
            "stock",
        )?;
        let (income_gross, income) = source_balances(
            snapshot.book_id,
            input.reporting_unit,
            &member.income,
            &accounts,
            &mapping,
            "income",
        )?;
        for (account, (debits, credits)) in income_gross {
            let available = stock_gross.get(&account).copied().unwrap_or_default();
            if debits > available.0 || credits > available.1 {
                return Err(invalid(
                    "group adjustment income exceeds its cumulative gross stock population",
                ));
            }
        }
        merge_adjustment_rows(&mut sources.stock[index].balances, stock)?;
        merge_adjustment_rows(&mut sources.income[index].balances, income)?;
    }
    Ok(())
}

/// Canonical typed options for multi-book consolidation (`fa-r8zg.2`), unifying
/// group top-side adjustments, prior retained opening intercompany attributions,
/// and authenticated closing stock attributions through one entry point.
#[derive(Clone, Copy, Debug, Default)]
pub struct MultiBookConsolidationOptions<'a> {
    /// Independently admitted group activity, applied after chart mapping
    /// and before investment elimination and earnings attribution.
    pub adjustments: Option<&'a GroupAdjustments>,
    /// Reporting-currency carry from authenticated predecessor replay.
    pub openings: &'a [OpeningIntercompanyContribution],
    /// Nominal and earned-equity portions derived from Closing evidence.
    /// Openings may coexist on other pair keys.
    pub stock_attributions: &'a [IntercompanyStockAttribution],
    /// Reviewed purchase allocations for direct, wholly owned subsidiaries.
    /// The adapter authenticates the acquisition basis, roles and approvals.
    /// Empty allocations preserve the original computation and digest.
    pub acquisitions: &'a [AcquisitionAllocation],
}

/// Exact rational ownership-and-NCI partition witness for one subsidiary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnershipPartitionWitness {
    pub subsidiary_entity: Id128,
    pub controlling_bps: u16,
    pub noncontrolling_bps: u16,
}

/// Verify that controlling ownership shares plus noncontrolling interest (NCI)
/// partition each subsidiary exactly (`sum(w_k) + NCI == 10_000 / 10_000`) with
/// zero float arithmetic and strict bounds (`1 <= w_k <= 10_000`, `sum <= 10_000`).
pub fn verify_ownership_partition(
    ownership: &[OwnershipSpec],
) -> Result<Vec<OwnershipPartitionWitness>, ConcordatError> {
    let mut by_sub: BTreeMap<Id128, u32> = BTreeMap::new();
    for spec in ownership {
        if spec.acquisition_allocation.is_some() {
            return Err(invalid(
                "cross-book ownership cannot embed a single-book acquisition allocation; supply reviewed allocations in MultiBookConsolidationOptions",
            ));
        }
        if spec.ownership_bps == 0 || spec.ownership_bps > 10_000 {
            return Err(invalid(format!(
                "ownership partition defect for subsidiary {:032x}: share {} bps outside 1..=10000",
                u128::from_be_bytes(spec.subsidiary_entity.0),
                spec.ownership_bps
            )));
        }
        let sum = by_sub.entry(spec.subsidiary_entity).or_default();
        *sum = sum
            .checked_add(u32::from(spec.ownership_bps))
            .ok_or_else(|| invalid("ownership partition bps overflow"))?;
        if *sum > 10_000 {
            return Err(invalid(format!(
                "ownership partition defect for subsidiary {:032x}: controlling share sum {} bps exceeds 10000",
                u128::from_be_bytes(spec.subsidiary_entity.0),
                *sum
            )));
        }
    }
    let mut witnesses = Vec::with_capacity(by_sub.len());
    for (subsidiary_entity, total_controlling) in by_sub {
        let controlling_bps = u16::try_from(total_controlling)
            .map_err(|_| invalid("ownership partition exceeds 10000 bps"))?;
        let noncontrolling_bps = 10_000u16
            .checked_sub(controlling_bps)
            .ok_or_else(|| invalid("ownership partition negative NCI complement"))?;
        witnesses.push(OwnershipPartitionWitness {
            subsidiary_entity,
            controlling_bps,
            noncontrolling_bps,
        });
    }
    Ok(witnesses)
}

/// Map each complete member source, match exact declared contributions, and
/// execute the same elimination, NCI and equity-conservation engine used by
/// single-book consolidation. It introduces no residual-account fallback.
pub fn consolidate_multi_book(
    input: &MultiBookConsolidationInput,
    options: MultiBookConsolidationOptions<'_>,
) -> Result<MultiBookConsolidationRun, ConcordatError> {
    consolidate_multi_book_inner(input, options).map(|(run, _)| run)
}

fn consolidate_multi_book_inner(
    input: &MultiBookConsolidationInput,
    options: MultiBookConsolidationOptions<'_>,
) -> Result<(MultiBookConsolidationRun, Vec<OwnershipPartitionWitness>), ConcordatError> {
    let MultiBookConsolidationOptions {
        adjustments,
        openings,
        stock_attributions: attributions,
        acquisitions,
    } = options;
    let partitions = verify_ownership_partition(&input.ownership)?;
    let mut sources = prepare_sources(input)?;
    if input
        .members
        .iter()
        .any(|member| member.functional_unit != input.reporting_unit)
    {
        return Err(invalid(
            "member functional currencies must equal the reporting currency; translate foreign members with retained rate evidence before consolidation",
        ));
    }
    let (stock_pairs, income_pairs) = paired_contributions(&sources.pairs, input.reporting_unit)?;
    let opening_pairs = paired_openings(input, &sources, openings)?;
    let attributed_pairs = paired_stock_attributions(input, &sources, openings, attributions)?;
    let acquisitions = acquisition::prepare(input, &sources, acquisitions)?;
    if let Some(adjustments) = adjustments {
        apply_group_adjustments(input, adjustments, &mut sources)?;
    }
    let mut accounts = input.accounts.clone();
    accounts.sort_by_key(|account| account.id);
    let mut ownership = input.ownership.clone();
    ownership.sort_by_key(|owner| (owner.parent_entity, owner.subsidiary_entity));
    for owner in &mut ownership {
        owner.subsidiary_equity_account_ids.sort_unstable();
    }
    let run = consolidate_declared_with_acquisitions(
        &ConsolidationInput {
            consolidation_book_id: input.consolidation_book_id,
            branch_id: input.branch_id,
            known_at: input.known_at,
            period: input.period.clone(),
            effective_through: input.effective_through,
            accounts,
            units: vec![input.reporting_unit],
            members: sources.stock,
            intercompany_pairs: Vec::new(),
            intercompany_accounts: Vec::new(),
            ownership,
            income: IncomeInput {
                periods: vec![input.period.clone()],
                effective_from: input.effective_from,
                members: sources.income,
            },
        },
        &stock_pairs,
        &income_pairs,
        &opening_pairs,
        &attributed_pairs,
        &acquisitions,
    )?;
    let original = bind_stock_attributions(
        bind_openings(
            match adjustments {
                Some(adjustments) => input.digest_with_adjustments(adjustments)?,
                None => input.digest()?,
            },
            openings,
        )?,
        attributions,
    )?;
    let result = MultiBookConsolidationRun {
        members: sources.bindings,
        input_digest: acquisition::bind(original, &acquisitions)?,
        run,
    };
    Ok((result, partitions))
}

/// Replay the complete computation under canonical typed options, verifying
/// source bindings, ownership partitions, and every derived balance and digest.
/// The caller authenticates the inputs. Replay grants no write authority.
pub fn verify_multi_book_run(
    input: &MultiBookConsolidationInput,
    options: MultiBookConsolidationOptions<'_>,
    claimed: &MultiBookConsolidationRun,
) -> Result<Vec<OwnershipPartitionWitness>, ConcordatError> {
    let (replayed, partitions) = consolidate_multi_book_inner(input, options)?;
    if replayed != *claimed {
        return Err(invalid(format!(
            "multi-book run differs from replayed sources (expected input_digest {:02x?}, observed {:02x?})",
            &replayed.input_digest.0[..4],
            &claimed.input_digest.0[..4],
        )));
    }
    Ok(partitions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_money::rounding::RoundingLaw;

    /// Acceptance test for `fa-r8zg.9`: extracted `fa-concordat` executes
    /// multi-book consolidation, exact elimination/NCI reconciliation, replay
    /// verification, and rejects tampered source coordinates independently of
    /// `fa-statements::concordat`.
    #[test]
    fn extracted_concordat_multi_book_verification() {
        const USD: u32 = 1;
        let acct = |id: u128, code: &str, kind: u8| Account {
            id,
            code: code.into(),
            name: code.into(),
            account_type: kind,
            is_leaf: true,
        };
        let bal = |account_id: u128, debits: i128, credits: i128| AccountBalance {
            account_id,
            unit_id: USD,
            debits,
            credits,
        };
        let chart = vec![
            acct(1000, "Cash", 1),
            acct(1300, "IntercompanyReceivable", 1),
            acct(1500, "Investment", 1),
            acct(2300, "IntercompanyPayable", 2),
            acct(3000, "Capital", 3),
            acct(3200, "NCI", 3),
            acct(4000, "Revenue", 4),
            acct(5000, "Expense", 5),
            acct(5900, "NCIIncome", 5),
        ];
        let map = ChartMapping {
            version: 1,
            entries: chart
                .iter()
                .map(|a| AccountMapping {
                    source_account_id: a.id,
                    group_account_id: a.id,
                })
                .collect(),
        };
        let parent = Id128([1; 16]);
        let sub = Id128([2; 16]);
        let input = MultiBookConsolidationInput {
            consolidation_book_id: Id128([20; 16]),
            branch_id: Id128::TRUNK,
            known_at: 42,
            period: "FY2026-P03".into(),
            effective_from: DateDay(100),
            effective_through: DateDay(129),
            reporting_unit: USD,
            accounts: chart.clone(),
            members: vec![
                BookMemberInput {
                    entity_id: parent,
                    snapshot: BookSnapshot {
                        book_id: Id128([11; 16]),
                        branch_id: Id128::TRUNK,
                        known_at: 10,
                        period: "FY2026-P03".into(),
                        effective_from: DateDay(100),
                        effective_through: DateDay(129),
                        source_digest: Oid([21; 32]),
                    },
                    functional_unit: USD,
                    accounts: chart.clone(),
                    mapping: map.clone(),
                    stock: vec![
                        bal(1000, 1_200, 0),
                        bal(1300, 100, 0),
                        bal(1500, 800, 0),
                        bal(3000, 0, 1_900),
                        bal(4000, 0, 500),
                        bal(5000, 300, 0),
                    ],
                    income: vec![bal(4000, 0, 500), bal(5000, 300, 0)],
                    intercompany: vec![MemberIntercompanyContribution {
                        pair_key: "IC-AR-AP".into(),
                        kind: IntercompanyPairKind::ReciprocalReceivablePayable,
                        account_id: 1300,
                        counterparty_entity: sub,
                        stock_net: 100,
                        income_net: 0,
                        valuation: None,
                    }],
                },
                BookMemberInput {
                    entity_id: sub,
                    snapshot: BookSnapshot {
                        book_id: Id128([12; 16]),
                        branch_id: Id128::TRUNK,
                        known_at: 14,
                        period: "FY2026-P03".into(),
                        effective_from: DateDay(100),
                        effective_through: DateDay(129),
                        source_digest: Oid([22; 32]),
                    },
                    functional_unit: USD,
                    accounts: chart,
                    mapping: map,
                    stock: vec![
                        bal(1000, 1_300, 0),
                        bal(2300, 0, 100),
                        bal(3000, 0, 1_000),
                        bal(4000, 0, 400),
                        bal(5000, 200, 0),
                    ],
                    income: vec![bal(4000, 0, 400), bal(5000, 200, 0)],
                    intercompany: vec![MemberIntercompanyContribution {
                        pair_key: "IC-AR-AP".into(),
                        kind: IntercompanyPairKind::ReciprocalReceivablePayable,
                        account_id: 2300,
                        counterparty_entity: parent,
                        stock_net: -100,
                        income_net: 0,
                        valuation: None,
                    }],
                },
            ],
            ownership: vec![OwnershipSpec {
                parent_entity: parent,
                subsidiary_entity: sub,
                ownership_bps: 8_000,
                investment_account_id: 1500,
                subsidiary_equity_account_ids: vec![3000],
                nci_equity_account_id: Some(3200),
                nci_income_account_id: Some(5900),
                rounding_law: RoundingLaw::HalfEven,
                acquisition_allocation: None,
            }],
        };
        let options = MultiBookConsolidationOptions::default();
        let run =
            consolidate_multi_book(&input, options).expect("multi-book consolidation succeeds");
        verify_multi_book_run(&input, options, &run).expect("exact replay verifies");
        assert!(
            !run.run.eliminations.is_empty(),
            "intercompany and ownership eliminations must be derived"
        );
        // Negative control: mutating a member coordinate fails replay verification.
        let mut tampered = run.clone();
        tampered.members[0].snapshot.known_at =
            tampered.members[0].snapshot.known_at.saturating_add(1);
        assert!(
            verify_multi_book_run(&input, options, &tampered).is_err(),
            "tampered snapshot coordinate must be refused"
        );
    }

    /// Acceptance test for `fa-r8zg.2`: unified `MultiBookConsolidationOptions`
    /// entry point, exact rational ownership + NCI partition witnesses, and
    /// planted negative controls (zero-net-effect perturbation, 1-bps ownership
    /// partition defect, and perturbed opening carry).
    #[test]
    fn multi_book_options_unification_and_negative_controls() {
        const USD: u32 = 1;
        let acct = |id: u128, code: &str, kind: u8| Account {
            id,
            code: code.into(),
            name: code.into(),
            account_type: kind,
            is_leaf: true,
        };
        let bal = |account_id: u128, debits: i128, credits: i128| AccountBalance {
            account_id,
            unit_id: USD,
            debits,
            credits,
        };
        let chart = vec![
            acct(1000, "Cash", 1),
            acct(1300, "IntercompanyReceivable", 1),
            acct(1500, "Investment", 1),
            acct(2300, "IntercompanyPayable", 2),
            acct(3000, "Capital", 3),
            acct(3200, "NCI", 3),
            acct(4000, "Revenue", 4),
            acct(5000, "Expense", 5),
            acct(5900, "NCIIncome", 5),
        ];
        let map = ChartMapping {
            version: 1,
            entries: chart
                .iter()
                .map(|a| AccountMapping {
                    source_account_id: a.id,
                    group_account_id: a.id,
                })
                .collect(),
        };
        let parent = Id128([1; 16]);
        let sub = Id128([2; 16]);
        let input = MultiBookConsolidationInput {
            consolidation_book_id: Id128([20; 16]),
            branch_id: Id128::TRUNK,
            known_at: 42,
            period: "FY2026-P03".into(),
            effective_from: DateDay(100),
            effective_through: DateDay(129),
            reporting_unit: USD,
            accounts: chart.clone(),
            members: vec![
                BookMemberInput {
                    entity_id: parent,
                    snapshot: BookSnapshot {
                        book_id: Id128([11; 16]),
                        branch_id: Id128::TRUNK,
                        known_at: 10,
                        period: "FY2026-P03".into(),
                        effective_from: DateDay(100),
                        effective_through: DateDay(129),
                        source_digest: Oid([21; 32]),
                    },
                    functional_unit: USD,
                    accounts: chart.clone(),
                    mapping: map.clone(),
                    stock: vec![
                        bal(1000, 1_200, 0),
                        bal(1300, 100, 0),
                        bal(1500, 800, 0),
                        bal(3000, 0, 1_900),
                        bal(4000, 0, 500),
                        bal(5000, 300, 0),
                    ],
                    income: vec![bal(4000, 0, 500), bal(5000, 300, 0)],
                    intercompany: vec![MemberIntercompanyContribution {
                        pair_key: "IC-AR-AP".into(),
                        kind: IntercompanyPairKind::ReciprocalReceivablePayable,
                        account_id: 1300,
                        counterparty_entity: sub,
                        stock_net: 100,
                        income_net: 0,
                        valuation: None,
                    }],
                },
                BookMemberInput {
                    entity_id: sub,
                    snapshot: BookSnapshot {
                        book_id: Id128([12; 16]),
                        branch_id: Id128::TRUNK,
                        known_at: 14,
                        period: "FY2026-P03".into(),
                        effective_from: DateDay(100),
                        effective_through: DateDay(129),
                        source_digest: Oid([22; 32]),
                    },
                    functional_unit: USD,
                    accounts: chart,
                    mapping: map,
                    stock: vec![
                        bal(1000, 1_300, 0),
                        bal(2300, 0, 100),
                        bal(3000, 0, 1_000),
                        bal(4000, 0, 400),
                        bal(5000, 200, 0),
                    ],
                    income: vec![bal(4000, 0, 400), bal(5000, 200, 0)],
                    intercompany: vec![MemberIntercompanyContribution {
                        pair_key: "IC-AR-AP".into(),
                        kind: IntercompanyPairKind::ReciprocalReceivablePayable,
                        account_id: 2300,
                        counterparty_entity: parent,
                        stock_net: -100,
                        income_net: 0,
                        valuation: None,
                    }],
                },
            ],
            ownership: vec![OwnershipSpec {
                parent_entity: parent,
                subsidiary_entity: sub,
                ownership_bps: 8_000,
                investment_account_id: 1500,
                subsidiary_equity_account_ids: vec![3000],
                nci_equity_account_id: Some(3200),
                nci_income_account_id: Some(5900),
                rounding_law: RoundingLaw::HalfEven,
                acquisition_allocation: None,
            }],
        };

        let opts = MultiBookConsolidationOptions::default();
        let unified = consolidate_multi_book(&input, opts).unwrap();
        let mut reordered = input.clone();
        reordered.members.reverse();
        assert_eq!(unified, consolidate_multi_book(&reordered, opts).unwrap());
        let partitions = verify_multi_book_run(&input, opts, &unified).unwrap();
        assert_eq!(
            partitions,
            vec![OwnershipPartitionWitness {
                subsidiary_entity: sub,
                controlling_bps: 8_000,
                noncontrolling_bps: 2_000,
            }]
        );

        // Negative control 1: zero-net-effect perturbation (shift parent revenue +50
        // and expense +50 so net income and total equity remain identical) must fail!
        let mut zero_net = input.clone();
        zero_net.members[0].stock[4].credits = 550;
        zero_net.members[0].stock[5].debits = 350;
        zero_net.members[0].income[0].credits = 550;
        zero_net.members[0].income[1].debits = 350;
        assert!(
            verify_multi_book_run(&zero_net, opts, &unified).is_err(),
            "zero-net-effect perturbation must still be rejected on exact input_digest & line replay"
        );

        // Negative control 2: 1-bps ownership partition defect (10_001 bps > 10_000).
        let mut bad_own = input.clone();
        bad_own.ownership[0].ownership_bps = 10_001;
        let err = consolidate_multi_book(&bad_own, opts)
            .expect_err("ownership share > 10000 bps must be refused");
        assert!(
            err.to_string().contains("ownership partition defect"),
            "{err}"
        );

        // Negative control 3: duplicate controlling ownership exceeding 100% across two parents.
        let mut over_own = input.clone();
        over_own.ownership.push(OwnershipSpec {
            parent_entity: Id128([3; 16]),
            subsidiary_entity: sub,
            ownership_bps: 2_001,
            investment_account_id: 1500,
            subsidiary_equity_account_ids: vec![3000],
            nci_equity_account_id: Some(3200),
            nci_income_account_id: Some(5900),
            rounding_law: RoundingLaw::HalfEven,
            acquisition_allocation: None,
        });
        assert!(
            verify_ownership_partition(&over_own.ownership).is_err(),
            "cumulative controlling share > 10000 bps must be refused"
        );
    }
}
