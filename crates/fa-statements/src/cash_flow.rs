//! Direct and Indirect Cash Flow statements (`CashFlowClassification`, reconciling
//! to cash and to each other) and `EquityRollForward` statements (reconciling opening
//! equity + net income + equity movements = closing total equity) (plan §12.1, bead `fa-i9yn`).
//!
//! All arithmetic uses exact `i128` and `U256` intermediates with zero floats.

use std::collections::{BTreeMap, BTreeSet};

use fa_model::{
    AccountType, DecodeError, EncodeError, EntryClass, Id128, Oid, PeriodRef, Reader, Writer,
    domain_digest,
};
use fa_money::wide::U256;
use fa_time::DateDay;

use crate::{Account, AccountBalance, StatementError, Sum, input, overflow};

pub const CASH_FLOW_STATEMENT_FORMAT: &[u8] = b"fa:cash-flow-statement:v1";
pub const EQUITY_ROLL_FORWARD_FORMAT_V1: &[u8] = b"fa:equity-roll-forward:v1";
pub const EQUITY_ROLL_FORWARD_FORMAT: &[u8] = b"fa:equity-roll-forward:v2";

const MAX_MOVEMENTS: usize = 2_000_000;

/// Cash-flow activity classification on a cash leg (plan §12.1, `fa-i9yn`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CashFlowClassification {
    Operating,
    Investing,
    Financing,
    ExchangeEffect,
    InternalTransfer,
}

impl CashFlowClassification {
    pub const fn tag(self) -> u8 {
        match self {
            Self::Operating => 1,
            Self::Investing => 2,
            Self::Financing => 3,
            Self::ExchangeEffect => 4,
            Self::InternalTransfer => 5,
        }
    }

    pub fn from_tag(tag: u8, r: &Reader<'_>) -> Result<Self, DecodeError> {
        match tag {
            1 => Ok(Self::Operating),
            2 => Ok(Self::Investing),
            3 => Ok(Self::Financing),
            4 => Ok(Self::ExchangeEffect),
            5 => Ok(Self::InternalTransfer),
            _ => Err(r.bad_tag("cash_flow_classification", tag)),
        }
    }
}

/// Indirect operating cash-flow bridge category (plan §12.1, `fa-i9yn`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IndirectAdjustmentCategory {
    /// Non-cash income/expense (e.g., depreciation, amortization, stock compensation).
    NonCash,
    /// Operating working-capital change (e.g., AR, inventory, AP, accrued expenses).
    WorkingCapital,
    /// Non-operating gain/loss reclassified to investing or financing.
    NonOperating,
}

impl IndirectAdjustmentCategory {
    pub const fn tag(self) -> u8 {
        match self {
            Self::NonCash => 1,
            Self::WorkingCapital => 2,
            Self::NonOperating => 3,
        }
    }

    pub fn from_tag(tag: u8, r: &Reader<'_>) -> Result<Self, DecodeError> {
        match tag {
            1 => Ok(Self::NonCash),
            2 => Ok(Self::WorkingCapital),
            3 => Ok(Self::NonOperating),
            _ => Err(r.bad_tag("indirect_adjustment_category", tag)),
        }
    }
}

/// One posted leg on a designated cash account in `[effective_from, effective_through]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CashLegMovement {
    pub entry_digest: [u8; 32],
    pub leg_index: u32,
    pub recorded_seq: u64,
    pub effective_day: DateDay,
    pub account_id: u128,
    pub unit_id: u32,
    pub classification: CashFlowClassification,
    pub debits: i128,
    pub credits: i128,
}

/// One non-cash leg adjustment in the indirect operating cash-flow bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndirectAdjustmentLeg {
    pub entry_digest: [u8; 32],
    pub leg_index: u32,
    pub recorded_seq: u64,
    pub effective_day: DateDay,
    pub account_id: u128,
    pub unit_id: u32,
    pub category: IndirectAdjustmentCategory,
    /// When `true`, the bridge adjustment adds `debits - credits`; when `false`, adds `credits - debits`.
    pub debit_minus_credit: bool,
    pub debits: i128,
    pub credits: i128,
}

/// Gross inflows, gross outflows, and net cash flow for one activity section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CashFlowSection {
    pub inflows: i128,
    pub outflows: i128,
    pub net: i128,
}

impl CashFlowSection {
    pub const ZERO: Self = Self {
        inflows: 0,
        outflows: 0,
        net: 0,
    };

    fn encode(&self, w: &mut Writer) {
        w.i128(self.inflows).i128(self.outflows).i128(self.net);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            inflows: r.i128("section.inflows")?,
            outflows: r.i128("section.outflows")?,
            net: r.i128("section.net")?,
        })
    }
}

/// Direct and Indirect cash-flow reconciliation for one native unit (`fa-i9yn`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CashFlowUnitReport {
    pub unit_id: u32,
    pub opening_cash: i128,
    pub operating: CashFlowSection,
    pub investing: CashFlowSection,
    pub financing: CashFlowSection,
    pub exchange_effects: CashFlowSection,
    pub net_income: i128,
    pub non_cash_adjustments: i128,
    pub working_capital_changes: i128,
    pub non_operating_adjustments: i128,
    pub indirect_operating_cash: i128,
    /// Must equal `0` (`indirect_operating_cash - operating.net`).
    pub direct_vs_indirect_residual: i128,
    pub net_cash_change: i128,
    pub closing_cash: i128,
    /// Must equal `0` (`opening_cash + net_cash_change - closing_cash`).
    pub cash_tie_out_residual: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CashFlowInput {
    pub book_id: Id128,
    pub branch_id: Id128,
    pub known_at: u64,
    pub label: String,
    pub effective_from: DateDay,
    pub effective_through: DateDay,
    pub accounts: Vec<Account>,
    /// Designated cash and cash-equivalent leaf account IDs.
    pub cash_account_ids: Vec<u128>,
    pub units: Vec<u32>,
    /// Opening balances (`< effective_from`) of `cash_account_ids`.
    pub opening_cash_balances: Vec<AccountBalance>,
    /// Closing balances (`<= effective_through`) of `cash_account_ids`.
    pub closing_cash_balances: Vec<AccountBalance>,
    /// Period `net_income` per unit (from the Income Statement fold).
    pub net_income_by_unit: BTreeMap<u32, i128>,
    pub cash_movements: Vec<CashLegMovement>,
    pub indirect_adjustments: Vec<IndirectAdjustmentLeg>,
}

/// Certified-ready Cash Flow Statement containing both Direct and Indirect methods
/// and proving both `direct == indirect` and `opening_cash + net_change == closing_cash`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CashFlowStatement {
    pub book_id: Id128,
    pub branch_id: Id128,
    pub known_at: u64,
    pub label: String,
    pub effective_from: DateDay,
    pub effective_through: DateDay,
    pub cash_account_ids: Vec<u128>,
    pub units: Vec<CashFlowUnitReport>,
}

impl CashFlowStatement {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.fixed(CASH_FLOW_STATEMENT_FORMAT)
            .fixed(&self.book_id.0)
            .fixed(&self.branch_id.0)
            .u64(self.known_at)
            .str(&self.label)
            .i32(self.effective_from.0)
            .i32(self.effective_through.0)
            .list(&self.cash_account_ids, |w, id| {
                w.u128(*id);
            })
            .list(&self.units, |w, u| {
                w.u32(u.unit_id).i128(u.opening_cash);
                u.operating.encode(w);
                u.investing.encode(w);
                u.financing.encode(w);
                u.exchange_effects.encode(w);
                w.i128(u.net_income)
                    .i128(u.non_cash_adjustments)
                    .i128(u.working_capital_changes)
                    .i128(u.non_operating_adjustments)
                    .i128(u.indirect_operating_cash)
                    .i128(u.direct_vs_indirect_residual)
                    .i128(u.net_cash_change)
                    .i128(u.closing_cash)
                    .i128(u.cash_tie_out_residual);
            });
        w.finish()
    }

    pub fn digest(&self) -> Result<Oid, EncodeError> {
        Ok(Oid(domain_digest(
            CASH_FLOW_STATEMENT_FORMAT,
            &[&self.canonical_bytes()?],
        )))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let magic = r.fixed::<{ CASH_FLOW_STATEMENT_FORMAT.len() }>("cash_flow.magic")?;
        if magic != CASH_FLOW_STATEMENT_FORMAT {
            return Err(r.invalid("cash flow statement header"));
        }
        let book_id = Id128(r.fixed::<16>("book_id")?);
        let branch_id = Id128(r.fixed::<16>("branch_id")?);
        let known_at = r.u64("known_at")?;
        let label = r.str(256, "label")?.to_string();
        let effective_from = DateDay(r.i32("effective_from")?);
        let effective_through = DateDay(r.i32("effective_through")?);
        let cash_account_ids = r.list(4096, "cash_account_ids", |r| r.u128("cash_account_id"))?;
        let units = r.list(4096, "units", |r| {
            let unit_id = r.u32("unit_id")?;
            let opening_cash = r.i128("opening_cash")?;
            let operating = CashFlowSection::decode(r)?;
            let investing = CashFlowSection::decode(r)?;
            let financing = CashFlowSection::decode(r)?;
            let exchange_effects = CashFlowSection::decode(r)?;
            let net_income = r.i128("net_income")?;
            let non_cash_adjustments = r.i128("non_cash_adjustments")?;
            let working_capital_changes = r.i128("working_capital_changes")?;
            let non_operating_adjustments = r.i128("non_operating_adjustments")?;
            let indirect_operating_cash = r.i128("indirect_operating_cash")?;
            let direct_vs_indirect_residual = r.i128("direct_vs_indirect_residual")?;
            let net_cash_change = r.i128("net_cash_change")?;
            let closing_cash = r.i128("closing_cash")?;
            let cash_tie_out_residual = r.i128("cash_tie_out_residual")?;
            Ok(CashFlowUnitReport {
                unit_id,
                opening_cash,
                operating,
                investing,
                financing,
                exchange_effects,
                net_income,
                non_cash_adjustments,
                working_capital_changes,
                non_operating_adjustments,
                indirect_operating_cash,
                direct_vs_indirect_residual,
                net_cash_change,
                closing_cash,
                cash_tie_out_residual,
            })
        })?;
        if label.trim().is_empty() {
            return Err(r.invalid("cash flow statement label is empty"));
        }
        if effective_from > effective_through {
            return Err(r.invalid("cash flow statement effective bounds are reversed"));
        }
        if cash_account_ids.is_empty() || cash_account_ids.windows(2).any(|w| w[0] >= w[1]) {
            return Err(
                r.invalid("cash flow cash_account_ids must be non-empty and strictly ascending")
            );
        }
        if units.is_empty() || units.windows(2).any(|w| w[0].unit_id >= w[1].unit_id) {
            return Err(r.invalid("cash flow units must be non-empty and strictly ascending"));
        }
        for u in &units {
            for sec in [
                &u.operating,
                &u.investing,
                &u.financing,
                &u.exchange_effects,
            ] {
                if sec.inflows < 0
                    || sec.outflows < 0
                    || sec.inflows.checked_sub(sec.outflows) != Some(sec.net)
                {
                    return Err(
                        r.invalid("cash flow section inflows/outflows/net invariant violated")
                    );
                }
            }
            let mut net_change_sum = Sum::ZERO;
            for part in [
                u.operating.net,
                u.investing.net,
                u.financing.net,
                u.exchange_effects.net,
            ] {
                net_change_sum
                    .add(part, false)
                    .ok_or_else(|| r.invalid("cash flow net_cash_change overflow"))?;
            }
            if net_change_sum.value() != Some(u.net_cash_change) {
                return Err(
                    r.invalid("cash flow net_cash_change does not equal sum of activity sections")
                );
            }
            let mut tie_out = Sum::ZERO;
            tie_out
                .add(u.opening_cash, false)
                .ok_or_else(|| r.invalid("cash flow tie-out overflow"))?;
            tie_out
                .add(u.net_cash_change, false)
                .ok_or_else(|| r.invalid("cash flow tie-out overflow"))?;
            tie_out
                .add(u.closing_cash, true)
                .ok_or_else(|| r.invalid("cash flow tie-out overflow"))?;
            if tie_out.value() != Some(0) || u.cash_tie_out_residual != 0 {
                return Err(
                    r.invalid("cash flow opening + net_change != closing or nonzero residual")
                );
            }
            let mut ind_op_sum = Sum::ZERO;
            for part in [
                u.net_income,
                u.non_cash_adjustments,
                u.working_capital_changes,
                u.non_operating_adjustments,
            ] {
                ind_op_sum
                    .add(part, false)
                    .ok_or_else(|| r.invalid("cash flow indirect bridge overflow"))?;
            }
            if ind_op_sum.value() != Some(u.indirect_operating_cash) {
                return Err(
                    r.invalid("cash flow indirect_operating_cash does not equal bridge sum")
                );
            }
            if u.indirect_operating_cash.checked_sub(u.operating.net) != Some(0)
                || u.direct_vs_indirect_residual != 0
            {
                return Err(r.invalid(
                    "cash flow direct vs indirect operating mismatch or nonzero residual",
                ));
            }
        }
        r.finish()?;
        Ok(Self {
            book_id,
            branch_id,
            known_at,
            label,
            effective_from,
            effective_through,
            cash_account_ids,
            units,
        })
    }
}

/// Evaluate both Direct and Indirect Cash Flow statements and enforce that:
/// 1. Intra-entry opposing cash legs in the same `(entry_digest, unit_id, classification)`
///    are netted before gross inflows and outflows are accumulated (`fa-gb47`).
/// 2. `InternalTransfer` legs net to `0` across at least two distinct cash accounts per entry.
/// 3. Indirect operating cash (`net_income + non_cash + working_capital + non_operating`)
///    reconciles with zero residual to Direct operating cash (`operating.net`).
/// 4. `opening_cash + net_cash_change == closing_cash` for every unit.
pub fn evaluate_cash_flow(source: &CashFlowInput) -> Result<CashFlowStatement, StatementError> {
    if source.label.trim().is_empty() || source.label.len() > 256 {
        return Err(input("cash-flow label is empty or exceeds 256 bytes"));
    }
    if source.effective_from > source.effective_through {
        return Err(input("cash-flow effective bounds are reversed"));
    }
    if source.cash_account_ids.is_empty()
        || source.cash_account_ids.len() > 4096
        || source.units.is_empty()
        || source.units.len() > 4096
    {
        return Err(input(
            "cash-flow statement requires 1..=4096 cash_account_ids and units",
        ));
    }
    if source.cash_movements.len() > MAX_MOVEMENTS
        || source.indirect_adjustments.len() > MAX_MOVEMENTS
    {
        return Err(input("cash-flow movements exceed bound"));
    }

    let accounts: BTreeMap<u128, &Account> = source.accounts.iter().map(|a| (a.id, a)).collect();
    if accounts.len() != source.accounts.len() {
        return Err(input("duplicate account in cash-flow input"));
    }
    let mut cash_set = BTreeSet::new();
    for &cid in &source.cash_account_ids {
        let acct = accounts
            .get(&cid)
            .ok_or_else(|| input(format!("unknown cash account {:032x}", cid)))?;
        if !acct.is_leaf || acct.account_type != 1 {
            return Err(input(format!(
                "cash account `{}` must be a leaf Asset (type 1) account",
                acct.code
            )));
        }
        if !cash_set.insert(cid) {
            return Err(input("duplicate cash account ID"));
        }
    }

    let mut units = source.units.clone();
    units.sort_unstable();
    if units.windows(2).any(|w| w[0] == w[1]) {
        return Err(input("duplicate unit in cash-flow input"));
    }
    let unit_set: BTreeSet<u32> = units.iter().copied().collect();
    if let Some(&undeclared) = source
        .net_income_by_unit
        .keys()
        .find(|u| !unit_set.contains(u))
    {
        return Err(input(format!(
            "cash-flow net_income_by_unit names undeclared unit {undeclared}"
        )));
    }

    let sum_cash_stock =
        |balances: &[AccountBalance], which: &str| -> Result<BTreeMap<u32, i128>, StatementError> {
            let mut seen = BTreeSet::new();
            let mut sums: BTreeMap<u32, Sum> = units.iter().map(|&u| (u, Sum::ZERO)).collect();
            for b in balances {
                if !cash_set.contains(&b.account_id) || !unit_set.contains(&b.unit_id) {
                    return Err(input(format!(
                        "{which} cash balance ({:032x}, {}) is outside declared cash/unit scope",
                        b.account_id, b.unit_id
                    )));
                }
                if b.debits < 0 || b.credits < 0 {
                    return Err(input(format!(
                        "{which} cash balance has negative debit/credit"
                    )));
                }
                if !seen.insert((b.account_id, b.unit_id)) {
                    return Err(input(format!(
                        "duplicate {which} cash balance for ({:032x}, {})",
                        b.account_id, b.unit_id
                    )));
                }
                let slot = sums.get_mut(&b.unit_id).unwrap();
                let failed = || overflow(which, &source.label, b.unit_id);
                slot.add(b.debits, false).ok_or_else(failed)?;
                slot.add(b.credits, true).ok_or_else(failed)?;
            }
            let mut out = BTreeMap::new();
            for (&u, s) in &sums {
                out.insert(
                    u,
                    s.value().ok_or_else(|| overflow(which, &source.label, u))?,
                );
            }
            Ok(out)
        };

    let opening_by_unit = sum_cash_stock(&source.opening_cash_balances, "opening_cash")?;
    let closing_by_unit = sum_cash_stock(&source.closing_cash_balances, "closing_cash")?;

    // Net intra-entry cash movements per (entry_digest, unit_id, classification).
    let mut seen_cash_legs = BTreeSet::new();
    let mut entry_activity_net: BTreeMap<(u32, CashFlowClassification, [u8; 32]), Sum> =
        BTreeMap::new();
    let mut transfers: BTreeMap<([u8; 32], u32), (Sum, BTreeSet<u128>)> = BTreeMap::new();

    for mov in &source.cash_movements {
        if !cash_set.contains(&mov.account_id) || !unit_set.contains(&mov.unit_id) {
            return Err(input("cash movement lies outside declared cash/unit scope"));
        }
        if mov.recorded_seq == 0
            || mov.recorded_seq > source.known_at
            || mov.effective_day < source.effective_from
            || mov.effective_day > source.effective_through
        {
            return Err(input(
                "cash movement lies outside selected bitemporal coordinate",
            ));
        }
        if mov.debits < 0 || mov.credits < 0 || (mov.debits > 0) == (mov.credits > 0) {
            return Err(input(
                "cash movement must have exactly one positive debit or credit side",
            ));
        }
        if !seen_cash_legs.insert((mov.entry_digest, mov.leg_index)) {
            return Err(input("duplicate cash leg in cash_movements"));
        }
        let failed = || overflow("cash_movement", &source.label, mov.unit_id);
        match mov.classification {
            CashFlowClassification::InternalTransfer => {
                let slot = transfers
                    .entry((mov.entry_digest, mov.unit_id))
                    .or_insert_with(|| (Sum::ZERO, BTreeSet::new()));
                slot.0.add(mov.debits, false).ok_or_else(failed)?;
                slot.0.add(mov.credits, true).ok_or_else(failed)?;
                slot.1.insert(mov.account_id);
            }
            other => {
                let slot = entry_activity_net
                    .entry((mov.unit_id, other, mov.entry_digest))
                    .or_insert(Sum::ZERO);
                slot.add(mov.debits, false).ok_or_else(failed)?;
                slot.add(mov.credits, true).ok_or_else(failed)?;
            }
        }
    }

    for ((_digest, unit_id), (sum, touched)) in transfers {
        let net = sum
            .value()
            .ok_or_else(|| overflow("internal_transfer", &source.label, unit_id))?;
        if net != 0 || touched.len() < 2 {
            return Err(input(
                "internal cash transfer must net to zero across at least two distinct cash accounts",
            ));
        }
    }

    // Accumulate indirect adjustments per (unit_id, category).
    let mut seen_adj_legs = BTreeSet::new();
    let mut indirect_sums: BTreeMap<(u32, IndirectAdjustmentCategory), Sum> = BTreeMap::new();
    for adj in &source.indirect_adjustments {
        if cash_set.contains(&adj.account_id) {
            return Err(input(
                "indirect cash-flow adjustment cannot reference a cash account leg",
            ));
        }
        let acct = accounts
            .get(&adj.account_id)
            .ok_or_else(|| input("indirect adjustment references unknown account"))?;
        if !acct.is_leaf || !unit_set.contains(&adj.unit_id) {
            return Err(input(
                "indirect adjustment must reference a leaf non-cash account and declared unit",
            ));
        }
        if adj.recorded_seq == 0
            || adj.recorded_seq > source.known_at
            || adj.effective_day < source.effective_from
            || adj.effective_day > source.effective_through
        {
            return Err(input(
                "indirect adjustment lies outside selected bitemporal coordinate",
            ));
        }
        if adj.debits < 0 || adj.credits < 0 || (adj.debits > 0) == (adj.credits > 0) {
            return Err(input(
                "indirect adjustment must have exactly one positive debit or credit side",
            ));
        }
        if !seen_adj_legs.insert((adj.entry_digest, adj.leg_index)) {
            return Err(input("duplicate leg in indirect_adjustments"));
        }
        let slot = indirect_sums
            .entry((adj.unit_id, adj.category))
            .or_insert(Sum::ZERO);
        let failed = || overflow("indirect_adjustment", &source.label, adj.unit_id);
        if adj.debit_minus_credit {
            slot.add(adj.debits, false).ok_or_else(failed)?;
            slot.add(adj.credits, true).ok_or_else(failed)?;
        } else {
            slot.add(adj.credits, false).ok_or_else(failed)?;
            slot.add(adj.debits, true).ok_or_else(failed)?;
        }
    }

    let build_section = |unit_id: u32,
                         classification: CashFlowClassification|
     -> Result<CashFlowSection, StatementError> {
        let mut inflows_wide = U256::ZERO;
        let mut outflows_wide = U256::ZERO;
        let failed = || overflow("cash_section", &source.label, unit_id);
        // The entry groups for this section are contiguous. Each group is
        // visited once across the report, in its original digest order.
        let start = (unit_id, classification, [0; 32]);
        let end = (unit_id, classification, [u8::MAX; 32]);
        for (_, sum) in entry_activity_net.range(start..=end) {
            let net = sum.value().ok_or_else(failed)?;
            if net > 0 {
                inflows_wide = inflows_wide
                    .checked_add(U256::from_u128(net.unsigned_abs()))
                    .ok_or_else(failed)?;
            } else if net < 0 {
                outflows_wide = outflows_wide
                    .checked_add(U256::from_u128(net.unsigned_abs()))
                    .ok_or_else(failed)?;
            }
        }
        let inflows =
            i128::try_from(inflows_wide.to_u128().ok_or_else(failed)?).map_err(|_| failed())?;
        let outflows =
            i128::try_from(outflows_wide.to_u128().ok_or_else(failed)?).map_err(|_| failed())?;
        let net = inflows.checked_sub(outflows).ok_or_else(failed)?;
        Ok(CashFlowSection {
            inflows,
            outflows,
            net,
        })
    };

    let mut unit_reports = Vec::with_capacity(units.len());
    for &unit_id in &units {
        let failed = || overflow("cash_flow_unit", &source.label, unit_id);
        let opening_cash = opening_by_unit[&unit_id];
        let closing_cash = closing_by_unit[&unit_id];
        let operating = build_section(unit_id, CashFlowClassification::Operating)?;
        let investing = build_section(unit_id, CashFlowClassification::Investing)?;
        let financing = build_section(unit_id, CashFlowClassification::Financing)?;
        let exchange_effects = build_section(unit_id, CashFlowClassification::ExchangeEffect)?;

        let mut net_change_sum = Sum::ZERO;
        for part in [
            operating.net,
            investing.net,
            financing.net,
            exchange_effects.net,
        ] {
            net_change_sum.add(part, false).ok_or_else(failed)?;
        }
        let net_cash_change = net_change_sum.value().ok_or_else(failed)?;

        let mut tie_out = Sum::ZERO;
        tie_out.add(opening_cash, false).ok_or_else(failed)?;
        tie_out.add(net_cash_change, false).ok_or_else(failed)?;
        tie_out.add(closing_cash, true).ok_or_else(failed)?;
        let cash_tie_out_residual = tie_out.value().ok_or_else(failed)?;
        if cash_tie_out_residual != 0 {
            return Err(StatementError::Identity {
                line: "cash_tie_out".into(),
                column: source.label.clone(),
                unit_id,
                residual: cash_tie_out_residual,
            });
        }

        let net_income = source
            .net_income_by_unit
            .get(&unit_id)
            .copied()
            .unwrap_or(0);
        let get_ind = |cat: IndirectAdjustmentCategory| -> Result<i128, StatementError> {
            match indirect_sums.get(&(unit_id, cat)) {
                Some(s) => s.value().ok_or_else(failed),
                None => Ok(0),
            }
        };
        let non_cash_adjustments = get_ind(IndirectAdjustmentCategory::NonCash)?;
        let working_capital_changes = get_ind(IndirectAdjustmentCategory::WorkingCapital)?;
        let non_operating_adjustments = get_ind(IndirectAdjustmentCategory::NonOperating)?;

        let mut ind_op_sum = Sum::ZERO;
        for part in [
            net_income,
            non_cash_adjustments,
            working_capital_changes,
            non_operating_adjustments,
        ] {
            ind_op_sum.add(part, false).ok_or_else(failed)?;
        }
        let indirect_operating_cash = ind_op_sum.value().ok_or_else(failed)?;
        let direct_vs_indirect_residual = indirect_operating_cash
            .checked_sub(operating.net)
            .ok_or_else(failed)?;
        if direct_vs_indirect_residual != 0 {
            return Err(StatementError::Identity {
                line: "indirect_vs_direct_operating_cash".into(),
                column: source.label.clone(),
                unit_id,
                residual: direct_vs_indirect_residual,
            });
        }

        unit_reports.push(CashFlowUnitReport {
            unit_id,
            opening_cash,
            operating,
            investing,
            financing,
            exchange_effects,
            net_income,
            non_cash_adjustments,
            working_capital_changes,
            non_operating_adjustments,
            indirect_operating_cash,
            direct_vs_indirect_residual,
            net_cash_change,
            closing_cash,
            cash_tie_out_residual,
        });
    }

    let mut sorted_cash_ids: Vec<u128> = cash_set.into_iter().collect();
    sorted_cash_ids.sort_unstable();

    Ok(CashFlowStatement {
        book_id: source.book_id,
        branch_id: source.branch_id,
        known_at: source.known_at,
        label: source.label.clone(),
        effective_from: source.effective_from,
        effective_through: source.effective_through,
        cash_account_ids: sorted_cash_ids,
        units: unit_reports,
    })
}

/// Classification of direct movements on Equity accounts (`AccountType == 3`)
/// in an `EquityRollForward` statement (plan §12.1, `fa-i9yn`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EquityActivityKind {
    /// Owner contributions / share issuances.
    Issuance,
    /// Dividends, distributions, draws, or share repurchases.
    Distribution,
    /// Closing transfer from nominal accounts (`EntryClass::CLOSING`).
    ClosingTransfer,
    /// Other direct equity movements (e.g., OCI, reclassifications).
    OtherEquity,
    /// A prior-period correction reported separately from current income and
    /// owner movements, even when it uses an account with an owner role.
    PriorPeriodAdjustment,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquityMovement {
    pub entry_digest: [u8; 32],
    pub leg_index: u32,
    pub recorded_seq: u64,
    pub effective_day: DateDay,
    pub class: EntryClass,
    pub kind: EquityActivityKind,
    pub account_id: u128,
    pub unit_id: u32,
    pub debits: i128,
    pub credits: i128,
    /// The case recorded on the authenticated entry, when present. Historical
    /// entries without the marker are not assigned an inferred case.
    pub case_ordinal: Option<u32>,
    /// The earlier period named by the authenticated adjustment extension.
    /// Older entries without that extension remain explicitly unspecified.
    pub relates_to: Option<PeriodRef>,
}

/// Reconciled Statement of Changes in Equity for one unit (`fa-i9yn`).
///
/// Credit-normal sign convention (`credits - debits`):
/// `opening_equity_as_adjusted = opening_total_equity + prior_period_adjustments`,
/// `opening_equity_as_adjusted + net_income + issuances + distributions + other_equity_movements == closing_total_equity`,
/// and `closing_transfers_net == 0` (closing transfers move unclosed earnings into retained earnings
/// without changing total equity).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquityRollForwardUnit {
    pub unit_id: u32,
    pub opening_contributed_equity: i128,
    pub opening_unclosed_earnings: i128,
    pub opening_total_equity: i128,
    pub prior_period_adjustments: i128,
    pub opening_equity_as_adjusted: i128,
    pub net_income: i128,
    pub issuances: i128,
    pub distributions: i128,
    pub other_equity_movements: i128,
    /// Net effect on total equity of `Closing` entries (must equal `0`).
    pub closing_transfers_net: i128,
    pub net_equity_change: i128,
    pub closing_contributed_equity: i128,
    pub closing_unclosed_earnings: i128,
    pub closing_total_equity: i128,
    /// Must equal `0` (`opening_total_equity + net_equity_change - closing_total_equity`).
    pub equity_tie_out_residual: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquityRollForwardInput {
    pub book_id: Id128,
    pub branch_id: Id128,
    pub known_at: u64,
    pub label: String,
    pub effective_from: DateDay,
    pub effective_through: DateDay,
    pub accounts: Vec<Account>,
    pub units: Vec<u32>,
    /// Opening balances (`< effective_from`) across Equity (`3`), Revenue (`4`), and Expense (`5`) accounts.
    pub opening_balances: Vec<AccountBalance>,
    /// Closing balances (`<= effective_through`) across Equity (`3`), Revenue (`4`), and Expense (`5`) accounts.
    pub closing_balances: Vec<AccountBalance>,
    /// Period `net_income` per unit (excluding `Closing` entries, matching Income Statement `net_income`).
    pub net_income_by_unit: BTreeMap<u32, i128>,
    /// Posted legs in `[effective_from, effective_through]` on Equity (`3`) accounts (plus nominal legs of `Closing` entries).
    pub equity_movements: Vec<EquityMovement>,
}

/// Certified-ready Statement of Changes in Equity (`EquityRollForward`, plan §12.1, `fa-i9yn`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquityRollForward {
    pub book_id: Id128,
    pub branch_id: Id128,
    pub known_at: u64,
    pub label: String,
    pub effective_from: DateDay,
    pub effective_through: DateDay,
    pub units: Vec<EquityRollForwardUnit>,
}

impl EquityRollForward {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        self.encode(true)
    }

    /// Encode the legacy report only after replay under its original
    /// classification law. A new adjustment line cannot silently disappear
    /// into the v1 bytes of a historically issued certificate.
    pub fn canonical_bytes_v1(&self) -> Result<Vec<u8>, StatementError> {
        if self.units.iter().any(|unit| {
            unit.prior_period_adjustments != 0
                || unit.opening_equity_as_adjusted != unit.opening_total_equity
        }) {
            return Err(input(
                "legacy equity encoding requires replay under the original classification law",
            ));
        }
        self.encode(false).map_err(StatementError::Encode)
    }

    fn encode(&self, separate_prior_period_adjustments: bool) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.fixed(if separate_prior_period_adjustments {
            EQUITY_ROLL_FORWARD_FORMAT
        } else {
            EQUITY_ROLL_FORWARD_FORMAT_V1
        })
        .fixed(&self.book_id.0)
        .fixed(&self.branch_id.0)
        .u64(self.known_at)
        .str(&self.label)
        .i32(self.effective_from.0)
        .i32(self.effective_through.0)
        .list(&self.units, |w, u| {
            w.u32(u.unit_id)
                .i128(u.opening_contributed_equity)
                .i128(u.opening_unclosed_earnings)
                .i128(u.opening_total_equity);
            if separate_prior_period_adjustments {
                w.i128(u.prior_period_adjustments)
                    .i128(u.opening_equity_as_adjusted);
            }
            w.i128(u.net_income)
                .i128(u.issuances)
                .i128(u.distributions)
                .i128(u.other_equity_movements)
                .i128(u.closing_transfers_net)
                .i128(u.net_equity_change)
                .i128(u.closing_contributed_equity)
                .i128(u.closing_unclosed_earnings)
                .i128(u.closing_total_equity)
                .i128(u.equity_tie_out_residual);
        });
        w.finish()
    }

    pub fn digest(&self) -> Result<Oid, EncodeError> {
        Ok(Oid(domain_digest(
            EQUITY_ROLL_FORWARD_FORMAT,
            &[&self.canonical_bytes()?],
        )))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let magic = r.fixed::<{ EQUITY_ROLL_FORWARD_FORMAT.len() }>("equity_rf.magic")?;
        let separate_prior_period_adjustments = magic == EQUITY_ROLL_FORWARD_FORMAT;
        if !separate_prior_period_adjustments && magic != EQUITY_ROLL_FORWARD_FORMAT_V1 {
            return Err(r.invalid("equity roll-forward header"));
        }
        let book_id = Id128(r.fixed::<16>("book_id")?);
        let branch_id = Id128(r.fixed::<16>("branch_id")?);
        let known_at = r.u64("known_at")?;
        let label = r.str(256, "label")?.to_string();
        let effective_from = DateDay(r.i32("effective_from")?);
        let effective_through = DateDay(r.i32("effective_through")?);
        let units = r.list(4096, "units", |r| {
            let unit_id = r.u32("unit_id")?;
            let opening_contributed_equity = r.i128("opening_contributed_equity")?;
            let opening_unclosed_earnings = r.i128("opening_unclosed_earnings")?;
            let opening_total_equity = r.i128("opening_total_equity")?;
            let (prior_period_adjustments, opening_equity_as_adjusted) =
                if separate_prior_period_adjustments {
                    (
                        r.i128("prior_period_adjustments")?,
                        r.i128("opening_equity_as_adjusted")?,
                    )
                } else {
                    (0, opening_total_equity)
                };
            Ok(EquityRollForwardUnit {
                unit_id,
                opening_contributed_equity,
                opening_unclosed_earnings,
                opening_total_equity,
                prior_period_adjustments,
                opening_equity_as_adjusted,
                net_income: r.i128("net_income")?,
                issuances: r.i128("issuances")?,
                distributions: r.i128("distributions")?,
                other_equity_movements: r.i128("other_equity_movements")?,
                closing_transfers_net: r.i128("closing_transfers_net")?,
                net_equity_change: r.i128("net_equity_change")?,
                closing_contributed_equity: r.i128("closing_contributed_equity")?,
                closing_unclosed_earnings: r.i128("closing_unclosed_earnings")?,
                closing_total_equity: r.i128("closing_total_equity")?,
                equity_tie_out_residual: r.i128("equity_tie_out_residual")?,
            })
        })?;
        if label.trim().is_empty() {
            return Err(r.invalid("equity roll-forward label is empty"));
        }
        if effective_from > effective_through {
            return Err(r.invalid("equity roll-forward effective bounds are reversed"));
        }
        if units.is_empty() || units.windows(2).any(|w| w[0].unit_id >= w[1].unit_id) {
            return Err(
                r.invalid("equity roll-forward units must be non-empty and strictly ascending")
            );
        }
        for u in &units {
            if u.opening_contributed_equity
                .checked_add(u.opening_unclosed_earnings)
                != Some(u.opening_total_equity)
            {
                return Err(r.invalid(
                    "equity roll-forward opening_contributed + opening_unclosed != opening_total",
                ));
            }
            if u.opening_total_equity
                .checked_add(u.prior_period_adjustments)
                != Some(u.opening_equity_as_adjusted)
            {
                return Err(r.invalid(
                    "equity roll-forward opening_total + prior_period_adjustments != opening_as_adjusted",
                ));
            }
            if u.closing_contributed_equity
                .checked_add(u.closing_unclosed_earnings)
                != Some(u.closing_total_equity)
            {
                return Err(r.invalid(
                    "equity roll-forward closing_contributed + closing_unclosed != closing_total",
                ));
            }
            if u.closing_transfers_net != 0 {
                return Err(r.invalid("equity roll-forward closing_transfers_net must be zero"));
            }
            let mut net_change_sum = Sum::ZERO;
            for part in [
                u.prior_period_adjustments,
                u.net_income,
                u.issuances,
                u.distributions,
                u.other_equity_movements,
            ] {
                net_change_sum
                    .add(part, false)
                    .ok_or_else(|| r.invalid("equity roll-forward net_equity_change overflow"))?;
            }
            if net_change_sum.value() != Some(u.net_equity_change) {
                return Err(r.invalid(
                    "equity roll-forward net_equity_change does not equal sum of equity movements",
                ));
            }
            let mut tie_out = Sum::ZERO;
            tie_out
                .add(u.opening_total_equity, false)
                .ok_or_else(|| r.invalid("equity roll-forward tie-out overflow"))?;
            tie_out
                .add(u.net_equity_change, false)
                .ok_or_else(|| r.invalid("equity roll-forward tie-out overflow"))?;
            tie_out
                .add(u.closing_total_equity, true)
                .ok_or_else(|| r.invalid("equity roll-forward tie-out overflow"))?;
            if tie_out.value() != Some(0) || u.equity_tie_out_residual != 0 {
                return Err(r.invalid(
                    "equity roll-forward opening + net_change != closing or nonzero residual",
                ));
            }
        }
        r.finish()?;
        Ok(Self {
            book_id,
            branch_id,
            known_at,
            label,
            effective_from,
            effective_through,
            units,
        })
    }
}

/// Evaluate an `EquityRollForward` statement and verify that opening equity plus
/// net income and direct equity movements equals closing equity per unit (`fa-i9yn`).
pub fn evaluate_equity_roll_forward(
    source: &EquityRollForwardInput,
) -> Result<EquityRollForward, StatementError> {
    evaluate_equity(source, true)
}

/// Replay of already issued v1 equity certificates. Their immutable output
/// used account-role classification for prior-period adjustments. New reports
/// use [`evaluate_equity_roll_forward`] and name those adjustments separately.
pub fn evaluate_equity_roll_forward_v1(
    source: &EquityRollForwardInput,
) -> Result<EquityRollForward, StatementError> {
    evaluate_equity(source, false)
}

fn evaluate_equity(
    source: &EquityRollForwardInput,
    separate_prior_period_adjustments: bool,
) -> Result<EquityRollForward, StatementError> {
    if source.label.trim().is_empty() || source.label.len() > 256 {
        return Err(input(
            "equity roll-forward label is empty or exceeds 256 bytes",
        ));
    }
    if source.effective_from > source.effective_through {
        return Err(input("equity roll-forward effective bounds are reversed"));
    }
    if source.units.is_empty() || source.units.len() > 4096 {
        return Err(input("equity roll-forward requires 1..=4096 units"));
    }
    if source.equity_movements.len() > MAX_MOVEMENTS {
        return Err(input("equity roll-forward movements exceed bound"));
    }
    let mut units = source.units.clone();
    units.sort_unstable();
    if units.windows(2).any(|w| w[0] == w[1]) {
        return Err(input("duplicate unit in equity roll-forward"));
    }
    let unit_set: BTreeSet<u32> = units.iter().copied().collect();
    if let Some(&undeclared) = source
        .net_income_by_unit
        .keys()
        .find(|u| !unit_set.contains(u))
    {
        return Err(input(format!(
            "equity roll-forward net_income_by_unit names undeclared unit {undeclared}"
        )));
    }

    let accounts: BTreeMap<u128, &Account> = source.accounts.iter().map(|a| (a.id, a)).collect();
    if accounts.len() != source.accounts.len() {
        return Err(input("duplicate account in equity roll-forward"));
    }
    for acct in accounts.values() {
        if !AccountType(acct.account_type).is_registered() {
            return Err(input(format!(
                "account `{}` has unknown type {}",
                acct.code, acct.account_type
            )));
        }
    }

    let fold_equity_stock = |balances: &[AccountBalance],
                             which: &str|
     -> Result<BTreeMap<u32, (i128, i128)>, StatementError> {
        let mut seen = BTreeSet::new();
        let mut contributed: BTreeMap<u32, Sum> = units.iter().map(|&u| (u, Sum::ZERO)).collect();
        let mut unclosed: BTreeMap<u32, Sum> = units.iter().map(|&u| (u, Sum::ZERO)).collect();
        for b in balances {
            let acct = accounts
                .get(&b.account_id)
                .ok_or_else(|| input(format!("{which} balance names unknown account")))?;
            if !acct.is_leaf || !unit_set.contains(&b.unit_id) {
                return Err(input(format!(
                    "{which} balance must reference a leaf account and declared unit"
                )));
            }
            if b.debits < 0 || b.credits < 0 {
                return Err(input(format!("{which} balance has negative debit/credit")));
            }
            if !seen.insert((b.account_id, b.unit_id)) {
                return Err(input(format!("duplicate {which} balance cell")));
            }
            let failed = || overflow(which, &source.label, b.unit_id);
            match acct.account_type {
                3 => {
                    // Equity (credit-normal: credits - debits)
                    let slot = contributed.get_mut(&b.unit_id).unwrap();
                    slot.add(b.credits, false).ok_or_else(failed)?;
                    slot.add(b.debits, true).ok_or_else(failed)?;
                }
                4 | 5 => {
                    // Unclosed Revenue (4) and Expense (5): credit - debit
                    let slot = unclosed.get_mut(&b.unit_id).unwrap();
                    slot.add(b.credits, false).ok_or_else(failed)?;
                    slot.add(b.debits, true).ok_or_else(failed)?;
                }
                _ => {}
            }
        }
        let mut out = BTreeMap::new();
        for &u in &units {
            let failed = || overflow(which, &source.label, u);
            out.insert(
                u,
                (
                    contributed[&u].value().ok_or_else(failed)?,
                    unclosed[&u].value().ok_or_else(failed)?,
                ),
            );
        }
        Ok(out)
    };

    let opening_stock = fold_equity_stock(&source.opening_balances, "opening_equity")?;
    let closing_stock = fold_equity_stock(&source.closing_balances, "closing_equity")?;

    let mut seen_legs = BTreeSet::new();
    let mut activity_sums: BTreeMap<(u32, EquityActivityKind), Sum> = BTreeMap::new();
    for mov in &source.equity_movements {
        let acct = accounts
            .get(&mov.account_id)
            .ok_or_else(|| input("equity movement references unknown account"))?;
        if !acct.is_leaf || !unit_set.contains(&mov.unit_id) {
            return Err(input(
                "equity movement must reference a leaf account and declared unit",
            ));
        }
        if !mov.class.is_registered() || mov.class.is_control() || mov.class == EntryClass::PENDING
        {
            return Err(input(
                "equity movement must carry a registered posted EntryClass",
            ));
        }
        if mov.recorded_seq == 0
            || mov.recorded_seq > source.known_at
            || mov.effective_day < source.effective_from
            || mov.effective_day > source.effective_through
        {
            return Err(input(
                "equity movement lies outside selected bitemporal coordinate",
            ));
        }
        if mov.debits < 0 || mov.credits < 0 || (mov.debits > 0) == (mov.credits > 0) {
            return Err(input(
                "equity movement must have exactly one positive debit or credit side",
            ));
        }
        if !seen_legs.insert((mov.entry_digest, mov.leg_index)) {
            return Err(input("duplicate leg in equity_movements"));
        }
        if separate_prior_period_adjustments
            && mov.class == EntryClass::PRIOR_PERIOD_ADJUSTMENT
            && mov.kind != EquityActivityKind::PriorPeriodAdjustment
        {
            return Err(input(
                "a PriorPeriodAdjustment must be reported on its own equity line",
            ));
        }
        if mov.class != EntryClass::PRIOR_PERIOD_ADJUSTMENT
            && !(mov.class == EntryClass::REVERSAL
                && mov.kind == EquityActivityKind::PriorPeriodAdjustment)
            && (mov.case_ordinal.is_some() || mov.relates_to.is_some())
        {
            return Err(input(
                "prior-period case and period citations belong only to PriorPeriodAdjustment movements",
            ));
        }
        match (mov.kind, acct.account_type) {
            (EquityActivityKind::ClosingTransfer, 3..=5) => {
                if mov.class != EntryClass::CLOSING {
                    return Err(input(
                        "ClosingTransfer equity movement must have EntryClass::CLOSING",
                    ));
                }
            }
            (
                EquityActivityKind::Issuance
                | EquityActivityKind::Distribution
                | EquityActivityKind::OtherEquity,
                3,
            ) => {
                if mov.class == EntryClass::CLOSING {
                    return Err(input(
                        "EntryClass::CLOSING equity movement must use EquityActivityKind::ClosingTransfer",
                    ));
                }
            }
            (EquityActivityKind::PriorPeriodAdjustment, 3)
                if separate_prior_period_adjustments
                    && matches!(
                        mov.class,
                        EntryClass::PRIOR_PERIOD_ADJUSTMENT | EntryClass::REVERSAL
                    ) => {}
            _ => {
                return Err(input(
                    "direct equity movement must target an Equity (type 3) account",
                ));
            }
        }
        let slot = activity_sums
            .entry((mov.unit_id, mov.kind))
            .or_insert(Sum::ZERO);
        let failed = || overflow("equity_movement", &source.label, mov.unit_id);
        // Credit-normal: credits increase equity, debits decrease equity.
        slot.add(mov.credits, false).ok_or_else(failed)?;
        slot.add(mov.debits, true).ok_or_else(failed)?;
    }

    let mut out_units = Vec::with_capacity(units.len());
    for &unit_id in &units {
        let failed = || overflow("equity_roll_forward", &source.label, unit_id);
        let (opening_contributed_equity, opening_unclosed_earnings) = opening_stock[&unit_id];
        let opening_total_equity = opening_contributed_equity
            .checked_add(opening_unclosed_earnings)
            .ok_or_else(failed)?;
        let (closing_contributed_equity, closing_unclosed_earnings) = closing_stock[&unit_id];
        let closing_total_equity = closing_contributed_equity
            .checked_add(closing_unclosed_earnings)
            .ok_or_else(failed)?;

        let get_kind = |k: EquityActivityKind| -> Result<i128, StatementError> {
            match activity_sums.get(&(unit_id, k)) {
                Some(s) => s.value().ok_or_else(failed),
                None => Ok(0),
            }
        };
        let issuances = get_kind(EquityActivityKind::Issuance)?;
        let distributions = get_kind(EquityActivityKind::Distribution)?;
        let other_equity_movements = get_kind(EquityActivityKind::OtherEquity)?;
        let prior_period_adjustments = get_kind(EquityActivityKind::PriorPeriodAdjustment)?;
        let opening_equity_as_adjusted = opening_total_equity
            .checked_add(prior_period_adjustments)
            .ok_or_else(failed)?;
        let closing_transfers_net = get_kind(EquityActivityKind::ClosingTransfer)?;
        if closing_transfers_net != 0 {
            return Err(StatementError::Identity {
                line: "equity_closing_transfers_net".into(),
                column: source.label.clone(),
                unit_id,
                residual: closing_transfers_net,
            });
        }

        let net_income = source
            .net_income_by_unit
            .get(&unit_id)
            .copied()
            .unwrap_or(0);
        let mut net_change_sum = Sum::ZERO;
        for part in [
            prior_period_adjustments,
            net_income,
            issuances,
            distributions,
            other_equity_movements,
        ] {
            net_change_sum.add(part, false).ok_or_else(failed)?;
        }
        let net_equity_change = net_change_sum.value().ok_or_else(failed)?;

        let mut tie_out = Sum::ZERO;
        tie_out
            .add(opening_total_equity, false)
            .ok_or_else(failed)?;
        tie_out.add(net_equity_change, false).ok_or_else(failed)?;
        tie_out.add(closing_total_equity, true).ok_or_else(failed)?;
        let equity_tie_out_residual = tie_out.value().ok_or_else(failed)?;
        if equity_tie_out_residual != 0 {
            return Err(StatementError::Identity {
                line: "equity_roll_forward_tie_out".into(),
                column: source.label.clone(),
                unit_id,
                residual: equity_tie_out_residual,
            });
        }

        out_units.push(EquityRollForwardUnit {
            unit_id,
            opening_contributed_equity,
            opening_unclosed_earnings,
            opening_total_equity,
            prior_period_adjustments,
            opening_equity_as_adjusted,
            net_income,
            issuances,
            distributions,
            other_equity_movements,
            closing_transfers_net,
            net_equity_change,
            closing_contributed_equity,
            closing_unclosed_earnings,
            closing_total_equity,
            equity_tie_out_residual,
        });
    }

    Ok(EquityRollForward {
        book_id: source.book_id,
        branch_id: source.branch_id,
        known_at: source.known_at,
        label: source.label.clone(),
        effective_from: source.effective_from,
        effective_through: source.effective_through,
        units: out_units,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_reference::{
        Account as RefAccount, Int, Intent as RefIntent, Leg as RefLeg, Oracle, Side, Verdict,
        reports,
    };
    use fa_time::{FiscalCalendar, PeriodTransition};

    fn test_accounts() -> Vec<Account> {
        vec![
            Account {
                id: 1,
                code: "1010".into(),
                name: "Operating Cash".into(),
                account_type: 1,
                is_leaf: true,
            },
            Account {
                id: 2,
                code: "1020".into(),
                name: "Payroll Cash".into(),
                account_type: 1,
                is_leaf: true,
            },
            Account {
                id: 3,
                code: "1100".into(),
                name: "Accounts Receivable".into(),
                account_type: 1,
                is_leaf: true,
            },
            Account {
                id: 4,
                code: "1500".into(),
                name: "Equipment".into(),
                account_type: 1,
                is_leaf: true,
            },
            Account {
                id: 5,
                code: "1590".into(),
                name: "Accumulated Depreciation".into(),
                account_type: 1,
                is_leaf: true,
            },
            Account {
                id: 6,
                code: "3000".into(),
                name: "Common Stock".into(),
                account_type: 3,
                is_leaf: true,
            },
            Account {
                id: 7,
                code: "3100".into(),
                name: "Retained Earnings".into(),
                account_type: 3,
                is_leaf: true,
            },
            Account {
                id: 8,
                code: "4000".into(),
                name: "Revenue".into(),
                account_type: 4,
                is_leaf: true,
            },
            Account {
                id: 9,
                code: "5000".into(),
                name: "Depreciation Expense".into(),
                account_type: 5,
                is_leaf: true,
            },
        ]
    }

    #[test]
    fn direct_and_indirect_cash_flow_match_oracle_and_net_mixed_cash_entries() {
        // Mixed cash entry (fa-gb47): Dr 1010 100, Cr 1010 80, Cr Revenue 20 -> net inflow 20, outflow 0
        // Plus credit sale: Dr AR 50, Cr Revenue 50 (working capital -50)
        // Plus depreciation: Dr Depr Expense 15, Cr Accum Depr 15 (non-cash +15)
        // Plus equipment purchase: Dr Equipment 40, Cr 1010 40 (investing outflow 40)
        // Plus internal transfer: Dr 1020 30, Cr 1010 30 (internal transfer = 0)
        // Net income = 20 + 50 - 15 = 55; Indirect operating = 55 + 15 - 50 = 20 == Direct operating (20)!
        let cal = FiscalCalendar::monthly("cal", 1, 0).unwrap();
        let p1 = cal.periods_for_year(1970).unwrap()[0].clone();
        let mut oracle = Oracle::new(cal);
        for acc in test_accounts() {
            oracle.add_account(RefAccount {
                code: acc.code,
                is_leaf: acc.is_leaf,
                unit: None,
            });
        }
        oracle.create_periods(1970);
        oracle.transition(&p1.code, PeriodTransition::Open).unwrap();

        let mut seq = 0u64;
        let mut push_entry = |oracle: &mut Oracle, day: i32, legs: Vec<(&str, Side, i128)>| {
            seq += 1;
            let verdict = oracle.post(&RefIntent {
                class: "Original".into(),
                date: DateDay(day),
                discriminator: None,
                legs: legs
                    .into_iter()
                    .map(|(account, side, mantissa)| RefLeg {
                        side,
                        account: account.into(),
                        unit: 1,
                        entity: None,
                        mantissa,
                    })
                    .collect(),
                key: format!("cf-key-{seq}").into_bytes(),
                ops: vec!["post".into()],
                approvals: 0,
                reverses: None,
                supersession_reason: 1,
                resolves: None,
                settles: Vec::new(),
            });
            assert!(matches!(verdict, Verdict::Posted { .. }), "got {verdict:?}");
        };
        // Entry 0 (opening, day 5): Dr 1010 500, Cr Common Stock 500
        push_entry(
            &mut oracle,
            5,
            vec![("1010", Side::Debit, 500), ("3000", Side::Credit, 500)],
        );
        // Entry 1 (day 12): Mixed cash receipt: Dr 1010 100, Cr 1010 80, Cr 4000 20
        push_entry(
            &mut oracle,
            12,
            vec![
                ("1010", Side::Debit, 100),
                ("1010", Side::Credit, 80),
                ("4000", Side::Credit, 20),
            ],
        );
        // Entry 2 (day 14): Credit sale: Dr 1100 50, Cr 4000 50
        push_entry(
            &mut oracle,
            14,
            vec![("1100", Side::Debit, 50), ("4000", Side::Credit, 50)],
        );
        // Entry 3 (day 15): Depreciation: Dr 5000 15, Cr 1590 15
        push_entry(
            &mut oracle,
            15,
            vec![("5000", Side::Debit, 15), ("1590", Side::Credit, 15)],
        );
        // Entry 4 (day 16): Equipment purchase: Dr 1500 40, Cr 1010 40
        push_entry(
            &mut oracle,
            16,
            vec![("1500", Side::Debit, 40), ("1010", Side::Credit, 40)],
        );
        // Entry 5 (day 18): Internal transfer: Dr 1020 30, Cr 1010 30
        push_entry(
            &mut oracle,
            18,
            vec![("1020", Side::Debit, 30), ("1010", Side::Credit, 30)],
        );

        let known = oracle.known_after(oracle.entries().len());
        let mut ref_cls = BTreeMap::new();
        ref_cls.insert((1, 0), reports::CashActivity::Operating);
        ref_cls.insert((1, 1), reports::CashActivity::Operating);
        ref_cls.insert((4, 1), reports::CashActivity::Investing);
        ref_cls.insert((5, 0), reports::CashActivity::InternalTransfer);
        ref_cls.insert((5, 1), reports::CashActivity::InternalTransfer);

        let ref_direct = reports::direct_cash_flow(
            &oracle,
            known,
            DateDay(10),
            DateDay(20),
            &["1010".into(), "1020".into()],
            &[1],
            &ref_cls,
        )
        .unwrap();
        let mut ref_ni = BTreeMap::new();
        ref_ni.insert(1, Int::from_i128(55));
        let ref_indirect = reports::indirect_cash_flow(
            &oracle,
            known,
            DateDay(10),
            DateDay(20),
            &["1010".into(), "1020".into()],
            &ref_ni,
            &ref_direct,
            &[
                reports::OracleIndirectAdjustment {
                    entry_index: 2,
                    leg_index: 0,
                    category: reports::IndirectCategory::WorkingCapital,
                    debit_minus_credit: false, // increase in AR reduces operating cash (-50)
                },
                reports::OracleIndirectAdjustment {
                    entry_index: 3,
                    leg_index: 1,
                    category: reports::IndirectCategory::NonCash,
                    debit_minus_credit: false, // credit to accum depr adds back +15
                },
            ],
        )
        .unwrap();

        let mut net_income_by_unit = BTreeMap::new();
        net_income_by_unit.insert(1, 55);
        let cf_input = CashFlowInput {
            book_id: Id128([0x22; 16]),
            branch_id: Id128::TRUNK,
            known_at: 6,
            label: "FY2026-P01".into(),
            effective_from: DateDay(10),
            effective_through: DateDay(20),
            accounts: test_accounts(),
            cash_account_ids: vec![1, 2],
            units: vec![1],
            opening_cash_balances: vec![AccountBalance {
                account_id: 1,
                unit_id: 1,
                debits: 500,
                credits: 0,
            }],
            closing_cash_balances: vec![
                AccountBalance {
                    account_id: 1,
                    unit_id: 1,
                    debits: 450,
                    credits: 0,
                },
                AccountBalance {
                    account_id: 2,
                    unit_id: 1,
                    debits: 30,
                    credits: 0,
                },
            ],
            net_income_by_unit,
            cash_movements: vec![
                CashLegMovement {
                    entry_digest: [1; 32],
                    leg_index: 0,
                    recorded_seq: 2,
                    effective_day: DateDay(12),
                    account_id: 1,
                    unit_id: 1,
                    classification: CashFlowClassification::Operating,
                    debits: 100,
                    credits: 0,
                },
                CashLegMovement {
                    entry_digest: [1; 32],
                    leg_index: 1,
                    recorded_seq: 2,
                    effective_day: DateDay(12),
                    account_id: 1,
                    unit_id: 1,
                    classification: CashFlowClassification::Operating,
                    debits: 0,
                    credits: 80,
                },
                CashLegMovement {
                    entry_digest: [4; 32],
                    leg_index: 1,
                    recorded_seq: 5,
                    effective_day: DateDay(16),
                    account_id: 1,
                    unit_id: 1,
                    classification: CashFlowClassification::Investing,
                    debits: 0,
                    credits: 40,
                },
                CashLegMovement {
                    entry_digest: [5; 32],
                    leg_index: 0,
                    recorded_seq: 6,
                    effective_day: DateDay(18),
                    account_id: 2,
                    unit_id: 1,
                    classification: CashFlowClassification::InternalTransfer,
                    debits: 30,
                    credits: 0,
                },
                CashLegMovement {
                    entry_digest: [5; 32],
                    leg_index: 1,
                    recorded_seq: 6,
                    effective_day: DateDay(18),
                    account_id: 1,
                    unit_id: 1,
                    classification: CashFlowClassification::InternalTransfer,
                    debits: 0,
                    credits: 30,
                },
            ],
            indirect_adjustments: vec![
                IndirectAdjustmentLeg {
                    entry_digest: [2; 32],
                    leg_index: 0,
                    recorded_seq: 3,
                    effective_day: DateDay(14),
                    account_id: 3,
                    unit_id: 1,
                    category: IndirectAdjustmentCategory::WorkingCapital,
                    debit_minus_credit: false,
                    debits: 50,
                    credits: 0,
                },
                IndirectAdjustmentLeg {
                    entry_digest: [3; 32],
                    leg_index: 1,
                    recorded_seq: 4,
                    effective_day: DateDay(15),
                    account_id: 5,
                    unit_id: 1,
                    category: IndirectAdjustmentCategory::NonCash,
                    debit_minus_credit: false,
                    debits: 0,
                    credits: 15,
                },
            ],
        };

        let cf = evaluate_cash_flow(&cf_input).unwrap();
        let u = &cf.units[0];
        let ref_d = &ref_direct[&1];
        let ref_i = &ref_indirect[&1];
        assert_eq!(
            u.operating.inflows,
            ref_d.operating.inflows.to_i128().unwrap()
        );
        assert_eq!(
            u.operating.outflows,
            ref_d.operating.outflows.to_i128().unwrap()
        );
        assert_eq!(u.operating.net, 20);
        assert_eq!(u.investing.net, -40);
        assert_eq!(
            u.indirect_operating_cash,
            ref_i.operating.to_i128().unwrap()
        );
        assert_eq!(u.direct_vs_indirect_residual, 0);
        assert_eq!(u.opening_cash, 500);
        assert_eq!(u.net_cash_change, -20);
        assert_eq!(u.closing_cash, 480);
        assert_eq!(u.cash_tie_out_residual, 0);

        let bytes = cf.canonical_bytes().unwrap();
        assert_eq!(CashFlowStatement::decode(&bytes).unwrap(), cf);

        // The same digest can have legs in another currency and activity.
        // Both ends of the digest range belong to the selected section.
        let mut mixed = cf_input;
        mixed.units.extend([2, 3]);
        mixed.net_income_by_unit.insert(2, 30);
        let mut leg = mixed.cash_movements[0].clone();
        leg.unit_id = 2;
        leg.entry_digest = [0; 32];
        leg.leg_index = 0;
        leg.debits = 30;
        leg.credits = 0;
        leg.classification = CashFlowClassification::Operating;
        mixed.cash_movements.push(leg.clone());
        leg.leg_index = 1;
        leg.entry_digest = [u8::MAX; 32];
        leg.classification = CashFlowClassification::Financing;
        leg.debits = 0;
        leg.credits = 12;
        mixed.cash_movements.push(leg.clone());
        leg.unit_id = 1;
        leg.leg_index = 2;
        leg.classification = CashFlowClassification::ExchangeEffect;
        mixed.cash_movements.push(leg);
        mixed.closing_cash_balances[0].debits = 438;
        mixed.closing_cash_balances.push(AccountBalance {
            account_id: 1,
            unit_id: 2,
            debits: 18,
            credits: 0,
        });
        let report = evaluate_cash_flow(&mixed).unwrap();
        assert_eq!(report.units[0].exchange_effects.outflows, 12);
        assert_eq!(report.units[0].operating, u.operating);
        assert_eq!(report.units[1].operating.inflows, 30);
        assert_eq!(report.units[1].financing.outflows, 12);
        assert_eq!(report.units[1].closing_cash, 18);
        assert_eq!(report.units[2].net_cash_change, 0);
    }

    #[test]
    fn equity_roll_forward_reconciles_opening_net_income_issuances_dividends_and_closing_transfers()
    {
        let mut net_income_by_unit = BTreeMap::new();
        net_income_by_unit.insert(1, 55); // Revenue 70 - Expense 15

        // Opening equity: Common Stock = 500, Unclosed earnings = 0 -> Total = 500
        // Activity:
        //   - Net income = +55
        //   - Share issuance = +200 (Cr 3000 200)
        //   - Dividend distribution = -30 (Dr 3100 30)
        //   - Closing entry: Dr 4000 70, Cr 5000 15, Cr 3100 55 (net effect on total equity = 0!)
        // Closing equity: Common Stock = 700, Retained Earnings = 25, Unclosed = 0 -> Total = 725
        let input = EquityRollForwardInput {
            book_id: Id128([0x33; 16]),
            branch_id: Id128::TRUNK,
            known_at: 10,
            label: "FY2026-P01".into(),
            effective_from: DateDay(10),
            effective_through: DateDay(20),
            accounts: test_accounts(),
            units: vec![1],
            opening_balances: vec![AccountBalance {
                account_id: 6,
                unit_id: 1,
                debits: 0,
                credits: 500,
            }],
            closing_balances: vec![
                AccountBalance {
                    account_id: 6,
                    unit_id: 1,
                    debits: 0,
                    credits: 700,
                },
                AccountBalance {
                    account_id: 7,
                    unit_id: 1,
                    debits: 30,
                    credits: 55,
                },
                AccountBalance {
                    account_id: 8,
                    unit_id: 1,
                    debits: 70,
                    credits: 70,
                },
                AccountBalance {
                    account_id: 9,
                    unit_id: 1,
                    debits: 15,
                    credits: 15,
                },
            ],
            net_income_by_unit,
            equity_movements: vec![
                EquityMovement {
                    entry_digest: [7; 32],
                    leg_index: 0,
                    recorded_seq: 7,
                    effective_day: DateDay(15),
                    class: EntryClass::ORIGINAL,
                    kind: EquityActivityKind::Issuance,
                    account_id: 6,
                    unit_id: 1,
                    debits: 0,
                    credits: 200,
                    case_ordinal: None,
                    relates_to: None,
                },
                EquityMovement {
                    entry_digest: [8; 32],
                    leg_index: 0,
                    recorded_seq: 8,
                    effective_day: DateDay(17),
                    class: EntryClass::ORIGINAL,
                    kind: EquityActivityKind::Distribution,
                    account_id: 7,
                    unit_id: 1,
                    debits: 30,
                    credits: 0,
                    case_ordinal: None,
                    relates_to: None,
                },
                EquityMovement {
                    entry_digest: [9; 32],
                    leg_index: 0,
                    recorded_seq: 9,
                    effective_day: DateDay(20),
                    class: EntryClass::CLOSING,
                    kind: EquityActivityKind::ClosingTransfer,
                    account_id: 8,
                    unit_id: 1,
                    debits: 70,
                    credits: 0,
                    case_ordinal: None,
                    relates_to: None,
                },
                EquityMovement {
                    entry_digest: [9; 32],
                    leg_index: 1,
                    recorded_seq: 9,
                    effective_day: DateDay(20),
                    class: EntryClass::CLOSING,
                    kind: EquityActivityKind::ClosingTransfer,
                    account_id: 9,
                    unit_id: 1,
                    debits: 0,
                    credits: 15,
                    case_ordinal: None,
                    relates_to: None,
                },
                EquityMovement {
                    entry_digest: [9; 32],
                    leg_index: 2,
                    recorded_seq: 9,
                    effective_day: DateDay(20),
                    class: EntryClass::CLOSING,
                    kind: EquityActivityKind::ClosingTransfer,
                    account_id: 7,
                    unit_id: 1,
                    debits: 0,
                    credits: 55,
                    case_ordinal: None,
                    relates_to: None,
                },
            ],
        };

        let eq = evaluate_equity_roll_forward(&input).unwrap();
        let u = &eq.units[0];
        assert_eq!(u.opening_total_equity, 500);
        assert_eq!(u.net_income, 55);
        assert_eq!(u.issuances, 200);
        assert_eq!(u.distributions, -30);
        assert_eq!(u.closing_transfers_net, 0);
        assert_eq!(u.net_equity_change, 225);
        assert_eq!(u.closing_total_equity, 725);
        assert_eq!(u.equity_tie_out_residual, 0);

        let bytes = eq.canonical_bytes().unwrap();
        assert_eq!(EquityRollForward::decode(&bytes).unwrap(), eq);
    }

    fn prior_period_equity_input() -> EquityRollForwardInput {
        EquityRollForwardInput {
            book_id: Id128([0x41; 16]),
            branch_id: Id128::TRUNK,
            known_at: 10,
            label: "FY2026".into(),
            effective_from: DateDay(10),
            effective_through: DateDay(20),
            accounts: test_accounts(),
            units: vec![1, 2],
            opening_balances: vec![AccountBalance {
                account_id: 7,
                unit_id: 1,
                debits: 0,
                credits: 1_000,
            }],
            closing_balances: vec![
                AccountBalance {
                    account_id: 7,
                    unit_id: 1,
                    debits: 0,
                    credits: 940,
                },
                AccountBalance {
                    account_id: 8,
                    unit_id: 1,
                    debits: 0,
                    credits: 200,
                },
            ],
            net_income_by_unit: BTreeMap::from([(1, 200)]),
            equity_movements: vec![EquityMovement {
                entry_digest: [0x42; 32],
                leg_index: 0,
                recorded_seq: 8,
                effective_day: DateDay(10),
                class: EntryClass::PRIOR_PERIOD_ADJUSTMENT,
                kind: EquityActivityKind::PriorPeriodAdjustment,
                account_id: 7,
                unit_id: 1,
                debits: 60,
                credits: 0,
                case_ordinal: Some(42),
                relates_to: Some(PeriodRef {
                    calendar: "gregorian".into(),
                    code: "FY2025".into(),
                }),
            }],
        }
    }

    #[test]
    fn equity_roll_forward_separates_prior_period_adjustments_and_adjusted_opening() {
        let source = prior_period_equity_input();
        let report = evaluate_equity_roll_forward(&source).unwrap();
        let unit = &report.units[0];
        assert_eq!(unit.opening_total_equity, 1_000);
        assert_eq!(unit.prior_period_adjustments, -60);
        assert_eq!(unit.opening_equity_as_adjusted, 940);
        assert_eq!(unit.net_income, 200);
        assert_eq!(unit.issuances, 0);
        assert_eq!(unit.distributions, 0);
        assert_eq!(unit.other_equity_movements, 0);
        assert_eq!(unit.net_equity_change, 140);
        assert_eq!(unit.closing_total_equity, 1_140);
        assert_eq!(unit.equity_tie_out_residual, 0);
        assert_eq!(report.units[1].prior_period_adjustments, 0);
        assert_eq!(report.units[1].opening_equity_as_adjusted, 0);
        let bytes = report.canonical_bytes().unwrap();
        assert!(bytes.starts_with(EQUITY_ROLL_FORWARD_FORMAT));
        assert_eq!(EquityRollForward::decode(&bytes).unwrap(), report);
        assert!(report.canonical_bytes_v1().is_err());
    }

    #[test]
    fn prior_period_adjustment_cannot_hide_in_owner_movements_or_current_income() {
        for kind in [
            EquityActivityKind::Issuance,
            EquityActivityKind::Distribution,
            EquityActivityKind::OtherEquity,
        ] {
            let mut source = prior_period_equity_input();
            source.equity_movements[0].kind = kind;
            assert!(evaluate_equity_roll_forward(&source).is_err(), "{kind:?}");
        }
        let mut source = prior_period_equity_input();
        source.equity_movements[0].class = EntryClass::ORIGINAL;
        assert!(evaluate_equity_roll_forward(&source).is_err());
        let mut source = prior_period_equity_input();
        source.equity_movements[0].account_id = 8;
        assert!(evaluate_equity_roll_forward(&source).is_err());
        let mut source = prior_period_equity_input();
        source.equity_movements[0].debits = 0;
        source.equity_movements[0].credits = 1;
        source.opening_balances[0].credits = i128::MAX;
        assert!(evaluate_equity_roll_forward(&source).is_err());

        // EntryClass::CLOSING on an equity account cannot be misclassified as Issuance/Distribution/OtherEquity.
        for kind in [
            EquityActivityKind::Issuance,
            EquityActivityKind::Distribution,
            EquityActivityKind::OtherEquity,
        ] {
            let mut source = prior_period_equity_input();
            source.equity_movements[0].class = EntryClass::CLOSING;
            source.equity_movements[0].kind = kind;
            source.equity_movements[0].case_ordinal = None;
            source.equity_movements[0].relates_to = None;
            assert!(
                evaluate_equity_roll_forward(&source).is_err(),
                "Closing class must not be accepted as {kind:?}"
            );
        }
    }

    #[test]
    fn legacy_equity_certificate_keeps_its_original_classification_and_bytes() {
        let mut source = prior_period_equity_input();
        source.equity_movements[0].kind = EquityActivityKind::OtherEquity;
        source.equity_movements[0].case_ordinal = None;
        source.equity_movements[0].relates_to = None;
        let legacy = evaluate_equity_roll_forward_v1(&source).unwrap();
        assert_eq!(legacy.units[0].prior_period_adjustments, 0);
        assert_eq!(legacy.units[0].opening_equity_as_adjusted, 1_000);
        assert_eq!(legacy.units[0].other_equity_movements, -60);
        assert_eq!(legacy.units[0].closing_total_equity, 1_140);
        let bytes = legacy.canonical_bytes_v1().unwrap();
        assert!(bytes.starts_with(EQUITY_ROLL_FORWARD_FORMAT_V1));
        let decoded = EquityRollForward::decode(&bytes).unwrap();
        assert_eq!(decoded, legacy);
        assert_eq!(decoded.canonical_bytes_v1().unwrap(), bytes);
        assert_ne!(legacy.canonical_bytes().unwrap(), bytes);
        assert!(evaluate_equity_roll_forward(&source).is_err());
    }

    #[test]
    fn cash_flow_and_equity_decoders_refuse_corrupted_identities_and_non_canonical_order() {
        let base_cf = CashFlowStatement {
            book_id: Id128([0x51; 16]),
            branch_id: Id128::TRUNK,
            known_at: 4,
            label: "FY2026-Q1".into(),
            effective_from: DateDay(10),
            effective_through: DateDay(20),
            cash_account_ids: vec![1, 2],
            units: vec![CashFlowUnitReport {
                unit_id: 1,
                opening_cash: 100,
                operating: CashFlowSection {
                    inflows: 50,
                    outflows: 20,
                    net: 30,
                },
                investing: CashFlowSection::ZERO,
                financing: CashFlowSection::ZERO,
                exchange_effects: CashFlowSection::ZERO,
                net_income: 25,
                non_cash_adjustments: 5,
                working_capital_changes: 0,
                non_operating_adjustments: 0,
                indirect_operating_cash: 30,
                direct_vs_indirect_residual: 0,
                net_cash_change: 30,
                closing_cash: 130,
                cash_tie_out_residual: 0,
            }],
        };
        assert_eq!(
            CashFlowStatement::decode(&base_cf.canonical_bytes().unwrap()).unwrap(),
            base_cf
        );

        let mut bad_cfs = Vec::new();
        let mut cf = base_cf.clone();
        cf.label = "   ".into();
        bad_cfs.push(("blank label", cf));
        let mut cf = base_cf.clone();
        cf.effective_from = DateDay(21);
        bad_cfs.push(("reversed dates", cf));
        let mut cf = base_cf.clone();
        cf.cash_account_ids = vec![2, 1];
        bad_cfs.push(("unsorted cash_account_ids", cf));
        let mut cf = base_cf.clone();
        cf.cash_account_ids = vec![1, 1];
        bad_cfs.push(("duplicate cash_account_ids", cf));
        let mut cf = base_cf.clone();
        cf.units[0].operating.inflows = -50;
        cf.units[0].operating.outflows = -80;
        bad_cfs.push(("negative inflows", cf));
        let mut cf = base_cf.clone();
        cf.units[0].closing_cash = 131;
        bad_cfs.push(("broken tie-out", cf));
        let mut cf = base_cf.clone();
        cf.units[0].indirect_operating_cash = 31;
        bad_cfs.push(("broken indirect bridge", cf));
        let mut cf = base_cf;
        cf.units[0].cash_tie_out_residual = 1;
        bad_cfs.push(("nonzero residual", cf));
        for (name, mutated) in bad_cfs {
            let bytes = mutated.canonical_bytes().unwrap();
            assert!(
                CashFlowStatement::decode(&bytes).is_err(),
                "CashFlowStatement::decode must refuse {name}"
            );
        }

        let base_eq = evaluate_equity_roll_forward(&prior_period_equity_input()).unwrap();
        assert_eq!(
            EquityRollForward::decode(&base_eq.canonical_bytes().unwrap()).unwrap(),
            base_eq
        );
        let mut bad_eqs = Vec::new();
        let mut eq = base_eq.clone();
        eq.label.clear();
        bad_eqs.push(("empty label", eq));
        let mut eq = base_eq.clone();
        eq.units.reverse();
        bad_eqs.push(("unsorted units", eq));
        let mut eq = base_eq.clone();
        eq.units[0].opening_total_equity = 999;
        bad_eqs.push(("broken opening_total", eq));
        let mut eq = base_eq.clone();
        eq.units[0].opening_equity_as_adjusted = 999;
        bad_eqs.push(("broken opening_as_adjusted", eq));
        let mut eq = base_eq.clone();
        eq.units[0].closing_transfers_net = 1;
        bad_eqs.push(("nonzero closing_transfers_net", eq));
        let mut eq = base_eq.clone();
        eq.units[0].net_equity_change = 141;
        bad_eqs.push(("broken net_equity_change", eq));
        let mut eq = base_eq;
        eq.units[0].closing_total_equity = 1_141;
        eq.units[0].closing_contributed_equity = 941;
        bad_eqs.push(("broken tie-out", eq));
        for (name, mutated) in bad_eqs {
            let bytes = mutated.canonical_bytes().unwrap();
            assert!(
                EquityRollForward::decode(&bytes).is_err(),
                "EquityRollForward::decode must refuse {name}"
            );
        }

        // Undeclared unit keys in net_income_by_unit must fail closed rather than be ignored.
        let mut cf_extra_ni = CashFlowInput {
            book_id: Id128([0x41; 16]),
            branch_id: Id128::TRUNK,
            known_at: 20,
            label: "Extra NI".into(),
            effective_from: DateDay(10),
            effective_through: DateDay(20),
            accounts: test_accounts(),
            cash_account_ids: vec![1],
            units: vec![1],
            opening_cash_balances: vec![],
            closing_cash_balances: vec![],
            net_income_by_unit: BTreeMap::from([(1, 0), (99, 500)]),
            cash_movements: vec![],
            indirect_adjustments: vec![],
        };
        assert!(matches!(
            evaluate_cash_flow(&cf_extra_ni),
            Err(StatementError::Input(_))
        ));
        cf_extra_ni.net_income_by_unit.remove(&99);
        assert!(evaluate_cash_flow(&cf_extra_ni).is_ok());

        let mut eq_extra_ni = prior_period_equity_input();
        eq_extra_ni.net_income_by_unit.insert(99, 500);
        assert!(matches!(
            evaluate_equity_roll_forward(&eq_extra_ni),
            Err(StatementError::Input(_))
        ));
    }
}
