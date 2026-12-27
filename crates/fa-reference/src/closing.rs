//! Independent reference oracle for intrinsic `YearEndClose` versions 1..=5
//! (`plan §7.5`, beads `fa-r8zg.31`, `fa-r8zg.32`).
//!
//! Boundary: `std` and `crate::Int` only — zero `fa-model`, `fa-journal`,
//! `fa-money`, or substrate imports.
//!
//! - **v1 (native)**: unvalued base-currency nominal accounts, collapses
//!   analytic dimensions, refuses foreign currency, funds, and party.
//! - **v2 (carrying)**: native + retained functional carrying amounts grouped
//!   by exact reduced `(base, native)` ratio, collapses analytic dimensions,
//!   refuses funds and party.
//! - **v3 (fund-preserving)**: carrying amounts partitioned by original `fund`
//!   in addition to `(account, unit, entity)`, collapses analytic dimensions,
//!   refuses party.
//! - **v4 (party-closing)**: retains v3's carrying and fund preservation rules
//!   and additionally lets `party` (dimension 12) close with its nominal
//!   account (closing legs carry no party, matching analytic dimensions).
//! - **v5 (money only)**: v4's rules for money. Hours, shares and other
//!   quantities have no carrying amount: they are counted and not closed.
//!   Foreign money without its value closes at zero when the same year takes it
//!   back exactly, and refuses the close otherwise.

use std::collections::BTreeMap;

use crate::Int;

/// Intrinsic `YearEndClose` computation version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OracleClosingVersion {
    V1Native = 1,
    V2Carrying = 2,
    V3FundPreserving = 3,
    V4PartyClosing = 4,
    V5MoneyOnly = 5,
}

impl OracleClosingVersion {
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub fn from_u16(version: u16) -> Result<Self, String> {
        match version {
            1 => Ok(Self::V1Native),
            2 => Ok(Self::V2Carrying),
            3 => Ok(Self::V3FundPreserving),
            4 => Ok(Self::V4PartyClosing),
            5 => Ok(Self::V5MoneyOnly),
            other => Err(format!(
                "unsupported YearEndClose computation version {other}"
            )),
        }
    }
}

/// Account metadata relevant to year-end closing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleClosingAccount {
    pub code: String,
    pub is_flow: bool,
    pub is_equity: bool,
    pub is_leaf: bool,
    /// A posting leaf once, a summary now. It keeps the entries it has.
    pub promoted: bool,
    pub active_at_year_end: bool,
}

/// One committed leg inside the fiscal year (including prior Closing entries).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleClosingLeg {
    pub account: String,
    pub unit: String,
    pub is_currency: bool,
    pub is_debit: bool,
    pub native: Int,
    pub base: Option<Int>,
    pub entity: Option<String>,
    pub fund: Option<String>,
    pub party: Option<String>,
    /// Analytic dimensions (cost_center, department, project, product, region,
    /// grant, segment, site, cell, route, contract, vintage) that close with
    /// their account.
    pub analytic_dimensions: Vec<(String, String)>,
    /// Any other dimension id/value outside legal entity, fund, party, and
    /// analytic dimensions — refused in every closing version.
    pub other_dimensions: Vec<(u32, String)>,
}

/// One entry of the year that holds foreign money without its value, with all
/// its legs in their order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleClosingUnvalued {
    pub entry: u64,
    /// The entry it reverses, dated in this year or not.
    pub reverses: Option<u64>,
    pub legs: Vec<OracleClosingLeg>,
}

/// Complete independent input to the year-end close oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleClosingInput {
    /// Explicit computation version, or `None` to auto-select: v1 for the
    /// book's own currency alone, v5 if an income or expense leg has no amount
    /// in it, else v4 -> v3 -> v2 precedence.
    pub version: Option<OracleClosingVersion>,
    pub base_unit: String,
    pub entities: Vec<String>,
    /// Nominal account code -> Equity destination account code.
    pub routes: BTreeMap<String, String>,
    /// Whether any route account enforces a foreign single-currency policy.
    pub has_foreign_route: bool,
    pub accounts: BTreeMap<String, OracleClosingAccount>,
    pub legs: Vec<OracleClosingLeg>,
    /// The entries whose legs are not in `legs`, because whether they count
    /// depends on the other entries of the year.
    pub unvalued: Vec<OracleClosingUnvalued>,
}

/// One generated closing leg (ordered deterministically by `(account, unit, entity, fund, bucket)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleClosingOutputLeg {
    pub account: String,
    pub unit: String,
    pub is_debit: bool,
    pub native: Int,
    pub base: Option<Int>,
    pub entity: Option<String>,
    pub fund: Option<String>,
}

/// Complete independent closing result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleClosingResult {
    pub version: OracleClosingVersion,
    pub legs: Vec<OracleClosingOutputLeg>,
    pub functional_debits: Int,
    pub functional_credits: Int,
    /// Legs in each quantity unit that the close names and does not close.
    pub excluded_quantity_units: BTreeMap<String, u64>,
}

#[derive(Clone, Debug)]
struct OracleBalance {
    native: Int,
    base: Int,
}

impl Default for OracleBalance {
    fn default() -> Self {
        Self {
            native: Int::zero(),
            base: Int::zero(),
        }
    }
}

impl OracleBalance {
    fn add(&mut self, is_debit: bool, native: &Int, base: &Int) {
        if is_debit {
            self.native = self.native.add(native);
            self.base = self.base.add(base);
        } else {
            self.native = self.native.add(&native.negated());
            self.base = self.base.add(&base.negated());
        }
    }

    fn is_zero(&self) -> bool {
        self.native == Int::zero() && self.base == Int::zero()
    }
}

#[derive(Default)]
struct OracleCell {
    total: OracleBalance,
    buckets: BTreeMap<(u128, u128), OracleBalance>,
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

fn reduced_quotient(native: &Int, base: &Int) -> Result<(u128, u128), String> {
    let n = native
        .to_u128()
        .filter(|&v| v > 0)
        .ok_or_else(|| "source native amount must be strictly positive u128".to_string())?;
    let b = base
        .to_u128()
        .ok_or_else(|| "source functional carrying amount must be nonnegative u128".to_string())?;
    let g = gcd_u128(n, b);
    Ok((b / g, n / g))
}

/// Whether the entry comes to zero inside the year at any rate. Where entries
/// take each other back in a row, the second undoes the first and the fourth
/// the third: an even place always cancels, an odd place only if the next one
/// is there as well.
fn comes_to_zero(year: &[OracleClosingUnvalued], entry: &OracleClosingUnvalued) -> bool {
    let undoes = |later: &OracleClosingUnvalued, earlier: &OracleClosingUnvalued| {
        later.reverses == Some(earlier.entry)
            && later.legs.len() == earlier.legs.len()
            && later.legs.iter().zip(&earlier.legs).all(|(back, leg)| {
                let mut other_side = leg.clone();
                other_side.is_debit = !leg.is_debit;
                *back == other_side
            })
    };
    let mut before = 0;
    let mut place = entry;
    while before < year.len()
        && let Some(earlier) = year.iter().find(|earlier| undoes(place, earlier))
    {
        before += 1;
        place = earlier;
    }
    before % 2 == 1 || year.iter().any(|later| undoes(later, entry))
}

/// Independently compute the intrinsic `YearEndClose` legs and carrying totals.
pub fn compute_year_end_close(input: &OracleClosingInput) -> Result<OracleClosingResult, String> {
    let sources: Vec<(&OracleClosingLeg, bool)> = input
        .legs
        .iter()
        .map(|leg| (leg, false))
        .chain(input.unvalued.iter().flat_map(|entry| {
            let zero = comes_to_zero(&input.unvalued, entry);
            entry.legs.iter().map(move |leg| (leg, zero))
        }))
        .collect();
    let nominal = |holds: &dyn Fn(&OracleClosingLeg, bool) -> bool| {
        sources.iter().any(|(leg, zero)| {
            input
                .accounts
                .get(&leg.account)
                .is_some_and(|account| account.is_flow)
                && holds(leg, *zero)
        })
    };
    // A leg that has no amount in the book's currency, and needs none.
    let no_amount = |leg: &OracleClosingLeg, zero: bool| {
        leg.base.is_none() && leg.unit != input.base_unit && (!leg.is_currency || zero)
    };
    let version = input.version.unwrap_or_else(|| {
        if nominal(&no_amount) {
            OracleClosingVersion::V5MoneyOnly
        } else if nominal(&|leg, _| leg.party.is_some()) {
            OracleClosingVersion::V4PartyClosing
        } else if nominal(&|leg, _| leg.fund.is_some()) {
            OracleClosingVersion::V3FundPreserving
        } else if input.has_foreign_route
            || nominal(&|leg, _| leg.unit != input.base_unit || leg.base.is_some())
        {
            OracleClosingVersion::V2Carrying
        } else {
            OracleClosingVersion::V1Native
        }
    });

    let valued = !matches!(version, OracleClosingVersion::V1Native);
    let money_only = matches!(version, OracleClosingVersion::V5MoneyOnly);
    let preserves_fund = matches!(
        version,
        OracleClosingVersion::V3FundPreserving
            | OracleClosingVersion::V4PartyClosing
            | OracleClosingVersion::V5MoneyOnly
    );
    let closes_party = matches!(
        version,
        OracleClosingVersion::V4PartyClosing | OracleClosingVersion::V5MoneyOnly
    );

    type CellKey = (String, String, Option<String>, Option<String>);
    let mut cells: BTreeMap<CellKey, OracleCell> = BTreeMap::new();
    let mut excluded_quantity_units: BTreeMap<String, u64> = BTreeMap::new();

    for (leg, zero) in sources {
        let account = input
            .accounts
            .get(&leg.account)
            .ok_or_else(|| format!("unknown account `{}`", leg.account))?;
        if !account.is_flow {
            continue;
        }
        if !leg.other_dimensions.is_empty() {
            let (dim_id, val) = &leg.other_dimensions[0];
            return Err(format!(
                "account `{}` uses unsupported dimension id {dim_id} (`{val}`)",
                leg.account
            ));
        }
        if !preserves_fund && leg.fund.is_some() {
            return Err(format!(
                "account `{}` uses fund dimension without closing treatment in v{}",
                leg.account,
                version.as_u16()
            ));
        }
        if !closes_party && leg.party.is_some() {
            return Err(format!(
                "account `{}` uses party dimension without closing treatment in v{}",
                leg.account,
                version.as_u16()
            ));
        }
        let entity = match &leg.entity {
            Some(entity) if input.entities.iter().any(|e| e == entity) => Some(entity.clone()),
            Some(other) => {
                return Err(format!("undeclared legal entity `{other}`"));
            }
            None if input.entities.len() > 1 => {
                return Err("multi-entity nominal contribution omits legal entity".to_string());
            }
            None => input.entities.first().cloned(),
        };
        if money_only && no_amount(leg, zero) {
            if !leg.is_currency {
                *excluded_quantity_units.entry(leg.unit.clone()).or_default() += 1;
            }
            continue;
        }
        if !leg.is_currency {
            return Err(format!(
                "account `{}` uses non-currency unit `{}`",
                leg.account, leg.unit
            ));
        }
        if !valued && (leg.unit != input.base_unit || leg.base.is_some()) {
            return Err("v1 closes only unvalued native base-currency sources".to_string());
        }
        let base = match &leg.base {
            Some(base) if base.to_u128().is_some() => base.clone(),
            None if leg.unit == input.base_unit => leg.native.clone(),
            None => {
                return Err(format!(
                    "foreign nominal leg on `{}` lacks retained functional valuation",
                    leg.account
                ));
            }
            Some(_) => {
                return Err(format!(
                    "nominal leg on `{}` has negative functional carrying amount",
                    leg.account
                ));
            }
        };
        let fund = if preserves_fund {
            leg.fund.clone()
        } else {
            None
        };
        let quotient = reduced_quotient(&leg.native, &base)?;
        let cell = cells
            .entry((leg.account.clone(), leg.unit.clone(), entity, fund))
            .or_default();
        cell.total.add(leg.is_debit, &leg.native, &base);
        cell.buckets
            .entry(quotient)
            .or_default()
            .add(leg.is_debit, &leg.native, &base);
    }

    let mut output_legs = Vec::new();
    let mut functional_debits = Int::zero();
    let mut functional_credits = Int::zero();

    for ((account_code, unit, entity, fund), cell) in cells {
        let row = &input.accounts[&account_code];
        let inactive = !row.is_leaf || !row.active_at_year_end;
        // The entries were posted while the account was an open leaf. It gives
        // up their balance even if it became a summary or ended since.
        let closable = row.is_leaf || row.promoted;
        if !closable && !cell.total.is_zero() {
            return Err(format!(
                "nominal account `{account_code}` was never a posting leaf but has a nonzero balance"
            ));
        }
        let Some(destination) = input.routes.get(&account_code) else {
            if inactive && cell.total.is_zero() {
                continue;
            }
            return Err(format!(
                "nominal account `{account_code}` has activity but no closing route"
            ));
        };
        // An account that holds nothing gives its destination no leg, so an
        // ended destination does not matter to it.
        if cell.total.is_zero() {
            continue;
        }
        let dest_row = input
            .accounts
            .get(destination)
            .ok_or_else(|| format!("closing destination `{destination}` is absent"))?;
        if !dest_row.is_equity || !dest_row.is_leaf || !dest_row.active_at_year_end {
            return Err(format!(
                "closing destination `{destination}` is not an effective Equity posting leaf"
            ));
        }
        let balances: Vec<OracleBalance> = if valued {
            cell.buckets.into_values().collect()
        } else {
            vec![cell.total]
        };
        for bal in balances {
            if bal.is_zero() {
                continue;
            }
            let native_i128 = bal
                .native
                .to_i128()
                .ok_or_else(|| "closing native balance exceeds i128".to_string())?;
            let base_i128 = bal
                .base
                .to_i128()
                .ok_or_else(|| "closing functional balance exceeds i128".to_string())?;
            if native_i128 == 0 || (base_i128 != 0 && native_i128.signum() != base_i128.signum()) {
                return Err("carrying cohort has incompatible native/functional signs".to_string());
            }
            let native_mag = bal.native.abs();
            let base_mag = bal.base.abs();
            let (nominal_debit, equity_debit) = if native_i128 > 0 {
                (false, true)
            } else {
                (true, false)
            };
            for (target, is_debit) in [(&account_code, nominal_debit), (destination, equity_debit)]
            {
                if valued {
                    if is_debit {
                        functional_debits = functional_debits.add(&base_mag);
                    } else {
                        functional_credits = functional_credits.add(&base_mag);
                    }
                }
                output_legs.push(OracleClosingOutputLeg {
                    account: target.clone(),
                    unit: unit.clone(),
                    is_debit,
                    native: native_mag.clone(),
                    base: valued.then(|| base_mag.clone()),
                    entity: entity.clone(),
                    fund: fund.clone(),
                });
            }
        }
    }

    if valued && functional_debits != functional_credits {
        return Err("functional closing debits and credits differ".to_string());
    }

    Ok(OracleClosingResult {
        version,
        legs: output_legs,
        functional_debits,
        functional_credits,
        excluded_quantity_units,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accounts() -> BTreeMap<String, OracleClosingAccount> {
        BTreeMap::from([
            (
                "3000".into(),
                OracleClosingAccount {
                    code: "3000".into(),
                    is_flow: false,
                    is_equity: true,
                    is_leaf: true,
                    promoted: false,
                    active_at_year_end: true,
                },
            ),
            (
                "4000".into(),
                OracleClosingAccount {
                    code: "4000".into(),
                    is_flow: true,
                    is_equity: false,
                    is_leaf: true,
                    promoted: false,
                    active_at_year_end: true,
                },
            ),
            (
                "6000".into(),
                OracleClosingAccount {
                    code: "6000".into(),
                    is_flow: true,
                    is_equity: false,
                    is_leaf: true,
                    promoted: false,
                    active_at_year_end: true,
                },
            ),
            (
                "7100".into(),
                OracleClosingAccount {
                    code: "7100".into(),
                    is_flow: true,
                    is_equity: false,
                    is_leaf: true,
                    promoted: false,
                    active_at_year_end: true,
                },
            ),
        ])
    }

    fn routes() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("4000".into(), "3000".into()),
            ("6000".into(), "3000".into()),
            ("7100".into(), "3000".into()),
        ])
    }

    #[test]
    fn v4_closes_party_tagged_fx_and_expense_legs_while_preserving_funds_and_v1_to_v3_rules() {
        let input = OracleClosingInput {
            version: None,
            base_unit: "USD".into(),
            entities: vec!["HQ".into()],
            routes: routes(),
            has_foreign_route: false,
            accounts: accounts(),
            legs: vec![
                // EUR revenue (no party)
                OracleClosingLeg {
                    account: "4000".into(),
                    unit: "EUR".into(),
                    is_currency: true,
                    is_debit: false,
                    native: Int::from_u128(10_000),
                    base: Some(Int::from_u128(11_000)),
                    entity: Some("HQ".into()),
                    fund: Some("GENERAL".into()),
                    party: None,
                    analytic_dimensions: vec![("cost_center".into(), "CC10".into())],
                    other_dimensions: vec![],
                },
                // Realized FX loss tagged with customer party (as fa receipt does)
                OracleClosingLeg {
                    account: "7100".into(),
                    unit: "USD".into(),
                    is_currency: true,
                    is_debit: true,
                    native: Int::from_u128(500),
                    base: Some(Int::from_u128(500)),
                    entity: Some("HQ".into()),
                    fund: Some("GENERAL".into()),
                    party: Some("CUST-1".into()),
                    analytic_dimensions: vec![],
                    other_dimensions: vec![],
                },
                // Vendor expense tagged with two different vendors and same fund
                OracleClosingLeg {
                    account: "6000".into(),
                    unit: "USD".into(),
                    is_currency: true,
                    is_debit: true,
                    native: Int::from_u128(2_000),
                    base: Some(Int::from_u128(2_000)),
                    entity: Some("HQ".into()),
                    fund: Some("RESTRICTED".into()),
                    party: Some("VEND-A".into()),
                    analytic_dimensions: vec![("cost_center".into(), "CC10".into())],
                    other_dimensions: vec![],
                },
                OracleClosingLeg {
                    account: "6000".into(),
                    unit: "USD".into(),
                    is_currency: true,
                    is_debit: true,
                    native: Int::from_u128(3_000),
                    base: Some(Int::from_u128(3_000)),
                    entity: Some("HQ".into()),
                    fund: Some("RESTRICTED".into()),
                    party: Some("VEND-B".into()),
                    analytic_dimensions: vec![("cost_center".into(), "CC20".into())],
                    other_dimensions: vec![],
                },
            ],
            unvalued: vec![],
        };

        let result = compute_year_end_close(&input).expect("v4 auto-selected and succeeds");
        assert_eq!(result.version, OracleClosingVersion::V4PartyClosing);
        // 3 distinct (account, unit, entity, fund) cells -> 6 legs (2 per cell).
        assert_eq!(result.legs.len(), 6);
        assert_eq!(result.functional_debits, Int::from_u128(16_500));
        assert_eq!(result.functional_credits, Int::from_u128(16_500));
        // 6000 combines VEND-A (2000) + VEND-B (3000) = 5000 in RESTRICTED fund.
        let exp_leg = result
            .legs
            .iter()
            .find(|l| l.account == "6000")
            .expect("6000 closing leg");
        assert!(!exp_leg.is_debit);
        assert_eq!(exp_leg.native, Int::from_u128(5_000));
        assert_eq!(exp_leg.fund.as_deref(), Some("RESTRICTED"));

        // Explicit v1, v2, v3 still refuse party-tagged nominal legs.
        for prior in [
            OracleClosingVersion::V1Native,
            OracleClosingVersion::V2Carrying,
            OracleClosingVersion::V3FundPreserving,
        ] {
            let mut prior_in = input.clone();
            prior_in.version = Some(prior);
            assert!(
                compute_year_end_close(&prior_in).is_err(),
                "version {} must keep refusing party",
                prior.as_u16()
            );
        }
        assert!(OracleClosingVersion::from_u16(6).is_err());
    }

    #[test]
    fn v5_counts_quantities_and_closes_foreign_money_without_value_only_when_taken_back() {
        let leg = |account: &str, unit: &str, is_debit: bool, native: u128| OracleClosingLeg {
            account: account.into(),
            unit: unit.into(),
            is_currency: unit != "SHARE",
            is_debit,
            native: Int::from_u128(native),
            base: None,
            entity: None,
            fund: None,
            party: None,
            analytic_dimensions: vec![],
            other_dimensions: vec![],
        };
        // A sale of 30 euros, the same with its sides turned, and so on.
        let sale = |entry: u64, reverses: Option<u64>| {
            let turned = entry.is_multiple_of(2);
            OracleClosingUnvalued {
                entry,
                reverses,
                legs: vec![
                    leg("1000", "EUR", !turned, 30),
                    leg("4000", "EUR", turned, 30),
                ],
            }
        };
        let mut accounts = accounts();
        let mut cash = accounts["3000"].clone();
        (cash.code, cash.is_equity) = ("1000".into(), false);
        accounts.insert("1000".into(), cash);
        let input = OracleClosingInput {
            version: None,
            base_unit: "USD".into(),
            entities: vec![],
            routes: routes(),
            has_foreign_route: false,
            accounts,
            legs: vec![
                leg("6000", "USD", true, 500),
                leg("6000", "SHARE", true, 7),
                leg("6000", "SHARE", false, 2),
            ],
            unvalued: vec![],
        };
        let closed = |unvalued: Vec<OracleClosingUnvalued>| {
            compute_year_end_close(&OracleClosingInput {
                unvalued,
                ..input.clone()
            })
        };
        let shares = closed(vec![]).unwrap();
        assert_eq!(shares.version, OracleClosingVersion::V5MoneyOnly);
        assert_eq!(shares.legs.len(), 2);
        assert_eq!(shares.functional_debits, Int::from_u128(500));
        assert_eq!(
            shares.excluded_quantity_units,
            BTreeMap::from([("SHARE".to_string(), 2)])
        );

        // One, two, three and four sales, each taking back the one before. An
        // even number comes to zero, wherever the row begins and in whatever
        // order the year lists them.
        let row = [
            sale(1, None),
            sale(2, Some(1)),
            sale(3, Some(2)),
            sale(4, Some(3)),
        ];
        for from in 0..row.len() {
            for to in from..=row.len() {
                let mut year = row[from..to].to_vec();
                year.reverse();
                let result = closed(year);
                if (to - from).is_multiple_of(2) {
                    assert_eq!(result.unwrap(), shares, "{from}..{to}");
                } else {
                    let refused = result.unwrap_err();
                    assert!(
                        refused.contains("lacks retained"),
                        "{from}..{to}: {refused}"
                    );
                }
            }
        }
        // One cent less is no reversal.
        let mut short = sale(2, Some(1));
        for leg in &mut short.legs {
            leg.native = Int::from_u128(29);
        }
        assert!(closed(vec![sale(1, None), short]).is_err());

        // Earlier versions keep refusing both; a quantity never has a value.
        for prior in 1..=4 {
            let refused = compute_year_end_close(&OracleClosingInput {
                version: Some(OracleClosingVersion::from_u16(prior).unwrap()),
                ..input.clone()
            });
            assert!(refused.is_err(), "version {prior}");
        }
        let mut valued = input.clone();
        valued.legs[1].base = Some(Int::from_u128(7));
        assert!(compute_year_end_close(&valued).is_err());
    }
}
