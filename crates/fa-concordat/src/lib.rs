//! Concordat: multi-book adjustment layers, book-to-book reconciliation bridges,
//! intercompany pair matching, deterministic elimination derivation, and
//! consolidated equity reconciliation (plan §12.2, §12.3, FA-INV-13).
//!
//! All arithmetic is exact (`i128` with checked 256-bit `U256` intermediates and
//! registered `RoundingLaw` rules for non-controlling interest allocation).
//! No floating-point type enters any amount or ownership path.

#![forbid(unsafe_code)]
// 128-bit (amount) arithmetic only: clippy.toml exempts the narrower integers.
#![deny(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::disallowed_methods
)]

mod book_to_book;
mod consolidation;
pub mod elimination_journal;
mod intercompany;
pub mod multi_book;
mod nci;
#[cfg(test)]
mod tests;

pub use book_to_book::{
    AdjustmentLayerLeg, BookKind, BookToBookBridge, BookToBookBridgeRow, BookToBookInput,
    BookToBookReasonCode, BridgeExplanation, reconcile_book_to_book,
};
pub(crate) use consolidation::consolidate_declared_with_acquisitions;
#[cfg(test)]
pub(crate) use consolidation::consolidate_declared_with_stock_attribution;
pub use consolidation::{consolidate, consolidate_declared};
pub use intercompany::match_intercompany_pairs;

use core::fmt;
use std::collections::BTreeMap;

use fa_model::{EncodeError, Id128, Oid, Writer, domain_digest};
use fa_money::rounding::RoundingLaw;
use fa_money::wide::U256;
use fa_statements::{Account, AccountBalance, Statement, StatementError};

pub const BOOK_TO_BOOK_BRIDGE_FORMAT: &[u8] = b"fa:book-to-book-bridge:v1";
pub const CONSOLIDATION_RUN_FORMAT: &[u8] = b"fa:consolidation-run:v1";

const MAX_ACCOUNTS: usize = 1_000_000;
const MAX_BALANCES: usize = 2_000_000;
const MAX_BRIDGE_ENTRIES: usize = 65_536;
const MAX_ENTITIES: usize = 1024;
const MAX_IC_PAIRS: usize = 4096;
const BPS_DENOMINATOR: i128 = 10_000;

/// Exact order-independent accumulator in `U256` magnitude split so
/// intermediate consolidation sums never overflow `i128` prematurely.
#[derive(Clone, Copy)]
struct Sum {
    positive: U256,
    negative: U256,
}

impl Sum {
    const ZERO: Self = Self {
        positive: U256::ZERO,
        negative: U256::ZERO,
    };

    fn add(&mut self, amount: i128, subtract: bool) -> Option<()> {
        let negative = (amount < 0) != subtract;
        let part = if negative {
            &mut self.negative
        } else {
            &mut self.positive
        };
        *part = part.checked_add(U256::from_u128(amount.unsigned_abs()))?;
        Some(())
    }

    fn value(self) -> Option<i128> {
        if self.positive >= self.negative {
            i128::try_from(self.positive.checked_sub(self.negative)?.to_u128()?).ok()
        } else {
            let magnitude = self.negative.checked_sub(self.positive)?.to_u128()?;
            if magnitude == i128::MIN.unsigned_abs() {
                Some(i128::MIN)
            } else {
                i128::try_from(magnitude).ok()?.checked_neg()
            }
        }
    }
}

/// Kind of reciprocal intercompany pair (plan §12.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntercompanyPairKind {
    /// Balance-sheet reciprocal pair (e.g., Intercompany Due From vs Due To).
    ReciprocalReceivablePayable,
    /// Income-statement reciprocal pair (e.g., Intercompany Revenue vs Expense).
    ReciprocalRevenueExpense,
}

impl IntercompanyPairKind {
    const fn tag(self) -> u8 {
        match self {
            Self::ReciprocalReceivablePayable => 1,
            Self::ReciprocalRevenueExpense => 2,
        }
    }
}

/// Declared reciprocal intercompany relationship between two legal entities/books.
///
/// Each endpoint consumes the entity's entire account net in every reporting unit.
/// An `(entity, account)` endpoint therefore belongs to at most one pair, even when
/// its current balance is zero. Individual transactions on the same account cannot
/// be represented as separate aggregate pair specifications.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntercompanyPairSpec {
    pub pair_code: String,
    pub kind: IntercompanyPairKind,
    pub entity_a: Id128,
    pub account_a: u128,
    pub entity_b: Id128,
    pub account_b: u128,
    /// Optional explicit FX / in-transit difference account (`FA-INV-13`).
    pub difference_account: Option<u128>,
    /// Maximum allowed absolute FX translation residual in the reporting unit (`0` when same unit).
    pub max_fx_residual: i128,
}

/// Result of matching one declared intercompany pair in one unit (`FA-INV-13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedIntercompanyPair {
    pub pair_code: String,
    pub kind: IntercompanyPairKind,
    pub unit_id: u32,
    pub entity_a: Id128,
    pub account_a: u128,
    /// Signed `debits - credits` on `account_a` for `entity_a`.
    pub entity_a_net: i128,
    pub entity_b: Id128,
    pub account_b: u128,
    /// Signed `debits - credits` on `account_b` for `entity_b`.
    pub entity_b_net: i128,
    /// Explicit difference account and signed leg (`debits - credits`) required to close the pair.
    pub difference_leg: Option<(u128, i128)>,
}

/// Prior income attributed to its original reciprocal pair and its present
/// stock carrying accounts. This separate input is used by the translation
/// adapter; ordinary declared pairs keep their original nominal-account law.
/// A translated endpoint carries prior income in earned equity, while an
/// unclosed at-par endpoint can still carry it in its original nominal leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OpeningIntercompanyPair {
    pub pair_code: String,
    pub unit_id: u32,
    pub entity_a: Id128,
    pub source_account_a: u128,
    pub account_a: u128,
    pub entity_a_net: i128,
    pub entity_b: Id128,
    pub source_account_b: u128,
    pub account_b: u128,
    pub entity_b_net: i128,
}

/// One income endpoint's actual nominal and earned-equity stock portions.
/// Amounts are already in the reporting unit and account IDs use the group
/// chart. The source adapter authenticates why each portion is carried there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StockIntercompanyEndpoint {
    pub entity_id: Id128,
    pub source_account_id: u128,
    pub retained_account_id: Option<u128>,
    pub nominal_net: i128,
    pub retained_net: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StockIntercompanyPair {
    pub pair_code: String,
    pub unit_id: u32,
    pub endpoints: [StockIntercompanyEndpoint; 2],
}

/// One identifiable fair-value or pre-acquisition allocation leg in an
/// acquisition-date consolidation elimination (plan §12.3, ASC 805 / IFRS 3,
/// bead `fa-consolidation-acquisition-allocation-7jbc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquisitionAllocationComponent {
    pub entity_id: Id128,
    pub account_id: u128,
    /// `0` = Debit (e.g., PP&E / intangible fair-value step-up, pre-acquisition
    /// retained-earnings elimination), `1` = Credit (e.g., deferred tax liability,
    /// debt fair-value adjustment).
    pub side: u8,
    /// Strictly positive exact integer mantissa in the allocation's unit.
    pub mantissa: i128,
    pub label: String,
}

/// Immutable acquisition-date purchase price allocation bound to an ownership
/// link when consideration differs from the controlling share of historical
/// contributed capital (plan §12.3, bead `fa-consolidation-acquisition-allocation-7jbc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquisitionAllocationSpec {
    pub unit_id: u32,
    /// Controlling consideration carried on the parent's `investment_in_subsidiary`
    /// account (`> 0`).
    pub consideration_mantissa: i128,
    /// Pre-acquisition subsidiary contributed capital eliminated (`> 0`).
    pub historical_equity_mantissa: i128,
    /// Goodwill Asset leaf account ID (required when `goodwill_mantissa > 0`).
    pub goodwill_account_id: Option<u128>,
    /// Recognized goodwill (`>= 0`; `0` for no-goodwill purchase price mismatches).
    pub goodwill_mantissa: i128,
    /// Identifiable allocation components whose net debit plus `goodwill_mantissa`
    /// MUST equal `consideration_mantissa - controlling_share(historical_equity_mantissa, ownership_bps)`.
    pub components: Vec<AcquisitionAllocationComponent>,
    /// Retained reviewed evidence document OID binding this allocation.
    pub evidence_oid: Oid,
}

/// Ownership link from a parent entity to a consolidated subsidiary (plan §12.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnershipSpec {
    pub parent_entity: Id128,
    pub subsidiary_entity: Id128,
    /// Ownership percentage in basis points (`1..=10_000`, where `10_000` = 100%).
    pub ownership_bps: u16,
    /// Parent's "Investment in Subsidiary" asset account ID.
    pub investment_account_id: u128,
    /// Subsidiary's contributed/pre-acquisition equity account IDs eliminated against the investment.
    pub subsidiary_equity_account_ids: Vec<u128>,
    /// Consolidated Non-Controlling Interest (NCI) equity account ID (required if `ownership_bps < 10_000`).
    pub nci_equity_account_id: Option<u128>,
    /// Account charged with the NCI's share of the subsidiary's equity outside
    /// its eliminated capital (post-acquisition earnings and reserves): the
    /// "net income attributable to noncontrolling interests" allocation
    /// (ASC 810-10-45-20). Required when that share is non-zero.
    pub nci_income_account_id: Option<u128>,
    /// Registered rounding law used when splitting subsidiary equity/earnings into controlling vs NCI.
    pub rounding_law: RoundingLaw,
    /// Optional evidence-bound acquisition-date purchase price allocation.
    /// `None` preserves the exact equal-capital elimination law.
    pub acquisition_allocation: Option<AcquisitionAllocationSpec>,
}

/// One member entity/book fold participating in a consolidation run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityMemberInput {
    pub entity_id: Id128,
    pub book_id: Id128,
    pub known_at: u64,
    pub balances: Vec<AccountBalance>,
}

/// One leg of a deterministically derived elimination entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EliminationLeg {
    pub entity_id: Id128,
    pub account_id: u128,
    pub unit_id: u32,
    pub debits: i128,
    pub credits: i128,
}

/// Deterministically derived elimination entry proposal (`FA-INV-13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EliminationEntry {
    pub code: String,
    pub description: String,
    pub unit_id: u32,
    pub legs: Vec<EliminationLeg>,
}

impl EliminationEntry {
    /// Write an ordered elimination list in the canonical run and workpaper
    /// format. The caller supplies either cumulative stock, activity or the
    /// journal's stock changes, preserving its own established order.
    pub fn write_list(w: &mut Writer, entries: &[Self]) {
        w.list(entries, |w, elim| {
            w.str(&elim.code)
                .str(&elim.description)
                .u32(elim.unit_id)
                .list(&elim.legs, |w, leg| {
                    w.fixed(&leg.entity_id.0)
                        .u128(leg.account_id)
                        .u32(leg.unit_id)
                        .i128(leg.debits)
                        .i128(leg.credits);
                });
        });
    }

    /// Verify `FA-INV-01` balance conservation on the derived elimination entry.
    #[must_use]
    pub fn is_balanced(&self) -> bool {
        let mut debits = U256::ZERO;
        let mut credits = U256::ZERO;
        for leg in &self.legs {
            if leg.debits < 0 || leg.credits < 0 || leg.unit_id != self.unit_id {
                return false;
            }
            let Some(next_d) = debits.checked_add(U256::from_u128(leg.debits.unsigned_abs()))
            else {
                return false;
            };
            let Some(next_c) = credits.checked_add(U256::from_u128(leg.credits.unsigned_abs()))
            else {
                return false;
            };
            debits = next_d;
            credits = next_c;
        }
        debits == credits
    }
}

/// Proof of consolidated equity conservation per unit (`FA-INV-13.core`).
///
/// Credit-normal equity sign convention:
/// `parent_total_equity + subsidiaries_total_equity + equity_eliminations == consolidated_total_equity`
/// and `consolidated_total_equity == controlling_interest_equity + non_controlling_interest_equity`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidatedEquityReconciliation {
    pub unit_id: u32,
    /// Parent's standalone total equity (credit - debit, including unclosed earnings).
    pub parent_total_equity: i128,
    /// Sum of subsidiaries' standalone total equity (credit - debit, including unclosed earnings).
    pub subsidiaries_total_equity: i128,
    /// Net equity change from investment-vs-equity eliminations and intercompany P&L eliminations.
    pub equity_eliminations: i128,
    /// Non-controlling interest (NCI) equity recognized on consolidation.
    pub non_controlling_interest_equity: i128,
    /// Controlling interest equity (`consolidated_total_equity - non_controlling_interest_equity`).
    pub controlling_interest_equity: i128,
    /// Total equity on the consolidated balance sheet (`total_equity` line).
    pub consolidated_total_equity: i128,
}

/// Input to a deterministic multi-book / multi-entity consolidation run (`consolidate`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationInput {
    pub consolidation_book_id: Id128,
    pub branch_id: Id128,
    pub known_at: u64,
    pub period: String,
    pub effective_through: fa_time::DateDay,
    pub accounts: Vec<Account>,
    pub units: Vec<u32>,
    pub members: Vec<EntityMemberInput>,
    pub intercompany_pairs: Vec<IntercompanyPairSpec>,
    /// Intercompany accounts of a chart the members share (one multi-entity
    /// book): every member's net on them is eliminated as one group entry per
    /// unit, so the group's net on them must be zero. No declared pair may
    /// name one of them.
    pub intercompany_accounts: Vec<u128>,
    pub ownership: Vec<OwnershipSpec>,
    pub income: IncomeInput,
}

/// The income statement's input: each member's activity over the statement's
/// periods (the caller excludes Closing entries, as a single-book income
/// statement does). The balance sheet folds the members' stock; the income
/// statement folds this, with the eliminations this activity carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomeInput {
    pub periods: Vec<String>,
    pub effective_from: fa_time::DateDay,
    pub members: Vec<EntityMemberInput>,
}

/// Output of a deterministic consolidation run (`FA-INV-13.core`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationRun {
    pub consolidation_book_id: Id128,
    pub branch_id: Id128,
    pub known_at: u64,
    pub period: String,
    pub matched_pairs: Vec<MatchedIntercompanyPair>,
    /// The balance sheet's eliminations, derived from the members' stock.
    pub eliminations: Vec<EliminationEntry>,
    /// The income statement's eliminations, derived from the members'
    /// activity over its periods.
    pub income_eliminations: Vec<EliminationEntry>,
    pub equity_reconciliations: Vec<ConsolidatedEquityReconciliation>,
    pub balance_sheet: Statement,
    pub income_statement: Statement,
}

impl ConsolidationRun {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.fixed(CONSOLIDATION_RUN_FORMAT)
            .fixed(&self.consolidation_book_id.0)
            .fixed(&self.branch_id.0)
            .u64(self.known_at)
            .str(&self.period)
            .list(&self.matched_pairs, |w, pair| {
                w.str(&pair.pair_code)
                    .u8(pair.kind.tag())
                    .u32(pair.unit_id)
                    .fixed(&pair.entity_a.0)
                    .u128(pair.account_a)
                    .i128(pair.entity_a_net)
                    .fixed(&pair.entity_b.0)
                    .u128(pair.account_b)
                    .i128(pair.entity_b_net)
                    .opt(pair.difference_leg.as_ref(), |w, (acct, delta)| {
                        w.u128(*acct).i128(*delta);
                    });
            });
        EliminationEntry::write_list(&mut w, &self.eliminations);
        EliminationEntry::write_list(&mut w, &self.income_eliminations);
        w.list(&self.equity_reconciliations, |w, eq| {
            w.u32(eq.unit_id)
                .i128(eq.parent_total_equity)
                .i128(eq.subsidiaries_total_equity)
                .i128(eq.equity_eliminations)
                .i128(eq.non_controlling_interest_equity)
                .i128(eq.controlling_interest_equity)
                .i128(eq.consolidated_total_equity);
        });
        let bs_bytes = self.balance_sheet.canonical_bytes()?;
        let is_bytes = self.income_statement.canonical_bytes()?;
        w.bytes(&bs_bytes).bytes(&is_bytes);
        w.finish()
    }

    pub fn digest(&self) -> Result<Oid, EncodeError> {
        Ok(Oid(domain_digest(
            CONSOLIDATION_RUN_FORMAT,
            &[&self.canonical_bytes()?],
        )))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConcordatError {
    Input(String),
    Statement(StatementError),
    /// The layered book is not an `AdjustmentLayer` anchored to `parent_book_id`.
    ParentBookMismatch {
        expected_parent: Id128,
        layered_book: Id128,
    },
    /// The parent book moved past `layer_parent_known_at` (e.g. a restatement occurred)
    /// and the layered book has not yet propagated the parent restatement.
    ParentBookRestated {
        parent_book_id: Id128,
        layer_parent_known_at: u64,
        current_parent_known_at: u64,
    },
    /// An adjustment entry in an `AdjustmentLayer` book is not balanced per unit.
    UnbalancedAdjustment {
        entry_id: u128,
        unit_id: u32,
        debits: i128,
        credits: i128,
    },
    /// A cell difference between parent and layered book is not explained by any rule-versioned adjustment.
    UnexplainedBookDifference {
        account_code: String,
        unit_id: u32,
        parent_net: i128,
        adjustments_net: i128,
        layered_net: i128,
        residual: i128,
    },
    /// An intercompany pair failed to net to zero within the FX law's bound (`FA-INV-13`).
    UnmatchedIntercompanyPair {
        pair_code: String,
        unit_id: u32,
        entity_a: Id128,
        entity_b: Id128,
        entity_a_net: i128,
        entity_b_net: i128,
        residual: i128,
    },
    /// The members' nets on the group's intercompany accounts do not sum to
    /// zero in a unit: a balance or transaction recorded by one entity and not
    /// by its counterparty (`FA-INV-13`). `nets` lists every non-zero
    /// `(entity, account, debits - credits)`.
    UnmatchedIntercompanyGroup {
        unit_id: u32,
        residual: i128,
        nets: Vec<(Id128, u128, i128)>,
    },
    /// Parent's investment account balance disagrees with the controlling share
    /// of its subsidiaries' eliminated capital (summed over the subsidiaries
    /// whose investment that account carries).
    InvestmentEquityMismatch {
        parent_entity: Id128,
        investment_account_id: u128,
        subsidiaries: Vec<Id128>,
        unit_id: u32,
        investment_balance: i128,
        expected_controlling_equity: i128,
    },
    /// Consolidated equity failed to reconcile to member equities + eliminations + NCI (`FA-INV-13`).
    EquityReconciliationFailure {
        unit_id: u32,
        expected_consolidated_equity: i128,
        actual_consolidated_equity: i128,
    },
    Overflow(&'static str),
}

impl fmt::Display for ConcordatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(msg) => write!(f, "concordat input error: {msg}"),
            Self::Statement(e) => write!(f, "{e}"),
            Self::ParentBookMismatch {
                expected_parent,
                layered_book,
            } => write!(
                f,
                "layered book {} is not an AdjustmentLayer anchored to parent book {}",
                layered_book.to_hex(),
                expected_parent.to_hex()
            ),
            Self::ParentBookRestated {
                parent_book_id,
                layer_parent_known_at,
                current_parent_known_at,
            } => write!(
                f,
                "parent book {} is at known-at {current_parent_known_at}, which supersedes layer anchor {layer_parent_known_at}; propagate parent restatement first",
                parent_book_id.to_hex()
            ),
            Self::UnbalancedAdjustment {
                entry_id,
                unit_id,
                debits,
                credits,
            } => write!(
                f,
                "adjustment entry {:032x} in unit {unit_id} is unbalanced: debits {debits} != credits {credits}",
                entry_id
            ),
            Self::UnexplainedBookDifference {
                account_code,
                unit_id,
                parent_net,
                adjustments_net,
                layered_net,
                residual,
            } => write!(
                f,
                "unexplained book-to-book difference on account `{account_code}` in unit {unit_id}: parent ({parent_net}) + adjustments ({adjustments_net}) != layered ({layered_net}), residual = {residual}"
            ),
            Self::UnmatchedIntercompanyPair {
                pair_code,
                unit_id,
                entity_a,
                entity_b,
                entity_a_net,
                entity_b_net,
                residual,
            } => write!(
                f,
                "unmatched intercompany pair `{pair_code}` between {} ({entity_a_net}) and {} ({entity_b_net}) in unit {unit_id}: residual {residual} exceeds admissible difference bound",
                entity_a.to_hex(),
                entity_b.to_hex()
            ),
            Self::UnmatchedIntercompanyGroup {
                unit_id,
                residual,
                nets,
            } => {
                write!(
                    f,
                    "the group's intercompany accounts do not net to zero in unit {unit_id}: residual {residual} over"
                )?;
                for (entity, account, net) in nets {
                    write!(f, " {} {account:032x} {net};", entity.to_hex())?;
                }
                Ok(())
            }
            Self::InvestmentEquityMismatch {
                parent_entity,
                investment_account_id,
                subsidiaries,
                unit_id,
                investment_balance,
                expected_controlling_equity,
            } => write!(
                f,
                "parent {} carries {investment_balance} on investment account {investment_account_id:032x} in unit {unit_id}, but the controlling share of subsidiary capital ({}) is {expected_controlling_equity}",
                parent_entity.to_hex(),
                subsidiaries
                    .iter()
                    .map(|s| s.to_hex())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::EquityReconciliationFailure {
                unit_id,
                expected_consolidated_equity,
                actual_consolidated_equity,
            } => write!(
                f,
                "consolidated equity reconciliation failed in unit {unit_id}: expected {expected_consolidated_equity}, got {actual_consolidated_equity}"
            ),
            Self::Overflow(what) => write!(f, "concordat arithmetic overflow: {what}"),
        }
    }
}

impl core::error::Error for ConcordatError {}

impl From<StatementError> for ConcordatError {
    fn from(e: StatementError) -> Self {
        Self::Statement(e)
    }
}

fn checked_net(debits: i128, credits: i128) -> Result<i128, ConcordatError> {
    if debits < 0 || credits < 0 {
        return Err(ConcordatError::Input(
            "balance debits and credits must be non-negative".into(),
        ));
    }
    debits
        .checked_sub(credits)
        .ok_or(ConcordatError::Overflow("debit minus credit net"))
}

fn round_bps_share(
    amount: i128,
    ownership_bps: u16,
    law: RoundingLaw,
) -> Result<i128, ConcordatError> {
    let mag = U256::from_u128(amount.unsigned_abs())
        .checked_mul_u128(u128::from(ownership_bps))
        .ok_or(ConcordatError::Overflow("controlling share numerator"))?;
    let denom = BPS_DENOMINATOR.unsigned_abs();
    let (q_wide, r_wide) = mag
        .checked_div_rem(U256::from_u128(denom))
        .ok_or(ConcordatError::Overflow("controlling share division"))?;
    let q = q_wide
        .to_u128()
        .ok_or(ConcordatError::Overflow("controlling share quotient"))?;
    let r = r_wide
        .to_u128()
        .ok_or(ConcordatError::Overflow("controlling share remainder"))?;
    let rounded_mag = law
        .apply_magnitude(q, r, denom, amount < 0)
        .ok_or(ConcordatError::Overflow("controlling share rounding"))?;
    if amount < 0 {
        if rounded_mag == i128::MIN.unsigned_abs() {
            Ok(i128::MIN)
        } else {
            i128::try_from(rounded_mag)
                .ok()
                .and_then(i128::checked_neg)
                .ok_or(ConcordatError::Overflow("controlling share sign"))
        }
    } else {
        i128::try_from(rounded_mag).map_err(|_| ConcordatError::Overflow("controlling share sign"))
    }
}

fn leaf_account(
    accounts: &BTreeMap<u128, &Account>,
    id: u128,
    what: &str,
) -> Result<(), ConcordatError> {
    match accounts.get(&id) {
        Some(account) if account.is_leaf => Ok(()),
        Some(account) => Err(ConcordatError::Input(format!(
            "{what} account `{}` is a summary account",
            account.code
        ))),
        None => Err(ConcordatError::Input(format!(
            "{what} account {id:032x} is unknown"
        ))),
    }
}

/// Every member's net (debits - credits) per `(entity, account, unit)`,
/// checked against the chart and the units.
fn nets_of(
    members: &[EntityMemberInput],
    accounts: &BTreeMap<u128, &Account>,
    units: &[u32],
    what: &str,
) -> Result<BTreeMap<(Id128, u128, u32), i128>, ConcordatError> {
    let mut nets = BTreeMap::new();
    for member in members {
        let entity = member.entity_id.to_hex();
        for b in &member.balances {
            let account = accounts.get(&b.account_id).ok_or_else(|| {
                ConcordatError::Input(format!(
                    "{what} of member {entity} names unknown account {:032x}",
                    b.account_id
                ))
            })?;
            if !account.is_leaf {
                return Err(ConcordatError::Input(format!(
                    "{what} of member {entity} names summary account `{}`",
                    account.code
                )));
            }
            if !units.contains(&b.unit_id) {
                return Err(ConcordatError::Input(format!(
                    "{what} of member {entity} uses undeclared unit {}",
                    b.unit_id
                )));
            }
            let net = checked_net(b.debits, b.credits)?;
            if nets
                .insert((member.entity_id, b.account_id, b.unit_id), net)
                .is_some()
            {
                return Err(ConcordatError::Input(format!(
                    "{what} of member {entity} has two balances for account `{}` in unit {}",
                    account.code, b.unit_id
                )));
            }
        }
    }
    Ok(nets)
}
