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

pub mod multi_book;

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use fa_model::limits::MAX_CONSOLIDATION_NCI_ATTRIBUTION_CELLS as MAX_NCI_ATTRIBUTION_CELLS;
use fa_model::{DecodeError, EncodeError, Id128, Oid, Reader, Writer, domain_digest};
use fa_money::rounding::RoundingLaw;
use fa_money::wide::U256;
use fa_statements::{
    Account, AccountBalance, ColumnInput, Statement, StatementDefinition, StatementError,
    StatementInput, evaluate,
};

pub const BOOK_TO_BOOK_BRIDGE_FORMAT: &[u8] = b"fa:book-to-book-bridge:v1";
pub const CONSOLIDATION_RUN_FORMAT: &[u8] = b"fa:consolidation-run:v1";

const MAX_ACCOUNTS: usize = 1_000_000;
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

/// Relationship of a book to its accounting universe (plan §12.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BookKind {
    /// Standalone primary book of record (e.g. GAAP book).
    Primary,
    /// Layered book (tax, statutory, or management) anchored to a parent book
    /// at an explicit `parent_known_at` commit sequence.
    AdjustmentLayer {
        parent_book_id: Id128,
        parent_known_at: u64,
    },
}

/// Schedule M-1 / M-3 and statutory/management adjustment reason codes (plan §12.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BookToBookReasonCode {
    /// Permanent tax difference: meals & entertainment disallowance.
    M1PermanentMealsEntertainment,
    /// Permanent tax difference: tax-exempt interest/income.
    M1PermanentTaxExemptIncome,
    /// Permanent tax difference: non-deductible penalties or fines.
    M1PermanentPenaltiesFines,
    /// Temporary timing difference: MACRS / tax vs book depreciation.
    M1TemporaryDepreciation,
    /// Temporary timing difference: allowance for doubtful accounts vs direct write-off.
    M1TemporaryBadDebtAllowance,
    /// Temporary timing difference: prepaid / unearned revenue inclusion.
    M1TemporaryUnearnedRevenue,
    /// Schedule M-3 temporary difference: stock-based compensation.
    M3TemporaryStockCompensation,
    /// Statutory chart/presentation reclassification.
    StatutoryReclassification,
    /// Management reporting allocation.
    ManagementCostAllocation,
}

impl BookToBookReasonCode {
    pub const ALL: &[Self] = &[
        Self::M1PermanentMealsEntertainment,
        Self::M1PermanentTaxExemptIncome,
        Self::M1PermanentPenaltiesFines,
        Self::M1TemporaryDepreciation,
        Self::M1TemporaryBadDebtAllowance,
        Self::M1TemporaryUnearnedRevenue,
        Self::M3TemporaryStockCompensation,
        Self::StatutoryReclassification,
        Self::ManagementCostAllocation,
    ];

    #[must_use]
    pub fn parse(code: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.as_str() == code)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::M1PermanentMealsEntertainment => "M1-PERM-MEALS",
            Self::M1PermanentTaxExemptIncome => "M1-PERM-TAX-EXEMPT",
            Self::M1PermanentPenaltiesFines => "M1-PERM-PENALTIES",
            Self::M1TemporaryDepreciation => "M1-TEMP-DEPRECIATION",
            Self::M1TemporaryBadDebtAllowance => "M1-TEMP-BAD-DEBT",
            Self::M1TemporaryUnearnedRevenue => "M1-TEMP-UNEARNED-REV",
            Self::M3TemporaryStockCompensation => "M3-TEMP-STOCK-COMP",
            Self::StatutoryReclassification => "STAT-RECLASS",
            Self::ManagementCostAllocation => "MGMT-ALLOC",
        }
    }

    #[must_use]
    pub const fn is_permanent(self) -> bool {
        matches!(
            self,
            Self::M1PermanentMealsEntertainment
                | Self::M1PermanentTaxExemptIncome
                | Self::M1PermanentPenaltiesFines
        )
    }

    pub(crate) const fn tag(self) -> u8 {
        match self {
            Self::M1PermanentMealsEntertainment => 1,
            Self::M1PermanentTaxExemptIncome => 2,
            Self::M1PermanentPenaltiesFines => 3,
            Self::M1TemporaryDepreciation => 4,
            Self::M1TemporaryBadDebtAllowance => 5,
            Self::M1TemporaryUnearnedRevenue => 6,
            Self::M3TemporaryStockCompensation => 7,
            Self::StatutoryReclassification => 8,
            Self::ManagementCostAllocation => 9,
        }
    }

    pub(crate) fn from_tag(tag: u8, r: &Reader<'_>) -> Result<Self, DecodeError> {
        match tag {
            1 => Ok(Self::M1PermanentMealsEntertainment),
            2 => Ok(Self::M1PermanentTaxExemptIncome),
            3 => Ok(Self::M1PermanentPenaltiesFines),
            4 => Ok(Self::M1TemporaryDepreciation),
            5 => Ok(Self::M1TemporaryBadDebtAllowance),
            6 => Ok(Self::M1TemporaryUnearnedRevenue),
            7 => Ok(Self::M3TemporaryStockCompensation),
            8 => Ok(Self::StatutoryReclassification),
            9 => Ok(Self::ManagementCostAllocation),
            _ => Err(r.bad_tag("book_to_book_reason_code", tag)),
        }
    }
}

/// One adjustment leg in an `AdjustmentLayer` book, citing the rule version and
/// Schedule M-1/M-3 or statutory reason code that produced it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdjustmentLayerLeg {
    pub entry_id: u128,
    pub rule_version_oid: Oid,
    pub reason_code: BookToBookReasonCode,
    pub account_id: u128,
    pub unit_id: u32,
    pub debits: i128,
    pub credits: i128,
}

/// Input to `reconcile_book_to_book` (`recon.book_to_book`, plan §12.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookToBookInput {
    pub parent_book_id: Id128,
    pub parent_known_at: u64,
    pub layered_book_id: Id128,
    pub layered_kind: BookKind,
    pub layered_known_at: u64,
    pub accounts: Vec<Account>,
    pub units: Vec<u32>,
    pub parent_balances: Vec<AccountBalance>,
    pub layered_balances: Vec<AccountBalance>,
    pub adjustments: Vec<AdjustmentLayerLeg>,
}

/// One rule-version and reason-code delta explaining part of a book-to-book difference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeExplanation {
    pub entry_id: u128,
    pub rule_version_oid: Oid,
    pub reason_code: BookToBookReasonCode,
    /// Exact signed movement `debits - credits`.
    pub net_delta: i128,
}

/// One reconciled `(account, unit)` row in a book-to-book bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookToBookBridgeRow {
    pub account_id: u128,
    pub account_code: String,
    pub unit_id: u32,
    /// `debits - credits` in the parent book.
    pub parent_net: i128,
    /// Sum of `net_delta` across all adjustment legs for `(account_id, unit_id)`.
    pub adjustments_net: i128,
    /// `debits - credits` in the layered book (`parent_net + adjustments_net`).
    pub layered_net: i128,
    pub explanations: Vec<BridgeExplanation>,
}

/// Certified-ready book-to-book reconciliation bridge (`recon.book_to_book`, plan §12.2, FA-INV-13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookToBookBridge {
    pub parent_book_id: Id128,
    pub parent_known_at: u64,
    pub layered_book_id: Id128,
    pub layered_known_at: u64,
    pub rows: Vec<BookToBookBridgeRow>,
}

impl BookToBookBridge {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.fixed(BOOK_TO_BOOK_BRIDGE_FORMAT)
            .fixed(&self.parent_book_id.0)
            .u64(self.parent_known_at)
            .fixed(&self.layered_book_id.0)
            .u64(self.layered_known_at)
            .list(&self.rows, |w, row| {
                w.u128(row.account_id)
                    .str(&row.account_code)
                    .u32(row.unit_id)
                    .i128(row.parent_net)
                    .i128(row.adjustments_net)
                    .i128(row.layered_net)
                    .list(&row.explanations, |w, exp| {
                        w.u128(exp.entry_id)
                            .fixed(&exp.rule_version_oid.0)
                            .u8(exp.reason_code.tag())
                            .i128(exp.net_delta);
                    });
            });
        w.finish()
    }

    pub fn digest(&self) -> Result<Oid, EncodeError> {
        Ok(Oid(domain_digest(
            BOOK_TO_BOOK_BRIDGE_FORMAT,
            &[&self.canonical_bytes()?],
        )))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let magic = r.fixed::<{ BOOK_TO_BOOK_BRIDGE_FORMAT.len() }>("book_to_book.magic")?;
        if magic != BOOK_TO_BOOK_BRIDGE_FORMAT {
            return Err(r.invalid("book-to-book bridge format header"));
        }
        let parent_book_id = Id128(r.fixed::<16>("parent_book_id")?);
        let parent_known_at = r.u64("parent_known_at")?;
        let layered_book_id = Id128(r.fixed::<16>("layered_book_id")?);
        let layered_known_at = r.u64("layered_known_at")?;
        if parent_book_id == layered_book_id {
            return Err(r.invalid("book-to-book bridge parent_book_id equals layered_book_id"));
        }
        let row_count = r.count(MAX_BRIDGE_ENTRIES, "bridge.rows")?;
        let mut rows: Vec<BookToBookBridgeRow> = Vec::with_capacity(row_count);
        let mut seen_cells: BTreeSet<(u128, u32)> = BTreeSet::new();
        for _ in 0..row_count {
            let account_id = r.u128("row.account_id")?;
            let account_code = r.str(64, "row.account_code")?.to_string();
            if account_code.trim().is_empty() {
                return Err(r.invalid("book-to-book bridge row account_code is empty"));
            }
            let unit_id = r.u32("row.unit_id")?;
            let parent_net = r.i128("row.parent_net")?;
            let adjustments_net = r.i128("row.adjustments_net")?;
            let layered_net = r.i128("row.layered_net")?;
            let exp_count = r.count(MAX_BRIDGE_ENTRIES, "row.explanations")?;
            let mut explanations: Vec<BridgeExplanation> = Vec::with_capacity(exp_count);
            let mut exp_sum = Sum::ZERO;
            for _ in 0..exp_count {
                let entry_id = r.u128("exp.entry_id")?;
                let rule_version_oid = Oid(r.fixed::<32>("exp.rule_version_oid")?);
                let reason_tag = r.u8("exp.reason_code")?;
                let reason_code = BookToBookReasonCode::from_tag(reason_tag, &r)?;
                let net_delta = r.i128("exp.net_delta")?;
                if net_delta == 0 {
                    return Err(
                        r.invalid("book-to-book bridge explanation net_delta cannot be zero")
                    );
                }
                exp_sum
                    .add(net_delta, false)
                    .ok_or_else(|| r.invalid("book-to-book bridge explanation sum overflow"))?;
                let exp = BridgeExplanation {
                    entry_id,
                    rule_version_oid,
                    reason_code,
                    net_delta,
                };
                if let Some(prev) = explanations.last() {
                    let prev_key = (
                        prev.entry_id,
                        prev.rule_version_oid.0,
                        prev.reason_code,
                        prev.net_delta,
                    );
                    let cur_key = (
                        exp.entry_id,
                        exp.rule_version_oid.0,
                        exp.reason_code,
                        exp.net_delta,
                    );
                    if cur_key < prev_key {
                        return Err(r.invalid(
                            "book-to-book bridge explanations are not in canonical order",
                        ));
                    }
                }
                explanations.push(exp);
            }
            if exp_sum.value() != Some(adjustments_net) {
                return Err(r.invalid(
                    "book-to-book bridge row adjustments_net does not match explanation sum",
                ));
            }
            if parent_net.checked_add(adjustments_net) != Some(layered_net) {
                return Err(r.invalid(
                    "book-to-book bridge row parent_net + adjustments_net != layered_net",
                ));
            }
            if !seen_cells.insert((account_id, unit_id)) {
                return Err(
                    r.invalid("book-to-book bridge duplicates an (account_id, unit_id) cell")
                );
            }
            let row = BookToBookBridgeRow {
                account_id,
                account_code,
                unit_id,
                parent_net,
                adjustments_net,
                layered_net,
                explanations,
            };
            if let Some(prev) = rows.last() {
                let prev_key = (prev.account_code.as_str(), prev.account_id, prev.unit_id);
                let cur_key = (row.account_code.as_str(), row.account_id, row.unit_id);
                if cur_key <= prev_key {
                    return Err(r.invalid("book-to-book bridge rows are not in canonical order"));
                }
            }
            rows.push(row);
        }
        r.finish()?;
        Ok(Self {
            parent_book_id,
            parent_known_at,
            layered_book_id,
            layered_known_at,
            rows,
        })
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

fn stock_portions(pair: &StockIntercompanyPair) -> impl Iterator<Item = (Id128, u128, i128)> + '_ {
    pair.endpoints.iter().flat_map(|endpoint| {
        [
            Some((
                endpoint.entity_id,
                endpoint.source_account_id,
                endpoint.nominal_net,
            )),
            endpoint
                .retained_account_id
                .map(|account| (endpoint.entity_id, account, endpoint.retained_net)),
        ]
        .into_iter()
        .flatten()
    })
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
        fn entries(w: &mut Writer, list: &[EliminationEntry]) {
            w.list(list, |w, elim| {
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
        entries(&mut w, &self.eliminations);
        entries(&mut w, &self.income_eliminations);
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

/// Reconcile a parent book and an `AdjustmentLayer` book (`recon.book_to_book`, plan §12.2, FA-INV-13).
///
/// Verifies that:
/// 1. `layered_kind` is `BookKind::AdjustmentLayer` anchored to `parent_book_id` at `parent_known_at`
///    (refusing if the parent book has moved/restated without propagation).
/// 2. Every `AdjustmentLayerLeg` entry balances per `(entry_id, unit_id)`.
/// 3. Every difference between `parent_balances` and `layered_balances` is 100% explained
///    by rule-versioned adjustment legs with registered M-1/M-3 or statutory reason codes.
pub fn reconcile_book_to_book(input: &BookToBookInput) -> Result<BookToBookBridge, ConcordatError> {
    match input.layered_kind {
        BookKind::AdjustmentLayer {
            parent_book_id,
            parent_known_at,
        } => {
            if parent_book_id != input.parent_book_id
                || input.parent_book_id == input.layered_book_id
            {
                return Err(ConcordatError::ParentBookMismatch {
                    expected_parent: input.parent_book_id,
                    layered_book: input.layered_book_id,
                });
            }
            if parent_known_at != input.parent_known_at {
                return Err(ConcordatError::ParentBookRestated {
                    parent_book_id: input.parent_book_id,
                    layer_parent_known_at: parent_known_at,
                    current_parent_known_at: input.parent_known_at,
                });
            }
        }
        BookKind::Primary => {
            return Err(ConcordatError::ParentBookMismatch {
                expected_parent: input.parent_book_id,
                layered_book: input.layered_book_id,
            });
        }
    }

    if input.units.is_empty() {
        return Err(ConcordatError::Input(
            "book-to-book reconciliation requires at least one unit".into(),
        ));
    }
    let units: BTreeSet<u32> = input.units.iter().copied().collect();
    if units.len() != input.units.len() {
        return Err(ConcordatError::Input(
            "duplicate unit in book-to-book input".into(),
        ));
    }

    let accounts: BTreeMap<u128, &Account> = input.accounts.iter().map(|a| (a.id, a)).collect();
    if accounts.len() != input.accounts.len() {
        return Err(ConcordatError::Input(
            "duplicate account ID in book-to-book input".into(),
        ));
    }

    // Verify each adjustment entry balances per (entry_id, unit_id).
    let mut entry_totals: BTreeMap<(u128, u32), (i128, i128)> = BTreeMap::new();
    for leg in &input.adjustments {
        if leg.debits < 0 || leg.credits < 0 {
            return Err(ConcordatError::Input(
                "adjustment leg debits and credits must be non-negative".into(),
            ));
        }
        if !units.contains(&leg.unit_id) {
            return Err(ConcordatError::Input(format!(
                "adjustment leg uses undeclared unit {}",
                leg.unit_id
            )));
        }
        let account = accounts.get(&leg.account_id).ok_or_else(|| {
            ConcordatError::Input(format!(
                "adjustment leg names unknown account {:032x}",
                leg.account_id
            ))
        })?;
        if !account.is_leaf {
            return Err(ConcordatError::Input(format!(
                "adjustment leg posts to summary account `{}`",
                account.code
            )));
        }
        let totals = entry_totals
            .entry((leg.entry_id, leg.unit_id))
            .or_insert((0, 0));
        totals.0 = totals
            .0
            .checked_add(leg.debits)
            .ok_or(ConcordatError::Overflow("adjustment entry debits"))?;
        totals.1 = totals
            .1
            .checked_add(leg.credits)
            .ok_or(ConcordatError::Overflow("adjustment entry credits"))?;
    }
    for ((entry_id, unit_id), (debits, credits)) in entry_totals {
        if debits != credits {
            return Err(ConcordatError::UnbalancedAdjustment {
                entry_id,
                unit_id,
                debits,
                credits,
            });
        }
    }

    let fold_side = |balances: &[AccountBalance],
                     label: &str|
     -> Result<BTreeMap<(u128, u32), i128>, ConcordatError> {
        let mut out = BTreeMap::new();
        for b in balances {
            let account = accounts.get(&b.account_id).ok_or_else(|| {
                ConcordatError::Input(format!(
                    "{label} balance names unknown account {:032x}",
                    b.account_id
                ))
            })?;
            if !account.is_leaf {
                return Err(ConcordatError::Input(format!(
                    "{label} balance names summary account `{}`",
                    account.code
                )));
            }
            if !units.contains(&b.unit_id) {
                return Err(ConcordatError::Input(format!(
                    "{label} balance uses undeclared unit {}",
                    b.unit_id
                )));
            }
            let net = checked_net(b.debits, b.credits)?;
            if out.insert((b.account_id, b.unit_id), net).is_some() {
                return Err(ConcordatError::Input(format!(
                    "duplicate {label} balance for account `{}` unit {}",
                    account.code, b.unit_id
                )));
            }
        }
        Ok(out)
    };

    let parent_map = fold_side(&input.parent_balances, "parent")?;
    let layered_map = fold_side(&input.layered_balances, "layered")?;

    let mut explanations_by_cell: BTreeMap<(u128, u32), Vec<BridgeExplanation>> = BTreeMap::new();
    for leg in &input.adjustments {
        let net_delta = checked_net(leg.debits, leg.credits)?;
        if net_delta == 0 {
            continue;
        }
        explanations_by_cell
            .entry((leg.account_id, leg.unit_id))
            .or_default()
            .push(BridgeExplanation {
                entry_id: leg.entry_id,
                rule_version_oid: leg.rule_version_oid,
                reason_code: leg.reason_code,
                net_delta,
            });
    }

    let mut all_keys: BTreeSet<(u128, u32)> = BTreeSet::new();
    all_keys.extend(parent_map.keys().copied());
    all_keys.extend(layered_map.keys().copied());
    all_keys.extend(explanations_by_cell.keys().copied());

    let mut rows = Vec::with_capacity(all_keys.len());
    for (account_id, unit_id) in all_keys {
        let account = accounts[&account_id];
        let parent_net = parent_map.get(&(account_id, unit_id)).copied().unwrap_or(0);
        let layered_net = layered_map
            .get(&(account_id, unit_id))
            .copied()
            .unwrap_or(0);
        let mut explanations = explanations_by_cell
            .remove(&(account_id, unit_id))
            .unwrap_or_default();
        explanations.sort_by(|a, b| {
            a.entry_id
                .cmp(&b.entry_id)
                .then(a.rule_version_oid.0.cmp(&b.rule_version_oid.0))
                .then(a.reason_code.cmp(&b.reason_code))
                .then(a.net_delta.cmp(&b.net_delta))
        });
        let mut adjustments_sum = Sum::ZERO;
        for exp in &explanations {
            adjustments_sum
                .add(exp.net_delta, false)
                .ok_or(ConcordatError::Overflow("adjustments_net sum"))?;
        }
        let adjustments_net = adjustments_sum
            .value()
            .ok_or(ConcordatError::Overflow("adjustments_net sum"))?;
        let expected_layered = parent_net
            .checked_add(adjustments_net)
            .ok_or(ConcordatError::Overflow("parent_net + adjustments_net"))?;
        let residual = layered_net
            .checked_sub(expected_layered)
            .ok_or(ConcordatError::Overflow("book-to-book residual"))?;
        if residual != 0 {
            return Err(ConcordatError::UnexplainedBookDifference {
                account_code: account.code.clone(),
                unit_id,
                parent_net,
                adjustments_net,
                layered_net,
                residual,
            });
        }
        rows.push(BookToBookBridgeRow {
            account_id,
            account_code: account.code.clone(),
            unit_id,
            parent_net,
            adjustments_net,
            layered_net,
            explanations,
        });
    }

    rows.sort_by(|a, b| {
        a.account_code
            .cmp(&b.account_code)
            .then(a.account_id.cmp(&b.account_id))
            .then(a.unit_id.cmp(&b.unit_id))
    });

    Ok(BookToBookBridge {
        parent_book_id: input.parent_book_id,
        parent_known_at: input.parent_known_at,
        layered_book_id: input.layered_book_id,
        layered_known_at: input.layered_known_at,
        rows,
    })
}

/// Match declared reciprocal intercompany pairs across member entities (`FA-INV-13`).
///
/// Every reciprocal pair must either net to zero (`entity_a_net + entity_b_net == 0`) or
/// carry an explicit difference leg on its declared `difference_account` within `max_fx_residual`.
/// Each entity/account endpoint must be exclusive to one pair, since matching consumes
/// its whole net in every requested unit rather than an individual transaction amount.
pub fn match_intercompany_pairs(
    members: &[EntityMemberInput],
    pairs: &[IntercompanyPairSpec],
    units: &[u32],
) -> Result<Vec<MatchedIntercompanyPair>, ConcordatError> {
    if pairs.len() > MAX_IC_PAIRS {
        return Err(ConcordatError::Input(
            "intercompany pairs exceed bound".into(),
        ));
    }
    let mut member_nets: BTreeMap<(Id128, u128, u32), i128> = BTreeMap::new();
    let mut known_entities = BTreeSet::new();
    for member in members {
        if !known_entities.insert(member.entity_id) {
            return Err(ConcordatError::Input(format!(
                "duplicate member entity {}",
                member.entity_id.to_hex()
            )));
        }
        for b in &member.balances {
            let net = checked_net(b.debits, b.credits)?;
            if member_nets
                .insert((member.entity_id, b.account_id, b.unit_id), net)
                .is_some()
            {
                return Err(ConcordatError::Input(format!(
                    "duplicate balance for entity {} account {:032x} unit {}",
                    member.entity_id.to_hex(),
                    b.account_id,
                    b.unit_id
                )));
            }
        }
    }

    let mut sorted_pairs: Vec<&IntercompanyPairSpec> = pairs.iter().collect();
    sorted_pairs.sort_by(|a, b| a.pair_code.cmp(&b.pair_code));
    for w in sorted_pairs.windows(2) {
        if w[0].pair_code == w[1].pair_code {
            return Err(ConcordatError::Input(format!(
                "duplicate intercompany pair code `{}`",
                w[0].pair_code
            )));
        }
    }

    // Validate ownership before matching amounts: an absent or currently zero
    // balance does not make an aggregate endpoint safe to assign twice.
    let mut endpoint_owners = BTreeMap::new();
    for spec in &sorted_pairs {
        if spec.pair_code.trim().is_empty() {
            return Err(ConcordatError::Input(
                "intercompany pair_code must be non-empty".into(),
            ));
        }
        if spec.entity_a == spec.entity_b {
            return Err(ConcordatError::Input(format!(
                "intercompany pair `{}` must connect two distinct entities",
                spec.pair_code
            )));
        }
        if !known_entities.contains(&spec.entity_a) || !known_entities.contains(&spec.entity_b) {
            return Err(ConcordatError::Input(format!(
                "intercompany pair `{}` references an entity outside the consolidation group",
                spec.pair_code
            )));
        }
        if spec.max_fx_residual < 0 {
            return Err(ConcordatError::Input(format!(
                "intercompany pair `{}` has negative max_fx_residual",
                spec.pair_code
            )));
        }
        let mut endpoints = [
            (spec.entity_a, spec.account_a),
            (spec.entity_b, spec.account_b),
        ];
        endpoints.sort_unstable();
        for (entity_id, account_id) in endpoints {
            if let Some(owner) =
                endpoint_owners.insert((entity_id, account_id), spec.pair_code.as_str())
            {
                return Err(ConcordatError::Input(format!(
                    "intercompany account {account_id:032x} for entity {} is assigned to both pair `{owner}` and `{}`; each entity/account endpoint may belong to only one aggregate pair",
                    entity_id.to_hex(),
                    spec.pair_code
                )));
            }
        }
    }

    let mut sorted_units = units.to_vec();
    sorted_units.sort_unstable();
    sorted_units.dedup();

    let mut matched = Vec::new();
    for spec in sorted_pairs {
        for &unit_id in &sorted_units {
            let a_net = member_nets
                .get(&(spec.entity_a, spec.account_a, unit_id))
                .copied()
                .unwrap_or(0);
            let b_net = member_nets
                .get(&(spec.entity_b, spec.account_b, unit_id))
                .copied()
                .unwrap_or(0);
            let raw_residual = a_net
                .checked_add(b_net)
                .ok_or(ConcordatError::Overflow("intercompany pair sum"))?;
            let difference_leg = if raw_residual == 0 {
                None
            } else {
                let Some(diff_acct) = spec.difference_account else {
                    return Err(ConcordatError::UnmatchedIntercompanyPair {
                        pair_code: spec.pair_code.clone(),
                        unit_id,
                        entity_a: spec.entity_a,
                        entity_b: spec.entity_b,
                        entity_a_net: a_net,
                        entity_b_net: b_net,
                        residual: raw_residual,
                    });
                };
                if raw_residual.unsigned_abs() > spec.max_fx_residual.unsigned_abs() {
                    return Err(ConcordatError::UnmatchedIntercompanyPair {
                        pair_code: spec.pair_code.clone(),
                        unit_id,
                        entity_a: spec.entity_a,
                        entity_b: spec.entity_b,
                        entity_a_net: a_net,
                        entity_b_net: b_net,
                        residual: raw_residual,
                    });
                }
                // To eliminate a_net and b_net cleanly, the difference leg takes `raw_residual`
                // (debit if raw_residual > 0, credit if raw_residual < 0).
                Some((diff_acct, raw_residual))
            };
            if a_net != 0 || b_net != 0 || difference_leg.is_some() {
                matched.push(MatchedIntercompanyPair {
                    pair_code: spec.pair_code.clone(),
                    kind: spec.kind,
                    unit_id,
                    entity_a: spec.entity_a,
                    account_a: spec.account_a,
                    entity_a_net: a_net,
                    entity_b: spec.entity_b,
                    account_b: spec.account_b,
                    entity_b_net: b_net,
                    difference_leg,
                });
            }
        }
    }
    Ok(matched)
}

fn push_reversing_leg(
    legs: &mut Vec<EliminationLeg>,
    entity_id: Id128,
    account_id: u128,
    unit_id: u32,
    net_to_eliminate: i128,
) -> Result<(), ConcordatError> {
    if net_to_eliminate > 0 {
        // Account has a net debit balance; credit it to eliminate.
        legs.push(EliminationLeg {
            entity_id,
            account_id,
            unit_id,
            debits: 0,
            credits: net_to_eliminate,
        });
    } else if net_to_eliminate < 0 {
        // Account has a net credit balance; debit it to eliminate.
        let debits = net_to_eliminate
            .checked_neg()
            .ok_or(ConcordatError::Overflow("reversing leg negation"))?;
        legs.push(EliminationLeg {
            entity_id,
            account_id,
            unit_id,
            debits,
            credits: 0,
        });
    }
    Ok(())
}

/// An entity's standalone total equity in a unit, credit-normal: its Equity,
/// Revenue and Expense nets, so unclosed earnings count.
fn entity_total_equity(
    member_nets: &BTreeMap<(Id128, u128, u32), i128>,
    accounts: &BTreeMap<u128, &Account>,
    entity_id: Id128,
    unit_id: u32,
) -> Result<i128, ConcordatError> {
    let mut total = 0i128;
    for (&(ent, acct_id, u), &net) in member_nets {
        if ent != entity_id || u != unit_id {
            continue;
        }
        // Equity (3), Revenue (4), Expense (5) all contribute to total equity (credit - debit = -net).
        if matches!(accounts[&acct_id].account_type, 3..=5) {
            let credit_contribution = net
                .checked_neg()
                .ok_or(ConcordatError::Overflow("entity equity contribution"))?;
            total = total
                .checked_add(credit_contribution)
                .ok_or(ConcordatError::Overflow("entity equity sum"))?;
        }
    }
    Ok(total)
}

/// Revenue (4) and Expense (5): an entity's earnings not yet closed to equity.
fn is_earnings(account: &Account) -> bool {
    matches!(account.account_type, 4 | 5)
}

/// Validate a single-parent ownership forest and order its links from the
/// deepest subsidiary upward. Emission remains in canonical parent/subsidiary
/// order; this order is only for exact attribution through intermediates.
fn ownership_attribution_order<'a>(
    sorted: &[&'a OwnershipSpec],
    known_entities: &BTreeSet<Id128>,
) -> Result<Vec<&'a OwnershipSpec>, ConcordatError> {
    let mut parents = BTreeMap::new();
    for &spec in sorted {
        if spec.parent_entity == spec.subsidiary_entity {
            return Err(ConcordatError::Input(
                "an entity cannot own itself in consolidation".into(),
            ));
        }
        if parents.insert(spec.subsidiary_entity, spec).is_some() {
            return Err(ConcordatError::Input(format!(
                "duplicate ownership specification for subsidiary {}",
                spec.subsidiary_entity.to_hex()
            )));
        }
        if !known_entities.contains(&spec.parent_entity)
            || !known_entities.contains(&spec.subsidiary_entity)
        {
            return Err(ConcordatError::Input(
                "ownership specification references an entity outside members".into(),
            ));
        }
        if spec.ownership_bps == 0 || i128::from(spec.ownership_bps) > BPS_DENOMINATOR {
            return Err(ConcordatError::Input(format!(
                "ownership_bps {} must be in 1..=10000",
                spec.ownership_bps
            )));
        }
        if spec.subsidiary_equity_account_ids.is_empty() {
            return Err(ConcordatError::Input(
                "ownership specification requires at least one subsidiary equity account".into(),
            ));
        }
    }
    let mut depths = BTreeMap::new();
    for &subsidiary in parents.keys() {
        let mut seen = BTreeSet::new();
        let mut cursor = subsidiary;
        while let Some(spec) = parents.get(&cursor) {
            if !seen.insert(cursor) {
                return Err(ConcordatError::Input(format!(
                    "ownership cycle through entity {}",
                    cursor.to_hex()
                )));
            }
            cursor = spec.parent_entity;
        }
        depths.insert(subsidiary, seen.len());
    }
    let mut order = sorted.to_vec();
    order.sort_by(|a, b| {
        depths[&b.subsidiary_entity]
            .cmp(&depths[&a.subsidiary_entity])
            .then(a.parent_entity.cmp(&b.parent_entity))
            .then(a.subsidiary_entity.cmp(&b.subsidiary_entity))
    });
    Ok(order)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum NciBucket {
    Earnings,
    Reserve(u128),
}

#[derive(Default)]
struct NciAttribution {
    earnings: BTreeMap<(Id128, u32), i128>,
    reserves: BTreeMap<(Id128, u32, u128), i128>,
}

/// Attribute post-acquisition equity from children to parents. Each link
/// splits the entity's own basis plus the controlling amounts already passed
/// up by its children. The minority is the exact residual of that link's
/// registered rounding; multiplying percentages first would change its law.
/// Capital is deliberately excluded: each parent's investment already funds
/// its direct share and is eliminated separately, exactly once.
fn attribute_nci(
    nets: &BTreeMap<(Id128, u128, u32), i128>,
    accounts: &BTreeMap<u128, &Account>,
    order: &[&OwnershipSpec],
    include_reserves: bool,
    remaining: &mut usize,
) -> Result<NciAttribution, ConcordatError> {
    let owners: BTreeMap<_, _> = order
        .iter()
        .map(|spec| (spec.subsidiary_entity, *spec))
        .collect();
    let mut basis: BTreeMap<Id128, BTreeMap<(u32, NciBucket), i128>> = BTreeMap::new();
    for (&(entity, account_id, unit), &net) in nets {
        let Some(spec) = owners.get(&entity) else {
            continue;
        };
        let account = accounts[&account_id];
        let bucket = if is_earnings(account) {
            NciBucket::Earnings
        } else if include_reserves
            && account.account_type == 3
            && !spec.subsidiary_equity_account_ids.contains(&account_id)
            && spec.nci_equity_account_id != Some(account_id)
        {
            NciBucket::Reserve(account_id)
        } else {
            continue;
        };
        let amount = basis
            .entry(entity)
            .or_default()
            .entry((unit, bucket))
            .or_default();
        *amount = net
            .checked_neg()
            .and_then(|credit| amount.checked_add(credit))
            .ok_or(ConcordatError::Overflow("ownership attribution basis"))?;
    }
    let mut attributed = NciAttribution::default();
    for spec in order {
        for ((unit, bucket), amount) in basis.remove(&spec.subsidiary_entity).unwrap_or_default() {
            *remaining = remaining.checked_sub(1).ok_or_else(|| {
                ConcordatError::Input(format!(
                    "max_consolidation_nci_attribution_cells ({MAX_NCI_ATTRIBUTION_CELLS}) exceeded; consolidate a smaller ownership forest or reserve-account scope"
                ))
            })?;
            let controlling = round_bps_share(amount, spec.ownership_bps, spec.rounding_law)?;
            let minority = amount
                .checked_sub(controlling)
                .ok_or(ConcordatError::Overflow("tiered noncontrolling share"))?;
            if minority != 0 {
                match bucket {
                    NciBucket::Earnings => {
                        attributed
                            .earnings
                            .insert((spec.subsidiary_entity, unit), minority);
                    }
                    NciBucket::Reserve(account) => {
                        attributed
                            .reserves
                            .insert((spec.subsidiary_entity, unit, account), minority);
                    }
                }
            }
            if controlling != 0 && owners.contains_key(&spec.parent_entity) {
                let parent = basis
                    .entry(spec.parent_entity)
                    .or_default()
                    .entry((unit, bucket))
                    .or_default();
                *parent = parent
                    .checked_add(controlling)
                    .ok_or(ConcordatError::Overflow("tiered controlling share"))?;
            }
        }
    }
    Ok(attributed)
}

/// The NCI's share of a partly owned subsidiary's `share` of `what`
/// (unclosed earnings, or a period's earnings), charged to the NCI income
/// allocation and credited to the NCI equity account (reversed for a share
/// of losses).
fn nci_allocation(
    spec: &OwnershipSpec,
    accounts: &BTreeMap<u128, &Account>,
    unit_id: u32,
    share: i128,
    what: &str,
) -> Result<EliminationEntry, ConcordatError> {
    let sub = spec.subsidiary_entity.to_hex();
    let (Some(nci_acct), Some(income_acct)) =
        (spec.nci_equity_account_id, spec.nci_income_account_id)
    else {
        return Err(ConcordatError::Input(format!(
            "subsidiary {sub} has ownership {} bps (< 10000) and a non-zero NCI share {share} of its {what}, so nci_equity_account_id and nci_income_account_id are required",
            spec.ownership_bps
        )));
    };
    for id in [nci_acct, income_acct] {
        leaf_account(accounts, id, "NCI")?;
    }
    let magnitude = share
        .checked_abs()
        .ok_or(ConcordatError::Overflow("nci share magnitude"))?;
    let (charge, credit) = if share > 0 {
        ((income_acct, magnitude, 0), (nci_acct, 0, magnitude))
    } else {
        ((income_acct, 0, magnitude), (nci_acct, magnitude, 0))
    };
    let legs = [charge, credit]
        .into_iter()
        .map(|(account_id, debits, credits)| EliminationLeg {
            entity_id: spec.subsidiary_entity,
            account_id,
            unit_id,
            debits,
            credits,
        })
        .collect();
    Ok(EliminationEntry {
        code: format!("ELIM-NCI-{sub}-U{unit_id}"),
        description: format!(
            "Allocate the noncontrolling interest's share of subsidiary {sub}'s {what} ({} bps owned)",
            spec.ownership_bps
        ),
        unit_id,
        legs,
    })
}

/// The NCI's share of a partly owned subsidiary's reserves (Equity accounts
/// outside its eliminated capital and the NCI account: retained earnings
/// and other reserves), reclassified within equity. Each reserve is debited
/// with the NCI's share of it and the NCI credited with their sum, so no
/// prior period's earnings reach the income statement. `None` when every
/// share is zero; otherwise the entry and the NCI it recognizes.
fn nci_reserves_allocation(
    spec: &OwnershipSpec,
    shares: &BTreeMap<(Id128, u32, u128), i128>,
    accounts: &BTreeMap<u128, &Account>,
    unit_id: u32,
) -> Result<Option<(EliminationEntry, i128)>, ConcordatError> {
    let mut legs = Vec::new();
    let mut total = 0i128;
    let first = (spec.subsidiary_entity, unit_id, 0);
    let last = (spec.subsidiary_entity, unit_id, u128::MAX);
    for (&(ent, _, acct_id), &share) in shares.range(first..=last) {
        // The reserve gives up the NCI's share: debit a credit reserve.
        push_reversing_leg(
            &mut legs,
            ent,
            acct_id,
            unit_id,
            share
                .checked_neg()
                .ok_or(ConcordatError::Overflow("nci reserve leg"))?,
        )?;
        total = total
            .checked_add(share)
            .ok_or(ConcordatError::Overflow("nci reserve total"))?;
    }
    if legs.is_empty() {
        return Ok(None);
    }
    let sub = spec.subsidiary_entity.to_hex();
    let Some(nci_acct) = spec.nci_equity_account_id else {
        return Err(ConcordatError::Input(format!(
            "subsidiary {sub} has ownership {} bps (< 10000) and reserves outside its capital, so nci_equity_account_id is required",
            spec.ownership_bps
        )));
    };
    leaf_account(accounts, nci_acct, "NCI")?;
    // Credit the NCI with the shares (a share of a deficit debits it).
    push_reversing_leg(&mut legs, spec.subsidiary_entity, nci_acct, unit_id, total)?;
    let entry = EliminationEntry {
        code: format!("ELIM-NCI-RES-{sub}-U{unit_id}"),
        description: format!(
            "Reclassify the noncontrolling interest's share of subsidiary {sub}'s reserves ({} bps owned)",
            spec.ownership_bps
        ),
        unit_id,
        legs,
    };
    if !entry.is_balanced() {
        return Err(ConcordatError::Input(format!(
            "derived NCI reserve reclassification `{}` is not balanced",
            entry.code
        )));
    }
    Ok(Some((entry, total)))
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

/// The balanced entry eliminating one matched declared pair.
fn pair_elimination(
    pair: &MatchedIntercompanyPair,
    accounts: &BTreeMap<u128, &Account>,
) -> Result<EliminationEntry, ConcordatError> {
    let mut legs = Vec::new();
    push_reversing_leg(
        &mut legs,
        pair.entity_a,
        pair.account_a,
        pair.unit_id,
        pair.entity_a_net,
    )?;
    push_reversing_leg(
        &mut legs,
        pair.entity_b,
        pair.account_b,
        pair.unit_id,
        pair.entity_b_net,
    )?;
    if let Some((diff_acct, diff_delta)) = pair.difference_leg {
        let account = accounts.get(&diff_acct).ok_or_else(|| {
            ConcordatError::Input(format!(
                "intercompany pair `{}` difference account {:032x} is unknown",
                pair.pair_code, diff_acct
            ))
        })?;
        if !account.is_leaf {
            return Err(ConcordatError::Input(format!(
                "intercompany pair `{}` difference account `{}` is a summary account",
                pair.pair_code, account.code
            )));
        }
        // The difference leg takes the residual: a debit when positive.
        let reversal = diff_delta.checked_neg().ok_or(ConcordatError::Overflow(
            "intercompany difference leg negation",
        ))?;
        push_reversing_leg(&mut legs, pair.entity_a, diff_acct, pair.unit_id, reversal)?;
    }
    let entry = EliminationEntry {
        code: format!("ELIM-IC-{}-U{}", pair.pair_code, pair.unit_id),
        description: format!(
            "Eliminate intercompany pair `{}` between {} and {}",
            pair.pair_code,
            pair.entity_a.to_hex(),
            pair.entity_b.to_hex()
        ),
        unit_id: pair.unit_id,
        legs,
    };
    if !entry.is_balanced() {
        return Err(ConcordatError::Input(format!(
            "derived intercompany elimination `{}` is not balanced",
            entry.code
        )));
    }
    Ok(entry)
}

/// The entry reversing every member's net on the group's shared-chart
/// intercompany accounts in `unit_id`, over the categories named (true:
/// balances, Asset and Liability; false: transactions, Revenue and Expense).
/// Each category must net to zero across the group: a charge one entity
/// books alone hits a due-from and a revenue account, which would otherwise
/// cancel each other.
fn group_elimination(
    nets: &BTreeMap<(Id128, u128, u32), i128>,
    group: &BTreeSet<u128>,
    accounts: &BTreeMap<u128, &Account>,
    unit_id: u32,
    categories: &[bool],
) -> Result<Option<EliminationEntry>, ConcordatError> {
    let mut legs = Vec::new();
    for &balance_sheet in categories {
        let mut found = Vec::new();
        let mut residual = 0i128;
        for (&(entity, account_id, u), &net) in nets {
            if u != unit_id
                || net == 0
                || !group.contains(&account_id)
                || matches!(accounts[&account_id].account_type, 1 | 2) != balance_sheet
            {
                continue;
            }
            residual = residual
                .checked_add(net)
                .ok_or(ConcordatError::Overflow("intercompany group residual"))?;
            found.push((entity, account_id, net));
            push_reversing_leg(&mut legs, entity, account_id, unit_id, net)?;
        }
        if residual != 0 {
            return Err(ConcordatError::UnmatchedIntercompanyGroup {
                unit_id,
                residual,
                nets: found,
            });
        }
    }
    if legs.is_empty() {
        return Ok(None);
    }
    let entry = EliminationEntry {
        code: format!("ELIM-IC-GROUP-U{unit_id}"),
        description: format!(
            "Eliminate the group's intercompany balances and transactions in unit {unit_id}"
        ),
        unit_id,
        legs,
    };
    if !entry.is_balanced() {
        return Err(ConcordatError::Input(format!(
            "derived intercompany elimination `{}` is not balanced",
            entry.code
        )));
    }
    Ok(Some(entry))
}

/// `(account, unit) -> (debits, credits)`.
type Totals = BTreeMap<(u128, u32), (i128, i128)>;

/// The members' balances plus every elimination leg, per `(account, unit)`.
fn totals_with(
    members: &[EntityMemberInput],
    eliminations: &[EliminationEntry],
) -> Result<Totals, ConcordatError> {
    let mut totals = Totals::new();
    let legs = eliminations
        .iter()
        .flat_map(|e| &e.legs)
        .map(|l| (l.account_id, l.unit_id, l.debits, l.credits));
    let balances = members
        .iter()
        .flat_map(|m| &m.balances)
        .map(|b| (b.account_id, b.unit_id, b.debits, b.credits));
    for (account_id, unit_id, debits, credits) in balances.chain(legs) {
        let slot = totals.entry((account_id, unit_id)).or_insert((0, 0));
        slot.0 = slot
            .0
            .checked_add(debits)
            .ok_or(ConcordatError::Overflow("consolidated debits"))?;
        slot.1 = slot
            .1
            .checked_add(credits)
            .ok_or(ConcordatError::Overflow("consolidated credits"))?;
    }
    Ok(totals)
}

/// Refuse an intercompany account that did not eliminate to zero.
fn eliminated_to_zero(
    totals: &Totals,
    accounts: impl IntoIterator<Item = (u128, u32)>,
) -> Result<(), ConcordatError> {
    for (account_id, unit_id) in accounts {
        let (d, c) = totals
            .get(&(account_id, unit_id))
            .copied()
            .unwrap_or((0, 0));
        if d != c {
            return Err(ConcordatError::Input(format!(
                "intercompany account {account_id:032x} did not eliminate to zero in unit {unit_id} ({d} != {c})"
            )));
        }
    }
    Ok(())
}

fn balances_of(totals: Totals) -> Vec<AccountBalance> {
    totals
        .into_iter()
        .map(
            |((account_id, unit_id), (debits, credits))| AccountBalance {
                account_id,
                unit_id,
                debits,
                credits,
            },
        )
        .collect()
}

/// Execute a deterministic consolidation run over member entity folds (`plan §12.3`, `FA-INV-13.core`).
///
/// Steps:
/// 1. Validates member inputs, accounts, units, and the ownership graph.
/// 2. Matches all declared `intercompany_pairs` (`match_intercompany_pairs`), refusing any
///    unmatched pair or FX residual outside the law's bound.
/// 3. Derives the balance sheet's balanced `EliminationEntry` records from the members' stock:
///    each matched intercompany pair; the group's shared-chart `intercompany_accounts` (balances
///    and transactions each netting to zero); and for each parent-subsidiary link, subsidiary
///    capital against the parent's investment account (one account may carry several
///    subsidiaries; the sum of controlling shares must equal its balance) with Non-Controlling
///    Interest on that capital, the NCI's share of the subsidiary's reserves reclassified within
///    equity, and its share of the subsidiary's unclosed earnings charged to the NCI income
///    allocation, each under the link's registered `RoundingLaw`. Post-acquisition equity
///    passes from leaves upward: an intermediate's basis includes only the controlling
///    amounts received from its children, never their capital or recognized minority.
/// 4. Derives the income statement's eliminations from the members' activity over its periods:
///    revenue/expense pairs, the group's revenue and expense accounts, and the NCI's share of
///    each partly owned subsidiary's earnings for the period.
/// 5. Evaluates the consolidated Balance Sheet (stock plus its eliminations) and Income
///    Statement (activity plus its eliminations) via `evaluate`, and proves consolidated equity
///    conservation (`FA-INV-13.core`).
pub fn consolidate(input: &ConsolidationInput) -> Result<ConsolidationRun, ConcordatError> {
    consolidate_inner(input, None, &[], &[])
}

/// Consolidate immutable declared pair contributions rather than consuming
/// each endpoint's entire account balance. Several economic pairs may share
/// an endpoint; each key appears once in each selected population. The caller
/// folds original and reversal legs independently into cumulative `stock_pairs`
/// and period `income_pairs`, preserving later-period reversal activity.
///
/// The native profile admits exact reciprocal amounts without an inferred FX
/// difference. Role-selected group accounts consume only the residual after
/// these contributions, so a declared pair is never eliminated a second time.
/// Aggregate pair specifications belong to [`consolidate`] and cannot be mixed
/// into this profile. The unchanged output encoding is selected by the report
/// certificate's versioned computation contract.
pub fn consolidate_declared(
    input: &ConsolidationInput,
    stock_pairs: &[MatchedIntercompanyPair],
    income_pairs: &[MatchedIntercompanyPair],
) -> Result<ConsolidationRun, ConcordatError> {
    consolidate_declared_with_openings(input, stock_pairs, income_pairs, &[])
}

/// Preserve prior income attribution separately from the selected interval.
/// Opening eliminations affect stock only and do not change the member basis
/// used for minority attribution. They cannot introduce a new economic pair.
pub(crate) fn consolidate_declared_with_openings(
    input: &ConsolidationInput,
    stock_pairs: &[MatchedIntercompanyPair],
    income_pairs: &[MatchedIntercompanyPair],
    opening_pairs: &[OpeningIntercompanyPair],
) -> Result<ConsolidationRun, ConcordatError> {
    consolidate_declared_with_stock_attribution(
        input,
        stock_pairs,
        income_pairs,
        opening_pairs,
        &[],
    )
}

/// Eliminate authenticated split stock without changing the original member
/// balances used for ownership and NCI. Opening and split-stock attribution
/// have disjoint pair keys; the ordinary income population remains unchanged.
pub(crate) fn consolidate_declared_with_stock_attribution(
    input: &ConsolidationInput,
    stock_pairs: &[MatchedIntercompanyPair],
    income_pairs: &[MatchedIntercompanyPair],
    opening_pairs: &[OpeningIntercompanyPair],
    stock_attributions: &[StockIntercompanyPair],
) -> Result<ConsolidationRun, ConcordatError> {
    if !input.intercompany_pairs.is_empty() {
        return Err(ConcordatError::Input(
            "aggregate pair specifications cannot accompany declared pair contributions".into(),
        ));
    }
    if stock_pairs.len() > MAX_IC_PAIRS
        || income_pairs.len() > MAX_IC_PAIRS
        || opening_pairs.len() > MAX_IC_PAIRS
        || stock_attributions.len() > MAX_IC_PAIRS
    {
        return Err(ConcordatError::Input(
            "declared intercompany pairs exceed bound".into(),
        ));
    }
    if stock_pairs.is_empty()
        && income_pairs.is_empty()
        && opening_pairs.is_empty()
        && stock_attributions.is_empty()
    {
        return consolidate(input);
    }
    let by_key: BTreeMap<_, _> = stock_pairs
        .iter()
        .map(|pair| (pair.pair_code.as_str(), pair))
        .collect();
    for pair in income_pairs {
        let same_endpoints = by_key.get(pair.pair_code.as_str()).is_some_and(|stock| {
            stock.kind == pair.kind
                && stock.unit_id == pair.unit_id
                && stock.entity_a == pair.entity_a
                && stock.account_a == pair.account_a
                && stock.entity_b == pair.entity_b
                && stock.account_b == pair.account_b
        });
        if !same_endpoints {
            return Err(ConcordatError::Input(format!(
                "income pair `{}` lacks the same immutable endpoints in cumulative stock",
                pair.pair_code
            )));
        }
        if pair.kind != IntercompanyPairKind::ReciprocalRevenueExpense {
            return Err(ConcordatError::Input(format!(
                "income pair `{}` is not a revenue/expense pair",
                pair.pair_code
            )));
        }
    }
    let income_keys: BTreeSet<_> = income_pairs
        .iter()
        .map(|pair| pair.pair_code.as_str())
        .collect();
    if stock_attributions
        .iter()
        .any(|pair| !income_keys.contains(pair.pair_code.as_str()))
    {
        return Err(ConcordatError::Input(
            "attributed stock requires the same pair in the current income population, including zero contributions".into(),
        ));
    }
    consolidate_inner(
        input,
        Some((stock_pairs, income_pairs)),
        opening_pairs,
        stock_attributions,
    )
}

/// Validate the selected amounts against the member population, retaining
/// exact endpoint identity without requiring exclusive aggregate accounts.
fn declared_pairs(
    members: &[EntityMemberInput],
    pairs: &[MatchedIntercompanyPair],
    accounts: &BTreeMap<u128, &Account>,
    units: &[u32],
) -> Result<Vec<MatchedIntercompanyPair>, ConcordatError> {
    let entities: BTreeSet<_> = members.iter().map(|member| member.entity_id).collect();
    if entities.len() != members.len() {
        return Err(ConcordatError::Input(
            "duplicate member entity in declared consolidation".into(),
        ));
    }
    let gross: BTreeMap<_, _> = members
        .iter()
        .flat_map(|member| {
            member.balances.iter().map(move |balance| {
                (
                    (member.entity_id, balance.account_id, balance.unit_id),
                    (balance.debits, balance.credits),
                )
            })
        })
        .collect();
    let mut consumed: BTreeMap<(Id128, u128, u32), (i128, i128)> = BTreeMap::new();
    let mut keys = BTreeSet::new();
    for pair in pairs {
        if pair.pair_code.trim().is_empty()
            || pair.pair_code.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES
            || !keys.insert(pair.pair_code.as_str())
            || pair.entity_a == pair.entity_b
            || pair.account_a == pair.account_b
            || !entities.contains(&pair.entity_a)
            || !entities.contains(&pair.entity_b)
            || !units.contains(&pair.unit_id)
            || pair.difference_leg.is_some()
            || pair.entity_a_net.checked_add(pair.entity_b_net) != Some(0)
            || pair.entity_a_net == i128::MIN
            || pair.entity_b_net == i128::MIN
        {
            return Err(ConcordatError::Input(format!(
                "declared pair `{}` requires a unique bounded key, distinct group entities and accounts, a declared unit and exact opposite signed amounts without an FX difference",
                pair.pair_code
            )));
        }
        leaf_account(accounts, pair.account_a, "declared intercompany")?;
        leaf_account(accounts, pair.account_b, "declared intercompany")?;
        let kinds = (
            accounts[&pair.account_a].account_type,
            accounts[&pair.account_b].account_type,
        );
        let category_matches = match pair.kind {
            IntercompanyPairKind::ReciprocalReceivablePayable => {
                matches!(kinds, (1, 2) | (2, 1))
            }
            IntercompanyPairKind::ReciprocalRevenueExpense => {
                matches!(kinds, (4, 5) | (5, 4))
            }
        };
        if !category_matches {
            return Err(ConcordatError::Input(format!(
                "declared pair `{}` requires reciprocal Asset/Liability or Revenue/Expense accounts matching its pair kind",
                pair.pair_code
            )));
        }
        for (entity, account_id, net) in [
            (pair.entity_a, pair.account_a, pair.entity_a_net),
            (pair.entity_b, pair.account_b, pair.entity_b_net),
        ] {
            let totals = consumed
                .entry((entity, account_id, pair.unit_id))
                .or_default();
            let slot = if net >= 0 {
                &mut totals.0
            } else {
                &mut totals.1
            };
            *slot = slot
                .checked_add(net.checked_abs().ok_or(ConcordatError::Overflow(
                    "declared pair contribution magnitude",
                ))?)
                .ok_or(ConcordatError::Overflow("declared pair contributions"))?;
        }
    }
    for (key, (debits, credits)) in consumed {
        let available = gross.get(&key).copied().unwrap_or_default();
        if debits > available.0 || credits > available.1 {
            return Err(ConcordatError::Input(format!(
                "declared pair contributions exceed the selected member population for entity {} account {:032x} unit {}",
                key.0.to_hex(),
                key.1,
                key.2
            )));
        }
    }
    let mut sorted: Vec<_> = pairs
        .iter()
        .filter(|pair| pair.entity_a_net != 0)
        .cloned()
        .collect();
    sorted.sort_by(|left, right| left.pair_code.cmp(&right.pair_code));
    Ok(sorted)
}

fn residual_pair_nets(
    nets: &BTreeMap<(Id128, u128, u32), i128>,
    pairs: &[MatchedIntercompanyPair],
) -> Result<BTreeMap<(Id128, u128, u32), i128>, ConcordatError> {
    let mut residual = nets.clone();
    for pair in pairs {
        for (entity, account, net) in [
            (pair.entity_a, pair.account_a, pair.entity_a_net),
            (pair.entity_b, pair.account_b, pair.entity_b_net),
        ] {
            let slot = residual.entry((entity, account, pair.unit_id)).or_default();
            *slot = slot
                .checked_sub(net)
                .ok_or(ConcordatError::Overflow("declared pair residual"))?;
        }
    }
    Ok(residual)
}

fn declared_pair_elimination(
    pair: &MatchedIntercompanyPair,
    accounts: &BTreeMap<u128, &Account>,
) -> Result<EliminationEntry, ConcordatError> {
    let mut entry = pair_elimination(pair, accounts)?;
    // A caller's key "GROUP" must not collide with the residual group entry.
    entry.code = format!("ELIM-IC-DECLARED-{}-U{}", pair.pair_code, pair.unit_id);
    Ok(entry)
}

fn opening_pair_eliminations(
    input: &ConsolidationInput,
    stock_pairs: &[MatchedIntercompanyPair],
    openings: &[OpeningIntercompanyPair],
    accounts: &BTreeMap<u128, &Account>,
    units: &[u32],
) -> Result<Vec<EliminationEntry>, ConcordatError> {
    if openings.is_empty() {
        return Ok(Vec::new());
    }
    let anchors: BTreeMap<_, _> = stock_pairs
        .iter()
        .map(|pair| (pair.pair_code.as_str(), pair))
        .collect();
    let gross: BTreeMap<_, _> = input
        .members
        .iter()
        .flat_map(|member| {
            member.balances.iter().map(move |balance| {
                (
                    (member.entity_id, balance.account_id, balance.unit_id),
                    (balance.debits, balance.credits),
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
    let mut consumed = BTreeMap::<(Id128, u128, u32), (i128, i128)>::new();
    let mut consume = |entity, account, unit, net: i128| -> Result<(), ConcordatError> {
        let row = consumed.entry((entity, account, unit)).or_default();
        let slot = if net >= 0 { &mut row.0 } else { &mut row.1 };
        *slot = slot
            .checked_add(
                net.checked_abs()
                    .ok_or(ConcordatError::Overflow("opening intercompany magnitude"))?,
            )
            .ok_or(ConcordatError::Overflow("opening intercompany population"))?;
        Ok(())
    };
    for pair in stock_pairs {
        consume(
            pair.entity_a,
            pair.account_a,
            pair.unit_id,
            pair.entity_a_net,
        )?;
        consume(
            pair.entity_b,
            pair.account_b,
            pair.unit_id,
            pair.entity_b_net,
        )?;
    }
    let mut seen = BTreeSet::new();
    let mut ordered: Vec<_> = openings.iter().collect();
    ordered.sort_by(|left, right| left.pair_code.cmp(&right.pair_code));
    let mut entries = Vec::new();
    for pair in ordered {
        let anchor = anchors.get(pair.pair_code.as_str()).ok_or_else(|| {
            ConcordatError::Input(format!(
                "opening pair `{}` has no original income-pair endpoints",
                pair.pair_code
            ))
        })?;
        if !seen.insert(pair.pair_code.as_str())
            || !units.contains(&pair.unit_id)
            || anchor.kind != IntercompanyPairKind::ReciprocalRevenueExpense
            || anchor.unit_id != pair.unit_id
            || anchor.entity_a != pair.entity_a
            || anchor.entity_b != pair.entity_b
            || anchor.account_a != pair.source_account_a
            || anchor.account_b != pair.source_account_b
            || pair.entity_a_net.checked_add(pair.entity_b_net) != Some(0)
        {
            return Err(ConcordatError::Input(format!(
                "opening pair `{}` must retain its unique reciprocal income-pair identity and exact opposite amounts",
                pair.pair_code
            )));
        }
        let mut legs = Vec::new();
        for (entity, source, carrying, net) in [
            (
                pair.entity_a,
                pair.source_account_a,
                pair.account_a,
                pair.entity_a_net,
            ),
            (
                pair.entity_b,
                pair.source_account_b,
                pair.account_b,
                pair.entity_b_net,
            ),
        ] {
            leaf_account(accounts, carrying, "opening intercompany")?;
            if carrying != source
                && (accounts[&carrying].account_type != 3 || reserved.contains(&carrying))
            {
                return Err(ConcordatError::Input(format!(
                    "opening pair `{}` must retain its nominal account or a distinct earned-equity leaf outside capital and minority accounts",
                    pair.pair_code
                )));
            }
            consume(entity, carrying, pair.unit_id, net)?;
            push_reversing_leg(&mut legs, entity, carrying, pair.unit_id, net)?;
        }
        if pair.entity_a_net != 0 {
            let entry = EliminationEntry {
                code: format!("ELIM-IC-OPENING-{}-U{}", pair.pair_code, pair.unit_id),
                description: format!(
                    "Prior income from reciprocal pair {} (source accounts {:032x}/{:032x}) at its retained reporting-currency carrying amounts",
                    pair.pair_code, pair.source_account_a, pair.source_account_b
                ),
                unit_id: pair.unit_id,
                legs,
            };
            if !entry.is_balanced() {
                return Err(ConcordatError::Input(
                    "opening intercompany elimination does not balance".into(),
                ));
            }
            entries.push(entry);
        }
    }
    for (key, (debits, credits)) in consumed {
        let available = gross.get(&key).copied().unwrap_or_default();
        if debits > available.0 || credits > available.1 {
            return Err(ConcordatError::Input(format!(
                "opening and current intercompany contributions exceed the selected member population for entity {} account {:032x} unit {}",
                key.0.to_hex(),
                key.1,
                key.2
            )));
        }
    }
    Ok(entries)
}

fn stock_attribution_eliminations(
    input: &ConsolidationInput,
    stock_pairs: &[MatchedIntercompanyPair],
    openings: &[OpeningIntercompanyPair],
    attributions: &[StockIntercompanyPair],
    accounts: &BTreeMap<u128, &Account>,
    units: &[u32],
) -> Result<Vec<EliminationEntry>, ConcordatError> {
    if attributions.is_empty() {
        return Ok(Vec::new());
    }
    let anchors: BTreeMap<_, _> = stock_pairs
        .iter()
        .map(|pair| (pair.pair_code.as_str(), pair))
        .collect();
    let opening_keys: BTreeSet<_> = openings
        .iter()
        .map(|pair| pair.pair_code.as_str())
        .collect();
    let gross: BTreeMap<_, _> = input
        .members
        .iter()
        .flat_map(|member| {
            member.balances.iter().map(move |balance| {
                (
                    (member.entity_id, balance.account_id, balance.unit_id),
                    (balance.debits, balance.credits),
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
    let mut consumed = BTreeMap::<(Id128, u128, u32), (i128, i128)>::new();
    let mut consume = |entity, account, unit, net: i128| -> Result<(), ConcordatError> {
        let row = consumed.entry((entity, account, unit)).or_default();
        let slot = if net >= 0 { &mut row.0 } else { &mut row.1 };
        *slot = slot
            .checked_add(net.checked_abs().ok_or(ConcordatError::Overflow(
                "attributed intercompany magnitude",
            ))?)
            .ok_or(ConcordatError::Overflow(
                "attributed intercompany population",
            ))?;
        Ok(())
    };
    // Check the complete joint population again after many-to-one mapping.
    // Separate validations could otherwise consume the same gross source twice.
    for pair in stock_pairs {
        consume(
            pair.entity_a,
            pair.account_a,
            pair.unit_id,
            pair.entity_a_net,
        )?;
        consume(
            pair.entity_b,
            pair.account_b,
            pair.unit_id,
            pair.entity_b_net,
        )?;
    }
    for pair in openings {
        consume(
            pair.entity_a,
            pair.account_a,
            pair.unit_id,
            pair.entity_a_net,
        )?;
        consume(
            pair.entity_b,
            pair.account_b,
            pair.unit_id,
            pair.entity_b_net,
        )?;
    }
    let mut ordered: Vec<_> = attributions.iter().collect();
    ordered.sort_by(|left, right| left.pair_code.cmp(&right.pair_code));
    let mut seen = BTreeSet::new();
    let mut entries = Vec::new();
    for pair in ordered {
        let anchor = anchors.get(pair.pair_code.as_str()).ok_or_else(|| {
            ConcordatError::Input(format!(
                "attributed stock pair `{}` has no original income-pair endpoints",
                pair.pair_code
            ))
        })?;
        let [left, right] = &pair.endpoints;
        let left_total = left
            .nominal_net
            .checked_add(left.retained_net)
            .ok_or(ConcordatError::Overflow("left attributed stock total"))?;
        let right_total = right
            .nominal_net
            .checked_add(right.retained_net)
            .ok_or(ConcordatError::Overflow("right attributed stock total"))?;
        if !seen.insert(pair.pair_code.as_str())
            || opening_keys.contains(pair.pair_code.as_str())
            || !units.contains(&pair.unit_id)
            || anchor.kind != IntercompanyPairKind::ReciprocalRevenueExpense
            || anchor.unit_id != pair.unit_id
            || anchor.entity_a != left.entity_id
            || anchor.entity_b != right.entity_id
            || anchor.account_a != left.source_account_id
            || anchor.account_b != right.source_account_id
            || anchor.entity_a_net != 0
            || anchor.entity_b_net != 0
            || left_total.checked_add(right_total) != Some(0)
        {
            return Err(ConcordatError::Input(format!(
                "attributed stock pair `{}` requires disjoint opening keys, zero ordinary stock, the original reciprocal income endpoints and exactly opposite complete stock totals",
                pair.pair_code
            )));
        }
        for endpoint in &pair.endpoints {
            match endpoint.retained_account_id {
                Some(account) => {
                    leaf_account(accounts, account, "attributed intercompany retained")?;
                    if accounts[&account].account_type != 3 || reserved.contains(&account) {
                        return Err(ConcordatError::Input(format!(
                            "attributed stock pair `{}` needs an earned-equity leaf outside capital, investment and minority accounts",
                            pair.pair_code
                        )));
                    }
                }
                None if endpoint.retained_net != 0 => {
                    return Err(ConcordatError::Input(
                        "an attributed retained amount requires its carrying account".into(),
                    ));
                }
                None => {}
            }
        }
        let mut legs = Vec::new();
        for (entity, account, net) in stock_portions(pair) {
            consume(entity, account, pair.unit_id, net)?;
            push_reversing_leg(&mut legs, entity, account, pair.unit_id, net)?;
        }
        // A closed original and a later reversal can have zero economic total
        // but nonzero opposite portions. Both still require elimination.
        if !legs.is_empty() {
            let entry = EliminationEntry {
                code: format!("ELIM-IC-STOCK-{}-U{}", pair.pair_code, pair.unit_id),
                description: format!(
                    "Complete reciprocal income-pair stock {} at its nominal and retained carrying accounts",
                    pair.pair_code
                ),
                unit_id: pair.unit_id,
                legs,
            };
            if !entry.is_balanced() {
                return Err(ConcordatError::Input(
                    "attributed intercompany stock elimination does not balance".into(),
                ));
            }
            entries.push(entry);
        }
    }
    for (key, (debits, credits)) in consumed {
        let available = gross.get(&key).copied().unwrap_or_default();
        if debits > available.0 || credits > available.1 {
            return Err(ConcordatError::Input(format!(
                "ordinary, opening and attributed intercompany stock exceed the mapped member population for entity {} account {:032x} unit {}",
                key.0.to_hex(),
                key.1,
                key.2
            )));
        }
    }
    Ok(entries)
}

type DeclaredPairInputs<'a> = (&'a [MatchedIntercompanyPair], &'a [MatchedIntercompanyPair]);

fn consolidate_inner(
    input: &ConsolidationInput,
    declared: Option<DeclaredPairInputs<'_>>,
    opening_pairs: &[OpeningIntercompanyPair],
    stock_attributions: &[StockIntercompanyPair],
) -> Result<ConsolidationRun, ConcordatError> {
    if input.members.is_empty() || input.members.len() > MAX_ENTITIES {
        return Err(ConcordatError::Input(
            "consolidation requires 1..=1024 member entities".into(),
        ));
    }
    if input.units.is_empty() {
        return Err(ConcordatError::Input(
            "consolidation requires at least one unit".into(),
        ));
    }
    let mut units = input.units.clone();
    units.sort_unstable();
    if units.windows(2).any(|w| w[0] == w[1]) {
        return Err(ConcordatError::Input(
            "duplicate unit in consolidation input".into(),
        ));
    }

    let accounts: BTreeMap<u128, &Account> = input.accounts.iter().map(|a| (a.id, a)).collect();
    if accounts.len() != input.accounts.len() {
        return Err(ConcordatError::Input(
            "duplicate account in consolidation input".into(),
        ));
    }

    let mut pair_accounts = BTreeSet::new();
    for pair in &input.intercompany_pairs {
        let acct_a = accounts.get(&pair.account_a).ok_or_else(|| {
            ConcordatError::Input(format!(
                "intercompany pair `{}` account_a {:032x} is unknown",
                pair.pair_code, pair.account_a
            ))
        })?;
        if !acct_a.is_leaf {
            return Err(ConcordatError::Input(format!(
                "intercompany pair `{}` account_a `{}` is a summary account",
                pair.pair_code, acct_a.code
            )));
        }
        let acct_b = accounts.get(&pair.account_b).ok_or_else(|| {
            ConcordatError::Input(format!(
                "intercompany pair `{}` account_b {:032x} is unknown",
                pair.pair_code, pair.account_b
            ))
        })?;
        if !acct_b.is_leaf {
            return Err(ConcordatError::Input(format!(
                "intercompany pair `{}` account_b `{}` is a summary account",
                pair.pair_code, acct_b.code
            )));
        }
        let kind_ok = match pair.kind {
            IntercompanyPairKind::ReciprocalReceivablePayable => {
                matches!(acct_a.account_type, 1 | 2) && matches!(acct_b.account_type, 1 | 2)
            }
            IntercompanyPairKind::ReciprocalRevenueExpense => {
                matches!(acct_a.account_type, 4 | 5) && matches!(acct_b.account_type, 4 | 5)
            }
        };
        if !kind_ok {
            return Err(ConcordatError::Input(format!(
                "intercompany pair `{}` account types (`{}` / `{}`) do not match {:?}",
                pair.pair_code, acct_a.code, acct_b.code, pair.kind
            )));
        }
        pair_accounts.insert(pair.account_a);
        pair_accounts.insert(pair.account_b);
        if let Some(diff_acct) = pair.difference_account {
            leaf_account(&accounts, diff_acct, "intercompany difference")?;
            if diff_acct == pair.account_a || diff_acct == pair.account_b {
                return Err(ConcordatError::Input(format!(
                    "intercompany pair `{}` difference account cannot equal account_a or account_b",
                    pair.pair_code
                )));
            }
            pair_accounts.insert(diff_acct);
        }
    }

    let member_nets = nets_of(&input.members, &accounts, &units, "the stock")?;
    let matched_pairs = match declared {
        Some((stock, _)) => declared_pairs(&input.members, stock, &accounts, &units)?,
        None => match_intercompany_pairs(&input.members, &input.intercompany_pairs, &units)?,
    };
    let known_entities: BTreeSet<Id128> = input.members.iter().map(|m| m.entity_id).collect();

    let group_accounts: BTreeSet<u128> = input.intercompany_accounts.iter().copied().collect();
    if group_accounts.len() != input.intercompany_accounts.len() {
        return Err(ConcordatError::Input(
            "duplicate intercompany account in consolidation input".into(),
        ));
    }
    for account_id in &group_accounts {
        let account = accounts.get(account_id).ok_or_else(|| {
            ConcordatError::Input(format!("intercompany account {account_id:032x} is unknown"))
        })?;
        if !account.is_leaf {
            return Err(ConcordatError::Input(format!(
                "intercompany account `{}` is a summary account",
                account.code
            )));
        }
        if !matches!(account.account_type, 1 | 2 | 4 | 5) {
            return Err(ConcordatError::Input(format!(
                "intercompany account `{}` is neither a balance-sheet (Asset, Liability) nor an income-statement (Revenue, Expense) account",
                account.code
            )));
        }
        if pair_accounts.contains(account_id) {
            return Err(ConcordatError::Input(format!(
                "intercompany account `{}` is both a group account and a declared pair's account",
                account.code
            )));
        }
    }

    // Validate the ownership graph upfront before running eliminations so
    // malformed account types or ownership/intercompany overlaps report
    // configuration errors rather than misleading elimination mismatches.
    let mut sorted_ownership: Vec<&OwnershipSpec> = input.ownership.iter().collect();
    sorted_ownership.sort_by(|a, b| {
        a.parent_entity
            .0
            .cmp(&b.parent_entity.0)
            .then(a.subsidiary_entity.0.cmp(&b.subsidiary_entity.0))
    });
    let attribution_order = ownership_attribution_order(&sorted_ownership, &known_entities)?;
    for spec in &sorted_ownership {
        leaf_account(&accounts, spec.investment_account_id, "investment")?;
        if accounts[&spec.investment_account_id].account_type != 1 {
            return Err(ConcordatError::Input(format!(
                "investment account `{}` must be an Asset account",
                accounts[&spec.investment_account_id].code
            )));
        }
        if group_accounts.contains(&spec.investment_account_id)
            || pair_accounts.contains(&spec.investment_account_id)
        {
            return Err(ConcordatError::Input(format!(
                "investment account `{}` cannot also be an intercompany account",
                accounts[&spec.investment_account_id].code
            )));
        }
        let mut seen_eq = BTreeSet::new();
        for &eq_acct in &spec.subsidiary_equity_account_ids {
            if !seen_eq.insert(eq_acct) {
                return Err(ConcordatError::Input(format!(
                    "duplicate subsidiary equity account {:032x} for subsidiary {}",
                    eq_acct,
                    spec.subsidiary_entity.to_hex()
                )));
            }
            leaf_account(&accounts, eq_acct, "subsidiary equity")?;
            if accounts[&eq_acct].account_type != 3 {
                return Err(ConcordatError::Input(format!(
                    "subsidiary equity account `{}` must be an Equity account",
                    accounts[&eq_acct].code
                )));
            }
            if group_accounts.contains(&eq_acct) || pair_accounts.contains(&eq_acct) {
                return Err(ConcordatError::Input(format!(
                    "subsidiary equity account `{}` cannot also be an intercompany account",
                    accounts[&eq_acct].code
                )));
            }
        }
        if let Some(nci_acct) = spec.nci_equity_account_id {
            leaf_account(&accounts, nci_acct, "NCI equity")?;
            if accounts[&nci_acct].account_type != 3 {
                return Err(ConcordatError::Input(format!(
                    "NCI equity account `{}` must be an Equity account",
                    accounts[&nci_acct].code
                )));
            }
            if seen_eq.contains(&nci_acct) {
                return Err(ConcordatError::Input(format!(
                    "NCI equity account `{}` cannot also be in subsidiary_equity_account_ids",
                    accounts[&nci_acct].code
                )));
            }
            if group_accounts.contains(&nci_acct) || pair_accounts.contains(&nci_acct) {
                return Err(ConcordatError::Input(format!(
                    "NCI equity account `{}` cannot also be an intercompany account",
                    accounts[&nci_acct].code
                )));
            }
        }
        if let Some(income_acct) = spec.nci_income_account_id {
            leaf_account(&accounts, income_acct, "NCI income")?;
            if !is_earnings(accounts[&income_acct]) {
                return Err(ConcordatError::Input(format!(
                    "NCI income account `{}` must be a Revenue or Expense account",
                    accounts[&income_acct].code
                )));
            }
            if group_accounts.contains(&income_acct) || pair_accounts.contains(&income_acct) {
                return Err(ConcordatError::Input(format!(
                    "NCI income account `{}` cannot also be an intercompany account",
                    accounts[&income_acct].code
                )));
            }
        }
    }

    // The balance sheet's eliminations, from the members' stock.
    let mut eliminations = Vec::new();
    for pair in &matched_pairs {
        eliminations.push(if declared.is_some() {
            declared_pair_elimination(pair, &accounts)?
        } else {
            pair_elimination(pair, &accounts)?
        });
    }
    if let Some((stock, _)) = declared {
        eliminations.extend(opening_pair_eliminations(
            input,
            stock,
            opening_pairs,
            &accounts,
            &units,
        )?);
        eliminations.extend(stock_attribution_eliminations(
            input,
            stock,
            opening_pairs,
            stock_attributions,
            &accounts,
            &units,
        )?);
    }
    let group_residual = if declared.is_some() {
        let mut residual = residual_pair_nets(&member_nets, &matched_pairs)?;
        for pair in opening_pairs {
            for (entity, account, net) in [
                (pair.entity_a, pair.account_a, pair.entity_a_net),
                (pair.entity_b, pair.account_b, pair.entity_b_net),
            ] {
                let slot = residual.entry((entity, account, pair.unit_id)).or_default();
                *slot = slot
                    .checked_sub(net)
                    .ok_or(ConcordatError::Overflow("opening pair residual"))?;
            }
        }
        for pair in stock_attributions {
            for (entity, account, net) in stock_portions(pair) {
                let slot = residual.entry((entity, account, pair.unit_id)).or_default();
                *slot = slot
                    .checked_sub(net)
                    .ok_or(ConcordatError::Overflow("attributed stock pair residual"))?;
            }
        }
        Some(residual)
    } else {
        None
    };
    for &unit_id in &units {
        eliminations.extend(group_elimination(
            group_residual.as_ref().unwrap_or(&member_nets),
            &group_accounts,
            &accounts,
            unit_id,
            &[true, false],
        )?);
    }

    // Derive investment-vs-capital eliminations and the NCI's shares.
    // Validate acquisition allocations up front and remove any pre-acquisition
    // subsidiary equity adjustments from the post-acquisition NCI reserve basis.
    let mut nci_adjusted_nets: Option<BTreeMap<(Id128, u128, u32), i128>> = None;
    for spec in &sorted_ownership {
        let Some(alloc) = &spec.acquisition_allocation else {
            continue;
        };
        if !units.contains(&alloc.unit_id) {
            return Err(ConcordatError::Input(format!(
                "acquisition allocation for subsidiary {} names unit {} outside the consolidation units",
                spec.subsidiary_entity.to_hex(),
                alloc.unit_id
            )));
        }
        if alloc.evidence_oid == Oid([0; 32]) {
            return Err(ConcordatError::Input(format!(
                "acquisition allocation for subsidiary {} lacks a bound evidence document OID",
                spec.subsidiary_entity.to_hex()
            )));
        }
        if alloc.consideration_mantissa <= 0 || alloc.historical_equity_mantissa <= 0 {
            return Err(ConcordatError::Input(format!(
                "acquisition allocation for subsidiary {} requires positive consideration and historical equity",
                spec.subsidiary_entity.to_hex()
            )));
        }
        if alloc.goodwill_mantissa < 0 {
            return Err(ConcordatError::Input(format!(
                "acquisition allocation for subsidiary {} cannot carry negative goodwill ({})",
                spec.subsidiary_entity.to_hex(),
                alloc.goodwill_mantissa
            )));
        }
        if let Some(gw_acct) = alloc.goodwill_account_id {
            leaf_account(&accounts, gw_acct, "goodwill")?;
            let gw = accounts[&gw_acct];
            if gw.account_type != 1 {
                return Err(ConcordatError::Input(format!(
                    "goodwill account `{}` must be an Asset leaf account",
                    gw.code
                )));
            }
        } else if alloc.goodwill_mantissa > 0 {
            return Err(ConcordatError::Input(format!(
                "acquisition allocation for subsidiary {} has positive goodwill {} without goodwill_account_id",
                spec.subsidiary_entity.to_hex(),
                alloc.goodwill_mantissa
            )));
        }
        for comp in &alloc.components {
            if comp.mantissa <= 0 || !matches!(comp.side, 0 | 1) || comp.label.trim().is_empty() {
                return Err(ConcordatError::Input(format!(
                    "acquisition allocation component for subsidiary {} requires side 0|1, positive mantissa, and non-empty label",
                    spec.subsidiary_entity.to_hex()
                )));
            }
            if comp.entity_id != spec.parent_entity && comp.entity_id != spec.subsidiary_entity {
                return Err(ConcordatError::Input(format!(
                    "acquisition allocation component `{}` targets entity {} outside the parent/subsidiary link",
                    comp.label,
                    comp.entity_id.to_hex()
                )));
            }
            leaf_account(
                &accounts,
                comp.account_id,
                "acquisition allocation component",
            )?;
            let acct = accounts[&comp.account_id];
            if comp.account_id == spec.investment_account_id
                || spec
                    .subsidiary_equity_account_ids
                    .contains(&comp.account_id)
                || spec.nci_equity_account_id == Some(comp.account_id)
                || alloc.goodwill_account_id == Some(comp.account_id)
            {
                return Err(ConcordatError::Input(format!(
                    "acquisition allocation component `{}` cannot overlap investment, contributed capital, NCI, or goodwill accounts",
                    comp.label
                )));
            }
            if spec.ownership_bps < 10_000
                && comp.entity_id == spec.subsidiary_entity
                && acct.account_type == 3
            {
                let adjusted = nci_adjusted_nets.get_or_insert_with(|| member_nets.clone());
                let delta = if comp.side == 0 {
                    comp.mantissa
                } else {
                    comp.mantissa.checked_neg().ok_or(ConcordatError::Overflow(
                        "acquisition component reserve adjustment",
                    ))?
                };
                let slot = adjusted
                    .entry((comp.entity_id, comp.account_id, alloc.unit_id))
                    .or_insert(0);
                *slot = slot.checked_add(delta).ok_or(ConcordatError::Overflow(
                    "acquisition component reserve sum",
                ))?;
            }
        }
    }
    let mut attribution_remaining = MAX_NCI_ATTRIBUTION_CELLS;
    let stock_attribution = attribute_nci(
        nci_adjusted_nets.as_ref().unwrap_or(&member_nets),
        &accounts,
        &attribution_order,
        true,
        &mut attribution_remaining,
    )?;
    let mut nci_recognized_by_unit: BTreeMap<u32, i128> = BTreeMap::new();
    let mut eliminated_sub_equity_by_unit: BTreeMap<u32, i128> = BTreeMap::new();
    // Equity impact (credit-normal) of the NCI allocations' debits: the
    // reserves they reclassify and the unclosed earnings they charge.
    let mut nci_allocated_by_unit: BTreeMap<u32, i128> = BTreeMap::new();
    // (parent, investment account, unit) -> (sum of controlling shares, subsidiaries):
    // one account may carry a parent's investments in several subsidiaries.
    let mut investment_expected: BTreeMap<(Id128, u128, u32), (i128, Vec<Id128>)> = BTreeMap::new();
    let mut recognize = |unit_id: u32, nci: i128, allocated: i128| -> Result<(), ConcordatError> {
        let total = nci_recognized_by_unit.entry(unit_id).or_insert(0);
        *total = total
            .checked_add(nci)
            .ok_or(ConcordatError::Overflow("nci total"))?;
        let impact = nci_allocated_by_unit.entry(unit_id).or_insert(0);
        *impact = impact
            .checked_sub(allocated)
            .ok_or(ConcordatError::Overflow("nci allocation total"))?;
        Ok(())
    };

    for spec in &sorted_ownership {
        for &unit_id in &units {
            let expected = investment_expected
                .entry((spec.parent_entity, spec.investment_account_id, unit_id))
                .or_insert((0, Vec::new()));
            expected.1.push(spec.subsidiary_entity);
            let mut sub_equity_credit = 0i128;
            let mut legs = Vec::new();
            for &eq_acct in &spec.subsidiary_equity_account_ids {
                let net = member_nets
                    .get(&(spec.subsidiary_entity, eq_acct, unit_id))
                    .copied()
                    .unwrap_or(0);
                // Equity is credit-normal: credit balance is `-net`.
                let credit_bal = net
                    .checked_neg()
                    .ok_or(ConcordatError::Overflow("subsidiary equity negation"))?;
                sub_equity_credit = sub_equity_credit
                    .checked_add(credit_bal)
                    .ok_or(ConcordatError::Overflow("subsidiary equity sum"))?;
                // Eliminate subsidiary equity account (debit if credit_bal > 0).
                push_reversing_leg(&mut legs, spec.subsidiary_entity, eq_acct, unit_id, net)?;
            }
            // The NCI also owns its share of the subsidiary's equity outside
            // its capital: its reserves, and its earnings not yet closed.
            let mut allocations = Vec::new();
            if spec.ownership_bps < 10_000 {
                if let Some((entry, share)) =
                    nci_reserves_allocation(spec, &stock_attribution.reserves, &accounts, unit_id)?
                {
                    allocations.push(entry);
                    recognize(unit_id, share, share)?;
                }
                let share = stock_attribution
                    .earnings
                    .get(&(spec.subsidiary_entity, unit_id))
                    .copied()
                    .unwrap_or(0);
                if share != 0 {
                    allocations.push(nci_allocation(
                        spec,
                        &accounts,
                        unit_id,
                        share,
                        "unclosed earnings",
                    )?);
                    recognize(unit_id, share, share)?;
                }
            }
            let active_alloc = spec
                .acquisition_allocation
                .as_ref()
                .filter(|alloc| alloc.unit_id == unit_id);
            if legs.is_empty() && active_alloc.is_none() {
                eliminations.extend(allocations);
                continue;
            }
            let controlling_share =
                round_bps_share(sub_equity_credit, spec.ownership_bps, spec.rounding_law)?;
            let nci_share = sub_equity_credit
                .checked_sub(controlling_share)
                .ok_or(ConcordatError::Overflow("nci share subtraction"))?;
            let mut extra_equity_impact = 0i128;
            let eliminated_investment = if let Some(alloc) = active_alloc {
                if sub_equity_credit != alloc.historical_equity_mantissa {
                    return Err(ConcordatError::Input(format!(
                        "acquisition allocation for subsidiary {} binds historical equity {}, but live contributed capital in unit {} is {}",
                        spec.subsidiary_entity.to_hex(),
                        alloc.historical_equity_mantissa,
                        unit_id,
                        sub_equity_credit
                    )));
                }
                let mut ordered_components: Vec<&AcquisitionAllocationComponent> =
                    alloc.components.iter().collect();
                ordered_components.sort_by(|a, b| {
                    a.entity_id
                        .cmp(&b.entity_id)
                        .then(a.account_id.cmp(&b.account_id))
                        .then(a.side.cmp(&b.side))
                        .then(a.label.cmp(&b.label))
                });
                let mut components_net_debit = 0i128;
                for comp in ordered_components {
                    let signed_debit = if comp.side == 0 {
                        legs.push(EliminationLeg {
                            entity_id: comp.entity_id,
                            account_id: comp.account_id,
                            unit_id,
                            debits: comp.mantissa,
                            credits: 0,
                        });
                        comp.mantissa
                    } else {
                        legs.push(EliminationLeg {
                            entity_id: comp.entity_id,
                            account_id: comp.account_id,
                            unit_id,
                            debits: 0,
                            credits: comp.mantissa,
                        });
                        comp.mantissa
                            .checked_neg()
                            .ok_or(ConcordatError::Overflow("acquisition component credit"))?
                    };
                    components_net_debit = components_net_debit
                        .checked_add(signed_debit)
                        .ok_or(ConcordatError::Overflow("acquisition components sum"))?;
                    if matches!(accounts[&comp.account_id].account_type, 3..=5) {
                        let credit_delta = signed_debit
                            .checked_neg()
                            .ok_or(ConcordatError::Overflow("acquisition equity delta"))?;
                        extra_equity_impact = extra_equity_impact
                            .checked_add(credit_delta)
                            .ok_or(ConcordatError::Overflow("acquisition equity sum"))?;
                    }
                }
                let excess = alloc
                    .consideration_mantissa
                    .checked_sub(controlling_share)
                    .ok_or(ConcordatError::Overflow("acquisition excess"))?;
                let allocated = components_net_debit
                    .checked_add(alloc.goodwill_mantissa)
                    .ok_or(ConcordatError::Overflow("acquisition allocated total"))?;
                if allocated != excess {
                    return Err(ConcordatError::Input(format!(
                        "acquisition allocation for subsidiary {} does not balance: consideration {} - controlling share {} = {}, but components net debit {} + goodwill {} = {}",
                        spec.subsidiary_entity.to_hex(),
                        alloc.consideration_mantissa,
                        controlling_share,
                        excess,
                        components_net_debit,
                        alloc.goodwill_mantissa,
                        allocated
                    )));
                }
                if alloc.goodwill_mantissa > 0 {
                    let gw_acct = alloc.goodwill_account_id.ok_or_else(|| {
                        ConcordatError::Input(
                            "positive goodwill requires goodwill_account_id".into(),
                        )
                    })?;
                    legs.push(EliminationLeg {
                        entity_id: spec.parent_entity,
                        account_id: gw_acct,
                        unit_id,
                        debits: alloc.goodwill_mantissa,
                        credits: 0,
                    });
                }
                alloc.consideration_mantissa
            } else {
                controlling_share
            };
            // Credit parent's investment account by `eliminated_investment`
            // (`controlling_share` for equal-capital, or `consideration_mantissa`
            // under an evidence-bound acquisition allocation); the parent's
            // investment balance is proved against the sum once every link is derived.
            let expected = investment_expected
                .get_mut(&(spec.parent_entity, spec.investment_account_id, unit_id))
                .ok_or(ConcordatError::Overflow("investment expectation"))?;
            expected.0 = expected
                .0
                .checked_add(eliminated_investment)
                .ok_or(ConcordatError::Overflow("expected controlling equity"))?;
            push_reversing_leg(
                &mut legs,
                spec.parent_entity,
                spec.investment_account_id,
                unit_id,
                eliminated_investment,
            )?;
            if nci_share != 0 {
                let nci_acct = spec.nci_equity_account_id.ok_or_else(|| {
                    ConcordatError::Input(format!(
                        "subsidiary {} has ownership {} bps (< 10000) and non-zero NCI {nci_share}, so nci_equity_account_id is required",
                        spec.subsidiary_entity.to_hex(),
                        spec.ownership_bps
                    ))
                })?;
                // Credit the NCI with its share of the capital.
                push_reversing_leg(
                    &mut legs,
                    spec.subsidiary_entity,
                    nci_acct,
                    unit_id,
                    nci_share,
                )?;
                recognize(unit_id, nci_share, 0)?;
            }
            let entry_elim = eliminated_sub_equity_by_unit.entry(unit_id).or_insert(0);
            *entry_elim = entry_elim
                .checked_sub(sub_equity_credit)
                .and_then(|v| v.checked_add(extra_equity_impact))
                .ok_or(ConcordatError::Overflow("eliminated sub equity total"))?;

            let entry = EliminationEntry {
                code: format!("ELIM-EQ-{}-U{}", spec.subsidiary_entity.to_hex(), unit_id),
                description: format!(
                    "Eliminate investment in subsidiary {} ({} bps) against subsidiary equity",
                    spec.subsidiary_entity.to_hex(),
                    spec.ownership_bps
                ),
                unit_id,
                legs,
            };
            if !entry.is_balanced() {
                return Err(ConcordatError::Input(format!(
                    "derived equity elimination `{}` is not balanced",
                    entry.code
                )));
            }
            eliminations.push(entry);
            eliminations.extend(allocations);
        }
    }
    for (&(parent_entity, investment_account_id, unit_id), (expected, subsidiaries)) in
        &investment_expected
    {
        let investment_balance = member_nets
            .get(&(parent_entity, investment_account_id, unit_id))
            .copied()
            .unwrap_or(0);
        if investment_balance != *expected {
            return Err(ConcordatError::InvestmentEquityMismatch {
                parent_entity,
                investment_account_id,
                subsidiaries: subsidiaries.clone(),
                unit_id,
                investment_balance,
                expected_controlling_equity: *expected,
            });
        }
    }

    // Aggregate endpoints and role accounts net to zero. Individually
    // declared transactions may share ordinary accounts with external balances.
    let consolidated_totals = totals_with(&input.members, &eliminations)?;
    eliminated_to_zero(
        &consolidated_totals,
        matched_pairs
            .iter()
            .filter(|_| declared.is_none())
            .flat_map(|p| [(p.account_a, p.unit_id), (p.account_b, p.unit_id)])
            .chain(
                group_accounts
                    .iter()
                    .flat_map(|a| units.iter().map(move |u| (*a, *u))),
            ),
    )?;

    // The income statement's eliminations, from the members' activity.
    let income = &input.income;
    let income_nets = nets_of(&income.members, &accounts, &units, "the activity")?;
    let income_entities: BTreeSet<Id128> = income.members.iter().map(|m| m.entity_id).collect();
    if income_entities != known_entities || income.members.len() != input.members.len() {
        return Err(ConcordatError::Input(
            "the income statement's members must be the consolidation's members".into(),
        ));
    }
    if income.effective_from > input.effective_through || income.periods.is_empty() {
        return Err(ConcordatError::Input(
            "the income statement needs its periods and an effective_from no later than effective_through".into(),
        ));
    }
    let income_pairs: Vec<IntercompanyPairSpec> = input
        .intercompany_pairs
        .iter()
        .filter(|p| p.kind == IntercompanyPairKind::ReciprocalRevenueExpense)
        .cloned()
        .collect();
    let income_matched = match declared {
        Some((_, pairs)) => declared_pairs(&income.members, pairs, &accounts, &units)?,
        None => match_intercompany_pairs(&income.members, &income_pairs, &units)?,
    };
    let mut income_eliminations = Vec::new();
    for pair in &income_matched {
        income_eliminations.push(if declared.is_some() {
            declared_pair_elimination(pair, &accounts)?
        } else {
            pair_elimination(pair, &accounts)?
        });
    }
    let income_group_residual = if declared.is_some() {
        Some(residual_pair_nets(&income_nets, &income_matched)?)
    } else {
        None
    };
    for &unit_id in &units {
        income_eliminations.extend(group_elimination(
            income_group_residual.as_ref().unwrap_or(&income_nets),
            &group_accounts,
            &accounts,
            unit_id,
            &[false],
        )?);
    }
    let income_attribution = attribute_nci(
        &income_nets,
        &accounts,
        &attribution_order,
        false,
        &mut attribution_remaining,
    )?;
    for spec in &sorted_ownership {
        if spec.ownership_bps >= 10_000 {
            continue;
        }
        for &unit_id in &units {
            let share = income_attribution
                .earnings
                .get(&(spec.subsidiary_entity, unit_id))
                .copied()
                .unwrap_or(0);
            if share != 0 {
                income_eliminations.push(nci_allocation(
                    spec,
                    &accounts,
                    unit_id,
                    share,
                    "earnings for the period",
                )?);
            }
        }
    }
    let income_totals = totals_with(&income.members, &income_eliminations)?;
    eliminated_to_zero(
        &income_totals,
        income_matched
            .iter()
            .filter(|_| declared.is_none())
            .flat_map(|p| [(p.account_a, p.unit_id), (p.account_b, p.unit_id)])
            .chain(
                group_accounts
                    .iter()
                    .filter(|a| is_earnings(accounts[*a]))
                    .flat_map(|a| units.iter().map(move |u| (*a, *u))),
            ),
    )?;

    let bs_def = StatementDefinition::embedded("balance-sheet")?;
    let is_def = StatementDefinition::embedded("income-statement")?;
    let statement_input = |effective_from, periods: &[String], balances| StatementInput {
        book_id: input.consolidation_book_id,
        branch_id: input.branch_id,
        known_at: input.known_at,
        accounts: input.accounts.clone(),
        units: units.clone(),
        columns: vec![ColumnInput {
            label: input.period.clone(),
            periods: periods.to_vec(),
            effective_from,
            effective_through: input.effective_through,
            balances,
        }],
    };
    let balance_sheet = evaluate(
        &bs_def,
        &statement_input(
            None,
            std::slice::from_ref(&input.period),
            balances_of(consolidated_totals),
        ),
    )?;
    let income_statement = evaluate(
        &is_def,
        &statement_input(
            Some(income.effective_from),
            &income.periods,
            balances_of(income_totals),
        ),
    )?;

    // Compute per-entity standalone total equity (Equity + Revenue - Expense, credit-normal)
    // and verify the FA-INV-13 consolidated equity conservation law per unit.
    let subsidiary_ids: BTreeSet<Id128> = sorted_ownership
        .iter()
        .map(|s| s.subsidiary_entity)
        .collect();

    // Net P&L / difference impact of intercompany eliminations per unit.
    let ic_equity_impact = |unit_id: u32| -> Result<i128, ConcordatError> {
        let mut total = 0i128;
        for elim in &eliminations {
            if elim.unit_id != unit_id || !elim.code.starts_with("ELIM-IC-") {
                continue;
            }
            for leg in &elim.legs {
                let acct_type = accounts[&leg.account_id].account_type;
                if matches!(acct_type, 3..=5) {
                    let net = checked_net(leg.debits, leg.credits)?;
                    let credit_contribution = net
                        .checked_neg()
                        .ok_or(ConcordatError::Overflow("ic equity impact"))?;
                    total = total
                        .checked_add(credit_contribution)
                        .ok_or(ConcordatError::Overflow("ic equity impact sum"))?;
                }
            }
        }
        Ok(total)
    };

    let mut equity_reconciliations = Vec::with_capacity(units.len());
    for &unit_id in &units {
        let mut parent_total_equity = 0i128;
        let mut subsidiaries_total_equity = 0i128;
        for member in &input.members {
            let eq = entity_total_equity(&member_nets, &accounts, member.entity_id, unit_id)?;
            if subsidiary_ids.contains(&member.entity_id) {
                subsidiaries_total_equity = subsidiaries_total_equity
                    .checked_add(eq)
                    .ok_or(ConcordatError::Overflow("subsidiaries_total_equity"))?;
            } else {
                parent_total_equity = parent_total_equity
                    .checked_add(eq)
                    .ok_or(ConcordatError::Overflow("parent_total_equity"))?;
            }
        }
        let nci_eq = nci_recognized_by_unit.get(&unit_id).copied().unwrap_or(0);
        let sub_eq_elim = eliminated_sub_equity_by_unit
            .get(&unit_id)
            .copied()
            .unwrap_or(0);
        let ic_eq_elim = ic_equity_impact(unit_id)?;
        let nci_alloc = nci_allocated_by_unit.get(&unit_id).copied().unwrap_or(0);
        let equity_eliminations = sub_eq_elim
            .checked_add(ic_eq_elim)
            .and_then(|v| v.checked_add(nci_alloc))
            .ok_or(ConcordatError::Overflow("equity_eliminations"))?;

        let expected_consolidated_equity = parent_total_equity
            .checked_add(subsidiaries_total_equity)
            .and_then(|v| v.checked_add(equity_eliminations))
            .and_then(|v| v.checked_add(nci_eq))
            .ok_or(ConcordatError::Overflow("expected_consolidated_equity"))?;

        let actual_consolidated_equity = balance_sheet
            .lines
            .iter()
            .find(|l| l.code == "total_equity" && l.unit_id == unit_id)
            .map(|l| l.amounts[0])
            .ok_or_else(|| {
                ConcordatError::Input("consolidated balance sheet missing total_equity line".into())
            })?;

        if expected_consolidated_equity != actual_consolidated_equity {
            return Err(ConcordatError::EquityReconciliationFailure {
                unit_id,
                expected_consolidated_equity,
                actual_consolidated_equity,
            });
        }

        let controlling_interest_equity = actual_consolidated_equity
            .checked_sub(nci_eq)
            .ok_or(ConcordatError::Overflow("controlling_interest_equity"))?;

        equity_reconciliations.push(ConsolidatedEquityReconciliation {
            unit_id,
            parent_total_equity,
            subsidiaries_total_equity,
            equity_eliminations,
            non_controlling_interest_equity: nci_eq,
            controlling_interest_equity,
            consolidated_total_equity: actual_consolidated_equity,
        });
    }

    Ok(ConsolidationRun {
        consolidation_book_id: input.consolidation_book_id,
        branch_id: input.branch_id,
        known_at: input.known_at,
        period: input.period.clone(),
        matched_pairs,
        eliminations,
        income_eliminations,
        equity_reconciliations,
        balance_sheet,
        income_statement,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_time::DateDay;

    fn account(id: u128, code: &str, name: &str, account_type: u8) -> Account {
        Account {
            id,
            code: code.into(),
            name: name.into(),
            account_type,
            is_leaf: true,
        }
    }

    fn bal(account_id: u128, unit_id: u32, debits: i128, credits: i128) -> AccountBalance {
        AccountBalance {
            account_id,
            unit_id,
            debits,
            credits,
        }
    }

    fn consolidation_chart() -> Vec<Account> {
        vec![
            account(1000, "1000", "Cash", 1),
            account(1300, "1300", "Intercompany Due From Sub", 1),
            account(1500, "1500", "Investment in Subsidiary", 1),
            account(2000, "2000", "Accounts Payable", 2),
            account(2300, "2300", "Intercompany Due To Parent", 2),
            account(3000, "3000", "Common Stock", 3),
            account(3100, "3100", "Subsidiary Common Stock", 3),
            account(3200, "3200", "Non-Controlling Interest", 3),
            account(4000, "4000", "External Revenue", 4),
            account(4300, "4300", "Intercompany Revenue", 4),
            account(5000, "5000", "Operating Expense", 5),
            account(5300, "5300", "Intercompany Expense", 5),
            account(5400, "5400", "Intercompany FX Difference", 5),
            account(5900, "5900", "Net Income Attributable to NCI", 5),
        ]
    }

    fn disjoint_intercompany_pairs_input() -> ConsolidationInput {
        let member = |id, balances| EntityMemberInput {
            entity_id: Id128([id; 16]),
            book_id: Id128([0x10; 16]),
            known_at: 42,
            balances,
        };
        let members = vec![
            member(1, vec![bal(1300, 1, 100, 0), bal(1000, 1, 0, 100)]),
            member(2, vec![bal(1000, 1, 100, 0), bal(2300, 1, 0, 100)]),
            member(3, vec![bal(1000, 1, 100, 0), bal(2300, 1, 0, 100)]),
            member(4, vec![bal(1300, 1, 100, 0), bal(1000, 1, 0, 100)]),
        ];
        let pair = |code: &str, a, b| IntercompanyPairSpec {
            pair_code: code.into(),
            kind: IntercompanyPairKind::ReciprocalReceivablePayable,
            entity_a: Id128([a; 16]),
            account_a: 1300,
            entity_b: Id128([b; 16]),
            account_b: 2300,
            difference_account: None,
            max_fx_residual: 0,
        };
        ConsolidationInput {
            consolidation_book_id: Id128([0x20; 16]),
            branch_id: Id128::TRUNK,
            known_at: 42,
            period: "FY2026-P03".into(),
            effective_through: DateDay(90),
            accounts: consolidation_chart(),
            units: vec![1],
            members: members.clone(),
            intercompany_pairs: vec![pair("pair-a", 1, 2), pair("pair-b", 4, 3)],
            intercompany_accounts: vec![],
            ownership: vec![],
            income: IncomeInput {
                periods: vec!["FY2026-P03".into()],
                effective_from: DateDay(60),
                members,
            },
        }
    }

    fn declared_pair(code: &str, a: u8, b: u8, amount: i128) -> MatchedIntercompanyPair {
        MatchedIntercompanyPair {
            pair_code: code.into(),
            kind: IntercompanyPairKind::ReciprocalReceivablePayable,
            unit_id: 1,
            entity_a: Id128([a; 16]),
            account_a: 1300,
            entity_a_net: amount,
            entity_b: Id128([b; 16]),
            account_b: 2300,
            entity_b_net: amount.checked_neg().unwrap(),
            difference_leg: None,
        }
    }

    #[test]
    fn prior_income_pair_openings_are_excluded_from_group_role_residuals() {
        let mut input = disjoint_intercompany_pairs_input();
        input.members.truncate(2);
        input.members[0].balances = vec![bal(1000, 1, 100, 0), bal(4300, 1, 0, 100)];
        input.members[1].balances = vec![bal(1000, 1, 0, 100), bal(5300, 1, 100, 0)];
        input.income.members = input.members.clone();
        for member in &mut input.income.members {
            member.balances.clear();
        }
        input.intercompany_pairs.clear();
        input.intercompany_accounts = vec![4300, 5300];
        let pair = MatchedIntercompanyPair {
            pair_code: "prior-fee".into(),
            kind: IntercompanyPairKind::ReciprocalRevenueExpense,
            unit_id: 1,
            entity_a: Id128([1; 16]),
            account_a: 4300,
            entity_a_net: 0,
            entity_b: Id128([2; 16]),
            account_b: 5300,
            entity_b_net: 0,
            difference_leg: None,
        };
        let opening = OpeningIntercompanyPair {
            pair_code: pair.pair_code.clone(),
            unit_id: pair.unit_id,
            entity_a: pair.entity_a,
            source_account_a: pair.account_a,
            account_a: pair.account_a,
            entity_a_net: -100,
            entity_b: pair.entity_b,
            source_account_b: pair.account_b,
            account_b: pair.account_b,
            entity_b_net: 100,
        };
        let run = consolidate_declared_with_openings(&input, &[pair], &[], &[opening]).unwrap();
        assert!(run.matched_pairs.is_empty());
        assert_eq!(run.eliminations.len(), 1);
        assert_eq!(run.eliminations[0].code, "ELIM-IC-OPENING-prior-fee-U1");
        assert!(run.eliminations[0].is_balanced());
        assert!(run.income_eliminations.is_empty());
        assert_eq!(group_line(&run.income_statement, "net_income"), 0);
        assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
    }

    #[test]
    fn attributed_stock_is_excluded_from_role_residuals_and_shares_mapped_gross_coverage() {
        let mut input = disjoint_intercompany_pairs_input();
        input.members.truncate(2);
        input
            .accounts
            .push(account(3400, "3400", "Retained earnings", 3));
        input.members[0].balances = vec![bal(1000, 1, 100, 0), bal(4300, 1, 0, 100)];
        input.members[1].balances = vec![
            bal(1000, 1, 0, 100),
            bal(5300, 1, 100, 100),
            bal(3400, 1, 100, 0),
        ];
        input.income.members = input.members.clone();
        input.income.members[0].balances = vec![bal(4300, 1, 0, 100)];
        input.income.members[1].balances = vec![bal(5300, 1, 100, 0)];
        input.intercompany_pairs.clear();
        input.intercompany_accounts = vec![4300, 5300];
        let anchor = MatchedIntercompanyPair {
            pair_code: "fee".into(),
            kind: IntercompanyPairKind::ReciprocalRevenueExpense,
            unit_id: 1,
            entity_a: Id128([1; 16]),
            account_a: 4300,
            entity_a_net: 0,
            entity_b: Id128([2; 16]),
            account_b: 5300,
            entity_b_net: 0,
            difference_leg: None,
        };
        let income = MatchedIntercompanyPair {
            entity_a_net: -100,
            entity_b_net: 100,
            ..anchor.clone()
        };
        let attributed = StockIntercompanyPair {
            pair_code: anchor.pair_code.clone(),
            unit_id: 1,
            endpoints: [
                StockIntercompanyEndpoint {
                    entity_id: anchor.entity_a,
                    source_account_id: 4300,
                    retained_account_id: None,
                    nominal_net: -100,
                    retained_net: 0,
                },
                StockIntercompanyEndpoint {
                    entity_id: anchor.entity_b,
                    source_account_id: 5300,
                    retained_account_id: Some(3400),
                    nominal_net: 0,
                    retained_net: 100,
                },
            ],
        };
        let run = consolidate_declared_with_stock_attribution(
            &input,
            std::slice::from_ref(&anchor),
            std::slice::from_ref(&income),
            &[],
            std::slice::from_ref(&attributed),
        )
        .unwrap();
        assert_eq!(run.eliminations.len(), 1);
        assert_eq!(run.eliminations[0].code, "ELIM-IC-STOCK-fee-U1");
        assert!(run.eliminations[0].is_balanced());
        assert_eq!(run.income_eliminations.len(), 1);
        assert_eq!(run.income_eliminations[0].code, "ELIM-IC-DECLARED-fee-U1");
        assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
        assert_eq!(group_line(&run.income_statement, "net_income"), 0);

        let missing_income = consolidate_declared_with_stock_attribution(
            &input,
            std::slice::from_ref(&anchor),
            &[],
            &[],
            std::slice::from_ref(&attributed),
        )
        .unwrap_err()
        .to_string();
        assert!(missing_income.contains("same pair in the current income population"));

        let prior = MatchedIntercompanyPair {
            pair_code: "prior-fee".into(),
            ..anchor.clone()
        };
        let opening = OpeningIntercompanyPair {
            pair_code: prior.pair_code.clone(),
            unit_id: 1,
            entity_a: anchor.entity_a,
            source_account_a: 4300,
            account_a: 4300,
            entity_a_net: -100,
            entity_b: anchor.entity_b,
            source_account_b: 5300,
            account_b: 3400,
            entity_b_net: 100,
        };
        let error = consolidate_declared_with_stock_attribution(
            &input,
            &[anchor, prior],
            &[income],
            &[opening],
            &[attributed],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("ordinary, opening and attributed intercompany stock exceed the mapped member population"), "{error}");
    }

    #[test]
    fn declared_pairs_share_endpoints_and_role_residuals_are_eliminated_once() {
        let mut input = disjoint_intercompany_pairs_input();
        input.intercompany_pairs.clear();
        input.intercompany_accounts = vec![1300, 2300];
        input.members.truncate(3);
        input.members[0].balances = vec![bal(1300, 1, 250, 0), bal(1000, 1, 0, 250)];
        input.members[1].balances = vec![bal(1000, 1, 150, 0), bal(2300, 1, 0, 150)];
        input.income.members = input.members.clone();
        let mut pairs = vec![
            declared_pair("first", 1, 2, 100),
            declared_pair("GROUP", 1, 3, 100),
        ];
        let run = consolidate_declared(&input, &pairs, &[]).unwrap();
        assert_eq!(run.matched_pairs.len(), 2);
        assert_eq!(run.eliminations.len(), 3);
        assert!(run.eliminations.iter().all(EliminationEntry::is_balanced));
        let residual = run
            .eliminations
            .iter()
            .find(|entry| entry.code == "ELIM-IC-GROUP-U1")
            .unwrap();
        assert_eq!(residual.legs.len(), 2);
        assert_eq!(residual.legs[0].credits, 50);
        assert_eq!(residual.legs[1].debits, 50);
        assert!(
            run.eliminations
                .iter()
                .any(|entry| entry.code == "ELIM-IC-DECLARED-GROUP-U1")
        );
        assert_eq!(
            run.eliminations
                .iter()
                .flat_map(|entry| &entry.legs)
                .filter(|leg| leg.account_id == 1300)
                .map(|leg| leg.credits)
                .sum::<i128>(),
            250,
        );
        assert!(
            totals_with(&input.members, &run.eliminations)
                .unwrap()
                .values()
                .all(|(debits, credits)| debits == credits)
        );
        pairs.reverse();
        input.members.reverse();
        input.income.members.reverse();
        assert_eq!(
            run.canonical_bytes().unwrap(),
            consolidate_declared(&input, &pairs, &[])
                .unwrap()
                .canonical_bytes()
                .unwrap()
        );

        // Ordinary account activity remains when only individual transactions
        // are declared. Whole-account zeroing would erase this external balance.
        input.intercompany_accounts.clear();
        let partial = consolidate_declared(&input, &pairs, &[]).unwrap();
        assert_eq!(partial.eliminations.len(), 2);
        let totals = totals_with(&input.members, &partial.eliminations).unwrap();
        assert_eq!(totals[&(1300, 1)], (250, 200));
        assert_eq!(totals[&(2300, 1)], (200, 250));

        // Leg ordinal orientation changes identity presentation, not amounts.
        for pair in &mut pairs {
            std::mem::swap(&mut pair.entity_a, &mut pair.entity_b);
            std::mem::swap(&mut pair.account_a, &mut pair.account_b);
            std::mem::swap(&mut pair.entity_a_net, &mut pair.entity_b_net);
        }
        let oriented = consolidate_declared(&input, &pairs, &[]).unwrap();
        assert_eq!(oriented.balance_sheet, partial.balance_sheet);
        assert_eq!(oriented.income_statement, partial.income_statement);
        assert_eq!(
            totals_with(&input.members, &oriented.eliminations).unwrap(),
            totals
        );
    }

    #[test]
    fn declared_pairs_refuse_reused_keys_forged_amounts_categories_and_income_endpoints() {
        let mut input = disjoint_intercompany_pairs_input();
        input.intercompany_pairs.clear();
        let original = declared_pair("one", 1, 2, 100);
        assert!(consolidate_declared(&input, &[original.clone(), original.clone()], &[]).is_err());
        for plant in 0..12 {
            let mut pair = original.clone();
            match plant {
                0 => {
                    pair.entity_a_net = 101;
                    pair.entity_b_net = -101;
                }
                1 => pair.entity_b_net = -99,
                2 => pair.difference_leg = Some((5400, 1)),
                3 => pair.account_b = 4300,
                4 => pair.entity_b = Id128([99; 16]),
                5 => pair.unit_id = 99,
                6 => pair.account_b = 1000,
                7 => pair.account_a = 2000,
                8 => pair.kind = IntercompanyPairKind::ReciprocalRevenueExpense,
                9 => pair.pair_code = " ".into(),
                10 => pair.entity_b = pair.entity_a,
                _ => {
                    pair.entity_a_net = i128::MIN;
                    pair.entity_b_net = i128::MAX;
                }
            }
            assert!(
                consolidate_declared(&input, &[pair], &[]).is_err(),
                "plant {plant}"
            );
        }
        let mut second = original.clone();
        second.pair_code = "different-key-same-population".into();
        assert!(
            consolidate_declared(&input, &[original.clone(), second], &[]).is_err(),
            "two unique keys cannot consume the same 100-unit population twice"
        );
        let mut income = original.clone();
        income.kind = IntercompanyPairKind::ReciprocalRevenueExpense;
        income.account_a = 4300;
        income.account_b = 5300;
        assert!(consolidate_declared(&input, &[original], &[income]).is_err());
        let aggregate = disjoint_intercompany_pairs_input();
        assert!(
            consolidate_declared(&aggregate, &[], &[]).is_err(),
            "aggregate pair specifications cannot slip into the declared profile"
        );
    }

    #[test]
    fn declared_income_reversal_survives_zero_cumulative_pair_stock() {
        let mut input = disjoint_intercompany_pairs_input();
        input.intercompany_pairs.clear();
        input.members.truncate(2);
        input.members[0].balances = vec![bal(4300, 1, 80, 80), bal(1000, 1, 80, 80)];
        input.members[1].balances = vec![bal(5300, 1, 80, 80), bal(1000, 1, 80, 80)];
        input.income.members = input.members.clone();
        input.income.members[0].balances = vec![bal(4300, 1, 80, 0), bal(1000, 1, 0, 80)];
        input.income.members[1].balances = vec![bal(5300, 1, 0, 80), bal(1000, 1, 80, 0)];
        let stock = MatchedIntercompanyPair {
            pair_code: "prior-period-fee".into(),
            kind: IntercompanyPairKind::ReciprocalRevenueExpense,
            unit_id: 1,
            entity_a: Id128([1; 16]),
            account_a: 4300,
            entity_a_net: 0,
            entity_b: Id128([2; 16]),
            account_b: 5300,
            entity_b_net: 0,
            difference_leg: None,
        };
        let income = MatchedIntercompanyPair {
            entity_a_net: 80,
            entity_b_net: -80,
            ..stock.clone()
        };
        let run = consolidate_declared(&input, &[stock], &[income]).unwrap();
        assert!(run.matched_pairs.is_empty());
        assert!(run.eliminations.is_empty());
        assert_eq!(run.income_eliminations.len(), 1);
        assert_eq!(run.income_eliminations[0].legs[0].credits, 80);
        assert_eq!(run.income_eliminations[0].legs[1].debits, 80);
        let totals = totals_with(&input.income.members, &run.income_eliminations).unwrap();
        assert_eq!(totals[&(4300, 1)], (80, 80));
        assert_eq!(totals[&(5300, 1)], (80, 80));
    }

    #[test]
    fn aggregate_intercompany_pair_endpoints_are_exclusive_even_when_zero() {
        for balance_mode in ["nonzero", "zero", "absent"] {
            let mut input = disjoint_intercompany_pairs_input();
            for member in &mut input.members {
                match balance_mode {
                    "zero" => {
                        for balance in &mut member.balances {
                            balance.debits = 0;
                            balance.credits = 0;
                        }
                    }
                    "absent" => member.balances.clear(),
                    _ => {}
                }
            }
            let mut permuted_members = input.members.clone();
            permuted_members.reverse();
            for member in &mut permuted_members {
                member.balances.reverse();
            }

            for reuse_a in [true, false] {
                let first = &input.intercompany_pairs[0];
                let (entity, account) = if reuse_a {
                    (first.entity_a, first.account_a)
                } else {
                    (first.entity_b, first.account_b)
                };
                let expected = ConcordatError::Input(format!(
                    "intercompany account {account:032x} for entity {} is assigned to both pair `pair-a` and `pair-b`; each entity/account endpoint may belong to only one aggregate pair",
                    entity.to_hex()
                ));
                for reverse_first in [false, true] {
                    for reverse_second in [false, true] {
                        let mut pairs = input.intercompany_pairs.clone();
                        if reuse_a {
                            pairs[1].entity_a = entity;
                            pairs[1].account_a = account;
                        } else {
                            pairs[1].entity_b = entity;
                            pairs[1].account_b = account;
                        }
                        for (pair, reverse) in pairs.iter_mut().zip([reverse_first, reverse_second])
                        {
                            if reverse {
                                std::mem::swap(&mut pair.entity_a, &mut pair.entity_b);
                                std::mem::swap(&mut pair.account_a, &mut pair.account_b);
                            }
                        }
                        assert_eq!(
                            match_intercompany_pairs(&input.members, &pairs, &[1]),
                            Err(expected.clone()),
                            "{balance_mode}, reuse_a={reuse_a}, reversed={reverse_first}/{reverse_second}"
                        );
                        pairs.reverse();
                        assert_eq!(
                            match_intercompany_pairs(&permuted_members, &pairs, &[1]),
                            Err(expected.clone()),
                            "permuting input must preserve the endpoint conflict"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn consolidation_rejects_reused_pair_endpoint_masked_by_another_entity() {
        let input = disjoint_intercompany_pairs_input();

        // A and D each hold a receivable of 100; B and C each owe 100. Shared
        // chart account IDs are valid when the entity/account cells are distinct.
        let run = consolidate(&input).expect("disjoint pairs on a shared chart");
        assert_eq!(run.matched_pairs.len(), 2);
        assert_eq!(run.eliminations.len(), 2);
        assert!(run.eliminations.iter().all(EliminationEntry::is_balanced));
        let mut legs: Vec<_> = run
            .eliminations
            .iter()
            .flat_map(|entry| &entry.legs)
            .map(|leg| {
                (
                    leg.entity_id,
                    leg.account_id,
                    leg.unit_id,
                    leg.debits,
                    leg.credits,
                )
            })
            .collect();
        legs.sort_unstable();
        assert_eq!(
            legs,
            vec![
                (Id128([1; 16]), 1300, 1, 0, 100),
                (Id128([2; 16]), 2300, 1, 100, 0),
                (Id128([3; 16]), 2300, 1, 100, 0),
                (Id128([4; 16]), 1300, 1, 0, 100),
            ]
        );
        assert!(
            totals_with(&input.members, &run.eliminations)
                .unwrap()
                .values()
                .all(|(debits, credits)| debits == credits)
        );

        // Replacing D with A eliminates A twice and ignores D. The account-level
        // totals still net to zero, so the final aggregate zero check alone
        // cannot detect the incorrect source attribution.
        let mut reused = input.clone();
        reused.intercompany_pairs[1].entity_a = Id128([1; 16]);
        let expected = ConcordatError::Input(format!(
            "intercompany account {:032x} for entity {} is assigned to both pair `pair-a` and `pair-b`; each entity/account endpoint may belong to only one aggregate pair",
            1300,
            Id128([1; 16]).to_hex()
        ));
        assert_eq!(consolidate(&reused).unwrap_err(), expected);

        let mut permuted = input;
        permuted.intercompany_pairs.reverse();
        permuted.members.reverse();
        permuted.income.members.reverse();
        for member in &mut permuted.members {
            member.balances.reverse();
        }
        assert_eq!(
            run.canonical_bytes().unwrap(),
            consolidate(&permuted).unwrap().canonical_bytes().unwrap()
        );
    }

    #[test]
    fn intercompany_pairs_eliminations_and_consolidated_equity_reconcile_exactly() {
        let parent = Id128([0x01; 16]);
        let sub = Id128([0x02; 16]);
        let group_book = Id128([0x10; 16]);

        // Parent (80% owner of Sub, Sub stock = 500 -> Parent investment = 400, NCI on
        // capital = 100; the NCI also owns 20% of Sub's 50 of earnings, so NCI = 110):
        // Assets: Cash 1100 (Dr), IC Due From Sub 150 (Dr), Investment in Sub 400 (Dr) = 1650
        // Liabilities: AP 200 (Cr)
        // Equity: Common Stock 1000 (Cr)
        // Revenue: External 500 (Cr), IC Revenue 120 (Cr)
        // Expense: Operating 170 (Dr)
        // Check: Dr = 1100 + 150 + 400 + 170 = 1820; Cr = 200 + 1000 + 500 + 120 = 1820.
        let parent_member = EntityMemberInput {
            entity_id: parent,
            book_id: Id128([0x0a; 16]),
            known_at: 42,
            balances: vec![
                bal(1000, 1, 1_100, 0),
                bal(1300, 1, 150, 0),
                bal(1500, 1, 400, 0),
                bal(2000, 1, 0, 200),
                bal(3000, 1, 0, 1_000),
                bal(4000, 1, 0, 500),
                bal(4300, 1, 0, 120),
                bal(5000, 1, 170, 0),
            ],
        };

        // Subsidiary:
        // Assets: Cash 750 (Dr)
        // Liabilities: AP 50 (Cr), IC Due To Parent 150 (Cr)
        // Equity: Sub Common Stock 500 (Cr)
        // Revenue: External 250 (Cr)
        // Expense: Operating 80 (Dr), IC Expense 118 (Dr) [2 USD FX difference within bound 5]
        // Check: Dr = 750 + 80 + 118 = 948; Cr = 50 + 150 + 500 + 248 (let's make External Rev 248 so Dr==Cr).
        let sub_member = EntityMemberInput {
            entity_id: sub,
            book_id: Id128([0x0b; 16]),
            known_at: 42,
            balances: vec![
                bal(1000, 1, 750, 0),
                bal(2000, 1, 0, 50),
                bal(2300, 1, 0, 150),
                bal(3100, 1, 0, 500),
                bal(4000, 1, 0, 248),
                bal(5000, 1, 80, 0),
                bal(5300, 1, 118, 0),
            ],
        };

        let input = ConsolidationInput {
            consolidation_book_id: group_book,
            branch_id: Id128::TRUNK,
            known_at: 42,
            period: "FY2026-P03".into(),
            effective_through: DateDay(90),
            accounts: consolidation_chart(),
            units: vec![1],
            members: vec![parent_member.clone(), sub_member.clone()],
            intercompany_pairs: vec![
                IntercompanyPairSpec {
                    pair_code: "IC-AR-AP".into(),
                    kind: IntercompanyPairKind::ReciprocalReceivablePayable,
                    entity_a: parent,
                    account_a: 1300,
                    entity_b: sub,
                    account_b: 2300,
                    difference_account: None,
                    max_fx_residual: 0,
                },
                IntercompanyPairSpec {
                    pair_code: "IC-REV-EXP".into(),
                    kind: IntercompanyPairKind::ReciprocalRevenueExpense,
                    entity_a: parent,
                    account_a: 4300,
                    entity_b: sub,
                    account_b: 5300,
                    difference_account: Some(5400),
                    max_fx_residual: 5,
                },
            ],
            intercompany_accounts: vec![],
            ownership: vec![OwnershipSpec {
                parent_entity: parent,
                subsidiary_entity: sub,
                ownership_bps: 8_000,
                investment_account_id: 1500,
                subsidiary_equity_account_ids: vec![3100],
                nci_equity_account_id: Some(3200),
                nci_income_account_id: Some(5900),
                rounding_law: RoundingLaw::HalfEven,
                acquisition_allocation: None,
            }],
            // Every movement fell in the period: its activity is the stock.
            income: IncomeInput {
                periods: vec!["FY2026-P03".into()],
                effective_from: DateDay(60),
                members: vec![parent_member, sub_member],
            },
        };

        let run = consolidate(&input).expect("consolidation succeeds");
        assert_eq!(run.matched_pairs.len(), 2);
        assert_eq!(run.eliminations.len(), 4);
        // The income statement carries the revenue/expense pair and the
        // NCI's 10 of the period's earnings.
        let income_codes: Vec<&str> = run
            .income_eliminations
            .iter()
            .map(|e| e.code.as_str())
            .collect();
        assert_eq!(
            income_codes,
            vec![
                "ELIM-IC-IC-REV-EXP-U1".to_string(),
                format!("ELIM-NCI-{}-U1", sub.to_hex())
            ]
        );
        assert!(run.eliminations.iter().all(EliminationEntry::is_balanced));
        let nci = run
            .eliminations
            .iter()
            .find(|e| e.code.starts_with("ELIM-NCI-"))
            .expect("NCI allocation");
        assert_eq!(
            nci.legs
                .iter()
                .map(|l| (l.account_id, l.debits, l.credits))
                .collect::<Vec<_>>(),
            vec![(5900, 10, 0), (3200, 0, 10)]
        );

        // Consolidated Cash = 1100 + 750 = 1850; IC Due From & Investment in Sub eliminated to 0!
        let bs_line = |code: &str| -> i128 {
            run.balance_sheet
                .lines
                .iter()
                .find(|l| l.code == code && l.unit_id == 1)
                .unwrap()
                .amounts[0]
        };
        let is_line = |code: &str| -> i128 {
            run.income_statement
                .lines
                .iter()
                .find(|l| l.code == code && l.unit_id == 1)
                .unwrap()
                .amounts[0]
        };
        assert_eq!(bs_line("assets"), 1_850);
        assert_eq!(bs_line("liabilities"), 250);
        // Equity = Parent Common Stock (1000) + NCI (100 on capital + 10 of earnings) = 1110
        assert_eq!(bs_line("equity"), 1_110);
        // Consolidated net income = External Rev (500 + 248 = 748) - Operating Exp (170 + 80 = 250)
        // + IC FX Gain (2) = 500, of which 10 is attributable to the NCI: 490 to the parent.
        assert_eq!(is_line("revenue"), 748);
        assert_eq!(is_line("expense"), 258);
        assert_eq!(is_line("net_income"), 490);
        assert_eq!(bs_line("unclosed_earnings"), 490);
        assert_eq!(bs_line("total_equity"), 1_600);
        assert_eq!(bs_line("balance_check"), 0);

        let eq = &run.equity_reconciliations[0];
        assert_eq!(eq.parent_total_equity, 1_450); // 1000 stock + (620 rev - 170 exp)
        assert_eq!(eq.subsidiaries_total_equity, 550); // 500 stock + (248 rev - 198 exp)
        // -500 sub stock, 0 net P&L impact of the IC pairs (IC rev 120 Dr, IC exp 118 Cr,
        // FX diff 2 Cr), and -10 charged to the NCI income allocation.
        assert_eq!(eq.equity_eliminations, -510);
        assert_eq!(eq.non_controlling_interest_equity, 110);
        assert_eq!(eq.controlling_interest_equity, 1_490);
        assert_eq!(eq.consolidated_total_equity, 1_600);

        // Determinism: permuting member and balance order yields identical canonical bytes and digest.
        let digest_a = run.digest().unwrap();
        let mut permuted = input.clone();
        permuted.members.reverse();
        permuted.members[0].balances.reverse();
        permuted.intercompany_pairs.reverse();
        let run_b = consolidate(&permuted).unwrap();
        assert_eq!(
            run.canonical_bytes().unwrap(),
            run_b.canonical_bytes().unwrap()
        );
        assert_eq!(digest_a, run_b.digest().unwrap());
    }

    /// One chart shared by three entities (a multi-entity book): the group's
    /// intercompany accounts eliminate as one entry, one investment account
    /// carries both subsidiaries, and the 80%-owned subsidiary's earnings
    /// and losses are shared with its NCI.
    #[test]
    fn a_shared_chart_group_eliminates_its_intercompany_accounts_and_shares_earnings_with_the_nci()
    {
        let (p, s1, s2) = (Id128([1; 16]), Id128([2; 16]), Id128([3; 16]));
        let member = |entity_id, balances| EntityMemberInput {
            entity_id,
            book_id: Id128([0x0a; 16]),
            known_at: 7,
            balances,
        };
        // P: capital 1000, investment 400 (80% of S1's 500) + 200 (100% of S2's 200),
        // IC due from S1 30, IC revenue 30 (a fee charged to S1), cash 400.
        // S1: capital 500, revenue 100, expense 40 + IC fee 30 (earnings 30), IC due to P 30.
        // S2: capital 200, expense 25 (a loss of 25).
        let members = vec![
            member(
                p,
                vec![
                    bal(1000, 1, 400, 0),
                    bal(1300, 1, 30, 0),
                    bal(1500, 1, 600, 0),
                    bal(3000, 1, 0, 1_000),
                    bal(4300, 1, 0, 30),
                ],
            ),
            member(
                s1,
                vec![
                    bal(1000, 1, 560, 0),
                    bal(2300, 1, 0, 30),
                    bal(3000, 1, 0, 500),
                    bal(4000, 1, 0, 100),
                    bal(5000, 1, 40, 0),
                    bal(5300, 1, 30, 0),
                ],
            ),
            member(
                s2,
                vec![
                    bal(1000, 1, 175, 0),
                    bal(3000, 1, 0, 200),
                    bal(5000, 1, 25, 0),
                ],
            ),
        ];
        let link = |subsidiary_entity, ownership_bps| OwnershipSpec {
            parent_entity: p,
            subsidiary_entity,
            ownership_bps,
            investment_account_id: 1500,
            subsidiary_equity_account_ids: vec![3000],
            nci_equity_account_id: Some(3200),
            nci_income_account_id: Some(5900),
            rounding_law: RoundingLaw::HalfEven,
            acquisition_allocation: None,
        };
        let input = ConsolidationInput {
            consolidation_book_id: Id128([0x10; 16]),
            branch_id: Id128::TRUNK,
            known_at: 7,
            period: "FY2026-P03".into(),
            effective_through: DateDay(90),
            accounts: consolidation_chart(),
            units: vec![1],
            members: members.clone(),
            intercompany_pairs: vec![],
            intercompany_accounts: vec![1300, 2300, 4300, 5300],
            ownership: vec![link(s1, 8_000), link(s2, 10_000)],
            income: IncomeInput {
                periods: vec!["FY2026-P03".into()],
                effective_from: DateDay(60),
                members,
            },
        };
        let run = consolidate(&input).expect("the group consolidates");
        let codes: Vec<&str> = run.eliminations.iter().map(|e| e.code.as_str()).collect();
        assert_eq!(
            codes,
            vec![
                "ELIM-IC-GROUP-U1".to_string(),
                format!("ELIM-EQ-{}-U1", s1.to_hex()),
                format!("ELIM-NCI-{}-U1", s1.to_hex()),
                format!("ELIM-EQ-{}-U1", s2.to_hex()),
            ]
        );
        assert!(run.eliminations.iter().all(EliminationEntry::is_balanced));
        assert_eq!(
            run.income_eliminations
                .iter()
                .map(|e| e.code.clone())
                .collect::<Vec<_>>(),
            vec![
                "ELIM-IC-GROUP-U1".to_string(),
                format!("ELIM-NCI-{}-U1", s1.to_hex()),
            ]
        );
        assert!(
            run.income_eliminations
                .iter()
                .all(EliminationEntry::is_balanced)
        );
        let legs = |code: &str| -> Vec<(Id128, u128, i128, i128)> {
            run.eliminations
                .iter()
                .find(|e| e.code == code)
                .unwrap()
                .legs
                .iter()
                .map(|l| (l.entity_id, l.account_id, l.debits, l.credits))
                .collect()
        };
        assert_eq!(
            legs("ELIM-IC-GROUP-U1"),
            vec![
                (p, 1300, 0, 30),
                (s1, 2300, 30, 0),
                (p, 4300, 30, 0),
                (s1, 5300, 0, 30),
            ]
        );
        // 80% of S1's 500 of capital is 400 against the investment; 100 is NCI.
        assert_eq!(
            legs(&format!("ELIM-EQ-{}-U1", s1.to_hex())),
            vec![(s1, 3000, 500, 0), (p, 1500, 0, 400), (s1, 3200, 0, 100)]
        );
        // S1 earned 30: 20% (6) is the NCI's.
        assert_eq!(
            legs(&format!("ELIM-NCI-{}-U1", s1.to_hex())),
            vec![(s1, 5900, 6, 0), (s1, 3200, 0, 6)]
        );
        // S2 is wholly owned: its loss stays with the parent, and no NCI arises.
        assert_eq!(
            legs(&format!("ELIM-EQ-{}-U1", s2.to_hex())),
            vec![(s2, 3000, 200, 0), (p, 1500, 0, 200)]
        );
        let line = |statement: &Statement, code: &str| {
            statement
                .lines
                .iter()
                .find(|l| l.code == code && l.unit_id == 1)
                .unwrap()
                .amounts[0]
        };
        // Cash 400 + 560 + 175; the IC balances and the investment eliminate.
        assert_eq!(line(&run.balance_sheet, "assets"), 1_135);
        assert_eq!(line(&run.balance_sheet, "liabilities"), 0);
        assert_eq!(line(&run.balance_sheet, "equity"), 1_106);
        // Group earnings: P 30 + S1 30 - S2 25 = 35, less the IC fee both ways,
        // less the NCI's 6: 29 attributable to the parent.
        assert_eq!(line(&run.income_statement, "revenue"), 100);
        assert_eq!(line(&run.income_statement, "expense"), 71);
        assert_eq!(line(&run.income_statement, "net_income"), 29);
        assert_eq!(line(&run.balance_sheet, "total_equity"), 1_135);
        assert_eq!(line(&run.balance_sheet, "balance_check"), 0);
        let eq = &run.equity_reconciliations[0];
        assert_eq!(eq.parent_total_equity, 1_030);
        assert_eq!(eq.subsidiaries_total_equity, 530 + 175);
        assert_eq!(eq.equity_eliminations, -700 - 6);
        assert_eq!(eq.non_controlling_interest_equity, 106);
        assert_eq!(eq.controlling_interest_equity, 1_029);
        assert_eq!(eq.consolidated_total_equity, 1_135);

        // A loss is shared too: S1 at a loss of 20 gives the NCI -4.
        let mut losing = input.clone();
        losing.members[1].balances[3] = bal(4000, 1, 0, 50);
        losing.members[1].balances[0] = bal(1000, 1, 510, 0);
        losing.income.members = losing.members.clone();
        let run = consolidate(&losing).expect("a loss consolidates");
        assert_eq!(
            run.eliminations
                .iter()
                .find(|e| e.code.starts_with(&format!("ELIM-NCI-{}", s1.to_hex())))
                .unwrap()
                .legs
                .iter()
                .map(|l| (l.account_id, l.debits, l.credits))
                .collect::<Vec<_>>(),
            vec![(5900, 0, 4), (3200, 4, 0)]
        );
        assert_eq!(
            run.equity_reconciliations[0].non_controlling_interest_equity,
            96
        );

        // Planted: the fee booked by P alone. Its due-from and its revenue
        // would cancel in one set; the balances alone are 30 out.
        let mut one_sided = input.clone();
        one_sided.members[1]
            .balances
            .retain(|b| b.account_id != 2300 && b.account_id != 5300);
        assert!(matches!(
            consolidate(&one_sided),
            Err(ConcordatError::UnmatchedIntercompanyGroup { unit_id: 1, residual: 30, ref nets })
                if nets == &vec![(p, 1300, 30)]
        ));
        // Planted: an investment of 590 is not 80% of 500 plus 100% of 200.
        let mut short = input.clone();
        short.members[0].balances[2] = bal(1500, 1, 590, 0);
        short.members[0].balances[0] = bal(1000, 1, 410, 0);
        assert!(matches!(
            consolidate(&short),
            Err(ConcordatError::InvestmentEquityMismatch {
                investment_balance: 590,
                expected_controlling_equity: 600,
                ref subsidiaries,
                ..
            }) if subsidiaries == &vec![s1, s2]
        ));
        // Planted: the NCI's share of earnings needs its allocation account.
        let mut no_income = input.clone();
        no_income.ownership[0].nci_income_account_id = None;
        assert!(matches!(
            consolidate(&no_income),
            Err(ConcordatError::Input(ref m)) if m.contains("nci_income_account_id")
        ));
        // Planted: an account cannot be both a group account and a pair's.
        let mut both = input;
        both.intercompany_pairs.push(IntercompanyPairSpec {
            pair_code: "X".into(),
            kind: IntercompanyPairKind::ReciprocalReceivablePayable,
            entity_a: p,
            account_a: 1300,
            entity_b: s1,
            account_b: 2300,
            difference_account: None,
            max_fx_residual: 0,
        });
        assert!(matches!(
            consolidate(&both),
            Err(ConcordatError::Input(ref m)) if m.contains("both a group account")
        ));
    }

    /// A partly owned subsidiary with retained earnings from earlier years and
    /// earnings for the year so far, of which the period holds only some. The
    /// NCI's share of the reserves is reclassified within equity, its share of
    /// the unclosed earnings is charged on the balance sheet, and the income
    /// statement shows the period's activity with the NCI's share of it.
    #[test]
    fn reserves_reach_the_nci_through_equity_and_the_income_statement_is_the_periods() {
        let (p, s) = (Id128([1; 16]), Id128([2; 16]));
        let mut chart = consolidation_chart();
        chart.push(account(3300, "3300", "Retained Earnings", 3));
        let member = |entity_id, balances| EntityMemberInput {
            entity_id,
            book_id: Id128([0x0a; 16]),
            known_at: 9,
            balances,
        };
        // S: capital 500, retained earnings 40 from earlier years, and 100 of
        // revenue less 70 of expense so far this year; March alone is 20 - 10.
        let stock = vec![
            member(
                p,
                vec![
                    bal(1000, 1, 600, 0),
                    bal(1500, 1, 400, 0),
                    bal(3000, 1, 0, 1_000),
                ],
            ),
            member(
                s,
                vec![
                    bal(1000, 1, 570, 0),
                    bal(3100, 1, 0, 500),
                    bal(3300, 1, 0, 40),
                    bal(4000, 1, 0, 100),
                    bal(5000, 1, 70, 0),
                ],
            ),
        ];
        let march = vec![
            member(p, vec![]),
            member(
                s,
                vec![
                    bal(1000, 1, 20, 10),
                    bal(4000, 1, 0, 20),
                    bal(5000, 1, 10, 0),
                ],
            ),
        ];
        let input = ConsolidationInput {
            consolidation_book_id: Id128([0x10; 16]),
            branch_id: Id128::TRUNK,
            known_at: 9,
            period: "FY2026-P03".into(),
            effective_through: DateDay(90),
            accounts: chart,
            units: vec![1],
            members: stock,
            intercompany_pairs: vec![],
            intercompany_accounts: vec![],
            ownership: vec![OwnershipSpec {
                parent_entity: p,
                subsidiary_entity: s,
                ownership_bps: 8_000,
                investment_account_id: 1500,
                subsidiary_equity_account_ids: vec![3100],
                nci_equity_account_id: Some(3200),
                nci_income_account_id: Some(5900),
                rounding_law: RoundingLaw::HalfEven,
                acquisition_allocation: None,
            }],
            income: IncomeInput {
                periods: vec!["FY2026-P03".into()],
                effective_from: DateDay(60),
                members: march,
            },
        };
        let run = consolidate(&input).expect("consolidates");
        let legs = |list: &[EliminationEntry], code: String| -> Vec<(u128, i128, i128)> {
            list.iter()
                .find(|e| e.code == code)
                .unwrap_or_else(|| panic!("{code}"))
                .legs
                .iter()
                .map(|l| (l.account_id, l.debits, l.credits))
                .collect()
        };
        let hex = s.to_hex();
        assert_eq!(run.eliminations.len(), 3);
        assert_eq!(
            legs(&run.eliminations, format!("ELIM-EQ-{hex}-U1")),
            vec![(3100, 500, 0), (1500, 0, 400), (3200, 0, 100)]
        );
        // 20% of the 40 of reserves moves to the NCI within equity.
        assert_eq!(
            legs(&run.eliminations, format!("ELIM-NCI-RES-{hex}-U1")),
            vec![(3300, 8, 0), (3200, 0, 8)]
        );
        // 20% of the year's unclosed 30 is charged to the NCI's income.
        assert_eq!(
            legs(&run.eliminations, format!("ELIM-NCI-{hex}-U1")),
            vec![(5900, 6, 0), (3200, 0, 6)]
        );
        // The income statement carries 20% of March's 10.
        assert_eq!(run.income_eliminations.len(), 1);
        assert_eq!(
            legs(&run.income_eliminations, format!("ELIM-NCI-{hex}-U1")),
            vec![(5900, 2, 0), (3200, 0, 2)]
        );
        let line = |statement: &Statement, code: &str| {
            statement
                .lines
                .iter()
                .find(|l| l.code == code && l.unit_id == 1)
                .unwrap()
                .amounts[0]
        };
        assert_eq!(line(&run.balance_sheet, "assets"), 1_170);
        // P's 1000, S's reserves less the NCI's 8, and the NCI's 114.
        assert_eq!(line(&run.balance_sheet, "equity"), 1_146);
        assert_eq!(line(&run.balance_sheet, "unclosed_earnings"), 24);
        assert_eq!(line(&run.balance_sheet, "total_equity"), 1_170);
        assert_eq!(line(&run.balance_sheet, "balance_check"), 0);
        assert_eq!(line(&run.income_statement, "revenue"), 20);
        assert_eq!(line(&run.income_statement, "expense"), 12);
        assert_eq!(line(&run.income_statement, "net_income"), 8);
        assert_eq!(
            run.income_statement.columns[0].effective_from,
            Some(DateDay(60))
        );
        let eq = &run.equity_reconciliations[0];
        assert_eq!(
            (
                eq.parent_total_equity,
                eq.subsidiaries_total_equity,
                eq.equity_eliminations,
                eq.non_controlling_interest_equity,
                eq.controlling_interest_equity,
                eq.consolidated_total_equity
            ),
            (1_000, 570, -514, 114, 1_056, 1_170)
        );

        // Planted: the income statement's members must be the group's.
        let mut stranger = input;
        stranger.income.members[0].entity_id = Id128([9; 16]);
        assert!(matches!(
            consolidate(&stranger),
            Err(ConcordatError::Input(ref m)) if m.contains("must be the consolidation's members")
        ));
    }

    fn tiered_input() -> ConsolidationInput {
        // Deliberately non-topological ids and input order: P=1, S=9, T=3.
        let (p, s, t) = (Id128([1; 16]), Id128([9; 16]), Id128([3; 16]));
        let member = |entity_id, balances| EntityMemberInput {
            entity_id,
            book_id: Id128([0x31; 16]),
            known_at: 12,
            balances,
        };
        let mut accounts = consolidation_chart();
        accounts.push(account(3300, "3300", "Retained Earnings", 3));
        let link = |parent_entity, subsidiary_entity, ownership_bps| OwnershipSpec {
            parent_entity,
            subsidiary_entity,
            ownership_bps,
            investment_account_id: 1500,
            subsidiary_equity_account_ids: vec![3100],
            nci_equity_account_id: Some(3200),
            nci_income_account_id: Some(5900),
            rounding_law: RoundingLaw::HalfEven,
            acquisition_allocation: None,
        };
        ConsolidationInput {
            consolidation_book_id: Id128([0x32; 16]),
            branch_id: Id128::TRUNK,
            known_at: 12,
            period: "FY2026-P03".into(),
            effective_through: DateDay(90),
            accounts,
            units: vec![1],
            members: vec![
                member(
                    s,
                    vec![
                        bal(1000, 1, 410, 0),
                        bal(1500, 1, 150, 0),
                        bal(3100, 1, 0, 500),
                        bal(3300, 1, 0, 40),
                        bal(4000, 1, 0, 20),
                    ],
                ),
                member(
                    t,
                    vec![
                        bal(1000, 1, 380, 0),
                        bal(3100, 1, 0, 200),
                        bal(3300, 1, 0, 80),
                        bal(4000, 1, 0, 100),
                    ],
                ),
                member(
                    p,
                    vec![
                        bal(1000, 1, 600, 0),
                        bal(1500, 1, 400, 0),
                        bal(3000, 1, 0, 1_000),
                    ],
                ),
            ],
            intercompany_pairs: vec![],
            intercompany_accounts: vec![],
            ownership: vec![link(s, t, 7_500), link(p, s, 8_000)],
            income: IncomeInput {
                periods: vec!["FY2026-P03".into()],
                effective_from: DateDay(60),
                members: vec![
                    member(t, vec![bal(1000, 1, 40, 0), bal(4000, 1, 0, 40)]),
                    member(p, vec![]),
                    member(s, vec![bal(1000, 1, 10, 0), bal(4000, 1, 0, 10)]),
                ],
            },
        }
    }

    fn group_line(statement: &Statement, code: &str) -> i128 {
        statement
            .lines
            .iter()
            .find(|line| line.code == code && line.unit_id == 1)
            .unwrap()
            .amounts[0]
    }

    #[test]
    fn tiered_nci_attributes_descendant_earnings_and_reserves_without_double_counting_capital() {
        let input = tiered_input();
        let run = consolidate(&input).unwrap();
        // S has 500 capital, 40 reserves and 20 unclosed earnings; T has
        // 200 capital, 80 reserves and 100 unclosed earnings. P owns 80% S,
        // S owns 75% T. Capital NCI remains 100+50, not an effective-stake
        // reallocation of capital already financed by S's investment.
        // T passes 60 reserves and 75 earnings to S. S's minority receives
        // 20 of its combined 100 reserves, and 19 of its combined 95 earnings.
        let eq = &run.equity_reconciliations[0];
        assert_eq!(eq.non_controlling_interest_equity, 150 + 20 + 20 + 25 + 19);
        assert_eq!(eq.controlling_interest_equity, 1_156);
        assert_eq!(eq.consolidated_total_equity, 1_390);
        assert_eq!(group_line(&run.balance_sheet, "unclosed_earnings"), 76);
        assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
        // March holds S=10, T=40: T's NCI=10; S's NCI=(10+30)*20%=8.
        assert_eq!(group_line(&run.income_statement, "net_income"), 32);
        let s = Id128([9; 16]);
        let s_income = run
            .income_eliminations
            .iter()
            .find(|entry| entry.code == format!("ELIM-NCI-{}-U1", s.to_hex()))
            .unwrap();
        assert_eq!(s_income.legs[0].debits, 8);
        assert!(run.eliminations.iter().all(EliminationEntry::is_balanced));
        assert!(
            run.income_eliminations
                .iter()
                .all(EliminationEntry::is_balanced)
        );

        let mut permuted = input;
        permuted.members.reverse();
        permuted.accounts.reverse();
        permuted.ownership.reverse();
        permuted.income.members.reverse();
        for member in &mut permuted.members {
            member.balances.reverse();
        }
        assert_eq!(
            run.canonical_bytes().unwrap(),
            consolidate(&permuted).unwrap().canonical_bytes().unwrap()
        );
    }

    #[test]
    fn tiered_nci_preserves_wholly_owned_links_and_shares_losses_and_reserve_deficits() {
        // (P stake, S stake, P investment, S investment, NCI equity,
        //  consolidated equity, period controlling income).
        for (parent_bps, child_bps, p_investment, s_investment, nci, equity, income) in [
            (10_000, 7_500, 500, 150, 95, 1_290, 40),
            (8_000, 10_000, 400, 200, 148, 1_340, 40),
            (10_000, 10_000, 500, 200, 0, 1_240, 50),
        ] {
            let mut input = tiered_input();
            input.ownership[0].ownership_bps = child_bps;
            input.ownership[1].ownership_bps = parent_bps;
            input.members[0].balances[0] = bal(1000, 1, 560 - s_investment, 0);
            input.members[0].balances[1] = bal(1500, 1, s_investment, 0);
            input.members[2].balances[0] = bal(1000, 1, 1_000 - p_investment, 0);
            input.members[2].balances[1] = bal(1500, 1, p_investment, 0);
            let run = consolidate(&input).unwrap();
            assert_eq!(
                run.equity_reconciliations[0].non_controlling_interest_equity,
                nci
            );
            assert_eq!(
                run.equity_reconciliations[0].consolidated_total_equity,
                equity
            );
            assert_eq!(group_line(&run.income_statement, "net_income"), income);
            assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
        }
        let mut losing = tiered_input();
        losing.members[1].balances = vec![
            bal(1000, 1, 20, 0),
            bal(3100, 1, 0, 200),
            bal(3300, 1, 80, 0),
            bal(5000, 1, 100, 0),
        ];
        losing.income.members[0].balances = vec![bal(1000, 1, 0, 40), bal(5000, 1, 40, 0)];
        let run = consolidate(&losing).unwrap();
        assert_eq!(
            run.equity_reconciliations[0].non_controlling_interest_equity,
            90
        );
        assert_eq!(
            run.equity_reconciliations[0].consolidated_total_equity,
            1_030
        );
        assert_eq!(group_line(&run.balance_sheet, "unclosed_earnings"), -44);
        assert_eq!(group_line(&run.income_statement, "net_income"), -16);
        assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
    }

    #[test]
    fn tiered_nci_rounds_each_combined_link_basis_and_preserves_inherited_reserve_classification() {
        for (parent_bps, child_bps, own_earnings, child_earnings, p_investment, income, nci) in [
            // 2 * 75% rounds to 2 at each link. Multiplying the stakes
            // before rounding would incorrectly reduce the controlling 2 to 1.
            (7_500, 7_500, 0, 2, 375, 2, 175),
            // S's combined basis 1+round(3*75%)=3 rounds to 2 at 50%.
            // Splitting S's own 1 separately would incorrectly yield only 1.
            (5_000, 7_500, 1, 3, 250, 2, 302),
        ] {
            let mut input = tiered_input();
            input.ownership[0].ownership_bps = child_bps;
            input.ownership[1].ownership_bps = parent_bps;
            input.members[0].balances = vec![
                bal(1000, 1, 350 + own_earnings, 0),
                bal(1500, 1, 150, 0),
                bal(3100, 1, 0, 500),
                bal(4000, 1, 0, own_earnings),
            ];
            input.members[1].balances = vec![
                bal(1000, 1, 200 + child_earnings, 0),
                bal(3100, 1, 0, 200),
                bal(4000, 1, 0, child_earnings),
            ];
            input.members[2].balances[0] = bal(1000, 1, 1_000 - p_investment, 0);
            input.members[2].balances[1] = bal(1500, 1, p_investment, 0);
            input.income.members = input.members.clone();
            let run = consolidate(&input).unwrap();
            assert_eq!(group_line(&run.income_statement, "net_income"), income);
            assert_eq!(
                run.equity_reconciliations[0].non_controlling_interest_equity,
                nci
            );
            assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
        }
        let mut input = tiered_input();
        // T's reserve account is S's capital account. Only T's own capital
        // is excluded when its native basis is classified; its controlling
        // reserve stays a reserve when passed through S.
        input.ownership[0].subsidiary_equity_account_ids = vec![3000];
        input.members[1].balances[1] = bal(3000, 1, 0, 200);
        input.members[1].balances[2] = bal(3100, 1, 0, 80);
        let run = consolidate(&input).unwrap();
        assert_eq!(
            run.equity_reconciliations[0].non_controlling_interest_equity,
            234
        );
        assert_eq!(
            run.equity_reconciliations[0].controlling_interest_equity,
            1_156
        );
        assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
    }

    #[test]
    fn tiered_nci_refuses_invalid_ownership_graphs_and_bounds_actual_attribution_work() {
        let valid = tiered_input();
        let mut cycle = valid.clone();
        let mut link = cycle.ownership[0].clone();
        link.parent_entity = Id128([3; 16]);
        link.subsidiary_entity = Id128([1; 16]);
        cycle.ownership.push(link);
        assert!(
            matches!(consolidate(&cycle), Err(ConcordatError::Input(message)) if message.contains("ownership cycle"))
        );
        let mut duplicate = valid.clone();
        let mut link = duplicate.ownership[0].clone();
        link.parent_entity = Id128([1; 16]);
        duplicate.ownership.push(link);
        assert!(
            matches!(consolidate(&duplicate), Err(ConcordatError::Input(message)) if message.contains("duplicate ownership"))
        );
        for (parent, child, stake, expected) in [
            (Id128([9; 16]), Id128([9; 16]), 7_500, "cannot own itself"),
            (Id128([8; 16]), Id128([3; 16]), 7_500, "outside members"),
            (Id128([9; 16]), Id128([3; 16]), 0, "ownership_bps"),
        ] {
            let mut invalid = valid.clone();
            invalid.ownership[0].parent_entity = parent;
            invalid.ownership[0].subsidiary_entity = child;
            invalid.ownership[0].ownership_bps = stake;
            assert!(
                matches!(consolidate(&invalid), Err(ConcordatError::Input(message)) if message.contains(expected))
            );
        }
        assert_eq!(
            fa_registry::limits_embedded().unwrap()["max_consolidation_nci_attribution_cells"],
            MAX_NCI_ATTRIBUTION_CELLS as u64
        );
        let accounts = valid.accounts.iter().map(|a| (a.id, a)).collect();
        let entities = valid.members.iter().map(|m| m.entity_id).collect();
        let links = valid.ownership.iter().collect::<Vec<_>>();
        let order = ownership_attribution_order(&links, &entities).unwrap();
        let stock = nets_of(&valid.members, &accounts, &valid.units, "stock").unwrap();
        let income = nets_of(&valid.income.members, &accounts, &valid.units, "income").unwrap();
        // Four stock buckets and two activity buckets, including inherited
        // contributions combined into each intermediate's existing bucket.
        for budget in [5, 6, 7] {
            let mut remaining = budget;
            attribute_nci(&stock, &accounts, &order, true, &mut remaining).unwrap();
            let result = attribute_nci(&income, &accounts, &order, false, &mut remaining);
            if budget == 5 {
                assert!(
                    matches!(result, Err(ConcordatError::Input(message)) if message.contains("max_consolidation_nci_attribution_cells"))
                );
            } else {
                assert!(result.is_ok());
                assert_eq!(remaining, budget - 6);
            }
        }
    }

    #[test]
    fn book_to_book_bridge_explains_every_difference_by_rule_version_and_m1_m3_reason() {
        let parent_book = Id128([0x21; 16]);
        let tax_book = Id128([0x22; 16]);
        let depreciation_rule = Oid([0xa1; 32]);
        let meals_rule = Oid([0xb2; 32]);
        let accounts = vec![
            account(1000, "1000", "Cash", 1),
            account(1600, "1600", "Accumulated Depreciation", 1),
            account(3000, "3000", "Retained Earnings", 3),
            account(5100, "5100", "Meals and Entertainment", 5),
            account(5200, "5200", "Depreciation Expense", 5),
        ];

        let input = BookToBookInput {
            parent_book_id: parent_book,
            parent_known_at: 15,
            layered_book_id: tax_book,
            layered_kind: BookKind::AdjustmentLayer {
                parent_book_id: parent_book,
                parent_known_at: 15,
            },
            layered_known_at: 19,
            accounts,
            units: vec![1],
            parent_balances: vec![
                bal(1000, 1, 1_000, 0),
                bal(1600, 1, 0, 100),
                bal(3000, 1, 0, 1_060),
                bal(5100, 1, 60, 0),
                bal(5200, 1, 100, 0),
            ],
            // Tax adjustments:
            // 1. 50% of Meals (30) disallowed permanently -> Cr 5100 (30), Dr 3000 (30)
            // 2. Bonus MACRS depreciation (+80) -> Dr 5200 (80), Cr 1600 (80)
            layered_balances: vec![
                bal(1000, 1, 1_000, 0),
                bal(1600, 1, 0, 180),
                bal(3000, 1, 0, 1_030),
                bal(5100, 1, 30, 0),
                bal(5200, 1, 180, 0),
            ],
            adjustments: vec![
                AdjustmentLayerLeg {
                    entry_id: 1,
                    rule_version_oid: meals_rule,
                    reason_code: BookToBookReasonCode::M1PermanentMealsEntertainment,
                    account_id: 3000,
                    unit_id: 1,
                    debits: 30,
                    credits: 0,
                },
                AdjustmentLayerLeg {
                    entry_id: 1,
                    rule_version_oid: meals_rule,
                    reason_code: BookToBookReasonCode::M1PermanentMealsEntertainment,
                    account_id: 5100,
                    unit_id: 1,
                    debits: 0,
                    credits: 30,
                },
                AdjustmentLayerLeg {
                    entry_id: 2,
                    rule_version_oid: depreciation_rule,
                    reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                    account_id: 5200,
                    unit_id: 1,
                    debits: 80,
                    credits: 0,
                },
                AdjustmentLayerLeg {
                    entry_id: 2,
                    rule_version_oid: depreciation_rule,
                    reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                    account_id: 1600,
                    unit_id: 1,
                    debits: 0,
                    credits: 80,
                },
            ],
        };

        let bridge = reconcile_book_to_book(&input).expect("bridge reconciles");
        assert_eq!(bridge.rows.len(), 5);
        let meals_row = bridge
            .rows
            .iter()
            .find(|r| r.account_code == "5100")
            .unwrap();
        assert_eq!(meals_row.parent_net, 60);
        assert_eq!(meals_row.adjustments_net, -30);
        assert_eq!(meals_row.layered_net, 30);
        assert_eq!(meals_row.explanations.len(), 1);
        assert!(meals_row.explanations[0].reason_code.is_permanent());

        let encoded = bridge.canonical_bytes().unwrap();
        let decoded = BookToBookBridge::decode(&encoded).unwrap();
        assert_eq!(bridge, decoded);
        assert_eq!(bridge.digest().unwrap(), decoded.digest().unwrap());
    }

    #[test]
    fn unmatched_intercompany_pair_and_unexplained_bridge_or_restated_parent_are_refused() {
        let parent = Id128([0x01; 16]);
        let sub = Id128([0x02; 16]);
        let members = vec![
            EntityMemberInput {
                entity_id: parent,
                book_id: Id128([0x0a; 16]),
                known_at: 10,
                balances: vec![bal(1300, 1, 200, 0), bal(3000, 1, 0, 200)],
            },
            EntityMemberInput {
                entity_id: sub,
                book_id: Id128([0x0b; 16]),
                known_at: 10,
                balances: vec![bal(1000, 1, 140, 0), bal(2300, 1, 0, 140)],
            },
        ];

        // 1. Unmatched intercompany pair without difference account -> refused naming pair and residual 60.
        let unmatched = match_intercompany_pairs(
            &members,
            &[IntercompanyPairSpec {
                pair_code: "IC-AR-AP".into(),
                kind: IntercompanyPairKind::ReciprocalReceivablePayable,
                entity_a: parent,
                account_a: 1300,
                entity_b: sub,
                account_b: 2300,
                difference_account: None,
                max_fx_residual: 0,
            }],
            &[1],
        )
        .unwrap_err();
        assert!(matches!(
            unmatched,
            ConcordatError::UnmatchedIntercompanyPair {
                ref pair_code,
                residual: 60,
                ..
            } if pair_code == "IC-AR-AP"
        ));

        // 2. Difference exceeds max_fx_residual -> refused even when difference_account is supplied.
        let over_bound = match_intercompany_pairs(
            &members,
            &[IntercompanyPairSpec {
                pair_code: "IC-AR-AP".into(),
                kind: IntercompanyPairKind::ReciprocalReceivablePayable,
                entity_a: parent,
                account_a: 1300,
                entity_b: sub,
                account_b: 2300,
                difference_account: Some(5400),
                max_fx_residual: 10,
            }],
            &[1],
        )
        .unwrap_err();
        assert!(matches!(
            over_bound,
            ConcordatError::UnmatchedIntercompanyPair { residual: 60, .. }
        ));

        // 3. Parent restatement invalidates AdjustmentLayer until propagated.
        let bridge_input = BookToBookInput {
            parent_book_id: parent,
            parent_known_at: 25, // Parent restated at seq 25!
            layered_book_id: sub,
            layered_kind: BookKind::AdjustmentLayer {
                parent_book_id: parent,
                parent_known_at: 15, // Layer still anchored to seq 15
            },
            layered_known_at: 19,
            accounts: vec![account(1000, "1000", "Cash", 1)],
            units: vec![1],
            parent_balances: vec![bal(1000, 1, 100, 0)],
            layered_balances: vec![bal(1000, 1, 100, 0)],
            adjustments: vec![],
        };
        assert!(matches!(
            reconcile_book_to_book(&bridge_input),
            Err(ConcordatError::ParentBookRestated {
                layer_parent_known_at: 15,
                current_parent_known_at: 25,
                ..
            })
        ));

        // 4. Unexplained difference between parent and layered book -> refused with exact residual.
        let mut unexplained = bridge_input;
        unexplained.parent_known_at = 15;
        unexplained.layered_balances = vec![bal(1000, 1, 175, 0)];
        assert!(matches!(
            reconcile_book_to_book(&unexplained),
            Err(ConcordatError::UnexplainedBookDifference {
                ref account_code,
                residual: 75,
                ..
            }) if account_code == "1000"
        ));
    }

    #[test]
    fn schedule_m1_fixture_reconciles_parent_and_tax_layer() {
        let gaap_book = Id128([0x41; 16]);
        let tax_book = Id128([0x42; 16]);
        let meals_rule = Oid([0x51; 32]);
        let macrs_rule = Oid([0x52; 32]);
        let accounts = vec![
            account(1000, "1000", "Cash", 1),
            account(1600, "1600", "Accumulated Depreciation", 1),
            account(3000, "3000", "Retained Earnings", 3),
            account(5100, "5100", "Meals and Entertainment", 5),
            account(5200, "5200", "Depreciation Expense", 5),
        ];

        let input = BookToBookInput {
            parent_book_id: gaap_book,
            parent_known_at: 20,
            layered_book_id: tax_book,
            layered_kind: BookKind::AdjustmentLayer {
                parent_book_id: gaap_book,
                parent_known_at: 20,
            },
            layered_known_at: 24,
            accounts,
            units: vec![1],
            parent_balances: vec![
                bal(1000, 1, 5_000, 0),
                bal(1600, 1, 0, 400),
                bal(3000, 1, 0, 5_400),
                bal(5100, 1, 200, 0),
                bal(5200, 1, 600, 0),
            ],
            // Schedule M-1 tax layer:
            // - 50% Meals permanent disallowance: Cr 5100 (100), Dr 3000 (100)
            // - Accelerated MACRS depreciation temporary excess: Dr 5200 (250), Cr 1600 (250)
            layered_balances: vec![
                bal(1000, 1, 5_000, 0),
                bal(1600, 1, 0, 650),
                bal(3000, 1, 0, 5_300),
                bal(5100, 1, 100, 0),
                bal(5200, 1, 850, 0),
            ],
            adjustments: vec![
                AdjustmentLayerLeg {
                    entry_id: 10,
                    rule_version_oid: meals_rule,
                    reason_code: BookToBookReasonCode::M1PermanentMealsEntertainment,
                    account_id: 3000,
                    unit_id: 1,
                    debits: 100,
                    credits: 0,
                },
                AdjustmentLayerLeg {
                    entry_id: 10,
                    rule_version_oid: meals_rule,
                    reason_code: BookToBookReasonCode::M1PermanentMealsEntertainment,
                    account_id: 5100,
                    unit_id: 1,
                    debits: 0,
                    credits: 100,
                },
                AdjustmentLayerLeg {
                    entry_id: 11,
                    rule_version_oid: macrs_rule,
                    reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                    account_id: 5200,
                    unit_id: 1,
                    debits: 250,
                    credits: 0,
                },
                AdjustmentLayerLeg {
                    entry_id: 11,
                    rule_version_oid: macrs_rule,
                    reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                    account_id: 1600,
                    unit_id: 1,
                    debits: 0,
                    credits: 250,
                },
            ],
        };

        let bridge = reconcile_book_to_book(&input).expect("Schedule M-1 bridge reconciles");
        assert_eq!(bridge.rows.len(), 5);
        for row in &bridge.rows {
            assert_eq!(
                row.parent_net + row.adjustments_net,
                row.layered_net,
                "every Schedule M-1 account row must tie exactly: {row:?}"
            );
        }
        let meals = bridge
            .rows
            .iter()
            .find(|r| r.account_code == "5100")
            .unwrap();
        assert_eq!(meals.adjustments_net, -100);
        assert!(meals.explanations[0].reason_code.is_permanent());
        let depr = bridge
            .rows
            .iter()
            .find(|r| r.account_code == "5200")
            .unwrap();
        assert_eq!(depr.adjustments_net, 250);
        assert!(!depr.explanations[0].reason_code.is_permanent());

        let bytes = bridge.canonical_bytes().unwrap();
        let decoded = BookToBookBridge::decode(&bytes).unwrap();
        assert_eq!(decoded, bridge);
        assert_eq!(decoded.digest().unwrap(), bridge.digest().unwrap());
    }

    #[test]
    fn planted_uncoded_difference_and_parent_restatement_are_refused() {
        let gaap_book = Id128([0x43; 16]);
        let tax_book = Id128([0x44; 16]);
        let base = BookToBookInput {
            parent_book_id: gaap_book,
            parent_known_at: 30,
            layered_book_id: tax_book,
            layered_kind: BookKind::AdjustmentLayer {
                parent_book_id: gaap_book,
                parent_known_at: 30,
            },
            layered_known_at: 32,
            accounts: vec![account(5100, "5100", "Meals and Entertainment", 5)],
            units: vec![1],
            parent_balances: vec![bal(5100, 1, 200, 0)],
            layered_balances: vec![bal(5100, 1, 150, 0)],
            adjustments: vec![], // Uncoded difference of -50 with no M-1/M-3 leg
        };
        assert!(matches!(
            reconcile_book_to_book(&base),
            Err(ConcordatError::UnexplainedBookDifference {
                ref account_code,
                residual: -50,
                ..
            }) if account_code == "5100"
        ));

        let mut restated = base;
        restated.parent_known_at = 35; // Parent restated after layer anchor 30
        restated.layered_balances = vec![bal(5100, 1, 200, 0)];
        assert!(matches!(
            reconcile_book_to_book(&restated),
            Err(ConcordatError::ParentBookRestated {
                layer_parent_known_at: 30,
                current_parent_known_at: 35,
                ..
            })
        ));
    }

    #[test]
    fn book_to_book_bridge_decode_refuses_corrupt_totals_and_non_canonical_order() {
        let valid = BookToBookBridge {
            parent_book_id: Id128([0x61; 16]),
            parent_known_at: 10,
            layered_book_id: Id128([0x62; 16]),
            layered_known_at: 12,
            rows: vec![
                BookToBookBridgeRow {
                    account_id: 5100,
                    account_code: "5100".into(),
                    unit_id: 1,
                    parent_net: 200,
                    adjustments_net: -50,
                    layered_net: 150,
                    explanations: vec![BridgeExplanation {
                        entry_id: 1,
                        rule_version_oid: Oid([0x11; 32]),
                        reason_code: BookToBookReasonCode::M1PermanentMealsEntertainment,
                        net_delta: -50,
                    }],
                },
                BookToBookBridgeRow {
                    account_id: 5200,
                    account_code: "5200".into(),
                    unit_id: 1,
                    parent_net: 100,
                    adjustments_net: 50,
                    layered_net: 150,
                    explanations: vec![BridgeExplanation {
                        entry_id: 1,
                        rule_version_oid: Oid([0x11; 32]),
                        reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                        net_delta: 50,
                    }],
                },
            ],
        };
        assert_eq!(
            BookToBookBridge::decode(&valid.canonical_bytes().unwrap()).unwrap(),
            valid
        );

        let mut cases = Vec::new();
        let mut b = valid.clone();
        b.layered_book_id = b.parent_book_id;
        cases.push(("same parent and layered book", b));

        let mut b = valid.clone();
        b.rows[0].layered_net = 151;
        cases.push(("broken parent + adj = layered", b));

        let mut b = valid.clone();
        b.rows[0].explanations[0].net_delta = -49;
        cases.push(("broken explanation sum", b));

        let mut b = valid.clone();
        b.rows[0].explanations[0].net_delta = 0;
        b.rows[0].adjustments_net = 0;
        b.rows[0].layered_net = 200;
        cases.push(("zero net_delta explanation", b));

        let mut b = valid.clone();
        b.rows.reverse();
        cases.push(("unsorted rows", b));

        let mut b = valid;
        b.rows[1].account_id = 5100;
        b.rows[1].account_code = "5101".into();
        cases.push(("duplicate (account_id, unit_id)", b));

        for (name, mutated) in cases {
            let bytes = mutated.canonical_bytes().unwrap();
            assert!(
                BookToBookBridge::decode(&bytes).is_err(),
                "BookToBookBridge::decode must refuse {name}"
            );
        }
    }

    #[test]
    fn offsetting_subsidiary_capital_accounts_still_eliminate_to_zero() {
        let (p, s) = (Id128([0x71; 16]), Id128([0x72; 16]));
        let mut chart = consolidation_chart();
        chart.push(account(3105, "3105", "Subsidiary Treasury Stock", 3));
        let member = |entity_id, balances| EntityMemberInput {
            entity_id,
            book_id: Id128([0x70; 16]),
            known_at: 5,
            balances,
        };
        // Subsidiary has 500 Cr Common Stock (3100) and 500 Dr Treasury Stock (3105):
        // net capital is 0 (so parent carries 0 investment), yet both capital accounts
        // are non-zero and must still eliminate to zero on the consolidated balance sheet.
        let members = vec![
            member(p, vec![bal(1000, 1, 1_000, 0), bal(3000, 1, 0, 1_000)]),
            member(s, vec![bal(3100, 1, 0, 500), bal(3105, 1, 500, 0)]),
        ];
        let input = ConsolidationInput {
            consolidation_book_id: Id128([0x73; 16]),
            branch_id: Id128::TRUNK,
            known_at: 5,
            period: "FY2026-P03".into(),
            effective_through: DateDay(90),
            accounts: chart,
            units: vec![1],
            members: members.clone(),
            intercompany_pairs: vec![],
            intercompany_accounts: vec![],
            ownership: vec![OwnershipSpec {
                parent_entity: p,
                subsidiary_entity: s,
                ownership_bps: 8_000,
                investment_account_id: 1500,
                subsidiary_equity_account_ids: vec![3100, 3105],
                nci_equity_account_id: Some(3200),
                nci_income_account_id: Some(5900),
                rounding_law: RoundingLaw::HalfEven,
                acquisition_allocation: None,
            }],
            income: IncomeInput {
                periods: vec!["FY2026-P03".into()],
                effective_from: DateDay(60),
                members,
            },
        };
        let run = consolidate(&input).expect("offsetting capital accounts consolidate");
        let eq_elim = run
            .eliminations
            .iter()
            .find(|e| e.code == format!("ELIM-EQ-{}-U1", s.to_hex()))
            .expect("must emit balanced ELIM-EQ even when subsidiary capital nets to zero");
        assert!(eq_elim.is_balanced());
        assert_eq!(
            eq_elim
                .legs
                .iter()
                .map(|l| (l.account_id, l.debits, l.credits))
                .collect::<Vec<_>>(),
            vec![(3100, 500, 0), (3105, 0, 500)]
        );
        let totals = totals_with(&input.members, &run.eliminations).unwrap();
        for acct in [3100_u128, 3105_u128] {
            let (d, c) = totals.get(&(acct, 1)).copied().unwrap_or((0, 0));
            assert_eq!(d, c, "subsidiary capital account {acct} must net to zero");
        }
        assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);
        assert_eq!(
            run.equity_reconciliations[0].consolidated_total_equity,
            1_000
        );
    }

    #[test]
    fn consolidate_refuses_malformed_ownership_and_pair_account_configurations() {
        let base = tiered_input();
        assert!(consolidate(&base).is_ok());

        // 1. Duplicate account in subsidiary_equity_account_ids
        let mut dup_eq = base.clone();
        dup_eq.ownership[0].subsidiary_equity_account_ids = vec![3100, 3100];
        assert!(matches!(
            consolidate(&dup_eq),
            Err(ConcordatError::Input(ref m)) if m.contains("duplicate subsidiary equity account")
        ));

        // 2. Non-Equity account in subsidiary_equity_account_ids
        let mut non_eq = base.clone();
        non_eq.ownership[0].subsidiary_equity_account_ids = vec![1000];
        assert!(matches!(
            consolidate(&non_eq),
            Err(ConcordatError::Input(ref m)) if m.contains("must be an Equity account")
        ));

        // 3. Non-Asset investment account
        let mut non_asset_inv = base.clone();
        non_asset_inv.ownership[0].investment_account_id = 3000;
        assert!(matches!(
            consolidate(&non_asset_inv),
            Err(ConcordatError::Input(ref m)) if m.contains("must be an Asset account")
        ));

        // 4. nci_equity_account_id colliding with subsidiary_equity_account_ids
        let mut nci_overlap = base.clone();
        nci_overlap.ownership[0].nci_equity_account_id = Some(3100);
        assert!(matches!(
            consolidate(&nci_overlap),
            Err(ConcordatError::Input(ref m)) if m.contains("subsidiary_equity_account_ids")
        ));

        // 5. Unknown nci_equity_account_id caught upfront even when NCI share is 0
        let mut unknown_nci = base.clone();
        unknown_nci.ownership[0].nci_equity_account_id = Some(9999);
        assert!(matches!(
            consolidate(&unknown_nci),
            Err(ConcordatError::Input(ref m)) if m.contains("is unknown")
        ));

        // 6. Non-earnings nci_income_account_id
        let mut bad_nci_inc = base.clone();
        bad_nci_inc.ownership[0].nci_income_account_id = Some(1000);
        assert!(matches!(
            consolidate(&bad_nci_inc),
            Err(ConcordatError::Input(ref m)) if m.contains("must be a Revenue or Expense account")
        ));

        // 7. Investment account overlapping intercompany_accounts
        let mut inv_ic = base.clone();
        inv_ic.intercompany_accounts = vec![1500];
        assert!(matches!(
            consolidate(&inv_ic),
            Err(ConcordatError::Input(ref m)) if m.contains("cannot also be an intercompany account")
        ));

        // 8. Pair kind mismatched with account types (Balance Sheet accounts in ReciprocalRevenueExpense)
        let mut bad_pair_kind = base.clone();
        bad_pair_kind.intercompany_pairs = vec![IntercompanyPairSpec {
            pair_code: "IC-BAD-KIND".into(),
            kind: IntercompanyPairKind::ReciprocalRevenueExpense,
            entity_a: Id128([1; 16]),
            account_a: 1300,
            entity_b: Id128([9; 16]),
            account_b: 2300,
            difference_account: None,
            max_fx_residual: 0,
        }];
        assert!(matches!(
            consolidate(&bad_pair_kind),
            Err(ConcordatError::Input(ref m)) if m.contains("do not match")
        ));

        // 9. Difference account equal to account_a
        let mut bad_diff = base;
        bad_diff.intercompany_pairs = vec![IntercompanyPairSpec {
            pair_code: "IC-BAD-DIFF".into(),
            kind: IntercompanyPairKind::ReciprocalReceivablePayable,
            entity_a: Id128([1; 16]),
            account_a: 1300,
            entity_b: Id128([9; 16]),
            account_b: 2300,
            difference_account: Some(1300),
            max_fx_residual: 5,
        }];
        assert!(matches!(
            consolidate(&bad_diff),
            Err(ConcordatError::Input(ref m)) if m.contains("cannot equal account_a or account_b")
        ));
    }

    #[test]
    #[allow(clippy::arithmetic_side_effects)]
    fn multi_seed_tiered_consolidation_differential_preserves_equity_conservation_and_determinism()
    {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let laws = [
            RoundingLaw::HalfEven,
            RoundingLaw::HalfUp,
            RoundingLaw::Floor,
            RoundingLaw::Ceiling,
        ];
        let mut chart = consolidation_chart();
        chart.push(account(3300, "3300", "Retained Earnings", 3));
        let (p, s, t) = (Id128([0x11; 16]), Id128([0x22; 16]), Id128([0x33; 16]));

        for seed in 0..16_usize {
            let p_bps = match seed % 4 {
                0 => 10_000_u16,
                _ => ((next_u64() % 4_900) as u16) + 5_001,
            };
            let s_bps = match (seed / 4) % 4 {
                0 => 10_000_u16,
                _ => ((next_u64() % 4_900) as u16) + 5_001,
            };
            let p_law = laws[seed % laws.len()];
            let s_law = laws[(seed / 2) % laws.len()];

            let s_cap = i128::from((next_u64() % 50_000) + 10_000);
            let t_cap = i128::from((next_u64() % 30_000) + 5_000);
            let p_inv = round_bps_share(s_cap, p_bps, p_law).unwrap();
            let s_inv = round_bps_share(t_cap, s_bps, s_law).unwrap();
            let p_cap = p_inv + 20_000 + i128::from(next_u64() % 10_000);

            let s_res = i128::from(next_u64() % 4_000) - 1_500;
            let t_res = i128::from(next_u64() % 4_000) - 1_500;
            let s_rev = i128::from(next_u64() % 8_000);
            let s_exp = i128::from(next_u64() % 8_000);
            let t_rev = i128::from(next_u64() % 8_000);
            let t_exp = i128::from(next_u64() % 8_000);
            let ic_bal = i128::from(next_u64() % 500);
            let ic_fee = i128::from(next_u64() % 500);

            // Construct balanced stock trial balances for P, S, and T.
            let p_cash = p_cap - p_inv - ic_bal + ic_fee;
            let s_cash = s_cap + s_res + s_rev - s_exp - s_inv + ic_bal - ic_fee;
            let t_cash = t_cap + t_res + t_rev - t_exp;
            let mut s_bals = vec![
                bal(1000, 1, s_cash.max(0), (-s_cash).max(0)),
                bal(1500, 1, s_inv, 0),
                bal(2300, 1, 0, ic_bal),
                bal(3100, 1, 0, s_cap),
                bal(3300, 1, (-s_res).max(0), s_res.max(0)),
                bal(4000, 1, 0, s_rev),
                bal(5000, 1, s_exp, 0),
                bal(5300, 1, ic_fee, 0),
            ];
            s_bals.retain(|b| b.debits != 0 || b.credits != 0);
            let mut t_bals = vec![
                bal(1000, 1, t_cash.max(0), (-t_cash).max(0)),
                bal(3100, 1, 0, t_cap),
                bal(3300, 1, (-t_res).max(0), t_res.max(0)),
                bal(4000, 1, 0, t_rev),
                bal(5000, 1, t_exp, 0),
            ];
            t_bals.retain(|b| b.debits != 0 || b.credits != 0);
            let mut p_bals = vec![
                bal(1000, 1, p_cash.max(0), (-p_cash).max(0)),
                bal(1300, 1, ic_bal, 0),
                bal(1500, 1, p_inv, 0),
                bal(3000, 1, 0, p_cap),
                bal(4300, 1, 0, ic_fee),
            ];
            p_bals.retain(|b| b.debits != 0 || b.credits != 0);

            let members = vec![
                EntityMemberInput {
                    entity_id: p,
                    book_id: Id128([0x41; 16]),
                    known_at: 20,
                    balances: p_bals,
                },
                EntityMemberInput {
                    entity_id: s,
                    book_id: Id128([0x41; 16]),
                    known_at: 20,
                    balances: s_bals,
                },
                EntityMemberInput {
                    entity_id: t,
                    book_id: Id128([0x41; 16]),
                    known_at: 20,
                    balances: t_bals,
                },
            ];
            let input = ConsolidationInput {
                consolidation_book_id: Id128([0x42; 16]),
                branch_id: Id128::TRUNK,
                known_at: 20,
                period: "FY2026-P03".into(),
                effective_through: DateDay(90),
                accounts: chart.clone(),
                units: vec![1],
                members: members.clone(),
                intercompany_pairs: vec![],
                intercompany_accounts: vec![1300, 2300, 4300, 5300],
                ownership: vec![
                    OwnershipSpec {
                        parent_entity: s,
                        subsidiary_entity: t,
                        ownership_bps: s_bps,
                        investment_account_id: 1500,
                        subsidiary_equity_account_ids: vec![3100],
                        nci_equity_account_id: Some(3200),
                        nci_income_account_id: Some(5900),
                        rounding_law: s_law,
                        acquisition_allocation: None,
                    },
                    OwnershipSpec {
                        parent_entity: p,
                        subsidiary_entity: s,
                        ownership_bps: p_bps,
                        investment_account_id: 1500,
                        subsidiary_equity_account_ids: vec![3100],
                        nci_equity_account_id: Some(3200),
                        nci_income_account_id: Some(5900),
                        rounding_law: p_law,
                        acquisition_allocation: None,
                    },
                ],
                income: IncomeInput {
                    periods: vec!["FY2026-P03".into()],
                    effective_from: DateDay(60),
                    members,
                },
            };

            let run = consolidate(&input).expect("multi-seed consolidation must succeed");
            assert!(run.eliminations.iter().all(EliminationEntry::is_balanced));
            assert!(
                run.income_eliminations
                    .iter()
                    .all(EliminationEntry::is_balanced)
            );
            assert_eq!(group_line(&run.balance_sheet, "balance_check"), 0);

            // Independent oracle check of tiered NCI equity and consolidated total equity.
            let t_earn = t_rev - t_exp;
            let s_own_earn = s_rev - s_exp - ic_fee;
            let t_ctrl_res = round_bps_share(t_res, s_bps, s_law).unwrap();
            let t_nci_res = t_res - t_ctrl_res;
            let t_ctrl_earn = round_bps_share(t_earn, s_bps, s_law).unwrap();
            let t_nci_earn = t_earn - t_ctrl_earn;
            let s_comb_res = s_res + t_ctrl_res;
            let s_comb_earn = s_own_earn + t_ctrl_earn;
            let s_ctrl_res = round_bps_share(s_comb_res, p_bps, p_law).unwrap();
            let s_nci_res = s_comb_res - s_ctrl_res;
            let s_ctrl_earn = round_bps_share(s_comb_earn, p_bps, p_law).unwrap();
            let s_nci_earn = s_comb_earn - s_ctrl_earn;
            let expected_nci =
                (t_cap - s_inv) + (s_cap - p_inv) + t_nci_res + s_nci_res + t_nci_earn + s_nci_earn;
            let expected_total_eq = p_cap
                + (s_cap - p_inv)
                + (t_cap - s_inv)
                + s_res
                + t_res
                + (s_rev - s_exp)
                + (t_rev - t_exp);
            let eq = &run.equity_reconciliations[0];
            assert_eq!(
                eq.non_controlling_interest_equity, expected_nci,
                "seed {seed}: NCI mismatch"
            );
            assert_eq!(
                eq.consolidated_total_equity, expected_total_eq,
                "seed {seed}: total equity mismatch"
            );
            assert_eq!(
                eq.controlling_interest_equity + eq.non_controlling_interest_equity,
                eq.consolidated_total_equity
            );

            // Permutation invariance across member, ownership, and balance orderings.
            let mut permuted = input;
            permuted.members.reverse();
            permuted.ownership.reverse();
            permuted.income.members.reverse();
            for m in &mut permuted.members {
                m.balances.reverse();
            }
            assert_eq!(
                run.canonical_bytes().unwrap(),
                consolidate(&permuted).unwrap().canonical_bytes().unwrap(),
                "seed {seed}: canonical bytes drifted under permutation"
            );
        }
    }

    #[test]
    fn reversing_leg_i128_min_and_pair_difference_group_overlap_return_errors() {
        let mut legs = Vec::new();
        assert!(matches!(
            push_reversing_leg(&mut legs, Id128([1; 16]), 1000, 1, i128::MIN),
            Err(ConcordatError::Overflow(_))
        ));

        let parent = Id128([1; 16]);
        let sub = Id128([2; 16]);
        let chart = consolidation_chart();
        let members = vec![
            EntityMemberInput {
                entity_id: parent,
                book_id: Id128([10; 16]),
                known_at: 1,
                balances: vec![],
            },
            EntityMemberInput {
                entity_id: sub,
                book_id: Id128([20; 16]),
                known_at: 1,
                balances: vec![],
            },
        ];
        let input = ConsolidationInput {
            consolidation_book_id: Id128([99; 16]),
            branch_id: Id128::TRUNK,
            known_at: 1,
            period: "FY2026-P03".into(),
            effective_through: DateDay(90),
            accounts: chart,
            units: vec![1],
            members: members.clone(),
            intercompany_pairs: vec![IntercompanyPairSpec {
                pair_code: "IC-1".into(),
                kind: IntercompanyPairKind::ReciprocalReceivablePayable,
                entity_a: parent,
                account_a: 1300,
                entity_b: sub,
                account_b: 2300,
                difference_account: Some(5400),
                max_fx_residual: 100,
            }],
            intercompany_accounts: vec![5400],
            ownership: vec![],
            income: IncomeInput {
                periods: vec!["FY2026-P03".into()],
                effective_from: DateDay(60),
                members,
            },
        };
        let err = consolidate(&input).unwrap_err();
        assert!(
            err.to_string()
                .contains("both a group account and a declared pair's account"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn duplicate_intercompany_pair_endpoint_is_refused_and_wide_bridge_deltas_cancel() {
        // Two pairs claiming the same (parent, 1300) endpoint must never double-eliminate
        // or mask an unmatched balance on a third entity (FA-INV-13).
        let parent = Id128([1; 16]);
        let sub1 = Id128([2; 16]);
        let sub2 = Id128([3; 16]);
        let sub3 = Id128([4; 16]);
        let members = vec![
            EntityMemberInput {
                entity_id: parent,
                book_id: Id128([11; 16]),
                known_at: 1,
                balances: vec![AccountBalance {
                    account_id: 1300,
                    unit_id: 1,
                    debits: 100,
                    credits: 0,
                }],
            },
            EntityMemberInput {
                entity_id: sub1,
                book_id: Id128([12; 16]),
                known_at: 1,
                balances: vec![AccountBalance {
                    account_id: 2300,
                    unit_id: 1,
                    debits: 0,
                    credits: 100,
                }],
            },
            EntityMemberInput {
                entity_id: sub2,
                book_id: Id128([13; 16]),
                known_at: 1,
                balances: vec![AccountBalance {
                    account_id: 2300,
                    unit_id: 1,
                    debits: 0,
                    credits: 100,
                }],
            },
            EntityMemberInput {
                entity_id: sub3,
                book_id: Id128([14; 16]),
                known_at: 1,
                balances: vec![AccountBalance {
                    account_id: 1300,
                    unit_id: 1,
                    debits: 100,
                    credits: 0,
                }],
            },
        ];
        let pairs = vec![
            IntercompanyPairSpec {
                pair_code: "IC-1".into(),
                kind: IntercompanyPairKind::ReciprocalReceivablePayable,
                entity_a: parent,
                account_a: 1300,
                entity_b: sub1,
                account_b: 2300,
                difference_account: None,
                max_fx_residual: 0,
            },
            IntercompanyPairSpec {
                pair_code: "IC-2".into(),
                kind: IntercompanyPairKind::ReciprocalReceivablePayable,
                entity_a: parent,
                account_a: 1300,
                entity_b: sub2,
                account_b: 2300,
                difference_account: None,
                max_fx_residual: 0,
            },
        ];
        let err = match_intercompany_pairs(&members, &pairs, &[1]).unwrap_err();
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("is assigned to both pair `IC-1` and `IC-2`")
                && err_msg
                    .contains("each entity/account endpoint may belong to only one aggregate pair"),
            "unexpected error: {err_msg}"
        );

        // Wide cancelling explanations [i128::MAX, i128::MAX, -i128::MAX] must round-trip.
        let bridge = BookToBookBridge {
            parent_book_id: Id128([1; 16]),
            parent_known_at: 1,
            layered_book_id: Id128([2; 16]),
            layered_known_at: 2,
            rows: vec![BookToBookBridgeRow {
                account_id: 1000,
                account_code: "1000".into(),
                unit_id: 1,
                parent_net: 0,
                adjustments_net: i128::MAX,
                layered_net: i128::MAX,
                explanations: vec![
                    BridgeExplanation {
                        entry_id: 1,
                        rule_version_oid: Oid([1; 32]),
                        reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                        net_delta: i128::MAX,
                    },
                    BridgeExplanation {
                        entry_id: 2,
                        rule_version_oid: Oid([1; 32]),
                        reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                        net_delta: i128::MAX,
                    },
                    BridgeExplanation {
                        entry_id: 3,
                        rule_version_oid: Oid([1; 32]),
                        reason_code: BookToBookReasonCode::M1TemporaryDepreciation,
                        net_delta: -i128::MAX,
                    },
                ],
            }],
        };
        let encoded = bridge.canonical_bytes().unwrap();
        assert_eq!(BookToBookBridge::decode(&encoded).unwrap(), bridge);
    }

    /// Unit proof for `fa-consolidation-acquisition-allocation-7jbc`:
    /// 1. No-goodwill purchase price mismatch (ConocoPhillips 8-K scale: consideration
    ///    16,558M vs historical capital 8,088M, goodwill 0, identifiable fair-value
    ///    step-up + DTL + pre-acq RE reconciling exact 8,470M excess).
    /// 2. Goodwill acquisition (Occidental scale: goodwill 5,885M + identifiable net-asset
    ///    step-up reconciling consideration).
    /// 3. Planted negative controls: unbound/missing allocation refuses InvestmentEquityMismatch,
    ///    unbalanced allocation (1-cent defect), zero evidence OID, and stale historical equity
    ///    all refuse cleanly.
    #[test]
    fn acquisition_date_allocations_reconcile_no_goodwill_and_goodwill_and_refuse_tamper() {
        let p = Id128([0xaa; 16]);
        let s = Id128([0xbb; 16]);
        let mut chart = consolidation_chart();
        chart.push(account(1600, "1600", "PP&E", 1));
        chart.push(account(1700, "1700", "Goodwill", 1));
        chart.push(account(2400, "2400", "Deferred Tax Liability", 2));
        chart.push(account(3300, "3300", "Retained Earnings", 3));

        // 1. ConocoPhillips-style no-goodwill purchase price mismatch:
        // Parent invested 16_558_00 (100% of sub); Sub has contributed capital 8_088_00
        // and pre-acquisition retained earnings 1_500_00, plus PP&E 9_588_00.
        // Excess over contributed capital = 8_470_00 = Dr PP&E step-up 9_000_00
        // + Cr DTL 2_030_00 + Dr pre-acq RE 1_500_00 + Dr Goodwill 0.
        let member = |entity_id: Id128, balances: Vec<AccountBalance>| EntityMemberInput {
            entity_id,
            book_id: entity_id,
            known_at: 10,
            balances,
        };
        let parent_member = member(
            p,
            vec![
                bal(1000, 1, 3_442_00, 0),
                bal(1500, 1, 16_558_00, 0),
                bal(3000, 1, 0, 20_000_00),
            ],
        );
        let sub_member = member(
            s,
            vec![
                bal(1600, 1, 9_588_00, 0),
                bal(3100, 1, 0, 8_088_00),
                bal(3300, 1, 0, 1_500_00),
            ],
        );
        let base_input = |alloc: Option<AcquisitionAllocationSpec>| ConsolidationInput {
            consolidation_book_id: Id128([0x77; 16]),
            branch_id: Id128::TRUNK,
            known_at: 10,
            period: "FY2026-P03".into(),
            effective_through: DateDay(90),
            accounts: chart.clone(),
            units: vec![1],
            members: vec![parent_member.clone(), sub_member.clone()],
            intercompany_pairs: vec![],
            intercompany_accounts: vec![],
            ownership: vec![OwnershipSpec {
                parent_entity: p,
                subsidiary_entity: s,
                ownership_bps: 10_000,
                investment_account_id: 1500,
                subsidiary_equity_account_ids: vec![3100],
                nci_equity_account_id: None,
                nci_income_account_id: None,
                rounding_law: RoundingLaw::HalfEven,
                acquisition_allocation: alloc,
            }],
            income: IncomeInput {
                periods: vec!["FY2026-P03".into()],
                effective_from: DateDay(60),
                members: vec![member(p, vec![]), member(s, vec![])],
            },
        };

        // Without an allocation, mismatch refuses InvestmentEquityMismatch.
        assert!(matches!(
            consolidate(&base_input(None)),
            Err(ConcordatError::InvestmentEquityMismatch { .. })
        ));

        let no_goodwill = AcquisitionAllocationSpec {
            unit_id: 1,
            consideration_mantissa: 16_558_00,
            historical_equity_mantissa: 8_088_00,
            goodwill_account_id: None,
            goodwill_mantissa: 0,
            components: vec![
                AcquisitionAllocationComponent {
                    entity_id: s,
                    account_id: 1600,
                    side: 0,
                    mantissa: 9_000_00,
                    label: "PP&E fair-value step-up".into(),
                },
                AcquisitionAllocationComponent {
                    entity_id: s,
                    account_id: 2400,
                    side: 1,
                    mantissa: 2_030_00,
                    label: "Deferred tax liability on step-up".into(),
                },
                AcquisitionAllocationComponent {
                    entity_id: s,
                    account_id: 3300,
                    side: 0,
                    mantissa: 1_500_00,
                    label: "Eliminate pre-acquisition retained earnings".into(),
                },
            ],
            evidence_oid: Oid([0x42; 32]),
        };
        let run = consolidate(&base_input(Some(no_goodwill.clone())))
            .expect("no-goodwill allocation reconciles");
        assert_eq!(run.equity_reconciliations.len(), 1);
        assert_eq!(
            run.equity_reconciliations[0].consolidated_total_equity,
            20_000_00
        );
        // Consolidated Assets = Cash 3_442_00 + PP&E (9_588_00 + 9_000_00) = 22_030_00;
        // Consolidated Liabilities = DTL 2_030_00; Consolidated Equity = 20_000_00.
        let bs_val = |code: &str| {
            run.balance_sheet
                .lines
                .iter()
                .find(|l| l.code == code && l.unit_id == 1)
                .unwrap()
                .amounts[0]
        };
        assert_eq!(bs_val("assets"), 22_030_00);
        assert_eq!(bs_val("liabilities"), 2_030_00);
        assert_eq!(bs_val("total_equity"), 20_000_00);

        // Component permutation invariance (canonical leg ordering -> identical bytes).
        let mut permuted = no_goodwill.clone();
        permuted.components.reverse();
        assert_eq!(
            consolidate(&base_input(Some(permuted)))
                .unwrap()
                .canonical_bytes()
                .unwrap(),
            run.canonical_bytes().unwrap()
        );

        // 2. Occidental-style positive goodwill allocation (5_885_00 goodwill + 2_585_00 net components).
        let with_goodwill = AcquisitionAllocationSpec {
            unit_id: 1,
            consideration_mantissa: 16_558_00,
            historical_equity_mantissa: 8_088_00,
            goodwill_account_id: Some(1700),
            goodwill_mantissa: 5_885_00,
            components: vec![
                AcquisitionAllocationComponent {
                    entity_id: s,
                    account_id: 1600,
                    side: 0,
                    mantissa: 1_085_00,
                    label: "Identifiable PP&E step-up".into(),
                },
                AcquisitionAllocationComponent {
                    entity_id: s,
                    account_id: 3300,
                    side: 0,
                    mantissa: 1_500_00,
                    label: "Pre-acquisition retained earnings".into(),
                },
            ],
            evidence_oid: Oid([0x43; 32]),
        };
        let gw_run =
            consolidate(&base_input(Some(with_goodwill.clone()))).expect("goodwill reconciles");
        let gw_bs = |code: &str| {
            gw_run
                .balance_sheet
                .lines
                .iter()
                .find(|l| l.code == code && l.unit_id == 1)
                .unwrap()
                .amounts[0]
        };
        // Assets = Cash 3_442_00 + PP&E 10_673_00 + Goodwill 5_885_00 = 20_000_00.
        assert_eq!(gw_bs("assets"), 20_000_00);
        assert_eq!(gw_bs("liabilities"), 0);
        assert_eq!(gw_bs("total_equity"), 20_000_00);

        // 3. Planted negative controls: 1-cent imbalance, zero evidence OID, stale equity.
        let mut bad_balance = with_goodwill.clone();
        bad_balance.goodwill_mantissa += 1;
        assert!(consolidate(&base_input(Some(bad_balance))).is_err());

        let mut bad_ev = with_goodwill.clone();
        bad_ev.evidence_oid = Oid([0; 32]);
        assert!(consolidate(&base_input(Some(bad_ev))).is_err());

        let mut stale_eq = with_goodwill;
        stale_eq.historical_equity_mantissa -= 1;
        assert!(consolidate(&base_input(Some(stale_eq))).is_err());
    }
}
