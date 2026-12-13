//! Book-to-book adjustment layers and reconciliation bridges (plan §12.2, FA-INV-13).

use std::collections::{BTreeMap, BTreeSet};

use fa_model::{DecodeError, EncodeError, Id128, Oid, Reader, Writer, domain_digest};
use fa_statements::{Account, AccountBalance};

use crate::{BOOK_TO_BOOK_BRIDGE_FORMAT, ConcordatError, MAX_BRIDGE_ENTRIES, Sum, checked_net};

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
