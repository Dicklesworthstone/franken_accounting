//! Reserved availability (plan §5.4, §5.5): the refold every `LimitCell`
//! must agree with.
//!
//! The kernel keeps limit cells as its concurrency witnesses (the interim
//! posture of Appendix H R-ESC): one per lifetime-limited account, and one
//! per period for a budget cap (a period-scoped limit). This module
//! recomputes every expected cell from the immutable payloads alone —
//! posted legs of posting classes, reserved legs of unresolved holds, the
//! full original legs of a resolved hold released, and counted migration
//! chunks activated together by Finalize — keyed the way the kernel
//! keys them (posted and reserved legs in the entry's period, released legs
//! in the hold's period), compares it with the stored cell, generation
//! included, and checks that the stored cell is bound to its account (its
//! `account_ref`) and, for a period cell, to its period. A cell is a
//! witness, never truth: drift is a finding for `fa verify availability`
//! (exit 8), never a correction applied to the journal.
//!
//! **Scope.** Verification covers the expected cells: the vertex at
//! `limit_cell_vid(account)` for a lifetime limit, and at
//! `period_cell_vid(account, period)` for every period of the book for a
//! budget cap. `LimitCell` vertices that no limited account's identity
//! references are outside this check and are not reported; a green result
//! does not claim every stored `LimitCell` vertex was examined.

use std::collections::BTreeMap;

use fa_journal::genesis::BookContext;
use fa_journal::limit::{
    BalanceLimit, CellLimitState, LimitCell, LimitScope, cell_account, cell_period, cell_vid,
    decode_cell_limit_state, fold_limit_cells_at,
};
use fa_journal::rows::{AccountRow, PeriodRow};
use fa_model::symbols::label;
use fa_money::Side;
use fgdb::Database;
use fgdb_types::{CommitSeq, VId};

use crate::{KernelError, RegisterError, resolve_known_at};

/// One expected cell as the refold sees it, in its account's normal-balance
/// sign: a limited account's lifetime cell (`period: None`), or one period
/// cell of a budget-capped account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountAvailability {
    pub account: VId,
    pub code: String,
    pub period: Option<String>,
    pub normal: Side,
    /// Effective bound in force on this cell (pinned bound for pinned earlier
    /// or closed periods; `lower: None, upper: None` for explicitly unbounded
    /// earlier/closed periods; the account's current bound for active cells).
    pub limit: BalanceLimit,
    /// Full expected per-cell bound state (`Inherited`, `Pinned`, `Unbounded`, `Deactivated`).
    pub limit_state: CellLimitState,
    /// The refolded cell (the truth the stored cell must equal).
    pub cell: LimitCell,
    pub net: i128,
    pub pending_out: i128,
    pub pending_in: i128,
}

/// One expected cell whose stored state disagrees with the refold; `stored`
/// is `None` when the cell is missing or malformed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailabilityDrift {
    pub account: VId,
    pub code: String,
    /// The period of a budget cap's cell; `None` for a lifetime cell.
    pub period: Option<String>,
    pub stored: Option<LimitCell>,
    pub refolded: LimitCell,
    /// The account the stored cell claims (`account_ref`); `None` when the
    /// cell is missing or its reference is absent or malformed. Anything but
    /// `Some(account)` is drift even when the sums agree.
    pub stored_account: Option<VId>,
    /// That account's code, when it names an account of this book.
    pub stored_account_code: Option<String>,
    /// The period the stored cell claims (`effective_period`); for a period
    /// cell anything but `Some(period)` is drift, and for a lifetime cell any
    /// present or malformed `effective_period` is drift.
    pub stored_period: Option<String>,
    /// The stored per-cell bound state (`Inherited`, `Pinned`, `Unbounded`,
    /// `Deactivated`), or `None` when the cell is missing or malformed.
    pub stored_limit_state: Option<CellLimitState>,
    /// The expected per-cell bound state refolded from the journal.
    pub refolded_limit_state: CellLimitState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailabilityVerification {
    pub known_at: CommitSeq,
    /// Limited accounts (lifetime or budget-capped).
    pub accounts_checked: usize,
    /// Expected cells examined (one per lifetime limit, one per period per
    /// budget cap).
    pub cells_checked: usize,
    pub accounts: Vec<AccountAvailability>,
    pub drift: Vec<AvailabilityDrift>,
}

impl AvailabilityVerification {
    #[must_use]
    pub fn is_green(&self) -> bool {
        self.drift.is_empty()
    }
}

/// Refold every expected limit cell at `known_at` (head when `None`) via the
/// shared [`fold_limit_cells_at`] journal fold and compare it with the stored
/// `LimitCell` at the derived identity: sums, generation, `account_ref`,
/// `effective_period`, and per-cell pinned/unbounded/inherited bound state.
pub fn verify_availability<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    known_at: Option<CommitSeq>,
) -> Result<AvailabilityVerification, RegisterError> {
    let seq = resolve_known_at(db, known_at)?;
    let mut limited: BTreeMap<VId, (AccountRow, BalanceLimit)> = BTreeMap::new();
    let mut tracked_limits: BTreeMap<VId, Option<BalanceLimit>> = BTreeMap::new();
    let mut codes: BTreeMap<VId, String> = BTreeMap::new();
    let mut periods: Vec<String> = Vec::new();
    for row in fa_journal::op_witness::vertices_at(db, seq)? {
        if row.labels.contains(&label::PERIOD) {
            let p = PeriodRow::decode(&row)?;
            periods.push(p.code);
            continue;
        }
        if !row.labels.contains(&label::ACCOUNT) {
            continue;
        }
        let account = AccountRow::decode(&row)?;
        codes.insert(row.vid, account.code.clone());
        if let Some(limit) = BalanceLimit::decode(&row)? {
            tracked_limits.insert(row.vid, Some(limit));
            limited.insert(row.vid, (account, limit));
        }
    }
    periods.sort();
    periods.dedup();

    let folded = fold_limit_cells_at(db, book, &tracked_limits, seq)?;

    let mut expected_keys: Vec<(VId, Option<String>)> = Vec::new();
    for (vid, (_, limit)) in &limited {
        match limit.scope {
            LimitScope::Lifetime => expected_keys.push((*vid, None)),
            LimitScope::Period => {
                for p in &periods {
                    expected_keys.push((*vid, Some(p.clone())));
                }
            }
        }
    }

    let mut accounts = Vec::with_capacity(expected_keys.len());
    let mut drift = Vec::new();
    for (vid, period) in expected_keys {
        let (account, account_limit) = limited
            .get(&vid)
            .ok_or_else(|| KernelError::Corrupt("refold lost an account".into()))?;
        let expected = folded.get(&(vid, period.clone())).copied().ok_or_else(|| {
            KernelError::Corrupt("shared limit fold lost an expected cell".into())
        })?;
        let normal = if account.normal_balance == 0 {
            Side::Debit
        } else {
            Side::Credit
        };
        let row = db
            .vertex_at(cell_vid(vid, period.as_deref()), seq)?
            .filter(|row| row.labels.contains(&label::LIMIT_CELL));
        let stored = row.as_ref().and_then(|r| LimitCell::decode(r).ok());
        let stored_account = row.as_ref().and_then(|r| cell_account(r).ok().flatten());
        let stored_period_res = row.as_ref().map(cell_period);
        let stored_period = stored_period_res
            .as_ref()
            .and_then(|res| res.as_ref().ok().cloned().flatten());
        let period_bound = stored_period_res
            .as_ref()
            .is_some_and(|res| res.as_ref().ok() == Some(&period));
        let stored_limit_state = row
            .as_ref()
            .and_then(|r| decode_cell_limit_state(r, *account_limit).ok());
        if stored != Some(expected.cell)
            || stored_account != Some(vid)
            || !period_bound
            || stored_limit_state != Some(expected.state)
        {
            drift.push(AvailabilityDrift {
                account: vid,
                code: account.code.clone(),
                period: period.clone(),
                stored,
                refolded: expected.cell,
                stored_account,
                stored_account_code: stored_account.and_then(|a| codes.get(&a).cloned()),
                stored_period,
                stored_limit_state,
                refolded_limit_state: expected.state,
            });
        }
        let (net, pending_out, pending_in) = expected.cell.availability(normal)?;
        let effective_limit = expected.state.effective_limit().unwrap_or(BalanceLimit {
            lower: None,
            upper: None,
            scope: account_limit.scope,
        });
        accounts.push(AccountAvailability {
            account: vid,
            code: account.code.clone(),
            period,
            normal,
            limit: effective_limit,
            limit_state: expected.state,
            cell: expected.cell,
            net,
            pending_out,
            pending_in,
        });
    }
    accounts.sort_by(|a, b| (&a.code, &a.period).cmp(&(&b.code, &b.period)));
    drift.sort_by(|a, b| (&a.code, &a.period).cmp(&(&b.code, &b.period)));
    Ok(AvailabilityVerification {
        known_at: seq,
        accounts_checked: limited.len(),
        cells_checked: accounts.len(),
        accounts,
        drift,
    })
}
