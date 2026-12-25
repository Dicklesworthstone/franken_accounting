//! Whole-chart aging/control coverage reconstructed from two authenticated
//! native sources. Selection never hides zero accounts or source defects, and
//! a net zero across accounts or units never establishes reconciliation.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    Certificate as NativeCertificate, MAX_REPORT_BUNDLE_BYTES, ReportError, ReportRow, Selection,
    VerifiedAging, VerifiedAgingAmounts, VerifiedAgingReconciliationRow, VerifiedReportAccount,
    aging, failed, hash_parts, metadata, open_items,
};
use crate::codec::{Reader, Writer};

const FORMAT: &[u8] = b"fa:aging-portfolio-certificate:v1";
const OUTPUT_FORMAT: &[u8] = b"fa:aging-portfolio:v1";
const DIGEST_DOMAIN: &[u8] = b"fa:aging-portfolio-digest:v1";
const MAX_ACCOUNTS: usize = 4096;
const MAX_CHART_ACCOUNTS: usize = 1_000_000;
const MAX_DETAIL_ROWS: usize = 100_000;

/// The exact accounting question, distinct from disclosure authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgingPortfolioScope {
    AllPosting,
    /// Strict identity order; an empty subset remains distinct from AllPosting.
    Selected(Vec<u128>),
}

/// A recipient-owned portfolio question. Supply this independently of the
/// certificate, with a fixed recorded prefix and strictly increasing bucket
/// bounds. Selected account identities must be sorted and distinct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgingPortfolioRequest {
    pub scope: AgingPortfolioScope,
    pub known_at: u64,
    pub effective_through: i32,
    pub upper_bounds: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAgingPortfolioAccount {
    pub account: VerifiedReportAccount,
    pub rows: Vec<VerifiedAgingReconciliationRow>,
}

/// Every selected posting account and every omitted posting account at the
/// historical prefix, including zero-activity leaves. This is an internal
/// accounting comparison, not an attestation by an external subledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAgingPortfolio {
    pub book_id: [u8; 16],
    pub scope: AgingPortfolioScope,
    pub known_at: u64,
    pub effective_through: i32,
    pub upper_bounds: Vec<u32>,
    /// Account-code order, including selected leaves with no native-unit row.
    pub accounts: Vec<VerifiedAgingPortfolioAccount>,
    pub uncovered_accounts: Vec<VerifiedReportAccount>,
    pub aging_certificate_digest: [u8; 32],
    pub control_certificate_digest: [u8; 32],
}

impl VerifiedAgingPortfolio {
    pub fn is_complete(&self) -> bool {
        self.uncovered_accounts.is_empty()
    }
    pub fn is_reconciled(&self) -> bool {
        self.accounts
            .iter()
            .flat_map(|account| &account.rows)
            .all(|row| row.difference == 0)
    }
    pub fn is_complete_and_reconciled(&self) -> bool {
        self.is_complete() && self.is_reconciled()
    }
    pub fn has_pending_reservations(&self) -> bool {
        self.accounts
            .iter()
            .flat_map(|account| &account.rows)
            .any(|row| row.pending_debits != 0 || row.pending_credits != 0)
    }
}

pub(super) fn expect(
    report: &VerifiedAgingPortfolio,
    expected: &AgingPortfolioRequest,
) -> Result<(), ReportError> {
    if let AgingPortfolioScope::Selected(accounts) = &expected.scope
        && (accounts.len() > MAX_ACCOUNTS || !accounts.windows(2).all(|pair| pair[0] < pair[1]))
    {
        return Err(failed(
            "portfolio_request",
            "recipient account identities must be distinct, strictly ordered and bounded to 4096",
        ));
    }
    if expected.upper_bounds.len() > 128
        || !expected
            .upper_bounds
            .windows(2)
            .all(|pair| pair[0] < pair[1])
        || report.scope != expected.scope
        || report.known_at != expected.known_at
        || report.effective_through != expected.effective_through
        || report.upper_bounds != expected.upper_bounds
    {
        return Err(failed(
            "portfolio_request",
            "verified portfolio does not answer the recipient's exact scope, recorded prefix, cutoff and bucket question",
        ));
    }
    Ok(())
}

pub(super) struct Certificate<'a> {
    pub scope: AgingPortfolioScope,
    pub aging: &'a [u8],
    pub control: &'a [u8],
    pub output: &'a [u8],
    pub digest: [u8; 32],
}

pub(super) fn recognizes(bytes: &[u8]) -> bool {
    Reader::new(bytes)
        .bytes(64, "portfolio.format")
        .is_ok_and(|format| format == FORMAT)
}

pub(super) fn decode(bytes: &[u8]) -> Result<Certificate<'_>, ReportError> {
    if bytes.len() > MAX_REPORT_BUNDLE_BYTES {
        return Err(failed("bounded_input", "portfolio exceeds 64 MiB"));
    }
    let mut r = Reader::new(bytes);
    if r.bytes(64, "portfolio.format")? != FORMAT {
        return Err(failed("supported_report", "unsupported aging portfolio"));
    }
    r.u128("portfolio.producer")?;
    r.fixed::<32>("portfolio.capability")?;
    let scope = match r.u8("portfolio.scope")? {
        0 => AgingPortfolioScope::AllPosting,
        1 => {
            let count = r.count(MAX_ACCOUNTS, 16, "portfolio.accounts")?;
            let mut accounts = Vec::with_capacity(count);
            for _ in 0..count {
                accounts.push(r.u128("portfolio.account")?);
            }
            if !accounts.windows(2).all(|pair| pair[0] < pair[1]) {
                return Err(failed(
                    "portfolio_selection",
                    "selected account identities must be distinct and strictly ordered",
                ));
            }
            AgingPortfolioScope::Selected(accounts)
        }
        _ => return Err(failed("portfolio_selection", "unknown portfolio scope")),
    };
    let aging = r.bytes(MAX_REPORT_BUNDLE_BYTES, "portfolio.aging")?;
    let control = r.bytes(MAX_REPORT_BUNDLE_BYTES, "portfolio.control")?;
    let output = r.bytes(MAX_REPORT_BUNDLE_BYTES, "portfolio.output")?;
    let digest = r.fixed("portfolio.digest")?;
    r.finish("portfolio certificate")?;
    let body = &bytes[..bytes.len() - 32];
    if hash_parts(DIGEST_DOMAIN, &[&(body.len() as u32).to_le_bytes(), body]) != digest {
        return Err(failed(
            "certificate_digest",
            "portfolio commitment differs from its exact canonical body",
        ));
    }
    Ok(Certificate {
        scope,
        aging,
        control,
        output,
        digest,
    })
}

pub(super) fn bind(
    aging: &aging::Certificate<'_>,
    source: &NativeCertificate<'_>,
    control: &NativeCertificate<'_>,
) -> Result<(), ReportError> {
    if source.selection != Selection::OpenItems(None)
        || control.selection != Selection::AsOf(aging.effective_through)
        || source.book != control.book
        || source.branch != [0; 16]
        || control.branch != [0; 16]
        || source.known_at != control.known_at
        || source.journal_root != control.journal_root
        || source.leaves != control.leaves
        || source.time_selection.is_some()
        || control.time_selection.is_some()
        || source.dimension.is_some()
        || control.dimension.is_some()
        || source.functional
        || control.functional
    {
        return Err(failed(
            "portfolio_selection",
            "portfolio requires whole-book native aging and stock at the same trunk prefix and cutoff",
        ));
    }
    if source.registry_digest != control.registry_digest {
        return Err(failed(
            "registry_closure",
            "both portfolio sources must bind one original registry closure",
        ));
    }
    Ok(())
}

fn subtract(left: i128, right: i128) -> Result<i128, ReportError> {
    left.checked_sub(right)
        .ok_or_else(|| failed("exact_arithmetic", "portfolio net or difference overflow"))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn replay(
    certificate: &Certificate<'_>,
    aging_certificate: &aging::Certificate<'_>,
    control_digest: [u8; 32],
    schema: &metadata::Schema,
    aging: VerifiedAging,
    control_rows: Vec<ReportRow>,
    units: &[u32],
) -> Result<(VerifiedAgingPortfolio, Vec<u8>), ReportError> {
    if schema.accounts.len() > MAX_CHART_ACCOUNTS {
        return Err(failed(
            "bounded_input",
            "portfolio historical chart exceeds 1000000 accounts",
        ));
    }
    // Accounts that became summaries later and still have rows of their own.
    let retained: BTreeSet<u128> = control_rows
        .iter()
        .map(|row| row.account)
        .chain(aging.totals.iter().map(|total| total.account))
        .filter(|id| schema.promoted_accounts.contains(id))
        .collect();
    let selected: BTreeSet<u128> = match &certificate.scope {
        AgingPortfolioScope::AllPosting => {
            let mut ids = BTreeSet::new();
            for (&id, account) in &schema.accounts {
                if account.is_leaf || retained.contains(&id) {
                    if ids.len() == MAX_ACCOUNTS {
                        return Err(failed(
                            "bounded_input",
                            "portfolio AllPosting scope exceeds MAX_ACCOUNTS (4096 posting leaves)",
                        ));
                    }
                    ids.insert(id);
                }
            }
            ids
        }
        AgingPortfolioScope::Selected(accounts) => {
            if accounts.len() > MAX_ACCOUNTS {
                return Err(failed(
                    "bounded_input",
                    "portfolio Selected scope exceeds MAX_ACCOUNTS (4096 accounts)",
                ));
            }
            for id in accounts {
                if !schema
                    .accounts
                    .get(id)
                    .is_some_and(|a| a.is_leaf || schema.promoted_accounts.contains(id))
                {
                    return Err(failed(
                        "portfolio_selection",
                        "portfolio selects an absent or summary account",
                    ));
                }
            }
            accounts.iter().copied().collect()
        }
    };
    if selected_detail_row_count(&selected, &aging, &control_rows)
        .is_none_or(|n| n > MAX_DETAIL_ROWS)
    {
        return Err(failed(
            "bounded_input",
            "selected portfolio scope exceeds MAX_DETAIL_ROWS (100000 detail rows)",
        ));
    }
    // Partition complete source rows once. Even unselected rows must refer to
    // real posting accounts and registered units; selection is not validation.
    let posting = |id: u128, unit: u32| -> Result<(), ReportError> {
        if !schema
            .accounts
            .get(&id)
            .is_some_and(|a| a.is_leaf || retained.contains(&id))
            || units.binary_search(&unit).is_err()
        {
            return Err(failed(
                "portfolio_sources",
                "a source row uses an absent/summary account or unregistered unit",
            ));
        }
        Ok(())
    };
    let mut controls: BTreeMap<u128, BTreeMap<u32, ReportRow>> = BTreeMap::new();
    for row in control_rows {
        posting(row.account, row.unit)?;
        if controls
            .entry(row.account)
            .or_default()
            .insert(row.unit, row)
            .is_some()
        {
            return Err(failed("portfolio_sources", "repeated control cell"));
        }
    }
    let mut opens: BTreeMap<u128, BTreeMap<u32, VerifiedAgingAmounts>> = BTreeMap::new();
    for total in aging.totals {
        posting(total.account, total.unit_id)?;
        if opens
            .entry(total.account)
            .or_default()
            .insert(total.unit_id, total.amounts)
            .is_some()
        {
            return Err(failed("portfolio_sources", "repeated aging total"));
        }
    }
    for cell in &aging.cells {
        posting(cell.account, cell.unit_id)?;
    }
    for item in &aging.items {
        posting(item.item.account, item.item.unit_id)?;
    }
    let mut accounts = Vec::with_capacity(selected.len());
    let mut uncovered_accounts = Vec::new();
    for (&id, declared) in &schema.accounts {
        if !(declared.is_leaf || retained.contains(&id) || selected.contains(&id)) {
            continue;
        }
        let account = open_items::account(id, schema)?;
        if !selected.contains(&id) {
            uncovered_accounts.push(account);
            continue;
        }
        let controls = controls.remove(&id).unwrap_or_default();
        let opens = opens.remove(&id).unwrap_or_default();
        let units: BTreeSet<_> = controls.keys().chain(opens.keys()).copied().collect();
        let mut rows = Vec::with_capacity(units.len());
        for unit_id in units {
            let control = controls.get(&unit_id);
            let empty = VerifiedAgingAmounts::default();
            let open = opens.get(&unit_id).unwrap_or(&empty);
            let posted_debits = control.map_or(0, |row| row.debits);
            let posted_credits = control.map_or(0, |row| row.credits);
            let posted_net = subtract(posted_debits, posted_credits)?;
            let open_net = subtract(open.debits, open.credits)?;
            rows.push(VerifiedAgingReconciliationRow {
                unit_id,
                posted_debits,
                posted_credits,
                pending_debits: control.map_or(0, |row| row.debits_pending),
                pending_credits: control.map_or(0, |row| row.credits_pending),
                open_debits: open.debits,
                open_credits: open.credits,
                open_item_count: open.item_count,
                posted_net,
                open_net,
                difference: subtract(posted_net, open_net)?,
            });
        }
        accounts.push(VerifiedAgingPortfolioAccount { account, rows });
    }
    accounts.sort_by(|a, b| a.account.code.cmp(&b.account.code));
    uncovered_accounts.sort_by(|a, b| a.code.cmp(&b.code));
    let report = VerifiedAgingPortfolio {
        book_id: aging.book_id,
        scope: certificate.scope.clone(),
        known_at: aging.known_at,
        effective_through: aging.effective_through,
        upper_bounds: aging_certificate.upper_bounds.clone(),
        accounts,
        uncovered_accounts,
        aging_certificate_digest: aging_certificate.digest,
        control_certificate_digest: control_digest,
    };
    let output = encode(&report);
    if output != certificate.output {
        return Err(failed(
            "report_recomputation",
            "portfolio selection, chart coverage, metadata, native-unit comparisons or verdicts differ from independent replay",
        ));
    }
    Ok((report, output))
}

fn write_account(w: &mut Writer, account: &VerifiedReportAccount) {
    w.u128(account.account)
        .bytes(account.code.as_bytes())
        .bytes(account.name.as_bytes())
        .u8(account.account_type)
        .u8(account.normal_balance)
        .u8(u8::from(account.is_leaf))
        .u64(account.created_at);
}

fn encode(report: &VerifiedAgingPortfolio) -> Vec<u8> {
    let mut w = Writer::default();
    w.bytes(OUTPUT_FORMAT).fixed(&report.book_id);
    match &report.scope {
        AgingPortfolioScope::AllPosting => {
            w.u8(0);
        }
        AgingPortfolioScope::Selected(accounts) => {
            w.u8(1).count(accounts.len());
            for account in accounts {
                w.u128(*account);
            }
        }
    }
    w.u64(report.known_at)
        .i32(report.effective_through)
        .count(report.upper_bounds.len());
    for bound in &report.upper_bounds {
        w.u32(*bound);
    }
    w.count(report.accounts.len());
    for account in &report.accounts {
        write_account(&mut w, &account.account);
        w.count(account.rows.len());
        for row in &account.rows {
            w.u32(row.unit_id)
                .i128(row.posted_debits)
                .i128(row.posted_credits)
                .i128(row.pending_debits)
                .i128(row.pending_credits)
                .i128(row.open_debits)
                .i128(row.open_credits)
                .u64(row.open_item_count)
                .i128(row.posted_net)
                .i128(row.open_net)
                .i128(row.difference);
        }
    }
    w.count(report.uncovered_accounts.len());
    for account in &report.uncovered_accounts {
        write_account(&mut w, account);
    }
    w.u8(u8::from(report.is_complete()))
        .u8(u8::from(report.is_reconciled()))
        .u8(u8::from(report.is_complete_and_reconciled()))
        .u8(u8::from(report.has_pending_reservations()));
    w.buf
}

fn selected_detail_row_count(
    selected: &BTreeSet<u128>,
    aging: &VerifiedAging,
    control_rows: &[ReportRow],
) -> Option<usize> {
    let mut count = 0usize;
    let mut add = |n: usize| -> Option<()> {
        count = count.checked_add(n)?;
        Some(())
    };
    control_rows
        .iter()
        .filter(|row| selected.contains(&row.account))
        .try_for_each(|_| add(1))?;
    aging
        .totals
        .iter()
        .filter(|row| selected.contains(&row.account))
        .try_for_each(|_| add(1))?;
    aging
        .cells
        .iter()
        .filter(|row| selected.contains(&row.account))
        .try_for_each(|_| add(1))?;
    aging
        .items
        .iter()
        .filter(|item| selected.contains(&item.item.account))
        .try_for_each(|item| {
            add(1)?;
            add(item.item.applications.len())
        })?;
    Some(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{
        VerifiedAgedOpenItem, VerifiedAgingBand, VerifiedAgingCell, VerifiedAgingTotal,
        VerifiedApplication, VerifiedOpenItem,
    };

    #[test]
    fn portfolio_row_cap_counts_after_filtering_and_enforces_exact_boundaries() {
        const AR: u128 = 1001;
        const AP: u128 = 2001;
        const USD: u32 = 1;
        let mut schema = metadata::Schema::default();
        schema.accounts.insert(
            AR,
            metadata::Account {
                code: "1200".into(),
                name: "AR".into(),
                account_type: 1,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: i64::from(USD),
                limit: None,
                created_at: 1,
            },
        );
        schema.accounts.insert(
            AP,
            metadata::Account {
                code: "2000".into(),
                name: "AP".into(),
                account_type: 2,
                normal_balance: 1,
                is_leaf: true,
                unit_policy: i64::from(USD),
                limit: None,
                created_at: 1,
            },
        );
        let dummy_app = VerifiedApplication {
            entry: 99,
            ordinal: 0,
            amount: 1,
            recorded_at: 2,
            live: false,
        };
        let make_item = |account: u128, debit: bool, apps: usize| VerifiedAgedOpenItem {
            item: VerifiedOpenItem {
                entry: account,
                ordinal: 0,
                account,
                unit_id: USD,
                debit,
                effective_date: 20_500,
                recorded_at: 2,
                original: 100,
                applied: 0,
                applied_out: 0,
                open: 100,
                applications: vec![dummy_app.clone(); apps],
            },
            age_days: 0,
            bucket: 0,
        };
        let make_aging = |ar_apps: usize, ap_apps: usize| VerifiedAging {
            book_id: [1; 16],
            known_at: 2,
            effective_through: 20_500,
            account_filter: None,
            source_certificate_digest: [2; 32],
            bands: vec![VerifiedAgingBand {
                lower_inclusive: 0,
                upper_inclusive: None,
            }],
            items: vec![make_item(AR, true, ar_apps), make_item(AP, false, ap_apps)],
            cells: vec![
                VerifiedAgingCell {
                    account: AR,
                    unit_id: USD,
                    bucket: 0,
                    amounts: VerifiedAgingAmounts {
                        debits: 100,
                        credits: 0,
                        item_count: 1,
                    },
                },
                VerifiedAgingCell {
                    account: AP,
                    unit_id: USD,
                    bucket: 0,
                    amounts: VerifiedAgingAmounts {
                        debits: 0,
                        credits: 100,
                        item_count: 1,
                    },
                },
            ],
            totals: vec![
                VerifiedAgingTotal {
                    account: AR,
                    unit_id: USD,
                    amounts: VerifiedAgingAmounts {
                        debits: 100,
                        credits: 0,
                        item_count: 1,
                    },
                },
                VerifiedAgingTotal {
                    account: AP,
                    unit_id: USD,
                    amounts: VerifiedAgingAmounts {
                        debits: 0,
                        credits: 100,
                        item_count: 1,
                    },
                },
            ],
        };
        let control_rows = vec![
            ReportRow {
                account: AR,
                code: "1200".into(),
                name: "AR".into(),
                account_type: 1,
                unit: USD,
                debits: 100,
                credits: 0,
                debits_pending: 0,
                credits_pending: 0,
            },
            ReportRow {
                account: AP,
                code: "2000".into(),
                name: "AP".into(),
                account_type: 2,
                unit: USD,
                debits: 0,
                credits: 100,
                debits_pending: 0,
                credits_pending: 0,
            },
        ];
        let aging_cert = aging::Certificate {
            source: &[],
            effective_through: 20_500,
            upper_bounds: Vec::new(),
            output: &[],
            digest: [3; 32],
        };
        let expected_report = VerifiedAgingPortfolio {
            book_id: [1; 16],
            scope: AgingPortfolioScope::Selected(vec![AR]),
            known_at: 2,
            effective_through: 20_500,
            upper_bounds: Vec::new(),
            accounts: vec![VerifiedAgingPortfolioAccount {
                account: open_items::account(AR, &schema).unwrap(),
                rows: vec![VerifiedAgingReconciliationRow {
                    unit_id: USD,
                    posted_debits: 100,
                    posted_credits: 0,
                    pending_debits: 0,
                    pending_credits: 0,
                    open_debits: 100,
                    open_credits: 0,
                    open_item_count: 1,
                    posted_net: 100,
                    open_net: 100,
                    difference: 0,
                }],
            }],
            uncovered_accounts: vec![open_items::account(AP, &schema).unwrap()],
            aging_certificate_digest: [3; 32],
            control_certificate_digest: [4; 32],
        };
        let expected_output = encode(&expected_report);
        let cert = Certificate {
            scope: AgingPortfolioScope::Selected(vec![AR]),
            aging: &[],
            control: &[],
            output: &expected_output,
            digest: [5; 32],
        };

        // Unselected AP holding > MAX_DETAIL_ROWS rows must NOT block Selected([AR]).
        let (verified, _) = replay(
            &cert,
            &aging_cert,
            [4; 32],
            &schema,
            make_aging(0, MAX_DETAIL_ROWS + 5),
            control_rows.clone(),
            &[USD],
        )
        .expect("unselected rows above cap must pass post-filter verification");
        assert!(verified.is_reconciled());

        // Exact boundaries on selected AR (4 base rows + ar_apps) at cap-1, cap, cap+1.
        for (target_rows, expect_ok) in [
            (MAX_DETAIL_ROWS - 1, true),
            (MAX_DETAIL_ROWS, true),
            (MAX_DETAIL_ROWS + 1, false),
        ] {
            let result = replay(
                &cert,
                &aging_cert,
                [4; 32],
                &schema,
                make_aging(target_rows - 4, 0),
                control_rows.clone(),
                &[USD],
            );
            if expect_ok {
                assert!(
                    result.is_ok(),
                    "selected rows={target_rows} <= MAX_DETAIL_ROWS must verify: {result:?}"
                );
            } else {
                let err = result.expect_err("selected rows above MAX_DETAIL_ROWS must fail");
                assert_eq!(err.predicate, "bounded_input");
                assert!(err.detail.contains("MAX_DETAIL_ROWS"), "{err:?}");
            }
        }
    }

    #[test]
    fn portfolio_account_cap_counts_after_filtering_and_enforces_exact_boundaries() {
        const AR: u128 = 1;
        const USD: u32 = 1;
        let make_account = |id: u128, is_leaf: bool| metadata::Account {
            code: format!("{id:06}"),
            name: format!("Acct {id}"),
            account_type: 1,
            normal_balance: 0,
            is_leaf,
            unit_policy: -1,
            limit: None,
            created_at: 1,
        };
        let empty_aging = VerifiedAging {
            book_id: [1; 16],
            known_at: 2,
            effective_through: 20_500,
            account_filter: None,
            source_certificate_digest: [2; 32],
            bands: vec![VerifiedAgingBand {
                lower_inclusive: 0,
                upper_inclusive: None,
            }],
            items: Vec::new(),
            cells: Vec::new(),
            totals: Vec::new(),
        };
        let aging_cert = aging::Certificate {
            source: &[],
            effective_through: 20_500,
            upper_bounds: Vec::new(),
            output: &[],
            digest: [3; 32],
        };

        // 1. Selected([AR]) must verify even when total schema accounts > MAX_ACCOUNTS.
        let mut big_schema = metadata::Schema::default();
        for id in 1..=(MAX_ACCOUNTS as u128 + 10) {
            big_schema.accounts.insert(id, make_account(id, true));
        }
        let mut uncovered: Vec<_> = (2..=(MAX_ACCOUNTS as u128 + 10))
            .map(|id| open_items::account(id, &big_schema).unwrap())
            .collect();
        uncovered.sort_by(|a, b| a.code.cmp(&b.code));
        let selected_report = VerifiedAgingPortfolio {
            book_id: [1; 16],
            scope: AgingPortfolioScope::Selected(vec![AR]),
            known_at: 2,
            effective_through: 20_500,
            upper_bounds: Vec::new(),
            accounts: vec![VerifiedAgingPortfolioAccount {
                account: open_items::account(AR, &big_schema).unwrap(),
                rows: Vec::new(),
            }],
            uncovered_accounts: uncovered,
            aging_certificate_digest: [3; 32],
            control_certificate_digest: [4; 32],
        };
        let selected_output = encode(&selected_report);
        let selected_cert = Certificate {
            scope: AgingPortfolioScope::Selected(vec![AR]),
            aging: &[],
            control: &[],
            output: &selected_output,
            digest: [5; 32],
        };
        let (verified, _) = replay(
            &selected_cert,
            &aging_cert,
            [4; 32],
            &big_schema,
            empty_aging.clone(),
            Vec::new(),
            &[USD],
        )
        .expect("Selected([AR]) must verify on a >4096-account chart");
        assert_eq!(verified.accounts.len(), 1);
        assert_eq!(verified.uncovered_accounts.len(), MAX_ACCOUNTS + 9);

        // AllPosting on > MAX_ACCOUNTS posting leaves must fail bounded_input.
        let all_over_cert = Certificate {
            scope: AgingPortfolioScope::AllPosting,
            aging: &[],
            control: &[],
            output: &[],
            digest: [5; 32],
        };
        let err = replay(
            &all_over_cert,
            &aging_cert,
            [4; 32],
            &big_schema,
            empty_aging.clone(),
            Vec::new(),
            &[USD],
        )
        .expect_err("AllPosting with > MAX_ACCOUNTS posting leaves must fail");
        assert_eq!(err.predicate, "bounded_input");
        assert!(err.detail.contains("MAX_ACCOUNTS"), "{err:?}");

        // 2. AllPosting with exact MAX_ACCOUNTS posting leaves + 100 summary accounts
        //    (total schema.accounts > MAX_ACCOUNTS) must verify cleanly.
        let mut mixed_schema = metadata::Schema::default();
        for id in 1..=(MAX_ACCOUNTS as u128) {
            mixed_schema.accounts.insert(id, make_account(id, true));
        }
        for s in 1..=100u128 {
            mixed_schema
                .accounts
                .insert(100_000 + s, make_account(100_000 + s, false));
        }
        assert!(mixed_schema.accounts.len() > MAX_ACCOUNTS);
        let mut all_accounts: Vec<_> = (1..=(MAX_ACCOUNTS as u128))
            .map(|id| VerifiedAgingPortfolioAccount {
                account: open_items::account(id, &mixed_schema).unwrap(),
                rows: Vec::new(),
            })
            .collect();
        all_accounts.sort_by(|a, b| a.account.code.cmp(&b.account.code));
        let all_report = VerifiedAgingPortfolio {
            book_id: [1; 16],
            scope: AgingPortfolioScope::AllPosting,
            known_at: 2,
            effective_through: 20_500,
            upper_bounds: Vec::new(),
            accounts: all_accounts,
            uncovered_accounts: Vec::new(),
            aging_certificate_digest: [3; 32],
            control_certificate_digest: [4; 32],
        };
        let all_output = encode(&all_report);
        let all_cert = Certificate {
            scope: AgingPortfolioScope::AllPosting,
            aging: &[],
            control: &[],
            output: &all_output,
            digest: [5; 32],
        };
        let (verified_all, _) = replay(
            &all_cert,
            &aging_cert,
            [4; 32],
            &mixed_schema,
            empty_aging,
            Vec::new(),
            &[USD],
        )
        .expect("AllPosting at exact MAX_ACCOUNTS leaves with summary headers must verify");
        assert_eq!(verified_all.accounts.len(), MAX_ACCOUNTS);
        assert!(verified_all.uncovered_accounts.is_empty());
    }

    #[test]
    fn a_promoted_account_belongs_to_the_portfolio_while_it_has_rows() {
        const USD: u32 = 1;
        // 1 takes postings; 2 and 3 became summaries, only 2 has an amount; 4
        // never took a posting.
        let mut schema = metadata::Schema::default();
        for (id, is_leaf) in [(1, true), (2, false), (3, false), (4, false)] {
            schema.accounts.insert(
                id,
                metadata::Account {
                    code: format!("{id}000"),
                    name: format!("Account {id}"),
                    account_type: 1,
                    normal_balance: 0,
                    is_leaf,
                    unit_policy: -1,
                    limit: None,
                    created_at: 1,
                },
            );
        }
        schema.promoted_accounts.extend([2, 3]);
        let control = |id: u128| ReportRow {
            account: id,
            code: format!("{id}000"),
            name: format!("Account {id}"),
            account_type: 1,
            unit: USD,
            debits: 5,
            credits: 5,
            debits_pending: 0,
            credits_pending: 0,
        };
        let check = |scope: AgingPortfolioScope,
                     printed: &[u128],
                     uncovered: &[u128],
                     controls: Vec<ReportRow>| {
            let expected = VerifiedAgingPortfolio {
                book_id: [1; 16],
                scope: scope.clone(),
                known_at: 2,
                effective_through: 20_500,
                upper_bounds: Vec::new(),
                accounts: printed
                    .iter()
                    .map(|&id| VerifiedAgingPortfolioAccount {
                        account: open_items::account(id, &schema).unwrap(),
                        rows: controls
                            .iter()
                            .filter(|row| row.account == id)
                            .map(|row| VerifiedAgingReconciliationRow {
                                unit_id: USD,
                                posted_debits: row.debits,
                                posted_credits: row.credits,
                                pending_debits: 0,
                                pending_credits: 0,
                                open_debits: 0,
                                open_credits: 0,
                                open_item_count: 0,
                                posted_net: 0,
                                open_net: 0,
                                difference: 0,
                            })
                            .collect(),
                    })
                    .collect(),
                uncovered_accounts: uncovered
                    .iter()
                    .map(|&id| open_items::account(id, &schema).unwrap())
                    .collect(),
                aging_certificate_digest: [3; 32],
                control_certificate_digest: [4; 32],
            };
            let output = encode(&expected);
            replay(
                &Certificate {
                    scope,
                    aging: &[],
                    control: &[],
                    output: &output,
                    digest: [5; 32],
                },
                &aging::Certificate {
                    source: &[],
                    effective_through: 20_500,
                    upper_bounds: Vec::new(),
                    output: &[],
                    digest: [3; 32],
                },
                [4; 32],
                &schema,
                VerifiedAging {
                    book_id: [1; 16],
                    known_at: 2,
                    effective_through: 20_500,
                    account_filter: None,
                    source_certificate_digest: [2; 32],
                    bands: vec![VerifiedAgingBand {
                        lower_inclusive: 0,
                        upper_inclusive: None,
                    }],
                    items: Vec::new(),
                    cells: Vec::new(),
                    totals: Vec::new(),
                },
                controls,
                &[USD],
            )
            .map(|(report, _)| assert_eq!(report, expected))
            .map_err(|error| error.predicate)
        };
        let all = AgingPortfolioScope::AllPosting;
        let selected = |ids: &[u128]| AgingPortfolioScope::Selected(ids.to_vec());
        let rows = || vec![control(1), control(2)];
        assert_eq!(check(all.clone(), &[1, 2], &[], rows()), Ok(()));
        let wrong: [(&[u128], &[u128]); 4] = [
            (&[1], &[]),
            (&[1], &[2]),
            (&[1, 2, 3], &[]),
            (&[1, 2], &[3]),
        ];
        for (printed, uncovered) in wrong {
            assert_eq!(
                check(all.clone(), printed, uncovered, rows()),
                Err("report_recomputation"),
                "{printed:?} {uncovered:?}"
            );
        }
        // A selection that leaves the account out has to say so.
        assert_eq!(check(selected(&[1]), &[1], &[2], rows()), Ok(()));
        assert_eq!(
            check(selected(&[1]), &[1], &[], rows()),
            Err("report_recomputation")
        );
        // A named one is reported even without an amount.
        assert_eq!(check(selected(&[2, 3]), &[2, 3], &[1], rows()), Ok(()));
        // An account that never took a posting has no place in either source.
        assert_eq!(
            check(selected(&[4]), &[4], &[1, 2], rows()),
            Err("portfolio_selection")
        );
        assert_eq!(
            check(all, &[1], &[], vec![control(1), control(4)]),
            Err("portfolio_sources")
        );
    }
}
