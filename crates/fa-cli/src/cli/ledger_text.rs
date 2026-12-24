//! What a person reads from `fa gl detail`, `fa gl roll-forward`, `fa gl aging` and
//! `fa gl cash-flow` (`fa-y1vr`).
//! The robot events carry the same figures field by field.

use std::collections::BTreeMap;

use fa_journal::AccountRow;
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_time::DateDay;
use fgdb_types::VId;

use super::{Fail, hex, render_amount};

/// Rows whose columns are as wide as their widest cell. A heading that starts with `>` aligns
/// its column to the right.
struct Table {
    right: Vec<bool>,
    rows: Vec<Row>,
}

enum Row {
    Cells(Vec<String>),
    /// A line of its own, such as the account the next rows belong to.
    Line(String),
}

impl Table {
    fn new(headings: Vec<String>) -> Self {
        Self {
            right: headings.iter().map(|h| h.starts_with('>')).collect(),
            rows: vec![Row::Cells(
                headings
                    .iter()
                    .map(|h| h.trim_start_matches('>').to_string())
                    .collect(),
            )],
        }
    }

    fn line(&mut self, text: String) {
        self.rows.push(Row::Line(text));
    }

    fn row(&mut self, cells: Vec<String>) {
        self.rows.push(Row::Cells(cells));
    }

    fn lines(&self) -> Vec<String> {
        let mut widths = vec![0; self.right.len()];
        for row in &self.rows {
            if let Row::Cells(cells) = row {
                for (width, cell) in widths.iter_mut().zip(cells) {
                    *width = (*width).max(cell.chars().count());
                }
            }
        }
        self.rows
            .iter()
            .map(|row| match row {
                Row::Line(text) => text.clone(),
                Row::Cells(cells) => {
                    let mut line = String::new();
                    for ((cell, width), right) in cells.iter().zip(&widths).zip(&self.right) {
                        let pad = " ".repeat(width.saturating_sub(cell.chars().count()));
                        let (before, after) = if *right { (&*pad, "") } else { ("", &*pad) };
                        line.push_str("  ");
                        line.push_str(before);
                        line.push_str(cell);
                        line.push_str(after);
                    }
                    line.trim_end().to_string()
                }
            })
            .collect()
    }
}

fn headings(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_string()).collect()
}

fn amount(unit_id: u32, mantissa: i128, units: &UnitRegistry) -> Result<String, Fail> {
    render_amount(Amount::new(UnitId(unit_id), mantissa), units)
}

/// A column of its own shows on which side an amount stands, so the other side stays empty.
fn nonzero(unit_id: u32, mantissa: i128, units: &UnitRegistry) -> Result<String, Fail> {
    if mantissa == 0 {
        Ok(String::new())
    } else {
        amount(unit_id, mantissa, units)
    }
}

fn missing_account(report: &str, id: u128) -> Fail {
    Fail::Internal(format!("{report} omits account {id:032x}"))
}

/// Every selected account with its opening balance, its legs and its closing balance.
pub(super) fn general_ledger(gl: &fa::GeneralLedger, units: &UnitRegistry) -> Result<String, Fail> {
    let accounts: BTreeMap<u128, _> = gl.accounts().iter().map(|a| (a.id, a)).collect();
    let mut table = Table::new(headings(&[
        "date", "recorded", "class", "reason", ">debit", ">credit", ">balance",
    ]));
    for cell in gl.cells() {
        let account = accounts
            .get(&cell.account_id)
            .ok_or_else(|| missing_account("gl detail", cell.account_id))?;
        table.line(format!("{} {}", account.code, account.name));
        let none = String::new;
        table.row(vec![
            gl.effective_from().render(),
            none(),
            "opening".into(),
            none(),
            none(),
            none(),
            amount(cell.unit_id, cell.opening, units)?,
        ]);
        let lines = gl
            .lines()
            .get(cell.line_start as usize..cell.line_end as usize)
            .ok_or_else(|| Fail::Internal("gl cell line range out of bounds".into()))?;
        for line in lines {
            let bucket = gl
                .buckets()
                .get(line.bucket_index as usize)
                .ok_or_else(|| Fail::Internal("gl line bucket_index out of bounds".into()))?;
            table.row(vec![
                line.effective_day.render(),
                line.recorded_seq.to_string(),
                bucket.class.name().unwrap_or("unknown").into(),
                bucket.reason_code.clone(),
                nonzero(cell.unit_id, line.debits, units)?,
                nonzero(cell.unit_id, line.credits, units)?,
                amount(cell.unit_id, line.running_balance, units)?,
            ]);
        }
        table.row(vec![
            gl.effective_through().render(),
            none(),
            "closing".into(),
            none(),
            amount(cell.unit_id, cell.debits, units)?,
            amount(cell.unit_id, cell.credits, units)?,
            amount(cell.unit_id, cell.closing, units)?,
        ]);
    }
    let mut text = vec![format!(
        "gl detail `{}`, {} to {}, known at {}: {} line(s). Balances are debits minus credits.",
        gl.label(),
        gl.effective_from(),
        gl.effective_through(),
        gl.known_at().0,
        gl.lines().len()
    )];
    text.extend(table.lines());
    Ok(text.join("\n"))
}

/// Each account from its opening to its closing balance, with what moved it in between.
pub(super) fn roll_forward(report: &fa::RollForward, units: &UnitRegistry) -> Result<String, Fail> {
    let accounts: BTreeMap<u128, _> = report.accounts.iter().map(|a| (a.id, a)).collect();
    let mut table = Table::new(headings(&["movement", ">amount"]));
    let opening = format!("opening {}", report.effective_from);
    let closing = format!("closing {}", report.effective_through);
    // Opening, net change and closing over the accounts of one unit; None once it leaves i128.
    let mut totals: BTreeMap<u32, (usize, [Option<i128>; 3])> = BTreeMap::new();
    for row in &report.rows {
        let account = accounts
            .get(&row.account_id)
            .ok_or_else(|| missing_account("roll-forward", row.account_id))?;
        table.line(format!("{} {}", account.code, account.name));
        table.row(vec![
            opening.clone(),
            amount(row.unit_id, row.opening, units)?,
        ]);
        for (bucket, moved) in report.buckets.iter().zip(&row.activity) {
            if *moved == 0 {
                continue;
            }
            let mut name = bucket.class.name().unwrap_or("unknown").to_string();
            if !bucket.reason_code.is_empty() {
                name.push_str(&format!(", reason {}", bucket.reason_code));
            }
            if let Some(digest) = &bucket.rule_digest {
                name.push_str(&format!(", rule {}", &hex(digest)[..12]));
            }
            table.row(vec![name, amount(row.unit_id, *moved, units)?]);
        }
        table.row(vec![
            "net change".into(),
            amount(row.unit_id, row.net_change, units)?,
        ]);
        table.row(vec![
            closing.clone(),
            amount(row.unit_id, row.closing, units)?,
        ]);
        let (count, sums) = totals.entry(row.unit_id).or_insert((0, [Some(0); 3]));
        *count += 1;
        for (sum, part) in sums
            .iter_mut()
            .zip([row.opening, row.net_change, row.closing])
        {
            *sum = sum.and_then(|sum| sum.checked_add(part));
        }
    }
    for (unit_id, (count, sums)) in totals {
        if count < 2 {
            continue;
        }
        table.line(format!("total of {count} accounts"));
        for (name, sum) in [&*opening, "net change", &*closing].into_iter().zip(sums) {
            let shown = match sum {
                Some(sum) => amount(unit_id, sum, units)?,
                None => "outside the exact amount range".into(),
            };
            table.row(vec![name.into(), shown]);
        }
    }
    let mut text = vec![format!(
        "roll-forward `{}`, {} to {}, known at {}: {} movement(s). Amounts are debits minus credits.",
        report.label,
        report.effective_from,
        report.effective_through,
        report.known_at,
        report.movements.len()
    )];
    text.extend(table.lines());
    Ok(text.join("\n"))
}

/// What a cash-flow report is and which accounts it counts as cash. `legs` is the number of
/// legs it classified or adjusted by name; the robot event lists each of them.
fn cash_heading(
    title: &str,
    name: &str,
    source: &fa::GeneralLedger,
    legs: Option<(usize, &str)>,
) -> Vec<String> {
    let cash: Vec<String> = source
        .accounts()
        .iter()
        .map(|account| format!("{} {}", account.code, account.name))
        .collect();
    let mut text = vec![
        format!(
            "{title} `{name}`, {} to {}, known at {}",
            source.effective_from(),
            source.effective_through(),
            source.known_at().0
        ),
        format!("cash accounts: {}", cash.join(", ")),
    ];
    if let Some((count, what)) = legs {
        text.push(format!("{count} {what}, listed with --json"));
    }
    text
}

/// Cash from its opening to its closing balance, with what came in and went out per activity.
pub(super) fn cash_flow(
    title: &str,
    name: &str,
    source: &fa::GeneralLedger,
    legs: Option<(usize, &str)>,
    flows: &[fa::CashFlowUnit],
    units: &UnitRegistry,
) -> Result<String, Fail> {
    let mut table = Table::new(headings(&["activity", ">inflows", ">outflows", ">net"]));
    let opening = format!("opening {}", source.effective_from());
    let closing = format!("closing {}", source.effective_through());
    for flow in flows {
        let whole = |name: &str, sum: i128| -> Result<Vec<String>, Fail> {
            let sum = amount(flow.unit_id, sum, units)?;
            Ok(vec![name.into(), String::new(), String::new(), sum])
        };
        table.row(whole(&opening, flow.opening)?);
        for (name, part) in [
            ("operating", flow.operating),
            ("investing", flow.investing),
            ("financing", flow.financing),
            ("exchange effects", flow.exchange_effects),
        ] {
            table.row(vec![
                name.into(),
                amount(flow.unit_id, part.inflows, units)?,
                amount(flow.unit_id, part.outflows, units)?,
                amount(flow.unit_id, part.net, units)?,
            ]);
        }
        table.row(whole("net change", flow.net_change)?);
        table.row(whole(&closing, flow.closing)?);
    }
    let mut text = cash_heading(title, name, source, legs);
    text.extend(table.lines());
    Ok(text.join("\n"))
}

/// Cash from operations worked back from net income. The report itself refuses unless that
/// equals the operating cash of the cash legs, so the table has no line for a difference.
pub(super) fn indirect_cash_flow(
    report: &fa::IndirectCashFlow,
    units: &UnitRegistry,
) -> Result<String, Fail> {
    let source = report.cash().source();
    let mut table = Table::new(headings(&["activity", ">amount"]));
    let opening = format!("opening {}", source.effective_from());
    let closing = format!("closing {}", source.effective_through());
    for flow in report.units() {
        for (name, sum) in [
            ("net income", flow.net_income),
            ("non-cash items", flow.non_cash),
            ("working capital", flow.working_capital),
            ("non-operating items", flow.non_operating),
            ("operating", flow.operating),
            ("investing", flow.investing),
            ("financing", flow.financing),
            ("exchange effects", flow.exchange_effects),
            ("net change", flow.net_change),
            (&*opening, flow.opening),
            (&*closing, flow.closing),
        ] {
            table.row(vec![name.into(), amount(flow.unit_id, sum, units)?]);
        }
    }
    let mut text = cash_heading(
        "indirect cash flow",
        &report.definition().name,
        source,
        Some((report.contributions().len(), "adjusted leg(s)")),
    );
    text.extend(table.lines());
    Ok(text.join("\n"))
}

/// One open amount in an aging, whichever date it is aged from.
struct Aged<'a> {
    item: &'a fa_registers::OpenItem,
    date: DateDay,
    days: u64,
    bucket: usize,
    open: i128,
}

/// `0`, `31-60`, `over 90`.
fn band_name(band: &fa::AgingBand) -> String {
    match band.upper_inclusive {
        Some(upper) if upper == band.lower_inclusive => upper.to_string(),
        Some(upper) => format!("{}-{upper}", band.lower_inclusive),
        None if band.lower_inclusive == 0 => "all".into(),
        None => format!("over {}", band.lower_inclusive - 1),
    }
}

fn side_name(side: Side) -> String {
    if side == Side::Debit {
        "debit"
    } else {
        "credit"
    }
    .into()
}

/// Open amounts with one column per age band. Debits and credits are totalled apart, as the
/// report does: an unapplied receipt does not make an overdue invoice younger or smaller.
fn aged_table(
    date_heading: &str,
    bands: &[fa::AgingBand],
    aged: &[Aged<'_>],
    cells: &[fa::AgingCell],
    totals: &[fa::AgingTotal],
    accounts: &BTreeMap<VId, AccountRow>,
    units: &UnitRegistry,
) -> Result<Vec<String>, Fail> {
    let mut names = headings(&["entry", ">leg", date_heading, ">days", "side"]);
    names.extend(bands.iter().map(|band| format!(">{}", band_name(band))));
    names.push(">open".into());
    let mut table = Table::new(names);
    let mut by_account: BTreeMap<&str, (VId, &str)> = BTreeMap::new();
    for total in totals {
        let account = accounts
            .get(&total.account)
            .ok_or_else(|| missing_account("aging", total.account.0))?;
        by_account.insert(&account.code, (total.account, &account.name));
    }
    let across = |bucket: usize, shown: &str| -> Vec<String> {
        (0..bands.len())
            .map(|band| if band == bucket { shown } else { "" }.to_string())
            .collect()
    };
    for (code, (vid, name)) in by_account {
        table.line(format!("{code} {name}"));
        for one in aged.iter().filter(|one| one.item.account == vid) {
            let open = amount(one.item.unit_id, one.open, units)?;
            let mut row = vec![
                format!("{:032x}", one.item.entry.0),
                one.item.ordinal.to_string(),
                one.date.render(),
                one.days.to_string(),
                side_name(one.item.side),
            ];
            row.extend(across(one.bucket, &open));
            row.push(open);
            table.row(row);
        }
        for total in totals.iter().filter(|total| total.account == vid) {
            for (side, sum) in [
                (Side::Debit, total.amounts.debits),
                (Side::Credit, total.amounts.credits),
            ] {
                if sum == 0 {
                    continue;
                }
                let mut row = vec!["total".to_string(), String::new(), String::new()];
                row.extend([String::new(), side_name(side)]);
                let mut columns = vec![String::new(); bands.len()];
                for cell in cells
                    .iter()
                    .filter(|cell| cell.account == vid && cell.unit_id == total.unit_id)
                {
                    let part = match side {
                        Side::Debit => cell.amounts.debits,
                        Side::Credit => cell.amounts.credits,
                    };
                    if let Some(column) = columns.get_mut(cell.bucket) {
                        *column = nonzero(cell.unit_id, part, units)?;
                    }
                }
                row.extend(columns);
                row.push(amount(total.unit_id, sum, units)?);
                table.row(row);
            }
        }
    }
    Ok(table.lines())
}

/// Open amounts by the days since each leg's effective date.
pub(super) fn aging(
    report: &fa::EffectiveDateAging,
    accounts: &BTreeMap<VId, AccountRow>,
    units: &UnitRegistry,
) -> Result<String, Fail> {
    let mut text = vec![format!(
        "aging by effective date at {}, known at {}: {} open item(s)",
        report.effective_through,
        report.known_at.0,
        report.items.len()
    )];
    if !report.items.is_empty() {
        let aged: Vec<Aged<'_>> = report
            .items
            .iter()
            .map(|one| Aged {
                item: &one.item,
                date: one.item.effective_date,
                days: one.age_days,
                bucket: one.bucket,
                open: one.item.open,
            })
            .collect();
        text.extend(aged_table(
            "date",
            &report.bands,
            &aged,
            &report.cells,
            &report.totals,
            accounts,
            units,
        )?);
    }
    Ok(text.join("\n"))
}

/// Open amounts by the days past their contractual due date, then every open item without one.
pub(super) fn due_date_aging(
    report: &fa::DueDateAging,
    accounts: &BTreeMap<VId, AccountRow>,
    units: &UnitRegistry,
) -> Result<String, Fail> {
    let mut text = vec![format!(
        "aging by due date at {}, known at {}: {} scheduled part(s), {} open item(s) without a due date",
        report.effective_through,
        report.known_at.0,
        report.items.len(),
        report.unscheduled.len()
    )];
    if !report.items.is_empty() {
        let aged: Vec<Aged<'_>> = report
            .items
            .iter()
            .map(|one| Aged {
                item: &one.item,
                date: one.due_date,
                days: one.days_past_due,
                bucket: one.bucket,
                open: one.open,
            })
            .collect();
        text.extend(aged_table(
            "due",
            &report.bands,
            &aged,
            &report.cells,
            &report.totals,
            accounts,
            units,
        )?);
    }
    if !report.unscheduled.is_empty() {
        let mut table = Table::new(headings(&[
            "without a due date",
            ">leg",
            "account",
            "date",
            "side",
            "why",
            ">open",
        ]));
        for row in &report.unscheduled {
            let account = accounts
                .get(&row.item.account)
                .ok_or_else(|| missing_account("aging", row.item.account.0))?;
            table.row(vec![
                format!("{:032x}", row.item.entry.0),
                row.item.ordinal.to_string(),
                account.code.clone(),
                row.item.effective_date.render(),
                side_name(row.item.side),
                match row.reason {
                    fa::Unscheduled::NoTerms => "no terms recorded".into(),
                    fa::Unscheduled::MissingMaturity => "terms name no maturity".into(),
                    fa::Unscheduled::Disputed { reason_code } => {
                        format!("disputed, reason {reason_code}")
                    }
                },
                amount(row.item.unit_id, row.item.open, units)?,
            ]);
        }
        for total in &report.unscheduled_totals {
            let account = accounts
                .get(&total.account)
                .ok_or_else(|| missing_account("aging", total.account.0))?;
            for (side, sum) in [
                (Side::Debit, total.amounts.debits),
                (Side::Credit, total.amounts.credits),
            ] {
                if sum != 0 {
                    table.row(vec![
                        "total".into(),
                        String::new(),
                        account.code.clone(),
                        String::new(),
                        side_name(side),
                        String::new(),
                        amount(total.unit_id, sum, units)?,
                    ]);
                }
            }
        }
        text.extend(table.lines());
    }
    Ok(text.join("\n"))
}

/// The last line of an aging of one account: its open items against its control balance.
pub(super) fn control_line(
    account: &str,
    rows: &[fa::AgingReconciliationRow],
    units: &UnitRegistry,
) -> Result<String, Fail> {
    if rows.is_empty() {
        return Ok(format!("control {account}: no balance and no open item"));
    }
    let parts = rows
        .iter()
        .map(|row| {
            let verdict = if row.difference == 0 {
                "ties"
            } else {
                "DOES NOT TIE"
            };
            Ok(format!(
                "control {account}: balance {}, open items {}, difference {}: {verdict}",
                amount(row.unit_id, row.posted_net, units)?,
                amount(row.unit_id, row.open_net, units)?,
                amount(row.unit_id, row.difference, units)?,
            ))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    Ok(parts.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::{Table, band_name, control_line, headings};

    #[test]
    fn a_control_account_that_differs_from_its_open_items_says_so() {
        let units = fa_money::UnitRegistry::with_defaults();
        let usd = units.lookup("USD").expect("USD").0;
        let row = fa::AgingReconciliationRow {
            unit_id: usd,
            posted_debits: 31000,
            posted_credits: 0,
            pending_debits: 0,
            pending_credits: 0,
            open_debits: 30000,
            open_credits: 0,
            open_item_count: 1,
            posted_net: 31000,
            open_net: 30000,
            difference: 1000,
        };
        assert_eq!(
            control_line("1200", &[row], &units).unwrap_or_else(|_| panic!("a line")),
            "control 1200: balance 310.00 USD, open items 300.00 USD, difference 10.00 USD: DOES NOT TIE"
        );
        assert_eq!(
            control_line("1200", &[], &units).unwrap_or_else(|_| panic!("a line")),
            "control 1200: no balance and no open item"
        );
    }

    #[test]
    fn columns_are_as_wide_as_their_widest_cell_and_amounts_end_together() {
        let mut table = Table::new(headings(&["name", ">amount"]));
        table.line("1200 Accounts receivable".into());
        table.row(vec!["é".into(), "5.00 USD".into()]);
        table.row(vec!["a longer name".into(), "1500.00 USD".into()]);
        assert_eq!(
            table.lines(),
            [
                "  name                amount",
                "1200 Accounts receivable",
                "  é                 5.00 USD",
                "  a longer name  1500.00 USD",
            ]
        );
    }

    #[test]
    fn a_band_is_named_by_the_days_it_covers() {
        let names: Vec<String> = fa::AgingBuckets::thirty_day()
            .bands()
            .iter()
            .map(band_name)
            .collect();
        assert_eq!(names, ["0", "1-30", "31-60", "61-90", "over 90"]);
        let one = fa::AgingBuckets::new(Vec::new()).expect("no bound");
        let names: Vec<String> = one.bands().iter().map(band_name).collect();
        assert_eq!(names, ["all"]);
    }
}
