//! The fixed v1 BalanceSheet and IncomeStatement definitions used by this
//! consolidation method. Their canonical bytes are constructed from the
//! method's closed line vocabulary, never from a producer-selected definition.

use super::{Balances, Chart, ReportError, Totals, framed_hash, invalid, statement};
use crate::codec::{Reader, Writer};
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
enum Source {
    Account {
        kind: u8,
        credit: bool,
    },
    Formula {
        add: &'static [usize],
        subtract: &'static [usize],
    },
}
#[derive(Clone, Copy)]
struct Line {
    code: &'static str,
    label: &'static str,
    source: Source,
}
const BALANCE: &[Line] = &[
    Line {
        code: "assets",
        label: "Assets",
        source: Source::Account {
            kind: 1,
            credit: false,
        },
    },
    Line {
        code: "liabilities",
        label: "Liabilities",
        source: Source::Account {
            kind: 2,
            credit: true,
        },
    },
    Line {
        code: "equity",
        label: "Posted equity",
        source: Source::Account {
            kind: 3,
            credit: true,
        },
    },
    Line {
        code: "unclosed_revenue",
        label: "Unclosed revenue, all years",
        source: Source::Account {
            kind: 4,
            credit: true,
        },
    },
    Line {
        code: "unclosed_expense",
        label: "Unclosed expenses, all years",
        source: Source::Account {
            kind: 5,
            credit: false,
        },
    },
    Line {
        code: "unclosed_earnings",
        label: "Unclosed earnings, all years",
        source: Source::Formula {
            add: &[3],
            subtract: &[4],
        },
    },
    Line {
        code: "total_equity",
        label: "Equity including unclosed earnings",
        source: Source::Formula {
            add: &[2, 5],
            subtract: &[],
        },
    },
    Line {
        code: "liabilities_and_equity",
        label: "Liabilities and equity including unclosed earnings",
        source: Source::Formula {
            add: &[1, 6],
            subtract: &[],
        },
    },
    Line {
        code: "balance_check",
        label: "Assets less liabilities and equity (must equal zero)",
        source: Source::Formula {
            add: &[0],
            subtract: &[7],
        },
    },
];
const INCOME: &[Line] = &[
    Line {
        code: "revenue",
        label: "Revenue",
        source: Source::Account {
            kind: 4,
            credit: true,
        },
    },
    Line {
        code: "expense",
        label: "Expenses",
        source: Source::Account {
            kind: 5,
            credit: false,
        },
    },
    Line {
        code: "net_income",
        label: "Net income",
        source: Source::Formula {
            add: &[0],
            subtract: &[1],
        },
    },
];

fn definition(activity: bool) -> Vec<u8> {
    let lines = if activity { INCOME } else { BALANCE };
    let (name, title) = if activity {
        ("income-statement", "Income statement")
    } else {
        ("balance-sheet", "Balance sheet")
    };
    let mut w = Writer::default();
    w.fixed(b"FA-STATEMENT-DEF\0")
        .u16(1)
        .u16(0)
        .bytes(name.as_bytes())
        .bytes(title.as_bytes())
        .u32(1)
        .u8(u8::from(activity))
        .count(lines.len());
    for line in lines {
        w.bytes(line.code.as_bytes()).bytes(line.label.as_bytes());
        match line.source {
            Source::Account { kind, credit } => {
                w.u8(0).count(1).u8(kind).u8(u8::from(credit));
            }
            Source::Formula { add, subtract } => {
                w.u8(1);
                for operands in [add, subtract] {
                    w.count(operands.len());
                    for &operand in operands {
                        w.bytes(lines[operand].code.as_bytes());
                    }
                }
            }
        }
    }
    w.count(usize::from(!activity));
    if !activity {
        w.bytes(b"balance_check");
    }
    w.buf
}

/// Shared coordinates of the two single-column financial statements in a
/// translated run. A computation file has no source journal. We can still
/// check the fixed definition, formulas and reconciliation to group equity.
pub(crate) struct GroupCoordinate<'a> {
    pub book: [u8; 16],
    pub branch: [u8; 16],
    pub known_at: u64,
    pub period: &'a [u8],
    pub from: i32,
    pub through: i32,
    pub unit: u32,
}

/// Each income statement line's code and amount, in statement order.
pub(crate) type IncomeLines = Vec<(&'static str, i128)>;

impl GroupCoordinate<'_> {
    /// The group accounts' kinds, and each income statement line's amount by
    /// code in statement order.
    pub(crate) fn check_statements(
        &self,
        balance: &[u8],
        income: &[u8],
        equity: i128,
    ) -> Result<(BTreeMap<u128, u8>, IncomeLines), ReportError> {
        let (mut stock, _) = self.statement_mappings(balance, Some(equity))?;
        let (mut activity, amounts) = self.statement_mappings(income, None)?;
        let stock_count = stock.count(1_000_000, 30, "balance.mappings")?;
        let mut remaining = activity.count(stock_count, 30, "income.mappings")?;
        let mut accounts = BTreeMap::new();
        let mut last_code = "";
        for _ in 0..stock_count {
            let mapped = mapping(&mut stock, BALANCE)?;
            let (id, code, _, kind) = mapped;
            if code <= last_code || accounts.insert(id, kind).is_some() {
                return Err(invalid(format!(
                    "duplicate or unordered group account {code}"
                )));
            }
            last_code = code;
            // Both statements use the same chart in code order. Match the
            // income projection in lockstep, including the account names.
            if matches!(kind, 4 | 5) {
                if remaining == 0 || mapping(&mut activity, INCOME)? != mapped {
                    return Err(invalid(format!("income mapping differs for {code}")));
                }
                remaining -= 1;
            }
        }
        if remaining != 0 {
            return Err(invalid("extra income account mappings"));
        }
        stock.finish("group balance sheet")?;
        activity.finish("group income statement")?;
        let income = INCOME.iter().map(|line| line.code).zip(amounts).collect();
        Ok((accounts, income))
    }

    /// The statement's reader at its mappings, and its line amounts.
    fn statement_mappings<'a>(
        &self,
        bytes: &'a [u8],
        balance_equity: Option<i128>,
    ) -> Result<(Reader<'a>, Vec<i128>), ReportError> {
        let activity = balance_equity.is_none();
        let (name, lines) = if activity {
            ("income-statement", INCOME)
        } else {
            ("balance-sheet", BALANCE)
        };
        let definition = definition(activity);
        let mut r = Reader::new(bytes);
        if &r.fixed::<13>("statement.magic")? != b"FA-STATEMENT\0"
            || r.u16("statement.major")? != 1
            || r.u16("statement.minor")? != 0
            || r.fixed::<16>("statement.book")? != self.book
            || r.fixed::<16>("statement.branch")? != self.branch
            || r.u64("statement.known_at")? != self.known_at
            || r.bytes(64, "statement.name")? != name.as_bytes()
            || r.u32("statement.definition_version")? != 1
            || r.fixed::<32>("statement.definition_digest")?
                != framed_hash(b"fa:statement-definition:v1", &[&definition])
            || r.bytes(definition.len(), "statement.definition")? != definition
            || r.u32("statement.columns")? != 1
            || r.bytes(32, "statement.label")? != self.period
            || r.u32("statement.periods")? != 1
            || r.bytes(32, "statement.period")? != self.period
            || r.present("statement.has_from")? != activity
            || (activity && r.i32("statement.from")? != self.from)
            || r.i32("statement.through")? != self.through
            || r.count(lines.len(), 32, "statement.lines")? != lines.len()
        {
            return Err(invalid(format!(
                "unexpected {name} definition, coordinate or population"
            )));
        }
        let mut values = Vec::with_capacity(lines.len());
        for line in lines {
            if r.bytes(64, "line.code")? != line.code.as_bytes()
                || r.bytes(256, "line.label")? != line.label.as_bytes()
                || r.u32("line.unit")? != self.unit
                || r.u32("line.amounts")? != 1
            {
                return Err(invalid(format!("unexpected {name} line {}", line.code)));
            }
            let value = r.i128("line.amount")?;
            if let Source::Formula { add, subtract } = line.source {
                let mut sum = statement::Sum::default();
                for (operands, negative) in [(add, false), (subtract, true)] {
                    for &operand in operands {
                        sum.add(values[operand], negative)
                            .ok_or_else(|| invalid("consolidated formula overflow"))?;
                    }
                }
                if sum.value() != Some(value)
                    || (line.code == "balance_check" && value != 0)
                    || (line.code == "total_equity" && Some(value) != balance_equity)
                {
                    return Err(invalid(format!(
                        "{name} line {} does not reconcile",
                        line.code
                    )));
                }
            }
            values.push(value);
        }
        Ok((r, values))
    }

    #[cfg(test)]
    pub(crate) fn fixture_statement(&self, activity: bool, values: &[i128]) -> Vec<u8> {
        let lines = if activity { INCOME } else { BALANCE };
        assert_eq!(lines.len(), values.len());
        let definition = definition(activity);
        let mut w = Writer::default();
        w.fixed(b"FA-STATEMENT\0")
            .u16(1)
            .u16(0)
            .fixed(&self.book)
            .fixed(&self.branch)
            .u64(self.known_at)
            .bytes(if activity {
                b"income-statement"
            } else {
                b"balance-sheet"
            })
            .u32(1)
            .fixed(&framed_hash(b"fa:statement-definition:v1", &[&definition]))
            .bytes(&definition)
            .count(1)
            .bytes(self.period)
            .count(1)
            .bytes(self.period)
            .u8(u8::from(activity));
        if activity {
            w.i32(self.from);
        }
        w.i32(self.through).count(lines.len());
        for (line, value) in lines.iter().zip(values) {
            w.bytes(line.code.as_bytes())
                .bytes(line.label.as_bytes())
                .u32(self.unit)
                .count(1)
                .i128(*value);
        }
        w.count(2);
        for (id, code, name, kind, line) in [
            (8, "4000", "Service revenue", 4, "revenue"),
            (9, "5000", "Service expense", 5, "expense"),
        ] {
            let target = if activity {
                line.into()
            } else {
                format!("unclosed_{line}")
            };
            w.u128(id)
                .bytes(code.as_bytes())
                .bytes(name.as_bytes())
                .u8(kind)
                .u8(1)
                .bytes(target.as_bytes());
        }
        w.buf
    }
}

fn mapping<'a>(
    r: &mut Reader<'a>,
    lines: &[Line],
) -> Result<(u128, &'a str, &'a str, u8), ReportError> {
    let id = r.u128("mapping.account")?;
    let code = core::str::from_utf8(r.bytes(64, "mapping.code")?)
        .map_err(|_| invalid("invalid account code"))?;
    let name = core::str::from_utf8(r.bytes(1024, "mapping.name")?)
        .map_err(|_| invalid("invalid account name"))?;
    let account_type = r.u8("mapping.kind")?;
    let leaf = r.present("mapping.leaf")?;
    let target = r.bytes(64, "mapping.line")?;
    if !leaf
        || !lines.iter().any(|line| {
            matches!(line.source, Source::Account { kind, .. } if kind == account_type)
                && line.code.as_bytes() == target
        })
    {
        return Err(invalid(format!("invalid statement mapping for {code}")));
    }
    Ok((id, code, name, account_type))
}

pub(super) enum Fold<'a> {
    Stock,
    Activity,
    /// BookMemberInput permits omission of non-income counterpart rows.
    /// Balanced eliminations must preserve the projection's exact net.
    ProjectedIncome(&'a Balances),
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build(
    fold: Fold<'_>,
    at: (&[u8; 16], &[u8; 16], u64),
    period: &str,
    periods: &[String],
    from: i32,
    through: i32,
    units: &[u32],
    schema: &impl Chart,
    balances: &Totals,
) -> Result<(statement::VerifiedStatement, Vec<u8>), ReportError> {
    let activity = !matches!(fold, Fold::Stock);
    let definition = definition(activity);
    let definition_lines = if activity { INCOME } else { BALANCE };
    let mut account_lines = BTreeMap::new();
    let mut mappings = Vec::new();
    for identity in schema.ids() {
        let account = schema.account(identity)?;
        if !account.is_leaf {
            continue;
        }
        let Some(index) = definition_lines.iter().position(|line| {
            matches!(line.source, Source::Account { kind, .. } if kind == account.account_type)
        }) else { continue; };
        account_lines.insert(identity, index);
        mappings.push(statement::StatementMapping {
            account: identity,
            code: account.code.to_owned(),
            name: account.name.to_owned(),
            account_type: account.account_type,
            is_leaf: true,
            line_code: definition_lines[index].code.into(),
        });
    }
    mappings.sort_by(|a, b| a.code.cmp(&b.code).then(a.account.cmp(&b.account)));
    let mut sums: BTreeMap<_, _> = units
        .iter()
        .map(|unit| {
            (
                *unit,
                vec![statement::Sum::default(); definition_lines.len()],
            )
        })
        .collect();
    let mut footing: BTreeMap<u32, statement::Sum> = BTreeMap::new();
    if let Fold::ProjectedIncome(inputs) = fold {
        for (&(_, account, unit), &(debits, credits)) in inputs {
            if schema.account(account)?.account_type <= 5 {
                let total = footing.entry(unit).or_default();
                total
                    .add(credits, false)
                    .and_then(|()| total.add(debits, true))
                    .ok_or_else(|| invalid("projected income footing overflow"))?;
            }
        }
    }
    for (&(account, unit), &(debits, credits)) in balances {
        let metadata = schema
            .account(account)
            .map_err(|_| invalid("consolidated statement names an unknown account"))?;
        let values = sums
            .get_mut(&unit)
            .ok_or_else(|| invalid("consolidated statement uses an unknown unit"))?;
        if !metadata.is_leaf || debits < 0 || credits < 0 {
            return Err(invalid(
                "consolidated statement has an invalid source balance",
            ));
        }
        if metadata.account_type <= 5 {
            footing
                .entry(unit)
                .or_default()
                .add(debits, false)
                .and_then(|()| footing.get_mut(&unit)?.add(credits, true))
                .ok_or_else(|| invalid("consolidated monetary footing overflow"))?;
        }
        let Some(&index) = account_lines.get(&account) else {
            continue;
        };
        let Source::Account { credit, .. } = definition_lines[index].source else {
            return Err(invalid(
                "consolidated statement mapping points to a formula",
            ));
        };
        values[index]
            .add(debits, credit)
            .and_then(|()| values[index].add(credits, !credit))
            .ok_or_else(|| invalid("consolidated statement accumulation overflow"))?;
    }
    if footing.values().any(|sum| sum.value() != Some(0)) {
        return Err(invalid(
            "consolidated statement source fails monetary footing",
        ));
    }
    let mut values = BTreeMap::new();
    for (unit, mut sums) in sums {
        let mut amounts = Vec::with_capacity(definition_lines.len());
        for (index, line) in definition_lines.iter().enumerate() {
            if let Source::Formula { add, subtract } = line.source {
                for (operands, negative) in [(add, false), (subtract, true)] {
                    for &operand in operands {
                        sums[index]
                            .add(amounts[operand], negative)
                            .ok_or_else(|| invalid("consolidated formula overflow"))?;
                    }
                }
            }
            let value = sums[index]
                .value()
                .ok_or_else(|| invalid("consolidated statement line exceeds i128"))?;
            if line.code == "balance_check" && value != 0 {
                return Err(invalid(
                    "consolidated balance sheet fails its accounting identity",
                ));
            }
            amounts.push(value);
        }
        values.insert(unit, amounts);
    }
    let mut lines = Vec::with_capacity(definition_lines.len() * units.len());
    for (index, line) in definition_lines.iter().enumerate() {
        for unit in units {
            lines.push(statement::StatementLine {
                code: line.code.into(),
                label: line.label.into(),
                unit: *unit,
                amounts: vec![values[unit][index]],
            });
        }
    }
    let result = statement::VerifiedStatement {
        definition_name: if activity {
            "income-statement"
        } else {
            "balance-sheet"
        }
        .into(),
        definition_version: 1,
        definition_digest: framed_hash(b"fa:statement-definition:v1", &[&definition]),
        kind: if activity {
            "IncomeStatement"
        } else {
            "BalanceSheet"
        },
        units: units.to_vec(),
        columns: vec![statement::StatementColumn {
            label: period.into(),
            // The balance sheet is named by its column; the income
            // statement lists the periods it folds (a range's, fa-zynl).
            periods: if activity {
                periods.to_vec()
            } else {
                vec![period.into()]
            },
            effective_from: activity.then_some(from),
            effective_through: through,
        }],
        lines,
        mappings,
    };
    let bytes = statement::encode(&result, &definition, at.0, at.1, at.2)?;
    Ok((result, bytes))
}
