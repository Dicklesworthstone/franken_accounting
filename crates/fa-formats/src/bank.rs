//! Bank statement parsers (`iso20022_camt053`, `bai2_v2`, `ofx_qbo_v2`) and
//! statement sequence / opening-to-closing balance continuity verification
//! (plan §9.5, §15.3, bead `fa-npi`).

use std::borrow::Cow;

use fa_money::{Amount, Side};
use fa_time::DateDay;
use fgdb_crypto::Hasher;

use crate::{FormatError, UnitCatalog, parse_date_iso, parse_exact_decimal};

mod bai2;
mod camt;
mod csv_layout;
mod mt940;
mod ofx;
#[cfg(test)]
mod tests;

pub use bai2::parse_bai2;
pub(crate) use camt::camt_attribute;
use camt::{CamtBlock, camt_blocks, camt_one, camt_optional, camt_text};
pub use camt::{parse_camt052, parse_camt053};
pub use csv_layout::parse_bank_csv_with_layout;
pub use mt940::parse_mt940;

/// One parsed bank statement line (`BankLine` projection, plan §9.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedBankLine {
    pub line_ordinal: u32,
    pub booking_date: DateDay,
    pub value_date: DateDay,
    pub side: Side,
    pub amount: Amount,
    pub counterparty: String,
    pub reference: String,
    pub line_digest: [u8; 32],
}

/// A parsed bank statement with header balances, sequence number, and lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankStatementExtract {
    pub format_name: &'static str,
    pub instrument_account_id: String,
    pub sequence_number: u64,
    pub currency: String,
    pub statement_date: DateDay,
    /// Signed opening balance (`Credit` / positive bank balance as positive mantissa).
    pub opening_balance: i128,
    /// Signed closing balance.
    pub closing_balance: i128,
    pub lines: Vec<ParsedBankLine>,
}

impl BankStatementExtract {
    /// Verify internal balance continuity (`opening_balance + Σ signed_lines == closing_balance`).
    pub fn verify_internal_balance(&self) -> Result<(), FormatError> {
        let mut running = self.opening_balance;
        for line in &self.lines {
            if line.amount.mantissa <= 0 {
                return Err(FormatError::Parse {
                    format: self.format_name,
                    detail: format!(
                        "bank line #{} must have a strictly positive magnitude; its side carries the sign",
                        line.line_ordinal
                    ),
                });
            }
            let delta = match line.side {
                // On a bank statement from the bank's perspective (or customer cash inflows):
                // Credit (`CRDT`) is a cash inflow (+), Debit (`DBIT`) is a cash outflow (-).
                Side::Credit => line.amount.mantissa,
                Side::Debit => negate_bank_amount(self.format_name, line.amount.mantissa)?,
            };
            running = running
                .checked_add(delta)
                .ok_or_else(|| FormatError::Overflow {
                    format: self.format_name,
                    detail: "bank statement running balance overflow".to_owned(),
                })?;
        }
        if running != self.closing_balance {
            return Err(FormatError::BankContinuity {
                format: self.format_name,
                detail: format!(
                    "statement #{} opening ({}) + net activity != closing ({}) (computed {})",
                    self.sequence_number, self.opening_balance, self.closing_balance, running
                ),
            });
        }
        Ok(())
    }
}

/// Verify statement sequence continuity across an ordered slice of statements
/// for the same instrument (`seq[i] == seq[i-1] + 1` and `opening[i] == closing[i-1]`).
pub fn verify_statement_sequence_continuity(
    statements: &[BankStatementExtract],
) -> Result<(), FormatError> {
    for stmt in statements {
        stmt.verify_internal_balance()?;
    }
    for pair in statements.windows(2) {
        let prev = &pair[0];
        let curr = &pair[1];
        if prev.instrument_account_id != curr.instrument_account_id {
            return Err(FormatError::BankContinuity {
                format: curr.format_name,
                detail: format!(
                    "instrument mismatch between statements ({} vs {})",
                    prev.instrument_account_id, curr.instrument_account_id
                ),
            });
        }
        if prev.currency != curr.currency {
            return Err(FormatError::BankContinuity {
                format: curr.format_name,
                detail: format!(
                    "statement currency changed on {} ({} vs {})",
                    curr.instrument_account_id, prev.currency, curr.currency
                ),
            });
        }
        let next_sequence =
            prev.sequence_number
                .checked_add(1)
                .ok_or_else(|| FormatError::Overflow {
                    format: curr.format_name,
                    detail: "bank statement sequence number overflow".to_owned(),
                })?;
        if curr.sequence_number != next_sequence {
            return Err(FormatError::BankContinuity {
                format: curr.format_name,
                detail: format!(
                    "statement sequence gap on {}: {} followed by {}",
                    curr.instrument_account_id, prev.sequence_number, curr.sequence_number
                ),
            });
        }
        if curr.opening_balance != prev.closing_balance {
            return Err(FormatError::BankContinuity {
                format: curr.format_name,
                detail: format!(
                    "opening balance {} on statement #{} does not equal prior closing balance {} on statement #{}",
                    curr.opening_balance,
                    curr.sequence_number,
                    prev.closing_balance,
                    prev.sequence_number
                ),
            });
        }
    }
    Ok(())
}

pub(super) fn camt_error(format: &'static str, detail: impl Into<String>) -> FormatError {
    FormatError::Parse {
        format,
        detail: detail.into(),
    }
}

pub(super) fn negate_bank_amount(format: &'static str, amount: i128) -> Result<i128, FormatError> {
    amount.checked_neg().ok_or_else(|| FormatError::Overflow {
        format,
        detail: "bank amount negation overflow".to_owned(),
    })
}

/// Parse an OFX / Intuit QBO v2 XML statement into a [`BankStatementExtract`].
/// A single bank statement must carry an explicit opening and ledger balance.
/// Dates may be ISO civil dates or native OFX dates and timestamps.
pub fn parse_ofx_qbo(text: &str, units: &UnitCatalog) -> Result<BankStatementExtract, FormatError> {
    ofx_extract(ofx::Statement::parse(text)?, units, ofx::civil_date)
}

/// Replay OFX interpretations retained under bank parser revision 1.
pub fn replay_ofx_qbo_revision_one(
    text: &str,
    units: &UnitCatalog,
) -> Result<BankStatementExtract, FormatError> {
    ofx_extract(ofx::Statement::revision_one(text)?, units, |date| {
        parse_date_iso("ofx_qbo_v2", date.trim())
    })
}

fn ofx_extract(
    scope: ofx::Statement<'_>,
    units: &UnitCatalog,
    date: fn(&str) -> Result<DateDay, FormatError>,
) -> Result<BankStatementExtract, FormatError> {
    const FMT: &str = "ofx_qbo_v2";
    let currency = camt_text(FMT, scope.currency)?.into_owned();
    let (unit_id, unit_scale) =
        units
            .lookup_code(&currency)
            .ok_or_else(|| FormatError::UnknownUnit {
                format: FMT,
                unit: currency.clone(),
            })?;
    let instrument_id = camt_text(FMT, scope.account)?.into_owned();
    let seq: u64 = scope
        .sequence
        .map(|sequence| {
            camt_text(FMT, sequence)?
                .parse()
                .map_err(|_| camt_error(FMT, "invalid OFX TRNUID"))
        })
        .transpose()?
        .unwrap_or(1);
    let opening_balance = parse_exact_decimal(FMT, &camt_text(FMT, scope.opening)?, unit_scale)?;
    let ledger_bal_block = scope.ledger.body;
    let closing_balance = parse_exact_decimal(
        FMT,
        &camt_text(FMT, camt_one(FMT, ledger_bal_block, "BALAMT")?)?,
        unit_scale,
    )?;
    let statement_date = date(&camt_text(FMT, camt_one(FMT, ledger_bal_block, "DTASOF")?)?)?;

    let mut lines = Vec::new();
    for (idx, block) in scope.transactions.into_iter().enumerate() {
        let trn = block.body;
        let ordinal =
            u32::try_from(idx + 1).map_err(|_| camt_error(FMT, "too many OFX transactions"))?;
        let dt = date(&camt_text(FMT, camt_one(FMT, trn, "DTPOSTED")?)?)?;
        let signed = parse_exact_decimal(
            FMT,
            &camt_text(FMT, camt_one(FMT, trn, "TRNAMT")?)?,
            unit_scale,
        )?;
        let (side, mag) = if signed >= 0 {
            (Side::Credit, signed)
        } else {
            (Side::Debit, negate_bank_amount(FMT, signed)?)
        };
        let reference = camt_text(FMT, camt_one(FMT, trn, "FITID")?)?.into_owned();
        let counterparty = camt_optional(FMT, trn, "NAME")?
            .map(|name| camt_text(FMT, name).map(Cow::into_owned))
            .transpose()?
            .unwrap_or_default();
        let amount = Amount::new(unit_id, mag);
        let line_digest =
            compute_bank_line_digest(&instrument_id, seq, ordinal, dt, side, amount, &reference);
        lines.push(ParsedBankLine {
            line_ordinal: ordinal,
            booking_date: dt,
            value_date: dt,
            side,
            amount,
            counterparty,
            reference,
            line_digest,
        });
    }

    let extract = BankStatementExtract {
        format_name: FMT,
        instrument_account_id: instrument_id,
        sequence_number: seq,
        currency,
        statement_date,
        opening_balance,
        closing_balance,
        lines,
    };
    extract.verify_internal_balance()?;
    Ok(extract)
}

/// The columns of a bank CSV that declares no layout, in order.
const BANK_CSV_HEADER: [&str; 12] = [
    "sequence_number",
    "instrument_id",
    "currency",
    "statement_date",
    "opening_balance",
    "closing_balance",
    "booking_date",
    "value_date",
    "side",
    "amount",
    "counterparty",
    "reference",
];

/// Whether `csv` begins with other columns than [`parse_bank_csv`] reads: a
/// bank's own download, which takes a declared layout
/// ([`parse_bank_csv_with_layout`]).
#[must_use]
pub fn bank_csv_needs_layout(csv: &str) -> bool {
    csv.trim_start_matches('\u{feff}')
        .lines()
        .find(|line| !line.trim().is_empty())
        .is_some_and(|line| {
            line.split(',')
                .map(|name| name.trim().trim_matches('"').trim())
                .ne(BANK_CSV_HEADER)
        })
}

/// Parse a CSV bank statement into a [`BankStatementExtract`] (plan §9.5, §15.9; bead `fa-2ek`).
///
/// Exactly twelve columns, with one consistent statement identity and closing date.
/// Quoted commas, doubled quotes and embedded newlines are supported.
/// Expected header:
/// `sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference`
pub fn parse_bank_csv(csv: &str, units: &UnitCatalog) -> Result<BankStatementExtract, FormatError> {
    const FMT: &str = "bank_csv_v1";
    let records = bank_csv_records(csv)?;
    let mut non_empty = records.into_iter();
    let Some(header) = non_empty.next() else {
        return Err(FormatError::Parse {
            format: FMT,
            detail: "empty CSV bank statement".to_owned(),
        });
    };
    if header.iter().map(|field| field.trim()).ne(BANK_CSV_HEADER) {
        return Err(FormatError::Parse {
            format: FMT,
            detail: format!(
                "unexpected bank CSV header {header:?}; without a declared layout the columns are {BANK_CSV_HEADER:?}"
            ),
        });
    }

    let mut instrument_id = String::new();
    let mut seq = 0u64;
    let mut currency = String::new();
    let mut statement_date = DateDay(0);
    let mut opening_balance: Option<i128> = None;
    let mut closing_balance: Option<i128> = None;
    let mut lines = Vec::new();

    for (idx, record) in non_empty.enumerate() {
        let fields: Vec<&str> = record.iter().map(|field| field.trim()).collect();
        if fields.len() != 12 {
            return Err(FormatError::Parse {
                format: FMT,
                detail: format!("bank CSV row {} must have exactly 12 columns", idx + 1),
            });
        }
        let row_seq: u64 = fields[0].parse().map_err(|_| FormatError::Parse {
            format: FMT,
            detail: format!("invalid sequence_number {:?}", fields[0]),
        })?;
        let row_inst = fields[1];
        if row_inst.is_empty() {
            return Err(FormatError::Parse {
                format: FMT,
                detail: "bank CSV instrument_id must not be empty".to_owned(),
            });
        }
        let row_ccy = fields[2];
        let (unit_id, unit_scale) =
            units
                .lookup_code(row_ccy)
                .ok_or_else(|| FormatError::UnknownUnit {
                    format: FMT,
                    unit: row_ccy.to_owned(),
                })?;
        let row_stmt_date = parse_date_iso(FMT, fields[3])?;
        let row_open = parse_exact_decimal(FMT, fields[4], unit_scale)?;
        let row_close = parse_exact_decimal(FMT, fields[5], unit_scale)?;

        if idx == 0 {
            seq = row_seq;
            instrument_id = row_inst.to_owned();
            currency = row_ccy.to_owned();
            statement_date = row_stmt_date;
            opening_balance = Some(row_open);
            closing_balance = Some(row_close);
        } else if row_seq != seq
            || row_inst != instrument_id
            || row_ccy != currency
            || row_stmt_date != statement_date
            || Some(row_open) != opening_balance
            || Some(row_close) != closing_balance
        {
            return Err(FormatError::Parse {
                format: FMT,
                detail: format!("inconsistent statement header fields on row {}", idx + 1),
            });
        }

        let booking_date = parse_date_iso(FMT, fields[6])?;
        let value_date = parse_date_iso(FMT, fields[7])?;
        let side = match fields[8] {
            "CRDT" | "Credit" | "CREDIT" => Side::Credit,
            "DBIT" | "Debit" | "DEBIT" => Side::Debit,
            other => {
                return Err(FormatError::Parse {
                    format: FMT,
                    detail: format!("invalid bank CSV side {other:?}"),
                });
            }
        };
        let mantissa = parse_exact_decimal(FMT, fields[9], unit_scale)?;
        if mantissa <= 0 {
            return Err(FormatError::Parse {
                format: FMT,
                detail: "bank CSV line amount must be positive".to_owned(),
            });
        }
        let counterparty = fields[10].to_owned();
        let reference = fields[11].to_owned();
        let ordinal = u32::try_from(idx)
            .ok()
            .and_then(|count| count.checked_add(1))
            .ok_or_else(|| FormatError::Overflow {
                format: FMT,
                detail: "bank CSV line ordinal overflow".to_owned(),
            })?;
        let amount = Amount::new(unit_id, mantissa);
        let line_digest = compute_bank_line_digest(
            &instrument_id,
            seq,
            ordinal,
            booking_date,
            side,
            amount,
            &reference,
        );
        lines.push(ParsedBankLine {
            line_ordinal: ordinal,
            booking_date,
            value_date,
            side,
            amount,
            counterparty,
            reference,
            line_digest,
        });
    }

    let opening_balance = opening_balance.ok_or_else(|| FormatError::Parse {
        format: FMT,
        detail: "bank CSV has no data rows".to_owned(),
    })?;
    let closing_balance = closing_balance.unwrap_or(opening_balance);
    let extract = BankStatementExtract {
        format_name: FMT,
        instrument_account_id: instrument_id,
        sequence_number: seq,
        currency,
        statement_date,
        opening_balance,
        closing_balance,
        lines,
    };
    extract.verify_internal_balance()?;
    Ok(extract)
}

/// Read the declared bank CSV layout without splitting a quoted counterparty,
/// reference, or embedded newline into a different column or transaction.
/// Malformed quotes and extra columns are refused rather than losing input.
fn bank_csv_records(csv: &str) -> Result<Vec<Vec<String>>, FormatError> {
    bank_csv_records_with(csv, ',', 12, usize::MAX, "bank_csv_v1")
}

pub(crate) fn bank_csv_records_with(
    csv: &str,
    delimiter: char,
    max_columns: usize,
    max_records: usize,
    format: &'static str,
) -> Result<Vec<Vec<String>>, FormatError> {
    let invalid = |detail: &str| FormatError::Parse {
        format,
        detail: detail.to_owned(),
    };
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut closed_quote = false;
    let mut chars = csv
        .strip_prefix('\u{feff}')
        .unwrap_or(csv)
        .chars()
        .peekable();
    while let Some(ch) = chars.next() {
        if quoted {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                    closed_quote = true;
                }
            } else {
                field.push(ch);
            }
            continue;
        }
        match ch {
            '"' if field.is_empty() && !closed_quote => quoted = true,
            ch if ch == delimiter => {
                record.push(core::mem::take(&mut field));
                if record.len() >= max_columns {
                    return Err(invalid(
                        "bank CSV record has more columns than its declared header",
                    ));
                }
                closed_quote = false;
            }
            '\r' | '\n' => {
                if ch == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                if !record.is_empty() || !field.trim().is_empty() || closed_quote {
                    record.push(core::mem::take(&mut field));
                    records.push(core::mem::take(&mut record));
                    if records.len() > max_records {
                        return Err(invalid("bank CSV exceeds the bounded statement line count"));
                    }
                } else {
                    field.clear();
                }
                closed_quote = false;
            }
            '"' => return Err(invalid("unexpected quote in an unquoted bank CSV field")),
            _ if closed_quote => {
                return Err(invalid("unexpected text after a quoted bank CSV field"));
            }
            _ => field.push(ch),
        }
    }
    if quoted {
        return Err(invalid("unterminated quoted bank CSV field"));
    }
    if !record.is_empty() || !field.trim().is_empty() || closed_quote {
        record.push(field);
        records.push(record);
        if records.len() > max_records {
            return Err(invalid("bank CSV exceeds the bounded statement line count"));
        }
    }
    Ok(records)
}

pub fn compute_bank_line_digest(
    instrument_id: &str,
    seq: u64,
    ordinal: u32,
    booking_date: DateDay,
    side: Side,
    amount: Amount,
    reference: &str,
) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"fa:formats:bank_line:v1");
    h.update(&(instrument_id.len() as u64).to_le_bytes());
    h.update(instrument_id.as_bytes());
    h.update(&seq.to_le_bytes());
    h.update(&ordinal.to_le_bytes());
    h.update(&booking_date.0.to_le_bytes());
    h.update(&[side as u8]);
    h.update(&amount.unit.0.to_le_bytes());
    h.update(&amount.mantissa.to_le_bytes());
    h.update(&(reference.len() as u64).to_le_bytes());
    h.update(reference.as_bytes());
    h.finalize().0
}
