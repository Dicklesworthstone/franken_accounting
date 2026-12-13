//! SWIFT MT940 bank statement parsers (standard SWIFT profile and legacy
//! pipe-separated ISO-date profile).

use fa_money::{Amount, Side};
use fa_time::DateDay;

use super::{
    BankStatementExtract, ParsedBankLine, camt_error, compute_bank_line_digest, negate_bank_amount,
};
use crate::{FormatError, UnitCatalog, parse_date_iso, parse_exact_decimal};

/// Parse one SWIFT MT940 statement into a bank statement extract.
///
/// The standard profile accepts an unwrapped :20:/:25:/:28C:/:60F:/:61:/:86:/:62F:
/// message, comma decimals, and C/D/RC/RD entries. YY dates explicitly mean
/// 2000-2099; an MMDD entry date must resolve uniquely within the opening/closing
/// date interval. Without MMDD, the value date is also the booking date.
/// Transaction :86: narratives are retained in the counterparty projection.
/// One final :86: after the balances is validated as statement information
/// and excluded from transaction counterparties.
/// Multipart statements, envelopes and supplementary :61: lines need explicit
/// conversion upstream. The original pipe-separated ISO-date profile remains
/// supported, but profiles cannot be mixed within one statement.
pub fn parse_mt940(text: &str, units: &UnitCatalog) -> Result<BankStatementExtract, FormatError> {
    let standard = text
        .lines()
        .find_map(|line| line.trim().strip_prefix(":60F:"))
        .is_some_and(|balance| !balance.contains('|'));
    if standard {
        parse_mt940_standard(text, units)
    } else {
        parse_mt940_legacy(text, units)
    }
}

fn parse_mt940_legacy(
    text: &str,
    units: &UnitCatalog,
) -> Result<BankStatementExtract, FormatError> {
    const FMT: &str = "swift_mt940";
    let mut instrument_id = String::new();
    let mut seq = 1u64;
    let mut currency = String::new();
    let mut statement_date = DateDay(0);
    let mut opening_balance: Option<i128> = None;
    let mut closing_balance: Option<i128> = None;
    let mut lines: Vec<ParsedBankLine> = Vec::new();
    let mut account_seen = false;
    let mut sequence_seen = false;

    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix(":25:") {
            if account_seen || rest.trim().is_empty() {
                return Err(camt_error(
                    FMT,
                    "MT940 requires exactly one nonempty :25: account identity",
                ));
            }
            account_seen = true;
            instrument_id = rest.trim().to_owned();
        } else if let Some(rest) = line.strip_prefix(":28C:") {
            if sequence_seen {
                return Err(camt_error(
                    FMT,
                    "multiple MT940 :28C: statements are outside the bounded profile",
                ));
            }
            sequence_seen = true;
            let num_part = rest.split('/').next().unwrap_or(rest).trim();
            seq = num_part.parse().map_err(|_| FormatError::Parse {
                format: FMT,
                detail: format!("invalid :28C: sequence {rest:?}"),
            })?;
        } else if let Some(rest) = line.strip_prefix(":60F:") {
            if opening_balance.is_some() || !account_seen || !sequence_seen {
                return Err(camt_error(
                    FMT,
                    "MT940 needs exactly one :60F: opening balance after its account and sequence",
                ));
            }
            let (dt, ccy, signed) = parse_mt940_balance(FMT, rest, units)?;
            currency = ccy;
            statement_date = dt;
            opening_balance = Some(signed);
        } else if let Some(rest) = line.strip_prefix(":62F:") {
            if closing_balance.is_some() || opening_balance.is_none() {
                return Err(camt_error(
                    FMT,
                    "MT940 needs exactly one :62F: closing balance after its opening balance",
                ));
            }
            let (dt, ccy, signed) = parse_mt940_balance(FMT, rest, units)?;
            if currency != ccy {
                return Err(FormatError::BankContinuity {
                    format: FMT,
                    detail: "MT940 opening and closing balance currencies differ".to_owned(),
                });
            }
            statement_date = dt;
            closing_balance = Some(signed);
        } else if let Some(rest) = line.strip_prefix(":61:") {
            if opening_balance.is_none() || closing_balance.is_some() {
                return Err(camt_error(
                    FMT,
                    "MT940 :61: transaction must lie between opening and closing balances",
                ));
            }
            // Format: YYYY-MM-DD|C-or-D|amount|reference[|counterparty]
            let parts: Vec<&str> = rest.split('|').map(str::trim).collect();
            if !(4..=5).contains(&parts.len()) {
                return Err(FormatError::Parse {
                    format: FMT,
                    detail: format!("invalid :61: line {rest:?}"),
                });
            }
            let dt = parse_date_iso(FMT, parts[0])?;
            let side = match parts[1] {
                "C" | "CRDT" => Side::Credit,
                "D" | "DBIT" => Side::Debit,
                other => {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!("invalid :61: indicator {other:?}"),
                    });
                }
            };
            let (unit_id, unit_scale) =
                units
                    .lookup_code(&currency)
                    .ok_or_else(|| FormatError::UnknownUnit {
                        format: FMT,
                        unit: currency.clone(),
                    })?;
            let mantissa = parse_exact_decimal(FMT, parts[2], unit_scale)?;
            let reference = parts[3].to_owned();
            let counterparty = parts.get(4).copied().unwrap_or("").to_owned();
            let ordinal = u32::try_from(lines.len())
                .ok()
                .and_then(|count| count.checked_add(1))
                .ok_or_else(|| FormatError::Overflow {
                    format: FMT,
                    detail: "MT940 line ordinal overflow".to_owned(),
                })?;
            let amount = Amount::new(unit_id, mantissa);
            let line_digest = compute_bank_line_digest(
                &instrument_id,
                seq,
                ordinal,
                dt,
                side,
                amount,
                &reference,
            );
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
        } else if line.starts_with(":60M:") || line.starts_with(":62M:") {
            return Err(camt_error(
                FMT,
                "intermediate MT940 balances are outside the single-statement bounded profile",
            ));
        } else if !line.is_empty() && !line.starts_with(":20:") && !line.starts_with(":86:") {
            return Err(camt_error(
                FMT,
                "unrecognized MT940 record is outside the bounded profile",
            ));
        }
    }

    if !account_seen || !sequence_seen {
        return Err(camt_error(
            FMT,
            "MT940 input needs one :25: account and one :28C: sequence",
        ));
    }
    let opening_balance = opening_balance.ok_or_else(|| FormatError::Parse {
        format: FMT,
        detail: "missing :60F: opening balance in MT940".to_owned(),
    })?;
    let closing_balance = closing_balance.ok_or_else(|| FormatError::Parse {
        format: FMT,
        detail: "missing :62F: closing balance in MT940".to_owned(),
    })?;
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

fn mt940_required<'a>(
    records: &mut impl Iterator<Item = (&'a str, String)>,
    expected: &str,
) -> Result<String, FormatError> {
    match records.next() {
        Some((tag, body)) if tag == expected => Ok(body),
        _ => Err(camt_error(
            "swift_mt940",
            format!("MT940 requires :{expected}: in statement order"),
        )),
    }
}

fn mt940_text(text: &str, maximum: usize) -> bool {
    !text.trim().is_empty()
        && text.chars().count() <= maximum
        && !text.chars().any(char::is_control)
}

fn mt940_information(text: &str) -> Result<(), FormatError> {
    if !(1..=6).contains(&text.split('\n').count())
        || text.split('\n').any(|line| !mt940_text(line, 65))
    {
        return Err(camt_error(
            "swift_mt940",
            "MT940 :86: needs at most six nonempty 65-character lines",
        ));
    }
    Ok(())
}

fn parse_mt940_standard(
    text: &str,
    units: &UnitCatalog,
) -> Result<BankStatementExtract, FormatError> {
    const FMT: &str = "swift_mt940";
    let mut records: Vec<(&str, String)> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim_start();
        if line.is_empty() {
            if let Some((tag, body)) = records.last_mut()
                && *tag == "86"
            {
                body.push('\n');
            }
            continue;
        }
        if let Some(field) = line.strip_prefix(':') {
            let (tag, body) = field
                .split_once(':')
                .ok_or_else(|| camt_error(FMT, "malformed MT940 record tag"))?;
            records.push((
                tag,
                if tag == "86" {
                    body.to_owned()
                } else {
                    body.trim().to_owned()
                },
            ));
        } else if let Some((tag, body)) = records.last_mut() {
            if *tag != "86" {
                return Err(camt_error(FMT, "unsupported MT940 continuation record"));
            }
            body.push('\n');
            body.push_str(raw);
        } else {
            return Err(camt_error(FMT, "MT940 needs an unwrapped statement body"));
        }
    }

    let mut records = records.into_iter().peekable();
    if !mt940_text(&mt940_required(&mut records, "20")?, 16) {
        return Err(camt_error(FMT, "invalid MT940 message reference"));
    }
    if records.peek().is_some_and(|(tag, _)| *tag == "21")
        && !mt940_text(&mt940_required(&mut records, "21")?, 16)
    {
        return Err(camt_error(FMT, "invalid MT940 related reference"));
    }
    let instrument_id = mt940_required(&mut records, "25")?;
    if !mt940_text(&instrument_id, 35) {
        return Err(camt_error(FMT, "invalid MT940 account identity"));
    }
    let sequence = mt940_required(&mut records, "28C")?;
    let mut sequence_parts = sequence.split('/');
    let number = sequence_parts.next().unwrap_or("");
    let part = sequence_parts.next();
    let valid_number =
        |value: &str| (1..=5).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit());
    if !valid_number(number)
        || part.is_some_and(|value| !valid_number(value) || value.parse::<u64>() != Ok(1))
        || sequence_parts.next().is_some()
    {
        return Err(camt_error(
            FMT,
            "MT940 :28C: needs a statement number and optional first-message /1",
        ));
    }
    let seq = number
        .parse::<u64>()
        .map_err(|_| camt_error(FMT, "invalid MT940 statement number"))?;
    let opening = mt940_required(&mut records, "60F")?;
    let (opening_date, currency, opening_balance) = mt940_standard_balance(&opening, units)?;
    let mut pending = Vec::new();
    while records.peek().is_some_and(|(tag, _)| *tag == "61") {
        let raw = mt940_required(&mut records, "61")?;
        let (mut line, entry_date) = mt940_standard_line(&raw, &currency, units)?;
        if records.peek().is_some_and(|(tag, _)| *tag == "86") {
            let description = mt940_required(&mut records, "86")?;
            mt940_information(&description)?;
            // Keep the established projection only after validating all
            // original physical lines; normalization cannot hide invalid input.
            line.counterparty = description
                .lines()
                .map(str::trim)
                .collect::<Vec<_>>()
                .join("\n");
        }
        pending.push((line, entry_date));
    }
    let closing = mt940_required(&mut records, "62F")?;
    let (closing_date, closing_currency, closing_balance) =
        mt940_standard_balance(&closing, units)?;
    if closing_currency != currency || closing_date < opening_date {
        return Err(FormatError::BankContinuity {
            format: FMT,
            detail: "MT940 balance currency or date interval is inconsistent".to_owned(),
        });
    }
    // Available balances are metadata, never replacement booked balances.
    let mut available_seen = false;
    let mut forward_seen = false;
    let mut statement_information_seen = false;
    for (tag, body) in records {
        match tag {
            "64" if !available_seen && !forward_seen && !statement_information_seen => {
                available_seen = true;
            }
            "65" if !statement_information_seen => forward_seen = true,
            // A final :86: describes the whole statement. Its original bytes
            // remain in the source Document and never become a transaction's
            // counterparty or change its booked amount.
            "86" if !statement_information_seen => {
                mt940_information(&body)?;
                statement_information_seen = true;
                continue;
            }
            _ => {
                return Err(camt_error(
                    FMT,
                    "unexpected MT940 record after final closing balance",
                ));
            }
        }
        let (date, balance_currency, _) = mt940_standard_balance(&body, units)?;
        if balance_currency != currency || date < closing_date {
            return Err(camt_error(FMT, "inconsistent MT940 available balance"));
        }
    }

    let mut lines: Vec<ParsedBankLine> = Vec::new();
    for (mut line, entry_date) in pending {
        let booking_date = match entry_date {
            Some(mmdd) => mt940_entry_date(&mmdd, opening_date, closing_date)?,
            None => line.value_date,
        };
        if booking_date < opening_date || booking_date > closing_date {
            return Err(camt_error(
                FMT,
                "MT940 booking date lies outside the statement interval",
            ));
        }
        let ordinal = u32::try_from(lines.len())
            .ok()
            .and_then(|count| count.checked_add(1))
            .ok_or_else(|| FormatError::Overflow {
                format: FMT,
                detail: "MT940 line ordinal overflow".to_owned(),
            })?;
        line.line_ordinal = ordinal;
        line.booking_date = booking_date;
        line.line_digest = compute_bank_line_digest(
            &instrument_id,
            seq,
            ordinal,
            booking_date,
            line.side,
            line.amount,
            &line.reference,
        );
        lines.push(line);
    }
    let extract = BankStatementExtract {
        format_name: FMT,
        instrument_account_id: instrument_id,
        sequence_number: seq,
        currency,
        statement_date: closing_date,
        opening_balance,
        closing_balance,
        lines,
    };
    extract.verify_internal_balance()?;
    Ok(extract)
}

fn mt940_date(raw: &str) -> Result<DateDay, FormatError> {
    const FMT: &str = "swift_mt940";
    if raw.len() != 6 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(camt_error(FMT, "MT940 requires a six-digit YYMMDD date"));
    }
    parse_date_iso(
        FMT,
        &format!("20{}-{}-{}", &raw[..2], &raw[2..4], &raw[4..]),
    )
}

fn mt940_entry_date(
    mmdd: &str,
    opening: DateDay,
    closing: DateDay,
) -> Result<DateDay, FormatError> {
    const FMT: &str = "swift_mt940";
    if mmdd.len() != 4 || !mmdd.bytes().all(|b| b.is_ascii_digit()) {
        return Err(camt_error(FMT, "invalid MT940 MMDD entry date"));
    }
    let mut found = None;
    for year in opening.year()..=closing.year() {
        let candidate = parse_date_iso(FMT, &format!("{year:04}-{}-{}", &mmdd[..2], &mmdd[2..]));
        let Ok(date) = candidate else {
            continue;
        };
        if date < opening || date > closing {
            continue;
        }
        if found.is_some() {
            return Err(camt_error(FMT, "ambiguous MT940 entry-date year"));
        }
        found = Some(date);
    }
    found.ok_or_else(|| camt_error(FMT, "MT940 entry date lies outside the statement interval"))
}

pub(super) fn mt940_amount(raw: &str, scale: u8) -> Result<i128, FormatError> {
    const FMT: &str = "swift_mt940";
    let (whole, fraction) = raw
        .split_once(',')
        .ok_or_else(|| camt_error(FMT, "MT940 amount requires a decimal comma"))?;
    if raw.len() > 15
        || whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(camt_error(FMT, "invalid unsigned MT940 15d amount"));
    }
    // SWIFT permits an empty fractional part after the mandatory comma.
    let decimal = if fraction.is_empty() {
        whole.to_owned()
    } else {
        format!("{whole}.{fraction}")
    };
    parse_exact_decimal(FMT, &decimal, scale)
}

fn mt940_standard_balance(
    raw: &str,
    units: &UnitCatalog,
) -> Result<(DateDay, String, i128), FormatError> {
    const FMT: &str = "swift_mt940";
    if !raw.is_ascii() || raw.len() < 12 {
        return Err(camt_error(FMT, "invalid MT940 balance record"));
    }
    let date = mt940_date(&raw[1..7])?;
    let currency = &raw[7..10];
    if !currency.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(camt_error(FMT, "invalid MT940 balance currency"));
    }
    let (_, scale) = units
        .lookup_code(currency)
        .ok_or_else(|| FormatError::UnknownUnit {
            format: FMT,
            unit: currency.to_owned(),
        })?;
    let magnitude = mt940_amount(&raw[10..], scale)?;
    let signed = match raw.as_bytes()[0] {
        b'C' => magnitude,
        b'D' => negate_bank_amount(FMT, magnitude)?,
        _ => return Err(camt_error(FMT, "invalid MT940 balance C/D indicator")),
    };
    Ok((date, currency.to_owned(), signed))
}

fn mt940_standard_line(
    raw: &str,
    currency: &str,
    units: &UnitCatalog,
) -> Result<(ParsedBankLine, Option<String>), FormatError> {
    const FMT: &str = "swift_mt940";
    if !raw.is_ascii() || raw.len() < 6 {
        return Err(camt_error(FMT, "invalid MT940 transaction record"));
    }
    let value_date = mt940_date(&raw[..6])?;
    let mut rest = &raw[6..];
    let entry_date = if rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        if rest.len() < 4 || !rest[..4].bytes().all(|b| b.is_ascii_digit()) {
            return Err(camt_error(FMT, "invalid MT940 MMDD entry date"));
        }
        let date = rest[..4].to_owned();
        rest = &rest[4..];
        Some(date)
    } else {
        None
    };
    let (side, tail) = if let Some(tail) = rest.strip_prefix("RC") {
        (Side::Debit, tail)
    } else if let Some(tail) = rest.strip_prefix("RD") {
        (Side::Credit, tail)
    } else if let Some(tail) = rest.strip_prefix('C') {
        (Side::Credit, tail)
    } else if let Some(tail) = rest.strip_prefix('D') {
        (Side::Debit, tail)
    } else {
        return Err(camt_error(
            FMT,
            "invalid MT940 transaction C/D/RC/RD indicator",
        ));
    };
    rest = tail;
    if rest.as_bytes().first().is_some_and(u8::is_ascii_uppercase) {
        if rest.as_bytes().first() != currency.as_bytes().get(2) {
            return Err(camt_error(
                FMT,
                "MT940 funds code differs from the account currency",
            ));
        }
        rest = &rest[1..];
    }
    let amount_end = rest
        .find(|c: char| !c.is_ascii_digit() && c != ',')
        .unwrap_or(rest.len());
    let (unit, scale) = units
        .lookup_code(currency)
        .ok_or_else(|| FormatError::UnknownUnit {
            format: FMT,
            unit: currency.to_owned(),
        })?;
    let magnitude = mt940_amount(&rest[..amount_end], scale)?;
    if magnitude == 0 {
        return Err(camt_error(
            FMT,
            "MT940 transaction magnitude must be positive",
        ));
    }
    rest = &rest[amount_end..];
    if rest.len() < 5
        || !matches!(rest.as_bytes()[0], b'N' | b'F' | b'S')
        || !rest[1..4].bytes().all(|b| b.is_ascii_alphanumeric())
        || (rest.starts_with('S') && !rest[1..4].bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(camt_error(
            FMT,
            "invalid MT940 transaction type or missing reference",
        ));
    }
    let reference = &rest[4..];
    let (customer, bank) = match reference.split_once("//") {
        Some((customer, bank)) => (customer, Some(bank)),
        None => (reference, None),
    };
    if !mt940_text(customer, 16)
        || bank.is_some_and(|value| !mt940_text(value, 16) || value.contains("//"))
    {
        return Err(camt_error(
            FMT,
            "invalid or ambiguous MT940 customer/bank reference",
        ));
    }
    Ok((
        ParsedBankLine {
            line_ordinal: 0,
            booking_date: value_date,
            value_date,
            side,
            amount: Amount::new(unit, magnitude),
            counterparty: String::new(),
            reference: reference.to_owned(),
            line_digest: [0; 32],
        },
        entry_date,
    ))
}

pub(super) fn parse_mt940_balance(
    format: &'static str,
    rest: &str,
    units: &UnitCatalog,
) -> Result<(DateDay, String, i128), FormatError> {
    // Format: C|D|YYYY-MM-DD|CCY|AMOUNT
    let parts: Vec<&str> = rest.split('|').map(str::trim).collect();
    if parts.len() != 4 {
        return Err(FormatError::Parse {
            format,
            detail: format!("invalid MT940 balance field {rest:?}"),
        });
    }
    let dt = parse_date_iso(format, parts[1])?;
    let ccy = parts[2].to_owned();
    let (_, scale) = units
        .lookup_code(&ccy)
        .ok_or_else(|| FormatError::UnknownUnit {
            format,
            unit: ccy.clone(),
        })?;
    let mag = parse_exact_decimal(format, parts[3], scale)?;
    if mag < 0 {
        return Err(FormatError::Parse {
            format,
            detail: "MT940 balance magnitude must be unsigned; C/D carries its sign".to_owned(),
        });
    }
    let signed = match parts[0] {
        "C" => mag,
        "D" => negate_bank_amount(format, mag)?,
        other => {
            return Err(FormatError::Parse {
                format,
                detail: format!("invalid MT940 balance indicator {other:?}"),
            });
        }
    };
    Ok((dt, ccy, signed))
}
