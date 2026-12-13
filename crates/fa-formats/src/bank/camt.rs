//! ISO 20022 `camt.053` / `camt.052` bank statement XML parsers and shared
//! bounded XML helpers.

use std::borrow::Cow;

use fa_money::{Amount, Side};
use fa_time::DateDay;

use super::{
    BankStatementExtract, ParsedBankLine, camt_error, compute_bank_line_digest, negate_bank_amount,
};
use crate::{FormatError, UnitCatalog, parse_date_iso, parse_exact_decimal};

/// Parse one ISO 20022 `camt.053` statement into a [`BankStatementExtract`].
///
/// The bounded profile accepts ISO date choices, IBAN/Other account identities,
/// namespace prefixes and currency attributes. Multiple statements, pending
/// entries and date-time choices require explicit selection/conversion upstream.
pub fn parse_camt053(xml: &str, units: &UnitCatalog) -> Result<BankStatementExtract, FormatError> {
    parse_camt(xml, units, "iso20022_camt053", "Stmt", false)
}

/// Parse an ISO 20022 `camt.052` intraday account report XML (`BkToCstmrAcctRpt` / `Rpt`)
/// into a [`BankStatementExtract`] (plan §9.5, §15.9; bead `fa-2ek`).
pub fn parse_camt052(xml: &str, units: &UnitCatalog) -> Result<BankStatementExtract, FormatError> {
    parse_camt(xml, units, "iso20022_camt052", "Rpt", true)
}

#[derive(Clone, Copy)]
pub(super) struct CamtBlock<'a> {
    pub(super) body: &'a str,
    pub(super) attributes: &'a str,
}

fn bank_xml_name(name: &str) -> bool {
    !name.is_empty()
        && name.split(':').count() <= 2
        && name.split(':').all(|part| {
            part.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
}

fn bank_xml_character(character: char) -> bool {
    matches!(
        u32::from(character),
        0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
    )
}

/// Decode exactly one XML reference layer. Unknown entities are errors rather
/// than literal identity/reference text, and no external entity is resolved.
fn bank_xml_decode<'a>(format: &'static str, raw: &'a str) -> Result<Cow<'a, str>, FormatError> {
    if !raw.chars().all(bank_xml_character) {
        return Err(camt_error(
            format,
            "invalid XML 1.0 character in bank source",
        ));
    }
    if !raw.contains('&') {
        return Ok(Cow::Borrowed(raw));
    }
    let mut output = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('&') {
        output.push_str(&rest[..start]);
        let entity = &rest[start + 1..];
        let end = entity
            .find(';')
            .ok_or_else(|| camt_error(format, "unterminated XML entity in bank source"))?;
        let name = &entity[..end];
        let character = match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let (digits, radix) = if let Some(digits) = name.strip_prefix("#x") {
                    (digits, 16)
                } else if let Some(digits) = name.strip_prefix('#') {
                    (digits, 10)
                } else {
                    return Err(camt_error(format, "undeclared XML entity in bank source"));
                };
                if digits.is_empty()
                    || !digits.bytes().all(|b| {
                        if radix == 16 {
                            b.is_ascii_hexdigit()
                        } else {
                            b.is_ascii_digit()
                        }
                    })
                {
                    return Err(camt_error(
                        format,
                        "invalid numeric XML reference in bank source",
                    ));
                }
                u32::from_str_radix(digits, radix)
                    .ok()
                    .and_then(char::from_u32)
                    .filter(|character| bank_xml_character(*character))
                    .ok_or_else(|| {
                        camt_error(
                            format,
                            "XML character reference is outside the supported character domain",
                        )
                    })?
            }
        };
        output.push(character);
        rest = &entity[end + 1..];
    }
    output.push_str(rest);
    Ok(Cow::Owned(output))
}

/// Scan a complete XML fragment, matching balanced qualified names instead of
/// taking the first text between two tags. This keeps nested `<Dt><Dt>`, quoted
/// attributes and malformed suffixes from changing which source bytes we use.
/// DTDs and other declarations are outside this profile; no entities are loaded.
pub(super) fn camt_blocks<'a>(
    format: &'static str,
    xml: &'a str,
    tag: &str,
    descendants: bool,
) -> Result<Vec<CamtBlock<'a>>, FormatError> {
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let mut stack: Vec<(&str, &str, usize, bool)> = Vec::new();
    let mut found = Vec::new();
    let mut cursor = 0;
    while let Some(relative) = xml[cursor..].find('<') {
        let start = cursor + relative;
        if stack.is_empty() && !xml[cursor..start].trim().is_empty() {
            return Err(camt_error(format, "text outside bank XML elements"));
        }
        bank_xml_decode(format, &xml[cursor..start])?;
        let suffix = &xml[start..];
        if let Some(comment) = suffix.strip_prefix("<!--") {
            let end = comment
                .find("-->")
                .ok_or_else(|| camt_error(format, "unterminated bank XML comment"))?;
            if comment[..end].contains("--") {
                return Err(camt_error(format, "invalid bank XML comment"));
            }
            cursor = start + 4 + end + 3;
            continue;
        }
        if suffix.starts_with("<?") {
            let end = suffix.find("?>").ok_or_else(|| {
                camt_error(format, "unterminated bank XML processing instruction")
            })?;
            cursor = start + end + 2;
            continue;
        }
        let mut quote = None;
        let mut end = None;
        for (offset, byte) in suffix.bytes().enumerate().skip(1) {
            match (quote, byte) {
                (Some(current), b) if current == b => quote = None,
                (None, b'\'' | b'"') => quote = Some(byte),
                (None, b'>') => {
                    end = Some(start + offset);
                    break;
                }
                (None, b'<') => return Err(camt_error(format, "malformed bank XML tag")),
                _ => {}
            }
        }
        let end = end.ok_or_else(|| camt_error(format, "unterminated bank XML tag"))?;
        let token = xml[start + 1..end].trim();
        if token.starts_with('!') {
            return Err(camt_error(
                format,
                "bank XML declarations and DTDs are outside the bounded profile",
            ));
        }
        if let Some(close) = token.strip_prefix('/') {
            let (name, attributes, body_start, selected) = stack
                .pop()
                .ok_or_else(|| camt_error(format, "unmatched bank XML closing tag"))?;
            if close.trim() != name {
                return Err(camt_error(format, "mismatched bank XML closing tag"));
            }
            if selected {
                found.push((
                    body_start,
                    CamtBlock {
                        body: &xml[body_start..start],
                        attributes,
                    },
                ));
            }
        } else {
            let empty = token.ends_with('/');
            let open = token.strip_suffix('/').unwrap_or(token).trim();
            let split = open.find(char::is_whitespace).unwrap_or(open.len());
            let name = &open[..split];
            if !bank_xml_name(name) {
                return Err(camt_error(format, "invalid bank XML element name"));
            }
            let attributes = open[split..].trim();
            camt_attribute(format, attributes, None)?;
            let selected = (tag == "*" || name.rsplit(':').next() == Some(tag))
                && (descendants || stack.is_empty());
            if empty {
                if selected {
                    found.push((
                        end,
                        CamtBlock {
                            body: "",
                            attributes,
                        },
                    ));
                }
            } else {
                stack.push((name, attributes, end + 1, selected));
            }
        }
        cursor = end + 1;
    }
    if !stack.is_empty() || !xml[cursor..].trim().is_empty() {
        return Err(camt_error(format, "incomplete bank XML document"));
    }
    found.sort_by_key(|(start, _)| *start);
    Ok(found.into_iter().map(|(_, block)| block).collect())
}

pub(crate) fn camt_attribute<'a>(
    format: &'static str,
    mut attributes: &'a str,
    requested: Option<&str>,
) -> Result<Option<&'a str>, FormatError> {
    let mut seen = Vec::new();
    let mut value = None;
    while !attributes.is_empty() {
        let end = attributes
            .find(|c: char| c.is_whitespace() || c == '=')
            .ok_or_else(|| camt_error(format, "invalid bank XML attribute"))?;
        let name = &attributes[..end];
        if !bank_xml_name(name) || seen.contains(&name) {
            return Err(camt_error(
                format,
                "invalid or duplicate bank XML attribute",
            ));
        }
        seen.push(name);
        let rest = attributes[end..]
            .trim_start()
            .strip_prefix('=')
            .ok_or_else(|| camt_error(format, "bank XML attribute needs ="))?
            .trim_start();
        let quote = rest
            .as_bytes()
            .first()
            .copied()
            .filter(|b| matches!(b, b'\'' | b'"'))
            .ok_or_else(|| camt_error(format, "bank XML attribute must be quoted"))?;
        let end = rest[1..]
            .find(char::from(quote))
            .ok_or_else(|| camt_error(format, "unterminated bank XML attribute"))?
            + 1;
        let contents = &rest[1..end];
        if contents.contains('<') {
            return Err(camt_error(format, "invalid bank XML attribute value"));
        }
        bank_xml_decode(format, contents)?;
        if requested == Some(name) {
            value = Some(contents);
        }
        let tail = &rest[end + 1..];
        if !tail.is_empty() && !tail.starts_with(char::is_whitespace) {
            return Err(camt_error(format, "bank XML attributes need whitespace"));
        }
        attributes = tail.trim_start();
    }
    Ok(value)
}

pub(super) fn camt_optional<'a>(
    format: &'static str,
    xml: &'a str,
    tag: &str,
) -> Result<Option<CamtBlock<'a>>, FormatError> {
    let blocks = camt_blocks(format, xml, tag, false)?;
    match blocks.as_slice() {
        [] => Ok(None),
        [block] => Ok(Some(*block)),
        _ => Err(camt_error(
            format,
            format!("ambiguous repeated bank XML {tag}"),
        )),
    }
}

pub(super) fn camt_one<'a>(
    format: &'static str,
    xml: &'a str,
    tag: &str,
) -> Result<CamtBlock<'a>, FormatError> {
    camt_optional(format, xml, tag)?
        .ok_or_else(|| camt_error(format, format!("missing bank XML {tag}")))
}

pub(super) fn camt_text<'a>(
    format: &'static str,
    block: CamtBlock<'a>,
) -> Result<Cow<'a, str>, FormatError> {
    let text = block.body.trim();
    if text.is_empty() || text.contains('<') {
        return Err(camt_error(
            format,
            "bank XML text value is empty or contains nested elements",
        ));
    }
    bank_xml_decode(format, text)
}

fn camt_date(format: &'static str, block: CamtBlock<'_>) -> Result<DateDay, FormatError> {
    let value = if block.body.contains('<') {
        if camt_optional(format, block.body, "DtTm")?.is_some() {
            return Err(camt_error(
                format,
                "CAMT date-time choices need an explicit civil-date conversion; use Dt",
            ));
        }
        camt_one(format, block.body, "Dt")?
    } else {
        block
    };
    parse_date_iso(format, camt_text(format, value)?.trim())
}

fn camt_amount(
    format: &'static str,
    xml: &str,
    currency: &str,
    scale: u8,
) -> Result<i128, FormatError> {
    let amount = camt_one(format, xml, "Amt")?;
    if let Some(actual) = camt_attribute(format, amount.attributes, Some("Ccy"))? {
        let actual = bank_xml_decode(format, actual)?;
        if actual.as_ref() != currency {
            return Err(camt_error(
                format,
                format!("CAMT amount currency {actual} differs from account currency {currency}"),
            ));
        }
    }
    let magnitude = parse_exact_decimal(format, &camt_text(format, amount)?, scale)?;
    if magnitude < 0 {
        return Err(camt_error(
            format,
            "CAMT amount must be unsigned; CdtDbtInd carries its sign",
        ));
    }
    Ok(magnitude)
}

fn camt_side(format: &'static str, xml: &str) -> Result<Side, FormatError> {
    match camt_text(format, camt_one(format, xml, "CdtDbtInd")?)?.as_ref() {
        "CRDT" => Ok(Side::Credit),
        "DBIT" => Ok(Side::Debit),
        other => Err(camt_error(
            format,
            format!("invalid CAMT CdtDbtInd {other:?}"),
        )),
    }
}

/// Select the reported party name from one debtor/creditor role. Older
/// messages put Nm directly under the role; newer Party40Choice messages use
/// Pty/Nm. Account, agent, ultimate-party and contact names are not substitutes.
fn camt_role_name(
    format: &'static str,
    role: CamtBlock<'_>,
) -> Result<Option<String>, FormatError> {
    let direct = camt_optional(format, role.body, "Nm")?;
    let party = camt_optional(format, role.body, "Pty")?;
    let agent = camt_optional(format, role.body, "Agt")?;
    if (direct.is_some() && (party.is_some() || agent.is_some()))
        || (party.is_some() && agent.is_some())
    {
        return Err(camt_error(
            format,
            "CAMT party mixes direct Nm, Pty or Agt choices",
        ));
    }
    let name = if let Some(party) = party {
        camt_optional(format, party.body, "Nm")?
    } else {
        direct
    };
    name.map(|name| camt_text(format, name).map(Cow::into_owned))
        .transpose()
}

/// The supported attribution profile is an ordinary entry: incoming funds use
/// NtryDtls/TxDtls/RltdPties/Dbtr, outgoing funds use the corresponding Cdtr.
/// One unnamed transaction stays unnamed. Multiple details must all supply the
/// same selected name, with no missing detail groups or contradictory direction;
/// any declared batch count must equal the supplied transaction population.
/// This preserves one entry-level bank line and does not resolve party identity
/// or manufacture a transaction-level allocation of its amount.
///
/// A direct legacy Ntry/Nm is accepted without transaction details, or when it
/// agrees with complete structured attribution. It cannot fill a missing role.
/// Positive reversal indicators and return information need a separately
/// declared original-transaction attribution profile and are refused. The
/// current credit/debit sign alone is insufficient to recover those party roles.
/// See Westpac's camt.053.001.02 guide, ReportEntry2/ReversalIndicator, and ISO
/// Bank-to-Customer Cash Management V08, Party40Choice/TransactionParties.
fn camt_counterparty(format: &'static str, ntry: &str, side: Side) -> Result<String, FormatError> {
    for indicator in camt_blocks(format, ntry, "RvslInd", true)? {
        match camt_text(format, indicator)?.as_ref() {
            "false" | "0" => {}
            "true" | "1" => {
                return Err(camt_error(
                    format,
                    "CAMT reversal entries require an explicit original-transaction attribution profile",
                ));
            }
            _ => return Err(camt_error(format, "invalid CAMT RvslInd boolean")),
        }
    }
    if !camt_blocks(format, ntry, "RtrInf", true)?.is_empty() {
        return Err(camt_error(
            format,
            "CAMT return information requires an explicit original-transaction attribution profile",
        ));
    }
    let legacy = camt_optional(format, ntry, "Nm")?
        .map(|name| camt_text(format, name).map(Cow::into_owned))
        .transpose()?;
    let role = match side {
        Side::Credit => "Dbtr",
        Side::Debit => "Cdtr",
    };
    let mut names = Vec::new();
    let mut empty_detail_group = false;
    for details in camt_blocks(format, ntry, "NtryDtls", false)? {
        let transactions = camt_blocks(format, details.body, "TxDtls", false)?;
        empty_detail_group |= transactions.is_empty();
        if let Some(batch) = camt_optional(format, details.body, "Btch")? {
            if let Some(count) = camt_optional(format, batch.body, "NbOfTxs")? {
                let text = camt_text(format, count)?;
                let declared = text
                    .bytes()
                    .all(|byte| byte.is_ascii_digit())
                    .then(|| text.parse::<usize>().ok())
                    .flatten();
                if declared.is_none_or(|count| count == 0 || count != transactions.len()) {
                    return Err(camt_error(
                        format,
                        "CAMT batch transaction count differs from its complete TxDtls population",
                    ));
                }
            }
            if camt_optional(format, batch.body, "CdtDbtInd")?.is_some()
                && camt_side(format, batch.body)? != side
            {
                return Err(camt_error(
                    format,
                    "CAMT batch direction differs from its entry; mixed-direction batches need an explicit split",
                ));
            }
        }
        for transaction in transactions {
            if camt_optional(format, transaction.body, "CdtDbtInd")?.is_some()
                && camt_side(format, transaction.body)? != side
            {
                return Err(camt_error(
                    format,
                    "CAMT transaction direction differs from its entry; mixed-direction batches need an explicit split",
                ));
            }
            let name = if let Some(parties) = camt_optional(format, transaction.body, "RltdPties")?
            {
                if let Some(party) = camt_optional(format, parties.body, role)? {
                    camt_role_name(format, party)?
                } else {
                    None
                }
            } else {
                None
            };
            names.push(name);
        }
    }
    let structured = match names.as_slice() {
        [] => return Ok(legacy.unwrap_or_default()),
        [name] if !empty_detail_group => name.as_deref(),
        [first, ..]
            if !empty_detail_group && first.is_some() && names.iter().all(|name| name == first) =>
        {
            first.as_deref()
        }
        _ => {
            return Err(camt_error(
                format,
                "CAMT batch needs one complete common counterparty name; distinct or unnamed transactions require an explicit split",
            ));
        }
    };
    if legacy
        .as_deref()
        .is_some_and(|name| Some(name) != structured)
    {
        return Err(camt_error(
            format,
            "CAMT direct Ntry/Nm conflicts with structured counterparty attribution",
        ));
    }
    Ok(structured.unwrap_or_default().to_owned())
}

fn parse_camt(
    xml: &str,
    units: &UnitCatalog,
    format: &'static str,
    container: &str,
    intraday: bool,
) -> Result<BankStatementExtract, FormatError> {
    let statements = camt_blocks(format, xml, container, true)?;
    let [statement] = statements.as_slice() else {
        return Err(camt_error(
            format,
            "CAMT input must contain exactly one statement/report; split multi-account or multi-statement files before import",
        ));
    };
    let stmt = statement.body;
    let seq: u64 = camt_text(format, camt_one(format, stmt, "ElctrncSeqNb")?)?
        .parse()
        .map_err(|_| camt_error(format, "invalid CAMT ElctrncSeqNb"))?;
    let acct = camt_one(format, stmt, "Acct")?;
    let id = camt_one(format, acct.body, "Id")?;
    let id = if id.body.contains('<') {
        match (
            camt_optional(format, id.body, "IBAN")?,
            camt_optional(format, id.body, "Othr")?,
        ) {
            (Some(iban), None) => iban,
            (None, Some(other)) => camt_one(format, other.body, "Id")?,
            _ => {
                return Err(camt_error(
                    format,
                    "CAMT account Id needs exactly one IBAN or Othr/Id",
                ));
            }
        }
    } else {
        id
    };
    let instrument_id = camt_text(format, id)?.into_owned();
    let currency = camt_text(format, camt_one(format, acct.body, "Ccy")?)?.into_owned();
    let (unit_id, unit_scale) =
        units
            .lookup_code(&currency)
            .ok_or_else(|| FormatError::UnknownUnit {
                format,
                unit: currency.clone(),
            })?;

    let mut opening_balance: Option<i128> = None;
    let mut closing_balance: Option<i128> = None;
    let mut statement_date = DateDay(0);

    for bal in camt_blocks(format, stmt, "Bal", false)? {
        let code = if let Some(code) = camt_optional(format, bal.body, "Cd")? {
            if camt_optional(format, bal.body, "Tp")?.is_some() {
                return Err(camt_error(
                    format,
                    "CAMT balance cannot mix flat Cd with a nested Tp choice",
                ));
            }
            code
        } else {
            let kind = camt_one(format, bal.body, "Tp")?;
            let choice = camt_one(format, kind.body, "CdOrPrtry")?;
            camt_one(format, choice.body, "Cd")?
        };
        let code = camt_text(format, code)?;
        if code != "OPBD" && code != "CLBD" && !(intraday && code == "ITBD") {
            continue;
        }
        let dt = camt_date(format, camt_one(format, bal.body, "Dt")?)?;
        let magnitude = camt_amount(format, bal.body, &currency, unit_scale)?;
        let signed = match camt_side(format, bal.body)? {
            Side::Credit => magnitude,
            Side::Debit => negate_bank_amount(format, magnitude)?,
        };
        match code.as_ref() {
            "OPBD" => {
                if opening_balance.replace(signed).is_some() {
                    return Err(camt_error(
                        format,
                        "ambiguous repeated CAMT opening balance",
                    ));
                }
            }
            _ => {
                if closing_balance.replace(signed).is_some() {
                    return Err(camt_error(
                        format,
                        "ambiguous repeated CAMT closing balance",
                    ));
                }
                statement_date = dt;
            }
        }
    }

    let opening_balance =
        opening_balance.ok_or_else(|| camt_error(format, "missing CAMT OPBD balance"))?;
    let closing_balance =
        closing_balance.ok_or_else(|| camt_error(format, "missing CAMT CLBD/ITBD balance"))?;

    let mut lines = Vec::new();
    for (idx, entry) in camt_blocks(format, stmt, "Ntry", false)?
        .into_iter()
        .enumerate()
    {
        let ordinal = u32::try_from(idx)
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| FormatError::Overflow {
                format,
                detail: "bank line ordinal overflow".to_owned(),
            })?;
        let ntry = entry.body;
        if let Some(status) = camt_optional(format, ntry, "Sts")? {
            let status = if status.body.contains('<') {
                camt_one(format, status.body, "Cd")?
            } else {
                status
            };
            if camt_text(format, status)? != "BOOK" {
                return Err(camt_error(
                    format,
                    "CAMT import requires booked entries; pending/information entries need a separate selection",
                ));
            }
        }
        let side = camt_side(format, ntry)?;
        let booking_date = camt_date(format, camt_one(format, ntry, "BookgDt")?)?;
        let value_date = camt_optional(format, ntry, "ValDt")?
            .map(|date| camt_date(format, date))
            .transpose()?
            .unwrap_or(booking_date);
        let counterparty = camt_counterparty(format, ntry, side)?;
        let reference = camt_optional(format, ntry, "AcctSvcrRef")?
            .map(|reference| camt_text(format, reference).map(Cow::into_owned))
            .transpose()?
            .unwrap_or_default();
        let mantissa = camt_amount(format, ntry, &currency, unit_scale)?;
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

    let extract = BankStatementExtract {
        format_name: format,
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
