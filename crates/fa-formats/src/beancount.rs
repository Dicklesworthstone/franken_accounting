//! Beancount v3, hledger, and ledger-cli journal writers, readers, and balance
//! differential oracle (plan §16.3, bead `fa-npi`).
//!
//! No floating-point numbers are permitted; every posting amount and balance
//! assertion is parsed and formatted as an exact fixed-scale `fa_money::Amount`.
//!
//! Source newlines and delimiters are data, never additional directives. Both
//! formats retain unsafe book names in `fa_book_name_hex_v1` comments. Beancount
//! uses standard quoted-string escapes and `fa_memo_hex_v1` posting metadata for
//! control/whitespace-sensitive memos. Hledger's unquoted grammar uses optional
//! `fa_code_hex_v1`, `fa_name_hex_v1`, `fa_entry_id_hex_v1`, and
//! `fa_description_hex_v1` tags; each value is exact UTF-8 encoded as hex.
//! Accounts whose normal balance differs from their type carry the optional
//! `fa_normal_side_v1` tag (`D` or `C`), retaining contra-account semantics.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use fa_model::{AccountType, EntryClass};
use fa_money::{Amount, Side};
use fa_time::DateDay;

mod text;

use self::text::{
    beancount_memo_suffix, escape_quotes, hledger_description, inline_text_metadata,
    write_account_scope, write_book_name,
};

use crate::{
    FormatAccount, FormatAssertion, FormatEntry, FormatError, FormatJournal, FormatLeg,
    UnitCatalog, format_account_type, format_date_iso, format_dimension_set, format_exact_decimal,
    hex_decode, hex_encode, normal_side_for_type, parse_account_type, parse_date_iso,
    parse_dimension_set, parse_exact_decimal,
};

/// Map a FrankenAccounting `AccountType` to one of Beancount's 5 root account
/// categories (`Assets`, `Liabilities`, `Equity`, `Income`, `Expenses`).
pub fn beancount_root(account_type: AccountType) -> &'static str {
    match account_type {
        AccountType::LIABILITY => "Liabilities",
        AccountType::EQUITY => "Equity",
        AccountType::REVENUE => "Income",
        AccountType::EXPENSE => "Expenses",
        _ => "Assets",
    }
}

/// Format an account as a valid Beancount v3 colon-separated account name
/// (`<Root>:A<code>`).
pub fn to_beancount_account_name(account_type: AccountType, code: &str) -> String {
    let clean: String = code
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    format!("{}:A{}", beancount_root(account_type), clean)
}

/// Extract the canonical FrankenAccounting account `code` from a Beancount
/// account name `<Root>:A<code>`.
pub fn from_beancount_account_name(name: &str) -> Result<String, FormatError> {
    let (_, leaf) = name.split_once(":A").ok_or_else(|| FormatError::Parse {
        format: "beancount_v3",
        detail: format!("invalid Beancount account name {name:?} (expected <Root>:A<code>)"),
    })?;
    if leaf.is_empty() {
        return Err(FormatError::Parse {
            format: "beancount_v3",
            detail: format!("empty account code in {name:?}"),
        });
    }
    Ok(leaf.to_owned())
}

/// The account codes behind the names a journal declares. An exported name
/// keeps only letters, digits and dashes (`1000.10` is spelled `A1000-10`),
/// so a leg or an assertion is read through the code its account's `open` or
/// `account` directive carries, never from the name alone.
#[derive(Default)]
struct AccountNames(BTreeMap<String, String>);

impl AccountNames {
    /// `name` stands for `code`. Two codes that export to one name are
    /// refused: their legs could not be told apart.
    fn declare(&mut self, format: &'static str, name: &str, code: &str) -> Result<(), FormatError> {
        match self.0.get(name) {
            Some(other) if other != code => Err(FormatError::Parse {
                format,
                detail: format!(
                    "accounts {other:?} and {code:?} both export to the name {name:?}, which keeps only letters, digits and dashes; give one of them another code"
                ),
            }),
            _ => {
                self.0.insert(name.to_owned(), code.to_owned());
                Ok(())
            }
        }
    }

    /// The code `name` stands for: its declared code, else the code the
    /// name itself spells.
    fn code(&self, name: &str) -> Result<String, FormatError> {
        match self.0.get(name) {
            Some(code) => Ok(code.clone()),
            None => from_beancount_account_name(name),
        }
    }
}

/// Write a `FormatJournal` as a deterministic Beancount v3 journal with
/// coordinate certificate metadata, `open` directives, dated transactions,
/// and `balance` assertions. Refuse dates that the four-digit-year profile
/// cannot represent, including an assertion whose next day is out of range,
/// repeated account codes, distinct codes that map to the same exported name,
/// references to accounts absent from the chart, invalid posting folds, and
/// unit codes outside Beancount's literal currency-token grammar.
pub fn write_beancount(journal: &FormatJournal) -> Result<String, FormatError> {
    for code in std::iter::once(journal.coordinate.base_unit_code.as_str())
        .chain(
            journal
                .entries
                .iter()
                .flat_map(|entry| entry.legs.iter().map(|leg| leg.unit_code.as_str())),
        )
        .chain(
            journal
                .assertions
                .iter()
                .map(|assertion| assertion.unit_code.as_str()),
        )
    {
        check_unit_code("beancount_v3", code, beancount_unit_code(code))?;
    }
    let mut out = String::new();
    out.push_str("; FrankenAccounting Beancount v3 export (fa-formats, bead fa-npi)\n");
    write_book_name(&mut out, &journal.coordinate.book_name);
    out.push_str(&format!(
        "; fa_base_unit: {}@{}\n",
        journal.coordinate.base_unit_code, journal.coordinate.base_unit_scale
    ));
    out.push_str(&format!(
        "; fa_effective_through: {}\n",
        beancount_date(journal.coordinate.effective_through, "selection cutoff")?
    ));
    out.push_str(&format!(
        "; fa_known_at_seq: {}\n",
        journal.coordinate.known_at_seq
    ));
    out.push_str(&format!(
        "; fa_content_digest: {}\n",
        hex_encode(&journal.coordinate.content_digest)
    ));
    out.push_str(&format!(
        "; fa_certificate_digest: {}\n",
        hex_encode(&journal.coordinate.certificate_digest)
    ));
    if let Some(code) = &journal.coordinate.account_scope {
        write_account_scope(&mut out, code);
    }
    out.push_str(&format!(
        "option \"title\" \"{}\"\n",
        escape_quotes(&journal.coordinate.book_name)
    ));
    out.push_str(&format!(
        "option \"operating_currency\" \"{}\"\n\n",
        journal.coordinate.base_unit_code
    ));

    // Recorded order need not be effective-date order, especially in imported
    // legacy books. Every account must be open before its earliest use.
    let open_day = DateDay(
        journal
            .entries
            .iter()
            .map(|entry| entry.effective_date.0)
            .chain(journal.assertions.iter().map(|assertion| assertion.as_of.0))
            .chain(std::iter::once(0))
            .min()
            .unwrap_or(0),
    );
    let open_date_str = beancount_date(open_day, "account opening")?;
    let mut acct_type_by_code = BTreeMap::new();
    let mut names = AccountNames::default();
    for acct in &journal.accounts {
        if acct_type_by_code
            .insert(acct.code.as_str(), acct.account_type)
            .is_some()
        {
            return Err(FormatError::Parse {
                format: "beancount_v3",
                detail: format!("duplicate account code {:?} in the chart", acct.code),
            });
        }
        let bc_acct = to_beancount_account_name(acct.account_type, &acct.code);
        names.declare("beancount_v3", &bc_acct, &acct.code)?;
        out.push_str(&format!("{open_date_str} open {bc_acct}\n"));
        out.push_str(&format!(
            "  fa_code: \"{}\"\n  fa_name: \"{}\"\n  fa_type: \"{}\"\n",
            escape_quotes(&acct.code),
            escape_quotes(&acct.name),
            format_account_type(acct.account_type),
        ));
        if acct.normal_side != normal_side_for_type(acct.account_type) {
            out.push_str(&format!(
                "  fa_normal_side_v1: \"{}\"\n",
                normal_side_code(acct.normal_side)
            ));
        }
        if !acct.roles.is_empty() {
            for role in &acct.roles {
                if role.is_empty() || role.contains(',') || role.chars().any(char::is_control) {
                    return Err(FormatError::Parse {
                        format: "beancount_v3",
                        detail: format!("invalid account role {role:?} on account {}", acct.code),
                    });
                }
            }
            out.push_str(&format!(
                "  fa_roles_v1: \"{}\"\n",
                escape_quotes(&acct.roles.join(","))
            ));
        }
    }
    out.push('\n');

    for entry in &journal.entries {
        let date_str = beancount_date(entry.effective_date, &format!("entry {}", entry.entry_id))?;
        out.push_str(&format!(
            "{date_str} * \"{}\"\n",
            escape_quotes(&entry.description)
        ));
        out.push_str(&format!(
            "  fa_entry_id: \"{}\"\n",
            escape_quotes(&entry.entry_id)
        ));
        out.push_str(&format!("  fa_recorded_seq: {}\n", entry.recorded_seq));
        out.push_str(&format!("  fa_class: {}\n", entry.class.0));
        if let Some(mig) = &entry.migrated_from {
            out.push_str(&format!("  fa_migrated_from: \"{}\"\n", escape_quotes(mig)));
        }
        for leg in &entry.legs {
            let acct_ty = acct_type_by_code
                .get(leg.account_code.as_str())
                .copied()
                .ok_or_else(|| FormatError::UnknownAccount {
                    format: "beancount_v3",
                    account_code: leg.account_code.clone(),
                })?;
            let bc_acct = to_beancount_account_name(acct_ty, &leg.account_code);
            let amt_str = plaintext_amount(
                "beancount_v3",
                leg.amount,
                leg.side,
                leg.unit_scale,
                &format!("entry {} leg on {}", entry.entry_id, leg.account_code),
            )?;
            out.push_str(&format!(
                "  {bc_acct}  {amt_str} {}{}",
                leg.unit_code,
                beancount_memo_suffix(leg.memo.as_deref())
            ));
            if !leg.dimensions.is_empty() {
                out.push_str(&format!(
                    "    fa_dimensions_v1: \"{}\"\n",
                    format_dimension_set(&leg.dimensions)
                ));
            }
        }
        out.push('\n');
    }

    for asrt in &journal.assertions {
        // Beancount checks balance at the start of the assertion date, so an
        // inclusive as-of assertion on day D is emitted on D + 1.
        let bc_day = DateDay(
            asrt.as_of
                .0
                .checked_add(1)
                .ok_or_else(|| FormatError::Overflow {
                    format: "beancount_v3",
                    detail: format!(
                        "next day of balance assertion for account {}",
                        asrt.account_code
                    ),
                })?,
        );
        let date_str = beancount_date(
            bc_day,
            &format!("balance assertion for account {}", asrt.account_code),
        )?;
        let acct_ty = acct_type_by_code
            .get(asrt.account_code.as_str())
            .copied()
            .ok_or_else(|| FormatError::UnknownAccount {
                format: "beancount_v3",
                account_code: asrt.account_code.clone(),
            })?;
        let bc_acct = to_beancount_account_name(acct_ty, &asrt.account_code);
        let amt_str = plaintext_amount(
            "beancount_v3",
            asrt.amount,
            asrt.side,
            asrt.unit_scale,
            &format!("balance assertion for account {}", asrt.account_code),
        )?;
        out.push_str(&format!(
            "{date_str} balance {bc_acct} {amt_str} {}\n",
            asrt.unit_code
        ));
    }

    let _ = journal.fold_balances()?;
    Ok(out)
}

fn check_unit_code(format: &'static str, code: &str, supported: bool) -> Result<(), FormatError> {
    if supported {
        Ok(())
    } else {
        Err(FormatError::Parse {
            format,
            detail: format!(
                "unit code {code:?} cannot be represented by this format's literal-token profile"
            ),
        })
    }
}

fn beancount_unit_code(code: &str) -> bool {
    // Boolean and null keywords win lexer ties before the currency rule.
    if matches!(code, "TRUE" | "FALSE" | "NULL") {
        return false;
    }
    // Beancount's currency lexer admits uppercase letters, or a leading slash
    // for futures. A slash token must contain a letter; all tokens end in an
    // uppercase letter or digit. Punctuation is permitted only in the middle.
    let bytes = code.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    (first.is_ascii_uppercase() || *first == b'/')
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.iter().any(u8::is_ascii_uppercase)
        && bytes[1..].iter().all(|byte| {
            byte.is_ascii_uppercase()
                || byte.is_ascii_digit()
                || matches!(*byte, b'\'' | b'.' | b'_' | b'-')
        })
}

fn hledger_unit_code(code: &str) -> bool {
    // Hledger 1.52's simple commodity lexer excludes digits and amount/comment
    // delimiters. Also exclude controls and all whitespace so the retained
    // metadata and this profile's whitespace-separated reader keep the code.
    // Backslashes, underscores, currency symbols and Unicode letters are data.
    !code.is_empty()
        && code.chars().all(|ch| {
            !ch.is_ascii_digit()
                && !ch.is_control()
                && !ch.is_whitespace()
                && !"-+.@*;\"{}=".contains(ch)
        })
}

fn plaintext_amount(
    format: &'static str,
    amount: Amount,
    side: Side,
    scale: u8,
    context: &str,
) -> Result<String, FormatError> {
    let magnitude = amount.as_leg(side).map_err(|error| FormatError::Parse {
        format,
        detail: format!("{context}: {error}"),
    })?;
    let signed = match side {
        Side::Debit => magnitude,
        Side::Credit => magnitude.checked_neg().map_err(|_| FormatError::Overflow {
            format,
            detail: format!("signed amount for {context}"),
        })?,
    };
    let mut text = format_exact_decimal(signed.mantissa, scale);
    // The numeric value alone cannot retain the certified side of zero.
    if side == Side::Credit && magnitude.is_zero() {
        text.insert(0, '-');
    }
    Ok(text)
}

fn normal_side_code(side: Side) -> &'static str {
    match side {
        Side::Debit => "D",
        Side::Credit => "C",
    }
}

fn read_normal_side(
    format: &'static str,
    value: &str,
    side: &mut Option<Side>,
) -> Result<(), FormatError> {
    if side.is_some() {
        return Err(FormatError::Parse {
            format,
            detail: "duplicate fa_normal_side_v1 account metadata".into(),
        });
    }
    *side = Some(match value {
        "D" => Side::Debit,
        "C" => Side::Credit,
        _ => {
            return Err(FormatError::Parse {
                format,
                detail: format!("invalid fa_normal_side_v1 {value:?}; expected D or C"),
            });
        }
    });
    Ok(())
}

fn beancount_date(day: DateDay, context: &str) -> Result<String, FormatError> {
    validate_beancount_date(day, context)?;
    Ok(format_date_iso(day))
}

fn parse_beancount_date(text: &str, context: &str) -> Result<DateDay, FormatError> {
    let day = parse_date_iso("beancount_v3", text)?;
    validate_beancount_date(day, context)?;
    Ok(day)
}

fn validate_beancount_date(day: DateDay, context: &str) -> Result<(), FormatError> {
    let (year, _, _) = day.ymd();
    if !(1..=9999).contains(&year) {
        return Err(FormatError::Parse {
            format: "beancount_v3",
            detail: format!(
                "{context} date {} is outside the YYYY-MM-DD profile (years 0001 through 9999)",
                format_date_iso(day)
            ),
        });
    }
    Ok(())
}

/// Parse a Beancount v3 journal produced by [`write_beancount`] (or conforming
/// to the FrankenAccounting Beancount subset) into an exact `FormatJournal`.
/// Both original content and coordinate-certificate digests are required.
pub fn read_beancount(text: &str, units: &UnitCatalog) -> Result<FormatJournal, FormatError> {
    const FMT: &str = "beancount_v3";
    let mut book_name = String::from("beancount-import");
    let mut base_unit_code = String::from("USD");
    let mut base_unit_scale = 2u8;
    let mut effective_through = DateDay(0);
    let mut known_at_seq = 0u64;
    let mut expected_content_digest: Option<[u8; 32]> = None;
    let mut expected_cert_digest: Option<[u8; 32]> = None;
    let mut account_scope: Option<String> = None;

    let mut accounts: Vec<FormatAccount> = Vec::new();
    let mut entries: Vec<FormatEntry> = Vec::new();
    let mut assertions: Vec<FormatAssertion> = Vec::new();
    let mut names = AccountNames::default();

    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let raw = lines[i];
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix(';') {
            let c = comment.trim();
            if let Some(v) = c.strip_prefix("fa_book_name:") {
                book_name = v.trim().to_owned();
            } else if let Some(v) = c.strip_prefix("fa_book_name_hex_v1:") {
                book_name = decode_text_hex(FMT, v.trim())?;
            } else if let Some(v) = c.strip_prefix("fa_base_unit:") {
                if let Some((code, scale_s)) = v.trim().split_once('@') {
                    base_unit_code = code.trim().to_owned();
                    base_unit_scale = scale_s.trim().parse().map_err(|_| FormatError::Parse {
                        format: FMT,
                        detail: format!("invalid fa_base_unit scale in {c:?}"),
                    })?;
                }
            } else if let Some(v) = c.strip_prefix("fa_effective_through:") {
                effective_through = parse_beancount_date(v.trim(), "selection cutoff")?;
            } else if let Some(v) = c.strip_prefix("fa_known_at_seq:") {
                known_at_seq = v.trim().parse().map_err(|_| FormatError::Parse {
                    format: FMT,
                    detail: format!("invalid fa_known_at_seq in {c:?}"),
                })?;
            } else if let Some(v) = c.strip_prefix("fa_content_digest:") {
                expected_content_digest = Some(hex_decode(FMT, v.trim())?);
            } else if let Some(v) = c.strip_prefix("fa_certificate_digest:") {
                expected_cert_digest = Some(hex_decode(FMT, v.trim())?);
            } else if let Some(v) = c.strip_prefix("fa_account_scope:") {
                if account_scope.is_some() {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: "duplicate fa_account_scope declaration".into(),
                    });
                }
                account_scope = Some(v.trim().to_owned());
            } else if let Some(v) = c.strip_prefix("fa_account_scope_hex_v1:") {
                if account_scope.is_some() {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: "duplicate fa_account_scope declaration".into(),
                    });
                }
                account_scope = Some(decode_text_hex(FMT, v.trim())?);
            }
            i += 1;
            continue;
        }
        if trimmed.starts_with("option ") {
            i += 1;
            continue;
        }

        // Top-level directive starts with YYYY-MM-DD
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() >= 3 && tokens[1] == "open" {
            parse_beancount_date(tokens[0], "account opening")?;
            let bc_acct = tokens[2];
            let mut code = from_beancount_account_name(bc_acct)?;
            let mut name = code.clone();
            let mut acct_type = infer_account_type_from_beancount(bc_acct)?;
            let mut normal_side = None;
            let mut roles = Vec::new();
            i += 1;
            while i < lines.len() && (lines[i].starts_with("  ") || lines[i].starts_with('\t')) {
                let meta = lines[i].trim();
                if let Some(v) = meta.strip_prefix("fa_code:") {
                    code = unquote(FMT, v.trim())?;
                } else if let Some(v) = meta.strip_prefix("fa_name:") {
                    name = unquote(FMT, v.trim())?;
                } else if let Some(v) = meta.strip_prefix("fa_type:") {
                    let t_str = unquote(FMT, v.trim())?;
                    acct_type = parse_account_type(FMT, &t_str)?;
                } else if let Some(v) = meta.strip_prefix("fa_normal_side_v1:") {
                    read_normal_side(FMT, &unquote(FMT, v.trim())?, &mut normal_side)?;
                } else if let Some(v) = meta.strip_prefix("fa_roles_v1:") {
                    roles.extend(unquote(FMT, v.trim())?.split(',').map(str::to_owned));
                }
                i += 1;
            }
            names.declare(FMT, bc_acct, &code)?;
            accounts.push(FormatAccount {
                code,
                name,
                account_type: acct_type,
                normal_side: normal_side.unwrap_or_else(|| normal_side_for_type(acct_type)),
                roles,
            });
            continue;
        }

        if tokens.len() >= 5 && tokens[1] == "balance" {
            let bc_day = parse_beancount_date(tokens[0], "balance assertion")?;
            let as_of = DateDay(bc_day.0 - 1);
            validate_beancount_date(as_of, "balance assertion inclusive as-of")?;
            let acct_code = names.code(tokens[2])?;
            let amt_tok = tokens[3];
            let unit_code = tokens[4].to_owned();
            let (unit_id, unit_scale) =
                units
                    .lookup_code(&unit_code)
                    .ok_or_else(|| FormatError::UnknownUnit {
                        format: FMT,
                        unit: unit_code.clone(),
                    })?;
            let signed = parse_exact_decimal(FMT, amt_tok, unit_scale)?;
            let (side, mag) = if signed > 0 || (signed == 0 && !amt_tok.starts_with('-')) {
                (Side::Debit, signed)
            } else {
                (
                    Side::Credit,
                    signed.checked_neg().ok_or_else(|| FormatError::Overflow {
                        format: FMT,
                        detail: format!("balance assertion magnitude for account {acct_code}"),
                    })?,
                )
            };
            assertions.push(FormatAssertion {
                account_code: acct_code,
                as_of,
                side,
                amount: Amount::new(unit_id, mag),
                unit_code,
                unit_scale,
            });
            i += 1;
            continue;
        }

        if tokens.len() >= 3 && (tokens[1] == "*" || tokens[1] == "!") {
            let eff_date = parse_beancount_date(tokens[0], "entry")?;
            if eff_date > effective_through {
                effective_through = eff_date;
            }
            let desc_part = trimmed
                .splitn(3, char::is_whitespace)
                .nth(2)
                .unwrap_or("\"\"");
            let description = unquote(FMT, desc_part.trim())?;
            let mut entry_id = format!("BC-{}", entries.len() + 1);
            let mut recorded_seq = (entries.len() as u64) + 1;
            let mut class = EntryClass::ORIGINAL;
            let mut migrated_from = None;
            let mut legs = Vec::new();
            let mut dimensioned_legs = BTreeSet::new();

            i += 1;
            while i < lines.len() && (lines[i].starts_with("  ") || lines[i].starts_with('\t')) {
                let body = lines[i].trim();
                if body.is_empty() {
                    break;
                }
                if let Some(v) = body.strip_prefix("fa_entry_id:") {
                    entry_id = unquote(FMT, v.trim())?;
                } else if let Some(v) = body.strip_prefix("fa_recorded_seq:") {
                    recorded_seq = v.trim().parse().map_err(|_| FormatError::Parse {
                        format: FMT,
                        detail: format!("invalid fa_recorded_seq {v:?}"),
                    })?;
                } else if let Some(v) = body.strip_prefix("fa_class:") {
                    let tag: u16 = v.trim().parse().map_err(|_| FormatError::Parse {
                        format: FMT,
                        detail: format!("invalid fa_class {v:?}"),
                    })?;
                    class = EntryClass(tag);
                } else if let Some(v) = body.strip_prefix("fa_migrated_from:") {
                    migrated_from = Some(unquote(FMT, v.trim())?);
                } else if let Some(v) = body.strip_prefix("fa_memo_hex_v1:") {
                    let leg: &mut FormatLeg =
                        legs.last_mut().ok_or_else(|| FormatError::Parse {
                            format: FMT,
                            detail: "memo metadata precedes its posting".into(),
                        })?;
                    if !lines[i].starts_with("    ") || leg.memo.is_some() {
                        return Err(FormatError::Parse {
                            format: FMT,
                            detail: "duplicate or non-posting memo metadata".into(),
                        });
                    }
                    leg.memo = Some(decode_text_hex(FMT, &unquote(FMT, v.trim())?)?);
                } else if let Some(v) = body.strip_prefix("fa_dimensions_v1:") {
                    let ordinal = legs
                        .len()
                        .checked_sub(1)
                        .ok_or_else(|| FormatError::Parse {
                            format: FMT,
                            detail: "dimension metadata precedes its posting".into(),
                        })?;
                    if !lines[i].starts_with("    ") || !dimensioned_legs.insert(ordinal) {
                        return Err(FormatError::Parse {
                            format: FMT,
                            detail: "duplicate or non-posting dimension metadata".into(),
                        });
                    }
                    let leg: &mut FormatLeg = &mut legs[ordinal];
                    leg.dimensions = parse_dimension_set(&unquote(FMT, v.trim())?)?;
                } else {
                    let (posting_part, memo) = match body.split_once("; memo:") {
                        Some((p, m)) => (p.trim(), Some(m.trim().to_owned())),
                        None => (body.split(';').next().unwrap_or(body).trim(), None),
                    };
                    let p_tokens: Vec<&str> = posting_part.split_whitespace().collect();
                    if p_tokens.len() != 3 {
                        return Err(FormatError::Parse {
                            format: FMT,
                            detail: format!(
                                "invalid posting line {body:?} (expected <Account> <Amount> <Unit>)"
                            ),
                        });
                    }
                    let acct_code = names.code(p_tokens[0])?;
                    let amt_tok = p_tokens[1];
                    let unit_code = p_tokens[2].to_owned();
                    let (unit_id, unit_scale) =
                        units
                            .lookup_code(&unit_code)
                            .ok_or_else(|| FormatError::UnknownUnit {
                                format: FMT,
                                unit: unit_code.clone(),
                            })?;
                    let signed = parse_exact_decimal(FMT, amt_tok, unit_scale)?;
                    if signed == 0 {
                        return Err(FormatError::Parse {
                            format: FMT,
                            detail: format!("zero-amount leg on {acct_code} is forbidden"),
                        });
                    }
                    let (side, mag) = if signed > 0 {
                        (Side::Debit, signed)
                    } else {
                        (
                            Side::Credit,
                            signed.checked_neg().ok_or_else(|| FormatError::Overflow {
                                format: FMT,
                                detail: format!(
                                    "posting magnitude overflow for account {acct_code}"
                                ),
                            })?,
                        )
                    };
                    legs.push(FormatLeg {
                        account_code: acct_code,
                        side,
                        amount: Amount::new(unit_id, mag),
                        unit_code,
                        unit_scale,
                        memo,
                        dimensions: Vec::new(),
                    });
                }
                i += 1;
            }
            entries.push(FormatEntry {
                entry_id,
                effective_date: eff_date,
                recorded_seq,
                class,
                description,
                migrated_from,
                legs,
            });
            continue;
        }

        return Err(FormatError::Parse {
            format: FMT,
            detail: format!("unrecognized Beancount directive {trimmed:?}"),
        });
    }

    let (Some(exp_content), Some(exp_cert)) = (expected_content_digest, expected_cert_digest)
    else {
        return Err(FormatError::Parse {
            format: FMT,
            detail: "Beancount content and certificate digests must be supplied together".into(),
        });
    };
    let mut journal = FormatJournal::new(
        &book_name,
        &base_unit_code,
        base_unit_scale,
        effective_through,
        known_at_seq,
        accounts,
        entries,
        assertions,
    )?;
    if let Some(code) = account_scope {
        journal.apply_account_scope(FMT, code)?;
    }
    journal.coordinate.verify(&exp_content)?;
    if journal.coordinate.certificate_digest != exp_cert {
        return Err(FormatError::CertificateMismatch {
            format: FMT,
            expected_hex: hex_encode(&exp_cert),
            observed_hex: hex_encode(&journal.coordinate.certificate_digest),
        });
    }
    Ok(journal)
}

/// Write a `FormatJournal` as a deterministic `hledger` / `ledger-cli` journal,
/// refusing repeated account codes, colliding account names, undeclared posting
/// accounts, negative posting magnitudes, invalid posting folds, and unit codes
/// requiring quoted commodity syntax outside this literal-token profile.
pub fn write_hledger(journal: &FormatJournal) -> Result<String, FormatError> {
    for code in std::iter::once(journal.coordinate.base_unit_code.as_str()).chain(
        journal
            .entries
            .iter()
            .flat_map(|entry| entry.legs.iter().map(|leg| leg.unit_code.as_str())),
    ) {
        check_unit_code("hledger_journal", code, hledger_unit_code(code))?;
    }
    let mut out = String::new();
    out.push_str("; FrankenAccounting hledger export (fa-formats, bead fa-npi)\n");
    write_book_name(&mut out, &journal.coordinate.book_name);
    out.push_str(&format!(
        "; fa_base_unit: {}@{}\n",
        journal.coordinate.base_unit_code, journal.coordinate.base_unit_scale
    ));
    out.push_str(&format!(
        "; fa_effective_through: {}\n",
        format_date_iso(journal.coordinate.effective_through)
    ));
    out.push_str(&format!(
        "; fa_known_at_seq: {}\n",
        journal.coordinate.known_at_seq
    ));
    out.push_str(&format!(
        "; fa_content_digest: {}\n",
        hex_encode(&journal.coordinate.content_digest)
    ));
    out.push_str(&format!(
        "; fa_certificate_digest: {}\n",
        hex_encode(&journal.coordinate.certificate_digest)
    ));
    if let Some(code) = &journal.coordinate.account_scope {
        write_account_scope(&mut out, code);
    }
    out.push('\n');

    let mut acct_type_by_code = BTreeMap::new();
    let mut names = AccountNames::default();
    for acct in &journal.accounts {
        if acct_type_by_code
            .insert(acct.code.as_str(), acct.account_type)
            .is_some()
        {
            return Err(FormatError::Parse {
                format: "hledger_journal",
                detail: format!("duplicate account code {:?} in the chart", acct.code),
            });
        }
        for role in &acct.roles {
            if role.is_empty()
                || role.contains([',', ';'])
                || role.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(FormatError::Parse {
                    format: "hledger_journal",
                    detail: format!("invalid account role {role:?} on account {}", acct.code),
                });
            }
        }
        let hl_acct = to_beancount_account_name(acct.account_type, &acct.code);
        names.declare("hledger_journal", &hl_acct, &acct.code)?;
        out.push_str(&format!(
            "account {hl_acct}  ; {} fa_type:{}{}{} {}\n",
            inline_text_metadata("fa_code", &acct.code, true),
            format_account_type(acct.account_type),
            if acct.normal_side == normal_side_for_type(acct.account_type) {
                String::new()
            } else {
                format!(" fa_normal_side_v1:{}", normal_side_code(acct.normal_side))
            },
            if acct.roles.is_empty() {
                String::new()
            } else {
                format!(" fa_roles_v1:{}", acct.roles.join(","))
            },
            inline_text_metadata("fa_name", &acct.name, false)
        ));
    }
    out.push('\n');

    for entry in &journal.entries {
        let date_str = format_date_iso(entry.effective_date);
        let (description, description_metadata) = hledger_description(&entry.description);
        out.push_str(&format!(
            "{date_str} * {description}  ; {} fa_seq:{} fa_class:{}{description_metadata}\n",
            inline_text_metadata("fa_entry_id", &entry.entry_id, true),
            entry.recorded_seq,
            entry.class.0
        ));
        for leg in &entry.legs {
            let acct_ty = acct_type_by_code
                .get(leg.account_code.as_str())
                .copied()
                .ok_or_else(|| FormatError::UnknownAccount {
                    format: "hledger_journal",
                    account_code: leg.account_code.clone(),
                })?;
            let hl_acct = to_beancount_account_name(acct_ty, &leg.account_code);
            let amt_str = plaintext_amount(
                "hledger_journal",
                leg.amount,
                leg.side,
                leg.unit_scale,
                &format!("entry {} leg on {}", entry.entry_id, leg.account_code),
            )?;
            if leg.dimensions.is_empty() {
                out.push_str(&format!("    {hl_acct}    {amt_str} {}\n", leg.unit_code));
            } else {
                out.push_str(&format!(
                    "    {hl_acct}    {amt_str} {}  ; fa_dimensions_v1:{}\n",
                    leg.unit_code,
                    format_dimension_set(&leg.dimensions)
                ));
            }
        }
        out.push('\n');
    }
    let _ = journal.fold_balances()?;
    Ok(out)
}

/// Parse an `hledger` journal produced by [`write_hledger`] into an exact `FormatJournal`.
pub fn read_hledger(text: &str, units: &UnitCatalog) -> Result<FormatJournal, FormatError> {
    const FMT: &str = "hledger_journal";
    let mut book_name = String::from("hledger-import");
    let mut base_unit_code = String::from("USD");
    let mut base_unit_scale = 2u8;
    let mut effective_through = DateDay(0);
    let mut known_at_seq = 0u64;
    let mut account_scope: Option<String> = None;

    let mut accounts: Vec<FormatAccount> = Vec::new();
    let mut entries: Vec<FormatEntry> = Vec::new();
    let mut names = AccountNames::default();

    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix(';') {
            let c = comment.trim();
            if let Some(v) = c.strip_prefix("fa_book_name:") {
                book_name = v.trim().to_owned();
            } else if let Some(v) = c.strip_prefix("fa_book_name_hex_v1:") {
                book_name = decode_text_hex(FMT, v.trim())?;
            } else if let Some(v) = c.strip_prefix("fa_base_unit:") {
                if let Some((code, scale_s)) = v.trim().split_once('@') {
                    base_unit_code = code.trim().to_owned();
                    base_unit_scale = scale_s.trim().parse().map_err(|_| FormatError::Parse {
                        format: FMT,
                        detail: format!("invalid fa_base_unit in {c:?}"),
                    })?;
                }
            } else if let Some(v) = c.strip_prefix("fa_effective_through:") {
                effective_through = parse_date_iso(FMT, v.trim())?;
            } else if let Some(v) = c.strip_prefix("fa_known_at_seq:") {
                known_at_seq = v.trim().parse().map_err(|_| FormatError::Parse {
                    format: FMT,
                    detail: format!("invalid fa_known_at_seq in {c:?}"),
                })?;
            } else if let Some(v) = c.strip_prefix("fa_account_scope:") {
                if account_scope.is_some() {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: "duplicate fa_account_scope declaration".into(),
                    });
                }
                account_scope = Some(v.trim().to_owned());
            } else if let Some(v) = c.strip_prefix("fa_account_scope_hex_v1:") {
                if account_scope.is_some() {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: "duplicate fa_account_scope declaration".into(),
                    });
                }
                account_scope = Some(decode_text_hex(FMT, v.trim())?);
            }
            i += 1;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("account ") {
            let (acct_tok, comment_opt) = match rest.split_once(';') {
                Some((a, c)) => (a.trim(), Some(c.trim())),
                None => (rest.trim(), None),
            };
            let mut code = from_beancount_account_name(acct_tok)?;
            let mut acct_type = infer_account_type_from_beancount(acct_tok)?;
            let mut normal_side = None;
            let mut name = code.clone();
            let mut roles = Vec::new();
            if let Some(c) = comment_opt {
                // fa_name is the final free-text field. Its contents are
                // source evidence, never additional fa_code/fa_type tags.
                let metadata = if let Some((before_name, after_name)) = c.split_once(" fa_name:") {
                    name = after_name.trim().to_owned();
                    before_name
                } else {
                    c
                };
                for tok in metadata.split_whitespace() {
                    if let Some(v) = tok.strip_prefix("fa_code:") {
                        code = v.to_owned();
                    } else if let Some(v) = tok.strip_prefix("fa_code_hex_v1:") {
                        code = decode_text_hex(FMT, v)?;
                    } else if let Some(v) = tok.strip_prefix("fa_name_hex_v1:") {
                        name = decode_text_hex(FMT, v)?;
                    } else if let Some(v) = tok.strip_prefix("fa_type:") {
                        acct_type = parse_account_type(FMT, v)?;
                    } else if let Some(v) = tok.strip_prefix("fa_normal_side_v1:") {
                        read_normal_side(FMT, v, &mut normal_side)?;
                    } else if let Some(v) = tok.strip_prefix("fa_roles_v1:") {
                        roles.extend(v.split(',').map(str::to_owned));
                    }
                }
            }
            names.declare(FMT, acct_tok, &code)?;
            accounts.push(FormatAccount {
                code,
                name,
                account_type: acct_type,
                normal_side: normal_side.unwrap_or_else(|| normal_side_for_type(acct_type)),
                roles,
            });
            i += 1;
            continue;
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() >= 2 && (tokens[1] == "*" || tokens[1] == "!") {
            let eff_date = parse_date_iso(FMT, tokens[0])?;
            if eff_date > effective_through {
                effective_through = eff_date;
            }
            let (header_main, comment_opt) = match trimmed.split_once(';') {
                Some((h, c)) => (h.trim(), Some(c.trim())),
                None => (trimmed, None),
            };
            let mut description = header_main
                .splitn(3, char::is_whitespace)
                .nth(2)
                .unwrap_or("")
                .trim()
                .to_owned();
            let mut entry_id = format!("HL-{}", entries.len() + 1);
            let mut recorded_seq = (entries.len() as u64) + 1;
            let mut class = EntryClass::ORIGINAL;
            if let Some(c) = comment_opt {
                for tok in c.split_whitespace() {
                    if let Some(v) = tok.strip_prefix("fa_entry_id:") {
                        entry_id = v.to_owned();
                    } else if let Some(v) = tok.strip_prefix("fa_entry_id_hex_v1:") {
                        entry_id = decode_text_hex(FMT, v)?;
                    } else if let Some(v) = tok.strip_prefix("fa_description_hex_v1:") {
                        description = decode_text_hex(FMT, v)?;
                    } else if let Some(v) = tok.strip_prefix("fa_seq:") {
                        recorded_seq = v.parse().map_err(|_| FormatError::Parse {
                            format: FMT,
                            detail: format!("invalid fa_seq {v:?}"),
                        })?;
                    } else if let Some(v) = tok.strip_prefix("fa_class:") {
                        let tag: u16 = v.parse().map_err(|_| FormatError::Parse {
                            format: FMT,
                            detail: format!("invalid fa_class {v:?}"),
                        })?;
                        class = EntryClass(tag);
                    }
                }
            }

            let mut legs = Vec::new();
            i += 1;
            while i < lines.len() && (lines[i].starts_with("  ") || lines[i].starts_with('\t')) {
                let body = lines[i].trim();
                if body.is_empty() {
                    break;
                }
                let dimensions = match body.split_once(';') {
                    Some((_, comment)) => match comment.trim().strip_prefix("fa_dimensions_v1:") {
                        Some(value) => parse_dimension_set(value)?,
                        None => Vec::new(),
                    },
                    None => Vec::new(),
                };
                let p_tokens: Vec<&str> = body
                    .split(';')
                    .next()
                    .unwrap_or(body)
                    .split_whitespace()
                    .collect();
                if p_tokens.len() != 3 {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!("invalid hledger posting line {body:?}"),
                    });
                }
                let acct_code = names.code(p_tokens[0])?;
                let amt_tok = p_tokens[1];
                let unit_code = p_tokens[2].to_owned();
                let (unit_id, unit_scale) =
                    units
                        .lookup_code(&unit_code)
                        .ok_or_else(|| FormatError::UnknownUnit {
                            format: FMT,
                            unit: unit_code.clone(),
                        })?;
                let signed = parse_exact_decimal(FMT, amt_tok, unit_scale)?;
                if signed == 0 {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!("zero-amount leg on {acct_code} is forbidden"),
                    });
                }
                let (side, mag) = if signed > 0 {
                    (Side::Debit, signed)
                } else {
                    (
                        Side::Credit,
                        signed.checked_neg().ok_or_else(|| FormatError::Overflow {
                            format: FMT,
                            detail: format!("posting magnitude overflow for account {acct_code}"),
                        })?,
                    )
                };
                legs.push(FormatLeg {
                    account_code: acct_code,
                    side,
                    amount: Amount::new(unit_id, mag),
                    unit_code,
                    unit_scale,
                    memo: None,
                    dimensions,
                });
                i += 1;
            }
            entries.push(FormatEntry {
                entry_id,
                effective_date: eff_date,
                recorded_seq,
                class,
                description,
                migrated_from: None,
                legs,
            });
            continue;
        }

        return Err(FormatError::Parse {
            format: FMT,
            detail: format!("unrecognized hledger line {trimmed:?}"),
        });
    }

    let mut journal = FormatJournal::new(
        &book_name,
        &base_unit_code,
        base_unit_scale,
        effective_through,
        known_at_seq,
        accounts,
        entries,
        Vec::new(),
    )?;
    if let Some(code) = account_scope {
        journal.apply_account_scope(FMT, code)?;
    }
    Ok(journal)
}

/// Compare FrankenAccounting balances against an external oracle's `(account_code, unit_code) -> signed_mantissa`
/// map cell-by-cell. Any single-minor-unit difference returns `Err(FormatError::DifferentialMismatch)`
/// naming the exact account and unit.
pub fn compare_balances_exact(
    fixture: &str,
    expected: &BTreeMap<(String, String), i128>,
    observed: &BTreeMap<(String, String), i128>,
) -> Result<(), FormatError> {
    let mut all_keys: std::collections::BTreeSet<(String, String)> =
        expected.keys().cloned().collect();
    all_keys.extend(observed.keys().cloned());

    for (acct, unit) in all_keys {
        let exp = expected
            .get(&(acct.clone(), unit.clone()))
            .copied()
            .unwrap_or(0);
        let obs = observed
            .get(&(acct.clone(), unit.clone()))
            .copied()
            .unwrap_or(0);
        if exp != obs {
            return Err(FormatError::DifferentialMismatch {
                fixture: fixture.to_owned(),
                account_code: acct,
                unit_code: unit,
                expected: exp,
                observed: obs,
            });
        }
    }
    Ok(())
}

/// Whether an external plain-text accounting binary (`bean-check` or `hledger`)
/// is available. This is a presence probe only: no status here means a journal
/// was evaluated or a balance compared (that differential is fa-sa4w).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubprocessOracleStatus {
    /// `<binary> --version` succeeded. Nothing was evaluated.
    Present { binary: String, version: String },
    /// Binary is not installed in `PATH`, or `--version` failed.
    Unrun { binary: String, reason: String },
}

/// Probe whether an external plain-text accounting binary is installed.
/// A `Present` result is not a verification of anything.
pub fn probe_external_oracle_binary(binary: &str) -> SubprocessOracleStatus {
    // ubs:ignore — a presence probe of a caller-named oracle binary; argv only, no shell.
    match Command::new(binary).arg("--version").output() {
        Ok(out) if out.status.success() => {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            SubprocessOracleStatus::Present {
                binary: binary.to_owned(),
                version: ver,
            }
        }
        Ok(out) => SubprocessOracleStatus::Unrun {
            binary: binary.to_owned(),
            reason: format!("--version exited with status {}", out.status),
        },
        Err(e) => SubprocessOracleStatus::Unrun {
            binary: binary.to_owned(),
            reason: format!("binary not found or not executable: {e}"),
        },
    }
}

fn infer_account_type_from_beancount(bc_acct: &str) -> Result<AccountType, FormatError> {
    let root = bc_acct.split(':').next().unwrap_or("");
    match root {
        "Assets" => Ok(AccountType::ASSET),
        "Liabilities" => Ok(AccountType::LIABILITY),
        "Equity" => Ok(AccountType::EQUITY),
        "Income" => Ok(AccountType::REVENUE),
        "Expenses" => Ok(AccountType::EXPENSE),
        other => Err(FormatError::Parse {
            format: "beancount_v3",
            detail: format!("unknown Beancount root account category {other:?}"),
        }),
    }
}

fn decode_text_hex(format: &'static str, text: &str) -> Result<String, FormatError> {
    text::decode_text_hex(text).map_err(|detail| FormatError::Parse { format, detail })
}

fn unquote(format: &'static str, text: &str) -> Result<String, FormatError> {
    text::unquote(text).map_err(|detail| FormatError::Parse { format, detail })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beancount_and_hledger_readers_refuse_i128_min_posting_without_panicking() {
        let units = UnitCatalog::embedded().unwrap();
        // i128::MIN at scale 2 is -1701411834604692317316873037158841057.28.
        let bc = "\
; fa_book_name: edge
; fa_base_unit: USD@2
; fa_effective_through: 2026-01-31
; fa_known_at_seq: 1
; fa_content_digest: 0000000000000000000000000000000000000000000000000000000000000000
; fa_certificate_digest: 0000000000000000000000000000000000000000000000000000000000000000
2026-01-01 open Assets:A1000
  fa_code: \"1000\"
  fa_name: \"Cash\"
  fa_type: \"Asset\"
2026-01-10 * \"overflow\"
  Assets:A1000  -1701411834604692317316873037158841057.28 USD
";
        assert!(matches!(
            read_beancount(bc, &units),
            Err(FormatError::ExactDecimal {
                format: "beancount_v3",
                ..
            } | FormatError::Overflow {
                format: "beancount_v3",
                ..
            })
        ));

        let hl = "\
account Assets:A1000  ; fa_code:1000 fa_type:Asset fa_name:Cash
2026-01-10 * overflow
    Assets:A1000    -1701411834604692317316873037158841057.28 USD
";
        assert!(matches!(
            read_hledger(hl, &units),
            Err(FormatError::ExactDecimal {
                format: "hledger_journal",
                ..
            } | FormatError::Overflow {
                format: "hledger_journal",
                ..
            })
        ));
    }

    #[test]
    fn beancount_and_hledger_writers_refuse_malformed_account_roles() {
        let base_journal = |role: &str| {
            let mut j = FormatJournal::new(
                "roles-test",
                "USD",
                2,
                DateDay::from_ymd(2026, 1, 31).unwrap(),
                1,
                vec![FormatAccount {
                    code: "3100".into(),
                    name: "NCI".into(),
                    account_type: AccountType::EQUITY,
                    normal_side: Side::Credit,
                    roles: Vec::new(),
                }],
                Vec::new(),
                Vec::new(),
            )
            .unwrap();
            j.accounts[0].roles.push(role.to_owned());
            j
        };
        for bad in ["", "a,b", "a\nb"] {
            let j = base_journal(bad);
            assert!(write_beancount(&j).is_err(), "beancount admitted {bad:?}");
            assert!(write_hledger(&j).is_err(), "hledger admitted {bad:?}");
        }
        for bad_hl in ["a b", "a;b"] {
            let j = base_journal(bad_hl);
            assert!(write_hledger(&j).is_err(), "hledger admitted {bad_hl:?}");
        }
    }

    #[test]
    fn beancount_and_hledger_round_trip_scoped_journals_and_reject_tampering() {
        let units = UnitCatalog::embedded().unwrap();
        let (usd, scale) = units.lookup_code("USD").unwrap();
        let day = DateDay::from_ymd(2026, 3, 15).unwrap();
        let whole = FormatJournal::new(
            "ScopePlain",
            "USD",
            scale,
            DateDay::from_ymd(2026, 3, 31).unwrap(),
            2,
            vec![
                FormatAccount {
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: AccountType::ASSET,
                    normal_side: Side::Debit,
                    roles: Vec::new(),
                },
                FormatAccount {
                    code: "4000".into(),
                    name: "Revenue".into(),
                    account_type: AccountType::REVENUE,
                    normal_side: Side::Credit,
                    roles: Vec::new(),
                },
                FormatAccount {
                    code: "5000".into(),
                    name: "Expense".into(),
                    account_type: AccountType::EXPENSE,
                    normal_side: Side::Debit,
                    roles: Vec::new(),
                },
            ],
            vec![
                FormatEntry {
                    entry_id: "E-1".into(),
                    effective_date: day,
                    recorded_seq: 1,
                    class: EntryClass::ORIGINAL,
                    description: "Sale".into(),
                    migrated_from: None,
                    legs: vec![
                        FormatLeg {
                            account_code: "1000".into(),
                            side: Side::Debit,
                            amount: Amount::new(usd, 10_000),
                            unit_code: "USD".into(),
                            unit_scale: scale,
                            memo: None,
                            dimensions: Vec::new(),
                        },
                        FormatLeg {
                            account_code: "4000".into(),
                            side: Side::Credit,
                            amount: Amount::new(usd, 10_000),
                            unit_code: "USD".into(),
                            unit_scale: scale,
                            memo: None,
                            dimensions: Vec::new(),
                        },
                    ],
                },
                FormatEntry {
                    entry_id: "E-2".into(),
                    effective_date: day,
                    recorded_seq: 2,
                    class: EntryClass::ORIGINAL,
                    description: "Other".into(),
                    migrated_from: None,
                    legs: vec![
                        FormatLeg {
                            account_code: "5000".into(),
                            side: Side::Debit,
                            amount: Amount::new(usd, 5_000),
                            unit_code: "USD".into(),
                            unit_scale: scale,
                            memo: None,
                            dimensions: Vec::new(),
                        },
                        FormatLeg {
                            account_code: "4000".into(),
                            side: Side::Credit,
                            amount: Amount::new(usd, 5_000),
                            unit_code: "USD".into(),
                            unit_scale: scale,
                            memo: None,
                            dimensions: Vec::new(),
                        },
                    ],
                },
            ],
            Vec::new(),
        )
        .unwrap();
        assert!(
            !write_beancount(&whole)
                .unwrap()
                .contains("fa_account_scope")
        );
        assert!(!write_hledger(&whole).unwrap().contains("fa_account_scope"));

        let scoped = whole.scoped_to_account("1000").unwrap();
        let bc = write_beancount(&scoped).unwrap();
        assert!(bc.contains("; fa_account_scope: 1000\n"));
        assert_eq!(read_beancount(&bc, &units).unwrap(), scoped);

        let hl = write_hledger(&scoped).unwrap();
        assert!(hl.contains("; fa_account_scope: 1000\n"));
        assert_eq!(read_hledger(&hl, &units).unwrap(), scoped);

        // Stripping scope from Beancount fails certificate verification.
        let stripped = bc.replace("; fa_account_scope: 1000\n", "");
        assert!(matches!(
            read_beancount(&stripped, &units),
            Err(FormatError::CertificateMismatch { .. })
        ));

        // Duplicate scope declaration is refused in both formats.
        let dup_bc = bc.replace(
            "; fa_account_scope: 1000\n",
            "; fa_account_scope: 1000\n; fa_account_scope: 1000\n",
        );
        assert!(read_beancount(&dup_bc, &units).is_err());
        let dup_hl = hl.replace(
            "; fa_account_scope: 1000\n",
            "; fa_account_scope: 1000\n; fa_account_scope: 1000\n",
        );
        assert!(read_hledger(&dup_hl, &units).is_err());
    }
}
