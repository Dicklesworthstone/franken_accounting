//! Sage Intacct and Sage 50 US legacy GL and trial-balance CSV readers.

use super::*;

// ---------------------------------------------------------------------------
// 4b. Sage General Ledger & Trial Balance CSV (`sage_intacct_csv_v1`,
//     `sage_50_csv_v1`; bead `fa-txgy.2`)
// ---------------------------------------------------------------------------

/// Documented Sage products supported by the named Sage CSV readers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SageEdition {
    /// Sage Intacct General Ledger Detail / Trial Balance CSV exports.
    Intacct,
    /// Sage 50 US (Peachtree) General Journal / Working Trial Balance CSV
    /// exports with column headings enabled and four-digit years.
    Sage50Us,
}

/// Fix hint emitted whenever a Sage CSV does not match a documented layout.
pub const SAGE_UNKNOWN_LAYOUT_FIX_HINT: &str = "supported documented Sage GL CSV layouts are: (1) sage-intacct-csv requiring headers `Journal Entry, Entry Date, Account Number, Debit Amount, Credit Amount` (optional: Posted Date, Currency, Memo, Document ID, Created By, Approved By); (2) sage-50-csv (Sage 50 US with headings and four-digit years) requiring headers `Reference, Date, G/L Account, Amount` (optional: Description, Currency). For Sage 100/200/300/X3, headerless exports, or custom reports, pass format `csv` (`csv_gl_v1`) with an explicit `LegacyColumnMap` (`[columns]` and `[account_map]`).";

/// Fix hint emitted whenever a Sage Trial Balance CSV does not match a documented layout.
pub const SAGE_UNKNOWN_TB_LAYOUT_FIX_HINT: &str = "supported documented Sage Trial Balance CSV layouts are: (1) Sage Intacct Trial Balance (`Account number, Account name, Opening Balance, Debit, Credit, Closing Balance`, optional `Currency`); (2) Sage 50 US Working Trial Balance (`Account ID, Account Description, Debit Amt, Credit Amt`, optional `Currency`). Export one of these documented layouts or declare the trial balance lines explicitly.";

/// Parse a documented Sage Intacct General Ledger Detail CSV export into a `LegacyImportBatch`.
pub fn parse_sage_intacct_csv(
    src: &str,
    units: &UnitCatalog,
    account_map: &AccountMap,
    default_unit_code: &str,
) -> Result<LegacyImportBatch, FormatError> {
    parse_tabular_csv_with_format(
        LegacyFormat::SageIntacctCsv,
        src,
        &sage_intacct_csv_columns(default_unit_code),
        units,
        account_map,
        LegacyTimestampProfile::ExactNanoseconds,
    )
}

pub(super) fn sage_intacct_csv_columns(default_unit_code: &str) -> LegacyColumnMap {
    LegacyColumnMap {
        source_system: LegacyFormat::SageIntacctCsv
            .default_source_system()
            .to_owned(),
        default_unit: default_unit_code.to_owned(),
        entry_id_column: "Journal Entry".to_owned(),
        effective_date_column: "Entry Date".to_owned(),
        date_order: None,
        recorded_at_column: Some("Posted Date".to_owned()),
        account_column: "Account Number".to_owned(),
        debit_column: Some("Debit Amount".to_owned()),
        credit_column: Some("Credit Amount".to_owned()),
        signed_amount_column: None,
        side_column: None,
        amount_column: None,
        debit_marker: "D".to_owned(),
        credit_marker: "C".to_owned(),
        unit_column: Some("Currency".to_owned()),
        description_column: Some("Memo".to_owned()),
        memo_column: Some("Document ID".to_owned()),
        entered_by_column: Some("Created By".to_owned()),
        approved_by_column: Some("Approved By".to_owned()),
        account_mappings: BTreeMap::new(),
        dimension_columns: BTreeMap::new(),
    }
}

/// Parse a documented Sage 50 US (Peachtree) General Journal CSV export (with
/// column headings and four-digit years) into a `LegacyImportBatch`.
pub fn parse_sage_50_csv(
    src: &str,
    units: &UnitCatalog,
    account_map: &AccountMap,
    default_unit_code: &str,
) -> Result<LegacyImportBatch, FormatError> {
    parse_tabular_csv_with_format(
        LegacyFormat::Sage50Csv,
        src,
        &sage_50_csv_columns(default_unit_code),
        units,
        account_map,
        LegacyTimestampProfile::ExactNanoseconds,
    )
}

pub(super) fn sage_50_csv_columns(default_unit_code: &str) -> LegacyColumnMap {
    LegacyColumnMap {
        source_system: LegacyFormat::Sage50Csv.default_source_system().to_owned(),
        default_unit: default_unit_code.to_owned(),
        entry_id_column: "Reference".to_owned(),
        effective_date_column: "Date".to_owned(),
        date_order: None,
        recorded_at_column: None,
        account_column: "G/L Account".to_owned(),
        debit_column: None,
        credit_column: None,
        signed_amount_column: Some("Amount".to_owned()),
        side_column: None,
        amount_column: None,
        debit_marker: "D".to_owned(),
        credit_marker: "C".to_owned(),
        unit_column: Some("Currency".to_owned()),
        description_column: Some("Description".to_owned()),
        memo_column: Some("Description".to_owned()),
        entered_by_column: None,
        approved_by_column: None,
        account_mappings: BTreeMap::new(),
        dimension_columns: BTreeMap::new(),
    }
}

/// Inspect the exact CSV header row and dispatch exclusively to a documented
/// Sage GL CSV layout (`SageIntacctCsv` or `Sage50Csv`). Unknown or custom
/// Sage layouts are never guessed and refuse with [`SAGE_UNKNOWN_LAYOUT_FIX_HINT`].
pub fn parse_sage_csv(
    src: &str,
    units: &UnitCatalog,
    account_map: &AccountMap,
    default_unit_code: &str,
) -> Result<LegacyImportBatch, FormatError> {
    const FMT: &str = "sage_csv";
    let mut header: Option<BTreeSet<String>> = None;
    for record in CsvRecords::legacy(src, FMT) {
        let CsvRecord::Row { fields, .. } = record? else {
            continue;
        };
        header = Some(fields.into_iter().map(|h| h.trim().to_owned()).collect());
        break;
    }
    let Some(cols) = header else {
        return Err(FormatError::Parse {
            format: FMT,
            detail: format!("empty Sage CSV export; fix: {SAGE_UNKNOWN_LAYOUT_FIX_HINT}"),
        });
    };
    let is_intacct = [
        "Journal Entry",
        "Entry Date",
        "Account Number",
        "Debit Amount",
        "Credit Amount",
    ]
    .iter()
    .all(|req| cols.contains(*req));
    let is_sage50 = ["Reference", "Date", "G/L Account", "Amount"]
        .iter()
        .all(|req| cols.contains(*req));
    match (is_intacct, is_sage50) {
        (true, false) => parse_sage_intacct_csv(src, units, account_map, default_unit_code),
        (false, true) => parse_sage_50_csv(src, units, account_map, default_unit_code),
        _ => Err(FormatError::Parse {
            format: FMT,
            detail: format!(
                "unrecognized Sage CSV layout with headers {:?}; fix: {SAGE_UNKNOWN_LAYOUT_FIX_HINT}",
                cols.iter().collect::<Vec<_>>()
            ),
        }),
    }
}

/// Parsed, balanced trial balance from a documented Sage Trial Balance CSV export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SageTrialBalanceBatch {
    pub edition: SageEdition,
    pub row_count: usize,
    pub lines: Vec<TrialBalanceLine>,
}

/// Parse a documented Sage Trial Balance CSV export (Sage Intacct Trial Balance
/// or Sage 50 US Working Trial Balance) into exact, balanced `TrialBalanceLine`s
/// mapped through `account_map`.
///
/// Unknown layouts refuse with [`SAGE_UNKNOWN_TB_LAYOUT_FIX_HINT`] and are
/// never guessed. Floating-point literals, row-level footing mismatches
/// (`Opening + Debit - Credit != Closing`), and unbalanced trial balances are
/// refused.
pub fn parse_sage_trial_balance_csv(
    src: &str,
    units: &UnitCatalog,
    account_map: &AccountMap,
    default_unit_code: &str,
) -> Result<SageTrialBalanceBatch, FormatError> {
    const FMT: &str = "sage_trial_balance_csv";
    let mut header_idx: Option<(SageEdition, BTreeMap<String, usize>)> = None;
    let mut by_account: BTreeMap<(String, UnitId), i128> = BTreeMap::new();
    let mut by_unit_totals: BTreeMap<String, (i128, i128)> = BTreeMap::new();
    let mut row_count = 0usize;

    for record in CsvRecords::legacy(src, FMT) {
        let CsvRecord::Row { line, fields } = record? else {
            continue;
        };
        if header_idx.is_none() {
            let mut map = BTreeMap::new();
            for (i, h) in fields.iter().enumerate() {
                let name = h.trim();
                if name.is_empty() {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!(
                            "line {line}: empty Trial Balance CSV header column {}; fix: {SAGE_UNKNOWN_TB_LAYOUT_FIX_HINT}",
                            i + 1
                        ),
                    });
                }
                if map.insert(name.to_owned(), i).is_some() {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!("line {line}: duplicate CSV header column {name:?}"),
                    });
                }
            }
            let is_intacct = [
                "Account number",
                "Opening Balance",
                "Debit",
                "Credit",
                "Closing Balance",
            ]
            .iter()
            .all(|req| map.contains_key(*req));
            let is_sage50 = ["Account ID", "Debit Amt", "Credit Amt"]
                .iter()
                .all(|req| map.contains_key(*req));
            let edition = match (is_intacct, is_sage50) {
                (true, false) => SageEdition::Intacct,
                (false, true) => SageEdition::Sage50Us,
                _ => {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!(
                            "line {line}: unrecognized Sage Trial Balance CSV layout {:?}; fix: {SAGE_UNKNOWN_TB_LAYOUT_FIX_HINT}",
                            map.keys().collect::<Vec<_>>()
                        ),
                    });
                }
            };
            header_idx = Some((edition, map));
            continue;
        }

        let Some((edition, headers)) = header_idx.as_ref() else {
            return Err(FormatError::Parse {
                format: FMT,
                detail: format!(
                    "line {line}: missing Sage Trial Balance CSV header; fix: {SAGE_UNKNOWN_TB_LAYOUT_FIX_HINT}"
                ),
            });
        };
        if fields.len() != headers.len() {
            return Err(FormatError::Parse {
                format: FMT,
                detail: format!(
                    "line {line}: CSV record has {} columns; header declares {}",
                    fields.len(),
                    headers.len()
                ),
            });
        }
        let get = |col: &str| -> &str {
            headers
                .get(col)
                .and_then(|&i| fields.get(i))
                .map(|s| s.trim())
                .unwrap_or("")
        };
        let unit_raw = get("Currency");
        let unit_code = if unit_raw.is_empty() {
            default_unit_code
        } else {
            unit_raw
        };
        let (uid, scale) =
            units
                .lookup_code(unit_code)
                .ok_or_else(|| FormatError::UnknownUnit {
                    format: FMT,
                    unit: unit_code.to_owned(),
                })?;

        let (raw_account, closing) = match edition {
            SageEdition::Intacct => {
                let acct = get("Account number");
                let parse_opt = |col: &str| -> Result<i128, FormatError> {
                    let v = get(col);
                    if v.is_empty() {
                        Ok(0)
                    } else {
                        parse_exact_decimal(FMT, v, scale)
                    }
                };
                let opening = parse_opt("Opening Balance")?;
                let debit = parse_opt("Debit")?;
                let credit = parse_opt("Credit")?;
                let closing = parse_opt("Closing Balance")?;
                if debit < 0 || credit < 0 {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!(
                            "line {line}: Sage Intacct Trial Balance Debit/Credit columns must be non-negative"
                        ),
                    });
                }
                let computed = opening
                    .checked_add(debit)
                    .and_then(|v| v.checked_sub(credit))
                    .ok_or_else(|| FormatError::Overflow {
                        format: FMT,
                        detail: format!("line {line}: trial balance row arithmetic overflow"),
                    })?;
                if computed != closing {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!(
                            "line {line}: account {acct:?} closing balance {closing} does not equal Opening ({opening}) + Debit ({debit}) - Credit ({credit}) = {computed}"
                        ),
                    });
                }
                (acct, closing)
            }
            SageEdition::Sage50Us => {
                let acct = get("Account ID");
                let dr_str = get("Debit Amt");
                let cr_str = get("Credit Amt");
                let debit = if dr_str.is_empty() {
                    0
                } else {
                    parse_exact_decimal(FMT, dr_str, scale)?
                };
                let credit = if cr_str.is_empty() {
                    0
                } else {
                    parse_exact_decimal(FMT, cr_str, scale)?
                };
                if debit < 0 || credit < 0 {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!(
                            "line {line}: Sage 50 Trial Balance Debit Amt/Credit Amt columns must be non-negative"
                        ),
                    });
                }
                let net = debit
                    .checked_sub(credit)
                    .ok_or_else(|| FormatError::Overflow {
                        format: FMT,
                        detail: format!("line {line}: trial balance net overflow"),
                    })?;
                (acct, net)
            }
        };
        if raw_account.is_empty() {
            return Err(FormatError::Parse {
                format: FMT,
                detail: format!("line {line}: empty account identifier in Sage Trial Balance CSV"),
            });
        }
        let account_code = account_map.resolve(FMT, raw_account)?;
        row_count += 1;

        let cell = by_account.entry((account_code, uid)).or_insert(0);
        *cell = cell
            .checked_add(closing)
            .ok_or_else(|| FormatError::Overflow {
                format: FMT,
                detail: format!("line {line}: account trial balance accumulation overflow"),
            })?;
        let (dr_total, cr_total) = by_unit_totals.entry(unit_code.to_owned()).or_insert((0, 0));
        if closing >= 0 {
            *dr_total = dr_total
                .checked_add(closing)
                .ok_or_else(|| FormatError::Overflow {
                    format: FMT,
                    detail: format!("line {line}: trial balance debit total overflow"),
                })?;
        } else {
            let mag = closing.checked_neg().ok_or_else(|| FormatError::Overflow {
                format: FMT,
                detail: format!("line {line}: trial balance credit magnitude overflow"),
            })?;
            *cr_total = cr_total
                .checked_add(mag)
                .ok_or_else(|| FormatError::Overflow {
                    format: FMT,
                    detail: format!("line {line}: trial balance credit total overflow"),
                })?;
        }
    }

    let Some((edition, _)) = header_idx else {
        return Err(FormatError::Parse {
            format: FMT,
            detail: format!("empty Sage Trial Balance CSV; fix: {SAGE_UNKNOWN_TB_LAYOUT_FIX_HINT}"),
        });
    };
    if row_count == 0 {
        return Err(FormatError::Parse {
            format: FMT,
            detail: "Sage Trial Balance CSV contains zero account rows".into(),
        });
    }
    for (unit_code, (debits, credits)) in by_unit_totals {
        if debits != credits {
            return Err(FormatError::UnbalancedEntry {
                format: FMT,
                entry_id: "trial-balance".into(),
                unit_code,
                debits,
                credits,
            });
        }
    }
    let lines = by_account
        .into_iter()
        .filter_map(|((account_code, unit), mantissa)| {
            (mantissa != 0).then_some(TrialBalanceLine {
                account_code,
                unit,
                mantissa,
            })
        })
        .collect();
    Ok(SageTrialBalanceBatch {
        edition,
        row_count,
        lines,
    })
}
