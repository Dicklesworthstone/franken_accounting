//! QuickBooks IIF/CSV, Xero CSV, and NetSuite CSV legacy GL readers.

use super::*;

// ---------------------------------------------------------------------------
// 1. QuickBooks Desktop IIF (`quickbooks_iif_v1`)
// ---------------------------------------------------------------------------

/// Parse a QuickBooks Desktop IIF (`!TRNS`/`!SPL`/`!ENDTRNS`) export into a `LegacyImportBatch`.
pub fn parse_quickbooks_iif(
    src: &str,
    units: &UnitCatalog,
    account_map: &AccountMap,
    default_unit_code: &str,
) -> Result<LegacyImportBatch, FormatError> {
    parse_iif_with_timestamps(
        src,
        units,
        account_map,
        default_unit_code,
        LegacyTimestampProfile::ExactNanoseconds,
    )
}

pub(super) fn parse_iif_with_timestamps(
    src: &str,
    units: &UnitCatalog,
    account_map: &AccountMap,
    default_unit_code: &str,
    timestamps: LegacyTimestampProfile,
) -> Result<LegacyImportBatch, FormatError> {
    const FMT: &str = "quickbooks_iif_v1";
    let (uid, scale) =
        units
            .lookup_code(default_unit_code)
            .ok_or_else(|| FormatError::UnknownUnit {
                format: FMT,
                unit: default_unit_code.to_owned(),
            })?;

    let mut trns_cols: BTreeMap<String, usize> = BTreeMap::new();
    let mut spl_cols: BTreeMap<String, usize> = BTreeMap::new();
    let mut row_count = 0usize;
    let mut chunks = Vec::new();
    let mut current: Option<LegacyChunkEntry> = None;

    for (line_idx, raw_line) in src.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with(';') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let tag = fields[0].trim();
        match tag {
            "!TRNS" => {
                trns_cols.clear();
                for (i, h) in fields.iter().enumerate() {
                    trns_cols.insert(h.trim().to_ascii_uppercase(), i);
                }
            }
            "!SPL" => {
                spl_cols.clear();
                for (i, h) in fields.iter().enumerate() {
                    spl_cols.insert(h.trim().to_ascii_uppercase(), i);
                }
            }
            "!ENDTRNS" | "!ACCNT" | "ACCNT" => {}
            "TRNS" => {
                if current.is_some() {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!("line {}: nested TRNS before ENDTRNS", line_idx + 1),
                    });
                }
                row_count += 1;
                let get = |col: &str| -> &str {
                    trns_cols
                        .get(col)
                        .and_then(|&i| fields.get(i))
                        .map(|s| s.trim())
                        .unwrap_or("")
                };
                let trns_id = {
                    let id = get("TRNSID");
                    if !id.is_empty() {
                        id.to_owned()
                    } else {
                        let doc = get("DOCNUM");
                        if !doc.is_empty() {
                            doc.to_owned()
                        } else {
                            format!("TRNS-{}", chunks.len() + 1)
                        }
                    }
                };
                let date = parse_date_flexible(FMT, get("DATE"))?;
                let raw_acct = get("ACCNT");
                let acct = account_map.resolve(FMT, raw_acct)?;
                let signed = parse_exact_decimal(FMT, get("AMOUNT"), scale)?;
                if signed == 0 {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!("line {}: TRNS AMOUNT cannot be zero", line_idx + 1),
                    });
                }
                let (side, mantissa) = if signed > 0 {
                    (Side::Debit, signed)
                } else {
                    (
                        Side::Credit,
                        signed.checked_neg().ok_or_else(|| FormatError::Overflow {
                            format: FMT,
                            detail: format!(
                                "line {}: TRNS AMOUNT magnitude overflows i128",
                                line_idx + 1
                            ),
                        })?,
                    )
                };
                let memo = get("MEMO");
                let ts_ns = timestamps.parse(FMT, get("TIMESTAMP"))?;

                current = Some(LegacyChunkEntry {
                    provenance: MigratedProvenance {
                        source_system: LegacyFormat::QuickBooksIif
                            .default_source_system()
                            .to_owned(),
                        source_id: trns_id,
                        source_recorded_at_ns: ts_ns,
                        source_entered_by: None,
                        source_approved_by: None,
                    },
                    effective_date: date,
                    description: if memo.is_empty() {
                        get("TRNSTYPE").to_owned()
                    } else {
                        memo.to_owned()
                    },
                    legs: vec![FormatLeg {
                        dimensions: Vec::new(),
                        account_code: acct,
                        side,
                        amount: Amount::new(uid, mantissa),
                        unit_code: default_unit_code.to_owned(),
                        unit_scale: scale,
                        memo: (!memo.is_empty()).then(|| memo.to_owned()),
                    }],
                    leg_dimensions: BTreeMap::new(),
                });
            }
            "SPL" => {
                let Some(entry) = current.as_mut() else {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!("line {}: SPL outside TRNS..ENDTRNS block", line_idx + 1),
                    });
                };
                row_count += 1;
                // SPL headers can have a different shape from TRNS. An absent
                // column in a declared SPL header is not permission to
                // reinterpret an unrelated field at the TRNS column's offset.
                let row_cols = if spl_cols.is_empty() {
                    &trns_cols
                } else {
                    &spl_cols
                };
                let get = |col: &str| -> &str {
                    row_cols
                        .get(col)
                        .and_then(|&i| fields.get(i))
                        .map(|s| s.trim())
                        .unwrap_or("")
                };
                let split_date = get("DATE");
                if !split_date.is_empty()
                    && parse_date_flexible(FMT, split_date)? != entry.effective_date
                {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!(
                            "line {}: conflicting effective date within one legacy entry",
                            line_idx + 1
                        ),
                    });
                }
                merge_provenance_field(
                    &mut entry.provenance.source_recorded_at_ns,
                    timestamps.parse(FMT, get("TIMESTAMP"))?,
                    FMT,
                    line_idx + 1,
                    "recorded timestamp",
                )?;
                let raw_acct = get("ACCNT");
                let acct = account_map.resolve(FMT, raw_acct)?;
                let signed = parse_exact_decimal(FMT, get("AMOUNT"), scale)?;
                if signed == 0 {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!("line {}: SPL AMOUNT cannot be zero", line_idx + 1),
                    });
                }
                let (side, mantissa) = if signed > 0 {
                    (Side::Debit, signed)
                } else {
                    (
                        Side::Credit,
                        signed.checked_neg().ok_or_else(|| FormatError::Overflow {
                            format: FMT,
                            detail: format!(
                                "line {}: SPL AMOUNT magnitude overflows i128",
                                line_idx + 1
                            ),
                        })?,
                    )
                };
                let memo = get("MEMO");
                entry.legs.push(FormatLeg {
                    dimensions: Vec::new(),
                    account_code: acct,
                    side,
                    amount: Amount::new(uid, mantissa),
                    unit_code: default_unit_code.to_owned(),
                    unit_scale: scale,
                    memo: (!memo.is_empty()).then(|| memo.to_owned()),
                });
            }
            "ENDTRNS" => {
                let Some(entry) = current.take() else {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!("line {}: ENDTRNS without matching TRNS", line_idx + 1),
                    });
                };
                chunks.push(entry);
            }
            other => {
                return Err(FormatError::Parse {
                    format: FMT,
                    detail: format!(
                        "line {}: unsupported IIF record tag {other:?}",
                        line_idx + 1
                    ),
                });
            }
        }
    }

    if current.is_some() {
        return Err(FormatError::Parse {
            format: FMT,
            detail: "unclosed TRNS block at end of IIF file".to_owned(),
        });
    }

    finalize_legacy_batch(
        LegacyFormat::QuickBooksIif,
        LegacyFormat::QuickBooksIif
            .default_source_system()
            .to_owned(),
        src,
        row_count,
        chunks,
    )
}

// ---------------------------------------------------------------------------
// 2. QuickBooks Journal Report CSV (`quickbooks_csv_v1`)
// ---------------------------------------------------------------------------

/// Parse a QuickBooks Online/Desktop Journal Report CSV export into a `LegacyImportBatch`.
pub fn parse_quickbooks_csv(
    src: &str,
    units: &UnitCatalog,
    account_map: &AccountMap,
    default_unit_code: &str,
) -> Result<LegacyImportBatch, FormatError> {
    parse_tabular_csv_with_format(
        LegacyFormat::QuickBooksCsv,
        src,
        &quickbooks_csv_columns(default_unit_code),
        units,
        account_map,
        LegacyTimestampProfile::ExactNanoseconds,
    )
}

pub(super) fn quickbooks_csv_columns(default_unit_code: &str) -> LegacyColumnMap {
    LegacyColumnMap {
        source_system: LegacyFormat::QuickBooksCsv
            .default_source_system()
            .to_owned(),
        default_unit: default_unit_code.to_owned(),
        entry_id_column: "Transaction ID".to_owned(),
        effective_date_column: "Date".to_owned(),
        date_order: None,
        recorded_at_column: Some("Created At".to_owned()),
        account_column: "Account".to_owned(),
        debit_column: Some("Debit".to_owned()),
        credit_column: Some("Credit".to_owned()),
        signed_amount_column: None,
        side_column: None,
        amount_column: None,
        debit_marker: "D".to_owned(),
        credit_marker: "C".to_owned(),
        unit_column: Some("Currency".to_owned()),
        description_column: Some("Memo/Description".to_owned()),
        memo_column: Some("Memo/Description".to_owned()),
        entered_by_column: Some("Created By".to_owned()),
        approved_by_column: None,
        account_mappings: BTreeMap::new(),
        dimension_columns: BTreeMap::new(),
    }
}

// ---------------------------------------------------------------------------
// 3. Xero Journal / Account Transactions CSV (`xero_csv_v1`)
// ---------------------------------------------------------------------------

/// Parse a Xero Journal CSV export into a `LegacyImportBatch`.
pub fn parse_xero_csv(
    src: &str,
    units: &UnitCatalog,
    account_map: &AccountMap,
    default_unit_code: &str,
) -> Result<LegacyImportBatch, FormatError> {
    parse_tabular_csv_with_format(
        LegacyFormat::XeroCsv,
        src,
        &xero_csv_columns(default_unit_code),
        units,
        account_map,
        LegacyTimestampProfile::ExactNanoseconds,
    )
}

pub(super) fn xero_csv_columns(default_unit_code: &str) -> LegacyColumnMap {
    LegacyColumnMap {
        source_system: LegacyFormat::XeroCsv.default_source_system().to_owned(),
        default_unit: default_unit_code.to_owned(),
        entry_id_column: "JournalNumber".to_owned(),
        effective_date_column: "JournalDate".to_owned(),
        date_order: None,
        recorded_at_column: Some("CreatedDateUTC".to_owned()),
        account_column: "AccountCode".to_owned(),
        debit_column: Some("Debit".to_owned()),
        credit_column: Some("Credit".to_owned()),
        signed_amount_column: Some("Gross".to_owned()),
        side_column: None,
        amount_column: None,
        debit_marker: "D".to_owned(),
        credit_marker: "C".to_owned(),
        unit_column: Some("Currency".to_owned()),
        description_column: Some("Description".to_owned()),
        memo_column: Some("Reference".to_owned()),
        entered_by_column: Some("CreatedBy".to_owned()),
        approved_by_column: None,
        account_mappings: BTreeMap::new(),
        dimension_columns: BTreeMap::new(),
    }
}

// ---------------------------------------------------------------------------
// 4. NetSuite GL Detail CSV (`netsuite_csv_v1`)
// ---------------------------------------------------------------------------

/// Parse a NetSuite General Ledger Detail CSV export into a `LegacyImportBatch`.
pub fn parse_netsuite_csv(
    src: &str,
    units: &UnitCatalog,
    account_map: &AccountMap,
    default_unit_code: &str,
) -> Result<LegacyImportBatch, FormatError> {
    parse_tabular_csv_with_format(
        LegacyFormat::NetSuiteCsv,
        src,
        &netsuite_csv_columns(default_unit_code),
        units,
        account_map,
        LegacyTimestampProfile::ExactNanoseconds,
    )
}

pub(super) fn netsuite_csv_columns(default_unit_code: &str) -> LegacyColumnMap {
    LegacyColumnMap {
        source_system: LegacyFormat::NetSuiteCsv.default_source_system().to_owned(),
        default_unit: default_unit_code.to_owned(),
        entry_id_column: "Internal ID".to_owned(),
        effective_date_column: "Date".to_owned(),
        date_order: None,
        recorded_at_column: Some("System Date".to_owned()),
        account_column: "Account".to_owned(),
        debit_column: Some("Debit".to_owned()),
        credit_column: Some("Credit".to_owned()),
        signed_amount_column: None,
        side_column: None,
        amount_column: None,
        debit_marker: "D".to_owned(),
        credit_marker: "C".to_owned(),
        unit_column: Some("Currency".to_owned()),
        description_column: Some("Memo".to_owned()),
        memo_column: Some("Document Number".to_owned()),
        entered_by_column: Some("Created By".to_owned()),
        approved_by_column: Some("Approved By".to_owned()),
        account_mappings: BTreeMap::new(),
        dimension_columns: BTreeMap::new(),
    }
}
