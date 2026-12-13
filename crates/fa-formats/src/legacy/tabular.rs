//! Generic tabular CSV legacy GL reader using a declared LegacyColumnMap.

use super::*;

// ---------------------------------------------------------------------------
// 5. Generic GL CSV with declared `LegacyColumnMap` (`csv_gl_v1`)
// ---------------------------------------------------------------------------

/// Parse a generic GL CSV export using a declared `LegacyColumnMap` into a `LegacyImportBatch`.
pub fn parse_generic_csv(
    src: &str,
    column_map: &LegacyColumnMap,
    units: &UnitCatalog,
    account_map: &AccountMap,
) -> Result<LegacyImportBatch, FormatError> {
    let merged_map = column_map.apply_to_account_map(account_map.clone());
    parse_tabular_csv_with_format(
        LegacyFormat::GenericCsv,
        src,
        column_map,
        units,
        &merged_map,
        LegacyTimestampProfile::ExactNanoseconds,
    )
}

pub(super) fn parse_tabular_csv_with_format(
    format: LegacyFormat,
    src: &str,
    column_map: &LegacyColumnMap,
    units: &UnitCatalog,
    account_map: &AccountMap,
    timestamps: LegacyTimestampProfile,
) -> Result<LegacyImportBatch, FormatError> {
    let fmt_name = format.registry_name();
    let header_description = format == LegacyFormat::GenericCsv
        && column_map.description_column != column_map.memo_column;
    for (kind, column) in &column_map.dimension_columns {
        if import_dimension_id(kind).is_none()
            || column.trim().is_empty()
            || column.trim() != column
        {
            return Err(FormatError::Parse {
                format: fmt_name,
                detail: format!(
                    "dimension mapping {kind:?} must name a registered dimension kind, party or legal_entity and an exact nonblank source column"
                ),
            });
        }
    }
    let mut header_idx: Option<BTreeMap<String, usize>> = None;
    let mut entry_order: Vec<String> = Vec::new();
    let mut entries_by_id: BTreeMap<String, LegacyChunkEntry> = BTreeMap::new();
    let mut row_count = 0usize;

    for record in CsvRecords::legacy(src, fmt_name) {
        let CsvRecord::Row { line, fields } = record? else {
            continue;
        };
        let line_idx = line - 1;
        if header_idx.is_none() {
            let mut map = BTreeMap::new();
            for (i, h) in fields.iter().enumerate() {
                let name = h.trim();
                if name.is_empty() {
                    return Err(FormatError::Parse {
                        format: fmt_name,
                        detail: format!("line {line}: empty CSV header column {}", i + 1),
                    });
                }
                if map.insert(name.to_owned(), i).is_some() {
                    return Err(FormatError::Parse {
                        format: fmt_name,
                        detail: format!("line {line}: duplicate CSV header column {name:?}"),
                    });
                }
            }
            let sage_hint = match format {
                LegacyFormat::SageIntacctCsv | LegacyFormat::Sage50Csv => {
                    format!("; fix: {SAGE_UNKNOWN_LAYOUT_FIX_HINT}")
                }
                _ => String::new(),
            };
            for req in [
                &column_map.entry_id_column,
                &column_map.effective_date_column,
                &column_map.account_column,
            ] {
                if !map.contains_key(req.as_str()) {
                    return Err(FormatError::Parse {
                        format: fmt_name,
                        detail: format!(
                            "missing required CSV header column {req:?} (found {:?}){sage_hint}",
                            map.keys().collect::<Vec<_>>()
                        ),
                    });
                }
            }
            // An explicit generic mapping promises these source columns;
            // misspellings must not silently discard provenance. Built-in
            // vendor profiles retain their historical optional-column support.
            if format == LegacyFormat::GenericCsv {
                for column in [
                    &column_map.recorded_at_column,
                    &column_map.debit_column,
                    &column_map.credit_column,
                    &column_map.signed_amount_column,
                    &column_map.side_column,
                    &column_map.amount_column,
                    &column_map.unit_column,
                    &column_map.description_column,
                    &column_map.memo_column,
                    &column_map.entered_by_column,
                    &column_map.approved_by_column,
                ]
                .into_iter()
                .flatten()
                {
                    if !map.contains_key(column) {
                        return Err(FormatError::Parse {
                            format: fmt_name,
                            detail: format!(
                                "line {line}: missing declared CSV header column {column:?}"
                            ),
                        });
                    }
                }
            }
            for column in column_map.dimension_columns.values() {
                if !map.contains_key(column) {
                    return Err(FormatError::Parse {
                        format: fmt_name,
                        detail: format!(
                            "line {line}: missing declared dimension CSV header column {column:?}"
                        ),
                    });
                }
            }
            let has = |column: &Option<String>| {
                column.as_ref().is_some_and(|name| map.contains_key(name))
            };
            if has(&column_map.debit_column) != has(&column_map.credit_column)
                || has(&column_map.side_column) != has(&column_map.amount_column)
            {
                return Err(FormatError::Parse {
                    format: fmt_name,
                    detail: format!(
                        "line {line}: CSV amount column pairs must both be present{sage_hint}"
                    ),
                });
            }
            if !has(&column_map.debit_column)
                && !has(&column_map.signed_amount_column)
                && !has(&column_map.side_column)
            {
                return Err(FormatError::Parse {
                    format: fmt_name,
                    detail: format!(
                        "line {line}: CSV header has no declared amount representation{sage_hint}"
                    ),
                });
            }
            header_idx = Some(map);
            continue;
        }

        let headers = header_idx.as_ref().unwrap();
        if fields.len() != headers.len() {
            return Err(FormatError::Parse {
                format: fmt_name,
                detail: format!(
                    "line {line}: CSV record has {} columns; header declares {}",
                    fields.len(),
                    headers.len()
                ),
            });
        }
        let get_raw = |col: &str| -> &str {
            headers
                .get(col)
                .and_then(|&i| fields.get(i))
                .map(String::as_str)
                .unwrap_or("")
        };
        let get = |col: &str| -> &str { get_raw(col).trim() };
        let get_opt = |col: &Option<String>| -> &str { col.as_deref().map(get).unwrap_or("") };
        let get_text = |col: &Option<String>| -> &str { col.as_deref().map(get_raw).unwrap_or("") };

        row_count += 1;
        let entry_id = get_raw(&column_map.entry_id_column);
        if entry_id.trim().is_empty() {
            return Err(FormatError::Parse {
                format: fmt_name,
                detail: format!("line {}: empty entry_id", line_idx + 1),
            });
        }
        let effective_date = get(&column_map.effective_date_column);
        let eff_date = match column_map.date_order {
            Some(order) => order.parse_date(fmt_name, effective_date)?,
            None if matches!(
                format,
                LegacyFormat::SageIntacctCsv | LegacyFormat::Sage50Csv
            ) =>
            {
                parse_date_four_digit_year(fmt_name, effective_date)?
            }
            None => parse_date_flexible(fmt_name, effective_date)?,
        };
        let raw_account = get(&column_map.account_column);
        let account_code = account_map.resolve(fmt_name, raw_account)?;

        let unit_raw = get_opt(&column_map.unit_column);
        let unit_code = if unit_raw.is_empty() {
            column_map.default_unit.as_str()
        } else {
            unit_raw
        };
        let (uid, scale) =
            units
                .lookup_code(unit_code)
                .ok_or_else(|| FormatError::UnknownUnit {
                    format: fmt_name,
                    unit: unit_code.to_owned(),
                })?;

        let dr_str = get_opt(&column_map.debit_column);
        let cr_str = get_opt(&column_map.credit_column);
        let signed_str = get_opt(&column_map.signed_amount_column);
        let side_str = get_opt(&column_map.side_column);
        let amount_str = get_opt(&column_map.amount_column);

        let (side, mantissa) = if !dr_str.is_empty() || !cr_str.is_empty() {
            let dr = if dr_str.is_empty() {
                0
            } else {
                parse_exact_decimal(fmt_name, dr_str, scale)?
            };
            let cr = if cr_str.is_empty() {
                0
            } else {
                parse_exact_decimal(fmt_name, cr_str, scale)?
            };
            if (dr > 0 && cr > 0) || (dr == 0 && cr == 0) || dr < 0 || cr < 0 {
                return Err(FormatError::Parse {
                    format: fmt_name,
                    detail: format!(
                        "line {}: row must have exactly one positive debit or credit (dr={dr}, cr={cr})",
                        line_idx + 1
                    ),
                });
            }
            if dr > 0 {
                (Side::Debit, dr)
            } else {
                (Side::Credit, cr)
            }
        } else if !signed_str.is_empty() {
            let signed = parse_exact_decimal(fmt_name, signed_str, scale)?;
            if signed == 0 {
                return Err(FormatError::Parse {
                    format: fmt_name,
                    detail: format!("line {}: signed amount cannot be zero", line_idx + 1),
                });
            }
            if signed > 0 {
                (Side::Debit, signed)
            } else {
                (
                    Side::Credit,
                    signed.checked_neg().ok_or_else(|| FormatError::Overflow {
                        format: fmt_name,
                        detail: format!("line {line}: signed CSV amount magnitude overflows i128"),
                    })?,
                )
            }
        } else if !side_str.is_empty() || !amount_str.is_empty() {
            let side = if side_str.eq_ignore_ascii_case(&column_map.debit_marker) {
                Side::Debit
            } else if side_str.eq_ignore_ascii_case(&column_map.credit_marker) {
                Side::Credit
            } else {
                return Err(FormatError::Parse {
                    format: fmt_name,
                    detail: format!(
                        "line {}: side `{side_str}` is neither the debit marker `{}` nor the credit marker `{}`",
                        line_idx + 1,
                        column_map.debit_marker,
                        column_map.credit_marker
                    ),
                });
            };
            let amount = parse_exact_decimal(fmt_name, amount_str, scale)?;
            if amount <= 0 {
                return Err(FormatError::Parse {
                    format: fmt_name,
                    detail: format!(
                        "line {}: a side-indicated amount is positive (got `{amount_str}`); its side says which way it moves",
                        line_idx + 1
                    ),
                });
            }
            (side, amount)
        } else {
            return Err(FormatError::Parse {
                format: fmt_name,
                detail: format!(
                    "line {}: missing debit/credit, signed amount, or side and amount",
                    line_idx + 1
                ),
            });
        };

        // Every supplied amount representation is evidence. A priority rule
        // must not hide contradictory gross, signed, or side/amount columns.
        if !signed_str.is_empty() {
            let expected = if side == Side::Debit {
                mantissa
            } else {
                -mantissa
            };
            if parse_exact_decimal(fmt_name, signed_str, scale)? != expected {
                return Err(FormatError::Parse {
                    format: fmt_name,
                    detail: format!("line {line}: conflicting CSV amount representations"),
                });
            }
        }
        if !side_str.is_empty() || !amount_str.is_empty() {
            let marker = if side == Side::Debit {
                &column_map.debit_marker
            } else {
                &column_map.credit_marker
            };
            if !side_str.eq_ignore_ascii_case(marker)
                || parse_exact_decimal(fmt_name, amount_str, scale)? != mantissa
            {
                return Err(FormatError::Parse {
                    format: fmt_name,
                    detail: format!("line {line}: conflicting CSV amount representations"),
                });
            }
        }

        let desc = get_text(&column_map.description_column);
        let memo = get_text(&column_map.memo_column);
        let recorded_raw = get_opt(&column_map.recorded_at_column);
        if matches!(
            format,
            LegacyFormat::SageIntacctCsv | LegacyFormat::Sage50Csv
        ) {
            let trimmed_ts = recorded_raw.trim();
            if !trimmed_ts.is_empty() && !trimmed_ts.chars().all(|c| c.is_ascii_digit()) {
                let cleaned = trimmed_ts.strip_suffix('Z').unwrap_or(trimmed_ts);
                let (date_part, _) = cleaned
                    .split_once('T')
                    .or_else(|| cleaned.split_once(' '))
                    .unwrap_or((cleaned, "00:00:00"));
                parse_date_four_digit_year(fmt_name, date_part)?;
            }
        }
        let ts_ns = timestamps.parse(fmt_name, recorded_raw)?;
        let entered_by = {
            let v = get_text(&column_map.entered_by_column);
            (!v.is_empty()).then(|| v.to_owned())
        };
        let approved_by = {
            let v = get_text(&column_map.approved_by_column);
            (!v.is_empty()).then(|| v.to_owned())
        };
        let mut dimensions = BTreeMap::new();
        for (kind, column) in &column_map.dimension_columns {
            let code = get_raw(column);
            if code.trim().is_empty() {
                continue;
            }
            if let Some(problem) = dimension_value_problem(kind, code) {
                return Err(FormatError::Parse {
                    format: fmt_name,
                    detail: format!(
                        "line {line}: dimension {kind:?}: {problem}; nonblank identifiers are never trimmed"
                    ),
                });
            }
            dimensions.insert(kind.clone(), code.to_owned());
        }

        if !entries_by_id.contains_key(entry_id) {
            entry_order.push(entry_id.to_owned());
            entries_by_id.insert(
                entry_id.to_owned(),
                LegacyChunkEntry {
                    provenance: MigratedProvenance {
                        source_system: column_map.source_system.clone(),
                        source_id: entry_id.to_owned(),
                        source_recorded_at_ns: None,
                        source_entered_by: None,
                        source_approved_by: None,
                    },
                    effective_date: eff_date,
                    // Keep absence distinct from a supplied description equal
                    // to the entry ID. Apply the ID fallback after all rows.
                    description: String::new(),
                    legs: Vec::new(),
                    leg_dimensions: BTreeMap::new(),
                },
            );
        }
        let chunk = entries_by_id.get_mut(entry_id).unwrap();
        if chunk.effective_date != eff_date {
            return Err(FormatError::Parse {
                format: fmt_name,
                detail: format!(
                    "line {}: conflicting effective date within one legacy entry",
                    line_idx + 1
                ),
            });
        }
        if !desc.trim().is_empty() {
            if chunk.description.is_empty() {
                chunk.description = desc.to_owned();
            } else if header_description && chunk.description != desc {
                return Err(FormatError::Parse {
                    format: fmt_name,
                    detail: format!(
                        "line {line}: conflicting header description for legacy entry {entry_id:?}; map per-line descriptions with memo_column"
                    ),
                });
            }
        }
        merge_provenance_field(
            &mut chunk.provenance.source_recorded_at_ns,
            ts_ns,
            fmt_name,
            line_idx + 1,
            "recorded timestamp",
        )?;
        merge_provenance_field(
            &mut chunk.provenance.source_entered_by,
            entered_by,
            fmt_name,
            line_idx + 1,
            "entered-by identity",
        )?;
        merge_provenance_field(
            &mut chunk.provenance.source_approved_by,
            approved_by,
            fmt_name,
            line_idx + 1,
            "approved-by identity",
        )?;
        if !dimensions.is_empty() {
            chunk.leg_dimensions.insert(chunk.legs.len(), dimensions);
        }
        chunk.legs.push(FormatLeg {
            dimensions: Vec::new(),
            account_code,
            side,
            amount: Amount::new(uid, mantissa),
            unit_code: unit_code.to_owned(),
            unit_scale: scale,
            memo: (!memo.is_empty()).then(|| memo.to_owned()),
        });
    }

    let chunks: Vec<LegacyChunkEntry> = entry_order
        .into_iter()
        .filter_map(|id| {
            let mut chunk = entries_by_id.remove(&id)?;
            if chunk.description.is_empty() {
                chunk.description = id;
            }
            Some(chunk)
        })
        .collect();

    finalize_legacy_batch(
        format,
        column_map.source_system.clone(),
        src,
        row_count,
        chunks,
    )
}
