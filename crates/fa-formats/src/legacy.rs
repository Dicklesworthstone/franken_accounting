//! Legacy-system General Ledger import readers (plan §8.6, bead `fa-qm4t`).
//!
//! Provides deterministic, exact fixed-scale GL readers for:
//! - QuickBooks Desktop IIF (`quickbooks_iif_v1`: `!TRNS`/`!SPL`/`!ENDTRNS` blocks)
//! - QuickBooks Online/Desktop Journal Report CSV (`quickbooks_csv_v1`)
//! - Xero Journal / Account Transactions CSV (`xero_csv_v1`)
//! - NetSuite General Ledger Detail CSV (`netsuite_csv_v1`)
//! - Sage Intacct General Ledger Detail CSV (`sage_intacct_csv_v1`) and
//!   Sage 50 US (Peachtree) General Journal CSV (`sage_50_csv_v1`), plus
//!   documented Sage Trial Balance CSV tie-out readers (`fa-txgy.2`)
//! - Generic GL CSV with a declared column map (`csv_gl_v1` + `LegacyColumnMap`)
//! - Beancount v3 ledgers (`beancount_v3`: single-unit transactions; see
//!   [`parse_beancount_ledger`] for the subset)
//!
//! Every reader maps legacy rows to balanced `LegacyChunkEntry` items carrying
//! `MigratedProvenance { source_system, source_id, source_recorded_at_ns, source_entered_by, source_approved_by }`,
//! refuses unmapped legacy accounts with the exact `[account_map]` fix hint,
//! refuses floating-point/scientific notation (`FA-INV-05`), and computes the
//! opening-balance trial balance (`Vec<TrialBalanceLine>`) and tie-out
//! attestation digest in the same run.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::{BookContext, RunBody, RunMode, TrialBalanceLine};
use fa_model::{
    EntryClass, EntryOrigin, EntryPayload, Erasable, EvidenceRef, Id128, LegPayload, Oid,
    PeriodRef, account_vid, dimension_kind, dimension_value_vid, entity_value_vid, party_value_vid,
};
use fa_money::{Amount, Side, UnitId};
use fa_time::DateDay;
use fgdb_crypto::Hasher;
use fgdb_types::VId;

use crate::csv::{CsvRecord, CsvRecords};
use crate::{FormatError, FormatLeg, UnitCatalog, parse_date_iso, parse_exact_decimal};

mod erp_csv;
mod plaintext;
mod sage;
mod tabular;
#[cfg(test)]
mod tests;

pub use erp_csv::{parse_netsuite_csv, parse_quickbooks_csv, parse_quickbooks_iif, parse_xero_csv};
pub use plaintext::{parse_beancount_ledger, parse_hledger_journal};
pub use sage::{
    SAGE_UNKNOWN_LAYOUT_FIX_HINT, SAGE_UNKNOWN_TB_LAYOUT_FIX_HINT, SageEdition,
    SageTrialBalanceBatch, parse_sage_50_csv, parse_sage_csv, parse_sage_intacct_csv,
    parse_sage_trial_balance_csv,
};
pub use tabular::parse_generic_csv;

use erp_csv::{
    netsuite_csv_columns, parse_iif_with_timestamps, quickbooks_csv_columns, xero_csv_columns,
};
use sage::{sage_50_csv_columns, sage_intacct_csv_columns};
use tabular::parse_tabular_csv_with_format;

/// Domain separator for legacy import opening-balance tie-out attestations.
pub const LEGACY_ATTESTATION_DOMAIN: &[u8] = b"fa:formats:legacy-import-attestation:v1";

/// Supported legacy general ledger export formats (plan §8.6, `registries/formats.toml`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyFormat {
    QuickBooksIif,
    QuickBooksCsv,
    XeroCsv,
    NetSuiteCsv,
    SageIntacctCsv,
    Sage50Csv,
    GenericCsv,
    Beancount,
    Hledger,
}

impl LegacyFormat {
    #[must_use]
    pub const fn registry_name(self) -> &'static str {
        match self {
            Self::QuickBooksIif => "quickbooks_iif_v1",
            Self::QuickBooksCsv => "quickbooks_csv_v1",
            Self::XeroCsv => "xero_csv_v1",
            Self::NetSuiteCsv => "netsuite_csv_v1",
            Self::SageIntacctCsv => "sage_intacct_csv_v1",
            Self::Sage50Csv => "sage_50_csv_v1",
            Self::GenericCsv => "csv_gl_v1",
            Self::Beancount => "beancount_v3",
            Self::Hledger => "hledger_journal",
        }
    }

    #[must_use]
    pub const fn default_source_system(self) -> &'static str {
        match self {
            Self::QuickBooksIif => "quickbooks-iif",
            Self::QuickBooksCsv => "quickbooks-csv",
            Self::XeroCsv => "xero-csv",
            Self::NetSuiteCsv => "netsuite-csv",
            Self::SageIntacctCsv => "sage-intacct-csv",
            Self::Sage50Csv => "sage-50-csv",
            Self::GenericCsv => "legacy-csv",
            Self::Beancount => "beancount",
            Self::Hledger => "hledger",
        }
    }

    /// Parse a complete source with the timestamp interpretation recorded by
    /// its import package. Use `ExactNanoseconds` for newly imported sources.
    pub fn parse_source(
        self,
        source: &str,
        units: &UnitCatalog,
        account_map: &AccountMap,
        default_unit: &str,
        columns: Option<&LegacyColumnMap>,
        timestamps: LegacyTimestampProfile,
    ) -> Result<LegacyImportBatch, FormatError> {
        if timestamps == LegacyTimestampProfile::ExactNanoseconds {
            return match self {
                Self::QuickBooksIif => {
                    parse_quickbooks_iif(source, units, account_map, default_unit)
                }
                Self::QuickBooksCsv => {
                    parse_quickbooks_csv(source, units, account_map, default_unit)
                }
                Self::XeroCsv => parse_xero_csv(source, units, account_map, default_unit),
                Self::NetSuiteCsv => parse_netsuite_csv(source, units, account_map, default_unit),
                Self::SageIntacctCsv => {
                    parse_sage_intacct_csv(source, units, account_map, default_unit)
                }
                Self::Sage50Csv => parse_sage_50_csv(source, units, account_map, default_unit),
                Self::Beancount => parse_beancount_ledger(source, units, account_map),
                Self::Hledger => parse_hledger_journal(source, units, account_map),
                Self::GenericCsv => {
                    let columns = columns.ok_or_else(|| FormatError::Parse {
                        format: self.registry_name(),
                        detail: "generic CSV requires an explicit column map".into(),
                    })?;
                    parse_generic_csv(source, columns, units, account_map)
                }
            };
        }
        let vendor_columns = match self {
            Self::QuickBooksCsv => quickbooks_csv_columns(default_unit),
            Self::XeroCsv => xero_csv_columns(default_unit),
            Self::NetSuiteCsv => netsuite_csv_columns(default_unit),
            Self::SageIntacctCsv => sage_intacct_csv_columns(default_unit),
            Self::Sage50Csv => sage_50_csv_columns(default_unit),
            Self::QuickBooksIif => {
                return parse_iif_with_timestamps(
                    source,
                    units,
                    account_map,
                    default_unit,
                    timestamps,
                );
            }
            Self::Beancount => return parse_beancount_ledger(source, units, account_map),
            Self::Hledger => return parse_hledger_journal(source, units, account_map),
            Self::GenericCsv => {
                let columns = columns.ok_or_else(|| FormatError::Parse {
                    format: self.registry_name(),
                    detail: "generic CSV requires an explicit column map".into(),
                })?;
                let merged_map = columns.apply_to_account_map(account_map.clone());
                return parse_tabular_csv_with_format(
                    self,
                    source,
                    columns,
                    units,
                    &merged_map,
                    timestamps,
                );
            }
        };
        parse_tabular_csv_with_format(
            self,
            source,
            &vendor_columns,
            units,
            account_map,
            timestamps,
        )
    }
}

/// Timestamp semantics of a retained legacy import package.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LegacyTimestampProfile {
    /// Exact signed nanoseconds with complete timestamp syntax.
    ExactNanoseconds,
    /// Original V1 semantics, exclusively for replaying an unmarked package.
    HistoricalV1,
}

impl LegacyTimestampProfile {
    fn parse(self, format: &'static str, raw: &str) -> Result<Option<i64>, FormatError> {
        match self {
            Self::ExactNanoseconds => parse_legacy_timestamp_ns(format, raw),
            Self::HistoricalV1 => parse_historical_v1_timestamp(format, raw),
        }
    }
}

/// Account mapping table from legacy account identifiers/names to FrankenAccounting
/// leaf account codes, validated against the target book's leaf chart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountMap {
    /// Explicit mapping `legacy_account -> fa_leaf_account_code`.
    pub mappings: BTreeMap<String, String>,
    /// Valid leaf account codes in the target FrankenAccounting book.
    pub valid_leaf_accounts: BTreeSet<String>,
    /// If true, allow a legacy account string that already equals a `valid_leaf_accounts`
    /// code even if not explicitly listed in `mappings`.
    pub allow_passthrough_leaf_codes: bool,
}

impl AccountMap {
    /// Construct an `AccountMap` for the given target book leaf account codes.
    #[must_use]
    pub fn new<I, S>(valid_leaf_accounts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            mappings: BTreeMap::new(),
            valid_leaf_accounts: valid_leaf_accounts.into_iter().map(Into::into).collect(),
            allow_passthrough_leaf_codes: true,
        }
    }

    /// Insert a mapping from `legacy_account` to `fa_leaf_code`.
    pub fn insert(&mut self, legacy_account: impl Into<String>, fa_leaf_code: impl Into<String>) {
        self.mappings
            .insert(legacy_account.into(), fa_leaf_code.into());
    }

    /// Resolve a legacy account string to a validated FrankenAccounting leaf account code,
    /// or refuse with `FormatError::UnmappedAccount` naming the exact `[account_map]` fix.
    pub fn resolve(
        &self,
        format: &'static str,
        legacy_account: &str,
    ) -> Result<String, FormatError> {
        let trimmed = legacy_account.trim();
        if let Some(mapped) = self.mappings.get(trimmed) {
            if self.valid_leaf_accounts.contains(mapped) {
                return Ok(mapped.clone());
            }
            let sample_leaf = self
                .valid_leaf_accounts
                .iter()
                .next()
                .map_or("<leaf_account_code>", String::as_str);
            return Err(FormatError::UnmappedAccount {
                format,
                legacy_account: trimmed.to_owned(),
                fix_hint: format!(
                    "mapped target account {mapped:?} is not an active leaf account in the book; update `[account_map]` entry `\"{trimmed}\" = \"{sample_leaf}\"` to name a valid leaf account"
                ),
            });
        }
        if self.allow_passthrough_leaf_codes && self.valid_leaf_accounts.contains(trimmed) {
            return Ok(trimmed.to_owned());
        }
        let sample_leaf = self
            .valid_leaf_accounts
            .iter()
            .next()
            .map_or("1000", String::as_str);
        Err(FormatError::UnmappedAccount {
            format,
            legacy_account: trimmed.to_owned(),
            fix_hint: format!(
                "add `\"{trimmed}\" = \"{sample_leaf}\"` under `[account_map]` in the migration column-map file (or open the target leaf account first)"
            ),
        })
    }
}

/// Declared ordering of a legacy CSV's effective-date components.
///
/// ISO uses `YYYY-MM-DD`. The other orders use `/`, a four-digit year and
/// one- or two-digit month/day components. No declaration guesses another
/// order when a row does not fit; timestamps retain their separate contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyDateOrder {
    Iso,
    Ymd,
    Mdy,
    Dmy,
}

impl LegacyDateOrder {
    fn from_declaration(format: &'static str, value: &str) -> Result<Self, FormatError> {
        match value {
            value if value.eq_ignore_ascii_case("ISO") => Ok(Self::Iso),
            value if value.eq_ignore_ascii_case("YMD") => Ok(Self::Ymd),
            value if value.eq_ignore_ascii_case("MDY") => Ok(Self::Mdy),
            value if value.eq_ignore_ascii_case("DMY") => Ok(Self::Dmy),
            _ => Err(FormatError::Parse {
                format,
                detail: format!(
                    "unsupported date_order {value:?}; declare ISO, YMD, MDY or DMY for effective_date_column"
                ),
            }),
        }
    }

    fn parse_date(self, format: &'static str, raw: &str) -> Result<DateDay, FormatError> {
        let date = raw.trim();
        let (name, separator, year_index, month_index, day_index, pattern) = match self {
            Self::Iso => ("ISO", '-', 0, 1, 2, "YYYY-MM-DD"),
            Self::Ymd => ("YMD", '/', 0, 1, 2, "YYYY/MM/DD"),
            Self::Mdy => ("MDY", '/', 2, 0, 1, "MM/DD/YYYY"),
            Self::Dmy => ("DMY", '/', 2, 1, 0, "DD/MM/YYYY"),
        };
        let invalid = || FormatError::Parse {
            format,
            detail: format!(
                "invalid effective date {date:?} for date_order={name}; expected {pattern} with a four-digit year"
            ),
        };
        let mut parts = date.split(separator);
        let (Some(first), Some(second), Some(third), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid());
        };
        let parts = [first, second, third];
        let (year, month, day) = (parts[year_index], parts[month_index], parts[day_index]);
        if year.len() != 4
            || !(1..=2).contains(&month.len())
            || !(1..=2).contains(&day.len())
            || (self == Self::Iso && (month.len() != 2 || day.len() != 2))
            || parts
                .iter()
                .any(|part| !part.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(invalid());
        }
        let year = year.parse::<i32>().map_err(|_| invalid())?;
        let month = month.parse::<u8>().map_err(|_| invalid())?;
        let day = day.parse::<u8>().map_err(|_| invalid())?;
        DateDay::from_ymd(year, month, day).map_err(|error| FormatError::Parse {
            format,
            detail: format!("invalid civil date {date:?} for date_order={name}: {error}"),
        })
    }
}

/// Declared column-map and account-map specification for generic legacy GL CSV imports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyColumnMap {
    pub source_system: String,
    pub default_unit: String,
    pub entry_id_column: String,
    pub effective_date_column: String,
    /// Explicit effective-date syntax from `[parsing]`. Absence retains the
    /// original ISO or slash-separated YMD/MDY interpretation used by existing
    /// vendor maps; a legacy `[columns]` key named `date_order` remains ignored.
    pub date_order: Option<LegacyDateOrder>,
    pub recorded_at_column: Option<String>,
    pub account_column: String,
    pub debit_column: Option<String>,
    pub credit_column: Option<String>,
    pub signed_amount_column: Option<String>,
    /// A debit/credit indicator column read with `amount_column`, an unsigned
    /// amount: the shape of an export that writes `D`/`C` beside the amount
    /// (FrankenAccounting's own csv-gl among them).
    pub side_column: Option<String>,
    pub amount_column: Option<String>,
    /// The indicator values for a debit and a credit, compared ignoring case
    /// (`D` and `C` unless declared).
    pub debit_marker: String,
    pub credit_marker: String,
    pub unit_column: Option<String>,
    /// Entry-level description in a generic CSV. Nonblank values for one entry
    /// must match exactly; blank rows inherit the first populated value. When
    /// this names the same column as `memo_column`, it instead supplies per-leg
    /// text: every row retains its memo and the first populated memo supplies
    /// the entry summary. An entry with no populated description uses its ID.
    pub description_column: Option<String>,
    /// Per-leg text, which may differ between rows of the same entry.
    pub memo_column: Option<String>,
    pub entered_by_column: Option<String>,
    pub approved_by_column: Option<String>,
    pub account_mappings: BTreeMap<String, String>,
    /// Registered dimension kind, `party`, or `legal_entity` -> source column
    /// containing its existing native value code. Blank cells omit the
    /// dimension; nonblank codes are preserved exactly. This never declares a
    /// party, legal entity or ordinary dimension value in the target book.
    pub dimension_columns: BTreeMap<String, String>,
}

impl LegacyColumnMap {
    /// Parse a declared column map (`[columns]`, `[account_map]` and optional
    /// `[dimension_columns]`, for example `department = "Department"`). A
    /// nonempty `[parsing]` section declaring `date_order` opts into exact date
    /// syntax and strict column keys; previously accepted maps keep their old
    /// date interpretation and ignored keys when replayed from sealed packages.
    pub fn parse_toml(src: &str) -> Result<Self, FormatError> {
        const FMT: &str = "legacy_column_map.toml";
        let mut section = "";
        let mut cols: BTreeMap<String, String> = BTreeMap::new();
        let mut account_mappings: BTreeMap<String, String> = BTreeMap::new();
        let mut dimension_columns: BTreeMap<String, String> = BTreeMap::new();
        let mut date_order = None;
        let mut unknown_columns = Vec::new();

        for (line_idx, raw_line) in src.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = &line[1..line.len() - 1];
                if !matches!(
                    section,
                    "columns" | "account_map" | "dimension_columns" | "parsing"
                ) {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!(
                            "line {}: unknown section [{section}] (expected [columns], [account_map], [dimension_columns] or [parsing])",
                            line_idx + 1
                        ),
                    });
                }
                continue;
            }
            let Some((raw_k, raw_v)) = line.split_once('=') else {
                return Err(FormatError::Parse {
                    format: FMT,
                    detail: format!("line {}: expected `key = \"value\"`", line_idx + 1),
                });
            };
            let k = unquote_toml_str(FMT, line_idx + 1, raw_k.trim())?;
            let v = unquote_toml_str(FMT, line_idx + 1, raw_v.trim())?;
            match section {
                "" | "columns" => {
                    if !matches!(
                        k.as_str(),
                        "source_system"
                            | "default_unit"
                            | "entry_id_column"
                            | "effective_date_column"
                            | "recorded_at_column"
                            | "account_column"
                            | "debit_column"
                            | "credit_column"
                            | "signed_amount_column"
                            | "side_column"
                            | "amount_column"
                            | "debit_marker"
                            | "credit_marker"
                            | "unit_column"
                            | "description_column"
                            | "memo_column"
                            | "entered_by_column"
                            | "approved_by_column"
                    ) {
                        unknown_columns.push((line_idx + 1, k.clone()));
                    }
                    if cols.insert(k.clone(), v).is_some() {
                        return Err(FormatError::Parse {
                            format: FMT,
                            detail: format!("line {}: repeated column-map key {k:?}", line_idx + 1),
                        });
                    }
                }
                "account_map" => {
                    if account_mappings.insert(k.clone(), v).is_some() {
                        return Err(FormatError::Parse {
                            format: FMT,
                            detail: format!(
                                "line {}: repeated legacy account mapping {k:?}",
                                line_idx + 1
                            ),
                        });
                    }
                }
                "dimension_columns" => {
                    if import_dimension_id(&k).is_none() || v.trim().is_empty() || v.trim() != v {
                        return Err(FormatError::Parse {
                            format: FMT,
                            detail: format!(
                                "line {}: dimension mapping {k:?} must name a registered dimension kind, party or legal_entity and an exact nonblank source column",
                                line_idx + 1
                            ),
                        });
                    }
                    if dimension_columns.insert(k.clone(), v).is_some() {
                        return Err(FormatError::Parse {
                            format: FMT,
                            detail: format!(
                                "line {}: repeated dimension column mapping {k:?}",
                                line_idx + 1
                            ),
                        });
                    }
                }
                "parsing" => {
                    if k != "date_order" {
                        return Err(FormatError::Parse {
                            format: FMT,
                            detail: format!(
                                "line {}: unknown [parsing] key {k:?}; declare only date_order",
                                line_idx + 1
                            ),
                        });
                    }
                    if date_order.is_some() {
                        return Err(FormatError::Parse {
                            format: FMT,
                            detail: format!("line {}: repeated [parsing] key {k:?}", line_idx + 1),
                        });
                    }
                    date_order = Some(LegacyDateOrder::from_declaration(FMT, &v)?);
                }
                _ => unreachable!(),
            }
        }

        // Older parsers ignored unknown [columns] keys. Their raw maps are
        // retained in sealed migration packages, so neither those keys nor an
        // old ignored `date_order` may acquire new semantics on replay. The
        // previously rejected nonempty [parsing] section is the explicit opt-in.
        // Defer this check so that section order cannot change the contract.
        if date_order.is_some()
            && let Some((line, key)) = unknown_columns.first()
        {
            return Err(FormatError::Parse {
                format: FMT,
                detail: format!(
                    "line {line}: unknown [columns] key {key:?} with explicit [parsing]; correct the declared mapping before importing"
                ),
            });
        }

        let req = |key: &str| -> Result<String, FormatError> {
            cols.get(key)
                .filter(|v| !v.trim().is_empty())
                .cloned()
                .ok_or_else(|| FormatError::Parse {
                    format: FMT,
                    detail: format!("missing required column mapping `{key}` in [columns]"),
                })
        };
        let opt = |key: &str| -> Option<String> {
            cols.get(key).filter(|v| !v.trim().is_empty()).cloned()
        };

        let debit_column = opt("debit_column");
        let credit_column = opt("credit_column");
        let signed_amount_column = opt("signed_amount_column");
        let side_column = opt("side_column");
        let amount_column = opt("amount_column");
        if side_column.is_some() != amount_column.is_some() {
            return Err(FormatError::Parse {
                format: FMT,
                detail: "`side_column` and `amount_column` are declared together".to_owned(),
            });
        }
        if (debit_column.is_none() || credit_column.is_none())
            && signed_amount_column.is_none()
            && side_column.is_none()
        {
            return Err(FormatError::Parse {
                format: FMT,
                detail: "must declare either (`debit_column` and `credit_column`), `signed_amount_column`, or (`side_column` and `amount_column`) in [columns]".to_owned(),
            });
        }
        let debit_marker = opt("debit_marker").unwrap_or_else(|| "D".to_owned());
        let credit_marker = opt("credit_marker").unwrap_or_else(|| "C".to_owned());
        if debit_marker.eq_ignore_ascii_case(&credit_marker) {
            return Err(FormatError::Parse {
                format: FMT,
                detail: format!("`debit_marker` and `credit_marker` are both `{debit_marker}`"),
            });
        }

        Ok(Self {
            source_system: opt("source_system").unwrap_or_else(|| "legacy-csv".to_owned()),
            default_unit: opt("default_unit").unwrap_or_else(|| "USD".to_owned()),
            entry_id_column: req("entry_id_column")?,
            effective_date_column: req("effective_date_column")?,
            date_order,
            recorded_at_column: opt("recorded_at_column"),
            account_column: req("account_column")?,
            debit_column,
            credit_column,
            signed_amount_column,
            side_column,
            amount_column,
            debit_marker,
            credit_marker,
            unit_column: opt("unit_column"),
            description_column: opt("description_column"),
            memo_column: opt("memo_column"),
            entered_by_column: opt("entered_by_column"),
            approved_by_column: opt("approved_by_column"),
            account_mappings,
            dimension_columns,
        })
    }

    /// Merge this column map's `[account_map]` entries into `base`.
    #[must_use]
    pub fn apply_to_account_map(&self, mut base: AccountMap) -> AccountMap {
        for (legacy, target) in &self.account_mappings {
            base.insert(legacy.clone(), target.clone());
        }
        base
    }
}

fn unquote_toml_str(format: &'static str, line_no: usize, s: &str) -> Result<String, FormatError> {
    let invalid = || FormatError::Parse {
        format,
        detail: format!("line {line_no}: invalid string literal {s:?}"),
    };
    if let Some(rest) = s.strip_prefix('"') {
        let mut out = String::with_capacity(rest.len());
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => return Err(invalid()),
                },
                '"' => {
                    closed = true;
                    break;
                }
                other => out.push(other),
            }
        }
        if !closed || chars.next().is_some() {
            return Err(invalid());
        }
        Ok(out)
    } else if !s.contains(' ') && !s.contains('"') {
        Ok(s.to_owned())
    } else {
        Err(invalid())
    }
}

fn parse_date_flexible(format: &'static str, raw: &str) -> Result<DateDay, FormatError> {
    let trimmed = raw.trim();
    if trimmed.contains('/') {
        let parts: Vec<&str> = trimmed.split('/').collect();
        if parts.len() == 3 {
            // Support MM/DD/YYYY or YYYY/MM/DD
            let (y_s, m_s, d_s) = if parts[0].len() == 4 {
                (parts[0], parts[1], parts[2])
            } else {
                (parts[2], parts[0], parts[1])
            };
            let y: i32 = y_s.parse().map_err(|_| FormatError::Parse {
                format,
                detail: format!("invalid year in date {trimmed:?}"),
            })?;
            let m: u8 = m_s.parse().map_err(|_| FormatError::Parse {
                format,
                detail: format!("invalid month in date {trimmed:?}"),
            })?;
            let d: u8 = d_s.parse().map_err(|_| FormatError::Parse {
                format,
                detail: format!("invalid day in date {trimmed:?}"),
            })?;
            return DateDay::from_ymd(y, m, d).map_err(|e| FormatError::Parse {
                format,
                detail: format!("invalid civil date {trimmed:?}: {e}"),
            });
        }
    }
    parse_date_iso(format, trimmed)
}

/// Strict four-digit-year date parser for Sage exports (`YYYY-MM-DD`,
/// `YYYY/MM/DD`, or `MM/DD/YYYY`). Two-digit years (e.g. `12/20/25`) are
/// refused instead of guessing a century pivot.
fn parse_date_four_digit_year(format: &'static str, raw: &str) -> Result<DateDay, FormatError> {
    let trimmed = raw.trim();
    if trimmed.contains('/') {
        let parts: Vec<&str> = trimmed.split('/').collect();
        if parts.len() == 3 {
            let (y_s, m_s, d_s) = if parts[0].len() == 4 {
                (parts[0], parts[1], parts[2])
            } else if parts[2].len() == 4 {
                (parts[2], parts[0], parts[1])
            } else {
                return Err(FormatError::Parse {
                    format,
                    detail: format!(
                        "invalid date {trimmed:?}: ambiguous or two-digit year; export with four-digit years (YYYY-MM-DD or MM/DD/YYYY)"
                    ),
                });
            };
            if !(1..=2).contains(&m_s.len())
                || !(1..=2).contains(&d_s.len())
                || ![y_s, m_s, d_s]
                    .iter()
                    .all(|p| p.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(FormatError::Parse {
                    format,
                    detail: format!(
                        "invalid date {trimmed:?}; expected YYYY-MM-DD, YYYY/MM/DD, or MM/DD/YYYY with four-digit year"
                    ),
                });
            }
            let y: i32 = y_s.parse().map_err(|_| FormatError::Parse {
                format,
                detail: format!("invalid year in date {trimmed:?}"),
            })?;
            let m: u8 = m_s.parse().map_err(|_| FormatError::Parse {
                format,
                detail: format!("invalid month in date {trimmed:?}"),
            })?;
            let d: u8 = d_s.parse().map_err(|_| FormatError::Parse {
                format,
                detail: format!("invalid day in date {trimmed:?}"),
            })?;
            return DateDay::from_ymd(y, m, d).map_err(|e| FormatError::Parse {
                format,
                detail: format!("invalid civil date {trimmed:?}: {e}"),
            });
        }
    }
    parse_date_iso(format, trimmed)
}

/// Legacy provenance metadata carried on `EntryOrigin::Migration` (plan §8.6, doctrine 6).
///
/// `source_recorded_at_ns` preserves the legacy system's timestamp as provenance and
/// is never interpreted as FrankenAccounting `recorded_at` (`CommitSeq`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigratedProvenance {
    pub source_system: String,
    pub source_id: String,
    pub source_recorded_at_ns: Option<i64>,
    pub source_entered_by: Option<String>,
    pub source_approved_by: Option<String>,
}

/// One balanced legacy journal entry ready to be staged into a `MigrationRun`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyChunkEntry {
    pub provenance: MigratedProvenance,
    pub effective_date: DateDay,
    pub description: String,
    pub legs: Vec<FormatLeg>,
    /// Sparse zero-based leg ordinals -> registered dimension kind/value codes.
    /// This source projection belongs to legacy import, not canonical `FormatLeg`.
    pub leg_dimensions: BTreeMap<usize, BTreeMap<String, String>>,
}

fn import_dimension_id(kind: &str) -> Option<u32> {
    match kind {
        fa_model::LEGAL_ENTITY_DIMENSION_CODE => Some(fa_model::LEGAL_ENTITY_DIMENSION),
        fa_model::PARTY_DIMENSION_CODE => Some(fa_model::PARTY_DIMENSION),
        _ => dimension_kind(kind).map(|kind| kind.id),
    }
}

fn dimension_value_problem(kind: &str, code: &str) -> Option<String> {
    // Reuse the native declaration's identifier contract. This validates a
    // reference only; importing history never creates or renames its value.
    // Party/LegalEntity codes have their own native contracts; they are not
    // ordinary DimensionValueSpec codes and may contain UTF-8 and spaces.
    let reserved_bound = match kind {
        fa_model::PARTY_DIMENSION_CODE => Some(fa_model::rea::MAX_REA_CODE_BYTES),
        // BookSpec and LegalEntityFullSpec both use the Appendix A bound.
        fa_model::LEGAL_ENTITY_DIMENSION_CODE => Some(32),
        _ => None,
    };
    if let Some(bound) = reserved_bound {
        return (code.trim().is_empty() || code.len() > bound).then(|| {
            format!(
                "{kind} code must be a nonblank existing native code of at most {bound} UTF-8 bytes"
            )
        });
    }
    fa_journal::dimension::DimensionValueSpec {
        dimension: kind.to_owned(),
        code: code.to_owned(),
        name: code.to_owned(),
        parent: None,
        valid_from: None,
        valid_to: None,
    }
    .problem()
}

impl LegacyChunkEntry {
    fn validate_dimensions(&self, format: &'static str) -> Result<(), FormatError> {
        if self.legs.iter().any(|leg| !leg.dimensions.is_empty()) {
            return Err(FormatError::Parse {
                format,
                detail: format!(
                    "entry {:?}: legacy migration requires explicit named dimension code mappings; native dimension value IDs belong to their source book and must not be silently copied or discarded",
                    self.provenance.source_id
                ),
            });
        }
        for (ordinal, values) in &self.leg_dimensions {
            if *ordinal >= self.legs.len() || values.is_empty() {
                return Err(FormatError::Parse {
                    format,
                    detail: format!(
                        "entry {:?}: dimension projection must name an existing leg and at least one value",
                        self.provenance.source_id
                    ),
                });
            }
            for (kind, code) in values {
                if let Some(problem) = dimension_value_problem(kind, code) {
                    return Err(FormatError::Parse {
                        format,
                        detail: format!(
                            "entry {:?}, leg {}: {problem}",
                            self.provenance.source_id,
                            ordinal + 1
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Complete result of parsing a legacy GL export: ordered `LegacyChunkEntry` items,
/// the folded opening trial balance (`Vec<TrialBalanceLine>`), and a deterministic
/// opening-balance tie-out attestation computed in the same run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyImportBatch {
    pub format: LegacyFormat,
    pub source_system: String,
    pub source_bytes_digest: [u8; 32],
    pub row_count: usize,
    pub chunks: Vec<LegacyChunkEntry>,
    pub trial_balance: Vec<TrialBalanceLine>,
    pub attestation_digest: [u8; 32],
}

impl LegacyImportBatch {
    /// Build a `fa_journal::RunBody` (`RunMode::OpeningOnly`) whose declared
    /// `TrialBalanceLine`s are this batch's exact folded opening balances.
    #[must_use]
    pub fn to_run_body(
        &self,
        book_id: Id128,
        run_key: &str,
        opening_date: DateDay,
        trial_balance_doc: Oid,
    ) -> RunBody {
        RunBody {
            book_id,
            run_key: run_key.to_owned(),
            source_system: self.source_system.clone(),
            mode: RunMode::OpeningOnly,
            trial_balance: trial_balance_doc,
            opening_date,
            lines: self.trial_balance.clone(),
            periods: Vec::new(),
            detail_base: Vec::new(),
            sole_opening_source: false,
        }
    }

    /// Compatibility entry point which refuses to seal without explicit entropy.
    ///
    /// Use [`Self::to_chunk_proposals_with_sealer`] with the caller's secure
    /// sealer, then retain those exact proposals for approval and retry.
    #[allow(clippy::too_many_arguments)]
    pub fn to_chunk_proposals(
        &self,
        _book: &BookContext,
        _run_ref: VId,
        _opening_date: DateDay,
        _opening_period_code: Option<&str>,
        _principal_ref: VId,
        _batch_oid: Oid,
        _evidence: Vec<EvidenceRef>,
    ) -> Result<Vec<EntryPayload>, FormatError> {
        Err(FormatError::Parse {
            format: self.format.registry_name(),
            detail: "migration proposals require fresh capability-supplied salt and nonce for every private field; use to_chunk_proposals_with_sealer with Book::seal_text and retain the resulting exact proposal bytes for approval and retry".into(),
        })
    }

    /// Build opening proposals with the caller's capability-supplied sealer.
    ///
    /// The sealer must supply fresh salt and nonce for every invocation (for
    /// example, `Book::seal_text`). Neither source hashes nor row ordinals are
    /// entropy. Retain these exact proposals before collecting approvals;
    /// regenerating them creates new private commitments and approval digests.
    /// The public idempotency key contains only a version and row ordinal;
    /// the native migration entry identity separately binds the run, while
    /// legacy source IDs remain sealed provenance.
    #[allow(clippy::too_many_arguments)]
    pub fn to_chunk_proposals_with_sealer<E, F>(
        &self,
        book: &BookContext,
        run_ref: VId,
        opening_date: DateDay,
        opening_period_code: Option<&str>,
        principal_ref: VId,
        batch_oid: Oid,
        evidence: Vec<EvidenceRef>,
        mut seal: F,
    ) -> Result<Vec<EntryPayload>, E>
    where
        E: From<FormatError>,
        F: FnMut(&str) -> Result<Erasable<String>, E>,
    {
        let mut proposals = Vec::with_capacity(self.chunks.len());
        for (idx, chunk) in self.chunks.iter().enumerate() {
            chunk.validate_dimensions(self.format.registry_name())?;
            let mut legs = Vec::with_capacity(chunk.legs.len());
            for (ordinal, leg) in chunk.legs.iter().enumerate() {
                let mut payload = LegPayload::simple(
                    leg.side,
                    account_vid(book.book_id, &leg.account_code),
                    leg.amount,
                );
                if let Some(values) = chunk.leg_dimensions.get(&ordinal) {
                    for (kind, code) in values {
                        let id = import_dimension_id(kind).ok_or_else(|| FormatError::Parse {
                            format: self.format.registry_name(),
                            detail: format!("unregistered dimension kind {kind:?}"),
                        })?;
                        let value = match kind.as_str() {
                            fa_model::LEGAL_ENTITY_DIMENSION_CODE => {
                                entity_value_vid(book.book_id, code)
                            }
                            fa_model::PARTY_DIMENSION_CODE => party_value_vid(book.book_id, code),
                            _ => dimension_value_vid(book.book_id, kind, code),
                        };
                        payload.dimension_set.push((id, value));
                    }
                    payload.dimension_set.sort_by_key(|(kind, _)| *kind);
                }
                payload.memo = leg.memo.as_deref().map(&mut seal).transpose()?;
                legs.push(payload);
            }
            let unit_totals =
                EntryPayload::fold_unit_totals(&legs).map_err(|e| FormatError::Overflow {
                    format: self.format.registry_name(),
                    detail: e.to_string(),
                })?;

            let source_id = seal(&chunk.provenance.source_id)?;
            let source_entered_by = chunk
                .provenance
                .source_entered_by
                .as_deref()
                .map(&mut seal)
                .transpose()?;
            let source_approved_by = chunk
                .provenance
                .source_approved_by
                .as_deref()
                .map(&mut seal)
                .transpose()?;
            let description = seal(&chunk.description)?;

            let origin = EntryOrigin::Migration {
                run_ref,
                source_system: chunk.provenance.source_system.clone(),
                source_id,
                source_recorded_at_ns: chunk.provenance.source_recorded_at_ns,
                source_entered_by,
                source_approved_by,
                batch_oid,
            };
            let idempotency_key = format!("legacy-opening:v1:{idx}").into_bytes();

            proposals.push(EntryPayload {
                schema_minor: fa_model::entry::EXTENSIONS_MINOR,
                book_id: book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::MIGRATION,
                effective_date: opening_date,
                document_date: Some(chunk.effective_date),
                description,
                effective_period: opening_period_code.map(|code| PeriodRef {
                    calendar: book.calendar.id.clone(),
                    code: code.to_owned(),
                }),
                legs,
                control: None,
                unit_totals,
                base_totals: None,
                idempotency_key,
                origin,
                principal_ref,
                session_ref: None,
                evidence: evidence.clone(),
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            });
        }
        Ok(proposals)
    }
}

// ---------------------------------------------------------------------------
// Shared builder: validate balance per entry, fold TrialBalanceLine, attest
// ---------------------------------------------------------------------------

fn finalize_legacy_batch(
    format: LegacyFormat,
    source_system: String,
    raw_src: &str,
    row_count: usize,
    chunks: Vec<LegacyChunkEntry>,
) -> Result<LegacyImportBatch, FormatError> {
    let fmt_name = format.registry_name();
    if chunks.is_empty() {
        return Err(FormatError::Parse {
            format: fmt_name,
            detail: "legacy export contains zero journal entries".to_owned(),
        });
    }

    let mut tb_fold: BTreeMap<(String, UnitId), i128> = BTreeMap::new();
    for chunk in &chunks {
        chunk.validate_dimensions(fmt_name)?;
        if chunk.legs.len() < 2 {
            return Err(FormatError::Parse {
                format: fmt_name,
                detail: format!(
                    "entry {:?} has {} leg(s); requires at least 2",
                    chunk.provenance.source_id,
                    chunk.legs.len()
                ),
            });
        }
        let mut by_unit: BTreeMap<String, (i128, i128)> = BTreeMap::new();
        for leg in &chunk.legs {
            let m = leg.amount.mantissa;
            if m <= 0 {
                return Err(FormatError::Parse {
                    format: fmt_name,
                    detail: format!(
                        "entry {:?} leg on {} has non-positive mantissa {m}",
                        chunk.provenance.source_id, leg.account_code
                    ),
                });
            }
            let slot = by_unit.entry(leg.unit_code.clone()).or_insert((0, 0));
            match leg.side {
                Side::Debit => {
                    slot.0 = slot.0.checked_add(m).ok_or_else(|| FormatError::Overflow {
                        format: fmt_name,
                        detail: format!("debit overflow in entry {:?}", chunk.provenance.source_id),
                    })?;
                }
                Side::Credit => {
                    slot.1 = slot.1.checked_add(m).ok_or_else(|| FormatError::Overflow {
                        format: fmt_name,
                        detail: format!(
                            "credit overflow in entry {:?}",
                            chunk.provenance.source_id
                        ),
                    })?;
                }
            }

            let signed = match leg.side {
                Side::Debit => m,
                Side::Credit => -m,
            };
            let cell = tb_fold
                .entry((leg.account_code.clone(), leg.amount.unit))
                .or_insert(0);
            *cell = cell
                .checked_add(signed)
                .ok_or_else(|| FormatError::Overflow {
                    format: fmt_name,
                    detail: format!("trial balance fold overflow on {}", leg.account_code),
                })?;
        }

        for (unit_code, (dr, cr)) in by_unit {
            if dr != cr {
                return Err(FormatError::UnbalancedEntry {
                    format: fmt_name,
                    entry_id: chunk.provenance.source_id.clone(),
                    unit_code,
                    debits: dr,
                    credits: cr,
                });
            }
        }
    }

    let mut trial_balance = Vec::new();
    for ((account_code, unit), mantissa) in tb_fold {
        if mantissa != 0 {
            trial_balance.push(TrialBalanceLine {
                account_code,
                unit,
                mantissa,
            });
        }
    }

    let mut src_hasher = Hasher::new();
    src_hasher.update(raw_src.as_bytes());
    let source_bytes_digest = src_hasher.finalize().0;

    let mut att = Hasher::new();
    att.update(LEGACY_ATTESTATION_DOMAIN);
    att.update(fmt_name.as_bytes());
    att.update(&(source_system.len() as u64).to_le_bytes());
    att.update(source_system.as_bytes());
    att.update(&source_bytes_digest);
    att.update(&(row_count as u64).to_le_bytes());
    att.update(&(chunks.len() as u64).to_le_bytes());
    for c in &chunks {
        att.update(&(c.provenance.source_id.len() as u64).to_le_bytes());
        att.update(c.provenance.source_id.as_bytes());
        att.update(&c.effective_date.0.to_le_bytes());
        att.update(
            &c.provenance
                .source_recorded_at_ns
                .unwrap_or(-1)
                .to_le_bytes(),
        );
        att.update(&(c.legs.len() as u64).to_le_bytes());
        for l in &c.legs {
            att.update(&(l.account_code.len() as u64).to_le_bytes());
            att.update(l.account_code.as_bytes());
            att.update(&[match l.side {
                Side::Debit => 0,
                Side::Credit => 1,
            }]);
            att.update(&l.amount.unit.0.to_le_bytes());
            att.update(&l.amount.mantissa.to_le_bytes());
        }
    }
    att.update(&(trial_balance.len() as u64).to_le_bytes());
    for l in &trial_balance {
        att.update(&(l.account_code.len() as u64).to_le_bytes());
        att.update(l.account_code.as_bytes());
        att.update(&l.unit.0.to_le_bytes());
        att.update(&l.mantissa.to_le_bytes());
    }
    // Preserve dimension-free v1 attestations exactly. A dimension projection
    // appends its own framed domain so changed mappings cannot share a digest.
    if chunks.iter().any(|chunk| !chunk.leg_dimensions.is_empty()) {
        att.update(b"fa:formats:legacy-import-dimensions:v1");
        att.update(&(chunks.len() as u64).to_le_bytes());
        for chunk in &chunks {
            att.update(&(chunk.leg_dimensions.len() as u64).to_le_bytes());
            for (ordinal, values) in &chunk.leg_dimensions {
                att.update(&(*ordinal as u64).to_le_bytes());
                att.update(&(values.len() as u64).to_le_bytes());
                for (kind, code) in values {
                    att.update(&(kind.len() as u64).to_le_bytes());
                    att.update(kind.as_bytes());
                    att.update(&(code.len() as u64).to_le_bytes());
                    att.update(code.as_bytes());
                }
            }
        }
    }
    // V1 uses -1 for an absent timestamp. Exact subsecond civil input can
    // also represent Some(-1), so escape that reserved value with a framed
    // presence extension. The old native parser could not produce -1ns.
    // When the reserved value is absent, retain the existing v1 encoding.
    if chunks
        .iter()
        .any(|chunk| chunk.provenance.source_recorded_at_ns == Some(-1))
    {
        att.update(b"fa:formats:legacy-import-timestamp-presence:v1");
        att.update(&(chunks.len() as u64).to_le_bytes());
        for chunk in &chunks {
            att.update(&[u8::from(chunk.provenance.source_recorded_at_ns.is_some())]);
        }
    }
    let attestation_digest = att.finalize().0;

    Ok(LegacyImportBatch {
        format,
        source_system,
        source_bytes_digest,
        row_count,
        chunks,
        trial_balance,
        attestation_digest,
    })
}

/// Parse an optional legacy timestamp into signed UTC nanoseconds.
///
/// Civil timestamps accept `YYYY-MM-DDTHH:MM:SS[.fffffffff]Z`, a space instead
/// of `T`, or an absent `Z` (UTC). Date-only input means midnight. Fractions
/// contain one through nine digits and are never rounded. Numeric input keeps
/// the legacy rule: nonnegative integers below 10^12 are seconds, otherwise
/// nanoseconds. Unrepresentable timestamps are refused, never saturated.
pub fn parse_legacy_timestamp_ns(
    format: &'static str,
    raw: &str,
) -> Result<Option<i64>, FormatError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        let val: i64 = trimmed.parse().map_err(|_| FormatError::Parse {
            format,
            detail: format!("invalid numeric timestamp {trimmed:?}"),
        })?;
        // Heuristic: < 10^12 is epoch seconds; >= 10^12 is nanoseconds.
        let ns = if val < 1_000_000_000_000 {
            val.checked_mul(1_000_000_000)
                .ok_or_else(|| FormatError::Overflow {
                    format,
                    detail: format!(
                        "legacy timestamp {trimmed:?} is outside the signed i64 nanosecond range"
                    ),
                })?
        } else {
            val
        };
        return Ok(Some(ns));
    }
    let invalid_time = || FormatError::Parse {
        format,
        detail: format!("invalid UTC time in legacy timestamp {trimmed:?}"),
    };
    let cleaned = trimmed.strip_suffix('Z').unwrap_or(trimmed);
    let (date_part, time_part) = cleaned
        .split_once('T')
        .or_else(|| cleaned.split_once(' '))
        .unwrap_or((cleaned, "00:00:00"));
    if date_part.trim() != date_part {
        return Err(invalid_time());
    }
    let day = parse_date_flexible(format, date_part)?;
    let mut parts = time_part.split(':');
    let (Some(hour), Some(minute), Some(seconds), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid_time());
    };
    let (second, fraction) = seconds
        .split_once('.')
        .map_or((seconds, None), |(second, fraction)| {
            (second, Some(fraction))
        });
    if [hour, minute, second]
        .iter()
        .any(|part| part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(invalid_time());
    }
    let hh: i64 = hour.parse().map_err(|_| invalid_time())?;
    let mm: i64 = minute.parse().map_err(|_| invalid_time())?;
    let ss: i64 = second.parse().map_err(|_| invalid_time())?;
    if !(0..24).contains(&hh) || !(0..60).contains(&mm) || !(0..60).contains(&ss) {
        return Err(FormatError::Parse {
            format,
            detail: format!("out-of-range time component in {trimmed:?}"),
        });
    }
    let mut fraction_ns = 0_i128;
    if let Some(fraction) = fraction {
        if fraction.is_empty()
            || fraction.len() > 9
            || !fraction.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(invalid_time());
        }
        // At most nine ASCII digits, so both loops remain below 10^9.
        for digit in fraction.bytes() {
            fraction_ns = fraction_ns * 10 + i128::from(digit - b'0');
        }
        for _ in fraction.len()..9 {
            fraction_ns *= 10;
        }
    }
    // DateDay is i32 and time components are bounded above. Form the complete
    // signed value in i128 before checking i64: a pre-epoch second plus its
    // positive fraction can represent i64::MIN even when that second cannot.
    let day_secs = i64::from(day.0) * 86_400 + hh * 3_600 + mm * 60 + ss;
    let ns = i128::from(day_secs) * 1_000_000_000 + fraction_ns;
    i64::try_from(ns)
        .map(Some)
        .map_err(|_| FormatError::Overflow {
            format,
            detail: format!(
                "legacy timestamp {trimmed:?} is outside the signed i64 nanosecond range"
            ),
        })
}

// Freeze the original V1 interpretation for source-bound package replay. Its
// truncation, saturation, and permissive clock grammar are part of those
// proposals' durable provenance and approval digests.
fn parse_historical_v1_timestamp(
    format: &'static str,
    raw: &str,
) -> Result<Option<i64>, FormatError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let bad = || FormatError::Parse {
        format,
        detail: format!("invalid historical V1 timestamp {trimmed:?}"),
    };
    if trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        let value: i64 = trimmed.parse().map_err(|_| bad())?;
        return Ok(Some(if value < 1_000_000_000_000 {
            value.saturating_mul(1_000_000_000)
        } else {
            value
        }));
    }
    let cleaned = trimmed.trim_end_matches('Z');
    let (date, time) = cleaned
        .split_once('T')
        .or_else(|| cleaned.split_once(' '))
        .unwrap_or((cleaned, "00:00:00"));
    let day = parse_date_flexible(format, date)?;
    let mut clock = time.split(':');
    let hour: i64 = clock.next().unwrap_or("0").parse().map_err(|_| bad())?;
    let minute: i64 = clock.next().unwrap_or("0").parse().map_err(|_| bad())?;
    let second: i64 = clock
        .next()
        .unwrap_or("0")
        .split('.')
        .next()
        .unwrap_or("0")
        .parse()
        .map_err(|_| bad())?;
    if !(0..24).contains(&hour) || !(0..60).contains(&minute) || !(0..60).contains(&second) {
        return Err(bad());
    }
    let seconds = i64::from(day.0) * 86_400 + hour * 3_600 + minute * 60 + second;
    Ok(Some(seconds.saturating_mul(1_000_000_000)))
}

// Some exports put transaction metadata on just one of its rows. Retain the
// first supplied value, allow blank rows to inherit it, and refuse contradictory
// values rather than silently attributing every leg to the first row's author
// or legacy timestamp.
fn merge_provenance_field<T: PartialEq>(
    target: &mut Option<T>,
    supplied: Option<T>,
    format: &'static str,
    line: usize,
    field: &'static str,
) -> Result<(), FormatError> {
    if let Some(value) = supplied {
        if target.as_ref().is_some_and(|old| old != &value) {
            return Err(FormatError::Parse {
                format,
                detail: format!("line {line}: conflicting {field} within one legacy entry"),
            });
        }
        if target.is_none() {
            *target = Some(value);
        }
    }
    Ok(())
}
