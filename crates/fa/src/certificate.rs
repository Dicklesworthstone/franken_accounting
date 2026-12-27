//! Retained-history certificates for literal accounting reports (§13.6).
//!
//! Every certificate fixes the selector, native read closure, accounting journal
//! prefix, registry versions and exact report bytes. Native reads include the
//! chart, calendar, periods and migration state: an entry accumulator alone does
//! not authenticate those inputs. Replay verifies each native input against the
//! retained historical snapshot before refolding, and also detects a later
//! rewrite or retirement of an entry in that prefix.
//!
//! This is the explicit embedded-owner, `fa-fold-over-prefix` posture. It is a
//! local replay certificate, without a witness signature or a scoped outsider
//! completeness claim. The caller may retain its canonical, content-addressed
//! bytes without appending a write to the book being reported on.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_journal::account_role::AccountRoleSpec;
use fa_journal::chart::AccountEffectivity;
use fa_journal::genesis::{BookContext, BookSpec};
use fa_journal::refusal::{Refusal, exit};
use fa_journal::rows::{AccountRow, book_root, bytes, stored_scalar};
use fa_model::symbols::{label, property};
use fa_model::{ControlPayload, Entry, EntryClass, EntryOrigin, Id128, Reader, Writer};
use fa_notary::journal::Journal;
use fa_registers::open_items::{OpenItemsReport, carries_open_items, open_items_report};
use fa_registers::{BalanceExplanation, TrialBalance};
use fa_statements::custom::{
    AccountRoleMap, CustomStatementDefinition, lint_custom_statement_definition_with_roles,
    map_custom_accounts_with_roles,
};
use fa_time::DateDay;
use fgdb::{Database, NativeResultCertificate};
use fgdb_crypto::{Digest, Hasher};
use fgdb_delta_types::DeltaRow;
use fgdb_gql::{GqlParameters, GqlQueryPolicy};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, QueryCx, VId};

use crate::{BookError, Outcome};

mod functional;
pub(crate) use functional::verify_sources as verify_functional_sources;
pub(crate) mod case_status;
pub(crate) mod registry_epoch;

pub mod code {
    pub const CERTIFICATE_INVALID: &str = "FA-REF-150";
    pub const CERTIFICATE_REGISTRY_UNAVAILABLE: &str = "FA-REF-159";
}

pub const CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v1";
/// Instant-selected certificates extend the retained format with tick evidence.
pub const INSTANT_CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v2";
/// Additional literal reports use v3; v1/v2 trial-balance bytes stay unchanged.
pub const REPORT_CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v3";
/// Statements bind their complete canonical definition and comparative columns.
pub const STATEMENT_CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v4";
/// Functional statements additionally bind retained Rate documents and FX laws.
/// Existing native statements keep their v4 encoding and valuation semantics.
pub const FUNCTIONAL_STATEMENT_CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v5";
pub const FUNCTIONAL_STATEMENT_OUTPUT_FORMAT: &str = "fa:functional-statement:v1";
/// A consolidation run of a multi-entity book (fa-76hy): one more selector
/// tag in its own format version, so earlier certificates keep their bytes.
pub const CONSOLIDATION_CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v6";
pub const CONSOLIDATION_OUTPUT_FORMAT: &str = "fa:consolidation:v1";
/// A consolidation in the book's functional currency, with retained FX evidence.
/// Native v6 consolidation bytes and valuation semantics remain unchanged.
pub const FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v7";
pub const FUNCTIONAL_CONSOLIDATION_OUTPUT_FORMAT: &str = "fa:functional-consolidation:v1";
/// A trial balance over only the legs one dimension value or a value under
/// it tags (fa-ficc). It also binds that dimension's values, whose parents
/// decide which values it folds.
pub const DIMENSION_TRIAL_BALANCE_CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v8";
pub const DIMENSION_TRIAL_BALANCE_OUTPUT_FORMAT: &str = "fa:dimension-trial-balance:v1";
/// A regulatory schedule (plan §12.6, fa-doa9): the complete schedule (form,
/// schedule code, instruction version, its definition, which maps the chart
/// by account code, and its declared Instrument inputs) and its period
/// columns, with the statement it evaluates to. Native units only.
pub const REGULATORY_SCHEDULE_CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v9";
pub const REGULATORY_SCHEDULE_OUTPUT_FORMAT: &str = "fa:regulatory-schedule:v1";
/// Functional trial balances retain entity cells, the historical display chart,
/// and the same independently replayed Rate/law closure as functional statements.
pub const FUNCTIONAL_TRIAL_BALANCE_CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v10";
pub const FUNCTIONAL_TRIAL_BALANCE_OUTPUT_FORMAT: &str = "fa:functional-trial-balance:v1";
/// Approved company layouts, including explicit presentation rounding.
pub const CUSTOM_STATEMENT_CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v11";
/// The same approved custom layout evaluated from retained base valuations.
/// Native custom v11 bytes and meanings remain unchanged.
pub const FUNCTIONAL_CUSTOM_STATEMENT_CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v12";
/// Functional carrying amounts for one authenticated dimension subtree.
/// Native v8 and unfiltered functional v10 formats retain their exact bytes.
pub const FUNCTIONAL_DIMENSION_TRIAL_BALANCE_CERTIFICATE_FORMAT: &[u8] =
    b"fa:report-certificate:v13";
pub const FUNCTIONAL_DIMENSION_TRIAL_BALANCE_OUTPUT_FORMAT: &str =
    "fa:functional-dimension-trial-balance:v1";
/// Consolidation using the journal's declared intercompany endpoints and
/// reversal history. V6 continues to replay the original aggregate matcher.
pub const DECLARED_CONSOLIDATION_CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v14";
/// The declared-pair method over independently verified retained base amounts.
/// V7 keeps its aggregate matching and historical valuation semantics.
pub const DECLARED_FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT: &[u8] =
    b"fa:report-certificate:v15";
/// Wrapper format for any native v1..=v15 report certificate whose evidence
/// closure is downgraded to `VerifiableIfArtifactsSupplied` under an attested
/// `ByReferenceOnly` external evidence policy (plan §9.2, §13.6;
/// `FA-INV-05.by-reference-downgrade`). Full-grade certificates keep their
/// exact original v1..=v15 bytes.
pub const DOWNGRADED_CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v16";
/// A declared group report over a fiscal year, a quarter or a range of
/// periods and, if asked for, its comparative range (fa-zynl). A month keeps
/// its v14 certificate and `fa:consolidation:v1` output.
pub const DECLARED_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT: &[u8] = b"fa:report-certificate:v17";
pub const CONSOLIDATION_RANGE_OUTPUT_FORMAT: &str = "fa:consolidation:v2";
/// The same over verified retained base amounts; a month keeps v15.
pub const DECLARED_FUNCTIONAL_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT: &[u8] =
    b"fa:report-certificate:v18";
pub const FUNCTIONAL_CONSOLIDATION_RANGE_OUTPUT_FORMAT: &str = "fa:functional-consolidation:v2";
pub const MAX_EXTERNAL_EVIDENCE_DEPENDENCIES: usize = 65_536;
pub const REPLAY_SCOPE: &str = "fa-fold-over-prefix";
pub const AUTHORITY: &str = "embedded-owner";
pub const OUTPUT_FORMAT: &str = "fa:trial-balance:v1";
pub const MAX_CERTIFICATE_BYTES: usize = 64 * 1024 * 1024;
const MAX_PERIODS: usize = 65_536;
const MAX_NATIVE_BYTES: usize = 1024 * 1024;
// Definition at report known-at, approvals and policy at activation, and
// chart mirrors plus BookSpec immediately before the reviewed activation.
const CUSTOM_STATEMENT_INPUTS: usize = 5;

// These are the authoritative vertex families shared by literal report folds.
// Functional statements additionally bind the Rate-only Document projection.
// No Leg/Register mirror supplies a report's accounting facts. Every
// property decoded by AccountRow, PeriodRow and migration::run_from_row is
// included, even where a field currently only participates in validation.
const INPUTS: &[(&str, &str)] = &[
    (
        "Account",
        "code,name,account_type,normal_balance,posting,unit_policy,lower_bound,upper_bound,limit_scope,_fa_payload,book_id",
    ),
    (
        "Book",
        "_fa_payload,book_id,base_unit,symbols_digest,unit_table_digest",
    ),
    ("Entry", "_fa_payload,_fa_digest"),
    ("FiscalCalendar", "_fa_payload,calendar_id"),
    ("MigrationRun", "_fa_payload,_fa_digest,state"),
    (
        "Period",
        "code,calendar_id,fiscal_year,ordinal,period_kind,period_start,period_end,state",
    ),
    ("Unit", "_fa_payload,unit_id,code,name,scale,version"),
];

/// A stock trial balance by period cutoff/date, or explicit period activity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrialBalanceSelection {
    Periods(Vec<String>),
    AsOf(DateDay),
    Activity(Vec<String>),
}

impl TrialBalanceSelection {
    pub(crate) fn is_canonical(&self) -> bool {
        match self {
            Self::Periods(periods) | Self::Activity(periods) => {
                !periods.is_empty()
                    && periods.len() <= MAX_PERIODS
                    && periods
                        .iter()
                        .all(|period| !period.is_empty() && period.len() <= 128)
                    && periods.windows(2).all(|pair| pair[0] < pair[1])
            }
            Self::AsOf(_) => true,
        }
    }

    pub(crate) fn normalize(mut self) -> Self {
        if let Self::Periods(periods) | Self::Activity(periods) = &mut self {
            periods.sort();
            periods.dedup();
        }
        self
    }

    pub(crate) fn write(&self, w: &mut Writer) {
        match self {
            Self::Periods(periods) | Self::Activity(periods) => {
                w.u8(if matches!(self, Self::Periods(_)) {
                    0
                } else {
                    2
                })
                .list(periods, |w, p| {
                    w.str(p);
                });
            }
            Self::AsOf(day) => {
                w.u8(1).i32(day.0);
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, fa_model::DecodeError> {
        let tag = r.u8("report selector")?;
        match tag {
            0 | 2 => {
                let count = r.count(MAX_PERIODS, "selected periods")?;
                let mut periods = Vec::new();
                for _ in 0..count {
                    periods.push(r.str(128, "period code")?.to_string());
                }
                if periods.is_empty()
                    || periods.iter().any(String::is_empty)
                    || !periods.windows(2).all(|pair| pair[0] < pair[1])
                {
                    return Err(r.invalid("canonical nonempty period selection"));
                }
                Ok(if tag == 0 {
                    Self::Periods(periods)
                } else {
                    Self::Activity(periods)
                })
            }
            1 => Ok(Self::AsOf(DateDay(r.i32("as-of date")?))),
            _ => Err(r.bad_tag("report selector", tag)),
        }
    }

    pub(crate) fn report<V: Vfs + Clone>(
        &self,
        db: &Database<V>,
        book: &BookContext,
        at: CommitSeq,
    ) -> Result<TrialBalance, BookError> {
        Ok(match self {
            Self::Periods(periods) => fa_registers::trial_balance_at(db, book, periods, Some(at))?,
            Self::AsOf(day) => fa_registers::balance_as_of(db, book, *day, Some(at))?,
            Self::Activity(periods) => fa_registers::period_activity(db, book, periods, Some(at))?,
        })
    }
}

/// A literal accounting report with one fixed known-at coordinate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportSelection {
    TrialBalance(TrialBalanceSelection),
    /// Functional stock through one period or date, or one period's activity.
    /// Committed base valuations are replayed against their retained Rate laws.
    FunctionalTrialBalance(TrialBalanceSelection),
    ExplainBalance {
        account: VId,
        period: String,
    },
    OpenItems {
        account: Option<VId>,
    },
    Statement(Box<crate::StatementSelection>),
    /// The book's functional unit, using independently verified retained base
    /// valuations. No current-rate conversion or presentation translation.
    FunctionalStatement(Box<crate::StatementSelection>),
    /// The consolidation of the book's legal entities for one period (plan §12.3).
    Consolidation {
        period: String,
    },
    /// Group stock and activity in the shared functional unit, from verified
    /// retained base amounts. No current-rate translation is performed.
    FunctionalConsolidation {
        period: String,
    },
    /// Group stock and activity with elimination pairs resolved from retained
    /// declarations, plus residual role accounts not covered by those pairs.
    DeclaredConsolidation {
        period: String,
    },
    /// Declared intercompany endpoints valued in the shared functional unit.
    DeclaredFunctionalConsolidation {
        period: String,
    },
    /// A declared group report over a fiscal year, a quarter or a range of
    /// periods and, if asked for, its comparative range (fa-zynl).
    DeclaredConsolidationRange(Box<crate::consolidation::ConsolidationRangeSelection>),
    /// The same in the shared functional unit.
    DeclaredFunctionalConsolidationRange(Box<crate::consolidation::ConsolidationRangeSelection>),
    /// `selection` over only the legs tagged with `dimension`'s `value` or
    /// a value under it (`fa tb --dimension`); the other legs of a tagged
    /// entry are left out, so it need not balance.
    DimensionTrialBalance {
        selection: TrialBalanceSelection,
        dimension: String,
        value: String,
    },
    /// A dimension subtree in the book's functional currency, retaining
    /// entity cells, exact valuation evidence and the historical hierarchy.
    FunctionalDimensionTrialBalance {
        selection: TrialBalanceSelection,
        dimension: String,
        value: String,
    },
    /// A regulatory schedule over the same exact folds a statement of its
    /// kind uses, mapped by account code (`fa statement regulatory`).
    RegulatorySchedule(Box<crate::statements::RegulatorySelection>),
    CustomStatement(Box<crate::custom_statement::CustomStatementSelection>),
}

/// The identity and columns shared by issuable statement families. The full
/// [`ReportSelection`] remains the question: this view never substitutes for
/// its activation, presentation law or retained valuation basis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatementMetadata<'a> {
    pub definition_name: &'a str,
    pub definition_version: u32,
    pub definition_digest: [u8; 32],
    pub kind: fa_statements::StatementKind,
    pub periods: &'a [String],
    pub comparative: &'a [String],
    pub functional: bool,
}

impl From<TrialBalanceSelection> for ReportSelection {
    fn from(selection: TrialBalanceSelection) -> Self {
        Self::TrialBalance(selection)
    }
}

impl From<crate::StatementSelection> for ReportSelection {
    fn from(selection: crate::StatementSelection) -> Self {
        Self::Statement(Box::new(selection))
    }
}

impl ReportSelection {
    /// Validated definition identity for statements that may be issued.
    /// Regulatory schedules and other report families are not issuances.
    pub fn statement_metadata(
        &self,
    ) -> Result<Option<StatementMetadata<'_>>, fa_model::EncodeError> {
        Ok(match self {
            Self::Statement(selection) | Self::FunctionalStatement(selection) => {
                Some(StatementMetadata {
                    definition_name: selection.definition.name(),
                    definition_version: selection.definition.version(),
                    definition_digest: selection.definition.digest()?,
                    kind: selection.definition.kind(),
                    periods: &selection.periods,
                    comparative: &selection.comparative,
                    functional: self.uses_functional_valuations(),
                })
            }
            Self::CustomStatement(selection) => Some(StatementMetadata {
                definition_name: &selection.definition.name,
                definition_version: selection.definition.version,
                definition_digest: selection.definition.digest()?.0,
                kind: selection.definition.kind,
                periods: &selection.periods,
                comparative: &selection.comparative,
                functional: selection.functional,
            }),
            _ => None,
        })
    }

    fn is_canonical(&self) -> bool {
        match self {
            Self::TrialBalance(selection) => selection.is_canonical(),
            Self::FunctionalTrialBalance(selection) => {
                selection.is_canonical()
                    && crate::functional_trial_balance::supported_selection(selection)
            }
            Self::ExplainBalance { period, .. } => !period.is_empty() && period.len() <= 128,
            Self::OpenItems { .. } => true,
            Self::Statement(selection) | Self::FunctionalStatement(selection) => {
                selection.is_canonical()
            }
            Self::Consolidation { period }
            | Self::FunctionalConsolidation { period }
            | Self::DeclaredConsolidation { period }
            | Self::DeclaredFunctionalConsolidation { period } => {
                !period.is_empty() && period.len() <= 128
            }
            Self::DeclaredConsolidationRange(range)
            | Self::DeclaredFunctionalConsolidationRange(range) => range.is_canonical(),
            Self::DimensionTrialBalance {
                selection,
                dimension,
                value,
            }
            | Self::FunctionalDimensionTrialBalance {
                selection,
                dimension,
                value,
            } => {
                selection.is_canonical()
                    && (!self.uses_functional_valuations()
                        || crate::functional_trial_balance::supported_selection(selection))
                    && (fa_model::dimension_kind(dimension).is_some()
                        || dimension == fa_model::LEGAL_ENTITY_DIMENSION_CODE)
                    && !value.is_empty()
                    && value.len() <= fa_model::rea::MAX_REA_CODE_BYTES
            }
            Self::RegulatorySchedule(selection) => selection.is_canonical(),
            Self::CustomStatement(selection) => selection.is_canonical(),
        }
    }

    /// The statement kind, period columns and comparative columns of a
    /// statement-shaped report: a native or functional statement, or a
    /// regulatory schedule. Each column folds the same way for all three.
    pub(crate) fn statement_columns(
        &self,
    ) -> Option<(fa_statements::StatementKind, &[String], &[String])> {
        match self {
            Self::Statement(selection) | Self::FunctionalStatement(selection) => Some((
                selection.definition.kind(),
                selection.periods.as_slice(),
                selection.comparative.as_slice(),
            )),
            Self::RegulatorySchedule(selection) => Some((
                selection.schedule.statement_definition.kind,
                selection.periods.as_slice(),
                selection.comparative.as_slice(),
            )),
            Self::CustomStatement(selection) => Some((
                selection.definition.kind,
                selection.periods.as_slice(),
                selection.comparative.as_slice(),
            )),
            _ => None,
        }
    }

    fn normalize(self) -> Self {
        match self {
            Self::TrialBalance(selection) => Self::TrialBalance(selection.normalize()),
            Self::FunctionalTrialBalance(selection) => {
                Self::FunctionalTrialBalance(selection.normalize())
            }
            Self::DimensionTrialBalance {
                selection,
                dimension,
                value,
            } => Self::DimensionTrialBalance {
                selection: selection.normalize(),
                dimension,
                value,
            },
            Self::FunctionalDimensionTrialBalance {
                selection,
                dimension,
                value,
            } => Self::FunctionalDimensionTrialBalance {
                selection: selection.normalize(),
                dimension,
                value,
            },
            Self::Statement(selection) => Self::Statement(Box::new((*selection).normalize())),
            Self::FunctionalStatement(selection) => {
                Self::FunctionalStatement(Box::new((*selection).normalize()))
            }
            Self::RegulatorySchedule(selection) => {
                Self::RegulatorySchedule(Box::new((*selection).normalize()))
            }
            Self::CustomStatement(selection) => {
                Self::CustomStatement(Box::new((*selection).normalize()))
            }
            selection => selection,
        }
    }

    /// Functional reports require the retained Rate documents and complete
    /// Entry creation history used to verify each immutable base valuation.
    #[must_use]
    pub const fn uses_functional_valuations(&self) -> bool {
        match self {
            Self::FunctionalStatement(_)
            | Self::FunctionalConsolidation { .. }
            | Self::DeclaredFunctionalConsolidation { .. }
            | Self::DeclaredFunctionalConsolidationRange(_)
            | Self::FunctionalTrialBalance(_)
            | Self::FunctionalDimensionTrialBalance { .. } => true,
            Self::CustomStatement(selection) => selection.functional,
            _ => false,
        }
    }

    #[must_use]
    pub const fn output_format(&self) -> &'static str {
        match self {
            Self::TrialBalance(_) => OUTPUT_FORMAT,
            Self::FunctionalTrialBalance(_) => FUNCTIONAL_TRIAL_BALANCE_OUTPUT_FORMAT,
            Self::ExplainBalance { .. } => "fa:balance-explanation:v1",
            Self::OpenItems { .. } => "fa:open-items:v1",
            Self::Statement(_) => "fa:statement:v1",
            Self::FunctionalStatement(_) => FUNCTIONAL_STATEMENT_OUTPUT_FORMAT,
            Self::Consolidation { .. } | Self::DeclaredConsolidation { .. } => {
                CONSOLIDATION_OUTPUT_FORMAT
            }
            Self::FunctionalConsolidation { .. } | Self::DeclaredFunctionalConsolidation { .. } => {
                FUNCTIONAL_CONSOLIDATION_OUTPUT_FORMAT
            }
            Self::DeclaredConsolidationRange(_) => CONSOLIDATION_RANGE_OUTPUT_FORMAT,
            Self::DeclaredFunctionalConsolidationRange(_) => {
                FUNCTIONAL_CONSOLIDATION_RANGE_OUTPUT_FORMAT
            }
            Self::DimensionTrialBalance { .. } => DIMENSION_TRIAL_BALANCE_OUTPUT_FORMAT,
            Self::FunctionalDimensionTrialBalance { .. } => {
                FUNCTIONAL_DIMENSION_TRIAL_BALANCE_OUTPUT_FORMAT
            }
            Self::RegulatorySchedule(_) => REGULATORY_SCHEDULE_OUTPUT_FORMAT,
            Self::CustomStatement(selection) if selection.functional => {
                crate::custom_statement::FUNCTIONAL_OUTPUT_FORMAT
            }
            Self::CustomStatement(_) => crate::custom_statement::OUTPUT_FORMAT,
        }
    }

    /// The dimension id whose values a dimension-filtered report binds as
    /// one more native input: a registered kind's, or the company's.
    fn bound_dimension_id(&self) -> Option<u32> {
        match self {
            Self::DimensionTrialBalance { dimension, .. }
            | Self::FunctionalDimensionTrialBalance { dimension, .. } => {
                if dimension == fa_model::LEGAL_ENTITY_DIMENSION_CODE {
                    Some(fa_model::LEGAL_ENTITY_DIMENSION)
                } else {
                    fa_model::dimension_kind(dimension).map(|kind| kind.id)
                }
            }
            _ => None,
        }
    }

    fn write(&self, w: &mut Writer) -> Result<(), fa_model::EncodeError> {
        match self {
            // V1 and V2 retain the original selector bytes without a new tag.
            Self::TrialBalance(selection) => selection.write(w),
            Self::FunctionalTrialBalance(selection) => {
                w.u8(8);
                selection.write(w);
            }
            Self::ExplainBalance { account, period } => {
                w.u8(0).u128(account.0).str(period);
            }
            Self::OpenItems { account } => {
                w.u8(1).opt(account.as_ref(), |w, vid| {
                    w.u128(vid.0);
                });
            }
            Self::Statement(selection) => {
                w.u8(2);
                selection.write(w)?;
            }
            Self::FunctionalStatement(selection) => {
                w.u8(3);
                selection.write(w)?;
            }
            Self::Consolidation { period } => {
                w.u8(4).str(period);
            }
            Self::FunctionalConsolidation { period } => {
                w.u8(5).str(period);
            }
            Self::DeclaredConsolidation { period } => {
                w.u8(12).str(period);
            }
            Self::DeclaredFunctionalConsolidation { period } => {
                w.u8(13).str(period);
            }
            Self::DeclaredConsolidationRange(range) => {
                w.u8(14);
                range.write(w);
            }
            Self::DeclaredFunctionalConsolidationRange(range) => {
                w.u8(15);
                range.write(w);
            }
            Self::DimensionTrialBalance {
                selection,
                dimension,
                value,
            } => {
                w.u8(6);
                selection.write(w);
                w.str(dimension).str(value);
            }
            Self::FunctionalDimensionTrialBalance {
                selection,
                dimension,
                value,
            } => {
                w.u8(11);
                selection.write(w);
                w.str(dimension).str(value);
            }
            Self::RegulatorySchedule(selection) => {
                w.u8(7);
                selection.write(w)?;
            }
            Self::CustomStatement(selection) => {
                w.u8(if selection.functional { 10 } else { 9 });
                selection.write(w)?;
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>, version: u8) -> Result<Self, fa_model::DecodeError> {
        if version < 3 {
            return TrialBalanceSelection::read(r).map(Self::TrialBalance);
        }
        match r.u8("report selector")? {
            0 if version == 3 => Ok(Self::ExplainBalance {
                account: VId(r.u128("explanation account")?),
                period: r.str(128, "explanation period")?.to_string(),
            }),
            1 if version == 3 => Ok(Self::OpenItems {
                account: r.opt("open-items account", |r| Ok(VId(r.u128("account")?)))?,
            }),
            2 if version == 4 => Ok(Self::Statement(Box::new(crate::StatementSelection::read(
                r,
            )?))),
            3 if version == 5 => Ok(Self::FunctionalStatement(Box::new(
                crate::StatementSelection::read(r)?,
            ))),
            4 if version == 6 => Ok(Self::Consolidation {
                period: r.str(128, "consolidation period")?.to_string(),
            }),
            5 if version == 7 => Ok(Self::FunctionalConsolidation {
                period: r.str(128, "functional consolidation period")?.to_string(),
            }),
            12 if version == 14 => Ok(Self::DeclaredConsolidation {
                period: r.str(128, "declared consolidation period")?.to_string(),
            }),
            13 if version == 15 => Ok(Self::DeclaredFunctionalConsolidation {
                period: r
                    .str(128, "declared functional consolidation period")?
                    .to_string(),
            }),
            14 if version == 17 => Ok(Self::DeclaredConsolidationRange(Box::new(
                crate::consolidation::ConsolidationRangeSelection::read(r)?,
            ))),
            15 if version == 18 => Ok(Self::DeclaredFunctionalConsolidationRange(Box::new(
                crate::consolidation::ConsolidationRangeSelection::read(r)?,
            ))),
            6 if version == 8 => Ok(Self::DimensionTrialBalance {
                selection: TrialBalanceSelection::read(r)?,
                dimension: r
                    .str(fa_model::rea::MAX_REA_CODE_BYTES, "report dimension")?
                    .to_string(),
                value: r
                    .str(fa_model::rea::MAX_REA_CODE_BYTES, "report dimension value")?
                    .to_string(),
            }),
            7 if version == 9 => Ok(Self::RegulatorySchedule(Box::new(
                crate::statements::RegulatorySelection::read(r)?,
            ))),
            8 if version == 10 => Ok(Self::FunctionalTrialBalance(TrialBalanceSelection::read(
                r,
            )?)),
            9 if version == 11 => Ok(Self::CustomStatement(Box::new(
                crate::custom_statement::CustomStatementSelection::read(r, false)?,
            ))),
            10 if version == 12 => Ok(Self::CustomStatement(Box::new(
                crate::custom_statement::CustomStatementSelection::read(r, true)?,
            ))),
            11 if version == 13 => Ok(Self::FunctionalDimensionTrialBalance {
                selection: TrialBalanceSelection::read(r)?,
                dimension: r
                    .str(
                        fa_model::rea::MAX_REA_CODE_BYTES,
                        "functional report dimension",
                    )?
                    .to_string(),
                value: r
                    .str(
                        fa_model::rea::MAX_REA_CODE_BYTES,
                        "functional report dimension value",
                    )?
                    .to_string(),
            }),
            tag => Err(r.bad_tag("report selector", tag)),
        }
    }

    fn report<V: Vfs + Clone>(
        &self,
        db: &Database<V>,
        cx: &QueryCx,
        book: &BookContext,
        at: CommitSeq,
    ) -> Outcome<ReportOutput> {
        match self {
            Self::TrialBalance(selection) => Ok(Ok(ReportOutput::TrialBalance(
                selection.report(db, book, at)?,
            ))),
            Self::FunctionalTrialBalance(selection) => Ok(
                crate::functional_trial_balance::report_at(db, book, selection, at)?
                    .map(|report| ReportOutput::FunctionalTrialBalance(Box::new(report))),
            ),
            Self::ExplainBalance { account, period } => {
                Ok(Ok(ReportOutput::ExplainBalance(Box::new(
                    fa_registers::explain_balance(db, book, *account, period, Some(at))?,
                ))))
            }
            Self::OpenItems { account } => Ok(Ok(ReportOutput::OpenItems(open_items_report(
                db,
                book,
                *account,
                Some(at),
            )?))),
            Self::Statement(selection) => {
                Ok(crate::statements::report_at(db, book, selection, at)?
                    .map(|statement| ReportOutput::Statement(Box::new(statement))))
            }
            Self::FunctionalStatement(selection) => Ok(crate::statements::report_functional_at(
                db, book, selection, at,
            )?
            .map(|statement| ReportOutput::FunctionalStatement(Box::new(statement)))),
            Self::Consolidation { period } => {
                Ok(crate::consolidation::consolidate_at(db, book, period, at)?
                    .map(|run| ReportOutput::Consolidation(Box::new(run))))
            }
            Self::FunctionalConsolidation { period } => Ok(
                crate::consolidation::consolidate_functional_at(db, book, period, at)?
                    .map(|run| ReportOutput::FunctionalConsolidation(Box::new(run))),
            ),
            Self::DeclaredConsolidation { period } => Ok(
                crate::consolidation::declared_consolidation_at(db, book, period, at)?
                    .map(|run| ReportOutput::Consolidation(Box::new(run))),
            ),
            Self::DeclaredFunctionalConsolidation { period } => Ok(
                crate::consolidation::declared_functional_consolidation_at(db, book, period, at)?
                    .map(|run| ReportOutput::FunctionalConsolidation(Box::new(run))),
            ),
            Self::DeclaredConsolidationRange(range) => Ok(
                crate::consolidation::declared_consolidation_range_at(db, book, range, at, false)?
                    .map(|run| ReportOutput::ConsolidationRange(Box::new(run))),
            ),
            Self::DeclaredFunctionalConsolidationRange(range) => Ok(
                crate::consolidation::declared_consolidation_range_at(db, book, range, at, true)?
                    .map(|run| ReportOutput::ConsolidationRange(Box::new(run))),
            ),
            Self::DimensionTrialBalance {
                selection,
                dimension,
                value,
            } => Ok(
                crate::dimension::trial_balance_at(db, book, selection, dimension, value, at)?
                    .map(|report| ReportOutput::DimensionTrialBalance(Box::new(report))),
            ),
            Self::FunctionalDimensionTrialBalance {
                selection,
                dimension,
                value,
            } => Ok(crate::dimension::functional_trial_balance_at(
                db, book, selection, dimension, value, at,
            )?
            .map(|report| ReportOutput::FunctionalDimensionTrialBalance(Box::new(report)))),
            Self::RegulatorySchedule(selection) => {
                Ok(crate::statements::regulatory_at(db, book, selection, at)?
                    .map(|statement| ReportOutput::RegulatorySchedule(Box::new(statement))))
            }
            Self::CustomStatement(selection) => Ok(crate::custom_statement::report_at(
                db, cx, book, selection, at,
            )?
            .map(|report| ReportOutput::CustomStatement(Box::new(report)))),
        }
    }
}

/// Exact output recovered by replay; no successful report needs a HEAD lookup
/// for account display metadata, entry lineage or evidence commitments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportOutput {
    TrialBalance(TrialBalance),
    FunctionalTrialBalance(Box<crate::functional_trial_balance::FunctionalTrialBalance>),
    ExplainBalance(Box<BalanceExplanation>),
    OpenItems(OpenItemsReport),
    Statement(Box<fa_statements::Statement>),
    FunctionalStatement(Box<fa_statements::Statement>),
    Consolidation(Box<crate::consolidation::Consolidation>),
    FunctionalConsolidation(Box<crate::consolidation::FunctionalConsolidation>),
    /// A group report over a range and its comparative (fa-zynl).
    ConsolidationRange(Box<crate::consolidation::ConsolidationRange>),
    DimensionTrialBalance(Box<crate::dimension::DimensionTrialBalance>),
    FunctionalDimensionTrialBalance(Box<crate::dimension::FunctionalDimensionTrialBalance>),
    /// The statement a regulatory schedule evaluates to.
    RegulatorySchedule(Box<fa_statements::Statement>),
    CustomStatement(Box<crate::custom_statement::CustomStatementReport>),
}

impl ReportOutput {
    #[must_use]
    pub fn known_at(&self) -> CommitSeq {
        match self {
            Self::TrialBalance(report) => report.known_at,
            Self::FunctionalTrialBalance(report) => report.known_at,
            Self::DimensionTrialBalance(report) => report.trial_balance.known_at,
            Self::FunctionalDimensionTrialBalance(report) => report.trial_balance.known_at,
            Self::ExplainBalance(report) => report.known_at,
            Self::OpenItems(report) => report.known_at,
            Self::Statement(report)
            | Self::FunctionalStatement(report)
            | Self::RegulatorySchedule(report) => CommitSeq(report.known_at),
            Self::Consolidation(report) => report.known_at,
            Self::FunctionalConsolidation(report) => report.group.known_at,
            Self::ConsolidationRange(report) => report.known_at(),
            Self::CustomStatement(report) => CommitSeq(report.statement.known_at),
        }
    }

    // Used only to compare today's literal result with an earlier report.
    // Recorded/visible/released history, account creation, period membership,
    // and fold watermarks remain part of the comparison.
    fn normalize_known_at(&mut self, known_at: CommitSeq) {
        match self {
            Self::TrialBalance(report) => report.known_at = known_at,
            Self::FunctionalTrialBalance(report) => report.known_at = known_at,
            Self::DimensionTrialBalance(report) => report.trial_balance.known_at = known_at,
            Self::FunctionalDimensionTrialBalance(report) => {
                report.trial_balance.known_at = known_at
            }
            Self::ExplainBalance(report) => report.known_at = known_at,
            Self::OpenItems(report) => report.known_at = known_at,
            Self::Statement(report)
            | Self::FunctionalStatement(report)
            | Self::RegulatorySchedule(report) => {
                report.known_at = known_at.0;
            }
            Self::Consolidation(report) => report.set_known_at(known_at),
            Self::FunctionalConsolidation(report) => report.set_known_at(known_at),
            Self::ConsolidationRange(report) => report.set_known_at(known_at),
            Self::CustomStatement(report) => report.set_known_at(known_at),
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        match self {
            Self::TrialBalance(report) => report.canonical_bytes(),
            Self::FunctionalTrialBalance(report) => report.canonical_bytes(),
            Self::CustomStatement(report) => report.canonical_bytes(),
            Self::ExplainBalance(report) => report.canonical_bytes(),
            Self::OpenItems(report) => report.canonical_bytes(),
            Self::Statement(report) => report.canonical_bytes(),
            Self::FunctionalStatement(report) => {
                let mut w = Writer::new();
                w.fixed(FUNCTIONAL_STATEMENT_OUTPUT_FORMAT.as_bytes())
                    .str("retained-base-amounts")
                    .bytes(&report.canonical_bytes()?);
                w.finish()
            }
            Self::Consolidation(report) => report.canonical_bytes(),
            Self::FunctionalConsolidation(report) => report.canonical_bytes(),
            Self::ConsolidationRange(report) => report.canonical_bytes(),
            Self::DimensionTrialBalance(report) => report.canonical_bytes(),
            Self::FunctionalDimensionTrialBalance(report) => report.canonical_bytes(),
            // Domain-separated, so a schedule's bytes never read as a
            // native statement's.
            Self::RegulatorySchedule(report) => {
                let mut w = Writer::new();
                w.fixed(REGULATORY_SCHEDULE_OUTPUT_FORMAT.as_bytes())
                    .bytes(&report.canonical_bytes()?);
                w.finish()
            }
        }
    }
}

/// One external document in a certificate's dependent closure whose bytes
/// must be supplied externally to verify evidence under a `ByReferenceOnly`
/// policy (plan §9.2, §13.6; `FA-INV-05.by-reference-downgrade`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExternalEvidenceDependency {
    pub document_oid: fa_model::Oid,
    pub doc_commit: [u8; 32],
    pub store: u16,
}

/// Completeness grade of a report certificate's evidence closure (plan §9.2,
/// §13.6; `FA-INV-05.by-reference-downgrade`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompletenessGrade {
    /// Every cited document in the report's dependent closure is retained
    /// inside the journal or governed by `RetainCanonicalBytes`.
    Full,
    /// At least one cited `Storage::External` document in the report's
    /// dependent closure is governed by an attested `ByReferenceOnly` external
    /// evidence policy; complete evidence verification requires supplying the
    /// listed external artifacts matching their recorded commitments.
    VerifiableIfArtifactsSupplied {
        policy_control: VId,
        policy_digest: [u8; 32],
        accepted_by: VId,
        external_documents: Vec<ExternalEvidenceDependency>,
    },
}

impl CompletenessGrade {
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Full => "Full",
            Self::VerifiableIfArtifactsSupplied { .. } => "VerifiableIfArtifactsSupplied",
        }
    }

    #[must_use]
    pub const fn is_full(&self) -> bool {
        matches!(self, Self::Full)
    }

    #[must_use]
    pub fn is_canonical(&self) -> bool {
        match self {
            Self::Full => true,
            Self::VerifiableIfArtifactsSupplied {
                external_documents, ..
            } => {
                !external_documents.is_empty()
                    && external_documents.len() <= MAX_EXTERNAL_EVIDENCE_DEPENDENCIES
                    && external_documents.windows(2).all(|w| w[0] < w[1])
                    && external_documents.iter().all(|dep| dep.store > 0)
            }
        }
    }

    fn write(&self, w: &mut Writer) {
        match self {
            Self::Full => {
                w.u8(0);
            }
            Self::VerifiableIfArtifactsSupplied {
                policy_control,
                policy_digest,
                accepted_by,
                external_documents,
            } => {
                w.u8(1)
                    .u128(policy_control.0)
                    .fixed(policy_digest)
                    .u128(accepted_by.0)
                    .list(external_documents, |w, dep| {
                        w.fixed(&dep.document_oid.0)
                            .fixed(&dep.doc_commit)
                            .u16(dep.store);
                    });
            }
        }
    }

    fn read_downgraded(r: &mut Reader<'_>) -> Result<Self, fa_model::DecodeError> {
        let tag = r.u8("certificate.completeness_grade")?;
        if tag != 1 {
            return Err(r.bad_tag("certificate.completeness_grade", tag));
        }
        let policy_control = VId(r.u128("certificate.completeness.policy_control")?);
        let policy_digest = r.fixed("certificate.completeness.policy_digest")?;
        let accepted_by = VId(r.u128("certificate.completeness.accepted_by")?);
        let external_documents = r.list(
            MAX_EXTERNAL_EVIDENCE_DEPENDENCIES,
            "certificate.completeness.external_documents",
            |r| {
                let document_oid = fa_model::Oid(r.fixed("certificate.completeness.document_oid")?);
                let doc_commit = r.fixed("certificate.completeness.doc_commit")?;
                let store = r.u16("certificate.completeness.store")?;
                if store == 0 {
                    return Err(r.invalid("certificate.completeness.store"));
                }
                Ok(ExternalEvidenceDependency {
                    document_oid,
                    doc_commit,
                    store,
                })
            },
        )?;
        let grade = Self::VerifiableIfArtifactsSupplied {
            policy_control,
            policy_digest,
            accepted_by,
            external_documents,
        };
        if !grade.is_canonical() {
            return Err(r.invalid("canonical downgraded completeness grade"));
        }
        Ok(grade)
    }
}

/// A versioned content-addressed certificate. Its digest covers all fields
/// except itself; decoding and replay both verify that commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportCertificate {
    pub book_id: Id128,
    pub branch_id: Id128,
    pub known_at: CommitSeq,
    /// Present only for a read selected by an instant. Sequence-selected v1
    /// certificates retain their original bytes and digest domain.
    pub time_selection: Option<fa_journal::InstantSelection>,
    pub selection: ReportSelection,
    pub registry_digest: [u8; 32],
    pub journal_root: [u8; 32],
    pub journal_leaves: u64,
    pub inputs: Vec<NativeResultCertificate>,
    pub output: Vec<u8>,
    pub output_digest: [u8; 32],
    /// Evidence-closure completeness grade (plan §9.2, §13.6;
    /// `FA-INV-05.by-reference-downgrade`). `Full` keeps the exact original
    /// v1..=v15 encoding; `VerifiableIfArtifactsSupplied` binds the attested
    /// policy and external document dependencies under v16.
    pub completeness_grade: CompletenessGrade,
    pub digest: [u8; 32],
}

#[cfg(test)]
impl ReportCertificate {
    /// The same certificate sealed under another registry closure, as an
    /// executable with other registries would have produced it (fa-t8gk).
    pub(crate) fn resealed_under(&self, closure: [u8; 32]) -> Self {
        let mut certificate = self.clone();
        certificate.registry_digest = closure;
        certificate.digest = digest(
            certificate.format(),
            &certificate
                .body_bytes()
                .expect("a decoded certificate encodes"),
        );
        certificate
    }

    /// The v1 raw-text closure a certificate retained before fa-t8gk carries.
    pub(crate) fn legacy_registry_closure(&self) -> [u8; 32] {
        legacy_registry_digest(&self.selection)
    }

    /// The pre-narrowing 8/9-registry v2 canonical closure a certificate
    /// retained before fa-t8gk narrowed the bound registry set carries.
    pub(crate) fn legacy_v2_registry_closure(&self) -> [u8; 32] {
        legacy_v2_registry_digest(&self.selection).expect("embedded registries parse canonically")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedTrialBalance {
    pub report: TrialBalance,
    pub certificate: ReportCertificate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedReport {
    pub report: ReportOutput,
    pub certificate: ReportCertificate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateSupersedingCase {
    /// The immutable case ordinal in this book.
    pub ordinal: u32,
    pub kind: fa_journal::CaseKind,
    /// The attested Disclosure document's content address, once disclosed.
    pub disclosure_document: Option<fa_model::Oid>,
    /// Public entry digest of the journaled Disclose transition. This binds
    /// the disclosure event, not merely the document it cites.
    pub disclosure_digest: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertificateStatus {
    Current {
        checked_at: CommitSeq,
    },
    SupersededBy {
        checked_at: CommitSeq,
        later_entries: Vec<VId>,
        /// Cases whose posted members (or exact reversals of those members)
        /// occur among these relevant entries, ordered by case ordinal.
        cases: Vec<CertificateSupersedingCase>,
    },
}

fn invalid(why: impl Into<String>) -> Refusal {
    Refusal::new(
        code::CERTIFICATE_INVALID,
        exit::VERIFICATION,
        why,
        "plan §13.6 / FA-INV-11 (the certified closure and exact output must replay)",
        "recreate the certificate from the original book and selector; retain its certified history and registry versions",
    )
}

fn digest(domain: &[u8], value: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(domain);
    h.update(value);
    h.finalize().0
}

fn encoding(e: fa_model::EncodeError) -> BookError {
    fa_journal::KernelError::from(fa_model::EntryError::from(e)).into()
}

/// The registries every report fold reads, in commitment order (fa-t8gk).
/// Native-unit folds do not read post-time admissibility, limits or rounding
/// laws. Functional statements additionally bind the FX and rounding laws
/// used to verify their retained valuations. Symbol IDs are bound at genesis
/// (`Book.symbols_digest`, checked with additive-prefix compatibility in
/// `symbols_match_at`) and per query in `NativeResultCertificate`.
const REPORT_REGISTRIES: &[(&str, &str)] = &[
    (
        "account_types",
        include_str!("../../../registries/account_types.toml"),
    ),
    (
        "entry_classes",
        include_str!("../../../registries/entry_classes.toml"),
    ),
    ("units", include_str!("../../../registries/units.toml")),
    ("foundations", include_str!("../../../franken-stack.lock")),
];
/// The pre-narrowing 8-registry list retained certificates bound before
/// fa-t8gk narrowed `REPORT_REGISTRIES` to the registries each report reads.
const LEGACY_REPORT_REGISTRIES: &[(&str, &str)] = &[
    (
        "account_types",
        include_str!("../../../registries/account_types.toml"),
    ),
    (
        "admissibility",
        include_str!("../../../registries/admissibility.toml"),
    ),
    (
        "entry_classes",
        include_str!("../../../registries/entry_classes.toml"),
    ),
    // Raw v1 and canonical v2 report certificates committed this entire
    // document before report-specific registry profiles were introduced.
    // New close-run admission limits do not change those historical folds.
    (
        "limits",
        include_str!("certificate/legacy_report_limits.toml"),
    ),
    (
        "rounding_laws",
        include_str!("../../../registries/rounding_laws.toml"),
    ),
    ("symbols", include_str!("../../../registries/symbols.toml")),
    ("units", GENESIS_UNITS_SOURCE),
    ("foundations", include_str!("../../../franken-stack.lock")),
];
/// Balance-explanation rendering resolves committed supersession reason codes
/// through `reason_codes.toml`; trial balances, open items, and statements do not.
const REASON_CODES: (&str, &str) = (
    "reason_codes",
    include_str!("../../../registries/reason_codes.toml"),
);

fn report_registries(selection: &ReportSelection) -> Vec<(&'static str, &'static str)> {
    let mut sources = REPORT_REGISTRIES.to_vec();
    if let ReportSelection::CustomStatement(selected) = selection {
        if selected.functional {
            sources.push(("fx_laws", include_str!("../../../registries/fx_laws.toml")));
        }
        sources.push((
            "rounding_laws",
            include_str!("../../../registries/rounding_laws.toml"),
        ));
    }
    if matches!(selection, ReportSelection::ExplainBalance { .. }) {
        sources.push(REASON_CODES);
    }
    if matches!(
        selection,
        ReportSelection::FunctionalStatement(_)
            | ReportSelection::FunctionalTrialBalance(_)
            | ReportSelection::FunctionalDimensionTrialBalance { .. }
    ) {
        sources.extend([
            ("fx_laws", include_str!("../../../registries/fx_laws.toml")),
            (
                "rounding_laws",
                include_str!("../../../registries/rounding_laws.toml"),
            ),
        ]);
    }
    // Account roles select the run's accounts, and the NCI rounds under a
    // registered law.
    if matches!(
        selection,
        ReportSelection::Consolidation { .. }
            | ReportSelection::FunctionalConsolidation { .. }
            | ReportSelection::DeclaredConsolidation { .. }
            | ReportSelection::DeclaredFunctionalConsolidation { .. }
            | ReportSelection::DeclaredConsolidationRange(_)
            | ReportSelection::DeclaredFunctionalConsolidationRange(_)
    ) {
        sources.push((
            "account_roles",
            include_str!("../../../registries/account_roles.toml"),
        ));
        if selection.uses_functional_valuations() {
            sources.push(("fx_laws", include_str!("../../../registries/fx_laws.toml")));
        }
        sources.push((
            "rounding_laws",
            include_str!("../../../registries/rounding_laws.toml"),
        ));
    }
    sources
}

// The table journaled at genesis defines the unit universe in a report. Keep
// the exact source for books created before the resource units were appended.
const GENESIS_UNITS_SOURCE: &str = include_str!("certificate/units_genesis.toml");

fn uses_original_units(units: &fa_money::UnitRegistry) -> bool {
    // Bind the genesis table first: its iterator borrows it, and a temporary
    // in the tail expression would be dropped while that borrow is live.
    let genesis = fa_money::UnitRegistry::with_defaults();
    units.len() == 13 && units.iter().eq(genesis.iter())
}

/// Whether `units` is a strictly append-only journaled extension of either the
/// 13-unit genesis table or the current embedded unit registry (plan §4.4,
/// `FA-INV-02.unit-version`, `fa-thp`). A subset or mutated genesis/embedded
/// prefix returns `false` so `offline_report_registries` keeps refusing it as
/// `SCOPE_UNSUPPORTED`.
fn is_valid_evolved_units(units: &fa_money::UnitRegistry) -> bool {
    let embedded = fa_money::UnitRegistry::embedded();
    if embedded
        .as_ref()
        .is_ok_and(|base| units.iter().eq(base.iter()))
    {
        return false;
    }
    let matches_prefix = |base: &fa_money::UnitRegistry| {
        units.len() > base.len() && units.iter().take(base.len()).eq(base.iter())
    };
    let genesis = fa_money::UnitRegistry::with_defaults();
    let base_ok = matches_prefix(&genesis) || embedded.as_ref().is_ok_and(matches_prefix);
    if !base_ok || units.len() > 4096 {
        return false;
    }
    let mut seen = BTreeSet::new();
    for (index, (id, unit)) in units.iter().enumerate() {
        if usize::try_from(id.0).ok() != Some(index)
            || !fa_registry::is_valid_unit_code(&unit.code)
            || unit.scale > 38
            || !seen.insert((unit.code.as_str(), unit.version))
        {
            return false;
        }
    }
    true
}

fn escape_toml_basic_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

/// Deterministically render an evolved `UnitRegistry` as a canonical `units`
/// TOML document compatible with `fa_registry::parse_units`, `RegistryEpoch`,
/// and standalone `fa-verify`.
fn render_units_toml(units: &fa_money::UnitRegistry) -> String {
    use std::fmt::Write as _;

    let mut out = String::from("schema_version = 1\n");
    for (id, unit) in units.iter() {
        let (kind, iso4217) = match unit.kind {
            fa_money::UnitKind::Currency { iso4217 } => ("currency", Some(iso4217)),
            fa_money::UnitKind::Commodity => ("commodity", None),
            fa_money::UnitKind::Share => ("share", None),
            fa_money::UnitKind::Time => ("time", None),
            fa_money::UnitKind::Count => ("count", None),
            fa_money::UnitKind::Custom => ("custom", None),
        };
        let _ = write!(
            out,
            "\n[[unit]]\nid = {}\ncode = \"{}\"\nversion = {}\nscale = {}\nkind = \"{kind}\"\n",
            id.0,
            escape_toml_basic_string(&unit.code),
            unit.version,
            unit.scale,
        );
        if let Some(iso) = iso4217 {
            let _ = writeln!(out, "iso4217 = {iso}");
        }
        let _ = writeln!(out, "rounding_default = {}", unit.rounding_default.id());
        if unit.allows_single_sided() {
            out.push_str("balance_policy = \"single_sided\"\n");
        }
    }
    out
}

fn report_registries_for_book(
    selection: &ReportSelection,
    units: &fa_money::UnitRegistry,
) -> Vec<(&'static str, std::borrow::Cow<'static, str>)> {
    let mut sources: Vec<(&'static str, std::borrow::Cow<'static, str>)> =
        report_registries(selection)
            .into_iter()
            .map(|(name, text)| (name, std::borrow::Cow::Borrowed(text)))
            .collect();
    if uses_original_units(units) {
        for (name, source) in &mut sources {
            if *name == "units" {
                *source = std::borrow::Cow::Borrowed(GENESIS_UNITS_SOURCE);
            }
        }
    } else if is_valid_evolved_units(units) {
        let rendered = render_units_toml(units);
        for (name, source) in &mut sources {
            if *name == "units" {
                *source = std::borrow::Cow::Owned(rendered.clone());
            }
        }
    }
    sources
}

fn book_report_registry_digest(
    selection: &ReportSelection,
    units: &fa_money::UnitRegistry,
) -> Result<[u8; 32], Refusal> {
    let sources = report_registries_for_book(selection, units);
    let refs: Vec<(&str, &str)> = sources
        .iter()
        .map(|(name, text)| (*name, text.as_ref()))
        .collect();
    canonical_closure(b"fa:report-registry-closure:v2", &refs)
}

fn legacy_report_registries(selection: &ReportSelection) -> Vec<(&'static str, &'static str)> {
    let mut sources = LEGACY_REPORT_REGISTRIES.to_vec();
    if !matches!(selection, ReportSelection::TrialBalance(_)) {
        sources.push(REASON_CODES);
    }
    sources
}

/// The kiting detector added only this registered suffix to limits. These
/// budgets never enter an older native report fold, but pre-narrowing report
/// certificates committed the entire file, including its original raw text.
/// Retain that exact source epoch, without accepting arbitrary removed rows.
fn pre_kiting_legacy_report_registries(
    selection: &ReportSelection,
) -> Result<Vec<(&'static str, &'static str)>, Refusal> {
    const BOUNDARY: &str =
        "\n# graph.kiting v1 registry epoch begins here; preserve the preceding raw closure.\n";
    const SUFFIX: &str = r#"[[limit]]
name = "max_kiting_transfers"
value = 100000
[[limit]]
name = "max_kiting_findings"
value = 10000
[[limit]]
name = "max_kiting_finding_bytes"
value = 16777216
[[limit]]
name = "max_kiting_instrument_bytes"
value = 256
"#;
    let mut sources = legacy_report_registries(selection);
    let (_, limits) = sources
        .iter_mut()
        .find(|(name, _)| *name == "limits")
        .ok_or_else(|| invalid("the legacy report limits registry is unavailable"))?;
    let text = *limits;
    if text.matches(BOUNDARY).count() != 1 {
        return Err(invalid(
            "the pre-kiting report limits registry is unavailable",
        ));
    }
    let (previous, suffix) = text
        .split_once(BOUNDARY)
        .ok_or_else(|| invalid("the pre-kiting report limits registry is unavailable"))?;
    let parse = |source| {
        fa_registry::toml::parse(source)
            .map_err(|error| invalid(format!("retained report limits: {error}")))
    };
    if parse(suffix)? != parse(SUFFIX)? {
        return Err(invalid(
            "the kiting limits suffix differs from its published epoch",
        ));
    }
    *limits = previous;
    Ok(sources)
}

/// The digest of one registry's parsed canonical content (bead fa-t8gk):
/// comments and layout never reach it, and every key and value does.
pub(crate) fn canonical_registry_digest(name: &str, text: &str) -> Result<[u8; 32], Refusal> {
    let document = fa_registry::toml::parse(text)
        .map_err(|e| invalid(format!("embedded registry {name} does not parse: {e}")))?;
    Ok(digest(
        b"fa:registry-canonical-digest:v1",
        &document.canonical_bytes(),
    ))
}

/// Registry identities are explicit inputs, not inferred from the executable's
/// version. A changed law or native engine pin requires the original environment
/// to replay this version; it cannot silently substitute new semantics. The v2
/// closure commits to each read registry's canonical content, so a comment or
/// layout edit, or an edit to a registry the report does not read, leaves the
/// certificate and its replay unchanged (bead fa-t8gk).
pub(crate) fn registry_digest(selection: &ReportSelection) -> Result<[u8; 32], Refusal> {
    canonical_closure(
        b"fa:report-registry-closure:v2",
        &report_registries(selection),
    )
}

/// The registry-bearing native profiles, including dimension slices, a summary
/// trial balance's stock/activity source and the closing-stock source inside a roll-forward.
/// Outer-certificate routing determines which composed reports require these
/// registries; bare trial-balance bundle routing remains unchanged.
fn offline_registry_profile(certificate: &ReportCertificate) -> bool {
    matches!(
        &certificate.selection,
        ReportSelection::Statement(_)
            | ReportSelection::DimensionTrialBalance { .. }
            | ReportSelection::OpenItems { .. }
            | ReportSelection::ExplainBalance { .. }
    ) || (certificate.branch_id == Id128::TRUNK
        && (matches!(
            &certificate.selection,
            ReportSelection::Consolidation { .. }
                | ReportSelection::FunctionalConsolidation { .. }
                | ReportSelection::DeclaredConsolidation { .. }
                | ReportSelection::DeclaredFunctionalConsolidation { .. }
                | ReportSelection::DeclaredConsolidationRange(_)
                | ReportSelection::DeclaredFunctionalConsolidationRange(_)
                | ReportSelection::FunctionalTrialBalance(_)
                | ReportSelection::FunctionalDimensionTrialBalance { .. }
                | ReportSelection::FunctionalStatement(_)
        ) || (certificate.time_selection.is_none()
            && matches!(
                &certificate.selection,
                ReportSelection::TrialBalance(_)
                    | ReportSelection::CustomStatement(_)
                    | ReportSelection::RegulatorySchedule(_)
            ))))
}

/// Canonical registry inputs carried by native statements, dimension slices,
/// open items, explanations, regulatory schedules and sequence-selected native
/// trial-balance sources for summaries and roll-forwards.
/// The closure must be the one this certificate actually names. A historical
/// or custom book unit table cannot be replaced by the executable's defaults:
/// native statements render zero-valued lines for every book unit as well.
pub(crate) fn offline_report_registries(
    certificate: &ReportCertificate,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<(String, Vec<u8>)>, Refusal> {
    if !offline_registry_profile(certificate) {
        return Err(invalid(
            "portable report registries require a native statement, dimension-filtered trial-balance, open-item, balance-explanation, sequence-selected native trial-balance, functional trial-balance or statement, sequence-selected custom or regulatory statement, or one-book consolidation certificate",
        ));
    }
    let sources = report_registries_for_book(&certificate.selection, units);
    let source_refs: Vec<(&str, &str)> = sources
        .iter()
        .map(|(name, text)| (*name, text.as_ref()))
        .collect();
    let current = canonical_closure(b"fa:report-registry-closure:v2", &source_refs)?;
    if certificate.registry_digest != current {
        return Err(registry_unavailable(
            "offline report certificate",
            &certificate.registry_digest,
            &current,
            &source_refs,
        ));
    }
    let declared = fa_money::UnitRegistry::embedded()
        .map_err(|error| invalid(format!("embedded unit registry cannot be loaded: {error}")))?;
    if !units.iter().eq(declared.iter())
        && !uses_original_units(units)
        && !is_valid_evolved_units(units)
    {
        return Err(Refusal::new(
            fa_notary::code::SCOPE_UNSUPPORTED,
            exit::REFUSAL,
            "the book's exact unit definitions differ from the certificate's portable registry closure",
            "plan §13.6 / FA-INV-11 (every report input, including unit meanings, is bound)",
            "export this report from a book whose immutable unit table matches its retained registry epoch; do not substitute or renumber historical units",
        ));
    }
    sources
        .into_iter()
        .map(|(name, text)| {
            let document = fa_registry::toml::parse(text.as_ref()).map_err(|error| {
                invalid(format!("embedded registry {name} does not parse: {error}"))
            })?;
            Ok((name.to_string(), document.canonical_bytes()))
        })
        .collect()
}

/// Export the original archived closure after a compatible executable upgrade.
/// The same interpreter checks used by replay apply before any registry bytes
/// leave the book; a current registry is never substituted for a saved epoch.
pub(crate) fn offline_report_registries_at<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    certificate: &ReportCertificate,
) -> Outcome<Vec<(String, Vec<u8>)>> {
    if !offline_registry_profile(certificate) {
        return Ok(Err(invalid(
            "portable report registries require a native statement, dimension-filtered trial-balance, open-item, balance-explanation, sequence-selected native trial-balance, functional trial-balance or statement, sequence-selected custom or regulatory statement, or one-book consolidation certificate",
        )));
    }
    let historical = match context_at(db, book, certificate.known_at) {
        Ok(historical) => historical,
        Err(error) => {
            return Ok(Err(invalid(format!(
                "the certified historical book context is unavailable: {error}"
            ))));
        }
    };
    let historical = historical.book();
    match registry_epoch::resolve(db, cx, historical, certificate)? {
        Ok(Some(epoch)) => Ok(epoch.offline_documents(&historical.units)),
        Ok(None)
            if matches!(
                &certificate.selection,
                ReportSelection::ExplainBalance { .. }
            ) =>
        {
            Ok(Err(Refusal::new(
                code::CERTIFICATE_REGISTRY_UNAVAILABLE,
                exit::ENVIRONMENT,
                "portable balance explanations require their original retained reason-code registry epoch",
                "plan §13.6 (every displayed reason is bound to its original source registry)",
                "retain the certificate with its original registry sources before exporting it; never substitute a newer reason-code registry",
            )))
        }
        Ok(None) => Ok(offline_report_registries(certificate, &historical.units)),
        Err(refusal) => Ok(Err(refusal)),
    }
}

/// A displayed supersession code must resolve in the same immutable reason
/// source that travels with the explanation. Native replay proves the literal
/// code, but older committed histories may contain codes outside this profile.
pub(crate) fn check_explanation_reasons_at<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    certificate: &ReportCertificate,
    explanation: &BalanceExplanation,
) -> Outcome<()> {
    let historical = match context_at(db, book, certificate.known_at) {
        Ok(historical) => historical,
        Err(error) => {
            return Ok(Err(invalid(format!(
                "the certified historical book context is unavailable: {error}"
            ))));
        }
    };
    match registry_epoch::resolve(db, cx, historical.book(), certificate)? {
        Ok(Some(epoch)) => Ok(epoch.check_explanation_reasons(explanation)),
        Ok(None) => Ok(Err(Refusal::new(
            code::CERTIFICATE_REGISTRY_UNAVAILABLE,
            exit::ENVIRONMENT,
            "the explanation's original reason-code source is not retained",
            "plan §13.6 (each displayed reason requires its authenticated original meaning)",
            "retain the certificate with its original five-source registry epoch before export",
        ))),
        Err(refusal) => Ok(Err(refusal)),
    }
}

/// The v5 registry closure before the additive retained-carrying close law.
/// Every original law and every other registry remains bound byte-for-byte
/// canonically. This is usable only for prefixes whose valuations use those
/// original laws; it cannot authorize an entry under the omitted law.
fn pre_carrying_registry_digest(selection: &ReportSelection) -> Result<[u8; 32], Refusal> {
    let leaves = report_registries(selection)
        .into_iter()
        .map(|(name, text)| {
            if name == "units" {
                return Ok((name, canonical_registry_digest(name, GENESIS_UNITS_SOURCE)?));
            }
            if name != "fx_laws" {
                return Ok((name, canonical_registry_digest(name, text)?));
            }
            let mut document = fa_registry::toml::parse(text)
                .map_err(|e| invalid(format!("embedded registry {name} does not parse: {e}")))?;
            let laws = document
                .arrays
                .get_mut("law")
                .ok_or_else(|| invalid("embedded FX registry has no law rows"))?;
            let index = laws
                .iter()
                .position(|row| {
                    row.get("id").and_then(fa_registry::toml::Value::as_int) == Some(8)
                        && row
                            .get("version")
                            .and_then(fa_registry::toml::Value::as_int)
                            == Some(1)
                        && row.get("code").and_then(fa_registry::toml::Value::as_str)
                            == Some("year_end_close_carrying")
                })
                .ok_or_else(|| {
                    invalid("embedded FX registry has no retained-carrying close law")
                })?;
            laws.remove(index);
            Ok((
                name,
                digest(
                    b"fa:registry-canonical-digest:v1",
                    &document.canonical_bytes(),
                ),
            ))
        })
        .collect::<Result<Vec<_>, Refusal>>()?;
    Ok(registry_closure(b"fa:report-registry-closure:v2", &leaves))
}

fn pre_carrying_registry_covers(proposal: &fa_model::EntryPayload) -> bool {
    proposal.base_totals.as_ref().is_none_or(|totals| {
        fa_journal::fx::FxLawId::from_oid(&totals.fx_law_oid)
            .is_some_and(|law| (1..=7).contains(&law.id()))
    })
}

/// The pre-narrowing 8/9-registry v2 closure, kept so certificates retained
/// before fa-t8gk narrowed the bound registry set still replay while those
/// registries' canonical content is unchanged.
fn legacy_v2_registry_digest(selection: &ReportSelection) -> Result<[u8; 32], Refusal> {
    canonical_closure(
        b"fa:report-registry-closure:v2",
        &legacy_report_registries(selection),
    )
}

/// The v1 closure over raw file text, comments included. New certificates
/// never carry it; it is kept only so certificates retained before fa-t8gk
/// still replay while their registry text is unchanged.
fn legacy_registry_digest(selection: &ReportSelection) -> [u8; 32] {
    raw_report_registry_digest(&legacy_report_registries(selection))
}

fn raw_report_registry_digest(sources: &[(&str, &str)]) -> [u8; 32] {
    let leaves: Vec<(&str, [u8; 32])> = sources
        .iter()
        .map(|(name, text)| (*name, digest(b"fa:report-registry:v1", text.as_bytes())))
        .collect();
    registry_closure(b"fa:report-registry-closure:v1", &leaves)
}

fn legacy_registry_supported(
    selection: &ReportSelection,
    recorded: &[u8; 32],
) -> Result<bool, Refusal> {
    if *recorded == legacy_v2_registry_digest(selection)?
        || *recorded == legacy_registry_digest(selection)
    {
        return Ok(true);
    }
    let previous = pre_kiting_legacy_report_registries(selection)?;
    Ok(
        *recorded == canonical_closure(b"fa:report-registry-closure:v2", &previous)?
            || *recorded == raw_report_registry_digest(&previous),
    )
}

/// The closure over each named registry's canonical digest.
pub(crate) fn canonical_closure(
    domain: &[u8],
    sources: &[(&str, &str)],
) -> Result<[u8; 32], Refusal> {
    let leaves = sources
        .iter()
        .map(|(name, text)| Ok((*name, canonical_registry_digest(name, text)?)))
        .collect::<Result<Vec<_>, Refusal>>()?;
    Ok(registry_closure(domain, &leaves))
}

fn registry_closure(domain: &[u8], leaves: &[(&str, [u8; 32])]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(domain);
    for (name, leaf) in leaves {
        h.update(name.as_bytes());
        h.update(&[0]);
        h.update(leaf);
    }
    h.finalize().0
}

/// A certificate whose registry closure this executable does not carry: the
/// certificate may be sound, but replaying it needs its own registries.
pub(crate) fn registry_unavailable(
    what: &str,
    recorded: &[u8; 32],
    current: &[u8; 32],
    registries: &[(&str, &str)],
) -> Refusal {
    let names: Vec<&str> = registries.iter().map(|(name, _)| *name).collect();
    Refusal::new(
        code::CERTIFICATE_REGISTRY_UNAVAILABLE,
        exit::ENVIRONMENT,
        format!(
            "the {what} binds registry closure {} but this executable's closure over {} is {}; a registry's content differs",
            hex(recorded),
            names.join(", "),
            hex(current),
        ),
        "plan §13.6 / FA-INV-11 (a certificate binds the canonical content of the registries it was computed under)",
        "replay with the fa executable whose registries produced the certificate, or recreate the certificate under this executable's registries",
    )
}

pub(crate) fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn statements(at: CommitSeq, selection: &ReportSelection) -> Vec<String> {
    let mut statements: Vec<_> = INPUTS
        .iter()
        .map(|(kind, fields)| {
            let projections: String = fields
                .split(',')
                .map(|field| format!(",n.{field}"))
                .collect();
            format!(
                "MATCH (n:{kind}) FOR SYSTEM_TIME AS OF SEQ {} RETURN n{projections} ORDER BY n",
                at.0
            )
        })
        .collect();
    if selection.uses_functional_valuations() {
        // Restrict the payload closure to Rate documents. Unrelated documents
        // can require additional disclosure authority (for example bank data).
        // Every cited OID and the Rate mirror are independently bound below.
        statements.push(format!(
            "MATCH (n:Document) FOR SYSTEM_TIME AS OF SEQ {} WHERE n.code = 'Rate' RETURN n,n._fa_payload,n._fa_digest,n.book_id,n.code ORDER BY n",
            at.0
        ));
    }
    if let Some(id) = selection.bound_dimension_id() {
        // Only the selected dimension's values: their declared parents decide
        // which tagged legs the report folds. A company selection binds the
        // company values; party values carry another id and stay out.
        statements.push(format!(
            "MATCH (n:DimensionValue) FOR SYSTEM_TIME AS OF SEQ {} WHERE n.dimension_id = {} RETURN n,n._fa_payload,n.dimension_id ORDER BY n",
            at.0, id
        ));
    }
    if let ReportSelection::CustomStatement(selected) = selection {
        statements.push(format!(
            "MATCH (n:StatementDefinition) FOR SYSTEM_TIME AS OF SEQ {} RETURN n,n._fa_payload,n._fa_digest,n.book_id ORDER BY n",
            at.0
        ));
        statements.push(format!(
            "MATCH (n:Approval) FOR SYSTEM_TIME AS OF SEQ {} RETURN n,n._fa_payload ORDER BY n",
            selected.activated_at.0
        ));
        statements.push(format!(
            "MATCH (n:Book) FOR SYSTEM_TIME AS OF SEQ {} RETURN n,n.security_policy_epoch ORDER BY n",
            selected.activated_at.0
        ));
        let before = selected.activated_at.0.saturating_sub(1);
        statements.push(format!(
            "MATCH (n:Account) FOR SYSTEM_TIME AS OF SEQ {before} RETURN n,n.code,n.name,n.account_type,n.normal_balance,n.posting,n.unit_policy,n.lower_bound,n.upper_bound,n.limit_scope,n._fa_payload,n.book_id ORDER BY n"
        ));
        statements.push(format!(
            "MATCH (n:Book) FOR SYSTEM_TIME AS OF SEQ {before} RETURN n,n._fa_payload,n.book_id ORDER BY n"
        ));
    }
    statements
}

// Append the storage closure instead of inserting it into the original family
// selectors. Existing v1..v12 certificates retain their exact query order and
// wire bytes; certificates whose prefix has fragments also attest those bytes.
fn migration_fragment_statement(at: CommitSeq) -> String {
    format!(
        "MATCH (n:MigrationRunFragment) FOR SYSTEM_TIME AS OF SEQ {} RETURN n,n._fa_payload,n._fa_digest,n.book_id ORDER BY n",
        at.0
    )
}

fn migration_source_statements(at: CommitSeq) -> [String; 2] {
    ["MigrationSource", "MigrationSourceFragment"].map(|label| format!(
        "MATCH (n:{label}) FOR SYSTEM_TIME AS OF SEQ {} RETURN n,n._fa_payload,n._fa_digest,n.book_id ORDER BY n",
        at.0
    ))
}

fn entry_fragment_statement(at: CommitSeq) -> String {
    format!(
        "MATCH (n:EntryFragment) FOR SYSTEM_TIME AS OF SEQ {} RETURN n,n._fa_payload,n._fa_digest,n.book_id ORDER BY n",
        at.0
    )
}

fn migration_storage_statements_at<V: Vfs + Clone>(
    db: &Database<V>,
    at: CommitSeq,
) -> Result<Vec<String>, BookError> {
    let rows =
        fa_journal::op_witness::vertices_at(db, at).map_err(fa_journal::KernelError::from)?;
    let mut statements = Vec::new();
    if rows
        .iter()
        .any(|row| row.labels.contains(&label::MIGRATION_RUN_FRAGMENT))
    {
        statements.push(migration_fragment_statement(at));
    }
    if rows.iter().any(|row| {
        row.labels.contains(&label::MIGRATION_SOURCE)
            || row.labels.contains(&label::MIGRATION_SOURCE_FRAGMENT)
    }) {
        statements.extend(migration_source_statements(at));
    }
    if rows
        .iter()
        .any(|row| row.labels.contains(&label::ENTRY_FRAGMENT))
    {
        statements.push(entry_fragment_statement(at));
    }
    Ok(statements)
}

fn input_snapshot(at: CommitSeq, selection: &ReportSelection, index: usize) -> CommitSeq {
    if let ReportSelection::CustomStatement(selected) = selection {
        let custom_offset = INPUTS.len()
            + usize::from(selection.uses_functional_valuations())
            + usize::from(selection.bound_dimension_id().is_some());
        if index == custom_offset + 1 || index == custom_offset + 2 {
            return selected.activated_at;
        }
        if index == custom_offset + 3 || index == custom_offset + 4 {
            return CommitSeq(selected.activated_at.0.saturating_sub(1));
        }
    }
    at
}

/// Bounded native GQL execution limits shared by every certified-read
/// producer (`ReportCertificate`, `ProcedureCertificate`,
/// `AccessLogCertificate`, `ExternalFeedCertificate`; `fa-7mhm`, `fa-vdc`).
/// Exceeding any bound returns a typed `FA-REF-188` refusal (exit 3), never a
/// truncated certificate or an exit 5 foundation error.
pub(crate) const CERTIFIED_READ_MAX_RECORDS: u64 = 10_000_000;
pub(crate) const CERTIFIED_READ_MAX_ROWS: u64 = 1_000_000;
pub(crate) const CERTIFIED_READ_MAX_WORK_UNITS: u64 = 256 * 1024 * 1024;
pub(crate) const CERTIFIED_READ_MAX_SCRATCH_ENTRIES: u64 = 256 * 1024 * 1024;

pub(crate) const fn certified_read_policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(
        CERTIFIED_READ_MAX_RECORDS,
        CERTIFIED_READ_MAX_ROWS,
        CERTIFIED_READ_MAX_WORK_UNITS,
        CERTIFIED_READ_MAX_SCRATCH_ENTRIES,
    )
}

/// Unwrapped outcome of classifying a substrate [`fgdb::QueryError`] across
/// certified native reads and `fa query` executions.
pub(crate) enum CertifiedQueryFailure {
    Interrupted(Box<asupersync::error::Error>),
    Read(fgdb::ReadError),
    Other(fgdb::QueryError),
}

fn aggregate_read_error(
    error: fgdb_gql::GraphAggregateError<fgdb::GqlError>,
) -> Result<fgdb::ReadError, fgdb_gql::GraphAggregateError<fgdb::GqlError>> {
    match error {
        fgdb_gql::GraphAggregateError::Source(fgdb::GqlError::Read(read)) => Ok(read),
        fgdb_gql::GraphAggregateError::InputRelation(set) => {
            set_read_error(set).map_err(fgdb_gql::GraphAggregateError::InputRelation)
        }
        other => Err(other),
    }
}

fn set_read_error(
    error: fgdb_gql::GraphSetExecutionError<fgdb::GqlError>,
) -> Result<fgdb::ReadError, fgdb_gql::GraphSetExecutionError<fgdb::GqlError>> {
    match error {
        fgdb_gql::GraphSetExecutionError::Source(fgdb::GqlError::Read(read)) => Ok(read),
        fgdb_gql::GraphSetExecutionError::Aggregate(agg) => aggregate_read_error(*agg)
            .map_err(|agg| fgdb_gql::GraphSetExecutionError::Aggregate(Box::new(agg))),
        other => Err(other),
    }
}

/// Separate context cancellation (`Interrupted`) and substrate read/frontier
/// failures (`ReadError`, even when nested under `Refused`, `Pattern`,
/// `Aggregate`, or `Set`) from syntax/budget refusals so cancellation never
/// poses as a user query error (`FA-REF-188`) or opaque certified-read failure
/// (`fa-7mhm`, `fa-vdc`, `fa-5c1`).
pub(crate) fn classify_certified_query_error(error: fgdb::QueryError) -> CertifiedQueryFailure {
    use fgdb::QueryError;
    use fgdb_gql::GqlQueryError;

    match error {
        QueryError::Refused { facade, source } => match classify_certified_query_error(*source) {
            CertifiedQueryFailure::Other(inner) => {
                CertifiedQueryFailure::Other(QueryError::Refused {
                    facade,
                    source: Box::new(inner),
                })
            }
            classified => classified,
        },
        QueryError::Read(read) => CertifiedQueryFailure::Read(read),
        QueryError::Pattern(GqlQueryError::Interrupted(cancel))
        | QueryError::Aggregate(GqlQueryError::Interrupted(cancel))
        | QueryError::Set(GqlQueryError::Interrupted(cancel))
        | QueryError::Stream(GqlQueryError::Interrupted(cancel))
        | QueryError::EdgeStream(GqlQueryError::Interrupted(cancel))
        | QueryError::AggregateStream(GqlQueryError::Interrupted(cancel))
        | QueryError::EdgeAggregateStream(GqlQueryError::Interrupted(cancel)) => {
            CertifiedQueryFailure::Interrupted(cancel)
        }
        QueryError::TransactionPattern(inner) => match *inner {
            GqlQueryError::Interrupted(cancel) => CertifiedQueryFailure::Interrupted(cancel),
            other => CertifiedQueryFailure::Other(QueryError::TransactionPattern(Box::new(other))),
        },
        QueryError::TransactionAggregate(inner) => match *inner {
            GqlQueryError::Interrupted(cancel) => CertifiedQueryFailure::Interrupted(cancel),
            other => {
                CertifiedQueryFailure::Other(QueryError::TransactionAggregate(Box::new(other)))
            }
        },
        QueryError::TransactionSet(inner) => match *inner {
            GqlQueryError::Interrupted(cancel) => CertifiedQueryFailure::Interrupted(cancel),
            other => CertifiedQueryFailure::Other(QueryError::TransactionSet(Box::new(other))),
        },
        QueryError::Pattern(GqlQueryError::Source(fgdb::GqlError::Read(read))) => {
            CertifiedQueryFailure::Read(read)
        }
        QueryError::Aggregate(GqlQueryError::Source(agg)) => match aggregate_read_error(agg) {
            Ok(read) => CertifiedQueryFailure::Read(read),
            Err(agg) => {
                CertifiedQueryFailure::Other(QueryError::Aggregate(GqlQueryError::Source(agg)))
            }
        },
        QueryError::Set(GqlQueryError::Source(set)) => match set_read_error(set) {
            Ok(read) => CertifiedQueryFailure::Read(read),
            Err(set) => CertifiedQueryFailure::Other(QueryError::Set(GqlQueryError::Source(set))),
        },
        other => CertifiedQueryFailure::Other(other),
    }
}

pub(crate) fn execute_certified_bounded<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    statement: &str,
    query_policy: GqlQueryPolicy,
) -> Outcome<NativeResultCertificate> {
    match db.execute_certified(
        cx,
        statement,
        &GqlParameters::new(),
        book.symbols.clone(),
        query_policy,
    ) {
        Ok((_, certificate)) => Ok(Ok(certificate)),
        Err(error) => {
            if let Some(refusal) = crate::book::certified_read_budget_refusal(&error) {
                return Ok(Err(refusal));
            }
            match classify_certified_query_error(error) {
                CertifiedQueryFailure::Interrupted(cancel) => Err(BookError::Context(cancel)),
                CertifiedQueryFailure::Read(read) => {
                    Err(BookError::CertifiedRead(fgdb::QueryError::Read(read)))
                }
                CertifiedQueryFailure::Other(error) => Err(BookError::CertifiedRead(error)),
            }
        }
    }
}

/// Replay a certified native read while preserving cooperative cancellation.
/// Because `fgdb::Database::replay` flattens execution errors (including
/// `GqlQueryError::Interrupted`) into `ReplayRefusal::Execution { reason }`,
/// checking `cx.checkpoint()` before and on error ensures a cancelled replay
/// surfaces `BookError::Context` instead of a false `FA-REF-150` tamper alert.
pub(crate) fn replay_native<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    certificate: &NativeResultCertificate,
    params: &GqlParameters,
    symbols: impl fgdb_gql::GraphSymbolResolver,
    budget: GqlQueryPolicy,
) -> Result<Result<fgdb::QueryResult, fgdb::ReplayRefusal>, BookError> {
    cx.checkpoint().map_err(BookError::Context)?;
    match db.replay(cx, certificate, params, symbols, budget) {
        Ok(result) => Ok(Ok(result)),
        Err(error) => {
            cx.checkpoint().map_err(BookError::Context)?;
            Ok(Err(error))
        }
    }
}

fn policy() -> GqlQueryPolicy {
    certified_read_policy()
}

fn write_observation(w: &mut Writer, tick: &fa_time::TimeObservation) {
    w.u64(tick.recorded_at)
        .u64(tick.observed_utc_ns)
        .u8(tick.source)
        .bool(tick.monotonic_ok);
}

fn write_time_selection(w: &mut Writer, time: &fa_journal::InstantSelection) {
    let resolution = &time.resolution;
    w.u64(resolution.requested_utc_ns)
        .u64(resolution.frontier)
        .u64(resolution.resolved_seq);
    write_observation(w, &resolution.lower);
    w.opt(resolution.upper.as_ref(), write_observation)
        .u128(time.lower_entry.0)
        .opt(time.upper_entry.as_ref(), |w, vid| {
            w.u128(vid.0);
        });
}

fn parse_inner_version(tag: &[u8]) -> Option<u8> {
    if tag == CERTIFICATE_FORMAT {
        Some(1)
    } else if tag == INSTANT_CERTIFICATE_FORMAT {
        Some(2)
    } else if tag == REPORT_CERTIFICATE_FORMAT {
        Some(3)
    } else if tag == STATEMENT_CERTIFICATE_FORMAT {
        Some(4)
    } else if tag == FUNCTIONAL_STATEMENT_CERTIFICATE_FORMAT {
        Some(5)
    } else if tag == CONSOLIDATION_CERTIFICATE_FORMAT {
        Some(6)
    } else if tag == FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT {
        Some(7)
    } else if tag == DIMENSION_TRIAL_BALANCE_CERTIFICATE_FORMAT {
        Some(8)
    } else if tag == REGULATORY_SCHEDULE_CERTIFICATE_FORMAT {
        Some(9)
    } else if tag == FUNCTIONAL_TRIAL_BALANCE_CERTIFICATE_FORMAT {
        Some(10)
    } else if tag == CUSTOM_STATEMENT_CERTIFICATE_FORMAT {
        Some(11)
    } else if tag == FUNCTIONAL_CUSTOM_STATEMENT_CERTIFICATE_FORMAT {
        Some(12)
    } else if tag == FUNCTIONAL_DIMENSION_TRIAL_BALANCE_CERTIFICATE_FORMAT {
        Some(13)
    } else if tag == DECLARED_CONSOLIDATION_CERTIFICATE_FORMAT {
        Some(14)
    } else if tag == DECLARED_FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT {
        Some(15)
    } else if tag == DECLARED_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT {
        Some(17)
    } else if tag == DECLARED_FUNCTIONAL_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT {
        Some(18)
    } else {
        None
    }
}

impl ReportCertificate {
    fn inner_format(&self) -> &'static [u8] {
        match &self.selection {
            ReportSelection::TrialBalance(_) if self.time_selection.is_some() => {
                INSTANT_CERTIFICATE_FORMAT
            }
            ReportSelection::TrialBalance(_) => CERTIFICATE_FORMAT,
            ReportSelection::FunctionalTrialBalance(_) => {
                FUNCTIONAL_TRIAL_BALANCE_CERTIFICATE_FORMAT
            }
            ReportSelection::Statement(_) => STATEMENT_CERTIFICATE_FORMAT,
            ReportSelection::FunctionalStatement(_) => FUNCTIONAL_STATEMENT_CERTIFICATE_FORMAT,
            ReportSelection::Consolidation { .. } => CONSOLIDATION_CERTIFICATE_FORMAT,
            ReportSelection::FunctionalConsolidation { .. } => {
                FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT
            }
            ReportSelection::DeclaredConsolidation { .. } => {
                DECLARED_CONSOLIDATION_CERTIFICATE_FORMAT
            }
            ReportSelection::DeclaredFunctionalConsolidation { .. } => {
                DECLARED_FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT
            }
            ReportSelection::DeclaredConsolidationRange(_) => {
                DECLARED_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT
            }
            ReportSelection::DeclaredFunctionalConsolidationRange(_) => {
                DECLARED_FUNCTIONAL_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT
            }
            ReportSelection::DimensionTrialBalance { .. } => {
                DIMENSION_TRIAL_BALANCE_CERTIFICATE_FORMAT
            }
            ReportSelection::FunctionalDimensionTrialBalance { .. } => {
                FUNCTIONAL_DIMENSION_TRIAL_BALANCE_CERTIFICATE_FORMAT
            }
            ReportSelection::RegulatorySchedule(_) => REGULATORY_SCHEDULE_CERTIFICATE_FORMAT,
            ReportSelection::CustomStatement(selected) if selected.functional => {
                FUNCTIONAL_CUSTOM_STATEMENT_CERTIFICATE_FORMAT
            }
            ReportSelection::CustomStatement(_) => CUSTOM_STATEMENT_CERTIFICATE_FORMAT,
            _ => REPORT_CERTIFICATE_FORMAT,
        }
    }

    fn format(&self) -> &'static [u8] {
        if self.completeness_grade.is_full() {
            self.inner_format()
        } else {
            DOWNGRADED_CERTIFICATE_FORMAT
        }
    }

    #[must_use]
    pub const fn output_format(&self) -> &'static str {
        self.selection.output_format()
    }

    #[must_use]
    pub const fn completeness_grade(&self) -> &CompletenessGrade {
        &self.completeness_grade
    }

    fn body_bytes(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        let mut w = Writer::new();
        let inner = self.inner_format();
        let downgraded = !self.completeness_grade.is_full();
        w.fixed(self.format());
        if downgraded {
            w.bytes(inner);
        }
        w.str(REPLAY_SCOPE)
            .str(AUTHORITY)
            .str(self.output_format())
            .fixed(&self.book_id.0)
            .fixed(&self.branch_id.0)
            .u64(self.known_at.0);
        self.selection.write(&mut w)?;
        w.fixed(&self.registry_digest)
            .fixed(&self.journal_root)
            .u64(self.journal_leaves)
            .list(&self.inputs, |w, input| {
                w.bytes(&input.canonical_bytes());
            })
            .bytes(&self.output)
            .fixed(&self.output_digest);
        if inner == REPORT_CERTIFICATE_FORMAT
            || inner == STATEMENT_CERTIFICATE_FORMAT
            || inner == FUNCTIONAL_STATEMENT_CERTIFICATE_FORMAT
            || inner == CONSOLIDATION_CERTIFICATE_FORMAT
            || inner == FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT
            || inner == DIMENSION_TRIAL_BALANCE_CERTIFICATE_FORMAT
            || inner == REGULATORY_SCHEDULE_CERTIFICATE_FORMAT
            || inner == FUNCTIONAL_TRIAL_BALANCE_CERTIFICATE_FORMAT
            || inner == CUSTOM_STATEMENT_CERTIFICATE_FORMAT
            || inner == FUNCTIONAL_CUSTOM_STATEMENT_CERTIFICATE_FORMAT
            || inner == FUNCTIONAL_DIMENSION_TRIAL_BALANCE_CERTIFICATE_FORMAT
            || inner == DECLARED_CONSOLIDATION_CERTIFICATE_FORMAT
            || inner == DECLARED_FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT
            || inner == DECLARED_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT
            || inner == DECLARED_FUNCTIONAL_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT
        {
            w.opt(self.time_selection.as_ref(), write_time_selection);
        } else if let Some(time) = &self.time_selection {
            write_time_selection(&mut w, time);
        }
        if downgraded {
            self.completeness_grade.write(&mut w);
        }
        w.finish()
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        let mut body = self.body_bytes()?;
        body.extend_from_slice(&self.digest);
        Ok(body)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        if bytes.len() > MAX_CERTIFICATE_BYTES {
            return Err(invalid(
                "report certificate exceeds the 64 MiB format limit",
            ));
        }
        let decode = || -> Result<Self, fa_model::DecodeError> {
            let mut r = Reader::new(bytes);
            // V10 is the first two-digit version. V16 wraps any v1..=v15 format
            // with an explicit downgraded CompletenessGrade. Preserve every
            // earlier wire header and consume its exact length.
            let (downgraded, version) = if bytes.starts_with(DOWNGRADED_CERTIFICATE_FORMAT) {
                r.fixed::<{ DOWNGRADED_CERTIFICATE_FORMAT.len() }>("certificate format")?;
                let inner_tag = r.bytes(32, "downgraded inner certificate format")?;
                let Some(inner_version) = parse_inner_version(inner_tag) else {
                    return Err(r.invalid("downgraded inner certificate format"));
                };
                (true, inner_version)
            } else if bytes.starts_with(DECLARED_FUNCTIONAL_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT)
            {
                r.fixed::<{ DECLARED_FUNCTIONAL_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT.len() }>(
                    "certificate format",
                )?;
                (false, 18)
            } else if bytes.starts_with(DECLARED_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT) {
                r.fixed::<{ DECLARED_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT.len() }>(
                    "certificate format",
                )?;
                (false, 17)
            } else if bytes.starts_with(DECLARED_FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT) {
                r.fixed::<{ DECLARED_FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT.len() }>(
                    "certificate format",
                )?;
                (false, 15)
            } else if bytes.starts_with(DECLARED_CONSOLIDATION_CERTIFICATE_FORMAT) {
                r.fixed::<{ DECLARED_CONSOLIDATION_CERTIFICATE_FORMAT.len() }>(
                    "certificate format",
                )?;
                (false, 14)
            } else if bytes.starts_with(FUNCTIONAL_DIMENSION_TRIAL_BALANCE_CERTIFICATE_FORMAT) {
                r.fixed::<{ FUNCTIONAL_DIMENSION_TRIAL_BALANCE_CERTIFICATE_FORMAT.len() }>(
                    "certificate format",
                )?;
                (false, 13)
            } else if bytes.starts_with(FUNCTIONAL_CUSTOM_STATEMENT_CERTIFICATE_FORMAT) {
                r.fixed::<{ FUNCTIONAL_CUSTOM_STATEMENT_CERTIFICATE_FORMAT.len() }>(
                    "certificate format",
                )?;
                (false, 12)
            } else if bytes.starts_with(CUSTOM_STATEMENT_CERTIFICATE_FORMAT) {
                r.fixed::<{ CUSTOM_STATEMENT_CERTIFICATE_FORMAT.len() }>("certificate format")?;
                (false, 11)
            } else if bytes.starts_with(FUNCTIONAL_TRIAL_BALANCE_CERTIFICATE_FORMAT) {
                r.fixed::<{ FUNCTIONAL_TRIAL_BALANCE_CERTIFICATE_FORMAT.len() }>(
                    "certificate format",
                )?;
                (false, 10)
            } else {
                let format = r.fixed::<{ CERTIFICATE_FORMAT.len() }>("certificate format")?;
                let Some(v) = parse_inner_version(&format) else {
                    return Err(r.invalid("report certificate format"));
                };
                (false, v)
            };
            for (name, expected) in [("replay scope", REPLAY_SCOPE), ("authority", AUTHORITY)] {
                if r.str(64, name)? != expected {
                    return Err(r.invalid(name));
                }
            }
            let output_format = r.str(64, "output format")?;
            let book_id = Id128(r.fixed("book id")?);
            let branch_id = Id128(r.fixed("branch id")?);
            let known_at = CommitSeq(r.u64("known-at")?);
            let selection = ReportSelection::read(&mut r, version)?;
            if output_format != selection.output_format() {
                return Err(r.invalid("selected report output format"));
            }
            let registry_digest = r.fixed("registry closure")?;
            let journal_root = r.fixed("journal root")?;
            let journal_leaves = r.u64("journal leaves")?;
            let required_inputs = INPUTS.len()
                + usize::from(selection.uses_functional_valuations())
                + usize::from(selection.bound_dimension_id().is_some())
                + CUSTOM_STATEMENT_INPUTS
                    * usize::from(matches!(selection, ReportSelection::CustomStatement(_)));
            let count = r.count(required_inputs + 4, "native inputs")?;
            if count < required_inputs {
                return Err(r.invalid("complete native input closure"));
            }
            let mut inputs = Vec::new();
            for _ in 0..count {
                let input = r.bytes(MAX_NATIVE_BYTES, "native certificate")?;
                inputs.push(
                    NativeResultCertificate::decode(input)
                        .map_err(|_| r.invalid("native certificate"))?,
                );
            }
            let output = r.bytes(MAX_CERTIFICATE_BYTES, "report output")?.to_vec();
            let output_digest = r.fixed("output digest")?;
            let time_selection = match version {
                1 => None,
                2 => Some(fa_journal::InstantSelection::read(&mut r)?),
                _ => r.opt("TimeEvidence selection", fa_journal::InstantSelection::read)?,
            };
            let completeness_grade = if downgraded {
                CompletenessGrade::read_downgraded(&mut r)?
            } else {
                CompletenessGrade::Full
            };
            let digest = r.fixed("certificate digest")?;
            r.finish()?;
            Ok(Self {
                book_id,
                branch_id,
                known_at,
                time_selection,
                selection,
                registry_digest,
                journal_root,
                journal_leaves,
                inputs,
                output,
                output_digest,
                completeness_grade,
                digest,
            })
        };
        let certificate =
            decode().map_err(|e| invalid(format!("malformed report certificate: {e}")))?;
        certificate.validate()?;
        Ok(certificate)
    }

    fn validate(&self) -> Result<(), Refusal> {
        if self.branch_id != Id128::TRUNK
            || !self.selection.is_canonical()
            || !self.completeness_grade.is_canonical()
        {
            return Err(invalid(
                "unsupported branch, noncanonical report selector, or malformed completeness grade",
            ));
        }
        if let ReportSelection::CustomStatement(selected) = &self.selection
            && selected.activated_at > self.known_at
        {
            return Err(invalid(
                "statement activation is later than the report's known-at",
            ));
        }
        if let Some(time) = &self.time_selection
            && (!time.is_canonical() || time.resolution.resolved_seq != self.known_at.0)
        {
            return Err(invalid(
                "TimeEvidence brackets do not resolve to the certified sequence",
            ));
        }
        let mut expected = statements(self.known_at, &self.selection);
        // Each optional storage family has a fixed position and complete
        // selector. A count alone cannot distinguish an Entry fragment input
        // from a migration fragment input. Old inline-only bytes are unchanged.
        let migration_fragment = migration_fragment_statement(self.known_at);
        if self
            .inputs
            .get(expected.len())
            .is_some_and(|input| input.statement == migration_fragment)
        {
            expected.push(migration_fragment);
        }
        let migration_source = migration_source_statements(self.known_at);
        if self
            .inputs
            .get(expected.len())
            .is_some_and(|input| input.statement == migration_source[0])
        {
            expected.extend(migration_source);
        }
        let entry_fragment = entry_fragment_statement(self.known_at);
        if self
            .inputs
            .get(expected.len())
            .is_some_and(|input| input.statement == entry_fragment)
        {
            expected.push(entry_fragment);
        }
        if self.inputs.len() != expected.len()
            || self
                .inputs
                .iter()
                .zip(expected)
                .enumerate()
                .any(|(index, (input, statement))| {
                    input.statement != statement
                        || input.plan.snapshot_seq
                            != input_snapshot(self.known_at, &self.selection, index)
                })
        {
            return Err(invalid(
                "native input closure differs from the report's fixed historical selectors",
            ));
        }
        let mut identities = BTreeMap::new();
        for input in &self.inputs {
            if input.database_identity != self.inputs[0].database_identity
                || identities
                    .insert(input.plan.snapshot_seq, input.snapshot_identity)
                    .is_some_and(|identity| identity != input.snapshot_identity)
            {
                return Err(invalid(
                    "native inputs name different books or disagree on a selected snapshot identity",
                ));
            }
        }
        if digest(b"fa:report-output:v1", &self.output) != self.output_digest {
            return Err(invalid(
                "the certified output bytes do not match their digest",
            ));
        }
        let body = self.body_bytes().map_err(|e| invalid(e.to_string()))?;
        if body.len().saturating_add(32) > MAX_CERTIFICATE_BYTES
            || digest(self.format(), &body) != self.digest
        {
            return Err(invalid(
                "the report certificate's content digest does not match",
            ));
        }
        Ok(())
    }
}

pub(crate) fn certify<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    selection: TrialBalanceSelection,
    known_at: Option<CommitSeq>,
) -> Outcome<CertifiedTrialBalance> {
    Ok(certify_report(db, cx, book, selection.into(), known_at)?.and_then(certified_trial_balance))
}

pub(crate) fn certify_instant<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    selection: TrialBalanceSelection,
    requested_utc_ns: u64,
) -> Outcome<CertifiedTrialBalance> {
    Ok(
        certify_report_instant(db, cx, book, selection.into(), requested_utc_ns)?
            .and_then(certified_trial_balance),
    )
}

fn certified_trial_balance(report: CertifiedReport) -> Result<CertifiedTrialBalance, Refusal> {
    let CertifiedReport {
        report,
        certificate,
    } = report;
    match report {
        ReportOutput::TrialBalance(report) => Ok(CertifiedTrialBalance {
            report,
            certificate,
        }),
        _ => Err(invalid("the selected report is not a trial balance")),
    }
}

pub(crate) fn certify_report<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    selection: ReportSelection,
    known_at: Option<CommitSeq>,
) -> Outcome<CertifiedReport> {
    certify_selected(db, cx, book, selection, known_at, None)
}

pub(crate) fn certify_report_instant<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    selection: ReportSelection,
    requested_utc_ns: u64,
) -> Outcome<CertifiedReport> {
    let time = match fa_journal::resolve_instant_at(db, &cx.query(), book, requested_utc_ns, None)?
    {
        Ok(time) => time,
        Err(refusal) => return Ok(Err(refusal)),
    };
    certify_selected(
        db,
        cx,
        book,
        selection,
        Some(CommitSeq(time.resolution.resolved_seq)),
        Some(time),
    )
}

/// Historical book context reconstructed at one `CommitSeq` by [`context_at`].
///
/// Carries the exact `UnitRegistry` that existed at `at` (genesis plus every
/// journaled unit-evolution control committed at or before `at`) so historical
/// statement, consolidation, registry-epoch, and certificate reads never leak
/// units added or versioned after `at`.
#[must_use = "use the returned historical BookContext for reads at `at` so later unit registrations do not leak into historical reports"]
#[derive(Clone, Debug)]
pub(crate) struct HistoricalContext {
    book: BookContext,
}

impl HistoricalContext {
    pub(crate) fn book(&self) -> &BookContext {
        &self.book
    }

    pub(crate) fn units(&self) -> &fa_money::UnitRegistry {
        &self.book.units
    }
}

pub(crate) fn context_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<HistoricalContext, BookError> {
    let row = db
        .vertex_at(book_root(), at)
        .map_err(fa_journal::KernelError::from)?
        .filter(|row| row.labels.contains(&label::BOOK))
        .ok_or_else(|| {
            fa_registers::RegisterError::InvalidSelection(format!(
                "the book does not exist at sequence {}",
                at.0
            ))
        })?;
    let spec = BookSpec::decode(&bytes(
        &row,
        property::FA_PAYLOAD,
        "certified book payload",
    )?)?;
    if spec.book_id != book.book_id
        || spec.calendar != book.calendar
        || bytes(&row, property::BOOK_ID, "certified book id")? != book.book_id.0
        || !symbols_match_at(db, book, &row, at)?
    {
        return Err(fa_journal::KernelError::Corrupt(
            "report context differs from the book and calendar at its selected sequence".into(),
        )
        .into());
    }
    let unit_state = fa_journal::read_unit_evolution_at(db, book.book_id, &book.units, at)?;
    let historical_digest =
        fa_model::unit::unit_table_digest(&unit_state.units).map_err(encoding)?;
    if bytes(
        &row,
        property::UNIT_TABLE_DIGEST,
        "certified unit table digest",
    )? != historical_digest
    {
        return Err(fa_journal::KernelError::Corrupt(
            "report context differs from the book and calendar at its selected sequence".into(),
        )
        .into());
    }
    for (id, unit) in unit_state.units.iter() {
        if book.units.get(id) != Some(unit) {
            return Err(fa_journal::KernelError::Corrupt(format!(
                "registered unit {} differs from its certified historical definition",
                unit.code
            ))
            .into());
        }
    }
    let mut historical = book.clone();
    historical.units = unit_state.units;
    Ok(HistoricalContext { book: historical })
}

/// Whether reports of the book at `at` can be certified as far as its symbol
/// table goes: the check [`context_at`] makes, for `fa doctor`.
pub(crate) fn knows_symbol_table_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<bool, BookError> {
    match db
        .vertex_at(book_root(), at)
        .map_err(fa_journal::KernelError::from)?
    {
        Some(row) => symbols_match_at(db, book, &row, at),
        None => Ok(false),
    }
}

/// Additive label IDs do not reinterpret a prior binding. The retained
/// digest must nevertheless be the Book's original native creation value:
/// changing a newer book's mirror to a valid older prefix is corruption.
/// Mutable clock, security-policy and accumulator mirrors are deliberately
/// outside this immutable genesis projection.
fn symbols_match_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    selected: &fgdb::VertexRow,
    at: CommitSeq,
) -> Result<bool, BookError> {
    let retained = bytes(
        selected,
        property::SYMBOLS_DIGEST,
        "certified symbol digest",
    )?;
    let Ok(retained) = <[u8; 32]>::try_from(retained) else {
        return Ok(false);
    };
    if retained == book.symbols.digest().0 {
        return Ok(true);
    }
    if !book.symbols.matches_label_prefix_digest(Digest(retained)) {
        return Ok(false);
    }
    let Some(genesis) = fa_journal::scratch::source_genesis(db)? else {
        return Err(fa_journal::KernelError::Corrupt(
            "symbol compatibility requires the Book's retained native creation".into(),
        )
        .into());
    };
    if genesis > at || selected.retired_at.is_some_and(|retired| retired <= at) {
        return Ok(false);
    }
    let Some(before) = genesis.0.checked_sub(1) else {
        return Ok(false);
    };
    let mut history = db
        .delta_since(CommitSeq(before))
        .map_err(fa_journal::KernelError::from)?;
    let Some(batch) = history.next().filter(|batch| batch.commit_seq() == genesis) else {
        return Err(fa_journal::KernelError::Corrupt(
            "the Book's native creating commit is unavailable for symbol compatibility".into(),
        )
        .into());
    };
    let mut births = 0_u8;
    for coordinate in batch.coordinate_entries() {
        for delta in &coordinate.rows {
            let DeltaRow::CreateVertex {
                vid,
                birth_ordinal,
                labels,
                props,
                ..
            } = delta
            else {
                continue;
            };
            if *vid != book_root() {
                continue;
            }
            births = births.saturating_add(1);
            if *birth_ordinal != selected.birth_ordinal || labels != &selected.labels {
                return Ok(false);
            }
            for key in [
                property::FA_PAYLOAD,
                property::BOOK_ID,
                property::BASE_UNIT,
                property::CALENDAR_ID,
                property::SYMBOLS_DIGEST,
                property::UNIT_TABLE_DIGEST,
            ] {
                let original = props
                    .iter()
                    .find_map(|(candidate, value)| (*candidate == key).then_some(value))
                    .map(stored_scalar);
                if original.is_none() || original != fa_journal::rows::prop(selected, key) {
                    return Ok(false);
                }
            }
        }
    }
    Ok(births == 1)
}

#[cfg(test)]
mod context_tests;

fn certify_selected<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    selection: ReportSelection,
    known_at: Option<CommitSeq>,
    time_selection: Option<fa_journal::InstantSelection>,
) -> Outcome<CertifiedReport> {
    certify_selected_with_policy(
        db,
        cx,
        book,
        selection,
        known_at,
        time_selection,
        certified_read_policy(),
    )
}

fn certify_selected_with_policy<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    selection: ReportSelection,
    known_at: Option<CommitSeq>,
    time_selection: Option<fa_journal::InstantSelection>,
    query_policy: GqlQueryPolicy,
) -> Outcome<CertifiedReport> {
    let query = cx.query();
    query.checkpoint().map_err(BookError::Context)?;
    let selection = selection.normalize();
    let head = db.frontier().map_err(fa_journal::KernelError::from)?;
    let at = known_at.unwrap_or(head);
    if at > head {
        if selection.statement_columns().is_some() {
            return Ok(Err(crate::statements::invalid(format!(
                "statement known-at {} is beyond book head {}",
                at.0, head.0
            ))));
        }
        return Err(fa_registers::RegisterError::InvalidSelection(format!(
            "known-at sequence {} is beyond book head {}",
            at.0, head.0
        ))
        .into());
    }
    if !selection.is_canonical() {
        if selection.statement_columns().is_some() {
            return Ok(Err(crate::statements::invalid(
                "select nonempty, bounded statement periods",
            )));
        }
        return Err(fa_registers::RegisterError::InvalidSelection(
            "select a nonempty, bounded report selector".into(),
        )
        .into());
    }
    // Empty as-of/open-item folds must not certify a coordinate before genesis,
    // or fold with a calendar/units context that the native closure never read.
    let historical = context_at(db, book, at)?;
    let historical_book = historical.book();
    if selection.uses_functional_valuations()
        && let Err(refusal) = functional::verify_sources(db, cx, historical_book, at)?
    {
        return Ok(Err(refusal));
    }
    let report = match selection.report(db, &query, historical_book, at)? {
        Ok(report) => report,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if matches!(&report, ReportOutput::TrialBalance(report) if !report.is_balanced()) {
        return Ok(Err(invalid(
            "the journal trial balance is not balanced in every unit",
        )));
    }
    let mut inputs = Vec::new();
    let mut source_queries = statements(at, &selection);
    source_queries.extend(migration_storage_statements_at(db, at)?);
    for statement in source_queries {
        query.checkpoint().map_err(BookError::Context)?;
        let certificate =
            match execute_certified_bounded(db, &query, historical_book, &statement, query_policy)?
            {
                Ok(certificate) => certificate,
                Err(refusal) => return Ok(Err(refusal)),
            };
        inputs.push(certificate);
    }
    let journal = match Journal::read(db, historical_book, Some(at), None)? {
        Ok(journal) => journal,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if let Err(refusal) = unchanged_entries(db, &query, &journal)? {
        return Ok(Err(refusal));
    }
    let completeness_grade = evaluate_completeness_grade(
        db,
        &query,
        historical_book,
        &selection,
        &report,
        &journal,
        at,
    )?;
    let output = report.canonical_bytes().map_err(encoding)?;
    let mut certificate = ReportCertificate {
        book_id: historical_book.book_id,
        branch_id: Id128::TRUNK,
        known_at: at,
        time_selection,
        registry_digest: match book_report_registry_digest(&selection, historical.units()) {
            Ok(closure) => closure,
            Err(refusal) => return Ok(Err(refusal)),
        },
        selection,
        journal_root: journal.root(),
        journal_leaves: journal.len(),
        inputs,
        output_digest: digest(b"fa:report-output:v1", &output),
        output,
        completeness_grade,
        digest: [0; 32],
    };
    certificate.digest = digest(
        certificate.format(),
        &certificate.body_bytes().map_err(encoding)?,
    );
    if let Err(refusal) = certificate.validate() {
        return Ok(Err(refusal));
    }
    Ok(Ok(CertifiedReport {
        report,
        certificate,
    }))
}

/// A snapshot-only replay would overlook an in-place rewrite committed after
/// the certificate. The posting journal is immutable, so each certified entry
/// must still exist at HEAD with the same creating sequence and full bytes.
fn unchanged_entries<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    journal: &Journal,
) -> Outcome<()> {
    let observed_at = db.frontier().map_err(fa_journal::KernelError::from)?;
    for leaf in &journal.leaves {
        cx.checkpoint().map_err(BookError::Context)?;
        let Some(row) = db.vertex(leaf.vid).map_err(fa_journal::KernelError::from)? else {
            return Ok(Err(invalid(format!(
                "certified journal entry {:032x} was retired",
                leaf.vid.0
            ))));
        };
        if !row.labels.contains(&label::ENTRY)
            || row.created_at != leaf.envelope.commit_seq
            || fa_journal::entry_storage::payload_at(db, &row, observed_at)
                .ok()
                .as_deref()
                != Some(leaf.payload.as_slice())
            || bytes(&row, property::FA_DIGEST, "certified entry digest")
                .ok()
                .as_deref()
                != Some(leaf.envelope.record_digest.as_slice())
        {
            return Ok(Err(invalid(format!(
                "certified journal entry {:032x} was rewritten",
                leaf.vid.0
            ))));
        }
    }
    Ok(Ok(()))
}

pub(crate) fn replay<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    certificate: &ReportCertificate,
) -> Outcome<TrialBalance> {
    if !matches!(&certificate.selection, ReportSelection::TrialBalance(_)) {
        return Ok(Err(invalid(
            "the certificate's selected report is not a trial balance",
        )));
    }
    Ok(
        replay_report(db, cx, book, certificate)?.and_then(|report| match report {
            ReportOutput::TrialBalance(report) => Ok(report),
            _ => Err(invalid("the replayed report is not a trial balance")),
        }),
    )
}

pub(crate) fn replay_report<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    certificate: &ReportCertificate,
) -> Outcome<ReportOutput> {
    let query = cx.query();
    query.checkpoint().map_err(BookError::Context)?;
    if let Err(refusal) = certificate.validate() {
        return Ok(Err(refusal));
    }
    if certificate.book_id != book.book_id {
        return Ok(Err(invalid("the certificate belongs to a different book")));
    }
    // An original inline-only certificate remains replayable at its original
    // prefix. It cannot omit canonical storage fragments that already existed
    // at that prefix, even if an attacker recomputes its outer content digest.
    let mut required = statements(certificate.known_at, &certificate.selection);
    required.extend(migration_storage_statements_at(db, certificate.known_at)?);
    if certificate
        .inputs
        .iter()
        .map(|input| &input.statement)
        .ne(required.iter())
    {
        return Ok(Err(invalid(
            "native input closure omits canonical entry or migration storage at the certified prefix",
        )));
    }
    let historical = context_at(db, book, certificate.known_at);
    let registry_book = historical.as_ref().map_or(book, HistoricalContext::book);
    let current = match book_report_registry_digest(&certificate.selection, &registry_book.units) {
        Ok(closure) => closure,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let archived_epoch = match registry_epoch::resolve(db, &query, registry_book, certificate)? {
        Ok(epoch) => epoch,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let legacy_supported = if certificate.registry_digest != current && archived_epoch.is_none() {
        match legacy_registry_supported(&certificate.selection, &certificate.registry_digest) {
            Ok(supported) => supported,
            Err(refusal) => return Ok(Err(refusal)),
        }
    } else {
        false
    };
    let pre_carrying = if certificate.registry_digest != current
        && matches!(
            &certificate.selection,
            ReportSelection::FunctionalStatement(_)
        ) {
        match pre_carrying_registry_digest(&certificate.selection) {
            Ok(closure) => certificate.registry_digest == closure,
            Err(refusal) => return Ok(Err(refusal)),
        }
    } else {
        false
    };
    if certificate.registry_digest != current
        && archived_epoch.is_none()
        && !pre_carrying
        && (matches!(
            &certificate.selection,
            ReportSelection::FunctionalStatement(_)
                | ReportSelection::FunctionalTrialBalance(_)
                | ReportSelection::FunctionalDimensionTrialBalance { .. }
                | ReportSelection::Consolidation { .. }
                | ReportSelection::FunctionalConsolidation { .. }
                | ReportSelection::DeclaredConsolidation { .. }
                | ReportSelection::DeclaredFunctionalConsolidation { .. }
                | ReportSelection::DeclaredConsolidationRange(_)
                | ReportSelection::DeclaredFunctionalConsolidationRange(_)
                | ReportSelection::DimensionTrialBalance { .. }
                | ReportSelection::RegulatorySchedule(_)
                | ReportSelection::CustomStatement(_)
        ) || !legacy_supported)
    {
        return Ok(Err(registry_unavailable(
            "report certificate",
            &certificate.registry_digest,
            &current,
            &report_registries(&certificate.selection),
        )));
    }
    if let Some(expected) = &certificate.time_selection {
        // The later upper tick can lie after the report's sequence. Resolve
        // against the saved observed frontier, never today's HEAD, and verify
        // the retained tick payloads against their unchanged current records.
        let actual = match fa_journal::resolve_instant_at(
            db,
            &query,
            book,
            expected.resolution.requested_utc_ns,
            Some(CommitSeq(expected.resolution.frontier)),
        ) {
            Ok(Ok(actual)) => actual,
            Ok(Err(refusal)) => return Ok(Err(invalid(refusal.message))),
            Err(fa_journal::KernelError::Corrupt(why)) => {
                return Ok(Err(invalid(format!("TimeEvidence does not replay: {why}"))));
            }
            Err(error) => return Err(error.into()),
        };
        if &actual != expected {
            return Ok(Err(invalid(
                "TimeEvidence resolution differs from the certified frontier and brackets",
            )));
        }
    }
    for (index, input) in certificate.inputs.iter().enumerate() {
        if let Err(error) = replay_native(
            db,
            &query,
            input,
            &GqlParameters::new(),
            book.symbols.clone(),
            policy(),
        )? {
            let extra = if certificate.selection.bound_dimension_id().is_some() {
                "dimension values"
            } else {
                "Rate documents"
            };
            return Ok(Err(invalid(format!(
                "native input {index} ({}) does not replay: {error}",
                INPUTS.get(index).map_or(extra, |(kind, _)| *kind)
            ))));
        }
    }
    let historical = match historical {
        Ok(historical) => historical,
        Err(error) => {
            return Ok(Err(invalid(format!(
                "the certified historical book context is unavailable: {error}"
            ))));
        }
    };
    let historical_book = historical.book();
    let journal = match Journal::read(db, historical_book, Some(certificate.known_at), None)? {
        Ok(journal) => journal,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if journal.root() != certificate.journal_root || journal.len() != certificate.journal_leaves {
        return Ok(Err(invalid(
            "the accounting journal prefix does not match the certified one",
        )));
    }
    if let Err(refusal) = unchanged_entries(db, &query, &journal)? {
        return Ok(Err(refusal));
    }
    if pre_carrying {
        for leaf in &journal.leaves {
            let entry = Entry::decode(&leaf.payload).map_err(fa_journal::KernelError::from)?;
            if !pre_carrying_registry_covers(&entry.proposal) {
                return Ok(Err(registry_unavailable(
                    "functional report certificate whose prefix uses a law absent from its registry",
                    &certificate.registry_digest,
                    &current,
                    &report_registries(&certificate.selection),
                )));
            }
        }
    }
    if certificate.selection.uses_functional_valuations()
        && let Err(refusal) =
            functional::verify_sources(db, cx, historical_book, certificate.known_at)?
    {
        return Ok(Err(refusal));
    }
    let report =
        match certificate
            .selection
            .report(db, &query, historical_book, certificate.known_at)?
        {
            Ok(report) => report,
            Err(refusal) => {
                return Ok(Err(invalid(format!(
                    "the selected report no longer evaluates: {}",
                    refusal.message
                ))));
            }
        };
    let output = report.canonical_bytes().map_err(encoding)?;
    if output != certificate.output {
        let first = output
            .iter()
            .zip(&certificate.output)
            .position(|(a, b)| a != b)
            .unwrap_or(output.len().min(certificate.output.len()));
        return Ok(Err(invalid(format!(
            "{} differs from its certified output at canonical byte {first}",
            certificate.output_format()
        ))));
    }
    let expected_grade = evaluate_completeness_grade(
        db,
        &query,
        historical_book,
        &certificate.selection,
        &report,
        &journal,
        certificate.known_at,
    )?;
    if certificate.completeness_grade != expected_grade {
        return Ok(Err(invalid(format!(
            "report certificate completeness grade `{}` disagrees with the book's verified external evidence closure (`{}`)",
            certificate.completeness_grade.label(),
            expected_grade.label()
        ))));
    }
    Ok(Ok(report))
}

/// Evaluate the deterministic [`CompletenessGrade`] for `report` at `at`
/// (plan §9.2, §13.6; `FA-INV-05.by-reference-downgrade`).
///
/// Books that have never activated an attested `ByReferenceOnly` external
/// evidence policy at or before `at` return `CompletenessGrade::Full` in one
/// bounded point read. Otherwise, every entry contributing to `(selection,
/// report)` (plus its rate documents and any supplements attached at or before
/// `at`) is checked: any `Storage::External` document governed by an attested
/// `ByReferenceOnly` policy at either `at` or the document's intake downgrades
/// the certificate to `CompletenessGrade::VerifiableIfArtifactsSupplied` naming
/// the governing policy control, `accepted_by`, and exact external dependencies.
fn evaluate_completeness_grade<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    selection: &ReportSelection,
    report: &ReportOutput,
    journal: &Journal,
    at: CommitSeq,
) -> Result<CompletenessGrade, BookError> {
    let chain = fa_journal::external_evidence_policy_chain_at(db, book, at)?;
    if !chain
        .iter()
        .any(|p| p.record.mode == fa_journal::ExternalEvidenceMode::ByReferenceOnly)
    {
        return Ok(CompletenessGrade::Full);
    }
    let mut entries = BTreeMap::new();
    for leaf in &journal.leaves {
        cx.checkpoint().map_err(BookError::Context)?;
        entries.insert(
            leaf.vid,
            Entry::decode(&leaf.payload).map_err(fa_journal::KernelError::from)?,
        );
    }
    let mut migration_visibility = BTreeMap::new();
    let mut cited_oids = BTreeSet::new();
    let mut collect_entry = |vid: VId, entry: &Entry| -> Result<(), BookError> {
        for ev in &entry.proposal.evidence {
            cited_oids.insert(ev.document_oid);
        }
        if let Some(totals) = &entry.proposal.base_totals {
            for rate_oid in &totals.rate_doc_oids {
                cited_oids.insert(*rate_oid);
            }
        }
        for (supplement, recorded_at) in fa_journal::evidence::supplements_of(db, book, vid)? {
            if recorded_at <= at {
                for ev in supplement.documents {
                    cited_oids.insert(ev.document_oid);
                }
            }
        }
        Ok(())
    };
    for leaf in &journal.leaves {
        cx.checkpoint().map_err(BookError::Context)?;
        let entry = &entries[&leaf.vid];
        let mut relevant =
            fa_journal::migration::visible_at(db, entry, at, &mut migration_visibility)?
                && selected(book, selection, report, entry, &entries)?;
        let mut resolved_pending: Option<(VId, &Entry)> = None;
        if entry.proposal.class == EntryClass::RESOLUTION
            && let Some(target) = entry
                .proposal
                .pending
                .as_ref()
                .and_then(|p| p.resolution_of)
            && let Some(original) = entries.get(&target.vid)
            && selected(book, selection, report, original, &entries)?
        {
            relevant = true;
            resolved_pending = Some((target.vid, original));
        }
        if relevant {
            collect_entry(leaf.vid, entry)?;
            if let Some((target_vid, original)) = resolved_pending {
                collect_entry(target_vid, original)?;
            }
        }
    }
    if cited_oids.is_empty() {
        return Ok(CompletenessGrade::Full);
    }
    let evidence_policy = fa_registry::evidence_policy::EvidencePolicy::embedded()
        .map_err(|e| fa_journal::KernelError::Corrupt(e.to_string()))?;
    let mut dependencies = BTreeSet::new();
    let mut governing: Option<&fa_journal::ActiveExternalEvidencePolicy> = None;
    for oid in cited_oids {
        cx.checkpoint().map_err(BookError::Context)?;
        let Some(row) = db
            .vertex_at(fa_journal::evidence::document_vid(&oid), at)
            .map_err(fa_journal::KernelError::from)?
        else {
            return Err(fa_journal::KernelError::Corrupt(format!(
                "cited document {} absent at certified sequence {}",
                fa_journal::evidence::hex(&oid.0),
                at.0
            ))
            .into());
        };
        let record = fa_journal::evidence::verify_row(&row, &evidence_policy).map_err(|why| {
            fa_journal::KernelError::Corrupt(format!(
                "cited document {} failed verification at sequence {}: {why}",
                fa_journal::evidence::hex(&oid.0),
                at.0
            ))
        })?;
        if let fa_journal::Storage::External { store, .. } = record.storage
            && let Some(policy) =
                fa_journal::by_reference_policy_governing_at(&chain, row.created_at, at)
        {
            dependencies.insert(ExternalEvidenceDependency {
                document_oid: oid,
                doc_commit: record.doc_commit,
                store,
            });
            if governing.is_none_or(|prev| policy.recorded_at >= prev.recorded_at) {
                governing = Some(policy);
            }
        }
    }
    let Some(policy) = governing else {
        return Ok(CompletenessGrade::Full);
    };
    Ok(CompletenessGrade::VerifiableIfArtifactsSupplied {
        policy_control: policy.control_entry,
        policy_digest: policy.policy_digest,
        accepted_by: policy.record.accepted_by,
        external_documents: dependencies.into_iter().collect(),
    })
}

pub(crate) fn status<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    certificate: &ReportCertificate,
) -> Outcome<CertificateStatus> {
    let query = cx.query();
    let report = match replay_report(db, cx, book, certificate)? {
        Ok(report) => report,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let head = db.frontier().map_err(fa_journal::KernelError::from)?;
    let head_context = match context_at(db, book, head) {
        Ok(context) => context,
        Err(error) => {
            return Ok(Err(invalid(format!(
                "the current book context no longer matches the certified context: {error}"
            ))));
        }
    };
    let head_book = head_context.book();
    let journal = match Journal::read(db, head_book, Some(head), None)? {
        Ok(journal) => journal,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut entries = BTreeMap::new();
    for leaf in &journal.leaves {
        entries.insert(
            leaf.vid,
            Entry::decode(&leaf.payload).map_err(fa_journal::KernelError::from)?,
        );
    }
    // A close, a promotion, a native subledger, a new balance limit or a
    // corrected side gives an account another row.
    let mut rewriting = BTreeMap::new();
    for leaf in &journal.leaves {
        if leaf.envelope.commit_seq > certificate.known_at
            && let Some(control) = &entries[&leaf.vid].proposal.control
            && let Some(account) = fa_journal::chart::rewritten_account(book.book_id, control)?
        {
            rewriting.insert(leaf.vid, account);
        }
    }
    let rewritten: BTreeSet<VId> = rewriting.values().copied().collect();
    let (additional_report, chart_entries) = match statement_chart_additions(
        db,
        &query,
        head_book,
        certificate,
        &report,
        &journal,
        &entries,
        &rewritten,
    )? {
        Ok(additions) => additions,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // A value created under the reported one since joins what a rerun at
    // HEAD folds: its creation and later legs tagged with it are relevant.
    let dimension_report = match &report {
        // A company has no descendants, and the genesis declaration naming
        // it never changes: the certified selection itself decides.
        ReportOutput::DimensionTrialBalance(tagged)
            if tagged.dimension == fa_model::LEGAL_ENTITY_DIMENSION_CODE =>
        {
            None
        }
        ReportOutput::FunctionalDimensionTrialBalance(tagged)
            if tagged.dimension == fa_model::LEGAL_ENTITY_DIMENSION_CODE =>
        {
            fa_journal::verify_entry_history(db, cx, book, Some(head))?;
            None
        }
        ReportOutput::DimensionTrialBalance(tagged) => {
            let Some(kind) = fa_model::dimension_kind(&tagged.dimension) else {
                return Ok(Err(invalid("the certified dimension is not registered")));
            };
            let Some(values) = crate::dimension::values_under(db, &kind, &tagged.value, head)?
            else {
                return Ok(Err(invalid(format!(
                    "the certified {} value `{}` is absent at HEAD",
                    tagged.dimension, tagged.value
                ))));
            };
            let mut current = tagged.as_ref().clone();
            current.values = values.into_keys().collect();
            Some(ReportOutput::DimensionTrialBalance(Box::new(current)))
        }
        ReportOutput::FunctionalDimensionTrialBalance(tagged) => {
            fa_journal::verify_entry_history(db, cx, book, Some(head))?;
            crate::dimension::verify_functional_hierarchy(db, book, &tagged.dimension, head)?;
            let Some(kind) = fa_model::dimension_kind(&tagged.dimension) else {
                return Ok(Err(invalid("the certified dimension is not registered")));
            };
            let Some(values) = crate::dimension::values_under(db, &kind, &tagged.value, head)?
            else {
                return Ok(Err(invalid(format!(
                    "the certified {} value `{}` is absent at HEAD",
                    tagged.dimension, tagged.value
                ))));
            };
            let mut current = tagged.as_ref().clone();
            current.values = values.into_keys().collect();
            Some(ReportOutput::FunctionalDimensionTrialBalance(Box::new(
                current,
            )))
        }
        _ => None,
    };
    let relevance_report = additional_report
        .as_ref()
        .or(dimension_report.as_ref())
        .unwrap_or(&report);
    // A report that prints what an account's new row changed is superseded by
    // the control that wrote it, once the journaled chart accounts for the row
    // at the head.
    let changed = match changed_account_metadata(db, &query, relevance_report, &rewritten, head)? {
        Ok(changed) => changed,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if !changed.is_empty() {
        fa_journal::chart::read_at(db, head_book, head)?;
    }
    let mut later_entries = Vec::new();
    let mut migration_visibility = BTreeMap::new();
    for leaf in &journal.leaves {
        query.checkpoint().map_err(BookError::Context)?;
        if leaf.envelope.commit_seq <= certificate.known_at {
            continue;
        }
        let entry = &entries[&leaf.vid];
        let mut relevant = chart_entries.contains(&leaf.vid)
            || rewriting
                .get(&leaf.vid)
                .is_some_and(|account| changed.contains(account))
            || (fa_journal::migration::visible_at(db, entry, head, &mut migration_visibility)?
                && selected(
                    book,
                    &certificate.selection,
                    relevance_report,
                    entry,
                    &entries,
                )?);
        if entry.proposal.class == EntryClass::RESOLUTION
            && let Some(target) = entry
                .proposal
                .pending
                .as_ref()
                .and_then(|p| p.resolution_of)
            && let Some(original) = entries.get(&target.vid)
        {
            relevant |= selected(
                book,
                &certificate.selection,
                relevance_report,
                original,
                &entries,
            )?;
        }
        if let Some(ControlPayload::MigrationControl { run_ref, kind, .. }) =
            &entry.proposal.control
            && *kind == fa_journal::migration::kind::FINALIZE
        {
            for migrated in entries.values() {
                if matches!(&migrated.proposal.origin, EntryOrigin::Migration { run_ref: origin, .. } if origin == run_ref)
                    && fa_journal::migration::visible_at(
                        db,
                        migrated,
                        head,
                        &mut migration_visibility,
                    )?
                {
                    relevant |= selected(
                        book,
                        &certificate.selection,
                        relevance_report,
                        migrated,
                        &entries,
                    )?;
                }
            }
        }
        if relevant {
            later_entries.push(leaf.vid);
        }
    }
    if later_entries.is_empty() {
        // Some report inputs can change without an accounting entry: period
        // creation changes an AsOf report's period list, and a corrupt mirror
        // can expose an old migration chunk. Never label an unexplained
        // change Current merely because the entry scan found no new cause.
        query.checkpoint().map_err(BookError::Context)?;
        let mut current = match certificate.selection.report(db, &query, head_book, head) {
            Ok(Ok(report)) => report,
            Ok(Err(refusal)) => {
                return Ok(Err(invalid(format!(
                    "current report no longer satisfies its definition: {}",
                    refusal.message
                ))));
            }
            Err(error) => {
                return Ok(Err(invalid(format!(
                    "current report changed outside later contributing entries: {error}"
                ))));
            }
        };
        current.normalize_known_at(report.known_at());
        let current_output = match current.canonical_bytes() {
            Ok(output) => output,
            Err(error) => {
                return Ok(Err(invalid(format!(
                    "current report changed outside later contributing entries: cannot encode its output: {error}"
                ))));
            }
        };
        if current_output != certificate.output {
            return Ok(Err(invalid(
                "current report changed outside later contributing entries; its period selection, metadata or historical contributions differ",
            )));
        }
        return Ok(Ok(CertificateStatus::Current { checked_at: head }));
    }
    let cases = case_status::superseding_cases(
        book.book_id,
        journal
            .leaves
            .iter()
            .map(|leaf| (leaf.vid, leaf.envelope.commit_seq, &entries[&leaf.vid])),
        &later_entries,
    )?;
    Ok(Ok(CertificateStatus::SupersededBy {
        checked_at: head,
        later_entries,
        cases,
    }))
}

/// Extend only the account-membership view used for later-entry relevance.
/// The historical output remains untouched for replay and exact comparison.
/// An account imported or opened later is relevant even when it is a covered
/// leaf without legs: the statement's mandatory partition records those zero
/// accounts too, and refuses at the head if one has no line of its own. So is a
/// later entry on an account that became a summary before the certificate and
/// had no amount in it. For a layout that places accounts by role, so are the
/// later role controls that `separating_role_controls` names. `rewritten` are
/// the accounts that a later control gave another row.
#[allow(clippy::too_many_arguments)]
fn statement_chart_additions<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    certificate: &ReportCertificate,
    report: &ReportOutput,
    journal: &Journal,
    entries: &BTreeMap<VId, Entry>,
    rewritten: &BTreeSet<VId>,
) -> Outcome<(Option<ReportOutput>, BTreeSet<VId>)> {
    type Wrap = fn(Box<fa_statements::Statement>) -> ReportOutput;
    let (partition, statement, wrap, is_native_statement): (
        StatementPartition<'_>,
        &fa_statements::Statement,
        Option<Wrap>,
        bool,
    ) = match (&certificate.selection, report) {
        (ReportSelection::Statement(selection), ReportOutput::Statement(statement)) => (
            StatementPartition::ByType(&selection.definition),
            statement.as_ref(),
            Some(ReportOutput::Statement),
            true,
        ),
        (
            ReportSelection::FunctionalStatement(selection),
            ReportOutput::FunctionalStatement(statement),
        ) => (
            StatementPartition::ByType(&selection.definition),
            statement.as_ref(),
            Some(ReportOutput::FunctionalStatement),
            false,
        ),
        (
            ReportSelection::RegulatorySchedule(selection),
            ReportOutput::RegulatorySchedule(statement),
        ) => (
            StatementPartition::ByCode(&selection.schedule.statement_definition),
            statement.as_ref(),
            Some(ReportOutput::RegulatorySchedule),
            true,
        ),
        (ReportSelection::CustomStatement(selection), ReportOutput::CustomStatement(report)) => (
            StatementPartition::ByCode(&selection.definition),
            &report.statement,
            None,
            !selection.functional,
        ),
        _ => return Ok(Ok((None, BTreeSet::new()))),
    };
    // What a rerun at the head would read.
    let roles = match partition {
        StatementPartition::ByCode(definition) => {
            crate::statements::roles_read_by(db, book, definition, journal.through_seq)?
        }
        StatementPartition::ByType(_) => AccountRoleMap::new(),
    };
    let mut role_controls: Vec<(VId, AccountRoleSpec)> = Vec::new();
    let mut opened: Vec<fa_statements::Account> = Vec::new();
    let mut additions = Vec::new();
    let mut chart_entries = BTreeSet::new();
    let mut anchor_history_checked = false;
    let mut mapped_ids: BTreeSet<_> = statement
        .mappings
        .iter()
        .map(|mapping| mapping.account.id)
        .collect();
    for leaf in &journal.leaves {
        if leaf.envelope.commit_seq <= certificate.known_at {
            continue;
        }
        cx.checkpoint().map_err(BookError::Context)?;
        let entry = &entries[&leaf.vid];
        if entry.proposal.class != EntryClass::SCHEMA_CONTROL
            || !matches!(&entry.proposal.origin, EntryOrigin::Control { control_kind, .. }
                if *control_kind == fa_model::ControlKind::CHART_INSTALL)
        {
            continue;
        }
        let added_at = leaf.envelope.commit_seq;
        let declared: Vec<AccountRow> = match &entry.proposal.control {
            Some(ControlPayload::SchemaChange {
                kind: 1,
                canonical_bytes,
            }) => match statement_chart_accounts(canonical_bytes, book.book_id, added_at) {
                Ok(accounts) => accounts,
                Err(error) => {
                    return Ok(Err(invalid(format!(
                        "chart install {:032x} does not decode canonically: {error}",
                        leaf.vid.0
                    ))));
                }
            },
            Some(control @ ControlPayload::SchemaChange { kind: 2, .. }) => {
                match fa_journal::chart::opened_account(book.book_id, control, added_at) {
                    Ok(account) => account.into_iter().collect(),
                    Err(error) => {
                        return Ok(Err(invalid(format!(
                            "account opening {:032x} does not decode: {error}",
                            leaf.vid.0
                        ))));
                    }
                }
            }
            Some(ControlPayload::SchemaChange {
                kind: 3..=11 | fa_model::deposit::SCHEMA_CHANGE_RECORD_DEPOSIT_PROFILE,
                ..
            }) => continue,
            Some(ControlPayload::SchemaChange {
                kind: fa_journal::adjustment_layer::SCHEMA_CHANGE_ADJUSTMENT_LAYER,
                ..
            }) => {
                // An authorized parent anchor changes no local account
                // membership or amount. Validate its complete native chain,
                // including the original controls, claims and evidence,
                // before treating it as unrelated to this statement.
                if !anchor_history_checked {
                    fa_journal::chart::read_at(db, book, journal.through_seq)?;
                    fa_journal::adjustment_layer::anchor_at(db, book, journal.through_seq)?;
                    anchor_history_checked = true;
                }
                continue;
            }
            Some(ControlPayload::SchemaChange {
                kind: fa_journal::account_role::SCHEMA_CHANGE_ACCOUNT_ROLE,
                canonical_bytes,
            }) => {
                fa_journal::chart::read_at(db, book, journal.through_seq)?;
                role_controls.push((leaf.vid, AccountRoleSpec::decode(canonical_bytes)?));
                continue;
            }
            Some(ControlPayload::SchemaChange {
                kind:
                    12
                    | 14..=22
                    | fa_journal::dimension::SCHEMA_CHANGE_DIMENSION_CONSTRAINT
                    | fa_journal::acquisition_allocation::SCHEMA_CHANGE_ACQUISITION_ALLOCATION
                    | fa_journal::limit::SCHEMA_CHANGE_ACCOUNT_LIMIT
                    | fa_journal::rule::SCHEMA_CHANGE_RULE_NO_ENTRY
                    | fa_journal::bank::SCHEMA_CHANGE_BANK_SELF_CONFIRMATION
                    | fa_journal::chart::SCHEMA_CHANGE_ACCOUNT_SIDE,
                ..
            }) => {
                // Closing and FX routes, native subledger designations,
                // dimension values, requirements, closes and constraints,
                // Canon rule versions and their runs without an entry, account
                // limits and corrected sides, lot policies, asset schedules and
                // the bank self-confirmation setting change no account membership.
                // Validate the complete canonical chart history before
                // treating one as an unrelated control; a malformed control is
                // not skippable.
                fa_journal::chart::read_at(db, book, journal.through_seq)?;
                continue;
            }
            Some(ControlPayload::SchemaChange {
                kind: fa_model::SCHEMA_CHANGE_UNIT_REGISTER,
                ..
            }) => {
                // Validate both the canonical chart history and the complete
                // unit-evolution chain before trusting this control. Native
                // statements emit zero-valued lines for every registered book
                // unit, so a later unit addition or precision version changes
                // HEAD's output and supersedes the certificate (just like a
                // covered chart install). Functional statements emit only the
                // functional unit and stay Current.
                fa_journal::chart::read_at(db, book, journal.through_seq)?;
                fa_journal::read_unit_evolution_at(
                    db,
                    book.book_id,
                    &book.units,
                    journal.through_seq,
                )?;
                if is_native_statement {
                    chart_entries.insert(leaf.vid);
                }
                continue;
            }
            _ => {
                return Ok(Err(invalid("chart install lacks its recorded chart body")));
            }
        };
        let mut accounts = Vec::new();
        for account in declared {
            cx.checkpoint().map_err(BookError::Context)?;
            if db
                .vertex_at(account.vid, certificate.known_at)
                .map_err(fa_journal::KernelError::from)?
                .is_some()
            {
                return Ok(Err(invalid(format!(
                    "chart install {:032x} rebinds existing account `{}`",
                    leaf.vid.0, account.code
                ))));
            }
            // The control wrote the declared row, and the head still has it
            // unless a later control rewrote this account; a coincident
            // SchemaChange cannot excuse an unrelated row edit.
            let unchanged_through = if rewritten.contains(&account.vid) {
                added_at
            } else {
                journal.through_seq
            };
            for at in [added_at, unchanged_through] {
                let row = db
                    .vertex_at(account.vid, at)
                    .map_err(fa_journal::KernelError::from)?;
                let agrees = row.as_ref().is_some_and(|row| {
                    row.labels.contains(&label::ACCOUNT)
                        && row.created_at == added_at
                        && bytes(row, property::BOOK_ID, "chart account book")
                            .is_ok_and(|id| id == book.book_id.0)
                        && AccountRow::decode(row).is_ok_and(|actual| actual == account)
                });
                if !agrees {
                    return Ok(Err(invalid(format!(
                        "chart install {:032x} does not bind account `{}` at sequence {}",
                        leaf.vid.0, account.code, at.0
                    ))));
                }
            }
            accounts.push(fa_statements::Account {
                id: account.vid.0,
                code: account.code,
                name: account.name,
                account_type: account.account_type,
                is_leaf: account.is_leaf,
            });
        }
        let mappings = match partition.map(&accounts, &roles) {
            Ok(mappings) => mappings,
            // One of the accounts has no line of its own, so a rerun at the
            // head is refused because of this control. The certificate stays
            // what it was: replayable, and superseded.
            Err(fa_statements::StatementError::Partition { .. }) => {
                chart_entries.insert(leaf.vid);
                accounts
                    .iter()
                    .filter_map(|account| partition.map(std::slice::from_ref(account), &roles).ok())
                    .flatten()
                    .collect()
            }
            Err(error) => {
                return Ok(Err(invalid(format!(
                    "the later chart does not satisfy the statement partition: {error}"
                ))));
            }
        };
        opened.extend(accounts);
        if !mappings.is_empty() {
            chart_entries.insert(leaf.vid);
        }
        for mapping in mappings {
            if !mapped_ids.insert(mapping.account.id) {
                return Ok(Err(invalid(
                    "later chart installs repeat a covered account",
                )));
            }
            additions.push(mapping);
        }
    }
    if let StatementPartition::ByCode(definition) = partition
        && definition.places_by_role()
        && !role_controls.is_empty()
    {
        let held = crate::statements::roles_read_by(db, book, definition, certificate.known_at)?;
        match separating_role_controls(
            cx,
            definition,
            &statement.mappings,
            &opened,
            held,
            &role_controls,
        )? {
            Ok(controls) => chart_entries.extend(controls),
            Err(refusal) => return Ok(Err(refusal)),
        }
    }
    // An account that was a summary by then is on the certified statement only
    // if it had an amount there. A later entry can still reach the entries it
    // kept, by reversing one, and that makes it part of the statement.
    let with_entries: BTreeSet<VId> = entries
        .values()
        .flat_map(|entry| &entry.proposal.legs)
        .map(|leg| leg.account_ref)
        .filter(|account| !mapped_ids.contains(&account.0))
        .collect();
    for vid in with_entries {
        cx.checkpoint().map_err(BookError::Context)?;
        let Some(row) = db
            .vertex_at(vid, certificate.known_at)
            .map_err(fa_journal::KernelError::from)?
            .filter(|row| row.labels.contains(&label::ACCOUNT))
        else {
            continue;
        };
        if AccountEffectivity::decode_from_row(&row)?
            .promoted_on
            .is_none()
        {
            continue;
        }
        let account = AccountRow::decode(&row)?;
        // A layout without a line for it refuses the statement at the head,
        // which the caller evaluates and reports.
        let kept = fa_statements::Account {
            id: account.vid.0,
            code: account.code,
            name: account.name,
            account_type: account.account_type,
            is_leaf: true,
        };
        let Ok(mappings) = partition.map(&[kept], &roles) else {
            continue;
        };
        additions.extend(mappings.into_iter().map(|mut mapping| {
            mapping.account.is_leaf = account.is_leaf;
            mapping
        }));
    }
    if additions.is_empty() {
        return Ok(Ok((None, chart_entries)));
    }
    if additions
        .iter()
        .any(|mapping| rewritten.contains(&VId(mapping.account.id)))
    {
        // The chart replay checks the row an added account has at the head.
        fa_journal::chart::read_at(db, book, journal.through_seq)?;
    }
    let mut augmented = statement.clone();
    augmented.mappings.extend(additions);
    augmented.mappings.sort_by(|a, b| {
        a.account
            .code
            .cmp(&b.account.code)
            .then(a.account.id.cmp(&b.account.id))
    });
    let augmented = match (wrap, report) {
        (Some(wrap), _) => wrap(Box::new(augmented)),
        (None, ReportOutput::CustomStatement(report)) => {
            let mut report = report.clone();
            report.statement = augmented;
            ReportOutput::CustomStatement(report)
        }
        _ => return Ok(Err(invalid("statement partition has no matching output"))),
    };
    Ok(Ok((Some(augmented), chart_entries)))
}

/// The later role controls that separate a certified layout by role from a
/// rerun at the head: those that moved an account which stands elsewhere now,
/// or where no statement can print it, and the removal that left the whole
/// chart without a role. A change that was taken back, or of a role the layout
/// does not read, separates nothing. `held` are the roles at the certificate's
/// sequence, and an account `opened` since starts where it stands without one.
fn separating_role_controls(
    cx: &QueryCx,
    definition: &CustomStatementDefinition,
    certified: &[fa_statements::AccountMapping],
    opened: &[fa_statements::Account],
    mut held: AccountRoleMap,
    controls: &[(VId, AccountRoleSpec)],
) -> Outcome<BTreeSet<VId>> {
    /// The lines that take the account, and whether the one it stands on is a
    /// catch-all although another line selects its role.
    #[derive(PartialEq, Eq)]
    struct Place {
        lines: Vec<String>,
        hidden: bool,
    }
    struct Moves {
        account: fa_statements::Account,
        /// Where the account stood at the certificate's sequence, then after
        /// each of `controls`. No place stands here twice.
        places: Vec<Place>,
        controls: Vec<VId>,
    }
    let place = |account: &fa_statements::Account, held: &AccountRoleMap| {
        let lint = lint_custom_statement_definition_with_roles(
            definition,
            std::slice::from_ref(account),
            held,
        )
        .map_err(|error| invalid(error.to_string()))?;
        let hidden = !lint.misrouted_catch_all_absorptions.is_empty();
        let several = lint
            .multiply_mapped_leaves
            .into_iter()
            .flat_map(|(_, lines)| lines);
        let lines = lint
            .mappings
            .into_iter()
            .map(|(_, line)| line)
            .chain(several)
            .collect();
        Ok::<_, Refusal>(Place { lines, hidden })
    };

    let named: BTreeSet<u128> = controls.iter().map(|(_, spec)| spec.account.0).collect();
    let mut accounts: BTreeMap<u128, Moves> = BTreeMap::new();
    for account in certified
        .iter()
        .map(|mapping| &mapping.account)
        .chain(opened)
        .filter(|account| named.contains(&account.id))
    {
        cx.checkpoint().map_err(BookError::Context)?;
        // A summary with an amount needs its line like a posting account.
        let account = fa_statements::Account {
            is_leaf: true,
            ..account.clone()
        };
        let before = match place(&account, &held) {
            Ok(place) => place,
            Err(refusal) => return Ok(Err(refusal)),
        };
        accounts.insert(
            account.id,
            Moves {
                account,
                places: vec![before],
                controls: Vec::new(),
            },
        );
    }

    let mut last_removal = None;
    for (control, spec) in controls {
        cx.checkpoint().map_err(BookError::Context)?;
        let had_roles = !held.is_empty();
        let roles = held.entry(spec.account.0).or_default();
        if spec.assigned {
            roles.insert(spec.role.clone());
        } else {
            roles.remove(&spec.role);
        }
        if roles.is_empty() {
            held.remove(&spec.account.0);
        }
        if had_roles && held.is_empty() {
            last_removal = Some(*control);
        }
        if let Some(moves) = accounts.get_mut(&spec.account.0) {
            let now = match place(&moves.account, &held) {
                Ok(place) => place,
                Err(refusal) => return Ok(Err(refusal)),
            };
            // Back at an earlier place, the controls since then are taken back.
            if let Some(back) = moves.places.iter().position(|earlier| *earlier == now) {
                moves.places.truncate(back + 1);
                moves.controls.truncate(back);
            } else {
                moves.places.push(now);
                moves.controls.push(*control);
            }
        }
    }

    let mut separating = BTreeSet::new();
    if held.is_empty() && !certified.is_empty() {
        separating.extend(last_removal);
    }
    separating.extend(accounts.into_values().flat_map(|moves| moves.controls));
    Ok(Ok(separating))
}

/// How a statement-shaped report assigns covered leaves to lines: a
/// registered definition by account type, a regulatory schedule or a company
/// layout by code or by the roles accounts hold.
#[derive(Clone, Copy)]
enum StatementPartition<'a> {
    ByType(&'a fa_statements::StatementDefinition),
    ByCode(&'a fa_statements::custom::CustomStatementDefinition),
}

impl StatementPartition<'_> {
    fn map(
        self,
        accounts: &[fa_statements::Account],
        roles: &AccountRoleMap,
    ) -> Result<Vec<fa_statements::AccountMapping>, fa_statements::StatementError> {
        match self {
            Self::ByType(definition) => fa_statements::map_accounts(definition, accounts),
            Self::ByCode(definition) => map_custom_accounts_with_roles(definition, accounts, roles),
        }
    }
}

/// Read the existing `genesis::install_chart` body, including its additive
/// limit and period-scope tails. `AccountSpec::canonical` is private to the
/// journal crate; this reader preserves that exact format and verifies its
/// canonical re-encoding rather than inventing another chart representation.
fn statement_chart_accounts(
    body: &[u8],
    book_id: Id128,
    recorded_at: CommitSeq,
) -> Result<Vec<AccountRow>, fa_model::DecodeError> {
    use fa_journal::genesis::UnitPolicy;
    use fa_journal::limit::{BalanceLimit, LimitScope};

    let mut r = Reader::new(body);
    let bound = fa_model::limits::MAX_SCHEMA_CHANGE_BYTES;
    if body.len() > bound {
        return Err(r.invalid("bounded chart body"));
    }
    // Even an account with a one-byte code and an empty name needs 21 bytes.
    let count = r.count(bound / 21, "chart accounts")?;
    let mut accounts: Vec<AccountRow> = Vec::new();
    let mut parents = Vec::new();
    let mut indices = BTreeMap::new();
    for index in 0..count {
        let code = r.str(64, "chart account code")?.to_string();
        if code.is_empty() || indices.insert(code.clone(), index).is_some() {
            return Err(r.invalid("unique nonempty chart account code"));
        }
        let name = r.str(bound, "chart account name")?.to_string();
        let account_type = r.u8("chart account type")?;
        if !fa_model::AccountType(account_type).is_registered() {
            return Err(r.invalid("registered chart account type"));
        }
        let normal_balance = r.u8("chart normal balance")?;
        let is_leaf = r.bool("chart posting")?;
        let unit_policy = match r.i64("chart unit policy")? {
            -1 => UnitPolicy::AnyCurrency,
            -2 => UnitPolicy::AnyUnit,
            value => UnitPolicy::Single(fa_money::UnitId(
                u32::try_from(value).map_err(|_| r.invalid("chart unit policy"))?,
            )),
        };
        parents.push(r.opt("chart parent", |r| {
            Ok(r.str(64, "chart parent code")?.to_string())
        })?);
        accounts.push(AccountRow {
            vid: fa_model::account_vid(book_id, &code),
            code,
            name,
            account_type,
            normal_balance,
            is_leaf,
            unit_policy,
            limit: None,
            created_at: recorded_at,
        });
    }
    for parent in parents.iter().flatten() {
        if !indices
            .get(parent)
            .is_some_and(|index| !accounts[*index].is_leaf)
        {
            return Err(r.invalid("declared summary chart parent"));
        }
    }
    let mut limited = Vec::new();
    let mut period_scoped = Vec::new();
    if r.remaining() != 0 {
        let count = r.count(accounts.len(), "chart limits")?;
        if count == 0 {
            return Err(r.invalid("nonempty chart limit tail"));
        }
        for _ in 0..count {
            let code = r.str(64, "limited account code")?;
            let index = *indices
                .get(code)
                .ok_or_else(|| r.invalid("declared limited account"))?;
            if limited.last().is_some_and(|previous| *previous >= index) {
                return Err(r.invalid("chart limit order"));
            }
            let limit = BalanceLimit {
                lower: r.opt("chart lower bound", |r| r.i128("lower bound"))?,
                upper: r.opt("chart upper bound", |r| r.i128("upper bound"))?,
                scope: LimitScope::Lifetime,
            };
            if !limit.is_well_formed()
                || !accounts[index].is_leaf
                || !matches!(accounts[index].unit_policy, UnitPolicy::Single(_))
            {
                return Err(r.invalid("chart limit on a single-unit leaf"));
            }
            accounts[index].limit = Some(limit);
            limited.push(index);
        }
        if r.remaining() != 0 {
            let count = r.count(limited.len(), "period-scoped chart limits")?;
            if count == 0 {
                return Err(r.invalid("nonempty chart period-scope tail"));
            }
            for _ in 0..count {
                let code = r.str(64, "period-scoped account code")?;
                let index = *indices
                    .get(code)
                    .ok_or_else(|| r.invalid("declared period-scoped account"))?;
                if period_scoped
                    .last()
                    .is_some_and(|previous| *previous >= index)
                {
                    return Err(r.invalid("chart period-scope order"));
                }
                let Some(limit) = &mut accounts[index].limit else {
                    return Err(r.invalid("period scope requires a chart limit"));
                };
                limit.scope = LimitScope::Period;
                period_scoped.push(index);
            }
        }
    }
    r.finish()?;
    let mut w = Writer::new();
    w.list(
        &accounts.iter().zip(&parents).collect::<Vec<_>>(),
        |w, (a, parent)| {
            let unit_policy = match a.unit_policy {
                UnitPolicy::Single(unit) => i64::from(unit.0),
                UnitPolicy::AnyCurrency => -1,
                UnitPolicy::AnyUnit => -2,
            };
            w.str(&a.code)
                .str(&a.name)
                .u8(a.account_type)
                .u8(a.normal_balance)
                .bool(a.is_leaf)
                .i64(unit_policy)
                .opt(parent.as_ref(), |w, code| {
                    w.str(code);
                });
        },
    );
    if !limited.is_empty() {
        w.u32(
            u32::try_from(limited.len())
                .map_err(|_| Reader::new(body).invalid("bounded chart limit encoding"))?,
        );
        for index in &limited {
            let account = &accounts[*index];
            let Some(limit) = account.limit.as_ref() else {
                return Err(Reader::new(body).invalid("decoded chart limit"));
            };
            w.str(&account.code)
                .opt(limit.lower.as_ref(), |w, value| {
                    w.i128(*value);
                })
                .opt(limit.upper.as_ref(), |w, value| {
                    w.i128(*value);
                });
        }
    }
    if !period_scoped.is_empty() {
        w.list(&period_scoped, |w, index| {
            w.str(&accounts[*index].code);
        });
    }
    let encoded = w
        .finish()
        .map_err(|_| Reader::new(body).invalid("canonical chart encoding"))?;
    if encoded != body {
        return Err(Reader::new(body).invalid("canonical chart bytes"));
    }
    Ok(accounts)
}

#[cfg(test)]
mod statement_chart_body_tests {
    use super::*;
    use fa_journal::limit::{BalanceLimit, LimitScope};

    fn original_chart_body() -> Vec<u8> {
        // The pre-limit AccountSpec wire layout, with a valid blank name.
        let mut w = Writer::new();
        w.u32(1)
            .str("5999")
            .str("")
            .u8(5)
            .u8(0)
            .bool(true)
            .i64(0)
            .u8(0);
        w.finish().unwrap()
    }

    #[test]
    fn chart_reader_preserves_existing_body_and_additive_limit_tails() {
        let book = Id128([9; 16]);
        let at = CommitSeq(7);
        let mut body = original_chart_body();
        let accounts = statement_chart_accounts(&body, book, at).unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].vid, fa_model::account_vid(book, "5999"));
        assert_eq!(accounts[0].created_at, at);
        assert!(accounts[0].name.is_empty());
        assert_eq!(accounts[0].limit, None);

        let mut limit = Writer::new();
        limit.u32(1).str("5999").u8(0).u8(1).i128(200);
        body.extend(limit.finish().unwrap());
        assert_eq!(
            statement_chart_accounts(&body, book, at).unwrap()[0].limit,
            Some(BalanceLimit {
                lower: None,
                upper: Some(200),
                scope: LimitScope::Lifetime,
            })
        );
        let mut scope = Writer::new();
        scope.u32(1).str("5999");
        body.extend(scope.finish().unwrap());
        assert_eq!(
            statement_chart_accounts(&body, book, at).unwrap()[0]
                .limit
                .unwrap()
                .scope,
            LimitScope::Period
        );
    }

    #[test]
    fn chart_reader_refuses_truncation_duplicates_and_unbound_limit_tails() {
        let body = original_chart_body();
        let parse = |bytes: &[u8]| statement_chart_accounts(bytes, Id128([9; 16]), CommitSeq(7));
        for length in 0..body.len() {
            assert!(parse(&body[..length]).is_err(), "prefix {length}");
        }
        let mut empty_tail = body.clone();
        empty_tail.extend(0u32.to_le_bytes());
        assert!(parse(&empty_tail).is_err());
        let mut duplicate = 2u32.to_le_bytes().to_vec();
        duplicate.extend_from_slice(&body[4..]);
        duplicate.extend_from_slice(&body[4..]);
        assert!(parse(&duplicate).is_err());
        let mut foreign_limit = Writer::new();
        foreign_limit
            .fixed(&body)
            .u32(1)
            .str("6000")
            .u8(0)
            .u8(1)
            .i128(200);
        assert!(parse(&foreign_limit.finish().unwrap()).is_err());
        let mut trailing = body;
        trailing.push(255);
        assert!(parse(&trailing).is_err());
        assert!(parse(&vec![0; fa_model::limits::MAX_SCHEMA_CHANGE_BYTES + 1]).is_err());
    }
}

/// What a report prints about each of its accounts.
fn printed_account_metadata(report: &ReportOutput) -> BTreeMap<VId, AccountMetadata> {
    let trial_balance_metadata = |report: &TrialBalance| -> BTreeMap<VId, AccountMetadata> {
        report
            .rows
            .iter()
            .map(|row| {
                (
                    row.account,
                    AccountMetadata::TrialBalance {
                        code: row.code.clone(),
                        name: row.name.clone(),
                        account_type: row.account_type.0,
                    },
                )
            })
            .collect()
    };
    match report {
        ReportOutput::TrialBalance(report) => trial_balance_metadata(report),
        ReportOutput::FunctionalTrialBalance(report) => report
            .accounts
            .iter()
            .map(|(vid, row)| (*vid, AccountMetadata::Complete(row.clone())))
            .collect(),
        ReportOutput::DimensionTrialBalance(report) => {
            trial_balance_metadata(&report.trial_balance)
        }
        ReportOutput::FunctionalDimensionTrialBalance(report) => report
            .trial_balance
            .accounts
            .iter()
            .map(|(vid, row)| (*vid, AccountMetadata::Complete(row.clone())))
            .collect(),
        ReportOutput::ExplainBalance(report) => BTreeMap::from([(
            report.account,
            AccountMetadata::Complete(report.account_row.clone()),
        )]),
        ReportOutput::OpenItems(report) => report
            .accounts
            .iter()
            .map(|(vid, row)| (*vid, AccountMetadata::Complete(row.clone())))
            .collect(),
        ReportOutput::Statement(report)
        | ReportOutput::FunctionalStatement(report)
        | ReportOutput::RegulatorySchedule(report) => statement_account_metadata([report.as_ref()]),
        ReportOutput::CustomStatement(report) => statement_account_metadata([&report.statement]),
        ReportOutput::Consolidation(report) => {
            statement_account_metadata([&report.run.balance_sheet, &report.run.income_statement])
        }
        ReportOutput::FunctionalConsolidation(report) => statement_account_metadata([
            &report.group.run.balance_sheet,
            &report.group.run.income_statement,
        ]),
        ReportOutput::ConsolidationRange(report) => {
            let statements: Vec<_> = report
                .columns()
                .flat_map(|column| {
                    [
                        &column.group.run.balance_sheet,
                        &column.group.run.income_statement,
                    ]
                })
                .collect();
            statement_account_metadata(statements)
        }
    }
}

/// The accounts whose printed metadata a journaled control has `rewritten`
/// since. Any other difference is unsupported rebinding, even when an
/// unrelated SchemaChange entry shares the write's sequence.
fn changed_account_metadata<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    report: &ReportOutput,
    rewritten: &BTreeSet<VId>,
    at: CommitSeq,
) -> Outcome<BTreeSet<VId>> {
    let mut changed = BTreeSet::new();
    for (vid, expected) in printed_account_metadata(report) {
        cx.checkpoint().map_err(BookError::Context)?;
        let Some(row) = db
            .vertex_at(vid, at)
            .map_err(fa_journal::KernelError::from)?
            .filter(|row| row.labels.contains(&label::ACCOUNT))
        else {
            return Ok(Err(invalid(format!(
                "certified account {:032x} was retired or rebound",
                vid.0
            ))));
        };
        let row = match AccountRow::decode(&row) {
            Ok(row) => row,
            Err(error) => {
                return Ok(Err(invalid(format!(
                    "certified account {:032x} no longer decodes: {error}",
                    vid.0
                ))));
            }
        };
        if expected.project(row) == expected {
            continue;
        }
        if !rewritten.contains(&vid) {
            return Ok(Err(invalid(format!(
                "displayed metadata for account {:032x} changed without a supported journaled chart update",
                vid.0
            ))));
        }
        changed.insert(vid);
    }
    Ok(Ok(changed))
}

/// The displayed metadata of every account the statements map.
fn statement_account_metadata<'a>(
    statements: impl IntoIterator<Item = &'a fa_statements::Statement>,
) -> BTreeMap<VId, AccountMetadata> {
    statements
        .into_iter()
        .flat_map(|statement| &statement.mappings)
        .map(|mapping| {
            (
                VId(mapping.account.id),
                AccountMetadata::Statement {
                    code: mapping.account.code.clone(),
                    name: mapping.account.name.clone(),
                    account_type: mapping.account.account_type,
                    is_leaf: mapping.account.is_leaf,
                },
            )
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AccountMetadata {
    TrialBalance {
        code: String,
        name: String,
        account_type: u8,
    },
    Complete(AccountRow),
    Statement {
        code: String,
        name: String,
        account_type: u8,
        is_leaf: bool,
    },
}

impl AccountMetadata {
    fn project(&self, row: AccountRow) -> Self {
        match self {
            Self::TrialBalance { .. } => Self::TrialBalance {
                code: row.code,
                name: row.name,
                account_type: row.account_type,
            },
            Self::Complete(_) => Self::Complete(row),
            Self::Statement { .. } => Self::Statement {
                code: row.code,
                name: row.name,
                account_type: row.account_type,
                is_leaf: row.is_leaf,
            },
        }
    }
}

/// [`consolidation_control_selected`] for one column of a range, where an
/// ownership edge counts if it is active on any day of the column.
fn consolidation_range_control_selected(
    group: &crate::consolidation::Consolidation,
    functional: bool,
    control: Option<&ControlPayload>,
) -> Result<bool, BookError> {
    if let Some(ControlPayload::SchemaChange {
        kind: fa_model::rea::SCHEMA_CHANGE_RECORD_RELATIONSHIP,
        canonical_bytes,
    }) = control
    {
        let relationship =
            fa_model::RelationshipSpec::decode(canonical_bytes).map_err(|error| {
                fa_journal::KernelError::Corrupt(format!(
                    "consolidation ownership control: {error}"
                ))
            })?;
        let from = group
            .run
            .income_statement
            .columns
            .first()
            .map_or(group.effective_through, |column| {
                column.effective_from.unwrap_or(group.effective_through)
            });
        return Ok(
            matches!(relationship.kind, fa_model::RelationshipKind::Owns { .. })
                && relationship.valid_from <= group.effective_through
                && relationship.valid_to.is_none_or(|to| to > from)
                && group
                    .entity_codes
                    .contains_key(&Id128(relationship.from.0.to_be_bytes()))
                && group
                    .entity_codes
                    .contains_key(&Id128(relationship.to.0.to_be_bytes())),
        );
    }
    consolidation_control_selected(
        group.effective_through,
        &group.entity_codes,
        functional,
        control,
    )
}

/// A consolidation reads ownership only between its members on the selected
/// period's last day, and only the roles used by Concordat. Recording a future
/// stake, a third party relationship or another workflow's role does not
/// supersede that period's report.
fn consolidation_control_selected(
    effective_through: DateDay,
    entity_codes: &BTreeMap<Id128, String>,
    functional: bool,
    control: Option<&ControlPayload>,
) -> Result<bool, BookError> {
    let Some(ControlPayload::SchemaChange {
        kind,
        canonical_bytes,
    }) = control
    else {
        return Ok(false);
    };
    match *kind {
        // Chart membership and lifecycle controls remain relevant: even a
        // zero balance account can change the statements' mandatory mapping.
        1..=4 => Ok(true),
        // Native consolidations render zero-valued lines for every registered
        // book unit, so a later unit registration or precision version changes
        // HEAD's output and supersedes the certificate. Functional
        // consolidations emit only the group base unit and remain Current.
        fa_model::SCHEMA_CHANGE_UNIT_REGISTER => Ok(!functional),
        fa_model::rea::SCHEMA_CHANGE_RECORD_RELATIONSHIP => {
            let relationship =
                fa_model::RelationshipSpec::decode(canonical_bytes).map_err(|error| {
                    fa_journal::KernelError::Corrupt(format!(
                        "consolidation ownership control: {error}"
                    ))
                })?;
            Ok(
                matches!(relationship.kind, fa_model::RelationshipKind::Owns { .. })
                    && relationship.is_active_on(effective_through)
                    && entity_codes.contains_key(&Id128(relationship.from.0.to_be_bytes()))
                    && entity_codes.contains_key(&Id128(relationship.to.0.to_be_bytes())),
            )
        }
        fa_journal::account_role::SCHEMA_CHANGE_ACCOUNT_ROLE => {
            let role = fa_journal::account_role::AccountRoleSpec::decode(canonical_bytes)?;
            Ok(crate::consolidation::CONSOLIDATION_ROLES.contains(&role.role.as_str()))
        }
        fa_journal::acquisition_allocation::SCHEMA_CHANGE_ACQUISITION_ALLOCATION => {
            let alloc = fa_journal::acquisition_allocation::AcquisitionAllocationSpec::decode(
                canonical_bytes,
            )?;
            Ok(alloc.acquisition_date <= effective_through
                && entity_codes.contains_key(&alloc.parent_entity)
                && entity_codes.contains_key(&alloc.subsidiary_entity))
        }
        _ => Ok(false),
    }
}

pub(crate) fn selected(
    book: &BookContext,
    selection: &ReportSelection,
    report: &ReportOutput,
    entry: &Entry,
    entries: &BTreeMap<VId, Entry>,
) -> Result<bool, BookError> {
    // A control's nominal date is not a contribution. Releases and migration
    // activation are checked explicitly by their targets in the caller. A
    // consolidation also reads the chart, the active group ownership edges,
    // and the account roles those schema controls journal.
    if entry.proposal.legs.is_empty() || fa_notary::journal::is_undated(entry.proposal.class) {
        return match (selection, report) {
            (
                ReportSelection::Consolidation { .. }
                | ReportSelection::DeclaredConsolidation { .. },
                ReportOutput::Consolidation(report),
            ) => consolidation_control_selected(
                report.effective_through,
                &report.entity_codes,
                false,
                entry.proposal.control.as_ref(),
            ),
            (
                ReportSelection::FunctionalConsolidation { .. }
                | ReportSelection::DeclaredFunctionalConsolidation { .. },
                ReportOutput::FunctionalConsolidation(report),
            ) => consolidation_control_selected(
                report.group.effective_through,
                &report.group.entity_codes,
                true,
                entry.proposal.control.as_ref(),
            ),
            // A range also reads every stake active on any of its days: one
            // that starts or ends inside a column refuses the report.
            (
                ReportSelection::DeclaredConsolidationRange(_)
                | ReportSelection::DeclaredFunctionalConsolidationRange(_),
                ReportOutput::ConsolidationRange(report),
            ) => {
                for column in report.columns() {
                    if consolidation_range_control_selected(
                        &column.group,
                        report.base_unit.is_some(),
                        entry.proposal.control.as_ref(),
                    )? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            // A value created under the reported one: its rerun folds it.
            (
                ReportSelection::DimensionTrialBalance { .. },
                ReportOutput::DimensionTrialBalance(report),
            ) => match entry.proposal.control.as_ref() {
                Some(ControlPayload::SchemaChange {
                    kind: fa_journal::dimension::SCHEMA_CHANGE_DIMENSION_VALUE,
                    canonical_bytes,
                }) => {
                    let spec = fa_journal::dimension::DimensionValueSpec::decode(canonical_bytes)?;
                    Ok(spec.dimension == report.dimension && report.values.contains(&spec.code))
                }
                _ => Ok(false),
            },
            (
                ReportSelection::FunctionalDimensionTrialBalance { .. },
                ReportOutput::FunctionalDimensionTrialBalance(report),
            ) => match entry.proposal.control.as_ref() {
                Some(ControlPayload::SchemaChange {
                    kind: fa_journal::dimension::SCHEMA_CHANGE_DIMENSION_VALUE,
                    canonical_bytes,
                }) => {
                    let spec = fa_journal::dimension::DimensionValueSpec::decode(canonical_bytes)?;
                    Ok(spec.dimension == report.dimension && report.values.contains(&spec.code))
                }
                _ => Ok(false),
            },
            _ => Ok(false),
        };
    }
    match (selection, report) {
        // Every member's posted stock through the period's last day, of
        // which the period's activity is part.
        (
            ReportSelection::Consolidation { .. } | ReportSelection::DeclaredConsolidation { .. },
            ReportOutput::Consolidation(report),
        ) => {
            return Ok(entry.proposal.class != EntryClass::PENDING
                && entry.proposal.effective_date <= report.effective_through);
        }
        (
            ReportSelection::FunctionalConsolidation { .. }
            | ReportSelection::DeclaredFunctionalConsolidation { .. },
            ReportOutput::FunctionalConsolidation(report),
        ) => {
            return Ok(entry.proposal.class != EntryClass::PENDING
                && entry.proposal.effective_date <= report.group.effective_through);
        }
        (
            ReportSelection::DeclaredConsolidationRange(_)
            | ReportSelection::DeclaredFunctionalConsolidationRange(_),
            ReportOutput::ConsolidationRange(report),
        ) => {
            return Ok(entry.proposal.class != EntryClass::PENDING
                && entry.proposal.effective_date <= report.effective_through());
        }
        (ReportSelection::OpenItems { account }, ReportOutput::OpenItems(_)) => {
            return open_item_selected(entry, entries, *account);
        }
        (ReportSelection::TrialBalance(_), ReportOutput::TrialBalance(report)) => {
            if let Some(through) = report.effective_through {
                return Ok(entry.proposal.effective_date <= through);
            }
        }
        (
            ReportSelection::FunctionalTrialBalance(_),
            ReportOutput::FunctionalTrialBalance(report),
        ) => {
            if let Some(through) = report.effective_through {
                return Ok(entry.proposal.effective_date <= through);
            }
        }
        (
            ReportSelection::DimensionTrialBalance { .. },
            ReportOutput::DimensionTrialBalance(report),
        ) => {
            if !entry
                .proposal
                .legs
                .iter()
                .any(|leg| report.tags(book.book_id, leg))
            {
                return Ok(false);
            }
            if let Some(through) = report.trial_balance.effective_through {
                return Ok(entry.proposal.effective_date <= through);
            }
        }
        (
            ReportSelection::FunctionalDimensionTrialBalance { .. },
            ReportOutput::FunctionalDimensionTrialBalance(report),
        ) => {
            if !entry
                .proposal
                .legs
                .iter()
                .any(|leg| report.tags(book.book_id, leg))
            {
                return Ok(false);
            }
            if let Some(through) = report.trial_balance.effective_through {
                return Ok(entry.proposal.effective_date <= through);
            }
        }
        (ReportSelection::ExplainBalance { .. }, ReportOutput::ExplainBalance(_)) => {}
        (ReportSelection::Statement(_), ReportOutput::Statement(_))
        | (ReportSelection::FunctionalStatement(_), ReportOutput::FunctionalStatement(_))
        | (ReportSelection::RegulatorySchedule(_), ReportOutput::RegulatorySchedule(_))
        | (ReportSelection::CustomStatement(_), ReportOutput::CustomStatement(_)) => {
            let report = match report {
                ReportOutput::Statement(statement)
                | ReportOutput::FunctionalStatement(statement)
                | ReportOutput::RegulatorySchedule(statement) => statement.as_ref(),
                ReportOutput::CustomStatement(report) => &report.statement,
                _ => unreachable!("matched statement output"),
            };
            let Some((kind, _, _)) = selection.statement_columns() else {
                return Err(fa_journal::KernelError::Corrupt(
                    "a statement certificate lacks its statement columns".into(),
                )
                .into());
            };
            if entry.proposal.class == EntryClass::PENDING {
                return Ok(false);
            }
            if !entry.proposal.legs.iter().any(|leg| {
                report
                    .mappings
                    .iter()
                    .any(|mapping| mapping.account.id == leg.account_ref.0)
            }) {
                return Ok(false);
            }
            if kind.basis() == fa_statements::Basis::Stock {
                return Ok(report
                    .columns
                    .iter()
                    .any(|column| entry.proposal.effective_date <= column.effective_through));
            }
            let mut original = entry;
            let mut seen = BTreeSet::new();
            loop {
                if kind.excluded_classes().contains(&original.proposal.class) {
                    return Ok(false);
                }
                if original.proposal.class != EntryClass::REVERSAL {
                    break;
                }
                let [supersession] = original.proposal.supersession.as_slice() else {
                    return Err(fa_journal::KernelError::Corrupt(
                        "statement status reversal lacks its single target".into(),
                    )
                    .into());
                };
                if supersession.kind != fa_model::SupersessionKind::Reverses
                    || !seen.insert(supersession.target.vid)
                {
                    return Err(fa_journal::KernelError::Corrupt(
                        "statement status reversal lineage is invalid or cyclic".into(),
                    )
                    .into());
                }
                let target = entries.get(&supersession.target.vid).ok_or_else(|| {
                    fa_journal::KernelError::Corrupt(
                        "statement status reversal target is absent from the journal".into(),
                    )
                })?;
                if target.entry_digest != supersession.target.entry_digest {
                    return Err(fa_journal::KernelError::Corrupt(
                        "statement status reversal target digest differs from its lineage".into(),
                    )
                    .into());
                }
                original = target;
            }
        }
        _ => {
            return Err(fa_journal::KernelError::Corrupt(
                "certificate selector and report kind disagree".into(),
            )
            .into());
        }
    }
    let date = entry.proposal.effective_date;
    let fy = book
        .calendar
        .fiscal_year_of(date)
        .map_err(fa_journal::KernelError::from)?;
    let calendar = book
        .calendar
        .periods_for_year(fy)
        .map_err(fa_journal::KernelError::from)?;
    let period = fa_time::resolve_period(
        &calendar,
        date,
        entry
            .proposal
            .effective_period
            .as_ref()
            .map(|p| p.code.as_str()),
    )
    .map_err(|e| {
        BookError::Kernel(fa_journal::KernelError::Corrupt(format!(
            "certificate status period: {e:?}"
        )))
    })?;
    Ok(match selection {
        ReportSelection::TrialBalance(TrialBalanceSelection::Activity(periods))
        | ReportSelection::FunctionalTrialBalance(TrialBalanceSelection::Activity(periods))
        | ReportSelection::DimensionTrialBalance {
            selection: TrialBalanceSelection::Activity(periods),
            ..
        }
        | ReportSelection::FunctionalDimensionTrialBalance {
            selection: TrialBalanceSelection::Activity(periods),
            ..
        } => periods.binary_search(&period.code).is_ok(),
        // The explanation also names the entire period's fold digest and
        // watermark, so a contribution to another account changes its output.
        ReportSelection::ExplainBalance {
            period: selected, ..
        } => *selected == period.code,
        ReportSelection::Statement(_)
        | ReportSelection::FunctionalStatement(_)
        | ReportSelection::RegulatorySchedule(_)
        | ReportSelection::CustomStatement(_) => {
            selection
                .statement_columns()
                .is_some_and(|(_, periods, comparative)| {
                    periods.binary_search(&period.code).is_ok()
                        || comparative.binary_search(&period.code).is_ok()
                })
        }
        _ => false,
    })
}

pub(crate) fn open_item_selected(
    entry: &Entry,
    entries: &BTreeMap<VId, Entry>,
    account: Option<VId>,
) -> Result<bool, BookError> {
    let mut original = entry;
    let mut seen = BTreeSet::new();
    while original.proposal.class == EntryClass::REVERSAL {
        let [supersession] = original.proposal.supersession.as_slice() else {
            return Err(fa_journal::KernelError::Corrupt(
                "open-item status reversal lacks its single target".into(),
            )
            .into());
        };
        if supersession.kind != fa_model::SupersessionKind::Reverses
            || !seen.insert(supersession.target.vid)
        {
            return Err(fa_journal::KernelError::Corrupt(
                "open-item status reversal lineage is invalid or cyclic".into(),
            )
            .into());
        }
        let target = entries.get(&supersession.target.vid).ok_or_else(|| {
            fa_journal::KernelError::Corrupt(
                "open-item status reversal target is absent from the journal".into(),
            )
        })?;
        if target.entry_digest != supersession.target.entry_digest {
            return Err(fa_journal::KernelError::Corrupt(
                "open-item status reversal target digest differs from its lineage".into(),
            )
            .into());
        }
        original = target;
    }
    Ok(carries_open_items(original)
        && account.is_none_or(|account| {
            original
                .proposal
                .legs
                .iter()
                .any(|leg| leg.account_ref == account)
        }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_journal::{BalanceLimit, LimitScope, UnitPolicy};
    use fa_model::{EntryPayload, EntryRef, Erasable, LegPayload, Oid, SealKey, Supersession};
    use fa_money::{Amount, Side, UnitId, UnitRegistry};

    fn account() -> AccountRow {
        AccountRow {
            vid: VId(9),
            code: "AR".into(),
            name: "Receivables".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(UnitId(0)),
            limit: None,
            created_at: CommitSeq(2),
        }
    }

    fn context() -> BookContext {
        BookContext {
            book_id: Id128([9; 16]),
            calendar: fa_time::FiscalCalendar::monthly("cy", 1, 1).unwrap(),
            units: UnitRegistry::embedded().unwrap(),
            seal_key: SealKey([1; 32]),
            symbols: fa_model::SymbolTable::compiled(),
        }
    }

    fn posting(class: EntryClass, key: u8) -> Entry {
        let legs = vec![
            LegPayload::simple(Side::Debit, VId(1), Amount::new(UnitId(0), 100)),
            LegPayload::simple(Side::Credit, VId(2), Amount::new(UnitId(0), 100)),
        ];
        EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id: Id128([9; 16]),
            branch_id: Id128::TRUNK,
            class,
            effective_date: DateDay::from_ymd(2026, 1, 15).unwrap(),
            document_date: None,
            description: Erasable::seal(
                &"Certificate selection fixture".to_string(),
                None,
                &SealKey([1; 32]),
                [2; 32],
                [3; 24],
            ),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: vec![key],
            origin: EntryOrigin::Intent {
                intent_oid: Oid([key; 32]),
                intent_kind: 1,
            },
            principal_ref: VId(77),
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: (class == EntryClass::PENDING).then_some(fa_model::Pending {
                resolution_of: None,
                disposition: None,
                timeout_ns: None,
            }),
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
        .seal(Vec::new(), None)
        .unwrap()
    }

    fn reversal(target: &Entry, vid: VId, key: u8) -> Entry {
        let mut proposal = posting(EntryClass::ORIGINAL, key).proposal;
        proposal.class = EntryClass::REVERSAL;
        proposal.legs = target.proposal.legs.clone();
        for leg in &mut proposal.legs {
            leg.side = match leg.side {
                Side::Debit => Side::Credit,
                Side::Credit => Side::Debit,
            };
        }
        proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
        proposal.supersession.push(Supersession {
            target: EntryRef {
                vid,
                entry_digest: target.entry_digest,
            },
            kind: fa_model::SupersessionKind::Reverses,
            reason_code: 1,
        });
        proposal.seal(Vec::new(), None).unwrap()
    }

    fn wire_fixture(
        selection: ReportSelection,
        time_selection: Option<fa_journal::InstantSelection>,
    ) -> ReportCertificate {
        ReportCertificate {
            book_id: Id128([1; 16]),
            branch_id: Id128::TRUNK,
            known_at: CommitSeq(7),
            time_selection,
            registry_digest: [2; 32],
            selection,
            journal_root: [3; 32],
            journal_leaves: 4,
            // This fixture pins the body layout only. End-to-end facade tests
            // supply all seven genuine native certificates and replay them.
            inputs: Vec::new(),
            output: vec![0xaa, 0xbb],
            output_digest: [5; 32],
            completeness_grade: CompletenessGrade::Full,
            digest: [6; 32],
        }
    }

    #[test]
    fn trial_balance_v1_and_instant_v2_keep_their_original_body_layout() {
        let mut certificate = wire_fixture(TrialBalanceSelection::AsOf(DateDay(-2)).into(), None);
        let mut expected = CERTIFICATE_FORMAT.to_vec();
        for value in [REPLAY_SCOPE, AUTHORITY, OUTPUT_FORMAT] {
            expected.extend_from_slice(&u32::try_from(value.len()).unwrap().to_le_bytes());
            expected.extend_from_slice(value.as_bytes());
        }
        expected.extend_from_slice(&[1; 16]);
        expected.extend_from_slice(&Id128::TRUNK.0);
        expected.extend_from_slice(&7u64.to_le_bytes());
        expected.push(1); // Original AsOf selector tag; no report-kind envelope.
        expected.extend_from_slice(&(-2i32).to_le_bytes());
        expected.extend_from_slice(&[2; 32]);
        expected.extend_from_slice(&[3; 32]);
        expected.extend_from_slice(&4u64.to_le_bytes());
        expected.extend_from_slice(&0u32.to_le_bytes()); // Native input count.
        expected.extend_from_slice(&2u32.to_le_bytes());
        expected.extend_from_slice(&[0xaa, 0xbb]);
        expected.extend_from_slice(&[5; 32]);
        assert_eq!(certificate.body_bytes().unwrap(), expected);
        assert_eq!(certificate.format(), CERTIFICATE_FORMAT);

        let lower = fa_time::TimeObservation {
            recorded_at: 5,
            observed_utc_ns: 100,
            source: 0,
            monotonic_ok: true,
        };
        let upper = fa_time::TimeObservation {
            recorded_at: 10,
            observed_utc_ns: 200,
            source: 0,
            monotonic_ok: true,
        };
        let time = fa_journal::InstantSelection {
            resolution: fa_time::resolve_instant(&[lower, upper], 150, 12).unwrap(),
            lower_entry: VId(51),
            upper_entry: Some(VId(101)),
        };
        assert!(time.is_canonical());
        let mut time_bytes = Writer::new();
        write_time_selection(&mut time_bytes, &time);
        let time_bytes = time_bytes.finish().unwrap();
        certificate.known_at = CommitSeq(time.resolution.resolved_seq);
        let sequence_offset = CERTIFICATE_FORMAT.len()
            + [REPLAY_SCOPE, AUTHORITY, OUTPUT_FORMAT]
                .iter()
                .map(|value| 4 + value.len())
                .sum::<usize>()
            + 32;
        expected[sequence_offset..sequence_offset + 8]
            .copy_from_slice(&certificate.known_at.0.to_le_bytes());
        certificate.time_selection = Some(time.clone());
        expected[..CERTIFICATE_FORMAT.len()].copy_from_slice(INSTANT_CERTIFICATE_FORMAT);
        // V2 directly appends time evidence, without V3's option tag.
        expected.extend_from_slice(&time_bytes);
        assert_eq!(certificate.body_bytes().unwrap(), expected);
        assert_eq!(certificate.format(), INSTANT_CERTIFICATE_FORMAT);
        let mut reader = Reader::new(&time_bytes);
        assert_eq!(
            fa_journal::InstantSelection::read(&mut reader).unwrap(),
            time
        );
        reader.finish().unwrap();

        certificate.selection = ReportSelection::OpenItems {
            account: Some(VId(9)),
        };
        let with_time = certificate.body_bytes().unwrap();
        assert_eq!(certificate.format(), REPORT_CERTIFICATE_FORMAT);
        let time_offset = with_time.len() - time_bytes.len() - 1;
        assert_eq!(with_time[time_offset], 1);
        let mut reader = Reader::new(&with_time[time_offset..]);
        assert_eq!(
            reader
                .opt("time", fa_journal::InstantSelection::read)
                .unwrap(),
            Some(time)
        );
        reader.finish().unwrap();
        certificate.time_selection = None;
        let without_time = certificate.body_bytes().unwrap();
        assert_eq!(
            &without_time[..without_time.len() - 1],
            &with_time[..time_offset]
        );
        assert_eq!(without_time.last(), Some(&0));
    }

    /// fa-t8gk planted negatives: the v2 closure binds only the registries the
    /// report's computation reads, ignores a comment-only and layout-only
    /// registry edit (the v1 raw-text closure did not), and a changed normal
    /// side always moves it.
    #[test]
    fn registry_closure_binds_canonical_content_not_file_text() {
        let trial = ReportSelection::TrialBalance(TrialBalanceSelection::AsOf(DateDay(0)));
        let open_items = ReportSelection::OpenItems { account: None };
        let statement = ReportSelection::from(crate::StatementSelection {
            definition: crate::StatementDefinition::embedded("balance-sheet").unwrap(),
            periods: vec!["FY2026-P01".into()],
            comparative: Vec::new(),
        });
        let explain = ReportSelection::ExplainBalance {
            account: VId(9),
            period: "FY2026-P01".into(),
        };
        // Trial balance, open items, and statements bind the same 4 read
        // registries (account_types, entry_classes, units, foundations); only
        // balance explanations also bind reason_codes.
        assert_eq!(
            report_registries(&trial)
                .into_iter()
                .map(|(n, _)| n)
                .collect::<Vec<_>>(),
            vec!["account_types", "entry_classes", "units", "foundations"]
        );
        assert_eq!(report_registries(&open_items), report_registries(&trial));
        assert_eq!(report_registries(&statement), report_registries(&trial));
        assert_eq!(
            report_registries(&explain)
                .into_iter()
                .map(|(n, _)| n)
                .collect::<Vec<_>>(),
            vec![
                "account_types",
                "entry_classes",
                "units",
                "foundations",
                "reason_codes",
            ]
        );
        assert_eq!(
            registry_digest(&trial).unwrap(),
            registry_digest(&open_items).unwrap()
        );
        assert_eq!(
            registry_digest(&trial).unwrap(),
            registry_digest(&statement).unwrap()
        );
        assert_ne!(
            registry_digest(&trial).unwrap(),
            registry_digest(&explain).unwrap()
        );

        fn with<'a>(
            name: &str,
            text: &'a str,
            sources: Vec<(&'a str, &'a str)>,
        ) -> Vec<(&'a str, &'a str)> {
            sources
                .into_iter()
                .map(|(n, t)| (n, if n == name { text } else { t }))
                .collect()
        }
        let (name, text) = REPORT_REGISTRIES[0];
        assert_eq!(name, "account_types");
        let annotated: String = text
            .lines()
            .map(|line| format!("{line}   # a reviewer's note\n\n"))
            .collect();
        let restyled = format!("# a new header comment\n{annotated}");
        assert_ne!(restyled, text);
        let first = text
            .lines()
            .position(|l| l.trim() == "normal_balance = 0")
            .expect("an account type with a debit normal side");
        let flipped: String = text
            .lines()
            .enumerate()
            .map(|(i, l)| {
                if i == first {
                    "normal_balance = 1\n".to_string()
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        for selection in [&trial, &open_items, &statement, &explain] {
            let current = registry_digest(selection).unwrap();
            let v2 = |sources: &[(&str, &str)]| {
                canonical_closure(b"fa:report-registry-closure:v2", sources).unwrap()
            };
            assert_eq!(v2(&report_registries(selection)), current);
            assert_eq!(
                v2(&with(name, &restyled, report_registries(selection))),
                current
            );
            assert_ne!(
                v2(&with(name, &flipped, report_registries(selection))),
                current
            );
            assert_ne!(current, legacy_v2_registry_digest(selection).unwrap());
            // The defect: the raw-text closure moved on the same cosmetic edit.
            let raw = |sources: &[(&str, &str)]| {
                let leaves: Vec<(&str, [u8; 32])> = sources
                    .iter()
                    .map(|(n, t)| (*n, digest(b"fa:report-registry:v1", t.as_bytes())))
                    .collect();
                registry_closure(b"fa:report-registry-closure:v1", &leaves)
            };
            assert_eq!(
                raw(&legacy_report_registries(selection)),
                legacy_registry_digest(selection)
            );
            assert_ne!(
                raw(&with(name, &restyled, legacy_report_registries(selection))),
                legacy_registry_digest(selection)
            );
            assert_ne!(current, legacy_registry_digest(selection));
        }
        // Every embedded registry (current and legacy) parses, so no certificate is refused for it.
        for (name, text) in legacy_report_registries(&explain) {
            canonical_registry_digest(name, text).unwrap();
        }
    }

    #[test]
    fn report_selectors_round_trip_without_reinterpreting_legacy_tags() {
        let legacy = [
            TrialBalanceSelection::Periods(vec!["FY2026-P01".into()]),
            TrialBalanceSelection::AsOf(DateDay(20_000)),
            TrialBalanceSelection::Activity(vec!["FY2026-A1".into()]),
        ];
        for selection in legacy {
            let report = ReportSelection::from(selection.clone());
            let mut writer = Writer::new();
            report.write(&mut writer).unwrap();
            let bytes = writer.finish().unwrap();
            for version in [1, 2] {
                let mut reader = Reader::new(&bytes);
                assert_eq!(ReportSelection::read(&mut reader, version).unwrap(), report);
                reader.finish().unwrap();
            }
        }
        for selection in [
            ReportSelection::ExplainBalance {
                account: VId(9),
                period: "FY2026-A1".into(),
            },
            ReportSelection::OpenItems { account: None },
            ReportSelection::OpenItems {
                account: Some(VId(9)),
            },
        ] {
            let mut writer = Writer::new();
            selection.write(&mut writer).unwrap();
            let bytes = writer.finish().unwrap();
            let mut reader = Reader::new(&bytes);
            assert_eq!(ReportSelection::read(&mut reader, 3).unwrap(), selection);
            reader.finish().unwrap();
            // A new format must not accept the old selector and reconstruct
            // a different header while validating the old content digest.
            assert!(ReportSelection::read(&mut Reader::new(&bytes), 4).is_err());
            let certificate = wire_fixture(selection, None);
            assert_eq!(certificate.format(), REPORT_CERTIFICATE_FORMAT);
            assert_eq!(certificate.body_bytes().unwrap().last(), Some(&0));
        }
        let mut bad = Writer::new();
        bad.u8(0).u128(9).str(&"P".repeat(129));
        assert!(ReportSelection::read(&mut Reader::new(&bad.finish().unwrap()), 3).is_err());
        assert!(
            !ReportSelection::ExplainBalance {
                account: VId(9),
                period: String::new(),
            }
            .is_canonical()
        );
        assert!(ReportSelection::read(&mut Reader::new(&[255]), 3).is_err());
    }

    #[test]
    fn statement_certificates_pin_the_definition_and_reserve_v4() {
        let selection = ReportSelection::from(crate::StatementSelection {
            definition: crate::StatementDefinition::embedded("balance-sheet").unwrap(),
            periods: vec!["FY2026-P03".into()],
            comparative: vec!["FY2025-P03".into()],
        });
        let mut writer = Writer::new();
        selection.write(&mut writer).unwrap();
        let bytes = writer.finish().unwrap();
        let mut reader = Reader::new(&bytes);
        assert_eq!(ReportSelection::read(&mut reader, 4).unwrap(), selection);
        reader.finish().unwrap();
        assert!(ReportSelection::read(&mut Reader::new(&bytes), 3).is_err());
        let certificate = wire_fixture(selection, None);
        assert_eq!(certificate.format(), STATEMENT_CERTIFICATE_FORMAT);
        assert_eq!(certificate.output_format(), "fa:statement:v1");
        let original = certificate.body_bytes().unwrap();
        assert_eq!(original.last(), Some(&0));
        let mut changed = certificate.clone();
        if let ReportSelection::Statement(selection) = &mut changed.selection {
            selection.definition =
                crate::StatementDefinition::embedded("income-statement").unwrap();
        }
        assert_ne!(changed.body_bytes().unwrap(), original);
        let mut changed = certificate;
        if let ReportSelection::Statement(selection) = &mut changed.selection {
            selection.comparative = vec!["FY2024-P03".into()];
        }
        assert_ne!(changed.body_bytes().unwrap(), original);
    }

    #[test]
    fn books_with_genesis_units_retain_their_original_portable_registry_closure() {
        let units = fa_money::UnitRegistry::with_defaults();
        let selection = ReportSelection::from(crate::StatementSelection {
            definition: crate::StatementDefinition::embedded("balance-sheet").unwrap(),
            periods: vec!["FY2026-P03".into()],
            comparative: Vec::new(),
        });
        let mut cert = wire_fixture(selection, None);
        cert.registry_digest = book_report_registry_digest(&cert.selection, &units).unwrap();
        assert_ne!(
            cert.registry_digest,
            registry_digest(&cert.selection).unwrap()
        );
        let sources = offline_report_registries(&cert, &units).unwrap();
        let expected = fa_registry::toml::parse(GENESIS_UNITS_SOURCE).unwrap();
        assert_eq!(expected.arrays["unit"].len(), units.len());
        assert_eq!(sources[2], ("units".into(), expected.canonical_bytes()));
        assert!(
            offline_report_registries(&cert, &fa_money::UnitRegistry::embedded().unwrap()).is_err()
        );
    }

    #[test]
    fn offline_statement_export_binds_exact_registry_documents_and_book_units() {
        let selection = ReportSelection::from(crate::StatementSelection {
            definition: crate::StatementDefinition::embedded("balance-sheet").unwrap(),
            periods: vec!["FY2026-P03".into()],
            comparative: Vec::new(),
        });
        let mut certificate = wire_fixture(selection, None);
        certificate.registry_digest = registry_digest(&certificate.selection).unwrap();
        let units = fa_money::UnitRegistry::embedded().unwrap();
        let documents = offline_report_registries(&certificate, &units).unwrap();
        assert_eq!(
            documents
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            vec!["account_types", "entry_classes", "units", "foundations"]
        );
        let leaves = documents
            .iter()
            .map(|(name, bytes)| {
                (
                    name.as_str(),
                    digest(b"fa:registry-canonical-digest:v1", bytes),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            registry_closure(b"fa:report-registry-closure:v2", &leaves),
            certificate.registry_digest
        );
        let mut subset = fa_money::UnitRegistry::empty();
        subset
            .register(units.iter().next().unwrap().1.clone())
            .unwrap();
        assert_eq!(
            offline_report_registries(&certificate, &subset)
                .unwrap_err()
                .code,
            fa_notary::code::SCOPE_UNSUPPORTED
        );
        // Cardinality and unit codes are not sufficient: the same ID with a
        // changed scale would reinterpret every historical amount.
        let mut changed = fa_money::UnitRegistry::empty();
        for (id, unit) in units.iter() {
            let mut unit = unit.clone();
            if id.0 == 0 {
                unit.scale = 3;
            }
            changed.register(unit).unwrap();
        }
        assert_eq!(
            offline_report_registries(&certificate, &changed)
                .unwrap_err()
                .code,
            fa_notary::code::SCOPE_UNSUPPORTED
        );
        certificate.registry_digest = legacy_v2_registry_digest(&certificate.selection).unwrap();
        assert_eq!(
            offline_report_registries(&certificate, &units)
                .unwrap_err()
                .code,
            code::CERTIFICATE_REGISTRY_UNAVAILABLE
        );
    }

    #[test]
    fn offline_roll_forward_source_keeps_exact_units_and_narrow_stock_profile() {
        let mut certificate = wire_fixture(
            ReportSelection::TrialBalance(TrialBalanceSelection::AsOf(DateDay(20_000))),
            None,
        );
        certificate.registry_digest = registry_digest(&certificate.selection).unwrap();
        let units = fa_money::UnitRegistry::embedded().unwrap();
        let documents = offline_report_registries(&certificate, &units).unwrap();
        assert_eq!(
            documents
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["account_types", "entry_classes", "units", "foundations"]
        );
        let mut subset = fa_money::UnitRegistry::empty();
        subset
            .register(units.iter().next().unwrap().1.clone())
            .unwrap();
        assert_eq!(
            offline_report_registries(&certificate, &subset)
                .unwrap_err()
                .code,
            fa_notary::code::SCOPE_UNSUPPORTED
        );
        let mut changed = fa_money::UnitRegistry::empty();
        for (id, unit) in units.iter() {
            let mut unit = unit.clone();
            if id.0 == 0 {
                unit.scale = 3;
            }
            changed.register(unit).unwrap();
        }
        assert_eq!(
            offline_report_registries(&certificate, &changed)
                .unwrap_err()
                .code,
            fa_notary::code::SCOPE_UNSUPPORTED
        );
        let mut branch = certificate.clone();
        branch.branch_id = Id128([2; 16]);
        assert!(offline_report_registries(&branch, &units).is_err());
        // Every trunk native trial-balance selection is portable since the
        // summary trial balances' outsider verification (fa-70h4), with the
        // same registry closure as the as-of stock; off trunk none is.
        for selection in [
            TrialBalanceSelection::Periods(vec!["FY2026-P03".into()]),
            TrialBalanceSelection::Activity(vec!["FY2026-P03".into()]),
        ] {
            let mut other = certificate.clone();
            other.selection = ReportSelection::TrialBalance(selection);
            assert_eq!(
                offline_report_registries(&other, &units).unwrap(),
                documents
            );
            other.branch_id = Id128([2; 16]);
            assert!(offline_report_registries(&other, &units).is_err());
        }
    }

    #[test]
    fn functional_statement_v5_separates_native_bytes_and_binds_valuation_sources() {
        let definition = crate::StatementSelection {
            definition: crate::StatementDefinition::embedded("income-statement").unwrap(),
            periods: vec!["FY2026-P01".into()],
            comparative: vec!["FY2025-P01".into()],
        };
        let native = ReportSelection::Statement(Box::new(definition.clone()));
        let functional = ReportSelection::FunctionalStatement(Box::new(definition));
        let mut writer = Writer::new();
        functional.write(&mut writer).unwrap();
        let encoded = writer.finish().unwrap();
        let mut reader = Reader::new(&encoded);
        assert_eq!(ReportSelection::read(&mut reader, 5).unwrap(), functional);
        reader.finish().unwrap();
        for version in 1..5 {
            assert!(ReportSelection::read(&mut Reader::new(&encoded), version).is_err());
        }
        let native_inputs = statements(CommitSeq(7), &native);
        let functional_inputs = statements(CommitSeq(7), &functional);
        assert_eq!(functional_inputs[..INPUTS.len()], native_inputs);
        assert_eq!(functional_inputs.len(), native_inputs.len() + 1);
        assert!(
            functional_inputs
                .last()
                .unwrap()
                .contains("WHERE n.code = 'Rate'")
        );
        assert_eq!(
            report_registries(&functional)
                .into_iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>(),
            [
                "account_types",
                "entry_classes",
                "units",
                "foundations",
                "fx_laws",
                "rounding_laws"
            ],
        );
        assert_ne!(
            registry_digest(&functional).unwrap(),
            registry_digest(&native).unwrap()
        );
        let certificate = wire_fixture(functional, None);
        assert_eq!(
            certificate.format(),
            FUNCTIONAL_STATEMENT_CERTIFICATE_FORMAT
        );
        assert_eq!(
            certificate.output_format(),
            FUNCTIONAL_STATEMENT_OUTPUT_FORMAT
        );
        assert_eq!(certificate.body_bytes().unwrap().last(), Some(&0));
    }

    #[test]
    fn explanation_status_tracks_the_whole_period_and_special_period_identity() {
        let book = context();
        let mut report = ReportOutput::ExplainBalance(Box::new(BalanceExplanation {
            account: VId(9),
            account_row: account(),
            period: "FY2026-P01".into(),
            known_at: CommitSeq(7),
            fold_digest: [1; 32],
            watermark: None,
            cells: Vec::new(),
            pending: Vec::new(),
            contributions: Vec::new(),
            history: Vec::new(),
        }));
        let mut selection = ReportSelection::ExplainBalance {
            account: VId(9),
            period: "FY2026-P01".into(),
        };
        let mut entry = posting(EntryClass::ORIGINAL, 1);
        assert!(
            entry
                .proposal
                .legs
                .iter()
                .all(|leg| leg.account_ref != VId(9))
        );
        assert!(selected(&book, &selection, &report, &entry, &BTreeMap::new()).unwrap());
        entry.proposal.effective_date = DateDay::from_ymd(2026, 2, 15).unwrap();
        assert!(!selected(&book, &selection, &report, &entry, &BTreeMap::new()).unwrap());
        entry.proposal.class = EntryClass::ADJUSTING;
        entry.proposal.effective_date = DateDay::from_ymd(2026, 12, 31).unwrap();
        entry.proposal.effective_period = Some(fa_model::PeriodRef {
            calendar: "cy".into(),
            code: "FY2026-A1".into(),
        });
        selection = ReportSelection::ExplainBalance {
            account: VId(9),
            period: "FY2026-A1".into(),
        };
        if let ReportOutput::ExplainBalance(report) = &mut report {
            report.period = "FY2026-A1".into();
        }
        assert!(selected(&book, &selection, &report, &entry, &BTreeMap::new()).unwrap());
        entry.proposal.effective_period.as_mut().unwrap().code = "FY2026-P12".into();
        assert!(!selected(&book, &selection, &report, &entry, &BTreeMap::new()).unwrap());
    }

    #[test]
    fn functional_consolidation_v7_preserves_native_v6_and_binds_fx_sources() {
        let native = ReportSelection::Consolidation {
            period: "FY2026-P03".into(),
        };
        let functional = ReportSelection::FunctionalConsolidation {
            period: "FY2026-P03".into(),
        };
        for (selection, version, tag) in [(&native, 6, 4), (&functional, 7, 5)] {
            let mut writer = Writer::new();
            selection.write(&mut writer).unwrap();
            let bytes = writer.finish().unwrap();
            assert_eq!(bytes[0], tag);
            let mut reader = Reader::new(&bytes);
            assert_eq!(
                &ReportSelection::read(&mut reader, version).unwrap(),
                selection
            );
            reader.finish().unwrap();
            for other_version in (1..=7).filter(|candidate| *candidate != version) {
                assert!(ReportSelection::read(&mut Reader::new(&bytes), other_version).is_err());
            }
        }
        let native_inputs = statements(CommitSeq(7), &native);
        let functional_inputs = statements(CommitSeq(7), &functional);
        assert_eq!(functional_inputs[..INPUTS.len()], native_inputs);
        assert_eq!(functional_inputs.len(), INPUTS.len() + 1);
        assert!(
            functional_inputs
                .last()
                .unwrap()
                .contains("WHERE n.code = 'Rate'")
        );
        assert_eq!(
            report_registries(&native)
                .into_iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>(),
            [
                "account_types",
                "entry_classes",
                "units",
                "foundations",
                "account_roles",
                "rounding_laws"
            ]
        );
        assert_eq!(
            report_registries(&functional)
                .into_iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>(),
            [
                "account_types",
                "entry_classes",
                "units",
                "foundations",
                "account_roles",
                "fx_laws",
                "rounding_laws"
            ]
        );
        assert_ne!(
            registry_digest(&native).unwrap(),
            registry_digest(&functional).unwrap()
        );
        assert_eq!(
            wire_fixture(native, None).format(),
            CONSOLIDATION_CERTIFICATE_FORMAT
        );
        let certificate = wire_fixture(functional, None);
        assert_eq!(
            certificate.format(),
            FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT
        );
        assert_eq!(
            certificate.output_format(),
            FUNCTIONAL_CONSOLIDATION_OUTPUT_FORMAT
        );
        assert_eq!(certificate.body_bytes().unwrap().last(), Some(&0));
    }

    #[test]
    fn declared_consolidation_versions_bind_the_method_without_reinterpreting_legacy_selectors() {
        let period = "FY2026-P03".to_string();
        for (selection, legacy, version, tag, format) in [
            (
                ReportSelection::DeclaredConsolidation {
                    period: period.clone(),
                },
                ReportSelection::Consolidation {
                    period: period.clone(),
                },
                14,
                12,
                DECLARED_CONSOLIDATION_CERTIFICATE_FORMAT,
            ),
            (
                ReportSelection::DeclaredFunctionalConsolidation {
                    period: period.clone(),
                },
                ReportSelection::FunctionalConsolidation { period },
                15,
                13,
                DECLARED_FUNCTIONAL_CONSOLIDATION_CERTIFICATE_FORMAT,
            ),
        ] {
            let mut writer = Writer::new();
            selection.write(&mut writer).unwrap();
            let bytes = writer.finish().unwrap();
            assert_eq!(bytes[0], tag);
            let mut reader = Reader::new(&bytes);
            assert_eq!(
                ReportSelection::read(&mut reader, version).unwrap(),
                selection
            );
            reader.finish().unwrap();
            for other in (1..=18).filter(|other| *other != version) {
                assert!(ReportSelection::read(&mut Reader::new(&bytes), other).is_err());
            }
            // Native inputs and registry laws are the same; the certificate
            // selects how those authenticated journal declarations are used.
            assert_eq!(
                statements(CommitSeq(7), &selection),
                statements(CommitSeq(7), &legacy)
            );
            assert_eq!(
                registry_digest(&selection).unwrap(),
                registry_digest(&legacy).unwrap()
            );
            assert_eq!(selection.output_format(), legacy.output_format());
            let certificate = wire_fixture(selection, None);
            assert_eq!(certificate.format(), format);
            assert_ne!(
                certificate.body_bytes().unwrap(),
                wire_fixture(legacy, None).body_bytes().unwrap()
            );
            assert_eq!(certificate.body_bytes().unwrap().last(), Some(&0));
        }
    }

    #[test]
    fn a_consolidation_range_binds_its_columns_and_reads_only_under_its_own_versions() {
        let span = |label: &str, periods: &[&str]| crate::consolidation::ConsolidationSpan {
            label: label.into(),
            periods: periods.iter().map(|period| (*period).to_string()).collect(),
        };
        let range = crate::consolidation::ConsolidationRangeSelection {
            current: span("FY2026", &["FY2026-P01", "FY2026-P02", "FY2026-P03"]),
            comparative: Some(span("FY2025", &["FY2025-P01", "FY2025-P02"])),
        };
        for (selection, month, version, tag, format, output) in [
            (
                ReportSelection::DeclaredConsolidationRange(Box::new(range.clone())),
                ReportSelection::DeclaredConsolidation {
                    period: "FY2026-P03".into(),
                },
                17,
                14,
                DECLARED_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT,
                CONSOLIDATION_RANGE_OUTPUT_FORMAT,
            ),
            (
                ReportSelection::DeclaredFunctionalConsolidationRange(Box::new(range.clone())),
                ReportSelection::DeclaredFunctionalConsolidation {
                    period: "FY2026-P03".into(),
                },
                18,
                15,
                DECLARED_FUNCTIONAL_CONSOLIDATION_RANGE_CERTIFICATE_FORMAT,
                FUNCTIONAL_CONSOLIDATION_RANGE_OUTPUT_FORMAT,
            ),
        ] {
            assert!(selection.is_canonical());
            let mut writer = Writer::new();
            selection.write(&mut writer).unwrap();
            let bytes = writer.finish().unwrap();
            assert_eq!(bytes[0], tag);
            let mut reader = Reader::new(&bytes);
            assert_eq!(
                ReportSelection::read(&mut reader, version).unwrap(),
                selection
            );
            reader.finish().unwrap();
            for other in (1..=18).filter(|other| *other != version) {
                assert!(ReportSelection::read(&mut Reader::new(&bytes), other).is_err());
            }
            // A range reads the same registries as one month; only its
            // output and certificate formats are its own.
            assert_eq!(
                registry_digest(&selection).unwrap(),
                registry_digest(&month).unwrap()
            );
            assert_eq!(selection.output_format(), output);
            assert_ne!(selection.output_format(), month.output_format());
            let certificate = wire_fixture(selection, None);
            assert_eq!(certificate.format(), format);
            assert_eq!(certificate.body_bytes().unwrap().last(), Some(&0));
        }
        // Each column's periods are distinct and sorted, and bounded.
        let refused = [
            span("FY2026", &[]),
            span("", &["FY2026-P01"]),
            span("FY2026", &["FY2026-P02", "FY2026-P01"]),
            span("FY2026", &["FY2026-P01", "FY2026-P01"]),
            span("FY2026", &[""]),
        ];
        for bad in refused {
            for comparative in [false, true] {
                let selection = if comparative {
                    crate::consolidation::ConsolidationRangeSelection {
                        current: range.current.clone(),
                        comparative: Some(bad.clone()),
                    }
                } else {
                    crate::consolidation::ConsolidationRangeSelection {
                        current: bad.clone(),
                        comparative: None,
                    }
                };
                assert!(
                    !ReportSelection::DeclaredConsolidationRange(Box::new(selection))
                        .is_canonical(),
                    "{bad:?}"
                );
            }
        }
        let many: Vec<String> = (0..=crate::consolidation::MAX_RANGE_PERIODS)
            .map(|index| format!("P{index:04}"))
            .collect();
        let too_long = crate::consolidation::ConsolidationRangeSelection {
            current: crate::consolidation::ConsolidationSpan {
                label: "FY2026".into(),
                periods: many,
            },
            comparative: None,
        };
        assert!(!ReportSelection::DeclaredConsolidationRange(Box::new(too_long)).is_canonical());
    }

    #[test]
    fn dimension_trial_balance_v8_binds_its_dimension_values_and_reserves_its_tag() {
        let selection = ReportSelection::DimensionTrialBalance {
            selection: TrialBalanceSelection::Activity(vec!["FY2026-P03".into()]),
            dimension: "cost_center".into(),
            value: "CC10".into(),
        };
        let mut writer = Writer::new();
        selection.write(&mut writer).unwrap();
        let bytes = writer.finish().unwrap();
        assert_eq!(bytes[0], 6);
        let mut reader = Reader::new(&bytes);
        assert_eq!(ReportSelection::read(&mut reader, 8).unwrap(), selection);
        reader.finish().unwrap();
        // No earlier format reads the tag, and v8 reads no other selector.
        for version in 3..=7 {
            assert!(ReportSelection::read(&mut Reader::new(&bytes), version).is_err());
        }
        let mut consolidation = Writer::new();
        ReportSelection::Consolidation {
            period: "FY2026-P03".into(),
        }
        .write(&mut consolidation)
        .unwrap();
        assert!(
            ReportSelection::read(&mut Reader::new(&consolidation.finish().unwrap()), 8).is_err()
        );
        let certificate = wire_fixture(selection.clone(), None);
        assert_eq!(
            certificate.format(),
            DIMENSION_TRIAL_BALANCE_CERTIFICATE_FORMAT
        );
        assert_eq!(
            certificate.output_format(),
            DIMENSION_TRIAL_BALANCE_OUTPUT_FORMAT
        );
        assert_eq!(
            certificate.body_bytes().unwrap().last(),
            Some(&0),
            "no TimeEvidence selection"
        );
        // One more native input, holding only cost_center's values (id 2):
        // party and legal-entity values never enter the closure.
        let inputs = statements(CommitSeq(7), &selection);
        assert_eq!(inputs.len(), INPUTS.len() + 1);
        let bound = inputs.last().unwrap();
        assert!(
            bound.starts_with(
                "MATCH (n:DimensionValue) FOR SYSTEM_TIME AS OF SEQ 7 WHERE n.dimension_id = 2 "
            ),
            "{bound}"
        );
        let plain =
            ReportSelection::from(TrialBalanceSelection::Activity(vec!["FY2026-P03".into()]));
        assert_eq!(statements(CommitSeq(7), &plain).len(), INPUTS.len());
        // An unregistered dimension and an empty or oversized value are not
        // canonical selectors.
        let long = "C".repeat(fa_model::rea::MAX_REA_CODE_BYTES + 1);
        for (dimension, value) in [
            ("cost_centre", "CC10"),
            ("cost_center", ""),
            ("cost_center", long.as_str()),
        ] {
            assert!(
                !ReportSelection::DimensionTrialBalance {
                    selection: TrialBalanceSelection::AsOf(DateDay(1)),
                    dimension: dimension.into(),
                    value: value.into(),
                }
                .is_canonical(),
                "{dimension}={value}"
            );
        }
    }

    /// fa-doa9: a regulatory schedule is selector tag 7, read only by v9. The
    /// selector binds the complete schedule (form, schedule code,
    /// instruction version, code-mapped definition, declared inputs), so a
    /// changed instruction version is a different certificate question.
    #[test]
    fn regulatory_schedule_v9_binds_its_complete_schedule_and_reserves_its_tag() {
        use fa_statements::regulatory::RegulatoryScheduleDefinition;
        let normalized = crate::statements::RegulatorySelection {
            schedule: RegulatoryScheduleDefinition::ffiec_041_schedule_ri_2026q1(),
            periods: vec![
                "FY2026-P03".into(),
                "FY2026-P01".into(),
                "FY2026-P02".into(),
            ],
            comparative: vec![],
        }
        .normalize();
        let selection = ReportSelection::RegulatorySchedule(Box::new(normalized.clone()));
        assert_eq!(selection.clone().normalize(), selection);
        assert_eq!(
            normalized.periods,
            ["FY2026-P01", "FY2026-P02", "FY2026-P03"],
            "a year-to-date RI selects its periods in canonical order"
        );
        let mut writer = Writer::new();
        selection.write(&mut writer).unwrap();
        let bytes = writer.finish().unwrap();
        assert_eq!(bytes[0], 7);
        let mut reader = Reader::new(&bytes);
        assert_eq!(ReportSelection::read(&mut reader, 9).unwrap(), selection);
        reader.finish().unwrap();
        // No earlier format reads the tag, and v9 reads no other selector.
        for version in 3..=8 {
            assert!(ReportSelection::read(&mut Reader::new(&bytes), version).is_err());
        }
        let mut statement = Writer::new();
        ReportSelection::from(crate::StatementSelection {
            definition: crate::StatementDefinition::embedded("balance-sheet").unwrap(),
            periods: vec!["FY2026-P03".into()],
            comparative: vec![],
        })
        .write(&mut statement)
        .unwrap();
        assert!(ReportSelection::read(&mut Reader::new(&statement.finish().unwrap()), 9).is_err());
        let certificate = wire_fixture(selection.clone(), None);
        assert_eq!(certificate.format(), REGULATORY_SCHEDULE_CERTIFICATE_FORMAT);
        assert_eq!(
            certificate.output_format(),
            REGULATORY_SCHEDULE_OUTPUT_FORMAT
        );
        // No bound input beyond the native closure every report carries.
        assert_eq!(statements(CommitSeq(7), &selection).len(), INPUTS.len());
        // The selector is the whole schedule: another instruction version
        // encodes differently.
        let mut revised = normalized.clone();
        revised.schedule.instruction_version = "FFIEC-041-2026Q2".into();
        let mut other = Writer::new();
        ReportSelection::RegulatorySchedule(Box::new(revised))
            .write(&mut other)
            .unwrap();
        assert_ne!(other.finish().unwrap(), bytes);
        // No period, and a schedule that does not validate, are not
        // canonical selectors.
        let mut empty = normalized.clone();
        empty.periods.clear();
        assert!(!ReportSelection::RegulatorySchedule(Box::new(empty)).is_canonical());
        let mut invalid = normalized.clone();
        invalid.schedule.schedule_code.clear();
        assert!(!ReportSelection::RegulatorySchedule(Box::new(invalid)).is_canonical());
    }

    #[test]
    fn custom_statement_v11_pins_approval_layout_and_presentation_without_reusing_tags() {
        let definition = fa_statements::custom::CustomStatementDefinition::from_builtin(
            &crate::StatementDefinition::embedded("income-statement").unwrap(),
        );
        let selection =
            ReportSelection::CustomStatement(Box::new(crate::CustomStatementSelection {
                definition,
                activation: VId(77),
                activated_at: CommitSeq(5),
                functional: false,
                periods: vec!["FY2026-P03".into()],
                comparative: vec!["FY2025-P03".into()],
                presentation: Some(fa_statements::custom::PresentationRoundingSpec {
                    rounding_law: fa_money::RoundingLaw::HalfEven,
                    scale_reduction_digits: 5,
                    residual_line_code: "rounding".into(),
                    residual_line_label: "Presentation rounding".into(),
                }),
            }));
        assert!(selection.is_canonical());
        let encode = |selection: &ReportSelection| {
            let mut writer = Writer::new();
            selection.write(&mut writer).unwrap();
            writer.finish().unwrap()
        };
        let bytes = encode(&selection);
        assert_eq!(bytes[0], 9);
        let mut reader = Reader::new(&bytes);
        assert_eq!(ReportSelection::read(&mut reader, 11).unwrap(), selection);
        reader.finish().unwrap();
        for version in 1..=10 {
            assert!(ReportSelection::read(&mut Reader::new(&bytes), version).is_err());
        }
        let certificate = wire_fixture(selection.clone(), None);
        assert_eq!(certificate.format(), CUSTOM_STATEMENT_CERTIFICATE_FORMAT);
        assert_eq!(
            certificate.output_format(),
            crate::custom_statement::OUTPUT_FORMAT
        );
        assert_eq!(certificate.body_bytes().unwrap().last(), Some(&0));
        let inputs = statements(CommitSeq(7), &selection);
        assert_eq!(inputs.len(), INPUTS.len() + CUSTOM_STATEMENT_INPUTS);
        for (offset, kind, sequence) in [
            (0, "StatementDefinition", 7),
            (1, "Approval", 5),
            (2, "Book", 5),
            (3, "Account", 4),
            (4, "Book", 4),
        ] {
            assert!(inputs[INPUTS.len() + offset].starts_with(&format!(
                "MATCH (n:{kind}) FOR SYSTEM_TIME AS OF SEQ {sequence} "
            )));
            assert_eq!(
                input_snapshot(CommitSeq(7), &selection, INPUTS.len() + offset),
                CommitSeq(sequence)
            );
        }
        assert!(
            report_registries(&selection)
                .iter()
                .any(|(name, _)| *name == "rounding_laws")
        );
        for change in 0..5 {
            let mut modified = selection.clone();
            let ReportSelection::CustomStatement(layout) = &mut modified else {
                unreachable!()
            };
            match change {
                0 => layout.activation = VId(78),
                1 => layout.definition.lines[0].label.push_str(" revised"),
                2 => {
                    layout.presentation.as_mut().unwrap().rounding_law =
                        fa_money::RoundingLaw::Floor
                }
                3 => layout.activated_at = CommitSeq(6),
                _ => {
                    layout.presentation.as_mut().unwrap().residual_line_code =
                        "other_rounding".into()
                }
            }
            assert_ne!(
                encode(&modified),
                bytes,
                "every reviewed/output input is bound"
            );
        }
    }

    #[test]
    fn functional_custom_statement_v12_separates_basis_and_binds_original_rate_and_approval_sources()
     {
        let definition = fa_statements::custom::CustomStatementDefinition::from_builtin(
            &crate::StatementDefinition::embedded("income-statement").unwrap(),
        );
        let native = ReportSelection::CustomStatement(Box::new(crate::CustomStatementSelection {
            definition: definition.clone(),
            activation: VId(77),
            activated_at: CommitSeq(5),
            functional: false,
            periods: vec!["FY2026-P03".into()],
            comparative: vec!["FY2026-P02".into()],
            presentation: None,
        }));
        let mut functional = native.clone();
        let ReportSelection::CustomStatement(selected) = &mut functional else {
            unreachable!()
        };
        selected.functional = true;
        let encode = |selection: &ReportSelection| {
            let mut writer = Writer::new();
            selection.write(&mut writer).unwrap();
            writer.finish().unwrap()
        };
        let native_bytes = encode(&native);
        let functional_bytes = encode(&functional);
        assert_eq!(native_bytes[0], 9);
        assert_eq!(functional_bytes[0], 10);
        assert_eq!(
            native_bytes[1..],
            functional_bytes[1..],
            "the new basis tag does not insert a field into the v11 selector payload",
        );
        let mut reader = Reader::new(&functional_bytes);
        assert_eq!(ReportSelection::read(&mut reader, 12).unwrap(), functional);
        reader.finish().unwrap();
        for version in 1..=11 {
            assert!(ReportSelection::read(&mut Reader::new(&functional_bytes), version).is_err());
        }
        assert!(ReportSelection::read(&mut Reader::new(&native_bytes), 12).is_err());
        assert_eq!(
            ReportSelection::read(&mut Reader::new(&native_bytes), 11).unwrap(),
            native
        );
        assert!(!native.uses_functional_valuations());
        assert!(functional.uses_functional_valuations());

        let native_certificate = wire_fixture(native.clone(), None);
        let functional_certificate = wire_fixture(functional.clone(), None);
        assert_eq!(
            native_certificate.format(),
            CUSTOM_STATEMENT_CERTIFICATE_FORMAT
        );
        assert_eq!(
            functional_certificate.format(),
            FUNCTIONAL_CUSTOM_STATEMENT_CERTIFICATE_FORMAT
        );
        assert_eq!(
            native_certificate.output_format(),
            crate::custom_statement::OUTPUT_FORMAT
        );
        assert_eq!(
            functional_certificate.output_format(),
            crate::custom_statement::FUNCTIONAL_OUTPUT_FORMAT
        );
        assert_eq!(
            functional_certificate.body_bytes().unwrap().last(),
            Some(&0)
        );
        assert_ne!(
            native_certificate.body_bytes().unwrap(),
            functional_certificate.body_bytes().unwrap()
        );

        let inputs = statements(CommitSeq(7), &functional);
        assert_eq!(inputs.len(), 13);
        let rate = &inputs[INPUTS.len()];
        assert!(
            rate.starts_with(
                "MATCH (n:Document) FOR SYSTEM_TIME AS OF SEQ 7 WHERE n.code = 'Rate' "
            )
        );
        assert_eq!(
            input_snapshot(CommitSeq(7), &functional, INPUTS.len()),
            CommitSeq(7)
        );
        for (offset, kind, sequence) in [
            (0, "StatementDefinition", 7),
            (1, "Approval", 5),
            (2, "Book", 5),
            (3, "Account", 4),
            (4, "Book", 4),
        ] {
            let index = INPUTS.len() + 1 + offset;
            assert!(inputs[index].starts_with(&format!(
                "MATCH (n:{kind}) FOR SYSTEM_TIME AS OF SEQ {sequence} "
            )));
            assert_eq!(
                input_snapshot(CommitSeq(7), &functional, index),
                CommitSeq(sequence)
            );
        }
        assert_eq!(statements(CommitSeq(7), &native).len(), 12);
        assert_eq!(
            report_registries(&functional)
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>(),
            [
                "account_types",
                "entry_classes",
                "units",
                "foundations",
                "fx_laws",
                "rounding_laws"
            ],
            "functional valuation and presentation use one exact copy of each law registry",
        );
        assert_ne!(
            registry_digest(&native).unwrap(),
            registry_digest(&functional).unwrap()
        );

        // Even when all amounts are zero, the report must identify which basis
        // was asked. Functional evidence cannot be presented as a native report.
        let statement = fa_statements::custom::evaluate_custom(
            &definition,
            &fa_statements::StatementInput {
                book_id: Id128([1; 16]),
                branch_id: Id128::TRUNK,
                known_at: 7,
                accounts: Vec::new(),
                units: vec![1],
                columns: vec![fa_statements::ColumnInput {
                    label: "current".into(),
                    periods: vec!["FY2026-P03".into()],
                    effective_from: Some(DateDay(0)),
                    effective_through: DateDay(30),
                    balances: Vec::new(),
                }],
            },
        )
        .unwrap();
        let native_output = crate::CustomStatementReport {
            activation: VId(77),
            functional_unit: None,
            statement,
            presented: None,
        };
        let mut functional_output = native_output.clone();
        functional_output.functional_unit = Some(fa_money::UnitId(1));
        let bytes = functional_output.canonical_bytes().unwrap();
        assert_ne!(native_output.canonical_bytes().unwrap(), bytes);
        let mut reader = Reader::new(&bytes);
        assert_eq!(
            reader
                .fixed::<{ crate::custom_statement::FUNCTIONAL_OUTPUT_FORMAT.len() }>("format")
                .unwrap(),
            crate::custom_statement::FUNCTIONAL_OUTPUT_FORMAT.as_bytes()
        );
        assert_eq!(reader.str(64, "basis").unwrap(), "retained-base-amounts");
        assert_eq!(reader.u32("functional unit").unwrap(), 1);
        assert_eq!(reader.u128("approved activation").unwrap(), 77);
        assert_eq!(
            reader
                .bytes(MAX_CERTIFICATE_BYTES, "exact statement")
                .unwrap(),
            native_output.statement.canonical_bytes().unwrap()
        );
        assert_eq!(reader.u8("presentation").unwrap(), 0);
        reader.finish().unwrap();
    }

    #[test]
    fn consolidation_status_selects_ownership_at_the_period_end_within_the_group() {
        let through = DateDay::from_ymd(2026, 1, 31).unwrap();
        let members = BTreeMap::from([
            (Id128(1u128.to_be_bytes()), "PARENT".to_string()),
            (Id128(2u128.to_be_bytes()), "SUB".to_string()),
        ]);
        let original = fa_model::RelationshipSpec {
            from: VId(1),
            to: VId(2),
            kind: fa_model::RelationshipKind::Owns {
                pct: fa_model::OwnershipPct::new(4, 5).unwrap(),
            },
            basis: "direct_equity_ownership".into(),
            valid_from: DateDay::from_ymd(2026, 1, 1).unwrap(),
            valid_to: None,
        };
        let selected = |relationship: &fa_model::RelationshipSpec| {
            consolidation_control_selected(
                through,
                &members,
                false,
                Some(&ControlPayload::SchemaChange {
                    kind: fa_model::rea::SCHEMA_CHANGE_RECORD_RELATIONSHIP,
                    canonical_bytes: relationship.encode().unwrap(),
                }),
            )
            .unwrap()
        };
        assert!(selected(&original));
        let mut changed = original.clone();
        changed.valid_from = through;
        assert!(selected(&changed));
        changed.valid_from = DateDay::from_ymd(2026, 2, 1).unwrap();
        assert!(
            !selected(&changed),
            "future ownership leaves January current"
        );
        let mut changed = original.clone();
        changed.valid_to = Some(through);
        assert!(!selected(&changed), "the ownership end is exclusive");
        changed.valid_to = Some(DateDay::from_ymd(2026, 2, 1).unwrap());
        assert!(selected(&changed));
        for (from, to) in [(VId(1), VId(99)), (VId(99), VId(2))] {
            let mut changed = original.clone();
            changed.from = from;
            changed.to = to;
            assert!(!selected(&changed), "both endpoints must be group members");
        }
        for kind in [
            fa_model::RelationshipKind::Controls,
            fa_model::RelationshipKind::RelatedTo,
        ] {
            let mut changed = original.clone();
            changed.kind = kind;
            assert!(!selected(&changed));
        }
        let mut malformed = original.encode().unwrap();
        malformed.push(0);
        assert!(
            consolidation_control_selected(
                through,
                &members,
                false,
                Some(&ControlPayload::SchemaChange {
                    kind: fa_model::rea::SCHEMA_CHANGE_RECORD_RELATIONSHIP,
                    canonical_bytes: malformed,
                }),
            )
            .is_err(),
            "an undecodable relationship must not become an unrelated control"
        );
    }

    #[test]
    fn consolidation_status_selects_its_role_assignments_and_removals() {
        let through = DateDay::from_ymd(2026, 1, 31).unwrap();
        let members = BTreeMap::new();
        for assigned in [true, false] {
            for (role, relevant) in [
                ("contributed_capital", true),
                ("dividends", true),
                ("intercompany", true),
                ("intercompany_activity", true),
                ("investment_in_subsidiary", true),
                ("noncontrolling_interest", true),
                ("noncontrolling_interest_income", true),
                ("cash", false),
                ("receivable", false),
            ] {
                let control = ControlPayload::SchemaChange {
                    kind: fa_journal::account_role::SCHEMA_CHANGE_ACCOUNT_ROLE,
                    canonical_bytes: fa_journal::account_role::AccountRoleSpec {
                        account: VId(9),
                        role: role.into(),
                        assigned,
                    }
                    .encode()
                    .unwrap(),
                };
                assert_eq!(
                    consolidation_control_selected(through, &members, false, Some(&control))
                        .unwrap(),
                    relevant,
                    "role {role}, assigned {assigned}"
                );
            }
        }
        assert!(
            consolidation_control_selected(
                through,
                &members,
                false,
                Some(&ControlPayload::SchemaChange {
                    kind: fa_journal::account_role::SCHEMA_CHANGE_ACCOUNT_ROLE,
                    canonical_bytes: Vec::new(),
                }),
            )
            .is_err()
        );
    }

    #[test]
    fn open_item_status_follows_reversal_lineage_and_excludes_non_item_classes() {
        for (class, contributes) in [
            (EntryClass::ORIGINAL, true),
            (EntryClass::ADJUSTING, true),
            (EntryClass::CLOSING, true),
            (EntryClass::PENDING, false),
        ] {
            let original = posting(class, 1);
            let first = reversal(&original, VId(10), 2);
            let second = reversal(&first, VId(11), 3);
            let entries = BTreeMap::from([(VId(10), original), (VId(11), first)]);
            assert_eq!(
                open_item_selected(&second, &entries, None).unwrap(),
                contributes
            );
            assert_eq!(
                open_item_selected(&second, &entries, Some(VId(1))).unwrap(),
                contributes
            );
            assert!(!open_item_selected(&second, &entries, Some(VId(99))).unwrap());
        }
        let original = posting(EntryClass::ORIGINAL, 1);
        let mut first = reversal(&original, VId(10), 2);
        first.proposal.supersession[0].target.vid = VId(11);
        let entries = BTreeMap::from([(VId(11), first.clone())]);
        assert!(open_item_selected(&first, &entries, None).is_err());

        let mut wrong_digest = reversal(&original, VId(10), 2);
        wrong_digest.proposal.supersession[0].target.entry_digest[0] ^= 1;
        let entries = BTreeMap::from([(VId(10), original)]);
        assert!(
            open_item_selected(&wrong_digest, &entries, None).is_err(),
            "a reversal pointing at a mismatched target digest must fail closed"
        );
    }

    #[test]
    fn current_report_comparison_normalizes_only_the_outer_query_coordinate() {
        let explanation = BalanceExplanation {
            account: VId(9),
            account_row: account(),
            period: "FY2026-P01".into(),
            known_at: CommitSeq(7),
            fold_digest: [4; 32],
            watermark: Some(CommitSeq(5)),
            cells: Vec::new(),
            pending: Vec::new(),
            contributions: Vec::new(),
            history: vec![fa_registers::explain::CellChange {
                recorded_at: CommitSeq(5),
                unit_id: 0,
                debits: 100,
                credits: 0,
                debits_pending: 0,
                credits_pending: 0,
            }],
        };
        let original = ReportOutput::ExplainBalance(Box::new(explanation));
        let expected = original.canonical_bytes().unwrap();
        let mut later = original.clone();
        if let ReportOutput::ExplainBalance(report) = &mut later {
            report.known_at = CommitSeq(12);
        }
        later.normalize_known_at(original.known_at());
        assert_eq!(later.canonical_bytes().unwrap(), expected);
        if let ReportOutput::ExplainBalance(report) = &mut later {
            report.watermark = Some(CommitSeq(6));
            report.history[0].recorded_at = CommitSeq(6);
        }
        later.normalize_known_at(original.known_at());
        assert_ne!(later.canonical_bytes().unwrap(), expected);

        let item = fa_registers::open_items::OpenItem {
            entry: VId(10),
            ordinal: 0,
            account: VId(9),
            unit_id: 0,
            side: Side::Debit,
            effective_date: DateDay(20_000),
            recorded_at: CommitSeq(4),
            original: 100,
            applied: 0,
            applied_out: 0,
            open: 100,
            applications: Vec::new(),
        };
        let original = ReportOutput::OpenItems(OpenItemsReport {
            known_at: CommitSeq(7),
            account_filter: Some(VId(9)),
            accounts: BTreeMap::from([(VId(9), account())]),
            items: vec![item],
        });
        let expected = original.canonical_bytes().unwrap();
        let mut later = original.clone();
        if let ReportOutput::OpenItems(report) = &mut later {
            report.known_at = CommitSeq(12);
        }
        later.normalize_known_at(original.known_at());
        assert_eq!(later.canonical_bytes().unwrap(), expected);
        if let ReportOutput::OpenItems(report) = &mut later {
            report.items[0].recorded_at = CommitSeq(5);
        }
        later.normalize_known_at(original.known_at());
        assert_ne!(later.canonical_bytes().unwrap(), expected);
    }

    #[test]
    fn metadata_status_compares_only_the_fields_the_report_emits() {
        let row = account();
        let trial = AccountMetadata::TrialBalance {
            code: row.code.clone(),
            name: row.name.clone(),
            account_type: row.account_type,
        };
        let complete = AccountMetadata::Complete(row.clone());
        let mut later = row;
        later.limit = Some(BalanceLimit {
            lower: None,
            upper: Some(1_000),
            scope: LimitScope::Period,
        });
        assert_eq!(trial.project(later.clone()), trial);
        assert_ne!(complete.project(later.clone()), complete);
        later.name = "Renamed receivables".into();
        assert_ne!(trial.project(later.clone()), trial);
        assert_ne!(complete.project(later), complete);
    }
}
