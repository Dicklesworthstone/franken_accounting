//! Financial statements over a pinned journal snapshot (plan §12.1).
//!
//! The built-in definition is a bounded, canonical input, not a lookup made
//! again during replay. Retaining a statement certificate journals its complete
//! definition snapshot. Independent custom-definition activation, presentation
//! rounding, translation and consolidation remain separate operations.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_journal::chart::{AccountEffectivity, ChartSnapshot};
use fa_journal::genesis::BookContext;
use fa_journal::refusal::{Refusal, exit};
use fa_journal::rows::{AccountRow, PeriodRow, bytes};
use fa_model::symbols::{label, property};
use fa_model::{DecodeError, EncodeError, Id128, Reader, Writer, period_vid};
use fa_statements::custom::{
    AccountRoleMap, CustomStatementDefinition, StatementLintReport,
    lint_custom_statement_definition_with_roles, lint_statement_definition,
};
use fa_statements::regulatory::RegulatoryScheduleDefinition;
use fa_statements::{
    Account, AccountBalance, Basis, ColumnInput, ExcludedQuantityUnit, Statement,
    StatementDefinition, StatementError, StatementInput, StatementKind,
};
use fa_time::DateDay;
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, QueryCx, VId};

use crate::{AsyncBook, BookError, Outcome};

pub const STATEMENT_INVALID: &str = "FA-REF-152";
const MAX_PERIODS: usize = 65_536;
const MAX_DEFINITION_BYTES: usize = fa_statements::MAX_DEFINITION_BYTES;
/// A schedule's definition decodes within 65,536 bytes; its form, codes,
/// instruction version and declared inputs fit in the rest.
const MAX_SCHEDULE_BYTES: usize = 131_072;

/// One definition and up to two period columns, all at the same known-at.
/// Stock columns fold inception through the last selected period's end;
/// activity columns fold the exact selected period identities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementSelection {
    pub definition: StatementDefinition,
    pub periods: Vec<String>,
    /// An empty list requests no comparative column.
    pub comparative: Vec<String>,
}

impl StatementSelection {
    pub(crate) fn normalize(mut self) -> Self {
        self.periods.sort();
        self.periods.dedup();
        self.comparative.sort();
        self.comparative.dedup();
        self
    }

    pub(crate) fn is_canonical(&self) -> bool {
        !self.periods.is_empty()
            && canonical_periods(&self.periods)
            && canonical_periods(&self.comparative)
            && self
                .definition
                .canonical_bytes()
                .is_ok_and(|bytes| bytes.len() <= MAX_DEFINITION_BYTES)
    }

    pub(crate) fn write(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.bytes(&self.definition.canonical_bytes()?)
            .list(&self.periods, |w, period| {
                w.str(period);
            })
            .list(&self.comparative, |w, period| {
                w.str(period);
            });
        Ok(())
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let definition =
            StatementDefinition::decode(r.bytes(MAX_DEFINITION_BYTES, "statement definition")?)
                .map_err(|_| r.invalid("canonical statement definition"))?;
        let selection = Self {
            definition,
            periods: read_periods(r)?,
            comparative: read_periods(r)?,
        };
        if !selection.is_canonical() {
            return Err(r.invalid("canonical statement selection"));
        }
        Ok(selection)
    }
}

/// Sorted, unique, bounded period codes.
fn canonical_periods(values: &[String]) -> bool {
    values.len() <= MAX_PERIODS
        && values
            .iter()
            .all(|value| !value.is_empty() && value.len() <= 128)
        && values.windows(2).all(|pair| pair[0] < pair[1])
}

fn read_periods(r: &mut Reader<'_>) -> Result<Vec<String>, DecodeError> {
    let count = r.count(MAX_PERIODS, "statement periods")?;
    let mut periods = Vec::new();
    for _ in 0..count {
        periods.push(r.str(128, "statement period")?.to_string());
    }
    Ok(periods)
}

/// A regulatory schedule (plan §12.6) and up to two period columns, all at
/// the same known-at. The certificate binds the complete schedule: its form,
/// schedule code, instruction version, its definition, which maps the chart
/// by account code, and the Instrument inputs it declares. Replay decodes
/// that schedule; it never looks one up again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegulatorySelection {
    pub schedule: RegulatoryScheduleDefinition,
    pub periods: Vec<String>,
    /// An empty list requests no comparative column.
    pub comparative: Vec<String>,
}

impl RegulatorySelection {
    pub(crate) fn normalize(mut self) -> Self {
        self.periods.sort();
        self.periods.dedup();
        self.comparative.sort();
        self.comparative.dedup();
        self
    }

    pub(crate) fn is_canonical(&self) -> bool {
        !self.periods.is_empty()
            && canonical_periods(&self.periods)
            && canonical_periods(&self.comparative)
            && self
                .schedule
                .canonical_bytes()
                .is_ok_and(|bytes| bytes.len() <= MAX_SCHEDULE_BYTES)
    }

    /// Only a canonical selection is written: `is_canonical` admitted a
    /// schedule that validates and encodes within its bound.
    pub(crate) fn write(&self, w: &mut Writer) -> Result<(), EncodeError> {
        let schedule = self
            .schedule
            .canonical_bytes()
            .map_err(|_| EncodeError::LengthOverflow)?;
        w.bytes(&schedule)
            .list(&self.periods, |w, period| {
                w.str(period);
            })
            .list(&self.comparative, |w, period| {
                w.str(period);
            });
        Ok(())
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let schedule = RegulatoryScheduleDefinition::decode_canonical(
            r.bytes(MAX_SCHEDULE_BYTES, "regulatory schedule")?,
        )
        .map_err(|_| r.invalid("canonical regulatory schedule"))?;
        let selection = Self {
            schedule,
            periods: read_periods(r)?,
            comparative: read_periods(r)?,
        };
        if !selection.is_canonical() {
            return Err(r.invalid("canonical regulatory schedule selection"));
        }
        Ok(selection)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedStatement {
    pub statement: Statement,
    pub certificate: crate::ReportCertificate,
}

pub(crate) fn invalid(why: impl Into<String>) -> Refusal {
    Refusal::new(
        STATEMENT_INVALID,
        exit::REFUSAL,
        why,
        "plan §12.1 / FA-INV-04 mapping-partition (exact statement over the journal)",
        "select balance-sheet or income-statement with an existing period; correct the named mapping or input and recompute from the journal without adding a balancing entry",
    )
}

/// The definitions `fa statement lint` names: the two registered built-ins,
/// the small-company presets, which place accounts by role (plan §12.1,
/// fa-r8zg.36), and the regulatory schedules, which list the accounts of the
/// us-bank-call-report template (plan §12.6, fa-doa9).
pub const LINTABLE_DEFINITIONS: &[&str] = &[
    "balance-sheet",
    "income-statement",
    "us_gaap_small_company_balance_sheet",
    "us_gaap_small_company_income_statement",
    "ffiec_041_schedule_rc_2026q1",
    "ffiec_041_schedule_ri_2026q1",
    "fr_y9c_schedule_hc_2026q1",
];

/// The named definitions that map accounts by role or by listed code rather
/// than by whole type, at their current version. A certificate embeds the
/// version it was issued under, so an earlier one is never looked up here.
fn named_custom(name: &str) -> Option<CustomStatementDefinition> {
    Some(match name {
        "us_gaap_small_company_balance_sheet" => {
            CustomStatementDefinition::us_gaap_small_company_balance_sheet_v2()
        }
        "us_gaap_small_company_income_statement" => {
            CustomStatementDefinition::us_gaap_small_company_income_statement_v2()
        }
        "ffiec_041_schedule_rc_2026q1" => {
            RegulatoryScheduleDefinition::ffiec_041_schedule_rc_2026q1_v2().statement_definition
        }
        "ffiec_041_schedule_ri_2026q1" => {
            RegulatoryScheduleDefinition::ffiec_041_schedule_ri_2026q1_v2().statement_definition
        }
        "fr_y9c_schedule_hc_2026q1" => {
            RegulatoryScheduleDefinition::fr_y9c_schedule_hc_2026q1_v2().statement_definition
        }
        _ => return None,
    })
}

/// A definition [`LINTABLE_DEFINITIONS`] names, as the layout a company edits
/// under a name of its own (`fa statement template`).
#[must_use]
pub fn definition_template(name: &str) -> Option<CustomStatementDefinition> {
    named_custom(name).or_else(|| {
        let builtin = StatementDefinition::embedded(name).ok()?;
        Some(CustomStatementDefinition::from_builtin(&builtin))
    })
}

/// The roles each account holds, as a by-role definition reads them.
pub(crate) fn role_map(roles: &crate::account_role::AccountRoles) -> AccountRoleMap {
    let mut held = AccountRoleMap::new();
    for control in roles.assigned() {
        held.entry(control.spec.account.0)
            .or_default()
            .insert(control.spec.role.clone());
    }
    held
}

/// The roles `definition` reads at the recorded sequence `at`: those of every
/// account when it places accounts by role, and none otherwise.
pub(crate) fn roles_read_by<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    definition: &CustomStatementDefinition,
    at: CommitSeq,
) -> Result<AccountRoleMap, fa_journal::KernelError> {
    if !definition.places_by_role() {
        return Ok(AccountRoleMap::new());
    }
    Ok(role_map(&fa_journal::account_roles_at(db, book, at)?))
}

/// The chart as a statement reads it. An account that became a summary (`fa
/// chart promote`) takes no new postings but keeps the entries it has, so a
/// statement places it on a line wherever they count.
#[derive(Clone, Debug, Default)]
pub(crate) struct StatementChart {
    accounts: BTreeMap<u128, Account>,
    promoted: BTreeSet<u128>,
}

impl StatementChart {
    pub(crate) fn of(chart: &ChartSnapshot) -> Self {
        let mut read = Self::default();
        for account in chart.accounts().values() {
            read.push(account.clone(), chart.is_promoted(account.vid));
        }
        read
    }

    fn push(&mut self, account: AccountRow, promoted: bool) {
        let id = account.vid.0;
        if promoted {
            self.promoted.insert(id);
        }
        self.accounts.insert(
            id,
            Account {
                id,
                code: account.code,
                name: account.name,
                account_type: account.account_type,
                is_leaf: account.is_leaf,
            },
        );
    }

    pub(crate) fn account(&self, id: u128) -> Option<&Account> {
        self.accounts.get(&id)
    }

    pub(crate) fn ids(&self) -> impl Iterator<Item = u128> + '_ {
        self.accounts.keys().copied()
    }

    /// Whether the account can have entries: a posting account or one that
    /// became a summary later. A summary from the start has none.
    pub(crate) fn can_have_entries(&self, account: &Account) -> bool {
        account.is_leaf || self.promoted.contains(&account.id)
    }

    /// The accounts a definition is evaluated or checked over, in code order.
    /// `is_leaf` marks those that need a line: the posting accounts, and a
    /// promoted account that has an amount or whose code the definition names.
    fn placed(&self, named: &BTreeSet<&str>, with_amount: &BTreeSet<u128>) -> Vec<Account> {
        let mut accounts: Vec<Account> = self
            .accounts
            .values()
            .map(|account| Account {
                is_leaf: account.is_leaf
                    || self.promoted.contains(&account.id)
                        && (with_amount.contains(&account.id)
                            || named.contains(account.code.as_str())),
                ..account.clone()
            })
            .collect();
        accounts.sort_by(|a, b| a.code.cmp(&b.code).then(a.id.cmp(&b.id)));
        accounts
    }

    /// The accounts `definition` has to place before any amount is known.
    pub(crate) fn placed_by(&self, definition: &CustomStatementDefinition) -> Vec<Account> {
        self.placed(&definition.named_codes(), &BTreeSet::new())
    }
}

/// Lint the named definition against a chart and the roles its accounts hold
/// (plan §12.1, FA-INV-04 mapping partition): covered leaves no line maps or
/// several lines map, listed accounts that are missing or of another type,
/// and accounts a catch-all took although their role belongs on another line.
pub(crate) fn lint(
    name: &str,
    chart: &StatementChart,
    roles: &AccountRoleMap,
) -> Result<StatementLintReport, Refusal> {
    let linted = match named_custom(name) {
        Some(definition) => lint_custom_statement_definition_with_roles(
            &definition,
            &chart.placed_by(&definition),
            roles,
        ),
        None => match StatementDefinition::embedded(name) {
            Ok(definition) => lint_statement_definition(
                &definition,
                &chart.placed(&BTreeSet::new(), &BTreeSet::new()),
            ),
            Err(_) => {
                return Err(invalid(format!(
                    "unknown statement definition `{name}`; lint names {}",
                    LINTABLE_DEFINITIONS.join(", ")
                )));
            }
        },
    };
    linted.map_err(|error| invalid(error.to_string()))
}

/// Why a definition does not fit a chart, from its lint: the accounts and
/// roles in the way.
pub(crate) fn misfit(report: &StatementLintReport) -> String {
    const NAMED: usize = 8;
    fn listed<T>(items: &[T], show: impl Fn(&T) -> String) -> String {
        let mut text = items
            .iter()
            .take(NAMED)
            .map(show)
            .collect::<Vec<_>>()
            .join(", ");
        if let Some(more) = items.len().checked_sub(NAMED).filter(|more| *more > 0) {
            text.push_str(&format!(" and {more} more"));
        }
        text
    }
    let code = |code: &String| format!("`{code}`");
    let mut why = Vec::new();
    if !report.missing_required_roles.is_empty() {
        why.push(format!(
            "it places accounts by role and no account of this chart has a role (it uses {})",
            report.missing_required_roles.join(", ")
        ));
    }
    if !report.misrouted_catch_all_absorptions.is_empty() {
        why.push(format!(
            "accounts whose role belongs on another line: {}",
            listed(&report.misrouted_catch_all_absorptions, |a| format!(
                "`{}` ({}) on {}",
                a.account_code,
                a.account_roles.join(", "),
                a.line_code
            ))
        ));
    }
    for (what, codes) in [
        ("accounts on no line", &report.unmapped_leaves),
        (
            "listed accounts the chart does not have",
            &report.unknown_referenced_codes,
        ),
        (
            "listed accounts that are summaries",
            &report.summary_referenced_codes,
        ),
        (
            "listed accounts the statement does not cover",
            &report.outside_coverage_codes,
        ),
    ] {
        if !codes.is_empty() {
            why.push(format!("{what}: {}", listed(codes, code)));
        }
    }
    if !report.multiply_mapped_leaves.is_empty() {
        why.push(format!(
            "accounts on several lines: {}",
            listed(&report.multiply_mapped_leaves, |(account, lines)| format!(
                "`{account}` on {}",
                lines.join(" and ")
            ))
        ));
    }
    if !report.mismatched_type_codes.is_empty() {
        why.push(format!(
            "listed accounts of another type: {}",
            listed(&report.mismatched_type_codes, |m| format!("`{}`", m.code))
        ));
    }
    format!(
        "`{}` does not fit this chart: {}",
        report.definition_name,
        why.join("; ")
    )
}

/// The refusal of a named definition that does not fit, with the commands
/// that show and repair the accounts in the way.
fn does_not_fit(report: &StatementLintReport) -> Refusal {
    let name = &report.definition_name;
    Refusal::new(
        STATEMENT_INVALID,
        exit::REFUSAL,
        misfit(report),
        "plan §12.1 / FA-INV-04 mapping-partition (every account on exactly one line, its own)",
        format!(
            "fa statement lint --definition {name} lists every account and its line; fa chart role <account> <role> gives an account the role its line selects by, or name another definition"
        ),
    )
}

/// One line of a statement definition's share of an engagement's
/// uncorrected misstatements (plan §11.12, `audit.sud` per statement line):
/// the line's amount had every uncorrected proposal been booked, under the
/// line's own sign, in the engagement's unit. A formula line is computed
/// from the lines it names, exactly as the statement computes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UncorrectedLine {
    pub code: String,
    pub label: String,
    pub amount: i128,
}

/// The uncorrected misstatements over one definition's lines: the income
/// statement's under the rollover method, the balance sheet's under the iron
/// curtain method (SAB 108). Mechanics only; materiality stays the
/// auditor's judgment (plan §0.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UncorrectedStatement {
    pub definition: String,
    pub title: String,
    pub kind: fa_statements::StatementKind,
    pub lines: Vec<UncorrectedLine>,
    /// Accounts of the uncorrected items that a catch-all line took because
    /// no other line claims them, so a reader can judge whether they belong
    /// there.
    pub absorbed: Vec<AbsorbedAccount>,
}

/// An account a statement presents on a catch-all line (fa-r8zg.36).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbsorbedAccount {
    pub account: String,
    pub name: String,
    pub line: String,
}

/// The kind of the definition `name` names, when it is one `fa statement
/// lint` takes.
#[must_use]
pub fn statement_definition_kind(name: &str) -> Option<fa_statements::StatementKind> {
    mapping_definition(name)
        .ok()
        .map(|definition| definition.kind)
}

/// A definition by a name `fa statement lint` takes, as its line mappings.
pub(crate) fn mapping_definition(name: &str) -> Result<CustomStatementDefinition, Refusal> {
    if let Some(definition) = named_custom(name) {
        return Ok(definition);
    }
    StatementDefinition::embedded(name)
        .map(|definition| CustomStatementDefinition::from_builtin(&definition))
        .map_err(|_| {
            invalid(format!(
                "unknown statement definition `{name}`; one of {}",
                LINTABLE_DEFINITIONS.join(", ")
            ))
        })
}

/// Attribute legs `(account, side, mantissa)` to `definition`'s lines. A leg
/// whose account type the definition does not cover is not on it (an asset
/// leg is not on an income statement). The definition must fit the whole
/// chart, under the roles its accounts hold, exactly as `fa statement lint`
/// checks it: a line that is wrong for one account is not evidence for another.
/// A leg on an account that became a summary since is on that account's line.
pub(crate) fn uncorrected_statement(
    definition: &CustomStatementDefinition,
    chart: &StatementChart,
    roles: &AccountRoleMap,
    legs: &[(u128, fa_money::Side, i128)],
) -> Result<UncorrectedStatement, Refusal> {
    use fa_money::Side;
    use fa_statements::Sign;
    use fa_statements::custom::CustomLineSource;
    let overflow = || invalid("the uncorrected misstatements overflow a statement line");
    let covered = definition.kind.covered_types();
    let with_amount = legs.iter().map(|(account, _, _)| *account).collect();
    let placed = chart.placed(&definition.named_codes(), &with_amount);
    let accounts: BTreeMap<u128, &Account> =
        placed.iter().map(|account| (account.id, account)).collect();
    let report = lint_custom_statement_definition_with_roles(definition, &placed, roles)
        .map_err(|error| invalid(error.to_string()))?;
    if !report.is_clean() {
        return Err(does_not_fit(&report));
    }
    let line_of: BTreeMap<&str, &str> = report
        .mappings
        .iter()
        .map(|(account, line)| (account.as_str(), line.as_str()))
        .collect();
    let signs: BTreeMap<&str, Sign> = definition
        .lines
        .iter()
        .filter_map(|line| match &line.source {
            CustomLineSource::AccountSet { sign, .. } => Some((line.code.as_str(), *sign)),
            CustomLineSource::Formula { .. } => None,
        })
        .collect();
    let mut touched = std::collections::BTreeSet::new();
    let mut mapped_totals: std::collections::BTreeMap<&str, i128> =
        std::collections::BTreeMap::new();
    for &(account_id, side, mantissa) in legs {
        let account = accounts.get(&account_id).ok_or_else(|| {
            invalid(format!(
                "an uncorrected proposal names account {account_id:032x}, which the chart does not have"
            ))
        })?;
        if !covered.contains(&account.account_type) {
            continue;
        }
        let placed = line_of
            .get(account.code.as_str())
            .and_then(|line| signs.get(line).map(|sign| (*line, *sign)));
        let Some((code, sign)) = placed else {
            return Err(invalid(format!(
                "account `{}` is not a posting account on a line of `{}`; fa statement lint --definition {} lists every account and its line",
                account.code, definition.name, definition.name
            )));
        };
        touched.insert(account.code.as_str());
        let signed = match (side, sign) {
            (Side::Debit, Sign::Debit) | (Side::Credit, Sign::Credit) => mantissa,
            _ => mantissa.checked_neg().ok_or_else(overflow)?,
        };
        let total = mapped_totals.entry(code).or_insert(0);
        *total = total.checked_add(signed).ok_or_else(overflow)?;
    }
    let mut values: std::collections::BTreeMap<&str, i128> = std::collections::BTreeMap::new();
    let mut lines = Vec::with_capacity(definition.lines.len());
    for line in &definition.lines {
        let amount = match &line.source {
            CustomLineSource::AccountSet { .. } => {
                mapped_totals.get(line.code.as_str()).copied().unwrap_or(0)
            }
            CustomLineSource::Formula { add, subtract } => {
                let mut amount = 0i128;
                for (names, negate) in [(add, false), (subtract, true)] {
                    for name in names {
                        let value = *values.get(name.as_str()).ok_or_else(|| {
                            invalid(format!(
                                "formula line `{}` of `{}` names `{name}`, which is not an earlier line",
                                line.code, definition.name
                            ))
                        })?;
                        amount = if negate {
                            amount.checked_sub(value)
                        } else {
                            amount.checked_add(value)
                        }
                        .ok_or_else(overflow)?;
                    }
                }
                amount
            }
        };
        values.insert(line.code.as_str(), amount);
        lines.push(UncorrectedLine {
            code: line.code.clone(),
            label: line.label.clone(),
            amount,
        });
    }
    Ok(UncorrectedStatement {
        definition: definition.name.clone(),
        title: definition.title.clone(),
        kind: definition.kind,
        lines,
        absorbed: report
            .catch_all_absorptions
            .iter()
            .filter(|absorbed| touched.contains(absorbed.account_code.as_str()))
            .map(|absorbed| AbsorbedAccount {
                account: absorbed.account_code.clone(),
                name: absorbed.account_name.clone(),
                line: absorbed.line_code.clone(),
            })
            .collect(),
    })
}

pub(crate) fn read<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    selection: StatementSelection,
    known_at: Option<CommitSeq>,
) -> Outcome<Statement> {
    cx.checkpoint().map_err(BookError::Context)?;
    let selection = selection.normalize();
    if !selection.is_canonical() {
        return Ok(Err(invalid("select nonempty, bounded statement periods")));
    }
    let head = db.frontier().map_err(fa_journal::KernelError::from)?;
    let at = known_at.unwrap_or(head);
    if at > head {
        return Ok(Err(invalid(format!(
            "statement known-at {} is beyond book head {}",
            at.0, head.0
        ))));
    }
    let historical = crate::certificate::context_at(db, book, at)?;
    report_at(db, historical.book(), &selection, at)
}

/// All values originate in the literal fold at `at`. Register cells, cached
/// statement totals and the current chart are never inputs to this function.
pub(crate) fn report_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    selection: &StatementSelection,
    at: CommitSeq,
) -> Outcome<Statement> {
    report_at_basis(db, book, selection, at, false)
}

/// The same historical chart partition and definition, valued from the
/// journal's retained functional amounts. No current rate is selected and no
/// monetary entry is generated. Outstanding pending holds are not earnings or
/// posted stock and are therefore excluded by the authoritative folds.
pub(crate) fn report_functional_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    selection: &StatementSelection,
    at: CommitSeq,
) -> Outcome<Statement> {
    report_at_basis(db, book, selection, at, true)
}

/// The schedules `fa statement regulatory` evaluates, as (form, schedule,
/// the report quarter whose instructions the schedule records).
pub const REGULATORY_SCHEDULES: &[(&str, &str, &str)] = &[
    ("041", "RC", "2026Q1"),
    ("041", "RI", "2026Q1"),
    ("Y9C", "HC", "2026Q1"),
];

fn schedule_refusal(why: impl Into<String>) -> Refusal {
    let registered: Vec<String> = REGULATORY_SCHEDULES
        .iter()
        .map(|(form, schedule, quarter)| {
            format!("--form {form} --schedule {schedule} --quarter {quarter}")
        })
        .collect();
    Refusal::new(
        STATEMENT_INVALID,
        exit::REFUSAL,
        why,
        "plan §12.6 (a regulatory schedule is a registered definition with its instruction version)",
        format!(
            "select a registered schedule: {}; a quarter's schedule records that quarter's instructions, so another quarter is not substituted",
            registered.join(" | ")
        ),
    )
}

/// The registered schedule for `form` (`041` or `FFIEC041`; `Y9C` or
/// `FRY9C`), `schedule` and report `quarter` (`YYYYQn`), compared without
/// case. A quarter selects the instructions registered for exactly that
/// quarter. The FFIEC revises its instructions, so no quarter borrows
/// another's; a quarter without its own is refused, naming those that exist.
pub fn regulatory_schedule(
    form: &str,
    schedule: &str,
    quarter: &str,
) -> Result<RegulatoryScheduleDefinition, Refusal> {
    let form_code = match form.to_ascii_uppercase().as_str() {
        "041" | "FFIEC041" => "041",
        "Y9C" | "FRY9C" => "Y9C",
        _ => {
            return Err(schedule_refusal(format!(
                "unknown regulatory form `{form}`; FrankenAccounting registers FFIEC 041 (041) and FR Y-9C (Y9C)"
            )));
        }
    };
    let schedule_code = schedule.to_ascii_uppercase();
    let quarter_code = quarter.to_ascii_uppercase();
    match (form_code, schedule_code.as_str(), quarter_code.as_str()) {
        ("041", "RC", "2026Q1") => {
            Ok(RegulatoryScheduleDefinition::ffiec_041_schedule_rc_2026q1_v2())
        }
        ("041", "RI", "2026Q1") => {
            Ok(RegulatoryScheduleDefinition::ffiec_041_schedule_ri_2026q1_v2())
        }
        ("Y9C", "HC", "2026Q1") => Ok(RegulatoryScheduleDefinition::fr_y9c_schedule_hc_2026q1_v2()),
        _ => Err(schedule_refusal(format!(
            "no {form_code} schedule {schedule_code} is registered for {quarter_code}"
        ))),
    }
}

/// A schedule's edits run over the statement it evaluated to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegulatoryEdits {
    /// `<form>:<schedule>@<quarter>`.
    pub selector: String,
    /// Whether the registry's ids are the regulator's published edit
    /// numbers; the shipped registries are illustrative.
    pub published: bool,
    pub report: fa_statements::regulatory::RegulatoryEditReport,
}

/// The edits registered for `schedule` (plan §12.6,
/// `regulatory.edits(<form>@<quarter>)`, registries/regulatory_edits/), run
/// over the statement it evaluated to. A failed edit is a row, never a
/// refusal. `only`, when not empty, selects edits by id; an id the registry
/// does not hold is refused, naming those it does.
pub fn regulatory_edits_of(
    schedule: &RegulatoryScheduleDefinition,
    statement: &Statement,
    only: &[String],
) -> Result<RegulatoryEdits, Refusal> {
    use fa_statements::regulatory::{
        EditSource, edits_for_schedule, evaluate_regulatory_edits, regulatory_edits,
    };
    let set = edits_for_schedule(schedule).map_err(|error| schedule_refusal(error.to_string()))?;
    let quarter = set
        .form_at_quarter
        .split_once('@')
        .map_or("", |(_, quarter)| quarter);
    let selector = format!(
        "{}:{}@{quarter}",
        schedule.form.as_str(),
        schedule.schedule_code
    );
    let schedule_edits =
        regulatory_edits(&selector).map_err(|error| schedule_refusal(error.to_string()))?;
    if let Some(unknown) = only
        .iter()
        .find(|id| !schedule_edits.iter().any(|edit| edit.edit_id == **id))
    {
        let registered: Vec<&str> = schedule_edits
            .iter()
            .map(|edit| edit.edit_id.as_str())
            .collect();
        return Err(Refusal::new(
            STATEMENT_INVALID,
            exit::REFUSAL,
            format!("edit `{unknown}` is not registered for {selector}"),
            "plan §12.6 (regulatory.edits(<form>@<quarter>) is a versioned data registry)",
            format!(
                "select a registered edit with --edit: {}; or omit --edit to run them all",
                registered.join(", ")
            ),
        ));
    }
    let edits: Vec<_> = schedule_edits
        .into_iter()
        .filter(|edit| only.is_empty() || only.contains(&edit.edit_id))
        .collect();
    let report = evaluate_regulatory_edits(statement, &selector, &edits)
        .map_err(|error| invalid(error.to_string()))?;
    Ok(RegulatoryEdits {
        selector,
        published: matches!(set.source, EditSource::Published { .. }),
        report,
    })
}

/// Evaluate a regulatory schedule from journal payloads at one snapshot,
/// without publishing anything. Both columns use the same known-at.
pub(crate) fn read_regulatory<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &QueryCx,
    book: &BookContext,
    selection: RegulatorySelection,
    known_at: Option<CommitSeq>,
) -> Outcome<Statement> {
    cx.checkpoint().map_err(BookError::Context)?;
    let selection = selection.normalize();
    if !selection.is_canonical() {
        return Ok(Err(invalid(
            "select nonempty, bounded statement periods and a valid regulatory schedule",
        )));
    }
    let head = db.frontier().map_err(fa_journal::KernelError::from)?;
    let at = known_at.unwrap_or(head);
    if at > head {
        return Ok(Err(invalid(format!(
            "statement known-at {} is beyond book head {}",
            at.0, head.0
        ))));
    }
    let historical = crate::certificate::context_at(db, book, at)?;
    regulatory_at(db, historical.book(), &selection, at)
}

/// The schedule over the same exact columns a statement of its kind folds
/// (stock for RC and HC, activity for RI). Its definition maps the chart by
/// account code and must partition the covered leaves, or the evaluation is
/// refused naming the unmapped and multiply mapped codes. Native units only.
pub(crate) fn regulatory_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    selection: &RegulatorySelection,
    at: CommitSeq,
) -> Outcome<Statement> {
    let definition = &selection.schedule.statement_definition;
    let source = match statement_source(
        db,
        book,
        definition.kind,
        [&selection.periods, &selection.comparative],
        at,
        false,
    )? {
        Ok(source) => source,
        Err(refusal) => return Ok(Err(refusal)),
    };
    Ok(source
        .evaluate(&definition.named_codes(), |input| {
            selection.schedule.evaluate(input)
        })
        .map_err(|error| invalid(error.to_string())))
}

fn report_at_basis<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    selection: &StatementSelection,
    at: CommitSeq,
    functional: bool,
) -> Outcome<Statement> {
    let source = match statement_source(
        db,
        book,
        selection.definition.kind(),
        [&selection.periods, &selection.comparative],
        at,
        functional,
    )? {
        Ok(source) => source,
        Err(refusal) => return Ok(Err(refusal)),
    };
    Ok(source
        .evaluate(&BTreeSet::new(), |input| {
            fa_statements::evaluate(&selection.definition, input)
        })
        .map_err(|error| invalid(error.to_string())))
}

/// What a statement is evaluated from: the chart and the folded columns.
pub(crate) struct StatementSource {
    book_id: Id128,
    known_at: CommitSeq,
    chart: StatementChart,
    pub(crate) units: Vec<u32>,
    pub(crate) columns: Vec<ColumnInput>,
    /// The hours, shares and other quantities that columns in the book's
    /// currency leave out. `None` in native units, which leave nothing out.
    excluded_quantity_units: Option<Vec<ExcludedQuantityUnit>>,
}

impl StatementSource {
    /// Evaluate a definition that names the account codes `named`. A promoted
    /// account is on the statement where it has an amount in some column or
    /// the definition names it, and it is printed as the summary it is.
    pub(crate) fn evaluate(
        mut self,
        named: &BTreeSet<&str>,
        evaluate: impl FnOnce(&StatementInput) -> Result<Statement, StatementError>,
    ) -> Result<Statement, StatementError> {
        let promoted = &self.chart.promoted;
        let mut with_amount = BTreeSet::new();
        for column in &mut self.columns {
            // A row can carry nothing but a hold, which no statement shows.
            column.balances.retain(|row| {
                row.debits != 0 || row.credits != 0 || !promoted.contains(&row.account_id)
            });
            with_amount.extend(column.balances.iter().map(|row| row.account_id));
        }
        let input = StatementInput {
            book_id: self.book_id,
            branch_id: Id128::TRUNK,
            known_at: self.known_at.0,
            accounts: self.chart.placed(named, &with_amount),
            units: self.units,
            columns: self.columns,
        };
        let mut statement = evaluate(&input)?;
        for mapping in &mut statement.mappings {
            if promoted.contains(&mapping.account.id) {
                mapping.account.is_leaf = false;
            }
        }
        statement.excluded_quantity_units = self.excluded_quantity_units;
        Ok(statement)
    }
}

/// The chart at `at` and one exact column per nonempty period list
/// (`current`, then `comparative`), folded on `kind`'s basis: stock through
/// the last selected period's end, or the selected periods' activity without
/// the classes `kind` excludes. Every definition is evaluated over this one
/// source, whether it maps accounts by type or by code.
pub(crate) fn statement_source<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    kind: StatementKind,
    [periods, comparative]: [&Vec<String>; 2],
    at: CommitSeq,
    functional: bool,
) -> Outcome<StatementSource> {
    let mut chart = StatementChart::default();
    for row in fa_journal::op_witness::vertices_at(db, at).map_err(fa_journal::KernelError::from)? {
        if !row.labels.contains(&label::ACCOUNT) {
            continue;
        }
        if bytes(&row, property::BOOK_ID, "statement account book")? != book.book_id.0 {
            return Err(fa_journal::KernelError::Corrupt(
                "statement account belongs to another book".into(),
            )
            .into());
        }
        let promoted = AccountEffectivity::decode_from_row(&row)?
            .promoted_on
            .is_some();
        chart.push(AccountRow::decode(&row)?, promoted);
    }
    let mut columns = Vec::new();
    let mut functional_unit = None;
    let mut excluded = Vec::new();
    for (name, periods) in [("current", periods), ("comparative", comparative)] {
        if periods.is_empty() {
            continue;
        }
        let mut first = None;
        let mut last = None;
        for code in periods {
            let Some(row) = db
                .vertex_at(period_vid(&book.calendar.id, code), at)
                .map_err(fa_journal::KernelError::from)?
                .filter(|row| row.labels.contains(&label::PERIOD))
            else {
                return Ok(Err(Refusal::unknown_period(code, at)));
            };
            let period = PeriodRow::decode(&row)?;
            if period.calendar_id != book.calendar.id || period.end <= period.start {
                return Err(fa_journal::KernelError::Corrupt(format!(
                    "statement period `{code}` has a different calendar or invalid bounds"
                ))
                .into());
            }
            let through = DateDay(period.end.0.checked_sub(1).ok_or_else(|| {
                fa_journal::KernelError::Corrupt("statement period end underflow".into())
            })?);
            first = Some(first.map_or(period.start, |day: DateDay| day.min(period.start)));
            last = Some(last.map_or(through, |day: DateDay| day.max(through)));
        }
        let Some(through) = last else {
            return Ok(Err(invalid("a statement column has no period cutoff")));
        };
        let balances = if functional {
            let (unit, balances, quantities) =
                match functional_balances(db, book, kind, periods, through, at) {
                    Ok(result) => result,
                    Err(error) => return register_refusal(error),
                };
            excluded.extend(excluded_from(name, quantities));
            if functional_unit
                .replace(unit)
                .is_some_and(|previous| previous != unit)
            {
                return Err(fa_journal::KernelError::Corrupt(
                    "functional statement columns disagree on the historical base unit".into(),
                )
                .into());
            }
            balances
        } else {
            let fold = match kind.basis() {
                Basis::Stock => fa_registers::balance_as_of(db, book, through, Some(at)),
                Basis::Activity => fa_registers::period_activity_excluding_classes(
                    db,
                    book,
                    periods,
                    Some(at),
                    kind.excluded_classes(),
                ),
            };
            let fold = match fold {
                Ok(fold) => fold,
                Err(error) => return register_refusal(error),
            };
            let mut balances = Vec::new();
            for row in fold.rows {
                if book.units.get(fa_money::UnitId(row.unit_id)).is_none() {
                    return Err(fa_journal::KernelError::Corrupt(format!(
                        "statement fold uses unregistered unit {}",
                        row.unit_id
                    ))
                    .into());
                }
                balances.push(AccountBalance {
                    account_id: row.account.0,
                    unit_id: row.unit_id,
                    debits: row.debits,
                    credits: row.credits,
                });
            }
            balances
        };
        columns.push(ColumnInput {
            label: name.into(),
            periods: periods.clone(),
            effective_from: if kind.basis() == Basis::Activity {
                first
            } else {
                None
            },
            effective_through: through,
            balances,
        });
    }
    Ok(Ok(StatementSource {
        book_id: book.book_id,
        known_at: at,
        chart,
        units: match functional_unit {
            Some(unit) => vec![unit.0],
            None => book.units.iter().map(|(id, _)| id.0).collect(),
        },
        columns,
        excluded_quantity_units: functional.then_some(excluded),
    }))
}

/// The quantity units one functional column leaves out, in unit-code order.
pub(crate) fn excluded_from(
    column: &str,
    quantities: BTreeMap<String, u64>,
) -> impl Iterator<Item = ExcludedQuantityUnit> {
    let column = column.to_string();
    quantities
        .into_iter()
        .map(move |(unit, legs)| ExcludedQuantityUnit {
            column: column.clone(),
            unit,
            legs,
        })
}

fn register_refusal<T>(error: fa_registers::RegisterError) -> Outcome<T> {
    match error {
        fa_registers::RegisterError::InvalidSelection(message) => Ok(Err(invalid(message))),
        fa_registers::RegisterError::Missing(refusal)
        | fa_registers::RegisterError::Unvalued(refusal) => Ok(Err(*refusal)),
        fa_registers::RegisterError::Overflow => Ok(Err(invalid(
            "the selected journal amounts exceed the exact register fold range",
        ))),
        error => Err(error.into()),
    }
}

/// One column's base unit, its balances in it, and the quantity units (with
/// their number of legs) that have no value in it.
type FunctionalColumn = (fa_money::UnitId, Vec<AccountBalance>, BTreeMap<String, u64>);

fn functional_balances<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    kind: StatementKind,
    periods: &[String],
    through: DateDay,
    at: CommitSeq,
) -> Result<FunctionalColumn, fa_registers::RegisterError> {
    match functional_balances_inner(db, book, kind, periods, through, at, true) {
        // What the column's periods together leave without a value. One period
        // at a time would name an entry whose reversal the column does cover.
        Err(unvalued @ fa_registers::RegisterError::Unvalued(_)) => Err(unvalued),
        // A later period's fold can fail before the shared caller adds an
        // earlier period's totals. Re-run in the original order on error so
        // cross-period overflow retains precedence over any later defect.
        Err(_) if kind.basis() == Basis::Activity => {
            functional_balances_inner(db, book, kind, periods, through, at, false)
        }
        result => result,
    }
}

fn functional_balances_inner<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    kind: StatementKind,
    periods: &[String],
    through: DateDay,
    at: CommitSeq,
    shared: bool,
) -> Result<FunctionalColumn, fa_registers::RegisterError> {
    use fa_registers::RegisterError;
    let mut balances: BTreeMap<(VId, u32), (i128, i128)> = BTreeMap::new();
    let mut quantities: BTreeMap<String, u64> = BTreeMap::new();
    let mut add = |account, unit, debits, credits| -> Result<(), RegisterError> {
        let total = balances.entry((account, unit)).or_default();
        total.0 = total.0.checked_add(debits).ok_or(RegisterError::Overflow)?;
        total.1 = total
            .1
            .checked_add(credits)
            .ok_or(RegisterError::Overflow)?;
        Ok(())
    };
    let unit = match kind.basis() {
        Basis::Stock => {
            let fold = fa_registers::fold_functional_stock(db, book, through, Some(at))?;
            for cell in fold.cells {
                add(
                    cell.key.account,
                    cell.key.unit_id,
                    cell.debits,
                    cell.credits,
                )?;
            }
            quantities = fold.excluded_quantity_units;
            fold.base_unit
        }
        Basis::Activity => {
            let mut unit = None;
            let mut folds = if shared {
                let codes: Vec<_> = periods.iter().map(String::as_str).collect();
                Some(
                    fa_registers::fold_periods_functional_excluding_classes(
                        db,
                        book,
                        &codes,
                        Some(at),
                        kind.excluded_classes(),
                    )?
                    .into_iter(),
                )
            } else {
                None
            };
            for period in periods {
                let fold = match folds.as_mut() {
                    Some(folds) => folds.next().ok_or_else(|| {
                        RegisterError::InvalidSelection(
                            "a requested functional period has no fold".into(),
                        )
                    })?,
                    None => fa_registers::fold_period_functional_excluding_classes(
                        db,
                        book,
                        period,
                        Some(at),
                        kind.excluded_classes(),
                    )?,
                };
                if unit
                    .replace(fold.base_unit)
                    .is_some_and(|previous| previous != fold.base_unit)
                {
                    return Err(RegisterError::InvalidSelection(
                        "functional statement periods disagree on the historical base unit".into(),
                    ));
                }
                for (unit, legs) in fold.excluded_quantity_units {
                    let total = quantities.entry(unit).or_default();
                    *total = total.checked_add(legs).ok_or(RegisterError::Overflow)?;
                }
                for cell in fold.cells {
                    add(
                        cell.key.account,
                        cell.key.unit_id,
                        cell.debits,
                        cell.credits,
                    )?;
                }
            }
            unit.ok_or_else(|| {
                RegisterError::InvalidSelection(
                    "a functional statement column needs a period".into(),
                )
            })?
        }
    };
    if book.units.get(unit).is_none() || balances.keys().any(|(_, cell_unit)| *cell_unit != unit.0)
    {
        return Err(RegisterError::InvalidSelection(
            "functional statement amounts must use the book's registered base unit".into(),
        ));
    }
    Ok((
        unit,
        balances
            .into_iter()
            .map(|((account, unit), (debits, credits))| AccountBalance {
                account_id: account.0,
                unit_id: unit,
                debits,
                credits,
            })
            .collect(),
        quantities,
    ))
}

pub(crate) fn certified_functional(
    report: crate::CertifiedReport,
) -> Result<CertifiedStatement, Refusal> {
    match report.report {
        crate::ReportOutput::FunctionalStatement(statement) => Ok(CertifiedStatement {
            statement: *statement,
            certificate: report.certificate,
        }),
        _ => Err(invalid(
            "the certified output is not a functional-currency statement",
        )),
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    pub(crate) fn admit_functional_report(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
        certify: bool,
    ) -> Outcome<CommitSeq> {
        let admission = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                if certify {
                    fa_policy::require(
                        capability,
                        fa_policy::Op::Produce,
                        "certifying a functional report",
                    )
                } else {
                    Ok(())
                }
            })
            .and_then(|()| {
                fa_policy::reach(
                    capability,
                    &fa_policy::Reach {
                        observes: known_at
                            .map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
                        ..fa_policy::Reach::whole_book(true)
                    },
                    None,
                )
            });
        if let Err(denial) = admission {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|current| current.at()))
        })
    }

    pub(crate) async fn prepare_functional_report(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
        certify: bool,
    ) -> Outcome<CommitSeq> {
        let head =
            match self.admit_functional_report(cx, principal, capability, known_at, certify)? {
                Ok(head) => head,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let at = known_at.unwrap_or(head);
        if at > head {
            return Ok(Err(invalid(format!(
                "functional report known-at {} is beyond book head {}",
                at.0, head.0
            ))));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) =
            self.admit_functional_report(cx, principal, capability, Some(at), certify)?
        {
            return Ok(Err(refusal));
        }
        Ok(Ok(at))
    }

    /// Evaluate the complete historical chart in the book's functional
    /// currency. Retained valuations and their laws are verified at the fixed
    /// prefix; current whole-book Read authority is required before history is
    /// loaded. This read never selects a new rate or publishes a journal row.
    pub async fn functional_statement(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        selection: StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Statement> {
        let at = match self
            .prepare_functional_report(cx, principal, capability, known_at, false)
            .await?
        {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let selection = selection.normalize();
        if !selection.is_canonical() {
            return Ok(Err(invalid("select nonempty, bounded statement periods")));
        }
        let result = self.query(cx, |db, book| {
            let historical = crate::certificate::context_at(db, book, at)?;
            let book = historical.book();
            if let Err(refusal) = crate::certificate::verify_functional_sources(db, cx, book, at)? {
                return Ok(Err(refusal));
            }
            report_functional_at(db, book, &selection, at)
        })?;
        if let Err(refusal) =
            self.admit_functional_report(cx, principal, capability, Some(at), false)?
        {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    /// Certify functional stock or activity, with optional comparative
    /// columns, under current whole-book Read and Produce authority.
    pub async fn certify_functional_statement(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        selection: StatementSelection,
        known_at: Option<CommitSeq>,
    ) -> Outcome<CertifiedStatement> {
        let at = match self
            .prepare_functional_report(cx, principal, capability, known_at, true)
            .await?
        {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let result = self
            .certify_report(
                cx,
                crate::ReportSelection::FunctionalStatement(Box::new(selection)),
                Some(at),
            )?
            .and_then(certified_functional);
        if let Err(refusal) =
            self.admit_functional_report(cx, principal, capability, Some(at), true)?
        {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    /// Certify the functional statement with the original TimeEvidence
    /// brackets that resolve the requested instant to a retained prefix.
    pub async fn certify_functional_statement_at_instant(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        selection: StatementSelection,
        requested_utc_ns: u64,
    ) -> Outcome<CertifiedStatement> {
        if let Err(refusal) = self
            .prepare_functional_report(cx, principal, capability, None, true)
            .await?
        {
            return Ok(Err(refusal));
        }
        let result = self
            .certify_report_at_instant(
                cx,
                crate::ReportSelection::FunctionalStatement(Box::new(selection)),
                requested_utc_ns,
            )?
            .and_then(certified_functional);
        if let Err(refusal) = self.admit_functional_report(cx, principal, capability, None, true)? {
            return Ok(Err(refusal));
        }
        Ok(result)
    }
}

pub(crate) fn certified(report: crate::CertifiedReport) -> Result<CertifiedStatement, Refusal> {
    match report.report {
        crate::ReportOutput::Statement(statement) => Ok(CertifiedStatement {
            statement: *statement,
            certificate: report.certificate,
        }),
        _ => Err(invalid("the certified output is not a financial statement")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_selection_roundtrip_pins_definition_and_both_columns() {
        let original = StatementSelection {
            definition: StatementDefinition::embedded("balance-sheet").unwrap(),
            periods: vec!["FY2026-P02".into(), "FY2026-P01".into()],
            comparative: vec!["FY2025-P02".into(), "FY2025-P01".into()],
        }
        .normalize();
        let mut w = Writer::new();
        original.write(&mut w).unwrap();
        let bytes = w.finish().unwrap();
        let mut r = Reader::new(&bytes);
        let restored = StatementSelection::read(&mut r).unwrap();
        r.finish().unwrap();
        assert_eq!(restored, original);
        let mut changed = restored.clone();
        changed.comparative = vec!["FY2024-P01".into()];
        let mut w = Writer::new();
        changed.write(&mut w).unwrap();
        assert_ne!(w.finish().unwrap(), bytes);
    }
}
