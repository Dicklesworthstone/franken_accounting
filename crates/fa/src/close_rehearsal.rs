//! Rehearse a reviewed close graph against one captured trunk prefix (§7.5).
//!
//! Each unfinished draft is applied, atomically and in deterministic dependency
//! order, to the preceding scratch result. This exposes interactions that a
//! collection of independent draft reviews cannot detect. Every original review
//! is replayed first, and the combined rehearsal must preserve its exact native
//! entry identities and amounts. Source Certificate vertices are never copied
//! into scratch, and scratch results never claim the source database's identity.
//!
//! A period transition remains explicitly awaiting its native review and any
//! independent approvals. This certificate proves the combined monetary review;
//! it is neither a promotion permission nor a claim that the close completed.

use std::collections::{BTreeMap, BTreeSet};

pub use fa_journal::close_run::BankInstrumentCoverageItem;
use fa_journal::close_run::{CloseRunView, CloseTaskReceipt};
use fa_journal::draft::DraftRehearsalStep;
use fa_journal::{Refusal, exit};
use fa_model::{
    CloseRunBody, CloseTaskBody, CloseTaskBodyAction, EntryRef, Id128, Reader, Writer,
    close_run_vid, domain_digest,
};
use fa_policy::{Capability, Op, Reach};
use fa_registers::TrialBalance;
use fgdb_types::{CommitSeq, VId};

use crate::{
    Book, CertificateStatus, CustomStatementSelection, DraftDiff, DraftDiffCertificate,
    DraftDiffRow, Outcome, RehearsalCertificateStatus, ReportArtifactFamily, ReportCertificate,
    ReportOutput, ReportSelection, Statement, StatementSelection, TrialBalanceSelection,
};

pub const CLOSE_RUN_REHEARSAL_CERTIFICATE_FORMAT: &[u8] = b"fa:close-run-rehearsal-certificate:v1";
pub const CLOSE_RUN_REHEARSAL_OUTPUT_FORMAT: &str = "fa:close-run-rehearsal:v1";
pub const CLOSE_RUN_STATEMENT_REHEARSAL_OUTPUT_FORMAT: &str = "fa:close-run-rehearsal:v2";
pub const CLOSE_RUN_FINANCIAL_REHEARSAL_OUTPUT_FORMAT: &str = "fa:close-run-rehearsal:v3";
pub const MAX_CLOSE_REHEARSAL_STATEMENTS: usize = 16;
pub const MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES: usize =
    crate::certificate::MAX_CERTIFICATE_BYTES;
const DIGEST_DOMAIN: &[u8] = b"fa:close-run-rehearsal-certificate-digest:v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseTaskRehearsalOutcome {
    /// An original, authenticated native effect already present at the source
    /// prefix. It is included in the baseline and is never applied twice.
    AlreadyCompleted(CloseTaskReceipt),
    /// A hypothetical native batch, in this rehearsal's own scratch database.
    Rehearsed {
        batch_outcome: VId,
        recorded_at: CommitSeq,
        entries: Vec<EntryRef>,
    },
    /// No period state was changed. Live execution still requires the native
    /// transition plan and its independent approval references.
    AwaitingNativeTransitionReview { to: u8 },
    /// The original Closing and the complete current fiscal-year basis
    /// verified after every preceding hypothetical monetary task. This read
    /// publishes neither a trunk receipt nor a hypothetical journal entry.
    /// A year that never had a balance to close has no `latest_close`.
    VerifiedYearEndClose {
        fiscal_year: i32,
        base_unit: u32,
        verified_at: CommitSeq,
        latest_close: Option<EntryRef>,
        source_digest: [u8; 32],
        review_basis: [u8; 32],
    },
    /// An authentic statement reconciliation whose original cash and match
    /// claims still hold after every preceding hypothetical monetary task.
    /// Verification is a read; no new reconciliation attestation is invented.
    VerifiedBankReconciliation {
        manifest_oid: fa_model::Oid,
        verified_at: CommitSeq,
        attestation: fa_journal::bank::BankDecisionRef,
        statement_date: fa_time::DateDay,
        account: VId,
        unit: fa_money::UnitId,
        source_digest: [u8; 32],
    },
    /// The complete authenticated registered-bank inventory and its exact
    /// one-to-one native period-end reconciliation sources, after all drafts.
    VerifiedBankInstrumentCoverage {
        verified_at: CommitSeq,
        inventory_digest: [u8; 32],
        source_digest: [u8; 32],
        instruments: Vec<BankInstrumentCoverageItem>,
    },
    /// A retained native issuance whose complete report replays and whose
    /// accounting source still matches the combined result. This is a read,
    /// not a new issuance or a durable task completion.
    CurrentStatementIssuance {
        ordinal: u32,
        checked_at: CommitSeq,
        issuance: VId,
        certificate_digest: [u8; 32],
        certified_at: CommitSeq,
        source_digest: [u8; 32],
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseTaskRehearsal {
    pub id: String,
    pub outcome: CloseTaskRehearsalOutcome,
}

/// The complete native statement question and its original and combined
/// hypothetical results. These are previews, not a new statement issuance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseStatementRehearsal {
    pub selection: StatementSelection,
    pub before: Statement,
    pub after: Statement,
}

/// A complete financial question for the combined close. Company layouts bind
/// their approved activation and any presentation law; functional questions
/// preserve committed base valuations instead of selecting a current FX rate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseStatementSelection {
    Native(StatementSelection),
    Functional(StatementSelection),
    Custom(CustomStatementSelection),
}

impl CloseStatementSelection {
    pub fn is_functional(&self) -> bool {
        match self {
            Self::Native(_) => false,
            Self::Functional(_) => true,
            Self::Custom(selection) => selection.functional,
        }
    }

    pub(crate) fn report_selection(&self) -> ReportSelection {
        match self {
            Self::Native(selection) => ReportSelection::Statement(Box::new(selection.clone())),
            Self::Functional(selection) => {
                ReportSelection::FunctionalStatement(Box::new(selection.clone()))
            }
            Self::Custom(selection) => {
                ReportSelection::CustomStatement(Box::new(selection.clone()))
            }
        }
    }

    fn normalize(self) -> Self {
        match self {
            Self::Native(selection) => Self::Native(selection.normalize()),
            Self::Functional(selection) => Self::Functional(selection.normalize()),
            Self::Custom(selection) => Self::Custom(selection.normalize()),
        }
    }

    fn columns(&self) -> (&[String], &[String]) {
        match self {
            Self::Native(selection) | Self::Functional(selection) => {
                (&selection.periods, &selection.comparative)
            }
            Self::Custom(selection) => (&selection.periods, &selection.comparative),
        }
    }

    fn is_canonical(&self) -> bool {
        match self {
            Self::Native(selection) | Self::Functional(selection) => selection.is_canonical(),
            Self::Custom(selection) => selection.is_canonical(),
        }
    }

    fn write(&self, w: &mut Writer) -> Result<(), fa_model::EncodeError> {
        match self {
            Self::Native(selection) => {
                w.u8(0);
                selection.write(w)
            }
            Self::Functional(selection) => {
                w.u8(1);
                selection.write(w)
            }
            Self::Custom(selection) => {
                w.u8(if selection.functional { 3 } else { 2 });
                selection.write(w)
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, fa_model::DecodeError> {
        match r.u8("close statement basis")? {
            0 => StatementSelection::read(r).map(Self::Native),
            1 => StatementSelection::read(r).map(Self::Functional),
            2 => CustomStatementSelection::read(r, false).map(Self::Custom),
            3 => CustomStatementSelection::read(r, true).map(Self::Custom),
            _ => Err(r.invalid("close statement basis")),
        }
    }
}

/// Typed exact results for a functional or approved-company close preview.
/// The native-only collection above remains unchanged for v2 callers. A v3
/// review uses this collection for every selected question, including any
/// native built-ins selected alongside its functional or company statements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseFinancialStatementRehearsal {
    pub selection: CloseStatementSelection,
    pub before: ReportOutput,
    pub after: ReportOutput,
}

impl CloseFinancialStatementRehearsal {
    pub(crate) fn normalize_known_at(&mut self, original: &Self) {
        fn set(output: &mut ReportOutput, at: CommitSeq) {
            match output {
                ReportOutput::Statement(statement)
                | ReportOutput::FunctionalStatement(statement) => {
                    statement.known_at = at.0;
                }
                ReportOutput::CustomStatement(statement) => statement.set_known_at(at),
                _ => {}
            }
        }
        set(&mut self.before, original.before.known_at());
        set(&mut self.after, original.after.known_at());
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseRunRehearsal {
    pub name: String,
    pub run: VId,
    pub body_digest: [u8; 32],
    pub period: String,
    pub opened_at: CommitSeq,
    pub source_known_at: CommitSeq,
    /// The original source-to-scratch map. Every task then runs in this one
    /// owned database; hypothetical markers never replace original evidence.
    pub seq_map_digest: Option<[u8; 32]>,
    pub rehearsal_known_at: CommitSeq,
    /// True only when every task had an authenticated trunk receipt at the
    /// captured prefix. Successful hypothetical batches never set this flag.
    pub complete_on_trunk: bool,
    /// Original completion receipts first, by task id; unfinished tasks then
    /// select the lexicographically first ready id, as live execution does.
    pub tasks: Vec<CloseTaskRehearsal>,
    /// One native unit per row; posted and pending effects remain separate.
    pub rows: Vec<DraftDiffRow>,
    /// Optional financial statements evaluated in the same combined scratch.
    /// An empty list preserves the original v1 output bytes exactly.
    pub statements: Vec<CloseStatementRehearsal>,
    /// Functional and approved-company questions use v3. It is never mixed
    /// with the legacy native-only collection in one report.
    pub financial_statements: Vec<CloseFinancialStatementRehearsal>,
}

/// The complete original graph and retained draft reviews, bound to the native
/// baseline and the exact combined output. Container integrity is not replay.
/// Producer and capability metadata are unsigned provenance, never authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseRunRehearsalCertificate {
    trunk: ReportCertificate,
    body: CloseRunBody,
    opened_at: CommitSeq,
    /// The graph's draft tasks in its canonical task-id order.
    reviews: Vec<DraftDiffCertificate>,
    producer: VId,
    capability_commitment: [u8; 32],
    output: Vec<u8>,
    digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedCloseRunRehearsal {
    pub report: CloseRunRehearsal,
    pub certificate: CloseRunRehearsalCertificate,
}

fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::new(
        crate::certificate::code::CERTIFICATE_INVALID,
        exit::VERIFICATION,
        message,
        "plan §7.5 (a complete close rehearsal preserves its reviewed graph and native effects)",
        "replay the original certificate in its book, or review the complete current close run again",
    )
}

fn encoded(error: impl std::fmt::Display) -> Refusal {
    invalid(error.to_string())
}

fn statement_selections(
    period: &str,
    selections: &[StatementSelection],
) -> Result<Vec<StatementSelection>, Refusal> {
    if selections.len() > MAX_CLOSE_REHEARSAL_STATEMENTS {
        return Err(invalid(
            "a close review accepts at most 16 financial statements",
        ));
    }
    let mut ordered = BTreeMap::new();
    for selection in selections {
        let selection = selection.clone().normalize();
        if !selection.is_canonical()
            || selection.periods.len() != 1
            || selection.periods[0] != period
        {
            return Err(invalid(
                "each close statement must select exactly the run's primary period and canonical comparative periods",
            ));
        }
        let mut w = Writer::new();
        selection.write(&mut w).map_err(encoded)?;
        if ordered
            .insert(w.finish().map_err(encoded)?, selection)
            .is_some()
        {
            return Err(invalid(
                "a close review cannot repeat a financial statement selection",
            ));
        }
    }
    Ok(ordered.into_values().collect())
}

fn financial_statement_selections(
    period: &str,
    selections: &[CloseStatementSelection],
) -> Result<Vec<CloseStatementSelection>, Refusal> {
    if selections.len() > MAX_CLOSE_REHEARSAL_STATEMENTS {
        return Err(invalid(
            "a close review accepts at most 16 financial statements",
        ));
    }
    let mut ordered = BTreeMap::new();
    for selection in selections {
        let selection = selection.clone().normalize();
        let (periods, _) = selection.columns();
        if !selection.is_canonical() || periods.len() != 1 || periods[0] != period {
            return Err(invalid(
                "each close statement must select exactly the run's primary period and canonical comparative periods",
            ));
        }
        let mut w = Writer::new();
        selection.write(&mut w).map_err(encoded)?;
        if ordered
            .insert(w.finish().map_err(encoded)?, selection)
            .is_some()
        {
            return Err(invalid(
                "a close review cannot repeat a financial statement selection",
            ));
        }
    }
    Ok(ordered.into_values().collect())
}

/// A typed question can only carry its own report family. Company reports
/// retain the approved activation and every exact presentation result.
fn financial_statement<'a>(
    selection: &CloseStatementSelection,
    output: &'a ReportOutput,
) -> Result<&'a Statement, Refusal> {
    match (selection, output) {
        (CloseStatementSelection::Native(_), ReportOutput::Statement(statement))
        | (CloseStatementSelection::Functional(_), ReportOutput::FunctionalStatement(statement)) => {
            Ok(statement)
        }
        (CloseStatementSelection::Custom(selection), ReportOutput::CustomStatement(report)) => {
            if report.activation != selection.activation
                || report.functional_unit.is_some() != selection.functional
                || report.functional_unit.is_some_and(|unit| {
                    report
                        .statement
                        .lines
                        .iter()
                        .any(|line| line.unit_id != unit.0)
                })
            {
                return Err(invalid(
                    "a company close statement changed its activation or valuation basis",
                ));
            }
            let expected = selection
                .presentation
                .as_ref()
                .map(|spec| {
                    fa_statements::custom::apply_presentation_rounding(
                        &report.statement,
                        &selection.definition,
                        spec,
                    )
                    .map_err(encoded)
                })
                .transpose()?;
            if report.presented != expected {
                return Err(invalid(
                    "a company close statement changed its declared presentation",
                ));
            }
            Ok(&report.statement)
        }
        _ => Err(invalid(
            "a close statement result differs from its selected report family",
        )),
    }
}

/// The request lives inside the digest-bound output extension. The native
/// close envelope remains unchanged and never claims statement arithmetic.
/// Statement frames remain opaque until full native replay recomputes them.
fn output_statement_selections(
    output: &[u8],
    period: &str,
) -> Result<Vec<StatementSelection>, Refusal> {
    if output.len() > MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES {
        return Err(invalid("the complete close output exceeds 64 MiB"));
    }
    let mut r = Reader::new(output);
    match r.str(64, "close output format").map_err(encoded)? {
        CLOSE_RUN_REHEARSAL_OUTPUT_FORMAT => return Ok(Vec::new()),
        CLOSE_RUN_STATEMENT_REHEARSAL_OUTPUT_FORMAT => {}
        _ => return Err(invalid("unsupported close rehearsal output format")),
    }
    let count = r
        .count(MAX_CLOSE_REHEARSAL_STATEMENTS, "close statements")
        .map_err(encoded)?;
    if count == 0 {
        return Err(invalid(
            "the statement review output must contain a statement",
        ));
    }
    let mut selections = Vec::with_capacity(count);
    for _ in 0..count {
        let mut request = Reader::new(
            r.bytes(
                MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES,
                "close statement selection",
            )
            .map_err(encoded)?,
        );
        selections.push(StatementSelection::read(&mut request).map_err(encoded)?);
        request.finish().map_err(encoded)?;
        for field in ["close statement before", "close statement after"] {
            if r.bytes(MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES, field)
                .map_err(encoded)?
                .is_empty()
            {
                return Err(invalid("a close statement output frame is empty"));
            }
        }
    }
    let legacy = r
        .bytes(
            MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES,
            "close task output",
        )
        .map_err(encoded)?;
    if Reader::new(legacy)
        .str(64, "close task output format")
        .map_err(encoded)?
        != CLOSE_RUN_REHEARSAL_OUTPUT_FORMAT
    {
        return Err(invalid(
            "the statement review does not contain the original close output",
        ));
    }
    r.finish().map_err(encoded)?;
    if statement_selections(period, &selections)? != selections {
        return Err(invalid(
            "close statement selections are not canonically ordered",
        ));
    }
    Ok(selections)
}

fn output_financial_statement_selections(
    output: &[u8],
    period: &str,
) -> Result<Vec<CloseStatementSelection>, Refusal> {
    if output.len() > MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES {
        return Err(invalid("the complete close output exceeds 64 MiB"));
    }
    let mut r = Reader::new(output);
    match r.str(64, "close output format").map_err(encoded)? {
        CLOSE_RUN_REHEARSAL_OUTPUT_FORMAT => return Ok(Vec::new()),
        CLOSE_RUN_STATEMENT_REHEARSAL_OUTPUT_FORMAT => {
            return output_statement_selections(output, period).map(|selections| {
                selections
                    .into_iter()
                    .map(CloseStatementSelection::Native)
                    .collect()
            });
        }
        CLOSE_RUN_FINANCIAL_REHEARSAL_OUTPUT_FORMAT => {}
        _ => return Err(invalid("unsupported close rehearsal output format")),
    }
    let count = r
        .count(MAX_CLOSE_REHEARSAL_STATEMENTS, "close financial statements")
        .map_err(encoded)?;
    if count == 0 {
        return Err(invalid(
            "the financial close review must contain a statement",
        ));
    }
    let mut selections = Vec::with_capacity(count);
    for _ in 0..count {
        let mut request = Reader::new(
            r.bytes(
                MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES,
                "close financial statement selection",
            )
            .map_err(encoded)?,
        );
        selections.push(CloseStatementSelection::read(&mut request).map_err(encoded)?);
        request.finish().map_err(encoded)?;
        for field in [
            "close financial statement before",
            "close financial statement after",
        ] {
            if r.bytes(MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES, field)
                .map_err(encoded)?
                .is_empty()
            {
                return Err(invalid("a close financial statement output frame is empty"));
            }
        }
    }
    let legacy = r
        .bytes(
            MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES,
            "close task output",
        )
        .map_err(encoded)?;
    if Reader::new(legacy)
        .str(64, "close task output format")
        .map_err(encoded)?
        != CLOSE_RUN_REHEARSAL_OUTPUT_FORMAT
    {
        return Err(invalid(
            "the financial review does not contain the original close output",
        ));
    }
    r.finish().map_err(encoded)?;
    if selections
        .iter()
        .all(|selection| matches!(selection, CloseStatementSelection::Native(_)))
        || financial_statement_selections(period, &selections)? != selections
    {
        return Err(invalid(
            "financial close selections must be canonical and require the v3 profile",
        ));
    }
    Ok(selections)
}

fn in_task(id: &str, refusal: Refusal) -> Refusal {
    Refusal {
        message: format!("close rehearsal task `{id}`: {}", refusal.message),
        ..refusal
    }
    .at("task", id)
}

fn authorize(book: &Book, principal: VId, capability: &Capability, produce: bool) -> Outcome<()> {
    if let Err(refusal) = book.read_scope(principal, capability)? {
        return Ok(Err(refusal));
    }
    // The original lifecycle and retained review mirrors are validated through
    // current history even when replay selects an older monetary prefix.
    let result = fa_policy::reach(capability, &Reach::whole_book(true), None).and_then(|()| {
        if produce {
            fa_policy::require(
                capability,
                Op::Produce,
                "certifying a complete close rehearsal",
            )
        } else {
            Ok(())
        }
    });
    Ok(result.map_err(|denial| fa_journal::policy::refusal(&denial)))
}

fn entries_digest(entries: &[EntryRef]) -> Result<[u8; 32], Refusal> {
    fa_model::close_run::close_task_entries_digest(entries).map_err(encoded)
}

fn check_review(
    body: &CloseRunBody,
    task: &CloseTaskBody,
    certificate: &DraftDiffCertificate,
    report: Option<&DraftDiff>,
) -> Result<(), Refusal> {
    let CloseTaskBodyAction::PromoteDraft {
        draft,
        name,
        owner,
        source_known_at,
        source_digest,
        certificate_digest,
        entries_digest: expected_entries,
        entry_count,
    } = &task.action
    else {
        return Err(invalid(
            "a non-draft close task cannot carry a draft review",
        ));
    };
    let source = certificate.source();
    if certificate.digest() != certificate_digest
        || certificate.period() != body.period
        || source.body.book_id != body.book_id
        || source.body.vid() != *draft
        || source.body.name != *name
        || source.body.owner != *owner
        || source.known_at != *source_known_at
        || source.digest().map_err(encoded)? != *source_digest
    {
        return Err(invalid(
            "the retained draft review differs from the immutable close task",
        ));
    }
    if let Some(report) = report
        && (report.entries.len() != *entry_count as usize
            || entries_digest(&report.entries)? != *expected_entries)
    {
        return Err(invalid(
            "the replayed review does not contain the complete bound effects",
        ));
    }
    Ok(())
}

impl CloseRunRehearsal {
    #[must_use]
    pub fn output_format(&self) -> &'static str {
        if !self.financial_statements.is_empty() {
            CLOSE_RUN_FINANCIAL_REHEARSAL_OUTPUT_FORMAT
        } else if self.statements.is_empty() {
            CLOSE_RUN_REHEARSAL_OUTPUT_FORMAT
        } else {
            CLOSE_RUN_STATEMENT_REHEARSAL_OUTPUT_FORMAT
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let legacy = self.legacy_canonical_bytes()?;
        if !self.financial_statements.is_empty() {
            return self.financial_canonical_bytes(&legacy);
        }
        if self.statements.is_empty() {
            return Ok(legacy);
        }
        let requests: Vec<_> = self
            .statements
            .iter()
            .map(|statement| statement.selection.clone())
            .collect();
        if statement_selections(&self.period, &requests)? != requests {
            return Err(invalid(
                "close statement selections are not canonically ordered",
            ));
        }
        let mut w = Writer::new();
        w.str(CLOSE_RUN_STATEMENT_REHEARSAL_OUTPUT_FORMAT)
            .u32(u32::try_from(self.statements.len()).map_err(encoded)?);
        for statement in &self.statements {
            let selection = &statement.selection;
            let before = &statement.before;
            let after = &statement.after;
            let definition = selection.definition.canonical_bytes().map_err(encoded)?;
            let digest = selection.definition.digest().map_err(encoded)?;
            let mut columns = vec![selection.periods.clone()];
            if !selection.comparative.is_empty() {
                columns.push(selection.comparative.clone());
            }
            if before.book_id != after.book_id
                || before.branch_id != Id128::TRUNK
                || after.branch_id != Id128::TRUNK
                || before.known_at != self.source_known_at.0
                || after.known_at != self.rehearsal_known_at.0
                || before.columns != after.columns
                || before
                    .columns
                    .iter()
                    .map(|column| &column.periods)
                    .ne(columns.iter())
                || [before, after].iter().any(|report| {
                    report.definition_bytes != definition
                        || report.definition_digest != digest
                        || report.definition_name != selection.definition.name()
                        || report.definition_version != selection.definition.version()
                        || report
                            .lines
                            .iter()
                            .any(|line| line.amounts.len() != columns.len())
                })
            {
                return Err(invalid(
                    "a close statement differs from its selected definition or source coordinates",
                ));
            }
            let mut request = Writer::new();
            selection.write(&mut request).map_err(encoded)?;
            let request = request.finish().map_err(encoded)?;
            let before = before.canonical_bytes().map_err(encoded)?;
            let after = after.canonical_bytes().map_err(encoded)?;
            if [request.len(), before.len(), after.len(), legacy.len(), 16]
                .into_iter()
                .fold(w.len(), usize::saturating_add)
                > MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES
            {
                return Err(invalid(
                    "the complete close statement output exceeds 64 MiB",
                ));
            }
            w.bytes(&request).bytes(&before).bytes(&after);
        }
        w.bytes(&legacy);
        w.finish().map_err(encoded)
    }

    fn financial_canonical_bytes(&self, legacy: &[u8]) -> Result<Vec<u8>, Refusal> {
        if !self.statements.is_empty() {
            return Err(invalid(
                "a close review cannot mix legacy and v3 statement collections",
            ));
        }
        let requests: Vec<_> = self
            .financial_statements
            .iter()
            .map(|statement| statement.selection.clone())
            .collect();
        if requests
            .iter()
            .all(|selection| matches!(selection, CloseStatementSelection::Native(_)))
            || financial_statement_selections(&self.period, &requests)? != requests
        {
            return Err(invalid(
                "financial close selections must be canonical and require the v3 profile",
            ));
        }
        let mut w = Writer::new();
        w.str(CLOSE_RUN_FINANCIAL_REHEARSAL_OUTPUT_FORMAT)
            .u32(u32::try_from(requests.len()).map_err(encoded)?);
        for preview in &self.financial_statements {
            let selection = &preview.selection;
            let before = financial_statement(selection, &preview.before)?;
            let after = financial_statement(selection, &preview.after)?;
            let question = selection.report_selection();
            let metadata = question
                .statement_metadata()
                .map_err(encoded)?
                .ok_or_else(|| invalid("a financial close question is not a statement"))?;
            let definition = match selection {
                CloseStatementSelection::Native(selection)
                | CloseStatementSelection::Functional(selection) => {
                    selection.definition.canonical_bytes().map_err(encoded)?
                }
                CloseStatementSelection::Custom(selection) => {
                    selection.definition.canonical_bytes().map_err(encoded)?
                }
            };
            let mut columns = vec![metadata.periods];
            if !metadata.comparative.is_empty() {
                columns.push(metadata.comparative);
            }
            if before.book_id != after.book_id
                || before.branch_id != Id128::TRUNK
                || after.branch_id != Id128::TRUNK
                || before.known_at != self.source_known_at.0
                || after.known_at != self.rehearsal_known_at.0
                || before.columns != after.columns
                || before
                    .columns
                    .iter()
                    .map(|column| column.periods.as_slice())
                    .ne(columns.iter().copied())
                || [before, after].iter().any(|report| {
                    report.definition_bytes != definition
                        || report.definition_digest != metadata.definition_digest
                        || report.definition_name != metadata.definition_name
                        || report.definition_version != metadata.definition_version
                        || report
                            .lines
                            .iter()
                            .any(|line| line.amounts.len() != columns.len())
                })
            {
                return Err(invalid(
                    "a financial close statement differs from its selected definition or coordinates",
                ));
            }
            let mut request = Writer::new();
            selection.write(&mut request).map_err(encoded)?;
            let request = request.finish().map_err(encoded)?;
            let before = preview.before.canonical_bytes().map_err(encoded)?;
            let after = preview.after.canonical_bytes().map_err(encoded)?;
            if [request.len(), before.len(), after.len(), legacy.len(), 16]
                .into_iter()
                .fold(w.len(), usize::saturating_add)
                > MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES
            {
                return Err(invalid(
                    "the complete financial close output exceeds 64 MiB",
                ));
            }
            w.bytes(&request).bytes(&before).bytes(&after);
        }
        w.bytes(legacy);
        w.finish().map_err(encoded)
    }

    fn legacy_canonical_bytes(&self) -> Result<Vec<u8>, Refusal> {
        if self.name.is_empty()
            || self.name.len() > fa_model::limits::MAX_CLOSE_RUN_TEXT_BYTES
            || self.period.is_empty()
            || self.period.len() > fa_model::limits::MAX_CLOSE_RUN_TEXT_BYTES
            || self.opened_at.0 == 0
            || self.opened_at > self.source_known_at
            || self.tasks.is_empty()
            || self.tasks.len() > fa_model::limits::MAX_CLOSE_RUN_TASKS
            || self.rows.len() > crate::draft_review::MAX_DRAFT_DIFF_ROWS
        {
            return Err(invalid(
                "the close rehearsal exceeds or contradicts its source bounds",
            ));
        }
        let mut task_ids = BTreeSet::new();
        let mut next = self.source_known_at;
        let mut rehearsed = false;
        let mut all_completed = true;
        for task in &self.tasks {
            if task.id.is_empty()
                || task.id.len() > fa_model::limits::MAX_CLOSE_RUN_TEXT_BYTES
                || !task_ids.insert(&task.id)
            {
                return Err(invalid(
                    "close rehearsal task ids must be bounded and distinct",
                ));
            }
            match &task.outcome {
                CloseTaskRehearsalOutcome::AlreadyCompleted(receipt) => {
                    if receipt.recorded_at < self.opened_at
                        || receipt.recorded_at > self.source_known_at
                    {
                        return Err(invalid(
                            "a completed task is outside the captured source prefix",
                        ));
                    }
                }
                CloseTaskRehearsalOutcome::Rehearsed {
                    recorded_at,
                    entries,
                    ..
                } => {
                    next = CommitSeq(
                        next.0
                            .checked_add(1)
                            .ok_or_else(|| invalid("rehearsal sequence overflow"))?,
                    );
                    if *recorded_at != next
                        || entries.is_empty()
                        || entries.len() > fa_model::limits::MAX_BATCH_ENTRIES
                        || entries
                            .iter()
                            .map(|entry| entry.vid)
                            .collect::<BTreeSet<_>>()
                            .len()
                            != entries.len()
                    {
                        return Err(invalid(
                            "each rehearsed task needs one fresh, complete native batch",
                        ));
                    }
                    rehearsed = true;
                    all_completed = false;
                }
                CloseTaskRehearsalOutcome::AwaitingNativeTransitionReview { to } => {
                    if !matches!(*to, 2..=4) {
                        return Err(invalid(
                            "the pending native transition has an unsupported state",
                        ));
                    }
                    all_completed = false;
                }
                CloseTaskRehearsalOutcome::VerifiedYearEndClose { verified_at, .. } => {
                    if *verified_at != next {
                        return Err(invalid(
                            "a year-end check must observe the preceding combined monetary result",
                        ));
                    }
                    all_completed = false;
                }
                CloseTaskRehearsalOutcome::VerifiedBankReconciliation { verified_at, .. } => {
                    if *verified_at != next {
                        return Err(invalid(
                            "a bank check must observe the preceding combined monetary result",
                        ));
                    }
                    all_completed = false;
                }
                CloseTaskRehearsalOutcome::CurrentStatementIssuance {
                    ordinal,
                    checked_at,
                    certified_at,
                    ..
                } => {
                    if *ordinal == 0
                        || *checked_at != next
                        || certified_at.0 == 0
                        || *certified_at >= self.source_known_at
                    {
                        return Err(invalid(
                            "an issued statement must precede and still match the combined source prefix",
                        ));
                    }
                    all_completed = false;
                }
                CloseTaskRehearsalOutcome::VerifiedBankInstrumentCoverage {
                    verified_at,
                    instruments,
                    ..
                } => {
                    let mut accounts = BTreeSet::new();
                    let mut manifests = BTreeSet::new();
                    let mut attestations = BTreeSet::new();
                    if *verified_at != next
                        || instruments.len() > fa_model::close_run::MAX_BANK_INSTRUMENT_COVERAGE
                        || !instruments
                            .windows(2)
                            .all(|pair| pair[0].instrument < pair[1].instrument)
                        || instruments.iter().any(|item| {
                            item.code.is_empty()
                                || !accounts.insert((item.account, item.unit))
                                || !manifests.insert(item.manifest_oid.0)
                                || !attestations.insert(item.attestation.vid)
                        })
                    {
                        return Err(invalid(
                            "bank coverage must preserve its combined prefix and bounded, ordered one-to-one inventory",
                        ));
                    }
                    all_completed = false;
                }
            }
        }
        if self.rehearsal_known_at != next
            || self.seq_map_digest.is_some() != rehearsed
            || self.complete_on_trunk != all_completed
        {
            return Err(invalid(
                "the close result confuses hypothetical work with committed completion",
            ));
        }
        let mut w = Writer::new();
        w.str(CLOSE_RUN_REHEARSAL_OUTPUT_FORMAT)
            .str(&self.name)
            .u128(self.run.0)
            .fixed(&self.body_digest)
            .str(&self.period)
            .u64(self.opened_at.0)
            .u64(self.source_known_at.0)
            .opt(self.seq_map_digest.as_ref(), |w, digest| {
                w.fixed(digest);
            })
            .u64(self.rehearsal_known_at.0)
            .bool(self.complete_on_trunk)
            .list(&self.tasks, |w, task| {
                w.str(&task.id);
                match &task.outcome {
                    CloseTaskRehearsalOutcome::AlreadyCompleted(receipt) => {
                        w.u8(0)
                            .u128(receipt.record.0)
                            .u128(receipt.effect.0)
                            .u64(receipt.recorded_at.0)
                            .u128(receipt.principal.0);
                    }
                    CloseTaskRehearsalOutcome::Rehearsed {
                        batch_outcome,
                        recorded_at,
                        entries,
                    } => {
                        w.u8(1)
                            .u128(batch_outcome.0)
                            .u64(recorded_at.0)
                            .list(entries, |w, entry| entry.encode(w));
                    }
                    CloseTaskRehearsalOutcome::AwaitingNativeTransitionReview { to } => {
                        w.u8(2).u8(*to);
                    }
                    CloseTaskRehearsalOutcome::VerifiedYearEndClose {
                        fiscal_year,
                        base_unit,
                        verified_at,
                        latest_close,
                        source_digest,
                        review_basis,
                    } => {
                        // Tag 7 is tag 3 without the Closing reference.
                        w.u8(if latest_close.is_some() { 3 } else { 7 })
                            .i32(*fiscal_year)
                            .u32(*base_unit)
                            .u64(verified_at.0);
                        if let Some(close) = latest_close {
                            close.encode(w);
                        }
                        w.fixed(source_digest);
                        w.fixed(review_basis);
                    }
                    CloseTaskRehearsalOutcome::VerifiedBankReconciliation {
                        manifest_oid,
                        verified_at,
                        attestation,
                        statement_date,
                        account,
                        unit,
                        source_digest,
                    } => {
                        w.u8(4)
                            .fixed(&manifest_oid.0)
                            .u64(verified_at.0)
                            .u128(attestation.vid.0)
                            .fixed(&attestation.digest)
                            .i32(statement_date.0)
                            .u128(account.0)
                            .u32(unit.0)
                            .fixed(source_digest);
                    }
                    CloseTaskRehearsalOutcome::VerifiedBankInstrumentCoverage {
                        verified_at,
                        inventory_digest,
                        source_digest,
                        instruments,
                    } => {
                        w.u8(5)
                            .u64(verified_at.0)
                            .fixed(inventory_digest)
                            .fixed(source_digest)
                            .list(instruments, |w, item| {
                                w.u128(item.instrument.0)
                                    .str(&item.code)
                                    .u128(item.account.0)
                                    .u32(item.unit.0)
                                    .fixed(&item.manifest_oid.0)
                                    .u128(item.attestation.vid.0)
                                    .fixed(&item.attestation.digest)
                                    .i32(item.statement_date.0)
                                    .fixed(&item.checkpoint_digest);
                            });
                    }
                    CloseTaskRehearsalOutcome::CurrentStatementIssuance {
                        ordinal,
                        checked_at,
                        issuance,
                        certificate_digest,
                        certified_at,
                        source_digest,
                    } => {
                        w.u8(6)
                            .u32(*ordinal)
                            .u64(checked_at.0)
                            .u128(issuance.0)
                            .fixed(certificate_digest)
                            .u64(certified_at.0)
                            .fixed(source_digest);
                    }
                }
            })
            .list(&self.rows, |w, row| {
                w.u128(row.account.0)
                    .str(&row.code)
                    .str(&row.name)
                    .u32(row.unit_id)
                    .i128(row.trunk_debits)
                    .i128(row.trunk_credits)
                    .i128(row.draft_debits)
                    .i128(row.draft_credits)
                    .i128(row.delta)
                    .i128(row.trunk_debits_pending)
                    .i128(row.trunk_credits_pending)
                    .i128(row.draft_debits_pending)
                    .i128(row.draft_credits_pending)
                    .i128(row.pending_delta);
            });
        let bytes = w.finish().map_err(encoded)?;
        if bytes.len() > MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES {
            return Err(invalid("the complete close output exceeds 64 MiB"));
        }
        Ok(bytes)
    }
}

impl CloseRunRehearsalCertificate {
    fn body_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut w = Writer::new();
        w.bytes(CLOSE_RUN_REHEARSAL_CERTIFICATE_FORMAT)
            .bytes(&self.trunk.canonical_bytes().map_err(encoded)?)
            .bytes(&self.body.canonical_bytes().map_err(encoded)?)
            .u64(self.opened_at.0)
            .u32(u32::try_from(self.reviews.len()).map_err(encoded)?);
        for review in &self.reviews {
            let bytes = review.canonical_bytes()?;
            if w.len()
                .saturating_add(bytes.len())
                .saturating_add(self.output.len())
                .saturating_add(128)
                > MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES
            {
                return Err(invalid("the complete close certificate exceeds 64 MiB"));
            }
            w.bytes(&bytes);
        }
        w.u128(self.producer.0)
            .fixed(&self.capability_commitment)
            .bytes(&self.output);
        let bytes = w.finish().map_err(encoded)?;
        if bytes.len().saturating_add(32) > MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES {
            return Err(invalid("the complete close certificate exceeds 64 MiB"));
        }
        Ok(bytes)
    }

    fn validate(&self) -> Result<(), Refusal> {
        self.body.validate().map_err(encoded)?;
        output_financial_statement_selections(&self.output, &self.body.period)?;
        if self.body.book_id != self.trunk.book_id
            || self.trunk.branch_id != Id128::TRUNK
            || self.trunk.time_selection.is_some()
            || self.opened_at.0 == 0
            || self.opened_at > self.trunk.known_at
            || !matches!(&self.trunk.selection,
                ReportSelection::TrialBalance(TrialBalanceSelection::Periods(periods))
                    if periods.len() == 1 && periods[0] == self.body.period)
        {
            return Err(invalid(
                "the close graph and native baseline select different coordinates",
            ));
        }
        let tasks: Vec<_> = self
            .body
            .tasks
            .iter()
            .filter(|task| matches!(task.action, CloseTaskBodyAction::PromoteDraft { .. }))
            .collect();
        if tasks.len() != self.reviews.len() {
            return Err(invalid(
                "the close certificate must retain every original draft review",
            ));
        }
        for (task, review) in tasks.into_iter().zip(&self.reviews) {
            check_review(&self.body, task, review, None)?;
            if review.known_at() > self.opened_at {
                return Err(invalid(
                    "a close task review cannot postdate its declaration",
                ));
            }
        }
        if domain_digest(DIGEST_DOMAIN, &[&self.body_bytes()?]) != self.digest {
            return Err(invalid("close rehearsal certificate digest mismatch"));
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut bytes = self.body_bytes()?;
        bytes.extend_from_slice(&self.digest);
        Ok(bytes)
    }

    /// Canonical decoding checks bounded container integrity. Historical graph,
    /// sources, native effects and every output byte are checked by replay.
    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        if bytes.len() > MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES {
            return Err(invalid("the complete close certificate exceeds 64 MiB"));
        }
        let mut r = Reader::new(bytes);
        if r.bytes(64, "close rehearsal format").map_err(encoded)?
            != CLOSE_RUN_REHEARSAL_CERTIFICATE_FORMAT
        {
            return Err(invalid("not a supported close rehearsal certificate"));
        }
        let trunk = ReportCertificate::decode(
            r.bytes(
                MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES,
                "close rehearsal trunk",
            )
            .map_err(encoded)?,
        )?;
        let body = CloseRunBody::decode(
            r.bytes(
                fa_model::limits::MAX_CLOSE_RUN_BYTES,
                "close rehearsal graph",
            )
            .map_err(encoded)?,
        )
        .map_err(encoded)?;
        let opened_at = CommitSeq(r.u64("close rehearsal opened at").map_err(encoded)?);
        let count = r.u32("close rehearsal review count").map_err(encoded)? as usize;
        if count > fa_model::limits::MAX_CLOSE_RUN_TASKS {
            return Err(invalid("too many close draft reviews"));
        }
        let mut reviews = Vec::with_capacity(count);
        for _ in 0..count {
            reviews.push(DraftDiffCertificate::decode(
                r.bytes(
                    MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES,
                    "close rehearsal review",
                )
                .map_err(encoded)?,
            )?);
        }
        let producer = VId(r.u128("close rehearsal producer").map_err(encoded)?);
        let capability_commitment = r.fixed("close rehearsal capability").map_err(encoded)?;
        let output = r
            .bytes(
                MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES,
                "close rehearsal output",
            )
            .map_err(encoded)?
            .to_vec();
        let digest = r.fixed("close rehearsal digest").map_err(encoded)?;
        r.finish().map_err(encoded)?;
        let certificate = Self {
            trunk,
            body,
            opened_at,
            reviews,
            producer,
            capability_commitment,
            output,
            digest,
        };
        certificate.validate()?;
        if certificate.canonical_bytes()?.as_slice() != bytes {
            return Err(invalid("noncanonical close rehearsal certificate"));
        }
        Ok(certificate)
    }

    #[must_use]
    pub fn format(&self) -> &'static [u8] {
        CLOSE_RUN_REHEARSAL_CERTIFICATE_FORMAT
    }
    #[must_use]
    pub fn trunk(&self) -> &ReportCertificate {
        &self.trunk
    }
    #[must_use]
    pub fn body(&self) -> &CloseRunBody {
        &self.body
    }
    #[must_use]
    pub fn name(&self) -> &str {
        &self.body.name
    }
    #[must_use]
    pub fn period(&self) -> &str {
        &self.body.period
    }
    #[must_use]
    pub fn run(&self) -> VId {
        close_run_vid(self.body.book_id, &self.body.name)
    }
    #[must_use]
    pub fn known_at(&self) -> CommitSeq {
        self.trunk.known_at
    }
    #[must_use]
    pub fn producer(&self) -> VId {
        self.producer
    }
    #[must_use]
    pub fn capability_commitment(&self) -> &[u8; 32] {
        &self.capability_commitment
    }
    #[must_use]
    pub fn output(&self) -> &[u8] {
        &self.output
    }
    /// The legacy native-only questions. A v3 review must be read through
    /// `financial_statement_selections`; its valuation basis is never erased.
    pub fn statement_selections(&self) -> Result<Vec<StatementSelection>, Refusal> {
        output_statement_selections(&self.output, &self.body.period)
    }

    /// Every bound financial question, including native v1/v2 predecessors.
    pub fn financial_statement_selections(&self) -> Result<Vec<CloseStatementSelection>, Refusal> {
        output_financial_statement_selections(&self.output, &self.body.period)
    }

    #[must_use]
    pub fn output_format(&self) -> &'static str {
        match Reader::new(&self.output)
            .str(64, "close output format")
            .ok()
        {
            Some(CLOSE_RUN_FINANCIAL_REHEARSAL_OUTPUT_FORMAT) => {
                CLOSE_RUN_FINANCIAL_REHEARSAL_OUTPUT_FORMAT
            }
            Some(CLOSE_RUN_STATEMENT_REHEARSAL_OUTPUT_FORMAT) => {
                CLOSE_RUN_STATEMENT_REHEARSAL_OUTPUT_FORMAT
            }
            _ => CLOSE_RUN_REHEARSAL_OUTPUT_FORMAT,
        }
    }
    #[must_use]
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RehearsalPurpose {
    Preview,
    CheckFreshness,
    Replay,
}

fn check_combined_batch(
    task: &CloseTaskBody,
    certificate: &DraftDiffCertificate,
    expected: &DraftDiff,
    rehearsal: &DraftRehearsalStep,
    source_at: CommitSeq,
    checking_freshness: bool,
) -> Result<(), Refusal> {
    let mut source = rehearsal.source.clone();
    source.known_at = certificate.source().known_at;
    if source != *certificate.source() || rehearsal.batch.entries != expected.entries {
        let refusal = if checking_freshness {
            Refusal::new(
                fa_journal::refusal::code::PLAN_INVALIDATED,
                exit::CONFLICT,
                "the current combined task has different draft membership or native effects",
                "plan §7.5 (the complete current source must match the reviewed close)",
                "review the changed draft and create a new close run with its retained review",
            )
        } else {
            invalid("the combined task changed its original membership or reviewed effects")
        };
        return Err(in_task(&task.id, refusal));
    }
    if rehearsal.source.known_at != source_at
        || rehearsal.batch.already_recorded
        || source_at.0.checked_add(1) != Some(rehearsal.batch.recorded_at.0)
    {
        return Err(in_task(
            &task.id,
            invalid("the combined task changed its reviewed publication coordinates"),
        ));
    }
    Ok(())
}

impl Book {
    fn close_rehearsal_view(
        &mut self,
        capability: &Capability,
        name: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<CloseRunView> {
        if let Err(refusal) = self.admit_close_run_bank_sources(name, None, known_at, capability)? {
            return Ok(Err(refusal));
        }
        Ok(match self.close_run_status(name, capability)? {
            Ok(Some(view)) => Ok(view),
            // A certificate of this book names a run the book must hold.
            Ok(None) if known_at.is_some() => Err(invalid("the selected close run does not exist")),
            Ok(None) => Err(fa_journal::close_run::unknown_run(name)),
            Err(refusal) => Err(refusal),
        })
    }

    /// Load and fully replay every original retained review before any combined
    /// task is materialized. Embedded copies cannot replace source retention.
    fn close_rehearsal_reviews(
        &mut self,
        principal: VId,
        capability: &Capability,
        body: &CloseRunBody,
        pinned: Option<&[DraftDiffCertificate]>,
    ) -> Outcome<Vec<(DraftDiffCertificate, DraftDiff)>> {
        let mut reviews = Vec::new();
        let mut total = 0_usize;
        for task in &body.tasks {
            let CloseTaskBodyAction::PromoteDraft {
                certificate_digest, ..
            } = &task.action
            else {
                continue;
            };
            let artifact =
                match self.read_report_artifact(principal, capability, certificate_digest)? {
                    Ok(artifact) => artifact,
                    Err(refusal) => return Ok(Err(in_task(&task.id, refusal))),
                };
            if artifact.family() != ReportArtifactFamily::DraftDiff {
                return Ok(Err(in_task(
                    &task.id,
                    invalid("the retained review is not a draft diff"),
                )));
            }
            let bytes = match artifact.canonical_bytes() {
                Ok(bytes) => bytes,
                Err(refusal) => return Ok(Err(in_task(&task.id, refusal))),
            };
            total = total.saturating_add(bytes.len());
            if total > MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES {
                return Ok(Err(invalid(
                    "the aggregate retained close reviews exceed 64 MiB",
                )));
            }
            let certificate = match DraftDiffCertificate::decode(&bytes) {
                Ok(certificate) => certificate,
                Err(refusal) => return Ok(Err(in_task(&task.id, refusal))),
            };
            if pinned.is_some_and(|pinned| pinned.get(reviews.len()) != Some(&certificate)) {
                return Ok(Err(in_task(
                    &task.id,
                    invalid("the certificate substituted a retained draft review"),
                )));
            }
            if let Err(refusal) = check_review(body, task, &certificate, None) {
                return Ok(Err(in_task(&task.id, refusal)));
            }
            let report = match self.replay_draft_diff(principal, capability, &certificate)? {
                Ok(report) => report,
                Err(refusal) => return Ok(Err(in_task(&task.id, refusal))),
            };
            if let Err(refusal) = check_review(body, task, &certificate, Some(&report)) {
                return Ok(Err(in_task(&task.id, refusal)));
            }
            reviews.push((certificate, report));
        }
        if pinned.is_some_and(|pinned| pinned.len() != reviews.len()) {
            return Ok(Err(invalid(
                "the certificate omitted or added a close draft review",
            )));
        }
        Ok(Ok(reviews))
    }

    #[allow(clippy::too_many_arguments)]
    fn rehearse_close_view(
        &mut self,
        principal: VId,
        capability: &Capability,
        view: &CloseRunView,
        trunk: &TrialBalance,
        reviews: &[(DraftDiffCertificate, DraftDiff)],
        purpose: RehearsalPurpose,
        selections: &[CloseStatementSelection],
    ) -> Outcome<CloseRunRehearsal> {
        let source_at = trunk.known_at;
        let selections = match financial_statement_selections(&view.body.period, selections) {
            Ok(selections) => selections,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let is_future = match self.is_future_recorded_seq(capability, source_at)? {
            Ok(is_future) => is_future,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if view.opened_at > source_at || is_future {
            return Ok(Err(invalid(
                "the close graph did not exist at the selected source prefix",
            )));
        }
        let replay_at = (purpose == RehearsalPurpose::Replay).then_some(source_at);
        if let Err(refusal) =
            self.verify_close_run_checkpoints(&view.body.name, capability, replay_at)?
        {
            return Ok(Err(refusal));
        }
        // Scratch deliberately omits retained Certificate vertices. Complete
        // report replay therefore runs against the original book first; a
        // later scratch basis check can only compare this authenticated source.
        let mut issuance_checks = BTreeMap::new();
        let pending_terminal = view.body.tasks.iter().any(|body| {
            matches!(body.action, CloseTaskBodyAction::PeriodTransition { .. })
                && view
                    .tasks
                    .iter()
                    .find(|state| state.id == body.id)
                    .and_then(|state| state.completion.as_ref())
                    .is_none_or(|receipt| receipt.recorded_at > source_at)
        });
        for task in &view.body.tasks {
            if let CloseTaskBodyAction::RequireCurrentStatementIssuance { ordinal } = task.action {
                // A completed run preserves its original checks even after
                // later accounting activity. A pending terminal transition
                // still requires every completed prerequisite to be current.
                let checked_at = view
                    .tasks
                    .iter()
                    .find(|state| state.id == task.id)
                    .and_then(|state| state.completion.as_ref())
                    .filter(|receipt| !pending_terminal && receipt.recorded_at <= source_at)
                    .map_or(source_at, |receipt| CommitSeq(receipt.recorded_at.0 - 1));
                let checkpoint = match self.verify_statement_issuance_checkpoint(
                    &view.body.period,
                    ordinal,
                    Some(checked_at),
                    capability,
                )? {
                    Ok(checkpoint) => checkpoint,
                    Err(refusal) => return Ok(Err(in_task(&task.id, refusal))),
                };
                issuance_checks.insert(task.id.clone(), checkpoint);
            }
        }
        let mut visited = BTreeSet::new();
        let mut tasks = Vec::with_capacity(view.body.tasks.len());
        // All previously committed prerequisites are satisfied from the start.
        // Re-visiting their ids as though they were pending would change the
        // order relative to the live executor after a partial completion.
        for task in &view.body.tasks {
            if let Some(receipt) = view
                .tasks
                .iter()
                .find(|state| state.id == task.id)
                .and_then(|state| state.completion.as_ref())
                .filter(|receipt| receipt.recorded_at <= source_at)
            {
                visited.insert(task.id.clone());
                tasks.push(CloseTaskRehearsal {
                    id: task.id.clone(),
                    outcome: CloseTaskRehearsalOutcome::AlreadyCompleted(receipt.clone()),
                });
            }
        }
        let mut ordered = Vec::new();
        while visited.len() < view.body.tasks.len() {
            let Some(task) = view.body.tasks.iter().find(|task| {
                !visited.contains(&task.id) && task.depends_on.iter().all(|id| visited.contains(id))
            }) else {
                return Ok(Err(invalid(
                    "the close graph has no deterministic ready task",
                )));
            };
            visited.insert(task.id.clone());
            ordered.push(task);
        }
        let pending_drafts: Vec<_> = ordered
            .iter()
            .filter(|task| matches!(task.action, CloseTaskBodyAction::PromoteDraft { .. }))
            .copied()
            .collect();
        let names: Vec<_> = pending_drafts
            .iter()
            .filter_map(|task| match &task.action {
                CloseTaskBodyAction::PromoteDraft { name, .. } => Some(name.clone()),
                _ => None,
            })
            .collect();
        let mut recurring = None;
        let mut recurring_id = None;
        for task in &ordered {
            if let CloseTaskBodyAction::PostRecurring(selection) = &task.action {
                let Some(state) = view.tasks.iter().find(|state| state.id == task.id) else {
                    return Ok(Err(invalid("the recurring task has no native identity")));
                };
                recurring_id = Some(task.id.as_str());
                recurring = Some(fa_journal::draft::ReviewedRecurringTask {
                    period: &view.body.period,
                    task: state.vid,
                    selection,
                });
            }
        }
        let (mut scratch, seq_map_digest, steps, mut recurring_batch) =
            if names.is_empty() && recurring.is_none() {
                (None, None, Vec::new(), None)
            } else {
                let (scratch, effects) = match self
                    .rehearse_close_effects_at(principal, capability, names, source_at, recurring)?
                {
                    Ok(rehearsed) => rehearsed,
                    Err(refusal) => {
                        let index = refusal.detail.as_ref().and_then(|detail| {
                            detail.at.iter().find_map(|(key, value)| {
                                if *key == "draft_index"
                                    && let fa_journal::refusal::Locus::Index(index) = value
                                {
                                    return usize::try_from(*index).ok();
                                }
                                None
                            })
                        });
                        return Ok(Err(
                            match index
                                .and_then(|index| pending_drafts.get(index))
                                .map(|task| task.id.as_str())
                                .or(recurring_id)
                            {
                                Some(id) => in_task(id, refusal),
                                None => refusal,
                            },
                        ));
                    }
                };
                let sequence = effects.sequence;
                if sequence.steps.len() != pending_drafts.len()
                    || sequence.seq_map.source_book != view.body.book_id
                    || sequence.seq_map.source_prefix != source_at
                    || !sequence.seq_map.is_monotone()
                    || sequence
                        .seq_map
                        .pairs
                        .iter()
                        .any(|pair| pair.source_seq != pair.scratch_seq)
                {
                    return Ok(Err(invalid(
                        "the complete native rehearsal changed its source map or task count",
                    )));
                }
                (
                    Some(scratch),
                    Some(sequence.seq_map.digest()?),
                    sequence.steps,
                    effects.recurring,
                )
            };
        let mut steps = steps.into_iter();
        let mut rehearsal_at = source_at;
        for task in ordered {
            let outcome = match &task.action {
                CloseTaskBodyAction::RequireCurrentStatementIssuance { ordinal } => {
                    let Some(original) = issuance_checks.get(&task.id) else {
                        return Ok(Err(invalid(
                            "the issued statement was not replayed in its original book",
                        )));
                    };
                    let checked = match scratch.as_mut() {
                        Some(scratch) => match scratch.statement_issuance_basis_at(
                            &view.body.period,
                            *ordinal,
                            rehearsal_at,
                            capability,
                        )? {
                            Ok(checked) => checked,
                            Err(refusal) => return Ok(Err(in_task(&task.id, refusal))),
                        },
                        None => original.clone(),
                    };
                    if checked.issuance() != original.issuance()
                        || checked.source_digest() != original.source_digest()
                    {
                        return Ok(Err(in_task(
                            &task.id,
                            invalid(
                                "the combined close changed the issued statement's accounting source",
                            ),
                        )));
                    }
                    CloseTaskRehearsalOutcome::CurrentStatementIssuance {
                        ordinal: *ordinal,
                        checked_at: checked.known_at(),
                        issuance: original.issuance().vid,
                        certificate_digest: original.issuance().issuance.certificate,
                        certified_at: original.issuance().issuance.certified_at,
                        source_digest: *checked.source_digest(),
                    }
                }
                CloseTaskBodyAction::VerifyBankReconciliation { manifest_oid } => {
                    // Like the year-end checkpoint, every monetary task must
                    // precede this check. The owned scratch therefore includes
                    // the complete hypothetical cash contribution set.
                    let source = match scratch.as_mut() {
                        Some(scratch) => scratch,
                        None => &mut *self,
                    };
                    let verified = match source.verify_bank_reconciliation_checkpoint(
                        *manifest_oid,
                        &view.body.period,
                        Some(rehearsal_at),
                        capability,
                    )? {
                        Ok(verified) => verified,
                        Err(refusal) => return Ok(Err(in_task(&task.id, refusal))),
                    };
                    CloseTaskRehearsalOutcome::VerifiedBankReconciliation {
                        manifest_oid: verified.manifest_oid(),
                        verified_at: verified.known_at(),
                        attestation: verified.attestation(),
                        statement_date: verified.statement_date(),
                        account: verified.account(),
                        unit: verified.unit(),
                        source_digest: *verified.source_digest(),
                    }
                }
                CloseTaskBodyAction::VerifyBankInstrumentCoverage { manifest_oids } => {
                    let source = match scratch.as_mut() {
                        Some(scratch) => scratch,
                        None => &mut *self,
                    };
                    let verified = match source.verify_bank_instrument_coverage_checkpoint(
                        manifest_oids,
                        &view.body.period,
                        Some(rehearsal_at),
                        capability,
                    )? {
                        Ok(verified) => verified,
                        Err(refusal) => return Ok(Err(in_task(&task.id, refusal))),
                    };
                    CloseTaskRehearsalOutcome::VerifiedBankInstrumentCoverage {
                        verified_at: verified.known_at(),
                        inventory_digest: *verified.inventory_digest(),
                        source_digest: *verified.source_digest(),
                        instruments: verified.instruments().to_vec(),
                    }
                }
                CloseTaskBodyAction::VerifyYearEndClose { fiscal_year } => {
                    // The graph requires every monetary task to precede this
                    // check, so the owned scratch contains exactly its basis.
                    let source = match scratch.as_mut() {
                        Some(scratch) => scratch,
                        None => &mut *self,
                    };
                    let verified = match source.verify_year_end_close_checkpoint(
                        *fiscal_year,
                        Some(rehearsal_at),
                        capability,
                    )? {
                        Ok(verified) => verified,
                        Err(refusal) => return Ok(Err(in_task(&task.id, refusal))),
                    };
                    CloseTaskRehearsalOutcome::VerifiedYearEndClose {
                        fiscal_year: *fiscal_year,
                        base_unit: verified.base_unit().0,
                        verified_at: verified.known_at(),
                        latest_close: verified.latest_close().map(|close| close.entry_ref),
                        source_digest: *verified.source_digest(),
                        review_basis: *verified.review_basis(),
                    }
                }
                CloseTaskBodyAction::PeriodTransition { to } => {
                    CloseTaskRehearsalOutcome::AwaitingNativeTransitionReview { to: *to }
                }
                CloseTaskBodyAction::PostRecurring(_) => {
                    let Some(batch) = recurring_batch.take() else {
                        return Ok(Err(invalid(
                            "the native rehearsal omitted the recurring batch",
                        )));
                    };
                    rehearsal_at = batch.recorded_at;
                    CloseTaskRehearsalOutcome::Rehearsed {
                        batch_outcome: batch.outcome,
                        recorded_at: batch.recorded_at,
                        entries: batch.entries,
                    }
                }
                CloseTaskBodyAction::PromoteDraft {
                    certificate_digest, ..
                } => {
                    let Some((certificate, expected)) = reviews
                        .iter()
                        .find(|(certificate, _)| certificate.digest() == certificate_digest)
                    else {
                        return Ok(Err(invalid("a close task is missing its replayed review")));
                    };
                    let Some(rehearsal) = steps.next() else {
                        return Ok(Err(invalid(
                            "the native rehearsal omitted a complete draft",
                        )));
                    };
                    if let Err(refusal) = check_combined_batch(
                        task,
                        certificate,
                        expected,
                        &rehearsal,
                        rehearsal_at,
                        purpose == RehearsalPurpose::CheckFreshness,
                    ) {
                        return Ok(Err(refusal));
                    }
                    rehearsal_at = rehearsal.batch.recorded_at;
                    CloseTaskRehearsalOutcome::Rehearsed {
                        batch_outcome: rehearsal.batch.outcome,
                        recorded_at: rehearsal.batch.recorded_at,
                        entries: rehearsal.batch.entries,
                    }
                }
            };
            tasks.push(CloseTaskRehearsal {
                id: task.id.clone(),
                outcome,
            });
        }
        let after = match scratch.as_ref() {
            Some(scratch) => {
                scratch.trial_balance_at_internal(std::slice::from_ref(&view.body.period), None)?
            }
            None => trunk.clone(),
        };
        if after.known_at != rehearsal_at
            || after.periods != trunk.periods
            || trunk.activity
            || after.activity
            || after.effective_through != trunk.effective_through
        {
            return Ok(Err(invalid(
                "the combined native balance changed its selected coordinate",
            )));
        }
        let rows = match crate::draft_review::difference(trunk, &after) {
            Ok(rows) => rows,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let extended = selections
            .iter()
            .any(|selection| !matches!(selection, CloseStatementSelection::Native(_)));
        let mut statements = Vec::new();
        let mut financial_statements = Vec::new();
        for selection in selections {
            if !extended {
                let CloseStatementSelection::Native(selection) = selection else {
                    return Ok(Err(invalid(
                        "a native-only close contains a different statement basis",
                    )));
                };
                let before = match self.statement(capability, selection.clone(), Some(source_at))? {
                    Ok(statement) => statement,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                let after = match scratch.as_ref() {
                    Some(scratch) => {
                        let scope =
                            match self.read_scope_for_replay(scratch, principal, capability)? {
                                Ok(scope) => scope,
                                Err(refusal) => return Ok(Err(refusal)),
                            };
                        match scope.statement(selection.clone(), Some(rehearsal_at))? {
                            Ok(statement) => statement,
                            Err(refusal) => return Ok(Err(refusal)),
                        }
                    }
                    None => before.clone(),
                };
                statements.push(CloseStatementRehearsal {
                    selection,
                    before,
                    after,
                });
                continue;
            }
            let before = {
                let scope = match self.read_scope(principal, capability)? {
                    Ok(scope) => scope,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                match scope.close_statement(&selection, Some(source_at))? {
                    Ok(statement) => statement,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            };
            let after = match scratch.as_ref() {
                Some(scratch) => {
                    // Authority remains on the current source, even when this
                    // historical scratch predates the reader's issued token.
                    let scope = match self.read_scope_for_replay(scratch, principal, capability)? {
                        Ok(scope) => scope,
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                    match scope.close_statement(&selection, Some(rehearsal_at))? {
                        Ok(statement) => statement,
                        Err(refusal) => return Ok(Err(refusal)),
                    }
                }
                None => before.clone(),
            };
            financial_statements.push(CloseFinancialStatementRehearsal {
                selection,
                before,
                after,
            });
        }
        let report = CloseRunRehearsal {
            name: view.body.name.clone(),
            run: view.vid,
            body_digest: view.body.digest().map_err(|error| {
                crate::BookError::Kernel(fa_journal::KernelError::Model(error.into()))
            })?,
            period: view.body.period.clone(),
            opened_at: view.opened_at,
            source_known_at: source_at,
            seq_map_digest,
            rehearsal_known_at: rehearsal_at,
            complete_on_trunk: tasks
                .iter()
                .all(|task| matches!(task.outcome, CloseTaskRehearsalOutcome::AlreadyCompleted(_))),
            tasks,
            rows,
            statements,
            financial_statements,
        };
        Ok(report.canonical_bytes().map(|_| report))
    }

    /// Rehearse every unfinished monetary task against its predecessors' real
    /// hypothetical effects. Trunk, drafts and period states remain unchanged.
    pub fn close_run_rehearsal(
        &mut self,
        principal: VId,
        capability: &Capability,
        name: &str,
    ) -> Outcome<CloseRunRehearsal> {
        self.close_run_rehearsal_at_head(principal, capability, name, &[])
    }

    /// Include native financial statements over the captured trunk and the
    /// exact combined hypothetical result. Definitions and comparative periods
    /// are explicit inputs; this operation issues nothing and changes no book.
    pub fn close_run_rehearsal_with_statements(
        &mut self,
        principal: VId,
        capability: &Capability,
        name: &str,
        selections: Vec<StatementSelection>,
    ) -> Outcome<CloseRunRehearsal> {
        self.close_run_rehearsal_with_financial_statements(
            principal,
            capability,
            name,
            selections
                .into_iter()
                .map(CloseStatementSelection::Native)
                .collect(),
        )
    }

    /// Preview native, functional and approved company statements over the
    /// same combined close. This issues no statement and publishes no effects.
    pub fn close_run_rehearsal_with_financial_statements(
        &mut self,
        principal: VId,
        capability: &Capability,
        name: &str,
        selections: Vec<CloseStatementSelection>,
    ) -> Outcome<CloseRunRehearsal> {
        self.close_run_rehearsal_at_head(principal, capability, name, &selections)
    }

    fn close_run_rehearsal_at_head(
        &mut self,
        principal: VId,
        capability: &Capability,
        name: &str,
        selections: &[CloseStatementSelection],
    ) -> Outcome<CloseRunRehearsal> {
        self.close_run_rehearsal_at_head_with_reviews(
            principal,
            capability,
            name,
            RehearsalPurpose::Preview,
            selections,
            None,
        )
    }

    fn close_run_rehearsal_at_head_with_reviews(
        &mut self,
        principal: VId,
        capability: &Capability,
        name: &str,
        purpose: RehearsalPurpose,
        selections: &[CloseStatementSelection],
        preverified_reviews: Option<(&CloseRunBody, &[(DraftDiffCertificate, DraftDiff)])>,
    ) -> Outcome<CloseRunRehearsal> {
        if let Err(refusal) = authorize(self, principal, capability, false)? {
            return Ok(Err(refusal));
        }
        let view = match self.close_rehearsal_view(capability, name, None)? {
            Ok(view) => view,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let known_at = match self.head(capability)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let owned_reviews;
        let reviews = match preverified_reviews {
            Some((expected_body, reviews)) if *expected_body == view.body => reviews,
            _ => {
                owned_reviews =
                    match self.close_rehearsal_reviews(principal, capability, &view.body, None)? {
                        Ok(reviews) => reviews,
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                &owned_reviews
            }
        };
        let trunk = self
            .trial_balance_at_internal(std::slice::from_ref(&view.body.period), Some(known_at))?;
        self.rehearse_close_view(
            principal, capability, &view, &trunk, reviews, purpose, selections,
        )
    }

    pub fn certify_close_run_rehearsal(
        &mut self,
        principal: VId,
        capability: &Capability,
        name: &str,
    ) -> Outcome<CertifiedCloseRunRehearsal> {
        self.certify_close_run_rehearsal_with_statements(principal, capability, name, Vec::new())
    }

    /// Bind the complete statement questions and both financial results into
    /// the retained close review, preserving legacy bytes when none are chosen.
    pub fn certify_close_run_rehearsal_with_statements(
        &mut self,
        principal: VId,
        capability: &Capability,
        name: &str,
        selections: Vec<StatementSelection>,
    ) -> Outcome<CertifiedCloseRunRehearsal> {
        self.certify_close_run_rehearsal_with_financial_statements(
            principal,
            capability,
            name,
            selections
                .into_iter()
                .map(CloseStatementSelection::Native)
                .collect(),
        )
    }

    /// Bind each valuation basis, approved definition and exact result into a
    /// v3 review. Native-only selections retain the original v2 output bytes.
    pub fn certify_close_run_rehearsal_with_financial_statements(
        &mut self,
        principal: VId,
        capability: &Capability,
        name: &str,
        selections: Vec<CloseStatementSelection>,
    ) -> Outcome<CertifiedCloseRunRehearsal> {
        if let Err(refusal) = authorize(self, principal, capability, true)? {
            return Ok(Err(refusal));
        }
        let view = match self.close_rehearsal_view(capability, name, None)? {
            Ok(view) => view,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let known_at = match self.head(capability)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let reviews = match self.close_rehearsal_reviews(principal, capability, &view.body, None)? {
            Ok(reviews) => reviews,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let certified = match self.certify_report(
            capability,
            ReportSelection::TrialBalance(TrialBalanceSelection::Periods(vec![
                view.body.period.clone(),
            ])),
            Some(known_at),
        )? {
            Ok(certified) => certified,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let ReportOutput::TrialBalance(trunk) = certified.report else {
            return Ok(Err(invalid(
                "the close baseline is not a native trial balance",
            )));
        };
        let report = match self.rehearse_close_view(
            principal,
            capability,
            &view,
            &trunk,
            &reviews,
            RehearsalPurpose::Preview,
            &selections,
        )? {
            Ok(report) => report,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seal = || -> Result<CloseRunRehearsalCertificate, Refusal> {
            let mut certificate = CloseRunRehearsalCertificate {
                trunk: certified.certificate,
                body: view.body,
                opened_at: view.opened_at,
                reviews: reviews
                    .into_iter()
                    .map(|(certificate, _)| certificate)
                    .collect(),
                producer: principal,
                capability_commitment: capability.commitment().map_err(encoded)?,
                output: report.canonical_bytes()?,
                digest: [0; 32],
            };
            certificate.digest = domain_digest(DIGEST_DOMAIN, &[&certificate.body_bytes()?]);
            certificate.validate()?;
            Ok(certificate)
        };
        Ok(seal().map(|certificate| CertifiedCloseRunRehearsal {
            report,
            certificate,
        }))
    }

    /// Retain the complete combined review only after replay, with current
    /// whole-book read and Produce authority. Retention records evidence;
    /// it never marks any task complete or authorizes its live execution.
    pub fn retain_close_run_rehearsal(
        &mut self,
        principal: VId,
        capability: &Capability,
        certificate: &CloseRunRehearsalCertificate,
    ) -> Outcome<crate::RetainedCertificate> {
        if let Err(denial) = fa_policy::admit_direct_write(capability) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = authorize(self, principal, capability, true)? {
            return Ok(Err(refusal));
        }
        let verified_at = match self.head(capability)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = self.replay_close_run_rehearsal(principal, capability, certificate)? {
            return Ok(Err(refusal));
        }
        self.retain_replayed_close_run_rehearsal(principal, capability, certificate, verified_at)
    }

    /// Reperform the original combined review, including historical completion
    /// receipts. Later successful execution cannot alter the captured result.
    pub fn replay_close_run_rehearsal(
        &mut self,
        principal: VId,
        capability: &Capability,
        certificate: &CloseRunRehearsalCertificate,
    ) -> Outcome<CloseRunRehearsal> {
        Ok(self
            .replay_close_run_rehearsal_with_reviews(principal, capability, certificate)?
            .map(|(report, _)| report))
    }

    pub(crate) fn replay_close_run_rehearsal_with_reviews(
        &mut self,
        principal: VId,
        capability: &Capability,
        certificate: &CloseRunRehearsalCertificate,
    ) -> Outcome<(CloseRunRehearsal, Vec<(DraftDiffCertificate, DraftDiff)>)> {
        if let Err(refusal) = authorize(self, principal, capability, false)? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = certificate.validate() {
            return Ok(Err(refusal));
        }
        if certificate.body.book_id != self.context().book_id {
            return Ok(Err(invalid("the close rehearsal belongs to another book")));
        }
        let view = match self.close_rehearsal_view(
            capability,
            certificate.name(),
            Some(certificate.known_at()),
        )? {
            Ok(view) => view,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if view.body != certificate.body
            || view.opened_at != certificate.opened_at
            || view.vid != certificate.run()
        {
            return Ok(Err(invalid(
                "the original close graph differs from the certified source",
            )));
        }
        let trunk = match self.replay_report(capability, &certificate.trunk)? {
            Ok(ReportOutput::TrialBalance(trunk)) => trunk,
            Ok(_) => {
                return Ok(Err(invalid(
                    "the close baseline did not replay as a native trial balance",
                )));
            }
            Err(refusal) => return Ok(Err(refusal)),
        };
        let reviews = match self.close_rehearsal_reviews(
            principal,
            capability,
            &view.body,
            Some(&certificate.reviews),
        )? {
            Ok(reviews) => reviews,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let selections = match certificate.financial_statement_selections() {
            Ok(selections) => selections,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let report = match self.rehearse_close_view(
            principal,
            capability,
            &view,
            &trunk,
            &reviews,
            RehearsalPurpose::Replay,
            &selections,
        )? {
            Ok(report) => report,
            Err(refusal) => return Ok(Err(refusal)),
        };
        match report.canonical_bytes() {
            Ok(output) if output == certificate.output => Ok(Ok((report, reviews))),
            Ok(_) => Ok(Err(invalid(
                "the complete graph, receipts, source map or combined monetary output did not replay",
            ))),
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    /// Replay the complete historical graph and every retained draft review,
    /// then compare the current baseline, period lifecycle, task receipts and
    /// exact combined rehearsal. This is the same freshness law enforced by
    /// reviewed close execution. Retention or approval alone does not make a
    /// review stale; completing a task or changing pending work does.
    pub fn close_run_rehearsal_status(
        &mut self,
        principal: VId,
        capability: &Capability,
        certificate: &CloseRunRehearsalCertificate,
    ) -> Outcome<RehearsalCertificateStatus> {
        if let Err(refusal) = authorize(self, principal, capability, false)? {
            return Ok(Err(refusal));
        }
        let (reviewed, reviews) = match self.replay_close_run_rehearsal_with_reviews(
            principal,
            capability,
            certificate,
        )? {
            Ok(replayed) => replayed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let checked_at = match self.head(capability)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(self
            .close_rehearsal_is_current_with_reviews(
                principal,
                capability,
                certificate,
                &reviewed,
                Some(&reviews),
            )?
            .map(|current| RehearsalCertificateStatus::at(checked_at, current)))
    }

    /// The caller must first replay the complete historical certificate. Both
    /// the public status surface and execution use this one current comparison;
    /// neither may substitute native trial-balance relevance for the graph.
    pub(crate) fn close_rehearsal_is_current_with_reviews(
        &mut self,
        principal: VId,
        capability: &Capability,
        certificate: &CloseRunRehearsalCertificate,
        reviewed: &CloseRunRehearsal,
        replayed_reviews: Option<&[(DraftDiffCertificate, DraftDiff)]>,
    ) -> Outcome<bool> {
        if let Err(refusal) = authorize(self, principal, capability, false)? {
            return Ok(Err(refusal));
        }
        match self.certificate_status_internal(certificate.trunk())? {
            Ok(CertificateStatus::Current { .. }) => {}
            Ok(CertificateStatus::SupersededBy { .. }) => return Ok(Ok(false)),
            Err(refusal) => return Ok(Err(refusal)),
        }
        match self.rehearsal_period_is_current(
            principal,
            capability,
            certificate.period(),
            certificate.known_at(),
        )? {
            Ok(true) => {}
            Ok(false) => return Ok(Ok(false)),
            Err(refusal) => return Ok(Err(refusal)),
        }
        let selections = match certificate.financial_statement_selections() {
            Ok(selections) => selections,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // The primary stock baseline does not cover every statement's
        // comparative periods. Apply the existing native relevance law to
        // each historical question as well: offsetting later contributions
        // make a review stale even when the resulting totals are identical.
        // Reconstructing this historical certificate is a read; it retains
        // nothing and requires only the already-admitted reviewer's scope.
        for selection in &selections {
            let statement = match self.certify_report(
                capability,
                selection.report_selection(),
                Some(certificate.known_at()),
            )? {
                Ok(statement) => statement,
                Err(refusal) => return Ok(Err(refusal)),
            };
            match self.certificate_status_internal(&statement.certificate)? {
                Ok(CertificateStatus::Current { .. }) => {}
                Ok(CertificateStatus::SupersededBy { .. }) => return Ok(Ok(false)),
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        let current = match self.close_run_rehearsal_at_head_with_reviews(
            principal,
            capability,
            certificate.name(),
            RehearsalPurpose::CheckFreshness,
            &selections,
            replayed_reviews.map(|reviews| (&certificate.body, reviews)),
        )? {
            Ok(current) => current,
            Err(refusal) => {
                if let Err(refusal) = authorize(self, principal, capability, false)? {
                    return Ok(Err(refusal));
                }
                return if crate::rehearsal_status::changed_by_current_refusal(&refusal) {
                    Ok(Ok(false))
                } else {
                    Ok(Err(refusal))
                };
            }
        };
        Ok(Ok(crate::close_run::same_reviewed_rehearsal(
            reviewed, current,
        )))
    }
}
