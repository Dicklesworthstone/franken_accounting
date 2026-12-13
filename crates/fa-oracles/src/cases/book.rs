//! `books/<stem>.toml`: one book variant of a case (docs/FORENSIC_CASE_STUDIES_PLAN.md
//! §3.2, §3.2a, §3.2b; bead fa-yugf.4, A1b).
//!
//! A book variant is the explicit, checkable encoding the runner replays:
//! the book's context, its periods, principals, accounts, parties and
//! documents, the intents with their legs, the restatement cases, and the
//! documented history as one ordered `[[step]]` array (the TOML subset keeps
//! no order between arrays of different names). Tables cannot nest, so legs,
//! steps and branch classes are foreign-key rows.
//!
//! [`load_book`] refuses every row that does not resolve: a foreign key that
//! names nothing, an intent whose declared legs do not balance per unit in
//! exact integers at the unit's scale ([`super::amount`]), a step whose `ref`
//! does not fit its kind, an id that breaks plan §3.2b. Rows whose resolution
//! needs the expectations (A1c) are checked for form only: a
//! `finding_review` or `assert_balance` ref, an `engagement_file` `finding:`
//! ref beyond its earlier `finding_record` step.

mod check;
mod check_steps;
mod parse;
mod serialize;

use std::collections::{BTreeMap, BTreeSet};

use fa_registry::toml::Value as TomlValue;

use self::check::Check;
use self::parse::Parser;
use super::commingled::Endpoint;
use super::error::{LoadError, LoadErrorKind};
use super::fact::{Fact, Value};
use super::roles::Roles;
use super::rows::row_line;
use super::source::Source;

closed_set! {
    /// The kind of a book variant: the stem's prefix (plan §3.2b).
    VariantKind {
        Native => "native",
        Migration => "migration",
        Statement => "statement",
        Ledger => "ledger",
    }
}

closed_set! {
    /// A leg's side.
    Side {
        Dr => "Dr",
        Cr => "Cr",
    }
}

closed_set! {
    /// How a superseding intent relates to its target (`entry_classes.toml`
    /// `supersession`).
    TargetKind {
        Reverses => "reverses",
        Restates => "restates",
        Revises => "revises",
        Reclassifies => "reclassifies",
    }
}

closed_set! {
    /// The recorded coordinate a `finding_record` step reads at.
    KnownAt {
        Head => "head",
        PreCase => "pre_case",
    }
}

closed_set! {
    /// What a step of the documented history does.
    StepKind {
        Intent => "intent",
        Batch => "batch",
        Allocate => "allocate",
        PeriodOpen => "period_open",
        PeriodSoftClose => "period_soft_close",
        PeriodClose => "period_close",
        PeriodLock => "period_lock",
        Issue => "issue",
        AssertBalance => "assert_balance",
        ScenarioFork => "scenario_fork",
        ScenarioRun => "scenario_run",
        ScenarioDiff => "scenario_diff",
        CaseOpen => "case_open",
        CaseDetermine => "case_determine",
        CaseRehearse => "case_rehearse",
        CaseApprove => "case_approve",
        CasePost => "case_post",
        CaseDisclose => "case_disclose",
        CaseClose => "case_close",
        Checkpoint => "checkpoint",
        CheckpointWitness => "checkpoint_witness",
        FindingRecord => "finding_record",
        FindingReview => "finding_review",
        EngagementFile => "engagement_file",
        FillerBatch => "filler_batch",
        MigrateOpen => "migrate_open",
        MigrateStage => "migrate_stage",
        MigrateFinalize => "migrate_finalize",
        MigrateImport => "migrate_import",
        EventRecord => "event_record",
        RuleCheck => "rule_check",
        RulePropose => "rule_propose",
        RuleBacktest => "rule_backtest",
    }
}

impl StepKind {
    /// Whether the step runs intents (and takes their principal).
    #[must_use]
    pub const fn runs_intents(self) -> bool {
        matches!(self, Self::Intent | Self::Batch | Self::Allocate)
    }

    /// The role label a step runs as when it names none (plan §2.7, §12.7).
    #[must_use]
    pub const fn default_principal(self) -> Option<&'static str> {
        match self {
            Self::FindingReview => Some("case-second-reader"),
            Self::CheckpointWitness => Some("examiner-witness"),
            _ => None,
        }
    }

    const fn is_case(self) -> bool {
        matches!(
            self,
            Self::CaseOpen
                | Self::CaseDetermine
                | Self::CaseRehearse
                | Self::CaseApprove
                | Self::CasePost
                | Self::CaseDisclose
                | Self::CaseClose
        )
    }

    const fn is_period(self) -> bool {
        matches!(
            self,
            Self::PeriodOpen | Self::PeriodSoftClose | Self::PeriodClose | Self::PeriodLock
        )
    }
}

closed_set! {
    /// The closed branch-attribute enum (plan §2.6).
    BranchAttribute {
        EncodingOrigin => "encoding_origin",
        ApprovalEncoding => "approval_encoding",
        EntryClass => "entry_class",
        ReclassificationTarget => "reclassification_target",
        PeriodStateAtCommit => "period_state_at_commit",
        EffectiveDate => "effective_date",
        DocumentDate => "document_date",
        AmountPrecision => "amount_precision",
        LegSplit => "leg_split",
        EntryDecomposition => "entry_decomposition",
        EvidenceAttached => "evidence_attached",
        ApprovalsRecorded => "approvals_recorded",
        CapabilityGrants => "capability_grants",
        ActingPrincipal => "acting_principal",
        AccountLifecycle => "account_lifecycle",
        PartyAndDimensionValues => "party_and_dimension_values",
        ChartRoleMapping => "chart_role_mapping",
        CaseDeterminationDate => "case_determination_date",
    }
}

closed_set! {
    /// The party kinds `fa party add` accepts (`fa_model::PartyKind`).
    PartyKind {
        Customer => "Customer",
        Vendor => "Vendor",
        Employee => "Employee",
        Bank => "Bank",
        RelatedEntity => "RelatedEntity",
        BeneficialOwner => "BeneficialOwner",
        Regulator => "Regulator",
        Counterparty => "Counterparty",
    }
}

closed_set! {
    /// `fa party relate --kind`.
    RelationKind {
        Owns => "owns",
        Controls => "controls",
        Related => "related",
    }
}

closed_set! {
    /// `fa case open --kind`.
    RestatementKind {
        Restatement => "Restatement",
        Revision => "Revision",
        PriorPeriodAdjustment => "PriorPeriodAdjustment",
        PolicyChangeRetrospective => "PolicyChangeRetrospective",
    }
}

closed_set! {
    /// The kernel's period kinds (`fa_time::PeriodKind`).
    PeriodKind {
        Normal => "Normal",
        Adjustment => "Adjustment",
        Opening => "Opening",
        Closing => "Closing",
        Historical => "Historical",
    }
}

closed_set! {
    /// `fa event record --kind`.
    EventKind {
        Sale => "sale",
        Purchase => "purchase",
        Receipt => "receipt",
        Payment => "payment",
        Shipment => "shipment",
        Return => "return",
        Accrual => "accrual",
        Depreciation => "depreciation",
    }
}

closed_set! {
    /// `fa migrate import` formats.
    ImportFormat {
        QuickbooksIif => "quickbooks-iif",
        QuickbooksCsv => "quickbooks-csv",
        XeroCsv => "xero-csv",
        NetsuiteCsv => "netsuite-csv",
        Csv => "csv",
        Beancount => "beancount",
        Hledger => "hledger",
    }
}

closed_set! {
    /// An allocation's source side, beside an explicit total.
    AllocationSide {
        Debit => "debit",
        Credit => "credit",
    }
}

closed_set! {
    /// How the runner drives the book (the CLI's embedded owner, or MCP).
    Posture {
        EmbeddedOwner => "embedded-owner",
        Mcp => "mcp",
    }
}

/// Room an authored idempotency key leaves for A7c's per-cell suffix
/// (`.<12 hex>`, 13 bytes) under `max_idempotency_key_bytes`.
pub const CELL_KEY_SUFFIX_BYTES: usize = 13;

/// One book variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookVariant {
    /// The file's stem (`native`, `statement-bridge`, …).
    pub stem: String,
    pub kind: VariantKind,
    pub book: BookHeader,
    pub periods: Vec<PeriodDef>,
    pub principals: Vec<PrincipalDef>,
    pub accounts: Vec<AccountDef>,
    pub parties: Vec<PartyDef>,
    pub documents: Vec<DocumentDef>,
    pub intents: Vec<IntentDef>,
    pub cases: Vec<CaseDef>,
    pub legs: Vec<LegDef>,
    pub steps: Vec<StepDef>,
    pub branch_classes: Vec<BranchClassDef>,
    pub defaults: Vec<DefaultDef>,
    pub ledger_maps: Vec<LedgerMapDef>,
    pub commingled_replays: Vec<CommingledReplayDef>,
    pub events: Vec<EventDef>,
    pub migration_imports: Vec<MigrationImportDef>,
}

impl BookVariant {
    /// A declared source replay selected by a batch step.
    #[must_use]
    pub fn commingled_replay(&self, id: &str) -> Option<&CommingledReplayDef> {
        self.commingled_replays
            .iter()
            .find(|replay| replay.id == id)
    }

    /// In a ledger variant, a named ledger map takes precedence over an
    /// authored intent range in a batch step.
    #[must_use]
    pub fn batch_uses_ledger_map(&self, reference: &str) -> bool {
        self.kind == VariantKind::Ledger
            && self.ledger_maps.iter().any(|map| map.account == reference)
    }
}

/// `[book]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookHeader {
    pub variant: String,
    pub opening_date: String,
    pub calendar: String,
    pub base_unit: String,
    pub posture: String,
    /// `<code>[:<name>]` tokens, as authored.
    pub entities: Option<Vec<String>>,
    /// `<from>|<kind>:<to>;basis=…;valid_from=…` tokens, as authored.
    pub entity_relations: Option<Vec<String>>,
    /// `entity_relations` parsed.
    pub relations: Vec<EntityRelation>,
}

impl BookHeader {
    /// The legal-entity codes `entities` declares.
    #[must_use]
    pub fn entity_codes(&self) -> Vec<&str> {
        self.entities
            .iter()
            .flatten()
            .map(|t| t.split_once(':').map_or(t.as_str(), |(c, _)| c))
            .collect()
    }
}

/// A relation between two of the book's legal entities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityRelation {
    pub from: String,
    pub relation: Relation,
}

/// One `fa party relate` edge: `<kind>:<to>;basis=<code>;valid_from=<date>
/// [;valid_to=<date>][;pct=<num>/<den>]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relation {
    pub kind: RelationKind,
    pub to: String,
    pub basis: String,
    pub valid_from: String,
    pub valid_to: Option<String>,
    pub pct: Option<(u128, u128)>,
}

/// `[[period]]`: a harness label the runner maps to the code `fa period
/// create` reports; `start` and `end` are inclusive days.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodDef {
    pub code: String,
    pub start: String,
    pub end: String,
    pub fiscal_year: i128,
    pub kind: String,
    pub line: Option<usize>,
}

impl PeriodDef {
    #[must_use]
    pub fn contains(&self, day: &str) -> bool {
        self.start.as_str() <= day && day <= self.end.as_str()
    }
}

/// `[[principal]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalDef {
    pub label: String,
    pub profile: String,
    pub grants: Vec<String>,
    pub line: Option<usize>,
}

/// `[[account]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountDef {
    pub code: String,
    pub name_fact: String,
    pub account_type: String,
    pub role: Option<String>,
    pub opened: String,
    pub closed: Option<String>,
    pub role_map_rule: Option<String>,
    pub line: Option<usize>,
}

/// `[[party]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartyDef {
    pub id: String,
    pub label: String,
    pub kind: String,
    /// As authored.
    pub relations_raw: Option<Vec<String>>,
    pub relations: Vec<Relation>,
    pub line: Option<usize>,
}

/// `[[document]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentDef {
    pub id: String,
    pub stub_of: String,
    pub grade: String,
    pub reviewed_by: Option<String>,
    pub line: Option<usize>,
}

/// `[[intent]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentDef {
    pub id: String,
    pub fact: String,
    pub class: String,
    pub principal: String,
    pub effective_date: String,
    pub document_date: Option<String>,
    pub memo: Option<String>,
    pub evidence: Option<String>,
    pub idempotency_key: Option<String>,
    pub target: Option<String>,
    pub target_kind: Option<String>,
    pub reason: Option<String>,
    pub scenario: Option<String>,
    pub allocation_law: Option<String>,
    pub allocation_total: Option<String>,
    pub allocation_targets: Option<Vec<String>>,
    pub allocation_source: Option<String>,
    pub allocation_source_side: Option<String>,
    pub source_entered_by: Option<String>,
    pub source_approved_by: Option<String>,
    pub line: Option<usize>,
}

impl IntentDef {
    /// Whether the intent is planned for `fa allocate`.
    #[must_use]
    pub fn is_allocation(&self) -> bool {
        self.allocation_law.is_some()
    }

    /// Whether the intent is a case Δ (`restates` or `revises`, plan §3.2b).
    #[must_use]
    pub fn is_delta(&self) -> bool {
        matches!(
            self.target_kind.as_deref().and_then(TargetKind::parse),
            Some(TargetKind::Restates | TargetKind::Revises)
        )
    }
}

/// `[[case]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseDef {
    pub id: String,
    pub kind: String,
    pub periods: Vec<String>,
    pub determined_on: String,
    pub authority: String,
    pub disclosure: String,
    pub approvers: Vec<String>,
    pub poster: String,
    pub line: Option<usize>,
}

/// `[[leg]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegDef {
    pub intent: String,
    pub ordinal: i128,
    pub account: String,
    pub side: String,
    pub amount_literal: String,
    pub amount_rule: String,
    pub unit: String,
    pub party: Option<String>,
    pub entity: Option<String>,
    pub line: Option<usize>,
}

/// `[[step]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepDef {
    pub seq: i128,
    pub kind: String,
    pub reference: String,
    pub known_at: Option<String>,
    pub branch_class: Option<String>,
    pub principal: Option<String>,
    pub approvers: Option<Vec<String>>,
    pub params: Option<Vec<String>>,
    pub evidence: Option<String>,
    pub asserts: Option<String>,
    pub document: Option<String>,
    pub line: Option<usize>,
}

impl StepDef {
    #[must_use]
    pub fn step_kind(&self) -> Option<StepKind> {
        StepKind::parse(&self.kind)
    }
}

/// `[[branch_class]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchClassDef {
    pub id: String,
    pub attribute: String,
    pub rule: String,
    pub values: Vec<String>,
    pub line: Option<usize>,
}

/// `[[default]]`: a declared default encoding (plan §2.6 rule 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefaultDef {
    pub attribute: String,
    pub rule: String,
    pub rationale: String,
    pub line: Option<usize>,
}

/// `[[ledger_map]]` (M0, `ledger` stems only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerMapDef {
    pub source: String,
    pub account: String,
    pub book_account: String,
    pub party: String,
    pub cash_account: String,
    pub transfer_account: String,
    pub amount_columns: Vec<String>,
    pub line: Option<usize>,
}

/// A single-account worksheet reconstructed through native observation batches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommingledReplayDef {
    pub id: String,
    pub fact: String,
    pub published: String,
    pub endpoint: Endpoint,
    pub cash_account: String,
    pub offset_account: String,
    pub document: String,
    pub line: Option<usize>,
}

impl CommingledReplayDef {
    pub(crate) fn cites_reviewed_worksheet(&self, document: &DocumentDef) -> bool {
        document.id == self.document
            && document.stub_of == self.fact
            && document.grade == "AgentUpload"
            && document
                .reviewed_by
                .as_ref()
                .is_some_and(|reviewer| !reviewer.is_empty())
    }
}

/// `[[event]]` (L3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventDef {
    pub id: String,
    pub kind: String,
    pub occurred_on: String,
    pub evidence: Vec<String>,
    pub participants: Option<Vec<String>>,
    pub resource_label: Option<String>,
    pub resource_amount_literal: Option<String>,
    pub resource_amount_rule: Option<String>,
    pub resource_unit: Option<String>,
    pub line: Option<usize>,
}

/// `[[migration_import]]` (M6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationImportDef {
    pub id: String,
    pub run: i128,
    pub source: String,
    pub format: String,
    pub account_map: Vec<String>,
    pub column_map: Option<String>,
    pub default_unit: Option<String>,
    pub entry_periods: Option<Vec<String>>,
    pub line: Option<usize>,
}

/// What a book resolves against: the case's other files.
#[derive(Clone, Copy, Debug)]
pub struct CaseView<'a> {
    pub sources: &'a [Source],
    pub facts: &'a [Fact],
    pub values: &'a [Value],
    pub roles: &'a Roles,
    /// The `variants` `case.toml` declares (`None` when it did not load).
    pub variants: Option<&'a [String]>,
    /// Every path among the case's files (rule sources live at `rules/…`).
    pub files: &'a [&'a str],
}

/// The registry rows a book resolves against.
#[derive(Default)]
pub(crate) struct Registries {
    unit_scales: BTreeMap<String, u8>,
    supersession: BTreeMap<String, String>,
    account_types: BTreeSet<String>,
    account_roles: Vec<fa_registry::account_roles::AccountRole>,
    reasons: BTreeSet<(String, String)>,
    bases: BTreeSet<String>,
    procedures: Option<fa_registry::procedures::Procedures>,
    ops: BTreeSet<String>,
    profiles: BTreeSet<String>,
    grades: BTreeSet<String>,
    allocation_laws: BTreeSet<String>,
    max_key_bytes: usize,
    max_memo_bytes: usize,
}

impl Registries {
    pub(crate) fn embedded(errs: &mut Vec<LoadError>) -> Self {
        let mut r = Self::default();
        let mut fail = |file: &str, e: &dyn core::fmt::Display| {
            errs.push(LoadError {
                file: format!("registries/{file}"),
                line: None,
                kind: LoadErrorKind::Toml,
                row: None,
                detail: e.to_string(),
            });
        };
        match fa_registry::units_embedded() {
            Ok(rows) => {
                let mut best: BTreeMap<String, (u16, u8)> = BTreeMap::new();
                for u in rows {
                    let e = best.entry(u.code).or_insert((u.version, u.scale));
                    if u.version >= e.0 {
                        *e = (u.version, u.scale);
                    }
                }
                r.unit_scales = best.into_iter().map(|(k, (_, s))| (k, s)).collect();
            }
            Err(e) => fail("units.toml", &e),
        }
        match fa_registry::EntryClasses::embedded() {
            Ok(c) => {
                r.supersession = c
                    .rows
                    .into_iter()
                    .filter(|row| matches!(row.kind, fa_registry::ClassKind::Posting))
                    .map(|row| (row.name, row.supersession))
                    .collect();
            }
            Err(e) => fail("entry_classes.toml", &e),
        }
        match fa_registry::account_types_embedded() {
            Ok(rows) => r.account_types = rows.into_iter().map(|t| t.name).collect(),
            Err(e) => fail("account_types.toml", &e),
        }
        match fa_registry::account_roles::AccountRoles::embedded() {
            Ok(roles) => r.account_roles = roles.rows,
            Err(e) => fail("account_roles.toml", &e),
        }
        match fa_registry::reason_codes::ReasonCodes::embedded() {
            Ok(codes) => {
                r.reasons = codes.rows.into_iter().map(|c| (c.scope, c.name)).collect();
            }
            Err(e) => fail("reason_codes.toml", &e),
        }
        match fa_registry::g0::RelationshipBases::embedded() {
            Ok(b) => r.bases = b.rows.into_iter().map(|row| row.code).collect(),
            Err(e) => fail("relationship_bases.toml", &e),
        }
        match fa_registry::procedures::Procedures::embedded() {
            Ok(p) => r.procedures = Some(p),
            Err(e) => fail("procedures.toml", &e),
        }
        match fa_registry::CapabilityCaveats::embedded() {
            Ok(c) => {
                r.ops = c.ops.into_iter().map(|o| o.name).collect();
                r.profiles = ["Human", "Agent", "System"]
                    .into_iter()
                    .map(str::to_string)
                    .chain(c.profiles.into_iter().map(|p| p.name))
                    .collect();
            }
            Err(e) => fail("capability_caveats.toml", &e),
        }
        match fa_registry::evidence_policy::EvidencePolicy::embedded() {
            Ok(p) => r.grades = p.grades.into_iter().map(|g| g.name).collect(),
            Err(e) => fail("evidence_policy.toml", &e),
        }
        for (family, array, text) in fa_registry::LAW_REGISTRIES {
            if family != "allocation" {
                continue;
            }
            match fa_registry::toml::parse(text) {
                Ok(doc) => {
                    r.allocation_laws = doc
                        .arrays
                        .get(array)
                        .into_iter()
                        .flatten()
                        .filter_map(|t| t.get("name").and_then(TomlValue::as_str))
                        .map(str::to_string)
                        .collect();
                }
                Err(e) => fail("allocation_laws.toml", &e.message),
            }
        }
        match fa_registry::limits_embedded() {
            Ok(limits) => {
                let get = |k: &str| {
                    limits
                        .get(k)
                        .and_then(|v| usize::try_from(*v).ok())
                        .unwrap_or(0)
                };
                r.max_key_bytes = get("max_idempotency_key_bytes");
                r.max_memo_bytes = get("max_memo_bytes");
            }
            Err(e) => fail("limits.toml", &e),
        }
        r
    }
}

/// The arrays a book file may hold.
const ARRAYS: [&str; 15] = [
    "period",
    "principal",
    "account",
    "party",
    "document",
    "intent",
    "case",
    "leg",
    "step",
    "branch_class",
    "default",
    "ledger_map",
    "commingled_replay",
    "event",
    "migration_import",
];

/// The kind a stem names, if it is `<kind>` or `<kind>-<suffix>` with a
/// suffix of lower-case letters, digits and `-`.
#[must_use]
pub fn stem_kind(stem: &str) -> Option<VariantKind> {
    let (kind, suffix) = match stem.split_once('-') {
        Some((k, s)) => (k, Some(s)),
        None => (stem, None),
    };
    if suffix.is_some_and(|s| {
        s.is_empty()
            || !s
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }) {
        return None;
    }
    VariantKind::parse(kind)
}

/// Loads one book file of a loaded case.
///
/// # Errors
///
/// Every problem found, sorted by (file, line).
pub fn load_book(
    case: &super::Case,
    path: &str,
    text: &str,
) -> Result<BookVariant, Vec<LoadError>> {
    let paths: Vec<&str> = case.files.iter().map(String::as_str).collect();
    let view = CaseView {
        sources: &case.sources,
        facts: &case.facts,
        values: &case.values,
        roles: &case.roles,
        variants: Some(&case.header.variants),
        files: &paths,
    };
    let mut errs = Vec::new();
    let registries = Registries::embedded(&mut errs);
    let book = parse(&view, &registries, path, text, &mut errs);
    match book {
        Some(b) if errs.is_empty() => Ok(b),
        _ => {
            super::error::sort(&mut errs);
            Err(errs)
        }
    }
}

/// Parses and checks one book file, pushing every problem to `errs`.
pub(crate) fn parse(
    view: &CaseView<'_>,
    reg: &Registries,
    path: &str,
    text: &str,
    errs: &mut Vec<LoadError>,
) -> Option<BookVariant> {
    let file_err = |line: Option<usize>, kind: LoadErrorKind, detail: String| LoadError {
        file: path.to_string(),
        line,
        kind,
        row: None,
        detail,
    };
    let stem = path
        .strip_prefix("books/")
        .and_then(|p| p.strip_suffix(".toml"))
        .unwrap_or("");
    let Some(kind) = stem_kind(stem) else {
        errs.push(file_err(
            None,
            LoadErrorKind::BadStem,
            format!(
                "`{path}` is not books/<kind>[-<suffix>].toml with kind native, migration, statement or ledger"
            ),
        ));
        return None;
    };
    if let Some(variants) = view.variants
        && !variants.iter().any(|v| v == stem)
    {
        errs.push(file_err(
            None,
            LoadErrorKind::DanglingKey,
            format!("case.toml `variants` does not declare `{stem}`"),
        ));
    }
    let doc = match fa_registry::toml::parse(text) {
        Ok(doc) => doc,
        Err(e) => {
            errs.push(file_err(Some(e.line), LoadErrorKind::Toml, e.message));
            return None;
        }
    };
    for key in doc.root.keys() {
        errs.push(file_err(
            super::rows::root_key_line(text, key),
            LoadErrorKind::UnknownField,
            format!("unknown root key `{key}`"),
        ));
    }
    for name in doc.tables.keys().filter(|n| n.as_str() != "book") {
        errs.push(file_err(
            None,
            LoadErrorKind::UnknownField,
            format!("unknown table `[{name}]`"),
        ));
    }
    for name in doc.arrays.keys().filter(|n| !ARRAYS.contains(&n.as_str())) {
        errs.push(file_err(
            row_line(text, name, 0),
            LoadErrorKind::UnknownField,
            format!("unknown array `[[{name}]]`"),
        ));
    }
    let mut p = Parser {
        path,
        text,
        doc: &doc,
        errs,
    };
    let book = p.book(reg, stem)?;
    let mut b = BookVariant {
        stem: stem.to_string(),
        kind,
        book,
        periods: p.periods(),
        principals: p.principals(),
        accounts: p.accounts(),
        parties: Vec::new(),
        documents: p.documents(),
        intents: p.intents(kind),
        cases: p.cases(),
        legs: p.legs(),
        steps: p.steps(),
        branch_classes: p.branch_classes(),
        defaults: p.defaults(),
        ledger_maps: p.ledger_maps(),
        commingled_replays: p.commingled_replays(),
        events: p.events(),
        migration_imports: p.migration_imports(),
    };
    b.parties = p.parties(reg);
    Check {
        view,
        reg,
        book: &b,
        path,
        text,
        errs: p.errs,
    }
    .run();
    Some(b)
}

#[cfg(test)]
#[path = "book_tests.rs"]
mod tests;
