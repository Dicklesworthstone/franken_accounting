//! Cross-row validation of cases, branch classes, ledger maps, commingled
//! replays, events, migration imports, and the ordered `[[step]]` sequence.

use std::collections::{BTreeMap, BTreeSet};

use super::super::amount::parse_amount;
use super::super::error::LoadErrorKind;
use super::super::fact::{Fact, RowsLayout};
use super::super::fields::is_date;
use super::check::Check;
use super::parse::is_word;
use super::{BranchAttribute, ImportFormat, KnownAt, StepDef, StepKind, VariantKind};

impl Check<'_, '_> {
    pub(super) fn cases(&mut self) {
        let mut seen = BTreeSet::new();
        for c in &self.book.cases {
            let row = Some(c.id.as_str());
            if !seen.insert(c.id.as_str()) {
                self.push(
                    c.line,
                    row,
                    LoadErrorKind::DuplicateId,
                    format!("case `{}` is declared twice", c.id),
                );
            }
            for p in &c.periods {
                if !self.period(p) {
                    self.push(
                        c.line,
                        row,
                        LoadErrorKind::UnknownPeriod,
                        format!(
                            "case {} affects `{p}`, which is not a declared period",
                            c.id
                        ),
                    );
                }
            }
            let determined = if c.determined_on == "default" {
                self.book
                    .defaults
                    .iter()
                    .any(|d| d.attribute == "case_determination_date")
            } else {
                self.fact(&c.determined_on).is_some()
            };
            if !determined {
                self.push(
                    c.line,
                    row,
                    LoadErrorKind::DanglingKey,
                    format!(
                        "`determined_on = \"{}\"` is neither a fact id nor `default` with a case_determination_date `[[default]]`",
                        c.determined_on
                    ),
                );
            }
            for (field, doc) in [("authority", &c.authority), ("disclosure", &c.disclosure)] {
                if self.document(doc).is_none() {
                    self.push(
                        c.line,
                        row,
                        LoadErrorKind::DanglingKey,
                        format!("`{field} = \"{doc}\"` is not a `[[document]]`"),
                    );
                }
            }
            let distinct: BTreeSet<&String> = c.approvers.iter().collect();
            if c.approvers.len() != 2 || distinct.len() != 2 {
                self.push(
                    c.line,
                    row,
                    LoadErrorKind::WrongType,
                    "a case names two distinct `approvers`".into(),
                );
            }
            for label in c.approvers.iter().chain([&c.poster]) {
                if !self.principal(label) {
                    self.push(
                        c.line,
                        row,
                        LoadErrorKind::DanglingKey,
                        format!(
                            "case {} names `{label}`, which is not a `[[principal]]`",
                            c.id
                        ),
                    );
                }
            }
            if c.approvers.contains(&c.poster) {
                self.push(
                    c.line,
                    row,
                    LoadErrorKind::UnknownValue,
                    format!(
                        "the poster `{}` is one of the case's approvers (fa case post refuses an approver)",
                        c.poster
                    ),
                );
            }
        }
    }

    pub(super) fn branch_classes_and_defaults(&mut self) {
        let mut seen = BTreeSet::new();
        let rules = super::super::branch::rules();
        for b in &self.book.branch_classes {
            if !seen.insert(b.id.as_str()) {
                self.push(
                    b.line,
                    Some(&b.id),
                    LoadErrorKind::DuplicateId,
                    format!("branch class `{}` is declared twice", b.id),
                );
            }
            // Its rule is a registered class rule of the same attribute,
            // whose classes admit every value (A5a).
            let problem = match &rules {
                // An empty list is refused where the row is read.
                Ok(_) if b.values.is_empty() => None,
                Ok(rules) => super::super::branch::class_problem(rules, b),
                Err(errs) => errs
                    .first()
                    .map(|e| format!("{}: {e}", super::super::branch::FILE)),
            };
            if let Some(detail) = problem {
                self.push(b.line, Some(&b.id), LoadErrorKind::UnknownValue, detail);
            }
        }
        for d in &self.book.defaults {
            let ok = BranchAttribute::parse(&d.attribute).is_some()
                || d.attribute == "reason"
                || (self.book.kind == VariantKind::Ledger
                    && (d.attribute == "sign" || d.attribute == "period_grain"));
            if !ok {
                self.push(
                    d.line,
                    None,
                    LoadErrorKind::UnknownValue,
                    format!(
                        "`[[default]] attribute = \"{}\"` is a §2.6 attribute, `reason`, or (on a ledger stem) `sign` or `period_grain`",
                        d.attribute
                    ),
                );
            }
        }
    }

    pub(super) fn ledger_maps(&mut self) {
        for (i, m) in self.book.ledger_maps.iter().enumerate() {
            if self.book.kind != VariantKind::Ledger {
                self.push(
                    m.line,
                    None,
                    LoadErrorKind::UnknownField,
                    format!(
                        "`[[ledger_map]]` belongs to a ledger stem, not `{}`",
                        self.book.stem
                    ),
                );
            }
            if self.fact(&m.source).is_none() {
                self.push(
                    self.key_line("ledger_map", i, "source"),
                    None,
                    LoadErrorKind::DanglingKey,
                    format!("`source = \"{}\"` names no fact", m.source),
                );
            }
            for (field, code) in [
                ("book_account", &m.book_account),
                ("cash_account", &m.cash_account),
                ("transfer_account", &m.transfer_account),
            ] {
                if self.account(code).is_none() {
                    self.push(
                        self.key_line("ledger_map", i, field),
                        None,
                        LoadErrorKind::DanglingKey,
                        format!("`{field} = \"{code}\"` is not an `[[account]]`"),
                    );
                }
            }
            if let Some(role) = self
                .account(&m.transfer_account)
                .and_then(|a| a.role.clone())
                .filter(|r| r == "cash" || r == "investor_capital")
            {
                self.push(
                    self.key_line("ledger_map", i, "transfer_account"),
                    None,
                    LoadErrorKind::UnknownValue,
                    format!(
                        "the transfer account holds the `{role}` role; a transfer account holds neither cash nor investor_capital"
                    ),
                );
            }
            if !self.party(&m.party) {
                self.push(
                    self.key_line("ledger_map", i, "party"),
                    None,
                    LoadErrorKind::DanglingKey,
                    format!("`party = \"{}\"` is not a `[[party]]`", m.party),
                );
            }
        }
    }

    pub(super) fn commingled_replays(&mut self) {
        let mut ids = BTreeSet::new();
        for replay in &self.book.commingled_replays {
            let row = Some(replay.id.as_str());
            if self.book.kind != VariantKind::Ledger || self.book.book.base_unit != "USD" {
                self.push(
                    replay.line,
                    row,
                    LoadErrorKind::UnknownValue,
                    "a commingled replay requires a USD ledger variant".into(),
                );
            }
            if replay.id.is_empty()
                || replay.id.len() > 32
                || !replay
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            {
                self.push(replay.line, row, LoadErrorKind::BadId,
                    "a commingled replay id must use 1–32 lower-case ASCII letters, digits or hyphens".into());
            }
            if !ids.insert(&replay.id)
                || self.book.batch_uses_ledger_map(&replay.id)
                || self.book.intents.iter().any(|intent| {
                    intent.id == replay.id || intent.id.starts_with(&format!("{}-row-", replay.id))
                })
            {
                self.push(
                    replay.line,
                    row,
                    LoadErrorKind::DuplicateId,
                    "a commingled replay must have an unambiguous batch reference".into(),
                );
            }
            if !self
                .fact(&replay.fact)
                .and_then(Fact::sourced)
                .is_some_and(|fact| {
                    fact.rows_layout == Some(RowsLayout::CommingledFifoV1)
                        && fact.rows_file.is_some()
                })
            {
                self.push(
                    replay.line,
                    row,
                    LoadErrorKind::DanglingKey,
                    "a commingled replay requires a receipt-bound commingled_fifo_v1 fact".into(),
                );
            }
            if !self
                .fact(&replay.published)
                .and_then(Fact::sourced)
                .is_some_and(|fact| fact.rows_file.is_none())
            {
                self.push(
                    replay.line,
                    row,
                    LoadErrorKind::DanglingKey,
                    "a commingled replay requires a separate sourced result fact".into(),
                );
            }
            if !self
                .document(&replay.document)
                .is_some_and(|doc| replay.cites_reviewed_worksheet(doc))
            {
                self.push(
                    replay.line,
                    row,
                    LoadErrorKind::DanglingKey,
                    "the replay document must be a reviewed AgentUpload citing the selected worksheet fact".into(),
                );
            }
            if replay.cash_account == replay.offset_account
                || !self
                    .account(&replay.cash_account)
                    .is_some_and(|a| a.account_type == "Asset")
                || self.account(&replay.offset_account).is_none()
            {
                self.push(
                    replay.line,
                    row,
                    LoadErrorKind::DanglingKey,
                    "the replay requires a cash asset and a distinct offset account".into(),
                );
            }
            let mut steps = self.book.steps.iter().filter(|step| {
                step.step_kind() == Some(StepKind::Batch) && step.reference == replay.id
            });
            if !steps
                .next()
                .and_then(|step| step.principal.as_deref())
                .is_some_and(|label| {
                    self.book
                        .principals
                        .iter()
                        .any(|p| p.label == label && p.grants.iter().any(|g| g == "post"))
                })
                || steps.next().is_some()
            {
                self.push(replay.line, row, LoadErrorKind::DanglingKey,
                    "a commingled replay must have one batch step naming a declared posting principal".into());
            }
        }
    }

    pub(super) fn events(&mut self) {
        let mut seen = BTreeSet::new();
        for (i, e) in self.book.events.iter().enumerate() {
            let row = Some(e.id.as_str());
            if !seen.insert(e.id.as_str()) {
                self.push(
                    e.line,
                    row,
                    LoadErrorKind::DuplicateId,
                    format!("event `{}` is declared twice", e.id),
                );
            }
            if e.evidence.is_empty() {
                self.push(
                    e.line,
                    row,
                    LoadErrorKind::MissingField,
                    "every recorded Event requires at least one evidence citation".into(),
                );
            }
            for d in &e.evidence {
                if self.document(d).is_none() {
                    self.push(
                        self.key_line("event", i, "evidence"),
                        row,
                        LoadErrorKind::DanglingKey,
                        format!("event evidence `{d}` is not a `[[document]]`"),
                    );
                }
            }
            for p in e.participants.iter().flatten() {
                if !self.party(p) && !self.entity(p) {
                    self.push(
                        self.key_line("event", i, "participants"),
                        row,
                        LoadErrorKind::DanglingKey,
                        format!("participant `{p}` is neither a party nor an entity"),
                    );
                }
            }
            let resource = [
                &e.resource_label,
                &e.resource_amount_literal,
                &e.resource_amount_rule,
                &e.resource_unit,
            ];
            let present = resource.iter().filter(|f| f.is_some()).count();
            if present != 0 && present != resource.len() {
                self.push(
                    e.line,
                    row,
                    LoadErrorKind::MissingField,
                    "an event's resource names its label, amount literal, amount rule and unit together"
                        .into(),
                );
            }
            if let (Some(unit), Some(lit)) = (&e.resource_unit, &e.resource_amount_literal) {
                match self.reg.unit_scales.get(unit) {
                    None => self.push(
                        self.key_line("event", i, "resource_unit"),
                        row,
                        LoadErrorKind::UnknownValue,
                        format!("`resource_unit = \"{unit}\"` is not a registered unit"),
                    ),
                    Some(scale) => {
                        if let Err(err) = parse_amount(lit, *scale) {
                            self.push(
                                self.key_line("event", i, "resource_amount_literal"),
                                row,
                                LoadErrorKind::WrongType,
                                format!("{err}"),
                            );
                        }
                    }
                }
            }
        }
    }

    pub(super) fn migration_imports(&mut self) {
        let opens: BTreeMap<i128, &str> = self
            .book
            .steps
            .iter()
            .filter(|s| s.step_kind() == Some(StepKind::MigrateOpen))
            .map(|s| (s.seq, s.reference.as_str()))
            .collect();
        let mut seen = BTreeSet::new();
        for (i, m) in self.book.migration_imports.iter().enumerate() {
            let row = Some(m.id.as_str());
            if !seen.insert(m.id.as_str()) {
                self.push(
                    m.line,
                    row,
                    LoadErrorKind::DuplicateId,
                    format!("import `{}` is declared twice", m.id),
                );
            }
            if !opens.contains_key(&m.run) {
                self.push(
                    self.key_line("migration_import", i, "run"),
                    row,
                    LoadErrorKind::DanglingKey,
                    format!("`run = {}` is not the seq of a migrate_open step", m.run),
                );
            }
            if self.document(&m.source).is_none() {
                self.push(
                    self.key_line("migration_import", i, "source"),
                    row,
                    LoadErrorKind::DanglingKey,
                    format!("`source = \"{}\"` is not a `[[document]]`", m.source),
                );
            } else if opens.values().any(|tb| *tb == m.source) {
                self.push(
                    self.key_line("migration_import", i, "source"),
                    row,
                    LoadErrorKind::UnknownValue,
                    "an import's source document differs from every trial-balance document".into(),
                );
            }
            let format = ImportFormat::parse(&m.format);
            if format.is_none() {
                self.push(
                    self.key_line("migration_import", i, "format"),
                    row,
                    LoadErrorKind::UnknownValue,
                    format!(
                        "`format = \"{}\"` is not a `fa migrate import` format",
                        m.format
                    ),
                );
            }
            if format == Some(ImportFormat::Csv) && m.column_map.is_none() {
                self.push(
                    m.line,
                    row,
                    LoadErrorKind::MissingField,
                    "a generic csv import names its `column_map`".into(),
                );
            }
            if let Some(u) = &m.default_unit
                && !self.reg.unit_scales.contains_key(u)
            {
                self.push(
                    self.key_line("migration_import", i, "default_unit"),
                    row,
                    LoadErrorKind::UnknownValue,
                    format!("`default_unit = \"{u}\"` is not a registered unit"),
                );
            }
            for token in &m.account_map {
                let ok = token.split_once('=').is_some_and(|(legacy, code)| {
                    !legacy.is_empty() && self.account(code).is_some()
                });
                if !ok {
                    self.push(
                        self.key_line("migration_import", i, "account_map"),
                        row,
                        LoadErrorKind::DanglingKey,
                        format!("`{token}` is not `<legacy account>=<an [[account]] code>`"),
                    );
                }
            }
            for token in m.entry_periods.iter().flatten() {
                let ok = token
                    .split_once('=')
                    .is_some_and(|(src, p)| !src.is_empty() && self.period(p));
                if !ok {
                    self.push(
                        self.key_line("migration_import", i, "entry_periods"),
                        row,
                        LoadErrorKind::UnknownPeriod,
                        format!("`{token}` is not `<source id>=<a declared period label>`"),
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn steps(&mut self) {
        let mut last_seq: Option<i128> = None;
        let mut checkpoints: BTreeSet<&str> = BTreeSet::new();
        let mut finding_records = 0usize;
        let mut rule_proposes: BTreeSet<i128> = BTreeSet::new();
        let mut migrate_opens: BTreeSet<i128> = BTreeSet::new();
        let mut import_chunks: BTreeMap<&str, Option<u64>> = BTreeMap::new();
        let scenarios: BTreeSet<&str> = self
            .book
            .intents
            .iter()
            .filter_map(|i| i.scenario.as_deref().filter(|s| !s.is_empty()))
            .collect();
        for (i, s) in self.book.steps.iter().enumerate() {
            let line = s.line;
            let ref_line = self.key_line("step", i, "ref");
            let label = format!("step {}", s.seq);
            let row = Some(label.as_str());
            if last_seq.is_some_and(|l| s.seq <= l) {
                self.push(
                    self.key_line("step", i, "seq"),
                    row,
                    LoadErrorKind::WrongType,
                    "`seq` values are unique and strictly increasing in file order (the steps are the documented history)".into(),
                );
            }
            last_seq = Some(s.seq);
            let Some(kind) = s.step_kind() else {
                continue;
            };
            let r = s.reference.as_str();
            // Fields that belong to a few kinds only.
            let only = |field: &str, present: bool, kinds: &[StepKind]| -> Option<String> {
                (present && !kinds.contains(&kind)).then(|| {
                    format!(
                        "`{field}` belongs to {} steps, not `{}`",
                        kind_list(kinds),
                        s.kind
                    )
                })
            };
            for (field, present, kinds) in [
                (
                    "known_at",
                    s.known_at.is_some(),
                    &[StepKind::FindingRecord][..],
                ),
                (
                    "params",
                    s.params.is_some(),
                    &[StepKind::FindingRecord, StepKind::RuleBacktest][..],
                ),
                (
                    "evidence",
                    s.evidence.is_some(),
                    &[StepKind::AssertBalance][..],
                ),
                (
                    "asserts",
                    s.asserts.is_some(),
                    &[StepKind::AssertBalance][..],
                ),
                ("document", s.document.is_some(), &[StepKind::Issue][..]),
                (
                    "approvers",
                    s.approvers.is_some(),
                    &[
                        StepKind::PeriodLock,
                        StepKind::Issue,
                        StepKind::MigrateStage,
                        StepKind::MigrateFinalize,
                        StepKind::MigrateImport,
                    ][..],
                ),
            ] {
                if let Some(detail) = only(field, present, kinds) {
                    self.push(
                        self.key_line("step", i, field),
                        row,
                        LoadErrorKind::UnknownField,
                        detail,
                    );
                }
            }
            if let Some(k) = s.known_at.as_deref()
                && KnownAt::parse(k).is_none()
            {
                self.push(
                    self.key_line("step", i, "known_at"),
                    row,
                    LoadErrorKind::UnknownValue,
                    format!("`known_at = \"{k}\"` is head or pre_case"),
                );
            }
            if let Some(b) = s.branch_class.as_deref().filter(|b| !b.is_empty())
                && !self.book.branch_classes.iter().any(|c| c.id == b)
            {
                self.push(
                    self.key_line("step", i, "branch_class"),
                    row,
                    LoadErrorKind::DanglingKey,
                    format!("`branch_class = \"{b}\"` names no `[[branch_class]]`"),
                );
            }
            // The step's principal.
            let principal = s
                .principal
                .clone()
                .or_else(|| kind.default_principal().map(str::to_string));
            let needs_principal =
                !kind.runs_intents() && !matches!(kind, StepKind::CaseApprove | StepKind::CasePost);
            match &principal {
                None if needs_principal => self.push(
                    line,
                    row,
                    LoadErrorKind::MissingField,
                    format!("a `{}` step names the `principal` that runs it", s.kind),
                ),
                Some(p) if !self.principal(p) => self.push(
                    self.key_line("step", i, "principal"),
                    row,
                    LoadErrorKind::DanglingKey,
                    format!("principal `{p}` is not a `[[principal]]`"),
                ),
                _ => {}
            }
            // Approvers.
            let import_stage = kind == StepKind::MigrateImport && r.contains('#');
            let want_approvers = match kind {
                StepKind::PeriodLock | StepKind::Issue => Some(1..=usize::MAX),
                StepKind::MigrateStage | StepKind::MigrateFinalize => Some(2..=2),
                StepKind::MigrateImport if import_stage => Some(2..=2),
                _ => None,
            };
            if let Some(range) = want_approvers {
                let approvers = s.approvers.as_deref().unwrap_or(&[]);
                if !range.contains(&approvers.len()) {
                    self.push(
                        line,
                        row,
                        LoadErrorKind::MissingField,
                        format!(
                            "a `{}` step names {} approver(s); it names {}",
                            s.kind,
                            if *range.end() == 2 { "two" } else { "its" },
                            approvers.len()
                        ),
                    );
                }
                let mut seen_approvers = BTreeSet::new();
                for a in approvers {
                    if !seen_approvers.insert(a.as_str()) {
                        self.push(
                            self.key_line("step", i, "approvers"),
                            row,
                            LoadErrorKind::DuplicateLabel,
                            format!("approver `{a}` is listed twice on `{}`", s.kind),
                        );
                    }
                    if !self.principal(a) {
                        self.push(
                            self.key_line("step", i, "approvers"),
                            row,
                            LoadErrorKind::DanglingKey,
                            format!("approver `{a}` is not a `[[principal]]`"),
                        );
                    }
                    if principal.as_deref() == Some(a.as_str()) {
                        self.push(
                            self.key_line("step", i, "approvers"),
                            row,
                            LoadErrorKind::UnknownValue,
                            format!("`{a}` approves its own `{}` step", s.kind),
                        );
                    }
                }
            }
            // Per-kind fields.
            match kind {
                StepKind::AssertBalance => {
                    match s.evidence.as_deref() {
                        None => self.push(
                            line,
                            row,
                            LoadErrorKind::MissingField,
                            "an assert_balance step names the filing stub its --evidence cites"
                                .into(),
                        ),
                        Some(d) if self.document(d).is_none() => self.push(
                            self.key_line("step", i, "evidence"),
                            row,
                            LoadErrorKind::DanglingKey,
                            format!("`evidence = \"{d}\"` is not a `[[document]]`"),
                        ),
                        Some(_) => {}
                    }
                    if let Some(f) = s.asserts.as_deref()
                        && self.fact(f).is_none()
                    {
                        self.push(
                            self.key_line("step", i, "asserts"),
                            row,
                            LoadErrorKind::DanglingKey,
                            format!("`asserts = \"{f}\"` names no fact"),
                        );
                    }
                }
                StepKind::Issue => match s.document.as_deref() {
                    None => self.push(
                        line,
                        row,
                        LoadErrorKind::MissingField,
                        "an issue step names the filing stub its issuance cites (`document`)"
                            .into(),
                    ),
                    Some(d) => {
                        let source_stub = self
                            .document(d)
                            .is_some_and(|doc| self.is_source(&doc.stub_of));
                        if !source_stub {
                            self.push(
                                self.key_line("step", i, "document"),
                                row,
                                LoadErrorKind::DanglingKey,
                                format!("`document = \"{d}\"` is not a `[[document]]` whose stub_of is a source id"),
                            );
                        }
                    }
                },
                _ => {}
            }
            if let Some(params) = &s.params {
                self.params(i, s, kind, params, &rule_proposes);
            }
            // The ref.
            let problem: Option<(LoadErrorKind, String)> = match kind {
                StepKind::Intent => self
                    .intent(r)
                    .is_none()
                    .then(|| (LoadErrorKind::DanglingKey, format!("`ref = \"{r}\"` names no intent"))),
                StepKind::Allocate => match self.intent(r) {
                    None => Some((LoadErrorKind::DanglingKey, format!("`ref = \"{r}\"` names no intent"))),
                    Some(it) if !it.is_allocation() => Some((
                        LoadErrorKind::UnknownValue,
                        format!("`ref = \"{r}\"` is not an allocation intent"),
                    )),
                    Some(_) => None,
                },
                StepKind::Batch | StepKind::MigrateStage => {
                    if kind == StepKind::Batch
                        && (self.book.batch_uses_ledger_map(r) || self.book.commingled_replay(r).is_some())
                    {
                        None
                    } else {
                        self.range(r)
                    }
                }
                StepKind::FillerBatch => {
                    if matches!(self.book.kind, VariantKind::Statement | VariantKind::Ledger) {
                        Some((
                            LoadErrorKind::UnknownValue,
                            format!(
                                "a {} stem carries no filler (plan §3.2)",
                                self.book.kind.as_str()
                            ),
                        ))
                    } else if r.is_empty() {
                        Some((LoadErrorKind::MissingField, "a filler_batch names its filler variant".into()))
                    } else if self.book.kind == VariantKind::Migration {
                        // Migration filler is staged chunks, before finalize (A6).
                        self.book.steps[..i]
                            .iter()
                            .any(|p| p.step_kind() == Some(StepKind::MigrateFinalize))
                            .then(|| {
                                (
                                    LoadErrorKind::UnknownPeriod,
                                    format!(
                                        "filler_batch step {} comes after `migrate_finalize`; migration filler is staged before it (A6)",
                                        s.seq
                                    ),
                                )
                            })
                    } else {
                        // Filler posts while its periods are Open: after
                        // their period_open step and before their first
                        // soft-close, close or lock (A6).
                        super::super::filler::open_at(self.book, s.seq).is_empty().then(|| {
                            (
                                LoadErrorKind::UnknownPeriod,
                                format!(
                                    "filler_batch step {} posts while no period is Open: filler for a period comes after its period_open step and before its first soft-close, close or lock (A6)",
                                    s.seq
                                ),
                            )
                        })
                    }
                }
                StepKind::Issue => (!self.period(r))
                    .then(|| (LoadErrorKind::UnknownPeriod, format!("`ref = \"{r}\"` is not a declared period"))),
                k if k.is_period() => (!self.period(r))
                    .then(|| (LoadErrorKind::UnknownPeriod, format!("`ref = \"{r}\"` is not a declared period"))),
                k if k.is_case() => (!self.book.cases.iter().any(|c| c.id == r))
                    .then(|| (LoadErrorKind::DanglingKey, format!("`ref = \"{r}\"` names no `[[case]]`"))),
                StepKind::ScenarioFork | StepKind::ScenarioRun | StepKind::ScenarioDiff => {
                    (!scenarios.contains(r)).then(|| {
                        (
                            LoadErrorKind::DanglingKey,
                            format!("scenario `{r}` is planned into by no intent"),
                        )
                    })
                }
                StepKind::Checkpoint => (!checkpoints.insert(r)).then(|| {
                    (
                        LoadErrorKind::DuplicateLabel,
                        format!("checkpoint label `{r}` is used twice"),
                    )
                }),
                StepKind::CheckpointWitness => (!checkpoints.contains(r)).then(|| {
                    (
                        LoadErrorKind::DanglingKey,
                        format!("`ref = \"{r}\"` is no earlier checkpoint"),
                    )
                }),
                StepKind::FindingRecord => {
                    finding_records += 1;
                    self.procedure(r)
                }
                StepKind::FindingReview => r
                    .is_empty()
                    .then(|| (LoadErrorKind::MissingField, "a finding_review names its expectation".into())),
                StepKind::AssertBalance => {
                    let (exp, target) = r.split_once('#').map_or((r, None), |(e, t)| (e, Some(t)));
                    if exp.is_empty() {
                        Some((LoadErrorKind::MissingField, "an assert_balance names its expectation".into()))
                    } else {
                        target.filter(|t| self.fact(t).is_none()).map(|t| {
                            (LoadErrorKind::DanglingKey, format!("`#{t}` names no fact"))
                        })
                    }
                }
                StepKind::EngagementFile => match r.strip_prefix("finding:") {
                    Some("") => Some((
                        LoadErrorKind::MissingField,
                        "`finding:` names its D expectation".into(),
                    )),
                    Some(_) if finding_records == 0 => Some((
                        LoadErrorKind::UnknownValue,
                        format!("`ref = \"{r}\"` files findings no earlier finding_record step recorded"),
                    )),
                    Some(_) => None,
                    None => self.document(r).is_none().then(|| {
                        (
                            LoadErrorKind::DanglingKey,
                            format!("`ref = \"{r}\"` is neither a `[[document]]` nor finding:<expectation>"),
                        )
                    }),
                },
                StepKind::EventRecord => (!self.book.events.iter().any(|e| e.id == r)).then(|| {
                    (LoadErrorKind::DanglingKey, format!("`ref = \"{r}\"` names no `[[event]]`"))
                }),
                StepKind::RuleCheck | StepKind::RulePropose | StepKind::RuleBacktest => {
                    if kind == StepKind::RulePropose {
                        rule_proposes.insert(s.seq);
                    }
                    self.rule_file(r)
                }
                StepKind::MigrateOpen => {
                    migrate_opens.insert(s.seq);
                    self.document(r).is_none().then(|| {
                        (
                            LoadErrorKind::DanglingKey,
                            format!("`ref = \"{r}\"` is not the `[[document]]` of a legacy trial balance"),
                        )
                    })
                }
                StepKind::MigrateFinalize => {
                    let ok = r.parse::<i128>().is_ok_and(|seq| migrate_opens.contains(&seq));
                    (!ok).then(|| {
                        (
                            LoadErrorKind::DanglingKey,
                            format!("`ref = \"{r}\"` is not the seq of an earlier migrate_open step"),
                        )
                    })
                }
                StepKind::MigrateImport => self.import_step(r, &mut import_chunks),
                _ => None,
            };
            if let Some((k, detail)) = problem {
                self.push(ref_line, row, k, detail);
            }
        }
    }

    fn params(
        &mut self,
        i: usize,
        s: &StepDef,
        kind: StepKind,
        params: &[String],
        rule_proposes: &BTreeSet<i128>,
    ) {
        let label = format!("step {}", s.seq);
        let row = Some(label.as_str());
        let line = self.key_line("step", i, "params");
        let reg = self.reg;
        let procedure = s
            .reference
            .split_once('@')
            .and_then(|(id, _)| reg.procedures.as_ref()?.get(id));
        let mut seen = BTreeSet::new();
        let (mut from_date, mut to_date) = (None, None);
        for p in params {
            let Some((name, value)) = p.split_once('=') else {
                self.push(
                    line,
                    row,
                    LoadErrorKind::WrongType,
                    format!("param `{p}` is not `<name>=<value>`"),
                );
                continue;
            };
            if !seen.insert(name) {
                self.push(
                    line,
                    row,
                    LoadErrorKind::DuplicateLabel,
                    format!("param `{name}` is set twice"),
                );
                continue;
            }
            let problem = match kind {
                StepKind::FindingRecord => {
                    if procedure
                        .as_ref()
                        .is_some_and(|pr| pr.parameter(name).is_none())
                    {
                        Some(format!(
                            "`{name}` is not a registered parameter of `{}`",
                            s.reference
                        ))
                    } else if value.parse::<i128>().is_err() {
                        Some(format!(
                            "param `{p}`: a finding_record parameter value is an integer"
                        ))
                    } else {
                        None
                    }
                }
                _ => match name {
                    "compare" => (!value
                        .parse::<i128>()
                        .is_ok_and(|seq| rule_proposes.contains(&seq)))
                    .then(|| {
                        format!("`compare={value}` is not the seq of an earlier rule_propose step")
                    }),
                    "from" | "to" => {
                        if is_date(value) {
                            if name == "from" {
                                from_date = Some(value);
                            } else {
                                to_date = Some(value);
                            }
                            None
                        } else {
                            Some(format!("`{name}={value}` is a YYYY-MM-DD date"))
                        }
                    }
                    other => Some(format!("`{other}` is compare, from or to")),
                },
            };
            if let Some(detail) = problem {
                self.push(line, row, LoadErrorKind::UnknownValue, detail);
            }
        }
        if let (Some(from), Some(to)) = (from_date, to_date)
            && from > to
        {
            self.push(
                line,
                row,
                LoadErrorKind::WrongType,
                format!("`from={from}` cannot follow `to={to}`"),
            );
        }
    }

    /// `<first>..<last>`: intents in file order, one principal.
    fn range(&self, r: &str) -> Option<(LoadErrorKind, String)> {
        let Some((a, b)) = r.split_once("..") else {
            return Some((
                LoadErrorKind::WrongType,
                format!("`ref = \"{r}\"` is an intent range `<first>..<last>`"),
            ));
        };
        let pos = |id: &str| self.book.intents.iter().position(|i| i.id == id);
        let (Some(pa), Some(pb)) = (pos(a), pos(b)) else {
            return Some((
                LoadErrorKind::DanglingKey,
                format!("`ref = \"{r}\"` names an intent that does not exist"),
            ));
        };
        if pa > pb {
            return Some((
                LoadErrorKind::WrongType,
                format!("`ref = \"{r}\"` runs backwards in file order"),
            ));
        }
        let principals: BTreeSet<&str> = self.book.intents[pa..=pb]
            .iter()
            .map(|i| i.principal.as_str())
            .collect();
        (principals.len() > 1).then(|| {
            (
                LoadErrorKind::UnknownValue,
                format!("the intents of `{r}` have more than one principal ({principals:?})"),
            )
        })
    }

    fn procedure(&self, r: &str) -> Option<(LoadErrorKind, String)> {
        let Some((id, version)) = r.split_once('@') else {
            return Some((
                LoadErrorKind::WrongType,
                format!("`ref = \"{r}\"` is `<procedure id>@<version>`"),
            ));
        };
        let row = self.reg.procedures.as_ref()?.get(id);
        let ok = version.parse::<u16>().is_ok_and(|version| {
            row.is_some_and(|p| version == p.version)
                || super::super::tiers::registry_row_version(
                    super::super::tiers::PROCEDURES,
                    id,
                    i128::from(version),
                )
                .is_ok_and(|(registered, _)| registered == i128::from(version))
        });
        (!ok).then(|| {
            (
                LoadErrorKind::DanglingKey,
                format!("`{r}` is not a row of registries/procedures.toml"),
            )
        })
    }

    fn rule_file(&self, r: &str) -> Option<(LoadErrorKind, String)> {
        let name = r
            .strip_prefix("rules/")
            .and_then(|n| n.strip_suffix(".rule"));
        if !name.is_some_and(is_word) {
            return Some((
                LoadErrorKind::UnknownValue,
                format!("`ref = \"{r}\"` is a rule source `rules/<name>.rule` of the case"),
            ));
        }
        (!self.view.files.contains(&r)).then(|| {
            (
                LoadErrorKind::DanglingKey,
                format!("`{r}` is not among the case's files"),
            )
        })
    }

    fn import_step<'s>(
        &self,
        r: &'s str,
        chunks: &mut BTreeMap<&'s str, Option<u64>>,
    ) -> Option<(LoadErrorKind, String)> {
        let (id, chunk) = match r.split_once('#') {
            Some((id, c)) => match c.parse::<u64>() {
                Ok(c) => (id, Some(c)),
                Err(_) => {
                    return Some((
                        LoadErrorKind::WrongType,
                        format!("`ref = \"{r}\"`: the chunk is a zero-based integer"),
                    ));
                }
            },
            None => (r, None),
        };
        if !self.book.migration_imports.iter().any(|m| m.id == id) {
            return Some((
                LoadErrorKind::DanglingKey,
                format!("`ref = \"{r}\"` names no `[[migration_import]]`"),
            ));
        }
        match chunk {
            None => {
                if chunks.insert(id, None).is_some() {
                    return Some((
                        LoadErrorKind::DuplicateLabel,
                        format!("import `{id}` is prepared twice"),
                    ));
                }
                None
            }
            Some(c) => {
                let Some(last) = chunks.get_mut(id) else {
                    return Some((
                        LoadErrorKind::UnknownValue,
                        format!("`ref = \"{r}\"` stages a chunk before its import's prepare step"),
                    ));
                };
                let Some(want) = last.map_or(Some(0), |l| l.checked_add(1)) else {
                    return Some((
                        LoadErrorKind::WrongType,
                        format!("`ref = \"{r}\"`: chunk index exceeds u64::MAX"),
                    ));
                };
                if c != want {
                    return Some((
                        LoadErrorKind::UnknownValue,
                        format!("`ref = \"{r}\"`: the next chunk of `{id}` is #{want}"),
                    ));
                }
                *last = Some(c);
                None
            }
        }
    }
}

fn kind_list(kinds: &[StepKind]) -> String {
    kinds
        .iter()
        .map(|k| k.as_str())
        .collect::<Vec<_>>()
        .join(" / ")
}
