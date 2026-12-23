//! In-process case book builder for the MCP case runner (bead fa-yugf.33, A15).
//!
//! Replays a committed case variant's setup and history through
//! `fa_cli::entry::fa`, matching `crates/fa-cli/tests/cases/run.rs` so the CLI
//! and MCP parity checks operate on the exact same book.

use std::collections::BTreeMap;
use std::path::PathBuf;

use fa_oracles::cases::book::{BookVariant, CaseDef, DocumentDef, IntentDef, StepDef, StepKind};
use fa_oracles::cases::date::Day;
use fa_oracles::cases::fact::LiteralRule;
use fa_oracles::cases::observe::Observation;
use fa_oracles::cases::{Case, intent_json, stub};
use fa_oracles::json::Json;

use super::mcp::{Redactor, cli_book, cli_ok, head, tmp};

const PROVENANCE: &str = "case-provenance";

fn s<T: ToString>(v: T) -> String {
    v.to_string()
}

fn minor_amount(unit: &str, minor: i128) -> String {
    let scale = fa_registry::units_embedded()
        .ok()
        .and_then(|rows| rows.into_iter().find(|r| r.code == unit))
        .map_or(2, |r| r.scale);
    format!(
        "{} {unit}",
        fa_oracles::cases::amount::format_amount(minor, scale)
    )
}

fn str_field(obs: &[Observation], event: &str, key: &str) -> Option<String> {
    obs.iter()
        .find(|o| o.event == event)
        .and_then(|o| o.field(key))
        .and_then(Json::as_str)
        .map(str::to_string)
}

fn array_field(obs: &[Observation], event: &str, key: &str) -> Vec<Json> {
    obs.iter()
        .find(|o| o.event == event)
        .and_then(|o| o.field(key))
        .and_then(Json::as_array)
        .map(<[Json]>::to_vec)
        .unwrap_or_default()
}

/// A built book variant with all ID→fact and placeholder mappings retained for
/// CLI/MCP parity projection and mistake testing.
pub struct BuiltBook {
    pub root: PathBuf,
    pub book_dir: PathBuf,
    pub work_dir: PathBuf,
    /// `[[period]]` label (e.g. `2026Q1`, `2Q01`) -> native period code (`FY2026-P01`).
    pub periods: BTreeMap<String, String>,
    /// `[[document]]` id -> retained document OID (64-hex).
    pub documents: BTreeMap<String, String>,
    /// `[[intent]]` id -> posted entry VID (32-hex).
    pub vids: BTreeMap<String, String>,
    /// `(entry_vid, leg_ordinal)` -> `<intent_id>#<ordinal>`.
    pub legs: BTreeMap<(String, i128), String>,
    /// `account_vid` -> account code.
    pub accounts: BTreeMap<String, String>,
    /// `[[case]]` id -> book-assigned case number.
    pub cases: BTreeMap<String, i128>,
    /// Recorded `known_at` sequence at which each procedure's `finding_record` step ran.
    pub finding_known_at: BTreeMap<String, u64>,
    /// Optional `--param` overrides passed to each procedure's `finding_record` step.
    pub finding_params: BTreeMap<String, Vec<String>>,
    pub redactor: Redactor,
}

impl BuiltBook {
    /// Build `variant` of `case` through `fa_cli::entry::fa`, stopping before
    /// `stop_before_step` when `Some(seq)` is passed (useful when exercising a
    /// mid-history state such as Closed `2Q01` / Open `3Q01` for WorldCom F4).
    pub fn build(case: &Case, variant: &BookVariant, stop_before_step: Option<i128>) -> Self {
        let root = tmp(&format!("{}-{}", case.header.id, variant.stem));
        let book_dir = root.join("book");
        let work_dir = root.join("work");
        std::fs::create_dir_all(&work_dir).expect("create work dir");

        let mut redactor = Redactor::default();
        redactor.bind(book_dir.display().to_string(), "$BOOK");
        redactor.bind(root.display().to_string(), "$ROOT");

        let mut builder = Builder {
            case,
            variant,
            book_dir,
            work_dir,
            periods: BTreeMap::new(),
            documents: BTreeMap::new(),
            vids: BTreeMap::new(),
            planned_entries: BTreeMap::new(),
            legs: BTreeMap::new(),
            accounts: BTreeMap::new(),
            cases: BTreeMap::new(),
            case_scenarios: BTreeMap::new(),
            case_diffs: BTreeMap::new(),
            scenario_certs: Vec::new(),
            finding_known_at: BTreeMap::new(),
            finding_params: BTreeMap::new(),
            finding_vids: BTreeMap::new(),
            redactor,
        };
        builder.setup();
        builder.replay(stop_before_step);
        BuiltBook {
            root,
            book_dir: builder.book_dir,
            work_dir: builder.work_dir,
            periods: builder.periods,
            documents: builder.documents,
            vids: builder.vids,
            legs: builder.legs,
            accounts: builder.accounts,
            cases: builder.cases,
            finding_known_at: builder.finding_known_at,
            finding_params: builder.finding_params,
            redactor: builder.redactor,
        }
    }

    /// Reverse lookup: entry VID -> intent/fact ID.
    pub fn intent_for_vid(&self, vid: &str) -> Option<&str> {
        self.vids
            .iter()
            .find(|(_, v)| v.as_str() == vid)
            .map(|(k, _)| k.as_str())
    }
}

struct Builder<'a> {
    case: &'a Case,
    variant: &'a BookVariant,
    book_dir: PathBuf,
    work_dir: PathBuf,
    periods: BTreeMap<String, String>,
    documents: BTreeMap<String, String>,
    vids: BTreeMap<String, String>,
    planned_entries: BTreeMap<String, String>,
    legs: BTreeMap<(String, i128), String>,
    accounts: BTreeMap<String, String>,
    cases: BTreeMap<String, i128>,
    case_scenarios: BTreeMap<String, String>,
    case_diffs: BTreeMap<String, Vec<String>>,
    scenario_certs: Vec<(String, String)>,
    finding_known_at: BTreeMap<String, u64>,
    finding_params: BTreeMap<String, Vec<String>>,
    finding_vids: BTreeMap<String, Vec<(String, String)>>,
    redactor: Redactor,
}

impl<'a> Builder<'a> {
    fn write(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.work_dir.join(name);
        std::fs::write(&path, bytes).expect("write work file");
        path.display().to_string()
    }

    fn setup(&mut self) {
        let mut years: BTreeMap<i128, Vec<Json>> = BTreeMap::new();
        for p in &self.variant.periods {
            years
                .entry(p.fiscal_year)
                .or_default()
                .push(Json::Object(vec![
                    ("start".into(), Json::Str(p.start.clone())),
                    ("end".into(), Json::Str(p.end.clone())),
                ]));
        }
        let periods_json = Json::Object(vec![(
            "years".into(),
            Json::Array(
                years
                    .iter()
                    .map(|(fy, ps)| {
                        Json::Object(vec![
                            ("fiscal_year".into(), Json::Int(*fy)),
                            ("periods".into(), Json::Array(ps.clone())),
                        ])
                    })
                    .collect(),
            ),
        )]);
        let periods_file = self.write("periods.json", periods_json.to_string().as_bytes());
        let header = &self.variant.book;
        let mut args = vec![
            s("book"),
            s("create"),
            s("--name"),
            self.case.header.id.clone(),
            s("--base-unit"),
            header.base_unit.clone(),
            s("--calendar"),
            s("custom"),
            s("--periods"),
            periods_file,
            s("--opening-date"),
            header.opening_date.clone(),
        ];
        for e in header.entities.iter().flatten() {
            args.extend([s("--entity"), e.clone()]);
        }
        args.push(s("--json"));
        let (_, obs) = cli_ok(&self.book_dir, &args);
        if let Some(book_id) = str_field(&obs, "book_created", "book_id") {
            self.redactor.bind(book_id, "$BOOK_ID");
        }
        for fy in years.keys() {
            cli_ok(
                &self.book_dir,
                &[
                    s("period"),
                    s("create"),
                    s("--fiscal-year"),
                    s(fy),
                    s("--json"),
                ],
            );
        }
        self.map_periods();
        self.chart();
        self.parties();
        self.documents();
        self.engagement();
    }

    fn map_periods(&mut self) {
        let (_, obs) = cli_ok(&self.book_dir, &[s("period"), s("list"), s("--json")]);
        let rows = array_field(&obs, "periods", "periods");
        for p in &self.variant.periods {
            let end_excl = Day::parse(&p.end).map(|d| d.add_days(1).to_string());
            let code = rows
                .iter()
                .find(|r| {
                    r.get("start").and_then(Json::as_str) == Some(p.start.as_str())
                        && r.get("end").and_then(Json::as_str) == end_excl.as_deref()
                        && r.get("kind").and_then(Json::as_str) == Some(p.kind.as_str())
                })
                .and_then(|r| r.get("code").and_then(Json::as_str))
                .unwrap_or_else(|| panic!("period code for {}", p.code))
                .to_string();
            self.periods.insert(p.code.clone(), code);
        }
    }

    fn chart(&mut self) {
        let unit = self.variant.book.base_unit.clone();
        let accounts = Json::Object(vec![(
            "accounts".into(),
            Json::Array(
                self.variant
                    .accounts
                    .iter()
                    .map(|a| {
                        Json::Object(vec![
                            ("code".into(), Json::Str(a.code.clone())),
                            ("name".into(), Json::Str(a.code.clone())),
                            ("type".into(), Json::Str(a.account_type.clone())),
                            ("leaf".into(), Json::Bool(true)),
                            ("unit".into(), Json::Str(unit.clone())),
                        ])
                    })
                    .collect(),
            ),
        )]);
        let file = self.write("chart.json", accounts.to_string().as_bytes());
        cli_ok(
            &self.book_dir,
            &[s("chart"), s("import"), file, s("--json")],
        );
        for a in &self.variant.accounts {
            if let Some(role) = a.role.as_deref().filter(|r| !r.is_empty()) {
                cli_ok(
                    &self.book_dir,
                    &[
                        s("chart"),
                        s("role"),
                        a.code.clone(),
                        role.to_string(),
                        s("--json"),
                    ],
                );
            }
        }
    }

    fn parties(&mut self) {
        for p in &self.variant.parties {
            let doc = Json::Object(vec![
                ("code".into(), Json::Str(p.id.clone())),
                ("kind".into(), Json::Str(p.kind.clone())),
                ("name".into(), Json::Str(p.label.clone())),
            ]);
            let file = self.write(&format!("party-{}.json", p.id), doc.to_string().as_bytes());
            cli_ok(&self.book_dir, &[s("party"), s("add"), file, s("--json")]);
        }
        let relations = self
            .variant
            .parties
            .iter()
            .flat_map(|p| p.relations.iter().map(move |r| (p.id.as_str(), r)))
            .chain(
                self.variant
                    .book
                    .relations
                    .iter()
                    .map(|e| (e.from.as_str(), &e.relation)),
            );
        for (from, r) in relations {
            let mut args = vec![
                s("party"),
                s("relate"),
                from.to_string(),
                r.to.clone(),
                s("--kind"),
                s(r.kind.as_str()),
                s("--basis"),
                r.basis.clone(),
                s("--valid-from"),
                r.valid_from.clone(),
            ];
            if let Some(to) = &r.valid_to {
                args.extend([s("--valid-to"), to.clone()]);
            }
            if let Some((n, d)) = r.pct {
                args.extend([s("--pct"), format!("{n}/{d}")]);
            }
            args.push(s("--json"));
            cli_ok(&self.book_dir, &args);
        }
    }

    fn stub_bytes(&self, stub_of: &str) -> Vec<u8> {
        if let Some(fact) = stub_of.strip_prefix("placeholder:") {
            return stub::placeholder(fact);
        }
        if let Some(variant) = stub_of.strip_prefix("filler:") {
            return stub::filler(&self.case.header.id, variant);
        }
        if let Some(src) = self.case.sources.iter().find(|x| x.id == stub_of) {
            return stub::source_stub(src);
        }
        let fact = self
            .case
            .facts
            .iter()
            .find(|f| f.id == stub_of)
            .unwrap_or_else(|| panic!("stub_of `{stub_of}` not found"));
        let src = self
            .case
            .sources
            .iter()
            .find(|x| fact.sourced().is_some_and(|sf| sf.source == x.id))
            .expect("source for fact stub");
        stub::fact_stub(src, fact).expect("fact stub bytes")
    }

    fn documents(&mut self) {
        for d in &self.variant.documents {
            let bytes = self.stub_bytes(&d.stub_of);
            let file = self.write(&format!("{}.stub", d.id), &bytes);
            let (_, obs) = cli_ok(
                &self.book_dir,
                &[
                    s("document"),
                    s("add"),
                    file,
                    s("--kind"),
                    s("Other"),
                    s("--json"),
                ],
            );
            let oid = str_field(&obs, "document", "oid").expect("document oid");
            self.redactor.bind(&oid, format!("$DOC_{}", d.id));
            if let Some(reviewer) = d.reviewed_by.as_deref().filter(|r| !r.is_empty()) {
                cli_ok(
                    &self.book_dir,
                    &[
                        s("document"),
                        s("attest"),
                        s("review"),
                        oid.clone(),
                        s("--as"),
                        reviewer.to_string(),
                        s("--json"),
                    ],
                );
            }
            self.documents.insert(d.id.clone(), oid);
        }
    }

    fn engagement(&mut self) {
        let is_citation = |stub_of: &str| {
            self.case.sources.iter().any(|x| x.id == stub_of)
                || self.case.facts.iter().any(|f| f.id == stub_of)
        };
        let stubs: Vec<String> = self
            .variant
            .documents
            .iter()
            .filter(|d| is_citation(&d.stub_of))
            .map(|d| d.id.clone())
            .collect();
        let has_filing = self
            .variant
            .steps
            .iter()
            .any(|s| s.step_kind() == Some(StepKind::EngagementFile));
        if stubs.is_empty() && !has_filing {
            return;
        }
        let unit = &self.variant.book.base_unit;
        let (one, zero) = (minor_amount(unit, 1), minor_amount(unit, 0));
        let mut args = vec![
            s("engagement"),
            s("open"),
            s(PROVENANCE),
            s("--kind"),
            s("investigation"),
        ];
        for code in self.periods.values() {
            args.extend([s("--period"), code.clone()]);
        }
        args.extend([
            s("--overall"),
            one.clone(),
            s("--performance"),
            one,
            s("--clearly-trivial"),
            zero,
            s("--json"),
        ]);
        cli_ok(&self.book_dir, &args);
        for id in stubs {
            if let Some(oid) = self.documents.get(&id).cloned() {
                cli_ok(
                    &self.book_dir,
                    &[
                        s("engagement"),
                        s("file"),
                        s(PROVENANCE),
                        s("--document"),
                        oid,
                        s("--json"),
                    ],
                );
            }
        }
    }

    fn replay(&mut self, stop_before: Option<i128>) {
        for step in &self.variant.steps {
            if stop_before.is_some_and(|limit| step.seq >= limit) {
                break;
            }
            self.step(step);
        }
    }

    fn step(&mut self, step: &StepDef) {
        match step.step_kind() {
            Some(StepKind::PeriodOpen | StepKind::PeriodSoftClose | StepKind::PeriodClose) => {
                let code = self.periods[&step.reference].clone();
                let mut args = match step.step_kind() {
                    Some(StepKind::PeriodOpen) => vec![s("period"), s("open"), code],
                    Some(StepKind::PeriodSoftClose) => vec![s("period"), s("soft-close"), code],
                    _ => vec![
                        s("period"),
                        s("close"),
                        code,
                        s("--reason"),
                        s("Scheduled"),
                        s("--yes"),
                    ],
                };
                if let Some(p) = step.principal.as_deref() {
                    args.extend([s("--as"), p.to_string()]);
                }
                args.push(s("--json"));
                let _ = cli_book(&self.book_dir, &args);
            }
            Some(StepKind::PeriodLock) => self.period_lock(step),
            Some(StepKind::Intent) => self.post(&step.reference),
            Some(StepKind::Allocate) => self.allocate(&step.reference),
            Some(StepKind::FindingRecord) => self.finding_record(step),
            Some(StepKind::EngagementFile) => self.engagement_file(step),
            Some(StepKind::Checkpoint) => self.checkpoint(step),
            Some(StepKind::CheckpointWitness) => {}
            Some(StepKind::CaseOpen) => self.case_open(step),
            Some(StepKind::CaseDetermine) => self.case_determine(step),
            Some(StepKind::ScenarioFork) => self.scenario_fork(step),
            Some(StepKind::ScenarioRun) => self.scenario_run(step),
            Some(StepKind::ScenarioDiff) => self.scenario_diff(step),
            Some(StepKind::CaseRehearse) => self.case_rehearse(step),
            Some(StepKind::CaseApprove) => self.case_approve(step),
            Some(StepKind::CasePost) => self.case_post(step),
            Some(StepKind::CaseDisclose) => self.case_disclose(step),
            Some(StepKind::CaseClose) => self.case_close(step),
            _ => {}
        }
    }

    fn key_file(&self, principal: &str) -> PathBuf {
        self.work_dir.join(format!("{principal}.signing-key"))
    }

    /// The key file `principal` approves with (fa-z46b): made and registered
    /// on first use, which publishes one control entry.
    fn signing_key(&self, principal: &str) -> String {
        let path = self.key_file(principal);
        let key = path.display().to_string();
        if !path.exists() {
            let new = ["principal", "key", "new", "--out", &key, "--json"];
            cli_ok(&self.book_dir, &new.map(s));
            let add = [
                "principal",
                "key",
                "add",
                "--sign-key",
                &key,
                "--as",
                principal,
                "--json",
            ];
            cli_ok(&self.book_dir, &add.map(s));
        }
        key
    }

    /// `--sign-key <file>` once `principal` has a key: it must then sign its
    /// attestations too (FA-REF-206).
    fn attesting_key(&self, principal: &str) -> Vec<String> {
        let path = self.key_file(principal);
        if path.exists() {
            vec![s("--sign-key"), path.display().to_string()]
        } else {
            Vec::new()
        }
    }

    fn approve_as(&mut self, label: &str, digest: &str) -> String {
        let key = self.signing_key(label);
        let (_, obs) = cli_ok(
            &self.book_dir,
            &[
                s("approve"),
                s("--proposal"),
                digest.to_string(),
                s("--as"),
                label.to_string(),
                s("--sign-key"),
                key,
                s("--json"),
            ],
        );
        str_field(&obs, "approved", "approval_vid").expect("approval_vid")
    }

    fn period_lock(&mut self, step: &StepDef) {
        let code = self.periods[&step.reference].clone();
        let plan = self.work_dir.join(format!("lock-{}.plan", step.seq));
        let mut args = vec![
            s("period"),
            s("lock"),
            code.clone(),
            s("--reason"),
            s("Scheduled"),
            s("--plan-out"),
            plan.display().to_string(),
        ];
        if let Some(p) = step.principal.as_deref() {
            args.extend([s("--as"), p.to_string()]);
        }
        args.push(s("--json"));
        let (_, obs) = cli_ok(&self.book_dir, &args);
        let digest = str_field(&obs, "period_planned", "proposal_digest").expect("lock digest");
        let mut commit = vec![
            s("period"),
            s("lock"),
            code,
            s("--plan"),
            plan.display().to_string(),
        ];
        for approver in step.approvers.iter().flatten() {
            let vid = self.approve_as(approver, &digest);
            commit.extend([s("--approval"), vid]);
        }
        if let Some(p) = step.principal.as_deref() {
            commit.extend([s("--as"), p.to_string()]);
        }
        commit.push(s("--json"));
        cli_ok(&self.book_dir, &commit);
    }

    fn post(&mut self, intent_id: &str) {
        let it = self
            .variant
            .intents
            .iter()
            .find(|i| i.id == intent_id)
            .unwrap_or_else(|| panic!("intent {intent_id}"));
        let vids = self.vids.clone();
        let doc = intent_json::render(self.variant, it, &|t| vids.get(t).cloned())
            .unwrap_or_else(|e| panic!("render {intent_id}: {e:?}"));
        let file = self.write(&format!("{intent_id}.json"), doc.to_string().as_bytes());
        if let Some(code) = it
            .evidence
            .as_deref()
            .and_then(|e| e.strip_prefix("manual_assertion:"))
        {
            let plan = self.work_dir.join(format!("{}.plan", it.id));
            let mut args = vec![
                s("document"),
                s("attest"),
                s("manual"),
                s("--intent"),
                file,
                s("--reason"),
                code.to_string(),
                s("--statement"),
                format!("Manual assertion for {}", it.fact),
                s("--plan-out"),
                plan.display().to_string(),
                s("--as"),
                it.principal.clone(),
                s("--json"),
            ];
            args.extend(self.attesting_key(&it.principal));
            let (exit, _, _) = cli_book(&self.book_dir, &args);
            if exit == 0 {
                let (_, _, obs) = cli_book(
                    &self.book_dir,
                    &[
                        s("commit"),
                        s("--plan"),
                        plan.display().to_string(),
                        s("--as"),
                        it.principal.clone(),
                        s("--json"),
                    ],
                );
                if let Some(vid) = str_field(&obs, "plan_committed", "vid") {
                    self.record_posted(intent_id, &vid);
                }
            }
            return;
        }
        let mut args = vec![
            s("post"),
            s("--intent"),
            file,
            s("--as"),
            it.principal.clone(),
        ];
        if let Some(e) = it.evidence.as_deref() {
            let oid = self.documents[e].clone();
            args.extend([s("--evidence"), oid]);
        }
        args.push(s("--json"));
        let (_, _, obs) = cli_book(&self.book_dir, &args);
        if let Some(vid) = str_field(&obs, "posted", "vid") {
            self.record_posted(intent_id, &vid);
        }
    }

    fn allocate(&mut self, intent_id: &str) {
        let it = self
            .variant
            .intents
            .iter()
            .find(|i| i.id == intent_id)
            .unwrap_or_else(|| panic!("allocate intent {intent_id}"));
        let key = it
            .idempotency_key
            .clone()
            .unwrap_or_else(|| format!("case-{}", it.id));
        let mut doc = vec![
            (
                "source".to_string(),
                Json::Str(it.allocation_source.clone().unwrap_or_default()),
            ),
            (
                "effective_date".into(),
                Json::Str(it.effective_date.clone()),
            ),
            ("idempotency_key".into(), Json::Str(key)),
            (
                "method".into(),
                Json::Str(it.allocation_law.clone().unwrap_or_default()),
            ),
            (
                "targets".into(),
                Json::Array(
                    it.allocation_targets
                        .iter()
                        .flatten()
                        .map(|t| Json::Object(vec![("account".into(), Json::Str(t.clone()))]))
                        .collect(),
                ),
            ),
        ];
        if let Some(memo) = it.memo.as_deref().filter(|m| !m.is_empty()) {
            doc.push(("description".into(), Json::Str(memo.to_string())));
        }
        if let Some(total) = &it.allocation_total {
            doc.push((
                "total".into(),
                Json::Str(format!("{total} {}", self.variant.book.base_unit)),
            ));
            doc.push((
                "source_side".into(),
                Json::Str(it.allocation_source_side.clone().unwrap_or_default()),
            ));
        }
        let file = self.write(
            &format!("{intent_id}.alloc.json"),
            Json::Object(doc).to_string().as_bytes(),
        );
        let mut args = vec![s("allocate"), s("--intent"), file];
        if it.allocation_total.is_none() {
            let code = self
                .variant
                .periods
                .iter()
                .find(|p| p.contains(&it.effective_date))
                .map(|p| self.periods[&p.code].clone())
                .expect("period for allocate");
            args.extend([s("--period"), code]);
        }
        args.extend([s("--as"), it.principal.clone()]);
        if let Some(e) = it.evidence.as_deref() {
            args.extend([s("--evidence"), self.documents[e].clone()]);
        }
        args.push(s("--json"));
        let (_, _, obs) = cli_book(&self.book_dir, &args);
        if let Some(vid) = str_field(&obs, "posted", "vid") {
            self.record_posted(intent_id, &vid);
        }
    }

    fn record_posted(&mut self, intent_id: &str, vid: &str) {
        self.redactor.bind(vid, format!("$E_{intent_id}"));
        self.vids.insert(intent_id.to_string(), vid.to_string());
        let (_, obs) = cli_ok(
            &self.book_dir,
            &[s("entry"), s("show"), vid.to_string(), s("--json")],
        );
        let got = array_field(&obs, "entry", "legs");
        let mut want: Vec<_> = self
            .variant
            .legs
            .iter()
            .filter(|l| l.intent == intent_id)
            .collect();
        want.sort_by_key(|l| l.ordinal);
        for (i, (g, w)) in got.iter().zip(want).enumerate() {
            if let Some(acct) = g.get("account").and_then(Json::as_str) {
                self.accounts.insert(acct.to_string(), w.account.clone());
            }
            self.legs.insert(
                (vid.to_string(), i128::try_from(i).unwrap_or(i128::MAX)),
                format!("{intent_id}#{}", w.ordinal),
            );
        }
    }

    fn finding_record(&mut self, step: &StepDef) {
        let procedure = step
            .reference
            .split_once('@')
            .map_or(step.reference.as_str(), |(id, _)| id);
        let current = head(&self.book_dir);
        self.finding_known_at.insert(procedure.to_string(), current);
        let params = step.params.clone().unwrap_or_default();
        self.finding_params
            .insert(procedure.to_string(), params.clone());
        let mut args = vec![
            s("finding"),
            s("record"),
            step.reference.clone(),
            s("--known-at"),
            s(current),
        ];
        for p in &params {
            args.extend([s("--param"), p.clone()]);
        }
        if let Some(p) = step.principal.as_deref() {
            args.extend([s("--as"), p.to_string()]);
        }
        args.push(s("--json"));
        let (_, _, obs) = cli_book(&self.book_dir, &args);
        if let Some(cert) = str_field(&obs, "findings_recorded", "certificate") {
            self.redactor
                .bind(format!("C:{cert}"), format!("$C_FINDING_{procedure}"));
            self.redactor.bind(&cert, format!("$FINDING_{procedure}"));
            let (_, list_obs) = cli_ok(
                &self.book_dir,
                &[
                    s("finding"),
                    s("list"),
                    s("--certificate"),
                    format!("C:{cert}"),
                    s("--json"),
                ],
            );
            let rows = array_field(&list_obs, "finding_list", "findings");
            let mut pairs = Vec::new();
            for row in rows {
                if let (Some(fvid), Some(finding)) = (
                    row.get("finding_vid").and_then(Json::as_str),
                    row.get("finding"),
                ) {
                    let cited = finding
                        .get("cites")
                        .and_then(Json::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(|c| c.get("entry").and_then(Json::as_str))
                        .next()
                        .unwrap_or_default()
                        .to_string();
                    pairs.push((cited, fvid.to_string()));
                }
            }
            self.finding_vids.insert(procedure.to_string(), pairs);
        }
    }

    fn engagement_file(&mut self, step: &StepDef) {
        let file_one = |flag: &str, value: String| {
            let mut args = vec![s("engagement"), s("file"), s(PROVENANCE), s(flag), value];
            if let Some(p) = step.principal.as_deref() {
                args.extend([s("--as"), p.to_string()]);
            }
            args.push(s("--json"));
            let _ = cli_book(&self.book_dir, &args);
        };
        if let Some(exp_id) = step.reference.strip_prefix("finding:") {
            let Some(set) = self.case.expectations.as_ref() else {
                return;
            };
            let Some(proc_id) = set.get(exp_id).and_then(|e| e.fields.str("procedure")) else {
                return;
            };
            let vids: Vec<String> = self
                .finding_vids
                .get(proc_id)
                .map(|rows| rows.iter().map(|(_, fv)| fv.clone()).collect())
                .unwrap_or_default();
            for fv in vids {
                file_one("--finding", fv);
            }
        } else if let Some(oid) = self.documents.get(&step.reference).cloned() {
            file_one("--document", oid);
        }
    }

    fn checkpoint(&mut self, step: &StepDef) {
        let mut args = vec![s("checkpoint"), s("create")];
        if let Some(p) = step.principal.as_deref() {
            args.extend([s("--as"), p.to_string()]);
        }
        args.push(s("--json"));
        let _ = cli_book(&self.book_dir, &args);
    }

    fn case_of(&self, id: &str) -> &'a CaseDef {
        self.variant
            .cases
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("case {id}"))
    }

    fn determination(&self, case: &CaseDef) -> (String, String) {
        let day = if case.determined_on == "default" {
            self.variant
                .documents
                .iter()
                .find(|d| d.id == case.authority)
                .and_then(|d| self.case.sources.iter().find(|x| x.id == d.stub_of))
                .and_then(|x| x.filed_on.clone())
                .expect("filed_on")
        } else {
            self.case
                .values
                .iter()
                .find(|v| v.fact == case.determined_on && v.rule == LiteralRule::DateLiteral)
                .map(|v| v.value.clone())
                .expect("determination date")
        };
        (day, self.documents[&case.authority].clone())
    }

    fn case_open(&mut self, step: &StepDef) {
        let c = self.case_of(&step.reference);
        let codes: Vec<String> = c.periods.iter().map(|p| self.periods[p].clone()).collect();
        let mut args = vec![
            s("case"),
            s("open"),
            s("--kind"),
            c.kind.clone(),
            s("--periods"),
            codes.join(","),
        ];
        let determined_later = self
            .variant
            .steps
            .iter()
            .any(|x| x.step_kind() == Some(StepKind::CaseDetermine) && x.reference == c.id);
        if !determined_later {
            let (day, auth) = self.determination(c);
            args.extend([s("--determined-on"), day, s("--authority"), auth]);
        }
        if let Some(p) = step.principal.as_deref() {
            args.extend([s("--as"), p.to_string()]);
        }
        args.push(s("--json"));
        let (_, obs) = cli_ok(&self.book_dir, &args);
        let num = obs
            .iter()
            .find(|o| o.event == "case_opened")
            .and_then(|o| o.field("case"))
            .and_then(|x| x.get("case"))
            .and_then(Json::as_int)
            .expect("case number");
        self.cases.insert(c.id.clone(), num);
    }

    fn case_determine(&mut self, step: &StepDef) {
        let c = self.case_of(&step.reference);
        let n = self.cases[&c.id].to_string();
        let (day, auth) = self.determination(c);
        let mut args = vec![
            s("case"),
            s("determine"),
            n,
            s("--on"),
            day,
            s("--authority"),
            auth,
        ];
        if let Some(p) = step.principal.as_deref() {
            args.extend([s("--as"), p.to_string()]);
        }
        args.push(s("--json"));
        cli_ok(&self.book_dir, &args);
    }

    fn planned_into(&self, name: &str) -> Vec<&'a IntentDef> {
        self.variant
            .intents
            .iter()
            .filter(|i| i.scenario.as_deref() == Some(name))
            .collect()
    }

    fn scenario_fork(&mut self, step: &StepDef) {
        let mut args = vec![s("scenario"), s("fork"), step.reference.clone()];
        if let Some(p) = step.principal.as_deref() {
            args.extend([s("--as"), p.to_string()]);
        }
        args.push(s("--json"));
        cli_ok(&self.book_dir, &args);
    }

    fn scenario_run(&mut self, step: &StepDef) {
        for it in self.planned_into(&step.reference) {
            let vids = self.vids.clone();
            let doc = intent_json::render(self.variant, it, &|t| vids.get(t).cloned())
                .expect("render scenario intent");
            let file = self.write(&format!("{}.json", it.id), doc.to_string().as_bytes());
            let mut args = vec![
                s("scenario"),
                s("run"),
                step.reference.clone(),
                s("--intent"),
                file,
                s("--as"),
                it.principal.clone(),
            ];
            if it.class == "Restatement" {
                args.extend([s("--grant"), s("restate")]);
            }
            if let Some(e) = it.evidence.as_deref() {
                args.extend([s("--evidence"), self.documents[e].clone()]);
            }
            args.push(s("--json"));
            let (_, obs) = cli_ok(&self.book_dir, &args);
            if let Some(entry) = str_field(&obs, "scenario_run", "entry") {
                self.planned_entries.insert(it.id.clone(), entry);
            }
        }
    }

    fn scenario_diff(&mut self, step: &StepDef) {
        let name = step.reference.clone();
        let planned = self.planned_into(&name);
        let declared: Vec<&str> = self
            .variant
            .steps
            .iter()
            .filter(|s| s.seq > step.seq && s.step_kind() == Some(StepKind::CaseRehearse))
            .min_by_key(|s| s.seq)
            .and_then(|s| self.variant.cases.iter().find(|c| c.id == s.reference))
            .map(|c| c.periods.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let codes: Vec<String> = self
            .variant
            .periods
            .iter()
            .filter(|p| {
                declared.contains(&p.code.as_str())
                    || planned.iter().any(|i| {
                        p.start.as_str() <= i.effective_date.as_str()
                            && i.effective_date.as_str() <= p.end.as_str()
                    })
            })
            .map(|p| self.periods[&p.code].clone())
            .collect();
        let cert = self
            .work_dir
            .join(format!("scenario-{name}-{}.cert", step.seq))
            .display()
            .to_string();
        let mut args = vec![s("scenario"), s("diff"), name.clone()];
        for code in codes {
            args.extend([s("--period"), code]);
        }
        args.extend([s("--certificate-out"), cert.clone()]);
        if let Some(p) = step.principal.as_deref() {
            args.extend([s("--as"), p.to_string()]);
        }
        args.push(s("--json"));
        cli_ok(&self.book_dir, &args);
        self.scenario_certs.push((name, cert));
    }

    fn case_rehearse(&mut self, step: &StepDef) {
        let c = self.case_of(&step.reference);
        let n = self.cases[&c.id].to_string();
        let (scenario, cert) = self.scenario_certs.last().expect("scenario cert").clone();
        let mut args = vec![s("case"), s("rehearse"), n, s("--certificate"), cert];
        if let Some(p) = step.principal.as_deref() {
            args.extend([s("--as"), p.to_string()]);
        }
        args.push(s("--json"));
        cli_ok(&self.book_dir, &args);
        self.case_scenarios.insert(c.id.clone(), scenario);
    }

    fn case_approve(&mut self, step: &StepDef) {
        let c = self.case_of(&step.reference);
        let n = self.cases[&c.id].to_string();
        let (_, obs) = cli_ok(
            &self.book_dir,
            &[
                s("case"),
                s("approve"),
                n.clone(),
                s("--dry-run"),
                s("--json"),
            ],
        );
        let digest = str_field(&obs, "case_manifest", "digest").expect("case manifest digest");
        let mut args = vec![s("case"), s("approve"), n];
        for approver in &c.approvers {
            let vid = self.approve_as(approver, &digest);
            args.extend([s("--approval"), vid]);
        }
        args.push(s("--json"));
        cli_ok(&self.book_dir, &args);
    }

    fn case_post(&mut self, step: &StepDef) {
        let c = self.case_of(&step.reference);
        let n = self.cases[&c.id].to_string();
        let scenario = self.case_scenarios.get(&c.id).cloned();
        let planned = scenario
            .as_deref()
            .map(|name| self.planned_into(name))
            .unwrap_or_default();
        let (_, obs) = cli_ok(
            &self.book_dir,
            &[
                s("case"),
                s("post"),
                n.clone(),
                s("--as"),
                c.poster.clone(),
                s("--json"),
            ],
        );
        let posted: Vec<String> = obs
            .iter()
            .find(|o| o.event == "case_posted")
            .and_then(|o| o.field("case"))
            .and_then(|x| x.get("posted"))
            .and_then(Json::as_array)
            .unwrap_or_default()
            .iter()
            .filter_map(|p| p.get("entry").and_then(Json::as_str).map(str::to_string))
            .collect();
        for (i, it) in planned.iter().enumerate() {
            let vid = self
                .planned_entries
                .get(&it.id)
                .filter(|v| posted.contains(v))
                .cloned()
                .or_else(|| posted.get(i).cloned());
            if let Some(vid) = vid {
                self.record_posted(&it.id, &vid);
            }
        }
        let (_, diff_obs) = cli_ok(
            &self.book_dir,
            &[
                s("case"),
                s("diff"),
                n,
                s("--statements"),
                s("--certify"),
                s("--json"),
            ],
        );
        let mut comparisons: Vec<String> = diff_obs
            .iter()
            .filter(|o| o.event == "statement_diff")
            .filter_map(|o| o.certificate.clone())
            .collect();
        comparisons.sort();
        comparisons.dedup();
        self.case_diffs.insert(c.id.clone(), comparisons);
    }

    fn disclosure_copy(&mut self, step: &StepDef, doc: &DocumentDef) -> String {
        let mut bytes = self.stub_bytes(&doc.stub_of);
        bytes.extend_from_slice(format!("\ndisclosure of case {}\n", step.reference).as_bytes());
        let file = self.write(&format!("{}-disclosure.stub", doc.id), &bytes);
        let (_, obs) = cli_ok(
            &self.book_dir,
            &[
                s("document"),
                s("add"),
                file,
                s("--kind"),
                s("Disclosure"),
                s("--json"),
            ],
        );
        str_field(&obs, "document", "oid").expect("disclosure oid")
    }

    fn case_disclose(&mut self, step: &StepDef) {
        let c = self.case_of(&step.reference);
        let n = self.cases[&c.id].to_string();
        let doc = self
            .variant
            .documents
            .iter()
            .find(|d| d.id == c.disclosure)
            .expect("disclosure document");
        let oid = self.disclosure_copy(step, doc);
        if let Some(reviewer) = doc.reviewed_by.as_deref().filter(|r| !r.is_empty()) {
            let mut args = vec![
                s("document"),
                s("attest"),
                s("review"),
                oid.clone(),
                s("--as"),
                reviewer.to_string(),
                s("--json"),
            ];
            args.extend(self.attesting_key(reviewer));
            cli_ok(&self.book_dir, &args);
        }
        let mut args = vec![s("case"), s("disclose"), n, s("--document"), oid];
        for digest in self.case_diffs.get(&c.id).into_iter().flatten() {
            args.extend([s("--certificate"), format!("C:{digest}")]);
        }
        if let Some(p) = step.principal.as_deref() {
            args.extend([s("--as"), p.to_string()]);
        }
        args.push(s("--json"));
        cli_ok(&self.book_dir, &args);
    }

    fn case_close(&mut self, step: &StepDef) {
        let c = self.case_of(&step.reference);
        let n = self.cases[&c.id].to_string();
        let mut args = vec![s("case"), s("close"), n];
        if let Some(p) = step.principal.as_deref() {
            args.extend([s("--as"), p.to_string()]);
        }
        args.push(s("--json"));
        cli_ok(&self.book_dir, &args);
    }
}
