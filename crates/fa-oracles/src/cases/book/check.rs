//! Cross-row validation of a book variant's structural objects, intents,
//! allocations, ids, legs, amount rules, and per-unit balance.

use std::collections::{BTreeMap, BTreeSet};

use super::super::amount::{UnitTotals, format_amount, parse_amount};
use super::super::error::{LoadError, LoadErrorKind};
use super::super::fact::{Fact, Provenance};
use super::super::fields::is_date;
use super::super::rows::row_key_line;
use super::{
    AccountDef, AllocationSide, BookVariant, CELL_KEY_SUFFIX_BYTES, CaseView, DocumentDef,
    IntentDef, LegDef, Registries, Side, TargetKind, VariantKind,
};

/// The cross-row checks of one book.
pub(super) struct Check<'a, 'e> {
    pub(super) view: &'a CaseView<'a>,
    pub(super) reg: &'a Registries,
    pub(super) book: &'a BookVariant,
    pub(super) path: &'a str,
    pub(super) text: &'a str,
    pub(super) errs: &'e mut Vec<LoadError>,
}

impl<'a> Check<'a, '_> {
    pub(super) fn push(
        &mut self,
        line: Option<usize>,
        row: Option<&str>,
        kind: LoadErrorKind,
        detail: String,
    ) {
        self.errs.push(LoadError {
            file: self.path.to_string(),
            line,
            kind,
            row: row.map(str::to_string),
            detail,
        });
    }

    pub(super) fn key_line(&self, array: &str, index: usize, key: &str) -> Option<usize> {
        row_key_line(self.text, array, index, key)
    }

    pub(super) fn fact(&self, id: &str) -> Option<&'a Fact> {
        self.view.facts.iter().find(|f| f.id == id)
    }

    pub(super) fn is_source(&self, id: &str) -> bool {
        self.view.sources.iter().any(|s| s.id == id)
    }

    pub(super) fn is_role(&self, label: &str) -> bool {
        self.view.roles.roles.iter().any(|r| r.label == label)
    }

    pub(super) fn principal(&self, label: &str) -> bool {
        self.book.principals.iter().any(|p| p.label == label)
    }

    pub(super) fn period(&self, code: &str) -> bool {
        self.book.periods.iter().any(|p| p.code == code)
    }

    pub(super) fn account(&self, code: &str) -> Option<&'a AccountDef> {
        self.book.accounts.iter().find(|a| a.code == code)
    }

    pub(super) fn document(&self, id: &str) -> Option<&'a DocumentDef> {
        self.book.documents.iter().find(|d| d.id == id)
    }

    pub(super) fn intent(&self, id: &str) -> Option<&'a IntentDef> {
        self.book.intents.iter().find(|i| i.id == id)
    }

    pub(super) fn party(&self, id: &str) -> bool {
        self.book.parties.iter().any(|p| p.id == id)
    }

    pub(super) fn entity(&self, code: &str) -> bool {
        self.book.book.entity_codes().contains(&code)
    }

    pub(super) fn run(mut self) {
        self.periods();
        self.principals();
        self.accounts();
        self.parties();
        self.documents();
        self.intents();
        self.ids();
        self.legs();
        self.cases();
        self.branch_classes_and_defaults();
        self.ledger_maps();
        self.commingled_replays();
        self.events();
        self.migration_imports();
        self.steps();
        if self
            .view
            .facts
            .iter()
            .any(|f| f.id == "negate" && matches!(f.provenance, Provenance::Derived(_)))
        {
            self.push(
                None,
                Some("negate"),
                LoadErrorKind::BadId,
                "no derived fact may take the id `negate` (it names the case Δ rule)".into(),
            );
        }
    }

    fn periods(&mut self) {
        // `fa book create --opening-date` admits only the first day of a
        // Normal period of the book's calendar (`BookSpec::validate`,
        // crates/fa-journal/src/genesis.rs).
        let opening = self.book.book.opening_date.as_str();
        if is_date(opening)
            && !self
                .book
                .periods
                .iter()
                .any(|p| p.kind == "Normal" && p.start == opening)
        {
            let line = self
                .text
                .lines()
                .position(|l| l.trim_start().starts_with("opening_date"))
                .map(|n| n + 1);
            self.push(
                line,
                None,
                LoadErrorKind::UnknownPeriod,
                format!(
                    "`opening_date = \"{opening}\"` is not the first day of a Normal [[period]]; `fa book create --opening-date` admits no other day"
                ),
            );
        }
        let mut seen = BTreeSet::new();
        for p in &self.book.periods {
            if !seen.insert(p.code.as_str()) {
                self.push(
                    p.line,
                    Some(&p.code),
                    LoadErrorKind::DuplicateLabel,
                    format!(
                        "period label `{}` is declared twice (it keys the runner's label → code map)",
                        p.code
                    ),
                );
            }
        }
    }

    fn principals(&mut self) {
        let mut seen = BTreeSet::new();
        for p in &self.book.principals {
            if !seen.insert(p.label.as_str()) {
                self.push(
                    p.line,
                    Some(&p.label),
                    LoadErrorKind::DuplicateLabel,
                    format!("principal `{}` is declared twice", p.label),
                );
            }
            if !self.is_role(&p.label) {
                self.push(
                    p.line,
                    Some(&p.label),
                    LoadErrorKind::DanglingKey,
                    format!("principal `{}` is not a roles.toml label", p.label),
                );
            }
            if !self.reg.profiles.contains(&p.profile) {
                self.push(
                    p.line,
                    Some(&p.label),
                    LoadErrorKind::UnknownValue,
                    format!("`profile = \"{}\"` is not a capability profile", p.profile),
                );
            }
            for op in &p.grants {
                if !self.reg.ops.contains(op) {
                    self.push(
                        p.line,
                        Some(&p.label),
                        LoadErrorKind::UnknownValue,
                        format!("grant `{op}` is not an op of capability_caveats.toml"),
                    );
                }
            }
        }
    }

    fn accounts(&mut self) {
        let mut seen = BTreeSet::new();
        for a in &self.book.accounts {
            if !seen.insert(a.code.as_str()) {
                self.push(
                    a.line,
                    Some(&a.code),
                    LoadErrorKind::DuplicateId,
                    format!("account `{}` is declared twice", a.code),
                );
            }
            if self.fact(&a.name_fact).is_none() {
                self.push(
                    a.line,
                    Some(&a.code),
                    LoadErrorKind::DanglingKey,
                    format!("`name_fact = \"{}\"` names no fact", a.name_fact),
                );
            }
            if !self.reg.account_types.contains(&a.account_type) {
                self.push(
                    a.line,
                    Some(&a.code),
                    LoadErrorKind::UnknownValue,
                    format!("`type = \"{}\"` is not an account type", a.account_type),
                );
            }
            if let Some(role) = a.role.as_deref().filter(|r| !r.is_empty()) {
                match self.reg.account_roles.iter().find(|r| r.name == role) {
                    None => self.push(
                        a.line,
                        Some(&a.code),
                        LoadErrorKind::UnknownValue,
                        format!("`role = \"{role}\"` is not an account role"),
                    ),
                    Some(r) if !r.admits(&a.account_type) => self.push(
                        a.line,
                        Some(&a.code),
                        LoadErrorKind::UnknownValue,
                        format!(
                            "role `{role}` does not admit account type `{}` (fa chart would refuse it)",
                            a.account_type
                        ),
                    ),
                    Some(_) => {}
                }
            }
        }
    }

    fn parties(&mut self) {
        let mut seen = BTreeSet::new();
        let entities: Vec<String> = self
            .book
            .book
            .entity_codes()
            .into_iter()
            .map(str::to_string)
            .collect();
        for p in &self.book.parties {
            if !seen.insert(p.id.as_str()) {
                self.push(
                    p.line,
                    Some(&p.id),
                    LoadErrorKind::DuplicateId,
                    format!("party `{}` is declared twice", p.id),
                );
            }
            if entities.contains(&p.id) {
                self.push(
                    p.line,
                    Some(&p.id),
                    LoadErrorKind::DuplicateLabel,
                    format!(
                        "party id `{}` equals a `[book] entities` code (fa party relate resolves a party first)",
                        p.id
                    ),
                );
            }
            let sourced = self
                .fact(&p.label)
                .is_some_and(|f| matches!(f.provenance, Provenance::Sourced(_)));
            if !self.is_role(&p.label) && !sourced {
                self.push(
                    p.line,
                    Some(&p.id),
                    LoadErrorKind::DanglingKey,
                    format!(
                        "`label = \"{}\"` is neither a roles.toml label nor a sourced fact",
                        p.label
                    ),
                );
            }
            for rel in &p.relations {
                if !self.party(&rel.to) && !entities.contains(&rel.to) {
                    self.push(
                        p.line,
                        Some(&p.id),
                        LoadErrorKind::DanglingKey,
                        format!("relation names `{}`, neither a party nor an entity", rel.to),
                    );
                }
            }
        }
    }

    fn documents(&mut self) {
        let mut seen = BTreeSet::new();
        let mut legacy = 0;
        for d in &self.book.documents {
            if !seen.insert(d.id.as_str()) {
                self.push(
                    d.line,
                    Some(&d.id),
                    LoadErrorKind::DuplicateId,
                    format!("document `{}` is declared twice", d.id),
                );
            }
            if !self.reg.grades.contains(&d.grade) {
                self.push(
                    d.line,
                    Some(&d.id),
                    LoadErrorKind::UnknownValue,
                    format!("`grade = \"{}\"` is not an evidence grade", d.grade),
                );
            }
            if let Some(by) = d.reviewed_by.as_deref().filter(|b| !b.is_empty())
                && !self.principal(by)
            {
                self.push(
                    d.line,
                    Some(&d.id),
                    LoadErrorKind::DanglingKey,
                    format!("`reviewed_by = \"{by}\"` is not a `[[principal]]`"),
                );
            }
            let stub = d.stub_of.as_str();
            let resolved = if stub == "legacy_tb" {
                legacy += 1;
                if self.book.kind != VariantKind::Migration || legacy > 1 {
                    self.push(
                        d.line,
                        Some(&d.id),
                        LoadErrorKind::UnknownValue,
                        "`stub_of = \"legacy_tb\"` belongs to a migration stem, at most once"
                            .into(),
                    );
                }
                true
            } else if let Some(f) = stub.strip_prefix("placeholder:") {
                self.fact(f).is_some()
            } else if let Some(v) = stub.strip_prefix("filler:") {
                !v.is_empty()
            } else if let Some(f) = stub.strip_prefix("rows:") {
                self.fact(f)
                    .and_then(Fact::sourced)
                    .is_some_and(|s| s.rows_file.is_some())
            } else {
                self.is_source(stub) || self.fact(stub).is_some()
            };
            if !resolved {
                self.push(
                    d.line,
                    Some(&d.id),
                    LoadErrorKind::DanglingKey,
                    format!(
                        "`stub_of = \"{stub}\"` is not a source id, a fact id, placeholder:<fact>, filler:<variant>, rows:<rows fact> or legacy_tb"
                    ),
                );
            }
        }
    }

    fn intents(&mut self) {
        let mut seen = BTreeSet::new();
        let max_key = self.reg.max_key_bytes.saturating_sub(CELL_KEY_SUFFIX_BYTES);
        for (i, it) in self.book.intents.iter().enumerate() {
            let row = Some(it.id.as_str());
            if !seen.insert(it.id.as_str()) {
                self.push(
                    it.line,
                    row,
                    LoadErrorKind::DuplicateId,
                    format!("intent `{}` is declared twice", it.id),
                );
            }
            let fact_ok = it.fact == "synthetic"
                || it
                    .fact
                    .strip_prefix("derived:")
                    .is_some_and(|r| !r.is_empty())
                || self.fact(&it.fact).is_some();
            if !fact_ok {
                self.push(
                    self.key_line("intent", i, "fact"),
                    row,
                    LoadErrorKind::DanglingKey,
                    format!(
                        "`fact = \"{}\"` is not a fact id, derived:<rule> or synthetic",
                        it.fact
                    ),
                );
            }
            let supersession = self.reg.supersession.get(&it.class).cloned();
            match &supersession {
                None => self.push(
                    self.key_line("intent", i, "class"),
                    row,
                    LoadErrorKind::UnknownValue,
                    format!(
                        "`class = \"{}\"` is not a posting class of entry_classes.toml",
                        it.class
                    ),
                ),
                Some(sup) if TargetKind::parse(sup).is_some() => {
                    if it.target.as_deref().is_none_or(str::is_empty)
                        || it.target_kind.as_deref().is_none_or(str::is_empty)
                    {
                        self.push(
                            it.line,
                            row,
                            LoadErrorKind::TargetRequired,
                            format!(
                                "a {} intent {sup} a target: `target` and `target_kind` are required",
                                it.class
                            ),
                        );
                    } else if it.target_kind.as_deref() != Some(sup.as_str()) {
                        self.push(
                            self.key_line("intent", i, "target_kind"),
                            row,
                            LoadErrorKind::UnknownValue,
                            format!("`target_kind` of a {} intent is `{sup}`", it.class),
                        );
                    }
                }
                Some(sup) if sup == "replaces" || sup == "resolves" => self.push(
                    self.key_line("intent", i, "class"),
                    row,
                    LoadErrorKind::UnknownValue,
                    format!(
                        "case books do not encode {} intents (no target kind for `{sup}`)",
                        it.class
                    ),
                ),
                Some(_) => {}
            }
            if let Some(tk) = it.target_kind.as_deref().filter(|t| !t.is_empty())
                && TargetKind::parse(tk).is_none()
            {
                self.push(
                    self.key_line("intent", i, "target_kind"),
                    row,
                    LoadErrorKind::UnknownValue,
                    format!("`target_kind = \"{tk}\"` is outside its closed set"),
                );
            }
            if let Some(t) = it.target.as_deref().filter(|t| !t.is_empty())
                && self.intent(t).is_none()
            {
                self.push(
                    self.key_line("intent", i, "target"),
                    row,
                    LoadErrorKind::DanglingKey,
                    format!("`target = \"{t}\"` names no intent"),
                );
            }
            if !self.principal(&it.principal) {
                self.push(
                    self.key_line("intent", i, "principal"),
                    row,
                    LoadErrorKind::DanglingKey,
                    format!(
                        "`principal = \"{}\"` is not a `[[principal]]`",
                        it.principal
                    ),
                );
            }
            if is_date(&it.effective_date)
                && !self
                    .book
                    .periods
                    .iter()
                    .any(|p| p.contains(&it.effective_date))
            {
                self.push(
                    self.key_line("intent", i, "effective_date"),
                    row,
                    LoadErrorKind::UnknownPeriod,
                    format!(
                        "`effective_date = \"{}\"` falls in no declared period",
                        it.effective_date
                    ),
                );
            }
            if let Some(ev) = it.evidence.as_deref().filter(|e| !e.is_empty()) {
                let ok = match ev.strip_prefix("manual_assertion:") {
                    Some(code) => self
                        .reg
                        .reasons
                        .contains(&("manual_assertion".to_string(), code.to_string())),
                    None => self.document(ev).is_some(),
                };
                if !ok {
                    self.push(
                        self.key_line("intent", i, "evidence"),
                        row,
                        LoadErrorKind::DanglingKey,
                        format!(
                            "`evidence = \"{ev}\"` is neither a `[[document]]` nor manual_assertion:<a registered manual_assertion reason>"
                        ),
                    );
                }
            }
            if let Some(reason) = it.reason.as_deref().filter(|r| !r.is_empty())
                && !self
                    .reg
                    .reasons
                    .contains(&("supersession".to_string(), reason.to_string()))
            {
                self.push(
                    self.key_line("intent", i, "reason"),
                    row,
                    LoadErrorKind::DanglingKey,
                    format!("`reason = \"{reason}\"` is not a supersession reason"),
                );
            }
            if let Some(key) = &it.idempotency_key
                && key.len() > max_key
            {
                self.push(
                    self.key_line("intent", i, "idempotency_key"),
                    row,
                    LoadErrorKind::TooLong,
                    format!(
                        "the idempotency key is {} bytes; an authored key fits in {max_key} so A7c's per-cell suffix stays inside max_idempotency_key_bytes",
                        key.len()
                    ),
                );
            }
            if let Some(memo) = &it.memo
                && memo.len() > self.reg.max_memo_bytes
            {
                self.push(
                    self.key_line("intent", i, "memo"),
                    row,
                    LoadErrorKind::TooLong,
                    format!(
                        "the memo is {} bytes; max_memo_bytes is {}",
                        memo.len(),
                        self.reg.max_memo_bytes
                    ),
                );
            }
            for (field, label) in [
                ("source_entered_by", &it.source_entered_by),
                ("source_approved_by", &it.source_approved_by),
            ] {
                if let Some(l) = label
                    && !self.is_role(l)
                {
                    self.push(
                        self.key_line("intent", i, field),
                        row,
                        LoadErrorKind::DanglingKey,
                        format!("`{field} = \"{l}\"` is not a roles.toml label"),
                    );
                }
            }
            self.allocation(i, it);
        }
    }

    fn allocation(&mut self, i: usize, it: &IntentDef) {
        let row = Some(it.id.as_str());
        let any = it.allocation_law.is_some()
            || it.allocation_total.is_some()
            || it.allocation_targets.is_some()
            || it.allocation_source.is_some()
            || it.allocation_source_side.is_some();
        if !any {
            return;
        }
        match it.allocation_law.as_deref() {
            None => self.push(
                it.line,
                row,
                LoadErrorKind::MissingField,
                "an allocation intent names its `allocation_law`".into(),
            ),
            Some(law) if !self.reg.allocation_laws.contains(law) => self.push(
                self.key_line("intent", i, "allocation_law"),
                row,
                LoadErrorKind::UnknownValue,
                format!("`allocation_law = \"{law}\"` is not in allocation_laws.toml"),
            ),
            Some(_) => {}
        }
        match it.allocation_source.as_deref() {
            None => self.push(
                it.line,
                row,
                LoadErrorKind::MissingField,
                "an allocation intent names its `allocation_source` account".into(),
            ),
            Some(src) if self.account(src).is_none() => self.push(
                self.key_line("intent", i, "allocation_source"),
                row,
                LoadErrorKind::DanglingKey,
                format!("`allocation_source = \"{src}\"` is not an `[[account]]`"),
            ),
            Some(_) => {}
        }
        if let Some(total) = &it.allocation_total {
            let scale = self
                .reg
                .unit_scales
                .get(&self.book.book.base_unit)
                .copied()
                .unwrap_or(0);
            if let Err(e) = parse_amount(total, scale) {
                self.push(
                    self.key_line("intent", i, "allocation_total"),
                    row,
                    LoadErrorKind::WrongType,
                    format!("`allocation_total`: {e}"),
                );
            }
            if it.allocation_source_side.is_none() {
                self.push(
                    it.line,
                    row,
                    LoadErrorKind::MissingField,
                    "an explicit `allocation_total` needs `allocation_source_side` (debit or credit)"
                        .into(),
                );
            }
        }
        if let Some(side) = it.allocation_source_side.as_deref()
            && AllocationSide::parse(side).is_none()
        {
            self.push(
                self.key_line("intent", i, "allocation_source_side"),
                row,
                LoadErrorKind::UnknownValue,
                format!("`allocation_source_side = \"{side}\"` is debit or credit"),
            );
        }
        let targets = it.allocation_targets.as_deref().unwrap_or(&[]);
        if targets.is_empty() {
            self.push(
                it.line,
                row,
                LoadErrorKind::MissingField,
                "an allocation intent lists its `allocation_targets`".into(),
            );
        }
        for t in targets {
            if self.account(t).is_none() {
                self.push(
                    self.key_line("intent", i, "allocation_targets"),
                    row,
                    LoadErrorKind::DanglingKey,
                    format!("allocation target `{t}` is not an `[[account]]`"),
                );
            }
        }
    }

    /// Plan §3.2b: a documented entry's intent is named after its fact, a
    /// case Δ after its target.
    fn ids(&mut self) {
        let mut deltas: BTreeMap<&str, Vec<&IntentDef>> = BTreeMap::new();
        for it in &self.book.intents {
            if it.is_delta()
                && let Some(t) = it.target.as_deref()
            {
                deltas.entry(t).or_default().push(it);
            }
        }
        for (target, list) in &deltas {
            for (n, it) in list.iter().enumerate() {
                let want = if list.len() == 1 {
                    format!("delta-{target}")
                } else {
                    format!("delta-{target}-{}", n + 1)
                };
                if it.id != want {
                    self.push(
                        it.line,
                        Some(&it.id),
                        LoadErrorKind::BadId,
                        format!(
                            "a case Δ of `{target}` is `{want}` ({} Δ(s) of that target, numbered in file order)",
                            list.len()
                        ),
                    );
                }
            }
        }
        for it in &self.book.intents {
            if it.is_delta() {
                continue;
            }
            let documented = self.fact(&it.fact).is_some_and(|f| {
                matches!(
                    f.provenance,
                    Provenance::Sourced(_) | Provenance::Interpretation(_)
                )
            });
            if !documented {
                continue;
            }
            let ok = it.id == it.fact
                || it
                    .id
                    .strip_prefix(it.fact.as_str())
                    .is_some_and(|s| s.len() == 1 && s.bytes().all(|b| b.is_ascii_lowercase()));
            if !ok {
                self.push(
                    it.line,
                    Some(&it.id),
                    LoadErrorKind::BadId,
                    format!(
                        "the intent of documented entry `{}` is `{}` (or `{}` plus one letter, F6a/F6b)",
                        it.fact, it.fact, it.fact
                    ),
                );
            }
        }
    }

    fn legs(&mut self) {
        let mut by_intent: BTreeMap<&str, Vec<(usize, &LegDef)>> = BTreeMap::new();
        for (i, leg) in self.book.legs.iter().enumerate() {
            by_intent
                .entry(leg.intent.as_str())
                .or_default()
                .push((i, leg));
            let n = i + 1;
            if self.intent(&leg.intent).is_none() {
                self.push(
                    self.key_line("leg", i, "intent"),
                    None,
                    LoadErrorKind::DanglingKey,
                    format!("leg {n} names intent {}", leg.intent),
                );
            }
            if self.account(&leg.account).is_none() {
                self.push(
                    self.key_line("leg", i, "account"),
                    None,
                    LoadErrorKind::DanglingKey,
                    format!("leg {n} names account {}", leg.account),
                );
            }
            if let Some(p) = leg.party.as_deref().filter(|p| !p.is_empty())
                && !self.party(p)
            {
                self.push(
                    self.key_line("leg", i, "party"),
                    None,
                    LoadErrorKind::DanglingKey,
                    format!("leg {n} names party {p}, which is not a `[[party]]`"),
                );
            }
            if let Some(e) = leg.entity.as_deref().filter(|e| !e.is_empty())
                && !self.entity(e)
            {
                self.push(
                    self.key_line("leg", i, "entity"),
                    None,
                    LoadErrorKind::DanglingKey,
                    format!("leg {n} names entity {e}, which is not a `[book] entities` code"),
                );
            }
            match self.reg.unit_scales.get(&leg.unit).copied() {
                None => self.push(
                    self.key_line("leg", i, "unit"),
                    None,
                    LoadErrorKind::UnknownValue,
                    format!(
                        "leg {n}: `unit = \"{}\"` is not a registered unit",
                        leg.unit
                    ),
                ),
                Some(scale) => {
                    if let Err(e) = parse_amount(&leg.amount_literal, scale) {
                        self.push(
                            self.key_line("leg", i, "amount_literal"),
                            None,
                            LoadErrorKind::WrongType,
                            format!("leg {n}: {e}"),
                        );
                    } else if leg.amount_literal.starts_with('-') {
                        self.push(
                            self.key_line("leg", i, "amount_literal"),
                            None,
                            LoadErrorKind::WrongType,
                            format!("leg {n}: a leg carries no sign; `side` is its direction"),
                        );
                    }
                }
            }
            self.amount_rule(i, leg);
        }
        for it in &self.book.intents {
            let legs = by_intent.get(it.id.as_str()).cloned().unwrap_or_default();
            if legs.is_empty() {
                if !it.is_allocation() {
                    self.push(
                        it.line,
                        Some(&it.id),
                        LoadErrorKind::MissingField,
                        format!("intent {} has no `[[leg]]` rows", it.id),
                    );
                }
                continue;
            }
            let mut ordinals: Vec<i128> = legs.iter().map(|(_, l)| l.ordinal).collect();
            ordinals.sort_unstable();
            if ordinals.iter().zip(0..).any(|(o, want)| *o != want) {
                let (i, _) = legs[0];
                self.push(
                    self.key_line("leg", i, "ordinal"),
                    None,
                    LoadErrorKind::WrongType,
                    format!(
                        "intent {}'s leg ordinals are {ordinals:?}; they run 0, 1, … n − 1 (the kernel's cited-leg index)",
                        it.id
                    ),
                );
            }
            self.balance(it, &legs);
        }
    }

    fn amount_rule(&mut self, i: usize, leg: &LegDef) {
        let n = i + 1;
        let rule = leg.amount_rule.as_str();
        let line = self.key_line("leg", i, "amount_rule");
        if rule == "synthetic" {
            return;
        }
        if let Some(rest) = rule.strip_prefix("value:") {
            let ok = rest.split_once('#').is_some_and(|(fact, ord)| {
                ord.parse::<i128>().is_ok_and(|o| {
                    self.view
                        .values
                        .iter()
                        .any(|v| v.fact == fact && v.ordinal == o)
                })
            });
            if !ok {
                self.push(
                    line,
                    None,
                    LoadErrorKind::DanglingKey,
                    format!("leg {n}: `{rule}` names no `[[value]]` row (value:<fact>#<1-based ordinal>)"),
                );
            }
            return;
        }
        if let Some(class) = rule.strip_prefix("branch:") {
            if !self.book.branch_classes.iter().any(|b| b.id == class) {
                self.push(
                    line,
                    None,
                    LoadErrorKind::DanglingKey,
                    format!("leg {n}: `{rule}` names no `[[branch_class]]`"),
                );
            }
            return;
        }
        if let Some(name) = rule.strip_prefix("derived:") {
            if name == "negate" {
                self.negate(i, leg);
                return;
            }
            let derived = self
                .fact(name)
                .is_some_and(|f| matches!(f.provenance, Provenance::Derived(_)));
            if !derived {
                self.push(
                    line,
                    None,
                    LoadErrorKind::DanglingKey,
                    format!(
                        "leg {n}: `{rule}` names no derived fact (a computed amount names its derived fact; a bare rule name has no inputs to recompute)"
                    ),
                );
            }
            return;
        }
        self.push(
            line,
            None,
            LoadErrorKind::WrongType,
            format!(
                "leg {n}: `amount_rule = \"{rule}\"` is value:<fact>#<n>, derived:<fact>, derived:negate, branch:<class> or synthetic"
            ),
        );
    }

    /// `derived:negate`: on a case Δ only, the target's leg with the same
    /// ordinal, same account and unit, opposite side. The amount itself is
    /// K-DERIVE's (A3a).
    fn negate(&mut self, i: usize, leg: &LegDef) {
        let n = i + 1;
        let line = self.key_line("leg", i, "amount_rule");
        let Some(it) = self.intent(&leg.intent) else {
            return;
        };
        if !it.is_delta() {
            self.push(
                line,
                None,
                LoadErrorKind::UnknownValue,
                format!("leg {n}: derived:negate belongs to a case Δ (restates or revises)"),
            );
            return;
        }
        let Some(target) = it.target.as_deref() else {
            return;
        };
        let mirrored = self.book.legs.iter().any(|t| {
            t.intent == target
                && t.ordinal == leg.ordinal
                && t.account == leg.account
                && t.unit == leg.unit
                && t.side != leg.side
        });
        if !mirrored {
            self.push(
                line,
                None,
                LoadErrorKind::DanglingKey,
                format!(
                    "leg {n}: derived:negate needs {target}'s leg {} on account {} in {} on the opposite side",
                    leg.ordinal, leg.account, leg.unit
                ),
            );
        }
    }

    fn balance(&mut self, it: &IntentDef, legs: &[(usize, &LegDef)]) {
        let mut totals = UnitTotals::default();
        for (_, leg) in legs {
            let Some(scale) = self.reg.unit_scales.get(&leg.unit).copied() else {
                return;
            };
            let Ok(amount) = parse_amount(&leg.amount_literal, scale) else {
                return;
            };
            let Some(side) = Side::parse(&leg.side) else {
                return;
            };
            if let Err(e) = totals.add(&leg.unit, side == Side::Dr, amount) {
                self.push(
                    it.line,
                    Some(&it.id),
                    LoadErrorKind::WrongType,
                    format!("intent {} {}: {e}", it.id, leg.unit),
                );
                return;
            }
        }
        for (unit, dr, cr) in totals.unbalanced() {
            let scale = self.reg.unit_scales.get(unit).copied().unwrap_or(0);
            let gap = dr
                .checked_sub(cr)
                .and_then(i128::checked_abs)
                .map_or_else(|| "beyond i128".to_string(), |g| format_amount(g, scale));
            self.push(
                it.line,
                Some(&it.id),
                LoadErrorKind::Unbalanced,
                format!(
                    "intent {} {unit} Dr {} Cr {} gap {gap}",
                    it.id,
                    format_amount(dr, scale),
                    format_amount(cr, scale)
                ),
            );
        }
    }
}
