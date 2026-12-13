//! Canonical TOML document serialization for [`BookVariant`].

use fa_registry::toml::{Document, Table, Value as TomlValue};

use super::super::source::{put, put_opt, put_strs};
use super::BookVariant;

impl BookVariant {
    /// The file as the TOML subset's document (the canonical-bytes round trip).
    #[must_use]
    pub fn to_document(&self) -> Document {
        let mut doc = Document::default();
        let mut book = Table::new();
        put(&mut book, "variant", &self.book.variant);
        put(&mut book, "opening_date", &self.book.opening_date);
        put(&mut book, "calendar", &self.book.calendar);
        put(&mut book, "base_unit", &self.book.base_unit);
        put(&mut book, "posture", &self.book.posture);
        put_strs(&mut book, "entities", self.book.entities.as_deref());
        put_strs(
            &mut book,
            "entity_relations",
            self.book.entity_relations.as_deref(),
        );
        doc.tables.insert("book".into(), book);
        let mut array = |name: &str, rows: Vec<Table>| {
            if !rows.is_empty() {
                doc.arrays.insert(name.into(), rows);
            }
        };
        array(
            "period",
            self.periods
                .iter()
                .map(|p| {
                    let mut t = Table::new();
                    put(&mut t, "code", &p.code);
                    put(&mut t, "start", &p.start);
                    put(&mut t, "end", &p.end);
                    t.insert("fiscal_year".into(), TomlValue::Int(p.fiscal_year));
                    put(&mut t, "kind", &p.kind);
                    t
                })
                .collect(),
        );
        array(
            "principal",
            self.principals
                .iter()
                .map(|p| {
                    let mut t = Table::new();
                    put(&mut t, "label", &p.label);
                    put(&mut t, "profile", &p.profile);
                    put_strs(&mut t, "grants", Some(&p.grants));
                    t
                })
                .collect(),
        );
        array(
            "account",
            self.accounts
                .iter()
                .map(|a| {
                    let mut t = Table::new();
                    put(&mut t, "code", &a.code);
                    put(&mut t, "name_fact", &a.name_fact);
                    put(&mut t, "type", &a.account_type);
                    put_opt(&mut t, "role", a.role.as_deref());
                    put(&mut t, "opened", &a.opened);
                    put_opt(&mut t, "closed", a.closed.as_deref());
                    put_opt(&mut t, "role_map_rule", a.role_map_rule.as_deref());
                    t
                })
                .collect(),
        );
        array(
            "party",
            self.parties
                .iter()
                .map(|p| {
                    let mut t = Table::new();
                    put(&mut t, "id", &p.id);
                    put(&mut t, "label", &p.label);
                    put(&mut t, "kind", &p.kind);
                    put_strs(&mut t, "relations", p.relations_raw.as_deref());
                    t
                })
                .collect(),
        );
        array(
            "document",
            self.documents
                .iter()
                .map(|d| {
                    let mut t = Table::new();
                    put(&mut t, "id", &d.id);
                    put(&mut t, "stub_of", &d.stub_of);
                    put(&mut t, "grade", &d.grade);
                    put_opt(&mut t, "reviewed_by", d.reviewed_by.as_deref());
                    t
                })
                .collect(),
        );
        array(
            "intent",
            self.intents
                .iter()
                .map(|i| {
                    let mut t = Table::new();
                    put(&mut t, "id", &i.id);
                    put(&mut t, "fact", &i.fact);
                    put(&mut t, "class", &i.class);
                    put(&mut t, "principal", &i.principal);
                    put(&mut t, "effective_date", &i.effective_date);
                    for (k, v) in [
                        ("document_date", &i.document_date),
                        ("memo", &i.memo),
                        ("evidence", &i.evidence),
                        ("idempotency_key", &i.idempotency_key),
                        ("target", &i.target),
                        ("target_kind", &i.target_kind),
                        ("reason", &i.reason),
                        ("scenario", &i.scenario),
                        ("allocation_law", &i.allocation_law),
                        ("allocation_total", &i.allocation_total),
                        ("allocation_source", &i.allocation_source),
                        ("allocation_source_side", &i.allocation_source_side),
                        ("source_entered_by", &i.source_entered_by),
                        ("source_approved_by", &i.source_approved_by),
                    ] {
                        put_opt(&mut t, k, v.as_deref());
                    }
                    put_strs(
                        &mut t,
                        "allocation_targets",
                        i.allocation_targets.as_deref(),
                    );
                    t
                })
                .collect(),
        );
        array(
            "case",
            self.cases
                .iter()
                .map(|c| {
                    let mut t = Table::new();
                    put(&mut t, "id", &c.id);
                    put(&mut t, "kind", &c.kind);
                    put_strs(&mut t, "periods", Some(&c.periods));
                    put(&mut t, "determined_on", &c.determined_on);
                    put(&mut t, "authority", &c.authority);
                    put(&mut t, "disclosure", &c.disclosure);
                    put_strs(&mut t, "approvers", Some(&c.approvers));
                    put(&mut t, "poster", &c.poster);
                    t
                })
                .collect(),
        );
        array(
            "leg",
            self.legs
                .iter()
                .map(|l| {
                    let mut t = Table::new();
                    put(&mut t, "intent", &l.intent);
                    t.insert("ordinal".into(), TomlValue::Int(l.ordinal));
                    put(&mut t, "account", &l.account);
                    put(&mut t, "side", &l.side);
                    put(&mut t, "amount_literal", &l.amount_literal);
                    put(&mut t, "amount_rule", &l.amount_rule);
                    put(&mut t, "unit", &l.unit);
                    put_opt(&mut t, "party", l.party.as_deref());
                    put_opt(&mut t, "entity", l.entity.as_deref());
                    t
                })
                .collect(),
        );
        array(
            "step",
            self.steps
                .iter()
                .map(|s| {
                    let mut t = Table::new();
                    t.insert("seq".into(), TomlValue::Int(s.seq));
                    put(&mut t, "kind", &s.kind);
                    put(&mut t, "ref", &s.reference);
                    put_opt(&mut t, "known_at", s.known_at.as_deref());
                    put_opt(&mut t, "branch_class", s.branch_class.as_deref());
                    put_opt(&mut t, "principal", s.principal.as_deref());
                    put_strs(&mut t, "approvers", s.approvers.as_deref());
                    put_strs(&mut t, "params", s.params.as_deref());
                    put_opt(&mut t, "evidence", s.evidence.as_deref());
                    put_opt(&mut t, "asserts", s.asserts.as_deref());
                    put_opt(&mut t, "document", s.document.as_deref());
                    t
                })
                .collect(),
        );
        array(
            "branch_class",
            self.branch_classes
                .iter()
                .map(|b| {
                    let mut t = Table::new();
                    put(&mut t, "id", &b.id);
                    put(&mut t, "attribute", &b.attribute);
                    put(&mut t, "rule", &b.rule);
                    put_strs(&mut t, "values", Some(&b.values));
                    t
                })
                .collect(),
        );
        array(
            "default",
            self.defaults
                .iter()
                .map(|d| {
                    let mut t = Table::new();
                    put(&mut t, "attribute", &d.attribute);
                    put(&mut t, "rule", &d.rule);
                    put(&mut t, "rationale", &d.rationale);
                    t
                })
                .collect(),
        );
        array(
            "commingled_replay",
            self.commingled_replays
                .iter()
                .map(|replay| {
                    let mut t = Table::new();
                    put(&mut t, "id", &replay.id);
                    put(&mut t, "fact", &replay.fact);
                    put(&mut t, "published", &replay.published);
                    put(&mut t, "endpoint", replay.endpoint.as_str());
                    put(&mut t, "cash_account", &replay.cash_account);
                    put(&mut t, "offset_account", &replay.offset_account);
                    put(&mut t, "document", &replay.document);
                    t
                })
                .collect(),
        );
        array(
            "ledger_map",
            self.ledger_maps
                .iter()
                .map(|m| {
                    let mut t = Table::new();
                    put(&mut t, "source", &m.source);
                    put(&mut t, "account", &m.account);
                    put(&mut t, "book_account", &m.book_account);
                    put(&mut t, "party", &m.party);
                    put(&mut t, "cash_account", &m.cash_account);
                    put(&mut t, "transfer_account", &m.transfer_account);
                    put_strs(&mut t, "amount_columns", Some(&m.amount_columns));
                    t
                })
                .collect(),
        );
        array(
            "event",
            self.events
                .iter()
                .map(|e| {
                    let mut t = Table::new();
                    put(&mut t, "id", &e.id);
                    put(&mut t, "kind", &e.kind);
                    put(&mut t, "occurred_on", &e.occurred_on);
                    put_strs(&mut t, "evidence", Some(&e.evidence));
                    put_strs(&mut t, "participants", e.participants.as_deref());
                    put_opt(&mut t, "resource_label", e.resource_label.as_deref());
                    put_opt(
                        &mut t,
                        "resource_amount_literal",
                        e.resource_amount_literal.as_deref(),
                    );
                    put_opt(
                        &mut t,
                        "resource_amount_rule",
                        e.resource_amount_rule.as_deref(),
                    );
                    put_opt(&mut t, "resource_unit", e.resource_unit.as_deref());
                    t
                })
                .collect(),
        );
        array(
            "migration_import",
            self.migration_imports
                .iter()
                .map(|m| {
                    let mut t = Table::new();
                    put(&mut t, "id", &m.id);
                    t.insert("run".into(), TomlValue::Int(m.run));
                    put(&mut t, "source", &m.source);
                    put(&mut t, "format", &m.format);
                    put_strs(&mut t, "account_map", Some(&m.account_map));
                    put_opt(&mut t, "column_map", m.column_map.as_deref());
                    put_opt(&mut t, "default_unit", m.default_unit.as_deref());
                    put_strs(&mut t, "entry_periods", m.entry_periods.as_deref());
                    t
                })
                .collect(),
        );
        doc
    }
}
