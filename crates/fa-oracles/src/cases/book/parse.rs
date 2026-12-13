//! TOML row parsing for `books/<stem>.toml` (`Parser` and relation grammar).

use std::collections::BTreeSet;

use fa_registry::toml::{Document, Table};

use super::super::commingled::Endpoint;
use super::super::error::{LoadError, LoadErrorKind};
use super::super::fields::{Row, is_date};
use super::super::rows::row_line;
use super::{
    AccountDef, BookHeader, BranchAttribute, BranchClassDef, CaseDef, CommingledReplayDef,
    DefaultDef, DocumentDef, EntityRelation, EventDef, EventKind, IntentDef, LedgerMapDef, LegDef,
    MigrationImportDef, PartyDef, PartyKind, PeriodDef, PeriodKind, Posture, PrincipalDef,
    Registries, Relation, RelationKind, RestatementKind, Side, StepDef, StepKind, VariantKind,
};

pub(super) struct Parser<'a, 'e> {
    pub(super) path: &'a str,
    pub(super) text: &'a str,
    pub(super) doc: &'a Document,
    pub(super) errs: &'e mut Vec<LoadError>,
}

impl<'a> Parser<'a, '_> {
    fn rows(&self, array: &str) -> &'a [Table] {
        self.doc.arrays.get(array).map(Vec::as_slice).unwrap_or(&[])
    }

    fn row(&self, array: &str, i: usize, table: &'a Table) -> Row<'a> {
        Row::new(self.path, row_line(self.text, array, i), table)
    }

    pub(super) fn book(&mut self, reg: &Registries, stem: &str) -> Option<BookHeader> {
        let Some(table) = self.doc.tables.get("book") else {
            self.errs.push(LoadError {
                file: self.path.to_string(),
                line: None,
                kind: LoadErrorKind::MissingField,
                row: None,
                detail: "the `[book]` table is required".into(),
            });
            return None;
        };
        let line = self
            .text
            .lines()
            .position(|l| l.trim() == "[book]")
            .map(|n| n + 1);
        let mut r = Row::new(self.path, line, table);
        let errs = &mut *self.errs;
        let variant = r.req_str("variant", errs);
        let opening_date = r.req_str("opening_date", errs);
        let calendar = r.req_str("calendar", errs);
        let base_unit = r.req_str("base_unit", errs);
        let posture = r.req_str("posture", errs);
        let entities = r.opt_strs("entities", errs);
        let entity_relations = r.opt_strs("entity_relations", errs);
        r.finish(&[], " in `[book]`", errs);
        if variant != stem {
            errs.push(r.err(
                LoadErrorKind::BadStem,
                format!("`variant = \"{variant}\"` differs from the file's stem `{stem}`"),
            ));
        }
        if !is_date(&opening_date) {
            errs.push(r.err(
                LoadErrorKind::WrongType,
                "`opening_date` is a YYYY-MM-DD date",
            ));
        }
        if calendar != "custom" {
            errs.push(r.err(
                LoadErrorKind::UnknownValue,
                format!("`calendar = \"{calendar}\"`: case books use the `custom` calendar"),
            ));
        }
        if !reg.unit_scales.contains_key(&base_unit) {
            errs.push(r.err(
                LoadErrorKind::UnknownValue,
                format!("`base_unit = \"{base_unit}\"` is not a registered unit"),
            ));
        }
        if Posture::parse(&posture).is_none() {
            errs.push(r.err(
                LoadErrorKind::UnknownValue,
                format!("`posture = \"{posture}\"` is outside its closed set"),
            ));
        }
        let mut codes = BTreeSet::new();
        for token in entities.iter().flatten() {
            let code = token.split_once(':').map_or(token.as_str(), |(c, _)| c);
            if !is_word(code) {
                errs.push(r.err(
                    LoadErrorKind::WrongType,
                    format!("entity `{token}` is not `<code>[:<name>]`"),
                ));
            } else if !codes.insert(code.to_string()) {
                errs.push(r.err(
                    LoadErrorKind::DuplicateLabel,
                    format!("entity code `{code}` is declared twice"),
                ));
            }
        }
        let mut relations = Vec::new();
        for token in entity_relations.iter().flatten() {
            let Some((from, rest)) = token.split_once('|') else {
                errs.push(r.err(
                    LoadErrorKind::WrongType,
                    format!("entity relation `{token}` is not `<from>|<kind>:<to>;…`"),
                ));
                continue;
            };
            match parse_relation(rest, reg) {
                Ok(rel) => {
                    for end in [from, rel.to.as_str()] {
                        if !codes.contains(end) {
                            errs.push(r.err(
                                LoadErrorKind::DanglingKey,
                                format!(
                                    "entity relation `{token}` names `{end}`, which is not a `[book] entities` code"
                                ),
                            ));
                        }
                    }
                    if from == rel.to {
                        errs.push(r.err(
                            LoadErrorKind::WrongType,
                            format!("entity relation `{token}` joins an entity to itself"),
                        ));
                    }
                    if rel.kind == RelationKind::Owns
                        && !rel
                            .pct
                            .is_some_and(|(num, den)| den == 10_000 && num <= 10_000)
                    {
                        errs.push(r.err(
                            LoadErrorKind::UnknownValue,
                            format!(
                                "entity relation `{token}`: an owns stake is whole basis points, `pct=<bps>/10000` (fa consolidate refuses any other, FA-REF-194)"
                            ),
                        ));
                    }
                    relations.push(EntityRelation {
                        from: from.to_string(),
                        relation: rel,
                    });
                }
                Err((kind, detail)) => {
                    errs.push(r.err(kind, format!("entity relation `{token}`: {detail}")));
                }
            }
        }
        Some(BookHeader {
            variant,
            opening_date,
            calendar,
            base_unit,
            posture,
            entities,
            entity_relations,
            relations,
        })
    }

    pub(super) fn periods(&mut self) -> Vec<PeriodDef> {
        let mut out = Vec::new();
        for (i, t) in self.rows("period").iter().enumerate() {
            let mut r = self.row("period", i, t);
            let errs = &mut *self.errs;
            let code = r.req_str("code", errs);
            let start = r.req_str("start", errs);
            let end = r.req_str("end", errs);
            let fiscal_year = r.req_int("fiscal_year", errs);
            let kind = r.req_str("kind", errs);
            r.finish(&[], " in `[[period]]`", errs);
            if !is_date(&start) || !is_date(&end) || start > end {
                errs.push(r.err(
                    LoadErrorKind::WrongType,
                    "`start` and `end` are YYYY-MM-DD dates with start ≤ end",
                ));
            }
            if PeriodKind::parse(&kind).is_none() {
                errs.push(r.err(
                    LoadErrorKind::UnknownValue,
                    format!("`kind = \"{kind}\"` is not a period kind"),
                ));
            }
            out.push(PeriodDef {
                code,
                start,
                end,
                fiscal_year,
                kind,
                line: r.line(),
            });
        }
        out
    }

    pub(super) fn principals(&mut self) -> Vec<PrincipalDef> {
        let mut out = Vec::new();
        for (i, t) in self.rows("principal").iter().enumerate() {
            let mut r = self.row("principal", i, t);
            let errs = &mut *self.errs;
            let label = r.req_str("label", errs);
            let profile = r.req_str("profile", errs);
            let grants = r.req_strs("grants", errs);
            r.finish(&[], " in `[[principal]]`", errs);
            out.push(PrincipalDef {
                label,
                profile,
                grants,
                line: r.line(),
            });
        }
        out
    }

    pub(super) fn accounts(&mut self) -> Vec<AccountDef> {
        let mut out = Vec::new();
        for (i, t) in self.rows("account").iter().enumerate() {
            let mut r = self.row("account", i, t);
            let errs = &mut *self.errs;
            let code = r.req_str("code", errs);
            let name_fact = r.req_str("name_fact", errs);
            let account_type = r.req_str("type", errs);
            let role = r.opt_str("role", errs);
            let opened = r.req_str("opened", errs);
            let closed = r.opt_str("closed", errs);
            let role_map_rule = r.opt_str("role_map_rule", errs);
            r.finish(&[], " in `[[account]]`", errs);
            if !is_date(&opened)
                || closed
                    .as_deref()
                    .is_some_and(|c| !c.is_empty() && !is_date(c))
            {
                errs.push(r.err(
                    LoadErrorKind::WrongType,
                    "`opened` (and a non-empty `closed`) are YYYY-MM-DD dates",
                ));
            } else if closed
                .as_deref()
                .is_some_and(|c| !c.is_empty() && c < opened.as_str())
            {
                errs.push(r.err(LoadErrorKind::WrongType, "`closed` cannot precede `opened`"));
            }
            out.push(AccountDef {
                code,
                name_fact,
                account_type,
                role,
                opened,
                closed,
                role_map_rule,
                line: r.line(),
            });
        }
        out
    }

    pub(super) fn parties(&mut self, reg: &Registries) -> Vec<PartyDef> {
        let mut out = Vec::new();
        for (i, t) in self.rows("party").iter().enumerate() {
            let mut r = self.row("party", i, t);
            let errs = &mut *self.errs;
            let id = r.req_str("id", errs);
            let label = r.req_str("label", errs);
            let kind = r.req_str("kind", errs);
            let relations_raw = r.opt_strs("relations", errs);
            r.finish(&[], " in `[[party]]`", errs);
            if PartyKind::parse(&kind).is_none() {
                errs.push(r.err(
                    LoadErrorKind::UnknownValue,
                    format!("`kind = \"{kind}\"` is not a party kind `fa party add` accepts"),
                ));
            }
            let mut relations = Vec::new();
            for token in relations_raw.iter().flatten() {
                match parse_relation(token, reg) {
                    Ok(rel) => {
                        if rel.kind == RelationKind::Owns && rel.pct.is_none() {
                            errs.push(r.err(
                                LoadErrorKind::MissingField,
                                format!(
                                    "relation `{token}`: an owns edge needs `;pct=<num>/<den>`"
                                ),
                            ));
                        }
                        relations.push(rel);
                    }
                    Err((k, detail)) => {
                        errs.push(r.err(k, format!("relation `{token}`: {detail}")))
                    }
                }
            }
            out.push(PartyDef {
                id,
                label,
                kind,
                relations_raw,
                relations,
                line: r.line(),
            });
        }
        out
    }

    pub(super) fn documents(&mut self) -> Vec<DocumentDef> {
        let mut out = Vec::new();
        for (i, t) in self.rows("document").iter().enumerate() {
            let mut r = self.row("document", i, t);
            let errs = &mut *self.errs;
            let id = r.req_str("id", errs);
            let stub_of = r.req_str("stub_of", errs);
            let grade = r.req_str("grade", errs);
            let reviewed_by = r.opt_str("reviewed_by", errs);
            r.finish(&[], " in `[[document]]`", errs);
            out.push(DocumentDef {
                id,
                stub_of,
                grade,
                reviewed_by,
                line: r.line(),
            });
        }
        out
    }

    pub(super) fn intents(&mut self, kind: VariantKind) -> Vec<IntentDef> {
        let mut out = Vec::new();
        for (i, t) in self.rows("intent").iter().enumerate() {
            let mut r = self.row("intent", i, t);
            let errs = &mut *self.errs;
            let id = r.req_str("id", errs);
            let fact = r.req_str("fact", errs);
            let class = r.req_str("class", errs);
            let principal = r.req_str("principal", errs);
            let effective_date = r.req_str("effective_date", errs);
            let document_date = r.opt_str("document_date", errs);
            let memo = r.opt_str("memo", errs);
            let evidence = r.opt_str("evidence", errs);
            let idempotency_key = r.opt_str("idempotency_key", errs);
            let target = r.opt_str("target", errs);
            let target_kind = r.opt_str("target_kind", errs);
            let reason = r.opt_str("reason", errs);
            let scenario = r.opt_str("scenario", errs);
            let allocation_law = r.opt_str("allocation_law", errs);
            let allocation_total = r.opt_str("allocation_total", errs);
            let allocation_targets = r.opt_strs("allocation_targets", errs);
            let allocation_source = r.opt_str("allocation_source", errs);
            let allocation_source_side = r.opt_str("allocation_source_side", errs);
            let (source_entered_by, source_approved_by) = if kind == VariantKind::Migration {
                (
                    r.opt_str("source_entered_by", errs),
                    r.opt_str("source_approved_by", errs),
                )
            } else {
                (None, None)
            };
            let context = if kind == VariantKind::Migration {
                " in `[[intent]]`"
            } else {
                " in `[[intent]]` (legacy attribution belongs to a migration stem; recorded time is never authored)"
            };
            r.finish(&[], context, errs);
            if !is_date(&effective_date)
                || document_date
                    .as_deref()
                    .is_some_and(|d| !d.is_empty() && !is_date(d))
            {
                errs.push(r.err(
                    LoadErrorKind::WrongType,
                    "`effective_date` (and a non-empty `document_date`) are YYYY-MM-DD dates",
                ));
            }
            out.push(IntentDef {
                id,
                fact,
                class,
                principal,
                effective_date,
                document_date,
                memo,
                evidence,
                idempotency_key,
                target,
                target_kind,
                reason,
                scenario,
                allocation_law,
                allocation_total,
                allocation_targets,
                allocation_source,
                allocation_source_side,
                source_entered_by,
                source_approved_by,
                line: r.line(),
            });
        }
        out
    }

    pub(super) fn cases(&mut self) -> Vec<CaseDef> {
        let mut out = Vec::new();
        for (i, t) in self.rows("case").iter().enumerate() {
            let mut r = self.row("case", i, t);
            let errs = &mut *self.errs;
            let id = r.req_str("id", errs);
            let kind = r.req_str("kind", errs);
            let periods = r.req_strs("periods", errs);
            let determined_on = r.req_str("determined_on", errs);
            let authority = r.req_str("authority", errs);
            let disclosure = r.req_str("disclosure", errs);
            let approvers = r.req_strs("approvers", errs);
            let poster = r.req_str("poster", errs);
            r.finish(&[], " in `[[case]]`", errs);
            if RestatementKind::parse(&kind).is_none() {
                errs.push(r.err(
                    LoadErrorKind::UnknownValue,
                    format!("`kind = \"{kind}\"` is not a case kind `fa case open` accepts"),
                ));
            }
            out.push(CaseDef {
                id,
                kind,
                periods,
                determined_on,
                authority,
                disclosure,
                approvers,
                poster,
                line: r.line(),
            });
        }
        out
    }

    pub(super) fn legs(&mut self) -> Vec<LegDef> {
        let mut out = Vec::new();
        for (i, t) in self.rows("leg").iter().enumerate() {
            let mut r = self.row("leg", i, t);
            let errs = &mut *self.errs;
            let intent = r.req_str("intent", errs);
            let ordinal = r.req_int("ordinal", errs);
            let account = r.req_str("account", errs);
            let side = r.req_str("side", errs);
            let amount_literal = r.req_str("amount_literal", errs);
            let amount_rule = r.req_str("amount_rule", errs);
            let unit = r.req_str("unit", errs);
            let party = r.opt_str("party", errs);
            let entity = r.opt_str("entity", errs);
            r.finish(&[], " in `[[leg]]`", errs);
            if Side::parse(&side).is_none() {
                errs.push(r.err(
                    LoadErrorKind::UnknownValue,
                    format!("`side = \"{side}\"` is `Dr` or `Cr`"),
                ));
            }
            out.push(LegDef {
                intent,
                ordinal,
                account,
                side,
                amount_literal,
                amount_rule,
                unit,
                party,
                entity,
                line: r.line(),
            });
        }
        out
    }

    pub(super) fn steps(&mut self) -> Vec<StepDef> {
        let mut out = Vec::new();
        for (i, t) in self.rows("step").iter().enumerate() {
            let mut r = self.row("step", i, t);
            let errs = &mut *self.errs;
            let seq = r.req_int("seq", errs);
            let kind = r.req_str("kind", errs);
            let reference = r.req_str("ref", errs);
            let known_at = r.opt_str("known_at", errs);
            let branch_class = r.opt_str("branch_class", errs);
            let principal = r.opt_str("principal", errs);
            let approvers = r.opt_strs("approvers", errs);
            let params = r.opt_strs("params", errs);
            let evidence = r.opt_str("evidence", errs);
            let asserts = r.opt_str("asserts", errs);
            let document = r.opt_str("document", errs);
            r.finish(&[], " in `[[step]]`", errs);
            if StepKind::parse(&kind).is_none() {
                errs.push(r.err(
                    LoadErrorKind::UnknownValue,
                    format!("`kind = \"{kind}\"` is not a step kind"),
                ));
            }
            out.push(StepDef {
                seq,
                kind,
                reference,
                known_at,
                branch_class,
                principal,
                approvers,
                params,
                evidence,
                asserts,
                document,
                line: r.line(),
            });
        }
        out
    }

    pub(super) fn branch_classes(&mut self) -> Vec<BranchClassDef> {
        let mut out = Vec::new();
        for (i, t) in self.rows("branch_class").iter().enumerate() {
            let mut r = self.row("branch_class", i, t);
            let errs = &mut *self.errs;
            let id = r.req_str("id", errs);
            let attribute = r.req_str("attribute", errs);
            let rule = r.req_str("rule", errs);
            let values = r.req_strs("values", errs);
            r.finish(&[], " in `[[branch_class]]`", errs);
            if BranchAttribute::parse(&attribute).is_none() {
                errs.push(r.err(
                    LoadErrorKind::UnknownValue,
                    format!("`attribute = \"{attribute}\"` is outside the §2.6 enum"),
                ));
            }
            if values.is_empty() {
                errs.push(r.err(
                    LoadErrorKind::MissingField,
                    "a branch class lists its values",
                ));
            }
            out.push(BranchClassDef {
                id,
                attribute,
                rule,
                values,
                line: r.line(),
            });
        }
        out
    }

    pub(super) fn defaults(&mut self) -> Vec<DefaultDef> {
        let mut out = Vec::new();
        for (i, t) in self.rows("default").iter().enumerate() {
            let mut r = self.row("default", i, t);
            let errs = &mut *self.errs;
            let attribute = r.req_str("attribute", errs);
            let rule = r.req_str("rule", errs);
            let rationale = r.req_str("rationale", errs);
            r.finish(&[], " in `[[default]]`", errs);
            out.push(DefaultDef {
                attribute,
                rule,
                rationale,
                line: r.line(),
            });
        }
        out
    }

    pub(super) fn ledger_maps(&mut self) -> Vec<LedgerMapDef> {
        let mut out = Vec::new();
        for (i, t) in self.rows("ledger_map").iter().enumerate() {
            let mut r = self.row("ledger_map", i, t);
            let errs = &mut *self.errs;
            let source = r.req_str("source", errs);
            let account = r.req_str("account", errs);
            let book_account = r.req_str("book_account", errs);
            let party = r.req_str("party", errs);
            let cash_account = r.req_str("cash_account", errs);
            let transfer_account = r.req_str("transfer_account", errs);
            let amount_columns = r.req_strs("amount_columns", errs);
            r.finish(&[], " in `[[ledger_map]]`", errs);
            out.push(LedgerMapDef {
                source,
                account,
                book_account,
                party,
                cash_account,
                transfer_account,
                amount_columns,
                line: r.line(),
            });
        }
        out
    }

    pub(super) fn commingled_replays(&mut self) -> Vec<CommingledReplayDef> {
        let mut out = Vec::new();
        for (index, table) in self.rows("commingled_replay").iter().enumerate() {
            let mut row = self.row("commingled_replay", index, table);
            let errs = &mut *self.errs;
            let id = row.req_str("id", errs);
            let fact = row.req_str("fact", errs);
            let published = row.req_str("published", errs);
            let endpoint = row.req_str("endpoint", errs);
            let cash_account = row.req_str("cash_account", errs);
            let offset_account = row.req_str("offset_account", errs);
            let document = row.req_str("document", errs);
            row.finish(&[], " in `[[commingled_replay]]`", errs);
            let Some(endpoint) = Endpoint::parse(&endpoint) else {
                errs.push(LoadError {
                    file: self.path.into(),
                    line: row.line(),
                    kind: LoadErrorKind::UnknownValue,
                    row: Some(id),
                    detail: "endpoint must be schedule-debit or trustee-debit".into(),
                });
                continue;
            };
            out.push(CommingledReplayDef {
                id,
                fact,
                published,
                endpoint,
                cash_account,
                offset_account,
                document,
                line: row.line(),
            });
        }
        out
    }

    pub(super) fn events(&mut self) -> Vec<EventDef> {
        let mut out = Vec::new();
        for (i, t) in self.rows("event").iter().enumerate() {
            let mut r = self.row("event", i, t);
            let errs = &mut *self.errs;
            let id = r.req_str("id", errs);
            let kind = r.req_str("kind", errs);
            let occurred_on = r.req_str("occurred_on", errs);
            let evidence = r.req_strs("evidence", errs);
            let participants = r.opt_strs("participants", errs);
            let resource_label = r.opt_str("resource_label", errs);
            let resource_amount_literal = r.opt_str("resource_amount_literal", errs);
            let resource_amount_rule = r.opt_str("resource_amount_rule", errs);
            let resource_unit = r.opt_str("resource_unit", errs);
            r.finish(&[], " in `[[event]]`", errs);
            if EventKind::parse(&kind).is_none() {
                errs.push(r.err(
                    LoadErrorKind::UnknownValue,
                    format!("`kind = \"{kind}\"` is not a kind `fa event record` accepts"),
                ));
            }
            if !is_date(&occurred_on) {
                errs.push(r.err(
                    LoadErrorKind::WrongType,
                    "`occurred_on` is a YYYY-MM-DD date",
                ));
            }
            out.push(EventDef {
                id,
                kind,
                occurred_on,
                evidence,
                participants,
                resource_label,
                resource_amount_literal,
                resource_amount_rule,
                resource_unit,
                line: r.line(),
            });
        }
        out
    }

    pub(super) fn migration_imports(&mut self) -> Vec<MigrationImportDef> {
        let mut out = Vec::new();
        for (i, t) in self.rows("migration_import").iter().enumerate() {
            let mut r = self.row("migration_import", i, t);
            let errs = &mut *self.errs;
            let id = r.req_str("id", errs);
            let run = r.req_int("run", errs);
            let source = r.req_str("source", errs);
            let format = r.req_str("format", errs);
            let account_map = r.req_strs("account_map", errs);
            let column_map = r.opt_str("column_map", errs);
            let default_unit = r.opt_str("default_unit", errs);
            let entry_periods = r.opt_strs("entry_periods", errs);
            r.finish(&[], " in `[[migration_import]]`", errs);
            out.push(MigrationImportDef {
                id,
                run,
                source,
                format,
                account_map,
                column_map,
                default_unit,
                entry_periods,
                line: r.line(),
            });
        }
        out
    }
}

/// Letters, digits, `_` and `-`.
pub(super) fn is_word(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// One relation token after its `from` part: `<kind>:<to>;basis=<code>;
/// valid_from=<date>[;valid_to=<date>][;pct=<num>/<den>]`.
fn parse_relation(token: &str, reg: &Registries) -> Result<Relation, (LoadErrorKind, String)> {
    let mut parts = token.split(';');
    let head = parts.next().unwrap_or_default();
    let (kind_raw, to) = head.split_once(':').ok_or((
        LoadErrorKind::WrongType,
        "expected `<kind>:<to>` first".to_string(),
    ))?;
    let kind = RelationKind::parse(kind_raw).ok_or((
        LoadErrorKind::UnknownValue,
        format!("`{kind_raw}` is owns, controls or related"),
    ))?;
    if to.is_empty() {
        return Err((
            LoadErrorKind::WrongType,
            "the relation names no party".into(),
        ));
    }
    let (mut basis, mut valid_from, mut valid_to, mut pct) = (None, None, None, None);
    for part in parts {
        let (k, v) = part.split_once('=').ok_or((
            LoadErrorKind::WrongType,
            format!("`{part}` is not `<key>=<value>`"),
        ))?;
        match k {
            "basis" => {
                if basis.replace(v.to_string()).is_some() {
                    return Err((
                        LoadErrorKind::DuplicateLabel,
                        "duplicate relation key `basis`".into(),
                    ));
                }
            }
            "valid_from" => {
                if valid_from.replace(v.to_string()).is_some() {
                    return Err((
                        LoadErrorKind::DuplicateLabel,
                        "duplicate relation key `valid_from`".into(),
                    ));
                }
            }
            "valid_to" => {
                if valid_to.replace(v.to_string()).is_some() {
                    return Err((
                        LoadErrorKind::DuplicateLabel,
                        "duplicate relation key `valid_to`".into(),
                    ));
                }
            }
            "pct" => {
                let parsed = v
                    .split_once('/')
                    .and_then(|(n, d)| Some((n.parse::<u128>().ok()?, d.parse::<u128>().ok()?)))
                    .filter(|(_, d)| *d > 0);
                let parsed = parsed.ok_or((
                    LoadErrorKind::WrongType,
                    format!("`pct={v}` is not `<num>/<den>`"),
                ))?;
                if pct.replace(parsed).is_some() {
                    return Err((
                        LoadErrorKind::DuplicateLabel,
                        "duplicate relation key `pct`".into(),
                    ));
                }
            }
            other => {
                return Err((
                    LoadErrorKind::WrongType,
                    format!("unknown relation key `{other}`"),
                ));
            }
        }
    }
    let basis = basis.ok_or((
        LoadErrorKind::MissingField,
        "`basis=<code>` is required (fa party relate --basis)".to_string(),
    ))?;
    let valid_from = valid_from.ok_or((
        LoadErrorKind::MissingField,
        "`valid_from=<date>` is required (fa party relate --valid-from)".to_string(),
    ))?;
    if !reg.bases.contains(&basis) {
        return Err((
            LoadErrorKind::UnknownValue,
            format!("basis `{basis}` is not in relationship_bases.toml"),
        ));
    }
    if !is_date(&valid_from) || valid_to.as_deref().is_some_and(|d| !is_date(d)) {
        return Err((
            LoadErrorKind::WrongType,
            "`valid_from` and `valid_to` are YYYY-MM-DD dates".into(),
        ));
    }
    if valid_to
        .as_deref()
        .is_some_and(|to| to < valid_from.as_str())
    {
        return Err((
            LoadErrorKind::WrongType,
            "`valid_to` cannot precede `valid_from`".into(),
        ));
    }
    Ok(Relation {
        kind,
        to: to.to_string(),
        basis,
        valid_from,
        valid_to,
        pct,
    })
}
