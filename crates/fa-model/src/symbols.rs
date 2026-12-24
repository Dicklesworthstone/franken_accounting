//! The frozen symbol table (plan §4.1 "Symbols", Appendix H R-SYM).
//!
//! The substrate has no symbol catalog: the host supplies label, property-key
//! and relation ids and a `GraphSymbolResolver` for GQL text. The table lives
//! in `registries/symbols.toml`; this module is its compiled form, and the
//! `code_table_matches_registry` test is the gate that keeps the two equal in
//! both directions. Ids are additive-only: a released id is never renumbered
//! or reused.

use std::collections::BTreeMap;

use fgdb_crypto::{Digest, Hasher};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_gql::{GraphSymbol, GraphSymbolKind, GraphSymbolResolver, ReverseSymbolCatalog};

macro_rules! symbols {
    ($modname:ident, $idty:ident, [ $( ($konst:ident, $name:literal, $id:literal) ),* $(,)? ]) => {
        pub mod $modname {
            use fgdb_delta_types::$idty;
            $( pub const $konst: $idty = $idty($id); )*
            /// Every symbol of this kind as `(name, id)`, in registry order.
            pub const ALL: &[(&str, u64)] = &[ $( ($name, $id) ),* ];
        }
    };
}

symbols!(
    label,
    LabelId,
    [
        (BOOK, "Book", 1),
        (LEGAL_ENTITY, "LegalEntity", 2),
        (ACCOUNT, "Account", 3),
        (DIMENSION, "Dimension", 4),
        (DIMENSION_VALUE, "DimensionValue", 5),
        (UNIT, "Unit", 6),
        (FISCAL_CALENDAR, "FiscalCalendar", 7),
        (PERIOD, "Period", 8),
        (ENTRY, "Entry", 9),
        (LEG, "Leg", 10),
        (REGISTER, "Register", 11),
        (PARTY, "Party", 12),
        (INSTRUMENT, "Instrument", 13),
        (EVENT, "Event", 14),
        (SUBLEDGER, "Subledger", 15),
        (DOCUMENT, "Document", 16),
        (ATTESTATION, "Attestation", 17),
        (APPROVAL, "Approval", 18),
        (PRINCIPAL, "Principal", 19),
        (EXTERNAL_ID, "ExternalId", 20),
        (RESTATEMENT_CASE, "RestatementCase", 21),
        (DRAFT_SET, "DraftSet", 22),
        (CLOSE_RUN, "CloseRun", 23),
        (FINDING, "Finding", 24),
        (CERTIFICATE, "Certificate", 25),
        (TIME_EVIDENCE, "TimeEvidence", 26),
        (LIMIT_CELL, "LimitCell", 27),
        (MIGRATION_RUN, "MigrationRun", 28),
        (STATEMENT_ISSUANCE, "StatementIssuance", 29),
        (ENGAGEMENT, "Engagement", 30),
        (ACCUMULATOR_STATE, "AccumulatorState", 31),
        (SUPPLEMENTAL_EVIDENCE, "SupplementalEvidence", 34),
        (REVERSAL_SCHEDULE, "ReversalSchedule", 35),
        (IMPORT_RECEIPT, "ImportReceipt", 36),
        (CUSTODY_TRANSFER, "CustodyTransfer", 37),
        (REDACTED_VIEW, "RedactedView", 38),
        (LEGAL_HOLD_CELL, "LegalHoldCell", 39),
        (TRANSPARENCY_CHECKPOINT, "TransparencyCheckpoint", 40),
        (REGISTER_STATE, "RegisterState", 41),
        (INTENT_OUTCOME, "IntentOutcome", 42),
        (SCENARIO, "Scenario", 43),
        (BANK_STATEMENT_LINK, "BankStatementLink", 44),
        (USAGE_CELL, "UsageCell", 45),
        (USAGE_DEBIT, "UsageDebit", 46),
        (BANK_MATCH, "BankMatch", 47),
        (BANK_MATCHED_LEG, "BankMatchedLeg", 48),
        (BANK_UNMATCH, "BankUnmatch", 49),
        (PRODUCTION_PROFILE, "ProductionProfile", 50),
        (BATES_RANGE, "BatesRange", 51),
        (ACCESS_EVENT, "AccessEvent", 52),
        (PROPOSED_ADJUSTMENT, "ProposedAdjustment", 53),
        (RECURRING_SCHEDULE, "RecurringSchedule", 54),
        (EXTERNAL_SUBLEDGER_BATCH, "ExternalSubledgerBatch", 55),
        (RULE_VERSION, "RuleVersion", 56),
        (RULE_NAME, "RuleName", 57),
        (REGISTER_CHECKPOINT, "RegisterCheckpoint", 58),
        (STATEMENT_DEFINITION, "StatementDefinition", 59),
        (LOT_POLICY, "LotPolicy", 60),
        (ASSET_SCHEDULE, "AssetSchedule", 61),
        (CLOSE_TASK, "CloseTask", 62),
        (MIGRATION_RUN_FRAGMENT, "MigrationRunFragment", 63),
        (MIGRATION_SOURCE, "MigrationSource", 64),
        (MIGRATION_SOURCE_FRAGMENT, "MigrationSourceFragment", 65),
        (ENTRY_FRAGMENT, "EntryFragment", 66),
        (DIMENSION_CONSTRAINT, "DimensionConstraint", 67),
        (RULE_NO_ENTRY, "RuleNoEntry", 68),
    ]
);

symbols!(
    property,
    PropertyKeyId,
    [
        (FA_PAYLOAD, "_fa_payload", 1),
        (FA_DIGEST, "_fa_digest", 2),
        (FA_GRAPH, "_fa_graph", 3),
        (FA_EFFECTIVE_DAY, "_fa_effective_day", 4),
        (BOOK_ID, "book_id", 5),
        (CLASS, "class", 6),
        (IDEMPOTENCY_KEY, "idempotency_key", 7),
        (CODE, "code", 8),
        (NAME, "name", 9),
        (ACCOUNT_TYPE, "account_type", 10),
        (NORMAL_BALANCE, "normal_balance", 11),
        (POSTING, "posting", 12),
        (UNIT_POLICY, "unit_policy", 13),
        (SIDE, "side", 14),
        (ACCOUNT_REF, "account_ref", 15),
        (UNIT_ID, "unit_id", 16),
        (AMOUNT, "amount", 17),
        (AMOUNT_BYTES, "amount_bytes", 18),
        (ORDINAL, "ordinal", 19),
        (STATE, "state", 20),
        (FISCAL_YEAR, "fiscal_year", 21),
        (PERIOD_START, "period_start", 22),
        (PERIOD_END, "period_end", 23),
        (PERIOD_KIND, "period_kind", 24),
        (SCALE, "scale", 25),
        (VERSION, "version", 26),
        (FA_FOLD_DIGEST, "_fa_fold_digest", 27),
        (WATERMARK, "watermark", 28),
        (DEBITS_POSTED, "debits_posted", 29),
        (CREDITS_POSTED, "credits_posted", 30),
        (ENTRY_COUNT, "entry_count", 31),
        (SYMBOLS_DIGEST, "symbols_digest", 32),
        (BASE_UNIT, "base_unit", 33),
        (CALENDAR_ID, "calendar_id", 34),
        (EFFECTIVE_PERIOD, "effective_period", 35),
        (PROPOSAL_DIGEST, "proposal_digest", 36),
        (DEBITS_PENDING, "debits_pending", 37),
        (CREDITS_PENDING, "credits_pending", 38),
        (PENDING_COUNT, "pending_count", 39),
        (DISPOSITION, "disposition", 40),
        (APPLIED, "applied", 41),
        (LOWER_BOUND, "lower_bound", 42),
        (UPPER_BOUND, "upper_bound", 43),
        (GENERATION, "generation", 44),
        (SECURITY_POLICY_EPOCH, "security_policy_epoch", 45),
        (ACCUMULATOR_HEAD, "accumulator_head", 46),
        (LIMIT_SCOPE, "limit_scope", 56),
        (LATEST_TICK, "latest_tick", 57),
        (SWEEP_CURSOR, "sweep_cursor", 58),
        (REVERSE_ON, "reverse_on", 59),
        (TARGET_REF, "target_ref", 60),
        (EXEC_OP, "exec_op", 61),
        (EFFECTS_DIGEST, "effects_digest", 62),
        (SCHEDULE_CURSOR, "schedule_cursor", 63),
        (DIMENSION_ID, "dimension_id", 64),
        (DIMENSION_KIND, "dimension_kind", 65),
        (CUSTODY_LEN, "custody_len", 66),
        (LEGAL_HOLDS, "legal_holds", 67),
        (UNIT_TABLE_DIGEST, "unit_table_digest", 68),
        (NEXT_BATES, "next_bates", 69),
    ]
);

symbols!(
    relation,
    RelationId,
    [
        (HAS_LEG, "HAS_LEG", 1),
        (POSTS_TO, "POSTS_TO", 2),
        (FOR, "FOR", 3),
        (IN_UNIT, "IN_UNIT", 4),
        (CHILD_OF, "CHILD_OF", 5),
        (SUPERSEDES, "SUPERSEDES", 6),
        (RESOLVES, "RESOLVES", 7),
        (DERIVED_FROM, "DERIVED_FROM", 8),
        (GENERATED_BY, "GENERATED_BY", 9),
        (EVIDENCED_BY, "EVIDENCED_BY", 10),
        (PREPARED_BY, "PREPARED_BY", 11),
        (APPROVED_BY, "APPROVED_BY", 12),
        (REVIEWED_BY, "REVIEWED_BY", 13),
        (ATTESTS, "ATTESTS", 14),
        (SETTLES, "SETTLES", 15),
        (MATCHES, "MATCHES", 16),
        (OWNS, "OWNS", 17),
        (CONTROLS, "CONTROLS", 18),
        (RELATED_TO, "RELATED_TO", 19),
        (HELD_AT, "HELD_AT", 20),
        (MIRRORS, "MIRRORS", 21),
        (INTERCOMPANY_WITH, "INTERCOMPANY_WITH", 22),
        (CITES, "CITES", 23),
        (IN_CASE, "IN_CASE", 24),
        (READ, "READ", 25),
        (REPRESENTS, "REPRESENTS", 26),
        (IN_PERIOD, "IN_PERIOD", 27),
        (IN_BOOK, "IN_BOOK", 28),
        (UNSETTLES, "UNSETTLES", 29),
        (SUPPLEMENTS, "SUPPLEMENTS", 30),
        (CUSTODY_OF, "CUSTODY_OF", 31),
        (IMPORTED_BY, "IMPORTED_BY", 32),
        (REDACTS, "REDACTS", 33),
        (HOLDS, "HOLDS", 34),
        (CHECKPOINTS, "CHECKPOINTS", 35),
        (IN_MIGRATION_RUN, "IN_MIGRATION_RUN", 36),
        (IN_BATCH, "IN_BATCH", 37),
        (DEPENDS_ON, "DEPENDS_ON", 38),
    ]
);

/// The domain string of the table digest a book journals at creation.
pub const SYMBOLS_DIGEST_DOMAIN: &[u8] = b"fa:symbols:v1";

/// The highest ID in each namespace of one published table.
#[derive(Clone, Copy)]
struct LastIds {
    label: u64,
    relation: u64,
    property: u64,
}

/// The published tables that a new relation or property ended, oldest first.
///
/// A book keeps the digest of the table it was created with, and its reports
/// can be certified only while this executable recognises that digest. Labels
/// may be appended freely. Before a relation or a property is appended, the
/// last published table goes in here, or no existing book can certify or
/// replay a report any more. A test fails until that is done.
///
/// Tables published before 2026-10-20 had fewer properties and are not here.
/// No release had been made with them.
const EARLIER_TABLES: &[LastIds] = &[
    // Before CloseTask=62 and DEPENDS_ON=38 (94ef9dae0).
    LastIds {
        label: 61,
        relation: 37,
        property: 69,
    },
];

/// The compiled table, resolvable by name in both directions.
#[derive(Clone, Debug, Default)]
pub struct SymbolTable {
    labels: BTreeMap<String, u64>,
    properties: BTreeMap<String, u64>,
    relations: BTreeMap<String, u64>,
}

impl SymbolTable {
    #[must_use]
    pub fn compiled() -> Self {
        let collect =
            |all: &[(&str, u64)]| all.iter().map(|(n, i)| ((*n).to_string(), *i)).collect();
        Self {
            labels: collect(label::ALL),
            properties: collect(property::ALL),
            relations: collect(relation::ALL),
        }
    }

    #[must_use]
    pub fn label(&self, name: &str) -> Option<LabelId> {
        self.labels.get(name).map(|i| LabelId(*i))
    }

    #[must_use]
    pub fn property(&self, name: &str) -> Option<PropertyKeyId> {
        self.properties.get(name).map(|i| PropertyKeyId(*i))
    }

    #[must_use]
    pub fn relation(&self, name: &str) -> Option<RelationId> {
        self.relations.get(name).map(|i| RelationId(*i))
    }

    /// The same canonical rendering `fa_registry::Symbols::canonical_bytes`
    /// produces, so the registry and the binary digest identically.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = String::new();
        for (section, map) in [
            ("label", &self.labels),
            ("property", &self.properties),
            ("relation", &self.relations),
        ] {
            for (name, id) in map {
                out.push_str(section);
                out.push(':');
                out.push_str(name);
                out.push('=');
                out.push_str(&id.to_string());
                out.push('\n');
            }
        }
        out.into_bytes()
    }

    /// `BLAKE3("fa:symbols:v1" ‖ canonical_bytes)` — journaled into the book
    /// at creation. A certified report compares it with this executable's
    /// table through [`Self::matches_label_prefix_digest`].
    #[must_use]
    pub fn digest(&self) -> Digest {
        let mut h = Hasher::new();
        h.update(SYMBOLS_DIGEST_DOMAIN);
        h.update(&self.canonical_bytes());
        h.finalize()
    }

    /// Whether `original` is the digest of a table this one only added to: a
    /// literal label-ID prefix of it, or of one of the [`EARLIER_TABLES`].
    /// Every symbol such a table has keeps its exact name and ID here. This
    /// is a bounded compatibility profile, not a decoder for arbitrary
    /// registries or a symbol migration.
    ///
    /// The caller must authenticate `original` against the book's native
    /// creation record before treating a match as historical evidence. A
    /// mutable digest that happens to match a prefix is not that evidence.
    ///
    /// The cost is one hash per label for this table and for each earlier
    /// one. There is no search over other relation or property subsets.
    #[must_use]
    pub fn matches_label_prefix_digest(&self, original: Digest) -> bool {
        self.matches_any(original, EARLIER_TABLES)
    }

    fn matches_any(&self, original: Digest, earlier: &[LastIds]) -> bool {
        self.matches_literal_label_prefix_digest(original)
            || earlier.iter().any(|last| {
                self.up_to(*last)
                    .matches_literal_label_prefix_digest(original)
            })
    }

    /// The part of this table that existed when `last` were the highest IDs.
    fn up_to(&self, last: LastIds) -> Self {
        let mut table = self.clone();
        table.labels.retain(|_, id| *id <= last.label);
        table.relations.retain(|_, id| *id <= last.relation);
        table.properties.retain(|_, id| *id <= last.property);
        table
    }

    fn matches_literal_label_prefix_digest(&self, original: Digest) -> bool {
        if self.digest() == original {
            return true;
        }
        let mut by_id: Vec<_> = self.labels.iter().map(|(name, id)| (*id, name)).collect();
        by_id.sort_unstable_by_key(|(id, _)| *id);
        let mut prefix = self.clone();
        for (_, name) in by_id.into_iter().rev() {
            prefix.labels.remove(name);
            if prefix.labels.is_empty() {
                break;
            }
            if prefix.digest() == original {
                return true;
            }
        }
        false
    }
}

impl GraphSymbolResolver for SymbolTable {
    fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        match kind {
            GraphSymbolKind::Relation => self.relation(name).map(GraphSymbol::Relation),
            GraphSymbolKind::Label => self.label(name).map(GraphSymbol::Label),
            GraphSymbolKind::Property => self.property(name).map(GraphSymbol::Property),
        }
    }

    fn reverse_catalog(&self) -> Option<ReverseSymbolCatalog> {
        let mut cat = ReverseSymbolCatalog::new();
        for (name, id) in &self.labels {
            cat.labels.insert(LabelId(*id), name.clone());
        }
        for (name, id) in &self.relations {
            cat.relations.insert(RelationId(*id), name.clone());
        }
        Some(cat)
    }

    fn reverse_label(&self, id: LabelId) -> Option<String> {
        self.labels
            .iter()
            .find(|(_, i)| **i == id.0)
            .map(|(n, _)| n.clone())
    }

    fn reverse_relation(&self, id: RelationId) -> Option<String> {
        self.relations
            .iter()
            .find(|(_, i)| **i == id.0)
            .map(|(n, _)| n.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The registry gate: `registries/symbols.toml` and this module agree in
    /// both directions, so neither can drift without failing CI.
    #[test]
    fn code_table_matches_registry() {
        let reg = fa_registry::Symbols::embedded().expect("symbols.toml loads");
        let t = SymbolTable::compiled();
        assert_eq!(t.labels, reg.labels, "labels");
        assert_eq!(t.properties, reg.properties, "properties");
        assert_eq!(t.relations, reg.relations, "relations");
        assert_eq!(t.canonical_bytes(), reg.canonical_bytes());
        // No id is shared inside a section (the registry refuses duplicates;
        // the constants must too).
        for all in [label::ALL, property::ALL, relation::ALL] {
            let mut ids: Vec<u64> = all.iter().map(|(_, i)| *i).collect();
            ids.sort_unstable();
            ids.dedup();
            assert_eq!(ids.len(), all.len());
        }
    }

    #[test]
    fn resolver_answers_by_kind_and_never_across_kinds() {
        let mut t = SymbolTable::compiled();
        assert_eq!(
            t.resolve_symbol(GraphSymbolKind::Label, "Entry"),
            Some(GraphSymbol::Label(label::ENTRY))
        );
        assert_eq!(
            t.resolve_symbol(GraphSymbolKind::Relation, "POSTS_TO"),
            Some(GraphSymbol::Relation(relation::POSTS_TO))
        );
        assert_eq!(
            t.resolve_symbol(GraphSymbolKind::Property, "_fa_payload"),
            Some(GraphSymbol::Property(property::FA_PAYLOAD))
        );
        assert_eq!(t.resolve_symbol(GraphSymbolKind::Relation, "Entry"), None);
        assert_eq!(t.resolve_symbol(GraphSymbolKind::Label, "no_such"), None);
        assert_eq!(t.reverse_label(label::LEG).as_deref(), Some("Leg"));
        assert_eq!(
            t.reverse_relation(relation::HAS_LEG).as_deref(),
            Some("HAS_LEG")
        );
        let cat = t.reverse_catalog().unwrap();
        assert_eq!(cat.labels.len(), label::ALL.len());
        assert_eq!(cat.relations.len(), relation::ALL.len());
    }

    #[test]
    fn digest_is_stable_across_instances() {
        assert_eq!(
            SymbolTable::compiled().digest(),
            SymbolTable::compiled().digest()
        );
    }

    #[test]
    fn entry_fragments_preserve_the_literal_previous_symbol_table() {
        let mut current = SymbolTable::compiled();
        current
            .labels
            .retain(|_, id| *id <= label::ENTRY_FRAGMENT.0);
        assert_eq!(current.label("EntryFragment"), Some(LabelId(66)));
        let mut previous = current.clone();
        assert_eq!(previous.labels.remove("EntryFragment"), Some(66));
        assert_ne!(current.digest(), previous.digest());
        assert!(current.matches_label_prefix_digest(previous.digest()));
        let mut renamed = previous.clone();
        renamed.labels.insert("DifferentEntryFragment".into(), 66);
        assert!(!current.matches_label_prefix_digest(renamed.digest()));
        let mut rebound = previous;
        rebound.labels.insert("Entry".into(), 66);
        assert!(!current.matches_label_prefix_digest(rebound.digest()));
    }

    #[test]
    fn dimension_constraints_preserve_the_literal_entry_fragment_release() {
        let current = SymbolTable::compiled();
        assert_eq!(current.label("DimensionConstraint"), Some(LabelId(67)));
        let mut previous = current.clone();
        previous
            .labels
            .retain(|_, id| *id < label::DIMENSION_CONSTRAINT.0);
        assert_eq!(previous.label("EntryFragment"), Some(LabelId(66)));
        // Independently recomputed from the literal label-66 registry release.
        assert_eq!(
            previous.digest(),
            Digest([
                0xbb, 0xb0, 0x65, 0x9c, 0x58, 0x7c, 0x4e, 0xd9, 0x3f, 0x9f, 0xfc, 0x97, 0x44, 0x77,
                0xf4, 0x25, 0x17, 0x1e, 0x95, 0xd0, 0x25, 0xe0, 0xa7, 0xf2, 0xc8, 0x97, 0xb4, 0x36,
                0x3c, 0x3f, 0x6a, 0xf7,
            ])
        );
        assert_ne!(current.digest(), previous.digest());
        assert!(current.matches_label_prefix_digest(previous.digest()));
        assert_eq!(current.properties, previous.properties);
        assert_eq!(current.relations, previous.relations);
        let mut renamed = previous.clone();
        renamed
            .labels
            .insert("DifferentDimensionConstraint".into(), 67);
        assert!(!current.matches_label_prefix_digest(renamed.digest()));
        let mut rebound = previous;
        rebound.labels.insert("Entry".into(), 67);
        assert!(!current.matches_label_prefix_digest(rebound.digest()));
    }

    #[test]
    fn label_prefix_proofs_preserve_every_binding_and_both_other_namespaces() {
        let current = SymbolTable::compiled();
        assert!(current.matches_label_prefix_digest(current.digest()));
        for ceiling in [43, 44, 46] {
            let mut previous = current.clone();
            previous.labels.retain(|_, id| *id <= ceiling);
            assert!(current.matches_label_prefix_digest(previous.digest()));
        }

        let mut renamed = current.clone();
        let entry = renamed.labels.remove("Entry").unwrap();
        renamed.labels.insert("DifferentEntry".into(), entry);
        let mut reassigned = current.clone();
        reassigned.labels.insert("Entry".into(), 49);
        let mut interior_removed = current.clone();
        interior_removed.labels.remove("Entry");
        let mut gap_filled = current.clone();
        gap_filled.labels.insert("UnknownLegacyLabel".into(), 32);
        let mut changed_property = current.clone();
        changed_property.properties.insert("amount".into(), 69);
        let mut removed_property = current.clone();
        removed_property.properties.remove("unit_table_digest");
        let mut changed_relation = current.clone();
        changed_relation.relations.insert("POSTS_TO".into(), 38);
        let mut removed_relation = current.clone();
        removed_relation.relations.remove("IN_BATCH");
        let mut no_labels = current.clone();
        no_labels.labels.clear();
        for incompatible in [
            renamed,
            reassigned,
            interior_removed,
            gap_filled,
            changed_property,
            removed_property,
            changed_relation,
            removed_relation,
            no_labels,
        ] {
            assert!(!current.matches_label_prefix_digest(incompatible.digest()));
        }
        assert!(!current.matches_label_prefix_digest(Digest([0xa5; 32])));
    }

    fn last_ids(table: &SymbolTable) -> LastIds {
        let last = |ids: &BTreeMap<String, u64>| ids.values().copied().max().unwrap();
        LastIds {
            label: last(&table.labels),
            relation: last(&table.relations),
            property: last(&table.properties),
        }
    }

    /// The digest of every table committed since the 69th property, oldest
    /// first, computed from the Git history of `registries/symbols.toml`
    /// without this module. One table is left out: it stood for three minutes
    /// on 2026-10-23, before its missing label was added.
    const PUBLISHED: &[&str] = &[
        "91867ce486c7036c0cb5b0026a3aca5fc61b2c8a14a09b27681f077ed6f71a82",
        "8efdcb81b26e35e158e2afef48f2d9d01190b75b8afa0a60744cede9359bbd7f",
        "044db353f4f33494f43f74cfdc76c7676b24f9e6330aeb07dbb1fa5aed813de3",
        "dc7e2406436d698aaced4e0a937e1bd5f988df1042ba2da99b6fcd7f277622ce",
        "d22c12db4e4e19a44af16581a3b6ba09e005d3f175e504c5227f2c742df04c57",
        "4614fc173397ed23fc6ccdce6c67ab4c0524b2d650e2442b63bdcd942b333631",
        "cb0e65d635acfbf07d1f153ba0aec531d7005809673ebdb9467f8e2cf6e28e32",
        "39cc3b40a2f72357193ad6459afc6e25c424b2460f137c6dffbcb265d09c453f",
        "117756b4223020d93f4ff12be44bfa1a214857fe4ccbebbc83f3574580fab2ba",
        "f0701f31f43ebf825e62d202d1aabc9fd64c9987617763e294ce499c6d26c104",
        "433ebbcf9e09f14024d9c849a7597ff26bb0ef6440c0cdf084ecaba85f542a0c",
        "52df74cc48b3a50c745d983a486d941026b3c47f0ea0c4d3de9a524a1fb93f8d",
        "89f0e2a484644562855992094cf187838c0030d5e3566bff396fab28dfc485eb",
        "bbb0659c587c4ed93f9ffc974477f425171e95d025e0a7f2c897b4363c3f6af7",
        "76a75e6b13f8fd7ce2906b05d67e6374092ce9730b39843deb306ab2eba1f9bf",
        // Label 68, RuleNoEntry (fa-r8zg.37, 5b933794).
        "acf1f56bc46c2f3580e05908f1db9e54014acedeb94906a5a773384fc6e77310",
    ];

    /// fa-rvqb: a forgotten row in [`EARLIER_TABLES`] would leave every
    /// existing book unable to certify a report, and no other test creates
    /// its book with an older table.
    #[test]
    fn a_new_relation_or_property_needs_the_last_published_table_listed() {
        let current = SymbolTable::compiled();
        for published in PUBLISHED {
            let digest = core::array::from_fn(|i| {
                u8::from_str_radix(&published[2 * i..2 * i + 2], 16).unwrap()
            });
            assert!(
                current.matches_label_prefix_digest(Digest(digest)),
                "books created with the table {published} can't certify any more: if a relation or property was added, add the highest IDs of the table before it to EARLIER_TABLES"
            );
        }
        let digest: String = current
            .digest()
            .0
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            PUBLISHED.last(),
            Some(&digest.as_str()),
            "the table changed: append the new digest to PUBLISHED and keep the others, because books were created with them"
        );
    }

    #[test]
    fn a_book_keeps_certifying_after_a_relation_and_a_property_are_appended() {
        let published = SymbolTable::compiled();
        let last = last_ids(&published);
        let mut next = published.clone();
        next.labels.insert("NextLabel".into(), last.label + 1);
        next.relations
            .insert("NEXT_RELATION".into(), last.relation + 1);
        next.properties
            .insert("next_property".into(), last.property + 1);
        // Without the row, the published table is not recognised.
        assert!(!next.matches_label_prefix_digest(published.digest()));

        let listed = [EARLIER_TABLES, &[last]].concat();
        let before_close = published.up_to(EARLIER_TABLES[0]);
        for (table, ceiling) in [
            (&next, last.label + 1),
            (&published, last.label),
            (&published, label::CLOSE_TASK.0),
            (&before_close, label::CLOSE_TASK.0 - 1),
            (&before_close, 43),
        ] {
            let mut born_with = table.clone();
            born_with.labels.retain(|_, id| *id <= ceiling);
            assert!(next.matches_any(born_with.digest(), &listed), "{ceiling}");
        }

        let mut renamed_relation = published.clone();
        renamed_relation.relations.remove("IN_BATCH");
        renamed_relation.relations.insert("OTHER".into(), 37);
        let mut renumbered_relation = published.clone();
        renumbered_relation
            .relations
            .insert("DEPENDS_ON".into(), last.relation + 1);
        let mut renumbered_property = published.clone();
        renumbered_property
            .properties
            .insert("amount".into(), last.property + 1);
        // Published only together with the relation and the property.
        let mut label_alone = published.clone();
        label_alone
            .labels
            .insert("NextLabel".into(), last.label + 1);
        for incompatible in [
            renamed_relation,
            renumbered_relation,
            renumbered_property,
            label_alone,
        ] {
            assert!(!next.matches_any(incompatible.digest(), &listed));
        }
    }

    #[test]
    fn close_graph_release_preserves_only_the_literal_pre_release_symbol_table() {
        let current = SymbolTable::compiled();
        let mut previous = current.clone();
        // The registry immediately before 94ef9dae0 ends at AssetSchedule=61.
        // Later migration labels were never part of that pre-close release.
        // CloseTask is 62, so the named bound is that same prefix.
        previous.labels.retain(|_, id| *id < label::CLOSE_TASK.0);
        previous.relations.remove("DEPENDS_ON");
        // Independently render 2c6225ced's registry and hash its canonical
        // bytes under fa:symbols:v1. Freeze every namespace of that release,
        // including against future changes to this fixture's current clone.
        let pre_release_digest = Digest([
            0xf0, 0x70, 0x1f, 0x31, 0xf4, 0x3e, 0xbf, 0x82, 0x5e, 0x62, 0xd2, 0x02, 0xd1, 0xaa,
            0xbc, 0x9f, 0xd6, 0x4c, 0x99, 0x87, 0x61, 0x77, 0x63, 0xe2, 0x94, 0xce, 0x49, 0x9c,
            0x6d, 0x26, 0xc1, 0x04,
        ]);
        assert_eq!(previous.digest(), pre_release_digest);
        assert!(current.matches_label_prefix_digest(pre_release_digest));
        for ceiling in [43, 46, 60] {
            let mut earlier = previous.clone();
            earlier.labels.retain(|_, id| *id <= ceiling);
            assert!(current.matches_label_prefix_digest(earlier.digest()));
        }
        let mut missing_old_relation = previous.clone();
        missing_old_relation.relations.remove("IN_BATCH");
        let mut reassigned_relation = previous.clone();
        reassigned_relation.relations.insert("POSTS_TO".into(), 38);
        let mut changed_property = previous.clone();
        changed_property.properties.insert("amount".into(), 69);
        let mut incomplete_release = previous;
        incomplete_release.labels.insert("CloseTask".into(), 62);
        let mut gapped_later_release = current.clone();
        gapped_later_release.labels.remove("CloseTask");
        gapped_later_release.relations.remove("DEPENDS_ON");
        for incompatible in [
            missing_old_relation,
            reassigned_relation,
            changed_property,
            incomplete_release,
            gapped_later_release,
        ] {
            assert!(!current.matches_label_prefix_digest(incompatible.digest()));
        }
    }
}
