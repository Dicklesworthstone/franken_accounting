//! Unit tests for G0 constitutional registries.

use super::costs::REQUIRED_OPERATION_CLASS_IDS;
use super::*;

#[test]
fn embedded_g0_registries_parse_and_agree_with_code() {
    let constitution = Constitution::embedded().expect("constitution.toml");
    assert_eq!(constitution.claim_classes.len(), 6);
    assert_eq!(constitution.bets.len(), 6);
    assert_eq!(constitution.constraints.len(), 14);

    let evidence = EvidenceRegistry::embedded().expect("evidence.toml");
    assert_eq!(evidence.gates.len(), 9);

    let checkers = CheckerIndex::embedded().expect("checker_index.toml");
    assert_eq!(checkers.checkers.len(), 6);

    let invariants = Invariants::embedded().expect("invariants.toml");
    let lanes = ProofLanes::embedded(&invariants).expect("proof_lanes.toml");
    assert_eq!(lanes.lanes.len(), 11);

    let period_states = PeriodStatesRegistry::embedded().expect("period_states.toml");
    assert_eq!(period_states.states.len(), 5);
    assert_eq!(period_states.kinds.len(), 5);
    assert_eq!(period_states.transitions.len(), 10);

    let rel_bases = RelationshipBases::embedded().expect("relationship_bases.toml");
    assert_eq!(rel_bases.rows.len(), 10);

    let claims_lint = ClaimsLintConfig::embedded().expect("claims_lint.toml");
    assert_eq!(claims_lint.g0_registries.len(), 38);

    let op_costs = OperationCosts::embedded().expect("operation_costs.toml");
    assert_eq!(op_costs.hot_object_exceptions.len(), 2);
    assert_eq!(op_costs.classes.len(), 47);
    assert_eq!(op_costs.kernel_op_witnesses.len(), 9);

    let slo = SloRegistry::embedded(&op_costs).expect("slo.toml");
    assert_eq!(slo.rows.len(), 21);
    // fa-e75k: no §17 row is measured, so none may be activated.
    assert_eq!(slo.activated_manifest_ids().len(), 0);

    let lot_laws = LotLaws::embedded().expect("lot_laws.toml");
    assert_eq!(lot_laws.laws.len(), 4);
    assert_eq!(lot_laws.ifrs_rules.len(), 4);

    let conversion_laws = ConversionLaws::embedded().expect("conversion_laws.toml");
    assert_eq!(conversion_laws.implicit_conversion, "forbidden");
    assert_eq!(conversion_laws.rows.len(), 16);

    let classes = crate::EntryClasses::embedded().expect("entry_classes.toml");
    let sup_kinds = SupersessionKinds::embedded(&classes).expect("supersession_kinds.toml");
    assert_eq!(sup_kinds.kinds.len(), 6);
    assert_eq!(sup_kinds.target_classes.len(), classes.rows.len());

    let procedures = crate::procedures::Procedures::embedded().expect("procedures.toml");
    let tracing_laws = TracingLaws::embedded(&procedures).expect("tracing_laws.toml");
    assert_eq!(tracing_laws.laws.len(), 5);
    assert_eq!(tracing_laws.intraday_orders.len(), 4);
    assert_eq!(tracing_laws.replenishment_modes.len(), 2);

    let fx_laws = FxLaws::embedded(&classes).expect("fx_laws.toml");
    assert_eq!(fx_laws.laws.len(), 12);
    assert_eq!(fx_laws.application_difference_kinds.len(), 5);

    let formats = Formats::embedded().expect("formats.toml");
    // Rows 27-28 add documented Sage Intacct and Sage 50 US legacy GL CSV readers.
    assert_eq!(formats.rows.len(), 28);
}

#[test]
fn carrying_close_registry_cannot_become_a_quote_or_general_posting_law() {
    let classes = crate::EntryClasses::embedded().unwrap();
    let registry = FxLaws::embedded(&classes).unwrap();
    let law = registry
        .laws
        .iter()
        .find(|law| law.code == "year_end_close_carrying")
        .unwrap();
    assert_eq!((law.id, law.version), (8, 1));
    assert_eq!(law.rate_purpose, "None");
    assert_eq!(law.rounding_law, "None");
    assert_eq!(law.admitted_classes, ["Closing", "Reversal"]);
    for (from, to) in [
        ("rate_purpose = \"None\"", "rate_purpose = \"SpotClose\""),
        ("rounding_law = \"None\"", "rounding_law = \"HalfEven\""),
        (
            "date_selector = \"fiscal_year_source_prefix\"",
            "date_selector = \"entry_effective_date\"",
        ),
        (
            "admitted_classes = [\"Closing\", \"Reversal\"]",
            "admitted_classes = [\"Original\", \"Closing\", \"Reversal\"]",
        ),
        ("id = 8\nversion = 1", "id = 9\nversion = 1"),
        (
            "rounding_law = \"None\"\nresidual_mode = \"none\"",
            "rounding_law = \"None\"\nresidual_mode = \"designated_leg\"",
        ),
    ] {
        let changed = FX_LAWS_TOML.replacen(from, to, 1);
        assert_ne!(changed, FX_LAWS_TOML, "test must change {from}");
        let refusal = FxLaws::parse(&changed, &classes).unwrap_err();
        assert!(refusal.to_string().contains("YearEndCloseCarrying"));
    }
    let unquoted_spot =
        FX_LAWS_TOML.replacen("rate_purpose = \"SpotClose\"", "rate_purpose = \"None\"", 1);
    assert!(FxLaws::parse(&unquoted_spot, &classes).is_err());
}

#[test]
fn allocated_fx_registry_pins_identity_rounding_and_complete_class_scope() {
    let classes = crate::EntryClasses::embedded().unwrap();
    let registry = FxLaws::embedded(&classes).unwrap();
    for (id, code, name, purpose, date, allowed) in [
        (
            9,
            "period_end_item_revaluation",
            "PeriodEndItemRevaluation",
            "PeriodClose",
            "period_end_date",
            "[\"Revaluation\"]",
        ),
        (
            10,
            "settlement_allocated_carrying",
            "SettlementAllocatedCarrying",
            "Settlement",
            "settlement_and_settled_item_dates",
            "[\"Original\", \"Adjusting\", \"Reversal\"]",
        ),
        (
            11,
            "settlement_spot_carrying",
            "SettlementSpotCarrying",
            "Settlement",
            "entry_effective_date",
            "[\"Original\", \"Adjusting\", \"Reversal\"]",
        ),
    ] {
        let row = registry.laws.iter().find(|law| law.id == id).unwrap();
        assert_eq!(
            (&*row.name, row.version, &*row.rounding_law),
            (name, 1, "HalfEven")
        );
        let marker = format!("id = {id}\nversion = 1");
        let start = FX_LAWS_TOML.find(&marker).unwrap();
        let end = FX_LAWS_TOML[start..]
            .find("\n[[")
            .map_or(FX_LAWS_TOML.len(), |offset| start + offset);
        let body = &FX_LAWS_TOML[start..end];
        let mutations: [(&str, String, String); 10] = [
            ("id", id.to_string(), "90".into()),
            ("version", "1".into(), "2".into()),
            ("code", format!("\"{code}\""), "\"other\"".into()),
            ("name", format!("\"{name}\""), "\"Other\"".into()),
            (
                "rate_purpose",
                format!("\"{purpose}\""),
                "\"SpotClose\"".into(),
            ),
            (
                "date_selector",
                format!("\"{date}\""),
                if date == "entry_effective_date" {
                    "\"period_end_date\""
                } else {
                    "\"entry_effective_date\""
                }
                .into(),
            ),
            ("rounding_law", "\"HalfEven\"".into(), "\"HalfUp\"".into()),
            (
                "residual_mode",
                "\"none\"".into(),
                "\"designated_leg\"".into(),
            ),
            ("admitted_classes", allowed.into(), "[\"Original\"]".into()),
            ("status", "\"live\"".into(), "\"reserved\"".into()),
        ];
        for (field, value, forged) in mutations {
            let changed = body.replacen(
                &format!("{field} = {value}"),
                &format!("{field} = {forged}"),
                1,
            );
            assert_ne!(changed, body, "negative must mutate {name}.{field}");
            let changed = format!(
                "{}{}{}",
                &FX_LAWS_TOML[..start],
                changed,
                &FX_LAWS_TOML[end..]
            );
            assert!(
                FxLaws::parse(&changed, &classes).is_err(),
                "must refuse changed {name}.{field}"
            );
        }
    }
}

#[test]
fn a_class_lists_every_hot_object_its_counted_operations_move() {
    let op_costs = OperationCosts::embedded().expect("operation_costs.toml");
    let post = op_costs
        .class("single_entry_post")
        .expect("single-entry post");
    assert_eq!(post.hot_object_exceptions, ["LimitCell"]);
    // fa-vz7e planted negative: the class row omits the LimitCell its
    // `reserve` witness moves.
    let start = OPERATION_COSTS_TOML
        .find("id = \"single_entry_post\"")
        .expect("single_entry_post row");
    let at = start
        + OPERATION_COSTS_TOML[start..]
            .find("hot_object_exceptions = [\"LimitCell\"]")
            .expect("its exception list");
    let planted = format!(
        "{}hot_object_exceptions = []{}",
        &OPERATION_COSTS_TOML[..at],
        &OPERATION_COSTS_TOML[at + "hot_object_exceptions = [\"LimitCell\"]".len()..]
    );
    let err = OperationCosts::parse(&planted).expect_err("an omitted hot object is refused");
    assert!(
        err.to_string()
            .contains("kernel_op_witness `reserve` moves `LimitCell`"),
        "{err}"
    );
}

#[test]
fn operation_cost_classes_require_exact_registered_identities() {
    let op_costs = OperationCosts::embedded().expect("operation_costs.toml");
    let bank = op_costs
        .class("bank_statement_import")
        .expect("bank import has its own cost contract");
    assert_eq!(bank.today_transactions, 1);
    assert_eq!(bank.barrier_count, 2);
    assert_eq!(bank.today_barrier_count, 2);
    assert_eq!(
        bank.substrate_transactions,
        "1 for a new statement; 0 for an exact retry"
    );
    assert!(bank.hot_object_exceptions.is_empty());

    for id in ["draft_lifecycle", "scenario_lifecycle"] {
        let lifecycle = op_costs.class(id).expect("native lifecycle cost contract");
        assert_eq!(lifecycle.today_transactions, 1);
        assert_eq!(lifecycle.barrier_count, 2);
        assert_eq!(lifecycle.today_barrier_count, 2);
        assert!(lifecycle.hot_object_exceptions.is_empty());
    }

    let matching = op_costs
        .class("three_way_document_match")
        .expect("retained source matching has its own read cost contract");
    assert_eq!(matching.today_transactions, 0);
    assert_eq!(matching.barrier_count, 0);
    assert_eq!(matching.today_barrier_count, 0);
    assert!(matching.hot_object_exceptions.is_empty());

    for id in [
        "fx_revaluation_routes_record",
        "closing_routes_record",
        "year_end_close",
        "bank_match_confirmation",
        "bank_match_unmatch",
        "bank_statement_reconciliation",
        "intent_outcome_coverage_rebuild",
        "dimension_value_registration",
        "dimension_lifecycle_change",
        "account_role_change",
        "lot_policy_change",
        "period_creation",
        "native_subledger_registration",
        "statement_definition_activation",
        "cash_flow_policy_activation",
        "capability_event",
    ] {
        let closing = op_costs.class(id).expect("native closing cost contract");
        assert_eq!(closing.today_transactions, 1);
        assert_eq!(closing.barrier_count, 2);
        assert_eq!(closing.today_barrier_count, 2);
        assert!(closing.hot_object_exceptions.is_empty());
    }

    // Preserve row count and all class references while substituting each
    // identity. A count-only guard would accept every one of these edits.
    for required in REQUIRED_OPERATION_CLASS_IDS {
        let substituted =
            OPERATION_COSTS_TOML.replace(&format!("\"{required}\""), "\"unregistered_operation\"");
        let err = OperationCosts::parse(&substituted)
            .expect_err("another class cannot replace a required operation");
        assert!(
            err.to_string()
                .contains(&format!("missing required operation_class `{required}`")),
            "{err}"
        );
    }

    let bank_row = OPERATION_COSTS_TOML
        .split("\n\n")
        .find(|row| row.starts_with("[[operation_class]]\nid = \"bank_statement_import\"\n"))
        .expect("bank import registry row");
    let missing = OPERATION_COSTS_TOML.replacen(bank_row, "", 1);
    let err = OperationCosts::parse(&missing)
        .expect_err("the original 19 classes no longer cover every native operation");
    assert!(
        err.to_string()
            .contains("missing required operation_class `bank_statement_import`"),
        "{err}"
    );

    let extra_row = bank_row
        .replace("\"bank_statement_import\"", "\"unregistered_operation\"")
        .replace(
            "Bank statement import with source-linked line documents",
            "Unregistered bank import",
        );
    let extra = format!("{OPERATION_COSTS_TOML}\n\n{extra_row}");
    let err = OperationCosts::parse(&extra)
        .expect_err("an extra class needs an explicit native cost contract");
    assert!(
        err.to_string()
            .contains("unregistered operation_class `unregistered_operation`"),
        "{err}"
    );
}

#[test]
fn planted_slo_and_operation_cost_violations_fail() {
    let op_costs = OperationCosts::embedded().expect("operation_costs.toml");

    // Planted negative 1 (fa-i5s): an slo row typed `invariant` fails the claims lint.
    let bad_claim = SLO_TOML.replacen(
        "claim_class = \"benchmark\"",
        "claim_class = \"invariant\"",
        1,
    );
    let err = SloRegistry::parse(&bad_claim, &op_costs).expect_err("invariant claim on slo");
    assert!(
        err.to_string().contains("claims_lint") && err.to_string().contains("invariant"),
        "{err}"
    );

    // Planted negative 2 (§17 derivability law): a posting gate below barrier_count * fsync_p50 fails.
    let bad_derivability = SLO_TOML.replacen("target_p50_us = 2000", "target_p50_us = 1500", 1);
    let err = SloRegistry::parse(&bad_derivability, &op_costs).expect_err("below barrier floor");
    assert!(
        err.to_string().contains("derivability law violation"),
        "{err}"
    );

    // Planted negative 3 (§17 standing law): balance read without watermark disclosure fails.
    let bad_watermark = SLO_TOML.replacen(
        "name = \"balance_read_watermark\"\ndomain = \"Balance read at watermark (SnapshotQuery class)\"\noperation_class = \"balance_read_at_watermark\"\nclaim_class = \"benchmark\"\ncounting_unit = \"balance_read\"\npinned_fsync_p50_us = 1000\ntarget_p99_us = 50\nrequires_watermark_disclosure = true",
        "name = \"balance_read_watermark\"\ndomain = \"Balance read at watermark (SnapshotQuery class)\"\noperation_class = \"balance_read_at_watermark\"\nclaim_class = \"benchmark\"\ncounting_unit = \"balance_read\"\npinned_fsync_p50_us = 1000\ntarget_p99_us = 50\nrequires_watermark_disclosure = false",
        1,
    );
    let err =
        SloRegistry::parse(&bad_watermark, &op_costs).expect_err("missing watermark disclosure");
    assert!(
        err.to_string().contains("requires_watermark_disclosure"),
        "{err}"
    );

    // Planted negative 4 (Appendix G Law 3): an unregistered hot object on
    // period_transition fails. LimitCell is registered on every posting
    // class (fa-vz7e); a period transition moves none.
    let bad_hot_obj = OPERATION_COSTS_TOML.replacen(
        "id = \"period_transition\"\nname = \"Period transition\"\nsubstrate_class = \"Autocommit write, fused arm\"\nsubstrate_transactions = \"1\"\ntoday_posture = \"One publication updating Period state mirror and journaling 1 PeriodControl entry with its common-key IntentOutcome\"\ntoday_transactions = 1\nbarrier_count = 2\ntoday_barrier_count = 2\nderived_objects = \"1 PeriodControl entry + 1 IntentOutcome\"\nhot_object_exceptions = []",
        "id = \"period_transition\"\nname = \"Period transition\"\nsubstrate_class = \"Autocommit write, fused arm\"\nsubstrate_transactions = \"1\"\ntoday_posture = \"One publication updating Period state mirror and journaling 1 PeriodControl entry with its common-key IntentOutcome\"\ntoday_transactions = 1\nbarrier_count = 2\ntoday_barrier_count = 2\nderived_objects = \"1 PeriodControl entry + 1 IntentOutcome\"\nhot_object_exceptions = [\"LimitCell\"]",
        1,
    );
    let err = OperationCosts::parse(&bad_hot_obj).expect_err("unscoped hot object");
    assert!(err.to_string().contains("Appendix G Law 3"), "{err}");

    // Planted negative 5 (fa-2ly): LIFO admitted under IFRS or unreduced conversion factor fails.
    let bad_lifo =
        LOT_LAWS_TOML.replacen("refused_regimes = [\"IFRS\"]", "refused_regimes = []", 1);
    let err = LotLaws::parse(&bad_lifo).expect_err("LIFO admitted under IFRS");
    assert!(err.to_string().contains("IAS 2.25"), "{err}");

    let bad_conv = CONVERSION_LAWS_TOML
        .replacen(
            "numerator = \"8\"",
            "numerator = \"16\"\ndenominator = \"2\"",
            1,
        )
        .replacen("denominator = \"1\"", "", 1);
    let err = ConversionLaws::parse(&bad_conv).expect_err("unreduced conversion factor");
    assert!(err.to_string().contains("coprime"), "{err}");

    // Planted negative 6 (fa-oz3): unregistered netting law or unpaired Replaces fails.
    let classes = crate::EntryClasses::embedded().expect("entry_classes.toml");
    let bad_net_law = SUPERSESSION_KINDS_TOML.replacen(
        "netting_law = \"negation\"",
        "netting_law = \"ad_hoc\"",
        1,
    );
    let err =
        SupersessionKinds::parse(&bad_net_law, &classes).expect_err("unregistered netting law");
    assert!(err.to_string().contains("FA-INV-08.net-law"), "{err}");

    let bad_paired =
        SUPERSESSION_KINDS_TOML.replacen("paired_with = \"Reverses\"", "paired_with = \"none\"", 1);
    let err = SupersessionKinds::parse(&bad_paired, &classes).expect_err("unpaired Replaces");
    assert!(
        err.to_string().contains("FA-INV-08.replacement-paired"),
        "{err}"
    );

    // Planted negative 7 (fa-j5ng): unregistered procedure foreign key in tracing_laws.toml fails.
    let procedures = crate::procedures::Procedures::embedded().expect("procedures.toml");
    let bad_trace_proc = TRACING_LAWS_TOML.replacen(
        "procedure_network = \"trace.network_libr\"",
        "procedure_network = \"trace.no_such_proc\"",
        1,
    );
    let err = TracingLaws::parse(&bad_trace_proc, &procedures)
        .expect_err("unregistered procedure_network");
    assert!(
        err.to_string()
            .contains("not registered in procedures.toml"),
        "{err}"
    );

    // Planted negative 8 (fa-s3c): ad-hoc rate admission or RealizedFx without conversion account fails.
    let bad_fx = FX_LAWS_TOML.replacen(
        "ad_hoc_rate_admission = \"forbidden\"",
        "ad_hoc_rate_admission = \"allowed\"",
        1,
    );
    let err = FxLaws::parse(&bad_fx, &classes).expect_err("ad-hoc rate admission");
    assert!(err.to_string().contains("forbidden"), "{err}");

    let bad_realized = FX_LAWS_TOML.replacen(
        "name = \"RealizedFx\"\nrequires_conversion_account = true",
        "name = \"RealizedFx\"\nrequires_conversion_account = false",
        1,
    );
    let err =
        FxLaws::parse(&bad_realized, &classes).expect_err("RealizedFx without conversion account");
    assert!(err.to_string().contains("FA-INV-01.realized-fx"), "{err}");

    // Planted negative 9 (fa-npi): audit_data_standard without round_trip_identity fails.
    let bad_ads = FORMATS_TOML.replacen(
        "name = \"aicpa_ads_gl_v2\"\nkind = \"audit_data_standard\"\ndirection = \"both\"\nmime = \"text/tab-separated-values\"\nextension = \"ads\"\noracle_tool = \"none\"\nround_trip_identity = true",
        "name = \"aicpa_ads_gl_v2\"\nkind = \"audit_data_standard\"\ndirection = \"both\"\nmime = \"text/tab-separated-values\"\nextension = \"ads\"\noracle_tool = \"none\"\nround_trip_identity = false",
        1,
    );
    let err = Formats::parse(&bad_ads).expect_err("ADS without round_trip_identity");
    assert!(err.to_string().contains("round_trip_identity"), "{err}");
}

/// The Reverses target-class table admits or refuses every entry class
/// explicitly (plan §8.2: "a catch-all side-swap is prohibited"); the
/// kernel's reversal admission reads it (fa-s3wz).
#[test]
fn reversal_target_table_is_exhaustive() {
    let classes = crate::EntryClasses::embedded().expect("entry_classes.toml");
    let table = SupersessionKinds::embedded(&classes).expect("supersession_kinds.toml");
    for class in &classes.rows {
        let rows: Vec<_> = table
            .target_classes
            .iter()
            .filter(|row| row.class == class.name)
            .collect();
        assert_eq!(rows.len(), 1, "`{}` needs exactly one row", class.name);
        println!("{:>22}  {}", class.name, rows[0].reversible);
    }
    assert_eq!(table.target_classes.len(), classes.rows.len());
    // Today's admitted set: the posted classes with a registered negation
    // law, and Resolution only where it posted.
    let admitted = |verdict: &str| -> Vec<&str> {
        table
            .target_classes
            .iter()
            .filter(|row| row.reversible == verdict)
            .map(|row| row.class.as_str())
            .collect()
    };
    assert_eq!(
        admitted("yes"),
        [
            "Original",
            "Reversal",
            "Replacement",
            "Reclassification",
            "Adjusting",
            "Allocation",
            "Revision",
            "Restatement",
            "PriorPeriodAdjustment"
        ]
    );
    assert_eq!(admitted("posts_only"), ["Resolution"]);
    assert_eq!(admitted("finalized_run"), ["Migration"]);

    // Planted negative: a new entry class without a row is refused.
    let probe = format!(
        "{}\n[[class]]\ntag = 250\nname = \"Probe\"\nkind = \"control\"\nsupersession = \"none\"\n",
        crate::ENTRY_CLASSES
    );
    let with_probe = crate::EntryClasses::parse(&probe).expect("probe class parses");
    let err = SupersessionKinds::parse(SUPERSESSION_KINDS_TOML, &with_probe)
        .expect_err("a class without a target_class row");
    assert!(
        err.to_string()
            .contains("missing [[target_class]] row for entry class `Probe`"),
        "{err}"
    );
    // Planted negative: a removed row is refused the same way.
    let without_closing = SUPERSESSION_KINDS_TOML.replacen(
        "[[target_class]]\nclass = \"Closing\"\n",
        "[[target_class]]\nclass = \"Closing_gone\"\n",
        1,
    );
    assert_ne!(without_closing, SUPERSESSION_KINDS_TOML);
    assert!(SupersessionKinds::parse(&without_closing, &classes).is_err());
    // Planted negative: a control class cannot be admitted.
    let control_admitted = SUPERSESSION_KINDS_TOML.replacen(
        "class = \"TimeControl\"\nreversible = \"no\"",
        "class = \"TimeControl\"\nreversible = \"yes\"",
        1,
    );
    assert_ne!(control_admitted, SUPERSESSION_KINDS_TOML);
    let err = SupersessionKinds::parse(&control_admitted, &classes)
        .expect_err("a reversible control class");
    assert!(err.to_string().contains("cannot be reversible"), "{err}");
}

#[test]
fn g0_parsers_refuse_duplicate_period_rows_zero_versions_zero_leg_bounds_and_huge_constraints() {
    // Duplicate [[state]] tag cannot satisfy the 5-row count while omitting another state.
    let dup_state =
        PERIOD_STATES_TOML.replacen("tag = 1\nname = \"Open\"", "tag = 0\nname = \"Future\"", 1);
    let err =
        PeriodStatesRegistry::parse(&dup_state).expect_err("duplicate PeriodState tag must fail");
    assert!(err.to_string().contains("duplicate PeriodState"), "{err}");

    // Duplicate [[transition]] cannot satisfy the 10-row count while omitting another edge.
    let dup_transition = PERIOD_STATES_TOML.replacen(
        "action = \"SoftClose\"\nfrom = \"Open\"\nto = \"SoftClosed\"",
        "action = \"Open\"\nfrom = \"Future\"\nto = \"Open\"",
        1,
    );
    let err = PeriodStatesRegistry::parse(&dup_transition)
        .expect_err("duplicate PeriodTransition must fail");
    assert!(
        err.to_string().contains("duplicate PeriodTransition"),
        "{err}"
    );

    // Zero max_bytes_per_leg must be refused (previously accepted via u64::try_from(0)).
    let op_costs = OperationCosts::embedded().expect("operation_costs.toml");
    let zero_leg_bytes = SLO_TOML.replacen("max_bytes_per_leg = ", "max_bytes_per_leg = 0 # ", 1);
    assert_ne!(zero_leg_bytes, SLO_TOML);
    let err = SloRegistry::parse(&zero_leg_bytes, &op_costs)
        .expect_err("max_bytes_per_leg = 0 must fail");
    assert!(err.to_string().contains("max_bytes_per_leg > 0"), "{err}");

    // Zero versions in lot_laws.toml and conversion_laws.toml must be refused.
    let zero_lot_ver = LOT_LAWS_TOML.replacen("version = 1", "version = 0", 1);
    assert!(LotLaws::parse(&zero_lot_ver).is_err());
    let zero_conv_ver = CONVERSION_LAWS_TOML.replacen("version = 1", "version = 0", 1);
    assert!(ConversionLaws::parse(&zero_conv_ver).is_err());

    // > 255 [[constraint]] rows must return a clean error rather than panicking
    // at the 256th row (idx = 255, u8::try_from(idx + 1)).
    let mut huge = CONSTITUTION_TOML.to_string();
    for n in 15..=256 {
        let num_val = n.min(255);
        huge.push_str(&format!(
            "\n[[constraint]]\nid = \"FA-CON-{n:02}\"\nnumber = {num_val}\nname = \"x\"\nplan_ref = \"p\"\nstatement = \"s\"\ngate = \"G0\"\n"
        ));
    }
    let err = Constitution::parse(&huge).expect_err("256 constraints must fail cleanly");
    assert!(err.to_string().contains("too many rows"), "{err}");

    // Exact u128 barrier floor check refuses u64 overflow even when target_p50_us == u64::MAX.
    let max = u64::MAX;
    let overflow_slo = SLO_TOML.replacen(
        "pinned_fsync_p50_us = 1000\ntarget_p50_us = 2000\ntarget_p99_us = 15000",
        &format!("pinned_fsync_p50_us = {max}\ntarget_p50_us = {max}\ntarget_p99_us = {max}"),
        1,
    );
    assert_ne!(overflow_slo, SLO_TOML);
    let err = SloRegistry::parse(&overflow_slo, &op_costs)
        .expect_err("u64 overflow in barrier_count * pinned_fsync_p50_us must fail");
    assert!(
        err.to_string().contains("derivability law violation"),
        "{err}"
    );

    // Non-string refusal_citation in lot_laws.toml must be rejected.
    let bad_ref_cit = LOT_LAWS_TOML.replacen(
        "refused_regimes = []\n",
        "refused_regimes = []\nrefusal_citation = 123\n",
        1,
    );
    assert_ne!(bad_ref_cit, LOT_LAWS_TOML);
    let err = LotLaws::parse(&bad_ref_cit).expect_err("non-string refusal_citation must fail");
    assert!(err.to_string().contains("refusal_citation"), "{err}");
}
