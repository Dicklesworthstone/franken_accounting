//! Refusal-fix executability (bead fa-wgsj; plan §16.6 "every refusal has a
//! fix that, applied, succeeds on the fixture"; G3 "zero useless_error
//! outcomes"). Each case triggers a catalog refusal on its own real fixture
//! book through the `fa` binary, applies the refusal's structured fix (the
//! Appendix D object, bead fa-6his), and checks the documented outcome:
//!
//! - **field change**: `fix.or_field_change.one_of[0]` is written into the
//!   named field of the refused intent, which is resubmitted;
//! - **command**: `fix.argv` runs against the book, then the refused request
//!   is resubmitted;
//! - **rerun**: the refused command runs again with `fix.rerun_with` added;
//! - **alternative**: `alternatives[i]` runs against the book, then the
//!   refused request is resubmitted;
//! - **inform**: `fix.argv` is a read (its `[[bound]]` rule needs only `read`) that must
//!   succeed; the refusal stands by design (the period law is never escaped
//!   by re-dating), so nothing is resubmitted;
//! - **judgment**: the refusal carries no mechanical fix (no command, field
//!   change or rerun arguments) because the remedy is the preparer's
//!   decision; the case states why.
//!
//! A step may lead to a named next refusal, which then gets its own fix; a
//! step whose resubmission returns the same refusal instance fails, as does
//! a fix command naming a verb the registry does not have. Every step is
//! logged: trigger, refusal object, applied fix, outcome. Catalog codes no
//! case triggers are counted and printed, not claimed.

use std::collections::BTreeSet;

use fa_cli::verbs::registry;

#[path = "cli_support/refusal_cases.rs"]
mod refusal_cases;

use refusal_cases::{Apply, CASES, Case, MORE_CASES, argv, execute, fix_verb};

/// Catalog codes not triggered by the single-command CLI harness, with the
/// exact reason each belongs outside the single-step CLI fixture loop.
const UNTRIGGERED_WITH_REASON: &[(&str, &str)] = &[
    (
        "FA-REF-006",
        "raised by an MCP session that remembers what it posted; fa-mcp/tests/e2e_stdio.rs refuses the mirror image and runs both ways out",
    ),
    (
        "FA-REF-008",
        "multi-principal SoD workflow (preparer vs approver)",
    ),
    (
        "FA-REF-012",
        "multi-principal approval collection over proposal digest",
    ),
    (
        "FA-REF-013",
        "Agent-profile token / MCP session confinement",
    ),
    (
        "FA-REF-014",
        "issued capability token past CommitSeq expiry",
    ),
    (
        "FA-REF-015",
        "issued capability token per-leg amount ceiling",
    ),
    (
        "FA-REF-016",
        "approval digest mismatch against modified proposal",
    ),
    ("FA-REF-017", "unknown approval vertex citation"),
    (
        "FA-REF-018",
        "concurrent writer lease held by another process / fad",
    ),
    ("FA-REF-019", "library-level unregistered policy activation"),
    (
        "FA-REF-020",
        "ambiguous civil date shared with opening/adjustment/closing period",
    ),
    (
        "FA-REF-022",
        "approval recorded under an older security policy epoch",
    ),
    ("FA-REF-023", "revoked capability token"),
    (
        "FA-REF-030",
        "concurrent first-committer-wins transaction race",
    ),
    ("FA-REF-031", "concurrent period transition race"),
    ("FA-REF-033", "sealed field opened with non-matching key"),
    (
        "FA-REF-034",
        "dry-run plan committed after intervening book advancement",
    ),
    (
        "FA-REF-041",
        "CLI preflight validates period transition reason before kernel",
    ),
    (
        "FA-REF-051",
        "CLI reverse derives exact side-swap legs from target",
    ),
    (
        "FA-REF-080",
        "CLI post requires --evidence flag or event citation at preflight",
    ),
    (
        "FA-REF-082",
        "CLI resolves document commitment directly from book store",
    ),
    ("FA-REF-083", "document intake bounds / MIME preflight"),
    (
        "FA-REF-084",
        "CLI preflight restricts --grade to HumanUpload|AgentUpload",
    ),
    (
        "FA-REF-085",
        "store corruption / document commitment drift (exit 8)",
    ),
    (
        "FA-REF-086",
        "multi-principal Reviewed attestation over AgentUpload evidence",
    ),
    (
        "FA-REF-087",
        "CLI document attach resolves target EntryRef from book",
    ),
    (
        "FA-REF-088",
        "Appendix H R-ERASE interim posture (erasure tombstones absent)",
    ),
    ("FA-REF-090", "account lower_bound availability breach"),
    ("FA-REF-091", "account upper_bound availability breach"),
    ("FA-REF-092", "i128 register capacity ceiling"),
    (
        "FA-REF-093",
        "CLI preflight validates --balancing leg index and shape",
    ),
    (
        "FA-REF-094",
        "host clock behind the book's latest clock record (no command sets the host clock)",
    ),
    (
        "FA-REF-095",
        "timed Pending hold without prior TimeEvidence tick",
    ),
    ("FA-REF-096", "timed Pending hold deadline u64 overflow"),
    (
        "FA-REF-097",
        "manual Posts resolution after committed tick passed deadline",
    ),
    (
        "FA-REF-098",
        "library-only Expires disposition (CLI restricts disposition to posts|voids)",
    ),
    ("FA-REF-099", "library-only ScheduleCancel control entry"),
    (
        "FA-REF-100",
        "library-only EntryPayload structural invariant check",
    ),
    (
        "FA-REF-101",
        "library-only control payload submitted to post",
    ),
    ("FA-REF-102", "class not yet admitted by direct post"),
    ("FA-REF-103", "library-only EntryPayload book_id mismatch"),
    (
        "FA-REF-110",
        "attestation subject unknown or class disallows ManualAssertion",
    ),
    (
        "FA-REF-111",
        "multi-principal self-review SoD check on AgentUpload",
    ),
    (
        "FA-REF-112",
        "CLI preflight validates manual assertion reason code",
    ),
    (
        "FA-REF-113",
        "store corruption / attestation payload drift (exit 8)",
    ),
    ("FA-REF-114", "broken document custody chain"),
    (
        "FA-REF-115",
        "import run receipt OID list mismatch (exit 8)",
    ),
    ("FA-REF-116", "missing document blob in store (exit 5)"),
    ("FA-REF-117", "erasure blocked by active legal hold"),
    (
        "FA-REF-118",
        "release of unknown or already-released legal hold",
    ),
    ("FA-REF-119", "custody transfer by non-custodian principal"),
    (
        "FA-REF-120",
        "inclusion proof requested for entry after checkpoint frontier",
    ),
    (
        "FA-REF-121",
        "store corruption / accumulator chain drift (exit 8)",
    ),
    ("FA-REF-122", "concurrent checkpoint compare-and-set race"),
    (
        "FA-REF-123",
        "concurrent aggregate basis race during checkpoint",
    ),
    (
        "FA-REF-124",
        "consistency proof over non-extending accumulator states (exit 8)",
    ),
    ("FA-REF-125", "proof requested at sequence beyond book head"),
    (
        "FA-REF-126",
        "library-only unsupported ScopeIndexComplete predicate",
    ),
    (
        "FA-REF-127",
        "corrupt checkpoint state recomputation failure (exit 8)",
    ),
    (
        "FA-REF-128",
        "bundle inline documents requested without privileged capability",
    ),
    (
        "FA-REF-129",
        "bundle exceeds standalone verifier size / balance count limit",
    ),
    (
        "FA-REF-130",
        "migration chunk staged into finalized or abandoned MigrationRun",
    ),
    (
        "FA-REF-131",
        "migration finalize trial-balance tie-out mismatch",
    ),
    (
        "FA-REF-132",
        "migration chunk dated outside declared run periods",
    ),
    (
        "FA-REF-133",
        "balance proof over unfinalized staged migration history",
    ),
    (
        "FA-REF-134",
        "scratch replay over unsupported non-accounting commit history",
    ),
    (
        "FA-REF-135",
        "scratch replay SeqMap verification failure (exit 8)",
    ),
    (
        "FA-REF-140",
        "assert-balance value disagrees with journal fold",
    ),
    ("FA-REF-141", "legal hold cites unknown subject vertex"),
    (
        "FA-REF-142",
        "unprivileged read of governed document without derived redacted view",
    ),
    (
        "FA-REF-143",
        "corrupt redacted view commitment proof (exit 8)",
    ),
    (
        "FA-REF-144",
        "sweep under uncorroborated TimeEvidence tick (monotonic_ok = false)",
    ),
    ("FA-REF-146", "proof export exceeds inline transport limit"),
    (
        "FA-REF-147",
        "needs a checkpoint signed before the totals index existed, which no command makes any more; production.rs an_older_checkpoint_refuses_a_totals_only_balance_and_names_the_next_step refuses and runs the fix",
    ),
    (
        "FA-REF-148",
        "needs an account whose lifetime activity exceeds i128 at the unit's finest scale; exercised in fx_stock.rs retained_capacity_refuses_reports_but_preserves_historical_reads_inspection_and_export",
    ),
    (
        "FA-REF-150",
        "corrupt or tampered report certificate replay (exit 8)",
    ),
    (
        "FA-REF-152",
        "statement definition mapping partition / period check",
    ),
    ("FA-REF-153", "internal unwinding panic handler (exit 5)"),
    ("FA-REF-154", "library-only unregistered raw UnitId"),
    ("FA-REF-155", "key file permissions not 0600 (exit 4)"),
    ("FA-REF-156", "unissued capability token file"),
    (
        "FA-REF-159",
        "certificate replay under mismatched embedded registry digest (exit 4)",
    ),
    ("FA-REF-160", "library-only unpaired Replacement entry"),
    (
        "FA-REF-161",
        "AS ORIGINALLY REPORTED on period with neither issuance nor lock",
    ),
    (
        "FA-REF-165",
        "bank statement import predecessor continuity mismatch",
    ),
    (
        "FA-REF-166",
        "shared daily capability gross-debit ceiling exceeded",
    ),
    (
        "FA-REF-167",
        "store corruption / daily usage cell refold mismatch (exit 8)",
    ),
    (
        "FA-REF-168",
        "bank match confirmation ambiguity or occupied line/leg",
    ),
    (
        "FA-REF-169",
        "store corruption / bank match confirmation drift (exit 8)",
    ),
    (
        "FA-REF-171",
        "production reassigns Bates range of already-produced document",
    ),
    (
        "FA-REF-172",
        "statement issuance cites uncertified or mismatched period certificate",
    ),
    (
        "FA-REF-174",
        "AS REPORTED IN cites certificate that does not report the period",
    ),
    (
        "FA-REF-176",
        "out-of-order RestatementCase lifecycle transition",
    ),
    (
        "FA-REF-177",
        "case rehearsal diff certificate missing affected period or closed scenario",
    ),
    (
        "FA-REF-178",
        "case-bound entry posted outside Approved RestatementCase",
    ),
    (
        "FA-REF-179",
        "case disclosure document lacks independent Reviewed attestation",
    ),
    ("FA-REF-181", "adjustment proposal already booked or passed"),
    (
        "FA-REF-182",
        "booked adjustment entry legs or period differ from proposal",
    ),
    (
        "FA-REF-183",
        "proposed adjustment dated outside engagement scope_periods",
    ),
    (
        "FA-REF-186",
        "concurrent period state change during post (FCW witness)",
    ),
    (
        "FA-REF-187",
        "Revision entry in case scenario fails Revises delta shape",
    ),
    (
        "FA-REF-189",
        "GQL query aggregates or compares amounts across mixed units",
    ),
    (
        "FA-REF-192",
        "external subledger feed lacks independently reviewed detail workpaper",
    ),
    (
        "FA-REF-193",
        "PDF text extraction on image/scan without text layer",
    ),
    (
        "FA-REF-194",
        "consolidation missing ownership stake, role, or intercompany counterpart",
    ),
    (
        "FA-REF-195",
        "dimension value outside valid_from..valid_to window",
    ),
    (
        "FA-REF-196",
        "Canon rule static type/unit/balance check failure",
    ),
    (
        "FA-REF-197",
        "Restatement entry in case scenario fails Restates delta shape",
    ),
    (
        "FA-REF-198",
        "gross native/functional activity exceeds register_capacity",
    ),
    (
        "FA-REF-199",
        "retention cut inside active RetentionPolicy floor",
    ),
    (
        "FA-REF-200",
        "register checkpoint cadence exceeds active RetentionPolicy floor",
    ),
    (
        "FA-REF-201",
        "batch canonical LogicalDeltaTemplate exceeds max_batch_template_bytes (14,439,152 B)",
    ),
    (
        "FA-REF-203",
        "multi-principal Posted RestatementCase, retained original-report comparisons and reviewed Disclosure; exercised in fa/tests/restatement_case.rs, outside this single-step loop",
    ),
    (
        "FA-REF-204",
        "principal key generation, proof of possession and endorsed rotation; exercised in cli/principal_key.rs, outside this single-step loop",
    ),
    (
        "FA-REF-205",
        "an approver with no registered key, an unsigned approval and key rotation; exercised in cli/principal_key.rs and cli.rs as_flag_cannot_manufacture_second_approver, outside this single-step loop",
    ),
    (
        "FA-REF-206",
        "keyed principal attestation signing and rotation; exercised in cli/principal_key.rs, outside this single-step loop",
    ),
    (
        "FA-REF-208",
        "library/wire EntryPayload claiming schema_minor > SCHEMA_MINOR; CLI JSON intents stamp known schema minors; exercised in fa-journal/tests/genesis.rs",
    ),
    (
        "FA-REF-213",
        "Agent-profile capability token / MCP session PossibleDuplicate opt-in gate; exercised in plans.rs and fa-mcp/tests/e2e_stdio.rs",
    ),
    (
        "FA-REF-216",
        "closing over a scheduled reversal needs a book with a time zone; recurring.rs a_month_with_a_waiting_reversal_is_not_ready_to_close refuses, runs the fix and closes",
    ),
    (
        "FA-REF-217",
        "needs a clock record more than 366 days old, which no command can write; recurring.rs a_book_idle_for_more_than_a_year_can_sweep_again_after_confirming_the_gap refuses, runs the fix and sweeps",
    ),
    (
        "FA-REF-218",
        "its fix, fa sweep now, needs a book with a time zone; recurring.rs a_book_idle_for_more_than_a_year_can_sweep_again_after_confirming_the_gap refuses, sweeps and then confirms",
    ),
    (
        "FA-REF-219",
        "fixed-asset lifecycle and reporting-framework refusals (retired schedule depreciation, US GAAP impairment reversal, out-of-order lifecycle reversal); exercised in asset_cost.rs a_sold_van_cannot_depreciate_further_until_the_sale_is_reversed and a_partly_sold_van_is_impaired_and_restored_only_as_its_framework_allows",
    ),
    (
        "FA-REF-220",
        "its fix is three commands (record the clock, sign a checkpoint, repeat with it), outside this single-step loop; production.rs an_older_checkpoint_refuses_a_totals_only_balance_and_names_the_next_step refuses, runs them and verifies the bundle",
    ),
    (
        "FA-REF-221",
        "needs a revalued invoice that a receipt changed afterwards; fx_revaluation.rs a_receipt_after_an_item_revaluation_is_named_and_the_item_is_valued_again refuses and runs the fix's fx revalue at the next period end, and a_revalued_invoice_is_undone_without_an_invented_rate refuses undoing the undo",
    ),
];

#[test]
fn every_triggerable_fix_executes() {
    let reg = registry().expect("verbs.toml");
    let catalog = fa_registry::refusal_catalog::RefusalCatalog::embedded().expect("catalog");
    for row in &catalog.rows {
        let mut spans: Vec<&str> = row
            .fix
            .split('`')
            .skip(1)
            .step_by(2)
            .filter(|s| s.starts_with("fa "))
            .collect();
        if row.fix.starts_with("fa ") {
            spans.push(&row.fix);
        }
        for span in spans {
            let words: Vec<String> = span
                .split_whitespace()
                .skip(1)
                .map(|w| w.trim_end_matches([',', ';', ')']).to_string())
                .collect();
            if words
                .first()
                .is_some_and(|w| !w.starts_with('<') && !w.starts_with('-'))
            {
                assert!(
                    fix_verb(reg, &words).is_some(),
                    "catalog row {} ({}) fix {:?} names an unregistered verb in {:?}",
                    row.code,
                    row.name,
                    row.fix,
                    span
                );
            }
        }
    }
    let mut covered = BTreeSet::new();
    for case in CASES.iter().chain(MORE_CASES) {
        covered.extend(execute(case, &mut |_, _| {}));
    }
    let documented: BTreeSet<&str> = UNTRIGGERED_WITH_REASON.iter().map(|(c, _)| *c).collect();
    assert_eq!(
        documented.len(),
        UNTRIGGERED_WITH_REASON.len(),
        "duplicate code in UNTRIGGERED_WITH_REASON"
    );
    for code in &covered {
        assert!(
            !documented.contains(code),
            "{code} is both triggered by a case and listed in UNTRIGGERED_WITH_REASON"
        );
    }
    let untriggered: Vec<&str> = catalog
        .rows
        .iter()
        .map(|r| r.code.as_str())
        .filter(|c| !covered.contains(c))
        .collect();
    for code in &untriggered {
        assert!(
            documented.contains(code),
            "catalog code {code} is neither triggered by a case nor documented in UNTRIGGERED_WITH_REASON"
        );
    }
    println!(
        "fix executability: {} of {} catalog codes triggered and their fixes applied: {covered:?}; {} documented non-single-step codes",
        covered.len(),
        catalog.rows.len(),
        untriggered.len(),
    );
}

/// Planted negatives for the harness itself: a fix naming a verb the
/// registry lacks is refused, and a fix that leads back to the same refusal
/// instance fails.
#[test]
fn fix_naming_unknown_verb_fails() {
    let reg = registry().expect("verbs.toml");
    assert!(fix_verb(reg, &argv(&["amalgamate", "--all"])).is_none());
    assert!(fix_verb(reg, &argv(&["period", "list", "--json"])).is_some());
    // An "informational" fix that re-reads is not a repair of a refusal it
    // cannot change: resubmitting the closed-period post after reading the
    // period list returns the same instance, which the harness rejects.
    let closed = &CASES
        .iter()
        .find(|c| c.name == "closed-period")
        .expect("closed-period case");
    let planted = Case {
        name: "planted-same-refusal",
        entities: closed.entities,
        setup: closed.setup,
        base: None,
        prepare: None,
        trigger: closed.trigger,
        steps: &[
            ("FA-REF-010", Apply::Command),
            ("FA-REF-010", Apply::Command),
        ],
    };
    let outcome = std::panic::catch_unwind(|| execute(&planted, &mut |_, _| {}));
    let message = outcome
        .err()
        .and_then(|e| e.downcast::<String>().ok())
        .map(|s| *s)
        .unwrap_or_default();
    assert!(
        message.contains("led back to the same refusal"),
        "the harness must reject a fix that changes nothing: {message:?}"
    );
}
