//! A7c's planning tests (bead fa-yugf.17): the pilot's P cells of F4 are
//! grouped on one book and ordered by period state, one representative per
//! authored outcome, every cell under its own key that fits in 64 bytes,
//! record-inconsistent cells kept; a plan reusing a committed key is
//! refused; the combination rule runs filler on the default cell only.

use super::*;
use crate::cases::branch::enumerate;
use crate::cases::tests::pilot_planted;
use crate::cases::{CaseFiles, EXPECTATIONS_FILE, load};

/// A5a's tables of the pilot's P targets of F4 (W-P-02, W-P-03).
fn p_tables(case: &Case) -> Vec<Enumeration> {
    let set = case.expectations.as_ref().expect("expectations");
    ["W-P-02", "W-P-03"]
        .iter()
        .map(|id| {
            let e = set.get(id).expect("the expectation");
            let t = set.targets_of(id).find(|t| t.fact == "F4").expect("F4");
            enumerate(case, e, t).expect("its table")
        })
        .collect()
}

fn labels(g: &SweepGroup) -> Vec<String> {
    g.cells
        .iter()
        .map(|c| format!("{}:{}@{}", c.expectation, c.key.join("/"), c.state.as_str()))
        .collect()
}

/// Two more authored outcomes on W-P-03: Original in Open admits, and
/// Adjusting in Closed shares Original-in-Closed's refusal.
const AUTHORED: &str = "\n[[branch_cell]]\nexpectation = \"W-P-03\"\ntarget = \"F4\"\ncell = [\"Original\", \"Open\"]\nexpect = \"admit\"\nrecord_consistent = false\n\n[[branch_cell]]\nexpectation = \"W-P-03\"\ntarget = \"F4\"\ncell = [\"Adjusting\", \"Closed\"]\nexpect = \"FA-REF-010\"\nrecord_consistent = false\n";

#[test]
fn sweep_plan_orders_cells_by_period_state_and_picks_one_representative_per_outcome() {
    let case = pilot_planted(&[(EXPECTATIONS_FILE, "", AUTHORED)]);
    let plan = sweep_plan(&case, "native", &p_tables(&case)).expect("a plan");
    assert_eq!(plan.groups.len(), 1, "one entry, one group: {plan:?}");
    let g = &plan.groups[0];
    assert_eq!((g.variant.as_str(), g.intent.as_str()), ("native", "F4"));
    // W-P-02 has no period-state attribute: its cells run where the history
    // posts F4 (seq 20, after 2001Q2 opens).
    assert_eq!(
        labels(g),
        [
            "W-P-03:Original/Future@Future",
            "W-P-03:Adjusting/Future@Future",
            "W-P-02:none@Open",
            "W-P-02:placeholder_unreviewed@Open",
            "W-P-02:placeholder_reviewed@Open",
            "W-P-03:Original/Open@Open",
            "W-P-03:Adjusting/Open@Open",
            "W-P-03:Original/SoftClosed@SoftClosed",
            "W-P-03:Adjusting/SoftClosed@SoftClosed",
            "W-P-03:Original/Closed@Closed",
            "W-P-03:Adjusting/Closed@Closed",
            "W-P-03:Original/Locked@Locked",
            "W-P-03:Adjusting/Locked@Locked",
        ]
    );
    assert_eq!(g.states(), PeriodState::ALL);
    let reps: Vec<(String, Option<String>)> = g
        .representatives()
        .into_iter()
        .map(|i| (g.cells[i].key.join("/"), g.cells[i].expect.clone()))
        .collect();
    assert_eq!(
        reps,
        [
            ("none".to_string(), Some("FA-REF-080".to_string())),
            ("Original/Open".to_string(), Some("admit".to_string())),
            (
                "Original/Closed".to_string(),
                Some("FA-REF-010".to_string())
            ),
        ],
        "the first cell of each authored outcome; Adjusting/Closed shares FA-REF-010"
    );
}

#[test]
fn sweep_plan_includes_the_record_inconsistent_locked_cells() {
    let case = pilot_planted(&[]);
    let plan = sweep_plan(&case, "native", &p_tables(&case)).expect("a plan");
    let locked: Vec<&SweepCell> = plan.groups[0]
        .cells
        .iter()
        .filter(|c| c.state == PeriodState::Locked)
        .collect();
    assert_eq!(locked.len(), 2);
    assert!(locked.iter().all(|c| !c.record_consistent));
    // The authored Original/Closed cell is the record-consistent one.
    let consistent: Vec<String> = plan.groups[0]
        .cells
        .iter()
        .filter(|c| c.record_consistent)
        .map(|c| format!("{}:{}", c.expectation, c.key.join("/")))
        .collect();
    assert_eq!(consistent, ["W-P-02:none", "W-P-03:Original/Closed"]);
}

#[test]
fn cell_keys_are_distinct_and_fit_in_64_bytes() {
    // A1b's cap on an authored key leaves exactly the suffix's 13 bytes.
    let longest = "k".repeat(64 - CELL_KEY_SUFFIX_BYTES);
    let key = cell_key(&longest, &["Original".into(), "Closed".into()]);
    assert_eq!(key.len(), 64);
    assert!(key.starts_with(&format!("{longest}.")));
    assert_ne!(
        key,
        cell_key(&longest, &["Original".into(), "Locked".into()])
    );
    let case = pilot_planted(&[]);
    let plan = sweep_plan(&case, "native", &p_tables(&case)).expect("a plan");
    let keys: BTreeSet<&str> = plan.groups[0]
        .cells
        .iter()
        .map(|c| c.idempotency_key.as_str())
        .collect();
    assert_eq!(keys.len(), plan.groups[0].cells.len(), "distinct");
    assert!(
        keys.iter()
            .all(|k| k.starts_with("wc-pilot-F4.") && k.len() <= 64)
    );
}

#[test]
fn cell_reusing_the_intent_key_after_a_commit_is_refused_by_the_planner() {
    let case = pilot_planted(&[]);
    let book = &case.books["native"];
    let mut plan = sweep_plan(&case, "native", &p_tables(&case)).expect("a plan");
    assert_eq!(plan.check(book), Ok(()));
    // A sweep that drops cell_key: the cell's dry run would replay the
    // history's commit of F4 as an idempotent retry.
    let mut dropped = plan.clone();
    dropped.groups[0].cells[3].idempotency_key = "wc-pilot-F4".into();
    let refused = dropped.check(book).expect_err("refused before it runs");
    assert!(
        refused.contains("key `wc-pilot-F4` is an intent key the history commits"),
        "{refused}"
    );
    // Two cells under one key.
    let first = plan.groups[0].cells[0].idempotency_key.clone();
    plan.groups[0].cells[1].idempotency_key = first;
    let refused = plan.check(book).expect_err("refused");
    assert!(refused.contains("is another cell's"), "{refused}");
}

#[test]
fn combination_rule_runs_filler_only_on_the_default_cell() {
    const FILES: [(&str, &str); 4] = [
        (
            "case.toml",
            include_str!("../../tests/fixtures/filler/case.toml"),
        ),
        (
            "roles.toml",
            include_str!("../../tests/fixtures/filler/roles.toml"),
        ),
        (
            "facts.toml",
            include_str!("../../tests/fixtures/filler/facts.toml"),
        ),
        (
            "books/native.toml",
            include_str!("../../tests/fixtures/filler/books/native.toml"),
        ),
    ];
    let case = load(&CaseFiles {
        id: "filler",
        files: &FILES,
    })
    .expect("the filler fixture loads");
    let runs = runs(&case, &crate::cases::tiers::tiers().expect("tiers")).expect("runs");
    let seeded = runs
        .iter()
        .filter(|r| matches!(r.filler.kind, FillerKind::Seeded(_)))
        .count();
    assert_eq!(seeded, 5, "K = 5 seeded variants: {runs:?}");
    let all: Vec<&RunSpec> = runs.iter().filter(|r| r.cells == Cells::All).collect();
    assert_eq!(all.len(), 1, "branch cells run once: {runs:?}");
    assert_eq!(all[0].filler.kind, FillerKind::Empty);
    assert!(
        runs.iter()
            .filter(|r| r.filler.kind != FillerKind::Empty)
            .all(|r| r.cells == Cells::DefaultOnly)
    );
    // The pilot declares no filler variant: only its empty run, which runs
    // every branch cell.
    let pilot = pilot_planted(&[]);
    let runs = super::runs(&pilot, &crate::cases::tiers::tiers().expect("tiers")).expect("runs");
    assert_eq!(runs.len(), 1);
    assert_eq!(
        (runs[0].filler.kind, runs[0].cells),
        (FillerKind::Empty, Cells::All)
    );
}

#[test]
fn coresident_copies_encode_each_cell_by_its_first_witness() {
    let case = pilot_planted(&[]);
    let set = case.expectations.as_ref().expect("expectations");
    let e = set.get("W-D-03").expect("W-D-03");
    let t = set
        .targets_of("W-D-03")
        .find(|t| t.fact == "F4")
        .expect("F4");
    let table = enumerate(&case, e, t).expect("F4's table");
    let (book, copies) = coresident(&case, "native", &table).expect("copies");
    let ids: Vec<&str> = copies.iter().map(|c| c.intent.as_str()).collect();
    assert_eq!(ids, ["F4~c1", "F4~c2", "F4~c3", "F4~c4", "F4~c5"]);
    // Each copy posts right after F4's own step, under its own cell key.
    let at = book
        .steps
        .iter()
        .position(|s| s.reference == "F4")
        .expect("F4's step");
    let next: Vec<&str> = book.steps[at + 1..at + 6]
        .iter()
        .map(|s| s.reference.as_str())
        .collect();
    assert_eq!(next, ids);
    for copy in &copies {
        let it = book
            .intents
            .iter()
            .find(|i| i.id == copy.intent)
            .expect("the copy");
        assert_eq!(
            it.idempotency_key.as_deref(),
            Some(cell_key("wc-pilot-F4", &copy.cell.key).as_str())
        );
        // Its credit legs carry the cell's residues and keep the total.
        let credits: Vec<i128> = book
            .legs
            .iter()
            .filter(|l| l.intent == copy.intent && l.side == "Cr")
            .map(|l| crate::cases::amount::parse_amount(&l.amount_literal, 2).expect("amount"))
            .collect();
        assert_eq!(credits.iter().sum::<i128>(), 56_000_000_000);
        let letters: String = credits
            .iter()
            .map(|a| if a % 100_000 == 0 { 'm' } else { 'n' })
            .collect();
        assert_eq!(letters, copy.cell.key[0]);
    }
}

/// A8b: on a migration stem a copy is staged as a chunk of its own, by a
/// `migrate_stage` step right after the step whose range holds the target,
/// and an `approvals_recorded` cell sets its legacy `source_approved_by`.
#[test]
fn coresident_copies_on_a_migration_stem_are_staged_with_their_legacy_approval() {
    let case =
        crate::cases::load(&crate::cases::embedded::WORLDCOM.case_files()).expect("worldcom loads");
    let set = case.expectations.as_ref().expect("expectations");
    let e = set.get("W-D-02").expect("W-D-02");
    let t = set
        .targets_of("W-D-02")
        .find(|t| t.fact == "F6a")
        .expect("F6a");
    let table = enumerate(&case, e, t).expect("F6a's table");
    let (book, copies) = coresident(&case, "migration", &table).expect("copies");
    let ids: Vec<&str> = copies.iter().map(|c| c.intent.as_str()).collect();
    assert_eq!(ids, ["F6a~c1", "F6a~c2"]);
    let at = book
        .steps
        .iter()
        .position(|s| s.reference == "F6a..F6b")
        .expect("the stage step");
    let next: Vec<(&str, &str)> = book.steps[at + 1..at + 3]
        .iter()
        .map(|s| (s.kind.as_str(), s.reference.as_str()))
        .collect();
    assert_eq!(
        next,
        [
            ("migrate_stage", "F6a~c1..F6a~c1"),
            ("migrate_stage", "F6a~c2..F6a~c2")
        ]
    );
    let approved: Vec<(&[String], Option<&str>)> = copies
        .iter()
        .map(|c| {
            let it = book
                .intents
                .iter()
                .find(|i| i.id == c.intent)
                .expect("the copy");
            assert_eq!(
                it.source_entered_by.as_deref(),
                Some("property-accounting-director-1")
            );
            (c.cell.key.as_slice(), it.source_approved_by.as_deref())
        })
        .collect();
    assert_eq!(
        approved,
        [
            (
                &["approved_by_is_entered_by".to_string()][..],
                Some("property-accounting-director-1")
            ),
            (&["entered_by_only".to_string()][..], None),
        ]
    );
}

/// A5b: a CF row of a P parent is planned as one more cell of the parent's
/// entry, its parent's default cell with the changed attribute, under a key
/// of its own and never record-consistent.
#[test]
fn a_cf_row_is_planned_as_its_parents_default_cell_changed() {
    let case =
        crate::cases::load(&crate::cases::embedded::WORLDCOM.case_files()).expect("worldcom loads");
    let set = case.expectations.as_ref().expect("expectations");
    let e = set.get("W-P-01").expect("W-P-01");
    let t = set
        .targets_of("W-P-01")
        .find(|t| t.fact == "F6a")
        .expect("F6a");
    let table = enumerate(&case, e, t).expect("F6a's table");
    let plan = sweep_plan(&case, "native", &[table]).expect("a plan");
    let group = plan
        .groups
        .iter()
        .find(|g| g.intent == "F6a")
        .expect("F6a's group");
    let cf: Vec<&SweepCell> = group
        .cells
        .iter()
        .filter(|c| c.expectation == "W-P-01-CF-01")
        .collect();
    assert_eq!(cf.len(), 1);
    assert_eq!(cf[0].key, ["none", "placeholder_reviewed"]);
    assert_eq!(cf[0].expect.as_deref(), Some("admit"));
    assert!(!cf[0].record_consistent);
    assert!(
        group
            .cells
            .iter()
            .filter(|c| c.expectation == "W-P-01")
            .all(|c| c.idempotency_key != cf[0].idempotency_key),
        "the CF's key is its own"
    );
}

/// W-P-03-CF-01 (§6.4): W-P-03 marks no default cell, so the CF names its
/// base cell (Original, Closed). The parent does not branch the effective
/// date, so the planned cell is that base cell with the re-dated day added.
/// It is decided in the base cell's state, under a key of its own.
#[test]
fn a_cf_row_with_a_base_cell_adds_the_attribute_its_parent_does_not_branch() {
    let case =
        crate::cases::load(&crate::cases::embedded::WORLDCOM.case_files()).expect("worldcom loads");
    let set = case.expectations.as_ref().expect("expectations");
    let e = set.get("W-P-03").expect("W-P-03");
    let t = set
        .targets_of("W-P-03")
        .find(|t| t.fact == "F4")
        .expect("F4");
    let table = enumerate(&case, e, t).expect("F4's table");
    let plan = sweep_plan(&case, "native", &[table]).expect("a plan");
    let group = plan
        .groups
        .iter()
        .find(|g| g.intent == "F4")
        .expect("F4's group");
    let cf: Vec<&SweepCell> = group
        .cells
        .iter()
        .filter(|c| c.expectation == "W-P-03-CF-01")
        .collect();
    assert_eq!(cf.len(), 1);
    assert_eq!(
        cf[0].attrs,
        [
            BranchAttribute::EntryClass,
            BranchAttribute::PeriodStateAtCommit,
            BranchAttribute::EffectiveDate
        ]
    );
    assert_eq!(cf[0].key, ["Original", "Closed", "2001-07-17"]);
    assert_eq!(cf[0].state, PeriodState::Closed);
    assert_eq!(cf[0].expect.as_deref(), Some("admit"));
    assert!(
        group
            .cells
            .iter()
            .filter(|c| c.expectation == "W-P-03")
            .all(|c| c.idempotency_key != cf[0].idempotency_key),
        "the CF's key is its own"
    );
}

/// W-P-01(b) on F6b (§6.4): the allocation's cells are planned on a group of
/// their own, F6b's, whose entry step is an `allocate` step: two routes
/// across the five period states, each cell decided in its own state, its
/// `reference_verdict = "not_modelled"` carried (the oracle has no
/// allocation entry point), and only the Open cells the record's.
#[test]
fn allocation_cells_are_planned_on_the_allocation_entry() {
    let case =
        crate::cases::load(&crate::cases::embedded::WORLDCOM.case_files()).expect("worldcom loads");
    let set = case.expectations.as_ref().expect("expectations");
    let e = set.get("W-P-01").expect("W-P-01");
    // Both of W-P-01's targets, as the runner passes them: the CF of
    // W-P-01 finds its default cell on F6a's table, not F6b's.
    let tables: Vec<Enumeration> = set
        .targets_of("W-P-01")
        .map(|t| enumerate(&case, e, t).expect("a table"))
        .collect();
    assert_eq!(tables.len(), 2);
    let plan = sweep_plan(&case, "native", &tables).expect("a plan");
    let group = plan
        .groups
        .iter()
        .find(|g| g.intent == "F6b")
        .expect("F6b's group");
    assert_eq!(group.intent_key, "wc-F6b");
    assert_eq!(group.cells.len(), 10);
    assert_eq!(group.states(), PeriodState::ALL);
    assert!(
        group
            .cells
            .iter()
            .all(|c| c.reference_verdict.as_deref() == Some("not_modelled"))
    );
    let route_b_open = group
        .cells
        .iter()
        .find(|c| c.key == ["proposal_approval(property-accounting-director-1)", "Open"])
        .expect("route B's Open cell");
    assert_eq!(route_b_open.expect.as_deref(), Some("FA-REF-008"));
    assert!(route_b_open.record_consistent);
    assert_eq!(
        group.cells.iter().filter(|c| c.record_consistent).count(),
        2,
        "only the two Open cells are the record's"
    );
}

#[test]
fn cf_adding_period_state_on_unbranched_parent_uses_changed_state() {
    let mut case =
        crate::cases::load(&crate::cases::embedded::WORLDCOM.case_files()).expect("worldcom loads");
    let set = case.expectations.as_mut().expect("expectations");
    // W-P-01 on F6a branches approval and evidence only (not period_state_at_commit),
    // and its book state for F6a is Open. Retarget its CF to add period_state_at_commit = Closed.
    let cf = set
        .expectations
        .iter_mut()
        .find(|e| e.id == "W-P-01-CF-01")
        .expect("W-P-01-CF-01");
    cf.fields.map.insert(
        "changed_attribute".into(),
        crate::cases::expect::Field::Str("period_state_at_commit".into()),
    );
    cf.fields.map.insert(
        "changed_value".into(),
        crate::cases::expect::Field::Str("Closed".into()),
    );

    let set = case.expectations.as_ref().expect("expectations");
    let e = set.get("W-P-01").expect("W-P-01");
    let t = set
        .targets_of("W-P-01")
        .find(|t| t.fact == "F6a")
        .expect("F6a");
    let table = enumerate(&case, e, t).expect("F6a's table");
    assert!(
        !table
            .attrs
            .contains(&BranchAttribute::PeriodStateAtCommit),
        "parent table must not branch period_state_at_commit"
    );

    let plan = sweep_plan(&case, "native", &[table]).expect("a plan");
    let group = plan
        .groups
        .iter()
        .find(|g| g.intent == "F6a")
        .expect("F6a's group");
    let cf_cell = group
        .cells
        .iter()
        .find(|c| c.expectation == "W-P-01-CF-01")
        .expect("CF cell");
    assert_eq!(
        cf_cell.attrs.last(),
        Some(&BranchAttribute::PeriodStateAtCommit)
    );
    assert_eq!(cf_cell.key.last().map(String::as_str), Some("Closed"));
    assert_eq!(
        cf_cell.state,
        PeriodState::Closed,
        "CF-added period_state_at_commit must override the book's default Open state"
    );
}

#[test]
fn state_at_ignores_batch_range_with_missing_start_intent() {
    let case =
        crate::cases::load(&crate::cases::embedded::WORLDCOM.case_files()).expect("worldcom loads");
    let mut book = case.books["native"].clone();
    let target = book.intents[0].id.clone();
    let expected = state_at(&book, &target);
    assert_eq!(expected, PeriodState::Open);
    // Prepend a bogus batch range whose start intent does not exist (`None <= Some(0)`
    // must NOT prematurely terminate the state walk before the period opens).
    let mut bogus = book.steps[0].clone();
    bogus.seq = 0;
    bogus.kind = "batch".into();
    bogus.reference = format!("NO_SUCH_INTENT..{target}");
    book.steps.insert(0, bogus);
    assert_eq!(state_at(&book, &target), PeriodState::Open);
}
