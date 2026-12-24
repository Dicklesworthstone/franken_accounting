//! The reference differential (plan §16.2, bead fa-d93): one seeded history
//! of posts, reversals, retries, and period transitions is applied to the
//! real kernel on the substrate and to the naive oracle; every verdict and
//! every register cell must agree. The oracle has its own arithmetic and its
//! own copy of the refusal codes, so agreement is evidence about the kernel,
//! not an echo.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::{Budget, Cx};
use fa_journal::evidence::{Document, add_document};
use fa_journal::*;
use fa_model::{
    ControlPayload, Disposition, EntryClass, EntryOrigin, EntryPayload, EntryRef, Erasable,
    EvidenceRef, Id128, LegPayload, Oid, Pending, PeriodRef, SealKey, Settlement, Supersession,
    SupersessionKind, SymbolTable, account_vid, dimension_vid, entity_value_vid, legal_entity_vid,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_reference::{
    Account, Cell, DimensionTag, DimensionValue, DraftVerdict, Int, Intent, Leg, Limit, Oracle,
    Resolve, Settle, Verdict,
};
use fa_registers::{
    EntityCellKey, RegisterEquals, TrialBalance, balance_as_of, check_register_equals,
    explain_balance, fold_period, fold_period_by_entity, open_items, period_activity,
    register_equals, trial_balance, trial_balance_at, verify_availability, verify_entities,
    verify_open_items,
};
use fa_time::{DateDay, FiscalCalendar, PeriodKind, PeriodState, PeriodTransition};
use fgdb::{Database, DatabaseKeys, MemVfs, WriteBatch};
use fgdb_types::context::PurposeContexts;
use fgdb_types::ids::DatabaseSecurityNamespaceId;
use fgdb_types::{CommitSeq, VId};

const PRINCIPAL: VId = VId(7);

#[path = "differential/checkpoint_recovery.rs"]
mod checkpoint_recovery;
#[path = "differential/empty_checkpoint_repair.rs"]
mod empty_checkpoint_repair;
#[path = "differential/large_pending_state.rs"]
mod large_pending_state;
#[path = "differential/shared_outcome_keys.rs"]
mod shared_outcome_keys;

#[path = "differential/batches_drafts_dimensions.rs"]
mod batches_drafts_dimensions;
#[path = "differential/campaign.rs"]
mod campaign;
#[path = "differential/entities_authority.rs"]
mod entities_authority;
#[path = "differential/harness.rs"]
mod harness;
#[path = "differential/incremental.rs"]
mod incremental;
#[path = "differential/limits_budgets.rs"]
mod limits_budgets;
#[path = "differential/serial_temporal.rs"]
mod serial_temporal;
#[path = "differential/timed_sweeps.rs"]
mod timed_sweeps;

use campaign::{
    Schedule, TraceStep, campaign, campaign_failure, configured_seed_indices, ddmin, seed_indices,
};
use entities_authority::{ENTITY_CHART, kernel_entity_fold, oracle_entity_fold};
use harness::*;
use incremental::{correction_outcome, reclass_outcome};
use limits_budgets::{BUDGETED, assert_cell_in};
use serial_temporal::{
    assert_amounts, assert_serial_replay, assert_temporal_report, panic_text, post_temporal,
    run_serial_equivalence_seeds, temporal_intent,
};
use timed_sweeps::{
    kernel_post_timed, kernel_sweep, kernel_tick, kernel_tick_raw, sweep_both, tick_request,
};

/// fa-xvba (plan §8.2 Reclassifies): the kernel and the independent oracle
/// agree on every reclassification of one entry: partial moves bounded by
/// what earlier live ones left, a move back where it came from, an
/// unregistered reason, a reversed reclassification giving its amount back,
/// and the Closed period's post_closed and approval; their folds agree.
#[test]
fn reclass_agrees_with_reference() {
    let (mut kernel, mut oracle, _) = setup();
    open_period(&mut kernel, &mut oracle, "FY2026-P04", 0);
    let mut refs = Vec::new();
    let day = DateDay::parse("2026-04-15").unwrap();
    let original = maintenance_intent("Original", day, 1_000, "rc-original");
    let target = correction_outcome(
        &mut kernel,
        &mut oracle,
        &mut refs,
        &original,
        Ok("FY2026-P04"),
    )
    .unwrap();
    let unit = UnitRegistry::with_defaults().lookup("USD").unwrap().0;
    let leg = |side, account: &str, mantissa| Leg {
        side,
        account: account.into(),
        unit,
        entity: None,
        mantissa,
    };
    let mv = |amount: i128, key: &str, to: &str| {
        let mut intent = maintenance_intent("Reclassification", day, 0, key);
        intent.legs = vec![
            leg(fa_reference::Side::Credit, "6000", amount),
            leg(fa_reference::Side::Debit, to, amount),
        ];
        intent
    };
    let (k, o, r) = (&mut kernel, &mut oracle, &mut refs);
    let mut unrelated = mv(1, "rc-unrelated-pair", "1200");
    unrelated.legs.extend([
        leg(fa_reference::Side::Debit, "1200", 50_000),
        leg(fa_reference::Side::Credit, "1000", 50_000),
    ]);
    reclass_outcome(k, o, r, &unrelated, target, Err("FA-REF-185"));
    let first = reclass_outcome(
        k,
        o,
        r,
        &mv(300, "rc-300", "1200"),
        target,
        Ok("FY2026-P04"),
    )
    .unwrap();
    reclass_outcome(
        k,
        o,
        r,
        &mv(800, "rc-800", "1200"),
        target,
        Err("FA-REF-185"),
    );
    reclass_outcome(
        k,
        o,
        r,
        &mv(100, "rc-back", "6000"),
        target,
        Err("FA-REF-185"),
    );
    let mut unreasoned = mv(100, "rc-zero", "1200");
    unreasoned.supersession_reason = 0;
    reclass_outcome(k, o, r, &unreasoned, target, Err("FA-REF-054"));
    // Reversing the first reclassification gives its 300 back.
    let mut undo = mv(300, "rc-undo", "1200");
    undo.class = "Reversal".into();
    undo.reverses = Some(first);
    for l in &mut undo.legs {
        l.side = l.side.flipped();
    }
    correction_outcome(k, o, r, &undo, Ok("FY2026-P04"));
    reclass_outcome(
        k,
        o,
        r,
        &mv(1_000, "rc-all", "1200"),
        target,
        Ok("FY2026-P04"),
    );
    reclass_outcome(k, o, r, &mv(1, "rc-1", "1200"), target, Err("FA-REF-185"));
    let maintained = maintain(&mut kernel, "FY2026-P04");
    maintained_matches_oracle(&maintained, &oracle, kernel.book.book_id);

    // A Closed period admits a reclassification only under post_closed with
    // one approval, in both engines.
    let other = maintenance_intent("Original", day, 50, "rc-other");
    let other = correction_outcome(
        &mut kernel,
        &mut oracle,
        &mut refs,
        &other,
        Ok("FY2026-P04"),
    )
    .unwrap();
    let closed = kernel_transition(&mut kernel, "FY2026-P04", PeriodTransition::Close, 1)
        .expect("close the real period");
    let expected = oracle
        .transition("FY2026-P04", PeriodTransition::Close)
        .expect("close the oracle period");
    assert_eq!((closed.from, closed.to), expected);
    let (k, o, r) = (&mut kernel, &mut oracle, &mut refs);
    reclass_outcome(
        k,
        o,
        r,
        &mv(10, "rc-closed", "1200"),
        other,
        Err("FA-REF-011"),
    );
    let mut granted = mv(10, "rc-closed", "1200");
    granted.ops.push("post_closed".into());
    reclass_outcome(k, o, r, &granted, other, Err("FA-REF-012"));
}

#[test]
fn correction_period_order_and_reasons_match_independent_oracle_across_seeds() {
    incremental::correction_period_order_and_reasons_match_independent_oracle_across_seeds();
}

#[test]
fn incremental_registers_consume_only_new_entries_and_release_the_original_period() {
    incremental::incremental_registers_consume_only_new_entries_and_release_the_original_period();
}

#[test]
fn incremental_pending_overflow_can_resolve_before_the_consumed_frontier() {
    incremental::incremental_pending_overflow_can_resolve_before_the_consumed_frontier();
}

#[test]
fn atomic_pending_overflow_rebuild_preserves_the_consumed_frontier() {
    incremental::atomic_pending_overflow_rebuild_preserves_the_consumed_frontier();
}

#[test]
fn atomic_pending_resolutions_agree_with_oracle_and_maintained_registers() {
    incremental::atomic_pending_resolutions_agree_with_oracle_and_maintained_registers();
}

#[test]
fn availability_releases_prior_reservations_before_same_commit_births() {
    incremental::availability_releases_prior_reservations_before_same_commit_births();
}

#[test]
fn maintained_trial_balances_equal_the_literal_fold_at_every_step() {
    incremental::maintained_trial_balances_equal_the_literal_fold_at_every_step();
}

#[test]
fn a_maintained_head_read_decodes_only_its_tail_regardless_of_unrelated_history() {
    incremental::a_maintained_head_read_decodes_only_its_tail_regardless_of_unrelated_history();
}

#[test]
fn a_drifted_register_cell_is_never_served() {
    incremental::a_drifted_register_cell_is_never_served();
}

#[test]
fn historical_maintained_reports_pin_cells_tail_and_pending_resolution() {
    incremental::historical_maintained_reports_pin_cells_tail_and_pending_resolution();
}

#[test]
fn historical_maintained_reports_use_literal_fallback_before_cache_publication() {
    incremental::historical_maintained_reports_use_literal_fallback_before_cache_publication();
}

#[test]
fn historical_maintained_reports_fall_back_on_snapshot_corruption() {
    incremental::historical_maintained_reports_fall_back_on_snapshot_corruption();
}

#[test]
fn incremental_registers_reject_stale_or_foreign_preparation_and_recover_after_reopen() {
    incremental::incremental_registers_reject_stale_or_foreign_preparation_and_recover_after_reopen(
    );
}

#[test]
fn incremental_registers_verify_corruption_and_rebuild_without_changing_journal() {
    incremental::incremental_registers_verify_corruption_and_rebuild_without_changing_journal();
}

#[test]
fn incremental_registers_consume_every_expiry_in_a_single_commit() {
    incremental::incremental_registers_consume_every_expiry_in_a_single_commit();
}

#[test]
fn public_post_provenance_and_envelope_claims_match_the_independent_oracle() {
    incremental::public_post_provenance_and_envelope_claims_match_the_independent_oracle();
}

/// fa-cvg: once the period law admits a transition, its reason must be
/// registered in its scope (`period_control`, or `period_reopen` for a
/// reopen), in both engines. At every step of a period's life (open, soft
/// close, reopen, soft close, close, lock) each unregistered reason is
/// refused FA-REF-041 with an unchanged frontier, and the registered reason
/// then moves both engines.
#[test]
fn kernel_and_oracle_agree_on_period_transition_reasons() {
    let (mut k, mut oracle, periods) = setup();
    let code = periods[4].clone();
    let capability = Capability::embedded(PRINCIPAL, &["close", "reopen"]).expect("ops");
    let control = [0, 4, 99, u16::MAX];
    let steps = [
        (PeriodTransition::Open, control),
        (PeriodTransition::SoftClose, control),
        (
            PeriodTransition::Reopen {
                to: PeriodState::Open,
            },
            [0, 5, 99, u16::MAX],
        ),
        (PeriodTransition::SoftClose, control),
        (PeriodTransition::Close, control),
        (PeriodTransition::Lock, control),
    ];
    for (i, (t, unregistered)) in steps.into_iter().enumerate() {
        for (j, reason) in unregistered.into_iter().enumerate() {
            let before = k.db.frontier().unwrap();
            let step = 50_000 + 10 * i as u64 + j as u64;
            let kernel = kernel_transition_under(&mut k, &code, t, step, reason, &capability, &[])
                .expect_err("an unregistered reason is refused");
            let model = oracle
                .transition_with_reason(&code, t, reason)
                .expect_err("the oracle refuses an unregistered reason");
            assert_eq!(
                (kernel.code, kernel.exit),
                (model, fa_journal::refusal::exit::REFUSAL),
                "{code} {t:?} reason {reason}: {kernel}"
            );
            assert_eq!(
                k.db.frontier().unwrap(),
                before,
                "{code} {t:?} reason {reason}: nothing written"
            );
        }
        let kernel = kernel_transition(&mut k, &code, t, 50_100 + i as u64)
            .expect("the registered reason 1 admits");
        let model = oracle
            .transition_with_reason(&code, t, 1)
            .expect("the oracle admits reason 1");
        assert_eq!((kernel.from, kernel.to), model, "{code} {t:?}");
    }
}

#[test]
fn kernel_and_oracle_agree_on_a_generated_history() {
    campaign::kernel_and_oracle_agree_on_a_generated_history();
}

#[test]
fn kernel_and_oracle_agree_on_generated_histories_across_seeds() {
    campaign::kernel_and_oracle_agree_on_generated_histories_across_seeds();
}

#[test]
fn multi_seed_campaign_tier1() {
    campaign::multi_seed_campaign_tier1();
}

/// fa-2ihd acceptance (found and shrunk): a planted divergence, the harness
/// treating the period law's closed-period refusal (FA-REF-011) as a
/// disagreement, which is what a kernel admitting an Original in a Closed
/// period produces (registries/mutants.toml MUT-035 is that kernel
/// mutation), is found on the canonical seed's history and shrunk by ddmin
/// to at most 10 steps that still diverge at the same step. The reproducer
/// (seed and steps) is printed.
#[test]
fn planted_mutation_found_and_shrunk() {
    let seed = 0x9E37_79B9_7F4A_7C15;
    let plant = Some("FA-REF-011");
    let trace = campaign(seed, Schedule::All, None, false).trace;
    assert_eq!(trace.len(), 640);
    let full = campaign_failure(seed, Schedule::Steps(&trace), plant)
        .expect("the canonical history reaches a closed-period refusal");
    let at = full
        .split("step ")
        .nth(1)
        .and_then(|rest| rest.split(':').next())
        .and_then(|n| n.parse::<u64>().ok())
        .unwrap_or_else(|| panic!("no step in {full}"));
    assert!(full.contains("planted divergence: FA-REF-011"), "{full}");
    let marker = format!("step {at}: planted divergence: FA-REF-011");
    let fails = |kept: &[TraceStep]| {
        campaign_failure(seed, Schedule::Steps(kept), plant).is_some_and(|m| m.contains(&marker))
    };
    let prefix: Vec<TraceStep> = trace.iter().copied().filter(|s| s.step <= at).collect();
    assert!(fails(&prefix), "the replayed prefix reproduces {marker}");
    let shrunk = ddmin(prefix, &fails);
    let steps: Vec<u64> = shrunk.iter().map(|s| s.step).collect();
    eprintln!("fa-2ihd reproducer: seed {seed:#x}, steps {steps:?} ({marker})");
    assert!(
        shrunk.len() <= 10,
        "shrunk to {} steps: {steps:?}",
        shrunk.len()
    );
    assert!(fails(&shrunk), "the shrunk schedule still diverges");
    assert!(steps.contains(&at), "{steps:?}");
}

#[test]
fn ddmin_keeps_exactly_the_steps_a_failure_needs() {
    campaign::ddmin_keeps_exactly_the_steps_a_failure_needs();
}

#[test]
fn differential_seed_shards_preserve_exact_nonoverlapping_ranges() {
    assert_eq!(configured_seed_indices(None, None).unwrap(), 1..9);
    assert_eq!(
        configured_seed_indices(Some("1"), Some("50")).unwrap(),
        1..51
    );
    assert_eq!(
        configured_seed_indices(Some("51"), Some("50")).unwrap(),
        51..101
    );
    assert_eq!(
        configured_seed_indices(Some("126"), Some("125")).unwrap(),
        126..251
    );
}

#[test]
fn differential_seed_configuration_rejects_empty_invalid_and_overflowing_shards() {
    campaign::differential_seed_configuration_rejects_empty_invalid_and_overflowing_shards();
}

/// fa-2ihd serial-equivalence oracle: two writers prepare at one committed
/// prefix and publish in a seeded order. The independent reference judges
/// commit order, then replays the committed journal. This configurable
/// diagnostic retains tier-2 sharding through `seed_indices`; the fixed
/// 50-seed release floor runs the same oracle in `multi_seed_campaign_tier1`.
#[test]
fn serial_equivalence_oracle() {
    run_serial_equivalence_seeds(seed_indices());
}

/// fa-2ihd planted negatives for the serial replay itself. The replay
/// re-judges the committed journal, so it must fail a history the reference
/// would not admit in commit order. A real book opens February, posts into
/// it, soft-closes it, and posts again under `post_softclosed`. Replayed
/// faithfully, all four operations are re-admitted. Told that the second
/// key held only `post`, the replay refuses that entry (FA-REF-011). Started
/// from a reference whose February is already soft closed, it refuses the
/// first operation.
#[test]
fn serial_replay_refuses_a_history_the_reference_would_not_admit() {
    let (mut k, mut oracle, periods) = setup();
    let usd = k.book.units.lookup("USD").unwrap();
    let genesis = oracle.clone();
    let since = k.db.frontier().unwrap();
    let feb = &periods[1];
    let day = DateDay::from_ymd(2026, 2, 10).unwrap();
    let mut authority: BTreeMap<Vec<u8>, Vec<String>> = BTreeMap::new();
    let mut posted = Vec::new();
    for (n, (key, ops)) in [
        ("replay-open", &["post"][..]),
        ("replay-softclosed", &["post", "post_softclosed"][..]),
    ]
    .into_iter()
    .enumerate()
    {
        let t = if n == 0 {
            PeriodTransition::Open
        } else {
            PeriodTransition::SoftClose
        };
        let kernel = kernel_transition(&mut k, feb, t, 700_000 + n as u64);
        let model = oracle.transition(feb, t);
        assert!(
            kernel.is_ok() && model.is_ok(),
            "{feb} {t:?}: kernel {kernel:?}, reference {model:?}"
        );
        let legs = two_legs(usd, "6000", "1000", 500 + n as i128);
        let intent = race_intent("Original", day, legs, key.as_bytes().to_vec(), ops);
        let kernel = kernel_post(&mut k, &intent, usd, &[]);
        let model = oracle.post(&intent);
        assert!(
            matches!(kernel, Ok(Posted::Committed { .. }))
                && matches!(model, Verdict::Posted { .. }),
            "{key}: kernel {kernel:?}, reference {model:?}"
        );
        authority.insert(intent.key.clone(), intent.ops.clone());
        posted.push(intent);
    }
    assert_eq!(
        assert_serial_replay(&k, &genesis, since, &authority, &oracle, &periods),
        4,
        "two transitions and two posts"
    );
    let refused = |from: &Oracle, authority: &BTreeMap<Vec<u8>, Vec<String>>| {
        panic_text(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                assert_serial_replay(&k, from, since, authority, &oracle, &periods)
            }))
            .expect_err("the replay admitted a history the reference refuses"),
        )
    };
    let mut weaker = authority.clone();
    weaker.insert(posted[1].key.clone(), vec!["post".into()]);
    let message = refused(&genesis, &weaker);
    assert!(
        message.contains("FA-REF-011") && message.contains("mantissa: 501"),
        "{message}"
    );
    let mut soft_closed = genesis.clone();
    for t in [PeriodTransition::Open, PeriodTransition::SoftClose] {
        soft_closed.transition(feb, t).expect("the planted start");
    }
    let message = refused(&soft_closed, &authority);
    assert!(
        message.contains("serial replay at") && message.contains("Open"),
        "{message}"
    );
}

#[test]
fn temporal_stock_and_activity_agree_with_literal_journal_prefixes() {
    serial_temporal::temporal_stock_and_activity_agree_with_literal_journal_prefixes();
}

#[test]
fn temporal_reports_resolve_period_metadata_at_the_recorded_snapshot() {
    let (mut k, mut oracle, _) = setup();
    open_period(&mut k, &mut oracle, "FY2026-P01", 0);
    let usd = k.book.units.lookup("USD").unwrap();
    let intent = temporal_intent((2026, 1, 10), None, "1000", "4000", 11, b"snapshot", usd);
    let (seq, prefix) = post_temporal(&mut k, &mut oracle, &intent);
    let year_end = DateDay::from_ymd(2026, 12, 31).unwrap();
    let year_end_period = vec!["FY2026-P12".to_string()];
    let before = trial_balance_at(&k.db, &k.book, &year_end_period, Some(seq)).unwrap();
    assert_temporal_report(
        &before,
        oracle.stock_at(year_end, prefix),
        seq,
        Some(year_end),
    );
    assert_amounts(&before, "1000", 11, 0);
    let future_day = DateDay::from_ymd(2027, 1, 31).unwrap();
    let day_before = balance_as_of(&k.db, &k.book, future_day, Some(seq)).unwrap();

    let metadata_seq = create_year(&mut k, &mut oracle, 2027);
    assert!(metadata_seq > seq);
    assert_eq!(
        oracle.journal_len(),
        prefix,
        "metadata is not a monetary entry"
    );
    assert_eq!(
        trial_balance_at(&k.db, &k.book, &year_end_period, Some(seq)).unwrap(),
        before
    );
    assert_eq!(
        balance_as_of(&k.db, &k.book, future_day, Some(seq)).unwrap(),
        day_before
    );
    let later_period = vec!["FY2027-P01".to_string()];
    assert!(
        trial_balance_at(&k.db, &k.book, &later_period, Some(seq)).is_err(),
        "period created later leaked into old snapshot"
    );
    assert!(
        period_activity(&k.db, &k.book, &later_period, Some(seq)).is_err(),
        "activity resolved a period that did not exist yet"
    );
    let current = trial_balance_at(&k.db, &k.book, &later_period, None).unwrap();
    assert_temporal_report(
        &current,
        oracle.stock_at(future_day, prefix),
        metadata_seq,
        Some(future_day),
    );
    assert_amounts(&current, "1000", 11, 0);
}

#[test]
fn kernel_and_oracle_agree_on_limited_accounts() {
    limits_budgets::kernel_and_oracle_agree_on_limited_accounts();
}

#[test]
fn kernel_and_oracle_agree_on_budget_caps_and_balancing() {
    limits_budgets::kernel_and_oracle_agree_on_budget_caps_and_balancing();
}

#[test]
fn kernel_and_oracle_agree_on_ticks_timed_holds_and_the_expiry_sweep() {
    timed_sweeps::kernel_and_oracle_agree_on_ticks_timed_holds_and_the_expiry_sweep();
}

/// Plan §5.4 timing on the real substrate: the anchor is a point witness (a
/// tick committed between plan and publication is a first-committer-wins
/// loss), equality at the deadline is due, Posts stops at the deadline while
/// Voids does not, and `Expires` is never posted.
#[test]
fn timed_holds_anchor_on_a_witnessed_tick_and_posts_stop_at_the_deadline() {
    let (mut k, mut oracle, periods) = setup_with(BUDGETED);
    let usd = k.book.units.lookup("USD").unwrap();
    open_period(&mut k, &mut oracle, &periods[2], 1);
    let march = DateDay::from_ymd(2026, 3, 15).unwrap();
    let leg = |side: fa_reference::Side, account: &str, mantissa: i128| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: None,
        mantissa,
    };
    let dr = fa_reference::Side::Debit;
    let cr = fa_reference::Side::Credit;
    let intent = |class: &str, legs: Vec<Leg>, key: &str, resolves: Option<Resolve>| Intent {
        class: class.into(),
        date: march,
        discriminator: None,
        legs,
        key: key.as_bytes().to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves,
        settles: Vec::new(),
    };
    let mut refs: Vec<EntryRef> = Vec::new();
    let fund = intent(
        "Original",
        vec![leg(dr, "1000", 1_000), leg(cr, "3000", 1_000)],
        "fund",
        None,
    );
    refs.push(
        kernel_post(&mut k, &fund, usd, &refs)
            .expect("funds")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&fund), Verdict::Posted { .. }));
    let hold_legs = vec![leg(dr, "6100", 100), leg(cr, "1000", 100)];

    // Ticks are journaled controls: book-scoped, strictly increasing,
    // idempotent per key, `witness`-authorized, daemon-clock only.
    let t0 = kernel_tick(&mut k, 1_000, "t0").expect("first tick");
    assert_eq!(oracle.record_tick(1_000), Ok(0));
    let (entry, _) = fa_journal::post::read_entry(&k.db, t0.entry_ref.vid)
        .unwrap()
        .expect("tick entry");
    assert_eq!(entry.proposal.class, EntryClass::TIME_CONTROL);
    assert!(entry.proposal.legs.is_empty() && entry.proposal.effective_period.is_none());
    assert_eq!(latest_tick(&k.db).unwrap(), Some(t0.tick));
    let again = kernel_tick(&mut k, 1_000, "t0").expect("same request");
    assert!(again.already_recorded && again.entry_ref == t0.entry_ref);
    let r = kernel_tick(&mut k, 1_000, "t0-dup").expect_err("not increasing");
    assert_eq!((r.code, r.exit), ("FA-REF-094", exit::REFUSAL), "{r}");
    let mut foreign = tick_request(&k, 2_000, "t-source");
    foreign.source = 2;
    let r = kernel_tick_raw(&mut k, foreign).expect_err("SubstrateMarker is not live");
    assert_eq!(r.code, "FA-REF-102", "{r}");
    let mut unwitnessed = tick_request(&k, 2_000, "t-op");
    unwitnessed.capability = Capability::embedded(PRINCIPAL, &["post"]).expect("ops");
    let r = kernel_tick_raw(&mut k, unwitnessed).expect_err("needs witness");
    assert_eq!(r.exit, exit::SAFETY, "{r}");
    assert_eq!(latest_tick(&k.db).unwrap(), Some(t0.tick));

    // Holds anchored at 1_000: A (timeout 10), B (timeout 10), C (timeout 30).
    let post_hold =
        |k: &mut Kernel, oracle: &mut Oracle, refs: &mut Vec<EntryRef>, key: &str, t: u64| {
            let i = intent("Pending", hold_legs.clone(), key, None);
            let posted = kernel_post_timed(k, &i, usd, refs, t).expect("timed hold");
            assert!(matches!(oracle.post_timed(&i, t), Verdict::Posted { .. }));
            refs.push(posted.entry_ref());
            refs.len() - 1
        };
    let a = post_hold(&mut k, &mut oracle, &mut refs, "A", 10);
    let b = post_hold(&mut k, &mut oracle, &mut refs, "B", 10);
    let c = post_hold(&mut k, &mut oracle, &mut refs, "C", 30);
    // The anchor is derived from journal position: the tick strictly before
    // the hold's commit.
    let a_row = k.db.vertex(refs[a].vid).unwrap().unwrap();
    assert_eq!(
        fa_journal::sweep::tick_before(&k.db, a_row.created_at).unwrap(),
        Some(t0.tick)
    );
    assert_eq!(
        fa_journal::sweep::deadline(&k.db, a_row.created_at, 10).unwrap(),
        1_010
    );
    let posts = |target: usize, key: &str, t: i128| {
        intent(
            "Resolution",
            vec![leg(dr, "6100", t), leg(cr, "1000", t)],
            key,
            Some(Resolve {
                target,
                posts: Some(vec![0, 1]),
            }),
        )
    };

    // Before the deadline a Posts is admissible (A posts 40 of 100).
    kernel_tick(&mut k, 1_009, "t1").expect("tick");
    oracle.record_tick(1_009).unwrap();
    let pa = posts(a, "posts-A", 40);
    refs.push(
        kernel_post(&mut k, &pa, usd, &refs)
            .expect("posts before due")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&pa), Verdict::Posted { .. }));

    // A tick committed between plan and publication: a transaction that
    // witnessed the latest tick (as the kernel's 7e does) loses to it.
    let ctx = k.ctx();
    let txn_cx = ctx.txn();
    let mut slow = k.db.begin(&txn_cx).expect("begin");
    let witnessed = slow
        .vertex_property(
            &k.db,
            rows::book_root(),
            fa_model::symbols::property::LATEST_TICK,
        )
        .expect("read");
    assert!(witnessed.is_some());
    let mut control = k.db.begin(&txn_cx).expect("begin");
    assert!(control.vertex(&k.db, refs[c].vid).expect("read").is_some());
    let t_due = kernel_tick(&mut k, 1_010, "t2").expect("the due tick");
    oracle.record_tick(1_010).unwrap();
    let mut batch = WriteBatch::new(fa_model::symbols::relation::IN_PERIOD);
    batch.set_vertex_property(
        refs[b].vid,
        fa_model::symbols::property::DISPOSITION,
        Some(fgdb_types::CanonicalScalar::Int(0)),
    );
    let staged = slow.write_ordered(&mut k.db, vec![batch]);
    assert!(
        matches!(staged, Err(fgdb::WriteTxnError::SnapshotAdvanced { .. })),
        "{staged:?}"
    );
    let refreshed = slow.refresh_snapshot(&k.db, &txn_cx);
    assert!(
        matches!(
            refreshed,
            Err(fgdb::WriteTxnError::Write(
                fgdb::WriteError::FirstCommitterWins { .. }
            ))
        ),
        "a stale tick witness must lose: {refreshed:?}"
    );
    slow.abort();
    assert!(control.refresh_snapshot(&k.db, &txn_cx).is_ok());
    control.abort();

    // Re-planned after the due tick, at equality with the deadline: refused.
    let pb = posts(b, "posts-B", 40);
    let r = kernel_post(&mut k, &pb, usd, &refs).expect_err("due at equality");
    assert_eq!(oracle.post(&pb), Verdict::Refused { code: "FA-REF-097" });
    assert_eq!((r.code, r.exit), ("FA-REF-097", exit::REFUSAL), "{r}");
    assert!(
        r.message.contains("1010") && r.message.contains(&t_due.tick.observed_utc_ns.to_string())
    );
    // C is not due yet (deadline 1_030): its Posts is admissible.
    let pc = posts(c, "posts-C", 1);
    refs.push(
        kernel_post(&mut k, &pc, usd, &refs)
            .expect("C not due")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&pc), Verdict::Posted { .. }));
    // B is due but a Voids still releases it (the identity race with the
    // sweep, not the deadline, decides).
    let vb = intent(
        "Resolution",
        Vec::new(),
        "void-B",
        Some(Resolve {
            target: b,
            posts: None,
        }),
    );
    refs.push(
        kernel_post(&mut k, &vb, usd, &refs)
            .expect("voids a due hold")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&vb), Verdict::Posted { .. }));
    assert_cell_in(&k, &oracle, "1000", None, 1);
    assert_cell_in(&k, &oracle, "6100", Some(periods[2].as_str()), 1);

    // Expires is the sweep's: through `post` it is refused, nothing written.
    let d = intent("Pending", hold_legs.clone(), "D", None);
    let d_ref = kernel_post_timed(&mut k, &d, usd, &refs, 1)
        .expect("D")
        .entry_ref();
    let mut req = kernel_request(&k, &vb, usd, &refs);
    req.proposal.idempotency_key = b"expires-by-hand".to_vec();
    req.proposal.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: Some(d_ref),
        disposition: Some(Disposition::Expires { at_tick: 2_000 }),
    });
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    let r = k
        .runtime
        .block_on(async move { post(db, &ctx, book, req).await })
        .expect("kernel")
        .expect_err("Expires is never posted");
    assert_eq!((r.code, r.exit), ("FA-REF-098", exit::USAGE), "{r}");
    assert!(
        k.db.vertex(rows::resolution_vid(d_ref.vid))
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_sweep_and_manual_resolution_race_by_identity_never_double_release() {
    timed_sweeps::the_sweep_and_manual_resolution_race_by_identity_never_double_release();
}

#[test]
fn a_crashed_sweep_leaves_nothing_partial_and_the_cursor_survives_restart() {
    timed_sweeps::a_crashed_sweep_leaves_nothing_partial_and_the_cursor_survives_restart();
}

#[test]
fn an_entropy_failure_in_the_sweep_commits_nothing_and_the_retry_sweeps_the_same_holds() {
    timed_sweeps::an_entropy_failure_in_the_sweep_commits_nothing_and_the_retry_sweeps_the_same_holds();
}

#[test]
fn an_entropy_failure_in_the_reversal_sweep_commits_nothing_and_the_retry_mints_the_same() {
    timed_sweeps::an_entropy_failure_in_the_reversal_sweep_commits_nothing_and_the_retry_mints_the_same();
}

#[test]
fn multi_unit_holds_post_partially_per_unit_and_expire_in_every_unit() {
    timed_sweeps::multi_unit_holds_post_partially_per_unit_and_expire_in_every_unit();
}

#[test]
fn ticks_with_long_gaps_agree_with_the_reference() {
    timed_sweeps::ticks_with_long_gaps_agree_with_the_reference();
}

#[test]
fn kernel_and_oracle_agree_on_scheduled_reversals() {
    timed_sweeps::kernel_and_oracle_agree_on_scheduled_reversals();
}

#[test]
fn a_manual_reversal_and_the_reversal_sweep_race_by_identity() {
    timed_sweeps::a_manual_reversal_and_the_reversal_sweep_race_by_identity();
}

#[test]
fn kernel_and_oracle_agree_on_the_per_entity_balance_law() {
    entities_authority::kernel_and_oracle_agree_on_the_per_entity_balance_law();
}

/// A book declaring exactly one entity: a leg may omit it (it is that
/// entity), naming it is the same cell, and naming another is refused. A
/// book declaring none keeps its genesis bytes.
#[test]
fn one_entity_books_and_entityless_books_keep_the_per_unit_law() {
    let (mut k, mut oracle, periods, _) = setup_entities(ENTITY_CHART, &["SOLO"]);
    let usd = k.book.units.lookup("USD").unwrap();
    open_period(&mut k, &mut oracle, &periods[2], 1);
    let date = DateDay::from_ymd(2026, 3, 9).unwrap();
    let leg = |side, account: &str, entity: Option<&str>, m| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: entity.map(str::to_string),
        mantissa: m,
    };
    let dr = fa_reference::Side::Debit;
    let cr = fa_reference::Side::Credit;
    let intent = |legs, key: &str| Intent {
        class: "Original".into(),
        date,
        discriminator: None,
        legs,
        key: key.as_bytes().to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    };
    let mut refs = Vec::new();
    for (key, legs) in [
        (
            "omitted",
            vec![leg(dr, "1000", None, 70), leg(cr, "3000", None, 70)],
        ),
        (
            "named",
            vec![
                leg(dr, "6000", Some("SOLO"), 20),
                leg(cr, "1000", Some("SOLO"), 20),
            ],
        ),
        (
            "mixed",
            vec![leg(dr, "6000", Some("SOLO"), 5), leg(cr, "1000", None, 5)],
        ),
    ] {
        let i = intent(legs, key);
        refs.push(kernel_post(&mut k, &i, usd, &refs).expect(key).entry_ref());
        assert!(matches!(oracle.post(&i), Verdict::Posted { .. }), "{key}");
    }
    let other = intent(
        vec![
            leg(dr, "6000", Some("OTHER"), 1),
            leg(cr, "1000", Some("OTHER"), 1),
        ],
        "other",
    );
    let r = kernel_post(&mut k, &other, usd, &refs).expect_err("undeclared");
    assert_eq!(oracle.post(&other), Verdict::Refused { code: "FA-REF-104" });
    assert_eq!((r.code, r.exit), ("FA-REF-104", exit::REFUSAL), "{r}");
    assert!(r.message.contains("SOLO"), "{r}");
    // Every leg belongs to SOLO: one cash cell, 70 − 20 − 5.
    let (fold, _) = kernel_entity_fold(&k, &periods[2], None);
    assert_eq!(fold, oracle_entity_fold(&oracle, &periods[2]));
    assert_eq!(
        fold.get(&("1000".to_string(), usd.0, Some("SOLO".to_string()))),
        Some(&(70, 25, 3))
    );
    assert!(
        verify_entities(&k.db, &k.book, &periods[2], None)
            .unwrap()
            .is_green()
    );
    // The declaration is journaled: a LegalEntity, the legal-entity
    // dimension, and its value bound by REPRESENTS.
    let book_id = k.book.book_id;
    let entity =
        k.db.vertex(legal_entity_vid(book_id, "SOLO"))
            .unwrap()
            .expect("entity");
    assert!(
        entity
            .labels
            .contains(&fa_model::symbols::label::LEGAL_ENTITY)
    );
    let dim =
        k.db.vertex(dimension_vid(
            book_id,
            fa_model::LEGAL_ENTITY_DIMENSION_CODE,
        ))
        .unwrap()
        .expect("dimension");
    assert!(dim.labels.contains(&fa_model::symbols::label::DIMENSION));
    let value = entity_value_vid(book_id, "SOLO");
    assert!(
        k.db.vertex(value)
            .unwrap()
            .expect("value")
            .labels
            .contains(&fa_model::symbols::label::DIMENSION_VALUE)
    );
    assert_eq!(
        k.db.in_neighbours(value, fa_model::symbols::relation::REPRESENTS)
            .unwrap(),
        vec![legal_entity_vid(book_id, "SOLO")]
    );

    // A book declaring none: its genesis bytes have no entity trailer (the
    // pre-fa-bvx bytes), and its entity cells carry no entity.
    let (k0, oracle0, periods0, _) = setup_store(ENTITY_CHART);
    let spec = fa_journal::genesis::read_book_spec(&k0.db)
        .unwrap()
        .expect("spec");
    assert!(spec.entities.is_empty());
    let none = BookSpec {
        time_zone_policy: None,
        ..spec.clone()
    };
    let utc_only = spec.canonical_bytes().unwrap();
    assert_eq!(utc_only.len(), none.canonical_bytes().unwrap().len() + 1);
    let (fold0, _) = kernel_entity_fold(&k0, &periods0[2], None);
    assert!(fold0.is_empty() && oracle_entity_fold(&oracle0, &periods0[2]).is_empty());
}

#[test]
fn two_phase_sub_vectors_balance_per_entity() {
    entities_authority::two_phase_sub_vectors_balance_per_entity();
}

#[test]
fn kernel_and_oracle_agree_on_period_authority() {
    entities_authority::kernel_and_oracle_agree_on_period_authority();
}

#[test]
fn a_reversal_chain_cannot_strand_payments_on_a_revived_invoice() {
    entities_authority::a_reversal_chain_cannot_strand_payments_on_a_revived_invoice();
}

#[test]
fn admissibility_four_way_plan_toml_oracle_and_kernel_agree_on_every_cell_and_catch_flips() {
    entities_authority::admissibility_four_way_plan_toml_oracle_and_kernel_agree_on_every_cell_and_catch_flips();
}

#[test]
fn planted_u64_max_and_far_future_skew_ticks_do_not_brick_time_axis() {
    let (mut k, mut oracle, periods) = setup_with(BUDGETED);
    let usd = k.book.units.lookup("USD").unwrap();
    open_period(&mut k, &mut oracle, &periods[2], 1);
    let march = DateDay::from_ymd(2026, 3, 15).unwrap();
    let leg = |side: fa_reference::Side, account: &str, mantissa: i128| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: None,
        mantissa,
    };
    let dr = fa_reference::Side::Debit;
    let cr = fa_reference::Side::Credit;
    let intent = |class: &str, legs: Vec<Leg>, key: &str, resolves: Option<Resolve>| Intent {
        class: class.into(),
        date: march,
        discriminator: None,
        legs,
        key: key.as_bytes().to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves,
        settles: Vec::new(),
    };
    let mut refs: Vec<EntryRef> = Vec::new();
    let fund = intent(
        "Original",
        vec![leg(dr, "1000", 1_000), leg(cr, "3000", 1_000)],
        "fund",
        None,
    );
    refs.push(
        kernel_post(&mut k, &fund, usd, &refs)
            .expect("funds")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&fund), Verdict::Posted { .. }));

    // 1. Out-of-range ticks (u64::MAX, MAX_TICK_UTC_NS + 1) are refused with FA-REF-100.
    for (idx, bad) in [u64::MAX, fa_model::limits::MAX_TICK_UTC_NS + 1]
        .into_iter()
        .enumerate()
    {
        let r = kernel_tick(&mut k, bad, &format!("bad-tick-{idx}")).expect_err("out of range");
        assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE), "{r}");
        assert_eq!(oracle.record_tick(bad), Err("FA-REF-100"));
    }
    assert_eq!(latest_tick(&k.db).unwrap(), None);

    // 2. Honest baseline tick at 1_000 and timed hold A (timeout 20 -> deadline 1_020).
    let t0 = kernel_tick(&mut k, 1_000, "t0").expect("t0");
    assert_eq!(oracle.record_tick(1_000), Ok(0));
    let hold_legs = vec![leg(dr, "6100", 100), leg(cr, "1000", 100)];
    let ha = intent("Pending", hold_legs.clone(), "hold-A", None);
    let posted_a = kernel_post_timed(&mut k, &ha, usd, &refs, 20).expect("hold A");
    assert!(matches!(oracle.post_timed(&ha, 20), Verdict::Posted { .. }));
    refs.push(posted_a.entry_ref());
    let a = refs.len() - 1;

    // 3. Planted far-future tick exceeding MAX_CLOCK_SKEW_NS is downgraded to
    //    monotonic_ok = false even when the caller supplies monotonic_ok = true.
    let jumped_ns = 1_000 + fa_model::limits::MAX_CLOCK_SKEW_NS + 500;
    let jumped = kernel_tick(&mut k, jumped_ns, "t-jump").expect("jump recorded");
    assert_eq!(oracle.record_tick(jumped_ns), Ok(1));
    let (jump_entry, _) = fa_journal::post::read_entry(&k.db, jumped.entry_ref.vid)
        .unwrap()
        .expect("jump entry");
    assert_eq!(
        jump_entry.proposal.control,
        Some(fa_model::ControlPayload::TimeTick {
            observed_utc_ns: jumped_ns,
            source: 0,
            monotonic_ok: false,
        })
    );
    assert_eq!(
        fa_journal::sweep::latest_corroborated_tick(&k.db, None).unwrap(),
        Some(t0.tick)
    );

    // Sweeps refuse under the uncorroborated tick.
    let r = kernel_sweep(&mut k, 2).expect_err("sweep over a clock gap refused");
    assert_eq!(r.code, "FA-REF-217");
    assert_eq!(oracle.sweep_batch(2), Err("FA-REF-217"));

    // A timed hold posted after the uncorroborated jump still anchors on the
    // latest corroborated tick (1_000), and Posts on hold A (deadline 1_020)
    // is NOT falsely refused as HOLD_DUE.
    let hb = intent("Pending", hold_legs.clone(), "hold-B", None);
    let posted_b = kernel_post_timed(&mut k, &hb, usd, &refs, 20).expect("hold B");
    assert!(matches!(oracle.post_timed(&hb, 20), Verdict::Posted { .. }));
    refs.push(posted_b.entry_ref());
    let b = refs.len() - 1;
    let b_row = k.db.vertex(refs[b].vid).unwrap().unwrap();
    assert_eq!(
        fa_journal::sweep::deadline(&k.db, b_row.created_at, 20).unwrap(),
        1_020
    );
    assert_eq!(oracle.deadline(b), Some(1_020));

    let pa = intent(
        "Resolution",
        vec![leg(dr, "6100", 25), leg(cr, "1000", 25)],
        "posts-A-during-jump",
        Some(Resolve {
            target: a,
            posts: Some(vec![0, 1]),
        }),
    );
    refs.push(
        kernel_post(&mut k, &pa, usd, &refs)
            .expect("Posts on A still admissible before corroborated deadline")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&pa), Verdict::Posted { .. }));

    // 4. Subsequent honest tick at 1_020 (> 1_000, < jumped_ns) is admitted,
    //    restores corroboration, and sweeps hold B (deadline 1_020).
    let t_honest = kernel_tick(&mut k, 1_020, "t-honest").expect("honest recovery tick");
    assert_eq!(oracle.record_tick(1_020), Ok(2));
    assert_eq!(latest_tick(&k.db).unwrap(), Some(t_honest.tick));
    assert_eq!(
        fa_journal::sweep::latest_corroborated_tick(&k.db, None).unwrap(),
        Some(t_honest.tick)
    );

    let swept = sweep_both(&mut k, &mut oracle, &mut refs, 2, 1).expect("sweep after recovery");
    assert_eq!(swept.tick, 1_020);
    assert_eq!(swept.expired.len(), 1);
    assert_eq!(swept.expired[0].0, b);

    // 5. Instant-based temporal query at 1_015 (between t0=1_000 and t_honest=1_020)
    //    is not poisoned by the superseded uncorroborated jump.
    let ctx = k.ctx();
    let sel = fa_journal::resolve_instant_at(&k.db, &ctx.query(), &k.book, 1_015, None)
        .unwrap()
        .expect("instant selector succeeds after honest recovery");
    assert_eq!(sel.lower_entry, t0.entry_ref.vid);
    assert_eq!(sel.upper_entry, Some(t_honest.entry_ref.vid));
}

#[test]
fn settlement_requires_matching_legal_entity_dimension() {
    entities_authority::settlement_requires_matching_legal_entity_dimension();
}

#[test]
fn batches_are_atomic_and_agree_with_the_independent_oracle_across_seeds() {
    batches_drafts_dimensions::batches_are_atomic_and_agree_with_the_independent_oracle_across_seeds();
}

#[test]
fn drafts_agree_with_the_independent_oracle_across_seeds() {
    batches_drafts_dimensions::drafts_agree_with_the_independent_oracle_across_seeds();
}

#[test]
fn kernel_and_oracle_agree_on_the_dimension_law_across_seeds() {
    batches_drafts_dimensions::kernel_and_oracle_agree_on_the_dimension_law_across_seeds();
}

#[test]
fn zset_projection_rebuild_equals_maintained() {
    batches_drafts_dimensions::zset_projection_rebuild_equals_maintained();
}

/// `fa-pvt7` acceptance test: production `RemainingCarryingValue` application
/// relief (`fa_journal::remaining_carrying_relief`) agrees bit-for-bit with the
/// independent `fa_reference::fx::remaining_carrying_relief` oracle across
/// partial applications, exact HalfEven ties, final-application remainder
/// relief, reversal restoration, and invalid-input refusals.
#[test]
fn application_relief_agrees_with_reference() {
    use fa_money::{ArithmeticBudget, BudgetLimits};

    let runtime = RuntimeBuilder::new().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let mut budget = ArithmeticBudget::new(&root, BudgetLimits::uniform(1_000_000, 0), 4096);
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").expect("USD");
    let eur = units.lookup("EUR").expect("EUR");

    // 1. Exact HalfEven tie sequence: open_native = 3, open_base = 100 -> 33 + 34 + 33 = 100.
    //    Plus multi-step partial schedules covering non-exact ratios and final exact relief.
    let schedules: &[(i128, i128, &[i128])] = &[
        (3, 100, &[1, 1, 1]),
        (100_000, 105_000, &[33_333, 33_333, 33_334]),
        (10_000, 10_833, &[2_500, 2_500, 2_500, 2_500]),
        (7, 10_001, &[1, 2, 1, 3]),
        (1_000_000, 1_173_459, &[123_456, 376_544, 500_000]),
        (2, 1, &[1, 1]),
        (4, 2, &[1, 1, 2]),
        (10_000, 0, &[4_000, 6_000]),
    ];

    for &(initial_native, initial_base, steps) in schedules {
        let mut rem_native = initial_native;
        let mut rem_base = initial_base;
        let mut total_relief = 0i128;
        let mut recorded_steps: Vec<(i128, i128)> = Vec::new();

        for &applied in steps {
            let prod = fa_journal::remaining_carrying_relief(
                &mut budget,
                Amount::new(eur, rem_native),
                Amount::new(usd, rem_base),
                Amount::new(eur, applied),
            )
            .expect("production remaining_carrying_relief");
            let oracle = fa_reference::fx::remaining_carrying_relief(rem_native, rem_base, applied)
                .expect("reference remaining_carrying_relief");
            assert_eq!(
                prod.mantissa, oracle,
                "mismatch for open=({rem_native}, {rem_base}), applied={applied}"
            );
            assert_eq!(prod.unit, usd);
            rem_native -= applied;
            rem_base -= prod.mantissa;
            total_relief += prod.mantissa;
            recorded_steps.push((applied, prod.mantissa));
        }

        assert_eq!(rem_native, 0);
        assert_eq!(rem_base, 0);
        assert_eq!(
            total_relief, initial_base,
            "final relief must conserve exact initial carrying base"
        );

        // Reversal restores the exact recorded native and base relief in LIFO order
        // without recomputing proportions at a later date.
        for &(applied, relieved) in recorded_steps.iter().rev() {
            rem_native += applied;
            rem_base += relieved;
        }
        assert_eq!(rem_native, initial_native);
        assert_eq!(rem_base, initial_base);
    }

    // 2. Deterministic seeded differential grid (64 pseudo-random multi-step items).
    let mut rng = 0x5EED_F00D_1234_5678u64;
    let mut next_u64 = || {
        rng = rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    for case in 0..64 {
        let mut rem_native = i128::from((next_u64() % 500_000) + 10);
        let initial_base = i128::from(next_u64() % 1_000_000);
        let mut rem_base = initial_base;
        let mut summed_base = 0i128;
        let parts = usize::try_from((next_u64() % 5) + 2).unwrap();
        for step in 0..parts {
            if rem_native == 0 {
                break;
            }
            let applied = if step + 1 == parts || rem_native == 1 {
                rem_native
            } else {
                i128::from((next_u64() % u64::try_from(rem_native - 1).unwrap()) + 1)
            };
            let prod = fa_journal::remaining_carrying_relief(
                &mut budget,
                Amount::new(eur, rem_native),
                Amount::new(usd, rem_base),
                Amount::new(eur, applied),
            )
            .unwrap_or_else(|e| panic!("case {case} step {step}: {e}"));
            let oracle = fa_reference::fx::remaining_carrying_relief(rem_native, rem_base, applied)
                .unwrap_or_else(|e| panic!("oracle case {case} step {step}: {e}"));
            assert_eq!(prod.mantissa, oracle, "case {case} step {step}");
            rem_native -= applied;
            rem_base -= prod.mantissa;
            summed_base += prod.mantissa;
        }
        assert_eq!(rem_native, 0);
        assert_eq!(rem_base, 0);
        assert_eq!(summed_base, initial_base);
    }

    // 3. Planted negatives: over-application, zero/negative amounts, and unit mismatch refuse
    //    in both production and reference oracle.
    for (open_n, open_b, app) in [
        (100, 105, 0),
        (100, 105, -1),
        (100, 105, 101),
        (0, 0, 1),
        (100, -1, 50),
    ] {
        assert!(
            fa_journal::remaining_carrying_relief(
                &mut budget,
                Amount::new(eur, open_n),
                Amount::new(usd, open_b),
                Amount::new(eur, app),
            )
            .is_err()
        );
        assert!(fa_reference::fx::remaining_carrying_relief(open_n, open_b, app).is_err());
    }
    assert!(
        fa_journal::remaining_carrying_relief(
            &mut budget,
            Amount::new(eur, 100),
            Amount::new(usd, 105),
            Amount::new(usd, 50),
        )
        .is_err(),
        "unit mismatch between open_native and application must be refused"
    );
}
