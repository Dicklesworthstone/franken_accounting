//! CLI integration tests for scenarios, rule drafts, and service recognition
//! (split from `tests/cli.rs`, fa-r8zg.5).
#![forbid(unsafe_code)]

mod cli_support;
use cli_support::*;

#[path = "cli/rule_drafts.rs"]
mod rule_drafts;
#[path = "cli/scenario_batch.rs"]
mod scenario_batch;
#[path = "cli/scenario_fx.rs"]
mod scenario_fx;
#[path = "cli/scenario_math.rs"]
mod scenario_math;
#[path = "cli/scenario_open_periods.rs"]
mod scenario_open_periods;
#[path = "cli/scenario_production.rs"]
mod scenario_production;
#[path = "cli/service_recognition.rs"]
mod service_recognition;

#[test]
fn a_but_for_entry_posts_into_a_closed_month_on_the_scenario_only() {
    scenario_open_periods::run_but_for_entry_posts_into_closed_month_on_scenario_only();
}

#[test]
fn a_but_for_entry_in_a_closed_month_is_checked_without_the_book() {
    scenario_open_periods::run_closed_month_scenario_is_checked_without_the_book();
}

#[test]
fn a_case_cannot_be_rehearsed_from_a_scenario_with_opened_periods() {
    scenario_open_periods::run_case_cannot_be_rehearsed_from_scenario_with_opened_periods();
}

#[test]
fn a_closed_year_is_reclosed_on_the_branch_and_the_diff_ties() {
    scenario_open_periods::run_closed_year_is_reclosed_on_branch_and_diff_ties();
}

#[test]
fn an_approved_late_adjustment_runs_in_an_as_recorded_scenario() {
    scenario_open_periods::run_approved_late_adjustment_in_as_recorded_scenario();
}
