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
#[path = "cli/scenario_production.rs"]
mod scenario_production;
#[path = "cli/service_recognition.rs"]
mod service_recognition;
