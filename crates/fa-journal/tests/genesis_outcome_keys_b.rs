//! Genesis period, policy, production, REA, registration, scenario, and time outcome-key tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

#[path = "genesis/period_outcome_keys.rs"]
mod period_outcome_keys;
#[path = "genesis/policy_outcome_keys.rs"]
mod policy_outcome_keys;
#[path = "genesis/production_outcome_keys.rs"]
mod production_outcome_keys;
#[path = "genesis/rea_outcome_keys.rs"]
mod rea_outcome_keys;
#[path = "genesis/registration_outcome_keys.rs"]
mod registration_outcome_keys;
#[path = "genesis/scenario_outcome_keys.rs"]
mod scenario_outcome_keys;
#[path = "genesis/time_outcome_keys.rs"]
mod time_outcome_keys;
