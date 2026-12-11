//! Genesis account-role, class-scoped, intercompany, migration, prior-period, and register-capacity tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

#[path = "genesis/account_role.rs"]
mod account_role_tests;
#[path = "genesis/class_scoped_posting.rs"]
mod class_scoped_posting;
#[path = "genesis/intercompany.rs"]
mod intercompany_tests;
#[path = "genesis/large_control_storage.rs"]
mod large_control_storage;
#[path = "genesis/migration_limits.rs"]
mod migration_limit_tests;
#[path = "genesis/prior_period_adjustment.rs"]
mod prior_period_adjustment_tests;
#[path = "genesis/register_capacity.rs"]
mod register_capacity;
