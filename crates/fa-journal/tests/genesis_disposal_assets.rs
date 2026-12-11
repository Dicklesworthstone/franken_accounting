//! Genesis asset-cost and lot-disposal integration tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

#[path = "genesis/asset_cost.rs"]
mod asset_cost_tests;
#[path = "genesis/disposal.rs"]
mod disposal_tests;
