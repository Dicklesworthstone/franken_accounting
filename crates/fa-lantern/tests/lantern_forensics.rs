#![forbid(unsafe_code)]
//! JET, work-meter, role-population, duplicate-detection, and number-analysis
//! integration tests split from `lantern.rs` (`fa-r8zg.5` Wave 5).

#[path = "lantern/harness.rs"]
mod harness;
use harness::*;

#[path = "lantern/meter.rs"]
mod meter_tests;

#[path = "lantern/roles.rs"]
mod roles;

#[path = "lantern/jet.rs"]
mod jet;

#[path = "lantern/duplicates.rs"]
mod duplicates;

#[path = "lantern/numbers.rs"]
mod numbers;
