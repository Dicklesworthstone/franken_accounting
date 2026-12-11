#![forbid(unsafe_code)]
//! Graph arithmetic, register claim, graph unit, and amount boundary
//! integration tests split from `lantern.rs` (`fa-r8zg.5` Wave 5).

#[path = "lantern/harness.rs"]
mod harness;
use harness::*;

#[path = "lantern/register_claims.rs"]
mod register_claim_tests;

#[path = "lantern/graph_arithmetic.rs"]
mod graph_arithmetic_tests;

#[path = "lantern/amount_boundaries.rs"]
mod amount_boundary_tests;

#[path = "lantern/graph_units.rs"]
mod graph_unit_tests;
