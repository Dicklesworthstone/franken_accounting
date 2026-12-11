//! Genesis carrying-amount and closing-carrying integration tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

#[path = "genesis/carrying.rs"]
mod carrying_tests;
#[path = "genesis/closing_carrying.rs"]
mod closing_carrying_tests;
