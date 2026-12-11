//! Genesis FX law, FX purchase, invoice relief, and settlement scaling tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

#[path = "genesis/application_differences.rs"]
mod application_difference_tests;
#[path = "genesis/fx_law.rs"]
mod fx_law_tests;
#[path = "genesis/fx_purchase_tests.rs"]
mod fx_purchase_tests;
#[path = "genesis/invoice_relief_tests.rs"]
mod invoice_relief_tests;
#[path = "genesis/proportional.rs"]
mod proportional_tests;
#[path = "genesis/settlement_scaling.rs"]
mod settlement_scaling_tests;
