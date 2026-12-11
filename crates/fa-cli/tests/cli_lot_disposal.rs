//! CLI integration tests for lot disposal (split from `tests/cli.rs`, fa-r8zg.5).
#![forbid(unsafe_code)]

mod cli_support;
use cli_support::*;

#[path = "cli/lot_disposal.rs"]
mod lot_disposal;
