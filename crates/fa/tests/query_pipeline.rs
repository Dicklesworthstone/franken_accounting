//! A narrow executable target for the public native procedure workflow.
//! Shared fixtures also run with the crate's unit suite.

#![forbid(unsafe_code)]

pub use fa::{Book, BookKeys, Entropy, query};

#[path = "support/foreign_money.rs"]
mod foreign_money;
#[path = "support/signed_approval.rs"]
mod signed_approval;

#[path = "../src/query/pipeline/tests.rs"]
mod tests;

#[path = "../src/query/pipeline/lineage_migration_tests.rs"]
mod lineage_migration_tests;
