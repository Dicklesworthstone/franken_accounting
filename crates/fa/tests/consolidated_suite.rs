//! Consolidated integration test hub for `fa` (NB-01): compiles 14
//! unreferenced integration test modules into one binary, reducing standalone
//! linked binaries and RCH test jobs while preserving every test and file. A
//! file with its own `[[test]]` target in Cargo.toml (multi_book_translation,
//! native_multi_book, native_multi_book_intercompany,
//! native_multi_book_translation) is not compiled here too.

#![forbid(unsafe_code)]

#[path = "allocation_posting.rs"]
mod allocation_posting;
#[path = "asset_register.rs"]
mod asset_register;
#[path = "authorized_upload.rs"]
mod authorized_upload;
#[path = "cash_flow_certificates.rs"]
mod cash_flow_certificates;
#[path = "cash_flow_split_sync.rs"]
mod cash_flow_split_sync;
#[path = "close_rehearsal.rs"]
mod close_rehearsal;
#[path = "closing_history.rs"]
mod closing_history;
#[path = "consolidation_bundle.rs"]
mod consolidation_bundle;
#[path = "import_store.rs"]
mod import_store;
#[path = "large_control_storage.rs"]
mod large_control_storage;
#[path = "native_subledger.rs"]
mod native_subledger;
#[path = "outcome_recovery.rs"]
mod outcome_recovery;
#[path = "settlement_posting.rs"]
mod settlement_posting;
#[path = "upload.rs"]
mod upload;

// `cargo test` builds an example without running the tests in it, so the two
// examples that hold tests are compiled here too. Only their `main` is unused.
#[allow(dead_code)]
#[path = "../examples/statement_diff.rs"]
mod statement_diff;
#[allow(dead_code)]
#[path = "../examples/statement_trace.rs"]
mod statement_trace;
