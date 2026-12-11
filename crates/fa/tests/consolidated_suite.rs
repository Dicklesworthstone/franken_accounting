//! Consolidated integration test hub for `fa` (NB-01): compiles 18
//! unreferenced integration test modules into one binary, reducing standalone
//! linked binaries and RCH test jobs while preserving every test and file.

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
#[path = "multi_book_translation.rs"]
mod multi_book_translation;
#[path = "native_multi_book.rs"]
mod native_multi_book;
#[path = "native_multi_book_intercompany.rs"]
mod native_multi_book_intercompany;
#[path = "native_multi_book_translation.rs"]
mod native_multi_book_translation;
#[path = "native_subledger.rs"]
mod native_subledger;
#[path = "outcome_recovery.rs"]
mod outcome_recovery;
#[path = "settlement_posting.rs"]
mod settlement_posting;
#[path = "upload.rs"]
mod upload;
