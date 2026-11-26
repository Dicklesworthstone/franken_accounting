//! Consolidated integration test hub for `fa-verify` (NB-01): compiles 10
//! unreferenced integration test modules into one binary, reducing standalone
//! linked binaries and RCH test jobs while preserving every test and file.

#![forbid(unsafe_code)]

#[path = "allocation_cli.rs"]
mod allocation_cli;
#[path = "document_cli.rs"]
mod document_cli;
#[path = "evidence_view_cli.rs"]
mod evidence_view_cli;
#[path = "external_feed.rs"]
mod external_feed;
#[path = "migration_visibility.rs"]
mod migration_visibility;
#[path = "redacted_view_process.rs"]
mod redacted_view_process;
#[path = "signed_cli.rs"]
mod signed_cli;
#[path = "std_only.rs"]
mod std_only;
#[path = "witness_bundle_balances_cli.rs"]
mod witness_bundle_balances_cli;
#[path = "witness_bundle_cli.rs"]
mod witness_bundle_cli;
