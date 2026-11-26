//! Consolidated integration test hub for `fa-journal` (NB-01): compiles 5
//! unreferenced integration test modules into one binary, reducing standalone
//! linked binaries and RCH test jobs while preserving every test and file.

#![forbid(unsafe_code)]

#[path = "entry_history.rs"]
mod entry_history;
#[path = "scratch_order.rs"]
mod scratch_order;
#[path = "upload.rs"]
mod upload;
#[path = "upload_external.rs"]
mod upload_external;
#[path = "upload_routing.rs"]
mod upload_routing;
