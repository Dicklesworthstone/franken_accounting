//! Consolidated integration test hub for `fa-registers` (NB-01): compiles 3
//! unreferenced integration test modules into one binary, reducing standalone
//! linked binaries and RCH test jobs while preserving every test and file.

#![forbid(unsafe_code)]

#[path = "assertions.rs"]
mod assertions;
#[path = "erasure.rs"]
mod erasure;
#[path = "fx_revaluation.rs"]
mod fx_revaluation;
