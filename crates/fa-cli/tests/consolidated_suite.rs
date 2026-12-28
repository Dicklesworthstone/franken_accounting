//! Consolidated integration test hub for `fa-cli` (NB-01): compiles 13
//! unreferenced integration test modules into one binary, reducing standalone
//! linked binaries and RCH test jobs while preserving every test and file. A
//! file with its own `[[test]]` target in Cargo.toml (multi_book,
//! multi_book_intercompany, multi_book_translation) is not compiled here too.

#![forbid(unsafe_code)]

#[path = "acquisition_allocation.rs"]
mod acquisition_allocation;
#[path = "authority_entry.rs"]
mod authority_entry;
#[path = "balancing_review.rs"]
mod balancing_review;
#[path = "document_disclosure.rs"]
mod document_disclosure;
#[path = "evidence_disclosure_export.rs"]
mod evidence_disclosure_export;
#[path = "gl_certificates.rs"]
mod gl_certificates;
#[path = "network.rs"]
mod network;
#[path = "panic.rs"]
mod panic;
#[path = "refusal_object.rs"]
mod refusal_object;
#[path = "report_symbol_compatibility.rs"]
mod report_symbol_compatibility;
#[path = "served_reads.rs"]
mod served_reads;
#[path = "session_import.rs"]
mod session_import;
#[path = "writer_entry.rs"]
mod writer_entry;
