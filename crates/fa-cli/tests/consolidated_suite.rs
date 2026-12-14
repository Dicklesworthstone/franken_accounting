//! Consolidated integration test hub for `fa-cli` (NB-01): compiles 15
//! unreferenced integration test modules into one binary, reducing standalone
//! linked binaries and RCH test jobs while preserving every test and file.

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
#[path = "multi_book.rs"]
mod multi_book;
#[path = "multi_book_intercompany.rs"]
mod multi_book_intercompany;
#[path = "multi_book_translation.rs"]
mod multi_book_translation;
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
