//! Consolidated integration test hub for `fa-notary` (NB-01): compiles 13
//! unreferenced integration test modules into one binary, reducing standalone
//! linked binaries and RCH test jobs while preserving every test and file.

#![forbid(unsafe_code)]

#[path = "allocation_interop.rs"]
mod allocation_interop;
#[path = "checkpoint_recorded_advance.rs"]
mod checkpoint_recorded_advance;
#[path = "disclosure.rs"]
mod disclosure;
#[path = "evidence_view_interop.rs"]
mod evidence_view_interop;
#[path = "incremental_scope_index.rs"]
mod incremental_scope_index;
#[path = "prefix_payloads.rs"]
mod prefix_payloads;
#[path = "redacted_disclosure.rs"]
mod redacted_disclosure;
#[path = "redacted_view_interop.rs"]
mod redacted_view_interop;
#[path = "scope_payload_index.rs"]
mod scope_payload_index;
#[path = "suffix_proofs.rs"]
mod suffix_proofs;
#[path = "witness_balance_requests.rs"]
mod witness_balance_requests;
#[path = "witness_bundle.rs"]
mod witness_bundle;
#[path = "witness_policy.rs"]
mod witness_policy;
