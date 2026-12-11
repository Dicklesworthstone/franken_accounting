#![forbid(unsafe_code)]
//! Party attribution, party layering, intercompany, and Ponzi-motif
//! integration tests split from `lantern.rs` (`fa-r8zg.5` Wave 5).

#[path = "lantern/harness.rs"]
mod harness;
use harness::*;

#[path = "lantern/intercompany.rs"]
mod intercompany;

#[path = "lantern/ponzi_motif.rs"]
mod ponzi_motif;

#[path = "lantern/party_layering.rs"]
mod party_layering;

#[path = "lantern/party_attribution.rs"]
mod party_attribution;
