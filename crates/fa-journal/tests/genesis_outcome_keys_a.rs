//! Genesis outcome-key, chart/draft/engagement/import/recovery, and entry-storage tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

#[path = "genesis/chart_outcome_keys.rs"]
mod chart_outcome_keys;
#[path = "genesis/draft_outcome_keys.rs"]
mod draft_outcome_keys;
#[path = "genesis/engagement_outcome_keys.rs"]
mod engagement_outcome_keys;
#[path = "genesis/entry_storage.rs"]
mod entry_storage_tests;
#[path = "genesis/import_outcome_keys.rs"]
mod import_outcome_keys;
#[path = "genesis/outcome_batch_integrity.rs"]
mod outcome_batch_integrity_tests;
#[path = "genesis/outcome_keys.rs"]
mod outcome_key_tests;
#[path = "genesis/outcome_recovery.rs"]
mod outcome_recovery_tests;
