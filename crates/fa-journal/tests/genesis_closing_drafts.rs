//! Genesis closing, draft authority, recurring, and scheduled admission tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

#[path = "genesis/closing_case.rs"]
mod closing_case_tests;
#[path = "genesis/closing_checkpoint.rs"]
mod closing_checkpoint_tests;
#[path = "genesis/closing_draft.rs"]
mod closing_draft_tests;
#[path = "genesis/draft_authority.rs"]
mod draft_authority_tests;
#[path = "genesis/draft_correction.rs"]
mod draft_correction_tests;
#[path = "genesis/recurring.rs"]
mod recurring_tests;
#[path = "genesis/rule_draft_admission.rs"]
mod rule_draft_admission_tests;
#[path = "genesis/scheduled_admission.rs"]
mod scheduled_admission_tests;
