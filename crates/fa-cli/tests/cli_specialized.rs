//! CLI integration tests for intercompany, Part 370, principal keys, and
//! proportional posts (split from `tests/cli.rs`, fa-r8zg.5).
#![forbid(unsafe_code)]

mod cli_support;
use cli_support::*;

#[path = "cli/account_limit.rs"]
mod account_limit;
#[path = "cli/intercompany.rs"]
mod intercompany;
#[path = "cli/part370.rs"]
mod part370;
#[path = "cli/principal_key.rs"]
mod principal_key;
#[path = "cli/proportional_post.rs"]
mod proportional_post;
#[path = "cli/reader_cards.rs"]
mod reader_cards;
