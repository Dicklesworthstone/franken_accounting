//! Additional §17 operational benchmark workloads (`FA-BENCH-05`, `FA-BENCH-07`,
//! `FA-BENCH-09`, `FA-BENCH-10`, `FA-BENCH-15`, `FA-BENCH-18`; plan §17,
//! bead `fa-ykbp`):
//!
//! - [`WideTrialBalanceBook`]: `trial_balance_100k` (`FA-BENCH-05`) — installs
//!   `accounts` leaf accounts, posts balanced entries touching every account,
//!   maintains registers to `tail = 0`, and times maintained `trial_balance_served`.
//! - [`WatermarkLagBook`]: `register_watermark_lag` (`FA-BENCH-07`) — posts a
//!   fresh un-flushed batch of `entries` entries before each timed round and
//!   measures `advance_registers` catch-up latency across all 12 periods.
//! - [`CloseDryRunBook`]: `close_dry_run` (`FA-BENCH-09`) — posts balanced
//!   entries and times full trial balance + Income Statement + Balance Sheet
//!   close rehearsal with exact debit/credit and digest repeatability checks.
//! - [`RestatementDiffBook`]: `restatement_diff_certificate` (`FA-BENCH-10`) —
//!   posts a baseline and a subsequent adjusting entry, then times
//!   `certify_statement_diff` + `replay_statement_diff` verifying exact replay.
//! - [`CheckpointBook`]: `accumulator_checkpoint` (`FA-BENCH-15`) — posts
//!   `entries` entries plus one new entry per round, then times `book.checkpoint`
//!   and offline `fa_verify::verify_checkpoint`.
//! - [`LegFootprintBook`]: `memory_bytes_per_leg` (`FA-BENCH-18`) — times
//!   canonical encoding and decode verification over `legs` legs and measures
//!   exact wire bytes per leg.

use std::time::Instant;

use fa::book::{Book, BookKeys, Entropy};
use fa::{ClosingRoutesRequest, StatementDefinition, StatementDiffRequest, StatementSelection};
use fa_journal::closing::YearEndCloseRequest;
use fa_journal::{AccountSpec, Capability, Document, PostBatch, PostIntent, UnitPolicy};
use fa_model::{
    AccountType, Entry, EntryClass, EntryOrigin, EntryPayload, Id128, LegPayload, Oid, account_vid,
    domain_digest, principal_vid,
};
use fa_money::{Amount, Side};
use fa_registers::Served;
use fa_time::{DateDay, PeriodTransition};
use fgdb_types::CommitSeq;

use crate::BenchError;
use crate::rebuild::{Ledger, exec, spec};

const BATCH: u64 = 256;

fn post_batch_range(
    ledger: &mut Ledger,
    prefix: &str,
    start: u64,
    end: u64,
) -> Result<Vec<fgdb_types::VId>, BenchError> {
    let mut vids = Vec::with_capacity(usize::try_from(end.saturating_sub(start)).map_err(exec)?);
    let mut next = start;
    while next < end {
        let batch_end = (next + BATCH).min(end);
        let members = (next..batch_end)
            .map(|i| ledger.entry(prefix, i))
            .collect::<Result<Vec<_>, _>>()?;
        let batch = PostBatch::new(format!("bench:{prefix}-of:{next}").into_bytes(), members)
            .map_err(exec)?;
        let posted = ledger
            .book
            .post_batch(batch, &ledger.post)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        vids.extend(posted.entries.into_iter().map(|e| e.vid));
        next = batch_end;
    }
    Ok(vids)
}

// ---------------------------------------------------------------------------
// FA-BENCH-05: trial_balance_100k
// ---------------------------------------------------------------------------

/// One timed maintained trial balance read across `accounts_covered` leaf accounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WideTrialBalanceRead {
    pub elapsed_us: u64,
    pub accounts_covered: u64,
    pub tail_length: usize,
}

/// A book populated with `accounts` non-zero leaf accounts and maintained
/// registers at the exact watermark (`tail = 0`).
pub struct WideTrialBalanceBook {
    book: Book,
    read_cap: Capability,
    periods: Vec<String>,
    expected_rows: Vec<(fgdb_types::VId, u32, i128, i128)>,
    pub accounts_installed: u64,
}

/// Build a book with `accounts` leaf accounts (positive even integer) and
/// `accounts / 2` balanced two-leg entries touching every leaf account.
pub fn build_wide_trial_balance(
    accounts: u64,
    seed: u64,
) -> Result<WideTrialBalanceBook, BenchError> {
    if accounts == 0 || !accounts.is_multiple_of(2) {
        return Err(BenchError::Execution(format!(
            "trial_balance_100k needs a positive even account count, got {accounts}"
        )));
    }
    let book_id = Id128(*b"FA-BENCH-WIDE-TB");
    let (spec, usd) = spec(book_id, "Bench Wide Trial Balance Book")?;
    let mut book = Book::create_memory(
        BookKeys::for_development(31),
        spec,
        Entropy::deterministic(31),
    )
    .map_err(exec)?;

    let opening = DateDay::from_ymd(2026, 1, 1).map_err(|e| exec(format!("{e:?}")))?;
    let operator = principal_vid("operator");
    let controller = principal_vid("controller");
    let schema = Capability::embedded(operator, &["schema_change"]).map_err(exec)?;
    let half = accounts / 2;
    let mut chart = Vec::with_capacity(usize::try_from(accounts).map_err(exec)?);
    for i in 0..half {
        chart.push(AccountSpec {
            code: format!("A{i:06}"),
            name: format!("Asset {i}"),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        });
        chart.push(AccountSpec {
            code: format!("R{i:06}"),
            name: format!("Revenue {i}"),
            account_type: AccountType::REVENUE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        });
    }
    book.install_chart(&chart, operator, opening, b"bench:wide-chart", &schema)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    book.create_periods(2026, operator, &schema)
        .map_err(exec)?
        .map_err(|r| exec(r.to_string()))?;
    let close = Capability::embedded(controller, &["close"]).map_err(exec)?;
    let period = "FY2026-P01".to_string();
    book.transition_period(
        &period,
        PeriodTransition::Open,
        controller,
        1,
        b"bench:wide-open:p01",
        &close,
    )
    .map_err(exec)?
    .map_err(|r| exec(r.message))?;

    let document = Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: operator,
        bytes: b"bench-wide-tb-source".to_vec(),
    };
    book.add_document(&document)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let evidence = document.evidence_ref(1);
    let description = book.seal_text("wide tb entry").map_err(exec)?;
    let post = Capability::embedded(operator, &["post"]).map_err(exec)?;
    let effective = DateDay::from_ymd(2026, 1, 15).map_err(|e| exec(format!("{e:?}")))?;

    let mut state = seed;
    let mut next = 0u64;
    while next < half {
        let batch_end = (next + BATCH).min(half);
        let mut members = Vec::with_capacity(usize::try_from(batch_end - next).map_err(exec)?);
        for i in next..batch_end {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let cents = 100 + i128::from(state % 1_000_000);
            let legs = vec![
                LegPayload::simple(
                    Side::Debit,
                    account_vid(book_id, &format!("A{i:06}")),
                    Amount::new(usd, cents),
                ),
                LegPayload::simple(
                    Side::Credit,
                    account_vid(book_id, &format!("R{i:06}")),
                    Amount::new(usd, cents),
                ),
            ];
            let key = format!("bench:wtb:{i}").into_bytes();
            let proposal = EntryPayload {
                schema_minor: 0,
                book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: effective,
                document_date: Some(effective),
                description: description.clone(),
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&legs).map_err(exec)?,
                legs,
                control: None,
                base_totals: None,
                origin: EntryOrigin::Intent {
                    intent_oid: Oid(domain_digest(b"fa:intent:v1", &[&key])),
                    intent_kind: 1,
                },
                idempotency_key: key,
                principal_ref: operator,
                session_ref: None,
                evidence: vec![evidence],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            members.push(PostIntent::new(proposal, Vec::new()).map_err(exec)?);
        }
        let batch =
            PostBatch::new(format!("bench:wtb-of:{next}").into_bytes(), members).map_err(exec)?;
        book.post_batch(batch, &post)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        next = batch_end;
    }

    let maintain = Capability::embedded(operator, &["read", "verify", "maintain"]).map_err(exec)?;
    book.advance_registers(operator, &maintain, &period)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let read_cap = Capability::embedded(operator, &["read"]).map_err(exec)?;
    book.prepare_head_reads(operator, &read_cap)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let periods = vec![period];
    let literal = book
        .trial_balance(&read_cap, &periods)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    if literal.rows.len() != usize::try_from(accounts).map_err(exec)? {
        return Err(BenchError::Execution(format!(
            "trial_balance_100k expected {accounts} rows, got {}",
            literal.rows.len()
        )));
    }
    let expected_rows = literal
        .rows
        .iter()
        .map(|r| (r.account, r.unit_id, r.debits, r.credits))
        .collect();
    Ok(WideTrialBalanceBook {
        book,
        read_cap,
        periods,
        expected_rows,
        accounts_installed: accounts,
    })
}

impl WideTrialBalanceBook {
    pub fn read_trial_balance(&self) -> Result<WideTrialBalanceRead, BenchError> {
        let start = Instant::now();
        let (tb, served) = self
            .book
            .trial_balance_served(&self.read_cap, &self.periods)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let elapsed_us = u64::try_from(start.elapsed().as_micros()).map_err(exec)?;
        let tail_length = match served {
            Served::Maintained(_) => served.tail_length().unwrap_or(usize::MAX),
            Served::Literal(why) => {
                return Err(BenchError::Execution(format!(
                    "trial_balance_100k fell back to literal fold: {why}"
                )));
            }
        };
        if tail_length != 0 {
            return Err(BenchError::Execution(format!(
                "trial_balance_100k expected tail_length=0, got {tail_length}"
            )));
        }
        let observed: Vec<_> = tb
            .rows
            .iter()
            .map(|r| (r.account, r.unit_id, r.debits, r.credits))
            .collect();
        if observed != self.expected_rows {
            return Err(BenchError::Execution(
                "trial_balance_100k maintained read drifted from literal fold".into(),
            ));
        }
        Ok(WideTrialBalanceRead {
            elapsed_us,
            accounts_covered: u64::try_from(tb.rows.len()).map_err(exec)?,
            tail_length,
        })
    }
}

// ---------------------------------------------------------------------------
// FA-BENCH-07: register_watermark_lag
// ---------------------------------------------------------------------------

/// One timed incremental register maintenance catch-up flush.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatermarkFlush {
    pub elapsed_us: u64,
    pub entries_flushed: u64,
    pub legs_folded: u64,
}

/// A ledger that posts `entries_per_round` new entries before each timed
/// `advance_registers` flush pass across all 12 periods.
pub struct WatermarkLagBook {
    ledger: Ledger,
    maintain: Capability,
    entries_per_round: u64,
    next_index: u64,
}

pub fn build_watermark_lag(
    entries_per_round: u64,
    seed: u64,
) -> Result<WatermarkLagBook, BenchError> {
    if entries_per_round == 0 {
        return Err(BenchError::Execution(
            "register_watermark_lag needs at least 1 entry per flush".into(),
        ));
    }
    let book_id = Id128(*b"FA-BENCH-WMLAG07");
    let (spec, usd) = spec(book_id, "Bench Watermark Lag Book")?;
    let book = Book::create_memory(
        BookKeys::for_development(37),
        spec,
        Entropy::deterministic(37),
    )
    .map_err(exec)?;
    let mut ledger = Ledger::prepare(book, book_id, usd, seed)?;
    let operator = principal_vid("operator");
    let maintain = Capability::embedded(operator, &["read", "verify", "maintain"]).map_err(exec)?;
    for period in &ledger.periods {
        ledger
            .book
            .advance_registers(operator, &maintain, period)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
    }
    Ok(WatermarkLagBook {
        ledger,
        maintain,
        entries_per_round,
        next_index: 0,
    })
}

impl WatermarkLagBook {
    pub fn flush_one_round(&mut self) -> Result<WatermarkFlush, BenchError> {
        let start_idx = self.next_index;
        let end_idx = start_idx
            .checked_add(self.entries_per_round)
            .ok_or_else(|| BenchError::Execution("watermark lag index overflow".into()))?;
        post_batch_range(&mut self.ledger, "lag", start_idx, end_idx)?;
        self.next_index = end_idx;

        let operator = principal_vid("operator");
        let start = Instant::now();
        let mut legs_folded = 0u64;
        for period in &self.ledger.periods {
            let adv = self
                .ledger
                .book
                .advance_registers(operator, &self.maintain, period)
                .map_err(exec)?
                .map_err(|r| exec(r.message))?;
            legs_folded = legs_folded
                .checked_add(adv.legs_folded)
                .ok_or_else(|| BenchError::Execution("legs_folded overflow".into()))?;
        }
        let elapsed_us = u64::try_from(start.elapsed().as_micros()).map_err(exec)?;
        let expected_legs = self.entries_per_round.saturating_mul(2);
        if legs_folded != expected_legs {
            return Err(BenchError::Execution(format!(
                "register_watermark_lag folded {legs_folded} legs, expected {expected_legs}"
            )));
        }
        Ok(WatermarkFlush {
            elapsed_us,
            entries_flushed: self.entries_per_round,
            legs_folded,
        })
    }
}

// ---------------------------------------------------------------------------
// FA-BENCH-09: close_dry_run
// ---------------------------------------------------------------------------

/// One timed close dry-run rehearsal (trial balance + Balance Sheet + Income
/// Statement + kernel `prepare_year_end_close` rehearsal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloseDryRunSample {
    pub elapsed_us: u64,
    pub entries_closed: u64,
    pub closing_residuals: usize,
}

pub struct CloseDryRunBook {
    ledger: Ledger,
    bs_def: StatementDefinition,
    is_def: StatementDefinition,
    close_cap: Capability,
    close_req: YearEndCloseRequest,
    expected_digests: ([u8; 32], [u8; 32]),
    expected_residuals: usize,
    pub entries_posted: u64,
}

pub fn build_close_dry_run(entries: u64, seed: u64) -> Result<CloseDryRunBook, BenchError> {
    if entries == 0 {
        return Err(BenchError::Execution(
            "close_dry_run needs at least 1 entry".into(),
        ));
    }
    let book_id = Id128(*b"FA-BENCH-CLOSEDR");
    let (spec, usd) = spec(book_id, "Bench Close Dry-Run Book")?;
    let book = Book::create_memory(
        BookKeys::for_development(41),
        spec,
        Entropy::deterministic(41),
    )
    .map_err(exec)?;
    let mut ledger = Ledger::prepare(book, book_id, usd, seed)?;
    let operator = principal_vid("operator");
    let controller = principal_vid("controller");
    let schema = Capability::embedded(operator, &["read", "schema_change"]).map_err(exec)?;
    let close_cap = Capability::embedded(controller, &["read", "post", "close"]).map_err(exec)?;
    let opening = DateDay::from_ymd(2026, 1, 1).map_err(|e| exec(format!("{e:?}")))?;
    let re = account_vid(book_id, "3200");
    let routes = [
        (account_vid(book_id, "4000"), re),
        (account_vid(book_id, "5000"), re),
        (account_vid(book_id, "6000"), re),
    ]
    .into_iter()
    .collect();
    let route_desc = ledger
        .book
        .seal_text("bench year-end closing routes")
        .map_err(exec)?;
    ledger
        .book
        .set_closing_routes(
            ClosingRoutesRequest {
                principal: operator,
                effective_from: opening,
                routes,
                idempotency_key: b"bench:close-routes".to_vec(),
                description: route_desc,
            },
            &schema,
        )
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    ledger
        .book
        .transition_period(
            "FY2026-CLOSE",
            PeriodTransition::Open,
            controller,
            1,
            b"bench:open:FY2026-CLOSE",
            &close_cap,
        )
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;

    post_batch_range(&mut ledger, "close", 0, entries)?;
    let bs_def = StatementDefinition::embedded("balance-sheet").map_err(exec)?;
    let is_def = StatementDefinition::embedded("income-statement").map_err(exec)?;
    let bs = ledger
        .book
        .statement(
            &close_cap,
            StatementSelection {
                definition: bs_def.clone(),
                periods: ledger.periods.clone(),
                comparative: Vec::new(),
            },
            None,
        )
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let is_stmt = ledger
        .book
        .statement(
            &close_cap,
            StatementSelection {
                definition: is_def.clone(),
                periods: ledger.periods.clone(),
                comparative: Vec::new(),
            },
            None,
        )
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let bs_digest = domain_digest(
        b"fa-bench:statement:v1",
        &[&bs.canonical_bytes().map_err(exec)?],
    );
    let is_digest = domain_digest(
        b"fa-bench:statement:v1",
        &[&is_stmt.canonical_bytes().map_err(exec)?],
    );
    let close_req = YearEndCloseRequest {
        fiscal_year: 2026,
        closing_period: "FY2026-CLOSE".into(),
    };
    let prepared = ledger
        .book
        .prepare_year_end_close(&close_req, &close_cap)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    if prepared.is_noop() || prepared.residuals().is_empty() {
        return Err(BenchError::Execution(
            "close_dry_run prepare_year_end_close produced an empty close rehearsal".into(),
        ));
    }
    let expected_residuals = prepared.residuals().len();
    Ok(CloseDryRunBook {
        ledger,
        bs_def,
        is_def,
        close_cap,
        close_req,
        expected_digests: (bs_digest, is_digest),
        expected_residuals,
        entries_posted: entries,
    })
}

impl CloseDryRunBook {
    pub fn rehearse(&mut self) -> Result<CloseDryRunSample, BenchError> {
        let start = Instant::now();
        let tb = self
            .ledger
            .book
            .trial_balance(&self.close_cap, &self.ledger.periods)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let bs = self
            .ledger
            .book
            .statement(
                &self.close_cap,
                StatementSelection {
                    definition: self.bs_def.clone(),
                    periods: self.ledger.periods.clone(),
                    comparative: Vec::new(),
                },
                None,
            )
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let is_stmt = self
            .ledger
            .book
            .statement(
                &self.close_cap,
                StatementSelection {
                    definition: self.is_def.clone(),
                    periods: self.ledger.periods.clone(),
                    comparative: Vec::new(),
                },
                None,
            )
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let prepared = self
            .ledger
            .book
            .prepare_year_end_close(&self.close_req, &self.close_cap)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let elapsed_us = u64::try_from(start.elapsed().as_micros()).map_err(exec)?;
        let mut debits = 0i128;
        let mut credits = 0i128;
        for row in &tb.rows {
            debits = debits
                .checked_add(row.debits)
                .ok_or_else(|| BenchError::Execution("close dry-run debit overflow".into()))?;
            credits = credits
                .checked_add(row.credits)
                .ok_or_else(|| BenchError::Execution("close dry-run credit overflow".into()))?;
        }
        if debits != credits {
            return Err(BenchError::Execution(format!(
                "close dry-run trial balance out of balance: {debits} != {credits}"
            )));
        }
        let bs_digest = domain_digest(
            b"fa-bench:statement:v1",
            &[&bs.canonical_bytes().map_err(exec)?],
        );
        let is_digest = domain_digest(
            b"fa-bench:statement:v1",
            &[&is_stmt.canonical_bytes().map_err(exec)?],
        );
        if (bs_digest, is_digest) != self.expected_digests {
            return Err(BenchError::Execution(
                "close dry-run statement digests drifted between rounds".into(),
            ));
        }
        if prepared.is_noop() || prepared.residuals().len() != self.expected_residuals {
            return Err(BenchError::Execution(format!(
                "close dry-run closing residuals drifted: got {}, expected {}",
                prepared.residuals().len(),
                self.expected_residuals
            )));
        }
        Ok(CloseDryRunSample {
            elapsed_us,
            entries_closed: self.entries_posted,
            closing_residuals: prepared.residuals().len(),
        })
    }
}

// ---------------------------------------------------------------------------
// FA-BENCH-10: restatement_diff_certificate
// ---------------------------------------------------------------------------

/// One timed dual-coordinate statement diff certification and replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestatementDiffSample {
    pub elapsed_us: u64,
    pub entries_diffed: u64,
    pub lines_diffed: u64,
}

pub struct RestatementDiffBook {
    ledger: Ledger,
    before: CommitSeq,
    after: CommitSeq,
    request: StatementDiffRequest,
    produce: Capability,
    read: Capability,
    pub entries_posted: u64,
}

pub fn build_restatement_diff(entries: u64, seed: u64) -> Result<RestatementDiffBook, BenchError> {
    if entries == 0 {
        return Err(BenchError::Execution(
            "restatement_diff_certificate needs at least 1 entry".into(),
        ));
    }
    let book_id = Id128(*b"FA-BENCH-RESTATE");
    let (spec, usd) = spec(book_id, "Bench Restatement Diff Book")?;
    let book = Book::create_memory(
        BookKeys::for_development(43),
        spec,
        Entropy::deterministic(43),
    )
    .map_err(exec)?;
    let mut ledger = Ledger::prepare(book, book_id, usd, seed)?;
    post_batch_range(&mut ledger, "base", 0, entries)?;
    let read_cap = Capability::embedded(principal_vid("operator"), &["read"]).map_err(exec)?;
    let before = ledger
        .book
        .head(&read_cap)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    post_batch_range(&mut ledger, "restate", entries, entries + 1)?;
    let after = ledger
        .book
        .head(&read_cap)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;

    let definition = StatementDefinition::embedded("income-statement").map_err(exec)?;
    let request = StatementDiffRequest {
        selection: StatementSelection {
            definition,
            periods: ledger.periods.clone(),
            comparative: Vec::new(),
        },
        before,
        after: Some(after),
    };
    let operator = principal_vid("operator");
    let produce = Capability::embedded(operator, &["read", "produce"]).map_err(exec)?;
    let read = Capability::embedded(operator, &["read"]).map_err(exec)?;
    Ok(RestatementDiffBook {
        ledger,
        before,
        after,
        request,
        produce,
        read,
        entries_posted: entries,
    })
}

impl RestatementDiffBook {
    pub fn certify_and_replay(&self) -> Result<RestatementDiffSample, BenchError> {
        let operator = principal_vid("operator");
        let start = Instant::now();
        let certified = self
            .ledger
            .book
            .certify_statement_diff(operator, &self.produce, &self.request)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let replayed = self
            .ledger
            .book
            .replay_statement_diff(operator, &self.read, &certified.certificate)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let elapsed_us = u64::try_from(start.elapsed().as_micros()).map_err(exec)?;
        if replayed != certified.report {
            return Err(BenchError::Execution(
                "restatement_diff_certificate replay diverged from certified report".into(),
            ));
        }
        if certified.report.lines().is_empty() || self.after <= self.before {
            return Err(BenchError::Execution(
                "restatement_diff_certificate produced empty diff".into(),
            ));
        }
        Ok(RestatementDiffSample {
            elapsed_us,
            entries_diffed: self.entries_posted,
            lines_diffed: u64::try_from(certified.report.lines().len()).map_err(exec)?,
        })
    }
}

// ---------------------------------------------------------------------------
// FA-BENCH-15: accumulator_checkpoint
// ---------------------------------------------------------------------------

/// One timed accumulator checkpoint publication + offline Ed25519 verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointSample {
    pub elapsed_us: u64,
    pub entries_covered: u64,
}

pub struct CheckpointBook {
    ledger: Ledger,
    witness: Capability,
    key: [u8; 32],
    next_index: u64,
    last_leaf_count: u64,
}

pub fn build_checkpoint(entries: u64, seed: u64) -> Result<CheckpointBook, BenchError> {
    if entries == 0 {
        return Err(BenchError::Execution(
            "accumulator_checkpoint needs at least 1 entry".into(),
        ));
    }
    let book_id = Id128(*b"FA-BENCH-CHKPNT!");
    let (spec, usd) = spec(book_id, "Bench Checkpoint Book")?;
    let book = Book::create_memory(
        BookKeys::for_development(47),
        spec,
        Entropy::deterministic(47),
    )
    .map_err(exec)?;
    let mut ledger = Ledger::prepare(book, book_id, usd, seed)?;
    post_batch_range(&mut ledger, "cp", 0, entries)?;
    let operator = principal_vid("operator");
    let witness = Capability::embedded(operator, &["witness"]).map_err(exec)?;
    let key = ledger.book.checkpoint_public_key();
    let initial = ledger
        .book
        .checkpoint(operator, &witness)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    Ok(CheckpointBook {
        ledger,
        witness,
        key,
        next_index: entries,
        last_leaf_count: initial.stored.state.leaf_count,
    })
}

impl CheckpointBook {
    pub fn checkpoint_and_verify(&mut self) -> Result<CheckpointSample, BenchError> {
        // Post one fresh entry before timing so every round advances and signs a new frontier.
        let idx = self.next_index;
        post_batch_range(&mut self.ledger, "cp", idx, idx + 1)?;
        self.next_index = idx + 1;

        let operator = principal_vid("operator");
        let start = Instant::now();
        let cp = self
            .ledger
            .book
            .checkpoint(operator, &self.witness)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let verified =
            fa_verify::verify_checkpoint(&cp.checkpoint.bytes, &[self.key]).map_err(exec)?;
        let elapsed_us = u64::try_from(start.elapsed().as_micros()).map_err(exec)?;
        if verified.checkpoint.leaf_count != cp.stored.state.leaf_count {
            return Err(BenchError::Execution(format!(
                "accumulator_checkpoint signed leaf_count {} != stored state leaf_count {}",
                verified.checkpoint.leaf_count, cp.stored.state.leaf_count
            )));
        }
        if verified.checkpoint.leaf_count <= self.last_leaf_count
            || verified.checkpoint.leaf_count < self.next_index
        {
            return Err(BenchError::Execution(format!(
                "accumulator_checkpoint leaf_count {} did not strictly advance past {} (expected >= {})",
                verified.checkpoint.leaf_count, self.last_leaf_count, self.next_index
            )));
        }
        self.last_leaf_count = verified.checkpoint.leaf_count;
        Ok(CheckpointSample {
            elapsed_us,
            entries_covered: self.next_index,
        })
    }
}

// ---------------------------------------------------------------------------
// FA-BENCH-18: memory_bytes_per_leg
// ---------------------------------------------------------------------------

/// One timed live-book leg footprint measurement across stored `Entry` wire
/// payloads, serialized maintained trial-balance bytes, and signed accumulator state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegFootprintSample {
    pub elapsed_us: u64,
    pub legs_measured: u64,
    pub entry_payload_bytes: u64,
    pub register_cell_bytes: u64,
    pub checkpoint_bytes: u64,
    pub total_payload_bytes: u64,
    pub bytes_per_leg: u64,
}

pub struct LegFootprintBook {
    ledger: Ledger,
    read_cap: Capability,
    entry_vids: Vec<fgdb_types::VId>,
    checkpoint_bytes: u64,
    pub legs_count: u64,
}

pub fn build_leg_footprint(legs: u64, seed: u64) -> Result<LegFootprintBook, BenchError> {
    if legs == 0 || !legs.is_multiple_of(2) {
        return Err(BenchError::Execution(format!(
            "memory_bytes_per_leg needs a positive even leg count, got {legs}"
        )));
    }
    let book_id = Id128(*b"FA-BENCH-LEGSIZE");
    let (spec, usd) = spec(book_id, "Bench Leg Footprint Book")?;
    let book = Book::create_memory(
        BookKeys::for_development(53),
        spec,
        Entropy::deterministic(53),
    )
    .map_err(exec)?;
    let mut ledger = Ledger::prepare(book, book_id, usd, seed)?;
    let entries = legs / 2;
    let entry_vids = post_batch_range(&mut ledger, "mem", 0, entries)?;
    let operator = principal_vid("operator");
    let maintain = Capability::embedded(operator, &["read", "verify", "maintain"]).map_err(exec)?;
    for period in &ledger.periods {
        ledger
            .book
            .advance_registers(operator, &maintain, period)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
    }
    let witness = Capability::embedded(operator, &["witness"]).map_err(exec)?;
    let cp = ledger
        .book
        .checkpoint(operator, &witness)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let checkpoint_bytes =
        u64::try_from(cp.checkpoint.bytes.len() + cp.stored.bytes.len()).map_err(exec)?;
    let read_cap = Capability::embedded(operator, &["read"]).map_err(exec)?;
    Ok(LegFootprintBook {
        ledger,
        read_cap,
        entry_vids,
        checkpoint_bytes,
        legs_count: legs,
    })
}

impl LegFootprintBook {
    pub fn measure(&self) -> Result<LegFootprintSample, BenchError> {
        let start = Instant::now();
        let read_cap = Capability::embedded(principal_vid("bench"), &["read"]).map_err(exec)?;
        let mut entry_payload_bytes = 0u64;
        let mut legs_measured = 0u64;
        for &vid in &self.entry_vids {
            let (entry, _) = self
                .ledger
                .book
                .read_entry(&read_cap, vid)
                .map_err(exec)?
                .map_err(exec)?
                .ok_or_else(|| {
                    BenchError::Execution(format!(
                        "memory_bytes_per_leg missing posted entry {:?}",
                        vid
                    ))
                })?;
            let encoded = entry.encode().map_err(exec)?;
            let decoded = Entry::decode(&encoded).map_err(exec)?;
            if decoded != entry {
                return Err(BenchError::Execution(
                    "memory_bytes_per_leg stored Entry round-trip drifted".into(),
                ));
            }
            entry_payload_bytes = entry_payload_bytes
                .checked_add(u64::try_from(encoded.len()).map_err(exec)?)
                .ok_or_else(|| BenchError::Execution("entry_payload_bytes overflow".into()))?;
            legs_measured = legs_measured
                .checked_add(u64::try_from(decoded.proposal.legs.len()).map_err(exec)?)
                .ok_or_else(|| BenchError::Execution("legs_measured overflow".into()))?;
        }
        let tb = self
            .ledger
            .book
            .trial_balance(&self.read_cap, &self.ledger.periods)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let register_cell_bytes =
            u64::try_from(tb.canonical_bytes().map_err(exec)?.len()).map_err(exec)?;
        let total_bytes = entry_payload_bytes
            .checked_add(register_cell_bytes)
            .and_then(|v| v.checked_add(self.checkpoint_bytes))
            .ok_or_else(|| BenchError::Execution("total_payload_bytes overflow".into()))?;
        let elapsed_us = u64::try_from(start.elapsed().as_micros()).map_err(exec)?;
        if legs_measured != self.legs_count || total_bytes == 0 {
            return Err(BenchError::Execution(format!(
                "memory_bytes_per_leg counted {legs_measured} legs (expected {})",
                self.legs_count
            )));
        }
        Ok(LegFootprintSample {
            elapsed_us,
            legs_measured,
            entry_payload_bytes,
            register_cell_bytes,
            checkpoint_bytes: self.checkpoint_bytes,
            total_payload_bytes: total_bytes,
            bytes_per_leg: total_bytes / legs_measured,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn six_operational_bench_workloads_verify_exact_witnesses() {
        let tb = build_wide_trial_balance(20, 42).expect("build wide tb");
        let r_tb = tb.read_trial_balance().expect("wide tb read");
        assert_eq!(r_tb.accounts_covered, 20);
        assert_eq!(r_tb.tail_length, 0);

        let mut lag = build_watermark_lag(12, 42).expect("build watermark lag");
        let r_lag = lag.flush_one_round().expect("flush round");
        assert_eq!(r_lag.entries_flushed, 12);
        assert_eq!(r_lag.legs_folded, 24);

        let mut close = build_close_dry_run(18, 42).expect("build close dry-run");
        let r_close = close.rehearse().expect("close dry-run");
        assert_eq!(r_close.entries_closed, 18);
        assert!(r_close.closing_residuals > 0);

        let diff = build_restatement_diff(18, 42).expect("build restatement diff");
        let r_diff = diff.certify_and_replay().expect("restatement diff");
        assert_eq!(r_diff.entries_diffed, 18);
        assert!(r_diff.lines_diffed > 0);

        let mut cp = build_checkpoint(12, 42).expect("build checkpoint");
        let r_cp1 = cp.checkpoint_and_verify().expect("checkpoint verify 1");
        let r_cp2 = cp.checkpoint_and_verify().expect("checkpoint verify 2");
        assert_eq!(r_cp1.entries_covered, 13);
        assert_eq!(r_cp2.entries_covered, 14);

        let mem = build_leg_footprint(100, 42).expect("build leg footprint");
        let r_mem = mem.measure().expect("measure leg footprint");
        assert_eq!(r_mem.legs_measured, 100);
        assert!(r_mem.entry_payload_bytes > 0);
        assert!(r_mem.register_cell_bytes > 0);
        assert!(r_mem.checkpoint_bytes > 0);
        assert!(
            r_mem.bytes_per_leg > 0 && r_mem.bytes_per_leg <= 400,
            "unexpected bytes_per_leg: {}",
            r_mem.bytes_per_leg
        );
    }
}
