//! §17 read and forensic sampling workloads (`FA-BENCH-04`, `FA-BENCH-08`,
//! `FA-BENCH-12`, plan §17, bead `fa-ykbp`):
//!
//! - [`WatermarkBook`]: `balance_read_watermark` (`FA-BENCH-04`) — maintains
//!   every period's registers to the watermark, verifies maintained `tail = 0`
//!   serving agrees with the literal fold, and times maintained reads.
//! - [`KnownAtBook`]: `known_at_trial_balance` (`FA-BENCH-08`) — posts two
//!   halves of a journal, pins `midpoint: CommitSeq` between them, and times
//!   historical `trial_balance_at(..., Some(midpoint))` reads while checking
//!   exact balance equality across rounds.
//! - [`LanternBook`]: `lantern_jet_benford` (`FA-BENCH-12`) — runs Benford
//!   first-two-digits and JET round-amounts procedures over a posted journal
//!   under a stripped `Cx`, counting the engine's own `work.legs` witness and
//!   verifying deterministic `findings_digest` repeatability.

use std::time::Instant;

use fa::book::{Book, BookKeys, Entropy};
use fa_journal::{Capability, PostBatch};
use fa_lantern::digits::FirstTwoDigits;
use fa_lantern::jet::RoundAmounts;
use fa_model::{Id128, principal_vid};
use fa_registers::Served;
use fgdb_types::CommitSeq;

use crate::BenchError;
use crate::rebuild::{Ledger, exec, spec};

const BATCH: u64 = 256;

/// One timed watermark balance read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatermarkRead {
    pub elapsed_us: u64,
    pub entries_covered: u64,
    pub tail_length: usize,
}

/// A posted book with maintained registers at the exact watermark (`tail = 0`).
pub struct WatermarkBook {
    ledger: Ledger,
    read_cap: Capability,
    expected_rows: Vec<(fgdb_types::VId, u32, i128, i128)>,
    pub entries_posted: u64,
}

fn post_entries(ledger: &mut Ledger, prefix: &str, start: u64, end: u64) -> Result<(), BenchError> {
    let mut next = start;
    while next < end {
        let batch_end = (next + BATCH).min(end);
        let members = (next..batch_end)
            .map(|i| ledger.entry(prefix, i))
            .collect::<Result<Vec<_>, _>>()?;
        let batch = PostBatch::new(format!("bench:{prefix}-of:{next}").into_bytes(), members)
            .map_err(exec)?;
        ledger
            .book
            .post_batch(batch, &ledger.post)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        next = batch_end;
    }
    Ok(())
}

/// Build a book with `entries` posted entries and advance every period's
/// maintained registers to the watermark.
pub fn build_watermark(entries: u64, seed: u64) -> Result<WatermarkBook, BenchError> {
    if entries == 0 {
        return Err(BenchError::Execution(
            "balance_read_watermark needs at least one entry".into(),
        ));
    }
    let book_id = Id128(*b"FA-BENCH-WATERMK");
    let (spec, usd) = spec(book_id, "Bench Watermark Book")?;
    let book = Book::create_memory(
        BookKeys::for_development(21),
        spec,
        Entropy::deterministic(21),
    )
    .map_err(exec)?;
    let mut ledger = Ledger::prepare(book, book_id, usd, seed)?;
    post_entries(&mut ledger, "wm", 0, entries)?;
    let operator = principal_vid("operator");
    let maintain = Capability::embedded(operator, &["read", "verify", "maintain"]).map_err(exec)?;
    for period in &ledger.periods {
        ledger
            .book
            .advance_registers(operator, &maintain, period)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
    }
    let read_cap = Capability::embedded(operator, &["read"]).map_err(exec)?;
    ledger
        .book
        .prepare_head_reads(operator, &read_cap)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let literal = ledger
        .book
        .trial_balance(&read_cap, &ledger.periods)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    if literal.rows.is_empty() {
        return Err(BenchError::Execution(
            "balance_read_watermark literal trial balance is unexpectedly empty".into(),
        ));
    }
    let expected_rows = literal
        .rows
        .iter()
        .map(|r| (r.account, r.unit_id, r.debits, r.credits))
        .collect();
    Ok(WatermarkBook {
        ledger,
        read_cap,
        expected_rows,
        entries_posted: entries,
    })
}

impl WatermarkBook {
    /// Time one maintained trial-balance read at the watermark (`tail = 0`),
    /// verifying it matches the literal fold cell for cell.
    pub fn read_at_watermark(&self) -> Result<WatermarkRead, BenchError> {
        let start = Instant::now();
        let (tb, served) = self
            .ledger
            .book
            .trial_balance_served(&self.read_cap, &self.ledger.periods)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let elapsed_us = u64::try_from(start.elapsed().as_micros()).map_err(exec)?;
        let tail_length = match served {
            Served::Maintained(_) => served.tail_length().unwrap_or(usize::MAX),
            Served::Literal(why) => {
                return Err(BenchError::Execution(format!(
                    "balance_read_watermark fell back to literal fold: {why}"
                )));
            }
        };
        if tail_length != 0 {
            return Err(BenchError::Execution(format!(
                "balance_read_watermark expected tail_length=0, got {tail_length}"
            )));
        }
        let observed: Vec<_> = tb
            .rows
            .iter()
            .map(|r| (r.account, r.unit_id, r.debits, r.credits))
            .collect();
        if observed != self.expected_rows {
            return Err(BenchError::Execution(
                "maintained watermark read drifted from literal fold".into(),
            ));
        }
        Ok(WatermarkRead {
            elapsed_us,
            entries_covered: self.entries_posted,
            tail_length,
        })
    }
}

/// One timed historical `known_at` trial-balance read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownAtRead {
    pub elapsed_us: u64,
    pub entries_in_prefix: u64,
}

/// A posted book with a retained midpoint `CommitSeq` followed by later commits.
pub struct KnownAtBook {
    ledger: Ledger,
    read_cap: Capability,
    midpoint: CommitSeq,
    expected_rows: Vec<(fgdb_types::VId, u32, i128, i128)>,
    pub prefix_entries: u64,
}

/// Build a book with `entries` entries in the historical prefix, snapshot
/// `midpoint`, and post `entries` additional entries afterwards so the
/// historical read must isolate the exact retained prefix.
pub fn build_known_at(entries: u64, seed: u64) -> Result<KnownAtBook, BenchError> {
    if entries == 0 {
        return Err(BenchError::Execution(
            "known_at_trial_balance needs at least 1 entry".into(),
        ));
    }
    let book_id = Id128(*b"FA-BENCH-KNOWNAT");
    let (spec, usd) = spec(book_id, "Bench Known-At Book")?;
    let book = Book::create_memory(
        BookKeys::for_development(23),
        spec,
        Entropy::deterministic(23),
    )
    .map_err(exec)?;
    let mut ledger = Ledger::prepare(book, book_id, usd, seed)?;
    post_entries(&mut ledger, "ka1", 0, entries)?;
    let read_cap = Capability::embedded(principal_vid("operator"), &["read"]).map_err(exec)?;
    let midpoint = ledger
        .book
        .head(&read_cap)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let expected = ledger
        .book
        .trial_balance_at(&read_cap, &ledger.periods, Some(midpoint))
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let expected_rows = expected
        .rows
        .iter()
        .map(|r| (r.account, r.unit_id, r.debits, r.credits))
        .collect();
    post_entries(&mut ledger, "ka2", entries, entries.saturating_mul(2))?;
    Ok(KnownAtBook {
        ledger,
        read_cap,
        midpoint,
        expected_rows,
        prefix_entries: entries,
    })
}

impl KnownAtBook {
    /// Time one historical `trial_balance_at(..., Some(midpoint))` read,
    /// asserting exact replay equality with the original prefix snapshot.
    pub fn read_historical(&self) -> Result<KnownAtRead, BenchError> {
        let start = Instant::now();
        let tb = self
            .ledger
            .book
            .trial_balance_at(&self.read_cap, &self.ledger.periods, Some(self.midpoint))
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let elapsed_us = u64::try_from(start.elapsed().as_micros()).map_err(exec)?;
        if tb.known_at != self.midpoint {
            return Err(BenchError::Execution(format!(
                "known_at_trial_balance resolved to {:?}, expected {:?}",
                tb.known_at, self.midpoint
            )));
        }
        let observed: Vec<_> = tb
            .rows
            .iter()
            .map(|r| (r.account, r.unit_id, r.debits, r.credits))
            .collect();
        if observed != self.expected_rows {
            return Err(BenchError::Execution(
                "historical known_at trial balance drifted after later postings".into(),
            ));
        }
        Ok(KnownAtRead {
            elapsed_us,
            entries_in_prefix: self.prefix_entries,
        })
    }
}

/// One timed Lantern JET + Benford scan over a posted journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LanternScan {
    pub elapsed_us: u64,
    pub legs_scanned: u64,
}

/// A posted book ready for deterministic Lantern Benford + JET sampling.
pub struct LanternBook {
    ledger: Ledger,
    read_cap: Capability,
    benford: FirstTwoDigits,
    round_amounts: RoundAmounts,
    expected_digests: ([u8; 32], [u8; 32]),
    pub legs_posted: u64,
}

/// Build a book with `legs` legs (positive even count) for Lantern JET/Benford
/// benchmarking.
pub fn build_lantern(legs: u64, seed: u64) -> Result<LanternBook, BenchError> {
    if legs == 0 || !legs.is_multiple_of(2) {
        return Err(BenchError::Execution(format!(
            "lantern_jet_benford needs a positive even leg count, got {legs}"
        )));
    }
    let book_id = Id128(*b"FA-BENCH-LANTERN");
    let (spec, usd) = spec(book_id, "Bench Lantern Book")?;
    let book = Book::create_memory(
        BookKeys::for_development(29),
        spec,
        Entropy::deterministic(29),
    )
    .map_err(exec)?;
    let mut ledger = Ledger::prepare(book, book_id, usd, seed)?;
    post_entries(&mut ledger, "lan", 0, legs / 2)?;
    let read_cap = Capability::embedded(principal_vid("bench"), &["read"]).map_err(exec)?;
    let benford = FirstTwoDigits::new().map_err(exec)?;
    let round_amounts = RoundAmounts::new().map_err(exec)?;
    let b_run = ledger
        .book
        .run_procedure(&read_cap, &benford, None, None, None)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let r_run = ledger
        .book
        .run_procedure(&read_cap, &round_amounts, None, None, None)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    Ok(LanternBook {
        ledger,
        read_cap,
        benford,
        round_amounts,
        expected_digests: (b_run.findings_digest, r_run.findings_digest),
        legs_posted: legs,
    })
}

impl LanternBook {
    /// Time running Benford first-two-digits and JET round-amounts together,
    /// asserting deterministic `findings_digest` repeatability and exact leg
    /// work witness counts.
    pub fn run_suite(&self) -> Result<LanternScan, BenchError> {
        let start = Instant::now();
        let b_run = self
            .ledger
            .book
            .run_procedure(&self.read_cap, &self.benford, None, None, None)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let r_run = self
            .ledger
            .book
            .run_procedure(&self.read_cap, &self.round_amounts, None, None, None)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let elapsed_us = u64::try_from(start.elapsed().as_micros()).map_err(exec)?;
        if (b_run.findings_digest, r_run.findings_digest) != self.expected_digests {
            return Err(BenchError::Execution(
                "lantern_jet_benford findings_digest drifted between rounds".into(),
            ));
        }
        if b_run.work.legs != r_run.work.legs {
            return Err(BenchError::Execution(format!(
                "lantern_jet_benford procedures disagreed on leg count: benford={} round_amounts={}",
                b_run.work.legs, r_run.work.legs
            )));
        }
        let legs_scanned = b_run.work.legs;
        Ok(LanternScan {
            elapsed_us,
            legs_scanned,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watermark_known_at_and_lantern_workloads_verify_exact_witnesses() {
        let wm = build_watermark(24, 42).expect("build watermark");
        let r1 = wm.read_at_watermark().expect("watermark read");
        assert_eq!(r1.entries_covered, 24);
        assert_eq!(r1.tail_length, 0);

        let ka = build_known_at(24, 42).expect("build known_at");
        let r2 = ka.read_historical().expect("historical read");
        assert_eq!(r2.entries_in_prefix, 24);

        let lan = build_lantern(48, 42).expect("build lantern");
        let r3 = lan.run_suite().expect("lantern suite");
        assert_eq!(r3.legs_scanned, 48);
    }
}
