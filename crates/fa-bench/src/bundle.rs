//! FA-BENCH-11 (plan §17, fa-ykbp): bundle production and its offline
//! verification. A book of `entries` posted entries is checkpointed once;
//! each timed round produces the complete-prefix bundle with its signed
//! receipt and verifies it with the dependency-free `fa-verify`, as an
//! outsider would.
//!
//! The witness is the verifier's own count: the entries a bundle that
//! verified on every predicate carried (`Summary::entries`, which also
//! counts the book's control entries). A bundle that does not verify is an
//! error, never a sample.
//!
//! FA-BENCH-21 (`fa-r8zg.55`): one account's balance proved without the rest
//! of the book. Each timed round produces the totals-only bundle, which
//! rebuilds the totals index from the whole checkpoint prefix, and verifies it
//! offline. Its witness is the number of records under the checkpoint the
//! verified proof is bound to. A round whose proved balance differs from the
//! sum of the posted legs, or whose day is not shown to be over, is an error.

use std::time::Instant;

use fa::book::{Book, BookKeys, Entropy};
use fa::{BundleRequest, BundleScope};
use fa_journal::{Capability, PostBatch, PostIntent};
use fa_model::{Id128, account_vid, principal_vid};
use fa_money::{Side, UnitId};
use fa_time::DateDay;
use fa_verify::totals::{DayOverStatus, TotalsBundleExpectation, verify_totals_bundle};

use crate::BenchError;
use crate::rebuild::{Ledger, exec, spec};

/// Members per atomic batch while the book is built.
const BATCH: u64 = 256;

/// The account whose balance a totals round proves: the bench's cash account,
/// which every entry pair moves.
pub const TOTALS_ACCOUNT: &str = "1010";

/// Post the `entries` entries of the stream tagged `tag`, in atomic batches,
/// showing each intent to `seen` before it is posted.
fn post_entries(
    ledger: &mut Ledger,
    tag: &str,
    entries: u64,
    mut seen: impl FnMut(&PostIntent) -> Result<(), BenchError>,
) -> Result<(), BenchError> {
    let mut next = 0u64;
    while next < entries {
        let end = (next + BATCH).min(entries);
        let members = (next..end)
            .map(|i| ledger.entry(tag, i))
            .collect::<Result<Vec<_>, _>>()?;
        for member in &members {
            seen(member)?;
        }
        let batch =
            PostBatch::new(format!("bench:{tag}-of:{next}").into_bytes(), members).map_err(exec)?;
        ledger
            .book
            .post_batch(batch, &ledger.post)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        next = end;
    }
    Ok(())
}

/// A checkpointed book ready for timed bundle rounds.
pub struct BundleBook {
    ledger: Ledger,
    produce: Capability,
    key: [u8; 32],
    /// Entries posted (control entries come on top).
    pub entries_posted: u64,
}

/// One timed production and verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bundled {
    pub elapsed_us: u64,
    /// Entries the verified bundle carried, as `fa-verify` counted them.
    pub entries_verified: u64,
}

/// Post `entries` entries and publish one checkpoint over them.
pub fn build(entries: u64, seed: u64) -> Result<BundleBook, BenchError> {
    if entries == 0 {
        return Err(BenchError::Execution(
            "the bundle workload needs at least one entry".into(),
        ));
    }
    let book_id = Id128(*b"FA-BENCH-BUNDLES");
    let (spec, usd) = spec(book_id, "Bench Bundle Book")?;
    let book = Book::create_memory(
        BookKeys::for_development(17),
        spec,
        Entropy::deterministic(17),
    )
    .map_err(exec)?;
    let mut ledger = Ledger::prepare(book, book_id, usd, seed)?;
    post_entries(&mut ledger, "bundle", entries, |_| Ok(()))?;
    let operator = principal_vid("operator");
    let witness = Capability::embedded(operator, &["witness"]).map_err(exec)?;
    ledger
        .book
        .checkpoint(operator, &witness)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let key = ledger.book.checkpoint_public_key();
    let produce = Capability::embedded(operator, &["read", "produce"]).map_err(exec)?;
    Ok(BundleBook {
        ledger,
        produce,
        key,
        entries_posted: entries,
    })
}

impl BundleBook {
    /// Produce the complete-prefix bundle at the latest checkpoint and verify
    /// it offline with its receipt, timed together.
    pub fn produce_and_verify(&mut self) -> Result<Bundled, BenchError> {
        self.produce_and_verify_with(|_| {})
    }

    /// [`Self::produce_and_verify`], with `damage` applied to the bundle's
    /// bytes between production and verification (a planted negative).
    fn produce_and_verify_with(
        &mut self,
        damage: impl Fn(&mut Vec<u8>),
    ) -> Result<Bundled, BenchError> {
        let request = BundleRequest {
            scope: BundleScope::Prefix,
            balances: Vec::new(),
            inline_documents: false,
        };
        let start = Instant::now();
        let produced = self
            .ledger
            .book
            .produce_bundle(self.produce.holder(), &self.produce, None, &request)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?
            .ok_or_else(|| exec("the book has no recorded checkpoint to prove against"))?;
        let mut bytes = produced.bundle.bytes;
        damage(&mut bytes);
        let report = fa_verify::verify_bundle(&bytes, &[self.key], Some(&produced.receipt));
        let elapsed_us = u64::try_from(start.elapsed().as_micros()).map_err(exec)?;
        match report {
            Ok(report) if report.verified() => Ok(Bundled {
                elapsed_us,
                entries_verified: report.summary.entries,
            }),
            Ok(_) => Err(BenchError::Execution(
                "the produced bundle did not verify offline; an unverified round is no sample"
                    .into(),
            )),
            Err(e) => Err(BenchError::Execution(format!(
                "the produced bundle did not verify offline ({e:?}); an unverified round is no sample"
            ))),
        }
    }
}

/// A checkpointed book whose clock shows its proved day over, ready for timed
/// totals-only balance proofs (FA-BENCH-21).
pub struct TotalsBook {
    ledger: Ledger,
    produce: Capability,
    key: [u8; 32],
    /// The day every round proves the balance of [`TOTALS_ACCOUNT`] on.
    day: DateDay,
    /// That balance in USD cents, summed from the posted legs.
    expected_net: i128,
    /// Entries posted (control entries come on top).
    pub entries_posted: u64,
}

/// One timed totals-only proof and its offline verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proved {
    pub elapsed_us: u64,
    /// Records under the checkpoint the verified proof is bound to.
    pub records_covered: u64,
}

/// The net movement of `account` in `usd` on or before `day` in `intent`,
/// added to `net`; an amount past `i128` is an error.
fn add_movement(
    net: i128,
    intent: &PostIntent,
    account: fgdb_types::VId,
    usd: UnitId,
    day: DateDay,
) -> Result<i128, BenchError> {
    let proposal = intent.proposal();
    if proposal.effective_date > day {
        return Ok(net);
    }
    proposal
        .legs
        .iter()
        .filter(|leg| leg.account_ref == account && leg.amount.unit == usd)
        .try_fold(net, |net, leg| match leg.side {
            Side::Debit => net.checked_add(leg.amount.mantissa),
            Side::Credit => net.checked_sub(leg.amount.mantissa),
        })
        .ok_or_else(|| exec("the expected balance of the proved account is past i128"))
}

/// Post `entries` entries, record this host's clock, and publish one
/// checkpoint over them. The proved day is 2026-06-30: the stream's entries
/// fall in every month of 2026, and the clock record must show the day over.
pub fn build_totals(entries: u64, seed: u64) -> Result<TotalsBook, BenchError> {
    if entries == 0 {
        return Err(BenchError::Execution(
            "the totals workload needs at least one entry".into(),
        ));
    }
    let book_id = Id128(*b"FA-BENCH-TOTALS!");
    let (spec, usd) = spec(book_id, "Bench Totals Book")?;
    let book = Book::create_memory(
        BookKeys::for_development(19),
        spec,
        Entropy::deterministic(19),
    )
    .map_err(exec)?;
    let mut ledger = Ledger::prepare(book, book_id, usd, seed)?;
    let day = DateDay::from_ymd(2026, 6, 30).map_err(|e| exec(format!("{e:?}")))?;
    let account = account_vid(book_id, TOTALS_ACCOUNT);
    let mut expected_net = 0i128;
    post_entries(&mut ledger, "totals", entries, |intent| {
        expected_net = add_movement(expected_net, intent, account, usd, day)?;
        Ok(())
    })?;
    let operator = principal_vid("operator");
    let witness = Capability::embedded(operator, &["witness"]).map_err(exec)?;
    ledger
        .book
        .record_command_tick(&witness)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    ledger
        .book
        .checkpoint(operator, &witness)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let key = ledger.book.checkpoint_public_key();
    let produce = Capability::embedded(operator, &["read", "produce"]).map_err(exec)?;
    Ok(TotalsBook {
        ledger,
        produce,
        key,
        day,
        expected_net,
        entries_posted: entries,
    })
}

impl TotalsBook {
    /// Produce the totals-only bundle for [`TOTALS_ACCOUNT`] at the latest
    /// checkpoint and verify it offline, timed together.
    pub fn prove_and_verify(&mut self) -> Result<Proved, BenchError> {
        self.prove_and_verify_with(|_| {})
    }

    /// [`Self::prove_and_verify`], with `damage` applied to the bundle's
    /// bytes between production and verification (a planted negative).
    fn prove_and_verify_with(
        &mut self,
        damage: impl Fn(&mut Vec<u8>),
    ) -> Result<Proved, BenchError> {
        let start = Instant::now();
        let produced = self
            .ledger
            .book
            .produce_totals_only_bundle(
                self.produce.holder(),
                &self.produce,
                None,
                TOTALS_ACCOUNT,
                "USD",
                self.day.0,
                false,
            )
            .map_err(exec)?
            .map_err(|r| exec(r.message))?
            .ok_or_else(|| exec("the book has no recorded checkpoint to prove against"))?;
        let mut bytes = produced.bundle.bytes;
        damage(&mut bytes);
        let expect = TotalsBundleExpectation {
            account_code: TOTALS_ACCOUNT.into(),
            unit_code: "USD".into(),
            day: self.day.0,
            utc_offset_seconds: None,
        };
        let verified = verify_totals_bundle(&bytes, &[self.key], &expect).map_err(|e| {
            exec(format!(
                "the totals proof did not verify offline ({e}); an unverified round is no sample"
            ))
        })?;
        let elapsed_us = u64::try_from(start.elapsed().as_micros()).map_err(exec)?;
        if verified.balance.net != self.expected_net {
            return Err(exec(format!(
                "the proved balance {} differs from the posted legs' {}; no sample is drawn from it",
                verified.balance.net, self.expected_net
            )));
        }
        if !matches!(verified.balance.day_over, DayOverStatus::Over { .. }) {
            return Err(exec(
                "the proof does not show its day over; a recipient rejects it, so it is no sample",
            ));
        }
        Ok(Proved {
            elapsed_us,
            records_covered: verified.checkpoint.checkpoint.leaf_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_verified_bundle_counts_every_posted_entry() {
        let mut book = build(300, 42).expect("book");
        let run = book.produce_and_verify().expect("bundle");
        // The 300 entries, plus the chart, periods and opens before them.
        assert!(run.entries_verified > 300, "{run:?}");
        assert_eq!(
            book.produce_and_verify().expect("again").entries_verified,
            run.entries_verified
        );
        assert!(build(0, 42).is_err());
    }

    #[test]
    fn a_bundle_that_does_not_verify_is_no_sample() {
        let mut book = build(20, 7).expect("book");
        // One flipped byte in the last entry's payload region.
        let err = book
            .produce_and_verify_with(|bytes| {
                let at = bytes.len() - 40;
                bytes[at] ^= 1;
            })
            .expect_err("a damaged bundle refuses");
        assert!(err.to_string().contains("did not verify"), "{err}");
        // Undamaged, the same book verifies.
        assert!(book.produce_and_verify().is_ok());
    }

    #[test]
    fn a_totals_proof_shows_the_posted_balance_under_every_record() {
        let mut book = build_totals(300, 42).expect("book");
        let run = book.prove_and_verify().expect("proof");
        // The 300 entries, the chart, periods and opens before them, and the
        // clock record.
        assert!(run.records_covered > 300, "{run:?}");
        assert_ne!(book.expected_net, 0, "the proved account moved");
        assert_eq!(
            book.prove_and_verify().expect("again").records_covered,
            run.records_covered
        );
        assert!(build_totals(0, 42).is_err());
    }

    #[test]
    fn a_totals_proof_that_does_not_verify_is_no_sample() {
        let mut book = build_totals(20, 7).expect("book");
        // One flipped byte inside the signed checkpoint: it starts at byte
        // 27, after the length-prefixed format string (23 bytes) and its own
        // 4-byte length.
        let err = book
            .prove_and_verify_with(|bytes| bytes[100] ^= 1)
            .expect_err("a damaged proof refuses");
        let err = err.to_string();
        assert!(err.contains("did not verify"), "{err}");
        assert!(err.contains("(checkpoint: "), "{err}");
        // A balance that differs from the posted legs is no sample either.
        book.expected_net += 1;
        let err = book
            .prove_and_verify()
            .expect_err("another balance refuses");
        assert!(err.to_string().contains("differs"), "{err}");
        book.expected_net -= 1;
        assert!(book.prove_and_verify().is_ok());
    }
}
