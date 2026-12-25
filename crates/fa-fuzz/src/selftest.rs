//! Planted-panic self-tests within bounded budgets (`fa-yrhb`).
//!
//! Proves that the coverage-guided campaign finds planted panics across
//! representative decoders within the execution and time budget, minimizes
//! each crash reproducer, and reports zero crashes on the clean targets under
//! the same budget.

use crate::guided::{FuzzBudget, run_guided_campaign};
use crate::{
    Crash, buggy_bundle_verifier_with_planted_header_unwrap,
    buggy_certificate_decoder_with_planted_header_unwrap,
    buggy_cli_parser_with_planted_empty_book_panic, buggy_entry_decoder_with_planted_unwrap,
    fuzz_entry_codec, seeds_for_target,
};

/// Result of running the planted-panic self-test suite.
#[derive(Clone, Debug)]
pub struct SelftestReport {
    pub crashes_caught: Vec<Crash>,
    pub clean_executions: usize,
}

/// One planted defect: its target name, its harness, and whether its
/// unmutated seeds must run clean.
type PlantedTarget = (&'static str, fn(&[u8]), bool);

/// Run the bounded planted-panic self-test against four planted defect
/// harnesses (`entry_codec`, `bundle`, `certificate`, `cli_args`) plus a clean
/// control on `entry_codec`.
pub fn run_planted_panic_selftest(budget: &FuzzBudget) -> Result<SelftestReport, String> {
    let planted: [PlantedTarget; 4] = [
        (
            "entry_codec",
            buggy_entry_decoder_with_planted_unwrap,
            false,
        ),
        (
            "bundle",
            buggy_bundle_verifier_with_planted_header_unwrap,
            true,
        ),
        (
            "certificate",
            buggy_certificate_decoder_with_planted_header_unwrap,
            true,
        ),
        (
            "cli_args",
            buggy_cli_parser_with_planted_empty_book_panic,
            false,
        ),
    ];

    let mut crashes_caught = Vec::with_capacity(planted.len());
    for (idx, (name, harness, require_unmutated_clean)) in planted.into_iter().enumerate() {
        let seeds = seeds_for_target(name);
        if require_unmutated_clean {
            for seed in &seeds {
                if std::panic::catch_unwind(|| harness(seed)).is_err() {
                    return Err(format!(
                        "unmutated seed for `{name}` trivially triggered planted panic"
                    ));
                }
            }
        }
        let mut target_budget = budget.clone();
        target_budget.seed = budget
            .seed
            .wrapping_add(u64::try_from(idx + 1).unwrap_or(1).wrapping_mul(0x9e37));
        let outcome = run_guided_campaign(name, harness, &seeds, &target_budget);
        let Some(crash) = outcome.crash else {
            // The campaign also ends at its time or memory limit, so say how
            // far it came.
            return Err(format!(
                "planted panic on `{name}` was not found: the campaign ended after {} of {} executions, {} ms and {:?} resident bytes",
                outcome.record.executions,
                target_budget.max_executions,
                outcome.record.elapsed_ms,
                outcome.record.observed_rss_bytes
            ));
        };
        if std::panic::catch_unwind(|| harness(&crash.minimized)).is_err() {
            crashes_caught.push(crash);
        } else {
            return Err(format!(
                "minimized crash reproducer for `{name}` did not reproduce the panic"
            ));
        }
    }

    // Clean control: the real `entry_codec` target must complete cleanly with zero crashes.
    let clean_seeds = seeds_for_target("entry_codec");
    let clean_budget = FuzzBudget {
        max_executions: 64,
        ..budget.clone()
    };
    let clean = run_guided_campaign("entry_codec", fuzz_entry_codec, &clean_seeds, &clean_budget);
    if let Some(unexpected) = clean.crash {
        return Err(format!(
            "clean target `entry_codec` unexpectedly crashed on {} bytes",
            unexpected.minimized.len()
        ));
    }

    Ok(SelftestReport {
        crashes_caught,
        clean_executions: clean.record.executions,
    })
}

#[cfg(test)]
#[test]
fn planted_panic_found_within_budget() {
    // The seeded execution count is the budget. Time and memory depend on the
    // machine and on the tests that share this process, so they only stop a
    // campaign that has run away.
    let budget = FuzzBudget {
        max_executions: 1024,
        max_seconds: 600,
        max_rss_bytes: 16 * crate::guided::DEFAULT_MAX_RSS_BYTES,
        max_corpus_entries: 128,
        seed: 0x000f_a77e_2026,
        minimize_budget: 2048,
    };
    let report =
        run_planted_panic_selftest(&budget).expect("planted panics must be caught within budget");
    assert_eq!(report.crashes_caught.len(), 4);
    assert!(report.clean_executions >= 64);
    for crash in &report.crashes_caught {
        assert!(
            crash.minimized.len() <= crash.input.len(),
            "minimized crash for `{}` must not grow",
            crash.target
        );
    }
}
