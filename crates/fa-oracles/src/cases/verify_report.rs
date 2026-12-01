//! fa-verify's `report --json` output, read by the harness
//! (docs/FORENSIC_CASE_STUDIES_PLAN.md §12.1; bead fa-yugf.28, A12).
//!
//! fa-verify recomputes a bundled report offline. The harness compares the
//! recomputed line, row or cells with B itself, never through fa-verify's
//! `--expect`, so the comparison stays independent of the tool under test.
//! Amounts are minor units, debits positive; a statement line is as the
//! statement presents it.

use super::outsider_kind::Recomputed;
use crate::json::{self, Json};
use std::collections::BTreeMap;

/// What one verified report recomputed for a read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recomputation {
    /// The read's value in its unit's minor units.
    pub value: i128,
    /// The independently reconstructed canonical report's output digest.
    pub output_digest: String,
}

/// The common coordinate of a set of source-selected FIFO reports.
pub struct FifoCoordinate<'a> {
    pub book: &'a str,
    pub branch: &'a str,
    pub account: &'a str,
    pub known_at: u64,
    pub effective_through: i32,
    pub intraday_order: u8,
    pub unit: u32,
    pub scale: u8,
}

/// The exact retained amount per selected deposit and their sum in minor units.
pub struct FifoRecomputation {
    pub sources: BTreeMap<String, i128>,
    pub total: i128,
}

/// Reads stdout from actual offline `fa-verify report` calls. The recipient
/// runs those calls with its own trust key, signed checkpoint, receipt and
/// requested certificate. Each selected (source entry, certificate) must have
/// exactly one matching verified report regardless of delivery order.
///
/// # Errors
/// The selection is empty or ambiguous, a report fails a binding or a required
/// check, a deposit is absent or counted twice, or its cohort total overflows.
pub fn fifo_cohort(
    at: &FifoCoordinate<'_>,
    selected: &[(&str, &str)],
    reports: &[String],
) -> Result<FifoRecomputation, String> {
    let pins: BTreeMap<_, _> = selected.iter().copied().collect();
    if pins.is_empty() || pins.len() != selected.len() {
        return Err("FIFO requires a nonempty selection of distinct source entries".into());
    }
    let mut sources = BTreeMap::new();
    let mut total = 0_i128;
    for stdout in reports {
        let report =
            json::parse(stdout.trim()).map_err(|e| format!("invalid fa-verify report: {e}"))?;
        if report.get("verdict").and_then(Json::as_str) != Some("verified") {
            return Err("FIFO source report did not verify".into());
        }
        let checks = report
            .get("checks")
            .and_then(Json::as_array)
            .ok_or("missing fa-verify checks")?;
        if checks.is_empty()
            || checks
                .iter()
                .any(|c| c.get("result").and_then(Json::as_str) != Some("pass"))
        {
            return Err("FIFO source report contains a non-passing or empty checks list".into());
        }
        let detail = |name: &str| {
            let mut rows = checks
                .iter()
                .filter(|c| c.get("check").and_then(Json::as_str) == Some(name));
            let row = rows.next().ok_or_else(|| format!("missing {name}"))?;
            if rows.next().is_some() || row.get("result").and_then(Json::as_str) != Some("pass") {
                return Err(format!("expected exactly one passing {name}"));
            }
            row.get("detail").ok_or_else(|| format!("empty {name}"))
        };
        let checkpoint = detail("checkpoint")?;
        let bundle = detail("report_bundle")?;
        let summary = detail("procedure_summary")?;
        let finding = detail("procedure_finding")?;
        detail("production_receipt")?;
        detail("canonical_report")?;
        if checkpoint.get("book_id").and_then(Json::as_str) != Some(at.book)
            || checkpoint.get("branch_id").and_then(Json::as_str) != Some(at.branch)
            || summary.get("book").and_then(Json::as_str) != Some(at.book)
            || summary.get("account").and_then(Json::as_str) != Some(at.account)
            || summary.get("procedure").and_then(Json::as_str) != Some("trace.fifo")
            || summary.get("version").and_then(Json::as_int) != Some(2)
            || summary.get("known_at").and_then(Json::as_int) != Some(at.known_at.into())
            || summary.get("effective_through").and_then(Json::as_int)
                != Some(at.effective_through.into())
            || summary.get("intraday_order").and_then(Json::as_int)
                != Some(at.intraday_order.into())
        {
            return Err("FIFO source report belongs to a different procedure or coordinate".into());
        }
        let source = summary
            .get("source")
            .and_then(Json::as_str)
            .ok_or("missing FIFO source entry")?;
        let pin = pins
            .get(source)
            .ok_or_else(|| format!("unexpected FIFO source {source}"))?;
        if bundle.get("certificate_digest").and_then(Json::as_str) != Some(*pin) {
            return Err(format!("unselected certificate for FIFO source {source}"));
        }
        if finding.get("account").and_then(Json::as_str) != Some(at.account)
            || finding.get("statistic").and_then(Json::as_str) != Some("traced_mantissa")
            || finding.get("scale").and_then(Json::as_int) != Some(at.scale.into())
            || finding.get("unit").and_then(Json::as_int) != Some(at.unit.into())
            || finding
                .get("entries")
                .and_then(Json::as_array)
                .and_then(|e| e.first())
                .and_then(Json::as_str)
                != Some(source)
        {
            return Err(format!(
                "wrong FIFO statistic, unit or cited source for {source}"
            ));
        }
        let amount = finding
            .get("value")
            .and_then(Json::as_str)
            .and_then(|v| v.parse::<i128>().ok())
            .filter(|&v| v >= 0)
            .ok_or("invalid retained FIFO amount")?;
        if sources.insert(source.to_string(), amount).is_some() {
            return Err(format!("duplicate FIFO report for {source}"));
        }
        total = total
            .checked_add(amount)
            .ok_or("FIFO cohort total overflows")?;
    }
    if let Some(missing) = pins.keys().find(|s| !sources.contains_key(**s)) {
        return Err(format!("missing FIFO report for {missing}"));
    }
    Ok(FifoRecomputation { sources, total })
}

/// The recomputation of `target` (an account or line code) in `unit` (the
/// registered unit id) from fa-verify's `report --json` stdout. A balance
/// explanation sums its posted cells in the unit (none: zero).
///
/// # Errors
/// The report is not JSON or not verified, or names no such value.
pub fn recomputed(
    stdout: &str,
    what: Recomputed,
    target: &str,
    unit: u32,
) -> Result<Recomputation, String> {
    let report = json::parse(stdout.trim())
        .map_err(|error| format!("fa-verify report is not JSON: {error:?}"))?;
    let verdict = report.get("verdict").and_then(Json::as_str);
    if verdict != Some("verified") {
        return Err(format!(
            "expected fa-verify report verified observed {}",
            verdict.unwrap_or("no verdict")
        ));
    }
    let checks = report
        .get("checks")
        .and_then(Json::as_array)
        .unwrap_or_default();
    if checks.is_empty()
        || checks
            .iter()
            .any(|c| c.get("result").and_then(Json::as_str) != Some("pass"))
    {
        return Err("expected every fa-verify report check to pass".into());
    }
    let named = |name: &'static str| {
        checks
            .iter()
            .filter(move |c| c.get("check").and_then(Json::as_str) == Some(name))
    };
    let detail = |c: &Json, key: &str| c.get("detail").and_then(|d| d.get(key)).cloned();
    let text = |c: &Json, key: &str| detail(c, key).and_then(|v| v.as_str().map(str::to_string));
    let in_unit = |c: &Json| detail(c, "unit").and_then(|u| u.as_int()) == Some(i128::from(unit));
    let minor = |c: &Json, key: &str| -> Result<i128, String> {
        let raw =
            text(c, key).ok_or_else(|| format!("expected a recomputed {key} observed none"))?;
        raw.parse::<i128>()
            .map_err(|_| format!("expected a recomputed {key} in minor units observed `{raw}`"))
    };
    let net = |c: &Json| -> Result<i128, String> {
        minor(c, "debits")?
            .checked_sub(minor(c, "credits")?)
            .ok_or_else(|| "the recomputed net overflows".to_string())
    };
    let value = match what {
        Recomputed::Explanation => {
            if named("balance_explanation").next().is_none() {
                return Err("expected a recomputed balance explanation observed none".into());
            }
            named("balance_explanation_cell")
                .filter(|c| text(c, "column").as_deref() == Some("posted") && in_unit(c))
                .try_fold(0_i128, |sum, c| {
                    sum.checked_add(net(c)?)
                        .ok_or_else(|| "the recomputed cells overflow".to_string())
                })?
        }
        Recomputed::TrialBalanceRow => {
            let mut rows = named("trial_balance_row")
                .filter(|c| text(c, "code").as_deref() == Some(target) && in_unit(c));
            let row = rows.next().ok_or_else(|| {
                format!("expected a recomputed trial-balance row {target} observed none")
            })?;
            if rows.next().is_some() {
                return Err(format!(
                    "expected exactly one recomputed trial-balance row {target}"
                ));
            }
            net(row)?
        }
        Recomputed::StatementLine => {
            let mut lines = named("statement_line")
                .filter(|c| text(c, "code").as_deref() == Some(target) && in_unit(c));
            let line = lines.next().ok_or_else(|| {
                format!("expected a recomputed statement line {target} observed none")
            })?;
            if lines.next().is_some() {
                return Err(format!(
                    "expected exactly one recomputed statement line {target}"
                ));
            }
            let amount = detail(line, "amounts")
                .and_then(|a| a.as_array().and_then(<[Json]>::first).cloned())
                .and_then(|a| a.as_str().map(str::to_string))
                .ok_or_else(|| {
                    format!("expected the recomputed amounts of line {target} observed none")
                })?;
            amount.parse::<i128>().map_err(|_| {
                format!(
                    "expected line {target}'s recomputed amount in minor units observed `{amount}`"
                )
            })?
        }
    };
    let output_digest = named("canonical_report")
        .find_map(|c| text(c, "output_digest"))
        .ok_or("expected the canonical report's output digest observed none")?;
    Ok(Recomputation {
        value,
        output_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(verdict: &str, checks: &str) -> String {
        format!(
            r#"{{"v":1,"tool":"fa-verify","command":"report","verdict":"{verdict}","checks":[{checks}],"error":null}}"#
        )
    }

    fn check(name: &str, detail: &str) -> String {
        format!(
            r#"{{"check":"{name}","scope":"recomputation","result":"pass","detail":{{{detail}}},"reason":null}}"#
        )
    }

    const CANONICAL: &str = r#"{"check":"canonical_report","scope":"balance_explanation","result":"pass","detail":{"output_digest":"ab12"},"reason":null}"#;

    /// A balance explanation sums its posted cells in the read's unit; a
    /// pending cell and another unit's cell are not the read's.
    #[test]
    fn explanation_recomputation_sums_the_posted_cells_in_the_unit() {
        let checks = [
            check("balance_explanation", r#""period":"FY2026-P01""#),
            check(
                "balance_explanation_cell",
                r#""column":"posted","unit":1,"debits":"100000","credits":"10000""#,
            ),
            check(
                "balance_explanation_cell",
                r#""column":"pending","unit":1,"debits":"500","credits":"0""#,
            ),
            check(
                "balance_explanation_cell",
                r#""column":"posted","unit":2,"debits":"700","credits":"0""#,
            ),
            CANONICAL.to_string(),
        ]
        .join(",");
        assert_eq!(
            recomputed(
                &report("verified", &checks),
                Recomputed::Explanation,
                "1100",
                1
            ),
            Ok(Recomputation {
                value: 90_000,
                output_digest: "ab12".into()
            })
        );
    }

    /// A trial-balance row and a statement line are found by code and unit;
    /// a report that names neither, or did not verify, recomputes nothing.
    #[test]
    fn row_and_line_recomputations_are_found_by_code_and_unit() {
        let checks = [
            check(
                "trial_balance_row",
                r#""code":"1100","unit":1,"debits":"125000","credits":"0""#,
            ),
            check(
                "statement_line",
                r#""code":"assets","unit":1,"amounts":["125000","0"]"#,
            ),
            CANONICAL.to_string(),
        ]
        .join(",");
        let verified = report("verified", &checks);
        let value = |what, target: &str| recomputed(&verified, what, target, 1).map(|r| r.value);
        assert_eq!(value(Recomputed::TrialBalanceRow, "1100"), Ok(125_000));
        assert_eq!(value(Recomputed::StatementLine, "assets"), Ok(125_000));
        assert_eq!(
            value(Recomputed::StatementLine, "revenue"),
            Err("expected a recomputed statement line revenue observed none".into())
        );
        assert_eq!(
            value(Recomputed::Explanation, "1100"),
            Err("expected a recomputed balance explanation observed none".into())
        );
        assert_eq!(
            recomputed(
                &report("failed", &checks),
                Recomputed::TrialBalanceRow,
                "1100",
                1
            ),
            Err("expected fa-verify report verified observed failed".into())
        );
        // A failing check row inside a claimed verified report is never accepted.
        let failing_row = [
            r#"{"check":"trial_balance_row","scope":"recomputation","result":"fail","detail":{"code":"1100","unit":1,"debits":"125000","credits":"0"},"reason":"mismatch"}"#,
            CANONICAL,
        ]
        .join(",");
        assert!(
            recomputed(
                &report("verified", &failing_row),
                Recomputed::TrialBalanceRow,
                "1100",
                1
            )
            .is_err()
        );
        let failing_canonical = [
            check(
                "trial_balance_row",
                r#""code":"1100","unit":1,"debits":"125000","credits":"0""#,
            ),
            r#"{"check":"canonical_report","scope":"trial_balance","result":"fail","detail":{"output_digest":"ab12"},"reason":"digest mismatch"}"#.to_string(),
        ]
        .join(",");
        assert!(
            recomputed(
                &report("verified", &failing_canonical),
                Recomputed::TrialBalanceRow,
                "1100",
                1
            )
            .is_err()
        );
        // Any failing check anywhere in a claimed verified report (e.g., a
        // failing checkpoint or a second failing balance_explanation_cell) must
        // fail closed rather than being skipped.
        let failing_checkpoint = [
            r#"{"check":"checkpoint","scope":"checkpoint","result":"fail","detail":{},"reason":"bad sig"}"#.to_string(),
            check(
                "trial_balance_row",
                r#""code":"1100","unit":1,"debits":"125000","credits":"0""#,
            ),
            CANONICAL.to_string(),
        ]
        .join(",");
        assert!(
            recomputed(
                &report("verified", &failing_checkpoint),
                Recomputed::TrialBalanceRow,
                "1100",
                1
            )
            .is_err()
        );
        let partial_failing_cell = [
            check("balance_explanation", r#""period":"FY2026-P01""#),
            check(
                "balance_explanation_cell",
                r#""column":"posted","unit":1,"debits":"100000","credits":"10000""#,
            ),
            r#"{"check":"balance_explanation_cell","scope":"recomputation","result":"fail","detail":{"column":"posted","unit":1,"debits":"500","credits":"0"},"reason":"tampered"}"#.to_string(),
            CANONICAL.to_string(),
        ]
        .join(",");
        assert!(
            recomputed(
                &report("verified", &partial_failing_cell),
                Recomputed::Explanation,
                "1100",
                1
            )
            .is_err()
        );
        // Duplicate matching trial-balance rows or statement lines are refused.
        let duplicate_tb = [
            check(
                "trial_balance_row",
                r#""code":"1100","unit":1,"debits":"125000","credits":"0""#,
            ),
            check(
                "trial_balance_row",
                r#""code":"1100","unit":1,"debits":"999999","credits":"0""#,
            ),
            CANONICAL.to_string(),
        ]
        .join(",");
        assert!(
            recomputed(
                &report("verified", &duplicate_tb),
                Recomputed::TrialBalanceRow,
                "1100",
                1
            )
            .is_err()
        );
    }
}
