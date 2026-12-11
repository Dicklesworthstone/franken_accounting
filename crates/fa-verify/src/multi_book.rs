//! Pure-`std` offline verification of translated multi-book consolidation runs,
//! Čech cocycle / CTA conservation, rate-document OID bindings, and exact
//! rational ownership-and-NCI partitions (`fa-r8zg.2`, `allowlist = []`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use crate::blake3::hash_parts;
use crate::codec::{DecodeError, Reader};

pub const TRANSLATED_MULTI_BOOK_FORMAT: &[u8] = b"fa:translated-multi-book-consolidation:v1";
pub const INTERCOMPANY_CARRY_FORMAT: &[u8] = b"fa:intercompany-translation-carry:v1";

const MAX_MEMBERS: usize = 4_096;
const MAX_LINES: usize = 131_072;
const MAX_GROUP_BYTES: usize = 64 * 1024 * 1024;
const MAX_CARRIES: usize = 65_536;
const MAX_TEXT: usize = 256;

/// Structured offline verification failure with diagnostic coordinates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiBookVerifyError {
    pub predicate: &'static str,
    pub message: String,
}

impl fmt::Display for MultiBookVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.predicate, self.message)
    }
}

impl core::error::Error for MultiBookVerifyError {}

impl From<DecodeError> for MultiBookVerifyError {
    fn from(err: DecodeError) -> Self {
        Self {
            predicate: "multi_book_decode",
            message: err.to_string(),
        }
    }
}

fn fail(predicate: &'static str, message: impl Into<String>) -> MultiBookVerifyError {
    MultiBookVerifyError {
        predicate,
        message: message.into(),
    }
}

fn add(a: i128, b: i128, what: &'static str) -> Result<i128, MultiBookVerifyError> {
    a.checked_add(b)
        .ok_or_else(|| fail("multi_book_arithmetic", format!("{what} overflow")))
}

fn sub(a: i128, b: i128, what: &'static str) -> Result<i128, MultiBookVerifyError> {
    a.checked_sub(b)
        .ok_or_else(|| fail("multi_book_arithmetic", format!("{what} overflow")))
}

fn hex16(bytes: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Independent caller expectation pinning digests, rate document commitments,
/// and exact subsidiary ownership partitions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiBookCocycleExpectation {
    pub expected_run_digest: Option<[u8; 32]>,
    pub expected_source_input_digest: Option<[u8; 32]>,
    pub expected_translation_plan_digest: Option<[u8; 32]>,
    /// Allowed rate document commits per `(entity_id, rate_purpose_tag)`.
    /// When present for a key, every translated line for that entity and rate
    /// purpose MUST carry one of the registered rate commits.
    pub allowed_rate_commits: BTreeMap<([u8; 16], u8), BTreeSet<[u8; 32]>>,
    /// Declared controlling ownership basis points per subsidiary entity.
    /// Verified as an exact partition (`1 <= w_k <= 10_000`, `sum(w_k) <= 10_000`,
    /// `NCI = 10_000 - sum(w_k)`).
    pub ownership_bps_by_subsidiary: BTreeMap<[u8; 16], Vec<u16>>,
}

/// Verified per-member translation & Čech cocycle summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMemberCocycle {
    pub entity_id: [u8; 16],
    pub period: String,
    pub functional_unit: u32,
    pub reporting_unit: u32,
    pub line_count: usize,
    pub total_assets_reporting: i128,
    pub total_liabilities_reporting: i128,
    pub ending_retained_earnings_reporting: i128,
    pub delta_cta_credit: i128,
    pub ending_cumulative_cta_credit: i128,
}

/// Verified intercompany carry record carried in a translated multi-book run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIntercompanyCarry {
    pub entity_id: [u8; 16],
    pub pair_key: String,
    pub account_id: u128,
    pub counterparty_entity: [u8; 16],
    pub functional_net: i128,
    pub reporting_net: i128,
}

/// Complete offline verification report for a translated multi-book run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTranslatedMultiBook {
    pub run_digest: [u8; 32],
    pub source_input_digest: [u8; 32],
    pub translation_plan_digest: [u8; 32],
    pub group_bytes_digest: [u8; 32],
    pub members: Vec<VerifiedMemberCocycle>,
    pub intercompany_carries: Vec<VerifiedIntercompanyCarry>,
    pub ownership_nci_bps: BTreeMap<[u8; 16], u16>,
}

/// Verify exact rational ownership + NCI partition (`sum(w_k) + NCI == 10000/10000`)
/// using pure-`std` integer arithmetic with zero floats.
pub fn verify_ownership_partition_bps(
    ownership_bps_by_subsidiary: &BTreeMap<[u8; 16], Vec<u16>>,
) -> Result<BTreeMap<[u8; 16], u16>, MultiBookVerifyError> {
    let mut nci_by_sub = BTreeMap::new();
    for (&sub, shares) in ownership_bps_by_subsidiary {
        let mut sum: u32 = 0;
        for &bps in shares {
            if bps == 0 || bps > 10_000 {
                return Err(fail(
                    "multi_book_ownership_partition",
                    format!(
                        "member_id={} ownership share {} bps outside 1..=10000",
                        hex16(&sub),
                        bps
                    ),
                ));
            }
            sum = sum
                .checked_add(u32::from(bps))
                .ok_or_else(|| fail("multi_book_arithmetic", "ownership bps sum overflow"))?;
            if sum > 10_000 {
                return Err(fail(
                    "multi_book_ownership_partition",
                    format!(
                        "member_id={} controlling ownership sum {} bps exceeds 10000",
                        hex16(&sub),
                        sum
                    ),
                ));
            }
        }
        let controlling = u16::try_from(sum)
            .map_err(|_| fail("multi_book_ownership_partition", "controlling bps overflow"))?;
        let nci = 10_000u16
            .checked_sub(controlling)
            .ok_or_else(|| fail("multi_book_ownership_partition", "negative NCI complement"))?;
        nci_by_sub.insert(sub, nci);
    }
    Ok(nci_by_sub)
}

fn domain_digest_one(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let len = u32::try_from(payload.len())
        .unwrap_or(u32::MAX)
        .to_le_bytes();
    hash_parts(domain, &[&len, payload])
}

/// Independently decode and verify canonical `TranslatedMultiBookRun` wire bytes
/// offline with pure `std` + BLAKE3 (`fa-r8zg.2`).
pub fn verify_translated_multi_book_cocycle(
    bytes: &[u8],
    expectation: &MultiBookCocycleExpectation,
) -> Result<VerifiedTranslatedMultiBook, MultiBookVerifyError> {
    let run_digest = domain_digest_one(TRANSLATED_MULTI_BOOK_FORMAT, bytes);
    if let Some(expected) = expectation.expected_run_digest
        && run_digest != expected
    {
        return Err(fail(
            "multi_book_run_digest",
            format!(
                "run_digest mismatch: expected={} observed={}",
                hex32(&expected),
                hex32(&run_digest)
            ),
        ));
    }

    let ownership_nci_bps =
        verify_ownership_partition_bps(&expectation.ownership_bps_by_subsidiary)?;

    let mut r = Reader::new(bytes);
    let prefix = r.fixed::<{ TRANSLATED_MULTI_BOOK_FORMAT.len() }>("translated.format")?;
    if prefix.as_slice() != TRANSLATED_MULTI_BOOK_FORMAT {
        return Err(fail(
            "multi_book_format",
            "unexpected translated multi-book wire header",
        ));
    }
    let source_input_digest = r.fixed::<32>("translated.source_input_digest")?;
    if let Some(expected) = expectation.expected_source_input_digest
        && source_input_digest != expected
    {
        return Err(fail(
            "multi_book_input_digest",
            format!(
                "input_digest mismatch: expected={} observed={} run_digest={}",
                hex32(&expected),
                hex32(&source_input_digest),
                hex32(&run_digest)
            ),
        ));
    }
    let translation_plan_digest = r.fixed::<32>("translated.translation_plan_digest")?;
    if let Some(expected) = expectation.expected_translation_plan_digest
        && translation_plan_digest != expected
    {
        return Err(fail(
            "multi_book_plan_digest",
            format!(
                "translation_plan_digest mismatch: expected={} observed={} run_digest={}",
                hex32(&expected),
                hex32(&translation_plan_digest),
                hex32(&run_digest)
            ),
        ));
    }

    let member_count = r.count(MAX_MEMBERS, 16, "translated.members")?;
    let mut members = Vec::with_capacity(member_count);
    let mut seen_members = BTreeSet::new();
    for _ in 0..member_count {
        let entity_id = r.fixed::<16>("translated.member.entity_id")?;
        if !seen_members.insert(entity_id) {
            return Err(fail(
                "multi_book_duplicate_member",
                format!("duplicate translated member_id={}", hex16(&entity_id)),
            ));
        }
        let _ending_re_functional_credit =
            r.i128("translated.member.ending_retained_earnings_functional_credit")?;
        let period_bytes = r.bytes(MAX_TEXT, "translated.statement.period")?;
        let period = core::str::from_utf8(period_bytes)
            .map_err(|_| fail("multi_book_decode", "non-UTF-8 statement period"))?
            .to_string();
        let _period_end = r.i32("translated.statement.period_end")?;
        let functional_unit = r.u32("translated.statement.functional_unit")?;
        let reporting_unit = r.u32("translated.statement.reporting_unit")?;
        let _cert_digest = r.fixed::<32>("translated.statement.certificate_digest")?;

        let line_count = r.count(MAX_LINES, 16, "translated.statement.lines")?;
        let mut assets = 0i128;
        let mut liabilities = 0i128;
        let mut contributed = 0i128;
        let mut revenue = 0i128;
        let mut expense = 0i128;
        let mut dividends = 0i128;

        for _ in 0..line_count {
            let _account = r.u128("translated.line.account")?;
            let kind_tag = r.u8("translated.line.kind")?;
            let has_date = r.present("translated.line.has_date")?;
            if has_date {
                let _hist_day = r.i32("translated.line.date")?;
            }
            let side = r.u8("translated.line.side")?;
            let func_unit = r.u32("translated.line.functional_unit")?;
            let _func_mantissa = r.i128("translated.line.functional_mantissa")?;
            let rep_unit = r.u32("translated.line.reporting_unit")?;
            let rep_mantissa = r.i128("translated.line.reporting_mantissa")?;
            let rate_commit = r.fixed::<32>("translated.line.rate_doc_commit")?;
            let rate_purpose = r.u8("translated.line.rate_purpose")?;

            if !(1..=4).contains(&rate_purpose) {
                return Err(fail(
                    "multi_book_decode",
                    format!(
                        "member_id={} invalid rate_purpose tag {rate_purpose} (expected 1..=4)",
                        hex16(&entity_id)
                    ),
                ));
            }

            if func_unit != functional_unit || rep_unit != reporting_unit {
                return Err(fail(
                    "multi_book_unit_mismatch",
                    format!(
                        "member_id={} line currency ({func_unit}->{rep_unit}) mismatches statement ({functional_unit}->{reporting_unit})",
                        hex16(&entity_id)
                    ),
                ));
            }
            if let Some(allowed) = expectation
                .allowed_rate_commits
                .get(&(entity_id, rate_purpose))
                && !allowed.contains(&rate_commit)
            {
                return Err(fail(
                    "multi_book_rate_oid",
                    format!(
                        "member_id={} rate_purpose={} rate_oid={} is not in authenticated rate registry",
                        hex16(&entity_id),
                        rate_purpose,
                        hex32(&rate_commit)
                    ),
                ));
            }

            match (kind_tag, side) {
                (1, 0) => assets = add(assets, rep_mantissa, "assets")?,
                (1, 1) => assets = sub(assets, rep_mantissa, "assets")?,
                (2, 1) => liabilities = add(liabilities, rep_mantissa, "liabilities")?,
                (2, 0) => liabilities = sub(liabilities, rep_mantissa, "liabilities")?,
                (3, 1) => contributed = add(contributed, rep_mantissa, "contributed")?,
                (3, 0) => contributed = sub(contributed, rep_mantissa, "contributed")?,
                (4, 1) => revenue = add(revenue, rep_mantissa, "revenue")?,
                (4, 0) => revenue = sub(revenue, rep_mantissa, "revenue")?,
                (5, 0) => expense = add(expense, rep_mantissa, "expense")?,
                (5, 1) => expense = sub(expense, rep_mantissa, "expense")?,
                (6, 0) => dividends = add(dividends, rep_mantissa, "dividends")?,
                (6, 1) => dividends = sub(dividends, rep_mantissa, "dividends")?,
                _ => {
                    return Err(fail(
                        "multi_book_decode",
                        format!(
                            "member_id={} invalid (kind_tag={kind_tag}, side={side})",
                            hex16(&entity_id)
                        ),
                    ));
                }
            }
        }

        let total_assets_reporting = r.i128("translated.total_assets")?;
        let total_liabilities_reporting = r.i128("translated.total_liabilities")?;
        let total_contributed_equity_reporting = r.i128("translated.total_contributed")?;
        let total_revenue_reporting = r.i128("translated.total_revenue")?;
        let total_expense_reporting = r.i128("translated.total_expense")?;
        let translated_net_income_reporting = r.i128("translated.net_income")?;
        let total_dividends_reporting = r.i128("translated.total_dividends")?;
        let prior_retained_earnings_reporting = r.i128("translated.prior_re")?;
        let ending_retained_earnings_reporting = r.i128("translated.ending_re")?;
        let prior_cumulative_cta_credit = r.i128("translated.prior_cta")?;
        let opening_net_assets_retranslation = r.i128("translated.opening_retranslation")?;
        let period_net_income_spread = r.i128("translated.ni_spread")?;
        let equity_and_dividend_spread = r.i128("translated.equity_div_spread")?;
        let delta_cta_credit = r.i128("translated.delta_cta")?;
        let ending_cumulative_cta_credit = r.i128("translated.ending_cta")?;

        if assets != total_assets_reporting
            || liabilities != total_liabilities_reporting
            || contributed != total_contributed_equity_reporting
            || revenue != total_revenue_reporting
            || expense != total_expense_reporting
            || dividends != total_dividends_reporting
        {
            return Err(fail(
                "multi_book_footing",
                format!(
                    "member_id={} reporting line totals do not foot to statement totals",
                    hex16(&entity_id)
                ),
            ));
        }

        let expected_ni = sub(revenue, expense, "net_income")?;
        if expected_ni != translated_net_income_reporting {
            return Err(fail(
                "multi_book_net_income",
                format!(
                    "member_id={} expected_net_income={expected_ni} observed={translated_net_income_reporting}",
                    hex16(&entity_id)
                ),
            ));
        }
        let expected_re = sub(
            add(prior_retained_earnings_reporting, expected_ni, "re_plus_ni")?,
            dividends,
            "ending_re",
        )?;
        if expected_re != ending_retained_earnings_reporting {
            return Err(fail(
                "multi_book_retained_earnings",
                format!(
                    "member_id={} expected_ending_re={expected_re} observed={ending_retained_earnings_reporting}",
                    hex16(&entity_id)
                ),
            ));
        }

        let net_assets = sub(assets, liabilities, "net_assets")?;
        let non_cta_equity = add(contributed, expected_re, "non_cta_equity")?;
        let expected_cta = sub(net_assets, non_cta_equity, "expected_cta")?;
        if expected_cta != ending_cumulative_cta_credit {
            return Err(fail(
                "multi_book_cocycle_cta",
                format!(
                    "member_id={} expected_cta_mantissa={expected_cta} observed_cta_mantissa={ending_cumulative_cta_credit} input_digest={} run_digest={}",
                    hex16(&entity_id),
                    hex32(&source_input_digest),
                    hex32(&run_digest)
                ),
            ));
        }

        let expected_delta = sub(
            ending_cumulative_cta_credit,
            prior_cumulative_cta_credit,
            "delta_cta",
        )?;
        let decomposed = add(
            add(
                opening_net_assets_retranslation,
                period_net_income_spread,
                "cta_components",
            )?,
            equity_and_dividend_spread,
            "cta_components",
        )?;
        if delta_cta_credit != expected_delta || delta_cta_credit != decomposed {
            return Err(fail(
                "multi_book_cocycle_decomposition",
                format!(
                    "member_id={} expected_cta_mantissa={expected_delta} observed_cta_mantissa={delta_cta_credit} decomposed={decomposed}",
                    hex16(&entity_id)
                ),
            ));
        }

        members.push(VerifiedMemberCocycle {
            entity_id,
            period,
            functional_unit,
            reporting_unit,
            line_count,
            total_assets_reporting,
            total_liabilities_reporting,
            ending_retained_earnings_reporting,
            delta_cta_credit,
            ending_cumulative_cta_credit,
        });
    }

    let group_bytes = r.bytes(MAX_GROUP_BYTES, "translated.group_bytes")?;
    let group_bytes_digest = hash_parts(b"fa:multi-book-group-bytes:v1", &[group_bytes]);

    let mut intercompany_carries = Vec::new();
    if r.remaining() > 0 {
        let carry_header =
            r.fixed::<{ INTERCOMPANY_CARRY_FORMAT.len() }>("translated.carry_format")?;
        if carry_header.as_slice() != INTERCOMPANY_CARRY_FORMAT {
            return Err(fail(
                "multi_book_carry_format",
                "unexpected intercompany translation carry header",
            ));
        }
        let carry_member_count = r.count(MAX_MEMBERS, 16, "translated.carry_members")?;
        for _ in 0..carry_member_count {
            let entity_id = r.fixed::<16>("translated.carry.entity_id")?;
            let row_count = r.count(MAX_CARRIES, 16, "translated.carry.rows")?;
            for _ in 0..row_count {
                let key_bytes = r.bytes(MAX_TEXT, "translated.carry.pair_key")?;
                let pair_key = core::str::from_utf8(key_bytes)
                    .map_err(|_| fail("multi_book_decode", "non-UTF-8 intercompany pair_key"))?
                    .to_string();
                let account_id = r.u128("translated.carry.account_id")?;
                let counterparty_entity = r.fixed::<16>("translated.carry.counterparty")?;
                let functional_net = r.i128("translated.carry.functional_net")?;
                let reporting_net = r.i128("translated.carry.reporting_net")?;
                intercompany_carries.push(VerifiedIntercompanyCarry {
                    entity_id,
                    pair_key,
                    account_id,
                    counterparty_entity,
                    functional_net,
                    reporting_net,
                });
            }
        }
    }
    r.finish("translated multi-book run")?;

    Ok(VerifiedTranslatedMultiBook {
        run_digest,
        source_input_digest,
        translation_plan_digest,
        group_bytes_digest,
        members,
        intercompany_carries,
        ownership_nci_bps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Writer;

    #[allow(clippy::too_many_arguments)]
    fn build_translated_wire(
        source_input_digest: [u8; 32],
        plan_digest: [u8; 32],
        entity_id: [u8; 16],
        rev_rep: i128,
        exp_rep: i128,
        hist_rate_commit: [u8; 32],
        ending_cta: i128,
        prior_re: i128,
    ) -> Vec<u8> {
        let closing_commit = [0x31u8; 32];
        let avg_commit = [0x32u8; 32];
        let assets = 10_500i128;
        let liab = 1_500i128;
        let contrib = 7_000i128;
        let ni = rev_rep - exp_rep;
        let ending_re = prior_re + ni;
        let delta_cta = ending_cta;
        let ni_spread = 60i128;
        let eq_spread = 500i128;
        let open_retrans = delta_cta - ni_spread - eq_spread;

        let mut w = Writer::default();
        w.fixed(TRANSLATED_MULTI_BOOK_FORMAT)
            .fixed(&source_input_digest)
            .fixed(&plan_digest)
            .count(1);
        // Member 0
        w.fixed(&entity_id)
            .i128(2_000)
            .bytes(b"FY2026-P01")
            .i32(20_484)
            .u32(2) // CAD
            .u32(1) // USD
            .fixed(&[0xaa; 32]);
        // 5 lines: Asset, Liability, ContributedEquity, Revenue, Expense
        w.count(5);
        // Asset (tag=1, no date, Debit=0)
        w.u128(1)
            .u8(1)
            .u8(0)
            .u8(0)
            .u32(2)
            .i128(14_000)
            .u32(1)
            .i128(assets)
            .fixed(&closing_commit)
            .u8(1);
        // Liability (tag=2, no date, Credit=1)
        w.u128(3)
            .u8(2)
            .u8(0)
            .u8(1)
            .u32(2)
            .i128(2_000)
            .u32(1)
            .i128(liab)
            .fixed(&closing_commit)
            .u8(1);
        // ContributedEquity (tag=3, has date=1, Credit=1)
        w.u128(4)
            .u8(3)
            .u8(1)
            .i32(20_454)
            .u8(1)
            .u32(2)
            .i128(10_000)
            .u32(1)
            .i128(contrib)
            .fixed(&hist_rate_commit)
            .u8(3);
        // Revenue (tag=4, no date, Credit=1)
        w.u128(8)
            .u8(4)
            .u8(0)
            .u8(1)
            .u32(2)
            .i128(5_000)
            .u32(1)
            .i128(rev_rep)
            .fixed(&avg_commit)
            .u8(2);
        // Expense (tag=5, no date, Debit=0)
        w.u128(9)
            .u8(5)
            .u8(0)
            .u8(0)
            .u32(2)
            .i128(3_000)
            .u32(1)
            .i128(exp_rep)
            .fixed(&avg_commit)
            .u8(2);
        // 15 totals
        for v in [
            assets,
            liab,
            contrib,
            rev_rep,
            exp_rep,
            ni,
            0i128, // dividends
            prior_re,
            ending_re,
            0i128, // prior CTA
            open_retrans,
            ni_spread,
            eq_spread,
            delta_cta,
            ending_cta,
        ] {
            w.i128(v);
        }
        // Group bytes payload
        w.bytes(b"fa:multi-book-group-fixture");
        w.buf
    }

    /// Acceptance test for `fa-r8zg.2`: pure-`std` offline translated multi-book
    /// Čech cocycle verification plus all four planted negative controls:
    /// 1. zero-net-effect perturbation (revenue +200, expense +200 -> identical net income & equity);
    /// 2. wrong historical rate document OID;
    /// 3. 1-bps ownership partition defect;
    /// 4. caller-asserted opening retained-earnings mismatch / CTA drift.
    #[test]
    fn translated_cocycle_and_zero_net_tamper_controls() {
        let entity = [0x02u8; 16];
        let src_digest = [0x11u8; 32];
        let plan_digest = [0x22u8; 32];
        let hist_commit = [0x33u8; 32];
        // Assets(10500) - Liab(1500) = 9000; Contrib(7000) + EndingRE(1440) = 8440; CTA = 560.
        let valid_bytes = build_translated_wire(
            src_digest,
            plan_digest,
            entity,
            3_600,
            2_160,
            hist_commit,
            560,
            0,
        );
        let run_digest = domain_digest_one(TRANSLATED_MULTI_BOOK_FORMAT, &valid_bytes);

        let mut allowed_rates = BTreeMap::new();
        allowed_rates.insert((entity, 1u8), BTreeSet::from([[0x31u8; 32]]));
        allowed_rates.insert((entity, 2u8), BTreeSet::from([[0x32u8; 32]]));
        allowed_rates.insert((entity, 3u8), BTreeSet::from([hist_commit]));

        let mut ownership = BTreeMap::new();
        ownership.insert(entity, vec![8_000u16]);

        let expect = MultiBookCocycleExpectation {
            expected_run_digest: Some(run_digest),
            expected_source_input_digest: Some(src_digest),
            expected_translation_plan_digest: Some(plan_digest),
            allowed_rate_commits: allowed_rates,
            ownership_bps_by_subsidiary: ownership,
        };

        // Positive control.
        let verified = verify_translated_multi_book_cocycle(&valid_bytes, &expect)
            .expect("valid translated multi-book cocycle bundle must verify");
        assert_eq!(verified.members.len(), 1);
        assert_eq!(verified.members[0].ending_cumulative_cta_credit, 560);
        assert_eq!(verified.ownership_nci_bps[&entity], 2_000);

        // Negative control 1: zero-net-effect perturbation (revenue +200, expense +200;
        // net income stays 1440 and ending equity stays 9000, yet digest MUST fail).
        let zero_net_bytes = build_translated_wire(
            src_digest,
            plan_digest,
            entity,
            3_800,
            2_360,
            hist_commit,
            560,
            0,
        );
        let err = verify_translated_multi_book_cocycle(&zero_net_bytes, &expect)
            .expect_err("zero-net-effect perturbation must fail run_digest commitment");
        assert_eq!(err.predicate, "multi_book_run_digest");

        // Negative control 2: wrong historical rate document OID.
        let wrong_rate_bytes = build_translated_wire(
            src_digest,
            plan_digest,
            entity,
            3_600,
            2_160,
            [0xfe; 32],
            560,
            0,
        );
        let expect_open_digest = MultiBookCocycleExpectation {
            expected_run_digest: None,
            ..expect.clone()
        };
        let err = verify_translated_multi_book_cocycle(&wrong_rate_bytes, &expect_open_digest)
            .expect_err("wrong historical rate OID must fail");
        assert_eq!(err.predicate, "multi_book_rate_oid");
        assert!(err.message.contains("rate_oid="), "{}", err.message);

        // Negative control 3: 1-bps ownership partition defect (8000 + 2001 = 10001 bps).
        let mut bad_own = expect.clone();
        bad_own
            .ownership_bps_by_subsidiary
            .insert(entity, vec![8_000, 2_001]);
        let err = verify_translated_multi_book_cocycle(&valid_bytes, &bad_own)
            .expect_err("1-bps ownership partition defect must fail");
        assert_eq!(err.predicate, "multi_book_ownership_partition");

        // Negative control 4: perturbed opening retained earnings without recomputing CTA
        // breaks exact CTA balance-sheet closure (caught offline even without digest check!).
        let bad_opening_bytes = build_translated_wire(
            src_digest,
            plan_digest,
            entity,
            3_600,
            2_160,
            hist_commit,
            560,
            100,
        );
        let err = verify_translated_multi_book_cocycle(&bad_opening_bytes, &expect_open_digest)
            .expect_err("perturbed opening retained earnings must break cocycle CTA closure");
        assert_eq!(err.predicate, "multi_book_cocycle_cta");
        assert!(
            err.message.contains("expected_cta_mantissa=460")
                && err.message.contains("observed_cta_mantissa=560"),
            "{}",
            err.message
        );

        // Negative control 5: invalid rate_purpose tag (e.g. 99) cannot bypass
        // allowed_rate_commits when digest pinning is disabled.
        let mut bad_purpose_bytes = valid_bytes.clone();
        let pos = bad_purpose_bytes
            .windows(33)
            .position(|w| w[..32] == hist_commit && w[32] == 3)
            .expect("hist_commit + purpose tag 3 present on wire");
        bad_purpose_bytes[pos + 32] = 99;
        let err = verify_translated_multi_book_cocycle(&bad_purpose_bytes, &expect_open_digest)
            .expect_err("out-of-range rate_purpose tag must be refused");
        assert_eq!(err.predicate, "multi_book_decode");
    }
}
