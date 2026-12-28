//! Offline CLI verification of translated multi-book consolidation runs
//! (`fa-verify multi-book`, bead `fa-r8zg.2`).

use std::collections::{BTreeMap, BTreeSet};

use super::{
    Args, Check, Json, Read, Usage, Verdict, amount, h, identity_hex, load, n, s, subject, usage,
};
use crate::multi_book::{
    MultiBookCocycleExpectation, VerifiedTranslatedMultiBook, verify_translated_multi_book_cocycle,
};

const SCOPE_MULTI_BOOK: &str = "multi_book_cocycle";

fn parse_allow_rate(raw: &str) -> Result<([u8; 16], u8, [u8; 32]), Usage> {
    let mut parts = raw.split(':');
    let (Some(entity_s), Some(purpose_s), Some(commit_s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(usage(
            format!("`--allow-rate {raw}` must have format ENTITY_HEX32:PURPOSE_U8:COMMIT_HEX64"),
            "pass --allow-rate ENTITY:1:COMMIT for historical spot, 2 for closing or 3 for period average",
        ));
    };
    let entity = identity_hex::<16>(entity_s, "multi-book --allow-rate entity")?;
    let purpose = purpose_s.parse::<u8>().map_err(|_| {
        usage(
            format!("`--allow-rate` rate purpose `{purpose_s}` is not a u8"),
            "pass 1 for historical spot, 2 for closing or 3 for period average",
        )
    })?;
    if !(1..=3).contains(&purpose) {
        return Err(usage(
            format!("rate purpose {purpose} is unavailable for current-rate translation"),
            "pass 1 for historical spot, 2 for closing or 3 for period average",
        ));
    }
    let commit = identity_hex::<32>(commit_s, "multi-book --allow-rate commit")?;
    Ok((entity, purpose, commit))
}

fn parse_ownership(raw: &str) -> Result<([u8; 16], Vec<u16>), Usage> {
    let Some((entity_s, shares_s)) = raw.split_once(':') else {
        return Err(usage(
            format!("`--ownership {raw}` must have format ENTITY_HEX32:BPS[,BPS...]"),
            "pass e.g. --ownership 0202...02:8000 or 0202...02:6000,2000",
        ));
    };
    let entity = identity_hex::<16>(entity_s, "multi-book --ownership entity")?;
    if shares_s.is_empty() {
        return Err(usage(
            "`--ownership` requires at least one basis-point share",
            "pass comma-separated integer basis points in 1..=10000",
        ));
    }
    let mut shares = Vec::new();
    for token in shares_s.split(',') {
        let bps = token.parse::<u16>().map_err(|_| {
            usage(
                format!("`--ownership` share `{token}` is not a valid u16 basis-point integer"),
                "pass integer basis points in 1..=10000",
            )
        })?;
        shares.push(bps);
    }
    Ok((entity, shares))
}

pub(super) fn run(args: &Args, read: Read<'_>) -> Result<Vec<Check>, Usage> {
    // Validate every option before opening any input file.
    let path = subject(args, "a translated multi-book consolidation artifact")?;
    let expected_run_digest = args
        .either("--expect-run-digest", "--expect")?
        .map(|v| identity_hex::<32>(v, "multi-book --expect-run-digest"))
        .transpose()?;
    let expected_source_input_digest = args
        .one("--expect-input-digest")
        .map(|v| identity_hex::<32>(v, "multi-book --expect-input-digest"))
        .transpose()?;
    let expected_translation_plan_digest = args
        .one("--expect-plan-digest")
        .map(|v| identity_hex::<32>(v, "multi-book --expect-plan-digest"))
        .transpose()?;
    // fa-txeu: the run digest a month's group certificate binds, which
    // `fa consolidate` prints as `run_digest`.
    let expected_group_run = args
        .one("--expect-group-run")
        .map(|v| identity_hex::<32>(v, "multi-book --expect-group-run"))
        .transpose()?;

    let mut allowed_rate_commits: BTreeMap<([u8; 16], u8), BTreeSet<[u8; 32]>> = BTreeMap::new();
    for raw in args.all("--allow-rate") {
        let (entity, purpose, commit) = parse_allow_rate(raw)?;
        allowed_rate_commits
            .entry((entity, purpose))
            .or_default()
            .insert(commit);
    }

    let mut ownership_bps_by_subsidiary: BTreeMap<[u8; 16], Vec<u16>> = BTreeMap::new();
    for raw in args.all("--ownership") {
        let (entity, shares) = parse_ownership(raw)?;
        ownership_bps_by_subsidiary
            .entry(entity)
            .or_default()
            .extend(shares);
    }

    let expectation = MultiBookCocycleExpectation {
        expected_run_digest,
        expected_source_input_digest,
        expected_translation_plan_digest,
        allowed_rate_commits,
        ownership_bps_by_subsidiary,
    };

    let bytes = load(read, path, args.hex)?;
    let check = match verify_translated_multi_book_cocycle(&bytes, &expectation) {
        Ok(verified) if args.has("--require-sources") && !verified.sources_checked => Check {
            name: "multi_book",
            scope: SCOPE_MULTI_BOOK,
            verdict: Verdict::Fail,
            detail: vec![
                ("predicate", s("multi_book_sources_required")),
                ("run_digest", h(&verified.run_digest)),
                ("input_digest", h(&verified.source_input_digest)),
            ],
            reason: Some("missing member inputs. Export with fa consolidate --output <file> --include-sources".into()),
        },
        Ok(verified) if args.has("--require-plan") && !verified.plan_checked => Check {
            name: "multi_book",
            scope: SCOPE_MULTI_BOOK,
            verdict: Verdict::Fail,
            detail: vec![
                ("predicate", s("multi_book_plan_required")),
                ("run_digest", h(&verified.run_digest)),
                ("input_digest", h(&verified.source_input_digest)),
            ],
            reason: Some("missing translation plan. Export with fa consolidate --output <file> --include-plan".into()),
        },
        Ok(verified)
            if expected_group_run.is_some() && verified.group_run_digest.is_none() =>
        {
            Check {
                name: "multi_book",
                scope: SCOPE_MULTI_BOOK,
                verdict: Verdict::Fail,
                detail: vec![
                    ("predicate", s("multi_book_group_run_required")),
                    ("run_digest", h(&verified.run_digest)),
                ],
                reason: Some("the file carries no group run preimage. Export with fa consolidate --output <file> --include-group".into()),
            }
        }
        Ok(verified)
            if expected_group_run
                .is_some_and(|expected| verified.group_run_digest != Some(expected)) =>
        {
            Check {
                name: "multi_book",
                scope: SCOPE_MULTI_BOOK,
                verdict: Verdict::Fail,
                detail: vec![
                    ("predicate", s("multi_book_group_run_digest")),
                    ("run_digest", h(&verified.run_digest)),
                    (
                        "group_run_digest",
                        verified.group_run_digest.as_ref().map_or(Json::Null, |d| h(d)),
                    ),
                    (
                        "expected_group_run_digest",
                        expected_group_run.as_ref().map_or(Json::Null, |d| h(d)),
                    ),
                ],
                reason: Some("the group run digest differs from the one you supplied: this file is not the run that group run consolidated".into()),
            }
        }
        Ok(verified) => checked(verified, &expectation, expected_group_run.is_some()),
        Err(err) => Check {
            name: "multi_book",
            scope: SCOPE_MULTI_BOOK,
            verdict: Verdict::Fail,
            detail: {
                let at = &err.coordinates;
                vec![
                    ("predicate", s(err.predicate)),
                    (
                        "member_id",
                        at.member_id.as_ref().map_or(Json::Null, |id| h(id)),
                    ),
                    ("pair_id", at.pair_id.as_deref().map_or(Json::Null, s)),
                    (
                        "rate_oid",
                        at.rate_oid.as_ref().map_or(Json::Null, |id| h(id)),
                    ),
                    (
                        "expected_cta_mantissa",
                        at.expected_cta_mantissa.map_or(Json::Null, amount),
                    ),
                    (
                        "observed_cta_mantissa",
                        at.observed_cta_mantissa.map_or(Json::Null, amount),
                    ),
                    (
                        "input_digest",
                        at.input_digest.as_ref().map_or(Json::Null, |id| h(id)),
                    ),
                    (
                        "run_digest",
                        at.run_digest.as_ref().map_or(Json::Null, |id| h(id)),
                    ),
                ]
            },
            reason: Some(err.to_string()),
        },
    };
    Ok(vec![check])
}

fn checked(
    v: VerifiedTranslatedMultiBook,
    expected: &MultiBookCocycleExpectation,
    group_run_pinned: bool,
) -> Check {
    let members = v
        .members
        .iter()
        .map(|m| {
            Json::Obj(vec![
                ("entity_id", h(&m.entity_id)),
                ("period", s(&m.period)),
                ("functional_unit", n(u64::from(m.functional_unit))),
                ("reporting_unit", n(u64::from(m.reporting_unit))),
                ("line_count", n(m.line_count as u64)),
                ("rate_pinned_line_count", n(m.rate_pinned_line_count as u64)),
                (
                    "repriced_line_count",
                    n(if v.plan_checked {
                        (m.line_count - m.recorded_line_count) as u64
                    } else {
                        0
                    }),
                ),
                ("recorded_line_count", n(m.recorded_line_count as u64)),
                (
                    "translation_certificate_checked",
                    Json::Bool(m.translation_certificate_checked),
                ),
                ("total_assets_reporting", amount(m.total_assets_reporting)),
                (
                    "total_liabilities_reporting",
                    amount(m.total_liabilities_reporting),
                ),
                (
                    "ending_retained_earnings_reporting",
                    amount(m.ending_retained_earnings_reporting),
                ),
                ("delta_cta_credit", amount(m.delta_cta_credit)),
                (
                    "ending_cumulative_cta_credit",
                    amount(m.ending_cumulative_cta_credit),
                ),
            ])
        })
        .collect();
    let ownership_nci = v
        .ownership_nci_bps
        .iter()
        .map(|(entity, nci)| {
            Json::Obj(vec![
                ("entity_id", h(entity)),
                ("nci_bps", n(u64::from(*nci))),
            ])
        })
        .collect();
    Check::pass(
        "multi_book",
        SCOPE_MULTI_BOOK,
        vec![
            ("run_digest", h(&v.run_digest)),
            ("source_input_digest", h(&v.source_input_digest)),
            ("translation_plan_digest", h(&v.translation_plan_digest)),
            ("plan_checked", Json::Bool(v.plan_checked)),
            ("sources_checked", Json::Bool(v.sources_checked)),
            ("group_financials_recomputed", Json::Bool(v.sources_checked)),
            // A computed identifier alone says nothing about which independent
            // commitments the caller supplied for this invocation.
            (
                "run_digest_pinned",
                Json::Bool(expected.expected_run_digest.is_some()),
            ),
            (
                "source_input_digest_pinned",
                Json::Bool(expected.expected_source_input_digest.is_some()),
            ),
            (
                "translation_plan_digest_pinned",
                Json::Bool(expected.expected_translation_plan_digest.is_some()),
            ),
            (
                "group_run_digest",
                v.group_run_digest.as_ref().map_or(Json::Null, |d| h(d)),
            ),
            ("group_run_digest_pinned", Json::Bool(group_run_pinned)),
            ("group_bytes_digest", h(&v.group_bytes_digest)),
            ("group_member_count", n(v.group_member_count as u64)),
            (
                "consolidated_total_equity",
                amount(v.consolidated_total_equity),
            ),
            (
                "non_controlling_interest_equity",
                amount(v.non_controlling_interest_equity),
            ),
            (
                "ownership_source",
                s(if v.sources_checked {
                    "source-input"
                } else if v.ownership_nci_bps.is_empty() {
                    "none"
                } else {
                    "caller-supplied"
                }),
            ),
            ("journal_replayed", Json::Bool(false)),
            ("member_count", n(v.members.len() as u64)),
            ("members", Json::List(members)),
            (
                "intercompany_carry_count",
                n(v.intercompany_carries.len() as u64),
            ),
            ("ownership_nci", Json::List(ownership_nci)),
        ],
    )
}
