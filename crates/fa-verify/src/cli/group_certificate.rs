//! Offline CLI verification of member-book group certificates
//! (`fa-verify group-certificate` and `group-range-certificate`, bead
//! fa-txeu): the certificate, the group book's complete prefix with its
//! records, and that prefix's checkpoint signed by a key the caller names.

use super::{
    Args, Check, Json, Read, Trust, Usage, Verdict, amount, anchor, checkpoint_path, h,
    identity_hex, load, n, s, subject, trust, usage,
};
use crate::group_certificate::{
    GroupApproval, GroupCertificateError, VerifiedGroupCertificate, VerifiedGroupRange,
    VerifiedRangeFigures, verify_group_certificate, verify_group_range_certificate,
    verify_range_figures,
};
use crate::multi_book::{
    MultiBookCocycleExpectation, VerifiedTranslatedMultiBook, verify_translated_multi_book_cocycle,
};

const SCOPE: &str = "group_certificate_approval";
const FIGURES_SCOPE: &str = "group_range_figures";

pub(super) fn run(args: &Args, read: Read<'_>) -> Result<Vec<Check>, Usage> {
    // Validate every option before opening any input file.
    let range = args.command == "group-range-certificate";
    let path = subject(
        args,
        if range {
            "a range's group certificate (fa consolidate --for … --certificate-out)"
        } else {
            "a month's group certificate (fa consolidate --period … --certificate-out)"
        },
    )?;
    let checkpoint_file = checkpoint_path(args, "--checkpoint", None)?;
    let trust = trust(args)?;
    if matches!(trust, Trust::Unsigned) {
        return Err(usage(
            format!(
                "`{}` needs a signed checkpoint: the approver's key chain is read under the group book's checkpoint key",
                args.command
            ),
            "pass the group book's checkpoint public key with `--key <64 hex>`; fa proof signed-checkpoint prints it",
        ));
    }
    let prefix_file = args.one("--prefix").ok_or_else(|| {
        usage(
            format!(
                "`{}` needs `--prefix <file>`: the group book's complete prefix with its records",
                args.command
            ),
            "export it from the group book with `fa proof prefix --with-record`, at the state of the signed checkpoint",
        )
    })?;
    let expect = args
        .one("--expect")
        .map(|v| identity_hex::<32>(v, "--expect"))
        .transpose()?;
    // The group run digest `fa consolidate` prints as `run_digest` and pins
    // with its own `--expect-run`; an exported translated run is identified
    // by another digest.
    let expect_run = args
        .one("--expect-run")
        .map(|v| identity_hex::<32>(v, "--expect-run"))
        .transpose()?;
    // A range's months' exported runs (`fa consolidate --period <m> --output
    // <file> --include-group`), one per month in the range's order.
    let month_runs = args.all("--month-run");

    let (anchor_check, anchored) = anchor(&trust, checkpoint_file, "checkpoint", args, read)?;
    let mut checks = vec![anchor_check];
    let Some((checkpoint, _)) = anchored else {
        return Ok(checks);
    };
    let certificate = load(read, path, args.hex)?;
    let prefix = load(read, prefix_file, args.hex)?;
    let name = if range {
        "group_range_certificate"
    } else {
        "group_certificate"
    };
    let digest = if range {
        match verify_group_range_certificate(&certificate, &prefix, &checkpoint) {
            Err(e) => return Ok(push(checks, failed(name, &e))),
            Ok(verified) => {
                let mut detail = vec![
                    ("book_id", h(&verified.book_id)),
                    ("range", s(verified.range.as_str())),
                    ("security_policy_epoch", n(verified.security_policy_epoch)),
                    ("proposal_digest", h(&verified.proposal_digest)),
                    ("certificate_digest", h(&verified.certificate_digest)),
                ];
                detail.extend(approval(&verified.approval));
                detail.push((
                    "months",
                    Json::List(
                        verified
                            .months
                            .iter()
                            .map(|month| {
                                let mut row = vec![("period", s(month.period.as_str()))];
                                row.extend(month_detail(&month.certificate));
                                Json::Obj(row)
                            })
                            .collect(),
                    ),
                ));
                checks.push(Check::pass(name, SCOPE, detail));
                if !month_runs.is_empty() {
                    checks.push(figures(&verified, &month_runs, read, args.hex)?);
                }
                verified.certificate_digest
            }
        }
    } else {
        match verify_group_certificate(&certificate, &prefix, &checkpoint) {
            Err(e) => return Ok(push(checks, failed(name, &e))),
            Ok(verified) => {
                checks.push(Check::pass(name, SCOPE, month_detail(&verified)));
                if let Some(pin) = expect_run {
                    checks.push(pinned(
                        "expected_run",
                        "the group run digest you supplied",
                        &pin,
                        &verified.run_digest,
                    ));
                }
                verified.certificate_digest
            }
        }
    };
    if let Some(pin) = expect {
        checks.push(pinned(
            "expected_certificate",
            "the certificate digest you supplied",
            &pin,
            &digest,
        ));
    }
    Ok(checks)
}

fn push(mut checks: Vec<Check>, check: Check) -> Vec<Check> {
    checks.push(check);
    checks
}

/// Verify each month's exported run, then the range's figures from them.
fn figures(
    range: &VerifiedGroupRange,
    files: &[&str],
    read: Read<'_>,
    hex_input: bool,
) -> Result<Check, Usage> {
    let refused = |predicate: &'static str, file: Option<(&str, &str)>, reason: String| {
        let mut detail = vec![("predicate", s(predicate))];
        if let Some((period, file)) = file {
            detail.extend([("period", s(period)), ("file", s(file))]);
        }
        Check {
            name: "group_range_figures",
            scope: FIGURES_SCOPE,
            verdict: Verdict::Fail,
            detail,
            reason: Some(reason),
        }
    };
    let mut runs = Vec::with_capacity(files.len());
    for (index, file) in files.iter().enumerate() {
        let bytes = load(read, file, hex_input)?;
        match verify_translated_multi_book_cocycle(&bytes, &MultiBookCocycleExpectation::default())
        {
            Ok(run) => runs.push(run),
            Err(e) => {
                let period = range
                    .months
                    .get(index)
                    .map_or("", |month| month.period.as_str());
                return Ok(refused(
                    e.predicate,
                    Some((period, *file)),
                    format!("the run given for {period} does not verify: {}", e.message),
                ));
            }
        }
    }
    Ok(match verify_range_figures(range, &runs) {
        Ok(verified) => Check::pass(
            "group_range_figures",
            FIGURES_SCOPE,
            figures_detail(range, files, &runs, &verified),
        ),
        Err(e) => refused(e.predicate, None, e.message),
    })
}

fn figures_detail(
    range: &VerifiedGroupRange,
    files: &[&str],
    runs: &[VerifiedTranslatedMultiBook],
    verified: &VerifiedRangeFigures,
) -> Vec<(&'static str, Json)> {
    let months = range
        .months
        .iter()
        .zip(runs)
        .zip(files)
        .map(|((month, run), file)| {
            Json::Obj(vec![
                ("period", s(month.period.as_str())),
                ("file", s(*file)),
                ("translation_run_digest", h(&run.run_digest)),
                ("group_run_digest", h(&month.certificate.run_digest)),
            ])
        })
        .collect();
    let income = verified
        .income
        .iter()
        .map(|(code, value)| Json::Obj(vec![("code", s(*code)), ("amount", amount(*value))]))
        .collect();
    let eliminations = verified
        .income_eliminations
        .iter()
        .map(|entry| {
            let legs = entry
                .legs
                .iter()
                .map(|leg| {
                    Json::Obj(vec![
                        ("entity", h(&leg.entity_id)),
                        ("account", s(format!("{:032x}", leg.account_id))),
                        ("debits", amount(leg.debits)),
                        ("credits", amount(leg.credits)),
                    ])
                })
                .collect();
            Json::Obj(vec![
                ("code", s(entry.code.as_str())),
                ("description", s(entry.description.as_str())),
                ("legs", Json::List(legs)),
            ])
        })
        .collect();
    vec![
        ("range", s(range.range.as_str())),
        ("months", Json::List(months)),
        (
            "reporting_unit",
            runs.last()
                .map_or(Json::Null, |run| n(u64::from(run.reporting_unit))),
        ),
        ("income", Json::List(income)),
        ("income_eliminations", Json::List(eliminations)),
        ("members_carried", n(verified.carried as u64)),
        ("members_entered", n(verified.entered as u64)),
        (
            "consolidated_total_equity",
            amount(verified.consolidated_total_equity),
        ),
        (
            "non_controlling_interest_equity",
            amount(verified.non_controlling_interest_equity),
        ),
    ]
}

fn failed(name: &'static str, e: &GroupCertificateError) -> Check {
    Check {
        name,
        scope: SCOPE,
        verdict: Verdict::Fail,
        detail: vec![("predicate", s(e.predicate))],
        reason: Some(e.message.clone()),
    }
}

/// A digest the caller retained independently, against the verified one.
fn pinned(name: &'static str, what: &str, pin: &[u8; 32], actual: &[u8; 32]) -> Check {
    let detail = vec![("expected", h(pin)), ("actual", h(actual))];
    if pin == actual {
        return Check::pass(name, "pin", detail);
    }
    Check {
        name,
        scope: "pin",
        verdict: Verdict::Fail,
        detail,
        reason: Some(format!("{what} is not the verified certificate's")),
    }
}

fn principal(id: u128) -> Json {
    s(format!("{id:032x}"))
}

fn approval(a: &GroupApproval) -> Vec<(&'static str, Json)> {
    vec![
        ("approval_vid", principal(a.vid)),
        ("approver", principal(a.approver)),
        ("approved_at", n(a.approved_at)),
        ("key_generation", n(u64::from(a.key_generation))),
    ]
}

fn month_detail(v: &VerifiedGroupCertificate) -> Vec<(&'static str, Json)> {
    let mut detail = vec![
        ("book_id", h(&v.book_id)),
        ("known_at", n(v.known_at)),
        ("run_digest", h(&v.run_digest)),
        (
            "elimination_journal_digest",
            h(&v.elimination_journal_digest),
        ),
        ("reporting_journal_digest", h(&v.reporting_journal_digest)),
        ("review_digest", h(&v.review_digest)),
        ("workpaper", h(&v.workpaper)),
        ("uploader", principal(v.uploader)),
        ("uploaded_at", n(v.uploaded_at)),
        ("reviewer", principal(v.reviewer)),
        ("reviewed_at", n(v.reviewed_at)),
        ("security_policy_epoch", n(v.security_policy_epoch)),
        ("proposal_digest", h(&v.proposal_digest)),
        ("certificate_digest", h(&v.certificate_digest)),
    ];
    detail.extend(approval(&v.approval));
    detail
}
