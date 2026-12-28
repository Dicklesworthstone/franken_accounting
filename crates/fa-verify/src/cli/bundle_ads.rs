//! Extract selection, ADS/SAF-T extract verification, and evidence bundle checks.

use super::*;

/// The examiner supplies these independently of the package and its receipt.
pub(super) struct ExtractSelection<'a> {
    account: Option<&'a str>,
    effective_through: String,
    checkpoint: [u8; 32],
}

impl<'a> ExtractSelection<'a> {
    pub(super) fn from_args(args: &'a Args, command: &str) -> Result<Option<Self>, Usage> {
        let account = args.one("--account");
        match (
            account,
            args.one("--through"),
            args.one("--expect-checkpoint"),
        ) {
            (None, None, None) => Ok(None),
            (_, Some(_), Some(checkpoint)) => Ok(Some(Self {
                account,
                effective_through: crate::bundle::civil(int(args, "--through", command)?),
                checkpoint: identity_hex(checkpoint, "--expect-checkpoint")?,
            })),
            _ => Err(usage(
                format!("{command} selection requires both --through and --expect-checkpoint"),
                "supply the effective day and independently retained checkpoint OID",
            )),
        }
    }

    pub(super) fn check(&self, report: Option<&AdsReport>, scope: &'static str) -> Check {
        let (verdict, reason) = match report.filter(|report| report.verified()) {
            None => (Verdict::Unrun, Some("the extract package did not verify")),
            Some(report) if report.bundle.manifest.checkpoint_oid != self.checkpoint => (
                Verdict::Fail,
                Some("the signed checkpoint differs from the requested checkpoint"),
            ),
            Some(report) if report.effective_through != self.effective_through => (
                Verdict::Fail,
                Some("the effective cutoff differs from the requested day"),
            ),
            Some(report) if report.account_scope.as_deref() != self.account => (
                Verdict::Fail,
                Some("the account selection differs from the requested scope"),
            ),
            Some(_) => (Verdict::Pass, None),
        };
        Check {
            name: "recipient_selection",
            scope,
            verdict,
            detail: vec![
                ("account_scope", self.account.map_or(Json::Null, s)),
                ("effective_through", s(&self.effective_through)),
                ("checkpoint_oid", h(&self.checkpoint)),
            ],
            reason: reason.map(str::to_owned),
        }
    }
}

/// Decimal ID and scale delimit the case-sensitive code. The definition is
/// supplied by the recipient independently of the extract being checked.
pub(super) fn extract_units(args: &Args) -> Result<Option<UnitDefinitions>, Usage> {
    let values = args.all("--unit-definition");
    let controls = args.all("--expect-turnover");
    if values.is_empty() && controls.is_empty() {
        return Ok(None);
    }
    let hint = "use --unit-definition ID:CODE:SCALE, for example 0:USD:2";
    let mut definitions = Vec::with_capacity(values.len());
    for value in values {
        let malformed = || usage(format!("invalid unit definition {value:?}"), hint);
        let (id, rest) = value.split_once(':').ok_or_else(malformed)?;
        let (code, scale) = rest.rsplit_once(':').ok_or_else(malformed)?;
        if !id.bytes().all(|b| b.is_ascii_digit()) || !scale.bytes().all(|b| b.is_ascii_digit()) {
            return Err(malformed());
        }
        definitions.push((
            id.parse().map_err(|_| malformed())?,
            code.to_owned(),
            scale.parse().map_err(|_| malformed())?,
        ));
    }
    let definitions = UnitDefinitions::new(definitions).map_err(|why| usage(why, hint))?;
    if controls.is_empty() {
        return Ok(Some(definitions));
    }
    let hint = "use --expect-turnover CODE:DEBIT_MINOR:CREDIT_MINOR with --unit-definition";
    let mut expected = Vec::with_capacity(controls.len());
    for control in controls {
        let malformed = || usage(format!("invalid turnover control {control:?}"), hint);
        let (rest, credits) = control.rsplit_once(':').ok_or_else(malformed)?;
        let (code, debits) = rest.rsplit_once(':').ok_or_else(malformed)?;
        if !debits.bytes().all(|b| b.is_ascii_digit())
            || !credits.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(malformed());
        }
        expected.push((
            code.to_owned(),
            debits.parse().map_err(|_| malformed())?,
            credits.parse().map_err(|_| malformed())?,
        ));
    }
    definitions
        .with_turnover(expected)
        .map(Some)
        .map_err(|why| usage(why, hint))
}

pub(super) fn extract_verdict(
    verified: Result<AdsReport, crate::bundle::BundleError>,
    scope: &'static str,
    selection: Option<ExtractSelection<'_>>,
) -> Vec<Check> {
    let mut checks = match &verified {
        Err(e) => vec![Check {
            name: "bundle",
            scope: "format",
            verdict: Verdict::Fail,
            detail: Vec::new(),
            reason: Some(e.to_string()),
        }],
        Ok(report) => ads_checks(report, scope),
    };
    if let Some(selection) = selection {
        checks.push(selection.check(verified.as_ref().ok(), scope));
    }
    checks
}

/// The bundle's checks, then the extract's: exactly the proven selection.
pub(super) fn ads_checks(report: &AdsReport, name: &'static str) -> Vec<Check> {
    let mut checks = bundle_checks(&report.bundle);
    let mut detail = vec![
        ("effective_through", s(report.effective_through.as_str())),
        ("known_at_seq", report.known_at_seq.map_or(Json::Null, n)),
        (
            "account_scope",
            report.account_scope.as_deref().map_or(Json::Null, s),
        ),
        ("entries", n(report.entries)),
        (
            "authenticated_entry_ids",
            report.authenticated_entry_ids.map_or(Json::Null, n),
        ),
        ("rows", n(report.rows)),
        ("tb_rows", n(report.tb_rows)),
        ("chart_rows", report.chart_rows.map_or(Json::Null, n)),
        (
            "denomination_rows",
            report.denomination_rows.map_or(Json::Null, n),
        ),
        (
            "chart_coverage",
            s(if report.chart_rows.is_some() {
                "authenticated_declarations"
            } else {
                "not_authenticated"
            }),
        ),
        (
            "dimension_rows",
            report.dimension_rows.map_or(Json::Null, n),
        ),
        (
            "dimension_coverage",
            s(if report.dimension_rows.is_some() {
                "complete_native_leg_identities"
            } else {
                "not_authenticated"
            }),
        ),
        (
            "units",
            Json::List(
                report
                    .units
                    .iter()
                    .map(|(code, id)| {
                        Json::Obj(vec![
                            ("code", s(code.as_str())),
                            ("unit_id", Json::Int(i64::from(*id))),
                        ])
                    })
                    .collect(),
            ),
        ),
    ];
    if let Some(totals) = &report.turnover {
        detail.push((
            "turnover",
            Json::List(
                totals
                    .iter()
                    .map(|total| {
                        Json::Obj(vec![
                            ("code", s(&total.code)),
                            ("unit_id", n(u64::from(total.unit_id))),
                            ("scale", n(u64::from(total.scale))),
                            ("debit_minor", s(total.debits.to_string())),
                            ("credit_minor", s(total.credits.to_string())),
                        ])
                    })
                    .collect(),
            ),
        ));
    }
    if name == "saft_extract" {
        detail.push(("oecd_xsd_validated", Json::Bool(false)));
    }
    checks.push(if report.verified() {
        Check::pass(name, "completeness", detail)
    } else {
        Check {
            name,
            scope: "completeness",
            verdict: if report.bundle.verified() {
                Verdict::Fail
            } else {
                Verdict::Unrun
            },
            detail,
            reason: Some(report.failures.join("; ")),
        }
    });
    checks
}

/// The bundle's identity, then every graded predicate in report order.
/// The `attestation_signatures` check of a complete prefix with records.
pub(super) fn attestation_signatures_check(proof: &[u8], cp: &Checkpoint) -> Check {
    const NAME: &str = "attestation_signatures";
    match crate::attestation_signatures::verify_attestation_signatures(proof, cp) {
        Err(e) => Check::fail(NAME, "signature", &e),
        Ok(Err(why)) => Check {
            name: NAME,
            scope: "signature",
            verdict: Verdict::Fail,
            detail: Vec::new(),
            reason: Some(why),
        },
        Ok(Ok(r)) => Check::pass(
            NAME,
            "signature",
            vec![
                ("attestations", n(r.attestations)),
                ("signed", n(r.signed)),
                ("keyed_principals", n(r.keyed_principals)),
                ("key_generations", n(r.key_generations)),
            ],
        ),
    }
}

pub(super) fn recipient_bundle_scope(report: Option<&BundleReport>, expected: ScopeClaim) -> Check {
    let authenticated = report.filter(|report| {
        ["manifest", "completeness", "entries"].iter().all(|name| {
            report
                .checks
                .iter()
                .any(|c| c.check == *name && c.grade == Grade::Pass)
        })
    });
    let (verdict, reason) = match authenticated {
        None => (
            Verdict::Unrun,
            Some("the manifest and its complete entry selection have not verified".into()),
        ),
        Some(r)
            if r.manifest.scope == BundleScope::Account(expected)
                && r.manifest.completeness == Completeness::ScopeIndexComplete =>
        {
            (Verdict::Pass, None)
        }
        Some(_) => (
            Verdict::Fail,
            Some(
                "the authenticated bundle scope differs from the recipient's account interval"
                    .into(),
            ),
        ),
    };
    Check {
        name: "recipient_scope",
        scope: Completeness::ScopeIndexComplete.label(),
        verdict,
        detail: vec![
            ("account", s(format!("0x{:032x}", expected.account))),
            ("from", Json::Int(i64::from(expected.from))),
            ("to", Json::Int(i64::from(expected.to))),
        ],
        reason,
    }
}

pub(super) fn recipient_bundle_checkpoint(
    report: Option<&BundleReport>,
    expected: [u8; 32],
) -> Check {
    // Passing the manifest binds its OID to the checkpoint whose signature verified.
    let actual = report
        .filter(|report| {
            report
                .checks
                .iter()
                .any(|check| check.check == "manifest" && check.grade == Grade::Pass)
        })
        .map(|report| report.manifest.checkpoint_oid);
    let (verdict, reason) = match actual {
        Some(oid) if oid == expected => (Verdict::Pass, None),
        Some(_) => (
            Verdict::Fail,
            Some("the authenticated checkpoint differs from the recipient's pin".into()),
        ),
        None => (
            Verdict::Unrun,
            Some("the bundle's checkpoint and manifest binding have not verified".into()),
        ),
    };
    Check {
        name: "recipient_checkpoint",
        scope: "checkpoint_identity",
        verdict,
        detail: vec![
            ("expected_checkpoint_oid", h(&expected)),
            ("checkpoint_oid", actual.map_or(Json::Null, |oid| h(&oid))),
        ],
        reason,
    }
}

pub(super) fn bundle_checks(report: &BundleReport) -> Vec<Check> {
    let m = &report.manifest;
    let scope = match &m.scope {
        BundleScope::Prefix => s("prefix"),
        BundleScope::Account(c) => Json::Obj(vec![
            ("account", s(format!("0x{:032x}", c.account))),
            ("from", Json::Int(i64::from(c.from))),
            ("to", Json::Int(i64::from(c.to))),
        ]),
        BundleScope::Entries(leaves) => Json::Obj(vec![(
            "leaves",
            Json::List(leaves.iter().map(|i| n(*i)).collect()),
        )]),
    };
    let mut header_detail = vec![
        ("bundle_digest", h(&report.digest)),
        (
            "format",
            s(format!(
                "{}.{}",
                report.summary.format.0, report.summary.format.1
            )),
        ),
        ("book_id", h(&m.book_id)),
        ("branch_id", h(&m.branch_id)),
        ("through_seq", n(m.through_seq)),
        ("leaf_count", n(m.leaf_count)),
        ("checkpoint_oid", h(&m.checkpoint_oid)),
        ("scope", scope),
        ("completeness", s(m.completeness.label())),
        ("entries", n(report.summary.entries)),
        ("documents", n(report.summary.documents)),
        ("inline", n(report.summary.inline)),
        ("balances", n(report.summary.balances.len() as u64)),
    ];
    if let Some(c) = report.summary.closures {
        header_detail.extend([
            ("closure_entries", n(c.entries)),
            ("closure_members", n(c.members)),
            ("closure_supplements", n(c.supplements)),
        ]);
    }
    if let Some(r) = report.summary.recording_records {
        header_detail.extend([
            ("recording_records", n(r.records)),
            ("withheld_documents", n(r.withheld_documents)),
        ]);
    }
    let mut checks = vec![Check::pass("bundle", "format", header_detail)];
    for c in &report.checks {
        let mut detail = Vec::new();
        if c.check == "payload_disclosure" {
            // These are the disclosure predicate's facts, with its own
            // pass/fail/unrun grade, not a trusted claim from the header.
            detail.extend([
                ("distinct_journal_records", n(m.leaf_count)),
                ("selected_entries", n(report.summary.entries)),
                ("balance_proofs", n(report.summary.balances.len() as u64)),
            ]);
        }
        if c.check == "production_receipt"
            && let Some(r) = &report.receipt
        {
            detail.extend([
                (
                    "producer_principal",
                    s(format!("0x{:032x}", r.producer_principal)),
                ),
                ("produced_at_seq", n(r.produced_at_seq)),
                ("capability_commitment", h(&r.capability_commitment)),
                (
                    "time_evidence_oid",
                    r.time_evidence_oid.map_or_else(
                        || s("absent (interim: TimeEvidence is not yet bound)"),
                        |o| h(&o),
                    ),
                ),
                ("signed_by", h(&r.signed_by)),
            ]);
        }
        checks.push(graded_check(c, detail));
    }
    checks
}

/// The report line of one graded predicate: its subject, then `detail`.
fn graded_check(c: &BundleCheck, detail: Vec<(&'static str, Json)>) -> Check {
    let (verdict, reason) = match &c.grade {
        Grade::Pass => (Verdict::Pass, None),
        Grade::Fail(why) => (Verdict::Fail, Some(why.clone())),
        Grade::Unrun(why) => (Verdict::Unrun, Some(why.clone())),
    };
    let mut lines = vec![("subject", s(&c.subject))];
    lines.extend(detail);
    Check {
        name: c.check,
        scope: c.scope,
        verdict,
        detail: lines,
        reason,
    }
}

/// Judge the FRE 902(11) certification that came with a bundle against the
/// bundle's own records.
pub(super) fn certification_checks(
    report: Option<&BundleReport>,
    certification: &str,
) -> Vec<Check> {
    let unrun = |why: &str| {
        vec![Check {
            name: "certification",
            scope: "fre_902_11",
            verdict: Verdict::Unrun,
            detail: Vec::new(),
            reason: Some(why.to_string()),
        }]
    };
    let Some(report) = report else {
        return unrun("the bundle has not verified");
    };
    if report.summary.recording_records.is_none() {
        return unrun(
            "the bundle does not carry the records the certification states facts from; ask the producer for one made with `--with-recording-facts`",
        );
    }
    let Some(facts) = &report.recording else {
        return unrun("the bundle's recording records have not verified");
    };
    verify_fre_902_11_certification(certification, &report.manifest, &report.digest, facts)
        .iter()
        .map(|c| graded_check(c, Vec::new()))
        .collect()
}
