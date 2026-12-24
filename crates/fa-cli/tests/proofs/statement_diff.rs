//! Retained historical comparison exported through the real command surfaces.

use super::*;

/// A zero net comparison must not erase a temporary change or the publication
/// of evidence that changes no statement amount. Reopen the book at every CLI
/// step, then give only the signed bundle to the independent verifier.
#[test]
fn statement_trace_exports_every_publication_and_verifies_zero_net_history_offline() {
    let fixture = Fixture::new();
    let evidence = fixture.chart_and_evidence();
    fixture.post("trace-opening-sale", "2026-03-10", "12.34", &evidence);
    let old_checkpoint = fixture.checkpoint();
    let before = fixture.head();
    let temporary = fixture.post("trace-temporary-sale", "2026-03-10", "2.00", &evidence);
    let note = write(
        &fixture.dir,
        "trace-note.txt",
        "An independently retained review note.",
    );
    ok(
        &fixture.book,
        &[
            "document",
            "add",
            &note,
            "--kind",
            "Receipt",
            "--grade",
            "HumanUpload",
        ],
    );
    ok(
        &fixture.book,
        &[
            "reverse",
            text(&temporary, "vid"),
            "--reason",
            "WrongAccount",
        ],
    );
    let after = fixture.head();
    let path = fixture.dir.join("statement-trace.certificate");
    let metadata = aging::certify(
        &fixture,
        &[
            "statement",
            "trace",
            "--definition",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--before",
            &before.to_string(),
            "--after",
            &after.to_string(),
            "--certificate-out",
            path.to_str().unwrap(),
        ],
    );
    let encoded = unhex(text(&metadata, "bytes"));
    assert_eq!(std::fs::read(&path).unwrap(), encoded);
    let certificate = fa::StatementTraceCertificate::decode(&encoded).unwrap();
    assert_eq!(certificate.sources().len() as u64, after - before + 1);
    let expected = fa_verify::blake3::hex(certificate.digest());
    assert_eq!(text(&metadata, "oid"), expected);
    let locator = format!("C:{expected}");
    let head = fixture.head();
    let (exit, refusal) = run(
        &fixture.book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &locator,
            "--state",
            text(&old_checkpoint, "oid"),
        ],
    );
    assert_ne!(
        exit, 0,
        "an old checkpoint cannot prove later trace sources: {refusal:?}"
    );
    assert_eq!(fixture.head(), head, "a refused export publishes nothing");
    // A later backdated posting cannot substitute the historical trace's last
    // source, even when the proof is built from a newer complete checkpoint.
    fixture.post("trace-later-sale", "2026-03-10", "99.00", &evidence);
    let checkpoint = fixture.checkpoint();
    let signed = exported(
        &fixture.book,
        &["signed-checkpoint", "--state", text(&checkpoint, "oid")],
    );
    let key: [u8; 32] = unhex(text(&signed, "checkpoint_public_key"))
        .try_into()
        .unwrap();
    let mut original = None;
    let mut original_receipt = None;
    let head = fixture.head();
    for source in [locator.as_str(), path.to_str().unwrap()] {
        let produced = ok(
            &fixture.book,
            &[
                "bundle",
                "produce",
                "--certificate",
                source,
                "--state",
                text(&checkpoint, "oid"),
            ],
        );
        assert_eq!(text(&produced, "scope"), "report");
        assert!(text(&produced, "verify").contains(&format!("--expect {expected}")));
        let bundle = bytes(&produced);
        let receipt = unhex(text(&produced, "receipt"));
        let verified = fa_verify::report::verify_report_expected(
            &bundle,
            &[key],
            None,
            Some(&receipt),
            Some(certificate.digest()),
        )
        .unwrap();
        assert_eq!(verified.output, certificate.output());
        assert_eq!(verified.certificate_digest, *certificate.digest());
        assert_eq!(verified.known_at, after);
        assert!(verified.statement.is_none());
        assert!(verified.statement_diff.is_none());
        let trace = verified.statement_trace.unwrap();
        assert_eq!(trace.summary.before_known_at, before);
        assert_eq!(trace.summary.after_known_at, after);
        assert!(trace.summary.lines.iter().all(|line| line.delta == [0]));
        assert_eq!(trace.publications.len() as u64, after - before);
        for (index, publication) in trace.publications.iter().enumerate() {
            assert_eq!(publication.recorded_at, before + index as u64 + 1);
        }
        assert!(
            trace
                .publications
                .iter()
                .any(|p| p.changes.iter().any(|line| line.delta == [200]))
        );
        assert!(
            trace
                .publications
                .iter()
                .any(|p| p.changes.iter().any(|line| line.delta == [-200]))
        );
        assert!(
            trace
                .publications
                .iter()
                .any(|p| p.changes.is_empty() && p.mapping_changes.is_empty())
        );
        assert!(trace.publications.iter().any(|p| p.entries.is_empty()));
        if let Some(original) = &original {
            assert_eq!(&bundle, original);
        } else {
            original = Some(bundle);
            original_receipt = Some(receipt);
        }
    }
    assert_eq!(fixture.head(), head, "owner proof export appends no rows");
    let authority = LaunchAuthority::new(
        fixture.book.clone(),
        None,
        "statement-trace-reader",
        LaunchProfile::Agent,
        &["read", "produce"],
    )
    .unwrap();
    let argv = [
        "bundle",
        "produce",
        "--certificate",
        "-",
        "--state",
        text(&checkpoint, "oid"),
        "--json",
    ]
    .map(str::to_string);
    let (exit, output) = fa_with_authority(
        &argv,
        Files {
            cwd: None,
            stdin: Stdin::Forwarded(encoded),
        },
        &authority,
        true,
    );
    assert_eq!(exit, 0, "{}{}", output.stdout, output.stderr);
    let produced = parse_line(&output.stdout, &output.stderr);
    assert_eq!(bytes(&produced), original.unwrap());
    let bundle_path = fixture.dir.join("statement-trace.fab");
    let receipt_path = fixture.dir.join("statement-trace.receipt");
    std::fs::write(&bundle_path, bytes(&produced)).unwrap();
    std::fs::write(&receipt_path, original_receipt.unwrap()).unwrap();
    let args = [
        "report",
        bundle_path.to_str().unwrap(),
        "--key",
        text(&signed, "checkpoint_public_key"),
        "--receipt",
        receipt_path.to_str().unwrap(),
        "--expect",
        &expected,
        "--json",
    ]
    .map(str::to_string);
    let result = fa_verify::cli::run(&args, &|path| std::fs::read(path));
    assert_eq!(result.exit, 0, "{}{}", result.stdout, result.stderr);
    assert!(
        result
            .stdout
            .contains("\"report_mode\":\"statement_trace\"")
    );
    assert!(result.stdout.contains("statement_trace_publication"));
    assert!(result.stdout.contains("\"unchanged\":true"));
    let mut wrong_pin = args;
    wrong_pin[7] = fa_verify::blake3::hex(&certificate.sources().last().unwrap().digest);
    let refused = fa_verify::cli::run(&wrong_pin, &|path| std::fs::read(path));
    assert_eq!(refused.exit, 8, "{}{}", refused.stdout, refused.stderr);
    fixture.assert_proof_accesses_since(head, "statement-trace-reader", 1);
}

#[test]
fn statement_diff_exports_by_oid_file_and_bound_stdin_and_verifies_offline() {
    let fixture = Fixture::new();
    let evidence = fixture.chart_and_evidence();
    fixture.post("diff-initial-sale", "2026-03-10", "12.34", &evidence);
    let before = fixture.head().to_string();
    fixture.post("diff-backdated-sale", "2026-03-10", "2.00", &evidence);
    let after = fixture.head().to_string();
    let path = fixture.dir.join("statement-diff.certificate");
    let metadata = aging::certify(
        &fixture,
        &[
            "statement",
            "diff",
            "--definition",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--before",
            &before,
            "--after",
            &after,
            "--certificate-out",
            path.to_str().unwrap(),
        ],
    );
    let encoded = unhex(text(&metadata, "bytes"));
    assert_eq!(std::fs::read(&path).unwrap(), encoded);
    let certificate = fa::StatementDiffCertificate::decode(&encoded).unwrap();
    let expected = fa_verify::blake3::hex(certificate.digest());
    let locator = format!("C:{expected}");
    assert_eq!(text(&metadata, "oid"), expected);
    fixture.post("diff-later-backdate", "2026-03-10", "99.00", &evidence);
    let checkpoint = fixture.checkpoint();
    let signed = exported(
        &fixture.book,
        &["signed-checkpoint", "--state", text(&checkpoint, "oid")],
    );
    let key: [u8; 32] = unhex(text(&signed, "checkpoint_public_key"))
        .try_into()
        .unwrap();
    let head = fixture.head();
    let mut original = None;
    for source in [locator.as_str(), path.to_str().unwrap()] {
        let produced = ok(
            &fixture.book,
            &[
                "bundle",
                "produce",
                "--certificate",
                source,
                "--state",
                text(&checkpoint, "oid"),
            ],
        );
        assert_eq!(text(&produced, "scope"), "report");
        assert!(text(&produced, "verify").contains(&format!("--expect {expected}")));
        let bundle = bytes(&produced);
        let receipt = unhex(text(&produced, "receipt"));
        let verified = fa_verify::report::verify_report_expected(
            &bundle,
            &[key],
            None,
            Some(&receipt),
            Some(certificate.digest()),
        )
        .unwrap();
        assert_eq!(verified.output, certificate.output());
        assert_eq!(verified.certificate_digest, *certificate.digest());
        assert_eq!(verified.known_at.to_string(), after);
        assert!(verified.statement.is_none());
        let diff = verified.statement_diff.unwrap();
        assert_eq!(diff.before_known_at.to_string(), before);
        assert_eq!(diff.after_known_at.to_string(), after);
        assert!(
            diff.lines
                .iter()
                .any(|line| line.before == [1234] && line.after == [1434] && line.delta == [200])
        );
        if let Some(original) = &original {
            assert_eq!(&bundle, original);
        } else {
            original = Some(bundle);
        }
    }
    assert_eq!(fixture.head(), head, "owner proof export appends no rows");
    let authority = LaunchAuthority::new(
        fixture.book.clone(),
        None,
        "statement-diff-reader",
        LaunchProfile::Agent,
        &["read", "produce"],
    )
    .unwrap();
    let argv = [
        "bundle",
        "produce",
        "--certificate",
        "-",
        "--state",
        text(&checkpoint, "oid"),
        "--json",
    ]
    .map(str::to_string);
    let (exit, output) = fa_with_authority(
        &argv,
        Files {
            cwd: None,
            stdin: Stdin::Forwarded(encoded),
        },
        &authority,
        true,
    );
    assert_eq!(exit, 0, "{}{}", output.stdout, output.stderr);
    let produced = parse_line(&output.stdout, &output.stderr);
    assert_eq!(bytes(&produced), original.unwrap());
    let bundle_path = fixture.dir.join("statement-diff.fab");
    let receipt_path = fixture.dir.join("statement-diff.receipt");
    std::fs::write(&bundle_path, bytes(&produced)).unwrap();
    std::fs::write(&receipt_path, unhex(text(&produced, "receipt"))).unwrap();
    let args = [
        "report",
        bundle_path.to_str().unwrap(),
        "--key",
        text(&signed, "checkpoint_public_key"),
        "--receipt",
        receipt_path.to_str().unwrap(),
        "--expect",
        &expected,
        "--json",
    ]
    .map(str::to_string);
    let result = fa_verify::cli::run(&args, &|path| std::fs::read(path));
    assert_eq!(result.exit, 0, "{}{}", result.stdout, result.stderr);
    assert!(result.stdout.contains("\"verdict\":\"verified\""));
    assert!(result.stdout.contains("\"statement_diff\""));
    let mut wrong_pin = args;
    wrong_pin[7] = fa_verify::blake3::hex(&certificate.sources().1.digest);
    let refused = fa_verify::cli::run(&wrong_pin, &|path| std::fs::read(path));
    assert_eq!(refused.exit, 8, "{}{}", refused.stdout, refused.stderr);
    fixture.assert_proof_accesses_since(head, "statement-diff-reader", 1);
}

/// Log every kind, then fail on the ones whose `reports` were refused.
fn all_verify(reports: &[&str]) {
    let mut refused = Vec::new();
    for case in entry_kinds::swept() {
        let (class, expected) = case.derived.unwrap_or(("-", 0));
        let exits: Vec<_> = case
            .reports
            .iter()
            .map(|(report, exit, _)| (report, exit))
            .collect();
        eprintln!(
            "{}: {} of {expected} {class} entries listed, exits {exits:?}, {:?}",
            case.name, case.listed, case.elapsed
        );
        if case.listed != expected {
            refused.push(format!(
                "{}: the trace lists {} of the {expected} {class} entries this case is about",
                case.name, case.listed
            ));
        }
        for (report, exit, output) in &case.reports {
            let verified = *exit == 0 && output.contains(r#""verdict":"verified""#);
            if reports.contains(report) && !verified {
                refused.push(format!("{} / {report}: exit {exit}\n{output}", case.name));
            }
        }
    }
    assert!(refused.is_empty(), "{}", refused.join("\n"));
}

#[test]
fn trace_with_each_entry_kind_in_range_verifies_offline() {
    all_verify(&["trace", "functional"]);
}

/// The one failed check of a refused bundle, and its reason.
fn refusal(output: &str) -> (String, String) {
    let report = json::parse(output.trim()).expect("one JSON report");
    let Some(Json::Arr(checks)) = report.get("checks") else {
        panic!("{output}");
    };
    let [check] = checks.as_slice() else {
        panic!("one failed check: {output}");
    };
    let field = |value: &Json, key: &str| match value.get(key) {
        Some(Json::Str(value)) => value.clone(),
        other => panic!("{key}: {other:?}"),
    };
    assert_eq!(field(&report, "verdict"), "failed", "{output}");
    (field(check, "check"), field(check, "reason"))
}

/// A book whose range holds one capability issue and its revocation.
fn capability_case() -> (entry_kinds::Case, u64, String) {
    let case = entry_kinds::Case::new();
    let before = case.fixture.head();
    let commitment = case.capability();
    case.revoke(&commitment);
    case.post("closing-sale", "4000", "3.00", &[]);
    (case, before, commitment)
}

/// The issue and the revocation as the trace lists them.
fn issue_and_revoke(trace: &Json) -> (Json, Json) {
    let policy: Vec<Json> = entry_kinds::entries(trace)
        .into_iter()
        .filter(|entry| text(entry, "class") == "PolicyControl")
        .collect();
    let [issue, revoke] = policy.as_slice() else {
        panic!("one issue and one revocation: {policy:?}");
    };
    (issue.clone(), revoke.clone())
}

/// The bundle with one byte of the commitment changed in the issue's record.
fn with_other_commitment(bundle: &[u8], commitment: &str) -> Vec<u8> {
    let commitment = unhex(commitment);
    let at = bundle
        .windows(commitment.len())
        .position(|window| window == commitment)
        .expect("the bundle carries the issue's record");
    let mut changed = bundle.to_vec();
    changed[at] ^= 1;
    changed
}

/// The only place `needle` occurs in `bytes`.
fn only_place(bytes: &[u8], needle: &[u8]) -> usize {
    let places: Vec<usize> = bytes
        .windows(needle.len())
        .enumerate()
        .filter_map(|(at, window)| (window == needle).then_some(at))
        .collect();
    assert_eq!(places.len(), 1, "{places:?}");
    places[0]
}

#[test]
fn altered_authority_entry_fails_offline_and_is_named() {
    let (case, before, commitment) = capability_case();
    let (issue, revoke) = issue_and_revoke(&case.trace("trace", before, &[]));
    let issued_at = integer(&issue, "recorded_at");
    let (state, key) = case.checkpointed();
    let (exit, output) = case.verify_offline("trace", &state, &key);
    assert_eq!(exit, 0, "{output}");
    let bundle = std::fs::read(case.path("trace.bundle")).unwrap();

    let changed = with_other_commitment(&bundle, &commitment);
    let (exit, output) = case.check_bundle("trace", &changed, &key);
    assert_eq!(exit, 8, "{output}");
    let (check, reason) = refusal(&output);
    assert_eq!(check, "record_derivation");
    assert!(
        reason.contains(&format!("sequence {issued_at} (class 18)")),
        "{reason}"
    );

    // Swap the two identities in the certificate and seal it again, as a
    // forger would, and pin the forged digest. Only replaying the entries can
    // refuse it then.
    let identity = |entry: &Json| {
        let mut identity = unhex(text(entry, "vid"));
        identity.reverse();
        identity
    };
    let honest = std::fs::read(case.path("trace.certificate")).unwrap();
    let issued = only_place(&honest, &identity(&issue));
    let revoked = only_place(&honest, &identity(&revoke));
    let mut forged = honest.clone();
    forged[issued..issued + 16].copy_from_slice(&identity(&revoke));
    forged[revoked..revoked + 16].copy_from_slice(&identity(&issue));
    let body = forged.len() - 32;
    let length = u32::try_from(body).unwrap().to_le_bytes();
    let sealed = fa_verify::blake3::hash_parts(
        b"fa:statement-trace-certificate-digest:v1",
        &[&length, &forged[..body]],
    );
    forged[body..].copy_from_slice(&sealed);
    let at = only_place(&bundle, &honest);
    let mut swapped = bundle;
    swapped[at..at + forged.len()].copy_from_slice(&forged);
    let path = case.path("swapped.bundle");
    std::fs::write(&path, &swapped).unwrap();
    let pin = fa_verify::blake3::hex(&sealed);
    let args = ["report", &path, "--key", &key, "--expect", &pin, "--json"].map(str::to_string);
    let refused = fa_verify::cli::run(&args, &|path| std::fs::read(path));
    assert_eq!(refused.exit, 8, "{}{}", refused.stdout, refused.stderr);
    let (check, reason) = refusal(&refused.stdout);
    assert_eq!(check, "statement_trace_recomputation");
    let identities = format!(
        "expected {}, found {}",
        text(&issue, "vid"),
        text(&revoke, "vid")
    );
    assert!(
        reason.contains(&format!("sequence {issued_at} (class 18")) && reason.contains(&identities),
        "{reason}"
    );
}

/// The setting of a book run with agents: a capability and a signing key.
#[test]
fn procedure_certificates_verify_offline_after_a_capability_and_a_key() {
    let (case, ..) = capability_case();
    signing_key(&case.fixture.book, "controller");
    let procedures = ["jet.round_amounts", "jet.weekend", "jet.period_end_timing"];
    for procedure in procedures {
        case.certify(procedure, &["procedure", "run", procedure]);
    }
    let (state, key) = case.checkpointed();
    for procedure in procedures {
        let (exit, output) = case.verify_offline(procedure, &state, &key);
        assert_eq!(exit, 0, "{procedure}: {output}");
        assert!(
            output.contains(r#""verdict":"verified""#),
            "{procedure}: {output}"
        );
    }
}

/// A procedure certificate commits every entry identity through one digest,
/// so only the altered record can say which entry was changed.
#[test]
fn procedure_certificates_verify_with_each_entry_kind_and_name_an_altered_one() {
    all_verify(&["procedure"]);

    let (case, before, commitment) = capability_case();
    let (issue, _) = issue_and_revoke(&case.trace("trace", before, &[]));
    case.certify("procedure", &["procedure", "run", "jet.round_amounts"]);
    let (state, key) = case.checkpointed();
    let (exit, output) = case.verify_offline("procedure", &state, &key);
    assert_eq!(exit, 0, "{output}");
    let bundle = std::fs::read(case.path("procedure.bundle")).unwrap();
    let changed = with_other_commitment(&bundle, &commitment);
    let (exit, output) = case.check_bundle("procedure", &changed, &key);
    assert_eq!(exit, 8, "{output}");
    let (check, reason) = refusal(&output);
    assert_eq!(check, "record_derivation");
    let issued_at = integer(&issue, "recorded_at");
    assert!(
        reason.contains(&format!("sequence {issued_at} (class 18)")),
        "{reason}"
    );
}
