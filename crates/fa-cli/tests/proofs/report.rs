//! Native retained report production checked by the independent std-only fold.
//! The fa process reopens the real book for each operation; verifier calls read
//! only the exported files. The CLI dispatcher is the one used by fa-verify.

use super::*;

fn certify(f: &Fixture, known_at: u64) -> (String, fa::ReportCertificate) {
    let at = known_at.to_string();
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(&f.book)
        .args([
            "tb",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &at,
            "--certify",
            "--json",
        ])
        .env_remove("FA_BOOK")
        .output()
        .expect("certify native trial balance");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let registry = fa_cli::verbs::registry().unwrap();
    let events: Vec<_> = stdout
        .lines()
        .map(|line| {
            registry.check_line(line).unwrap();
            json::parse(line).unwrap()
        })
        .collect();
    let metadata = events
        .iter()
        .find(|event| text(event, "event") == "report_certificate")
        .expect("native certificate event");
    let certificate = fa::ReportCertificate::decode(&unhex(text(metadata, "bytes"))).unwrap();
    assert_eq!(certificate.known_at.0, known_at);
    (format!("C:{}", text(metadata, "oid")), certificate)
}

#[test]
fn certified_historical_trial_balance_survives_export_and_offline_recomputation() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    f.post("report-first-sale", "2026-03-10", "12.34", &evidence);
    let known_at = f.head();
    let (locator, certificate) = certify(&f, known_at);
    // A later posting, evidence record and checkpoint must not change the
    // historical answer. They remain in the complete authenticated closure.
    f.post("report-later-sale", "2026-03-20", "2.00", &evidence);
    let state = f.checkpoint();
    let state_oid = text(&state, "oid");
    let signed = exported(&f.book, &["signed-checkpoint", "--state", state_oid]);
    let trusted_key_hex = text(&signed, "checkpoint_public_key");
    let key: [u8; 32] = unhex(trusted_key_hex).try_into().unwrap();
    let checkpoint_bytes = bytes(&signed);
    let anchor = fa_verify::verify_checkpoint(&checkpoint_bytes, &[key]).unwrap();
    let checkpoint_path = f.dir.join("report.checkpoint");
    std::fs::write(&checkpoint_path, &checkpoint_bytes).unwrap();
    let bundle_path = f.dir.join("trial-balance.fab");
    let receipt_path = f.dir.join("trial-balance.receipt");
    let before = f.head();
    let produced = ok(
        &f.book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &locator,
            "--state",
            state_oid,
            "--out",
            bundle_path.to_str().unwrap(),
            "--receipt-out",
            receipt_path.to_str().unwrap(),
        ],
    );
    assert_eq!(text(&produced, "scope"), "report");
    assert_eq!(get(&produced, "bytes"), &Json::Null);
    assert!(text(&produced, "verify").starts_with("fa-verify report "));
    let expected = fa_verify::blake3::hex(&certificate.digest);
    assert!(text(&produced, "verify").contains(&format!("--expect {expected}")));
    let bundle = std::fs::read(&bundle_path).unwrap();
    let receipt = std::fs::read(&receipt_path).unwrap();
    let verified =
        fa_verify::report::verify_report(&bundle, &[key], Some(&anchor.checkpoint), Some(&receipt))
            .expect("the real producer and independent report fold must agree");
    assert_eq!(verified.scope, "recomputation");
    assert_eq!(verified.output, certificate.output);
    assert_eq!(verified.certificate_digest, certificate.digest);
    assert_eq!(verified.known_at, known_at);
    assert_eq!(verified.rows.len(), 2);
    assert_eq!(verified.rows[0].code, "1000");
    assert_eq!(verified.rows[0].name, "Cash");
    assert_eq!(verified.rows[0].debits, 1234);
    assert_eq!(verified.rows[1].code, "4000");
    assert_eq!(verified.rows[1].credits, 1234);
    assert!(verified.receipt.is_some());
    assert!(verified.checked_records as u64 > certificate.journal_leaves);
    assert_eq!(
        fa_verify::blake3::hex(&verified.bundle_digest),
        text(&produced, "digest")
    );
    // Check the standalone command grammar, exact recipient certificate,
    // independently supplied checkpoint, and detached production receipt.
    let args = [
        "report",
        bundle_path.to_str().unwrap(),
        "--key",
        trusted_key_hex,
        "--checkpoint",
        checkpoint_path.to_str().unwrap(),
        "--receipt",
        receipt_path.to_str().unwrap(),
        "--expect",
        &expected,
        "--json",
    ]
    .map(str::to_string);
    let verified_cli = fa_verify::cli::run(&args, &|path| std::fs::read(path));
    assert_eq!(
        verified_cli.exit, 0,
        "{}{}",
        verified_cli.stdout, verified_cli.stderr
    );
    assert!(verified_cli.stdout.contains("\"verdict\":\"verified\""));
    for predicate in ["report_bundle", "canonical_report", "production_receipt"] {
        assert!(
            verified_cli
                .stdout
                .contains(&format!("\"check\":\"{predicate}\""))
        );
    }
    let mut wrong_question = args.clone();
    wrong_question[9] = "00".repeat(32);
    let refused = fa_verify::cli::run(&wrong_question, &|path| std::fs::read(path));
    assert_eq!(refused.exit, 8, "{}{}", refused.stdout, refused.stderr);
    assert!(refused.stdout.contains("recipient_certificate"));
    assert!(!refused.stdout.contains("\"verdict\":\"verified\""));
    let mut corrupt_receipt = receipt.clone();
    *corrupt_receipt.last_mut().unwrap() ^= 1;
    assert_eq!(
        fa_verify::report::verify_report(&bundle, &[key], None, Some(&corrupt_receipt))
            .unwrap_err()
            .predicate,
        "production_receipt"
    );
    let mut another_checkpoint = anchor.checkpoint;
    another_checkpoint.through_seq += 1;
    assert_eq!(
        fa_verify::report::verify_report(&bundle, &[key], Some(&another_checkpoint), None)
            .unwrap_err()
            .predicate,
        "recipient_checkpoint"
    );
    let inline = ok(
        &f.book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &locator,
            "--state",
            state_oid,
        ],
    );
    assert_eq!(unhex(text(&inline, "bytes")), bundle);
    assert_eq!(
        f.head(),
        before,
        "report production and verification are reads"
    );
}

/// The everyday order: a checkpoint, more work, a report of today. The refusal
/// names the one command that is missing, not every report that has a bundle.
#[test]
fn a_report_newer_than_the_checkpoint_names_the_command_that_covers_it() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    f.post("before-the-checkpoint", "2026-03-10", "12.34", &evidence);
    f.checkpoint();
    f.post("after-the-checkpoint", "2026-03-20", "2.00", &evidence);
    let (locator, _) = certify(&f, f.head());
    let bundle = f.dir.join("today.fab");
    let receipt = f.dir.join("today.receipt");
    let produce = [
        "bundle",
        "produce",
        "--certificate",
        &locator,
        "--out",
        bundle.to_str().unwrap(),
        "--receipt-out",
        receipt.to_str().unwrap(),
    ];
    let (exit, refused) = run(&f.book, &produce);
    assert_eq!(
        (exit, text(&refused, "refusal_id")),
        (3, "FA-REF-126"),
        "{}",
        refused.render()
    );
    let command = text(get(get(&refused, "refusal"), "fix"), "command");
    assert_eq!(command, "fa checkpoint create --grant witness");
    assert!(!bundle.exists() && !receipt.exists());

    let words: Vec<&str> = command.split(' ').skip(1).collect();
    ok(&f.book, &words);
    ok(&f.book, &produce);
    assert!(bundle.exists() && receipt.exists());
}

#[test]
fn report_production_admits_authority_before_observing_certificate_files() {
    let dir = temp_dir();
    let missing_book = dir.join("absent-book");
    for grants in [&["read"][..], &["produce"][..], &[][..]] {
        let authority = LaunchAuthority::new(
            missing_book.clone(),
            None,
            "report-auditor",
            LaunchProfile::Agent,
            grants,
        )
        .unwrap();
        let (exit, refusal) = bound(
            &authority,
            &["bundle", "produce", "--certificate", "absent-certificate"],
        );
        assert_eq!(exit, 7, "{}", refusal.render());
    }
    assert!(!missing_book.exists());
}

fn certify_statement(f: &Fixture, name: &str, known_at: u64) -> (String, fa::ReportCertificate) {
    let at = known_at.to_string();
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(&f.book)
        .args([
            "statement",
            name,
            "--for",
            "FY2026-P03",
            "--compare",
            "FY2026-P02",
            "--as-known-at",
            &at,
            "--certify",
            "--json",
        ])
        .env_remove("FA_BOOK")
        .output()
        .expect("certify native statement");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let registry = fa_cli::verbs::registry().unwrap();
    let events: Vec<_> = stdout
        .lines()
        .map(|line| {
            registry.check_line(line).unwrap();
            json::parse(line).unwrap()
        })
        .collect();
    let metadata = events
        .iter()
        .find(|event| text(event, "event") == "report_certificate")
        .expect("statement certificate event");
    let certificate = fa::ReportCertificate::decode(&unhex(text(metadata, "bytes"))).unwrap();
    assert_eq!(certificate.known_at.0, known_at);
    assert!(matches!(
        &certificate.selection,
        fa::ReportSelection::Statement(_)
    ));
    (format!("C:{}", text(metadata, "oid")), certificate)
}

#[test]
fn native_statements_and_zero_comparatives_recompute_from_a_later_complete_checkpoint() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    f.post("statement-first-sale", "2026-03-10", "12.34", &evidence);
    let known_at = f.head();
    let certificates = ["balance-sheet", "income-statement"]
        .map(|name| (name, certify_statement(&f, name, known_at)));
    // A later backdated posting is inside the signed checkpoint but outside
    // each report's known-at. The comparative column is authentically zero.
    f.post("statement-later-sale", "2026-03-10", "2.00", &evidence);
    let state = f.checkpoint();
    let before = f.head();
    for (name, (locator, certificate)) in certificates {
        let produced = ok(
            &f.book,
            &[
                "bundle",
                "produce",
                "--certificate",
                &locator,
                "--state",
                text(&state, "oid"),
            ],
        );
        let key: [u8; 32] = unhex(text(&produced, "checkpoint_public_key"))
            .try_into()
            .unwrap();
        let bundle = bytes(&produced);
        let receipt = unhex(text(&produced, "receipt"));
        let verified = fa_verify::report::verify_report(&bundle, &[key], None, Some(&receipt))
            .expect("independent native statement recomputation");
        assert_eq!(verified.output, certificate.output, "{name}");
        assert_eq!(verified.certificate_digest, certificate.digest);
        assert_eq!(verified.known_at, known_at);
        assert!(verified.rows.is_empty());
        let statement = verified.statement.as_ref().expect("statement result");
        assert_eq!(statement.definition_name, name);
        assert_eq!(statement.columns.len(), 2);
        assert_eq!(statement.columns[0].periods, ["FY2026-P03"]);
        assert_eq!(statement.columns[1].periods, ["FY2026-P02"]);
        let expected_line = if name == "balance-sheet" {
            "assets"
        } else {
            "revenue"
        };
        let actual = statement
            .lines
            .iter()
            .find(|line| line.code == expected_line && line.unit == 0)
            .expect("USD statement line");
        assert_eq!(actual.amounts, [1234, 0]);
        let expected_units = fa_money::UnitRegistry::embedded().unwrap().iter().count();
        assert_eq!(
            statement
                .lines
                .iter()
                .filter(|line| line.code == expected_line)
                .count(),
            expected_units
        );
        for line in &statement.lines {
            assert_eq!(
                line.amounts[1], 0,
                "comparative {} {}",
                line.code, line.unit
            );
            if line.unit != 0 {
                assert_eq!(line.amounts, [0, 0]);
            }
        }
        let inline_again = ok(
            &f.book,
            &[
                "bundle",
                "produce",
                "--certificate",
                &locator,
                "--state",
                text(&state, "oid"),
            ],
        );
        assert_eq!(bytes(&inline_again), bundle, "deterministic {name} export");
    }
    assert_eq!(f.head(), before, "statement bundle production is read-only");
}

#[test]
fn certified_income_statement_exports_a_recipient_bound_offline_command() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    f.post("portable-statement-sale", "2026-03-10", "12.34", &evidence);
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(&f.book)
        .args([
            "statement",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--compare",
            "FY2026-P02",
            "--certify",
            "--json",
        ])
        .env_remove("FA_BOOK")
        .output()
        .expect("certify a native income statement");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let registry = fa_cli::verbs::registry().unwrap();
    let events: Vec<_> = stdout
        .lines()
        .map(|line| {
            registry.check_line(line).unwrap();
            json::parse(line).unwrap()
        })
        .collect();
    let metadata = events
        .iter()
        .find(|event| text(event, "event") == "report_certificate")
        .expect("retained statement certificate");
    let certificate = fa::ReportCertificate::decode(&unhex(text(metadata, "bytes"))).unwrap();
    assert!(matches!(
        &certificate.selection,
        fa::ReportSelection::Statement(_)
    ));
    let locator = format!("C:{}", text(metadata, "oid"));
    let state = f.checkpoint();
    let state_oid = text(&state, "oid");
    let signed = exported(&f.book, &["signed-checkpoint", "--state", state_oid]);
    let key = text(&signed, "checkpoint_public_key");
    let checkpoint_path = f.dir.join("income-statement.checkpoint");
    let bundle_path = f.dir.join("income-statement.fab");
    let receipt_path = f.dir.join("income-statement.receipt");
    std::fs::write(&checkpoint_path, bytes(&signed)).unwrap();
    let produced = ok(
        &f.book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &locator,
            "--state",
            state_oid,
            "--out",
            bundle_path.to_str().unwrap(),
            "--receipt-out",
            receipt_path.to_str().unwrap(),
        ],
    );
    assert_eq!(text(&produced, "scope"), "report");
    let units = f
        .open()
        .context()
        .units
        .iter()
        .map(|(id, _)| id.0.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let expected = fa_verify::blake3::hex(&certificate.digest);
    let command = text(&produced, "verify");
    assert!(command.contains("--units "), "{command}");
    assert!(command.contains(&units), "{command}");
    assert!(
        command.contains(&format!("--expect {expected}")),
        "{command}"
    );
    // Use the same actual offline dispatcher as the standalone fa-verify
    // binary. Its only inputs are the exported files and recipient premises.
    let args = [
        "report",
        bundle_path.to_str().unwrap(),
        "--key",
        key,
        "--checkpoint",
        checkpoint_path.to_str().unwrap(),
        "--receipt",
        receipt_path.to_str().unwrap(),
        "--expect",
        &expected,
        "--units",
        &units,
        "--json",
    ]
    .map(str::to_string);
    let verified = fa_verify::cli::run(&args, &|path| std::fs::read(path));
    assert_eq!(verified.exit, 0, "{}{}", verified.stdout, verified.stderr);
    assert!(verified.stdout.contains("\"verdict\":\"verified\""));
    let without_units: Vec<_> = args
        .iter()
        .enumerate()
        .filter_map(|(index, arg)| (!matches!(index, 10 | 11)).then_some(arg.clone()))
        .collect();
    // V2 carries the complete registry closure; explicit units remain an
    // optional equality check, while the pin or receipt authenticates inputs.
    let verified = fa_verify::cli::run(&without_units, &|path| std::fs::read(path));
    assert_eq!(verified.exit, 0, "{}{}", verified.stdout, verified.stderr);
    assert!(verified.stdout.contains("\"verdict\":\"verified\""));
    assert!(verified.stdout.contains("authenticated-registry"));
    let without_authority: Vec<_> = args
        .iter()
        .enumerate()
        .filter_map(|(index, arg)| (!matches!(index, 6..=9)).then_some(arg.clone()))
        .collect();
    let refused = fa_verify::cli::run(&without_authority, &|path| std::fs::read(path));
    assert_eq!(refused.exit, 8, "{}{}", refused.stdout, refused.stderr);
    assert!(refused.stdout.contains("report_input_authority"));
    assert!(!refused.stdout.contains("\"verdict\":\"verified\""));
    let mut wrong_units = args.clone();
    wrong_units[11] = "4294967295".into();
    let refused = fa_verify::cli::run(&wrong_units, &|path| std::fs::read(path));
    assert_eq!(refused.exit, 8, "{}{}", refused.stdout, refused.stderr);
    assert!(refused.stdout.contains("statement_units"));
    assert!(!refused.stdout.contains("\"verdict\":\"verified\""));
}

/// fa-ficc: dimension values (SchemaChange kind 17) and requirements (18)
/// change no account or period. A statement certified before them keeps a
/// valid status, and the independent fold recomputes a certified report
/// whose journal holds them.
#[test]
fn dimension_controls_keep_certificate_status_and_offline_recomputation() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    ok(
        &f.book,
        &["dimension", "add", "cost_center", "CC10", "--name", "Ops"],
    );
    ok(&f.book, &["dimension", "require", "cost_center", "4000"]);
    ok(
        &f.book,
        &["dimension", "require", "cost_center", "4000", "--remove"],
    );
    f.post("dimension-sale", "2026-03-10", "12.34", &evidence);
    let known_at = f.head();
    let (statement, _) = certify_statement(&f, "income-statement", known_at);
    let (locator, certificate) = certify(&f, known_at);
    // Dimension controls recorded after both certifications.
    ok(
        &f.book,
        &["dimension", "add", "cost_center", "CC20", "--name", "Sales"],
    );
    ok(&f.book, &["dimension", "require", "cost_center", "4000"]);
    let status = ok(&f.book, &["certificate", "status", &statement]);
    assert_eq!(text(&status, "event"), "certificate_status");
    let state = f.checkpoint();
    let produced = ok(
        &f.book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &locator,
            "--state",
            text(&state, "oid"),
        ],
    );
    let key: [u8; 32] = unhex(text(&produced, "checkpoint_public_key"))
        .try_into()
        .unwrap();
    let bundle = bytes(&produced);
    let receipt = unhex(text(&produced, "receipt"));
    let verified = fa_verify::report::verify_report(&bundle, &[key], None, Some(&receipt))
        .expect("the independent fold applies dimension controls as chart no-ops");
    assert_eq!(verified.output, certificate.output);
    assert_eq!(verified.rows.len(), 2);
}

fn certify_open_items(f: &Fixture, known_at: u64) -> (String, fa::ReportCertificate) {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(&f.book)
        .args([
            "open-items",
            "--account",
            "1000",
            "--as-known-at",
            &known_at.to_string(),
            "--certify",
            "--json",
        ])
        .env_remove("FA_BOOK")
        .output()
        .expect("certify account-filtered open items");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let events: Vec<_> = stdout
        .lines()
        .map(|line| {
            fa_cli::verbs::registry().unwrap().check_line(line).unwrap();
            json::parse(line).unwrap()
        })
        .collect();
    assert_eq!(events.len(), 2);
    assert_eq!(text(&events[0], "event"), "open_items");
    assert_eq!(text(&events[1], "event"), "report_certificate");
    let certificate = fa::ReportCertificate::decode(&unhex(text(&events[1], "bytes"))).unwrap();
    assert_eq!(certificate.known_at.0, known_at);
    assert!(matches!(
        &certificate.selection,
        fa::ReportSelection::OpenItems { account: Some(_) }
    ));
    (format!("C:{}", text(&events[1], "oid")), certificate)
}

#[test]
fn historical_open_items_export_by_oid_and_hex_stdin_recomputes_after_reversal() {
    let f = Fixture::new();
    let evidence = f.chart_and_evidence();
    let original = f.post("open-items-original", "2026-03-10", "12.34", &evidence);
    let historical = certify_open_items(&f, f.head());
    ok(
        &f.book,
        &[
            "reverse",
            text(&original, "vid"),
            "--reason",
            "WrongAccount",
        ],
    );
    f.post("open-items-later", "2026-03-11", "2.00", &evidence);
    let current = certify_open_items(&f, f.head());
    let checkpoint = f.checkpoint();
    let before = f.head();

    // One authenticated checkpoint covers both the historical open item
    // and its later reversal. Each certificate retains its own known-at.
    for ((locator, certificate), expected_open) in [(historical, 1234), (current, 200)] {
        let by_oid = ok(
            &f.book,
            &[
                "bundle",
                "produce",
                "--certificate",
                &locator,
                "--state",
                text(&checkpoint, "oid"),
            ],
        );
        let certificate_hex = fa_verify::blake3::hex(&certificate.canonical_bytes().unwrap());
        let mut child = Command::new(env!("CARGO_BIN_EXE_fa"))
            .arg("--book")
            .arg(&f.book)
            .args([
                "bundle",
                "produce",
                "--certificate",
                "-",
                "--state",
                text(&checkpoint, "oid"),
                "--json",
            ])
            .env_remove("FA_BOOK")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("produce open-items bundle from certificate hex on stdin");
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), certificate_hex.as_bytes())
            .unwrap();
        drop(child.stdin.take());
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        let by_hex = parse_line(&stdout, &stderr);
        assert_eq!(bytes(&by_oid), bytes(&by_hex));

        for produced in [by_oid, by_hex] {
            assert_eq!(text(&produced, "scope"), "report");
            let key: [u8; 32] = unhex(text(&produced, "checkpoint_public_key"))
                .try_into()
                .unwrap();
            let verified = fa_verify::report::verify_report(
                &bytes(&produced),
                &[key],
                None,
                Some(&unhex(text(&produced, "receipt"))),
            )
            .expect("independent open-items recomputation from only exported bytes");
            assert_eq!(verified.output, certificate.output);
            assert_eq!(verified.certificate_digest, certificate.digest);
            assert_eq!(verified.known_at, certificate.known_at.0);
            assert_eq!(verified.unit_universe_source, "authenticated-registry");
            assert!(verified.rows.is_empty());
            assert!(verified.statement.is_none());
            let open_items = verified.open_items.as_ref().expect("open-items result");
            assert_eq!(
                open_items.items.len(),
                1,
                "the account filter excludes revenue"
            );
            assert_eq!(open_items.items[0].open, expected_open);
        }
    }
    assert_eq!(
        f.head(),
        before,
        "both export transports preserve the book frontier"
    );
}
