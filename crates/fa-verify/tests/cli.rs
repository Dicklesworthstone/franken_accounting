//! The standalone process verifies frozen producer vectors using std alone.
//! Its trusted checkpoint is always a separate fixture, never chosen from
//! the proof by the executable. Temporary inputs are retained on failure.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use fa_verify::{Checkpoint, verify_state};

const FIXTURE: &str = include_str!("fixtures/accumulator_v1.txt");
const FOREIGN_MONEY: &str = include_str!("fixtures/foreign_money_v1.txt");
const COMPANY_LAYOUT: &str = include_str!("fixtures/company_layout_v1.txt");
const CORRECTED_SIDE: &str = include_str!("fixtures/corrected_side_v1.txt");

fn hex_of<'a>(fixture: &'a str, name: &str) -> &'a str {
    fixture
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .expect("named frozen vector")
}

fn vector_of(fixture: &str, name: &str) -> Vec<u8> {
    let text = hex_of(fixture, name);
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
        .collect()
}

fn vector(name: &str) -> Vec<u8> {
    vector_of(FIXTURE, name)
}

fn directory(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let index = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fa-verify-{}-{name}-{index}", std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) => assert_eq!(
                error.kind(),
                std::io::ErrorKind::AlreadyExists,
                "create {}: {error}",
                path.display()
            ),
        }
    }
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).expect("write retained input fixture");
    path
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fa-verify"))
        .args(args)
        .output()
        .expect("run fa-verify binary")
}

fn run_proof(kind: &str, proof: &Path, anchor: &Path, next: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fa-verify"));
    command
        .arg(kind)
        .arg("--proof")
        .arg(proof)
        .arg("--checkpoint")
        .arg(anchor)
        .arg("--json");
    if let Some(next) = next {
        command.arg("--next-checkpoint").arg(next);
    }
    command.output().expect("run fa-verify binary")
}

fn success(output: &Output) -> String {
    let stdout = String::from_utf8(output.stdout.clone()).expect("UTF-8 stdout");
    let stderr = String::from_utf8(output.stderr.clone()).expect("UTF-8 stderr");
    assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    assert!(stdout.contains("\"event\":\"proof_verified\""), "{stdout}");
    assert!(stdout.contains("\"verified\":true"), "{stdout}");
    assert!(stdout.contains("\"source\":\"operator_trusted_checkpoint\""));
    assert!(stdout.contains("\"format\":\"unsigned_raw_checkpoint\""));
    assert!(stdout.contains("\"signature_verification\":\"not_performed\""));
    stdout
}

/// A command that checks one certificate answers with one verdict and its
/// checks, not with a `proof_verified` event.
fn tieout_success(output: &Output) -> String {
    let stdout = String::from_utf8(output.stdout.clone()).expect("UTF-8 stdout");
    let stderr = String::from_utf8(output.stderr.clone()).expect("UTF-8 stderr");
    assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    for part in [
        "\"tool\":\"fa-verify\"",
        "\"command\":\"filing-tieout\"",
        "\"verdict\":\"verified\"",
        "\"check\":\"filing_tieout\"",
        "\"scope\":\"filing_tieout_certificate\"",
        "\"result\":\"pass\"",
        "\"error\":null",
    ] {
        assert!(stdout.contains(part), "no {part}: {stdout}");
    }
    stdout
}

fn failure(output: &Output, code: i32, class: &str) -> String {
    let stdout = String::from_utf8(output.stdout.clone()).expect("UTF-8 stdout");
    let stderr = String::from_utf8(output.stderr.clone()).expect("UTF-8 stderr");
    assert_eq!(output.status.code(), Some(code), "{stdout}\n{stderr}");
    assert!(!stderr.is_empty(), "a failure includes diagnostics");
    assert_eq!(
        stdout.lines().count(),
        1,
        "one structured failure: {stdout}"
    );
    assert!(stdout.contains("\"event\":\"error\""), "{stdout}");
    assert!(stdout.contains(&format!("\"exit\":{code}")), "{stdout}");
    assert!(
        stdout.contains(&format!("\"class\":\"{class}\"")),
        "{stdout}"
    );
    assert!(stdout.contains("\"verified\":false"), "{stdout}");
    assert!(!stdout.contains("proof_verified"), "{stdout}");
    stdout
}

fn information(args: &[&str], event: &str) -> String {
    let output = run(args);
    assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
    assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
    let text = String::from_utf8(output.stdout).expect("UTF-8 information");
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.contains(&format!("\"event\":\"{event}\"")), "{text}");
    assert!(text.contains("\"v\":1"), "{text}");
    assert!(!text.contains("\"verified\":true"), "{text}");
    text
}

#[test]
fn machine_discovery_is_compact_deterministic_and_distinct_from_verification() {
    let index = information(&["help", "--json"], "help");
    assert_eq!(index, information(&["--json", "--help"], "help"));
    assert_eq!(index, information(&["-h", "--json"], "help"));
    assert!(index.len() < 1024, "{index}");
    assert!(index.contains("\"8\":\"verification failed\""), "{index}");
    assert!(index.contains("fa-verify help <command>"), "{index}");
    assert_eq!(
        information(&["--json", "--version"], "version"),
        information(&["--version", "--json"], "version")
    );
    for (topic, expected) in [
        ("access-log", "--after-seq"),
        ("state", "<state>"),
        ("checkpoint", "--quorum"),
        ("scope", "--account"),
        ("doc-commit", "--kind"),
        ("bundle", "--expect-checkpoint"),
        ("report", "--pin-installment"),
        ("scenario", "--scenario-request"),
        ("ads", "--require-entry-ids"),
        ("saft", "--expect-turnover"),
        ("multi-book", "--require-sources"),
        ("solvency", "--pin-credit"),
        ("inclusion", "--unsigned-checkpoint"),
        ("consistency", "--next-checkpoint"),
        ("balance", "--expect-through"),
        ("prefix", "--proof FILE"),
        ("document", "--chunks"),
        ("redacted-view", "--expect-chunks"),
        ("evidence", "--expect-entry"),
        ("evidence allocation", "--proof"),
        ("evidence production", "--expect-known-at"),
        ("evidence production documents", "--expect-known-at"),
        ("witness", "--quorum"),
        ("witness bundle", "--expect-scope"),
        ("witness index", "--baseline-prefix"),
        ("witness rotate", "--next-quorum"),
    ] {
        assert!(index.contains(&format!("\"{topic}\"")), "{index}");
        let words = topic.split(' ');
        let mut prefix = vec!["--json", "help"];
        prefix.extend(words.clone());
        let scoped = information(&prefix, "help");
        let mut suffix = words.collect::<Vec<_>>();
        suffix.extend(["--help", "--json"]);
        assert_eq!(scoped, information(&suffix, "help"));
        assert!(
            scoped.contains(&format!("\"command\":\"{topic}\"")),
            "{scoped}"
        );
        assert!(scoped.contains(expected), "{topic} {expected}: {scoped}");
        assert!(!scoped.contains("commands:"), "{scoped}");
    }
}

#[test]
fn typo_and_mixed_help_refuse_before_io_and_suggest_an_executable_safe_retry() {
    for (args, retry) in [
        (vec!["help", "madeup", "--json"], "fa-verify help --json"),
        (
            vec!["balnace", "--proof", "absent", "--json"],
            "fa-verify help balance --json",
        ),
        (
            vec!["--json", "help", "bundel"],
            "fa-verify help bundle --json",
        ),
        (
            vec!["state", "absent", "--help", "--json"],
            "fa-verify help state --json",
        ),
        (
            vec!["--json", "witness", "index", "absent", "--help"],
            "fa-verify help witness index --json",
        ),
        (
            vec!["evidence", "production", "typo", "--help", "--json"],
            "fa-verify help evidence production --json",
        ),
        (vec!["help", "--json", "--json"], "fa-verify help --json"),
    ] {
        let text = failure(&run(&args), 2, "usage");
        assert!(text.contains(&format!("\"fix\":\"{retry}\"")), "{text}");
        assert!(!text.contains("absent"), "{text}");
        let follow = retry.split_whitespace().skip(1).collect::<Vec<_>>();
        information(&follow, "help");
    }
}

#[test]
fn unavailable_stdout_is_an_io_failure_for_discovery_and_usage() {
    for args in [
        ["help", "--json"],
        ["--version", "--json"],
        ["--typo", "--json"],
    ] {
        let (reader, writer) = std::io::pipe().expect("create pipe");
        drop(reader); // Deterministic broken pipe before the child starts.
        let out = Command::new(env!("CARGO_BIN_EXE_fa-verify"))
            .args(args)
            .stdout(writer)
            .output()
            .expect("run with unavailable stdout");
        assert_eq!(out.status.code(), Some(5), "{args:?}: {out:?}");
        assert!(!out.stderr.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("panicked"));
    }
}

fn checkpoints(dir: &Path) -> (PathBuf, PathBuf) {
    // These pre-existing frozen states are the test operator's independently
    // pinned anchors. No producer crate or generated accounting fixture is
    // linked into this process-level test.
    let old = verify_state(&vector("old_state")).unwrap().checkpoint;
    let current = verify_state(&vector("state")).unwrap().checkpoint;
    (
        write(dir, "old.checkpoint", &old.encode()),
        write(dir, "current.checkpoint", &current.encode()),
    )
}

#[test]
fn leading_json_preserves_proof_reports_and_nested_usage_errors() {
    let dir = directory("global-json");
    let state = write(&dir, "state", &vector("state"));
    let proof = write(&dir, "inclusion", &vector("inclusion"));
    let (_, anchor) = checkpoints(&dir);
    let state = state.to_str().unwrap();
    let proof = proof.to_str().unwrap();
    let anchor = anchor.to_str().unwrap();
    for (args, code) in [
        (vec!["state", state], 0),
        (
            vec!["inclusion", "--proof", proof, "--checkpoint", anchor],
            0,
        ),
        (
            vec![
                "inclusion",
                proof,
                "--checkpoint",
                anchor,
                "--unsigned-checkpoint",
            ],
            0,
        ),
        (vec!["evidence", "allocation"], 2),
        (vec!["evidence", "production", "documents"], 2),
        (vec!["witness", "bundle"], 2),
        (vec!["witness", "index"], 2),
        (vec!["witness", "rotate"], 2),
        (vec!["inclusion", "--proof", "--checkpoint", anchor], 2),
        (vec!["state", "--", state], 2),
    ] {
        let mut leading = vec!["--json"];
        leading.extend(&args);
        let mut trailing = args.clone();
        trailing.push("--json");
        let actual = run(&leading);
        let expected = run(&trailing);
        assert_eq!(actual.status.code(), Some(code), "{args:?}: {actual:?}");
        assert_eq!(actual, expected, "{args:?}");
        assert!(actual.stdout.starts_with(b"{"), "{args:?}");
        leading.push("--json");
        let duplicate = run(&leading);
        assert_eq!(duplicate.status.code(), Some(2), "{leading:?}");
        assert!(duplicate.stdout.starts_with(b"{"), "{leading:?}");
    }
}

#[test]
fn every_supported_proof_verifies_in_a_separate_process() {
    let dir = directory("goldens");
    let (old, current) = checkpoints(&dir);
    for (kind, scope) in [
        ("inclusion", "inclusion"),
        ("consistency", "consistency"),
        ("prefix", "seq_range_complete"),
        // The frozen v1 balance omits the two control payloads. Its selected
        // arithmetic still verifies, but not the omitted records' selectors.
        ("balance", "membership_only"),
    ] {
        let proof = write(&dir, &format!("{kind}.proof"), &vector(kind));
        let (anchor, next) = if kind == "consistency" {
            (&old, Some(current.as_path()))
        } else {
            (&current, None)
        };
        let stdout = success(&run_proof(kind, &proof, anchor, next));
        assert!(stdout.contains(&format!("\"proof_kind\":\"{kind}\"")));
        assert!(stdout.contains(&format!("\"scope\":\"{scope}\"")));
        assert!(stdout.contains(&format!("\"book_id\":\"{}\"", "5a".repeat(16))));
        match kind {
            "inclusion" => {
                assert!(stdout.contains("\"record_check\":\"recomputed\""));
                assert!(stdout.contains("\"leaf_index\":3"));
                assert!(stdout.contains("\"recorded_at\":5"));
            }
            "consistency" => {
                assert!(stdout.contains("\"claimed_checkpoint\":"));
                assert!(
                    stdout
                        .contains("\"claimed_sequence_boundary\":\"not_verified_by_consistency\"")
                );
                assert!(stdout.contains("\"name\":\"tree_extension\""));
            }
            "prefix" => {
                assert!(stdout.contains("\"envelopes\":4"));
                assert!(stdout.contains("\"record_check\":\"not_supplied\""));
            }
            other => {
                assert_eq!(other, "balance");
                assert!(stdout.contains("\"account\":\"00000000000000000000000000000030\""));
                assert!(stdout.contains("\"unit\":1"));
                assert!(stdout.contains("\"debits_mantissa\":\"0\""));
                assert!(stdout.contains("\"credits_mantissa\":\"120550\""));
                assert!(stdout.contains("\"effective_through_day\":null"));
                assert!(stdout.contains("\"contributing_leaves\":2"));
                assert!(stdout.contains("\"balance_complete\":false"));
                assert!(!stdout.contains("posted_balance_recomputation"));
            }
        }
    }
}

fn u32_at(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

#[test]
fn inclusion_without_a_record_does_not_claim_payload_recomputation() {
    let dir = directory("envelope-only");
    let (_, current) = checkpoints(&dir);
    let original = vector("inclusion");
    let envelope_length_at = 4 + u32_at(&original, 0) + Checkpoint::ENCODED_LEN + 8;
    let record_at = envelope_length_at + 4 + u32_at(&original, envelope_length_at);
    assert_eq!(
        original[record_at], 1,
        "frozen inclusion embeds its payload"
    );
    let record_length_at = record_at + 1 + 4;
    let path_at = record_length_at + 4 + u32_at(&original, record_length_at);
    let mut envelope_only = original[..record_at].to_vec();
    envelope_only.push(0);
    envelope_only.extend_from_slice(&original[path_at..]);
    let proof = write(&dir, "envelope-only.proof", &envelope_only);
    let stdout = success(&run_proof("inclusion", &proof, &current, None));
    assert!(stdout.contains("\"scope\":\"inclusion\""));
    assert!(stdout.contains("\"record_check\":\"not_supplied\""));
    assert!(!stdout.contains("record_recomputation"), "{stdout}");
}

#[test]
fn tampered_truncated_and_wrong_anchor_proofs_fail_closed() {
    let dir = directory("tampering");
    let (old, current) = checkpoints(&dir);
    for kind in ["inclusion", "consistency", "prefix", "balance"] {
        let original = vector(kind);
        let (anchor, next) = if kind == "consistency" {
            (&old, Some(current.as_path()))
        } else {
            (&current, None)
        };
        let mut flipped = original.clone();
        let middle = flipped.len() / 2;
        flipped[middle] ^= 1;
        let mut trailing = original.clone();
        trailing.push(0);
        for (name, bytes) in [
            ("flipped", flipped),
            ("trailing", trailing),
            ("truncated", original[..original.len() - 1].to_vec()),
            ("empty", Vec::new()),
        ] {
            let proof = write(&dir, &format!("{kind}-{name}.proof"), &bytes);
            failure(&run_proof(kind, &proof, anchor, next), 8, "verification");
        }
        let proof = write(&dir, &format!("{kind}.proof"), &original);
        let mut changed_anchor = fs::read(anchor).unwrap();
        changed_anchor[Checkpoint::ENCODED_LEN - 1] ^= 1;
        let changed = write(&dir, &format!("{kind}-wrong.checkpoint"), &changed_anchor);
        let stdout = failure(&run_proof(kind, &proof, &changed, next), 8, "verification");
        assert!(stdout.contains("checkpoint you did not trust"), "{stdout}");
    }
}

#[test]
fn completeness_refuses_an_omitted_envelope_and_consistency_refuses_a_substituted_claim() {
    let dir = directory("scope");
    let (old, current) = checkpoints(&dir);
    let original = vector("prefix");
    let count_at = 4 + u32_at(&original, 0) + Checkpoint::ENCODED_LEN;
    assert_eq!(u32_at(&original, count_at), 4);
    let mut cursor = count_at + 4;
    for _ in 0..3 {
        cursor += 4 + u32_at(&original, cursor);
    }
    let mut omitted = original[..cursor].to_vec();
    omitted[count_at..count_at + 4].copy_from_slice(&3_u32.to_le_bytes());
    let proof = write(&dir, "omitted.proof", &omitted);
    let stdout = failure(
        &run_proof("prefix", &proof, &current, None),
        8,
        "verification",
    );
    assert!(stdout.contains("3") && stdout.contains("4"), "{stdout}");

    let consistency = write(&dir, "consistency.proof", &vector("consistency"));
    let stdout = failure(
        &run_proof("consistency", &consistency, &old, Some(&old)),
        8,
        "verification",
    );
    assert!(stdout.contains("other than the one claimed"), "{stdout}");
}

#[test]
fn checkpoint_files_must_have_exactly_the_canonical_eighty_bytes() {
    let dir = directory("anchor-codec");
    let (_, current) = checkpoints(&dir);
    let original = fs::read(current).unwrap();
    let proof = write(&dir, "prefix.proof", &vector("prefix"));
    for (name, bytes) in [
        ("short", original[..79].to_vec()),
        ("empty", Vec::new()),
        ("long", [original.as_slice(), &[0]].concat()),
        ("hex", fa_verify::blake3::hex(&original).into_bytes()),
    ] {
        let anchor = write(&dir, name, &bytes);
        failure(
            &run_proof("prefix", &proof, &anchor, None),
            8,
            "verification",
        );
    }
}

#[test]
fn ambiguous_and_inapplicable_flags_refuse_before_file_io() {
    // Every path is deliberately absent. An invocation that slips through
    // parsing would fail as I/O (5), so exit 2 also tests the admission order.
    let dir = directory("argv");
    let missing = dir.join("absent");
    let file = missing.to_str().unwrap();
    for args in [
        vec!["prefix", "--proof", file, "--json"],
        vec!["prefix", "--checkpoint", file, "--json"],
        vec![
            "prefix",
            "--proof",
            file,
            "--checkpoint",
            file,
            "--proof",
            file,
            "--json",
        ],
        vec![
            "prefix",
            "--proof",
            file,
            "--checkpoint",
            file,
            "--checkpoint",
            file,
            "--json",
        ],
        vec![
            "prefix",
            "--proof",
            file,
            "--checkpoint",
            file,
            "--json",
            "--json",
        ],
        vec![
            "prefix",
            "--proof",
            file,
            "--checkpoint",
            file,
            "--next-checkpoint",
            file,
            "--json",
        ],
        vec![
            "consistency",
            "--proof",
            file,
            "--checkpoint",
            file,
            "--json",
        ],
        vec![
            "consistency",
            "--proof",
            file,
            "--checkpoint",
            file,
            "--next-checkpoint",
            file,
            "--next-checkpoint",
            file,
            "--json",
        ],
        vec![
            "inclusion",
            "--proof",
            file,
            "--checkpoint",
            file,
            "--record",
            file,
            "--json",
        ],
        vec![
            "balance",
            "--proof",
            file,
            "--checkpoint",
            file,
            "extra",
            "--json",
        ],
        vec!["balance", "--proof", "--json"],
        vec!["prefix", "--proof", "", "--checkpoint", file, "--json"],
        vec!["other", "--proof", file, "--checkpoint", file, "--json"],
    ] {
        failure(&run(&args), 2, "usage");
    }
}

#[test]
fn io_failures_are_distinct_from_oversized_or_invalid_proofs() {
    let dir = directory("io");
    let (_, current) = checkpoints(&dir);
    let missing = dir.join("missing-\"quoted\"\nfile");
    let stdout = failure(
        &run_proof("prefix", &missing, &current, None),
        5,
        "foundation",
    );
    assert!(stdout.contains("\\\"quoted\\\"\\nfile"), "{stdout}");

    // A sparse oversized file tests the size check without allocating or
    // copying 64 MiB in this test or in the verifier process.
    let oversized = dir.join("oversized.proof");
    File::create(&oversized)
        .unwrap()
        .set_len(64 * 1024 * 1024 + 1)
        .unwrap();
    let stdout = failure(
        &run_proof("prefix", &oversized, &current, None),
        8,
        "verification",
    );
    assert!(stdout.contains("67108864-byte bound"), "{stdout}");
}

#[test]
fn help_and_human_output_explain_the_trust_boundary_and_json_is_deterministic() {
    let help = run(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(help.stderr.is_empty());
    let text = String::from_utf8(help.stdout).unwrap();
    assert!(text.contains("trust --checkpoint independently"));
    assert!(text.contains("not a trusted anchor"));

    let dir = directory("presentation");
    let (_, current) = checkpoints(&dir);
    let proof = write(&dir, "balance.proof", &vector("balance"));
    let plain = run(&[
        "balance",
        "--proof",
        proof.to_str().unwrap(),
        "--checkpoint",
        current.to_str().unwrap(),
    ]);
    assert_eq!(plain.status.code(), Some(0));
    assert!(plain.stderr.is_empty());
    let text = String::from_utf8(plain.stdout).unwrap();
    assert!(text.contains("scope: membership_only"));
    assert!(text.contains("completeness NOT proven"));
    assert!(text.contains("credits 120550 (exact mantissas)"));
    assert!(text.contains("operator-trusted unsigned checkpoint"));

    let mut outputs = Vec::new();
    for epoch in ["0", "1900000000"] {
        let output = Command::new(env!("CARGO_BIN_EXE_fa-verify"))
            .arg("balance")
            .arg("--proof")
            .arg(&proof)
            .arg("--checkpoint")
            .arg(&current)
            .arg("--json")
            .env("SOURCE_DATE_EPOCH", epoch)
            .output()
            .unwrap();
        outputs.push(success(&output));
    }
    assert_eq!(outputs[0], outputs[1]);
}

#[test]
fn filing_tieout_certificate_verifies_offline() {
    use fa_verify::blake3::{hash_parts, hex};
    use fa_verify::codec::Writer;
    use fa_verify::document::doc_commit;
    use fa_verify::report::FILING_TIEOUT_CERTIFICATE_FORMAT;

    fn domain_digest(domain: &[u8], part: &[u8]) -> [u8; 32] {
        let len = u32::try_from(part.len()).unwrap_or(u32::MAX).to_le_bytes();
        hash_parts(domain, &[&len, part])
    }

    struct FactBuild<'a> {
        concept: &'a str,
        ctx: &'a str,
        period_kind: u8,
        p1: &'a str,
        p2: &'a str,
        unit: &'a str,
        filed_m: i128,
        filed_s: u8,
        dec_kind: u8,
        dec_val: i32,
        book: Option<(i128, u8)>,
        outcome_tag: u8,
        delta: Option<(i128, u8)>,
        missing_keys: &'a [&'a str],
    }

    struct RowBuild<'a> {
        key: &'a str,
        label: &'a str,
        period_kind: u8,
        p1: &'a str,
        p2: &'a str,
        unit: &'a str,
        m: i128,
        s: u8,
        known_at: u64,
    }

    struct RuleBuild<'a> {
        concept: &'a str,
        unit: Option<&'a str>,
        target_kind: u8,
        terms: &'a [(u8, &'a str)],
    }

    struct CertBuild<'a> {
        format_tag: u8,
        format_str: &'a str,
        filing_bytes: &'a [u8],
        embed_filing: bool,
        include_csv_layout: bool,
        known_ats: &'a [u64],
        facts: &'a [FactBuild<'a>],
        rows: &'a [RowBuild<'a>],
        missing_rows_indices: &'a [usize],
        rules: &'a [RuleBuild<'a>],
        counts: [u64; 7],
        /// Concept, line and column of each fact said to be unreadable.
        unreadable: &'a [(&'a str, u64, u64)],
    }

    const UNREADABLE_REASON: &str = "the producer's own words";

    /// Line and column of the element or table row that first names `concept`.
    fn place_of(filing: &[u8], concept: &str) -> (u64, u64) {
        let text = std::str::from_utf8(filing).unwrap();
        let named = text.find(concept).unwrap();
        let tag = text[..named].rfind('<').unwrap_or(0);
        let line = text[..named].rfind('\n').map_or(0, |at| at + 1);
        let start = tag.max(line);
        (
            text[..start].matches('\n').count() as u64 + 1,
            (start - text[..start].rfind('\n').map_or(0, |at| at + 1)) as u64 + 1,
        )
    }

    fn build_cert(b: &CertBuild<'_>) -> (Vec<u8>, [u8; 32]) {
        let doc_kind: u8 = 9;
        let commit = doc_commit(doc_kind, b.filing_bytes);
        let oid = domain_digest(b"fa:doc-oid:v1", b.filing_bytes);

        // Compute canonical tieout digest matching `fa:filing-tieout:v1`.
        let mut tw = Writer::default();
        tw.bytes(b.format_str.as_bytes());
        tw.count(b.known_ats.len());
        for &seq in b.known_ats {
            tw.u64(seq);
        }
        for c in b.counts {
            tw.u64(c);
        }
        tw.count(b.facts.len());
        for f in b.facts {
            let outcome_label = match f.outcome_tag {
                1 => "agrees",
                2 => "agrees_after_stated_rounding",
                3 => "differs",
                4 => "not_mapped",
                5 => "no_certified_row",
                6 => "nil_fact",
                _ => "non_numeric",
            };
            let (line, column) = place_of(b.filing_bytes, f.concept);
            tw.bytes(f.concept.as_bytes())
                .bytes(f.ctx.as_bytes())
                .bytes(f.unit.as_bytes())
                .bytes(outcome_label.as_bytes())
                .u64(line)
                .u64(column);
            tw.u8(1).i128(f.filed_m).u8(f.filed_s);
            match f.book {
                Some((bm, bs)) => {
                    tw.u8(1).i128(bm).u8(bs);
                }
                None => {
                    tw.u8(0);
                }
            }
        }
        tw.count(b.missing_rows_indices.len());
        for &idx in b.missing_rows_indices {
            let r = &b.rows[idx];
            let p_str = if r.period_kind == 1 {
                r.p1.to_owned()
            } else {
                format!("{}..{}", r.p1, r.p2)
            };
            tw.bytes(r.key.as_bytes())
                .bytes(p_str.as_bytes())
                .bytes(r.unit.as_bytes())
                .i128(r.m)
                .u8(r.s)
                .u64(r.known_at)
                .fixed(&[0x47; 32]);
        }
        tw.count(b.unreadable.len());
        for &(concept, line, column) in b.unreadable {
            tw.bytes(concept.as_bytes())
                .bytes(UNREADABLE_REASON.as_bytes())
                .u64(line)
                .u64(column);
        }
        tw.count(0); // conflicts
        let tieout_digest = domain_digest(b"fa:filing-tieout:v1", &tw.buf);

        let mut w = Writer::default();
        w.fixed(FILING_TIEOUT_CERTIFICATE_FORMAT)
            .fixed(&[0x11; 16])
            .fixed(&[0x00; 16]);
        w.count(b.known_ats.len());
        for &seq in b.known_ats {
            w.u64(seq);
        }
        w.fixed(&oid)
            .u8(doc_kind)
            .fixed(&commit)
            .u8(b.format_tag)
            .u8(if b.embed_filing { 1 } else { 2 });
        if b.embed_filing {
            w.u8(1).bytes(b.filing_bytes);
        } else {
            w.u8(0);
        }
        if b.include_csv_layout {
            w.u8(1)
                .u8(b',')
                .u8(1)
                .u32(0)
                .u32(1)
                .u8(1)
                .u32(2)
                .u32(3)
                .u8(1)
                .u32(4)
                .u8(0)
                .u8(0)
                .count(0);
        } else {
            w.u8(0);
        }
        w.count(b.rows.len());
        for r in b.rows {
            w.bytes(r.key.as_bytes())
                .bytes(r.label.as_bytes())
                .u8(r.period_kind);
            if r.period_kind == 1 {
                w.bytes(r.p1.as_bytes());
            } else {
                w.bytes(r.p1.as_bytes()).bytes(r.p2.as_bytes());
            }
            w.bytes(r.unit.as_bytes())
                .i128(r.m)
                .u8(r.s)
                .u64(r.known_at)
                .fixed(&[0x47; 32]);
        }
        w.count(b.rules.len());
        for rule in b.rules {
            w.bytes(rule.concept.as_bytes()).u8(0);
            match rule.unit {
                Some(u) => {
                    w.u8(1).bytes(u.as_bytes());
                }
                None => {
                    w.u8(0);
                }
            }
            w.count(0);
            w.u8(rule.target_kind);
            if rule.target_kind == 1 {
                w.u8(rule.terms[0].0).bytes(rule.terms[0].1.as_bytes());
            } else {
                w.count(rule.terms.len());
                for &(sign, key) in rule.terms {
                    w.u8(sign).bytes(key.as_bytes());
                }
            }
        }
        w.count(b.facts.len());
        for f in b.facts {
            w.bytes(f.concept.as_bytes())
                .bytes(f.ctx.as_bytes())
                .u8(1)
                .u8(f.period_kind);
            if f.period_kind == 1 {
                w.bytes(f.p1.as_bytes());
            } else {
                w.bytes(f.p1.as_bytes()).bytes(f.p2.as_bytes());
            }
            w.u8(1)
                .bytes(f.unit.as_bytes())
                .count(0)
                .u8(0)
                .u8(1)
                .i128(f.filed_m)
                .u8(f.filed_s)
                .u8(1)
                .u8(f.dec_kind);
            if f.dec_kind == 1 {
                w.i32(f.dec_val);
            }
            match f.book {
                Some((bm, bs)) => {
                    w.u8(1).i128(bm).u8(bs);
                }
                None => {
                    w.u8(0);
                }
            }
            w.u8(f.outcome_tag);
            match f.outcome_tag {
                2 => {
                    let (dm, ds) = f.delta.expect("delta");
                    w.i32(f.dec_val).i128(dm).u8(ds);
                }
                3 => {
                    let (dm, ds) = f.delta.expect("delta");
                    w.i128(dm).u8(ds);
                }
                5 => {
                    w.count(f.missing_keys.len());
                    for k in f.missing_keys {
                        w.bytes(k.as_bytes());
                    }
                }
                _ => {}
            }
            let (line, column) = place_of(b.filing_bytes, f.concept);
            w.u64(line).u64(column);
        }
        w.count(b.missing_rows_indices.len());
        for &idx in b.missing_rows_indices {
            let r = &b.rows[idx];
            w.bytes(r.key.as_bytes())
                .bytes(r.label.as_bytes())
                .u8(r.period_kind);
            if r.period_kind == 1 {
                w.bytes(r.p1.as_bytes());
            } else {
                w.bytes(r.p1.as_bytes()).bytes(r.p2.as_bytes());
            }
            w.bytes(r.unit.as_bytes())
                .i128(r.m)
                .u8(r.s)
                .u64(r.known_at)
                .fixed(&[0x47; 32]);
        }
        w.count(b.unreadable.len());
        for &(concept, line, column) in b.unreadable {
            w.bytes(concept.as_bytes())
                .bytes(UNREADABLE_REASON.as_bytes())
                .u64(line)
                .u64(column);
        }
        w.count(0); // conflicts
        for c in b.counts {
            w.u64(c);
        }
        w.fixed(&tieout_digest);
        let cert_digest = domain_digest(b"fa:filing-tieout-certificate-digest:v1", &w.buf);
        (w.buf, cert_digest)
    }

    let dir = directory("filing-tieout");

    // 1. XBRL 2.1 filing with exact agreement, decimals=-3 rounding agreement,
    //    real difference, unmapped extension, missing certified row, and omitted book row.
    let xbrl_bytes = br#"<?xml version="1.0" encoding="UTF-8"?>
<xbrli:xbrl xmlns:xbrli="http://www.xbrl.org/2003/instance" xmlns:iso4217="http://www.xbrl.org/2003/iso4217" xmlns:us-gaap="http://fasb.org/us-gaap/2026" xmlns:acme="http://acme.example.com/2026">
  <xbrli:context id="c_inst"><xbrli:entity><xbrli:identifier scheme="http://www.sec.gov/CIK">0001</xbrli:identifier></xbrli:entity><xbrli:period><xbrli:instant>2026-12-31</xbrli:instant></xbrli:period></xbrli:context>
  <xbrli:context id="c_dur"><xbrli:entity><xbrli:identifier scheme="http://www.sec.gov/CIK">0001</xbrli:identifier></xbrli:entity><xbrli:period><xbrli:startDate>2026-01-01</xbrli:startDate><xbrli:endDate>2026-12-31</xbrli:endDate></xbrli:period></xbrli:context>
  <xbrli:unit id="usd"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit>
  <us-gaap:Cash contextRef="c_inst" unitRef="usd" decimals="INF">1000.00</us-gaap:Cash>
  <us-gaap:Revenues contextRef="c_dur" unitRef="usd" decimals="-3">5000</us-gaap:Revenues>
  <us-gaap:Assets contextRef="c_inst" unitRef="usd" decimals="-3">9000</us-gaap:Assets>
  <acme:CustomMetric contextRef="c_dur" unitRef="usd" decimals="0">77</acme:CustomMetric>
  <us-gaap:Goodwill contextRef="c_inst" unitRef="usd" decimals="0">100</us-gaap:Goodwill>
</xbrli:xbrl>"#;

    let rows = [
        RowBuild {
            key: "bs.cash",
            label: "Cash",
            period_kind: 1,
            p1: "2026-12-31",
            p2: "",
            unit: "USD",
            m: 100_000,
            s: 2,
            known_at: 42,
        },
        RowBuild {
            key: "is.rev",
            label: "Revenue",
            period_kind: 2,
            p1: "2026-01-01",
            p2: "2026-12-31",
            unit: "USD",
            m: 500_400,
            s: 2,
            known_at: 42,
        },
        RowBuild {
            key: "bs.assets",
            label: "Assets",
            period_kind: 1,
            p1: "2026-12-31",
            p2: "",
            unit: "USD",
            m: 960_000,
            s: 2,
            known_at: 42,
        },
        RowBuild {
            key: "bs.debt",
            label: "Long-term debt",
            period_kind: 1,
            p1: "2026-12-31",
            p2: "",
            unit: "USD",
            m: 250_000,
            s: 2,
            known_at: 42,
        },
    ];
    let rules = [
        RuleBuild {
            concept: "us-gaap:Cash",
            unit: Some("USD"),
            target_kind: 1,
            terms: &[(1, "bs.cash")],
        },
        RuleBuild {
            concept: "us-gaap:Revenues",
            unit: Some("USD"),
            target_kind: 1,
            terms: &[(1, "is.rev")],
        },
        RuleBuild {
            concept: "us-gaap:Assets",
            unit: Some("USD"),
            target_kind: 1,
            terms: &[(1, "bs.assets")],
        },
        RuleBuild {
            concept: "us-gaap:Goodwill",
            unit: Some("USD"),
            target_kind: 1,
            terms: &[(1, "bs.goodwill")],
        },
    ];
    let mk_facts = || {
        vec![
            FactBuild {
                concept: "us-gaap:Cash",
                ctx: "c_inst",
                period_kind: 1,
                p1: "2026-12-31",
                p2: "",
                unit: "USD",
                filed_m: 100_000,
                filed_s: 2,
                dec_kind: 0,
                dec_val: 0,
                book: Some((100_000, 2)),
                outcome_tag: 1,
                delta: None,
                missing_keys: &[],
            },
            FactBuild {
                concept: "us-gaap:Revenues",
                ctx: "c_dur",
                period_kind: 2,
                p1: "2026-01-01",
                p2: "2026-12-31",
                unit: "USD",
                filed_m: 5_000,
                filed_s: 0,
                dec_kind: 1,
                dec_val: -3,
                book: Some((500_400, 2)),
                outcome_tag: 2,
                delta: Some((-400, 2)),
                missing_keys: &[],
            },
            FactBuild {
                concept: "us-gaap:Assets",
                ctx: "c_inst",
                period_kind: 1,
                p1: "2026-12-31",
                p2: "",
                unit: "USD",
                filed_m: 9_000,
                filed_s: 0,
                dec_kind: 1,
                dec_val: -3,
                book: Some((960_000, 2)),
                outcome_tag: 3,
                delta: Some((-60_000, 2)),
                missing_keys: &[],
            },
            FactBuild {
                concept: "acme:CustomMetric",
                ctx: "c_dur",
                period_kind: 2,
                p1: "2026-01-01",
                p2: "2026-12-31",
                unit: "USD",
                filed_m: 77,
                filed_s: 0,
                dec_kind: 1,
                dec_val: 0,
                book: None,
                outcome_tag: 4,
                delta: None,
                missing_keys: &[],
            },
            FactBuild {
                concept: "us-gaap:Goodwill",
                ctx: "c_inst",
                period_kind: 1,
                p1: "2026-12-31",
                p2: "",
                unit: "USD",
                filed_m: 100,
                filed_s: 0,
                dec_kind: 1,
                dec_val: 0,
                book: None,
                outcome_tag: 5,
                delta: None,
                missing_keys: &["bs.goodwill"],
            },
        ]
    };
    let facts = mk_facts();
    let (cert_bytes, cert_digest) = build_cert(&CertBuild {
        format_tag: 1,
        format_str: "xbrl_2_1",
        filing_bytes: xbrl_bytes,
        embed_filing: true,
        include_csv_layout: false,
        unreadable: &[],
        known_ats: &[42],
        facts: &facts,
        rows: &rows,
        missing_rows_indices: &[3],
        rules: &rules,
        counts: [5, 4, 1, 1, 1, 1, 1],
    });
    let cert_path = write(&dir, "xbrl.cert", &cert_bytes);
    let out = run(&[
        "filing-tieout",
        cert_path.to_str().unwrap(),
        "--expect",
        &hex(&cert_digest),
        "--json",
    ]);
    let json = tieout_success(&out);
    assert!(
        json.contains("\"verification_scope\":\"filing_bytes_and_arithmetic\""),
        "{json}"
    );
    assert!(json.contains("\"filing_bytes_checked\":true"), "{json}");
    assert!(json.contains("\"book_known_ats\":[42]"), "{json}");
    assert!(json.contains("\"agrees\":1"), "{json}");
    assert!(json.contains("\"agrees_after_rounding\":1"), "{json}");
    assert!(json.contains("\"differs\":1"), "{json}");
    assert!(json.contains("\"not_mapped\":1"), "{json}");
    assert!(json.contains("\"no_certified_row\":1"), "{json}");
    assert!(json.contains("\"missing_filed_rows\":1"), "{json}");

    // 2. Arithmetic-only certificate discloses its scope honestly; `--require-filing-bytes`
    //    refuses it (exit 8), while supplying `--filing <bytes>` upgrades verification to
    //    `filing_bytes_and_arithmetic`.
    let (arith_bytes, arith_digest) = build_cert(&CertBuild {
        format_tag: 1,
        format_str: "xbrl_2_1",
        filing_bytes: xbrl_bytes,
        embed_filing: false,
        include_csv_layout: false,
        unreadable: &[],
        known_ats: &[42],
        facts: &facts,
        rows: &rows,
        missing_rows_indices: &[3],
        rules: &rules,
        counts: [5, 4, 1, 1, 1, 1, 1],
    });
    let arith_path = write(&dir, "arith.cert", &arith_bytes);
    let filing_path = write(&dir, "filing.xml", xbrl_bytes);
    let arith_json = tieout_success(&run(&[
        "filing-tieout",
        arith_path.to_str().unwrap(),
        "--expect",
        &hex(&arith_digest),
        "--json",
    ]));
    assert!(
        arith_json.contains("\"verification_scope\":\"arithmetic_only\""),
        "{arith_json}"
    );
    assert!(
        arith_json.contains("\"filing_bytes_checked\":false"),
        "{arith_json}"
    );

    let req_fail = run(&[
        "filing-tieout",
        arith_path.to_str().unwrap(),
        "--require-filing-bytes",
        "--json",
    ]);
    assert_eq!(req_fail.status.code(), Some(8));

    let upgraded = tieout_success(&run(&[
        "filing-tieout",
        arith_path.to_str().unwrap(),
        "--filing",
        filing_path.to_str().unwrap(),
        "--require-filing-bytes",
        "--json",
    ]));
    assert!(
        upgraded.contains("\"verification_scope\":\"filing_bytes_and_arithmetic\""),
        "{upgraded}"
    );
    assert!(
        upgraded.contains("\"filing_bytes_checked\":true"),
        "{upgraded}"
    );

    // 3. Inline XBRL (`scale="3"`, `sign="-"`, `<ix:exclude>`) and declared CSV verify offline.
    let ixbrl_bytes = br#"<html xmlns:ix="http://www.xbrl.org/2013/inlineXBRL" xmlns:xbrli="http://www.xbrl.org/2003/instance" xmlns:iso4217="http://www.xbrl.org/2003/iso4217"><ix:header><ix:resources><xbrli:context id="c1"><xbrli:entity><xbrli:identifier scheme="CIK">1</xbrli:identifier></xbrli:entity><xbrli:period><xbrli:startDate>2026-01-01</xbrli:startDate><xbrli:endDate>2026-12-31</xbrli:endDate></xbrli:period></xbrli:context><xbrli:unit id="u"><xbrli:measure>iso4217:USD</xbrli:measure></xbrli:unit></ix:resources></ix:header><body>(<ix:nonFraction name="acme:Loss" contextRef="c1" unitRef="u" decimals="-3" scale="3" sign="-"><span>1,250.5</span><ix:exclude> note 2</ix:exclude></ix:nonFraction>)</body></html>"#;
    let ix_rows = [RowBuild {
        key: "is.loss",
        label: "Operating loss",
        period_kind: 2,
        p1: "2026-01-01",
        p2: "2026-12-31",
        unit: "USD",
        m: -125_050_000,
        s: 2,
        known_at: 77,
    }];
    let ix_rules = [RuleBuild {
        concept: "acme:Loss",
        unit: Some("USD"),
        target_kind: 1,
        terms: &[(1, "is.loss")],
    }];
    let ix_facts = [FactBuild {
        concept: "acme:Loss",
        ctx: "c1",
        period_kind: 2,
        p1: "2026-01-01",
        p2: "2026-12-31",
        unit: "USD",
        filed_m: -1_250_500,
        filed_s: 0,
        dec_kind: 1,
        dec_val: -3,
        book: Some((-125_050_000, 2)),
        outcome_tag: 1,
        delta: None,
        missing_keys: &[],
    }];
    let (ix_cert, _) = build_cert(&CertBuild {
        format_tag: 2,
        format_str: "inline_xbrl",
        filing_bytes: ixbrl_bytes,
        embed_filing: true,
        include_csv_layout: false,
        unreadable: &[],
        known_ats: &[77],
        facts: &ix_facts,
        rows: &ix_rows,
        missing_rows_indices: &[],
        rules: &ix_rules,
        counts: [1, 1, 1, 0, 0, 0, 0],
    });
    let ix_path = write(&dir, "ixbrl.cert", &ix_cert);
    let ix_json = tieout_success(&run(&[
        "filing-tieout",
        ix_path.to_str().unwrap(),
        "--json",
    ]));
    assert!(ix_json.contains("\"format\":\"inline_xbrl\""), "{ix_json}");
    assert!(ix_json.contains("\"agrees\":1"), "{ix_json}");

    let csv_bytes =
        b"concept,period,unit,value,decimals\nus-gaap:Cash,2026-12-31,USD,1000.00,INF\n";
    let csv_rows = [RowBuild {
        key: "bs.cash",
        label: "Cash",
        period_kind: 1,
        p1: "2026-12-31",
        p2: "",
        unit: "USD",
        m: 100_000,
        s: 2,
        known_at: 88,
    }];
    let csv_rules = [RuleBuild {
        concept: "us-gaap:Cash",
        unit: Some("USD"),
        target_kind: 1,
        terms: &[(1, "bs.cash")],
    }];
    let csv_facts = [FactBuild {
        concept: "us-gaap:Cash",
        ctx: "csv_ctx_000001",
        period_kind: 1,
        p1: "2026-12-31",
        p2: "",
        unit: "USD",
        filed_m: 100_000,
        filed_s: 2,
        dec_kind: 0,
        dec_val: 0,
        book: Some((100_000, 2)),
        outcome_tag: 1,
        delta: None,
        missing_keys: &[],
    }];
    let (csv_cert, _) = build_cert(&CertBuild {
        format_tag: 3,
        format_str: "csv_declared",
        filing_bytes: csv_bytes,
        embed_filing: true,
        include_csv_layout: true,
        unreadable: &[],
        known_ats: &[88],
        facts: &csv_facts,
        rows: &csv_rows,
        missing_rows_indices: &[],
        rules: &csv_rules,
        counts: [1, 1, 1, 0, 0, 0, 0],
    });
    let csv_path = write(&dir, "csv.cert", &csv_cert);
    let csv_json = tieout_success(&run(&[
        "filing-tieout",
        csv_path.to_str().unwrap(),
        "--json",
    ]));
    assert!(
        csv_json.contains("\"format\":\"csv_declared\""),
        "{csv_json}"
    );

    // 4. Planted negatives: every tamper MUST fail with exit 8!
    // 4a. One-digit tamper in the filing bytes supplied via `--filing`.
    let tampered_xml = String::from_utf8(xbrl_bytes.to_vec())
        .unwrap()
        .replace(">1000.00<", ">1001.00<");
    let tampered_xml_path = write(&dir, "tampered.xml", tampered_xml.as_bytes());
    let fail_bytes = run(&[
        "filing-tieout",
        arith_path.to_str().unwrap(),
        "--filing",
        tampered_xml_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(fail_bytes.status.code(), Some(8));
    assert!(
        String::from_utf8_lossy(&fail_bytes.stdout).contains("filing_doc_commit"),
        "{}",
        String::from_utf8_lossy(&fail_bytes.stdout)
    );

    // 4b. Forged `Agrees` where Assets (9000 vs 9600 at decimals=-3) actually differs.
    let mut forged_facts = mk_facts();
    forged_facts[2].outcome_tag = 1;
    forged_facts[2].delta = None;
    let (forged_agree, _) = build_cert(&CertBuild {
        format_tag: 1,
        format_str: "xbrl_2_1",
        filing_bytes: xbrl_bytes,
        embed_filing: true,
        include_csv_layout: false,
        unreadable: &[],
        known_ats: &[42],
        facts: &forged_facts,
        rows: &rows,
        missing_rows_indices: &[3],
        rules: &rules,
        counts: [5, 4, 2, 1, 0, 1, 1],
    });
    let forged_agree_path = write(&dir, "forged-agree.cert", &forged_agree);
    let fail_agree = run(&[
        "filing-tieout",
        forged_agree_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(fail_agree.status.code(), Some(8));
    assert!(
        String::from_utf8_lossy(&fail_agree.stdout).contains("tieout_arithmetic"),
        "{}",
        String::from_utf8_lossy(&fail_agree.stdout)
    );

    // 4c. Dropped `missing_filed_rows` (hiding omitted `bs.debt`).
    let (dropped_row, _) = build_cert(&CertBuild {
        format_tag: 1,
        format_str: "xbrl_2_1",
        filing_bytes: xbrl_bytes,
        embed_filing: true,
        include_csv_layout: false,
        unreadable: &[],
        known_ats: &[42],
        facts: &facts,
        rows: &rows,
        missing_rows_indices: &[],
        rules: &rules,
        counts: [5, 4, 1, 1, 1, 1, 1],
    });
    let dropped_row_path = write(&dir, "dropped-row.cert", &dropped_row);
    let fail_drop = run(&[
        "filing-tieout",
        dropped_row_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(fail_drop.status.code(), Some(8));
    assert!(
        String::from_utf8_lossy(&fail_drop.stdout).contains("tieout_coverage"),
        "{}",
        String::from_utf8_lossy(&fail_drop.stdout)
    );

    // 4d. Swapped period in claimed fact vs actual filing bytes.
    let mut swapped_facts = mk_facts();
    swapped_facts[0].p1 = "2025-12-31";
    let (swapped_period, _) = build_cert(&CertBuild {
        format_tag: 1,
        format_str: "xbrl_2_1",
        filing_bytes: xbrl_bytes,
        embed_filing: true,
        include_csv_layout: false,
        unreadable: &[],
        known_ats: &[42],
        facts: &swapped_facts,
        rows: &rows,
        missing_rows_indices: &[3],
        rules: &rules,
        counts: [5, 4, 1, 1, 1, 1, 1],
    });
    let swapped_path = write(&dir, "swapped-period.cert", &swapped_period);
    let fail_swap = run(&["filing-tieout", swapped_path.to_str().unwrap(), "--json"]);
    assert_eq!(fail_swap.status.code(), Some(8));
    assert!(
        String::from_utf8_lossy(&fail_swap.stdout).contains("filing_bytes_replay"),
        "{}",
        String::from_utf8_lossy(&fail_swap.stdout)
    );

    // 4e. Wrong `--expect` certificate digest.
    let fail_expect = run(&[
        "filing-tieout",
        cert_path.to_str().unwrap(),
        "--expect",
        &hex(&[0xFF; 32]),
        "--json",
    ]);
    assert_eq!(fail_expect.status.code(), Some(8));
    assert!(
        String::from_utf8_lossy(&fail_expect.stdout).contains("expected_certificate_digest"),
        "{}",
        String::from_utf8_lossy(&fail_expect.stdout)
    );

    // 4f. A certificate has to name the very facts its filing leaves
    //     unreadable: the right number of them is not enough.
    let odd_filing = std::str::from_utf8(ixbrl_bytes).unwrap().replace(
        "</body>",
        r#"<ix:nonFraction name="acme:Odd" contextRef="c1" unitRef="u" decimals="0" format="ixt:num-wan">5</ix:nonFraction></body>"#,
    );
    let (line, column) = place_of(odd_filing.as_bytes(), "acme:Odd");
    for (label, named, exit) in [
        ("odd", ("acme:Odd", line, column), 0),
        ("odd-renamed", ("acme:Other", line, column), 8),
        ("odd-moved", ("acme:Odd", line, column + 1), 8),
    ] {
        let (certificate, _) = build_cert(&CertBuild {
            format_tag: 2,
            format_str: "inline_xbrl",
            filing_bytes: odd_filing.as_bytes(),
            embed_filing: true,
            include_csv_layout: false,
            unreadable: &[named],
            known_ats: &[77],
            facts: &ix_facts,
            rows: &ix_rows,
            missing_rows_indices: &[],
            rules: &ix_rules,
            counts: [1, 1, 1, 0, 0, 0, 0],
        });
        let path = write(&dir, &format!("{label}.cert"), &certificate);
        let out = run(&["filing-tieout", path.to_str().unwrap(), "--json"]);
        let said = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(exit), "{label}: {said}");
        assert_eq!(said.contains("filing_bytes_replay"), exit == 8, "{said}");
    }
}

/// Check one report of a frozen book with the book's key and the signed
/// receipt, for a recipient who expects the certificate `expected`.
fn run_report(fixture: &str, name: &str, bundle: &[u8], expected: &str) -> Output {
    let dir = directory(name);
    let bundle = write(&dir, "report.fab", bundle);
    let receipt = vector_of(fixture, &format!("{name}_receipt"));
    let receipt = write(&dir, "report.receipt", &receipt);
    run(&[
        "report",
        bundle.to_str().unwrap(),
        "--key",
        hex_of(fixture, "key"),
        "--receipt",
        receipt.to_str().unwrap(),
        "--expect",
        expected,
        "--json",
    ])
}

/// The statement verifies offline and prints these amounts, in cents, for the
/// lines in the book's own currency. It answers for nothing but itself: another
/// expected certificate, a changed byte and a missing byte are each refused.
fn assert_statement_verifies(fixture: &str, name: &str, mode: &str, lines: &[(&str, &str)]) {
    let bundle = vector_of(fixture, &format!("{name}_bundle"));
    let expected = hex_of(fixture, &format!("{name}_certificate"));
    let output = run_report(fixture, name, &bundle, expected);
    let said = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    assert_eq!(output.status.code(), Some(0), "{name}: {said}");
    assert!(output.stderr.is_empty(), "{name}");
    assert!(said.contains("\"verdict\":\"verified\""), "{name}: {said}");
    assert!(
        said.contains(&format!("\"report_mode\":\"{mode}\"")),
        "{name}: {said}"
    );
    for (code, cents) in lines {
        let printed = said
            .split("\"check\":\"statement_line\"")
            .skip(1)
            .find(|line| {
                line.contains(&format!("\"code\":\"{code}\"")) && line.contains("\"unit\":0,")
            })
            .unwrap_or_else(|| panic!("{name} prints no line {code}: {said}"));
        assert!(
            printed.contains(&format!("\"amounts\":[\"{cents}\"]")),
            "{name} {code}: {printed}"
        );
    }

    let mut changed = bundle.clone();
    changed[bundle.len() / 2] ^= 1;
    let other = "0".repeat(64);
    for (what, bundle, expected) in [
        ("another certificate", bundle.as_slice(), other.as_str()),
        ("a changed byte", changed.as_slice(), expected),
        ("a missing byte", &bundle[..bundle.len() - 1], expected),
    ] {
        let output = run_report(fixture, name, bundle, expected);
        let said = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(8), "{name}, {what}: {said}");
        assert!(
            said.contains("\"verdict\":\"failed\""),
            "{name}, {what}: {said}"
        );
    }
}

/// The book sold for 100.00 EUR at 1.10 and for 30.00 EUR at 1.20. An older
/// program had recorded the second sale without a rate, and it was replaced.
/// The book also bought 10 shares for 50.00 USD and counts hours. Its statement
/// in dollars takes the replaced sale once and leaves the quantities out.
#[test]
fn a_functional_statement_with_a_share_lot_and_a_repaired_entry_verifies_offline() {
    assert_statement_verifies(
        FOREIGN_MONEY,
        "position",
        "functional_statement",
        &[
            ("assets", "14600"),
            ("liabilities", "0"),
            ("unclosed_revenue", "14600"),
            ("liabilities_and_equity", "14600"),
        ],
    );
}

/// The company places its accounts by role. When the first statement was
/// certified, account 1250 held no role and its 10.00 USD stood on the line for
/// other assets. The role `receivable` was assigned after it, and the second
/// statement shows the account among the receivables. The journal in both
/// bundles holds that role change.
#[test]
fn a_statement_by_role_verifies_offline_against_the_roles_at_its_sequence() {
    for (name, receivable, other) in [
        ("before_the_role", "9000", "1000"),
        ("after_the_role", "10000", "0"),
    ] {
        assert_statement_verifies(
            COMPANY_LAYOUT,
            name,
            "custom_statement",
            &[
                ("cash", "20000"),
                ("accounts_receivable", receivable),
                ("other_assets", other),
                ("total_assets", "30000"),
            ],
        );
    }
}

/// Accumulated depreciation was opened as a debit account, as the older chart
/// templates did. Its side was corrected between the two statements, and the
/// first 100.00 USD of depreciation posted after that. The verifier replays the
/// correction with the other schema changes; the change itself moves no amount.
#[test]
fn a_book_with_a_corrected_account_side_verifies_offline() {
    for (name, assets, expense) in [
        ("before_the_side", "150000", "0"),
        ("after_the_side", "140000", "10000"),
    ] {
        assert_statement_verifies(
            CORRECTED_SIDE,
            name,
            "stock",
            &[
                ("assets", assets),
                ("liabilities", "0"),
                ("equity", "150000"),
                ("unclosed_expense", expense),
                ("liabilities_and_equity", assets),
            ],
        );
    }
}
