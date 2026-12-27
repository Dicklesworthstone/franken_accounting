//! Privilege-safe scenario production and offline recipient verification
//! (`fa-aqt6`, plan §9.6, §13.2–§13.3, §15.2).
//!
//! Exercises the real `fa` binary and standalone dependency-free `fa-verify`
//! binary (with no producer book or host state reachable) across:
//! - explicit claim strength gating (`conditional_arithmetic` required;
//!   stronger claims and unsupported policy/method pairings refused before
//!   reading protected bytes),
//! - privacy/sentinel absence across serialized bytes, decoded reports,
//!   privilege manifests, and diagnostics, plus two-book withheld-field
//!   indistinguishability, authorized-amount sensitivity, and recipient
//!   isolation,
//! - adversarial swaps of request, fork, policy, assumption, withheld
//!   premise, chunk-0 unredaction, and internally rehashed schedule outputs.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::*;

struct BuiltScenarioBook {
    dir: PathBuf,
    book: PathBuf,
    assumption_oid: String,
    full_withhold_oid: String,
    checkpoint_oid: String,
    sentinels: Vec<String>,
}

fn make_padded_chunk(sentinel: &str, disclosed_chunk1: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(4096 + disclosed_chunk1.len());
    bytes.extend_from_slice(sentinel.as_bytes());
    bytes.resize(4096, b'X');
    bytes.extend_from_slice(disclosed_chunk1.as_bytes());
    bytes
}

fn write_bytes(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write fixture bytes");
    path.display().to_string()
}

fn build_book(
    tag: &str,
    amount_usd: &str,
    sentinel_tag: &str,
    dimensioned: bool,
) -> std::io::Result<BuiltScenarioBook> {
    let dir = tmp(tag)?;
    let book = dir.join("book");
    let run = |args: &[&str]| {
        let mut full = args.to_vec();
        full.push("--json");
        let (code, out, err) = fa(Some(&book), &full);
        assert_eq!(
            code, 0,
            "setup {args:?} failed:\nstdout={out}\nstderr={err}"
        );
        out
    };

    let s_assump = format!("SENTINEL-ASSUMP-{sentinel_tag}-PRIVILEGED-CHUNK0");
    let s_bank = format!("SENTINEL-BANKSTMT-{sentinel_tag}-ACCT-99887766");
    let s_plan_desc = format!("SENTINEL-PLANDESC-{sentinel_tag}-COUNSEL-MEMO");
    let s_adjacent_memo = format!("SENTINEL-ADJACENT-TRUNK-{sentinel_tag}-EXEC-BONUS");
    let s_full_withhold = format!("SENTINEL-FULLWITHHOLD-{sentinel_tag}-WORKPRODUCT");

    run(&["book", "create", "--name", "Litigation Damages Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
            {"code":"5900","name":"Executive Bonus Private","type":"Expense","unit":"USD"}
        ]}"#,
    );
    run(&["chart", "import", &chart]);
    run(&["period", "create", "--fiscal-year", "2026"]);
    run(&["period", "open", "FY2026-P03"]);

    if dimensioned {
        run(&[
            "dimension",
            "add",
            "cost_center",
            "CC-LIT",
            "--name",
            "Litigation Unit",
        ]);
    }

    // 1. Multi-chunk assumption document (chunk 0 privileged, chunk 1 disclosed).
    let assump_path = write_bytes(
        &dir,
        "assumption.txt",
        &make_padded_chunk(
            &s_assump,
            "DISCLOSED-METHODOLOGY: damages schedule model v2",
        ),
    );
    let assumption_oid = text(
        &doc(&run(&[
            "document",
            "add",
            &assump_path,
            "--kind",
            "Memo",
            "--grade",
            "HumanUpload",
        ])),
        "oid",
    )
    .to_string();

    // 2. Full-withhold secondary assumption document.
    let fw_path = write_bytes(
        &dir,
        "counsel_workproduct.txt",
        &make_padded_chunk(&s_full_withhold, "SENSITIVE-SECOND-CHUNK-WITHHELD-IN-FULL"),
    );
    let full_withhold_oid = text(
        &doc(&run(&[
            "document",
            "add",
            &fw_path,
            "--kind",
            "Memo",
            "--grade",
            "HumanUpload",
        ])),
        "oid",
    )
    .to_string();

    // 3. Governed BankStatement evidence document (chunk 0 privileged by contract 1).
    let bank_path = write_bytes(
        &dir,
        "statement.txt",
        &make_padded_chunk(&s_bank, "DISCLOSED-BANK-SUMMARY: posted inflows"),
    );
    let bank_oid = text(
        &doc(&run(&[
            "document",
            "add",
            &bank_path,
            "--kind",
            "BankStatement",
            "--grade",
            "HumanUpload",
        ])),
        "oid",
    )
    .to_string();

    // Derive the governed view before the checkpoint. Package production
    // must still work without the capability to read the original bytes.
    let (status, out, err) = fa(Some(&book), &["document", "read", &bank_oid, "--json"]);
    assert_eq!(status, 3);
    assert!(!out.contains(&s_bank) && !err.contains(&s_bank));
    let refusal = doc(&out);
    assert_eq!(text(&refusal, "refusal_id"), "FA-REF-142");
    let catalog = fa_registry::refusal_catalog::RefusalCatalog::embedded().unwrap();
    let template = &catalog.by_code("FA-REF-142").unwrap().fix;
    assert_eq!(text(&refusal, "fix"), template.replace("{oid}", &bank_oid));
    assert!(text(&refusal, "fix").contains(&format!("fa document redact {bank_oid} --json")));
    let view = doc(&run(&[
        "document",
        "redact",
        &bank_oid,
        "--grant",
        "privileged",
    ]));
    assert_eq!(text(&view, "oid"), bank_oid);
    assert_eq!(int(&view, "contract"), Some(1));

    // 4. Unrelated private trunk posting on account 5900 (MUST NOT leak into package!).
    let adj_intent = write(
        &dir,
        "adjacent.json",
        &format!(
            r#"{{"effective_date":"2026-03-01","idempotency_key":"adj-private-1","description":"{s_adjacent_memo}","evidence":["{bank_oid}"],"legs":[{{"side":"debit","account":"5900","amount":"9999.00 USD"}},{{"side":"credit","account":"1000","amount":"9999.00 USD"}}]}}"#,
        ),
    );
    run(&["post", "--intent", &adj_intent]);

    // 5. Affected trunk baseline posting on 1000/4000.
    let base_intent = write(
        &dir,
        "baseline.json",
        &format!(
            r#"{{"effective_date":"2026-03-02","idempotency_key":"trunk-base-1","description":"Baseline revenue","evidence":["{bank_oid}"],"legs":[{{"side":"debit","account":"1000","amount":"100.00 USD"}},{{"side":"credit","account":"4000","amount":"100.00 USD"}}]}}"#,
        ),
    );
    run(&["post", "--intent", &base_intent]);

    // 6. Fork scenario with both assumption documents.
    run(&[
        "scenario",
        "fork",
        "but-for-breach",
        "--from",
        "2026-03-10",
        "--evidence",
        &assumption_oid,
        "--evidence",
        &full_withhold_oid,
    ]);

    // 7. Run counterfactual Plan with planted secret description and BankStatement citation.
    let dims_json = if dimensioned {
        r#","dimensions":{"cost_center":"CC-LIT"}"#
    } else {
        ""
    };
    let plan_intent = write(
        &dir,
        "assumed.json",
        &format!(
            r#"{{"effective_date":"2026-03-15","idempotency_key":"but-for-1","description":"{s_plan_desc}","evidence":["{bank_oid}"],"legs":[{{"side":"debit","account":"1000","amount":"{amount_usd} USD"{dims_json}}},{{"side":"credit","account":"4000","amount":"{amount_usd} USD"{dims_json}}}]}}"#,
        ),
    );
    run(&[
        "scenario",
        "run",
        "but-for-breach",
        "--intent",
        &plan_intent,
    ]);

    // 8. Publish signed TransparencyCheckpoint covering Open + Plan.
    let cp = doc(&run(&["checkpoint", "create", "--grant", "witness"]));
    let checkpoint_oid = text(&cp, "oid").to_string();

    Ok(BuiltScenarioBook {
        dir,
        book,
        assumption_oid,
        full_withhold_oid,
        checkpoint_oid,
        sentinels: vec![
            s_assump,
            s_bank,
            s_plan_desc,
            s_adjacent_memo,
            s_full_withhold,
        ],
    })
}

fn run_fa_verify_bin(workdir: &Path, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
        .current_dir(workdir)
        .args(args)
        .output()
        .expect("run standalone fa-verify binary");
    (
        output.status.code().expect("fa-verify exit code"),
        String::from_utf8(output.stdout).expect("UTF-8 stdout"),
        String::from_utf8(output.stderr).expect("UTF-8 stderr"),
    )
}

/// Digests are written as runs of at least this many hex digits.
const DIGEST_RUN: usize = 16;

/// Whether `needle` occurs in `bytes`. A needle made only of hex digits,
/// such as the private account code `5900`, also turns up by chance inside
/// the hex digests that manifests and CLI output carry, so such a match
/// counts only where the run of hex digits around it is shorter than a
/// digest. A leaked code stands between quotes, or after its length prefix,
/// and counts. A hex-only needle as long as a digest run could never count,
/// so it is refused rather than silently passed.
fn leaks(bytes: &[u8], needle: &[u8]) -> bool {
    let hex_only = needle.iter().all(u8::is_ascii_hexdigit);
    assert!(
        !hex_only || needle.len() < DIGEST_RUN,
        "a hex-only sentinel of {} digits is never found outside a digest run; this check cannot judge it",
        needle.len()
    );
    bytes
        .windows(needle.len())
        .enumerate()
        .any(|(at, w)| w == needle && (!hex_only || hex_run(bytes, at, needle.len()) < DIGEST_RUN))
}

/// The length of the run of hex digits that holds `bytes[at..at + len]`.
fn hex_run(bytes: &[u8], at: usize, len: usize) -> usize {
    let before = bytes[..at]
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_hexdigit())
        .count();
    let after = bytes[at + len..]
        .iter()
        .take_while(|b| b.is_ascii_hexdigit())
        .count();
    before + len + after
}

fn assert_no_sentinels(haystack_name: &str, bytes: &[u8], sentinels: &[String]) {
    for (index, sentinel) in sentinels.iter().enumerate() {
        assert!(
            !leaks(bytes, sentinel.as_bytes()),
            "PRIVACY LEAK: concealed sentinel {index} of {} detected in {haystack_name} (subject redacted in diagnostic)",
            sentinels.len()
        );
    }
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex byte"))
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The private account code `5900` is all hex digits. Inside a digest it
/// is chance, not a leak; as a value, in text or in binary, it is a leak.
#[test]
fn a_hex_only_needle_inside_a_digest_is_not_a_leak() {
    let code = b"5900".as_slice();
    let digest = format!(
        "{{\"digest\":\"{}5900{}\"}}",
        "ab".repeat(20),
        "cd".repeat(10)
    );
    assert!(!leaks(digest.as_bytes(), code), "inside a digest");
    assert!(leaks(br#"{"account":"5900"}"#, code), "as a JSON value");
    let mut binary = vec![0x04, 0x00, 0x00, 0x00];
    binary.extend_from_slice(code);
    binary.extend_from_slice(&[0x17, 0x00, 0x00, 0x00]);
    assert!(leaks(&binary, code), "after its length prefix");
    let sentinel = b"SENTINEL-BANKSTMT-A-ACCT-99887766".as_slice();
    let hidden = [b"deadbeef".as_slice(), sentinel, b"cafef00d"].concat();
    assert!(leaks(&hidden, sentinel), "another needle matches anywhere");

    // The boundary: a run one digit shorter than a digest is a leak, a run
    // of a digest's length is not.
    let run = |len: usize| format!("\"{}5900\"", "a".repeat(len - 4));
    assert!(leaks(run(DIGEST_RUN - 1).as_bytes(), code), "15 hex digits");
    assert!(!leaks(run(DIGEST_RUN).as_bytes(), code), "16 hex digits");
    // A short hex neighbour does not make a digest.
    assert!(leaks(br#"{"x":"5900ab"}"#, code), "beside two hex digits");
    // Uppercase hex is a digest too.
    let upper = format!("\"{}5900{}\"", "AB".repeat(8), "CD".repeat(8));
    assert!(!leaks(upper.as_bytes(), code), "inside an uppercase digest");
    // At either end of the bytes.
    assert!(leaks(code, code), "the whole input");
    assert!(leaks(b"5900\"}", code), "at the start");
    assert!(leaks(b"{\"a\":5900", code), "at the end");
    let edge = format!("5900{}", "ef".repeat(8));
    assert!(
        !leaks(edge.as_bytes(), code),
        "a digest that starts the input"
    );
    let edge = format!("{}5900", "ef".repeat(8));
    assert!(
        !leaks(edge.as_bytes(), code),
        "a digest that ends the input"
    );
}

/// A hex-only sentinel as long as a digest run is refused: the matcher
/// would otherwise pass it whatever the bytes hold.
#[test]
#[should_panic(expected = "this check cannot judge it")]
fn a_hex_only_sentinel_as_long_as_a_digest_is_refused() {
    leaks(b"anything", "0123456789abcdef".as_bytes());
}

#[test]
fn privileged_schedule_replays_only_at_declared_strength() -> std::io::Result<()> {
    let fixture = build_book("scen-prod-strength", "500.00", "STRENGTH", true)?;

    // 1. Omitting --claim under a redacting policy MUST refuse (never silently downgrade).
    let (code, out, _err) = fa(
        Some(&fixture.book),
        &[
            "bundle",
            "produce",
            "--scope",
            "scenario:but-for-breach",
            "--redaction",
            "privileged-v2",
            "--period",
            "FY2026-P03",
            "--json",
        ],
    );
    assert_eq!(code, 3, "omitted claim must refuse FA-REF-126: {out}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-126");
    assert!(
        text(&doc(&out), "fix").contains("--claim conditional-arithmetic"),
        "fix must name explicit conditional-arithmetic selection: {out}"
    );

    // 2. Requesting stronger claims (native-replay / full-prefix-replay) MUST refuse.
    for stronger in ["native-replay", "full-prefix-replay"] {
        let (code, out, _err) = fa(
            Some(&fixture.book),
            &[
                "bundle",
                "produce",
                "--scope",
                "scenario:but-for-breach",
                "--redaction",
                "privileged-v2",
                "--period",
                "FY2026-P03",
                "--claim",
                stronger,
                "--json",
            ],
        );
        assert_eq!(
            code, 3,
            "stronger claim `{stronger}` must refuse under privileged-v2: {out}"
        );
        assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-126");
    }

    // 3. Unknown redaction policy MUST refuse (never falls back to unredacted scenario).
    let (code, out, _err) = fa(
        Some(&fixture.book),
        &[
            "bundle",
            "produce",
            "--scope",
            "scenario:but-for-breach",
            "--redaction",
            "unknown-policy-v99",
            "--period",
            "FY2026-P03",
            "--claim",
            "conditional-arithmetic",
            "--json",
        ],
    );
    assert_eq!(code, 3, "unknown redaction policy must refuse: {out}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-126");

    // 4. Unsupported redaction/method pairing (dimensioned scenario under privileged-v1)
    //    MUST refuse before reading protected bytes.
    let (code, out, _err) = fa(
        Some(&fixture.book),
        &[
            "bundle",
            "produce",
            "--scope",
            "scenario:but-for-breach",
            "--redaction",
            "privileged-v1",
            "--period",
            "FY2026-P03",
            "--claim",
            "conditional-arithmetic",
            "--json",
        ],
    );
    assert_eq!(
        code, 3,
        "dimensioned scenario under privileged-v1 must refuse: {out}"
    );
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-126");

    // 5. Conflicting selectors refuse with usage exit 2 before opening the book.
    let (code, out, _err) = fa(
        Some(&fixture.book),
        &[
            "bundle",
            "produce",
            "--scope",
            "scenario:but-for-breach",
            "--redaction",
            "privileged-v2",
            "--period",
            "FY2026-P03",
            "--claim",
            "conditional-arithmetic",
            "--inline-documents",
            "--json",
        ],
    );
    assert_eq!(
        code, 2,
        "conflicting --inline-documents must be usage 2: {out}"
    );

    // 6. Explicit conditional-arithmetic production under privileged-v2 succeeds.
    let pkg_file = fixture.dir.join("pkg.fab");
    let receipt_file = fixture.dir.join("pkg.receipt");
    let req_file = fixture.dir.join("pkg.req");
    let manifest_file = fixture.dir.join("pkg.manifest.json");
    let (code, out, err) = fa(
        Some(&fixture.book),
        &[
            "bundle",
            "produce",
            "--scope",
            "scenario:but-for-breach",
            "--redaction",
            "privileged-v2",
            "--period",
            "FY2026-P03",
            "--claim",
            "conditional-arithmetic",
            "--recipient",
            "opposing-counsel-1",
            "--withhold",
            &fixture.full_withhold_oid,
            "--state",
            &fixture.checkpoint_oid,
            "--out",
            &pkg_file.display().to_string(),
            "--receipt-out",
            &receipt_file.display().to_string(),
            "--request-out",
            &req_file.display().to_string(),
            "--privilege-manifest-out",
            &manifest_file.display().to_string(),
            "--json",
        ],
    );
    assert_eq!(code, 0, "produce failed:\nstdout={out}\nstderr={err}");
    let produced = doc(&out);
    assert_eq!(text(&produced, "scope"), "scenario:but-for-breach");
    assert_eq!(text(&produced, "policy_name"), "privileged-v2");
    assert_eq!(int(&produced, "policy_version"), Some(2));
    assert_eq!(text(&produced, "claim"), "conditional_arithmetic");
    assert_eq!(
        text(&produced, "method"),
        "native-original-additive-dimensioned:v1"
    );
    assert_eq!(text(&produced, "recipient"), "opposing-counsel-1");
    let pubkey = text(&produced, "checkpoint_public_key").to_string();
    let req_digest = text(&produced, "request_digest").to_string();
    let report_digest = text(&produced, "report_digest").to_string();

    // 7. Standalone offline fa-verify in a fresh recipient-only directory
    //    (ZERO source book path, ZERO producer state, ZERO private keys).
    let recipient_dir = tmp("scen-prod-recipient")?;
    let r_pkg = recipient_dir.join("delivered.fab");
    let r_receipt = recipient_dir.join("delivered.receipt");
    let r_req = recipient_dir.join("independent.req");
    std::fs::copy(&pkg_file, &r_pkg)?;
    std::fs::copy(&receipt_file, &r_receipt)?;
    std::fs::copy(&req_file, &r_req)?;

    let (v_exit, v_out, v_err) = run_fa_verify_bin(
        &recipient_dir,
        &[
            "scenario",
            "delivered.fab",
            "--key",
            &pubkey,
            "--receipt",
            "delivered.receipt",
            "--package-request",
            "independent.req",
            "--expect-request",
            &req_digest,
            "--json",
        ],
    );
    assert_eq!(
        v_exit, 0,
        "standalone fa-verify must pass at conditional_arithmetic:\nstdout={v_out}\nstderr={v_err}"
    );
    assert!(
        v_out.contains("\"claim\":\"conditional_arithmetic\""),
        "{v_out}"
    );
    assert!(
        v_out.contains(
            "\"trunk_baseline_attestation\":\"producer_committed_subset_not_full_prefix_refold\""
        ),
        "{v_out}"
    );
    assert!(
        v_out.contains("\"historical_admission\":\"not_judged\""),
        "{v_out}"
    );
    assert!(
        v_out.contains("\"economic_truth\":\"not_judged\""),
        "{v_out}"
    );
    assert!(
        v_out.contains(&format!("\"report_digest\":\"{report_digest}\"")),
        "{v_out}"
    );
    assert!(v_out.contains("\"delta\":\"50000\""), "{v_out}");

    // 8. Independently compare canonical schedule output bytes against native
    //    `fa scenario diff` certificate output!
    let native_cert = fixture.dir.join("native.cert");
    let (nc_code, nc_out, nc_err) = fa(
        Some(&fixture.book),
        &[
            "scenario",
            "diff",
            "but-for-breach",
            "--period",
            "FY2026-P03",
            "--certificate-out",
            &native_cert.display().to_string(),
            "--json",
        ],
    );
    assert_eq!(nc_code, 0, "{nc_out}\n{nc_err}");
    let cert_decoded =
        fa::ScenarioDiffCertificate::decode(&std::fs::read(&native_cert)?).expect("decode cert");
    let key_bytes: [u8; 32] = decode_hex(&pubkey).try_into().unwrap();
    let expected_req =
        fa_verify::scenario_package::ScenarioPackageRequest::decode(&std::fs::read(&r_req)?)
            .expect("decode request");
    let verified = fa_verify::scenario_package::verify_scenario_package_expected(
        &std::fs::read(&r_pkg)?,
        &[key_bytes],
        None,
        Some(&std::fs::read(&r_receipt)?),
        &expected_req,
        None,
        None,
    )
    .expect("library verify");
    assert_eq!(
        verified.output.as_slice(),
        cert_decoded.output(),
        "recomputed conditional schedule output must match approved native schedule byte-for-byte"
    );

    // 9. Omitting --package-request MUST fail with usage exit 2 (the bundle can
    //    NEVER supply or select the recipient's expected request!).
    let (no_req_exit, no_req_out, _) = run_fa_verify_bin(
        &recipient_dir,
        &[
            "scenario",
            "delivered.fab",
            "--key",
            &pubkey,
            "--receipt",
            "delivered.receipt",
            "--json",
        ],
    );
    assert_eq!(
        no_req_exit, 2,
        "omitting --package-request must fail usage 2: {no_req_out}"
    );

    // 10. Attempting to pass the redacted package through full-prefix
    //     --scenario-request MUST fail (cannot replay at stronger claim!).
    let full_req_file = fixture.dir.join("full.question");
    let (fr_code, fr_out, _) = fa(
        Some(&fixture.book),
        &[
            "scenario",
            "diff",
            "but-for-breach",
            "--period",
            "FY2026-P03",
            "--request-out",
            &full_req_file.display().to_string(),
            "--json",
        ],
    );
    assert_eq!(fr_code, 0, "{fr_out}");
    std::fs::copy(&full_req_file, recipient_dir.join("full.question"))?;
    let (wrong_mode_exit, wrong_mode_out, _) = run_fa_verify_bin(
        &recipient_dir,
        &[
            "scenario",
            "delivered.fab",
            "--key",
            &pubkey,
            "--receipt",
            "delivered.receipt",
            "--scenario-request",
            "full.question",
            "--json",
        ],
    );
    assert_eq!(
        wrong_mode_exit, 8,
        "redacted package must fail full-prefix --scenario-request with exit 8: {wrong_mode_out}"
    );

    Ok(())
}

#[test]
fn redacted_sentinels_absent_from_all_recipient_bytes() -> std::io::Result<()> {
    // Pair 1: Book A vs Book B differ ONLY in withheld fields (assumption chunk 0,
    // BankStatement chunk 0, Plan description, adjacent private trunk entry, full-withheld doc).
    let book_a = build_book("scen-priv-a", "500.00", "ALPHA", false)?;
    let book_b = build_book("scen-priv-b", "500.00", "BETA", false)?;
    // Pair 2: Book C differs ONLY in an authorized amount (500.00 -> 750.00 USD).
    let book_c = build_book("scen-priv-c", "750.00", "ALPHA", false)?;

    let produce_for = |b: &BuiltScenarioBook, tag: &str, recipient: &str| {
        let pkg = b.dir.join(format!("{tag}.fab"));
        let receipt = b.dir.join(format!("{tag}.receipt"));
        let req = b.dir.join(format!("{tag}.req"));
        let manifest = b.dir.join(format!("{tag}.manifest.json"));
        let (code, out, err) = fa(
            Some(&b.book),
            &[
                "bundle",
                "produce",
                "--scope",
                "scenario:but-for-breach",
                "--redaction",
                "privileged-v2",
                "--period",
                "FY2026-P03",
                "--claim",
                "conditional-arithmetic",
                "--recipient",
                recipient,
                "--withhold",
                &b.full_withhold_oid,
                "--state",
                &b.checkpoint_oid,
                "--out",
                &pkg.display().to_string(),
                "--receipt-out",
                &receipt.display().to_string(),
                "--request-out",
                &req.display().to_string(),
                "--privilege-manifest-out",
                &manifest.display().to_string(),
                "--json",
            ],
        );
        assert_eq!(code, 0, "produce {tag} failed:\nstdout={out}\nstderr={err}");
        (doc(&out), out, err, pkg, receipt, req, manifest)
    };

    let (ev_a, out_a, err_a, pkg_a, rec_a, req_a, man_a) =
        produce_for(&book_a, "prod-a", "recipient-primary");
    let (ev_b, out_b, err_b, pkg_b, rec_b, req_b, man_b) =
        produce_for(&book_b, "prod-b", "recipient-primary");
    let (ev_c, _out_c, _err_c, pkg_c, rec_c, req_c, _man_c) =
        produce_for(&book_c, "prod-c", "recipient-primary");
    // Valid production for another recipient on Book A (all producer hashes valid!).
    let (ev_other, _out_o, _err_o, pkg_other, rec_other, req_other, _man_o) =
        produce_for(&book_a, "prod-other", "recipient-secondary");

    let key_a: [u8; 32] = decode_hex(text(&ev_a, "checkpoint_public_key"))
        .try_into()
        .unwrap();
    let key_b: [u8; 32] = decode_hex(text(&ev_b, "checkpoint_public_key"))
        .try_into()
        .unwrap();
    let key_c: [u8; 32] = decode_hex(text(&ev_c, "checkpoint_public_key"))
        .try_into()
        .unwrap();

    let pkg_a_bytes = std::fs::read(&pkg_a)?;
    let rec_a_bytes = std::fs::read(&rec_a)?;
    let req_a_bytes = std::fs::read(&req_a)?;
    let man_a_bytes = std::fs::read(&man_a)?;

    let pkg_b_bytes = std::fs::read(&pkg_b)?;
    let rec_b_bytes = std::fs::read(&rec_b)?;
    let req_b_bytes = std::fs::read(&req_b)?;
    let man_b_bytes = std::fs::read(&man_b)?;

    // 1. ZERO concealed sentinels in ANY serialized payload, manifest, or CLI output,
    //    AND zero leakage of unrelated private trunk account `5900` / `Executive Bonus Private`.
    let mut all_forbidden_a = book_a.sentinels.clone();
    all_forbidden_a.push("Executive Bonus Private".into());
    all_forbidden_a.push("5900".into());
    all_forbidden_a.push("SENSITIVE-SECOND-CHUNK-WITHHELD-IN-FULL".into());
    for (name, bytes) in [
        ("pkg_a.fab", pkg_a_bytes.as_slice()),
        ("rec_a.receipt", rec_a_bytes.as_slice()),
        ("req_a.req", req_a_bytes.as_slice()),
        ("man_a.json", man_a_bytes.as_slice()),
        ("cli_stdout_a", out_a.as_bytes()),
        ("cli_stderr_a", err_a.as_bytes()),
    ] {
        assert_no_sentinels(name, bytes, &all_forbidden_a);
    }
    let mut all_forbidden_b = book_b.sentinels.clone();
    all_forbidden_b.push("Executive Bonus Private".into());
    all_forbidden_b.push("5900".into());
    all_forbidden_b.push("SENSITIVE-SECOND-CHUNK-WITHHELD-IN-FULL".into());
    for (name, bytes) in [
        ("pkg_b.fab", pkg_b_bytes.as_slice()),
        ("rec_b.receipt", rec_b_bytes.as_slice()),
        ("req_b.req", req_b_bytes.as_slice()),
        ("man_b.json", man_b_bytes.as_slice()),
        ("cli_stdout_b", out_b.as_bytes()),
        ("cli_stderr_b", err_b.as_bytes()),
    ] {
        assert_no_sentinels(name, bytes, &all_forbidden_b);
    }
    // Positive sanity: disclosed chunk 1 of assumption IS present in pkg_a!
    assert!(
        pkg_a_bytes
            .windows(b"DISCLOSED-METHODOLOGY".len())
            .any(|w| w == b"DISCLOSED-METHODOLOGY"),
        "non-privileged chunk 1 should be disclosed inside RedactedView"
    );

    // 2. Compare decoded reports of Pair 1 (A vs B): exact same schedule rows,
    //    policy, claim, and withheld-field structure — ONLY contractually named
    //    commitments change.
    let dec_req_a =
        fa_verify::scenario_package::ScenarioPackageRequest::decode(&req_a_bytes).unwrap();
    let dec_req_b =
        fa_verify::scenario_package::ScenarioPackageRequest::decode(&req_b_bytes).unwrap();
    let ver_a = fa_verify::scenario_package::verify_scenario_package_expected(
        &pkg_a_bytes,
        &[key_a],
        None,
        Some(&rec_a_bytes),
        &dec_req_a,
        None,
        None,
    )
    .expect("verify A");
    let ver_b = fa_verify::scenario_package::verify_scenario_package_expected(
        &pkg_b_bytes,
        &[key_b],
        None,
        Some(&rec_b_bytes),
        &dec_req_b,
        None,
        None,
    )
    .expect("verify B");

    assert_no_sentinels("verified_output_a", &ver_a.output, &all_forbidden_a);
    assert_no_sentinels("verified_output_b", &ver_b.output, &all_forbidden_b);
    assert_eq!(ver_a.policy_name, ver_b.policy_name);
    assert_eq!(ver_a.policy_version, ver_b.policy_version);
    assert_eq!(ver_a.policy_digest, ver_b.policy_digest);
    assert_eq!(ver_a.claim, ver_b.claim);
    assert_eq!(ver_a.method, ver_b.method);
    assert_eq!(ver_a.withheld_count, ver_b.withheld_count);
    // Schedule amounts/codes/deltas are 100% identical across the withheld-field pair!
    let row_summary = |rows: &[fa_verify::scenario_package::ScenarioPackageRow]| {
        rows.iter()
            .map(|r| {
                (
                    r.code.clone(),
                    r.unit,
                    r.trunk_debits,
                    r.trunk_credits,
                    r.scenario_debits,
                    r.scenario_credits,
                    r.delta,
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        row_summary(&ver_a.rows),
        row_summary(&ver_b.rows),
        "changing only withheld fields must not alter decoded schedule amounts"
    );
    // Withheld field kinds, bases, and chunk shapes stay identical; only commitments differ.
    let shape = |pins: &[fa_verify::scenario_package::WithheldFieldPin]| {
        let mut v: Vec<_> = pins
            .iter()
            .map(|p| {
                (
                    p.field_kind.clone(),
                    p.basis.clone(),
                    p.withheld_chunks.clone(),
                    p.total_chunks,
                )
            })
            .collect();
        v.sort();
        v
    };
    assert_eq!(
        shape(&dec_req_a.expected_withheld_fields),
        shape(&dec_req_b.expected_withheld_fields)
    );
    assert_ne!(
        ver_a.package_digest, ver_b.package_digest,
        "contractual commitments must reflect the distinct withheld bytes"
    );

    // 3. Pair 2 (Book A vs Book C: authorized amount changes 500.00 -> 750.00 USD):
    //    schedule MUST move, and C must fail against Request A.
    let pkg_c_bytes = std::fs::read(&pkg_c)?;
    let rec_c_bytes = std::fs::read(&rec_c)?;
    let req_c_bytes = std::fs::read(&req_c)?;
    let dec_req_c =
        fa_verify::scenario_package::ScenarioPackageRequest::decode(&req_c_bytes).unwrap();
    let ver_c = fa_verify::scenario_package::verify_scenario_package_expected(
        &pkg_c_bytes,
        &[key_c],
        None,
        Some(&rec_c_bytes),
        &dec_req_c,
        None,
        None,
    )
    .expect("verify C");
    assert_ne!(
        row_summary(&ver_a.rows),
        row_summary(&ver_c.rows),
        "authorized amount change must move the decoded schedule"
    );
    assert_eq!(
        ver_c.rows.iter().find(|r| r.code == "1000").unwrap().delta,
        75_000
    );
    assert!(
        fa_verify::scenario_package::verify_scenario_package_expected(
            &pkg_c_bytes,
            &[key_c],
            None,
            Some(&rec_c_bytes),
            &dec_req_a,
            None,
            None,
        )
        .is_err(),
        "amount-changed package C must fail against original request A"
    );

    // 4. Valid production for another recipient (`recipient-secondary`) verifies
    //    against its own request, and FAILS against original `recipient-primary`
    //    request even with all producer hashes/signatures consistent.
    let pkg_o_bytes = std::fs::read(&pkg_other)?;
    let rec_o_bytes = std::fs::read(&rec_other)?;
    let req_o_bytes = std::fs::read(&req_other)?;
    let dec_req_o =
        fa_verify::scenario_package::ScenarioPackageRequest::decode(&req_o_bytes).unwrap();
    let key_o: [u8; 32] = decode_hex(text(&ev_other, "checkpoint_public_key"))
        .try_into()
        .unwrap();
    assert!(
        fa_verify::scenario_package::verify_scenario_package_expected(
            &pkg_o_bytes,
            &[key_o],
            None,
            Some(&rec_o_bytes),
            &dec_req_o,
            None,
            None,
        )
        .is_ok(),
        "other-recipient package must verify against its own request"
    );
    let recipient_dir = tmp("scen-priv-cross-recip")?;
    std::fs::write(recipient_dir.join("other.fab"), &pkg_o_bytes)?;
    std::fs::write(recipient_dir.join("other.receipt"), &rec_o_bytes)?;
    std::fs::write(recipient_dir.join("primary.req"), &req_a_bytes)?;
    let (cross_exit, cross_out, cross_err) = run_fa_verify_bin(
        &recipient_dir,
        &[
            "scenario",
            "other.fab",
            "--key",
            text(&ev_other, "checkpoint_public_key"),
            "--receipt",
            "other.receipt",
            "--package-request",
            "primary.req",
            "--json",
        ],
    );
    assert_eq!(
        cross_exit, 8,
        "valid production for another recipient must fail original request (exit 8):\n{cross_out}\n{cross_err}"
    );
    assert_no_sentinels(
        "cross_recipient_stdout",
        cross_out.as_bytes(),
        &all_forbidden_a,
    );
    assert_no_sentinels(
        "cross_recipient_stderr",
        cross_err.as_bytes(),
        &all_forbidden_a,
    );

    Ok(())
}

#[test]
fn swapped_profile_assumption_or_claim_cannot_verify() -> std::io::Result<()> {
    let fixture = build_book("scen-prod-swaps", "500.00", "SWAPTEST", false)?;
    let pkg_file = fixture.dir.join("pkg.fab");
    let receipt_file = fixture.dir.join("pkg.receipt");
    let req_file = fixture.dir.join("pkg.req");
    let (code, out, err) = fa(
        Some(&fixture.book),
        &[
            "bundle",
            "produce",
            "--scope",
            "scenario:but-for-breach",
            "--redaction",
            "privileged-v2",
            "--period",
            "FY2026-P03",
            "--claim",
            "conditional-arithmetic",
            "--recipient",
            "recipient-alpha",
            "--state",
            &fixture.checkpoint_oid,
            "--out",
            &pkg_file.display().to_string(),
            "--receipt-out",
            &receipt_file.display().to_string(),
            "--request-out",
            &req_file.display().to_string(),
            "--json",
        ],
    );
    assert_eq!(code, 0, "produce failed:\n{out}\n{err}");
    let ev = doc(&out);
    let pubkey = text(&ev, "checkpoint_public_key").to_string();
    let key_bytes: [u8; 32] = decode_hex(&pubkey).try_into().unwrap();
    let orig_pkg = std::fs::read(&pkg_file)?;
    let orig_rec = std::fs::read(&receipt_file)?;
    let orig_req_bytes = std::fs::read(&req_file)?;
    let orig_req =
        fa_verify::scenario_package::ScenarioPackageRequest::decode(&orig_req_bytes).unwrap();
    let orig_req_digest = orig_req.digest().unwrap();

    // Baseline positive check.
    let verified = fa_verify::scenario_package::verify_scenario_package_expected(
        &orig_pkg,
        &[key_bytes],
        None,
        Some(&orig_rec),
        &orig_req,
        Some(&orig_req_digest),
        None,
    )
    .expect("baseline must verify");
    assert_eq!(verified.claim, "conditional_arithmetic");

    // 1. Swapped policy profile (privileged-v2 -> privileged-v1) fails!
    let mut swap_policy = orig_req.clone();
    swap_policy.policy_name = "privileged-v1".into();
    swap_policy.policy_version = 1;
    let err = fa_verify::scenario_package::verify_scenario_package_expected(
        &orig_pkg,
        &[key_bytes],
        None,
        Some(&orig_rec),
        &swap_policy,
        None,
        None,
    )
    .expect_err("swapped policy profile must fail");
    assert!(
        err.predicate == "disclosure_policy" || err.predicate == "scenario_package_request",
        "unexpected predicate: {err:?}"
    );

    // 2. Swapped fork sequence fails!
    let mut swap_fork = orig_req.clone();
    swap_fork.fork_at += 1;
    let err = fa_verify::scenario_package::verify_scenario_package_expected(
        &orig_pkg,
        &[key_bytes],
        None,
        Some(&orig_rec),
        &swap_fork,
        None,
        None,
    )
    .expect_err("swapped fork_at must fail");
    assert_eq!(err.predicate, "scenario_package_request");

    // 3. Swapped assumption document commitment fails!
    let mut swap_assump = orig_req.clone();
    swap_assump.assumptions[0].1[0] ^= 0xff;
    let err = fa_verify::scenario_package::verify_scenario_package_expected(
        &orig_pkg,
        &[key_bytes],
        None,
        Some(&orig_rec),
        &swap_assump,
        None,
        None,
    )
    .expect_err("swapped assumption commitment must fail");
    assert_eq!(err.predicate, "scenario_documents");

    // 4. Swapped withheld premise commitment fails!
    let mut swap_withheld = orig_req.clone();
    swap_withheld.expected_withheld_fields[0].commitment[0] ^= 0x55;
    let err = fa_verify::scenario_package::verify_scenario_package_expected(
        &orig_pkg,
        &[key_bytes],
        None,
        Some(&orig_rec),
        &swap_withheld,
        None,
        None,
    )
    .expect_err("swapped withheld field commitment must fail");
    assert_eq!(err.predicate, "privilege_manifest");

    // 5. Swapped expected schedule result digest fails!
    let mut swap_result = orig_req.clone();
    swap_result.expected_report_digest[0] ^= 0x01;
    let err = fa_verify::scenario_package::verify_scenario_package_expected(
        &orig_pkg,
        &[key_bytes],
        None,
        Some(&orig_rec),
        &swap_result,
        None,
        None,
    )
    .expect_err("swapped expected_report_digest must fail");
    assert_eq!(err.predicate, "scenario_recomputation");

    // 6. Swapped claim strength in raw request bytes (`conditional_arithmetic` -> `native_replay`)
    //    fails request decoding AND standalone CLI verification!
    let mut raw_claim_swap = orig_req_bytes.clone();
    let claim_needle = b"conditional_arithmetic";
    let pos = raw_claim_swap
        .windows(claim_needle.len())
        .position(|w| w == claim_needle)
        .expect("claim string in request bytes");
    let fake_claim = b"native_replay_override";
    assert_eq!(fake_claim.len(), claim_needle.len());
    raw_claim_swap[pos..pos + claim_needle.len()].copy_from_slice(fake_claim);
    assert!(
        fa_verify::scenario_package::ScenarioPackageRequest::decode(&raw_claim_swap).is_err(),
        "mutated claim string must fail request decode"
    );

    // 7. Internally rehashed / mutated schedule output inside package bytes
    //    (even WITHOUT receipt, pinning the tampered package digest with --expect!)
    //    MUST fail independent schedule recomputation (`scenario_recomputation`)!
    let mut tampered_pkg = orig_pkg.clone();
    let tail_idx = tampered_pkg.len() - 1;
    tampered_pkg[tail_idx] ^= 0x01;
    let rehashed_pkg_digest =
        fa_verify::blake3::hash_parts(b"fa:scenario-package:v1", &[&tampered_pkg]);
    let err = fa_verify::scenario_package::verify_scenario_package_expected(
        &tampered_pkg,
        &[key_bytes],
        None,
        None,
        &orig_req,
        None,
        Some(&rehashed_pkg_digest),
    )
    .expect_err("mutated report bytes even with rehashed outer pin must fail recomputation");
    assert_eq!(err.predicate, "scenario_recomputation");

    // 8. Tampered package with original signed receipt fails production_receipt!
    let err = fa_verify::scenario_package::verify_scenario_package_expected(
        &tampered_pkg,
        &[key_bytes],
        None,
        Some(&orig_rec),
        &orig_req,
        None,
        None,
    )
    .expect_err("tampered package with original receipt must fail signature check");
    assert_eq!(err.predicate, "production_receipt");

    // 9. Wrong --expect-request digest pin fails via standalone CLI with exit 8,
    //    and leaks zero concealed sentinels in diagnostics!
    let recipient_dir = tmp("scen-swap-cli")?;
    std::fs::write(recipient_dir.join("pkg.fab"), &orig_pkg)?;
    std::fs::write(recipient_dir.join("pkg.receipt"), &orig_rec)?;
    std::fs::write(recipient_dir.join("pkg.req"), &orig_req_bytes)?;
    let mut bad_req_pin = orig_req_digest;
    bad_req_pin[0] ^= 0xff;
    let (bad_exit, bad_out, bad_err) = run_fa_verify_bin(
        &recipient_dir,
        &[
            "scenario",
            "pkg.fab",
            "--key",
            &pubkey,
            "--receipt",
            "pkg.receipt",
            "--package-request",
            "pkg.req",
            "--expect-request",
            &encode_hex(&bad_req_pin),
            "--json",
        ],
    );
    assert_eq!(
        bad_exit, 8,
        "wrong --expect-request pin must exit 8: {bad_out}\n{bad_err}"
    );
    assert!(bad_out.contains("recipient_request_pin"), "{bad_out}");
    assert_no_sentinels("swap_error_stdout", bad_out.as_bytes(), &fixture.sentinels);
    assert_no_sentinels("swap_error_stderr", bad_err.as_bytes(), &fixture.sentinels);

    // 10. Producer-side --expect-request rejects a mismatched retained request
    //     BEFORE producing any bytes!
    let swapped_req_path = fixture.dir.join("swapped.req");
    std::fs::write(&swapped_req_path, swap_result.encode().unwrap())?;
    let (prod_swap_code, prod_swap_out, _) = fa(
        Some(&fixture.book),
        &[
            "bundle",
            "produce",
            "--scope",
            "scenario:but-for-breach",
            "--redaction",
            "privileged-v2",
            "--period",
            "FY2026-P03",
            "--claim",
            "conditional-arithmetic",
            "--recipient",
            "recipient-alpha",
            "--state",
            &fixture.checkpoint_oid,
            "--expect-request",
            &swapped_req_path.display().to_string(),
            "--json",
        ],
    );
    assert_eq!(
        prod_swap_code, 3,
        "producer must refuse when --expect-request disagrees: {prod_swap_out}"
    );
    assert_eq!(text(&doc(&prod_swap_out), "refusal_id"), "FA-REF-126");

    // 11. Mutating arbitrary key bytes can fail parsing before verification.
    // Use the independent Ed25519 test key also used by fa-verify's CLI tests.
    let verify_key = |key: &str| {
        run_fa_verify_bin(
            &recipient_dir,
            &[
                "scenario",
                "pkg.fab",
                "--key",
                key,
                "--receipt",
                "pkg.receipt",
                "--package-request",
                "pkg.req",
                "--json",
            ],
        )
    };
    let other_key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    assert_ne!(pubkey, other_key);
    let (bad_key_exit, bad_key_out, bad_key_err) = verify_key(other_key);
    assert_eq!(
        bad_key_exit, 8,
        "untrusted checkpoint key must exit 8: {bad_key_out}"
    );
    assert_no_sentinels("bad_key_stdout", bad_key_out.as_bytes(), &fixture.sentinels);
    assert_no_sentinels("bad_key_stderr", bad_key_err.as_bytes(), &fixture.sentinels);
    let (invalid_exit, out, err) = verify_key(&"ff".repeat(32));
    assert_eq!(invalid_exit, 2, "noncanonical checkpoint key: {out}");
    assert_no_sentinels("invalid_key_stdout", out.as_bytes(), &fixture.sentinels);
    assert_no_sentinels("invalid_key_stderr", err.as_bytes(), &fixture.sentinels);

    // 12. Valid commitment-only policy (`privileged-commit-only-v2`) produces
    //     zero document bytes (even chunk 1 is absent) and still verifies offline!
    let co_pkg = fixture.dir.join("co.fab");
    let co_rec = fixture.dir.join("co.receipt");
    let co_req = fixture.dir.join("co.req");
    let (co_code, co_out, co_err) = fa(
        Some(&fixture.book),
        &[
            "bundle",
            "produce",
            "--scope",
            "scenario:but-for-breach",
            "--redaction",
            "privileged-commit-only-v2",
            "--period",
            "FY2026-P03",
            "--claim",
            "conditional-arithmetic",
            "--recipient",
            "recipient-strict",
            "--state",
            &fixture.checkpoint_oid,
            "--out",
            &co_pkg.display().to_string(),
            "--receipt-out",
            &co_rec.display().to_string(),
            "--request-out",
            &co_req.display().to_string(),
            "--json",
        ],
    );
    assert_eq!(
        co_code, 0,
        "commit-only produce failed:\n{co_out}\n{co_err}"
    );
    let co_pkg_bytes = std::fs::read(&co_pkg)?;
    assert!(
        !co_pkg_bytes
            .windows(b"DISCLOSED-METHODOLOGY".len())
            .any(|w| w == b"DISCLOSED-METHODOLOGY"),
        "privileged-commit-only-v2 must withhold ALL document bytes"
    );
    assert_no_sentinels("co_pkg", &co_pkg_bytes, &fixture.sentinels);
    let co_req_dec =
        fa_verify::scenario_package::ScenarioPackageRequest::decode(&std::fs::read(&co_req)?)
            .unwrap();
    let co_ver = fa_verify::scenario_package::verify_scenario_package_expected(
        &co_pkg_bytes,
        &[key_bytes],
        None,
        Some(&std::fs::read(&co_rec)?),
        &co_req_dec,
        None,
        None,
    )
    .expect("commit-only package must verify offline");
    assert_eq!(co_ver.policy_name, "privileged-commit-only-v2");
    assert_eq!(co_ver.rows.len(), verified.rows.len());

    // Swapping commit-only package against privileged-v2 request fails!
    assert!(
        fa_verify::scenario_package::verify_scenario_package_expected(
            &co_pkg_bytes,
            &[key_bytes],
            None,
            Some(&std::fs::read(&co_rec)?),
            &orig_req,
            None,
            None,
        )
        .is_err(),
        "commit-only package must not verify against privileged-v2 request"
    );

    // Silence unused-field lint while proving assumption_oid matches.
    assert!(
        orig_req
            .assumptions
            .iter()
            .any(|(oid, _)| encode_hex(oid) == fixture.assumption_oid)
    );
    Ok(())
}
