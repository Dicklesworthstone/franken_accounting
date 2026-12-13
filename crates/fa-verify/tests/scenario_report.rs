//! Standalone, dependency-free verification of portable counterfactual
//! scenario diffs (`fa:scenario-math-bundle:v1`, bead `fa-0m9r`).
//!
//! No producer crate or source book is linked or reachable here. Every vector
//! in `fixtures/scenario_report_v1.txt` carries authentic Ed25519 signatures
//! over a complete prefix that includes later trunk and scenario mutations
//! committed after certification. Both the public library API
//! (`fa_verify::scenario_report`) and the standalone `fa-verify scenario`
//! binary are exercised directly against those vectors.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use fa_verify::blake3::hash_parts;
use fa_verify::scenario_report::{
    NATIVE_ORIGINAL_ADDITIVE_METHOD, SCENARIO_MATH_BUNDLE_FORMAT, ScenarioExpectation,
    verify_scenario_math_expected,
};
use fa_verify::verify_checkpoint;

const VECTORS: &str = include_str!("fixtures/scenario_report_v1.txt");
const SCENARIO_CERT_FORMAT: &[u8] = b"fa:scenario-diff-certificate:v2";
const SCENARIO_CERT_DIGEST_DOMAIN: &[u8] = b"fa:scenario-diff-certificate-digest:v2";
const SCENARIO_INTENTS_DOMAIN: &[u8] = b"fa:scenario-intents:v1";

fn unhex(text: &str) -> Vec<u8> {
    let trimmed = text.trim();
    assert!(trimmed.len().is_multiple_of(2), "odd hex length");
    (0..trimmed.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&trimmed[i..i + 2], 16).expect("hex byte"))
        .collect()
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn vector(name: &str) -> Vec<u8> {
    VECTORS
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .map(unhex)
        .unwrap_or_else(|| panic!("missing pinned scenario vector `{name}`"))
}

fn fixed32(name: &str) -> [u8; 32] {
    vector(name)
        .try_into()
        .unwrap_or_else(|_| panic!("vector `{name}` must be 32 bytes"))
}

fn temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    loop {
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fa-verify-scenario-report-{}-{label}-{index}",
            std::process::id()
        ));
        match fs::create_dir(&dir) {
            Ok(()) => return dir,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => panic!("create {}: {err}", dir.display()),
        }
    }
}

fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).expect("write recipient test file");
    path
}

fn run_bin(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fa-verify"))
        .args(args)
        .output()
        .expect("run standalone fa-verify binary")
}

fn decode_output(output: &Output) -> (i32, String, String) {
    (
        output.status.code().expect("process exit code"),
        String::from_utf8(output.stdout.clone()).expect("UTF-8 stdout"),
        String::from_utf8(output.stderr.clone()).expect("UTF-8 stderr"),
    )
}

fn framed_digest(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut buf = Vec::new();
    for part in parts {
        buf.extend_from_slice(&u32::try_from(part.len()).unwrap().to_le_bytes());
        buf.extend_from_slice(part);
    }
    hash_parts(domain, &[&buf])
}

fn intents_digest(intents: &[u128]) -> [u8; 32] {
    let encoded: Vec<[u8; 16]> = intents.iter().map(|id| id.to_le_bytes()).collect();
    let slices: Vec<&[u8]> = encoded.iter().map(<[u8; 16]>::as_slice).collect();
    framed_digest(SCENARIO_INTENTS_DOMAIN, &slices)
}

/// Independent canonical wire reader for dissecting and mutating the frozen
/// bundle inside tamper tests without linking any producer crate.
struct WireReader<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, at: 0 }
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let end = self.at + n;
        let out = &self.buf[self.at..end];
        self.at = end;
        out
    }

    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take(4).try_into().unwrap())
    }

    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take(8).try_into().unwrap())
    }

    fn u128(&mut self) -> u128 {
        u128::from_le_bytes(self.take(16).try_into().unwrap())
    }

    fn fixed32(&mut self) -> [u8; 32] {
        self.take(32).try_into().unwrap()
    }

    fn bytes(&mut self) -> &'a [u8] {
        let len = self.u32() as usize;
        self.take(len)
    }

    fn str(&mut self) -> &'a str {
        std::str::from_utf8(self.bytes()).expect("UTF-8 field")
    }

    fn finish(self) {
        assert_eq!(
            self.at,
            self.buf.len(),
            "trailing bytes in canonical fixture"
        );
    }
}

#[derive(Default)]
struct WireWriter(Vec<u8>);

impl WireWriter {
    fn fixed(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.extend_from_slice(bytes);
        self
    }

    fn u8(&mut self, value: u8) -> &mut Self {
        self.fixed(&[value])
    }

    fn u32(&mut self, value: u32) -> &mut Self {
        self.fixed(&value.to_le_bytes())
    }

    fn u64(&mut self, value: u64) -> &mut Self {
        self.fixed(&value.to_le_bytes())
    }

    fn u128(&mut self, value: u128) -> &mut Self {
        self.fixed(&value.to_le_bytes())
    }

    fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.u32(u32::try_from(bytes.len()).unwrap()).fixed(bytes)
    }
}

#[derive(Clone)]
struct BundleDocument {
    oid: [u8; 32],
    kind: u8,
    bytes: Vec<u8>,
}

#[derive(Clone)]
struct BundleParts {
    format: Vec<u8>,
    method: String,
    certificate: Vec<u8>,
    trunk: Vec<u8>,
    seq_map: Vec<u8>,
    documents: Vec<BundleDocument>,
}

#[derive(Clone)]
struct CertParts {
    trunk: Vec<u8>,
    scenario: u128,
    name: String,
    body_digest: [u8; 32],
    intents: Vec<u128>,
    map_digest: [u8; 32],
    head: u64,
    producer_provenance: u128,
    capability_provenance: [u8; 32],
    output: Vec<u8>,
    digest: [u8; 32],
}

impl CertParts {
    fn decode(bytes: &[u8]) -> Self {
        let mut r = WireReader::new(bytes);
        assert_eq!(r.bytes(), SCENARIO_CERT_FORMAT);
        let trunk = r.bytes().to_vec();
        let scenario = r.u128();
        let name = r.str().to_string();
        let body_digest = r.fixed32();
        let count = r.u32() as usize;
        let mut intents = Vec::with_capacity(count);
        for _ in 0..count {
            intents.push(r.u128());
        }
        let map_digest = r.fixed32();
        let head = r.u64();
        let producer_provenance = r.u128();
        let capability_provenance = r.fixed32();
        let output = r.bytes().to_vec();
        let digest = r.fixed32();
        r.finish();
        Self {
            trunk,
            scenario,
            name,
            body_digest,
            intents,
            map_digest,
            head,
            producer_provenance,
            capability_provenance,
            output,
            digest,
        }
    }

    fn encode_resealed(&mut self) -> Vec<u8> {
        let mut w = WireWriter::default();
        w.bytes(SCENARIO_CERT_FORMAT)
            .bytes(&self.trunk)
            .u128(self.scenario)
            .bytes(self.name.as_bytes())
            .fixed(&self.body_digest)
            .u32(u32::try_from(self.intents.len()).unwrap());
        for intent in &self.intents {
            w.u128(*intent);
        }
        w.fixed(&self.map_digest)
            .u64(self.head)
            .u128(self.producer_provenance)
            .fixed(&self.capability_provenance)
            .bytes(&self.output);
        self.digest = framed_digest(SCENARIO_CERT_DIGEST_DOMAIN, &[&w.0]);
        w.fixed(&self.digest);
        w.0
    }
}

impl BundleParts {
    fn decode(bytes: &[u8]) -> Self {
        let mut r = WireReader::new(bytes);
        let format = r.bytes().to_vec();
        let method = r.str().to_string();
        let certificate = r.bytes().to_vec();
        let trunk = r.bytes().to_vec();
        let seq_map = r.bytes().to_vec();
        let doc_count = r.u32() as usize;
        let mut documents = Vec::with_capacity(doc_count);
        for _ in 0..doc_count {
            documents.push(BundleDocument {
                oid: r.fixed32(),
                kind: r.u8(),
                bytes: r.bytes().to_vec(),
            });
        }
        r.finish();
        Self {
            format,
            method,
            certificate,
            trunk,
            seq_map,
            documents,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut w = WireWriter::default();
        w.bytes(&self.format)
            .bytes(self.method.as_bytes())
            .bytes(&self.certificate)
            .bytes(&self.trunk)
            .bytes(&self.seq_map)
            .u32(u32::try_from(self.documents.len()).unwrap());
        for doc in &self.documents {
            w.fixed(&doc.oid).u8(doc.kind).bytes(&doc.bytes);
        }
        w.0
    }

    fn reseal_cert(
        &mut self,
        base_expected: &ScenarioExpectation,
        mutate: impl FnOnce(&mut CertParts),
    ) -> ([u8; 32], ScenarioExpectation) {
        let mut cert = CertParts::decode(&self.certificate);
        mutate(&mut cert);
        self.certificate = cert.encode_resealed();
        let mut updated = base_expected.clone();
        updated.intents = cert.intents.len() as u64;
        updated.intents_digest = intents_digest(&cert.intents);
        (cert.digest, updated)
    }
}

/// Remove the final row from a canonical `fa:scenario-diff:v1` output blob,
/// preserving every header field and returning a well-framed diff output with
/// one genuine row omitted.
fn omit_last_output_row(output: &[u8]) -> Vec<u8> {
    let mut r = WireReader::new(output);
    let magic = r.bytes();
    assert_eq!(magic, b"fa:scenario-diff:v1");
    let _name = r.bytes();
    let _scenario = r.u128();
    let _body_digest = r.fixed32();
    let _intents_digest = r.fixed32();
    let _intents_len = r.u64();
    let _fork_at = r.u64();
    if r.u8() == 1 {
        let _from = r.u32();
    }
    let assumption_count = r.u32() as usize;
    for _ in 0..assumption_count {
        let _oid = r.fixed32();
    }
    let period_count = r.u32() as usize;
    for _ in 0..period_count {
        let _period = r.bytes();
    }
    let _activity = r.u8();
    let _map_digest = r.fixed32();
    let _head = r.u64();
    let count_offset = r.at;
    let count = r.u32() as usize;
    assert!(count >= 2, "fixture must contain multiple diff rows");
    let rows_start = r.at;
    let mut kept_rows_end = rows_start;
    for index in 0..count {
        let _account = r.u128();
        let _code = r.bytes();
        let _name = r.bytes();
        let _unit = r.u32();
        // 10 x i128: trunk/scenario posted & pending debits/credits + deltas
        let _amounts = r.take(10 * 16);
        if index + 1 == count - 1 {
            kept_rows_end = r.at;
        }
    }
    r.finish();
    let mut w = WireWriter::default();
    w.fixed(&output[..count_offset])
        .u32(u32::try_from(count - 1).unwrap())
        .fixed(&output[rows_start..kept_rows_end]);
    w.0
}

#[test]
fn portable_counterfactual_diff_recomputes_without_book() {
    let key = fixed32("public_key");
    let checkpoint_bytes = vector("checkpoint");
    let signed_cp =
        verify_checkpoint(&checkpoint_bytes, &[key]).expect("authentic Ed25519 checkpoint");
    // The signed checkpoint covers later trunk + scenario commits well beyond fork_at=9.
    assert_eq!(signed_cp.checkpoint.through_seq, 18);
    assert_eq!(signed_cp.checkpoint.leaf_count, 15);

    let diff_bundle = vector("diff_bundle");
    let diff_receipt = vector("diff_receipt");
    let diff_request_bytes = vector("diff_request");
    let diff_cert_pin = fixed32("diff_certificate_digest");

    let expected = ScenarioExpectation::decode(&diff_request_bytes).expect("canonical question");
    assert_eq!(expected.encode().unwrap(), diff_request_bytes);
    assert_eq!(expected.method, NATIVE_ORIGINAL_ADDITIVE_METHOD);
    assert_eq!(expected.name, "but-for-receipts");
    assert_eq!(expected.fork_at, 9);
    assert_eq!(expected.periods, ["FY2026-P01"]);
    assert!(!expected.activity);
    assert_eq!(expected.intents, 4);
    assert_eq!(expected.assumptions.len(), 1);

    // 1. Verify with full authority (external checkpoint + detached receipt + independent pin).
    let full = verify_scenario_math_expected(
        &diff_bundle,
        &[key],
        Some(&signed_cp.checkpoint),
        Some(&diff_receipt),
        &expected,
        Some(&diff_cert_pin),
    )
    .expect("portable counterfactual diff must verify without source book");
    assert_eq!(full.scope, "conditional_additive_scenario_math");
    assert_eq!(full.method, NATIVE_ORIGINAL_ADDITIVE_METHOD);
    assert_eq!(full.certificate_digest, diff_cert_pin);
    assert_eq!(full.checked_records, 15);
    assert_eq!(full.checked_intents, 4);
    assert_eq!(full.checked_documents, 2);
    assert_eq!(full.planner_declarations.len(), 4);
    assert!(
        full.planner_declarations
            .windows(2)
            .all(|pair| pair[0].recorded_at < pair[1].recorded_at)
    );
    assert!(
        full.planner_declarations
            .iter()
            .all(|decl| decl.fork_period_state == "Open")
    );
    assert!(full.receipt.is_some());
    assert_eq!(full.dimension_history_digest, None);
    assert_eq!(full.historical_admission, "not_judged");
    assert_eq!(full.native_marker_membership, "not_judged");

    // Independently check every recomputed account/currency row against the known schedule:
    //   Trunk (<= fork_at 9): DR 1000 / CR 4000 1000.00 USD; DR 6000 / CR 1000 200.00 USD
    //   Plans (4 total, 3 in FY2026-P01):
    //     +500.00 USD (1000/4000), +120.00 USD (6000/1000), +40.00 USD (FY2026-P02), +60.00 EUR (1000/4000)
    //   Later trunk (+999.00 USD) and 5th Plan (+77.00 USD) in the same checkpoint MUST NOT leak.
    assert_eq!(full.rows.len(), 5);
    let mut usd_units = full
        .rows
        .iter()
        .filter(|row| row.code == "6000")
        .map(|row| row.unit);
    let usd = usd_units.next().expect("USD Cost row");
    assert!(usd_units.next().is_none());
    let eur = full
        .rows
        .iter()
        .find(|row| row.code == "1000" && row.unit != usd)
        .expect("EUR Cash row")
        .unit;

    let find = |code: &str, unit: u32| {
        full.rows
            .iter()
            .find(|row| row.code == code && row.unit == unit)
            .unwrap_or_else(|| panic!("missing recomputed row ({code}, unit {unit})"))
    };
    let cash_usd = find("1000", usd);
    assert_eq!(
        (
            cash_usd.trunk_debits,
            cash_usd.trunk_credits,
            cash_usd.scenario_debits,
            cash_usd.scenario_credits,
            cash_usd.delta,
        ),
        (100_000, 20_000, 150_000, 32_000, 38_000)
    );
    let rev_usd = find("4000", usd);
    assert_eq!(
        (
            rev_usd.trunk_debits,
            rev_usd.trunk_credits,
            rev_usd.scenario_debits,
            rev_usd.scenario_credits,
            rev_usd.delta,
        ),
        (0, 100_000, 0, 150_000, -50_000)
    );
    let cost_usd = find("6000", usd);
    assert_eq!(
        (
            cost_usd.trunk_debits,
            cost_usd.trunk_credits,
            cost_usd.scenario_debits,
            cost_usd.scenario_credits,
            cost_usd.delta,
        ),
        (20_000, 0, 32_000, 0, 12_000)
    );
    let cash_eur = find("1000", eur);
    assert_eq!(
        (
            cash_eur.trunk_debits,
            cash_eur.trunk_credits,
            cash_eur.scenario_debits,
            cash_eur.scenario_credits,
            cash_eur.delta,
        ),
        (0, 0, 6_000, 0, 6_000)
    );
    let rev_eur = find("4000", eur);
    assert_eq!(
        (
            rev_eur.trunk_debits,
            rev_eur.trunk_credits,
            rev_eur.scenario_debits,
            rev_eur.scenario_credits,
            rev_eur.delta,
        ),
        (0, 0, 0, 6_000, -6_000)
    );
    assert_eq!(
        full.rows
            .iter()
            .filter(|r| r.unit == usd)
            .map(|r| r.delta)
            .sum::<i128>(),
        0
    );
    assert_eq!(
        full.rows
            .iter()
            .filter(|r| r.unit == eur)
            .map(|r| r.delta)
            .sum::<i128>(),
        0
    );
    assert!(full.rows.iter().all(|row| {
        row.trunk_debits_pending == 0
            && row.trunk_credits_pending == 0
            && row.scenario_debits_pending == 0
            && row.scenario_credits_pending == 0
            && row.pending_delta == 0
    }));

    // 2. Verify under receipt-only authority AND under independent-pin-only authority.
    let receipt_only = verify_scenario_math_expected(
        &diff_bundle,
        &[key],
        None,
        Some(&diff_receipt),
        &expected,
        None,
    )
    .expect("receipt alone authenticates outer certificate");
    assert_eq!(receipt_only.rows, full.rows);
    assert_eq!(receipt_only.output, full.output);
    assert!(receipt_only.receipt.is_some());

    let pin_only = verify_scenario_math_expected(
        &diff_bundle,
        &[key],
        Some(&signed_cp.checkpoint),
        None,
        &expected,
        Some(&diff_cert_pin),
    )
    .expect("independent certificate pin alone binds outer certificate");
    assert_eq!(pin_only.rows, full.rows);
    assert_eq!(pin_only.output, full.output);
    assert!(pin_only.receipt.is_none());

    // 3. Empty-diff baseline still verifies against the same post-mutation checkpoint,
    //    authenticating the fork prefix and assumption document with 0 Plans and 0 rows.
    let empty_bundle = vector("empty_bundle");
    let empty_receipt = vector("empty_receipt");
    let empty_request_bytes = vector("empty_request");
    let empty_cert_pin = fixed32("empty_certificate_digest");
    let empty_expected =
        ScenarioExpectation::decode(&empty_request_bytes).expect("canonical empty question");
    assert_eq!(empty_expected.intents, 0);
    assert_eq!(empty_expected.assumptions, expected.assumptions);
    let empty_verified = verify_scenario_math_expected(
        &empty_bundle,
        &[key],
        Some(&signed_cp.checkpoint),
        Some(&empty_receipt),
        &empty_expected,
        Some(&empty_cert_pin),
    )
    .expect("empty-diff baseline must verify with complete fork and assumption closure");
    assert!(empty_verified.rows.is_empty());
    assert_eq!(empty_verified.checked_intents, 0);
    assert!(empty_verified.planner_declarations.is_empty());
    assert_eq!(empty_verified.checked_documents, 1);
    assert_eq!(empty_verified.checked_records, 15);
    assert_eq!(empty_verified.historical_admission, "not_judged");
    assert_eq!(empty_verified.native_marker_membership, "not_judged");

    // 4. Standalone `fa-verify scenario` binary in an isolated recipient directory
    //    (no source book anywhere on disk) reproduces both bundles identically.
    let dir = temp_dir("recompute");
    let cp_path = write_file(&dir, "trusted.checkpoint", &checkpoint_bytes);
    let diff_fab = write_file(&dir, "diff.fab", &diff_bundle);
    let diff_rcpt = write_file(&dir, "diff.receipt", &diff_receipt);
    let diff_req = write_file(&dir, "diff.question", &diff_request_bytes);
    let empty_fab = write_file(&dir, "empty.fab", &empty_bundle);
    let empty_rcpt = write_file(&dir, "empty.receipt", &empty_receipt);
    let empty_req = write_file(&dir, "empty.question", &empty_request_bytes);
    let key_hex = hex_of(&key);
    let diff_pin_hex = hex_of(&diff_cert_pin);
    let empty_pin_hex = hex_of(&empty_cert_pin);

    let (code, stdout, stderr) = decode_output(&run_bin(&[
        "scenario",
        diff_fab.to_str().unwrap(),
        "--key",
        &key_hex,
        "--checkpoint",
        cp_path.to_str().unwrap(),
        "--receipt",
        diff_rcpt.to_str().unwrap(),
        "--expect",
        &diff_pin_hex,
        "--scenario-request",
        diff_req.to_str().unwrap(),
        "--json",
    ]));
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stderr.is_empty(), "robot mode keeps stderr empty: {stderr}");
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    for required in [
        "\"verdict\":\"verified\"",
        "\"check\":\"scenario_math\"",
        "\"scope\":\"conditional_additive_scenario_math\"",
        "\"checked_intents\":4",
        "\"checked_documents\":2",
        "\"changed_rows\":5",
        "\"scenario_debits\":\"150000\"",
        "\"delta\":\"38000\"",
        "\"delta\":\"-50000\"",
        "\"delta\":\"12000\"",
        "\"delta\":\"6000\"",
        "\"delta\":\"-6000\"",
        "\"hypothetical_entries\":\"assumed_effects_not_trunk_members\"",
        "\"historical_admission\":\"not_judged\"",
        "\"native_marker_membership\":\"not_judged\"",
        "\"economic_truth\":\"not_judged\"",
    ] {
        assert!(stdout.contains(required), "missing {required} in {stdout}");
    }

    // Independent pin without receipt also succeeds on the standalone binary.
    let (code, plain, stderr) = decode_output(&run_bin(&[
        "scenario",
        diff_fab.to_str().unwrap(),
        "--key",
        &key_hex,
        "--expect",
        &diff_pin_hex,
        "--scenario-request",
        diff_req.to_str().unwrap(),
    ]));
    assert_eq!(code, 0, "{plain}\n{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    assert!(plain.starts_with("fa-verify scenario: VERIFIED"), "{plain}");
    assert!(
        plain.contains("assumed_effects_not_trunk_members"),
        "{plain}"
    );

    // Empty-diff baseline succeeds through the standalone binary as well.
    let (code, stdout, stderr) = decode_output(&run_bin(&[
        "scenario",
        empty_fab.to_str().unwrap(),
        "--key",
        &key_hex,
        "--checkpoint",
        cp_path.to_str().unwrap(),
        "--receipt",
        empty_rcpt.to_str().unwrap(),
        "--expect",
        &empty_pin_hex,
        "--scenario-request",
        empty_req.to_str().unwrap(),
        "--json",
    ]));
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    assert!(stdout.contains("\"verdict\":\"verified\""), "{stdout}");
    assert!(stdout.contains("\"checked_intents\":0"), "{stdout}");
    assert!(stdout.contains("\"checked_documents\":1"), "{stdout}");
    assert!(stdout.contains("\"changed_rows\":0"), "{stdout}");
}

#[test]
fn tampered_fork_intent_and_assumption_each_fail() {
    let key = fixed32("public_key");
    let checkpoint_bytes = vector("checkpoint");
    let signed_cp = verify_checkpoint(&checkpoint_bytes, &[key]).expect("authentic checkpoint");
    let diff_bundle = vector("diff_bundle");
    let diff_receipt = vector("diff_receipt");
    let diff_request_bytes = vector("diff_request");
    let diff_cert_pin = fixed32("diff_certificate_digest");
    let expected = ScenarioExpectation::decode(&diff_request_bytes).expect("canonical question");

    let empty_bundle = vector("empty_bundle");
    let empty_request_bytes = vector("empty_request");
    let empty_cert_pin = fixed32("empty_certificate_digest");
    let empty_expected =
        ScenarioExpectation::decode(&empty_request_bytes).expect("canonical empty question");

    // --- 1. Authority, key, receipt, pin, and checkpoint anchor failures ---
    assert_eq!(
        verify_scenario_math_expected(&diff_bundle, &[key], None, None, &expected, None)
            .expect_err("omitting both receipt and independent pin must refuse")
            .predicate,
        "scenario_input_authority"
    );

    let mut wrong_pin = diff_cert_pin;
    wrong_pin[0] ^= 1;
    assert_eq!(
        verify_scenario_math_expected(
            &diff_bundle,
            &[key],
            Some(&signed_cp.checkpoint),
            None,
            &expected,
            Some(&wrong_pin),
        )
        .expect_err("wrong certificate pin must refuse")
        .predicate,
        "recipient_certificate"
    );

    let mut bad_receipt = diff_receipt.clone();
    *bad_receipt.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify_scenario_math_expected(
            &diff_bundle,
            &[key],
            Some(&signed_cp.checkpoint),
            Some(&bad_receipt),
            &expected,
            Some(&diff_cert_pin),
        )
        .expect_err("corrupted receipt signature must refuse")
        .predicate,
        "production_receipt"
    );

    assert!(
        verify_scenario_math_expected(
            &diff_bundle,
            &[],
            None,
            Some(&diff_receipt),
            &expected,
            Some(&diff_cert_pin),
        )
        .is_err(),
        "empty trusted key set must refuse"
    );

    let mut wrong_cp = signed_cp.checkpoint;
    wrong_cp.root[0] ^= 1;
    assert_eq!(
        verify_scenario_math_expected(
            &diff_bundle,
            &[key],
            Some(&wrong_cp),
            Some(&diff_receipt),
            &expected,
            Some(&diff_cert_pin),
        )
        .expect_err("mismatched external checkpoint must refuse")
        .predicate,
        "recipient_checkpoint"
    );

    // --- 2. Wrong fork, scope, assumptions, intents digest, or unsupported method ---
    let mut wrong_fork_after = expected.clone();
    wrong_fork_after.fork_at += 1;
    let mut wrong_fork_before = expected.clone();
    wrong_fork_before.fork_at -= 1;
    let mut wrong_from = expected.clone();
    wrong_from.from = wrong_from.from.map(|day| day + 1);
    let mut wrong_activity = expected.clone();
    wrong_activity.activity = true;
    let mut wrong_periods = expected.clone();
    wrong_periods.periods = vec!["FY2026-P02".into()];
    let mut wrong_name = expected.clone();
    wrong_name.name = "other-scenario".into();
    let mut wrong_book = expected.clone();
    wrong_book.book_id[0] ^= 1;
    let mut dropped_assumption = expected.clone();
    dropped_assumption.assumptions.clear();
    let mut mutated_assumption = expected.clone();
    mutated_assumption.assumptions[0][0] ^= 1;
    let mut wrong_intents_digest = expected.clone();
    wrong_intents_digest.intents_digest[0] ^= 1;
    let mut unsupported_method = expected.clone();
    unsupported_method.method = "unrestricted-native-replay:v1".into();

    for (label, altered_question) in [
        ("fork_at+1", wrong_fork_after.clone()),
        ("fork_at-1", wrong_fork_before),
        ("from+1", wrong_from),
        ("activity=true", wrong_activity),
        ("periods", wrong_periods),
        ("name", wrong_name),
        ("book_id", wrong_book),
        ("dropped_assumption", dropped_assumption),
        ("mutated_assumption", mutated_assumption.clone()),
        ("intents_digest", wrong_intents_digest),
        ("unsupported_method", unsupported_method),
    ] {
        let err = verify_scenario_math_expected(
            &diff_bundle,
            &[key],
            Some(&signed_cp.checkpoint),
            Some(&diff_receipt),
            &altered_question,
            Some(&diff_cert_pin),
        )
        .expect_err(&format!("{label} must fail"));
        assert_eq!(err.predicate, "scenario_request", "{label}: {err}");
    }

    // --- 3. Resealed attacker certificates (rehashed + matching question) ---
    // These prove authenticated journal/semantic replay rejects even when the
    // attacker controls both the certificate digest and the expectation pin.
    let base_parts = BundleParts::decode(&diff_bundle);

    let mut reordered = base_parts.clone();
    let (reordered_pin, reordered_q) = reordered.reseal_cert(&expected, |cert| {
        cert.intents.swap(0, 1);
    });
    assert_eq!(
        verify_scenario_math_expected(
            &reordered.encode(),
            &[key],
            None,
            None,
            &reordered_q,
            Some(&reordered_pin),
        )
        .expect_err("reordered intents must fail")
        .predicate,
        "scenario_intents"
    );

    let mut omitted_intent = base_parts.clone();
    let (omitted_pin, omitted_q) = omitted_intent.reseal_cert(&expected, |cert| {
        cert.intents.remove(1);
    });
    assert_eq!(
        verify_scenario_math_expected(
            &omitted_intent.encode(),
            &[key],
            None,
            None,
            &omitted_q,
            Some(&omitted_pin),
        )
        .expect_err("omitted intent must fail")
        .predicate,
        "scenario_intents"
    );

    let mut duplicated_intent = base_parts.clone();
    let (dup_pin, dup_q) = duplicated_intent.reseal_cert(&expected, |cert| {
        let first = cert.intents[0];
        cert.intents.push(first);
    });
    assert_eq!(
        verify_scenario_math_expected(
            &duplicated_intent.encode(),
            &[key],
            None,
            None,
            &dup_q,
            Some(&dup_pin),
        )
        .expect_err("duplicated intent must fail")
        .predicate,
        "scenario_intents"
    );

    let mut altered_output = base_parts.clone();
    let (altered_out_pin, altered_out_q) = altered_output.reseal_cert(&expected, |cert| {
        let last = cert.output.len() - 1;
        cert.output[last] ^= 1;
    });
    assert_eq!(
        verify_scenario_math_expected(
            &altered_output.encode(),
            &[key],
            None,
            None,
            &altered_out_q,
            Some(&altered_out_pin),
        )
        .expect_err("altered diff output bytes must fail")
        .predicate,
        "scenario_recomputation"
    );

    let mut omitted_row = base_parts.clone();
    let (omitted_row_pin, omitted_row_q) = omitted_row.reseal_cert(&expected, |cert| {
        cert.output = omit_last_output_row(&cert.output);
    });
    assert_eq!(
        verify_scenario_math_expected(
            &omitted_row.encode(),
            &[key],
            None,
            None,
            &omitted_row_q,
            Some(&omitted_row_pin),
        )
        .expect_err("omitted output row must fail")
        .predicate,
        "scenario_recomputation"
    );

    let mut bad_seq_map_digest = base_parts.clone();
    let (bad_map_pin, bad_map_q) = bad_seq_map_digest.reseal_cert(&expected, |cert| {
        cert.map_digest[0] ^= 1;
    });
    assert_eq!(
        verify_scenario_math_expected(
            &bad_seq_map_digest.encode(),
            &[key],
            None,
            None,
            &bad_map_q,
            Some(&bad_map_pin),
        )
        .expect_err("SeqMap digest mismatch must fail")
        .predicate,
        "scenario_seq_map"
    );

    let mut mutated_seq_map_bytes = base_parts.clone();
    let last_map = mutated_seq_map_bytes.seq_map.len() - 1;
    mutated_seq_map_bytes.seq_map[last_map] ^= 1;
    assert_eq!(
        verify_scenario_math_expected(
            &mutated_seq_map_bytes.encode(),
            &[key],
            None,
            None,
            &expected,
            Some(&diff_cert_pin),
        )
        .expect_err("mutated SeqMap bytes must fail")
        .predicate,
        "scenario_seq_map"
    );

    let mut bad_body_digest = base_parts.clone();
    let (bad_body_pin, bad_body_q) = bad_body_digest.reseal_cert(&expected, |cert| {
        cert.body_digest[0] ^= 1;
    });
    assert_eq!(
        verify_scenario_math_expected(
            &bad_body_digest.encode(),
            &[key],
            None,
            None,
            &bad_body_q,
            Some(&bad_body_pin),
        )
        .expect_err("mutated scenario body digest must fail")
        .predicate,
        "scenario_records"
    );

    // Unresealed certificate digest mismatch is caught before any fold.
    let mut bad_cert_digest = base_parts.clone();
    let last_cert = bad_cert_digest.certificate.len() - 1;
    bad_cert_digest.certificate[last_cert] ^= 1;
    assert_eq!(
        verify_scenario_math_expected(
            &bad_cert_digest.encode(),
            &[key],
            None,
            None,
            &expected,
            Some(&diff_cert_pin),
        )
        .expect_err("corrupted certificate digest must fail")
        .predicate,
        "certificate_digest"
    );

    // --- 4. Tampered intent payload inside the authenticated trunk prefix ---
    let mut tampered_intent = base_parts.clone();
    let needle = b"assumed-sale";
    let pos = tampered_intent
        .trunk
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("pinned trunk prefix contains the assumed-sale Plan record");
    tampered_intent.trunk[pos] ^= 1;
    assert_eq!(
        verify_scenario_math_expected(
            &tampered_intent.encode(),
            &[key],
            None,
            None,
            &expected,
            Some(&diff_cert_pin),
        )
        .expect_err("tampered intent payload bytes must fail")
        .predicate,
        "record_derivation"
    );

    // --- 5. Tampered / re-typed / omitted assumption & evidence documents ---
    let assumption_oid = expected.assumptions[0];
    let assumption_index = base_parts
        .documents
        .iter()
        .position(|doc| doc.oid == assumption_oid)
        .expect("bundle includes assumption document");

    let mut tampered_assumption_bytes = base_parts.clone();
    tampered_assumption_bytes.documents[assumption_index].bytes[0] ^= 1;
    assert_eq!(
        verify_scenario_math_expected(
            &tampered_assumption_bytes.encode(),
            &[key],
            None,
            None,
            &expected,
            Some(&diff_cert_pin),
        )
        .expect_err("tampered assumption document bytes must fail")
        .predicate,
        "scenario_documents"
    );

    let mut tampered_assumption_kind = base_parts.clone();
    tampered_assumption_kind.documents[assumption_index].kind ^= 1;
    assert_eq!(
        verify_scenario_math_expected(
            &tampered_assumption_kind.encode(),
            &[key],
            None,
            None,
            &expected,
            Some(&diff_cert_pin),
        )
        .expect_err("tampered assumption document kind must fail")
        .predicate,
        "scenario_documents"
    );

    let mut omitted_assumption = base_parts.clone();
    omitted_assumption.documents.remove(assumption_index);
    assert_eq!(
        verify_scenario_math_expected(
            &omitted_assumption.encode(),
            &[key],
            None,
            None,
            &expected,
            Some(&diff_cert_pin),
        )
        .expect_err("omitted assumption document must fail")
        .predicate,
        "scenario_documents"
    );

    let mut unsorted_docs = base_parts.clone();
    unsorted_docs.documents.swap(0, 1);
    assert_eq!(
        verify_scenario_math_expected(
            &unsorted_docs.encode(),
            &[key],
            None,
            None,
            &expected,
            Some(&diff_cert_pin),
        )
        .expect_err("unsorted document closure must fail")
        .predicate,
        "scenario_documents"
    );

    // Even an EMPTY diff refuses an omitted assumption document.
    let mut empty_without_assumption = BundleParts::decode(&empty_bundle);
    assert_eq!(empty_without_assumption.documents.len(), 1);
    empty_without_assumption.documents.clear();
    assert_eq!(
        verify_scenario_math_expected(
            &empty_without_assumption.encode(),
            &[key],
            None,
            None,
            &empty_expected,
            Some(&empty_cert_pin),
        )
        .expect_err("empty diff without its assumption document must fail")
        .predicate,
        "scenario_documents"
    );

    // --- 6. Unsupported bundle profile/method & framing errors ---
    let mut wrong_bundle_method = base_parts.clone();
    wrong_bundle_method.method = "native-original-additive-dimensioned:v1".into();
    assert_eq!(
        verify_scenario_math_expected(
            &wrong_bundle_method.encode(),
            &[key],
            None,
            None,
            &expected,
            Some(&diff_cert_pin),
        )
        .expect_err("bundle/request method mismatch must fail")
        .predicate,
        "scenario_profile"
    );

    let mut wrong_bundle_format = base_parts;
    wrong_bundle_format.format = b"fa:scenario-math-bundle:v99".to_vec();
    assert_eq!(
        verify_scenario_math_expected(
            &wrong_bundle_format.encode(),
            &[key],
            None,
            None,
            &expected,
            Some(&diff_cert_pin),
        )
        .expect_err("unsupported bundle format must fail")
        .predicate,
        "scenario_profile"
    );
    assert_eq!(
        BundleParts::decode(&diff_bundle).format,
        SCENARIO_MATH_BUNDLE_FORMAT
    );

    let mut trailing = diff_bundle.clone();
    trailing.push(0);
    assert!(
        verify_scenario_math_expected(
            &trailing,
            &[key],
            None,
            None,
            &expected,
            Some(&diff_cert_pin),
        )
        .is_err(),
        "trailing garbage byte must fail"
    );
    assert!(
        verify_scenario_math_expected(
            &diff_bundle[..diff_bundle.len() - 1],
            &[key],
            None,
            None,
            &expected,
            Some(&diff_cert_pin),
        )
        .is_err(),
        "truncated bundle must fail"
    );

    // --- 7. Standalone `fa-verify scenario` CLI refuses every tamper vector (exit 8 / 2) ---
    let dir = temp_dir("tamper");
    let key_hex = hex_of(&key);
    let diff_pin_hex = hex_of(&diff_cert_pin);
    let good_bundle_path = write_file(&dir, "good.fab", &diff_bundle);
    let good_req_path = write_file(&dir, "good.question", &diff_request_bytes);
    let wrong_fork_req_path = write_file(
        &dir,
        "wrong-fork.question",
        &wrong_fork_after.encode().unwrap(),
    );
    let wrong_assumption_req_path = write_file(
        &dir,
        "wrong-assumption.question",
        &mutated_assumption.encode().unwrap(),
    );
    let tampered_intent_path = write_file(&dir, "tampered-intent.fab", &tampered_intent.encode());
    let tampered_assumption_path = write_file(
        &dir,
        "tampered-assumption.fab",
        &tampered_assumption_bytes.encode(),
    );
    let omitted_row_path = write_file(&dir, "omitted-row.fab", &omitted_row.encode());
    let omitted_row_req_path = write_file(
        &dir,
        "omitted-row.question",
        &omitted_row_q.encode().unwrap(),
    );
    let omitted_row_pin_hex = hex_of(&omitted_row_pin);

    // Missing authority flags (--receipt / --expect) -> usage exit 2.
    let (code, stdout, _stderr) = decode_output(&run_bin(&[
        "scenario",
        good_bundle_path.to_str().unwrap(),
        "--key",
        &key_hex,
        "--scenario-request",
        good_req_path.to_str().unwrap(),
        "--json",
    ]));
    assert_eq!(code, 2, "{stdout}");
    assert!(!stdout.contains("\"verdict\":\"verified\""), "{stdout}");

    // Tampered fork, assumption, intent, and omitted output row -> exit 8.
    for (label, fab, req, pin, expected_predicate) in [
        (
            "wrong_fork",
            &good_bundle_path,
            &wrong_fork_req_path,
            diff_pin_hex.as_str(),
            "scenario_request",
        ),
        (
            "wrong_assumption_question",
            &good_bundle_path,
            &wrong_assumption_req_path,
            diff_pin_hex.as_str(),
            "scenario_request",
        ),
        (
            "tampered_intent",
            &tampered_intent_path,
            &good_req_path,
            diff_pin_hex.as_str(),
            "record_derivation",
        ),
        (
            "tampered_assumption_bytes",
            &tampered_assumption_path,
            &good_req_path,
            diff_pin_hex.as_str(),
            "scenario_documents",
        ),
        (
            "omitted_output_row",
            &omitted_row_path,
            &omitted_row_req_path,
            omitted_row_pin_hex.as_str(),
            "scenario_recomputation",
        ),
    ] {
        let (code, stdout, stderr) = decode_output(&run_bin(&[
            "scenario",
            fab.to_str().unwrap(),
            "--key",
            &key_hex,
            "--expect",
            pin,
            "--scenario-request",
            req.to_str().unwrap(),
            "--json",
        ]));
        assert_eq!(code, 8, "{label}: {stdout}\n{stderr}");
        assert!(
            !stdout.contains("\"verdict\":\"verified\""),
            "{label}: {stdout}"
        );
        assert!(
            stdout.contains(&format!("\"check\":\"{expected_predicate}\"")),
            "{label}: expected `{expected_predicate}` in {stdout}"
        );
    }
}
