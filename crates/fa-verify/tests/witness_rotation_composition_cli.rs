//! Actual executable composition of recipient-owned policy rotation with
//! native recorded history, accounting requests, receipts and index derivation.
//! All signatures are independent frozen vectors. Tests never sign anything.

#[path = "support/recorded_rotation.rs"]
mod fixture;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use fa_verify::BalanceScope;
use fa_verify::blake3::hex;
use fa_verify::bundle::{
    BUNDLE_FORMAT, BundleScope, Completeness, FOLD_DOMAIN, FOLD_VERSION, Manifest, Summary,
    bundle_digest, manifest_md,
};
use fa_verify::checkpoint::signer_key_id;
use fa_verify::checkpoint::witness::bundle::{
    MAX_WITNESSED_BUNDLE_BYTES, MAX_WITNESSED_RECEIPT_BYTES,
};
use fa_verify::scope::{SCOPE_FORMAT, ScopeClaim};
use fixture::{Artifact, SECRET, artifact, consistency, decode, legacy_prefix, rotation_fixture};

fn receipt_fixture(name: &str) -> Vec<u8> {
    include_str!("fixtures/checkpoint_witness_rotation_receipts_v1.txt")
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find_map(|(key, value)| (key == name).then(|| decode(value.trim())))
        .expect("independently signed receipt fixture")
}

fn directory() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let path = std::env::temp_dir().join(format!(
            "fa-witness-rotation-composition-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create retained diagnostic directory: {error}"),
        }
    }
}

struct Case {
    dir: PathBuf,
    args: Vec<OsString>,
    previous: Artifact,
    candidate: Artifact,
    proof: Vec<u8>,
}

fn request(previous: Artifact, candidate: Artifact) -> Case {
    let original = decode(if previous.envelopes.is_empty() {
        fixture::vectors::EMPTY_OLD
    } else {
        fixture::vectors::OLD
    });
    // The additive retiring fixture preserves every non-policy body field.
    assert_eq!(previous.bytes[..181], original[..181]);
    assert_eq!(previous.bytes[213], original[213]);
    let dir = directory();
    let proof = consistency(&previous, &candidate);
    for (name, bytes) in [
        ("previous", &previous.bytes),
        ("candidate", &candidate.bytes),
        ("consistency", &proof),
        ("recorded", &candidate.prefix),
    ] {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
    let mut args = vec!["witness".into(), "rotate".into(), "--json".into()];
    for (flag, value) in [
        ("--previous", dir.join("previous").into_os_string()),
        ("--checkpoint", dir.join("candidate").into_os_string()),
        ("--consistency", dir.join("consistency").into_os_string()),
        ("--recorded-prefix", dir.join("recorded").into_os_string()),
        (
            "--expect-previous-body",
            hex(&previous.signed.body_digest).into(),
        ),
        ("--expect-book", "42".repeat(16).into()),
        ("--expect-branch", "00".repeat(16).into()),
        ("--expect-policy", "56".repeat(32).into()),
        ("--publisher-key", fixture::vectors::PUBLISHER.into()),
        ("--witness-key", fixture::vectors::WITNESS_A.into()),
        ("--witness-key", fixture::vectors::WITNESS_B.into()),
        ("--quorum", "2".into()),
        ("--next-policy", "55".repeat(32).into()),
        ("--next-publisher-key", fixture::vectors::WITNESS_B.into()),
        ("--next-witness-key", fixture::vectors::PUBLISHER.into()),
        ("--next-witness-key", fixture::vectors::WITNESS_A.into()),
        ("--next-quorum", "2".into()),
        ("--from-seq", "20".into()),
        ("--until-seq", "21".into()),
    ] {
        args.extend([flag.into(), value]);
    }
    Case {
        dir,
        args,
        previous,
        candidate,
        proof,
    }
}

fn grown(bytes: &str, rows: &[(u64, i32)]) -> Case {
    request(
        artifact(rotation_fixture("old_other_policy"), &[(7, 100)]),
        artifact(decode(bytes), rows),
    )
}

fn positive() -> Case {
    grown(fixture::vectors::GOOD, &[(7, 100), (11, -100)])
}

fn empty() -> Case {
    request(
        artifact(rotation_fixture("empty_old_other_policy"), &[]),
        artifact(decode(fixture::vectors::EMPTY_NEW), &[]),
    )
}

fn set(args: &mut [OsString], flag: &str, value: impl Into<OsString>) {
    let at = args.iter().position(|arg| arg == flag).unwrap();
    args[at + 1] = value.into();
}

fn remove(args: &mut Vec<OsString>, flag: &str) {
    let at = args.iter().position(|arg| arg == flag).unwrap();
    drop(args.drain(at..at + 2));
}

fn run(args: &[OsString]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fa-verify"))
        .args(args)
        .output()
        .expect("execute independent verifier")
}

fn result(output: Output, expected_exit: i32) -> String {
    let text = String::from_utf8(output.stdout).unwrap();
    let error = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(expected_exit), "{text}\n{error}");
    assert_eq!(text.lines().count(), 1, "one buffered JSON report: {text}");
    if expected_exit == 0 {
        assert!(error.is_empty(), "{error}");
        assert!(text.contains("\"verified\":true"), "{text}");
        assert!(text.contains("\"event\":\"proof_verified\""), "{text}");
        assert!(text.contains("\"pin_written\":false"), "{text}");
    } else {
        assert!(text.contains("\"verified\":false"), "{text}");
        assert!(
            !text.contains("proof_verified"),
            "no partial success: {text}"
        );
    }
    for forbidden in [String::from_utf8(SECRET.to_vec()).unwrap(), hex(SECRET)] {
        assert!(!text.contains(&forbidden), "payload escaped into stdout");
        assert!(!error.contains(&forbidden), "payload escaped into stderr");
    }
    text
}

fn assert_recorded_boundary_refusal(output: Output) {
    let text = result(output, 8);
    assert!(text.contains("\"event\":\"error\""), "{text}");
    assert!(
        text.contains(concat!(
            "\"message\":\"retained checkpoint commits 1 records through its sequence; ",
            "the complete candidate prefix places 2 there\"",
        )),
        "expected the retained recorded-boundary count mismatch: {text}"
    );
}

fn unchanged(case: &Case) {
    for (name, expected) in [
        ("previous", &case.previous.bytes),
        ("candidate", &case.candidate.bytes),
        ("consistency", &case.proof),
        ("recorded", &case.candidate.prefix),
    ] {
        assert_eq!(&std::fs::read(case.dir.join(name)).unwrap(), expected);
    }
}

#[derive(Default)]
struct Wire(Vec<u8>);

impl Wire {
    fn fixed(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.extend_from_slice(bytes);
        self
    }
    fn u8(&mut self, value: u8) -> &mut Self {
        self.fixed(&[value])
    }
    fn u16(&mut self, value: u16) -> &mut Self {
        self.fixed(&value.to_le_bytes())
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
    fn i32(&mut self, value: i32) -> &mut Self {
        self.fixed(&value.to_le_bytes())
    }
    fn i128(&mut self, value: i128) -> &mut Self {
        self.fixed(&value.to_le_bytes())
    }
    fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.u32(u32::try_from(bytes.len()).unwrap()).fixed(bytes)
    }
}

fn cell(account: u128, unit: u32, day: Option<i32>) -> BalanceScope {
    BalanceScope {
        account,
        unit,
        effective_through: day,
    }
}

fn cell_request(cell: BalanceScope) -> String {
    format!(
        "{:032x}:{}:{}:0:0",
        cell.account,
        cell.unit,
        cell.effective_through
            .map_or_else(|| "none".into(), |day| day.to_string()),
    )
}

/// Encode existing bundle/proof formats, leaving every signed checkpoint byte
/// intact. Prefix/account scopes here use independently signed empty journals;
/// an explicit empty entries selection is also valid at a nonempty checkpoint.
fn bundle(anchor: &Artifact, scope: BundleScope, cells: &[BalanceScope]) -> Vec<u8> {
    let cp = &anchor.signed.checkpoint;
    if !matches!(&scope, BundleScope::Entries(_)) {
        assert_eq!(cp.leaf_count, 0);
    }
    let manifest = Manifest {
        book_id: cp.book_id,
        branch_id: cp.branch_id,
        through_seq: cp.through_seq,
        leaf_count: cp.leaf_count,
        checkpoint_oid: anchor.signed.oid,
        completeness: scope.admissible(cp.leaf_count),
        scope,
    };
    let summary = Summary {
        format: (1, 0),
        entries: 0,
        documents: 0,
        inline: 0,
        balances: vec![(FOLD_DOMAIN.to_vec(), FOLD_VERSION); cells.len()],
        approvals: None,
        closures: None,
        connector_proofs: None,
        signer_proofs: None,
        recording_records: None,
    };
    let mut out = Wire::default();
    out.bytes(BUNDLE_FORMAT)
        .u16(1)
        .u16(0)
        .fixed(&cp.book_id)
        .fixed(&cp.branch_id)
        .u64(cp.through_seq)
        .u64(cp.leaf_count)
        .fixed(&anchor.signed.oid);
    match &manifest.scope {
        BundleScope::Prefix => {
            out.u8(1);
        }
        BundleScope::Account(claim) => {
            out.u8(2).u128(claim.account).i32(claim.from).i32(claim.to);
        }
        BundleScope::Entries(leaves) => {
            assert!(leaves.is_empty());
            out.u8(3).u32(0);
        }
    }
    match manifest.completeness {
        Completeness::SeqRangeComplete { from, to } => {
            out.u8(1).u64(from).u64(to);
        }
        Completeness::ScopeIndexComplete => {
            out.u8(2);
        }
        Completeness::FilterAttested => {
            out.u8(3);
        }
    }
    out.bytes(&anchor.bytes);
    match &manifest.scope {
        BundleScope::Prefix => {
            out.bytes(&legacy_prefix(anchor));
        }
        BundleScope::Account(claim) => {
            let mut proof = Wire::default();
            proof
                .bytes(SCOPE_FORMAT)
                .fixed(&cp.encode())
                .u64(0)
                .u128(claim.account)
                .i32(claim.from)
                .i32(claim.to)
                .u64(0)
                .u32(0)
                .u8(0)
                .u8(0);
            out.bytes(&proof.0);
        }
        BundleScope::Entries(_) => {
            out.u32(0);
        }
    }
    out.u32(0).u32(u32::try_from(cells.len()).unwrap());
    for cell in cells {
        assert_eq!(cp.leaf_count, 0);
        let mut proof = Wire::default();
        proof
            .bytes(fa_verify::migration_balance::BALANCE_FORMAT_V3)
            .fixed(&cp.encode())
            .u128(cell.account)
            .u32(cell.unit);
        if let Some(day) = cell.effective_through {
            proof.u8(1).i32(day);
        } else {
            proof.u8(0);
        }
        proof.i128(0).i128(0).u32(0).u32(0).u32(0);
        out.bytes(FOLD_DOMAIN).u16(FOLD_VERSION).bytes(&proof.0);
    }
    out.bytes(manifest_md(&manifest, &summary).as_bytes());
    out.0
}

fn add_bundle(case: &mut Case, scope: BundleScope, cells: &[BalanceScope]) {
    std::fs::write(
        case.dir.join("bundle"),
        bundle(&case.candidate, scope.clone(), cells),
    )
    .unwrap();
    case.args.extend([
        "--bundle".into(),
        case.dir.join("bundle").into_os_string(),
        "--expect-documents".into(),
        "inline".into(),
        "--expect-receipt".into(),
        "optional".into(),
        "--expect-scope".into(),
    ]);
    match scope {
        BundleScope::Prefix => case.args.push("prefix".into()),
        BundleScope::Entries(leaves) => {
            assert!(leaves.is_empty());
            case.args
                .extend(["entries".into(), "--expect-leaves".into(), "none".into()]);
        }
        BundleScope::Account(claim) => {
            case.args.extend([
                "account".into(),
                "--expect-account".into(),
                format!("{:032x}", claim.account).into(),
                "--expect-days".into(),
                format!("{}:{}", claim.from, claim.to).into(),
            ]);
        }
    }
}

fn account_scope() -> BundleScope {
    BundleScope::Account(ScopeClaim {
        account: 99,
        from: 0,
        to: 1,
    })
}

fn indexed() -> Case {
    let mut case = empty();
    add_bundle(&mut case, account_scope(), &[]);
    std::fs::write(case.dir.join("index"), &case.candidate.prefix).unwrap();
    case.args.extend([
        "--index-prefix".into(),
        case.dir.join("index").into_os_string(),
        "--expect-no-balances".into(),
    ]);
    case
}

#[test]
fn native_recorded_rotation_accepts_late_effective_dates_and_preserves_every_input() {
    let case = positive();
    let text = result(run(&case.args), 0);
    for expected in [
        "\"proof_kind\":\"witnessed_checkpoint_rotation\"",
        "\"continuity_scope\":\"consistency\"",
        "\"recorded_boundary\":{",
        "\"status\":\"verified\"",
        "\"scope\":\"recomputation\"",
        "\"appended_records\":\"1\"",
        "\"through_seq\":\"20\"",
        "\"leaf_count\":\"2\"",
        "retained_recorded_boundary",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert_eq!(result(run(&case.args), 0), text);
    unchanged(&case);
}

#[test]
fn recorded_backfill_and_boundary_fail_without_weakening_tree_only_rotation() {
    for (frame, second_sequence) in [
        (fixture::vectors::BACKFILL, 8),
        (fixture::vectors::BOUNDARY, 10),
    ] {
        let mut case = grown(frame, &[(7, 100), (second_sequence, -100)]);
        assert_recorded_boundary_refusal(run(&case.args));
        remove(&mut case.args, "--recorded-prefix");
        let tree_only = result(run(&case.args), 0);
        assert!(tree_only.contains("\"status\":\"not_checked\""));
        assert!(tree_only.contains("\"appended_records\":null"));
        unchanged(&case);
    }
}

#[test]
fn explicit_complete_prefix_cannot_be_replaced_by_legacy_empty_or_corrupt_bytes() {
    let case = empty();
    let ok = result(run(&case.args), 0);
    assert!(ok.contains("\"appended_records\":\"0\""));
    let mut wrong_book = case.candidate.prefix.clone();
    let offset = 4 + fa_verify::proof::production::derivation::PREFIX_FORMAT_V2.len();
    wrong_book[offset] ^= 1;
    let mut trailing = case.candidate.prefix.clone();
    trailing.extend_from_slice(SECRET);
    for bytes in [
        legacy_prefix(&case.candidate),
        vec![],
        case.candidate.prefix[..case.candidate.prefix.len() - 1].to_vec(),
        case.previous.prefix.clone(),
        wrong_book,
        trailing,
    ] {
        let path = case.dir.join("invalid-prefix");
        std::fs::write(&path, bytes).unwrap();
        let mut args = case.args.clone();
        set(&mut args, "--recorded-prefix", path.into_os_string());
        result(run(&args), 8);
    }
    unchanged(&case);
}

#[test]
fn rotation_composes_native_recorded_history_with_an_exact_bundle_selection() {
    let mut case = positive();
    add_bundle(&mut case, BundleScope::Entries(vec![]), &[]);
    case.args.push("--expect-no-balances".into());
    let text = result(run(&case.args), 0);
    for expected in [
        "\"proof_kind\":\"witnessed_checkpoint_rotation_bundle\"",
        "\"proof_kind\":\"witnessed_bundle\"",
        "\"bundle\":{",
        "\"appended_records\":\"1\"",
        "witnessed_checkpoint_binding",
        "requested_bundle_scope",
        "requested_balance_set",
        "membership_only",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert_eq!(result(run(&case.args), 0), text);
    unchanged(&case);
}

#[test]
fn exact_balance_sets_and_gross_amounts_remain_required_after_rotation() {
    let cells = [cell(10, 1, None), cell(20, 2, Some(-100))];
    let mut case = empty();
    add_bundle(&mut case, BundleScope::Prefix, &cells);
    for requested in cells.iter().rev() {
        case.args
            .extend(["--expect-balance".into(), cell_request(*requested).into()]);
    }
    let passed = result(run(&case.args), 0);
    assert!(passed.contains("requested_balance_amounts"));
    let mut wrong_amount = case.args.clone();
    set(
        &mut wrong_amount,
        "--expect-balance",
        format!("{:032x}:2:-100:1:0", 20),
    );
    let failed = result(run(&wrong_amount), 8);
    assert!(failed.contains("requested_balance_amounts"));
    assert!(failed.contains("\"status\":\"fail\""));
    let mut missing_cell = case.args.clone();
    remove(&mut missing_cell, "--expect-balance");
    assert!(result(run(&missing_cell), 8).contains("requested_balance_set"));
    let mut no_cells = missing_cell;
    remove(&mut no_cells, "--expect-balance");
    no_cells.push("--expect-no-balances".into());
    assert!(result(run(&no_cells), 8).contains("requested_balance_set"));
    unchanged(&case);
}

#[test]
fn receipt_authority_moves_to_the_incoming_publisher_even_when_old_publisher_is_a_witness() {
    let mut case = empty();
    add_bundle(&mut case, BundleScope::Prefix, &[]);
    let bytes = std::fs::read(case.dir.join("bundle")).unwrap();
    assert_eq!(bytes, receipt_fixture("empty_prefix_bundle"));
    assert_eq!(
        bundle_digest(&bytes).as_slice(),
        receipt_fixture("empty_prefix_bundle_digest")
    );
    set(&mut case.args, "--expect-receipt", "publisher");
    case.args.extend([
        "--receipt".into(),
        case.dir.join("receipt").into_os_string(),
    ]);
    let incoming = receipt_fixture("incoming_publisher_receipt");
    std::fs::write(case.dir.join("receipt"), &incoming).unwrap();
    let accepted = result(run(&case.args), 0);
    let key: [u8; 32] = decode(fixture::vectors::WITNESS_B).try_into().unwrap();
    assert!(accepted.contains(&format!(
        "\"publisher_key_id\":\"{}\"",
        hex(&signer_key_id(&key))
    )));
    std::fs::write(
        case.dir.join("receipt"),
        receipt_fixture("retiring_publisher_receipt"),
    )
    .unwrap();
    let refused = result(run(&case.args), 8);
    assert!(refused.contains("requested_publisher_receipt"));
    assert!(refused.contains("not name as trusted"));
    // Optional means a receipt may be absent, not that an invalid one is ignored.
    set(&mut case.args, "--expect-receipt", "optional");
    result(run(&case.args), 8);
    std::fs::write(case.dir.join("receipt"), &incoming).unwrap();
    result(run(&case.args), 0);
    unchanged(&case);
}

#[test]
fn successful_rotation_does_not_accept_a_stale_bundle_or_another_signature_artifact() {
    let mut case = empty();
    add_bundle(&mut case, BundleScope::Prefix, &[]);
    result(run(&case.args), 0);
    let mut subset = case.candidate.bytes[..214].to_vec();
    let incoming: [u8; 32] = decode(fixture::vectors::WITNESS_B).try_into().unwrap();
    let id = signer_key_id(&incoming);
    let row = case.candidate.bytes[218..]
        .as_chunks::<102>()
        .0
        .iter()
        .find(|row| row[..32] == id)
        .unwrap();
    subset.extend_from_slice(&1u32.to_le_bytes());
    subset.extend_from_slice(row);
    let subset = artifact(subset, &[]);
    assert_eq!(subset.signed.body_digest, case.candidate.signed.body_digest);
    assert_ne!(subset.signed.oid, case.candidate.signed.oid);
    for anchor in [&case.previous, &subset] {
        std::fs::write(
            case.dir.join("bundle"),
            bundle(anchor, BundleScope::Prefix, &[]),
        )
        .unwrap();
        let failed = result(run(&case.args), 8);
        assert!(failed.contains("witnessed_checkpoint_binding"));
        assert!(failed.contains("\"status\":\"fail\""));
    }
    unchanged(&case);
}

#[test]
fn selected_scope_and_required_receipt_fail_the_entire_composed_verdict() {
    let mut case = empty();
    add_bundle(&mut case, BundleScope::Prefix, &[]);
    result(run(&case.args), 0);
    let mut mismatch = case.args.clone();
    set(&mut mismatch, "--expect-scope", "entries");
    mismatch.extend(["--expect-leaves".into(), "none".into()]);
    assert!(result(run(&mismatch), 8).contains("requested_bundle_scope"));
    set(&mut case.args, "--expect-receipt", "publisher");
    let failed = result(run(&case.args), 8);
    assert!(failed.contains("requested_publisher_receipt"));
    assert_eq!(failed.matches("\"verified\":false").count(), 2);
    let mut human = case.args.clone();
    human.retain(|arg| arg != "--json");
    let output = run(&human);
    assert_eq!(output.status.code(), Some(8));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.starts_with("Verification failed:"), "{text}");
    assert!(!text.contains("Verified recipient policy handoff"));
    assert!(!text.contains(std::str::from_utf8(SECRET).unwrap()));
    unchanged(&case);
}

#[test]
fn full_payload_index_and_recorded_boundary_are_separate_composable_requirements() {
    let mut case = indexed();
    let text = result(run(&case.args), 0);
    for expected in [
        "\"scope_index_derivation\":\"payload_recomputed\"",
        "payload_scope_index_derivation",
        "\"appended_records\":\"0\"",
        "scope_index_complete",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert_eq!(result(run(&case.args), 0), text);
    remove(&mut case.args, "--recorded-prefix");
    let index_only = result(run(&case.args), 0);
    assert!(index_only.contains("\"scope_index_derivation\":\"payload_recomputed\""));
    assert!(index_only.contains("\"status\":\"not_checked\""));
    remove(&mut case.args, "--index-prefix");
    let signed_only = result(run(&case.args), 0);
    assert!(signed_only.contains("\"scope_index_derivation\":\"signed\""));
    unchanged(&case);
}

#[test]
fn malformed_or_retained_index_prefix_cannot_downgrade_a_valid_rotation() {
    let case = indexed();
    result(run(&case.args), 0);
    let mut trailing = case.candidate.prefix.clone();
    trailing.extend_from_slice(SECRET);
    for bytes in [
        legacy_prefix(&case.candidate),
        case.previous.prefix.clone(),
        case.candidate.prefix[..case.candidate.prefix.len() - 1].to_vec(),
        trailing,
    ] {
        std::fs::write(case.dir.join("index"), bytes).unwrap();
        let failed = result(run(&case.args), 8);
        assert!(!failed.contains("\"scope_index_derivation\":\"payload_recomputed\""));
    }
    unchanged(&case);
}

#[test]
fn independently_retained_body_is_checked_before_any_candidate_or_composed_file() {
    let mut case = indexed();
    set(&mut case.args, "--expect-previous-body", "00".repeat(32));
    for flag in [
        "--checkpoint",
        "--consistency",
        "--recorded-prefix",
        "--index-prefix",
        "--bundle",
    ] {
        set(
            &mut case.args,
            flag,
            case.dir.join("absent").into_os_string(),
        );
    }
    case.args.extend([
        "--receipt".into(),
        case.dir.join("absent-receipt").into_os_string(),
    ]);
    let failed = result(run(&case.args), 8);
    assert!(failed.contains("independently retained body digest"));
    unchanged(&case);
}

#[test]
fn invalid_handoff_or_recorded_suffix_precedes_opening_the_bundle() {
    let mut bad = grown(fixture::vectors::BACKFILL, &[(7, 100), (8, -100)]);
    add_bundle(&mut bad, BundleScope::Entries(vec![]), &[]);
    set(
        &mut bad.args,
        "--bundle",
        bad.dir.join("absent").into_os_string(),
    );
    assert_recorded_boundary_refusal(run(&bad.args));
    let mut good = positive();
    add_bundle(&mut good, BundleScope::Entries(vec![]), &[]);
    set(
        &mut good.args,
        "--bundle",
        good.dir.join("absent").into_os_string(),
    );
    result(run(&good.args), 5);
    let mut broken_proof = good.proof.clone();
    *broken_proof.last_mut().unwrap() ^= 1;
    std::fs::write(good.dir.join("consistency"), broken_proof).unwrap();
    result(run(&good.args), 8);
}

#[test]
fn every_composed_request_is_admitted_before_opening_the_retained_pin() {
    let mut case = indexed();
    set(
        &mut case.args,
        "--previous",
        case.dir.join("absent").into_os_string(),
    );
    for flag in [
        "--bundle",
        "--expect-scope",
        "--expect-documents",
        "--expect-receipt",
    ] {
        let mut args = case.args.clone();
        remove(&mut args, flag);
        result(run(&args), 2);
    }
    for flag in ["--bundle", "--recorded-prefix", "--index-prefix"] {
        let mut args = case.args.clone();
        args.extend([flag.into(), case.dir.join("absent").into_os_string()]);
        result(run(&args), 2);
    }
    for (flag, value) in [
        ("--index-baseline-prefix", "missing"),
        ("--index-delta-record", "missing"),
        ("--expect-balance", "bad"),
        (
            "--expect-balance",
            "00000000000000000000000000000001:1:none:0:0",
        ),
        ("--expect-days", "2:1"),
    ] {
        let mut args = case.args.clone();
        args.extend([flag.into(), value.into()]);
        result(run(&args), 2);
    }
    let mut wrong_scope = case.args.clone();
    remove(&mut wrong_scope, "--expect-account");
    remove(&mut wrong_scope, "--expect-days");
    set(&mut wrong_scope, "--expect-scope", "prefix");
    result(run(&wrong_scope), 2);
}

#[test]
fn all_composed_files_share_one_budget_and_receipt_keeps_its_own_cap() {
    let case = indexed();
    let sparse = case.dir.join("large");
    let file = std::fs::File::create(&sparse).unwrap();
    file.set_len(u64::try_from(MAX_WITNESSED_BUNDLE_BYTES).unwrap())
        .unwrap();
    drop(file);
    // Each file fits the standalone limit; already consumed checkpoint/proof
    // bytes make it exceed the aggregate budget before decoder work.
    for flag in ["--recorded-prefix", "--index-prefix", "--bundle"] {
        let mut args = case.args.clone();
        set(&mut args, flag, sparse.clone().into_os_string());
        assert!(result(run(&args), 8).contains("input exceeds"));
    }
    let receipt = case.dir.join("large-receipt");
    let file = std::fs::File::create(&receipt).unwrap();
    file.set_len(u64::try_from(MAX_WITNESSED_RECEIPT_BYTES + 1).unwrap())
        .unwrap();
    drop(file);
    let mut args = case.args.clone();
    args.extend(["--receipt".into(), receipt.into_os_string()]);
    assert!(result(run(&args), 8).contains("input exceeds"));

    // Charge repeated reads independently: the SAME native prefix is supplied
    // for continuity and index derivation, alongside a normal-sized receipt.
    let receipt = receipt_fixture("incoming_publisher_receipt");
    std::fs::write(case.dir.join("bounded-receipt"), &receipt).unwrap();
    let consumed = case.previous.bytes.len()
        + case.candidate.bytes.len()
        + case.proof.len()
        + case.candidate.prefix.len() * 2
        + receipt.len();
    let exact = case.dir.join("one-byte-over-remaining");
    let file = std::fs::File::create(&exact).unwrap();
    file.set_len(u64::try_from(MAX_WITNESSED_BUNDLE_BYTES - consumed + 1).unwrap())
        .unwrap();
    drop(file);
    let mut args = case.args.clone();
    set(
        &mut args,
        "--index-prefix",
        case.dir.join("recorded").into_os_string(),
    );
    set(&mut args, "--bundle", exact.into_os_string());
    args.extend([
        "--receipt".into(),
        case.dir.join("bounded-receipt").into_os_string(),
    ]);
    assert!(result(run(&args), 8).contains("input exceeds"));
    unchanged(&case);
}

#[cfg(unix)]
#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "the default filesystem rejects non-UTF-8 names"
)]
fn non_utf8_composed_paths_work_but_non_ascii_request_values_do_not() {
    use std::os::unix::ffi::OsStringExt;

    let mut case = indexed();
    for (index, (flag, source)) in [
        ("--recorded-prefix", "recorded"),
        ("--index-prefix", "index"),
        ("--bundle", "bundle"),
    ]
    .iter()
    .enumerate()
    {
        let path = case
            .dir
            .join(OsString::from_vec(vec![b'x', index as u8 + b'0', 0xff]));
        std::fs::copy(case.dir.join(source), &path).unwrap();
        set(&mut case.args, flag, path.into_os_string());
    }
    result(run(&case.args), 0);
    let mut invalid = case.args.clone();
    set(
        &mut invalid,
        "--expect-days",
        OsString::from_vec(vec![0xff]),
    );
    result(run(&invalid), 2);
    unchanged(&case);
}
