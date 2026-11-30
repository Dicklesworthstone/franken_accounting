//! Real-binary recipient-policy handoff over the existing independently signed
//! fixtures. These are synthetic accumulator trees, not accounting assertions.
//! No signing, fixture regeneration or producer-supplied trust occurs here.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use fa_verify::blake3::hex;
use fa_verify::checkpoint::signer_key_id;
use fa_verify::checkpoint::witness::{
    MAX_WITNESS_CONSISTENCY_BYTES, MAX_WITNESSED_CHECKPOINT_BYTES,
};

fn decode(text: &str, name: &str) -> Vec<u8> {
    let encoded = text
        .lines()
        .find_map(|line| {
            line.strip_prefix(name)
                .and_then(|tail| tail.strip_prefix(' '))
        })
        .expect("named independently signed fixture");
    let (pairs, tail) = encoded.as_bytes().as_chunks::<2>();
    assert!(tail.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn fixture(name: &str) -> Vec<u8> {
    decode(include_str!("fixtures/checkpoint_witness_v1.txt"), name)
}

fn continuity(name: &str) -> Vec<u8> {
    decode(
        include_str!("fixtures/checkpoint_witness_advance_v1.txt"),
        name,
    )
}

fn key(name: &str) -> [u8; 32] {
    fixture(name).try_into().unwrap()
}

fn directory() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let path = std::env::temp_dir().join(format!(
            "fa-witness-rotation-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create retained fixture directory: {error}"),
        }
    }
}

struct Case {
    dir: PathBuf,
    args: Vec<OsString>,
    previous: Vec<u8>,
    candidate: Vec<u8>,
    proof: Vec<u8>,
}

fn request(candidate: Vec<u8>, proof: Vec<u8>) -> Case {
    let dir = directory();
    // The old checkpoint has policy 0x56 at sequence 7. Its tree is the
    // initial fixture's tree, so the existing sequence 7 -> 8 proof applies.
    let previous = fixture("other_policy");
    let pin = fa_verify::verify_checkpoint(&previous, &[key("publisher")]).unwrap();
    std::fs::write(dir.join("previous"), &previous).unwrap();
    std::fs::write(dir.join("candidate"), &candidate).unwrap();
    std::fs::write(dir.join("consistency"), &proof).unwrap();
    let mut args = vec![
        "witness".into(),
        "rotate".into(),
        "--previous".into(),
        dir.join("previous").into_os_string(),
        "--expect-previous-body".into(),
        hex(&pin.body_digest).into(),
        "--consistency".into(),
        dir.join("consistency").into_os_string(),
        "--checkpoint".into(),
        dir.join("candidate").into_os_string(),
        "--expect-book".into(),
        "11".repeat(16).into(),
        "--expect-branch".into(),
        "00".repeat(16).into(),
        "--expect-policy".into(),
        "56".repeat(32).into(),
        "--publisher-key".into(),
        hex(&key("publisher")).into(),
        "--quorum".into(),
        "2".into(),
        "--next-policy".into(),
        "55".repeat(32).into(),
        "--next-publisher-key".into(),
        hex(&key("outsider")).into(),
        "--next-witness-key".into(),
        hex(&key("witness_c")).into(),
        "--next-quorum".into(),
        "1".into(),
        "--from-seq".into(),
        "8".into(),
        "--until-seq".into(),
        "10".into(),
        "--json".into(),
    ];
    for name in ["witness_a", "witness_b", "witness_c"] {
        args.extend(["--witness-key".into(), hex(&key(name)).into()]);
    }
    Case {
        dir,
        args,
        previous,
        candidate,
        proof,
    }
}

fn positive() -> Case {
    request(
        continuity("later_same_tree"),
        continuity("later_same_tree_proof"),
    )
}

fn run(args: &[OsString]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fa-verify"))
        .args(args)
        .output()
        .expect("run the Cargo-built independent verifier")
}

fn result(output: Output, expected_exit: i32) -> String {
    let text = String::from_utf8(output.stdout).unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(expected_exit), "{text}\n{error}");
    assert_eq!(text.lines().count(), 1, "one complete JSON result: {text}");
    if expected_exit == 0 {
        assert!(error.is_empty(), "{error}");
        assert!(text.contains("\"proof_kind\":\"witnessed_checkpoint_rotation\""));
        assert!(text.contains("\"verified\":true"));
        assert!(text.contains("\"pin_written\":false"));
    } else {
        assert!(text.contains("\"verified\":false"));
        assert!(text.contains("\"event\":\"error\""));
        assert!(!text.contains("proof_verified"), "no partial success");
        assert!(!text.contains("\"verified_witnesses\":["));
    }
    assert!(!text.contains(&hex(&fixture("other_policy"))));
    assert!(!text.contains(&hex(&continuity("later_same_tree"))));
    text
}

fn set(args: &mut [OsString], flag: &str, value: impl Into<OsString>) {
    let index = args.iter().position(|arg| arg == flag).unwrap();
    args[index + 1] = value.into();
}

fn remove(args: &mut Vec<OsString>, flag: &str) {
    let index = args.iter().position(|arg| arg == flag).unwrap();
    drop(args.drain(index..index + 2));
}

fn assert_unchanged(case: &Case) {
    assert_eq!(
        std::fs::read(case.dir.join("previous")).unwrap(),
        case.previous
    );
    assert_eq!(
        std::fs::read(case.dir.join("candidate")).unwrap(),
        case.candidate
    );
    assert_eq!(
        std::fs::read(case.dir.join("consistency")).unwrap(),
        case.proof
    );
    let mut names: Vec<_> = std::fs::read_dir(&case.dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["candidate", "consistency", "previous"].map(OsString::from)
    );
}

// The fixed policy-present bodies are 214 bytes. Signature filtering leaves
// those signed bytes unchanged and does not manufacture signatures.
fn retain(bytes: &[u8], names: &[&str]) -> Vec<u8> {
    let ids: Vec<_> = names.iter().map(|name| signer_key_id(&key(name))).collect();
    let (rows, tail) = bytes[218..].as_chunks::<102>();
    assert!(tail.is_empty());
    let selected: Vec<_> = rows
        .iter()
        .filter(|row| ids.iter().any(|id| row[..32] == *id))
        .collect();
    let mut out = bytes[..214].to_vec();
    out.extend_from_slice(&u32::try_from(selected.len()).unwrap().to_le_bytes());
    for row in selected {
        out.extend_from_slice(row);
    }
    out
}

#[test]
fn real_binary_hands_off_both_publishers_and_quorums_without_writing_a_pin() {
    let case = positive();
    let text = result(run(&case.args), 0);
    for expected in [
        "\"source\":\"recipient_owned_policy_handoff\"",
        "\"retiring_policy\":",
        "\"next_policy\":",
        "\"configured_witnesses\":3",
        "\"required_witnesses\":2",
        "\"configured_witnesses\":1",
        "\"required_witnesses\":1",
        "\"through_seq\":\"8\"",
        "\"leaf_count\":\"1\"",
        "\"through_seq\":\"7\"",
        "\"from_seq\":\"8\"",
        "\"until_seq\":\"10\"",
        "\"bounds\":\"inclusive_from_exclusive_until\"",
        "\"continuity\":\"advanced\"",
        "\"continuity_scope\":\"consistency\"",
        "\"not_judged_signers\":[]",
        "old_publisher_and_quorum_on_candidate",
        "new_publisher_and_quorum_on_candidate",
        "policy_document_authentication",
        "journaled_key_rotation",
        "recorded_boundary",
        "global_freshness",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    for name in [
        "publisher",
        "outsider",
        "witness_a",
        "witness_b",
        "witness_c",
    ] {
        assert!(text.contains(&hex(&signer_key_id(&key(name)))));
    }
    assert_eq!(result(run(&case.args), 0), text);
    assert_unchanged(&case);
}

#[test]
fn shared_witnesses_count_per_policy_but_neither_quorum_can_replace_the_other() {
    let candidate = continuity("later_same_tree");
    let sufficient = retain(
        &candidate,
        &["publisher", "witness_a", "witness_c", "outsider"],
    );
    let case = request(sufficient, continuity("later_same_tree_proof"));
    result(run(&case.args), 0);
    assert_unchanged(&case);

    for names in [
        vec!["publisher", "witness_a", "witness_b", "witness_c"],
        vec!["outsider", "witness_c"],
        vec!["publisher", "witness_c", "outsider"],
        vec!["publisher", "witness_a", "witness_b", "outsider"],
        vec!["witness_a", "witness_b", "witness_c", "outsider"],
    ] {
        let case = request(
            retain(&candidate, &names),
            continuity("later_same_tree_proof"),
        );
        result(run(&case.args), 8);
        assert_unchanged(&case);
    }
}

#[test]
fn surplus_configured_signatures_are_checked_even_after_both_quorums_are_met() {
    let mut candidate = continuity("later_same_tree");
    let a = signer_key_id(&key("witness_a"));
    let row = candidate[218..]
        .as_chunks_mut::<102>()
        .0
        .iter_mut()
        .find(|row| row[..32] == a)
        .unwrap();
    row[101] ^= 1;
    // Old witnesses b and c still meet two votes; new witness c is valid.
    // The additional old-configured bad a signature nevertheless refuses.
    let case = request(candidate, continuity("later_same_tree_proof"));
    result(run(&case.args), 8);
    assert_unchanged(&case);
}

#[test]
fn recipient_window_is_half_open_and_a_policy_change_cannot_reuse_a_sequence() {
    let mut case = positive();
    set(&mut case.args, "--until-seq", "9");
    result(run(&case.args), 0); // from=8 is included
    set(&mut case.args, "--from-seq", "7");
    set(&mut case.args, "--until-seq", "8");
    result(run(&case.args), 8); // until=8 is excluded
    set(&mut case.args, "--from-seq", "9");
    set(&mut case.args, "--until-seq", "10");
    result(run(&case.args), 8);
    assert_unchanged(&case);

    let mut same = request(fixture("initial"), continuity("same_proof"));
    set(&mut same.args, "--from-seq", "7");
    result(run(&same.args), 8); // genuine signatures and tree equality are insufficient
    assert_unchanged(&same);
}

#[test]
fn exact_consistency_is_required_even_when_the_tree_has_no_new_leaves() {
    let candidate = continuity("later_same_tree");
    let proof = continuity("later_same_tree_proof");
    for invalid in [
        Vec::new(),
        proof[..proof.len() - 1].to_vec(),
        [proof.clone(), vec![0]].concat(),
        continuity("same_proof"),
        continuity("extend_proof"),
        vec![0; MAX_WITNESS_CONSISTENCY_BYTES + 1],
    ] {
        let case = request(candidate.clone(), invalid);
        result(run(&case.args), 8);
        assert_unchanged(&case);
    }
    let case = request(candidate, proof);
    result(run(&case.args), 0);
}

#[test]
fn both_quorums_cannot_admit_a_fork_a_smaller_tree_or_a_foreign_coordinate() {
    for (candidate, proof) in [
        (continuity("fork"), continuity("fork_proof")),
        (continuity("regression"), continuity("regression_proof")),
        (fixture("foreign_book"), continuity("same_proof")),
        (fixture("foreign_branch"), continuity("same_proof")),
        (fixture("missing_policy"), continuity("same_proof")),
    ] {
        let mut case = request(candidate, proof);
        set(&mut case.args, "--from-seq", "0");
        set(&mut case.args, "--until-seq", "20");
        result(run(&case.args), 8);
        assert_unchanged(&case);
    }
    let mut substituted = positive();
    set(&mut substituted.args, "--next-policy", "57".repeat(32));
    result(run(&substituted.args), 8);
}

#[test]
fn previous_pin_binding_precedes_candidate_and_proof_file_reads() {
    let mut case = positive();
    set(
        &mut case.args,
        "--checkpoint",
        case.dir.join("absent-candidate").into_os_string(),
    );
    set(
        &mut case.args,
        "--consistency",
        case.dir.join("absent-proof").into_os_string(),
    );
    set(&mut case.args, "--expect-previous-body", "00".repeat(32));
    let text = result(run(&case.args), 8);
    assert!(text.contains("independently retained body digest"));
    let signed = fa_verify::verify_checkpoint(&case.previous, &[key("publisher")]).unwrap();
    set(
        &mut case.args,
        "--expect-previous-body",
        hex(&signed.body_digest),
    );
    result(run(&case.args), 5); // only after authenticating the retained pin

    set(&mut case.args, "--expect-policy", "57".repeat(32));
    result(run(&case.args), 8); // old-policy verification also precedes candidate I/O
    assert_unchanged(&case);
}

#[test]
fn every_required_option_and_single_value_duplicate_is_checked_before_io() {
    let mut case = positive();
    set(
        &mut case.args,
        "--previous",
        case.dir.join("absent-previous").into_os_string(),
    );
    for flag in [
        "--previous",
        "--expect-previous-body",
        "--consistency",
        "--checkpoint",
        "--expect-book",
        "--expect-branch",
        "--expect-policy",
        "--publisher-key",
        "--quorum",
        "--next-policy",
        "--next-publisher-key",
        "--next-quorum",
        "--from-seq",
        "--until-seq",
    ] {
        let mut missing = case.args.clone();
        remove(&mut missing, flag);
        result(run(&missing), 2);

        let mut duplicate = case.args.clone();
        let index = duplicate.iter().position(|arg| arg == flag).unwrap();
        duplicate.extend_from_slice(&case.args[index..index + 2]);
        result(run(&duplicate), 2);
    }
    let mut no_next_witness = case.args.clone();
    remove(&mut no_next_witness, "--next-witness-key");
    result(run(&no_next_witness), 2);
    let mut no_old_witness = case.args.clone();
    for _ in 0..3 {
        remove(&mut no_old_witness, "--witness-key");
    }
    result(run(&no_old_witness), 2);
    result(run(&case.args), 5);
}

#[test]
fn malformed_policies_keys_sequences_and_unsupported_flags_refuse_before_io() {
    let mut case = positive();
    set(
        &mut case.args,
        "--previous",
        case.dir.join("absent-previous").into_os_string(),
    );
    for (flag, value) in [
        ("--next-policy", "56".repeat(32)), // same ID cannot acquire different keys
        ("--next-policy", "55".repeat(31)),
        ("--next-publisher-key", "é".repeat(32)),
        ("--next-publisher-key", hex(&key("witness_c"))),
        ("--next-witness-key", format!("01{}", "00".repeat(31))),
        ("--next-quorum", "0".into()),
        ("--next-quorum", "2".into()),
        ("--next-quorum", "+1".into()),
        ("--next-quorum", "1.0".into()),
        ("--from-seq", "-1".into()),
        ("--from-seq", "+8".into()),
        ("--from-seq", "1.5".into()),
        ("--until-seq", "8".into()),
        ("--until-seq", "7".into()),
        ("--until-seq", "18446744073709551616".into()),
    ] {
        let mut invalid = case.args.clone();
        set(&mut invalid, flag, value);
        result(run(&invalid), 2);
    }
    for extra in [
        vec!["--json".into()],
        vec!["--index-baseline-prefix".into(), "missing".into()],
        vec!["--unsigned-checkpoint".into(), "missing".into()],
        vec!["--bundle".into(), "missing".into()],
        vec!["--key".into(), hex(&key("publisher"))],
        vec!["--next-witness-key".into(), hex(&key("witness_c"))],
    ] {
        let mut invalid = case.args.clone();
        invalid.extend(extra.into_iter().map(OsString::from));
        result(run(&invalid), 2);
    }
    result(run(&case.args), 5);
}

#[test]
fn a_rotation_does_not_enable_next_policy_flags_on_ordinary_witness_commands() {
    let mut case = positive();
    case.args.remove(1); // ordinary witness mode
    result(run(&case.args), 2);
    assert_unchanged(&case);
}

#[test]
fn checkpoint_inputs_are_decoder_bounded_and_never_fall_back_to_unsigned_anchors() {
    for bytes in [
        Vec::new(),
        b"not a checkpoint".to_vec(),
        hex(&continuity("later_same_tree")).into_bytes(),
        vec![0; MAX_WITNESSED_CHECKPOINT_BYTES + 1],
    ] {
        let case = request(bytes, continuity("later_same_tree_proof"));
        result(run(&case.args), 8);
        assert_unchanged(&case);
    }
}

#[test]
fn human_output_and_help_explain_the_recipient_handoff_without_policy_activation_claims() {
    let mut case = positive();
    case.args.retain(|arg| arg != "--json");
    let output = run(&case.args);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let human = String::from_utf8(output.stdout).unwrap();
    assert!(human.contains("Verified recipient policy handoff"));
    assert!(human.contains("from sequence 7 to 8, inside [8, 10)"));
    assert!(human.contains("No pin was written"));
    assert!(human.contains("does not authenticate a policy document"));
    assert_unchanged(&case);

    for args in [
        vec!["witness", "rotate", "--help"],
        vec!["witness", "--help"],
    ] {
        let output = run(&args.into_iter().map(OsString::from).collect::<Vec<_>>());
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains("fa-verify witness rotate"));
    }
}

#[cfg(unix)]
#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "macOS filesystems refuse non-UTF-8 file names (EILSEQ); exercised on Linux hosts"
)]
fn paths_may_be_non_utf8_but_sequence_and_key_arguments_must_be_ascii() {
    use std::os::unix::ffi::OsStringExt;

    let mut case = positive();
    let candidate = case
        .dir
        .join(OsString::from_vec(b"candidate-\xff".to_vec()));
    let previous = case.dir.join(OsString::from_vec(b"previous-\xfe".to_vec()));
    let proof = case.dir.join(OsString::from_vec(b"proof-\xfd".to_vec()));
    std::fs::write(&candidate, &case.candidate).unwrap();
    std::fs::write(&previous, &case.previous).unwrap();
    std::fs::write(&proof, &case.proof).unwrap();
    set(
        &mut case.args,
        "--checkpoint",
        candidate.clone().into_os_string(),
    );
    set(
        &mut case.args,
        "--previous",
        previous.clone().into_os_string(),
    );
    set(
        &mut case.args,
        "--consistency",
        proof.clone().into_os_string(),
    );
    result(run(&case.args), 0);
    assert_eq!(std::fs::read(candidate).unwrap(), case.candidate);
    assert_eq!(std::fs::read(previous).unwrap(), case.previous);
    assert_eq!(std::fs::read(proof).unwrap(), case.proof);

    for flag in ["--next-publisher-key", "--from-seq", "--until-seq"] {
        let mut invalid = case.args.clone();
        set(&mut invalid, flag, OsString::from_vec(vec![0xff]));
        result(run(&invalid), 2);
    }
}
