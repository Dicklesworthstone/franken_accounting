//! Recipient-authorized policy handoffs over the existing signed v1 fixtures.
//! These trees are synthetic and establish no accounting or journal-policy claim.

use std::collections::BTreeSet;

use super::{fixture, key, retain_signers};
use crate::checkpoint::signer_key_id;
use crate::checkpoint::witness::{
    MAX_WITNESS_CONSISTENCY_BYTES, MAX_WITNESSED_CHECKPOINT_BYTES, RecipientRotationWindow,
    RecipientWitnessPolicy, RotationError, WitnessError, WitnessedCheckpoint,
    verify_checkpoint_advance, verify_checkpoint_rotation, verify_witnessed_checkpoint,
};
use crate::proof::CONSISTENCY_FORMAT;

fn vector(name: &str) -> Vec<u8> {
    let text = include_str!("../../../../tests/fixtures/checkpoint_witness_advance_v1.txt");
    let hex = text
        .lines()
        .find_map(|line| {
            line.strip_prefix(name)
                .and_then(|tail| tail.strip_prefix(' '))
        })
        .expect("named existing continuity fixture");
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}

fn configured(
    policy_byte: u8,
    publisher: &str,
    witnesses: &[&str],
    quorum: usize,
) -> RecipientWitnessPolicy {
    let keys: Vec<_> = witnesses.iter().map(|name| key(name)).collect();
    RecipientWitnessPolicy::new(
        [0x11; 16],
        [0; 16],
        [policy_byte; 32],
        key(publisher),
        &keys,
        quorum,
    )
    .unwrap()
}

fn retiring() -> RecipientWitnessPolicy {
    configured(0x56, "publisher", &["witness_a", "witness_b"], 2)
}

fn incoming() -> RecipientWitnessPolicy {
    configured(0x55, "outsider", &["witness_b", "witness_c"], 2)
}

fn previous() -> WitnessedCheckpoint {
    verify_witnessed_checkpoint(&fixture("other_policy"), &retiring()).unwrap()
}

fn window() -> RecipientRotationWindow {
    RecipientRotationWindow::new(8, 11).unwrap()
}

fn ids(names: &[&str]) -> Vec<[u8; 32]> {
    names
        .iter()
        .map(|name| signer_key_id(&key(name)))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn corrupt_signature(bytes: &mut [u8], name: &str) {
    let id = signer_key_id(&key(name));
    let (rows, tail) = bytes[218..].as_chunks_mut::<102>();
    assert!(tail.is_empty());
    let row = rows.iter_mut().find(|row| row[..32] == id).unwrap();
    row[101] ^= 1;
}

#[test]
fn a_dual_quorum_handoff_changes_publisher_and_witnesses_without_replacing_the_old_pin() {
    let previous = previous();
    let retained = previous.clone();
    let candidate = vector("later_same_tree");
    let proof = vector("later_same_tree_proof");
    let result =
        verify_checkpoint_rotation(&previous, &candidate, &proof, &incoming(), window()).unwrap();

    assert_eq!(result.retiring_witnesses(), ids(&["witness_a", "witness_b"]));
    assert_eq!(
        result.checkpoint().witnesses(),
        ids(&["witness_b", "witness_c"])
    );
    assert_eq!(result.checkpoint().required_witnesses(), 2);
    assert!(result.not_judged_signers().is_empty());
    let signed = result.checkpoint().signed_checkpoint();
    assert_eq!(signed.checkpoint.through_seq, 8);
    assert_eq!(signed.witness_policy_oid, Some([0x55; 32]));
    assert_eq!(
        signed.checkpoint.root,
        previous.signed_checkpoint().checkpoint.root
    );
    assert_ne!(
        signed.body_digest,
        previous.signed_checkpoint().body_digest
    );
    assert_eq!(previous, retained);
    let installed = result.clone().into_checkpoint();
    assert_eq!(&installed, result.checkpoint());

    // The explicit handoff does not loosen ordinary advancement's fixed policy.
    assert!(verify_checkpoint_advance(&previous, &candidate, &proof).is_err());
}

#[test]
fn subsequent_advancement_uses_only_the_new_policy_and_exact_retained_endpoint() {
    let previous = previous();
    let rotated = verify_checkpoint_rotation(
        &previous,
        &vector("later_same_tree"),
        &vector("later_same_tree_proof"),
        &incoming(),
        window(),
    )
    .unwrap()
    .into_checkpoint();
    let new_only = retain_signers(
        &vector("extended"),
        &["outsider", "witness_b", "witness_c"],
    );
    let old_only = retain_signers(
        &vector("extended"),
        &["publisher", "witness_a", "witness_b"],
    );

    // The retained seq-8 checkpoint has the same tree as seq 7. Re-encode
    // that public endpoint of the existing proof; the Merkle path is unchanged.
    // No signed checkpoint or fixed vector is altered or re-signed.
    let original_proof = vector("extend_proof");
    let mut proof = original_proof.clone();
    let sequence_offset = 4 + CONSISTENCY_FORMAT.len() + 16 + 16;
    proof[sequence_offset..sequence_offset + 8].copy_from_slice(&8u64.to_le_bytes());

    assert!(verify_checkpoint_advance(&rotated, &new_only, &original_proof).is_err());
    let advanced = verify_checkpoint_advance(&rotated, &new_only, &proof).unwrap();
    assert_eq!(
        advanced
            .checkpoint()
            .signed_checkpoint()
            .checkpoint
            .through_seq,
        9
    );
    assert_eq!(
        advanced.checkpoint().witnesses(),
        ids(&["witness_b", "witness_c"])
    );
    assert!(verify_checkpoint_advance(&rotated, &old_only, &proof).is_err());
}

#[test]
fn both_publishers_and_each_independent_quorum_are_required_at_handoff() {
    let previous = previous();
    let retained = previous.clone();
    let bytes = vector("later_same_tree");
    let proof = vector("later_same_tree_proof");
    let cases = [
        (
            vec!["outsider", "witness_a", "witness_b", "witness_c"],
            RotationError::RetiringPolicy(WitnessError::PublisherMissing),
        ),
        (
            vec!["publisher", "witness_a", "witness_b", "witness_c"],
            RotationError::IncomingPolicy(WitnessError::PublisherMissing),
        ),
        (
            vec!["publisher", "outsider", "witness_b", "witness_c"],
            RotationError::RetiringPolicy(WitnessError::Quorum {
                required: 2,
                verified: 1,
            }),
        ),
        (
            vec!["publisher", "outsider", "witness_a", "witness_b"],
            RotationError::IncomingPolicy(WitnessError::Quorum {
                required: 2,
                verified: 1,
            }),
        ),
    ];
    for (signers, expected) in cases {
        let candidate = retain_signers(&bytes, &signers);
        assert_eq!(
            verify_checkpoint_rotation(&previous, &candidate, &proof, &incoming(), window()),
            Err(expected),
            "signers: {signers:?}"
        );
        assert_eq!(previous, retained);
    }
}

#[test]
fn corrupt_configured_signatures_refuse_even_when_both_thresholds_are_already_met() {
    let old_policy = configured(
        0x56,
        "publisher",
        &["witness_a", "witness_b", "witness_c"],
        1,
    );
    let previous =
        verify_witnessed_checkpoint(&fixture("other_policy"), &old_policy).unwrap();
    let new_policy = configured(0x55, "outsider", &["witness_b"], 1);
    let mut candidate = vector("later_same_tree");
    corrupt_signature(&mut candidate, "witness_c");
    assert!(matches!(
        verify_checkpoint_rotation(
            &previous,
            &candidate,
            &vector("later_same_tree_proof"),
            &new_policy,
            window(),
        ),
        Err(RotationError::RetiringPolicy(WitnessError::Verification(_)))
    ));

    let old_policy = configured(0x56, "publisher", &["witness_a"], 1);
    let previous =
        verify_witnessed_checkpoint(&fixture("other_policy"), &old_policy).unwrap();
    let new_policy = configured(0x55, "outsider", &["witness_b", "witness_c"], 1);
    assert!(matches!(
        verify_checkpoint_rotation(
            &previous,
            &candidate,
            &vector("later_same_tree_proof"),
            &new_policy,
            window(),
        ),
        Err(RotationError::IncomingPolicy(WitnessError::Verification(_)))
    ));
}

#[test]
fn unknown_signers_are_never_votes_and_are_reported_after_both_policies_are_checked() {
    let old_policy = configured(0x56, "publisher", &["witness_a"], 1);
    let new_policy = configured(0x55, "outsider", &["witness_b"], 1);
    let previous =
        verify_witnessed_checkpoint(&fixture("other_policy"), &old_policy).unwrap();
    let mut candidate = vector("later_same_tree");
    corrupt_signature(&mut candidate, "witness_c");
    let result = verify_checkpoint_rotation(
        &previous,
        &candidate,
        &vector("later_same_tree_proof"),
        &new_policy,
        window(),
    )
    .unwrap();
    assert_eq!(result.retiring_witnesses(), ids(&["witness_a"]));
    assert_eq!(result.checkpoint().witnesses(), ids(&["witness_b"]));
    assert_eq!(result.not_judged_signers(), ids(&["witness_c"]));

    // More signature rows cannot supply the absent configured incoming witness.
    let missing = retain_signers(
        &vector("later_same_tree"),
        &["publisher", "outsider", "witness_a", "witness_c"],
    );
    assert!(verify_checkpoint_rotation(
        &previous,
        &missing,
        &vector("later_same_tree_proof"),
        &new_policy,
        window(),
    )
    .is_err());
}

#[test]
fn a_policy_identity_cannot_be_rebound_and_new_coordinates_are_not_learned_from_the_file() {
    let previous = previous();
    let candidate = vector("later_same_tree");
    let proof = vector("later_same_tree_proof");
    let same_id = configured(0x56, "outsider", &["witness_b", "witness_c"], 2);
    assert_eq!(
        verify_checkpoint_rotation(&previous, &candidate, &proof, &same_id, window()),
        Err(RotationError::PolicyIdentity)
    );
    let unbound = configured(0x57, "outsider", &["witness_b", "witness_c"], 2);
    assert_eq!(
        verify_checkpoint_rotation(&previous, &candidate, &proof, &unbound, window()),
        Err(RotationError::IncomingPolicy(WitnessError::PolicyIdentity))
    );
    for (book, branch) in [([0x22; 16], [0; 16]), ([0x11; 16], [0x22; 16])] {
        let different = RecipientWitnessPolicy::new(
            book,
            branch,
            [0x55; 32],
            key("outsider"),
            &[key("witness_b"), key("witness_c")],
            2,
        )
        .unwrap();
        assert_eq!(
            verify_checkpoint_rotation(&previous, &candidate, &proof, &different, window()),
            Err(RotationError::Coordinate)
        );
    }
    for name in ["foreign_book", "foreign_branch", "missing_policy", "other_policy"] {
        assert!(verify_checkpoint_rotation(
            &previous,
            &fixture(name),
            &proof,
            &incoming(),
            window(),
        )
        .is_err());
    }
}

#[test]
fn overlap_windows_are_nonempty_half_open_and_do_not_wrap_at_the_sequence_limit() {
    for (from, until) in [(0, 0), (9, 8), (u64::MAX, u64::MAX)] {
        assert_eq!(
            RecipientRotationWindow::new(from, until),
            Err(RotationError::InvalidWindow)
        );
    }
    let previous = previous();
    let candidate = vector("later_same_tree");
    let proof = vector("later_same_tree_proof");
    for (from, until, admitted) in [
        (8, 9, true),
        (7, 9, true),
        (0, 8, false),
        (7, 8, false),
        (9, 10, false),
        (0, u64::MAX, true),
    ] {
        let selected = RecipientRotationWindow::new(from, until).unwrap();
        assert_eq!(selected.from_seq(), from);
        assert_eq!(selected.until_seq(), until);
        assert_eq!(
            verify_checkpoint_rotation(&previous, &candidate, &proof, &incoming(), selected)
                .is_ok(),
            admitted,
            "candidate sequence 8 in [{from}, {until})"
        );
    }
}

#[test]
fn rotation_cannot_erase_history_or_reinterpret_a_body_at_the_same_sequence() {
    let previous = previous();
    let retained = previous.clone();
    let wide = RecipientRotationWindow::new(0, u64::MAX).unwrap();
    assert_eq!(
        verify_checkpoint_rotation(
            &previous,
            &fixture("initial"),
            &vector("same_proof"),
            &incoming(),
            wide,
        ),
        Err(RotationError::NotAdvanced)
    );
    for (candidate, proof) in [
        (vector("empty"), vector("empty_proof")),
        (vector("regression"), vector("regression_proof")),
        (vector("fork"), vector("fork_proof")),
    ] {
        assert!(verify_witnessed_checkpoint(&candidate, &incoming()).is_ok());
        assert!(verify_checkpoint_rotation(
            &previous,
            &candidate,
            &proof,
            &incoming(),
            wide,
        )
        .is_err());
        assert_eq!(previous, retained);
    }
}

#[test]
fn a_valid_dual_quorum_never_substitutes_for_the_exact_bounded_consistency_proof() {
    let previous = previous();
    let candidate = vector("extended");
    let proof = vector("extend_proof");
    assert!(verify_checkpoint_rotation(
        &previous,
        &candidate,
        &proof,
        &incoming(),
        window(),
    )
    .is_ok());
    let mut corrupted = proof.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    let mut trailing = proof.clone();
    trailing.push(0);
    for invalid in [
        Vec::new(),
        proof[..proof.len() - 1].to_vec(),
        vector("same_proof"),
        vector("later_same_tree_proof"),
        vector("empty_proof"),
        corrupted,
        trailing,
        vec![0; MAX_WITNESS_CONSISTENCY_BYTES + 1],
    ] {
        assert!(verify_checkpoint_rotation(
            &previous,
            &candidate,
            &invalid,
            &incoming(),
            window(),
        )
        .is_err());
    }
}

#[test]
fn malformed_or_tampered_candidate_frames_cannot_become_the_next_trust_pin() {
    let previous = previous();
    let candidate = vector("later_same_tree");
    let proof = vector("later_same_tree_proof");
    for end in [0, 3, 4, 83, 180, 213, 214, 217, 218, candidate.len() - 1] {
        assert!(verify_checkpoint_rotation(
            &previous,
            &candidate[..end],
            &proof,
            &incoming(),
            window(),
        )
        .is_err());
    }
    for offset in [4, 20, 36, 44, 52, 84, 116, 148, 181] {
        let mut tampered = candidate.clone();
        tampered[offset] ^= 1;
        assert!(verify_checkpoint_rotation(
            &previous,
            &tampered,
            &proof,
            &incoming(),
            window(),
        )
        .is_err());
    }
    let mut trailing = candidate;
    trailing.push(0);
    for invalid in [trailing, vec![0; MAX_WITNESSED_CHECKPOINT_BYTES + 1]] {
        assert!(verify_checkpoint_rotation(
            &previous,
            &invalid,
            &proof,
            &incoming(),
            window(),
        )
        .is_err());
    }
}

#[test]
fn repeated_signatures_cannot_replace_distinct_policy_witnesses() {
    let previous = previous();
    let candidate = retain_signers(
        &vector("later_same_tree"),
        &["publisher", "outsider", "witness_a", "witness_c"],
    );
    let (rows, tail) = candidate[218..].as_chunks::<102>();
    assert!(tail.is_empty());
    let mut rows = rows.to_vec();
    let a = signer_key_id(&key("witness_a"));
    let duplicate = *rows.iter().find(|row| row[..32] == a).unwrap();
    rows.push(duplicate);
    rows.sort();
    let mut repeated = candidate[..214].to_vec();
    repeated.extend_from_slice(&u32::try_from(rows.len()).unwrap().to_le_bytes());
    for row in rows {
        repeated.extend_from_slice(&row);
    }
    assert!(verify_checkpoint_rotation(
        &previous,
        &repeated,
        &vector("later_same_tree_proof"),
        &incoming(),
        window(),
    )
    .is_err());
}
