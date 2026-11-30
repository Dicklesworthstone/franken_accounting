//! Recorded-history continuity across a real, independently signed policy
//! transition. All pins are created through the public signature verifier.

#[path = "support/recorded_rotation.rs"]
mod fixture;

use fa_verify::blake3::hex;
use fa_verify::checkpoint::signer_key_id;
use fa_verify::checkpoint::witness::recorded::RecordedAdvanceError;
use fa_verify::checkpoint::witness::{
    AdvanceError, MAX_RECORDED_ROTATION_BYTES, RecipientRotationWindow, RecipientWitnessPolicy,
    RecordedRotationError, RotationError, WitnessError, verify_checkpoint_rotation,
    verify_recorded_checkpoint_rotation, verify_witnessed_checkpoint,
};
use fixture::{SECRET, artifact, consistency, decode, legacy_prefix, rotation_fixture, vectors};

fn key(text: &str) -> [u8; 32] {
    decode(text).try_into().unwrap()
}

fn policies() -> (RecipientWitnessPolicy, RecipientWitnessPolicy) {
    let publisher = key(vectors::PUBLISHER);
    let witness_a = key(vectors::WITNESS_A);
    let witness_b = key(vectors::WITNESS_B);
    (
        RecipientWitnessPolicy::new(
            [0x42; 16],
            [0; 16],
            [0x56; 32],
            publisher,
            &[witness_a, witness_b],
            2,
        )
        .unwrap(),
        RecipientWitnessPolicy::new(
            [0x42; 16],
            [0; 16],
            [0x55; 32],
            witness_b,
            &[publisher, witness_a],
            2,
        )
        .unwrap(),
    )
}

fn window() -> RecipientRotationWindow {
    RecipientRotationWindow::new(20, 21).unwrap()
}

#[test]
fn native_rotation_preserves_recorded_frontier_with_changed_publisher_and_earlier_effective_date() {
    let old = artifact(rotation_fixture("old_other_policy"), &[(7, 100)]);
    let new = artifact(decode(vectors::GOOD), &[(7, 100), (11, -100)]);
    let (retiring, incoming) = policies();
    let previous = verify_witnessed_checkpoint(&old.bytes, &retiring).unwrap();
    let retained = previous.clone();
    let proof = consistency(&old, &new);

    // Independent fixture digests corroborate both the signed body and full
    // artifact before this test uses the new retiring-policy checkpoint.
    assert_eq!(
        old.signed.body_digest.to_vec(),
        rotation_fixture("old_other_policy_body")
    );
    assert_eq!(
        old.signed.oid.to_vec(),
        rotation_fixture("old_other_policy_oid")
    );
    let verified = verify_recorded_checkpoint_rotation(
        &previous,
        &new.bytes,
        &proof,
        &new.prefix,
        &incoming,
        window(),
    )
    .unwrap();
    assert_eq!(verified.previous(), &old.signed.checkpoint);
    assert_eq!(verified.appended_records(), 1);
    assert_eq!(
        verified.checkpoint(),
        &verify_witnessed_checkpoint(&new.bytes, &incoming).unwrap()
    );
    let mut retiring_witnesses =
        [vectors::WITNESS_A, vectors::WITNESS_B].map(|value| signer_key_id(&key(value)));
    retiring_witnesses.sort_unstable();
    assert_eq!(
        verified.rotation().retiring_witnesses(),
        &retiring_witnesses
    );
    let mut incoming_witnesses =
        [vectors::PUBLISHER, vectors::WITNESS_A].map(|value| signer_key_id(&key(value)));
    incoming_witnesses.sort_unstable();
    assert_eq!(verified.checkpoint().witnesses(), &incoming_witnesses);
    assert_ne!(retiring_witnesses, incoming_witnesses);
    assert_eq!(
        verified.clone().into_rotation(),
        verify_checkpoint_rotation(&previous, &new.bytes, &proof, &incoming, window()).unwrap()
    );
    assert_eq!(
        verified.clone().into_checkpoint(),
        verified.checkpoint().clone()
    );
    assert_eq!(previous, retained);

    let debug = format!("{verified:?}");
    assert!(!debug.contains(std::str::from_utf8(SECRET).unwrap()));
    assert!(!debug.contains(&hex(SECRET)));
}

#[test]
fn valid_dual_quorums_cannot_backfill_the_retained_recorded_boundary() {
    let old = artifact(rotation_fixture("old_other_policy"), &[(7, 100)]);
    let (retiring, incoming) = policies();
    let previous = verify_witnessed_checkpoint(&old.bytes, &retiring).unwrap();
    let retained = previous.clone();
    for (bytes, sequence) in [(vectors::BACKFILL, 8), (vectors::BOUNDARY, 10)] {
        let new = artifact(decode(bytes), &[(7, 100), (sequence, -100)]);
        let proof = consistency(&old, &new);
        assert!(
            verify_checkpoint_rotation(&previous, &new.bytes, &proof, &incoming, window()).is_ok()
        );
        assert_eq!(
            verify_recorded_checkpoint_rotation(
                &previous,
                &new.bytes,
                &proof,
                &new.prefix,
                &incoming,
                window(),
            ),
            Err(RecordedRotationError::Recorded(
                RecordedAdvanceError::RecordedBoundary {
                    retained_leaf_count: 1,
                    reconstructed_leaf_count: 2,
                }
            ))
        );
        assert_eq!(previous, retained);
    }
}

#[test]
fn an_empty_tree_handoff_still_requires_a_complete_authenticated_native_prefix() {
    let old = artifact(rotation_fixture("empty_old_other_policy"), &[]);
    let new = artifact(decode(vectors::EMPTY_NEW), &[]);
    let (retiring, incoming) = policies();
    let previous = verify_witnessed_checkpoint(&old.bytes, &retiring).unwrap();
    let proof = consistency(&old, &new);
    assert_eq!(
        old.signed.body_digest.to_vec(),
        rotation_fixture("empty_old_other_policy_body")
    );
    assert_eq!(
        old.signed.oid.to_vec(),
        rotation_fixture("empty_old_other_policy_oid")
    );
    let verified = verify_recorded_checkpoint_rotation(
        &previous,
        &new.bytes,
        &proof,
        &new.prefix,
        &incoming,
        window(),
    )
    .unwrap();
    assert_eq!(verified.previous().leaf_count, 0);
    assert_eq!(
        verified
            .checkpoint()
            .signed_checkpoint()
            .checkpoint
            .leaf_count,
        0
    );
    assert_eq!(verified.appended_records(), 0);
    for prefix in [Vec::new(), legacy_prefix(&new)] {
        assert!(matches!(
            verify_recorded_checkpoint_rotation(
                &previous,
                &new.bytes,
                &proof,
                &prefix,
                &incoming,
                window(),
            ),
            Err(RecordedRotationError::Recorded(
                RecordedAdvanceError::Prefix(_)
            ))
        ));
    }
}

#[test]
fn incomplete_altered_and_foreign_prefixes_never_downgrade_to_tree_only_rotation() {
    let old = artifact(rotation_fixture("old_other_policy"), &[(7, 100)]);
    let new = artifact(decode(vectors::GOOD), &[(7, 100), (11, -100)]);
    let other = artifact(decode(vectors::BACKFILL), &[(7, 100), (8, -100)]);
    let (retiring, incoming) = policies();
    let previous = verify_witnessed_checkpoint(&old.bytes, &retiring).unwrap();
    let retained = previous.clone();
    let proof = consistency(&old, &new);
    assert!(verify_checkpoint_rotation(&previous, &new.bytes, &proof, &incoming, window()).is_ok());
    let mut trailing = new.prefix.clone();
    trailing.push(0);
    let mut altered = new.prefix.clone();
    let at = altered
        .windows(SECRET.len())
        .position(|bytes| bytes == SECRET)
        .unwrap();
    altered[at] ^= 1;
    for prefix in [
        Vec::new(),
        new.prefix[..new.prefix.len() / 2].to_vec(),
        new.prefix[..new.prefix.len() - 1].to_vec(),
        trailing,
        altered,
        other.prefix,
        legacy_prefix(&new),
    ] {
        assert!(matches!(
            verify_recorded_checkpoint_rotation(
                &previous,
                &new.bytes,
                &proof,
                &prefix,
                &incoming,
                window(),
            ),
            Err(RecordedRotationError::Recorded(
                RecordedAdvanceError::Prefix(_)
            ))
        ));
        assert_eq!(previous, retained);
    }
}

#[test]
fn native_prefixes_cannot_replace_the_rotation_window_policy_or_exact_consistency_proof() {
    let old = artifact(rotation_fixture("old_other_policy"), &[(7, 100)]);
    let new = artifact(decode(vectors::GOOD), &[(7, 100), (11, -100)]);
    let (retiring, incoming) = policies();
    let previous = verify_witnessed_checkpoint(&old.bytes, &retiring).unwrap();
    let proof = consistency(&old, &new);
    assert_eq!(
        verify_recorded_checkpoint_rotation(
            &previous,
            &new.bytes,
            &proof,
            &new.prefix,
            &incoming,
            RecipientRotationWindow::new(10, 20).unwrap(),
        ),
        Err(RecordedRotationError::Rotation(
            RotationError::OutsideWindow
        ))
    );
    assert_eq!(
        verify_recorded_checkpoint_rotation(
            &previous,
            &new.bytes,
            &proof,
            &new.prefix,
            &retiring,
            window(),
        ),
        Err(RecordedRotationError::Rotation(
            RotationError::PolicyIdentity
        ))
    );
    for invalid_proof in [Vec::new(), consistency(&new, &new)] {
        assert!(matches!(
            verify_recorded_checkpoint_rotation(
                &previous,
                &new.bytes,
                &invalid_proof,
                &new.prefix,
                &incoming,
                window(),
            ),
            Err(RecordedRotationError::Rotation(RotationError::Continuity(
                AdvanceError::Consistency(_)
            )))
        ));
    }
    let mut corrupt = new.bytes.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(matches!(
        verify_recorded_checkpoint_rotation(
            &previous,
            &corrupt,
            &proof,
            &new.prefix,
            &incoming,
            window(),
        ),
        Err(RecordedRotationError::Rotation(
            RotationError::IncomingPolicy(WitnessError::Verification(_))
        ))
    ));
}

#[test]
fn a_policy_handoff_at_the_same_sequence_refuses_even_with_a_valid_full_prefix() {
    let (retiring, incoming) = policies();
    for (old, new) in [
        (
            artifact(rotation_fixture("old_other_policy"), &[(7, 100)]),
            artifact(decode(vectors::OLD), &[(7, 100)]),
        ),
        (
            artifact(rotation_fixture("empty_old_other_policy"), &[]),
            artifact(decode(vectors::EMPTY_OLD), &[]),
        ),
    ] {
        let previous = verify_witnessed_checkpoint(&old.bytes, &retiring).unwrap();
        assert_eq!(
            verify_recorded_checkpoint_rotation(
                &previous,
                &new.bytes,
                &consistency(&old, &new),
                &new.prefix,
                &incoming,
                RecipientRotationWindow::new(10, 21).unwrap(),
            ),
            Err(RecordedRotationError::Rotation(RotationError::NotAdvanced))
        );
    }
}

#[test]
fn the_shared_input_budget_is_checked_before_crypto_and_includes_every_artifact() {
    let old = artifact(rotation_fixture("empty_old_other_policy"), &[]);
    let new = artifact(decode(vectors::EMPTY_NEW), &[]);
    let (retiring, incoming) = policies();
    let previous = verify_witnessed_checkpoint(&old.bytes, &retiring).unwrap();
    let proof = consistency(&old, &new);
    let mut prefix = vec![0; MAX_RECORDED_ROTATION_BYTES - new.bytes.len() - proof.len() + 1];
    let mut corrupt = new.bytes.clone();
    corrupt[0] ^= 1;
    assert_eq!(
        verify_recorded_checkpoint_rotation(
            &previous,
            &corrupt,
            &proof,
            &prefix,
            &incoming,
            window(),
        ),
        Err(RecordedRotationError::Recorded(
            RecordedAdvanceError::InputLimit
        ))
    );
    // Exactly the shared limit is admitted to the existing prefix verifier;
    // arbitrary zero bytes still cannot become a successful recorded result.
    prefix.pop();
    assert!(matches!(
        verify_recorded_checkpoint_rotation(
            &previous,
            &new.bytes,
            &proof,
            &prefix,
            &incoming,
            window(),
        ),
        Err(RecordedRotationError::Recorded(
            RecordedAdvanceError::Prefix(_)
        ))
    ));
}
