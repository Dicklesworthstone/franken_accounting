//! Explicit recipient-owned witness-policy handoff (fa-qtfd).
//!
//! Both policies are independent trust inputs, never learned from the candidate.
//! The retiring and incoming publishers and quorums must observe the SAME later
//! checkpoint body during a recipient-chosen sequence window. The existing v1
//! body binds the incoming policy ID; an exact consistency proof connects it to
//! the retained pin. Subsequent ordinary advancement uses only the new policy.
//!
//! Checkpoint signatures attest observation, not authority to change a journal
//! policy. This does not authenticate a WitnessPolicy or TrustAnchorSet document,
//! journal a KeyRotation, establish signer lifetimes or organizational independence,
//! or persist a pin. The recipient must independently approve the new policy and
//! protect its retained state from rollback.

mod recorded;

pub use recorded::{
    MAX_RECORDED_ROTATION_BYTES, RecordedCheckpointRotation, RecordedRotationError,
    verify_recorded_checkpoint_rotation,
};

use std::fmt;

use super::{
    AdvanceError, MAX_WITNESS_CONSISTENCY_BYTES, RecipientWitnessPolicy, WitnessError,
    WitnessedCheckpoint, verified_witnesses, verify_witnessed_checkpoint,
};
use crate::checkpoint::verify_checkpoint;
use crate::proof::verify_consistency;
use crate::tree::Digest;

/// A recipient-chosen half-open interval of admissible checkpoint frontiers.
///
/// These are recorded sequence numbers, not wall-clock times or authenticated
/// signer validity intervals. Construction refuses an empty or reversed window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecipientRotationWindow {
    from_seq: u64,
    until_seq: u64,
}

impl RecipientRotationWindow {
    pub fn new(from_seq: u64, until_seq: u64) -> Result<Self, RotationError> {
        if from_seq >= until_seq {
            return Err(RotationError::InvalidWindow);
        }
        Ok(Self {
            from_seq,
            until_seq,
        })
    }

    #[must_use]
    pub fn from_seq(self) -> u64 {
        self.from_seq
    }

    #[must_use]
    pub fn until_seq(self) -> u64 {
        self.until_seq
    }
}

/// A verified dual-quorum handoff and the next pin under the incoming policy.
/// Private fields prevent constructing a successful handoff from decoded data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointRotation {
    checkpoint: WitnessedCheckpoint,
    retiring_witnesses: Vec<Digest>,
    not_judged: Vec<Digest>,
}

impl CheckpointRotation {
    #[must_use]
    pub fn checkpoint(&self) -> &WitnessedCheckpoint {
        &self.checkpoint
    }

    /// Distinct retiring-policy witnesses verified on the candidate body.
    /// These votes are separate from the incoming checkpoint's witness quorum.
    #[must_use]
    pub fn retiring_witnesses(&self) -> &[Digest] {
        &self.retiring_witnesses
    }

    /// Signer IDs configured in neither policy. A retiring key can be unknown
    /// to the incoming policy alone while still being checked by this handoff.
    #[must_use]
    pub fn not_judged_signers(&self) -> &[Digest] {
        &self.not_judged
    }

    /// Retain with the independently approved new policy only after the
    /// embedding's own atomic, rollback-protected update. No write occurs here.
    #[must_use]
    pub fn into_checkpoint(self) -> WitnessedCheckpoint {
        self.checkpoint
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotationError {
    InvalidWindow,
    Coordinate,
    PolicyIdentity,
    IncomingPolicy(WitnessError),
    RetiringPolicy(WitnessError),
    OutsideWindow,
    NotAdvanced,
    Continuity(AdvanceError),
}

impl fmt::Display for RotationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWindow => {
                write!(f, "recipient rotation window requires from_seq < until_seq")
            }
            Self::Coordinate => write!(
                f,
                "recipient policy handoff must preserve the expected book and branch"
            ),
            Self::PolicyIdentity => {
                write!(f, "recipient policy handoff requires a different policy ID")
            }
            Self::IncomingPolicy(error) => write!(f, "incoming witness policy: {error}"),
            Self::RetiringPolicy(error) => write!(f, "retiring witness policy: {error}"),
            Self::OutsideWindow => write!(
                f,
                "checkpoint is outside the recipient's half-open rotation sequence window"
            ),
            Self::NotAdvanced => write!(
                f,
                "recipient policy handoff requires a strictly later checkpoint sequence"
            ),
            Self::Continuity(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for RotationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::IncomingPolicy(error) | Self::RetiringPolicy(error) => Some(error),
            Self::Continuity(error) => Some(error),
            _ => None,
        }
    }
}

/// Verify an explicit, independently approved recipient-policy handoff.
///
/// The candidate must bind a DIFFERENT policy ID, retain the book and branch,
/// and lie in [window.from_seq(), window.until_seq()) strictly after the previous
/// pin. Both publishers and each policy's own distinct-witness quorum must sign
/// this exact candidate body. Every signature by a key configured in EITHER
/// policy must verify, including surplus signatures. Shared witness keys can
/// count in both configured roles; votes are never pooled between policies.
///
/// The exact append-only proof is mandatory even when the leaf count is
/// unchanged. The previous pin is borrowed and remains unchanged on every
/// outcome. The returned pin retains the incoming policy so subsequent calls
/// to verify_checkpoint_advance cannot fall back to retiring keys.
///
/// This checks an observed overlap and recipient-authorized trust transition,
/// not journal-policy activation, signer authorization, record/index semantics,
/// freshness, key validity or protection against a colluding quorum.
pub fn verify_checkpoint_rotation(
    previous: &WitnessedCheckpoint,
    candidate_bytes: &[u8],
    consistency_proof: &[u8],
    next_policy: &RecipientWitnessPolicy,
    window: RecipientRotationWindow,
) -> Result<CheckpointRotation, RotationError> {
    if previous.policy.book_id != next_policy.book_id
        || previous.policy.branch_id != next_policy.branch_id
    {
        return Err(RotationError::Coordinate);
    }
    if previous.policy.policy_oid == next_policy.policy_oid {
        return Err(RotationError::PolicyIdentity);
    }
    if consistency_proof.len() > MAX_WITNESS_CONSISTENCY_BYTES {
        return Err(RotationError::Continuity(AdvanceError::ProofLimit));
    }

    // This enforces the signed-frame bound before any cryptographic work and
    // authenticates the exact next policy binding, publisher and witness quorum.
    let candidate = verify_witnessed_checkpoint(candidate_bytes, next_policy)
        .map_err(RotationError::IncomingPolicy)?;
    let old = &previous.signed.checkpoint;
    let new = &candidate.signed.checkpoint;
    if new.through_seq <= old.through_seq {
        return Err(RotationError::NotAdvanced);
    }
    if new.through_seq < window.from_seq || new.through_seq >= window.until_seq {
        return Err(RotationError::OutsideWindow);
    }
    if new.leaf_count < old.leaf_count {
        return Err(RotationError::Continuity(AdvanceError::Regression));
    }

    // Only this explicit handoff checks retiring signatures on a body binding
    // the NEW policy ID. Never rewrite the old verified pin's private policy or
    // construct a WitnessedCheckpoint with mismatched policy and signed body.
    let retiring = verify_checkpoint(candidate_bytes, &previous.policy.trusted_keys)
        .map_err(|error| RotationError::RetiringPolicy(WitnessError::Verification(error)))?;
    let retiring_witnesses =
        verified_witnesses(&retiring, &previous.policy).map_err(RotationError::RetiringPolicy)?;

    verify_consistency(consistency_proof, old, new)
        .map_err(|error| RotationError::Continuity(AdvanceError::Consistency(error)))?;

    let not_judged = candidate
        .signed
        .not_judged
        .iter()
        .copied()
        .filter(|id| !retiring.signed_by.contains(id))
        .collect();
    Ok(CheckpointRotation {
        checkpoint: candidate,
        retiring_witnesses,
        not_judged,
    })
}
