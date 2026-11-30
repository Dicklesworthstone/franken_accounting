//! Explicit trust-policy handoff with the retained recorded-time boundary.
//!
//! A dual quorum and append-only root proof do not expose the recorded sequence
//! of newly appended leaves. This composition additionally authenticates every
//! candidate prefix payload and refuses entries backfilled at or before the
//! retained checkpoint's sequence. Complete-prefix disclosure requires separate
//! authorization; no payloads or selectors are retained in the result.

use std::fmt;

use super::{
    CheckpointRotation, RecipientRotationWindow, RotationError, verify_checkpoint_rotation,
};
use crate::checkpoint::witness::recorded::{
    MAX_RECORDED_ADVANCE_BYTES, RecordedAdvanceError, check_input_size, verify_recorded_prefix,
};
use crate::checkpoint::witness::{RecipientWitnessPolicy, WitnessedCheckpoint};
use crate::proof::Checkpoint;

/// Candidate checkpoint, exact consistency proof and complete native prefix
/// share one budget. Each decoder also enforces its own narrower format limits.
pub const MAX_RECORDED_ROTATION_BYTES: usize = MAX_RECORDED_ADVANCE_BYTES;

/// A verified policy handoff that also preserves the retained recorded frontier.
/// Private fields prevent constructing this stronger result from public reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedCheckpointRotation {
    rotation: CheckpointRotation,
    previous: Checkpoint,
    appended_records: u64,
}

impl RecordedCheckpointRotation {
    /// The dual-quorum handoff, including separate retiring-witness evidence.
    #[must_use]
    pub fn rotation(&self) -> &CheckpointRotation {
        &self.rotation
    }

    #[must_use]
    pub fn checkpoint(&self) -> &WitnessedCheckpoint {
        self.rotation.checkpoint()
    }

    /// Exactly the independently retained checkpoint checked by this operation.
    #[must_use]
    pub fn previous(&self) -> &Checkpoint {
        &self.previous
    }

    /// Every appended record counts, regardless of its kind or effective date.
    #[must_use]
    pub fn appended_records(&self) -> u64 {
        self.appended_records
    }

    /// Transfer the verified handoff without cloning its quorum state. This
    /// conversion does not retain the extra recorded-continuity grade.
    #[must_use]
    pub fn into_rotation(self) -> CheckpointRotation {
        self.rotation
    }

    /// Transfer the verified incoming-policy pin without persisting it. This
    /// does not retain the extra recorded-continuity grade or prevent rollback
    /// of the caller's storage; adoption still requires its own atomic update.
    #[must_use]
    pub fn into_checkpoint(self) -> WitnessedCheckpoint {
        self.rotation.into_checkpoint()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordedRotationError {
    Rotation(RotationError),
    Recorded(RecordedAdvanceError),
}

impl fmt::Display for RecordedRotationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rotation(error) => write!(f, "{error}"),
            Self::Recorded(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for RecordedRotationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Rotation(error) => Some(error),
            Self::Recorded(error) => Some(error),
        }
    }
}

/// Verify a recipient-approved policy handoff AND recorded-sequence continuity.
///
/// Both independently supplied policies, each publisher and witness quorum,
/// the half-open sequence window, strict checkpoint advancement and exact
/// append-only proof are checked by [`verify_checkpoint_rotation`] unchanged.
/// The candidate's complete native prefix is then verified using the same
/// implementation as ordinary recorded checkpoint advancement. Exactly the
/// retained checkpoint's leaf count must occur at or before its sequence;
/// every appended record must therefore have a strictly later recorded time.
/// Earlier effective dates remain admissible.
///
/// The prefix must include all payloads, including control and evidence records.
/// Native v2 prefixes and native v3/v4 balance exports are accepted; the latter
/// also undergo their own accounting checks. Envelope-only v1 witnesses refuse.
/// Empty or unchanged trees still require the complete prefix. No partial
/// handoff escapes a later prefix or recorded-boundary failure, and the old pin
/// remains unchanged on every outcome.
///
/// The result retains only checkpoint and quorum evidence, not disclosed
/// payloads. This does not authenticate journaled policy activation, signer
/// validity intervals, organizational independence, freshness, authorization
/// to disclose the prefix, or the absence of a second journal.
pub fn verify_recorded_checkpoint_rotation(
    previous: &WitnessedCheckpoint,
    candidate_bytes: &[u8],
    consistency_proof: &[u8],
    complete_prefix: &[u8],
    next_policy: &RecipientWitnessPolicy,
    window: RecipientRotationWindow,
) -> Result<RecordedCheckpointRotation, RecordedRotationError> {
    check_input_size(
        candidate_bytes.len(),
        consistency_proof.len(),
        complete_prefix.len(),
    )
    .map_err(RecordedRotationError::Recorded)?;
    let rotation = verify_checkpoint_rotation(
        previous,
        candidate_bytes,
        consistency_proof,
        next_policy,
        window,
    )
    .map_err(RecordedRotationError::Rotation)?;
    let candidate = &rotation.checkpoint().signed_checkpoint().checkpoint;
    let old = &previous.signed_checkpoint().checkpoint;
    let appended_records = verify_recorded_prefix(complete_prefix, candidate, old)
        .map_err(RecordedRotationError::Recorded)?;
    Ok(RecordedCheckpointRotation {
        rotation,
        previous: *old,
        appended_records,
    })
}
