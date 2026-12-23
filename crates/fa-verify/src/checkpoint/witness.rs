//! Recipient-owned witness quorums for existing signed checkpoints (fa-qtfd).
//!
//! This is an in-memory trust decision, NOT a new serialized WitnessPolicy or
//! TrustAnchorSet. The caller obtains the publisher key, witness keys, quorum,
//! book, branch and policy-object ID independently. The checkpoint must bind
//! that ID, but this module does not fetch or interpret a policy document.
//!
//! A quorum counts distinct admitted keys, never signature rows, the publisher,
//! or unknown signers. Different keys do not establish organizational independence.
//! [`verify_checkpoint_advance`] additionally checks continuity from a retained
//! verified pin while keeping its policy unchanged. It does not persist that pin.
//! [`recorded::verify_recorded_checkpoint_advance`] additionally checks that
//! a complete candidate prefix preserves the retained recorded-time boundary.
//! [`verify_checkpoint_rotation`] supports an explicit recipient-approved policy
//! handoff with dual quorums, a sequence window and exact tree continuity.
//! [`verify_recorded_checkpoint_rotation`] additionally preserves the retained
//! recorded boundary with a complete, payload-derived candidate prefix. Neither
//! handoff authenticates journaled policy changes. Key validity intervals, witness
//! capabilities, external collection, durable pin storage, freshness and
//! ledger/index correctness are not checked.

mod advance;
pub mod bundle;
pub mod recorded;
mod rotation;

pub use advance::{
    AdvanceError, AdvanceStatus, CheckpointAdvance, MAX_WITNESS_CONSISTENCY_BYTES,
    verify_checkpoint_advance,
};
pub use rotation::{
    CheckpointRotation, MAX_RECORDED_ROTATION_BYTES, RecipientRotationWindow,
    RecordedCheckpointRotation, RecordedRotationError, RotationError, verify_checkpoint_rotation,
    verify_recorded_checkpoint_rotation,
};

use std::collections::BTreeSet;
use std::fmt;

use super::{CheckpointError, SignedCheckpoint, signer_key_id, verify_checkpoint};
use crate::blake3::hash_parts;
use crate::codec::Reader;
use crate::ed25519;
use crate::proof::{Checkpoint, VerifyError};
use crate::tree::Digest;

/// Domain string for canonical `fa:witness-policy:v1` policy commitments.
pub const WITNESS_POLICY_DOMAIN: &[u8] = b"fa:witness-policy:v1";

/// Legacy wire format version 1 (checkpoint-witness-only anchors).
pub const WITNESS_POLICY_VERSION_V1: u16 = 1;

/// Wire format version 2 carrying per-anchor key purposes, document kinds,
/// and signer party (bead `fa-r8zg.22`).
pub const WITNESS_POLICY_VERSION_V2: u16 = 2;

/// Wire format version 3 carrying per-anchor connector scope limiting connector
/// name, document kinds, parties, and account codes (bead `fa-r8zg.25`).
pub const WITNESS_POLICY_VERSION_V3: u16 = 3;

/// Maximum entries in a `DecodedConnectorKeyScope` list.
pub const MAX_CONNECTOR_SCOPE_ITEMS: usize = 64;

/// Maximum UTF-8 byte length of a connector scope text field.
pub const MAX_CONNECTOR_SCOPE_TEXT_BYTES: usize = 128;

/// Key purpose bit: external checkpoint cosigner (`fa checkpoint witness` / quorum).
pub const KEY_PURPOSE_CHECKPOINT_WITNESS: u8 = 0b001;

/// Key purpose bit: external document signer (`ThirdPartySigned` provenance).
pub const KEY_PURPOSE_DOCUMENT_SIGNER: u8 = 0b010;

/// Key purpose bit: authenticated external intake connector (`Connector` provenance).
pub const KEY_PURPOSE_CONNECTOR: u8 = 0b100;

/// Mask of all registered key-purpose bits.
pub const KEY_PURPOSE_ALL_MASK: u8 =
    KEY_PURPOSE_CHECKPOINT_WITNESS | KEY_PURPOSE_DOCUMENT_SIGNER | KEY_PURPOSE_CONNECTOR;

/// Maximum distinct document kind tags scoped on one `document_signer` anchor.
pub const MAX_SIGNER_DOCUMENT_KINDS: usize = 64;

/// Maximum UTF-8 byte length of a `document_signer` anchor's party scope.
pub const MAX_SIGNER_PARTY_BYTES: usize = 128;

/// Maximum encoded size of a canonical `fa:witness-policy:v1` (v1 or v2) policy document.
pub const MAX_WITNESS_POLICY_BYTES: usize = 32 * 1024;

/// Decoded connector scope limiting what an authenticated external `connector`
/// key may sign (`fa-r8zg.25`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedConnectorKeyScope {
    pub connector_name: String,
    pub document_kinds: Vec<u8>,
    pub parties: Vec<String>,
    pub account_codes: Vec<String>,
}

/// One decoded trust anchor from a canonical `fa:witness-policy:v1` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedWitnessAnchor {
    pub public_key: [u8; 32],
    pub key_id: Digest,
    pub label: String,
    pub purposes: u8,
    pub document_kinds: Vec<u8>,
    pub signer_party: Option<String>,
    pub connector_scope: Option<DecodedConnectorKeyScope>,
}

impl DecodedWitnessAnchor {
    #[must_use]
    pub fn has_purpose(&self, purpose_bit: u8) -> bool {
        (self.purposes & purpose_bit) != 0
    }

    #[must_use]
    pub fn is_v1_checkpoint_only(&self) -> bool {
        self.purposes == KEY_PURPOSE_CHECKPOINT_WITNESS
            && self.document_kinds.is_empty()
            && self.signer_party.is_none()
            && self.connector_scope.is_none()
    }
}

/// Decoded canonical `fa:witness-policy:v1` (wire v1 or v2) trust-anchor policy record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedWitnessPolicy {
    pub version: u16,
    pub book_id: [u8; 16],
    pub branch_id: [u8; 16],
    pub generation: u32,
    pub previous_policy_oid: Option<Digest>,
    pub quorum: usize,
    pub anchors: Vec<DecodedWitnessAnchor>,
    pub overlap_through_seq: Option<u64>,
    pub justification: String,
    pub policy_oid: Digest,
}

impl DecodedWitnessPolicy {
    /// Iterator over anchors carrying [`KEY_PURPOSE_CHECKPOINT_WITNESS`].
    pub fn checkpoint_witness_anchors(&self) -> impl Iterator<Item = &DecodedWitnessAnchor> {
        self.anchors
            .iter()
            .filter(|a| a.has_purpose(KEY_PURPOSE_CHECKPOINT_WITNESS))
    }

    /// Number of anchors authorized as checkpoint witnesses.
    #[must_use]
    pub fn checkpoint_witness_count(&self) -> usize {
        self.checkpoint_witness_anchors().count()
    }

    #[must_use]
    pub fn anchor_by_key_id(&self, key_id: &Digest) -> Option<&DecodedWitnessAnchor> {
        self.anchors
            .binary_search_by_key(key_id, |a| a.key_id)
            .ok()
            .and_then(|idx| self.anchors.get(idx))
    }

    #[must_use]
    pub fn allows_checkpoint_witness(&self, key_id: &Digest) -> bool {
        self.anchor_by_key_id(key_id)
            .is_some_and(|a| a.has_purpose(KEY_PURPOSE_CHECKPOINT_WITNESS))
    }

    #[must_use]
    pub fn allows_document_signer(
        &self,
        key_id: &Digest,
        document_kind: u8,
        signer_party: Option<&str>,
    ) -> bool {
        self.anchor_by_key_id(key_id).is_some_and(|a| {
            a.has_purpose(KEY_PURPOSE_DOCUMENT_SIGNER)
                && a.document_kinds.binary_search(&document_kind).is_ok()
                && a.signer_party.as_deref().is_some()
                && a.signer_party.as_deref() == signer_party
        })
    }

    #[must_use]
    pub fn allows_connector(&self, key_id: &Digest) -> bool {
        self.anchor_by_key_id(key_id)
            .is_some_and(|a| a.has_purpose(KEY_PURPOSE_CONNECTOR))
    }

    /// Check whether `key_id` is authorized in this policy as a scoped
    /// `connector`-purpose key for `(connector_name, document_kind, party,
    /// account_code)` (`fa-r8zg.25`).
    pub fn allows_connector_transcript(
        &self,
        key_id: &Digest,
        connector_name: &str,
        document_kind: u8,
        party: &str,
        account_code: &str,
    ) -> Result<(), String> {
        let Some(anchor) = self.anchor_by_key_id(key_id) else {
            return Err("connector key is not present in the authenticated TrustAnchorSet".into());
        };
        if !anchor.has_purpose(KEY_PURPOSE_CONNECTOR) {
            return Err(format!(
                "anchor `{}` does not carry connector purpose",
                anchor.label
            ));
        }
        let Some(scope) = &anchor.connector_scope else {
            return Err(format!(
                "connector anchor `{}` has no declared connector_scope limiting connector, kinds, parties, and accounts",
                anchor.label
            ));
        };
        if scope.connector_name != connector_name {
            return Err(format!(
                "connector anchor `{}` is registered for `{}`, not `{connector_name}`",
                anchor.label, scope.connector_name
            ));
        }
        if scope.document_kinds.binary_search(&document_kind).is_err() {
            return Err(format!(
                "connector anchor `{}` is not scoped for document kind tag {document_kind}",
                anchor.label
            ));
        }
        if scope
            .parties
            .binary_search_by(|p| p.as_str().cmp(party))
            .is_err()
        {
            return Err(format!(
                "connector anchor `{}` is not scoped for party `{party}`",
                anchor.label
            ));
        }
        if scope
            .account_codes
            .binary_search_by(|a| a.as_str().cmp(account_code))
            .is_err()
        {
            return Err(format!(
                "connector anchor `{}` is not scoped for account `{account_code}`",
                anchor.label
            ));
        }
        Ok(())
    }
}

/// Decode and structurally validate a canonical `fa:witness-policy:v1` (wire v1
/// or v2) byte payload, verifying every anchor's Ed25519 curve point, key
/// purposes, document-signer scope, quorum bounds against `checkpoint_witness`
/// anchors only, and strict ascending key-id ordering.
pub fn decode_witness_policy_record(bytes: &[u8]) -> Result<DecodedWitnessPolicy, WitnessError> {
    if bytes.len() > MAX_WITNESS_POLICY_BYTES {
        return Err(WitnessError::InputLimit("witness policy"));
    }
    let mut r = Reader::new(bytes);
    let version = r
        .u16("witness_policy.version")
        .map_err(VerifyError::Decode)?;
    if version != WITNESS_POLICY_VERSION_V1
        && version != WITNESS_POLICY_VERSION_V2
        && version != WITNESS_POLICY_VERSION_V3
    {
        return Err(WitnessError::Policy("unsupported witness policy version"));
    }
    let book_id = r
        .fixed::<16>("witness_policy.book_id")
        .map_err(VerifyError::Decode)?;
    let branch_id = r
        .fixed::<16>("witness_policy.branch_id")
        .map_err(VerifyError::Decode)?;
    if branch_id != [0; 16] {
        return Err(WitnessError::Policy("witness policy must target trunk"));
    }
    let generation = r
        .u32("witness_policy.generation")
        .map_err(VerifyError::Decode)?;
    if generation >= 64 {
        return Err(WitnessError::Policy("witness policy generation exceeds 63"));
    }
    let previous_policy_oid = if r
        .present("witness_policy.previous_policy_oid")
        .map_err(VerifyError::Decode)?
    {
        Some(
            r.fixed::<32>("witness_policy.previous_policy_oid")
                .map_err(VerifyError::Decode)?,
        )
    } else {
        None
    };
    let quorum = usize::from(
        r.u16("witness_policy.quorum")
            .map_err(VerifyError::Decode)?,
    );
    let min_anchor_len = if version >= WITNESS_POLICY_VERSION_V2 {
        32 + 4 + 1 + 4 + 1
    } else {
        36
    };
    let anchor_count = r
        .count(63, min_anchor_len, "witness_policy.anchors")
        .map_err(VerifyError::Decode)?;
    if anchor_count == 0 {
        return Err(WitnessError::Policy(
            "witness policy requires 1..=63 trust anchors",
        ));
    }
    let mut anchors = Vec::with_capacity(anchor_count);
    let mut prev_id: Option<Digest> = None;
    for _ in 0..anchor_count {
        let public_key = r
            .fixed::<32>("witness_anchor.public_key")
            .map_err(VerifyError::Decode)?;
        let label_bytes = r
            .bytes(128, "witness_anchor.label")
            .map_err(VerifyError::Decode)?;
        let label = std::str::from_utf8(label_bytes)
            .map_err(|_| WitnessError::Policy("witness anchor label is not valid UTF-8"))?
            .to_string();
        if label.is_empty() || label.trim() != label || label.chars().any(char::is_control) {
            return Err(WitnessError::Policy(
                "witness anchor label must be trimmed non-empty non-control UTF-8",
            ));
        }
        let (purposes, document_kinds, signer_party, connector_scope) = if version
            >= WITNESS_POLICY_VERSION_V2
        {
            let purposes = r
                .u8("witness_anchor.purposes")
                .map_err(VerifyError::Decode)?;
            if purposes == 0 || (purposes & !KEY_PURPOSE_ALL_MASK) != 0 {
                return Err(WitnessError::Policy(
                    "trust anchor purposes must be a non-empty subset of checkpoint_witness, document_signer, connector",
                ));
            }
            let kind_count = r
                .count(
                    MAX_SIGNER_DOCUMENT_KINDS,
                    1,
                    "witness_anchor.document_kinds",
                )
                .map_err(VerifyError::Decode)?;
            let mut document_kinds = Vec::with_capacity(kind_count);
            for _ in 0..kind_count {
                document_kinds.push(
                    r.u8("witness_anchor.document_kind")
                        .map_err(VerifyError::Decode)?,
                );
            }
            let signer_party = if r
                .present("witness_anchor.signer_party")
                .map_err(VerifyError::Decode)?
            {
                let party_bytes = r
                    .bytes(MAX_SIGNER_PARTY_BYTES, "witness_anchor.signer_party")
                    .map_err(VerifyError::Decode)?;
                let party = std::str::from_utf8(party_bytes)
                    .map_err(|_| WitnessError::Policy("signer_party is not valid UTF-8"))?
                    .to_string();
                if party.is_empty() || party.trim() != party || party.chars().any(char::is_control)
                {
                    return Err(WitnessError::Policy(
                        "signer_party must be trimmed non-empty non-control UTF-8",
                    ));
                }
                Some(party)
            } else {
                None
            };
            if (purposes & KEY_PURPOSE_DOCUMENT_SIGNER) != 0 {
                if document_kinds.is_empty()
                    || !document_kinds.windows(2).all(|w| w[0] < w[1])
                    || signer_party.is_none()
                {
                    return Err(WitnessError::Policy(
                        "document_signer anchor requires strictly ascending non-empty document_kinds and signer_party",
                    ));
                }
            } else if !document_kinds.is_empty() || signer_party.is_some() {
                return Err(WitnessError::Policy(
                    "non-document_signer anchor cannot declare document_kinds or signer_party",
                ));
            }
            let connector_scope = if version == WITNESS_POLICY_VERSION_V3
                && r.present("witness_anchor.connector_scope")
                    .map_err(VerifyError::Decode)?
            {
                if (purposes & KEY_PURPOSE_CONNECTOR) == 0 {
                    return Err(WitnessError::Policy(
                        "non-connector anchor cannot declare connector_scope",
                    ));
                }
                let valid_text = |s: &str| {
                    !s.is_empty()
                        && s.len() <= MAX_CONNECTOR_SCOPE_TEXT_BYTES
                        && s.trim() == s
                        && !s.chars().any(char::is_control)
                };
                let cname_bytes = r
                    .bytes(
                        MAX_CONNECTOR_SCOPE_TEXT_BYTES,
                        "connector_scope.connector_name",
                    )
                    .map_err(VerifyError::Decode)?;
                let connector_name = std::str::from_utf8(cname_bytes)
                    .map_err(|_| WitnessError::Policy("connector_name is not valid UTF-8"))?
                    .to_string();
                if !valid_text(&connector_name) {
                    return Err(WitnessError::Policy(
                        "connector_scope.connector_name must be trimmed non-empty non-control UTF-8",
                    ));
                }
                let ck_count = r
                    .count(
                        MAX_CONNECTOR_SCOPE_ITEMS,
                        1,
                        "connector_scope.document_kinds",
                    )
                    .map_err(VerifyError::Decode)?;
                let mut c_kinds = Vec::with_capacity(ck_count);
                for _ in 0..ck_count {
                    c_kinds.push(
                        r.u8("connector_scope.document_kind")
                            .map_err(VerifyError::Decode)?,
                    );
                }
                if c_kinds.is_empty() || !c_kinds.windows(2).all(|w| w[0] < w[1]) {
                    return Err(WitnessError::Policy(
                        "connector_scope.document_kinds must be non-empty and strictly ascending",
                    ));
                }
                let p_count = r
                    .count(MAX_CONNECTOR_SCOPE_ITEMS, 4, "connector_scope.parties")
                    .map_err(VerifyError::Decode)?;
                let mut parties = Vec::with_capacity(p_count);
                for _ in 0..p_count {
                    let pb = r
                        .bytes(MAX_CONNECTOR_SCOPE_TEXT_BYTES, "connector_scope.party")
                        .map_err(VerifyError::Decode)?;
                    let p = std::str::from_utf8(pb)
                        .map_err(|_| {
                            WitnessError::Policy("connector_scope.party is not valid UTF-8")
                        })?
                        .to_string();
                    if !valid_text(&p) {
                        return Err(WitnessError::Policy(
                            "connector_scope.party must be trimmed non-empty non-control UTF-8",
                        ));
                    }
                    parties.push(p);
                }
                if parties.is_empty() || !parties.windows(2).all(|w| w[0] < w[1]) {
                    return Err(WitnessError::Policy(
                        "connector_scope.parties must be non-empty and strictly ascending",
                    ));
                }
                let a_count = r
                    .count(
                        MAX_CONNECTOR_SCOPE_ITEMS,
                        4,
                        "connector_scope.account_codes",
                    )
                    .map_err(VerifyError::Decode)?;
                let mut account_codes = Vec::with_capacity(a_count);
                for _ in 0..a_count {
                    let ab = r
                        .bytes(
                            MAX_CONNECTOR_SCOPE_TEXT_BYTES,
                            "connector_scope.account_code",
                        )
                        .map_err(VerifyError::Decode)?;
                    let a = std::str::from_utf8(ab)
                        .map_err(|_| {
                            WitnessError::Policy("connector_scope.account_code is not valid UTF-8")
                        })?
                        .to_string();
                    if !valid_text(&a) {
                        return Err(WitnessError::Policy(
                            "connector_scope.account_code must be trimmed non-empty non-control UTF-8",
                        ));
                    }
                    account_codes.push(a);
                }
                if account_codes.is_empty() || !account_codes.windows(2).all(|w| w[0] < w[1]) {
                    return Err(WitnessError::Policy(
                        "connector_scope.account_codes must be non-empty and strictly ascending",
                    ));
                }
                Some(DecodedConnectorKeyScope {
                    connector_name,
                    document_kinds: c_kinds,
                    parties,
                    account_codes,
                })
            } else {
                None
            };
            (purposes, document_kinds, signer_party, connector_scope)
        } else {
            (KEY_PURPOSE_CHECKPOINT_WITNESS, Vec::new(), None, None)
        };
        let key_id = signer_key_id(&public_key);
        ed25519::check_public_key(&public_key).map_err(|reason| {
            WitnessError::Verification(VerifyError::Checkpoint(CheckpointError::TrustedKey {
                signer_key_id: key_id,
                reason,
            }))
        })?;
        if let Some(prev) = prev_id
            && key_id <= prev
        {
            return Err(WitnessError::Policy(
                "witness anchors must be strictly ascending by signer_key_id without duplicates",
            ));
        }
        prev_id = Some(key_id);
        anchors.push(DecodedWitnessAnchor {
            public_key,
            key_id,
            label,
            purposes,
            document_kinds,
            signer_party,
            connector_scope,
        });
    }
    let has_connector_scope = anchors.iter().any(|a| a.connector_scope.is_some());
    if version == WITNESS_POLICY_VERSION_V3 && !has_connector_scope {
        return Err(WitnessError::Policy(
            "v3 witness policy must carry at least one anchor with connector_scope",
        ));
    }
    if version == WITNESS_POLICY_VERSION_V2
        && (has_connector_scope
            || anchors
                .iter()
                .all(DecodedWitnessAnchor::is_v1_checkpoint_only))
    {
        return Err(WitnessError::Policy(
            "v2 witness policy must carry at least one non-default key purpose or scope without connector_scope",
        ));
    }
    let cw_count = anchors
        .iter()
        .filter(|a| a.has_purpose(KEY_PURPOSE_CHECKPOINT_WITNESS))
        .count();
    if cw_count == 0 {
        if quorum != 0 {
            return Err(WitnessError::Policy(
                "quorum must be 0 when no anchor carries checkpoint_witness purpose",
            ));
        }
    } else if quorum == 0 || quorum > cw_count {
        return Err(WitnessError::Policy(
            "quorum must be between 1 and checkpoint_witness anchor count",
        ));
    }
    let overlap_through_seq = if r
        .present("witness_policy.overlap_through_seq")
        .map_err(VerifyError::Decode)?
    {
        Some(
            r.u64("witness_policy.overlap_through_seq")
                .map_err(VerifyError::Decode)?,
        )
    } else {
        None
    };
    if generation == 0 {
        if previous_policy_oid.is_some() || overlap_through_seq.is_some() {
            return Err(WitnessError::Policy(
                "generation 0 witness policy cannot cite a predecessor or overlap window",
            ));
        }
    } else if previous_policy_oid.is_none() {
        return Err(WitnessError::Policy(
            "rotated witness policy must cite previous_policy_oid",
        ));
    }
    let justification_bytes = r
        .bytes(512, "witness_policy.justification")
        .map_err(VerifyError::Decode)?;
    let justification = std::str::from_utf8(justification_bytes)
        .map_err(|_| WitnessError::Policy("witness policy justification is not valid UTF-8"))?
        .to_string();
    if justification.is_empty()
        || justification.trim() != justification
        || justification.chars().any(char::is_control)
    {
        return Err(WitnessError::Policy(
            "witness policy justification must be trimmed non-empty non-control UTF-8",
        ));
    }
    r.finish("witness_policy").map_err(VerifyError::Decode)?;
    let body_len = u32::try_from(bytes.len())
        .map_err(|_| WitnessError::InputLimit("witness policy"))?
        .to_le_bytes();
    let policy_oid = hash_parts(WITNESS_POLICY_DOMAIN, &[&body_len, bytes]);
    Ok(DecodedWitnessPolicy {
        version,
        book_id,
        branch_id,
        generation,
        previous_policy_oid,
        quorum,
        anchors,
        overlap_through_seq,
        justification,
        policy_oid,
    })
}

/// The canonical v1 decoder's maximum frame, including unknown signatures.
/// Enforce it before any key or signature work on an incoming checkpoint.
pub const MAX_WITNESSED_CHECKPOINT_BYTES: usize = 4
    + Checkpoint::ENCODED_LEN
    + 3 * 32
    + 2 * 33
    + 4
    + super::MAX_SIGNATURES * (32 + 2 + 4 + super::MAX_SIGNATURE_BYTES);

/// A validated recipient policy. Private fields prevent replacing keys or the
/// quorum after admission. The publisher must NOT appear in the witness list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientWitnessPolicy {
    book_id: [u8; 16],
    branch_id: [u8; 16],
    policy_oid: Digest,
    publisher_id: Digest,
    witness_ids: BTreeSet<Digest>,
    trusted_keys: Vec<[u8; 32]>,
    quorum: usize,
}

impl RecipientWitnessPolicy {
    /// Require a publisher AND a nonzero quorum of distinct witness keys.
    /// Duplicate keys and publisher/witness overlap are errors, not silently
    /// deduplicated votes. Unknown checkpoint signers never extend this policy.
    pub fn new(
        book_id: [u8; 16],
        branch_id: [u8; 16],
        policy_oid: Digest,
        publisher_key: [u8; 32],
        witness_keys: &[[u8; 32]],
        quorum: usize,
    ) -> Result<Self, WitnessError> {
        if witness_keys.is_empty() || witness_keys.len() >= super::MAX_SIGNATURES {
            return Err(WitnessError::Policy(
                "require between one and 63 witness keys",
            ));
        }
        if quorum == 0 || quorum > witness_keys.len() {
            return Err(WitnessError::Policy(
                "quorum must be between one and the witness count",
            ));
        }
        let publisher_id = signer_key_id(&publisher_key);
        let mut witness_ids = BTreeSet::new();
        for key in witness_keys {
            let id = signer_key_id(key);
            if id == publisher_id || !witness_ids.insert(id) {
                return Err(WitnessError::Policy(
                    "publisher and witness keys must all be distinct",
                ));
            }
        }
        let mut trusted_keys = Vec::with_capacity(witness_keys.len() + 1);
        trusted_keys.push(publisher_key);
        trusted_keys.extend_from_slice(witness_keys);
        for key in &trusted_keys {
            ed25519::check_public_key(key).map_err(|reason| {
                WitnessError::Verification(VerifyError::Checkpoint(CheckpointError::TrustedKey {
                    signer_key_id: signer_key_id(key),
                    reason,
                }))
            })?;
        }
        Ok(Self {
            book_id,
            branch_id,
            policy_oid,
            publisher_id,
            witness_ids,
            trusted_keys,
            quorum,
        })
    }

    /// Build a [`RecipientWitnessPolicy`] directly from a canonical
    /// `fa:witness-policy:v1` policy document supplied by the recipient.
    ///
    /// Enforces exact `expected_book`, `expected_branch`, optional pinned
    /// `expected_policy_oid`, publisher/witness disjointness, valid Ed25519
    /// curve points, and quorum bounds before any checkpoint is inspected.
    pub fn from_policy_record(
        policy_bytes: &[u8],
        expected_book: [u8; 16],
        expected_branch: [u8; 16],
        publisher_key: [u8; 32],
        expected_policy_oid: Option<Digest>,
    ) -> Result<(Self, DecodedWitnessPolicy), WitnessError> {
        let decoded = decode_witness_policy_record(policy_bytes)?;
        if decoded.book_id != expected_book || decoded.branch_id != expected_branch {
            return Err(WitnessError::Coordinate);
        }
        if let Some(expected_oid) = expected_policy_oid
            && decoded.policy_oid != expected_oid
        {
            return Err(WitnessError::PolicyIdentity);
        }
        let witness_keys: Vec<[u8; 32]> = decoded
            .checkpoint_witness_anchors()
            .map(|a| a.public_key)
            .collect();
        if witness_keys.is_empty() || decoded.quorum == 0 {
            return Err(WitnessError::Policy(
                "witness policy configures no checkpoint_witness anchors",
            ));
        }
        let policy = Self::new(
            decoded.book_id,
            decoded.branch_id,
            decoded.policy_oid,
            publisher_key,
            &witness_keys,
            decoded.quorum,
        )?;
        Ok((policy, decoded))
    }

    #[must_use]
    pub fn required_witnesses(&self) -> usize {
        self.quorum
    }
}

/// A signature-verified checkpoint that additionally satisfied the recipient's
/// complete policy. This cannot be constructed from a caller-forged
/// `SignedCheckpoint` report: only raw bytes accepted by the verifier create it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessedCheckpoint {
    signed: SignedCheckpoint,
    policy: RecipientWitnessPolicy,
    witnesses: Vec<Digest>,
}

impl WitnessedCheckpoint {
    #[must_use]
    pub fn signed_checkpoint(&self) -> &SignedCheckpoint {
        &self.signed
    }

    /// Exactly the admitted witness keys whose signatures passed, sorted by ID.
    #[must_use]
    pub fn witnesses(&self) -> &[Digest] {
        &self.witnesses
    }

    #[must_use]
    pub fn required_witnesses(&self) -> usize {
        self.policy.quorum
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WitnessError {
    Policy(&'static str),
    InputLimit(&'static str),
    Verification(VerifyError),
    Coordinate,
    PolicyIdentity,
    PublisherMissing,
    Quorum { required: usize, verified: usize },
}

impl fmt::Display for WitnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(why) => write!(f, "invalid recipient witness policy: {why}"),
            Self::InputLimit(what) => {
                write!(f, "witness verification input exceeds the {what} bound")
            }
            Self::Verification(error) => write!(f, "{error}"),
            Self::Coordinate => write!(f, "checkpoint is for a different expected book or branch"),
            Self::PolicyIdentity => {
                write!(f, "checkpoint does not bind the expected witness policy ID")
            }
            Self::PublisherMissing => {
                write!(f, "checkpoint lacks the required publisher signature")
            }
            Self::Quorum { required, verified } => write!(
                f,
                "checkpoint requires {required} distinct witness signatures; {verified} verified"
            ),
        }
    }
}

impl std::error::Error for WitnessError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Verification(error) => Some(error),
            _ => None,
        }
    }
}

impl From<VerifyError> for WitnessError {
    fn from(error: VerifyError) -> Self {
        Self::Verification(error)
    }
}

/// Verify the publisher and witness quorum against recipient-owned expectations.
/// Every supplied signature by ANY configured key must verify, even after the
/// quorum has been reached. Unconfigured signatures are reported as not judged,
/// never counted. This function alone does NOT establish freshness or continuity.
/// Existing `verify_checkpoint` behavior and checkpoint wire bytes are unchanged.
pub fn verify_witnessed_checkpoint(
    bytes: &[u8],
    policy: &RecipientWitnessPolicy,
) -> Result<WitnessedCheckpoint, WitnessError> {
    if bytes.len() > MAX_WITNESSED_CHECKPOINT_BYTES {
        return Err(WitnessError::InputLimit("signed checkpoint"));
    }
    let signed = verify_checkpoint(bytes, &policy.trusted_keys)?;
    if signed.checkpoint.book_id != policy.book_id
        || signed.checkpoint.branch_id != policy.branch_id
    {
        return Err(WitnessError::Coordinate);
    }
    if signed.witness_policy_oid != Some(policy.policy_oid) {
        return Err(WitnessError::PolicyIdentity);
    }
    let witnesses = verified_witnesses(&signed, policy)?;
    Ok(WitnessedCheckpoint {
        signed,
        policy: policy.clone(),
        witnesses,
    })
}

// The caller must have verified the raw checkpoint against this policy's exact
// trusted keys. Keeping vote admission separate lets the explicit rotation path
// check retiring signers on the incoming-policy body without forging a pin.
fn verified_witnesses(
    signed: &SignedCheckpoint,
    policy: &RecipientWitnessPolicy,
) -> Result<Vec<Digest>, WitnessError> {
    if !signed.signed_by.contains(&policy.publisher_id) {
        return Err(WitnessError::PublisherMissing);
    }
    // Use a set even though canonical Ed25519 signature rows are already unique:
    // quorum semantics must never become signature-count semantics.
    let witnesses: BTreeSet<_> = signed
        .signed_by
        .iter()
        .copied()
        .filter(|id| policy.witness_ids.contains(id))
        .collect();
    if witnesses.len() < policy.quorum {
        return Err(WitnessError::Quorum {
            required: policy.quorum,
            verified: witnesses.len(),
        });
    }
    Ok(witnesses.into_iter().collect())
}

#[cfg(test)]
mod tests;
