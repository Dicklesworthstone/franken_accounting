//! Book-level journaled `WitnessPolicy` and `TrustAnchorSet` with rotation
//! (plan §13.5; `FA-INV-14.witnessed`; `FA-THR-05`; bead `fa-qtfd`).
//!
//! Transparency checkpoints bind `witness_policy_oid` to the active policy
//! generation as known at `through_seq` (`None` before any policy is activated,
//! preserving byte-for-byte backwards compatibility for books without a policy).
//!
//! Each generation (`0, 1, …`) is recorded at target-derived slot
//! [`witness_policy_slot_vid`] as an immutable `PolicyControl` entry
//! (`SchemaChange` kind [`SCHEMA_CHANGE_WITNESS_POLICY`], body
//! `fa:witness-policy:v1`) under dual Human control (`sod_policy.toml#policy-activate`)
//! alongside its atomic idempotency outcome claim:
//! - Every witness public key is admitted before commit via the caller's strict
//!   Ed25519 curve-point / non-small-order checker (`check_public_key`), and no
//!   witness key may equal the book's own checkpoint publisher key;
//! - Anchors are stored in canonical ascending order of `signer_key_id`
//!   (`BLAKE3("fa:signer-key:v1" ‖ public_key)`), with `1 <= quorum <= anchors.len() <= 63`;
//! - Rotation (`generation > 0`) cryptographically links `previous_policy_oid`
//!   to the immediately preceding generation's digest and may declare an
//!   `overlap_through_seq` window during which retiring witnesses remain
//!   admissible alongside the incoming witness set for dual-quorum handoff.

use fa_model::symbols::label;
use fa_model::{
    ApprovalRef, ControlKind, ControlPayload, DecodeError, EntryClass, EntryOrigin, EntryPayload,
    Erasable, Id128, Oid, Reader, Writer, domain_digest, entry_mirrors,
};
use fa_policy::{Capability, Intent, Party, Profile};
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteBatch, WriteTxn, WriteTxnError};
use fgdb_crypto::Hasher;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::genesis::BookContext;
use crate::policy::{
    authorize_approvals, capability_admitted, capability_witness, epoch_witness, refusal, steward,
};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::same_props;

/// `SchemaChange.kind` of a book-level `WitnessPolicy` generation
/// (kinds 1–30 are already allocated).
pub const SCHEMA_CHANGE_WITNESS_POLICY: u16 = 31;

/// Domain string for [`WitnessPolicyRecord::policy_digest`].
pub const WITNESS_POLICY_DOMAIN: &[u8] = b"fa:witness-policy:v1";

/// Domain string for witness signer key IDs (matches `fa-notary` and `fa-verify`).
pub const WITNESS_SIGNER_KEY_DOMAIN: &[u8] = b"fa:signer-key:v1";

/// Wire format version 1 for [`WitnessPolicyRecord`] (checkpoint-witness-only anchors).
pub const WITNESS_POLICY_VERSION: u16 = 1;

/// Wire format version 2 for [`WitnessPolicyRecord`] (per-anchor key purposes,
/// document kinds, and signer party; bead `fa-r8zg.22`).
pub const WITNESS_POLICY_VERSION_V2: u16 = 2;

/// Wire format version 3 for [`WitnessPolicyRecord`] (per-anchor connector
/// scope limiting connector name, document kinds, parties, and account codes;
/// bead `fa-r8zg.25`).
pub const WITNESS_POLICY_VERSION_V3: u16 = 3;

/// Maximum entries in a `ConnectorKeyScope` list (kinds, parties, or accounts).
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

/// Bounded policy generation chain depth per book.
pub const MAX_WITNESS_POLICY_GENERATIONS: u32 = 64;

/// Maximum distinct external witness keys per policy (1 slot reserved for the
/// book's own publisher signature inside `MAX_SIGNATURES = 64`).
pub const MAX_WITNESS_KEYS: usize = 63;

/// Maximum UTF-8 byte length of a witness anchor label.
pub const MAX_WITNESS_LABEL_BYTES: usize = 128;

/// Maximum UTF-8 byte length of a witness policy justification string.
pub const MAX_JUSTIFICATION_BYTES: usize = 512;

const CITE: &str = "plan §13.5; FA-INV-14.witnessed / FA-THR-05 (a WitnessPolicy names k-of-n distinct external Ed25519 trust anchors under dual Human control and links every rotation to its predecessor)";

/// Signer key identifier matching `fa_notary::checkpoint::signer_key_id` and
/// `fa_verify::checkpoint::signer_key_id`: `BLAKE3("fa:signer-key:v1" ‖ public_key)`.
#[must_use]
pub fn witness_signer_key_id(public_key: &[u8; 32]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(WITNESS_SIGNER_KEY_DOMAIN);
    h.update(public_key);
    h.finalize().0
}

/// One authorized purpose of a trusted key in a [`WitnessPolicyRecord`] (`TrustAnchorSet`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyPurpose {
    CheckpointWitness,
    DocumentSigner,
    Connector,
}

impl KeyPurpose {
    #[must_use]
    pub const fn bit(self) -> u8 {
        match self {
            Self::CheckpointWitness => KEY_PURPOSE_CHECKPOINT_WITNESS,
            Self::DocumentSigner => KEY_PURPOSE_DOCUMENT_SIGNER,
            Self::Connector => KEY_PURPOSE_CONNECTOR,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CheckpointWitness => "checkpoint_witness",
            Self::DocumentSigner => "document_signer",
            Self::Connector => "connector",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "checkpoint_witness" => Some(Self::CheckpointWitness),
            "document_signer" => Some(Self::DocumentSigner),
            "connector" => Some(Self::Connector),
            _ => None,
        }
    }

    #[must_use]
    pub fn list_from_bits(bits: u8) -> Vec<Self> {
        let mut out = Vec::with_capacity(3);
        if (bits & KEY_PURPOSE_CHECKPOINT_WITNESS) != 0 {
            out.push(Self::CheckpointWitness);
        }
        if (bits & KEY_PURPOSE_DOCUMENT_SIGNER) != 0 {
            out.push(Self::DocumentSigner);
        }
        if (bits & KEY_PURPOSE_CONNECTOR) != 0 {
            out.push(Self::Connector);
        }
        out
    }

    #[must_use]
    pub fn names_from_bits(bits: u8) -> Vec<&'static str> {
        Self::list_from_bits(bits)
            .into_iter()
            .map(Self::as_str)
            .collect()
    }
}

/// Registration scope limiting what an authenticated external `connector` key
/// may vouch for (`fa-r8zg.25`). A signature outside any declared dimension
/// does not raise the document's provenance grade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectorKeyScope {
    /// Registered connector name (`registries/intake_sources.toml`).
    pub connector_name: String,
    /// Strictly ascending registered document kind tags this connector may sign.
    pub document_kinds: Vec<u8>,
    /// Strictly ascending trimmed party names this connector may speak for.
    pub parties: Vec<String>,
    /// Strictly ascending trimmed account codes this connector may speak for.
    pub account_codes: Vec<String>,
}

impl ConnectorKeyScope {
    /// Construct a connector key scope, canonically sorting each list without
    /// deduplicating so [`Self::validate`] refuses duplicates explicitly.
    #[must_use]
    pub fn new(
        connector_name: impl Into<String>,
        mut document_kinds: Vec<u8>,
        mut parties: Vec<String>,
        mut account_codes: Vec<String>,
    ) -> Self {
        document_kinds.sort_unstable();
        parties.sort();
        account_codes.sort();
        Self {
            connector_name: connector_name.into(),
            document_kinds,
            parties,
            account_codes,
        }
    }

    /// Validate scope strings, list bounds, strict ordering, and registered
    /// document kinds.
    pub fn validate(
        &self,
        anchor_label: &str,
        evidence_policy: &fa_registry::evidence_policy::EvidencePolicy,
    ) -> Result<(), String> {
        let valid_text = |s: &str| {
            !s.is_empty()
                && s.len() <= MAX_CONNECTOR_SCOPE_TEXT_BYTES
                && s.trim() == s
                && !s.chars().any(char::is_control)
        };
        if !valid_text(&self.connector_name) {
            return Err(format!(
                "connector anchor `{anchor_label}` connector_name must be 1..={MAX_CONNECTOR_SCOPE_TEXT_BYTES} trimmed non-control UTF-8 bytes"
            ));
        }
        if self.document_kinds.is_empty() || self.document_kinds.len() > MAX_CONNECTOR_SCOPE_ITEMS {
            return Err(format!(
                "connector anchor `{anchor_label}` requires 1..={MAX_CONNECTOR_SCOPE_ITEMS} registered document kinds"
            ));
        }
        if !self.document_kinds.windows(2).all(|w| w[0] < w[1]) {
            return Err(format!(
                "connector anchor `{anchor_label}` document_kinds must be strictly ascending without duplicates"
            ));
        }
        for &tag in &self.document_kinds {
            if evidence_policy.kind_by_tag(tag).is_none() {
                return Err(format!(
                    "connector anchor `{anchor_label}` names unregistered document kind tag {tag}"
                ));
            }
        }
        if self.parties.is_empty() || self.parties.len() > MAX_CONNECTOR_SCOPE_ITEMS {
            return Err(format!(
                "connector anchor `{anchor_label}` requires 1..={MAX_CONNECTOR_SCOPE_ITEMS} scoped parties"
            ));
        }
        if !self.parties.iter().all(|p| valid_text(p))
            || !self.parties.windows(2).all(|w| w[0] < w[1])
        {
            return Err(format!(
                "connector anchor `{anchor_label}` parties must be strictly ascending trimmed non-empty strings"
            ));
        }
        if self.account_codes.is_empty() || self.account_codes.len() > MAX_CONNECTOR_SCOPE_ITEMS {
            return Err(format!(
                "connector anchor `{anchor_label}` requires 1..={MAX_CONNECTOR_SCOPE_ITEMS} scoped account_codes"
            ));
        }
        if !self.account_codes.iter().all(|a| valid_text(a))
            || !self.account_codes.windows(2).all(|w| w[0] < w[1])
        {
            return Err(format!(
                "connector anchor `{anchor_label}` account_codes must be strictly ascending trimmed non-empty strings"
            ));
        }
        Ok(())
    }
}

/// One external trust anchor named by a [`WitnessPolicyRecord`] (`TrustAnchorSet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessAnchor {
    /// Raw 32-byte Ed25519 public key (validated on-curve and non-small-order at admission).
    pub public_key: [u8; 32],
    /// Concise human-readable label (e.g. firm, bank, or hardware-security-module name).
    pub label: String,
    /// Non-empty bitmask of authorized [`KeyPurpose`] values (`KEY_PURPOSE_*`).
    pub purposes: u8,
    /// Strictly ascending registered document kind tags this anchor may sign
    /// (non-empty iff `KEY_PURPOSE_DOCUMENT_SIGNER` is set).
    pub document_kinds: Vec<u8>,
    /// Trimmed party name this anchor speaks for (required `Some(...)` iff
    /// `KEY_PURPOSE_DOCUMENT_SIGNER` is set).
    pub signer_party: Option<String>,
    /// Optional registered scope limiting a `connector`-purpose key to exact
    /// connector name, document kinds, parties, and account codes (`fa-r8zg.25`).
    pub connector_scope: Option<ConnectorKeyScope>,
}

impl WitnessAnchor {
    /// Construct a checkpoint-witness-only trust anchor (legacy v1 default).
    #[must_use]
    pub fn new(public_key: [u8; 32], label: impl Into<String>) -> Self {
        Self {
            public_key,
            label: label.into(),
            purposes: KEY_PURPOSE_CHECKPOINT_WITNESS,
            document_kinds: Vec::new(),
            signer_party: None,
            connector_scope: None,
        }
    }

    /// Construct a `document_signer`-only trust anchor scoped to `document_kinds`
    /// and `signer_party`. `document_kinds` is canonically sorted; duplicate tags
    /// remain present so [`WitnessPolicyRecord::validate`] refuses them explicitly.
    #[must_use]
    pub fn document_signer(
        public_key: [u8; 32],
        label: impl Into<String>,
        mut document_kinds: Vec<u8>,
        signer_party: impl Into<String>,
    ) -> Self {
        document_kinds.sort_unstable();
        Self {
            public_key,
            label: label.into(),
            purposes: KEY_PURPOSE_DOCUMENT_SIGNER,
            document_kinds,
            signer_party: Some(signer_party.into()),
            connector_scope: None,
        }
    }

    /// Construct an authenticated external `connector`-only trust anchor.
    #[must_use]
    pub fn connector(public_key: [u8; 32], label: impl Into<String>) -> Self {
        Self {
            public_key,
            label: label.into(),
            purposes: KEY_PURPOSE_CONNECTOR,
            document_kinds: Vec::new(),
            signer_party: None,
            connector_scope: None,
        }
    }

    /// Construct an authenticated external `connector`-only trust anchor with an
    /// explicit scope over connector name, document kinds, parties, and accounts
    /// (`fa-r8zg.25`).
    #[must_use]
    pub fn scoped_connector(
        public_key: [u8; 32],
        label: impl Into<String>,
        scope: ConnectorKeyScope,
    ) -> Self {
        Self {
            public_key,
            label: label.into(),
            purposes: KEY_PURPOSE_CONNECTOR,
            document_kinds: Vec::new(),
            signer_party: None,
            connector_scope: Some(scope),
        }
    }

    /// Construct a trust anchor with explicit purpose bitmask and optional
    /// document-signer scope. `document_kinds` is canonically sorted without
    /// deduplicating so [`WitnessPolicyRecord::validate`] refuses duplicates.
    #[must_use]
    pub fn with_purposes(
        public_key: [u8; 32],
        label: impl Into<String>,
        purposes: u8,
        mut document_kinds: Vec<u8>,
        signer_party: Option<String>,
    ) -> Self {
        document_kinds.sort_unstable();
        Self {
            public_key,
            label: label.into(),
            purposes,
            document_kinds,
            signer_party,
            connector_scope: None,
        }
    }

    #[must_use]
    pub fn has_purpose(&self, purpose: KeyPurpose) -> bool {
        (self.purposes & purpose.bit()) != 0
    }

    #[must_use]
    pub fn is_v1_checkpoint_only(&self) -> bool {
        self.purposes == KEY_PURPOSE_CHECKPOINT_WITNESS
            && self.document_kinds.is_empty()
            && self.signer_party.is_none()
            && self.connector_scope.is_none()
    }

    #[must_use]
    pub fn purposes_list(&self) -> Vec<KeyPurpose> {
        KeyPurpose::list_from_bits(self.purposes)
    }

    #[must_use]
    pub fn key_id(&self) -> [u8; 32] {
        witness_signer_key_id(&self.public_key)
    }
}

/// Canonical body of one journaled `WitnessPolicy` generation (`fa:witness-policy:v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessPolicyRecord {
    pub book_id: Id128,
    pub branch_id: Id128,
    /// Monotonic zero-based generation (`0, 1, …`).
    pub generation: u32,
    /// `None` for generation `0`; `Some(prev.policy_digest())` for every rotation.
    pub previous_policy_oid: Option<Oid>,
    /// Minimum distinct external witness signatures required (`1..=anchors.len()`).
    pub quorum: u16,
    /// Distinct external trust anchors, strictly ascending by [`WitnessAnchor::key_id`].
    pub anchors: Vec<WitnessAnchor>,
    /// Optional overlap cutoff (`CommitSeq`) during a rotation (`generation > 0`)
    /// through which checkpoints may still collect retiring-policy cosignatures
    /// alongside incoming-policy cosignatures for dual-quorum handoff.
    pub overlap_through_seq: Option<CommitSeq>,
    /// Concise non-empty rationale bound into the policy commitment.
    pub justification: String,
}

impl WitnessPolicyRecord {
    /// Construct a [`WitnessPolicyRecord`], canonically sorting `anchors` by
    /// `signer_key_id`. Duplicate keys remain present so [`Self::validate`]
    /// refuses them explicitly instead of silently deduplicating votes.
    #[must_use]
    pub fn new(
        book_id: Id128,
        generation: u32,
        previous_policy_oid: Option<Oid>,
        quorum: u16,
        mut anchors: Vec<WitnessAnchor>,
        overlap_through_seq: Option<CommitSeq>,
        justification: impl Into<String>,
    ) -> Self {
        anchors.sort_by_key(WitnessAnchor::key_id);
        Self {
            book_id,
            branch_id: Id128::TRUNK,
            generation,
            previous_policy_oid,
            quorum,
            anchors,
            overlap_through_seq,
            justification: justification.into(),
        }
    }

    /// Canonical wire format version for this record: `1` when every anchor is
    /// a pure `checkpoint_witness` (preserving byte-for-byte legacy compatibility),
    /// `2` when any anchor carries non-default key purposes or signer scope
    /// without connector scopes, and `3` when any anchor carries an explicit
    /// `connector_scope` (`fa-r8zg.25`).
    #[must_use]
    pub fn wire_version(&self) -> u16 {
        if self.anchors.iter().any(|a| a.connector_scope.is_some()) {
            WITNESS_POLICY_VERSION_V3
        } else if self
            .anchors
            .iter()
            .all(WitnessAnchor::is_v1_checkpoint_only)
        {
            WITNESS_POLICY_VERSION
        } else {
            WITNESS_POLICY_VERSION_V2
        }
    }

    /// Number of anchors authorized as external `checkpoint_witness` cosigners.
    #[must_use]
    pub fn checkpoint_witness_count(&self) -> usize {
        self.anchors
            .iter()
            .filter(|a| a.has_purpose(KeyPurpose::CheckpointWitness))
            .count()
    }

    /// Look up an anchor by its derived `signer_key_id`.
    #[must_use]
    pub fn anchor_by_key_id(&self, key_id: &[u8; 32]) -> Option<&WitnessAnchor> {
        self.anchors
            .binary_search_by_key(key_id, WitnessAnchor::key_id)
            .ok()
            .and_then(|idx| self.anchors.get(idx))
    }

    /// Structural validation independent of chain state and Ed25519 curve checks.
    pub fn validate(&self) -> Result<(), String> {
        if self.branch_id != Id128::TRUNK {
            return Err("witness policy must target trunk".into());
        }
        if self.generation >= MAX_WITNESS_POLICY_GENERATIONS {
            return Err(format!(
                "generation {} exceeds maximum {}",
                self.generation,
                MAX_WITNESS_POLICY_GENERATIONS - 1
            ));
        }
        if self.generation == 0 {
            if self.previous_policy_oid.is_some() {
                return Err("generation 0 cannot cite a previous_policy_oid".into());
            }
            if self.overlap_through_seq.is_some() {
                return Err("generation 0 cannot declare an overlap_through_seq window".into());
            }
        } else if self.previous_policy_oid.is_none() {
            return Err(format!(
                "rotation generation {} must cite previous_policy_oid",
                self.generation
            ));
        }
        if self.anchors.is_empty() || self.anchors.len() > MAX_WITNESS_KEYS {
            return Err(format!(
                "witness policy requires 1..={MAX_WITNESS_KEYS} trust anchors, got {}",
                self.anchors.len()
            ));
        }
        let evidence_policy = fa_registry::evidence_policy::EvidencePolicy::embedded()
            .map_err(|e| format!("embedded evidence policy unavailable: {e}"))?;
        let mut prev_id: Option<[u8; 32]> = None;
        for anchor in &self.anchors {
            if anchor.label.is_empty()
                || anchor.label.len() > MAX_WITNESS_LABEL_BYTES
                || anchor.label.trim() != anchor.label
                || anchor.label.chars().any(char::is_control)
            {
                return Err(format!(
                    "witness label must be 1..={MAX_WITNESS_LABEL_BYTES} trimmed non-control UTF-8 bytes"
                ));
            }
            if anchor.purposes == 0 || (anchor.purposes & !KEY_PURPOSE_ALL_MASK) != 0 {
                return Err(format!(
                    "anchor `{}` must declare a non-empty subset of {{checkpoint_witness, document_signer, connector}}",
                    anchor.label
                ));
            }
            if anchor.has_purpose(KeyPurpose::DocumentSigner) {
                if anchor.document_kinds.is_empty()
                    || anchor.document_kinds.len() > MAX_SIGNER_DOCUMENT_KINDS
                {
                    return Err(format!(
                        "document_signer anchor `{}` requires 1..={MAX_SIGNER_DOCUMENT_KINDS} registered document kinds",
                        anchor.label
                    ));
                }
                if !anchor.document_kinds.windows(2).all(|w| w[0] < w[1]) {
                    return Err(format!(
                        "document_signer anchor `{}` document_kinds must be strictly ascending without duplicates",
                        anchor.label
                    ));
                }
                for &tag in &anchor.document_kinds {
                    if evidence_policy.kind_by_tag(tag).is_none() {
                        return Err(format!(
                            "document_signer anchor `{}` names unregistered document kind tag {tag}",
                            anchor.label
                        ));
                    }
                }
                match &anchor.signer_party {
                    Some(party)
                        if !party.is_empty()
                            && party.len() <= MAX_SIGNER_PARTY_BYTES
                            && party.trim() == party
                            && !party.chars().any(char::is_control) => {}
                    _ => {
                        return Err(format!(
                            "document_signer anchor `{}` requires a trimmed non-empty non-control signer_party (1..={MAX_SIGNER_PARTY_BYTES} bytes)",
                            anchor.label
                        ));
                    }
                }
            } else if !anchor.document_kinds.is_empty() || anchor.signer_party.is_some() {
                return Err(format!(
                    "anchor `{}` does not carry document_signer purpose and cannot declare document_kinds or signer_party",
                    anchor.label
                ));
            }
            if let Some(ref scope) = anchor.connector_scope {
                if !anchor.has_purpose(KeyPurpose::Connector) {
                    return Err(format!(
                        "anchor `{}` does not carry connector purpose and cannot declare connector_scope",
                        anchor.label
                    ));
                }
                scope.validate(&anchor.label, &evidence_policy)?;
            }
            let id = anchor.key_id();
            if let Some(prev) = prev_id
                && id <= prev
            {
                return Err(
                    "witness anchors must be strictly ascending by signer_key_id with no duplicate keys"
                        .into(),
                );
            }
            prev_id = Some(id);
        }
        let cw_count = self.checkpoint_witness_count();
        if cw_count == 0 {
            if self.quorum != 0 {
                return Err(format!(
                    "quorum must be 0 when no trust anchor carries checkpoint_witness purpose, got {}",
                    self.quorum
                ));
            }
        } else {
            let max_quorum = u16::try_from(cw_count).unwrap_or(u16::MAX);
            if self.quorum == 0 || self.quorum > max_quorum {
                return Err(format!(
                    "quorum {} must be between 1 and checkpoint_witness anchor count {}",
                    self.quorum, cw_count
                ));
            }
        }
        if self.justification.is_empty()
            || self.justification.len() > MAX_JUSTIFICATION_BYTES
            || self.justification.trim() != self.justification
            || self.justification.chars().any(char::is_control)
        {
            return Err(format!(
                "justification must be 1..={MAX_JUSTIFICATION_BYTES} trimmed non-control UTF-8 bytes"
            ));
        }
        Ok(())
    }

    /// Validate structural rules plus strict chain continuity against `prev`.
    pub fn check(
        &self,
        expected_generation: u32,
        prev: Option<&ActiveWitnessPolicy>,
    ) -> Result<(), String> {
        self.validate()?;
        if self.generation != expected_generation {
            return Err(format!(
                "expected witness policy generation {expected_generation}, got {}",
                self.generation
            ));
        }
        match (expected_generation, prev) {
            (0, None) => Ok(()),
            (0, Some(_)) => Err("generation 0 cannot follow an existing witness policy".into()),
            (_, None) => {
                Err("rotation generation requires an existing prior witness policy".into())
            }
            (_, Some(prior)) => {
                if prior.record.book_id != self.book_id || prior.record.branch_id != self.branch_id
                {
                    return Err("witness policy rotation names another book or branch".into());
                }
                if self.previous_policy_oid != Some(Oid(prior.policy_digest)) {
                    return Err(
                        "previous_policy_oid does not match the active witness policy digest"
                            .into(),
                    );
                }
                if self.quorum == prior.record.quorum && self.anchors == prior.record.anchors {
                    return Err(
                        "witness policy rotation must change the quorum or trust-anchor set".into(),
                    );
                }
                if let Some(until) = self.overlap_through_seq
                    && until <= prior.recorded_at
                {
                    return Err(format!(
                        "overlap_through_seq {} must be strictly after prior policy recorded_at {}",
                        until.0, prior.recorded_at.0
                    ));
                }
                Ok(())
            }
        }
    }

    /// Whether `key_id` is present as a trust anchor in this policy (regardless
    /// of purpose). Callers checking authorization MUST name the required purpose
    /// via [`check_checkpoint_witness`], [`check_document_signer`], or
    /// [`check_connector_key`].
    #[must_use]
    pub fn contains_key_id(&self, key_id: &[u8; 32]) -> bool {
        self.anchor_by_key_id(key_id).is_some()
    }

    /// Deterministic canonical bytes (`fa:witness-policy:v1` version 1 for
    /// checkpoint-witness-only records, version 2 when any anchor carries
    /// non-default key purposes or signer scope).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let version = self.wire_version();
        let mut w = Writer::with_capacity(256);
        w.u16(version)
            .fixed(&self.book_id.0)
            .fixed(&self.branch_id.0)
            .u32(self.generation)
            .opt(self.previous_policy_oid.as_ref(), |w, oid| {
                w.fixed(&oid.0);
            })
            .u16(self.quorum)
            .list(&self.anchors, |w, anchor| {
                w.fixed(&anchor.public_key).str(&anchor.label);
                if version >= WITNESS_POLICY_VERSION_V2 {
                    w.u8(anchor.purposes)
                        .list(&anchor.document_kinds, |w, tag| {
                            w.u8(*tag);
                        })
                        .opt(anchor.signer_party.as_ref(), |w, party| {
                            w.str(party);
                        });
                }
                if version == WITNESS_POLICY_VERSION_V3 {
                    w.opt(anchor.connector_scope.as_ref(), |w, scope| {
                        w.str(&scope.connector_name)
                            .list(&scope.document_kinds, |w, tag| {
                                w.u8(*tag);
                            })
                            .list(&scope.parties, |w, p| {
                                w.str(p);
                            })
                            .list(&scope.account_codes, |w, a| {
                                w.str(a);
                            });
                    });
                }
            })
            .opt(self.overlap_through_seq.as_ref(), |w, seq| {
                w.u64(seq.0);
            })
            .str(&self.justification);
        w.finish().map_err(|e| KernelError::Model(e.into()))
    }

    /// Decode a [`WitnessPolicyRecord`] from its canonical bytes (v1, v2, or v3).
    /// Legacy v1 policies decode every anchor as `checkpoint_witness` only.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let version = r.u16("witness_policy.version")?;
        if version != WITNESS_POLICY_VERSION
            && version != WITNESS_POLICY_VERSION_V2
            && version != WITNESS_POLICY_VERSION_V3
        {
            return Err(r.invalid("witness_policy.version"));
        }
        let book_id = Id128(r.fixed::<16>("witness_policy.book_id")?);
        let branch_id = Id128(r.fixed::<16>("witness_policy.branch_id")?);
        let generation = r.u32("witness_policy.generation")?;
        let previous_policy_oid = r.opt("witness_policy.previous_policy_oid", |r| {
            r.fixed::<32>("witness_policy.previous_policy_oid").map(Oid)
        })?;
        let quorum = r.u16("witness_policy.quorum")?;
        let anchors = r.list(MAX_WITNESS_KEYS, "witness_policy.anchors", |r| {
            let public_key = r.fixed::<32>("witness_anchor.public_key")?;
            let label = r
                .str(MAX_WITNESS_LABEL_BYTES, "witness_anchor.label")?
                .to_string();
            let (purposes, document_kinds, signer_party, connector_scope) = if version
                >= WITNESS_POLICY_VERSION_V2
            {
                let purposes = r.u8("witness_anchor.purposes")?;
                let document_kinds = r.list(
                    MAX_SIGNER_DOCUMENT_KINDS,
                    "witness_anchor.document_kinds",
                    |r| r.u8("witness_anchor.document_kind"),
                )?;
                let signer_party = r.opt("witness_anchor.signer_party", |r| {
                    r.str(MAX_SIGNER_PARTY_BYTES, "witness_anchor.signer_party")
                        .map(str::to_string)
                })?;
                let connector_scope = if version == WITNESS_POLICY_VERSION_V3 {
                    r.opt("witness_anchor.connector_scope", |r| {
                        let connector_name = r
                            .str(
                                MAX_CONNECTOR_SCOPE_TEXT_BYTES,
                                "connector_scope.connector_name",
                            )?
                            .to_string();
                        let document_kinds = r.list(
                            MAX_CONNECTOR_SCOPE_ITEMS,
                            "connector_scope.document_kinds",
                            |r| r.u8("connector_scope.document_kind"),
                        )?;
                        let parties =
                            r.list(MAX_CONNECTOR_SCOPE_ITEMS, "connector_scope.parties", |r| {
                                r.str(MAX_CONNECTOR_SCOPE_TEXT_BYTES, "connector_scope.party")
                                    .map(str::to_string)
                            })?;
                        let account_codes = r.list(
                            MAX_CONNECTOR_SCOPE_ITEMS,
                            "connector_scope.account_codes",
                            |r| {
                                r.str(
                                    MAX_CONNECTOR_SCOPE_TEXT_BYTES,
                                    "connector_scope.account_code",
                                )
                                .map(str::to_string)
                            },
                        )?;
                        Ok(ConnectorKeyScope {
                            connector_name,
                            document_kinds,
                            parties,
                            account_codes,
                        })
                    })?
                } else {
                    None
                };
                (purposes, document_kinds, signer_party, connector_scope)
            } else {
                (KEY_PURPOSE_CHECKPOINT_WITNESS, Vec::new(), None, None)
            };
            Ok(WitnessAnchor {
                public_key,
                label,
                purposes,
                document_kinds,
                signer_party,
                connector_scope,
            })
        })?;
        let overlap_through_seq = r.opt("witness_policy.overlap_through_seq", |r| {
            r.u64("witness_policy.overlap_through_seq").map(CommitSeq)
        })?;
        let justification = r
            .str(MAX_JUSTIFICATION_BYTES, "witness_policy.justification")?
            .to_string();
        let record = Self {
            book_id,
            branch_id,
            generation,
            previous_policy_oid,
            quorum,
            anchors,
            overlap_through_seq,
            justification,
        };
        if version != record.wire_version() {
            return Err(r.invalid("witness_policy.version"));
        }
        if record.validate().is_err() {
            return Err(r.invalid("witness_policy.record"));
        }
        r.finish()?;
        Ok(record)
    }

    /// Content-addressed policy digest
    /// (`H("fa:witness-policy:v1" ‖ len_u32_le ‖ canonical_bytes)`).
    pub fn policy_digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(domain_digest(
            WITNESS_POLICY_DOMAIN,
            &[&self.canonical_bytes()?],
        ))
    }
}

/// Deterministic `VId` of the immutable `PolicyControl` entry recording
/// `book`'s witness policy `generation`:
/// `H("fa:vid:witness-policy:v1" ‖ book ‖ u32 generation)`.
#[must_use]
pub fn witness_policy_slot_vid(book: Id128, generation: u32) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:witness-policy:v1");
    h.update(&book.0);
    h.update(&generation.to_le_bytes());
    let d = h.finalize();
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d.0[..16]);
    VId(u128::from_le_bytes(lo))
}

/// All bounded slot VIDs a book's `WitnessPolicy` chain may occupy (`0..64`).
#[must_use]
pub fn witness_policy_chain_vids(book: Id128) -> Vec<VId> {
    (0..MAX_WITNESS_POLICY_GENERATIONS)
        .map(|g| witness_policy_slot_vid(book, g))
        .collect()
}

/// Extract the [`WitnessPolicyRecord`] carried by `proposal`, if it is a
/// witness-policy activation control.
#[must_use]
pub fn record_of(proposal: &EntryPayload) -> Option<WitnessPolicyRecord> {
    match &proposal.control {
        Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_WITNESS_POLICY,
            canonical_bytes,
        }) if proposal.class == EntryClass::POLICY_CONTROL => {
            WitnessPolicyRecord::decode(canonical_bytes).ok()
        }
        _ => None,
    }
}

/// Build the `PolicyControl` proposal that activates `record`. Two independent
/// Human approvers bind its `proposal_digest()` before
/// [`activate_witness_policy`] commits it.
pub fn witness_policy_proposal(
    book: &BookContext,
    preparer: VId,
    record: &WitnessPolicyRecord,
    effective_date: DateDay,
    idempotency_key: &[u8],
    description: Erasable<String>,
) -> Result<EntryPayload, KernelError> {
    let canonical_bytes = record.canonical_bytes()?;
    let digest = domain_digest(WITNESS_POLICY_DOMAIN, &[&canonical_bytes]);
    Ok(EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::POLICY_CONTROL,
        effective_date,
        document_date: None,
        description,
        effective_period: None,
        legs: Vec::new(),
        control: Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_WITNESS_POLICY,
            canonical_bytes,
        }),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: idempotency_key.to_vec(),
        origin: EntryOrigin::Control {
            control_kind: ControlKind::POLICY_ACTIVATION,
            spec_body_digest: digest,
        },
        principal_ref: preparer,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    })
}

/// Request to activate or rotate a [`WitnessPolicyRecord`] under dual Human control.
#[derive(Clone, Debug)]
pub struct WitnessPolicyActivationRequest {
    pub record: WitnessPolicyRecord,
    pub proposal: EntryPayload,
    pub capability: Capability,
    pub approvals: Vec<ApprovalRef>,
    /// The book's own checkpoint publisher public key (never admissible as a witness).
    pub publisher_public_key: [u8; 32],
}

/// Outcome of [`activate_witness_policy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessPolicyActivated {
    pub generation: u32,
    pub quorum: u16,
    pub anchor_count: usize,
    pub policy_digest: [u8; 32],
    pub canonical_bytes: Vec<u8>,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
    pub security_policy_epoch: u64,
    pub already_recorded: bool,
}

/// One journaled generation of a book's attested [`WitnessPolicyRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveWitnessPolicy {
    pub record: WitnessPolicyRecord,
    pub policy_digest: [u8; 32],
    pub canonical_bytes: Vec<u8>,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
}

fn corrupt(message: String) -> KernelError {
    KernelError::Corrupt(message)
}

/// Point-read the book's full witness-policy generation chain (`0, 1, …`)
/// through `read`, authenticating every control entry, mirror, chain link, and
/// atomic outcome claim.
pub fn policy_chain<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
    mut read: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<Vec<ActiveWitnessPolicy>, KernelError> {
    let mut out = Vec::new();
    for generation in 0..MAX_WITNESS_POLICY_GENERATIONS {
        let vid = witness_policy_slot_vid(book.book_id, generation);
        let Some(row) = read(vid)? else {
            break;
        };
        if !crate::entry_storage::has_class_mirror(&row, EntryClass::POLICY_CONTROL) {
            return Err(corrupt(format!(
                "witness policy slot {:032x} is not a PolicyControl entry",
                vid.0
            )));
        }
        let entry = crate::entry_storage::decode_at(db, &row, at)?;
        if row.labels != vec![label::ENTRY]
            || !same_props(&row.props, &entry_mirrors(&entry)?)
            || !crate::outcome::verify_witness_policy_recorded_at(db, &row, &entry, at)?
        {
            return Err(corrupt(format!(
                "witness policy control {:032x} failed mirror or outcome verification",
                vid.0
            )));
        }
        let Some(record) = record_of(&entry.proposal) else {
            return Err(corrupt(format!(
                "witness policy control {:032x} does not decode as fa:witness-policy:v1",
                vid.0
            )));
        };
        if record.book_id != book.book_id || record.check(generation, out.last()).is_err() {
            return Err(corrupt(format!(
                "witness policy control {:032x} violates chain invariants",
                vid.0
            )));
        }
        let canonical_bytes = record.canonical_bytes()?;
        let policy_digest = domain_digest(WITNESS_POLICY_DOMAIN, &[&canonical_bytes]);
        out.push(ActiveWitnessPolicy {
            record,
            policy_digest,
            canonical_bytes,
            control_entry: vid,
            recorded_at: row.created_at,
        });
    }
    Ok(out)
}

/// Full witness-policy generation chain inside an active [`WriteTxn`],
/// reading every occupied slot plus the terminating absent slot as SSI
/// point witnesses (so a concurrent witness-policy activation/rotation
/// conflicts cleanly under first-committer-wins).
pub(crate) fn witness_policy_chain_in_txn<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
) -> Result<Vec<ActiveWitnessPolicy>, KernelError> {
    policy_chain(db, book, txn.basis(), |vid| Ok(txn.vertex(db, vid)?))
}

/// Full witness-policy generation chain as of historical `at`.
pub fn witness_policy_chain_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<Vec<ActiveWitnessPolicy>, KernelError> {
    policy_chain(db, book, at, |vid| Ok(db.vertex_at(vid, at)?))
}

/// Active witness policy as of historical `at` (`None` before first activation).
pub fn witness_policy_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<Option<ActiveWitnessPolicy>, KernelError> {
    Ok(witness_policy_chain_at(db, book, at)?.into_iter().last())
}

/// Active witness policy at current frontier (`None` before first activation).
pub fn witness_policy<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
) -> Result<Option<ActiveWitnessPolicy>, KernelError> {
    witness_policy_at(db, book, db.frontier()?)
}

/// Structured audit decision produced for every key-purpose authorization
/// check (bead `fa-r8zg.22`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPurposeDecision {
    pub key_id: [u8; 32],
    pub anchor_purposes: u8,
    pub requested: KeyPurpose,
    pub sequence: CommitSeq,
    pub policy_version: Option<u16>,
    pub policy_generation: Option<u32>,
    pub admitted: bool,
    pub reason: String,
}

impl KeyPurposeDecision {
    /// Deterministic single-line audit log recording key id, purposes,
    /// requested use, sequence, decision, and policy version.
    #[must_use]
    pub fn log_line(&self) -> String {
        let key_hex: String = self.key_id.iter().map(|b| format!("{b:02x}")).collect();
        let purposes = KeyPurpose::names_from_bits(self.anchor_purposes).join(",");
        let version = self
            .policy_version
            .map_or_else(|| "none".to_string(), |v| format!("v{v}"));
        let generation = self
            .policy_generation
            .map_or_else(|| "none".to_string(), |g| g.to_string());
        format!(
            "key_id={key_hex} purposes=[{purposes}] requested={} sequence={} decision={} policy_version={version} generation={generation} reason={}",
            self.requested.as_str(),
            self.sequence.0,
            if self.admitted { "admit" } else { "refuse" },
            self.reason
        )
    }
}

/// Evaluate whether `witness_key_id` is authorized to cosign a checkpoint
/// covering `through_seq` under `chain`.
///
/// - When no policy is active (`chain.is_empty()`), any valid external witness
///   key may cosign (pre-policy compatibility).
/// - When a policy is active, `witness_key_id` must carry
///   [`KEY_PURPOSE_CHECKPOINT_WITNESS`] in the active policy **or**, during an
///   active rotation overlap window
///   (`active.record.overlap_through_seq.is_some_and(|u| through_seq <= u)`),
///   carry [`KEY_PURPOSE_CHECKPOINT_WITNESS`] in the immediately preceding
///   generation.
#[must_use]
pub fn check_checkpoint_witness(
    chain: &[ActiveWitnessPolicy],
    through_seq: CommitSeq,
    witness_key_id: &[u8; 32],
) -> KeyPurposeDecision {
    let Some(active) = chain.last() else {
        return KeyPurposeDecision {
            key_id: *witness_key_id,
            anchor_purposes: KEY_PURPOSE_CHECKPOINT_WITNESS,
            requested: KeyPurpose::CheckpointWitness,
            sequence: through_seq,
            policy_version: None,
            policy_generation: None,
            admitted: true,
            reason: "pre-policy compatibility (no WitnessPolicy active)".into(),
        };
    };
    let active_version = Some(active.record.wire_version());
    let active_gen = Some(active.record.generation);
    if let Some(anchor) = active.record.anchor_by_key_id(witness_key_id) {
        if anchor.has_purpose(KeyPurpose::CheckpointWitness) {
            return KeyPurposeDecision {
                key_id: *witness_key_id,
                anchor_purposes: anchor.purposes,
                requested: KeyPurpose::CheckpointWitness,
                sequence: through_seq,
                policy_version: active_version,
                policy_generation: active_gen,
                admitted: true,
                reason: "authorized checkpoint_witness anchor in active policy".into(),
            };
        }
        if let Some(overlap_until) = active.record.overlap_through_seq
            && through_seq <= overlap_until
            && let Some(prev) = chain.len().checked_sub(2).and_then(|i| chain.get(i))
            && let Some(prev_anchor) = prev.record.anchor_by_key_id(witness_key_id)
            && prev_anchor.has_purpose(KeyPurpose::CheckpointWitness)
        {
            return KeyPurposeDecision {
                key_id: *witness_key_id,
                anchor_purposes: prev_anchor.purposes,
                requested: KeyPurpose::CheckpointWitness,
                sequence: through_seq,
                policy_version: Some(prev.record.wire_version()),
                policy_generation: Some(prev.record.generation),
                admitted: true,
                reason: "authorized retiring checkpoint_witness anchor within overlap window"
                    .into(),
            };
        }
        return KeyPurposeDecision {
            key_id: *witness_key_id,
            anchor_purposes: anchor.purposes,
            requested: KeyPurpose::CheckpointWitness,
            sequence: through_seq,
            policy_version: active_version,
            policy_generation: active_gen,
            admitted: false,
            reason: "anchor does not carry checkpoint_witness purpose".into(),
        };
    }
    if let Some(overlap_until) = active.record.overlap_through_seq
        && through_seq <= overlap_until
        && let Some(prev) = chain.len().checked_sub(2).and_then(|i| chain.get(i))
        && let Some(prev_anchor) = prev.record.anchor_by_key_id(witness_key_id)
    {
        let admitted = prev_anchor.has_purpose(KeyPurpose::CheckpointWitness);
        return KeyPurposeDecision {
            key_id: *witness_key_id,
            anchor_purposes: prev_anchor.purposes,
            requested: KeyPurpose::CheckpointWitness,
            sequence: through_seq,
            policy_version: Some(prev.record.wire_version()),
            policy_generation: Some(prev.record.generation),
            admitted,
            reason: if admitted {
                "authorized retiring checkpoint_witness anchor within overlap window".into()
            } else {
                "retiring anchor did not carry checkpoint_witness purpose".into()
            },
        };
    }
    KeyPurposeDecision {
        key_id: *witness_key_id,
        anchor_purposes: 0,
        requested: KeyPurpose::CheckpointWitness,
        sequence: through_seq,
        policy_version: active_version,
        policy_generation: active_gen,
        admitted: false,
        reason: "key is not in active policy or active rotation overlap window".into(),
    }
}

/// Whether `witness_key_id` is authorized to cosign a checkpoint covering
/// `through_seq` given the witness-policy chain through `through_seq`.
#[must_use]
pub fn witness_authorized_for_checkpoint(
    chain: &[ActiveWitnessPolicy],
    through_seq: CommitSeq,
    witness_key_id: &[u8; 32],
) -> bool {
    check_checkpoint_witness(chain, through_seq, witness_key_id).admitted
}

/// Evaluate whether `signer_key_id` is authorized to sign a document of
/// `document_kind` for `signer_party` at sequence `at_seq` (`ThirdPartySigned`).
///
/// Only the **active** policy generation authorizes new document intake: a
/// rotated-out key is immediately refused (while documents already committed
/// keep their recorded immutable grade).
#[must_use]
pub fn check_document_signer(
    chain: &[ActiveWitnessPolicy],
    at_seq: CommitSeq,
    signer_key_id: &[u8; 32],
    document_kind: u8,
    signer_party: Option<&str>,
) -> KeyPurposeDecision {
    let Some(active) = chain.last() else {
        return KeyPurposeDecision {
            key_id: *signer_key_id,
            anchor_purposes: 0,
            requested: KeyPurpose::DocumentSigner,
            sequence: at_seq,
            policy_version: None,
            policy_generation: None,
            admitted: false,
            reason: "no active TrustAnchorSet (WitnessPolicy) in book".into(),
        };
    };
    let version = Some(active.record.wire_version());
    let generation = Some(active.record.generation);
    let Some(anchor) = active.record.anchor_by_key_id(signer_key_id) else {
        return KeyPurposeDecision {
            key_id: *signer_key_id,
            anchor_purposes: 0,
            requested: KeyPurpose::DocumentSigner,
            sequence: at_seq,
            policy_version: version,
            policy_generation: generation,
            admitted: false,
            reason: "key is not present in the active TrustAnchorSet".into(),
        };
    };
    if !anchor.has_purpose(KeyPurpose::DocumentSigner) {
        return KeyPurposeDecision {
            key_id: *signer_key_id,
            anchor_purposes: anchor.purposes,
            requested: KeyPurpose::DocumentSigner,
            sequence: at_seq,
            policy_version: version,
            policy_generation: generation,
            admitted: false,
            reason: "anchor does not carry document_signer purpose".into(),
        };
    }
    if anchor.document_kinds.binary_search(&document_kind).is_err() {
        return KeyPurposeDecision {
            key_id: *signer_key_id,
            anchor_purposes: anchor.purposes,
            requested: KeyPurpose::DocumentSigner,
            sequence: at_seq,
            policy_version: version,
            policy_generation: generation,
            admitted: false,
            reason: format!(
                "anchor `{}` is not authorized to sign document kind tag {document_kind}",
                anchor.label
            ),
        };
    }
    let Some(expected_party) = anchor.signer_party.as_deref() else {
        return KeyPurposeDecision {
            key_id: *signer_key_id,
            anchor_purposes: anchor.purposes,
            requested: KeyPurpose::DocumentSigner,
            sequence: at_seq,
            policy_version: version,
            policy_generation: generation,
            admitted: false,
            reason: format!("anchor `{}` lacks a declared signer_party", anchor.label),
        };
    };
    if signer_party != Some(expected_party) {
        let claimed = signer_party.unwrap_or("<none>");
        return KeyPurposeDecision {
            key_id: *signer_key_id,
            anchor_purposes: anchor.purposes,
            requested: KeyPurpose::DocumentSigner,
            sequence: at_seq,
            policy_version: version,
            policy_generation: generation,
            admitted: false,
            reason: format!(
                "anchor `{}` speaks for party `{expected_party}`, not `{claimed}`",
                anchor.label
            ),
        };
    }
    KeyPurposeDecision {
        key_id: *signer_key_id,
        anchor_purposes: anchor.purposes,
        requested: KeyPurpose::DocumentSigner,
        sequence: at_seq,
        policy_version: version,
        policy_generation: generation,
        admitted: true,
        reason: format!(
            "authorized document_signer anchor `{}` for kind {document_kind} and party `{expected_party}`",
            anchor.label
        ),
    }
}

/// Evaluate whether `connector_key_id` is authorized as an external intake
/// `connector` key at sequence `at_seq` (foundation for `fa-r8zg.25`).
#[must_use]
pub fn check_connector_key(
    chain: &[ActiveWitnessPolicy],
    at_seq: CommitSeq,
    connector_key_id: &[u8; 32],
) -> KeyPurposeDecision {
    let Some(active) = chain.last() else {
        return KeyPurposeDecision {
            key_id: *connector_key_id,
            anchor_purposes: 0,
            requested: KeyPurpose::Connector,
            sequence: at_seq,
            policy_version: None,
            policy_generation: None,
            admitted: false,
            reason: "no active TrustAnchorSet (WitnessPolicy) in book".into(),
        };
    };
    let version = Some(active.record.wire_version());
    let generation = Some(active.record.generation);
    let Some(anchor) = active.record.anchor_by_key_id(connector_key_id) else {
        return KeyPurposeDecision {
            key_id: *connector_key_id,
            anchor_purposes: 0,
            requested: KeyPurpose::Connector,
            sequence: at_seq,
            policy_version: version,
            policy_generation: generation,
            admitted: false,
            reason: "key is not present in the active TrustAnchorSet".into(),
        };
    };
    if !anchor.has_purpose(KeyPurpose::Connector) {
        return KeyPurposeDecision {
            key_id: *connector_key_id,
            anchor_purposes: anchor.purposes,
            requested: KeyPurpose::Connector,
            sequence: at_seq,
            policy_version: version,
            policy_generation: generation,
            admitted: false,
            reason: "anchor does not carry connector purpose".into(),
        };
    }
    KeyPurposeDecision {
        key_id: *connector_key_id,
        anchor_purposes: anchor.purposes,
        requested: KeyPurpose::Connector,
        sequence: at_seq,
        policy_version: version,
        policy_generation: generation,
        admitted: true,
        reason: format!("authorized connector anchor `{}`", anchor.label),
    }
}

/// Evaluate whether `connector_key_id` is authorized as a scoped external
/// `connector` key for `(connector_name, document_kind, party, account_code)`
/// at sequence `at_seq` (`fa-r8zg.25`). Every dimension must be explicitly
/// covered by the anchor's registered [`ConnectorKeyScope`].
#[must_use]
pub fn check_connector_transcript_key(
    chain: &[ActiveWitnessPolicy],
    at_seq: CommitSeq,
    connector_key_id: &[u8; 32],
    connector_name: &str,
    document_kind: u8,
    party: &str,
    account_code: &str,
) -> KeyPurposeDecision {
    let base = check_connector_key(chain, at_seq, connector_key_id);
    if !base.admitted {
        return base;
    }
    let Some(active) = chain.last() else {
        return base;
    };
    let Some(anchor) = active.record.anchor_by_key_id(connector_key_id) else {
        return base;
    };
    let reject = |reason: String| KeyPurposeDecision {
        key_id: *connector_key_id,
        anchor_purposes: anchor.purposes,
        requested: KeyPurpose::Connector,
        sequence: at_seq,
        policy_version: base.policy_version,
        policy_generation: base.policy_generation,
        admitted: false,
        reason,
    };
    let Some(scope) = &anchor.connector_scope else {
        return reject(format!(
            "connector anchor `{}` has no declared connector_scope limiting connector, document kinds, parties, and accounts",
            anchor.label
        ));
    };
    if scope.connector_name != connector_name {
        return reject(format!(
            "connector anchor `{}` is registered for connector `{}`, not `{connector_name}`",
            anchor.label, scope.connector_name
        ));
    }
    if scope.document_kinds.binary_search(&document_kind).is_err() {
        return reject(format!(
            "connector anchor `{}` is not scoped for document kind tag {document_kind} (allowed: {:?})",
            anchor.label, scope.document_kinds
        ));
    }
    if scope
        .parties
        .binary_search_by(|p| p.as_str().cmp(party))
        .is_err()
    {
        return reject(format!(
            "connector anchor `{}` is not scoped for party `{party}` (allowed: {:?})",
            anchor.label, scope.parties
        ));
    }
    if scope
        .account_codes
        .binary_search_by(|a| a.as_str().cmp(account_code))
        .is_err()
    {
        return reject(format!(
            "connector anchor `{}` is not scoped for account `{account_code}` (allowed: {:?})",
            anchor.label, scope.account_codes
        ));
    }
    KeyPurposeDecision {
        key_id: *connector_key_id,
        anchor_purposes: anchor.purposes,
        requested: KeyPurpose::Connector,
        sequence: at_seq,
        policy_version: base.policy_version,
        policy_generation: base.policy_generation,
        admitted: true,
        reason: format!(
            "authorized connector anchor `{}` for connector `{connector_name}`, kind {document_kind}, party `{party}`, account `{account_code}`",
            anchor.label
        ),
    }
}

fn recorded_or_conflict<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &VertexRow,
    req: &WitnessPolicyActivationRequest,
    proposal_digest: &[u8; 32],
    policy_digest: [u8; 32],
    canonical_bytes: Vec<u8>,
) -> Outcome<WitnessPolicyActivated> {
    let record = &req.record;
    let proposal = &req.proposal;
    let approvals = &req.approvals;
    if !crate::entry_storage::has_class_mirror(row, EntryClass::POLICY_CONTROL) {
        return Ok(Err(crate::outcome::key_conflict()));
    }
    let stored = crate::entry_storage::decode_at(db, row, db.frontier()?)?;
    let conflict = || {
        Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            format!(
                "witness policy generation {} is already recorded at {:032x} with different content",
                record.generation, row.vid.0
            ),
            "plan §4.9 (identity is derived from the slot/key; content is bound by proposal_digest)",
            "resubmit the identical activation proposal to receive the recorded outcome, or target the next generation",
        )
    };
    if stored.proposal.class != EntryClass::POLICY_CONTROL
        || stored.proposal.book_id != book.book_id
        || stored.proposal.principal_ref != proposal.principal_ref
        || stored.proposal.idempotency_key != proposal.idempotency_key
        || stored.proposal.control != proposal.control
        || stored.proposal.origin != proposal.origin
        || stored.approvals != *approvals
        || row.labels != vec![label::ENTRY]
        || !same_props(&row.props, &entry_mirrors(&stored)?)
        || !crate::outcome::verify_witness_policy_recorded(db, row, &stored)?
    {
        return Ok(Err(conflict()));
    }
    if &stored.proposal_digest != proposal_digest {
        match (
            stored.proposal.semantic_digest(&book.seal_key),
            proposal.semantic_digest(&book.seal_key),
        ) {
            (Ok(a), Ok(b)) if a == b => {}
            (Ok(_), Ok(_)) => return Ok(Err(conflict())),
            (Err(fa_model::EntryError::Sealed(_)), _)
            | (_, Err(fa_model::EntryError::Sealed(_))) => {
                return Ok(Err(Refusal::new(
                    code::EQUIVALENCE_UNVERIFIABLE,
                    exit::CONFLICT,
                    "a sealed field cannot be opened to compare the witness policy retry",
                    "plan §8.5 (no plaintext equivalence over destroyed secrets)",
                    "resubmit the original prepared activation proposal bytes",
                )));
            }
            (Err(e), _) | (_, Err(e)) => return Err(e.into()),
        }
    }
    let epoch = crate::policy::security_policy_epoch_at(db, row.created_at)?;
    Ok(Ok(WitnessPolicyActivated {
        generation: record.generation,
        quorum: record.quorum,
        anchor_count: record.anchors.len(),
        policy_digest,
        canonical_bytes,
        control_entry: row.vid,
        recorded_at: row.created_at,
        security_policy_epoch: epoch,
        already_recorded: true,
    }))
}

/// Activate or rotate a book-level [`WitnessPolicyRecord`] under dual Human
/// control (plan §13.5, §14.3; `FA-INV-14.witnessed`; `fa-qtfd`).
///
/// Enforces:
/// 1. Structural validity, non-small-order Ed25519 curve-point admission on
///    every anchor key via `check_public_key`, and publisher-vs-witness
///    disjointness before any storage read;
/// 2. Human capability holding `Op::RuleChange` before any storage read
///    (doctrine 8; Agents and System profiles can never change witness trust);
/// 3. Dual Human control via `sod_policy.toml#policy-activate` (two independent
///    Human approvers excluding the preparer, honoring `session_lineage` and
///    `model_family`);
/// 4. Strict sequential generation and `previous_policy_oid` continuity under
///    SSI, committed atomically with its outcome claim.
pub async fn activate_witness_policy<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: WitnessPolicyActivationRequest,
    check_public_key: impl Fn(&[u8; 32]) -> Result<(), String>,
) -> Outcome<WitnessPolicyActivated> {
    if let Err(why) = req.record.validate() {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!("witness policy is invalid: {why}"),
            CITE,
            "supply 1..=63 distinct witness anchors sorted by key id, a valid quorum, and a non-empty justification",
        )));
    }
    if req.record.book_id != book.book_id {
        return Ok(Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            "the witness policy names another book",
            "plan §2.2",
            "set record.book_id to this book's book_id",
        )));
    }
    let publisher_key_id = witness_signer_key_id(&req.publisher_public_key);
    for anchor in &req.record.anchors {
        if let Err(why) = check_public_key(&anchor.public_key) {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                format!(
                    "witness anchor `{}` has an untrustable Ed25519 public key: {why}",
                    anchor.label
                ),
                CITE,
                "supply a validly generated Ed25519 witness public key from `fa checkpoint witness-key`",
            )));
        }
        if anchor.key_id() == publisher_key_id {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                format!(
                    "witness anchor `{}` cannot reuse the book's own checkpoint publisher key",
                    anchor.label
                ),
                CITE,
                "use independent external witness keys distinct from the book's publisher key",
            )));
        }
    }
    let expected_bytes = req.record.canonical_bytes()?;
    let expected_digest = domain_digest(WITNESS_POLICY_DOMAIN, &[&expected_bytes]);
    let proposal = &req.proposal;
    let valid_proposal = match (&proposal.control, &proposal.origin, proposal.validate()) {
        (
            Some(ControlPayload::SchemaChange {
                kind: SCHEMA_CHANGE_WITNESS_POLICY,
                canonical_bytes,
            }),
            EntryOrigin::Control {
                control_kind,
                spec_body_digest,
            },
            Ok(()),
        ) => {
            proposal.class == EntryClass::POLICY_CONTROL
                && *control_kind == ControlKind::POLICY_ACTIVATION
                && *spec_body_digest == expected_digest
                && *canonical_bytes == expected_bytes
                && proposal.base_totals.is_none()
                && proposal.effective_period.is_none()
                && proposal.extensions.is_empty()
                && !proposal.idempotency_key.is_empty()
        }
        _ => false,
    };
    if !valid_proposal {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "witness policy activation requires a valid PolicyControl proposal matching the WitnessPolicyRecord",
            CITE,
            "build the proposal with fa_journal::witness_policy_proposal",
        )));
    }
    if proposal.book_id != book.book_id || proposal.branch_id != Id128::TRUNK {
        return Ok(Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            "the witness policy activation names another book or a branch",
            "plan §2.2",
            "activate on this book's trunk",
        )));
    }
    // Doctrine 8: Human authority admitted before any storage observation.
    if req.capability.profile() != Profile::Human {
        return Ok(Err(Refusal::new(
            if req.capability.profile() == Profile::Agent {
                fa_policy::denial::code::AGENT_TRUNK
            } else {
                code::CAPABILITY
            },
            exit::SAFETY,
            format!(
                "{} capability cannot activate a witness policy; only a Human principal holding `rule_change` may govern checkpoint witness trust anchors",
                req.capability.profile()
            ),
            CITE,
            "activate under a Human capability holding `rule_change` with dual Human approval",
        )));
    }
    let steward = steward()?;
    let key = fa_policy::sod::control_key("PolicyControl", None, "Activate");
    let Some(op) = steward.preparer_op(&key) else {
        return Err(KernelError::Corrupt(
            "sod_policy.toml has no policy-activate rule".into(),
        ));
    };
    if let Err(d) = fa_policy::admit_class(
        &req.capability,
        &Intent {
            principal: proposal.principal_ref,
            trunk: true,
            op,
            book: book.book_id,
            legs: &[],
        },
        EntryClass::POLICY_CONTROL,
    ) {
        return Ok(Err(refusal(&d)));
    }
    let at = db.frontier()?;
    if let Err(d) = fa_policy::current(&req.capability, at) {
        return Ok(Err(refusal(&d)));
    }
    if let Err(r) = capability_admitted(db, book, &req.capability)? {
        return Ok(Err(r));
    }
    if let Err(r) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(r));
    }

    let proposal_digest = proposal.proposal_digest()?;
    let slot_vid = witness_policy_slot_vid(book.book_id, req.record.generation);
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    if let Err(r) = capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Err(r) = crate::outcome::witness_named_key(
        &txn,
        db,
        book.book_id,
        proposal.principal_ref,
        &proposal.idempotency_key,
        slot_vid,
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Some(row) = txn.vertex(db, slot_vid)? {
        txn.abort();
        return recorded_or_conflict(
            db,
            book,
            &row,
            &req,
            &proposal_digest,
            expected_digest,
            expected_bytes,
        );
    }
    if let Err(r) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(proposal),
    )? {
        txn.abort();
        return Ok(Err(r));
    }

    let epoch = epoch_witness(&txn, db)?;
    let preparer = Party::for_capability(proposal.principal_ref, &req.capability);
    if let Err(r) = authorize_approvals(
        &txn,
        db,
        book,
        &req.approvals,
        &proposal_digest,
        epoch,
        &key,
        0,
        preparer,
    )? {
        txn.abort();
        return Ok(Err(r));
    }

    // Witness the existing policy chain so generation continuity and
    // previous_policy_oid linkage are enforced atomically under SSI.
    let existing = policy_chain(db, book, at, |vid| Ok(txn.vertex(db, vid)?))?;
    let expected_generation = u32::try_from(existing.len()).unwrap_or(u32::MAX);
    if let Err(why) = req.record.check(expected_generation, existing.last()) {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!("witness policy transition refused: {why}"),
            CITE,
            format!(
                "activate generation {expected_generation} referencing the active witness policy digest"
            ),
        )));
    }
    if let Some(overlap_until) = req.record.overlap_through_seq
        && overlap_until <= at
    {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!(
                "overlap_through_seq {} must exceed current frontier {} so checkpoints after activation can collect dual quorums",
                overlap_until.0, at.0
            ),
            CITE,
            "choose overlap_through_seq > current known-at sequence, or omit it for an immediate cutover",
        )));
    }

    let entry = proposal.clone().seal(req.approvals.clone(), None)?;
    let mut batch = WriteBatch::new(fa_model::symbols::relation::IN_BOOK);
    batch.create_vertex(slot_vid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_witness_policy_control(&mut batch, &entry, slot_vid)?;
    if let Err(e) = txn.write(db, batch) {
        txn.abort();
        return Err(e.into());
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(WitnessPolicyActivated {
            generation: req.record.generation,
            quorum: req.record.quorum,
            anchor_count: req.record.anchors.len(),
            policy_digest: expected_digest,
            canonical_bytes: expected_bytes,
            control_entry: slot_vid,
            recorded_at: seq,
            security_policy_epoch: epoch,
            already_recorded: false,
        })),
        Err(
            WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { .. })
            | WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_)),
        ) => Ok(Err(Refusal::new(
            code::CONFLICT,
            exit::CONFLICT,
            "a concurrent commit invalidated a witness this witness policy activation read",
            "FG-LAW-FCW-01 (first committer wins)",
            "re-read the book's policy epoch and witness policy chain and retry",
        ))),
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => match db.vertex(slot_vid)? {
            Some(row) => recorded_or_conflict(
                db,
                book,
                &row,
                &req,
                &proposal_digest,
                expected_digest,
                expected_bytes,
            ),
            None => Ok(Err(crate::outcome::key_conflict())),
        },
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn witness_policy_record_codec_round_trips_and_rejects_malformed_inputs() {
        let book = Id128([0x42; 16]);
        let w1 = WitnessAnchor::new([0x11; 32], "firm-alpha");
        let w2 = WitnessAnchor::new([0x22; 32], "firm-beta");
        let rec = WitnessPolicyRecord::new(
            book,
            0,
            None,
            2,
            vec![w2.clone(), w1.clone()],
            None,
            "Board-approved 2-of-2 external witness quorum",
        );
        assert!(rec.validate().is_ok());
        let bytes = rec.canonical_bytes().unwrap();
        let decoded = WitnessPolicyRecord::decode(&bytes).unwrap();
        assert_eq!(decoded, rec);
        assert_eq!(
            decoded.policy_digest().unwrap(),
            rec.policy_digest().unwrap()
        );

        // Planted negative 1: duplicate witness key is refused even after new() sorts.
        let dup = WitnessPolicyRecord::new(
            book,
            0,
            None,
            1,
            vec![w1.clone(), w1.clone()],
            None,
            "Duplicate anchor must fail",
        );
        assert!(dup.validate().is_err());

        // Planted negative 2: quorum > anchors.len() refused.
        let bad_quorum = WitnessPolicyRecord::new(
            book,
            0,
            None,
            3,
            vec![w1.clone(), w2.clone()],
            None,
            "Impossible quorum",
        );
        assert!(bad_quorum.validate().is_err());

        // Planted negative 3: generation 0 with previous_policy_oid refused.
        let mut bad_gen0 = rec.clone();
        bad_gen0.previous_policy_oid = Some(Oid([0x99; 32]));
        assert!(bad_gen0.validate().is_err());

        // Planted negative 4: generation 1 without previous_policy_oid refused.
        let bad_gen1 = WitnessPolicyRecord::new(
            book,
            1,
            None,
            1,
            vec![w1],
            Some(CommitSeq(50)),
            "Missing predecessor link",
        );
        assert!(bad_gen1.validate().is_err());

        // Planted negative 5: trailing bytes refused by decode.
        let mut trailed = bytes;
        trailed.push(0);
        assert!(WitnessPolicyRecord::decode(&trailed).is_err());
    }
}

/// Acceptance test for `fa-r8zg.22`: every key purpose x use pair is evaluated
/// explicitly, legacy v1 policies decode as `checkpoint_witness` only,
/// upgrading an old witness key requires a rotation, and planted negatives
/// (wrong purpose, wrong kind, wrong party, post-rotation key, invalid quorum,
/// non-canonical v2) all fail closed with structured decision logs.
#[cfg(test)]
#[test]
fn key_purposes_separate_checkpoint_witnesses_from_document_signers() {
    let evidence_policy = fa_registry::evidence_policy::EvidencePolicy::embedded().unwrap();
    let bank_kind = evidence_policy.kind_by_name("BankStatement").unwrap().tag;
    let invoice_kind = evidence_policy.kind_by_name("Invoice").unwrap().tag;
    let book = Id128([0x44; 16]);

    let witness_pk = [0x11; 32];
    let bank_pk = [0x22; 32];
    let conn_pk = [0x33; 32];
    let witness_id = witness_signer_key_id(&witness_pk);
    let bank_id = witness_signer_key_id(&bank_pk);
    let conn_id = witness_signer_key_id(&conn_pk);

    // 1. Legacy v1 migration: a pure checkpoint-witness policy encodes as v1
    //    and decodes with `checkpoint_witness` ONLY.
    let v1_rec = WitnessPolicyRecord::new(
        book,
        0,
        None,
        1,
        vec![WitnessAnchor::new(witness_pk, "audit-firm")],
        None,
        "Legacy v1 checkpoint witness policy",
    );
    assert_eq!(v1_rec.wire_version(), WITNESS_POLICY_VERSION);
    let v1_bytes = v1_rec.canonical_bytes().unwrap();
    assert_eq!(u16::from_le_bytes([v1_bytes[0], v1_bytes[1]]), 1);
    let v1_decoded = WitnessPolicyRecord::decode(&v1_bytes).unwrap();
    assert_eq!(v1_decoded, v1_rec);
    assert_eq!(
        v1_decoded.anchors[0].purposes,
        KEY_PURPOSE_CHECKPOINT_WITNESS
    );
    let v1_active = ActiveWitnessPolicy {
        policy_digest: v1_rec.policy_digest().unwrap(),
        canonical_bytes: v1_bytes,
        record: v1_rec,
        control_entry: witness_policy_slot_vid(book, 0),
        recorded_at: CommitSeq(10),
    };
    let v1_chain = vec![v1_active.clone()];
    let d_v1_cw = check_checkpoint_witness(&v1_chain, CommitSeq(11), &witness_id);
    assert!(d_v1_cw.admitted, "{}", d_v1_cw.log_line());
    assert_eq!(d_v1_cw.policy_version, Some(1));
    let d_v1_ds = check_document_signer(
        &v1_chain,
        CommitSeq(11),
        &witness_id,
        bank_kind,
        Some("first-national"),
    );
    assert!(!d_v1_ds.admitted, "{}", d_v1_ds.log_line());
    assert_eq!(d_v1_ds.policy_version, Some(1));
    let d_v1_cn = check_connector_key(&v1_chain, CommitSeq(11), &witness_id);
    assert!(!d_v1_cn.admitted, "{}", d_v1_cn.log_line());

    // 2. Rotate to v2 policy carrying one key per distinct purpose (quorum=1
    //    applies ONLY to the 1 checkpoint_witness anchor, NOT total anchors=3).
    let v2_rec = WitnessPolicyRecord::new(
        book,
        1,
        Some(Oid(v1_active.policy_digest)),
        1,
        vec![
            WitnessAnchor::new(witness_pk, "audit-firm"),
            WitnessAnchor::document_signer(
                bank_pk,
                "first-national-bank",
                vec![bank_kind],
                "first-national",
            ),
            WitnessAnchor::connector(conn_pk, "plaid-connector"),
        ],
        None,
        "Separate checkpoint witness, bank document signer, and connector keys",
    );
    assert_eq!(v2_rec.wire_version(), WITNESS_POLICY_VERSION_V2);
    assert_eq!(v2_rec.checkpoint_witness_count(), 1);
    assert!(v2_rec.check(1, Some(&v1_active)).is_ok());
    let v2_bytes = v2_rec.canonical_bytes().unwrap();
    assert_eq!(u16::from_le_bytes([v2_bytes[0], v2_bytes[1]]), 2);
    assert_eq!(WitnessPolicyRecord::decode(&v2_bytes).unwrap(), v2_rec);

    // Quorum > checkpoint_witness_count (even though anchors.len() == 3) MUST fail!
    let mut bad_quorum = v2_rec.clone();
    bad_quorum.quorum = 2;
    assert!(
        bad_quorum.validate().is_err(),
        "document_signer and connector anchors must not expand checkpoint quorum"
    );

    let v2_active = ActiveWitnessPolicy {
        policy_digest: v2_rec.policy_digest().unwrap(),
        canonical_bytes: v2_bytes,
        record: v2_rec,
        control_entry: witness_policy_slot_vid(book, 1),
        recorded_at: CommitSeq(20),
    };
    let v2_chain = vec![v1_active, v2_active.clone()];

    // 3. Complete 3 purposes x 3 uses matrix: ONLY matching diagonal pairs admit!
    let keys = [
        (KeyPurpose::CheckpointWitness, witness_id),
        (KeyPurpose::DocumentSigner, bank_id),
        (KeyPurpose::Connector, conn_id),
    ];
    for (anchor_purpose, kid) in keys {
        let cw = check_checkpoint_witness(&v2_chain, CommitSeq(25), &kid);
        let ds = check_document_signer(
            &v2_chain,
            CommitSeq(25),
            &kid,
            bank_kind,
            Some("first-national"),
        );
        let cn = check_connector_key(&v2_chain, CommitSeq(25), &kid);
        for (req_purpose, dec) in [
            (KeyPurpose::CheckpointWitness, cw),
            (KeyPurpose::DocumentSigner, ds),
            (KeyPurpose::Connector, cn),
        ] {
            let line = dec.log_line();
            assert!(
                line.contains("key_id=")
                    && line.contains("purposes=[")
                    && line.contains("requested=")
                    && line.contains("sequence=25")
                    && line.contains("decision=")
                    && line.contains("policy_version=v2"),
                "incomplete decision log: {line}"
            );
            assert_eq!(
                dec.admitted,
                anchor_purpose == req_purpose,
                "matrix mismatch for anchor={anchor_purpose:?} requested={req_purpose:?}: {line}"
            );
        }
    }

    // 4. Planted negatives for document_signer scope: wrong kind, wrong party, missing party.
    assert!(
        !check_document_signer(
            &v2_chain,
            CommitSeq(25),
            &bank_id,
            invoice_kind,
            Some("first-national"),
        )
        .admitted,
        "bank key scoped to BankStatement must refuse Invoice"
    );
    assert!(
        !check_document_signer(
            &v2_chain,
            CommitSeq(25),
            &bank_id,
            bank_kind,
            Some("second-national"),
        )
        .admitted,
        "bank key scoped to first-national must refuse second-national"
    );
    assert!(
        !check_document_signer(&v2_chain, CommitSeq(25), &bank_id, bank_kind, None).admitted,
        "omitting signer_party must not bypass party scope"
    );

    // 5. Planted negative: key used after rotation (rotated out of gen 2) is refused
    //    for document_signer immediately, and for checkpoint_witness after overlap expires.
    let new_witness_pk = [0x44; 32];
    let v3_rec = WitnessPolicyRecord::new(
        book,
        2,
        Some(Oid(v2_active.policy_digest)),
        1,
        vec![WitnessAnchor::new(new_witness_pk, "new-audit-firm")],
        Some(CommitSeq(30)),
        "Rotate out legacy witness and bank signer",
    );
    let v3_active = ActiveWitnessPolicy {
        policy_digest: v3_rec.policy_digest().unwrap(),
        canonical_bytes: v3_rec.canonical_bytes().unwrap(),
        record: v3_rec,
        control_entry: witness_policy_slot_vid(book, 2),
        recorded_at: CommitSeq(28),
    };
    let mut v3_chain = v2_chain;
    v3_chain.push(v3_active);
    // Retiring bank signer is refused even inside checkpoint overlap window.
    assert!(
        !check_document_signer(
            &v3_chain,
            CommitSeq(29),
            &bank_id,
            bank_kind,
            Some("first-national"),
        )
        .admitted
    );
    // Retiring checkpoint witness works through overlap=30, refused at 31.
    assert!(check_checkpoint_witness(&v3_chain, CommitSeq(30), &witness_id).admitted);
    assert!(!check_checkpoint_witness(&v3_chain, CommitSeq(31), &witness_id).admitted);

    // 6. Document-signer-only policy (0 checkpoint witnesses) requires quorum == 0.
    let bank_only_ok = WitnessPolicyRecord::new(
        book,
        0,
        None,
        0,
        vec![WitnessAnchor::document_signer(
            bank_pk,
            "first-national-bank",
            vec![bank_kind],
            "first-national",
        )],
        None,
        "Document signer only without checkpoint witnesses",
    );
    assert!(bank_only_ok.validate().is_ok());
    let mut bank_only_bad_q = bank_only_ok;
    bank_only_bad_q.quorum = 1;
    assert!(bank_only_bad_q.validate().is_err());

    // 7. Malformed purposes / mismatched scope / non-canonical v2 encoding refused.
    let bad_empty_purpose = WitnessPolicyRecord::new(
        book,
        0,
        None,
        0,
        vec![WitnessAnchor::with_purposes(
            bank_pk,
            "empty",
            0,
            Vec::new(),
            None,
        )],
        None,
        "empty purpose",
    );
    assert!(bad_empty_purpose.validate().is_err());

    let bad_unknown_bit = WitnessPolicyRecord::new(
        book,
        0,
        None,
        0,
        vec![WitnessAnchor::with_purposes(
            bank_pk,
            "unknown-bit",
            0b1000,
            Vec::new(),
            None,
        )],
        None,
        "unknown purpose bit",
    );
    assert!(bad_unknown_bit.validate().is_err());

    let bad_ds_no_kinds = WitnessPolicyRecord::new(
        book,
        0,
        None,
        0,
        vec![WitnessAnchor::with_purposes(
            bank_pk,
            "no-kinds",
            KEY_PURPOSE_DOCUMENT_SIGNER,
            Vec::new(),
            Some("bank".into()),
        )],
        None,
        "missing kinds",
    );
    assert!(bad_ds_no_kinds.validate().is_err());

    let bad_cw_with_party = WitnessPolicyRecord::new(
        book,
        0,
        None,
        1,
        vec![WitnessAnchor::with_purposes(
            witness_pk,
            "cw-party",
            KEY_PURPOSE_CHECKPOINT_WITNESS,
            Vec::new(),
            Some("bank".into()),
        )],
        None,
        "non-signer with party",
    );
    assert!(bad_cw_with_party.validate().is_err());
}
