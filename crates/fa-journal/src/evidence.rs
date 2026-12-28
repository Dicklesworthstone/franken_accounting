//! Docket intake and the evidence law (plan §9.1–§9.3, FA-INV-05 clause
//! `evidence-minimum`).
//!
//! A `Document` is immutable and content-addressed. Its public commitment is
//! `doc_commit = BLAKE3("fa:doc:v1" ‖ kind ‖ length ‖ chunk_root)`, where
//! `chunk_root` is a Merkle root over fixed 4 KiB chunks of the canonical
//! bytes, so a verifier recomputes it from the bytes alone and a redacted
//! production can disclose a subset of chunks with their paths. Every
//! `EvidenceRef` carries `doc_commit` beside the locator; the posting kernel
//! refuses a citation whose commitment does not match the document it names.
//!
//! The evidence minimum is a registry (`evidence_policy.toml`), total over the
//! entry classes, checked inside the posting transaction with each cited
//! document read as a point witness. An entry below its class's minimum is
//! refused; the kernel never infers, fabricates, or auto-attaches evidence.
//!
//! Interim postures, stated rather than hidden (the pinned substrate has no
//! object store, Appendix H):
//! - the canonical bytes ride inline in the Document's `fa:document:v1`
//!   payload up to [`inline_document_bound`] (what one substrate row holds);
//!   past it they live in the book's blob store behind the inline commitment
//!   (`blob`,
//!   `document_stores.toml`). Custody and import runs (`custody`, `import`),
//!   legal holds (`legal_hold`) and redacted views (`redaction`) are their
//!   own modules; parsed projections are a later slice;
//! - `document_oid = H("fa:oid:document:v1" ‖ book_id ‖ doc_commit)` is a
//!   book-scoped locator, because the substrate's keyed `ObjectId` (`K_oid`)
//!   is not exposed through the embedded handle;
//! - the provenance grade is recorded at intake from the uploader's declared
//!   posture (`HumanUpload` | `AgentUpload`); grades derived from a receipt
//!   chain are refused. A self-sourced document (`AgentUpload`, `Generated`)
//!   counts toward a minimum only once a principal other than its uploader
//!   has recorded a `Reviewed` attestation over it (plan §9.3; the
//!   attestation module), read as a witness of the posting transaction; the
//!   Agent-profile draft gate needs drafts, which do not exist yet, so an
//!   unreviewed one is refused (FA-REF-086), never exempted;
//! - the preparer's `ManualAssertion` (plan §9.2) satisfies the minimum in
//!   place of a document only where the class's row says
//!   `manual_assertion = true`, and only with a registered reason; it too is
//!   read as a witness, and the entry gains `ATTESTS` from it.

use fa_model::symbols::{label, property, relation};
use fa_model::{
    DecodeError, EntryPayload, EntryRef, EvidenceRef, Id128, IntakeSource, Oid, Reader, Writer,
    domain_digest,
};
use fa_policy::principal_key::SignatureVerifier;
use fa_registry::evidence_policy::{EvidencePolicy, Requirement};
use fa_registry::reason_codes::ReasonCodes;
use fgdb::{Database, VertexRow, WriteBatch, WriteTxn};
use fgdb_crypto::Hasher;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::attestation::{
    Assertion, MANUAL_ASSERTION_SCOPE, Review, reason_refusal, self_review_refusal,
    witness_manual_assertion, witness_review,
};
use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{edge_id, prop, scalar_bytes, scalar_text};

/// The fixed chunk size of the commitment's Merkle tree (plan §9.1).
pub const CHUNK_BYTES: usize = 4096;

/// Domain-separated message prefix for `ThirdPartySigned` document signatures
/// (plan §9.3, Appendix A `TrustAnchorSet`, bead `fa-81lu`).
pub const DOCUMENT_SIGNATURE_DOMAIN: &[u8] = b"fa:document-signature:v1";

/// Domain-separated transcript digest prefix for `Connector` document intake
/// (plan §9.3, bead `fa-81lu`).
pub const CONNECTOR_TRANSCRIPT_DOMAIN: &[u8] = b"fa:connector-transcript:v1";

/// Domain-separated Ed25519 signature message prefix for authenticated
/// external `Connector` transcripts (plan §9.3, bead `fa-r8zg.25`).
pub const CONNECTOR_SIGNATURE_DOMAIN: &[u8] = b"fa:connector-transcript-signature:v1";

/// Domain-separated canonical payload prefix for stored/bundled connector
/// transcript attestations (`fa-r8zg.25`).
pub const CONNECTOR_ATTESTATION_DOMAIN: &[u8] = b"fa:connector-attestation:v1";

/// Wire version of [`SignedConnectorAttestation`].
pub const CONNECTOR_ATTESTATION_VERSION: u16 = 1;

/// Maximum UTF-8 byte length of a connector metadata string field.
pub const MAX_CONNECTOR_FIELD_BYTES: usize = 128;

/// Maximum canonical transcript byte length accepted for `Connector` intake.
pub const MAX_CONNECTOR_TRANSCRIPT_BYTES: usize = 64 * 1024;

/// Canonical message signed by an external `TrustAnchorSet` Ed25519 key to
/// confer `ThirdPartySigned` provenance on a document (plan §9.3, bead `fa-81lu`).
///
/// Domain-separated from checkpoints, approvals, and attestations:
/// `"fa:document-signature:v1" ‖ BLAKE3("fa:document-signature:v1" ‖ book_id ‖ doc_commit)`.
#[must_use]
pub fn document_signature_message(book_id: Id128, doc_commit: &[u8; 32]) -> Vec<u8> {
    let mut msg = DOCUMENT_SIGNATURE_DOMAIN.to_vec();
    msg.extend_from_slice(&domain_digest(
        DOCUMENT_SIGNATURE_DOMAIN,
        &[&book_id.0, doc_commit],
    ));
    msg
}

/// Canonical digest binding a registered intake connector's retrieval
/// transcript to a specific document commitment (plan §9.3, bead `fa-81lu`).
#[must_use]
pub fn connector_transcript_digest(
    book_id: Id128,
    connector_name: &str,
    connector_version: &str,
    doc_commit: &[u8; 32],
    transcript: &[u8],
) -> [u8; 32] {
    domain_digest(
        CONNECTOR_TRANSCRIPT_DOMAIN,
        &[
            &book_id.0,
            connector_name.as_bytes(),
            connector_version.as_bytes(),
            doc_commit,
            transcript,
        ],
    )
}

/// Cryptographic proof for `ThirdPartySigned` document provenance (plan §9.3,
/// bead `fa-81lu`, `fa-r8zg.22`): an Ed25519 signature over
/// [`document_signature_message`] by a key registered with
/// `KEY_PURPOSE_DOCUMENT_SIGNER` in the book's active `TrustAnchorSet`,
/// matching the document kind and `signer_party`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThirdPartySignatureProof {
    /// Raw 32-byte Ed25519 public key (must match an active `document_signer` anchor).
    pub public_key: [u8; 32],
    /// Raw 64-byte Ed25519 signature over [`document_signature_message`].
    pub signature: [u8; 64],
    /// Party the external signer speaks for (must equal the anchor's `signer_party`).
    pub signer_party: Option<String>,
}

/// Cryptographic proof for `Connector` document provenance (plan §9.3,
/// bead `fa-81lu`): an unkeyed retrieval transcript (refused under `fa-r8zg.16`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectorTranscriptProof {
    /// Registered connector name (`registries/intake_sources.toml [[connector]]`).
    pub connector_name: String,
    /// Registered connector version.
    pub connector_version: String,
    /// Non-empty canonical transcript bytes (`1..=MAX_CONNECTOR_TRANSCRIPT_BYTES`).
    pub transcript: Vec<u8>,
    /// Expected [`connector_transcript_digest`] binding this transcript to `doc_commit`.
    pub transcript_digest: [u8; 32],
}

/// Authenticated Ed25519-signed connector transcript proof (`fa-r8zg.25`).
///
/// The connector holds an external Ed25519 key enrolled in the book's active
/// `TrustAnchorSet` (`WitnessPolicy`) with `KeyPurpose::Connector` and an
/// explicit [`crate::witness_policy::ConnectorKeyScope`] limiting its connector
/// name, document kinds, parties, and accounts. The signature binds book id,
/// connector name and version, document kind, party, account, document
/// commitment, transcript digest, retrieval time, and a per-connector
/// sequence number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedConnectorTranscriptProof {
    /// Registered connector name (`registries/intake_sources.toml [[connector]]`).
    pub connector_name: String,
    /// Registered connector version.
    pub connector_version: String,
    /// Raw 32-byte Ed25519 public key enrolled with `connector` purpose.
    pub public_key: [u8; 32],
    /// Non-empty canonical transcript bytes (`1..=MAX_CONNECTOR_TRANSCRIPT_BYTES`).
    pub transcript: Vec<u8>,
    /// Expected [`connector_transcript_digest`] binding this transcript to `doc_commit`.
    pub transcript_digest: [u8; 32],
    /// Retrieval timestamp (Unix seconds, strictly positive) bound by the signature.
    pub retrieval_time_unix_secs: i64,
    /// Per-connector sequence number (strictly positive); reuse on any other
    /// document or transcript is refused as a replay.
    pub connector_sequence: u64,
    /// Party the connector vouches this document came from (checked against scope).
    pub party: String,
    /// Account code the connector vouches this document covers (checked against scope).
    pub account_code: String,
    /// Raw 64-byte Ed25519 signature over [`connector_transcript_signature_message`].
    pub signature: [u8; 64],
}

/// Stored and bundle-portable signed connector attestation (`fa:connector-attestation:v1`,
/// bead `fa-r8zg.25`). Carries every signed metadata field and signature so
/// `fa-verify` can check the `Connector` grade offline without the book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedConnectorAttestation {
    pub book_id: Id128,
    pub connector_name: String,
    pub connector_version: String,
    pub public_key: [u8; 32],
    pub document_kind: u8,
    pub party: String,
    pub account_code: String,
    pub doc_commit: [u8; 32],
    pub transcript_digest: [u8; 32],
    pub retrieval_time_unix_secs: i64,
    pub connector_sequence: u64,
    pub signature: [u8; 64],
}

impl SignedConnectorAttestation {
    #[must_use]
    pub fn key_id(&self) -> [u8; 32] {
        crate::witness_policy::witness_signer_key_id(&self.public_key)
    }

    #[must_use]
    pub fn signature_message(&self) -> [u8; 32] {
        connector_transcript_signature_message(
            self.book_id,
            &self.connector_name,
            &self.connector_version,
            self.document_kind,
            &self.party,
            &self.account_code,
            &self.doc_commit,
            &self.transcript_digest,
            self.retrieval_time_unix_secs,
            self.connector_sequence,
        )
    }

    /// Canonical wire bytes (`fa:connector-attestation:v1`).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::with_capacity(256);
        w.u16(CONNECTOR_ATTESTATION_VERSION)
            .fixed(&self.book_id.0)
            .str(&self.connector_name)
            .str(&self.connector_version)
            .fixed(&self.public_key)
            .u8(self.document_kind)
            .str(&self.party)
            .str(&self.account_code)
            .fixed(&self.doc_commit)
            .fixed(&self.transcript_digest)
            .i64(self.retrieval_time_unix_secs)
            .u64(self.connector_sequence)
            .fixed(&self.signature);
        w.finish().map_err(|e| KernelError::Model(e.into()))
    }

    /// Decode canonical `fa:connector-attestation:v1` bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.u16("connector_attestation.version")? != CONNECTOR_ATTESTATION_VERSION {
            return Err(r.invalid("connector_attestation.version"));
        }
        let book_id = Id128(r.fixed("connector_attestation.book_id")?);
        let connector_name = r
            .str(
                MAX_CONNECTOR_FIELD_BYTES,
                "connector_attestation.connector_name",
            )?
            .to_string();
        let connector_version = r
            .str(
                MAX_CONNECTOR_FIELD_BYTES,
                "connector_attestation.connector_version",
            )?
            .to_string();
        let public_key = r.fixed("connector_attestation.public_key")?;
        let document_kind = r.u8("connector_attestation.document_kind")?;
        let party = r
            .str(MAX_CONNECTOR_FIELD_BYTES, "connector_attestation.party")?
            .to_string();
        let account_code = r
            .str(
                MAX_CONNECTOR_FIELD_BYTES,
                "connector_attestation.account_code",
            )?
            .to_string();
        let doc_commit = r.fixed("connector_attestation.doc_commit")?;
        let transcript_digest = r.fixed("connector_attestation.transcript_digest")?;
        let retrieval_time_unix_secs = r.i64("connector_attestation.retrieval_time_unix_secs")?;
        let connector_sequence = r.u64("connector_attestation.connector_sequence")?;
        let signature = r.fixed("connector_attestation.signature")?;
        r.finish()?;
        Ok(Self {
            book_id,
            connector_name,
            connector_version,
            public_key,
            document_kind,
            party,
            account_code,
            doc_commit,
            transcript_digest,
            retrieval_time_unix_secs,
            connector_sequence,
            signature,
        })
    }

    /// Content-addressed digest of this signed connector attestation.
    pub fn digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(domain_digest(
            CONNECTOR_ATTESTATION_DOMAIN,
            &[&self.canonical_bytes()?],
        ))
    }

    /// Honest epistemic statement for `fa explain evidence` (`fa-r8zg.25` item 5).
    #[must_use]
    pub fn explanation(&self) -> String {
        format!(
            "Connector grade: the holder of connector key {} (`{}` v{}, sequence {}, retrieved at unix {}, party `{}`, account `{}`) vouched for these bytes (transcript digest {}). It does not prove that the remote system was honest.",
            hex(&self.key_id()),
            self.connector_name,
            self.connector_version,
            self.connector_sequence,
            self.retrieval_time_unix_secs,
            self.party,
            self.account_code,
            hex(&self.transcript_digest),
        )
    }
}

/// Exact domain-separated Ed25519 signature message for a signed external
/// connector transcript (`fa-r8zg.25`).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn connector_transcript_signature_message(
    book_id: Id128,
    connector_name: &str,
    connector_version: &str,
    document_kind: u8,
    party: &str,
    account_code: &str,
    doc_commit: &[u8; 32],
    transcript_digest: &[u8; 32],
    retrieval_time_unix_secs: i64,
    connector_sequence: u64,
) -> [u8; 32] {
    domain_digest(
        CONNECTOR_SIGNATURE_DOMAIN,
        &[
            &book_id.0,
            connector_name.as_bytes(),
            connector_version.as_bytes(),
            &[document_kind],
            party.as_bytes(),
            account_code.as_bytes(),
            doc_commit,
            transcript_digest,
            &retrieval_time_unix_secs.to_le_bytes(),
            &connector_sequence.to_le_bytes(),
        ],
    )
}

/// Target-derived replay-protection slot for one `(book, connector_key_id,
/// connector_name, connector_sequence)` tuple (`fa-r8zg.25`).
#[must_use]
pub fn connector_seq_slot_vid(
    book_id: Id128,
    connector_key_id: &[u8; 32],
    connector_name: &str,
    connector_sequence: u64,
) -> VId {
    let d = domain_digest(
        b"fa:vid:connector-seq:v1",
        &[
            &book_id.0,
            connector_key_id,
            connector_name.as_bytes(),
            &connector_sequence.to_le_bytes(),
        ],
    );
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d[..16]);
    VId(u128::from_le_bytes(lo))
}

/// Target-derived slot storing the signed connector attestation associated
/// with `(book_id, doc_commit)` for bundle assembly and `fa explain evidence`
/// (`fa-r8zg.25`).
#[must_use]
pub fn connector_doc_proof_vid(book_id: Id128, doc_commit: &[u8; 32]) -> VId {
    let d = domain_digest(b"fa:vid:connector-doc-proof:v1", &[&book_id.0, doc_commit]);
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d[..16]);
    VId(u128::from_le_bytes(lo))
}

/// Domain of the stored, bundle-portable `ThirdPartySigned` proof
/// (`fa:document-signature-record:v1`, bead `fa-r8zg.22`).
pub const DOCUMENT_SIGNATURE_RECORD_DOMAIN: &[u8] = b"fa:document-signature-record:v1";

/// Wire version of [`SignedDocumentSignature`].
pub const DOCUMENT_SIGNATURE_RECORD_VERSION: u16 = 1;

/// The `ThirdPartySigned` proof intake verified, kept beside the document so
/// a bundle can carry it and `fa-verify` can check the grade offline, without
/// the book (`fa:document-signature-record:v1`, bead `fa-r8zg.22`). The
/// signature is over [`document_signature_message`]; the kind and party are
/// what the signer's `document_signer` anchor had to allow at intake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDocumentSignature {
    pub book_id: Id128,
    pub document_kind: u8,
    pub doc_commit: [u8; 32],
    pub public_key: [u8; 32],
    pub signer_party: String,
    pub signature: [u8; 64],
}

impl SignedDocumentSignature {
    #[must_use]
    pub fn key_id(&self) -> [u8; 32] {
        crate::witness_policy::witness_signer_key_id(&self.public_key)
    }

    /// The exact message the signer signed.
    #[must_use]
    pub fn signature_message(&self) -> Vec<u8> {
        document_signature_message(self.book_id, &self.doc_commit)
    }

    /// Canonical wire bytes (`fa:document-signature-record:v1`).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::with_capacity(192);
        w.u16(DOCUMENT_SIGNATURE_RECORD_VERSION)
            .fixed(&self.book_id.0)
            .u8(self.document_kind)
            .fixed(&self.doc_commit)
            .fixed(&self.public_key)
            .str(&self.signer_party)
            .fixed(&self.signature);
        w.finish().map_err(|e| KernelError::Model(e.into()))
    }

    /// Decode canonical `fa:document-signature-record:v1` bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        // ubs:ignore[rust.security.constant-time-compare] — a format version, no secret.
        if r.u16("document_signature.version")? != DOCUMENT_SIGNATURE_RECORD_VERSION {
            return Err(r.invalid("document_signature.version"));
        }
        let book_id = Id128(r.fixed("document_signature.book_id")?);
        let document_kind = r.u8("document_signature.document_kind")?;
        let doc_commit = r.fixed("document_signature.doc_commit")?;
        let public_key = r.fixed("document_signature.public_key")?;
        let signer_party = r
            .str(
                crate::witness_policy::MAX_SIGNER_PARTY_BYTES,
                "document_signature.signer_party",
            )?
            .to_string();
        let signature = r.fixed("document_signature.signature")?;
        r.finish()?;
        Ok(Self {
            book_id,
            document_kind,
            doc_commit,
            public_key,
            signer_party,
            signature,
        })
    }

    /// Content-addressed digest of this stored signature.
    pub fn digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(domain_digest(
            DOCUMENT_SIGNATURE_RECORD_DOMAIN,
            &[&self.canonical_bytes()?],
        ))
    }
}

/// Target-derived slot storing the `ThirdPartySigned` proof of
/// `(book_id, doc_commit)` for bundle assembly (`fa-r8zg.22`).
#[must_use]
pub fn document_signature_vid(book_id: Id128, doc_commit: &[u8; 32]) -> VId {
    let d = domain_digest(b"fa:vid:document-signature:v1", &[&book_id.0, doc_commit]);
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d[..16]);
    VId(u128::from_le_bytes(lo))
}

/// A provenance proof intake verified and keeps beside the document, so a
/// bundle can carry it (`fa-r8zg.25` connectors, `fa-r8zg.22` signers).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RetainedProof {
    Connector(SignedConnectorAttestation),
    DocumentSignature(SignedDocumentSignature),
}

/// Cryptographic receipt proof elevating an intake to a non-self-sourced
/// receipt-derived provenance grade (`ThirdPartySigned`, `Connector`, or
/// `SignedConnector`, plan §9.3, beads `fa-81lu`, `fa-r8zg.25`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DocumentProvenanceProof {
    ThirdPartySigned(ThirdPartySignatureProof),
    Connector(ConnectorTranscriptProof),
    SignedConnector(SignedConnectorTranscriptProof),
}

impl DocumentProvenanceProof {
    /// The registered grade name this proof establishes when verified.
    #[must_use]
    pub fn grade_name(&self) -> &'static str {
        match self {
            Self::ThirdPartySigned(_) => "ThirdPartySigned",
            Self::Connector(_) | Self::SignedConnector(_) => "Connector",
        }
    }
}

/// The decoder's bound on inline bytes: the substrate's scalar ceiling, so a
/// later, larger registry bound never makes a stored document unreadable.
const MAX_DECODED_DOCUMENT_BYTES: usize = 64 * 1024 * 1024;
const MAX_DECODED_MIME_BYTES: usize = 1024;

/// The bytes a Document carries inline. The pinned substrate refuses a
/// vertex row above 16384 encoded bytes (`RowExceedsStorageLimit`); the
/// payload is one byte scalar stored as 8-byte memcomparable groups (about
/// 9/8 of its length) beside the digest, book and kind mirrors and a MIME of
/// up to `max_mime_bytes`. 12 KiB leaves that headroom, as for retained
/// certificates (`fa` certificate_store). A larger document lives in the
/// book's blob store behind its inline commitment.
pub const MAX_INLINE_DOCUMENT_BYTES: u64 = 12 * 1024;

/// The inline intake bound: the policy's document bound, capped by what one
/// substrate row holds ([`MAX_INLINE_DOCUMENT_BYTES`]). Every intake path
/// routes or refuses on this bound, never on the policy bound alone.
#[must_use]
pub fn inline_document_bound(policy: &EvidencePolicy) -> u64 {
    policy.max_document_bytes.min(MAX_INLINE_DOCUMENT_BYTES)
}

/// Storage tags of `fa:document:v1`.
const STORAGE_INLINE: u8 = 0;
const STORAGE_EXTERNAL: u8 = 1;
/// Bound on an external locator (Appendix A `locator: String(≤2048)`).
const MAX_LOCATOR_BYTES: usize = 2048;

fn finalize(h: Hasher) -> [u8; 32] {
    h.finalize().0
}

/// The Merkle root over fixed 4 KiB chunks: leaf `i` is
/// `H("fa:doc:leaf:v1" ‖ u64 i ‖ u64 len ‖ chunk)`, an interior node is
/// `H("fa:doc:node:v1" ‖ left ‖ right)`, and an unpaired node is promoted
/// unchanged. Empty input is one empty leaf, so the function is total.
#[must_use]
pub fn chunk_root(bytes: &[u8]) -> [u8; 32] {
    let level: Vec<[u8; 32]> = if bytes.is_empty() {
        vec![leaf(0, &[])]
    } else {
        bytes
            .chunks(CHUNK_BYTES)
            .enumerate()
            .map(|(i, c)| leaf(i, c))
            .collect()
    };
    tree_root(level)
}

/// The root over `leaves` in order (one or more), as [`chunk_root`] builds
/// it; a redacted view rebuilds the tree from disclosed and withheld leaves.
pub(crate) fn tree_root(mut level: Vec<[u8; 32]>) -> [u8; 32] {
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => node(l, r),
                // `chunks(2)` yields a lone last element only.
                _ => pair[0],
            })
            .collect();
    }
    level.first().copied().unwrap_or_else(|| leaf(0, &[]))
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"fa:doc:node:v1");
    h.update(left);
    h.update(right);
    finalize(h)
}

pub(crate) fn leaf(index: usize, chunk: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"fa:doc:leaf:v1");
    h.update(&len_u64(index).to_le_bytes());
    h.update(&len_u64(chunk.len()).to_le_bytes());
    h.update(chunk);
    finalize(h)
}

/// A length as the commitment encodes it (`usize` never exceeds `u64` on a
/// supported target; saturating keeps the transcript total).
fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// `doc_commit = BLAKE3("fa:doc:v1" ‖ kind ‖ length ‖ chunk_root)` — the
/// public commitment every evidence list, bundle and certificate references.
#[must_use]
pub fn doc_commit(kind: u8, bytes: &[u8]) -> [u8; 32] {
    commitment(kind, len_u64(bytes.len()), &chunk_root(bytes))
}

/// The commitment from its parts, for a redacted view or a bundle stub
/// whose chunk root has already been computed.
#[must_use]
pub fn commitment(kind: u8, size: u64, root: &[u8; 32]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"fa:doc:v1");
    h.update(&[kind]);
    h.update(&size.to_le_bytes());
    h.update(root);
    finalize(h)
}

/// The book-scoped locator of a document (interim for the keyed substrate
/// `ObjectId`): `H("fa:oid:document:v1" ‖ book_id ‖ doc_commit)`.
#[must_use]
pub fn document_oid(book: Id128, doc_commit: &[u8; 32]) -> Oid {
    Oid(domain_digest(b"fa:oid:document:v1", &[&book.0, doc_commit]))
}

/// `vid(Document) = H("fa:vid:document:v1" ‖ document_oid)`: the same bytes
/// of the same kind are the same vertex, so intake is idempotent by identity.
#[must_use]
pub fn document_vid(oid: &Oid) -> VId {
    let d = domain_digest(b"fa:vid:document:v1", &[&oid.0]);
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d[..16]);
    VId(u128::from_le_bytes(lo))
}

/// A Document as journaled (`fa:document:v1`, inline storage).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Document {
    pub book_id: Id128,
    /// A registered kind tag (`evidence_policy.toml [[kind]]`).
    pub kind: u8,
    pub mime: String,
    /// A registered provenance grade tag (`evidence_policy.toml [[grade]]`).
    pub grade: u8,
    /// The principal that brought the bytes into the book.
    pub retrieved_by: VId,
    /// The canonical bytes.
    pub bytes: Vec<u8>,
}

impl Document {
    #[must_use]
    pub fn doc_commit(&self) -> [u8; 32] {
        doc_commit(self.kind, &self.bytes)
    }

    #[must_use]
    pub fn oid(&self) -> Oid {
        document_oid(self.book_id, &self.doc_commit())
    }

    /// The citation an entry carries for this document in `role`.
    #[must_use]
    pub fn evidence_ref(&self, role: u8) -> EvidenceRef {
        EvidenceRef {
            document_oid: self.oid(),
            doc_commit: self.doc_commit(),
            role,
        }
    }

    fn prefix(&self, w: &mut Writer) {
        w.u16(1)
            .fixed(&self.book_id.0)
            .u8(self.kind)
            .str(&self.mime)
            .u64(len_u64(self.bytes.len()))
            .fixed(&self.doc_commit())
            .u8(self.grade)
            .u128(self.retrieved_by.0);
    }

    /// The inline payload: the bytes ride in the journal.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::with_capacity(self.bytes.len() + 128);
        self.prefix(&mut w);
        w.u8(STORAGE_INLINE).bytes(&self.bytes);
        w.finish().map_err(|e| KernelError::Model(e.into()))
    }

    /// The external payload: size and commitment inline, the bytes in
    /// registered store `store` under `locator`.
    pub fn canonical_bytes_external(
        &self,
        store: u16,
        locator: &str,
    ) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::with_capacity(256);
        self.prefix(&mut w);
        w.u8(STORAGE_EXTERNAL).u16(store).str(locator);
        w.finish().map_err(|e| KernelError::Model(e.into()))
    }

    /// Decode an inline payload and verify it (an external payload carries
    /// no bytes: decode it as a [`DocumentRecord`]).
    pub fn decode(payload: &[u8]) -> Result<Self, KernelError> {
        let record = DocumentRecord::decode(payload)?;
        match record.storage {
            Storage::Inline(ref bytes) => Ok(Self {
                book_id: record.book_id,
                kind: record.kind,
                mime: record.mime.clone(),
                grade: record.grade,
                retrieved_by: record.retrieved_by,
                bytes: bytes.clone(),
            }),
            Storage::External { .. } => Err(KernelError::Corrupt(format!(
                "document {}: an external payload carries no bytes",
                hex(&record.doc_commit)
            ))),
        }
    }
}

/// Where a recorded document's bytes are (plan §9.1 `storage`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Storage {
    /// In the journal, in the payload itself.
    Inline(Vec<u8>),
    /// In registered store `store` (document_stores.toml) under `locator`.
    External { store: u16, locator: String },
}

/// A Document row's payload, decoded: what every reader of the evidence law
/// needs — kind, grade, uploader, size, commitment — and where the bytes
/// are. An inline payload is verified against its bytes at decode; an
/// external one when its bytes are fetched ([`fetch_document`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentRecord {
    pub book_id: Id128,
    pub kind: u8,
    pub mime: String,
    pub size: u64,
    pub doc_commit: [u8; 32],
    pub grade: u8,
    pub retrieved_by: VId,
    pub storage: Storage,
}

impl DocumentRecord {
    #[must_use]
    pub fn oid(&self) -> Oid {
        document_oid(self.book_id, &self.doc_commit)
    }

    /// The citation an entry carries for this document in `role`.
    #[must_use]
    pub fn evidence_ref(&self, role: u8) -> EvidenceRef {
        EvidenceRef {
            document_oid: self.oid(),
            doc_commit: self.doc_commit,
            role,
        }
    }

    /// The document `bytes` are, if they are this record's: the size and the
    /// commitment recomputed from them must be the recorded ones.
    #[must_use]
    pub fn with_bytes(&self, bytes: Vec<u8>) -> Option<Document> {
        if len_u64(bytes.len()) != self.size || doc_commit(self.kind, &bytes) != self.doc_commit {
            return None;
        }
        Some(Document {
            book_id: self.book_id,
            kind: self.kind,
            mime: self.mime.clone(),
            grade: self.grade,
            retrieved_by: self.retrieved_by,
            bytes,
        })
    }

    /// Decode a `fa:document:v1` payload; an inline one must reproduce its
    /// stored size and commitment, or the row is corrupt.
    pub fn decode(payload: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(payload);
        let record = (|| -> Result<Self, DecodeError> {
            if r.u16("document.version")? != 1 {
                return Err(r.invalid("document.version"));
            }
            let book_id = Id128(r.fixed("document.book_id")?);
            let kind = r.u8("document.kind")?;
            let mime = r.str(MAX_DECODED_MIME_BYTES, "document.mime")?.to_string();
            let size = r.u64("document.size")?;
            let doc_commit: [u8; 32] = r.fixed("document.doc_commit")?;
            let grade = r.u8("document.grade")?;
            let retrieved_by = VId(r.u128("document.retrieved_by")?);
            let storage = match r.u8("document.storage")? {
                STORAGE_INLINE => Storage::Inline(
                    r.bytes(MAX_DECODED_DOCUMENT_BYTES, "document.bytes")?
                        .to_vec(),
                ),
                STORAGE_EXTERNAL => {
                    let store = r.u16("document.store")?;
                    let locator = r.str(MAX_LOCATOR_BYTES, "document.locator")?.to_string();
                    if store == 0 || locator.is_empty() {
                        return Err(r.invalid("document.external"));
                    }
                    Storage::External { store, locator }
                }
                t => return Err(r.bad_tag("document.storage", t)),
            };
            r.finish()?;
            Ok(Self {
                book_id,
                kind,
                mime,
                size,
                doc_commit,
                grade,
                retrieved_by,
                storage,
            })
        })()
        .map_err(|e| KernelError::Model(e.into()))?;
        let verifies = match &record.storage {
            Storage::Inline(bytes) => {
                record.size == len_u64(bytes.len())
                    && record.doc_commit == doc_commit(record.kind, bytes)
            }
            Storage::External { .. } => {
                usize::try_from(record.size).is_ok_and(|n| n <= MAX_DECODED_DOCUMENT_BYTES)
            }
        };
        if !verifies {
            return Err(KernelError::Corrupt(format!(
                "document {}: stored size/commitment do not match its bytes",
                hex(&record.doc_commit)
            )));
        }
        Ok(record)
    }
}

/// The outcome of intake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentAdded {
    pub oid: Oid,
    pub doc_commit: [u8; 32],
    pub vid: VId,
    pub kind: u8,
    /// The grade the book holds: on a repeat intake, the first intake's.
    pub grade: u8,
    pub size: u64,
    pub recorded_at: CommitSeq,
    /// The same bytes of the same kind were already in the book; nothing was written.
    pub already_recorded: bool,
}

#[must_use]
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn intake_refusal(message: impl Into<String>, fix: impl Into<String>) -> Refusal {
    Refusal::new(
        code::DOCUMENT_INTAKE,
        exit::USAGE,
        message,
        "registries/evidence_policy.toml; plan §9.1 Document",
        fix,
    )
}

/// Check a stored Document row against itself: the payload decodes and its
/// bytes reproduce the stored size and commitment, the vertex is the one the
/// payload's identity derives, and every mirror the kernel or a query might
/// read (`_fa_digest`, `code`, `book_id`, the label) equals what the payload
/// says. The payload is the authority; a mirror is never more authoritative
/// than it (FA-INV-04), so any disagreement is drift, named here.
pub fn verify_row(row: &VertexRow, policy: &EvidencePolicy) -> Result<DocumentRecord, String> {
    if !row.labels.contains(&label::DOCUMENT) {
        return Err("the vertex is not labeled Document".into());
    }
    let Some(CanonicalScalar::Bytes(payload)) = prop(row, property::FA_PAYLOAD) else {
        return Err("the vertex carries no document payload".into());
    };
    let doc = DocumentRecord::decode(payload.as_slice())
        .map_err(|e| format!("the payload does not verify: {e}"))?;
    if document_vid(&doc.oid()) != row.vid {
        return Err("the payload is not the document this vertex's identity names".into());
    }
    if let Storage::External { store, locator } = &doc.storage {
        let stores =
            fa_registry::document_stores::DocumentStores::embedded().map_err(|e| e.to_string())?;
        let Some(registered) = stores.get(*store) else {
            return Err(format!(
                "its bytes are in store {store}, which is not registered"
            ));
        };
        if doc.size > registered.max_document_bytes {
            return Err(format!(
                "it is {} bytes, past store {store}'s bound of {}",
                doc.size, registered.max_document_bytes
            ));
        }
        if *locator != crate::blob::locator_of(&doc.doc_commit) {
            return Err(
                "its locator is not its commitment (the store is content-addressed)".into(),
            );
        }
    }
    let commit = doc.doc_commit;
    match prop(row, property::FA_DIGEST) {
        Some(CanonicalScalar::Bytes(b)) if b.as_slice() == commit.as_slice() => {}
        _ => return Err("the commitment mirror differs from the payload's commitment".into()),
    }
    let kind = policy
        .kind_by_tag(doc.kind)
        .ok_or_else(|| format!("the payload's kind {} is not registered", doc.kind))?;
    if policy.grade_by_tag(doc.grade).is_none() {
        return Err(format!(
            "the payload's grade {} is not registered",
            doc.grade
        ));
    }
    match prop(row, property::CODE) {
        Some(CanonicalScalar::Text(t)) if t.as_bytes() == kind.name.as_bytes() => {}
        _ => {
            return Err(format!(
                "the kind mirror differs from the payload's kind `{}`",
                kind.name
            ));
        }
    }
    match prop(row, property::BOOK_ID) {
        Some(CanonicalScalar::Bytes(b)) if b.as_slice() == doc.book_id.0.as_slice() => {}
        _ => return Err("the book_id mirror differs from the payload's book".into()),
    }
    Ok(doc)
}

/// A held document's public metadata (plan §9.6: kind, size and commitment
/// stay visible to any reader; the bytes never travel here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentSummary {
    pub oid: Oid,
    pub kind: u8,
    pub mime: String,
    pub grade: u8,
    pub size: u64,
    pub doc_commit: [u8; 32],
    pub recorded_at: CommitSeq,
}

/// Every document the book holds at `seq`, in `(recorded_at, oid)` order,
/// as public metadata. Each row verifies against itself first; a row that
/// does not is drift (exit 8, as for `fa document read`), never skipped.
///
/// `recorded_at` is the document's intake: the commit of its custody event
/// 0, the `ImportReceipt` written with it and never changed. The Document
/// row's own `created_at` starts its current version, which a custody
/// transfer moves.
pub fn list_documents<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    seq: CommitSeq,
) -> Outcome<Vec<DocumentSummary>> {
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let mut out = Vec::new();
    let all_rows = crate::op_witness::vertices_at(db, seq)?;
    for row in all_rows {
        if !row.labels.contains(&label::DOCUMENT) {
            continue;
        }
        let doc = match verify_row(&row, &policy) {
            Ok(doc) => doc,
            Err(why) => {
                return Ok(Err(Refusal::new(
                    code::DOCUMENT_DRIFT,
                    exit::VERIFICATION,
                    format!("document vertex {:032x}: {why}", row.vid.0),
                    "FA-INV-04 (a mirror is never more authoritative than the payload), FA-INV-05 (the closure verifies)",
                    "preserve the store and report the drift; nothing that cites this document is admitted until it is explained",
                )));
            }
        };
        let oid = doc.oid();
        let receipt = crate::custody::custody_vid(doc.book_id, &oid, 0);
        let Some(intake) = db.vertex_at(receipt, seq)? else {
            return Ok(Err(drift(&oid, "its custody receipt (event 0) is missing")));
        };
        out.push(DocumentSummary {
            oid,
            kind: doc.kind,
            mime: doc.mime,
            grade: doc.grade,
            size: doc.size,
            doc_commit: doc.doc_commit,
            recorded_at: intake.created_at,
        });
    }
    out.sort_by_key(|d| (d.recorded_at, d.oid));
    Ok(Ok(out))
}

/// The refusal for a Document whose stored row does not verify (exit 8).
pub(crate) fn drift(oid: &Oid, why: &str) -> Refusal {
    Refusal::new(
        code::DOCUMENT_DRIFT,
        exit::VERIFICATION,
        format!("document {}: {why}", hex(&oid.0)),
        "FA-INV-04 (a mirror is never more authoritative than the payload), FA-INV-05 (the closure verifies)",
        "preserve the store and report the drift; nothing that cites this document is admitted until it is explained",
    )
}

/// When the book took a held document in: the commit of its custody event 0,
/// as in [`list_documents`]. The Document row's own `created_at` moves with
/// every custody transfer.
fn intake_recorded_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    doc: &DocumentRecord,
) -> Result<CommitSeq, KernelError> {
    let oid = doc.oid();
    db.vertex(crate::custody::custody_vid(doc.book_id, &oid, 0))?
        .map(|receipt| receipt.created_at)
        .ok_or_else(|| {
            KernelError::Corrupt(format!(
                "document {}: its custody receipt (event 0) is missing",
                hex(&oid.0)
            ))
        })
}

/// The intake outcome a stored row reports, after it verifies (a repeat
/// intake never vouches for a drifted row).
fn added_from_row<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    row: &VertexRow,
    policy: &EvidencePolicy,
    oid: &Oid,
    already_recorded: bool,
) -> Outcome<DocumentAdded> {
    let doc = match verify_row(row, policy) {
        Ok(doc) => doc,
        Err(why) => return Ok(Err(drift(oid, &why))),
    };
    let recorded_at = intake_recorded_at(db, &doc)?;
    Ok(Ok(DocumentAdded {
        oid: doc.oid(),
        doc_commit: doc.doc_commit,
        vid: row.vid,
        kind: doc.kind,
        grade: doc.grade,
        size: doc.size,
        recorded_at,
        already_recorded,
    }))
}

/// The intake laws every document meets before it is written (plan §9.1):
/// this book's, non-empty, inline-bounded, a printable mime, a registered
/// kind, and a grade the uploader may declare. Returns the kind's name.
pub(crate) fn intake_check(
    policy: &EvidencePolicy,
    book: &BookContext,
    doc: &Document,
    max_bytes: u64,
) -> Result<String, Refusal> {
    intake_check_admitting(policy, book, doc, max_bytes, false)
}

/// Shared intake laws; `allow_verified_grade` is `true` ONLY after the kernel
/// has verified a cryptographic [`DocumentProvenanceProof`] inside the intake
/// transaction (`ThirdPartySigned` or `Connector`).
pub(crate) fn intake_check_admitting(
    policy: &EvidencePolicy,
    book: &BookContext,
    doc: &Document,
    max_bytes: u64,
    allow_verified_grade: bool,
) -> Result<String, Refusal> {
    if doc.book_id != book.book_id {
        return Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            format!(
                "the document names book {} but this book is {}",
                doc.book_id.to_hex(),
                book.book_id.to_hex()
            ),
            "plan §2.2 (an object belongs to exactly one book)",
            "set book_id to this book's id (fa book info --json)",
        ));
    }
    if doc.bytes.is_empty() {
        return Err(intake_refusal(
            "the document is empty; zero bytes are not evidence",
            "add the file that records the transaction",
        ));
    }
    if len_u64(doc.bytes.len()) > max_bytes {
        let fix = if max_bytes == inline_document_bound(policy) {
            "record it in the book's blob store: `fa document add` routes a document past the inline bound there (library: add_document_external with a registered store)"
        } else {
            "split the document: it is past every registered store's bound (document_stores.toml)"
        };
        return Err(intake_refusal(
            format!(
                "the document is {} bytes; this intake is bounded at {max_bytes}",
                doc.bytes.len()
            ),
            fix,
        ));
    }
    let mime_ok = !doc.mime.is_empty()
        && doc.mime.len() <= policy.max_mime_bytes
        && doc.mime.bytes().all(|b| b.is_ascii_graphic());
    if !mime_ok {
        return Err(intake_refusal(
            format!(
                "mime `{}` must be 1..={} printable ASCII bytes with no spaces",
                doc.mime, policy.max_mime_bytes
            ),
            "pass --mime type/subtype, e.g. application/pdf",
        ));
    }
    let Some(kind) = policy.kind_by_tag(doc.kind) else {
        return Err(intake_refusal(
            format!("document kind {} is not registered", doc.kind),
            format!(
                "use a registered kind: {}",
                policy
                    .kinds
                    .iter()
                    .map(|k| k.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    };
    let Some(grade) = policy.grade_by_tag(doc.grade) else {
        return Err(intake_refusal(
            format!("provenance grade {} is not registered", doc.grade),
            "declare HumanUpload or AgentUpload",
        ));
    };
    if !grade.intake && !allow_verified_grade {
        return Err(Refusal::new(
            code::GRADE_UNVERIFIED,
            exit::REFUSAL,
            format!(
                "grade `{}` is derived from a receipt chain (signature, connector transcript, rule run) this book cannot verify at intake",
                grade.name
            ),
            format!(
                "registries/evidence_policy.toml [[grade]] name = \"{}\" (intake = false); plan §9.3",
                grade.name
            ),
            "declare the upload honestly: HumanUpload when a person supplied the bytes, AgentUpload when an agent did",
        ));
    }
    Ok(kind.name.clone())
}

/// Verify a [`DocumentProvenanceProof`] inside the active intake transaction,
/// reading the book's journaled `WitnessPolicy` (`TrustAnchorSet`) as SSI point
/// witnesses for `ThirdPartySigned` (plan §9.3, bead `fa-81lu`).
///
/// Returns `(verified_grade_tag, optional_connector_source)` on success, or a
/// typed `FA-REF-084` (`GRADE_UNVERIFIED`, exit 3) refusal on any missing
/// anchor set, unknown key, invalid signature, unregistered connector, or
/// mismatched transcript digest.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_provenance_proof_in_txn<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    policy: &EvidencePolicy,
    document_kind: u8,
    doc_commit: &[u8; 32],
    proof: &DocumentProvenanceProof,
    verifier: &dyn SignatureVerifier,
) -> Outcome<(u8, Option<IntakeSource>, Option<RetainedProof>)> {
    let grade_name = proof.grade_name();
    let grade = policy.grade_by_name(grade_name).ok_or_else(|| {
        KernelError::Corrupt(format!("evidence policy has no {grade_name} grade"))
    })?;
    match proof {
        DocumentProvenanceProof::ThirdPartySigned(sig) => {
            let chain = crate::witness_policy::witness_policy_chain_in_txn(txn, db, book)?;
            if chain.is_empty() {
                return Ok(Err(Refusal::new(
                    code::GRADE_UNVERIFIED,
                    exit::REFUSAL,
                    "ThirdPartySigned requires an active journaled TrustAnchorSet (WitnessPolicy), and none is active in this book",
                    "plan §9.3, §13.5, Appendix A TrustAnchorSet (bead fa-81lu, fa-r8zg.22)",
                    "activate a WitnessPolicy with a document_signer Ed25519 key under dual Human control, or upload honestly as HumanUpload/AgentUpload",
                )));
            }
            let key_id = crate::witness_policy::witness_signer_key_id(&sig.public_key);
            let decision = crate::witness_policy::check_document_signer(
                &chain,
                txn.basis(),
                &key_id,
                document_kind,
                sig.signer_party.as_deref(),
            );
            if !decision.admitted {
                return Ok(Err(Refusal::new(
                    code::GRADE_UNVERIFIED,
                    exit::REFUSAL,
                    format!(
                        "signer key {} is not authorized by the book's active TrustAnchorSet (WitnessPolicy) for document_signer: {}",
                        hex(&key_id),
                        decision.reason
                    ),
                    "plan §9.3, §13.5, Appendix A TrustAnchorSet (bead fa-81lu, fa-r8zg.22: only active document_signer anchors matching kind and party may mint ThirdPartySigned)",
                    "sign the document with an active document_signer anchor scoped to this document kind and party (--signer-key <64-hex>@<party>), rotate the WitnessPolicy under dual Human control, or upload honestly as HumanUpload/AgentUpload",
                )));
            }
            let msg = document_signature_message(book.book_id, doc_commit);
            if !verifier.verify_ed25519(&sig.public_key, &msg, &sig.signature) {
                return Ok(Err(Refusal::new(
                    code::GRADE_UNVERIFIED,
                    exit::REFUSAL,
                    format!(
                        "ThirdPartySigned Ed25519 signature by key {} did not verify over document commitment {}",
                        hex(&key_id),
                        hex(doc_commit)
                    ),
                    "plan §9.3, §13.5 (bead fa-81lu)",
                    "obtain a valid RFC 8032 Ed25519 signature over fa:document-signature:v1 for this book and document commitment",
                )));
            }
            // Kept so a bundle can carry it: an outsider checks the grade
            // offline instead of trusting the book's record of it. An
            // admitted document signer always names its party (an anchor
            // without one is refused above), and the record never invents one.
            let Some(signer_party) = sig.signer_party.clone() else {
                return Err(KernelError::Corrupt(
                    "an admitted document signer named no party".into(),
                ));
            };
            let retained = SignedDocumentSignature {
                book_id: book.book_id,
                document_kind,
                doc_commit: *doc_commit,
                public_key: sig.public_key,
                signer_party,
                signature: sig.signature,
            };
            Ok(Ok((
                grade.tag,
                None,
                Some(RetainedProof::DocumentSignature(retained)),
            )))
        }
        DocumentProvenanceProof::Connector(conn) => Ok(Err(Refusal::new(
            code::GRADE_UNVERIFIED,
            exit::REFUSAL,
            format!(
                "connector `{}` version `{}` cannot certify the Connector provenance grade from a caller-supplied transcript ({} bytes): an unkeyed transcript digest does not establish external retrieval",
                conn.connector_name,
                conn.connector_version,
                conn.transcript.len(),
            ),
            "plan §9.3; FA-INV-05 (bead fa-r8zg.16: raising provenance above the session's upload grade requires an authenticated external signature; see fa-r8zg.25)",
            "upload honestly as HumanUpload or AgentUpload (with an independent Human Reviewed attestation where required), or supply a SignedConnector proof from an enrolled connector key",
        ))),
        DocumentProvenanceProof::SignedConnector(conn) => {
            let valid_text = |s: &str| {
                !s.is_empty()
                    && s.len() <= MAX_CONNECTOR_FIELD_BYTES
                    && s.trim() == s
                    && !s.chars().any(char::is_control)
            };
            if !valid_text(&conn.connector_name)
                || !valid_text(&conn.connector_version)
                || !valid_text(&conn.party)
                || !valid_text(&conn.account_code)
            {
                return Ok(Err(Refusal::new(
                    code::GRADE_UNVERIFIED,
                    exit::REFUSAL,
                    "SignedConnector metadata (connector_name, connector_version, party, account_code) must be trimmed non-empty UTF-8 strings",
                    "plan §9.3; FA-INV-05 (bead fa-r8zg.25)",
                    "supply valid registered connector metadata, party, and account code",
                )));
            }
            if conn.retrieval_time_unix_secs <= 0 || conn.connector_sequence == 0 {
                return Ok(Err(Refusal::new(
                    code::GRADE_UNVERIFIED,
                    exit::REFUSAL,
                    format!(
                        "SignedConnector retrieval_time ({}) and sequence ({}) must both be strictly positive",
                        conn.retrieval_time_unix_secs, conn.connector_sequence
                    ),
                    "plan §9.3; FA-INV-05 (bead fa-r8zg.25)",
                    "supply a positive Unix retrieval timestamp and a strictly positive per-connector sequence number",
                )));
            }
            if conn.transcript.is_empty() || conn.transcript.len() > MAX_CONNECTOR_TRANSCRIPT_BYTES
            {
                return Ok(Err(Refusal::new(
                    code::GRADE_UNVERIFIED,
                    exit::REFUSAL,
                    format!(
                        "SignedConnector transcript length ({} bytes) must be in 1..={MAX_CONNECTOR_TRANSCRIPT_BYTES}",
                        conn.transcript.len()
                    ),
                    "plan §9.3; FA-INV-05 (bead fa-r8zg.25)",
                    "supply the non-empty canonical retrieval transcript matching transcript_digest",
                )));
            }
            let source = IntakeSource::Connector {
                name: conn.connector_name.clone(),
                version: conn.connector_version.clone(),
            };
            if let Err(refusal) = crate::custody::admit_source(&source) {
                return Ok(Err(Refusal::new(
                    code::GRADE_UNVERIFIED,
                    exit::REFUSAL,
                    format!(
                        "connector `{}` version `{}` is not registered in intake_sources.toml: {}",
                        conn.connector_name, conn.connector_version, refusal.message
                    ),
                    "plan §9.3; registries/intake_sources.toml (bead fa-r8zg.25)",
                    "register the connector in intake_sources.toml or use an enrolled registered connector",
                )));
            }
            let expected_td = connector_transcript_digest(
                book.book_id,
                &conn.connector_name,
                &conn.connector_version,
                doc_commit,
                &conn.transcript,
            );
            if expected_td != conn.transcript_digest {
                return Ok(Err(Refusal::new(
                    code::GRADE_UNVERIFIED,
                    exit::REFUSAL,
                    format!(
                        "SignedConnector transcript digest mismatch for `{}` seq {}: expected {}, supplied {}",
                        conn.connector_name,
                        conn.connector_sequence,
                        hex(&expected_td),
                        hex(&conn.transcript_digest)
                    ),
                    "plan §9.3; FA-INV-05 (bead fa-r8zg.25: transcript bytes must reproduce transcript_digest)",
                    "submit the unmodified retrieval transcript whose fa:connector-transcript:v1 digest was signed",
                )));
            }
            let chain = crate::witness_policy::witness_policy_chain_in_txn(txn, db, book)?;
            if chain.is_empty() {
                return Ok(Err(Refusal::new(
                    code::GRADE_UNVERIFIED,
                    exit::REFUSAL,
                    "SignedConnector requires an active journaled TrustAnchorSet (WitnessPolicy) with a scoped connector key, and none is active in this book",
                    "plan §9.3, §13.5, Appendix A TrustAnchorSet (bead fa-r8zg.25)",
                    "activate a WitnessPolicy with a scoped connector Ed25519 key under dual Human control",
                )));
            }
            let key_id = crate::witness_policy::witness_signer_key_id(&conn.public_key);
            let decision = crate::witness_policy::check_connector_transcript_key(
                &chain,
                txn.basis(),
                &key_id,
                &conn.connector_name,
                document_kind,
                &conn.party,
                &conn.account_code,
            );
            if !decision.admitted {
                return Ok(Err(Refusal::new(
                    code::GRADE_UNVERIFIED,
                    exit::REFUSAL,
                    format!(
                        "connector key {} is not authorized by the book's active TrustAnchorSet for `{}` (kind {document_kind}, party `{}`, account `{}`): {}",
                        hex(&key_id),
                        conn.connector_name,
                        conn.party,
                        conn.account_code,
                        decision.reason
                    ),
                    "plan §9.3, §13.5, Appendix A TrustAnchorSet (bead fa-r8zg.25: only active scoped connector keys may mint Connector)",
                    "sign with an active connector-purpose key whose registered scope covers this connector, document kind, party, and account",
                )));
            }
            let attestation = SignedConnectorAttestation {
                book_id: book.book_id,
                connector_name: conn.connector_name.clone(),
                connector_version: conn.connector_version.clone(),
                public_key: conn.public_key,
                document_kind,
                party: conn.party.clone(),
                account_code: conn.account_code.clone(),
                doc_commit: *doc_commit,
                transcript_digest: conn.transcript_digest,
                retrieval_time_unix_secs: conn.retrieval_time_unix_secs,
                connector_sequence: conn.connector_sequence,
                signature: conn.signature,
            };
            let msg = attestation.signature_message();
            if !verifier.verify_ed25519(&conn.public_key, &msg, &conn.signature) {
                return Ok(Err(Refusal::new(
                    code::GRADE_UNVERIFIED,
                    exit::REFUSAL,
                    format!(
                        "SignedConnector Ed25519 signature by key {} did not verify for book {}, connector `{}` seq {}, doc {}",
                        hex(&key_id),
                        hex(&book.book_id.0),
                        conn.connector_name,
                        conn.connector_sequence,
                        hex(doc_commit)
                    ),
                    "plan §9.3, §13.5 (bead fa-r8zg.25: signature binds book, connector, scope, doc_commit, transcript_digest, retrieval_time, and sequence)",
                    "obtain a valid RFC 8032 Ed25519 signature over fa:connector-transcript-signature:v1 for this book and document",
                )));
            }
            let seq_slot = connector_seq_slot_vid(
                book.book_id,
                &key_id,
                &conn.connector_name,
                conn.connector_sequence,
            );
            if let Some(existing_row) = txn.vertex(db, seq_slot)? {
                let raw = crate::rows::bytes(&existing_row, property::FA_PAYLOAD, "connector_seq")?;
                let stored = SignedConnectorAttestation::decode(&raw)
                    .map_err(|e| KernelError::Model(e.into()))?;
                if stored == attestation {
                    // Exact idempotent retry of the same signed connector upload:
                    // fall through to `txn.vertex(db, document_vid)` which returns
                    // `AlreadyRecorded` without re-staging the sequence slot.
                    return Ok(Ok((grade.tag, Some(source), None)));
                }
                return Ok(Err(Refusal::new(
                    code::GRADE_UNVERIFIED,
                    exit::REFUSAL,
                    format!(
                        "connector transcript replay refused: connector `{}` key {} already committed sequence {} for document {} (transcript {})",
                        conn.connector_name,
                        hex(&key_id),
                        conn.connector_sequence,
                        hex(&stored.doc_commit),
                        hex(&stored.transcript_digest)
                    ),
                    "plan §9.3; FA-INV-05 (bead fa-r8zg.25: a repeated per-connector sequence number for a different document or transcript is a replay)",
                    "issue a fresh strictly unused sequence number from the connector, or retry the exact original upload verbatim",
                )));
            }
            Ok(Ok((
                grade.tag,
                Some(source),
                Some(RetainedProof::Connector(attestation)),
            )))
        }
    }
}

/// Stage what intake retained of a document's provenance proof inside the
/// intake `WriteTxn` (`fa-r8zg.25`, `fa-r8zg.22`).
pub(crate) fn stage_retained_proof(
    batch: &mut WriteBatch,
    book: &BookContext,
    proof: &RetainedProof,
) -> Result<(), KernelError> {
    match proof {
        RetainedProof::Connector(att) => stage_connector_attestation(batch, book, att),
        RetainedProof::DocumentSignature(sig) => stage_document_signature(batch, book, sig),
    }
}

/// Stage the document-keyed `ThirdPartySigned` proof slot (`fa-r8zg.22`).
fn stage_document_signature(
    batch: &mut WriteBatch,
    book: &BookContext,
    signature: &SignedDocumentSignature,
) -> Result<(), KernelError> {
    let mut props = vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes("_fa_payload", signature.canonical_bytes()?)?,
        ),
        (
            property::FA_DIGEST,
            scalar_bytes("_fa_digest", signature.digest()?.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        ),
    ];
    props.sort_by_key(|(k, _)| k.0);
    // The connector proof's slot label: a slot no reader enumerates.
    batch.create_vertex(
        document_signature_vid(book.book_id, &signature.doc_commit),
        vec![label::REDACTED_VIEW],
        props,
    );
    Ok(())
}

/// Read the `ThirdPartySigned` proof kept for `(book_id, doc_commit)` at the
/// current frontier, if intake verified one (`fa-r8zg.22`). A document graded
/// before proofs were kept has none: its grade is the book's record only.
pub fn read_document_signature<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    doc_commit: &[u8; 32],
) -> Result<Option<SignedDocumentSignature>, KernelError> {
    let slot = document_signature_vid(book_id, doc_commit);
    let Some(row) = db.vertex(slot)? else {
        return Ok(None);
    };
    let raw = crate::rows::bytes(&row, property::FA_PAYLOAD, "document_signature")?;
    let sig = SignedDocumentSignature::decode(&raw).map_err(|e| KernelError::Model(e.into()))?;
    // ubs:ignore[rust.security.constant-time-compare] — a book id and a public commitment, no secret.
    if sig.book_id != book_id || &sig.doc_commit != doc_commit {
        return Err(KernelError::Corrupt(format!(
            "document signature slot {:032x} does not match book/document commitment",
            slot.0
        )));
    }
    Ok(Some(sig))
}

/// Stage the immutable per-connector replay slot and document-keyed signed
/// connector attestation inside the intake `WriteTxn` (`fa-r8zg.25`).
pub(crate) fn stage_connector_attestation(
    batch: &mut WriteBatch,
    book: &BookContext,
    attestation: &SignedConnectorAttestation,
) -> Result<(), KernelError> {
    let payload = attestation.canonical_bytes()?;
    let digest = attestation.digest()?;
    let key_id = attestation.key_id();
    let seq_vid = connector_seq_slot_vid(
        book.book_id,
        &key_id,
        &attestation.connector_name,
        attestation.connector_sequence,
    );
    let doc_proof_vid = connector_doc_proof_vid(book.book_id, &attestation.doc_commit);
    let mut seq_props = vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes("_fa_payload", payload.clone())?,
        ),
        (
            property::FA_DIGEST,
            scalar_bytes("_fa_digest", digest.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        ),
    ];
    seq_props.sort_by_key(|(k, _)| k.0);
    batch.create_vertex(seq_vid, vec![label::REDACTED_VIEW], seq_props.clone());
    batch.create_vertex(doc_proof_vid, vec![label::REDACTED_VIEW], seq_props);
    Ok(())
}

/// Read the signed connector attestation bound to `(book_id, doc_commit)` at
/// current frontier, if this document entered via an authenticated connector
/// transcript (`fa-r8zg.25`).
pub fn read_connector_attestation<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    doc_commit: &[u8; 32],
) -> Result<Option<SignedConnectorAttestation>, KernelError> {
    let vid = connector_doc_proof_vid(book_id, doc_commit);
    let Some(row) = db.vertex(vid)? else {
        return Ok(None);
    };
    let raw = crate::rows::bytes(&row, property::FA_PAYLOAD, "connector_doc_proof")?;
    let att = SignedConnectorAttestation::decode(&raw).map_err(|e| KernelError::Model(e.into()))?;
    if att.book_id != book_id || &att.doc_commit != doc_commit {
        return Err(KernelError::Corrupt(format!(
            "connector proof slot {:032x} does not match book/document commitment",
            vid.0
        )));
    }
    Ok(Some(att))
}

/// Stage a new Document vertex with its payload, mirrors and `custody_len`
/// of 1 (its receipt is staged beside it).
pub(crate) fn stage_document(
    batch: &mut WriteBatch,
    book: &BookContext,
    doc: &Document,
    kind_name: &str,
) -> Result<(), KernelError> {
    stage_document_payload(batch, book, doc, kind_name, doc.canonical_bytes()?)
}

fn stage_document_payload(
    batch: &mut WriteBatch,
    book: &BookContext,
    doc: &Document,
    kind_name: &str,
    payload: Vec<u8>,
) -> Result<(), KernelError> {
    let commit = doc.doc_commit();
    let mut props = vec![
        (property::FA_PAYLOAD, scalar_bytes("_fa_payload", payload)?),
        (
            property::FA_DIGEST,
            scalar_bytes("_fa_digest", commit.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        ),
        (property::CODE, scalar_text("code", kind_name)?),
        (property::CUSTODY_LEN, CanonicalScalar::Int(1)),
    ];
    props.sort_by_key(|(k, _)| k.0);
    batch.create_vertex(document_vid(&doc.oid()), vec![label::DOCUMENT], props);
    Ok(())
}

/// The sources of `doc` (oid `oid`) that are this book's documents, for its
/// `DERIVED_FROM` lineage, read through `read`; empty when `doc` is no
/// derivation. Derived text is governed as its source is (plan §9.6): a
/// derivation of a document a redaction contract governs is refused
/// (FA-REF-083) unless the same contract governs the derivation's kind, so a
/// reader without the revealing op never reads a governed source's withheld
/// bytes through text derived from them.
pub(crate) fn derivation_sources(
    doc: &Document,
    oid: &Oid,
    policy: &EvidencePolicy,
    book: &BookContext,
    mut read: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<Result<Vec<Oid>, Refusal>, KernelError> {
    let Ok((sources, _)) = crate::import::decode_derivation(&doc.bytes) else {
        return Ok(Ok(Vec::new()));
    };
    let contracts = crate::redaction::contracts()?;
    let governs = contracts.for_kind(doc.kind).map(|contract| contract.id);
    let mut parents = Vec::new();
    for parent in sources {
        if parent == *oid {
            continue;
        }
        let Some(row) = read(document_vid(&parent))? else {
            continue;
        };
        let Ok(record) = verify_row(&row, policy) else {
            continue;
        };
        if record.book_id != book.book_id {
            continue;
        }
        if let Some(contract) = contracts.for_kind(record.kind)
            && governs != Some(contract.id)
        {
            return Ok(Err(Refusal::new(
                code::DOCUMENT_INTAKE,
                exit::USAGE,
                format!(
                    "document {} is governed by redaction contract {} (`{}`), which does not govern the kind of a document derived from it",
                    hex(&parent.0),
                    contract.id,
                    contract.name
                ),
                "plan §9.6 (derived text is governed as its source is); registries/redaction_contracts.toml",
                "record the derivation under its source's kind (omit --kind), or another kind the same redaction contract governs",
            )));
        }
        parents.push(parent);
    }
    Ok(Ok(parents))
}

/// Record a document in the book (plan §9.1, §9.3): one `Document` vertex
/// carrying the canonical payload and its mirrors (`_fa_digest` =
/// `doc_commit`, `code` = the kind's registered name, `book_id`,
/// `custody_len`), and its `ImportReceipt` — custody event 0, source
/// `Upload(retrieved_by)` — in one commit. The same bytes of the same kind
/// are the recorded outcome, never a second vertex or a second receipt.
pub async fn add_document<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    doc: &Document,
) -> Outcome<DocumentAdded> {
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let kind_name = match intake_check(&policy, book, doc, inline_document_bound(&policy)) {
        Ok(name) => name,
        Err(r) => return Ok(Err(r)),
    };
    let source = IntakeSource::Upload {
        principal: doc.retrieved_by,
    };
    if let Err(r) = crate::custody::admit_source(&source) {
        return Ok(Err(r));
    }
    let commit = doc.doc_commit();
    let oid = document_oid(book.book_id, &commit);
    let vid = document_vid(&oid);
    crate::op_witness::record_point_read(1);
    if let Some(row) = db.vertex(vid)? {
        return added_from_row(db, &row, &policy, &oid, true);
    }
    let mut batch = WriteBatch::new(relation::CUSTODY_OF);
    stage_document(&mut batch, book, doc, &kind_name)?;
    crate::custody::stage_receipt(&mut batch, book, doc, source, doc.retrieved_by, None)?;

    let derived_parents =
        match derivation_sources(doc, &oid, &policy, book, |pvid| Ok(db.vertex(pvid)?))? {
            Ok(parents) => parents,
            Err(refusal) => return Ok(Err(refusal)),
        };

    if derived_parents.is_empty() {
        match db.write(&ctx.commit(), batch).await {
            Ok(seq) => Ok(Ok(DocumentAdded {
                oid,
                doc_commit: commit,
                vid,
                kind: doc.kind,
                grade: doc.grade,
                size: len_u64(doc.bytes.len()),
                recorded_at: seq,
                already_recorded: false,
            })),
            // A concurrent intake of the same bytes won: that is the outcome.
            Err(fgdb::WriteError::AlreadyLive { .. }) => match db.vertex(vid)? {
                Some(row) => added_from_row(db, &row, &policy, &oid, true),
                None => Err(KernelError::Corrupt(format!(
                    "document {} reported live but is absent",
                    hex(&commit)
                ))),
            },
            Err(e) => Err(e.into()),
        }
    } else {
        let txn_cx = ctx.txn();
        let mut txn = db.begin(&txn_cx)?;
        let mut derived_batch = WriteBatch::new(relation::DERIVED_FROM);
        for parent_oid in &derived_parents {
            let target = document_vid(parent_oid);
            derived_batch.add_edge(
                edge_id(relation::DERIVED_FROM, vid, target),
                vid,
                target,
                vec![],
            );
        }
        if let Err(e) = txn.write_ordered(db, vec![batch, derived_batch]) {
            txn.abort();
            return Err(e.into());
        }
        match txn.commit(db, &ctx.commit()).await {
            Ok(seq) => Ok(Ok(DocumentAdded {
                oid,
                doc_commit: commit,
                vid,
                kind: doc.kind,
                grade: doc.grade,
                size: len_u64(doc.bytes.len()),
                recorded_at: seq,
                already_recorded: false,
            })),
            Err(fgdb::WriteTxnError::Write(fgdb::WriteError::AlreadyLive { .. })) => {
                match db.vertex(vid)? {
                    Some(row) => added_from_row(db, &row, &policy, &oid, true),
                    None => Err(KernelError::Corrupt(format!(
                        "document {} reported live but is absent",
                        hex(&commit)
                    ))),
                }
            }
            Err(e) => Err(e.into()),
        }
    }
}

/// The record at `oid` — metadata and where the bytes are — verified
/// against its own payload and mirrors, or `None` when the book does not
/// hold it. No bytes are fetched; a drifted row is an error naming
/// FA-REF-085.
pub fn document_record<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    oid: &Oid,
) -> Result<Option<DocumentRecord>, KernelError> {
    let Some(row) = db.vertex(document_vid(oid))? else {
        return Ok(None);
    };
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    match verify_row(&row, &policy) {
        Ok(doc) if doc.oid() == *oid => Ok(Some(doc)),
        Ok(_) => Err(KernelError::Corrupt(format!(
            "{} document {}: the vertex holds another document",
            code::DOCUMENT_DRIFT,
            hex(&oid.0)
        ))),
        Err(why) => Err(KernelError::Corrupt(format!(
            "{} document {}: {why}",
            code::DOCUMENT_DRIFT,
            hex(&oid.0)
        ))),
    }
}

fn record_or_drift<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    oid: &Oid,
) -> Outcome<Option<DocumentRecord>> {
    let Some(row) = db.vertex(document_vid(oid))? else {
        return Ok(Ok(None));
    };
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    match verify_row(&row, &policy) {
        Ok(doc) if doc.oid() == *oid => Ok(Ok(Some(doc))),
        Ok(_) => Ok(Err(drift(oid, "the vertex holds another document"))),
        Err(why) => Ok(Err(drift(oid, &why))),
    }
}

/// The refusal for bytes a store cannot produce (exit 5: the environment
/// failed to supply them; never a silent null).
fn blob_missing(oid: &Oid, why: &str) -> Refusal {
    Refusal::new(
        code::BLOB_MISSING,
        exit::FOUNDATION,
        format!("document {}: {why}", hex(&oid.0)),
        "plan §9.1 (a document's bytes are produced on request and verified against its public commitment); registries/document_stores.toml",
        "restore the blob from the book's backup into its store; the commitment names exactly the bytes expected, and nothing substitutes for them",
    )
}

/// The document at `oid` with its bytes, from its payload: an inline
/// document, verified; an external one is FA-REF-116 here (its bytes are in
/// a store: [`fetch_document`]); a drifted row is FA-REF-085.
pub fn read_document<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    oid: &Oid,
) -> Outcome<Option<Document>> {
    let record = match record_or_drift(db, oid)? {
        Ok(Some(record)) => record,
        Ok(None) => return Ok(Ok(None)),
        Err(r) => return Ok(Err(r)),
    };
    match &record.storage {
        Storage::Inline(bytes) => Ok(record
            .with_bytes(bytes.clone())
            .map(Some)
            .ok_or_else(|| drift(oid, "the inline bytes do not reproduce the commitment"))),
        Storage::External { store, .. } => Ok(Err(blob_missing(
            oid,
            &format!("its bytes are in store {store}; read it with fetch_document and that store"),
        ))),
    }
}

/// The document at `oid` with its bytes, wherever they are, verified on
/// every read: an inline document from its payload; an external one from
/// `store`, whose bytes must reproduce the recorded size and commitment
/// (else FA-REF-085, exit 8). A missing blob, a store that cannot be read,
/// or a document held in another store is FA-REF-116 (exit 5).
pub async fn fetch_document<V, W>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    store: &crate::blob::BlobStore<W>,
    oid: &Oid,
) -> Outcome<Option<Document>>
where
    V: asupersync::fs::Vfs + Clone,
    W: asupersync::fs::Vfs + Clone,
{
    fetch_document_with(db, ctx, store, oid, |_| Ok(())).await
}

/// Like [`fetch_document`], admitting the verified [`DocumentRecord`]
/// through `before_fetch` before reading any external blob bytes.
pub async fn fetch_document_with<V, W, F>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    store: &crate::blob::BlobStore<W>,
    oid: &Oid,
    before_fetch: F,
) -> Outcome<Option<Document>>
where
    V: asupersync::fs::Vfs + Clone,
    W: asupersync::fs::Vfs + Clone,
    F: FnOnce(&DocumentRecord) -> Result<(), Refusal>,
{
    let record = match record_or_drift(db, oid)? {
        Ok(Some(record)) => record,
        Ok(None) => return Ok(Ok(None)),
        Err(r) => return Ok(Err(r)),
    };
    if let Err(r) = before_fetch(&record) {
        return Ok(Err(r));
    }
    let bytes = match &record.storage {
        Storage::Inline(bytes) => bytes.clone(),
        Storage::External { store: id, locator } => {
            if *id != store.id() {
                return Ok(Err(blob_missing(
                    oid,
                    &format!("its bytes are in store {id}, not store {}", store.id()),
                )));
            }
            match store.get(&ctx.query(), locator, record.size).await {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    return Ok(Err(blob_missing(
                        oid,
                        &format!("store {id} holds no blob {locator}"),
                    )));
                }
                Err(e) => {
                    return Ok(Err(blob_missing(
                        oid,
                        &format!("store {id} could not be read: {e}"),
                    )));
                }
            }
        }
    };
    Ok(record.with_bytes(bytes).map(Some).ok_or_else(|| {
        drift(
            oid,
            "the stored bytes do not reproduce the recorded size and commitment",
        )
    }))
}

/// Record a document whose bytes live in `store` (plan §9.1 `External`):
/// the intake laws bounded by the store's limit, the upload's source, then
/// the bytes written under the commitment's locator, then — in one commit —
/// the Document vertex (size and commitment inline, the payload naming the
/// store and locator) and its ImportReceipt. The same bytes of the same
/// kind are the recorded outcome, however they were first stored.
pub async fn add_document_external<V, W>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    store: &crate::blob::BlobStore<W>,
    doc: &Document,
) -> Outcome<DocumentAdded>
where
    V: asupersync::fs::Vfs + Clone,
    W: asupersync::fs::Vfs + Clone,
{
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let kind_name = match intake_check(&policy, book, doc, store.max_document_bytes()) {
        Ok(name) => name,
        Err(r) => return Ok(Err(r)),
    };
    let source = IntakeSource::Upload {
        principal: doc.retrieved_by,
    };
    if let Err(r) = crate::custody::admit_source(&source) {
        return Ok(Err(r));
    }
    let commit = doc.doc_commit();
    let oid = document_oid(book.book_id, &commit);
    let vid = document_vid(&oid);
    crate::op_witness::record_point_read(1);
    if let Some(row) = db.vertex(vid)? {
        return added_from_row(db, &row, &policy, &oid, true);
    }
    let locator = crate::blob::locator_of(&commit);
    if let Err(e) = store.put(&ctx.commit(), &locator, &doc.bytes).await {
        return Ok(Err(blob_missing(
            &oid,
            &format!("store {} could not be written: {e}", store.id()),
        )));
    }
    let mut batch = WriteBatch::new(relation::CUSTODY_OF);
    stage_document_payload(
        &mut batch,
        book,
        doc,
        &kind_name,
        doc.canonical_bytes_external(store.id(), &locator)?,
    )?;
    crate::custody::stage_receipt(&mut batch, book, doc, source, doc.retrieved_by, None)?;
    match db.write(&ctx.commit(), batch).await {
        Ok(seq) => Ok(Ok(DocumentAdded {
            oid,
            doc_commit: commit,
            vid,
            kind: doc.kind,
            grade: doc.grade,
            size: len_u64(doc.bytes.len()),
            recorded_at: seq,
            already_recorded: false,
        })),
        Err(fgdb::WriteError::AlreadyLive { .. }) => match db.vertex(vid)? {
            Some(row) => added_from_row(db, &row, &policy, &oid, true),
            None => Err(KernelError::Corrupt(format!(
                "document {} reported live but is absent",
                hex(&commit)
            ))),
        },
        Err(e) => Err(e.into()),
    }
}

/// Metadata and commitment for an external document recorded by reference only
/// under an attested `ExternalEvidenceMode::ByReferenceOnly` policy (plan §9.2;
/// `FA-INV-05.by-reference-downgrade`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalDocumentReference {
    pub book_id: Id128,
    pub kind: u8,
    pub mime: String,
    pub size: u64,
    pub doc_commit: [u8; 32],
    pub grade: u8,
    pub retrieved_by: VId,
    /// Registered store id in `document_stores.toml`.
    pub store: u16,
}

impl ExternalDocumentReference {
    /// Construct a by-reference descriptor from canonical bytes without
    /// retaining those bytes in the book's local blob store.
    #[must_use]
    pub fn from_document(doc: &Document, store: u16) -> Self {
        Self {
            book_id: doc.book_id,
            kind: doc.kind,
            mime: doc.mime.clone(),
            size: len_u64(doc.bytes.len()),
            doc_commit: doc.doc_commit(),
            grade: doc.grade,
            retrieved_by: doc.retrieved_by,
            store,
        }
    }

    #[must_use]
    pub fn oid(&self) -> Oid {
        document_oid(self.book_id, &self.doc_commit)
    }

    #[must_use]
    pub fn evidence_ref(&self, role: u8) -> EvidenceRef {
        EvidenceRef {
            document_oid: self.oid(),
            doc_commit: self.doc_commit,
            role,
        }
    }

    fn canonical_bytes_external(&self, locator: &str) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::with_capacity(256);
        w.u16(1)
            .fixed(&self.book_id.0)
            .u8(self.kind)
            .str(&self.mime)
            .u64(self.size)
            .fixed(&self.doc_commit)
            .u8(self.grade)
            .u128(self.retrieved_by.0)
            .u8(STORAGE_EXTERNAL)
            .u16(self.store)
            .str(locator);
        w.finish().map_err(|e| KernelError::Model(e.into()))
    }
}

/// Record an external document by commitment/locator reference ONLY, without
/// retaining canonical bytes in the book's local blob store (plan §9.2;
/// `FA-INV-05.by-reference-downgrade`).
///
/// Refused (`FA-REF-212`, `exit::REFUSAL`) unless an attested
/// `ExternalEvidenceMode::ByReferenceOnly` policy is currently active in `book`,
/// witnessed inside the same `WriteTxn` so a concurrent policy restoration
/// conflicts via first-committer-wins.
pub async fn add_document_by_reference<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    reference: &ExternalDocumentReference,
) -> Outcome<DocumentAdded> {
    if reference.book_id != book.book_id {
        return Ok(Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            format!(
                "the document names book {} but this book is {}",
                reference.book_id.to_hex(),
                book.book_id.to_hex()
            ),
            "plan §2.2 (an object belongs to exactly one book)",
            "set book_id to this book's id (fa book info --json)",
        )));
    }
    let stores = fa_registry::document_stores::DocumentStores::embedded()
        .map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let Some(store) = stores.get(reference.store) else {
        return Ok(Err(intake_refusal(
            format!(
                "document store {} is not registered in document_stores.toml",
                reference.store
            ),
            "name a registered store id from registries/document_stores.toml",
        )));
    };
    if reference.size == 0 {
        return Ok(Err(intake_refusal(
            "the document is empty; zero bytes are not evidence",
            "add the file that records the transaction",
        )));
    }
    if reference.size > store.max_document_bytes {
        return Ok(Err(intake_refusal(
            format!(
                "the document is {} bytes; store {} is bounded at {}",
                reference.size, reference.store, store.max_document_bytes
            ),
            "split the document: it is past the registered store's bound (document_stores.toml)",
        )));
    }
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let mime_ok = !reference.mime.is_empty()
        && reference.mime.len() <= policy.max_mime_bytes
        && reference.mime.bytes().all(|b| b.is_ascii_graphic());
    if !mime_ok {
        return Ok(Err(intake_refusal(
            format!(
                "mime `{}` must be 1..={} printable ASCII bytes with no spaces",
                reference.mime, policy.max_mime_bytes
            ),
            "pass --mime type/subtype, e.g. application/pdf",
        )));
    }
    let Some(kind) = policy.kind_by_tag(reference.kind) else {
        return Ok(Err(intake_refusal(
            format!("document kind {} is not registered", reference.kind),
            format!(
                "use a registered kind: {}",
                policy
                    .kinds
                    .iter()
                    .map(|k| k.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )));
    };
    let Some(grade) = policy.grade_by_tag(reference.grade) else {
        return Ok(Err(intake_refusal(
            format!("provenance grade {} is not registered", reference.grade),
            "declare HumanUpload or AgentUpload",
        )));
    };
    if !grade.intake {
        return Ok(Err(Refusal::new(
            code::GRADE_UNVERIFIED,
            exit::REFUSAL,
            format!(
                "grade `{}` is derived from a receipt chain (signature, connector transcript, rule run) this book cannot verify at intake",
                grade.name
            ),
            format!(
                "registries/evidence_policy.toml [[grade]] name = \"{}\" (intake = false); plan §9.3",
                grade.name
            ),
            "declare the upload honestly: HumanUpload when a person supplied the bytes, AgentUpload when an agent did",
        )));
    }
    let source = IntakeSource::Upload {
        principal: reference.retrieved_by,
    };
    if let Err(r) = crate::custody::admit_source(&source) {
        return Ok(Err(r));
    }

    let oid = reference.oid();
    let vid = document_vid(&oid);
    let locator = crate::blob::locator_of(&reference.doc_commit);
    let payload = reference.canonical_bytes_external(&locator)?;
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    let active_policy =
        crate::external_evidence_policy::external_evidence_policy_in(&txn, db, book)?;
    let by_reference_active = active_policy.is_some_and(|p| {
        p.record.mode == crate::external_evidence_policy::ExternalEvidenceMode::ByReferenceOnly
    });
    if !by_reference_active {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::BY_REFERENCE_POLICY_REQUIRED,
            exit::REFUSAL,
            "external documents retain canonical bytes by default; by-reference intake requires an active attested ByReferenceOnly external evidence policy",
            "plan §9.2; FA-INV-05.external-retained / FA-INV-05.by-reference-downgrade",
            "retain canonical bytes via add_document_external, or activate an attested ByReferenceOnly external evidence policy under dual control first",
        )));
    }
    crate::op_witness::record_point_read(1);
    if let Some(row) = txn.vertex(db, vid)? {
        txn.abort();
        return added_from_row(db, &row, &policy, &oid, true);
    }

    let mut batch = WriteBatch::new(relation::CUSTODY_OF);
    let mut props = vec![
        (property::FA_PAYLOAD, scalar_bytes("_fa_payload", payload)?),
        (
            property::FA_DIGEST,
            scalar_bytes("_fa_digest", reference.doc_commit.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        ),
        (property::CODE, scalar_text("code", &kind.name)?),
        (property::CUSTODY_LEN, CanonicalScalar::Int(1)),
    ];
    props.sort_by_key(|(k, _)| k.0);
    batch.create_vertex(vid, vec![label::DOCUMENT], props);
    crate::custody::stage_receipt_for(
        &mut batch,
        book,
        oid,
        reference.doc_commit,
        source,
        reference.retrieved_by,
        None,
    )?;
    if let Err(e) = txn.write(db, batch) {
        txn.abort();
        return Err(e.into());
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(DocumentAdded {
            oid,
            doc_commit: reference.doc_commit,
            vid,
            kind: reference.kind,
            grade: reference.grade,
            size: reference.size,
            recorded_at: seq,
            already_recorded: false,
        })),
        Err(fgdb::WriteTxnError::Write(fgdb::WriteError::AlreadyLive { .. })) => {
            match db.vertex(vid)? {
                Some(row) => added_from_row(db, &row, &policy, &oid, true),
                None => Err(KernelError::Corrupt(format!(
                    "document {} reported live but is absent",
                    hex(&reference.doc_commit)
                ))),
            }
        }
        Err(
            fgdb::WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { .. })
            | fgdb::WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_)),
        ) => Ok(Err(Refusal::new(
            code::CONFLICT,
            exit::CONFLICT,
            "a concurrent commit changed the book's external evidence policy while recording a by-reference document",
            "FG-LAW-FCW-01 (first committer wins)",
            "re-read the book's external evidence policy and retry",
        ))),
        Err(e) => Err(e.into()),
    }
}

/// The class's evidence minimum over the distinct cited documents (pure; the
/// posting transaction supplies them, verified, each admissible self-sourced
/// one with the Reviewed attestation it read, and `manual` with the reason
/// of the preparer's ManualAssertion when it read one).
///
/// In order: a document of an admissible kind counts when it is not
/// self-sourced, or when it is (`AgentUpload`, `Generated`: plan §9.3) and a
/// principal other than its uploader reviewed it; a review by the uploader
/// is refused (FA-REF-111). If the documents fall short and the class's row
/// admits a ManualAssertion, the preparer's assertion with a registered
/// reason meets the minimum (an unregistered one: FA-REF-112). Otherwise the
/// refusal is FA-REF-086 when unreviewed self-sourced documents would have
/// met it, else FA-REF-080.
pub fn check_minimum(
    policy: &EvidencePolicy,
    reasons: &ReasonCodes,
    class_name: &str,
    cited: &[CitedDocument],
    manual: Option<u16>,
) -> Result<(), Refusal> {
    let Some(min) = policy.minimum(class_name) else {
        // The registry is total over the classes; a gap is unsupported, never exempt.
        return Err(Refusal::new(
            code::EVIDENCE_MINIMUM,
            exit::REFUSAL,
            format!("class `{class_name}` has no registered evidence minimum"),
            "registries/evidence_policy.toml (total over entry_classes.toml)",
            "register the class's minimum before posting it",
        ));
    };
    if min.requirement != Requirement::Documents {
        return Ok(());
    }
    let needed = usize::from(min.min_documents);
    let admissible: Vec<&CitedDocument> =
        cited.iter().filter(|c| min.kinds.admits(c.kind)).collect();
    let mut counted = 0usize;
    for c in &admissible {
        if !self_sourced(policy, c.grade) {
            counted += 1;
            continue;
        }
        match c.review {
            Some(r) if r.reviewer == c.uploader => {
                return Err(self_review_refusal(&c.oid, r.reviewer));
            }
            Some(_) => counted += 1,
            None => {}
        }
    }
    if counted >= needed {
        return Ok(());
    }
    if min.manual_assertion
        && let Some(reason) = manual
    {
        return match reasons.get(MANUAL_ASSERTION_SCOPE, reason) {
            Some(_) => Ok(()),
            None => Err(reason_refusal(reasons, reason)),
        };
    }
    if admissible.len() >= needed {
        return Err(Refusal::new(
            code::SELF_SOURCED,
            exit::REFUSAL,
            format!(
                "`{class_name}` requires at least {needed} document(s); {} of the entry's {} admissible document(s) are self-sourced and unreviewed, and a self-sourced document counts only once a principal other than its uploader reviews it",
                admissible.len() - counted,
                admissible.len()
            ),
            "plan §9.3 (self-sourced evidence: AgentUpload, Generated; it counts once an approver other than the uploader records a Reviewed attestation)",
            "have a principal other than the uploader, holding `approve`, record a Reviewed attestation over each such document (`fa document attest review --document <oid> --as <reviewer> --grant approve --json` or the attestation library's record_review), then post again; or cite a document a person or third party supplied, recorded with `fa document add <file> --grade HumanUpload --json` by that person; never re-declare an agent's upload as a person's",
        ));
    }
    let kinds = policy.describe_kinds(&min.kinds);
    let admissible = admissible.len();
    let mut message = if cited.is_empty() {
        format!(
            "`{class_name}` requires at least {} document(s) ({kinds}); the entry cites none",
            min.min_documents
        )
    } else {
        format!(
            "`{class_name}` requires at least {} document(s) of kind {kinds}; the entry cites {} document(s), {admissible} admissible",
            min.min_documents,
            cited.len()
        )
    };
    if let Some(kind) = cited
        .iter()
        .filter(|c| !min.kinds.admits(c.kind))
        .filter_map(|c| policy.kind_by_tag(c.kind))
        .find(|kind| kind.values_only)
    {
        message.push_str(&format!(
            "; a {} document says what something was worth, not that the entry's event took place",
            kind.name
        ));
    }
    let fix = if min.manual_assertion {
        "record the source document with `fa document add <file> --kind <Kind> --json` and cite the printed `evidence` object in the intent's `evidence`; or, when no document exists, the preparer records a ManualAssertion with a reason from reason_codes.toml over the proposal and keeps that proposal as a plan (`fa document attest manual --intent <entry.json> --reason <name|code> --statement <text> --plan-out <new file> --json`, or the attestation library's record_manual_assertion), then posts that plan with `fa commit --plan <that file> --json`; for an entry that needs an approval, or a caller that can write no file (MCP), the assertion goes over a sealed review: `fa post --intent <entry.json> --review-only --json`, then `fa document attest manual --review <file|hex> --digest <review_digest> --reason <name|code> --statement <text> --json`, then `fa post --review <file|hex> --digest <review_digest> --json` with each approval as `--approval <vid>` — never fabricate a document"
    } else {
        "record the source document with `fa document add <file> --kind <Kind> --json` and cite the printed `evidence` object in the intent's `evidence`; this class admits no ManualAssertion in place of a document — never fabricate one"
    };
    Err(Refusal::new(
        code::EVIDENCE_MINIMUM,
        exit::REFUSAL,
        message,
        format!(
            "registries/evidence_policy.toml [[minimum]] class = \"{class_name}\" (FA-INV-05 evidence-minimum)"
        ),
        fix,
    ))
}

/// One distinct cited document, as its verified payload states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CitedDocument {
    pub vid: VId,
    pub oid: Oid,
    pub kind: u8,
    pub grade: u8,
    /// The principal that brought the bytes into the book.
    pub uploader: VId,
    /// The Reviewed attestation over it, when the posting kernel read one
    /// (it reads one for each admissible self-sourced document).
    pub review: Option<Review>,
}

/// Resolve `citations` — strictly ascending by `(oid, commit, role)`, as
/// every payload that carries them is — inside `txn`: each names a
/// registered role and a document this book holds, read as a witness and
/// verified against its own payload, under exactly the cited commitment.
/// Returns the distinct documents in citation order.
pub fn resolve_documents<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    policy: &EvidencePolicy,
    citations: &[EvidenceRef],
) -> Outcome<Vec<CitedDocument>> {
    for (i, e) in citations.iter().enumerate() {
        if policy.role_by_tag(e.role).is_none() {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                format!("evidence[{i}] has unregistered role {}", e.role),
                "registries/evidence_policy.toml [[role]]",
                format!(
                    "use a registered role tag: {}",
                    policy
                        .roles
                        .iter()
                        .map(|r| format!("{} {}", r.tag, r.name))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )));
        }
    }
    let mut cited: Vec<CitedDocument> = Vec::new();
    // `evidence` is strictly ascending by (oid, commit, role): citations of
    // one document are adjacent. The document is read once and counts once;
    // every citation's commitment is still checked against it.
    let mut last: Option<(Oid, [u8; 32])> = None;
    for (i, e) in citations.iter().enumerate() {
        let cached = match &last {
            Some((oid, commit)) if *oid == e.document_oid => Some(*commit),
            _ => None,
        };
        let repeat = cached.is_some();
        let dvid = document_vid(&e.document_oid);
        // The whole row is the witness: the kind and commitment the law
        // reads come from the verified payload, never from a mirror alone.
        let (stored, resolved) = match cached {
            Some(commit) => (commit, None),
            None => match txn.vertex(db, dvid)? {
                None => {
                    return Ok(Err(Refusal::new(
                        code::EVIDENCE_UNKNOWN,
                        exit::REFUSAL,
                        format!(
                            "evidence[{i}] names document {} which this book does not hold",
                            hex(&e.document_oid.0)
                        ),
                        "FA-INV-05 (an entry whose evidence references an unknown object is refused)",
                        "record it first with `fa document add <file> --json` and cite the oid it prints",
                    )));
                }
                Some(row) => match verify_row(&row, policy) {
                    Ok(doc) if doc.oid() == e.document_oid => (
                        doc.doc_commit,
                        Some(CitedDocument {
                            vid: dvid,
                            oid: e.document_oid,
                            kind: doc.kind,
                            grade: doc.grade,
                            uploader: doc.retrieved_by,
                            review: None,
                        }),
                    ),
                    Ok(_) => {
                        return Ok(Err(drift(
                            &e.document_oid,
                            "the vertex holds another document",
                        )));
                    }
                    Err(why) => return Ok(Err(drift(&e.document_oid, &why))),
                },
            },
        };
        if stored.as_slice() != e.doc_commit.as_slice() {
            return Ok(Err(Refusal::new(
                code::EVIDENCE_COMMIT,
                exit::REFUSAL,
                format!(
                    "evidence[{i}] cites doc_commit {} but document {} commits to {}",
                    hex(&e.doc_commit),
                    hex(&e.document_oid.0),
                    hex(&stored)
                ),
                "plan §9.1 (every citation carries the public commitment)",
                "cite the doc_commit `fa document add` printed for this document",
            )));
        }
        let (false, Some(doc)) = (repeat, resolved) else {
            continue;
        };
        if let Err(r) = crate::custody::witness_custody(txn, db, policy, &e.document_oid)? {
            return Ok(Err(r));
        }
        last = Some((e.document_oid, stored));
        cited.push(doc);
    }
    Ok(Ok(cited))
}

/// What step 5b resolved: the edges the entry gains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedEvidence {
    /// The distinct cited documents' vertices, ascending (`EVIDENCED_BY`).
    pub documents: Vec<VId>,
    /// The preparer's ManualAssertion the minimum rests on (`ATTESTS`).
    pub manual_assertion: Option<VId>,
}

/// Step 5b of `post`: every citation resolves ([`resolve_documents`]); the
/// Reviewed attestation over each admissible self-sourced document is read
/// as a witness; if the documents fall short of the class's minimum and its
/// row admits one, the preparer's ManualAssertion over this proposal is read
/// as a witness; then [`check_minimum`] decides.
pub fn resolve_evidence<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    policy: &EvidencePolicy,
    proposal: &EntryPayload,
) -> Outcome<ResolvedEvidence> {
    let reasons = ReasonCodes::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let class_name = proposal.class.name().unwrap_or("?");
    let mut cited = match resolve_documents(txn, db, policy, &proposal.evidence)? {
        Ok(cited) => cited,
        Err(r) => return Ok(Err(r)),
    };
    let row = policy
        .minimum(class_name)
        .filter(|m| m.requirement == Requirement::Documents);
    if let Some(min) = row {
        for c in &mut cited {
            if min.kinds.admits(c.kind) && self_sourced(policy, c.grade) {
                c.review = match witness_review(txn, db, proposal.book_id, &c.oid)? {
                    Ok(review) => review,
                    Err(r) => return Ok(Err(r)),
                };
            }
        }
    }
    let mut manual_assertion = None;
    let mut verdict = check_minimum(policy, &reasons, class_name, &cited, None);
    if verdict.is_err() && row.is_some_and(|m| m.manual_assertion) {
        let digest = proposal.proposal_digest()?;
        match witness_manual_assertion(txn, db, proposal, &digest)? {
            Ok(Some(Assertion {
                attestation,
                reason_code,
            })) => {
                verdict = check_minimum(policy, &reasons, class_name, &cited, Some(reason_code));
                manual_assertion = Some(attestation);
            }
            Ok(None) => {}
            Err(r) => return Ok(Err(r)),
        }
    }
    if let Err(r) = verdict {
        return Ok(Err(r));
    }
    let mut documents: Vec<VId> = cited.iter().map(|c| c.vid).collect();
    documents.sort_unstable();
    documents.dedup();
    Ok(Ok(ResolvedEvidence {
        documents,
        manual_assertion,
    }))
}

/// The batches step 5b adds to the posting transaction: `EVIDENCED_BY`
/// `Entry → Document` for the cited documents and `ATTESTS`
/// `ManualAssertion → Entry` when the minimum rests on one.
#[must_use]
pub fn evidence_edges(entry: VId, resolved: &ResolvedEvidence) -> Vec<WriteBatch> {
    let mut batches: Vec<WriteBatch> = evidenced_by(entry, &resolved.documents)
        .into_iter()
        .collect();
    if let Some(a) = resolved.manual_assertion {
        let mut attests = WriteBatch::new(relation::ATTESTS);
        attests.add_edge(edge_id(relation::ATTESTS, a, entry), a, entry, vec![]);
        batches.push(attests);
    }
    batches
}

/// The `EVIDENCED_BY` edges `Entry → Document` for the resolved documents.
#[must_use]
pub fn evidenced_by(entry: VId, documents: &[VId]) -> Option<WriteBatch> {
    if documents.is_empty() {
        return None;
    }
    let mut batch = WriteBatch::new(relation::EVIDENCED_BY);
    for d in documents {
        batch.add_edge(
            edge_id(relation::EVIDENCED_BY, entry, *d),
            entry,
            *d,
            vec![],
        );
    }
    Some(batch)
}

/// Whether the document's grade is self-sourced (plan §9.3): it counts
/// toward a minimum only once reviewed by a principal other than its uploader.
#[must_use]
pub fn self_sourced(policy: &EvidencePolicy, grade: u8) -> bool {
    policy.grade_by_tag(grade).is_some_and(|g| g.self_sourced)
}

/// Whether a recorded document carries a legacy `Connector` grade created
/// before authenticated external connector signatures existed (plan §9.3;
/// beads `fa-r8zg.16` / `fa-r8zg.25`). Immutable historical records keep their
/// stored grade, while forensic procedures and `fa explain evidence` disclose
/// that their transcript was self-asserted rather than silently trusting it.
/// `signed` says whether the book holds the document's signed attestation
/// ([`read_connector_attestation`]): the grade alone cannot tell the two apart.
#[must_use]
pub fn legacy_self_asserted_connector(policy: &EvidencePolicy, grade: u8, signed: bool) -> bool {
    !signed
        && policy
            .grade_by_tag(grade)
            .is_some_and(|g| g.name == "Connector")
}

/// Integrity-label monotonicity law for document intake (plan §9.3; bead
/// `fa-r8zg.16`). A session may keep or lower its integrity grade, never raise
/// it above `session_grade` without a verified external cryptographic
/// signature (`externally_signed = true`). The two grades a signature can
/// give are the ones `verify_provenance_proof_in_txn` checks one for: an
/// enrolled document signer's and an enrolled connector's (fa-r8zg.25).
#[must_use]
pub(crate) fn integrity_label_admits(
    policy: &EvidencePolicy,
    session_grade: u8,
    obtained_grade: u8,
    externally_signed: bool,
) -> bool {
    let Some(obtained) = policy.grade_by_tag(obtained_grade) else {
        return false;
    };
    if externally_signed {
        return obtained.name == "ThirdPartySigned" || obtained.name == "Connector";
    }
    let Some(session) = policy.grade_by_tag(session_grade) else {
        return false;
    };
    obtained.intake && (!session.self_sourced || obtained.self_sourced)
}

// ---------------------------------------------------------------------------
// Supplemental evidence (plan §9.2: evidence attached after commit is a new
// object; Appendix A `SupplementalEvidence`)
// ---------------------------------------------------------------------------

/// Domain of a supplement's `body_digest`.
pub const SUPPLEMENTAL_DOMAIN: &[u8] = b"fa:supplemental-evidence:v1";

/// Documents attached to a committed entry after its commit: an immutable,
/// content-addressed payload object. The entry's own evidence list never
/// changes; the recorded sequence of a supplement is the commit that created
/// it, so a certificate can name the closure it used (original only, or
/// original plus the supplements known at its known-at).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupplementalEvidence {
    pub book_id: Id128,
    /// The committed entry the documents support.
    pub entry_ref: EntryRef,
    /// Strictly ascending by `(document_oid, doc_commit, role)`.
    pub documents: Vec<EvidenceRef>,
    /// The principal that attached them.
    pub attached_by: VId,
}

impl SupplementalEvidence {
    fn body(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::new();
        w.u16(1).fixed(&self.book_id.0);
        self.entry_ref.encode(&mut w);
        w.list(&self.documents, |w, e| {
            w.fixed(&e.document_oid.0).fixed(&e.doc_commit).u8(e.role);
        })
        .u128(self.attached_by.0);
        w.finish().map_err(|e| KernelError::Model(e.into()))
    }

    /// `BLAKE3("fa:supplemental-evidence:v1" ‖ body)`.
    pub fn body_digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(domain_digest(SUPPLEMENTAL_DOMAIN, &[&self.body()?]))
    }

    /// `body ‖ body_digest`: the stored payload.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut bytes = self.body()?;
        bytes.extend_from_slice(&self.body_digest()?);
        Ok(bytes)
    }

    /// Decode and verify: the trailing digest is the body's.
    pub fn decode(bytes: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(bytes);
        let s = (|| -> Result<(Self, [u8; 32]), DecodeError> {
            if r.u16("supplement.version")? != 1 {
                return Err(r.invalid("supplement.version"));
            }
            let book_id = Id128(r.fixed("supplement.book_id")?);
            let entry_ref = EntryRef::decode(&mut r)?;
            let documents = r.list(
                fa_model::limits::MAX_EVIDENCE_PER_ENTRY,
                "supplement.documents",
                |r| {
                    Ok(EvidenceRef {
                        document_oid: Oid(r.fixed("supplement.document_oid")?),
                        doc_commit: r.fixed("supplement.doc_commit")?,
                        role: r.u8("supplement.role")?,
                    })
                },
            )?;
            let attached_by = VId(r.u128("supplement.attached_by")?);
            let digest: [u8; 32] = r.fixed("supplement.body_digest")?;
            r.finish()?;
            Ok((
                Self {
                    book_id,
                    entry_ref,
                    documents,
                    attached_by,
                },
                digest,
            ))
        })()
        .map_err(|e| KernelError::Model(e.into()))?;
        let (supplement, digest) = s;
        if supplement.body_digest()? != digest {
            return Err(KernelError::Corrupt(
                "a supplemental evidence payload does not hash to its body_digest".into(),
            ));
        }
        Ok(supplement)
    }
}

/// `vid(SupplementalEvidence) = H("fa:vid:supplemental:v1" ‖ book ‖
/// body_digest)`: the same attachment is the same vertex.
#[must_use]
pub fn supplemental_vid(book: Id128, body_digest: &[u8; 32]) -> VId {
    let d = domain_digest(b"fa:vid:supplemental:v1", &[&book.0, body_digest]);
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d[..16]);
    VId(u128::from_le_bytes(lo))
}

/// The outcome of an attachment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceAttached {
    pub vid: VId,
    pub body_digest: [u8; 32],
    pub recorded_at: CommitSeq,
    /// The same attachment was already recorded; nothing was written.
    pub already_recorded: bool,
}

fn supplement_target(message: String) -> Refusal {
    Refusal::new(
        code::SUPPLEMENT_TARGET,
        exit::REFUSAL,
        message,
        "plan §9.2 (evidence attached after commit supports a committed entry, named by its EntryRef)",
        "name the entry by the vid and entry_digest `fa post --json` printed",
    )
}

/// `AttachEvidence` (plan Appendix B): record `supplement` — after checking
/// its structure, its coordinate, the `post` capability (before any read),
/// the target entry (a witnessed, committed `Entry` with exactly that
/// digest), and every document ([`resolve_documents`]) — as one
/// `SupplementalEvidence` vertex with `SUPPLEMENTS → Entry` and
/// `EVIDENCED_BY → Document` edges, in one transaction. The target entry
/// and its own evidence list are never modified.
pub async fn attach_evidence<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &crate::post::Capability,
    supplement: &SupplementalEvidence,
) -> Outcome<EvidenceAttached> {
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let docs = &supplement.documents;
    if docs.is_empty()
        || docs.len() > fa_model::limits::MAX_EVIDENCE_PER_ENTRY
        || !docs.windows(2).all(|w| w[0] < w[1])
    {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "a supplement attaches 1..=max_evidence_per_entry documents, strictly ascending by (oid, commit, role)",
            "Appendix A SupplementalEvidence.documents",
            "list each citation once, sorted",
        )));
    }
    if supplement.book_id != book.book_id {
        return Ok(Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            format!(
                "the supplement names book {} but this book is {}",
                supplement.book_id.to_hex(),
                book.book_id.to_hex()
            ),
            "plan §2.2 (an object belongs to exactly one book)",
            "set book_id to this book's id (fa book info --json)",
        )));
    }
    // Authorization precedes observation (doctrine 8): the admission a post
    // gets — the capability is the attacher's own, an Agent never writes
    // trunk, `post` is held — decided from the request alone.
    if let Err(d) = fa_policy::admit(
        capability,
        &fa_policy::Intent {
            principal: supplement.attached_by,
            trunk: true,
            op: fa_policy::Op::Post,
            book: book.book_id,
            legs: &[],
        },
    ) {
        return Ok(Err(crate::policy::refusal(&d)));
    }
    // The capability is current and unrevoked at the admission point (plan §14.2).
    if let Err(r) = crate::policy::current_at(db, book, capability)? {
        return Ok(Err(r));
    }
    let body_digest = supplement.body_digest()?;
    let svid = supplemental_vid(book.book_id, &body_digest);
    let payload = supplement.canonical_bytes()?;

    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    // Not revoked (plan §14.2): the first read, before the identity.
    if let Err(r) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Some(row) = txn.vertex(db, svid)? {
        txn.abort();
        return recorded_supplement(&row, svid, &body_digest).map(Ok);
    }
    let target = supplement.entry_ref;
    let Some(row) = txn.vertex(db, target.vid)? else {
        txn.abort();
        return Ok(Err(supplement_target(format!(
            "entry {:032x} is not in this book",
            target.vid.0
        ))));
    };
    if !row.labels.contains(&label::ENTRY) {
        txn.abort();
        return Ok(Err(supplement_target(format!(
            "vertex {:032x} is not an entry",
            target.vid.0
        ))));
    }
    let entry = crate::entry_storage::decode_staged(&txn, db, &row)?;
    if entry.entry_digest != target.entry_digest || entry.proposal.book_id != book.book_id {
        txn.abort();
        return Ok(Err(supplement_target(format!(
            "entry {:032x} has digest {}, not the {} the supplement names",
            target.vid.0,
            hex(&entry.entry_digest),
            hex(&target.entry_digest)
        ))));
    }
    let cited = match resolve_documents(&txn, db, &policy, docs)? {
        Ok(cited) => cited,
        Err(r) => {
            txn.abort();
            return Ok(Err(r));
        }
    };
    let mut documents: Vec<VId> = cited.iter().map(|c| c.vid).collect();
    documents.sort_unstable();
    documents.dedup();

    let mut props = vec![
        (property::FA_PAYLOAD, scalar_bytes("_fa_payload", payload)?),
        (
            property::FA_DIGEST,
            scalar_bytes("_fa_digest", body_digest.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        ),
    ];
    props.sort_by_key(|(k, _)| k.0);
    let mut supplements = WriteBatch::new(relation::SUPPLEMENTS);
    supplements.create_vertex(svid, vec![label::SUPPLEMENTAL_EVIDENCE], props);
    supplements.add_edge(
        edge_id(relation::SUPPLEMENTS, svid, target.vid),
        svid,
        target.vid,
        vec![],
    );
    let mut batches = vec![supplements];
    if let Some(edges) = evidenced_by(svid, &documents) {
        batches.push(edges);
    }
    if let Err(e) = txn.write_ordered(db, batches) {
        txn.abort();
        return Err(e.into());
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(EvidenceAttached {
            vid: svid,
            body_digest,
            recorded_at: seq,
            already_recorded: false,
        })),
        Err(fgdb::WriteTxnError::Write(fgdb::WriteError::AlreadyLive { .. })) => {
            match db.vertex(svid)? {
                Some(row) => recorded_supplement(&row, svid, &body_digest).map(Ok),
                None => Err(KernelError::Corrupt(
                    "a supplement reported live is absent".into(),
                )),
            }
        }
        Err(fgdb::WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins {
            detail, ..
        })) => Ok(Err(Refusal::new(
            code::CONFLICT,
            exit::CONFLICT,
            format!("a concurrent commit invalidated a witness this attachment read: {detail}"),
            "FG-LAW-FCW-01 (first committer wins)",
            "retry the attachment",
        ))),
        Err(e) => Err(e.into()),
    }
}

/// A stored supplement row, verified: label, payload digest, identity.
pub fn stored_supplement(
    row: &VertexRow,
    book: Option<Id128>,
) -> Result<SupplementalEvidence, KernelError> {
    if !row.labels.contains(&label::SUPPLEMENTAL_EVIDENCE) {
        return Err(KernelError::Corrupt(format!(
            "vertex {:032x} is not a SupplementalEvidence",
            row.vid.0
        )));
    }
    let Some(CanonicalScalar::Bytes(payload)) = prop(row, property::FA_PAYLOAD) else {
        return Err(KernelError::Corrupt(format!(
            "supplement {:032x} carries no payload",
            row.vid.0
        )));
    };
    let s = SupplementalEvidence::decode(payload.as_slice())?;
    let digest = s.body_digest()?;
    if supplemental_vid(s.book_id, &digest) != row.vid || book.is_some_and(|b| b != s.book_id) {
        return Err(KernelError::Corrupt(format!(
            "supplement {:032x} is not the object its identity names",
            row.vid.0
        )));
    }
    Ok(s)
}

fn recorded_supplement(
    row: &VertexRow,
    svid: VId,
    body_digest: &[u8; 32],
) -> Result<EvidenceAttached, KernelError> {
    let s = stored_supplement(row, None)?;
    if s.body_digest()? != *body_digest {
        return Err(KernelError::Corrupt(format!(
            "supplement {:032x} holds another body",
            svid.0
        )));
    }
    Ok(EvidenceAttached {
        vid: svid,
        body_digest: *body_digest,
        recorded_at: row.created_at,
        already_recorded: true,
    })
}

/// Every supplement attached to the entry `entry`, verified, oldest first,
/// with the sequence that recorded it. A certificate selects its closure by
/// keeping those recorded at or before its known-at.
pub fn supplements_of<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    entry: VId,
) -> Result<Vec<(SupplementalEvidence, CommitSeq)>, KernelError> {
    let mut out = Vec::new();
    for svid in db.in_neighbours(entry, relation::SUPPLEMENTS)? {
        let Some(row) = db.vertex(svid)? else {
            continue;
        };
        let s = stored_supplement(&row, Some(book.book_id))?;
        if s.entry_ref.vid != entry {
            return Err(KernelError::Corrupt(format!(
                "supplement {:032x} is linked to entry {:032x} but names {:032x}",
                svid.0, entry.0, s.entry_ref.vid.0
            )));
        }
        out.push((s, row.created_at));
    }
    out.sort_by_key(|(s, seq)| (*seq, s.documents.clone()));
    Ok(out)
}

// ---------------------------------------------------------------------------
// Erasure (plan §8.5): a registered absence in this build
// ---------------------------------------------------------------------------

/// `ErasureCut`, a lawful erasure request for `subject`'s data: not available
/// in this build, so every request is refused and nothing is written. The
/// substrate's erasure tombstones are not live (Appendix H R-ERASE), so an
/// append-only store cannot crypto-erase, and a FrankenAccounting-level
/// tombstone that left the plaintext reachable would be a prohibited
/// shortcut (§8.5). Per-Party subject keys are bead fa-v74; until then every
/// erasable field is sealed under the book key. What an erasure must
/// preserve — it never changes an amount, date, account, unit, or lineage —
/// is proven on the real substrate today by fa-registers' `tests/erasure.rs`.
///
/// The order is the one the live mechanism will keep: the `erase` op is
/// admitted before any read (doctrine 8); a revoked capability is refused
/// at the head before the subject is read (FA-REF-023, plan §14.2); then a
/// legal hold active on the subject refuses it (FA-REF-117, §14.6); then an
/// active retention policy floor covering the subject refuses it (FA-REF-199,
/// §8.5); only then is the absence itself the answer (FA-REF-088).
pub fn erasure_cut<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &fa_policy::Capability,
    subject: VId,
) -> Result<Refusal, KernelError> {
    if let Err(d) = fa_policy::admit(
        capability,
        &fa_policy::Intent {
            principal: capability.holder(),
            trunk: true,
            op: fa_policy::Op::Erase,
            book: book.book_id,
            legs: &[],
        },
    ) {
        return Ok(crate::policy::refusal(&d));
    }
    if let Err(d) = fa_policy::current(capability, db.frontier()?) {
        return Ok(crate::policy::refusal(&d));
    }
    if let Err(r) = crate::policy::capability_admitted(db, book, capability)? {
        return Ok(r);
    }
    if let Some(held) = crate::legal_hold::pinned(
        db,
        book.book_id,
        subject,
        crate::legal_hold::Pinned::Erasure,
    )? {
        return Ok(held);
    }
    if let Some(floor) = crate::retention::check_erasure_retention_floor(db, book, subject)? {
        return Ok(floor);
    }
    Ok(Refusal::new(
        code::ERASURE_ABSENT,
        exit::REFUSAL,
        "erasure is not available in this build",
        "plan §8.5; Appendix H R-ERASE (the substrate's erasure tombstones are not live); per-Party subject keys: bead fa-v74",
        "nothing to run: erasure is not available in this build; every erasable field is sealed under the book key and stays unopenable to anyone without it",
    ))
}

/// Metadata summary of a `Reviewed` attestation on a cited document (`fa explain evidence`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedSummary {
    pub attestation_vid: VId,
    pub reviewer: VId,
    pub recorded_at: CommitSeq,
    pub against: Vec<Oid>,
}

/// Summary of an extraction step recorded in a derived document's envelope
/// (`fa:derived-extraction:v1`, plan §9.1–9.3, bead `fa-646`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedExtractionInfo {
    pub method: String,
    pub tool_name: String,
    pub tool_version: String,
    pub model_artifact_hash: Option<[u8; 32]>,
    pub command_line: Vec<String>,
    pub replayable: bool,
    pub extracted_text_bytes: u64,
}

/// Metadata summary of an ancestor source document in a cited document's
/// `DERIVED_FROM` lineage (`fa explain evidence`, bead `fa-646`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedFromDocumentSummary {
    pub document_oid: Oid,
    pub doc_commit: [u8; 32],
    pub kind: u8,
    pub mime: String,
    pub grade: u8,
    pub size: u64,
    pub retrieved_by: VId,
    pub recorded_at: CommitSeq,
    pub edge_recorded: bool,
    pub extraction: Option<DerivedExtractionInfo>,
    pub derived_from: Vec<Oid>,
}

/// Metadata summary of one cited document on an entry (`fa explain evidence`).
/// Never carries raw document bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentEvidenceSummary {
    pub document_oid: Oid,
    pub doc_commit: [u8; 32],
    pub role: u8,
    pub kind: u8,
    pub mime: String,
    pub grade: u8,
    pub size: u64,
    pub retrieved_by: VId,
    pub recorded_at: CommitSeq,
    pub custody_events: usize,
    pub review: Option<ReviewedSummary>,
    pub extraction: Option<DerivedExtractionInfo>,
    pub derived_from: Vec<DerivedFromDocumentSummary>,
    /// The signed connector attestation this document was admitted under.
    pub connector_attestation: Option<SignedConnectorAttestation>,
}

fn extraction_info_from_record(rec: &DocumentRecord) -> Option<DerivedExtractionInfo> {
    let Storage::Inline(bytes) = &rec.storage else {
        return None;
    };
    let (_, meta) = crate::import::decode_extraction_derivation(bytes).ok()?;
    Some(DerivedExtractionInfo {
        method: meta.method.name().to_string(),
        tool_name: meta.tool_name,
        tool_version: meta.tool_version,
        model_artifact_hash: meta.model_artifact_hash,
        command_line: meta.command_line,
        replayable: meta.replayable,
        extracted_text_bytes: len_u64(meta.extracted_text.len()),
    })
}

fn content_bound_sources(rec: &DocumentRecord) -> Vec<Oid> {
    let Storage::Inline(bytes) = &rec.storage else {
        return Vec::new();
    };
    crate::import::decode_derivation(bytes)
        .map(|(sources, _)| sources)
        .unwrap_or_default()
}

fn walk_derived_from<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    policy: &EvidencePolicy,
    root_vid: VId,
    root_rec: &DocumentRecord,
) -> Result<Vec<DerivedFromDocumentSummary>, KernelError> {
    let mut visited = std::collections::BTreeSet::new();
    visited.insert(root_rec.oid());
    let mut queue = std::collections::VecDeque::new();

    let enqueue_parents = |cur_vid: VId,
                           cur_rec: &DocumentRecord,
                           q: &mut std::collections::VecDeque<(Oid, bool)>|
     -> Result<(), KernelError> {
        for parent_oid in content_bound_sources(cur_rec) {
            let pvid = document_vid(&parent_oid);
            let edge_recorded = db
                .neighbours(cur_vid, relation::DERIVED_FROM)?
                .contains(&pvid);
            q.push_back((parent_oid, edge_recorded));
        }
        Ok(())
    };

    enqueue_parents(root_vid, root_rec, &mut queue)?;

    let mut out = Vec::new();
    while let Some((parent_oid, edge_recorded)) = queue.pop_front() {
        if !visited.insert(parent_oid) {
            continue;
        }
        let pvid = document_vid(&parent_oid);
        let Some(prow) = db.vertex(pvid)? else {
            continue;
        };
        let prec = match verify_row(&prow, policy) {
            Ok(prec) => prec,
            Err(why) => {
                return Err(KernelError::Corrupt(format!(
                    "derived-from document {}: {why}",
                    hex(&parent_oid.0)
                )));
            }
        };
        if prec.book_id != book.book_id {
            continue;
        }
        let grand_parents = content_bound_sources(&prec);
        enqueue_parents(pvid, &prec, &mut queue)?;
        out.push(DerivedFromDocumentSummary {
            document_oid: parent_oid,
            doc_commit: prec.doc_commit,
            kind: prec.kind,
            mime: prec.mime.clone(),
            grade: prec.grade,
            size: prec.size,
            retrieved_by: prec.retrieved_by,
            recorded_at: intake_recorded_at(db, &prec)?,
            edge_recorded,
            extraction: extraction_info_from_record(&prec),
            derived_from: grand_parents,
        });
    }
    Ok(out)
}

/// Metadata summary of one `SupplementalEvidence` attached to an entry (`fa explain evidence`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupplementSummary {
    pub vid: VId,
    pub body_digest: [u8; 32],
    pub attached_by: VId,
    pub recorded_at: CommitSeq,
    pub documents: Vec<EvidenceRef>,
}

/// Metadata summary of a `ManualAssertion` over an entry's proposal (`fa explain evidence`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManualAssertionSummary {
    pub attestation_vid: VId,
    pub principal: VId,
    pub reason_code: u16,
    pub recorded_at: CommitSeq,
}

/// What a provenance-closure member is (plan §9.2, bead fa-ge0y). The
/// declaration order is the canonical order, and [`ClosureKind::tag`] is
/// part of the closure digest: both are durable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClosureKind {
    /// A document the entry cites; the role is the citation's.
    Document,
    /// The Reviewed attestation of a cited document.
    Review,
    /// A document a cited one was derived from (`DERIVED_FROM`).
    Derivation,
    /// The ManualAssertion over the entry's proposal.
    ManualAssertion,
    /// An approval in the entry's envelope.
    Approval,
    /// The REA event the entry cites.
    Event,
    /// An entry this one supersedes or resolves.
    Supersedes,
    /// The principal the entry was posted for: a reference, not a vertex.
    Principal,
    /// The session it was posted in: a reference.
    Session,
    /// What produced it: the intent, the migration run and batch, the
    /// control spec, the sweep's tick evidence, the schedule, or a rule
    /// version and its inputs.
    Origin,
    /// The dry-run plan certificate it was committed under.
    PlanCertificate,
    /// A supplement attached after the entry.
    Supplement,
    /// A document a supplement cites.
    SupplementDocument,
}

impl ClosureKind {
    #[must_use]
    pub fn tag(self) -> u8 {
        match self {
            Self::Document => 1,
            Self::Review => 2,
            Self::Derivation => 3,
            Self::ManualAssertion => 4,
            Self::Approval => 5,
            Self::Event => 6,
            Self::Supersedes => 7,
            Self::Principal => 8,
            Self::Session => 9,
            Self::Origin => 10,
            Self::PlanCertificate => 11,
            Self::Supplement => 12,
            Self::SupplementDocument => 13,
        }
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Review => "review",
            Self::Derivation => "derivation",
            Self::ManualAssertion => "manual_assertion",
            Self::Approval => "approval",
            Self::Event => "event",
            Self::Supersedes => "supersedes",
            Self::Principal => "principal",
            Self::Session => "session",
            Self::Origin => "origin",
            Self::PlanCertificate => "plan_certificate",
            Self::Supplement => "supplement",
            Self::SupplementDocument => "supplement_document",
        }
    }

    /// Members that join the closure after posting, whatever their own
    /// sequence: a supplement and every document it cites.
    fn supplementary(self) -> bool {
        matches!(self, Self::Supplement | Self::SupplementDocument)
    }
}

/// One member of an entry's provenance closure.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ClosureMember {
    pub kind: ClosureKind,
    /// Its vertex, when it has one.
    pub vid: Option<VId>,
    /// Its content identity: a document oid, an approval's, event's or
    /// superseded entry's digest, an origin's oid or digest.
    pub digest: Option<[u8; 32]>,
    /// A citation's role.
    pub role: Option<u8>,
    /// The sequence that recorded it; none for a bare reference.
    pub recorded_at: Option<CommitSeq>,
}

/// An entry's provenance closure (plan §9.2): every member, in canonical
/// order, and two digests under `fa:closure:v1`. `original_digest` covers
/// the members the entry had as posted: recorded no later than it, and not
/// supplementary. `digest` covers every member, later reviews and
/// supplements included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenanceClosure {
    pub members: Vec<ClosureMember>,
    pub original_digest: [u8; 32],
    pub digest: [u8; 32],
}

/// The closure digest's domain.
pub const CLOSURE_DOMAIN: &[u8] = b"fa:closure:v1";

impl ProvenanceClosure {
    /// The closure of the entry `entry_vid` (`entry_digest`, recorded at
    /// `recorded_at`) over `members`, in canonical order without
    /// duplicates.
    pub fn new(
        entry_vid: VId,
        entry_digest: [u8; 32],
        recorded_at: CommitSeq,
        mut members: Vec<ClosureMember>,
    ) -> Result<Self, KernelError> {
        members.sort();
        members.dedup();
        let digest = |list: &[&ClosureMember]| -> Result<[u8; 32], KernelError> {
            let mut w = Writer::new();
            w.u128(entry_vid.0)
                .fixed(&entry_digest)
                .u64(recorded_at.0)
                .list(list, |w, member| {
                    w.u8(member.kind.tag())
                        .opt(member.vid.as_ref(), |w, vid| {
                            w.u128(vid.0);
                        })
                        .opt(member.digest.as_ref(), |w, digest| {
                            w.fixed(digest);
                        })
                        .opt(member.role.as_ref(), |w, role| {
                            w.u8(*role);
                        })
                        .opt(member.recorded_at.as_ref(), |w, seq| {
                            w.u64(seq.0);
                        });
                });
            let bytes = w
                .finish()
                .map_err(|e| KernelError::Corrupt(format!("provenance closure: {e}")))?;
            Ok(domain_digest(CLOSURE_DOMAIN, &[&bytes]))
        };
        let all: Vec<&ClosureMember> = members.iter().collect();
        let original: Vec<&ClosureMember> = members
            .iter()
            .filter(|m| {
                !m.kind.supplementary() && m.recorded_at.is_none_or(|seq| seq <= recorded_at)
            })
            .collect();
        Ok(Self {
            original_digest: digest(&original)?,
            digest: digest(&all)?,
            members,
        })
    }
}

/// The members of `entry`'s closure beyond what `explain_entry_evidence`
/// already read: its documents, reviews, derivations, manual assertion and
/// supplements are passed in.
fn closure_of<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    entry: &fa_model::Entry,
    entry_vid: VId,
    recorded_at: CommitSeq,
    documents: &[DocumentEvidenceSummary],
    supplements: &[SupplementSummary],
    manual_assertion: Option<&ManualAssertionSummary>,
) -> Result<ProvenanceClosure, KernelError> {
    let member = |kind, vid, digest, role, recorded_at| ClosureMember {
        kind,
        vid,
        digest,
        role,
        recorded_at,
    };
    let missing = |what: &str, vid: VId| {
        KernelError::Corrupt(format!(
            "entry {:032x} cites a missing {what} {:032x}",
            entry_vid.0, vid.0
        ))
    };
    // A schedule's row changes with every occurrence and a document's with
    // every custody transfer; the member keeps the commit that recorded it.
    let head = db.frontier()?;
    let created = |vid: VId, what: &str| -> Result<CommitSeq, KernelError> {
        crate::rows::first_visible_at(db, vid, head)?.ok_or_else(|| missing(what, vid))
    };
    let mut members = Vec::new();
    for document in documents {
        members.push(member(
            ClosureKind::Document,
            Some(document_vid(&document.document_oid)),
            Some(document.document_oid.0),
            Some(document.role),
            Some(document.recorded_at),
        ));
        if let Some(review) = &document.review {
            members.push(member(
                ClosureKind::Review,
                Some(review.attestation_vid),
                None,
                None,
                Some(review.recorded_at),
            ));
        }
        for source in &document.derived_from {
            members.push(member(
                ClosureKind::Derivation,
                Some(document_vid(&source.document_oid)),
                Some(source.document_oid.0),
                None,
                Some(source.recorded_at),
            ));
        }
    }
    if let Some(assertion) = manual_assertion {
        members.push(member(
            ClosureKind::ManualAssertion,
            Some(assertion.attestation_vid),
            None,
            None,
            Some(assertion.recorded_at),
        ));
    }
    for approval in &entry.approvals {
        let row = db
            .vertex(approval.approval_vid)?
            .ok_or_else(|| missing("approval", approval.approval_vid))?;
        let digest: [u8; 32] =
            crate::rows::bytes(&row, property::FA_DIGEST, "approval._fa_digest")?
                .try_into()
                .map_err(|_| KernelError::Corrupt("approval._fa_digest is not 32 bytes".into()))?;
        members.push(member(
            ClosureKind::Approval,
            Some(approval.approval_vid),
            Some(digest),
            None,
            Some(row.created_at),
        ));
    }
    if let Some((event, digest)) = entry.proposal.cited_event() {
        members.push(member(
            ClosureKind::Event,
            Some(event),
            digest,
            None,
            Some(created(event, "event")?),
        ));
    }
    for supersession in &entry.proposal.supersession {
        let target = supersession.target.vid;
        let (_, seq) =
            crate::post::read_entry(db, target)?.ok_or_else(|| missing("entry", target))?;
        members.push(member(
            ClosureKind::Supersedes,
            Some(target),
            Some(supersession.target.entry_digest),
            None,
            Some(seq),
        ));
    }
    members.push(member(
        ClosureKind::Principal,
        Some(entry.proposal.principal_ref),
        None,
        None,
        None,
    ));
    if let Some(session) = entry.proposal.session_ref {
        members.push(member(
            ClosureKind::Session,
            Some(session),
            None,
            None,
            None,
        ));
    }
    match &entry.proposal.origin {
        fa_model::EntryOrigin::Intent { intent_oid, .. } => {
            members.push(member(
                ClosureKind::Origin,
                None,
                Some(intent_oid.0),
                None,
                None,
            ));
        }
        fa_model::EntryOrigin::Rule {
            rule_version_oid,
            inputs_digest,
            ..
        } => {
            // Its event is the cited event above.
            for digest in [rule_version_oid.0, *inputs_digest] {
                members.push(member(ClosureKind::Origin, None, Some(digest), None, None));
            }
        }
        fa_model::EntryOrigin::Migration {
            run_ref, batch_oid, ..
        } => {
            members.push(member(
                ClosureKind::Origin,
                Some(*run_ref),
                Some(batch_oid.0),
                None,
                Some(created(*run_ref, "migration run")?),
            ));
        }
        fa_model::EntryOrigin::Control {
            spec_body_digest, ..
        } => {
            members.push(member(
                ClosureKind::Origin,
                None,
                Some(*spec_body_digest),
                None,
                None,
            ));
        }
        fa_model::EntryOrigin::Sweep {
            tick_evidence_oid, ..
        } => {
            members.push(member(
                ClosureKind::Origin,
                None,
                Some(tick_evidence_oid.0),
                None,
                None,
            ));
        }
        fa_model::EntryOrigin::Schedule { schedule_ref, .. } => {
            members.push(member(
                ClosureKind::Origin,
                Some(*schedule_ref),
                None,
                None,
                Some(created(*schedule_ref, "schedule")?),
            ));
        }
    }
    if let Some(plan) = &entry.plan_certificate {
        members.push(member(
            ClosureKind::PlanCertificate,
            None,
            Some(plan.0),
            None,
            None,
        ));
    }
    for supplement in supplements {
        members.push(member(
            ClosureKind::Supplement,
            Some(supplement.vid),
            Some(supplement.body_digest),
            None,
            Some(supplement.recorded_at),
        ));
        for cited in &supplement.documents {
            let vid = document_vid(&cited.document_oid);
            members.push(member(
                ClosureKind::SupplementDocument,
                Some(vid),
                Some(cited.document_oid.0),
                Some(cited.role),
                Some(created(vid, "document")?),
            ));
        }
    }
    ProvenanceClosure::new(entry_vid, entry.entry_digest, recorded_at, members)
}

/// Metadata-only explanation of a committed entry's evidence closure (`fa explain evidence`,
/// bead `fa-rbo0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceExplanation {
    pub entry_vid: VId,
    pub entry_digest: [u8; 32],
    pub proposal_digest: [u8; 32],
    pub class: String,
    pub recorded_at: CommitSeq,
    pub requirement: String,
    pub min_documents: u16,
    pub manual_assertion_allowed: bool,
    pub minimum_satisfied: bool,
    pub documents: Vec<DocumentEvidenceSummary>,
    pub supplements: Vec<SupplementSummary>,
    pub manual_assertion: Option<ManualAssertionSummary>,
    /// Every member of the entry's provenance closure, with its digests.
    pub closure: ProvenanceClosure,
}

/// Explain the evidence closure of `entry_vid` from verified metadata without
/// returning raw document bytes.
/// Metadata-only explanation of a committed entry's evidence closure (`fa explain evidence`,
/// bead `fa-rbo0`), including all members recorded through `HEAD`.
pub fn explain_entry_evidence<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    entry_vid: VId,
) -> Result<Option<EvidenceExplanation>, KernelError> {
    explain_entry_evidence_at(db, book, entry_vid, CommitSeq(u64::MAX))
}

/// The entry's provenance closure as known at `known_at` (plan §9.2, §13.2,
/// bead `fa-ge0y`): excludes any review, manual assertion, or supplement
/// recorded after `known_at`, and returns `None` when the entry itself postdates
/// `known_at`.
pub fn provenance_closure_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    entry_vid: VId,
    known_at: CommitSeq,
) -> Result<Option<ProvenanceClosure>, KernelError> {
    Ok(explain_entry_evidence_at(db, book, entry_vid, known_at)?.map(|ex| ex.closure))
}

fn explain_entry_evidence_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    entry_vid: VId,
    known_at: CommitSeq,
) -> Result<Option<EvidenceExplanation>, KernelError> {
    let Some((entry, recorded_at)) = crate::post::read_entry(db, entry_vid)? else {
        return Ok(None);
    };
    if entry.proposal.book_id != book.book_id || recorded_at > known_at {
        return Ok(None);
    }
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let reasons = ReasonCodes::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let class_name = entry.proposal.class.name().unwrap_or("?").to_string();
    let min_row = policy.minimum(&class_name);
    let (requirement, min_documents, manual_assertion_allowed) = match min_row {
        Some(m) => (
            match m.requirement {
                Requirement::Documents => "documents".to_string(),
                Requirement::ControlRecord => "control_record".to_string(),
                Requirement::Target => "target".to_string(),
            },
            m.min_documents,
            m.manual_assertion,
        ),
        None => ("unregistered".to_string(), 0, false),
    };

    let mut documents = Vec::with_capacity(entry.proposal.evidence.len());
    let mut cited = Vec::new();
    let mut seen_oids = std::collections::BTreeSet::new();

    for ev in &entry.proposal.evidence {
        let dvid = document_vid(&ev.document_oid);
        let doc_row = db.vertex(dvid)?.ok_or_else(|| {
            KernelError::Corrupt(format!(
                "entry {:032x} cites missing document {}",
                entry_vid.0,
                hex(&ev.document_oid.0)
            ))
        })?;
        let rec = match verify_row(&doc_row, &policy) {
            Ok(rec) => rec,
            Err(why) => {
                return Err(KernelError::Corrupt(format!(
                    "document {}: {why}",
                    hex(&ev.document_oid.0)
                )));
            }
        };
        let rvid = crate::attestation::review_vid(book.book_id, &ev.document_oid);
        let review = match crate::attestation::read_attestation(db, rvid)? {
            Some((stored, rev_seq)) if rev_seq <= known_at => match stored.attestation.claim {
                crate::attestation::AttestationClaim::Reviewed { against } => {
                    Some(ReviewedSummary {
                        attestation_vid: rvid,
                        reviewer: stored.attestation.principal,
                        recorded_at: rev_seq,
                        against,
                    })
                }
                _ => None,
            },
            _ => None,
        };
        let custody_events = crate::custody::custody_chain(db, &ev.document_oid)?.len();
        if seen_oids.insert(ev.document_oid) {
            cited.push(CitedDocument {
                vid: dvid,
                oid: ev.document_oid,
                kind: rec.kind,
                grade: rec.grade,
                uploader: rec.retrieved_by,
                review: review.as_ref().map(|r| Review {
                    attestation: r.attestation_vid,
                    reviewer: r.reviewer,
                }),
            });
        }
        let extraction = extraction_info_from_record(&rec);
        let derived_from = walk_derived_from(db, book, &policy, dvid, &rec)?;
        let recorded_at = intake_recorded_at(db, &rec)?;
        documents.push(DocumentEvidenceSummary {
            document_oid: ev.document_oid,
            doc_commit: ev.doc_commit,
            role: ev.role,
            kind: rec.kind,
            mime: rec.mime,
            grade: rec.grade,
            size: rec.size,
            retrieved_by: rec.retrieved_by,
            recorded_at,
            custody_events,
            review,
            extraction,
            derived_from,
            connector_attestation: read_connector_attestation(db, book.book_id, &ev.doc_commit)?,
        });
    }

    let mut supplements = Vec::new();
    for (sup, sup_seq) in supplements_of(db, book, entry_vid)? {
        if sup_seq > known_at {
            continue;
        }
        let body_digest = sup.body_digest()?;
        let svid = supplemental_vid(book.book_id, &body_digest);
        supplements.push(SupplementSummary {
            vid: svid,
            body_digest,
            attached_by: sup.attached_by,
            recorded_at: sup_seq,
            documents: sup.documents,
        });
    }

    let mvid = crate::attestation::manual_assertion_vid(book.book_id, &entry.proposal_digest);
    let manual_assertion = match crate::attestation::read_attestation(db, mvid)? {
        Some((stored, ma_seq)) if ma_seq <= known_at => match stored.attestation.claim {
            crate::attestation::AttestationClaim::ManualAssertion { reason_code, .. } => {
                Some(ManualAssertionSummary {
                    attestation_vid: mvid,
                    principal: stored.attestation.principal,
                    reason_code,
                    recorded_at: ma_seq,
                })
            }
            _ => None,
        },
        _ => None,
    };

    let minimum_satisfied = check_minimum(
        &policy,
        &reasons,
        &class_name,
        &cited,
        manual_assertion.as_ref().map(|m| m.reason_code),
    )
    .is_ok();
    let closure = closure_of(
        db,
        &entry,
        entry_vid,
        recorded_at,
        &documents,
        &supplements,
        manual_assertion.as_ref(),
    )?;

    Ok(Some(EvidenceExplanation {
        entry_vid,
        entry_digest: entry.entry_digest,
        proposal_digest: entry.proposal_digest,
        class: class_name,
        recorded_at,
        requirement,
        min_documents,
        manual_assertion_allowed,
        minimum_satisfied,
        documents,
        supplements,
        manual_assertion,
        closure,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// fa-ge0y: the closure is canonical (order, duplicates), the original
    /// digest is the closure as posted, and every member field is bound.
    #[test]
    fn closure_enumerates_all_members() {
        let entry = VId(0xe);
        let digest = [7; 32];
        let at = CommitSeq(10);
        let m = |kind, vid: u128, digest: Option<u8>, role, seq: Option<u64>| ClosureMember {
            kind,
            vid: Some(VId(vid)),
            digest: digest.map(|b| [b; 32]),
            role,
            recorded_at: seq.map(CommitSeq),
        };
        let posted = vec![
            m(ClosureKind::Approval, 5, Some(5), None, Some(9)),
            m(ClosureKind::Document, 2, Some(2), Some(3), Some(4)),
            m(ClosureKind::Principal, 1, None, None, None),
            m(ClosureKind::Document, 3, Some(3), Some(1), Some(3)),
            m(ClosureKind::Document, 2, Some(2), Some(3), Some(4)),
        ];
        let closure = ProvenanceClosure::new(entry, digest, at, posted.clone()).expect("closure");
        let kinds: Vec<_> = closure.members.iter().map(|m| (m.kind, m.vid)).collect();
        assert_eq!(
            kinds,
            [
                (ClosureKind::Document, Some(VId(2))),
                (ClosureKind::Document, Some(VId(3))),
                (ClosureKind::Approval, Some(VId(5))),
                (ClosureKind::Principal, Some(VId(1))),
            ],
            "canonical order, one copy of a member"
        );
        assert_eq!(closure.original_digest, closure.digest);
        let mut reordered = posted.clone();
        reordered.reverse();
        assert_eq!(
            ProvenanceClosure::new(entry, digest, at, reordered).expect("closure"),
            closure
        );
        // A supplement, and a document it cites that was recorded before the
        // entry, join the closure but not the closure as posted; so does a
        // review recorded after the entry.
        for later in [
            m(ClosureKind::Supplement, 8, Some(8), None, Some(12)),
            m(
                ClosureKind::SupplementDocument,
                4,
                Some(4),
                Some(1),
                Some(2),
            ),
            m(ClosureKind::Review, 6, None, None, Some(11)),
        ] {
            let mut grown = posted.clone();
            grown.push(later.clone());
            let grown = ProvenanceClosure::new(entry, digest, at, grown).expect("closure");
            assert_eq!(grown.original_digest, closure.original_digest, "{later:?}");
            assert_ne!(grown.digest, closure.digest, "{later:?}");
            assert_eq!(grown.members.len(), 5);
        }
        // Every field of a member, and the entry itself, is bound.
        let changed = [
            m(ClosureKind::Review, 2, Some(2), Some(3), Some(4)),
            m(ClosureKind::Document, 9, Some(2), Some(3), Some(4)),
            m(ClosureKind::Document, 2, Some(9), Some(3), Some(4)),
            m(ClosureKind::Document, 2, None, Some(3), Some(4)),
            m(ClosureKind::Document, 2, Some(2), Some(1), Some(4)),
            m(ClosureKind::Document, 2, Some(2), Some(3), Some(5)),
        ];
        for other in changed {
            let mut members = posted.clone();
            members[1] = other.clone();
            members[4] = other.clone();
            let moved = ProvenanceClosure::new(entry, digest, at, members).expect("closure");
            assert_ne!(moved.original_digest, closure.original_digest, "{other:?}");
        }
        for (vid, entry_digest, seq) in [
            (VId(0xf), digest, at),
            (entry, [8; 32], at),
            (entry, digest, CommitSeq(11)),
        ] {
            let moved =
                ProvenanceClosure::new(vid, entry_digest, seq, posted.clone()).expect("closure");
            assert_ne!(moved.digest, closure.digest);
        }
        let tags: std::collections::BTreeSet<u8> = [
            ClosureKind::Document,
            ClosureKind::Review,
            ClosureKind::Derivation,
            ClosureKind::ManualAssertion,
            ClosureKind::Approval,
            ClosureKind::Event,
            ClosureKind::Supersedes,
            ClosureKind::Principal,
            ClosureKind::Session,
            ClosureKind::Origin,
            ClosureKind::PlanCertificate,
            ClosureKind::Supplement,
            ClosureKind::SupplementDocument,
        ]
        .into_iter()
        .map(ClosureKind::tag)
        .collect();
        assert_eq!(tags.len(), 13, "every kind has its own tag");
    }

    #[test]
    fn commitment_binds_kind_length_and_every_chunk() {
        let a = vec![7u8; CHUNK_BYTES * 3 + 5];
        let base = doc_commit(1, &a);
        assert_eq!(base, doc_commit(1, &a), "deterministic");
        assert_ne!(base, doc_commit(2, &a), "kind is bound");
        for i in [0, CHUNK_BYTES, CHUNK_BYTES * 3 + 4] {
            let mut b = a.clone();
            b[i] ^= 1;
            assert_ne!(base, doc_commit(1, &b), "byte {i} is bound");
        }
        let mut longer = a.clone();
        longer.push(7);
        assert_ne!(base, doc_commit(1, &longer), "length is bound");
        assert_ne!(chunk_root(&[]), chunk_root(&[0]));
    }

    #[test]
    fn chunk_root_matches_a_literal_tree() {
        // Five chunks: ((l0 l1) (l2 l3)) l4 — the unpaired leaf is promoted.
        let data: Vec<u8> = (0..CHUNK_BYTES * 4 + 10).map(|i| (i % 251) as u8).collect();
        let l: Vec<[u8; 32]> = data
            .chunks(CHUNK_BYTES)
            .enumerate()
            .map(|(i, c)| leaf(i, c))
            .collect();
        let expected = node(&node(&node(&l[0], &l[1]), &node(&l[2], &l[3])), &l[4]);
        assert_eq!(chunk_root(&data), expected);
    }

    #[test]
    fn document_round_trips_and_detects_tampering() {
        let doc = Document {
            book_id: Id128([3; 16]),
            kind: 1,
            mime: "application/pdf".into(),
            grade: 4,
            retrieved_by: VId(9),
            bytes: b"INVOICE 42: rent, March, 1500.00 USD".to_vec(),
        };
        let bytes = doc.canonical_bytes().unwrap();
        assert_eq!(Document::decode(&bytes).unwrap(), doc);
        // Flip one content byte: the stored commitment no longer matches.
        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x20;
        assert!(matches!(
            Document::decode(&tampered),
            Err(KernelError::Corrupt(_))
        ));
        assert!(Document::decode(&bytes[..bytes.len() - 1]).is_err());
        assert_ne!(doc.oid(), document_oid(Id128([4; 16]), &doc.doc_commit()));
    }

    #[test]
    fn a_supplement_round_trips_and_its_digest_binds_every_field() {
        let s = SupplementalEvidence {
            book_id: Id128([5; 16]),
            entry_ref: EntryRef {
                vid: VId(77),
                entry_digest: [9; 32],
            },
            documents: vec![EvidenceRef {
                document_oid: Oid([1; 32]),
                doc_commit: [2; 32],
                role: 2,
            }],
            attached_by: VId(3),
        };
        let bytes = s.canonical_bytes().unwrap();
        assert_eq!(SupplementalEvidence::decode(&bytes).unwrap(), s);
        // Any byte of the body changed: the trailing digest no longer binds it.
        for i in 0..bytes.len() - 32 {
            let mut t = bytes.clone();
            t[i] ^= 0x01;
            assert!(SupplementalEvidence::decode(&t).is_err(), "byte {i}");
        }
        let mut other = s.clone();
        other.attached_by = VId(4);
        assert_ne!(
            supplemental_vid(s.book_id, &s.body_digest().unwrap()),
            supplemental_vid(other.book_id, &other.body_digest().unwrap())
        );
    }

    #[test]
    fn minimum_counts_admissible_kinds_and_names_the_row() {
        let p = EvidencePolicy::embedded().unwrap();
        let reasons = ReasonCodes::embedded().unwrap();
        let check_minimum = |p: &EvidencePolicy, class: &str, cited: &[CitedDocument]| {
            super::check_minimum(p, &reasons, class, cited, None)
        };
        let human = p.grade_by_name("HumanUpload").unwrap().tag;
        let agent = p.grade_by_name("AgentUpload").unwrap().tag;
        let doc = |kind: &str, grade: u8| CitedDocument {
            vid: VId(1),
            oid: Oid([1; 32]),
            kind: p.kind_by_name(kind).unwrap().tag,
            grade,
            uploader: VId(7),
            review: None,
        };
        let invoice = doc("Invoice", human);
        let rate = doc("Rate", human);
        assert!(check_minimum(&p, "Original", &[invoice]).is_ok());
        let none = check_minimum(&p, "Original", &[]).unwrap_err();
        assert_eq!(none.code, code::EVIDENCE_MINIMUM);
        assert_eq!(none.exit, exit::REFUSAL);
        assert!(none.cite.contains("class = \"Original\""), "{}", none.cite);
        assert!(none.fix.contains("fa document add"), "{}", none.fix);
        // Revaluation admits only rate documents.
        let wrong = check_minimum(&p, "Revaluation", &[invoice]).unwrap_err();
        assert!(wrong.message.contains("0 admissible"), "{}", wrong.message);
        assert!(check_minimum(&p, "Revaluation", &[invoice, rate]).is_ok());
        // A rate values an entry and shows no event, whoever supplied it: a
        // review of it would not help either (fa-j1ou).
        for class in ["Original", "Adjusting", "Reclassification", "Pending"] {
            for alone in [rate, doc("Rate", agent)] {
                let r = check_minimum(&p, class, &[alone]).unwrap_err();
                assert_eq!(r.code, code::EVIDENCE_MINIMUM, "{class}: {r}");
                assert!(r.message.contains("0 admissible"), "{class}: {r}");
                assert!(r.message.contains("a Rate document says"), "{class}: {r}");
            }
            assert!(
                check_minimum(&p, class, &[invoice, rate]).is_ok(),
                "{class}"
            );
        }
        assert!(!none.message.contains("Rate document"), "{}", none.message);
        // Target-derived classes need no document of their own.
        assert!(check_minimum(&p, "Reversal", &[]).is_ok());
        assert!(check_minimum(&p, "Resolution", &[]).is_ok());
        assert!(check_minimum(&p, "Pending", &[]).is_err());
        assert!(check_minimum(&p, "NoSuchClass", &[invoice]).is_err());
        // An unreviewed self-sourced document does not count; a person's does.
        let agents = check_minimum(&p, "Original", &[doc("Invoice", agent)]).unwrap_err();
        assert_eq!(
            (agents.code, agents.exit),
            (code::SELF_SOURCED, exit::REFUSAL)
        );
        assert!(agents.cite.contains("Reviewed"), "{}", agents.cite);
        assert!(agents.fix.contains("record_review"), "{}", agents.fix);
        assert!(check_minimum(&p, "Original", &[doc("Invoice", agent), invoice]).is_ok());
        // Self-sourced but inadmissible is the plain minimum refusal.
        let wrong_kind =
            check_minimum(&p, "Revaluation", &[doc("Rate", agent), invoice]).unwrap_err();
        assert_eq!(wrong_kind.code, code::SELF_SOURCED);
        assert_eq!(
            check_minimum(&p, "Revaluation", &[doc("Invoice", agent)])
                .unwrap_err()
                .code,
            code::EVIDENCE_MINIMUM
        );
        // Target classes rest on their target, whatever they cite.
        assert!(check_minimum(&p, "Reversal", &[doc("Memo", agent)]).is_ok());
    }

    #[test]
    fn reviews_and_manual_assertions_meet_the_minimum_only_as_registered() {
        let p = EvidencePolicy::embedded().unwrap();
        let reasons = ReasonCodes::embedded().unwrap();
        let agent = p.grade_by_name("AgentUpload").unwrap().tag;
        let invoice = p.kind_by_name("Invoice").unwrap().tag;
        let reviewed_by = |reviewer: u128| CitedDocument {
            vid: VId(1),
            oid: Oid([1; 32]),
            kind: invoice,
            grade: agent,
            uploader: VId(7),
            review: Some(Review {
                attestation: VId(99),
                reviewer: VId(reviewer),
            }),
        };
        // Reviewed by another principal: it counts.
        assert!(check_minimum(&p, &reasons, "Original", &[reviewed_by(8)], None).is_ok());
        // Reviewed by its uploader: refused, SoD (exit 7), naming the document.
        let own = check_minimum(&p, &reasons, "Original", &[reviewed_by(7)], None).unwrap_err();
        assert_eq!((own.code, own.exit), (code::SELF_REVIEW, exit::SAFETY));
        assert!(own.message.contains(&hex(&[1; 32])), "{}", own.message);
        // A manual assertion stands in for a document where the row admits it.
        for class in ["Original", "Reclassification", "Adjusting"] {
            assert!(
                check_minimum(&p, &reasons, class, &[], Some(1)).is_ok(),
                "{class}"
            );
            let r = check_minimum(&p, &reasons, class, &[], Some(999)).unwrap_err();
            assert_eq!(
                (r.code, r.exit),
                (code::REASON_CODE, exit::USAGE),
                "{class}"
            );
            assert!(r.fix.contains("1 NoDocumentIssued"), "{}", r.fix);
        }
        // Nowhere else: the row decides, and the fix says so.
        let pending = check_minimum(&p, &reasons, "Pending", &[], Some(1)).unwrap_err();
        assert_eq!(pending.code, code::EVIDENCE_MINIMUM);
        assert!(
            pending.fix.contains("admits no ManualAssertion"),
            "{}",
            pending.fix
        );
        let original = check_minimum(&p, &reasons, "Original", &[], None).unwrap_err();
        assert!(
            original.fix.contains("record_manual_assertion"),
            "{}",
            original.fix
        );
        assert!(check_minimum(&p, &reasons, "Revaluation", &[], Some(1)).is_err());
        // An assertion beside unreviewed agent uploads still meets it.
        let unreviewed = CitedDocument {
            review: None,
            ..reviewed_by(8)
        };
        assert!(check_minimum(&p, &reasons, "Original", &[unreviewed], Some(4)).is_ok());
        assert_eq!(
            check_minimum(&p, &reasons, "Original", &[unreviewed], None)
                .unwrap_err()
                .code,
            code::SELF_SOURCED
        );
    }
}

/// Acceptance test (`fa-81lu`, plan §9.3, Appendix A `TrustAnchorSet`):
/// - `ThirdPartySigned` requires a valid signature by an active `TrustAnchorSet`
///   (`WitnessPolicy`) key; a book without an active policy, an unknown signer
///   key, or a tampered signature refuses with `FA-REF-084` and writes nothing;
/// - A validly signed bank statement grades `ThirdPartySigned` (`self_sourced = false`)
///   and satisfies an entry's evidence minimum without a human `Reviewed` attestation;
/// - Anti-laundering: re-uploading existing `AgentUpload` bytes with a valid
///   trusted signature preserves the original immutable `AgentUpload` grade;
/// - `Connector` requires a registered connector (`intake_sources.toml`) and
///   matching `fa:connector-transcript:v1` digest.
#[cfg(test)]
#[derive(Debug)]
struct TestEd25519Verifier;

#[cfg(test)]
fn test_sign(public_key: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&domain_digest(
        b"fa:test-third-party-sig-a:v1",
        &[public_key, message],
    ));
    sig[32..].copy_from_slice(&domain_digest(
        b"fa:test-third-party-sig-b:v1",
        &[public_key, message],
    ));
    sig
}

#[cfg(test)]
impl SignatureVerifier for TestEd25519Verifier {
    fn verify_ed25519(&self, public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        test_sign(public_key, message)
            .iter()
            .zip(signature)
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
    }
}

#[cfg(test)]
#[test]
fn third_party_signed_requires_trusted_key() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_model::{Erasable, SealKey, SymbolTable};
    use fa_money::UnitRegistry;
    use fa_policy::{Capability, Profile};
    use fa_time::{DateDay, FiscalCalendar};
    use fgdb::DatabaseKeys;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    use crate::genesis::{BookSpec, create_book};
    use crate::upload::{UploadRequest, upload_document, upload_verified_document};
    use crate::witness_policy::{
        WitnessAnchor, WitnessPolicyActivationRequest, WitnessPolicyRecord,
        activate_witness_policy, witness_policy_proposal,
    };

    const PREPARER: VId = VId(301);
    const APPROVER_A: VId = VId(302);
    const APPROVER_B: VId = VId(303);
    const AGENT: VId = VId(304);
    const PUBLISHER_PK: [u8; 32] = [0x09; 32];
    const TRUSTED_PK: [u8; 32] = [0x11; 32];
    const UNKNOWN_PK: [u8; 32] = [0x22; 32];

    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0x81; 32],
        DatabaseSecurityNamespaceId([0x82; 32]),
        [0x83; 32],
    );
    let mut db = runtime
        .block_on(Database::open_memory(&ctx.commit(), keys))
        .unwrap();
    let units = UnitRegistry::with_defaults();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let symbols = SymbolTable::compiled();
    let spec = BookSpec {
        book_id: Id128([0x84; 16]),
        name: "ThirdPartySigned TrustAnchorSet test".into(),
        base_unit: units.lookup("USD").unwrap(),
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    runtime
        .block_on(create_book(&mut db, &ctx, &spec, &units, &symbols))
        .unwrap();
    let book = BookContext {
        book_id: spec.book_id,
        calendar,
        units,
        seal_key: SealKey([0x85; 32]),
        symbols,
    };
    let policy = EvidencePolicy::embedded().unwrap();
    let reasons = ReasonCodes::embedded().unwrap();
    let bank_kind = policy.kind_by_name("BankStatement").unwrap().tag;
    let third_party_tag = policy.grade_by_name("ThirdPartySigned").unwrap().tag;
    let connector_tag = policy.grade_by_name("Connector").unwrap().tag;
    let agent_tag = policy.grade_by_name("AgentUpload").unwrap().tag;

    let agent_cap = Capability::new(AGENT, Profile::Agent, &[fa_policy::Op::Post], AGENT).unwrap();

    let statement_bytes = b"date,desc,amount\n2026-03-15,ACH Settlement,1500.00\n".to_vec();
    let commit = doc_commit(bank_kind, &statement_bytes);
    let msg = document_signature_message(book.book_id, &commit);
    let trusted_proof = DocumentProvenanceProof::ThirdPartySigned(ThirdPartySignatureProof {
        public_key: TRUSTED_PK,
        signature: test_sign(&TRUSTED_PK, &msg),
        signer_party: Some("bank-alpha".into()),
    });

    // 1. Negative: before any TrustAnchorSet (WitnessPolicy) is active,
    //    ThirdPartySigned refuses FA-REF-084 and writes nothing.
    let before = db.frontier().unwrap();
    let no_policy = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: statement_bytes.clone(),
                asserted_grade: None,
            },
            &trusted_proof,
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (no_policy.code, no_policy.exit),
        (code::GRADE_UNVERIFIED, exit::REFUSAL)
    );
    assert_eq!(db.frontier().unwrap(), before);

    // Activate a real journaled TrustAnchorSet (WitnessPolicy) with TRUSTED_PK
    // enrolled specifically as a `document_signer` for BankStatement / bank-alpha.
    let wp_record = WitnessPolicyRecord::new(
        book.book_id,
        0,
        None,
        0,
        vec![WitnessAnchor::document_signer(
            TRUSTED_PK,
            "bank-trust-anchor",
            vec![bank_kind],
            "bank-alpha",
        )],
        None,
        "Admit external bank signing trust anchor",
    );
    let wp_proposal = witness_policy_proposal(
        &book,
        PREPARER,
        &wp_record,
        DateDay::from_ymd(2026, 3, 1).unwrap(),
        b"wp-gen-0",
        Erasable::seal(
            &"Activate bank TrustAnchorSet".to_string(),
            None,
            &book.seal_key,
            [1; 32],
            [2; 24],
        ),
    )
    .unwrap();
    let cap_prep = Capability::new(
        PREPARER,
        Profile::Human,
        &[fa_policy::Op::RuleChange],
        PREPARER,
    )
    .unwrap();
    let cap_a = Capability::new(
        APPROVER_A,
        Profile::Human,
        &[fa_policy::Op::Approve],
        APPROVER_A,
    )
    .unwrap();
    let cap_b = Capability::new(
        APPROVER_B,
        Profile::Human,
        &[fa_policy::Op::Approve],
        APPROVER_B,
    )
    .unwrap();
    let app_a = runtime
        .block_on(crate::signed_approval::approve(
            &mut db,
            &ctx,
            &book,
            crate::policy::ApprovalRequest {
                capability: cap_a,
                approved_proposal_digest: wp_proposal.proposal_digest().unwrap(),
                role: 1,
            },
            Some(&wp_proposal),
        ))
        .unwrap()
        .unwrap();
    let app_b = runtime
        .block_on(crate::signed_approval::approve(
            &mut db,
            &ctx,
            &book,
            crate::policy::ApprovalRequest {
                capability: cap_b,
                approved_proposal_digest: wp_proposal.proposal_digest().unwrap(),
                role: 1,
            },
            Some(&wp_proposal),
        ))
        .unwrap()
        .unwrap();
    runtime
        .block_on(activate_witness_policy(
            &mut db,
            &ctx,
            &book,
            WitnessPolicyActivationRequest {
                record: wp_record,
                proposal: wp_proposal,
                capability: cap_prep,
                approvals: vec![app_a.approval(), app_b.approval()],
                publisher_public_key: PUBLISHER_PK,
            },
            |_| Ok(()),
        ))
        .unwrap()
        .unwrap();

    // 2. Planted negative: signature by an UNKNOWN key does NOT grade ThirdPartySigned.
    let before_unknown = db.frontier().unwrap();
    let unknown_proof = DocumentProvenanceProof::ThirdPartySigned(ThirdPartySignatureProof {
        public_key: UNKNOWN_PK,
        signature: test_sign(&UNKNOWN_PK, &msg),
        signer_party: Some("bank-alpha".into()),
    });
    let err_unknown = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: statement_bytes.clone(),
                asserted_grade: None,
            },
            &unknown_proof,
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (err_unknown.code, err_unknown.exit),
        (code::GRADE_UNVERIFIED, exit::REFUSAL)
    );
    assert!(
        err_unknown.message.contains("TrustAnchorSet"),
        "{}",
        err_unknown.message
    );
    assert_eq!(db.frontier().unwrap(), before_unknown);

    // 3. Planted negative: 1-bit tampered signature by TRUSTED_PK refuses FA-REF-084.
    let mut bad_sig = test_sign(&TRUSTED_PK, &msg);
    bad_sig[0] ^= 0x01;
    let err_sig = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: statement_bytes.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::ThirdPartySigned(ThirdPartySignatureProof {
                public_key: TRUSTED_PK,
                signature: bad_sig,
                signer_party: Some("bank-alpha".into()),
            }),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (err_sig.code, err_sig.exit),
        (code::GRADE_UNVERIFIED, exit::REFUSAL)
    );
    assert_eq!(db.frontier().unwrap(), before_unknown);

    // None of the refused attempts kept a signature (fa-r8zg.22).
    assert!(
        read_document_signature(&db, book.book_id, &commit)
            .unwrap()
            .is_none()
    );

    // 4. Positive: bank statement signed by TRUSTED_PK grades ThirdPartySigned,
    //    even when uploaded under an Agent capability, and is NOT self-sourced.
    let added = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: statement_bytes.clone(),
                asserted_grade: Some(third_party_tag),
            },
            &trusted_proof,
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap();
    assert!(!added.already_recorded);
    assert_eq!(added.grade, third_party_tag);
    assert!(!self_sourced(&policy, added.grade));
    let stored = read_document(&db, &added.oid).unwrap().unwrap().unwrap();
    assert_eq!(stored.grade, third_party_tag);
    assert_eq!(stored.bytes, statement_bytes);
    // Intake keeps exactly the signature it verified, so a bundle can carry
    // it and a recipient checks the grade without the book (fa-r8zg.22).
    let kept = read_document_signature(&db, book.book_id, &commit)
        .unwrap()
        .expect("intake keeps the signature it verified");
    assert_eq!(
        kept,
        SignedDocumentSignature {
            book_id: book.book_id,
            document_kind: bank_kind,
            doc_commit: commit,
            public_key: TRUSTED_PK,
            signer_party: "bank-alpha".into(),
            signature: test_sign(&TRUSTED_PK, &msg),
        }
    );
    assert_eq!(kept.signature_message(), msg);
    let wire = kept.canonical_bytes().unwrap();
    assert_eq!(SignedDocumentSignature::decode(&wire).unwrap(), kept);
    let mut other_version = wire;
    other_version[0] ^= 0x01;
    assert!(SignedDocumentSignature::decode(&other_version).is_err());
    // Satisfies Original evidence minimum without needing a Human Reviewed attestation.
    let cited = CitedDocument {
        vid: added.vid,
        oid: added.oid,
        kind: added.kind,
        grade: added.grade,
        uploader: AGENT,
        review: None,
    };
    assert!(check_minimum(&policy, &reasons, "Original", &[cited], None).is_ok());

    // 5. Anti-laundering: a document first uploaded as AgentUpload keeps its
    //    immutable AgentUpload grade even if later resubmitted with a valid
    //    trusted signature.
    let launder_bytes = b"date,desc,amount\n2026-03-16,SelfUpload,99.00\n".to_vec();
    let first_agent = runtime
        .block_on(upload_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: launder_bytes.clone(),
                asserted_grade: None,
            },
        ))
        .unwrap()
        .unwrap();
    assert_eq!(first_agent.grade, agent_tag);
    let launder_commit = doc_commit(bank_kind, &launder_bytes);
    let launder_msg = document_signature_message(book.book_id, &launder_commit);
    let retry = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: launder_bytes,
                asserted_grade: None,
            },
            &DocumentProvenanceProof::ThirdPartySigned(ThirdPartySignatureProof {
                public_key: TRUSTED_PK,
                signature: test_sign(&TRUSTED_PK, &launder_msg),
                signer_party: Some("bank-alpha".into()),
            }),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.grade, agent_tag);
    assert_eq!(retry.oid, first_agent.oid);

    // 6. Connector provenance (fa-r8zg.16): caller-supplied connector
    //    transcripts ALWAYS fail closed with FA-REF-084 — even for a registered
    //    connector with a matching unkeyed transcript digest — until
    //    authenticated external connector keys exist (fa-r8zg.25).
    let conn_bytes = b"date,desc,amount\n2026-03-17,FeedPull,420.00\n".to_vec();
    let conn_commit = doc_commit(bank_kind, &conn_bytes);
    let transcript = b"tls-session=ok;batch=2026-03-17T12:00Z".to_vec();
    let digest =
        connector_transcript_digest(book.book_id, "fa-import", "1", &conn_commit, &transcript);
    let bad_conn = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: conn_bytes.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::Connector(ConnectorTranscriptProof {
                connector_name: "unregistered-bank".into(),
                connector_version: "1".into(),
                transcript: transcript.clone(),
                transcript_digest: digest,
            }),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (bad_conn.code, bad_conn.exit),
        (code::GRADE_UNVERIFIED, exit::REFUSAL)
    );
    let mut wrong_digest = digest;
    wrong_digest[0] ^= 0xff;
    let bad_digest = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: conn_bytes.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::Connector(ConnectorTranscriptProof {
                connector_name: "fa-import".into(),
                connector_version: "1".into(),
                transcript: transcript.clone(),
                transcript_digest: wrong_digest,
            }),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (bad_digest.code, bad_digest.exit),
        (code::GRADE_UNVERIFIED, exit::REFUSAL)
    );
    let conn_refused = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: conn_bytes.clone(),
                asserted_grade: Some(connector_tag),
            },
            &DocumentProvenanceProof::Connector(ConnectorTranscriptProof {
                connector_name: "fa-import".into(),
                connector_version: "1".into(),
                transcript,
                transcript_digest: digest,
            }),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (conn_refused.code, conn_refused.exit),
        (code::GRADE_UNVERIFIED, exit::REFUSAL)
    );
    let refused_oid = Document {
        book_id: book.book_id,
        kind: bank_kind,
        mime: "text/csv".into(),
        grade: connector_tag,
        retrieved_by: agent_cap.holder(),
        bytes: conn_bytes,
    }
    .oid();
    assert!(
        crate::custody::custody_chain(&db, &refused_oid)
            .unwrap()
            .is_empty(),
        "refused Connector upload must not commit a custody receipt"
    );
}

#[cfg(test)]
#[test]
fn caller_supplied_connector_transcript_cannot_raise_the_session_grade() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_model::{SealKey, SymbolTable};
    use fa_money::UnitRegistry;
    use fa_policy::{Capability, Profile};
    use fa_time::FiscalCalendar;
    use fgdb::DatabaseKeys;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    use crate::genesis::{BookSpec, create_book};
    use crate::upload::{UploadRequest, upload_verified_document};

    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0x91; 32],
        DatabaseSecurityNamespaceId([0x92; 32]),
        [0x93; 32],
    );
    let mut db = runtime
        .block_on(Database::open_memory(&ctx.commit(), keys))
        .unwrap();
    let units = UnitRegistry::with_defaults();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let symbols = SymbolTable::compiled();
    let spec = BookSpec {
        book_id: Id128([0x94; 16]),
        name: "Connector Refusal Test".into(),
        base_unit: units.lookup("USD").unwrap(),
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    runtime
        .block_on(create_book(&mut db, &ctx, &spec, &units, &symbols))
        .unwrap();
    let book = BookContext {
        book_id: spec.book_id,
        calendar,
        units,
        seal_key: SealKey([0x95; 32]),
        symbols,
    };

    let policy = EvidencePolicy::embedded().unwrap();
    let invoice_kind = policy.kind_by_name("Invoice").unwrap().tag;
    let connector_tag = policy.grade_by_name("Connector").unwrap().tag;

    let agent_cap =
        Capability::new(VId(71), Profile::Agent, &[fa_policy::Op::Post], VId(71)).unwrap();
    let human_cap =
        Capability::new(VId(72), Profile::Human, &[fa_policy::Op::Post], VId(72)).unwrap();
    let bytes = b"INVOICE 404 self-asserted connector payload".to_vec();
    let commit = doc_commit(invoice_kind, &bytes);
    let transcript = b"x".to_vec();
    let digest = connector_transcript_digest(book.book_id, "fa-import", "1", &commit, &transcript);
    let proof = DocumentProvenanceProof::Connector(ConnectorTranscriptProof {
        connector_name: "fa-import".into(),
        connector_version: "1".into(),
        transcript,
        transcript_digest: digest,
    });
    let before = db.frontier().unwrap();

    for (label, cap, asserted) in [
        ("agent/none", &agent_cap, None),
        ("agent/connector", &agent_cap, Some(connector_tag)),
        ("human/none", &human_cap, None),
        ("human/connector", &human_cap, Some(connector_tag)),
    ] {
        let refusal = runtime
            .block_on(upload_verified_document(
                &mut db,
                &ctx,
                &book,
                cap,
                UploadRequest {
                    kind: invoice_kind,
                    mime: "text/plain".into(),
                    bytes: bytes.clone(),
                    asserted_grade: asserted,
                },
                &proof,
                &TestEd25519Verifier,
            ))
            .unwrap()
            .expect_err(label);
        assert_eq!(
            (refusal.code, refusal.exit),
            (code::GRADE_UNVERIFIED, exit::REFUSAL),
            "{label}: {refusal:?}"
        );
        assert!(
            refusal.fix.contains("HumanUpload") && refusal.fix.contains("AgentUpload"),
            "{label}: fix must name honest upload grades: {}",
            refusal.fix
        );
    }
    assert_eq!(
        db.frontier().unwrap(),
        before,
        "refused Connector uploads must leave the book unchanged"
    );
}

#[cfg(test)]
#[test]
fn grade_never_exceeds_session_without_external_signature() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_model::{Erasable, SealKey, SymbolTable};
    use fa_money::UnitRegistry;
    use fa_policy::{Capability, Profile};
    use fa_time::{DateDay, FiscalCalendar};
    use fgdb::DatabaseKeys;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    use crate::genesis::{BookSpec, create_book};
    use crate::upload::{UploadRequest, upload_document, upload_verified_document};
    use crate::witness_policy::{
        WitnessAnchor, WitnessPolicyActivationRequest, WitnessPolicyRecord,
        activate_witness_policy, witness_policy_proposal,
    };

    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0xa1; 32],
        DatabaseSecurityNamespaceId([0xa2; 32]),
        [0xa3; 32],
    );
    let mut db = runtime
        .block_on(Database::open_memory(&ctx.commit(), keys))
        .unwrap();
    let units = UnitRegistry::with_defaults();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let symbols = SymbolTable::compiled();
    let spec = BookSpec {
        book_id: Id128([0xa4; 16]),
        name: "Integrity Label Monotonicity Test".into(),
        base_unit: units.lookup("USD").unwrap(),
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    runtime
        .block_on(create_book(&mut db, &ctx, &spec, &units, &symbols))
        .unwrap();
    let book = BookContext {
        book_id: spec.book_id,
        calendar,
        units,
        seal_key: SealKey([0xa5; 32]),
        symbols,
    };

    let policy = EvidencePolicy::embedded().unwrap();
    let bank_kind = policy.kind_by_name("BankStatement").unwrap().tag;
    let human_tag = policy.grade_by_name("HumanUpload").unwrap().tag;
    let agent_tag = policy.grade_by_name("AgentUpload").unwrap().tag;
    let signed_tag = policy.grade_by_name("ThirdPartySigned").unwrap().tag;
    let connector_tag = policy.grade_by_name("Connector").unwrap().tag;

    const PUBLISHER_PK: [u8; 32] = [0x43; 32];
    const TRUSTED_PK: [u8; 32] = [0x44; 32];
    const UNTRUSTED_PK: [u8; 32] = [0x45; 32];
    let wp_record = WitnessPolicyRecord::new(
        book.book_id,
        0,
        None,
        0,
        vec![WitnessAnchor::document_signer(
            TRUSTED_PK,
            "bank-signer",
            vec![bank_kind],
            "bank-alpha",
        )],
        None,
        "test trust anchor",
    );
    let wp_proposal = witness_policy_proposal(
        &book,
        VId(1),
        &wp_record,
        DateDay::from_ymd(2026, 3, 1).unwrap(),
        b"wp-prop-0",
        Erasable::seal(
            &"Activate trust anchor".to_string(),
            None,
            &book.seal_key,
            [3; 32],
            [4; 24],
        ),
    )
    .unwrap();
    let cap_prep =
        Capability::new(VId(1), Profile::Human, &[fa_policy::Op::RuleChange], VId(1)).unwrap();
    let cap_a = Capability::new(VId(2), Profile::Human, &[fa_policy::Op::Approve], VId(2)).unwrap();
    let cap_b = Capability::new(VId(3), Profile::Human, &[fa_policy::Op::Approve], VId(3)).unwrap();
    let app_a = runtime
        .block_on(crate::signed_approval::approve(
            &mut db,
            &ctx,
            &book,
            crate::policy::ApprovalRequest {
                capability: cap_a,
                approved_proposal_digest: wp_proposal.proposal_digest().unwrap(),
                role: 1,
            },
            Some(&wp_proposal),
        ))
        .unwrap()
        .unwrap();
    let app_b = runtime
        .block_on(crate::signed_approval::approve(
            &mut db,
            &ctx,
            &book,
            crate::policy::ApprovalRequest {
                capability: cap_b,
                approved_proposal_digest: wp_proposal.proposal_digest().unwrap(),
                role: 1,
            },
            Some(&wp_proposal),
        ))
        .unwrap()
        .unwrap();
    runtime
        .block_on(activate_witness_policy(
            &mut db,
            &ctx,
            &book,
            WitnessPolicyActivationRequest {
                record: wp_record,
                proposal: wp_proposal,
                capability: cap_prep,
                approvals: vec![app_a.approval(), app_b.approval()],
                publisher_public_key: PUBLISHER_PK,
            },
            |_| Ok(()),
        ))
        .unwrap()
        .unwrap();

    // Integrity-label lattice property across all (session_grade, obtained_grade, externally_signed).
    for session in [human_tag, agent_tag] {
        let session_self = self_sourced(&policy, session);
        for grade in &policy.grades {
            let admitted_unsigned = integrity_label_admits(&policy, session, grade.tag, false);
            if admitted_unsigned {
                assert!(
                    grade.intake && (!session_self || grade.self_sourced),
                    "unsigned intake raised integrity: session={session} obtained={}",
                    grade.name
                );
            }
            let admitted_signed = integrity_label_admits(&policy, session, grade.tag, true);
            assert_eq!(
                admitted_signed,
                grade.name == "ThirdPartySigned" || grade.name == "Connector",
                "only ThirdPartySigned and Connector may be admitted via external signature: obtained={}",
                grade.name
            );
            if grade.name == "Connector" {
                assert!(
                    !admitted_unsigned,
                    "Connector must never be admitted unsigned"
                );
                assert!(
                    admitted_signed,
                    "signed Connector transcript is admitted for cryptographic verification (fa-r8zg.25)"
                );
            }
        }
    }

    // Exercise every Profile x intake path x asserted grade on a real book,
    // plus a read-only capability lacking Op::Post.
    let sessions = [
        (
            "agent",
            Capability::new(VId(81), Profile::Agent, &[fa_policy::Op::Post], VId(81)).unwrap(),
            agent_tag,
            true,
        ),
        (
            "human",
            Capability::new(VId(82), Profile::Human, &[fa_policy::Op::Post], VId(82)).unwrap(),
            human_tag,
            true,
        ),
        (
            "system",
            Capability::new(VId(83), Profile::System, &[fa_policy::Op::Post], VId(83)).unwrap(),
            agent_tag,
            true,
        ),
        (
            "read_only",
            Capability::new(VId(84), Profile::Human, &[fa_policy::Op::Read], VId(84)).unwrap(),
            human_tag,
            false,
        ),
    ];
    let mut seq = 0u32;
    for (profile_name, cap, session_grade, can_post) in &sessions {
        let session_self = self_sourced(&policy, *session_grade);
        for asserted in [
            None,
            Some(agent_tag),
            Some(human_tag),
            Some(connector_tag),
            Some(signed_tag),
        ] {
            seq += 1;
            let bytes = format!("upload-doc-{profile_name}-{seq}").into_bytes();
            if let Ok(added) = runtime
                .block_on(upload_document(
                    &mut db,
                    &ctx,
                    &book,
                    cap,
                    UploadRequest {
                        kind: bank_kind,
                        mime: "text/plain".into(),
                        bytes: bytes.clone(),
                        asserted_grade: asserted,
                    },
                ))
                .unwrap()
            {
                assert!(
                    !session_self || self_sourced(&policy, added.grade),
                    "upload_document raised {profile_name} grade to {}",
                    added.grade
                );
            }

            // Connector transcript proof: must NEVER succeed for any profile or assertion.
            seq += 1;
            let cbytes = format!("conn-doc-{profile_name}-{seq}").into_bytes();
            let ccommit = doc_commit(bank_kind, &cbytes);
            let transcript = b"batch=prop".to_vec();
            let cdigest =
                connector_transcript_digest(book.book_id, "fa-import", "1", &ccommit, &transcript);
            let conn_res = runtime
                .block_on(upload_verified_document(
                    &mut db,
                    &ctx,
                    &book,
                    cap,
                    UploadRequest {
                        kind: bank_kind,
                        mime: "text/plain".into(),
                        bytes: cbytes,
                        asserted_grade: asserted,
                    },
                    &DocumentProvenanceProof::Connector(ConnectorTranscriptProof {
                        connector_name: "fa-import".into(),
                        connector_version: "1".into(),
                        transcript,
                        transcript_digest: cdigest,
                    }),
                    &TestEd25519Verifier,
                ))
                .unwrap();
            assert!(
                conn_res.is_err(),
                "Connector proof must fail closed for {profile_name} asserted={asserted:?}"
            );

            // Untrusted ThirdPartySigned proof: must NEVER succeed.
            seq += 1;
            let ubytes = format!("untrusted-sig-{profile_name}-{seq}").into_bytes();
            let ucommit = doc_commit(bank_kind, &ubytes);
            let umsg = document_signature_message(book.book_id, &ucommit);
            let untrusted_res = runtime
                .block_on(upload_verified_document(
                    &mut db,
                    &ctx,
                    &book,
                    cap,
                    UploadRequest {
                        kind: bank_kind,
                        mime: "text/plain".into(),
                        bytes: ubytes,
                        asserted_grade: asserted,
                    },
                    &DocumentProvenanceProof::ThirdPartySigned(ThirdPartySignatureProof {
                        public_key: UNTRUSTED_PK,
                        signature: test_sign(&UNTRUSTED_PK, &umsg),
                        signer_party: Some("bank-alpha".into()),
                    }),
                    &TestEd25519Verifier,
                ))
                .unwrap();
            assert!(
                untrusted_res.is_err(),
                "untrusted signature must fail closed for {profile_name} asserted={asserted:?}"
            );
        }

        // Valid external signature from TrustAnchorSet endorses sessions with Op::Post
        // (and fails closed when Op::Post is absent).
        seq += 1;
        let sbytes = format!("trusted-sig-{profile_name}-{seq}").into_bytes();
        let scommit = doc_commit(bank_kind, &sbytes);
        let smsg = document_signature_message(book.book_id, &scommit);
        let signed_res = runtime
            .block_on(upload_verified_document(
                &mut db,
                &ctx,
                &book,
                cap,
                UploadRequest {
                    kind: bank_kind,
                    mime: "text/plain".into(),
                    bytes: sbytes,
                    asserted_grade: None,
                },
                &DocumentProvenanceProof::ThirdPartySigned(ThirdPartySignatureProof {
                    public_key: TRUSTED_PK,
                    signature: test_sign(&TRUSTED_PK, &smsg),
                    signer_party: Some("bank-alpha".into()),
                }),
                &TestEd25519Verifier,
            ))
            .unwrap();
        if !*can_post {
            assert!(signed_res.is_err(), "{profile_name} capability lacks Post");
        } else {
            let added = signed_res.expect("valid external signature endorses upload");
            assert_eq!(added.grade, signed_tag);
            assert!(!self_sourced(&policy, added.grade));
        }
    }
}

/// Acceptance test for `fa-r8zg.22`: a `checkpoint_witness` key enrolled in a
/// v1/v2 WitnessPolicy can NEVER grade a document `ThirdPartySigned`; cross-domain
/// checkpoint signatures never verify as document signatures; a `document_signer`
/// key is scoped strictly to its kind and party; and rotating a key out preserves
/// previously graded documents while refusing new intakes by the retired key.
#[cfg(test)]
#[test]
fn checkpoint_witness_key_cannot_grade_a_document_third_party_signed() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_model::{Erasable, Id128, Oid, SealKey, SymbolTable};
    use fa_money::UnitRegistry;
    use fa_policy::{Capability, Profile};
    use fa_time::{DateDay, FiscalCalendar};
    use fgdb::DatabaseKeys;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    use crate::genesis::{BookSpec, create_book};
    use crate::upload::{UploadRequest, upload_verified_document};
    use crate::witness_policy::{
        WitnessAnchor, WitnessPolicyActivationRequest, WitnessPolicyRecord,
        activate_witness_policy, witness_policy_proposal,
    };

    const PREPARER: VId = VId(401);
    const APPROVER_A: VId = VId(402);
    const APPROVER_B: VId = VId(403);
    const AGENT: VId = VId(404);
    const PUBLISHER_PK: [u8; 32] = [0x90; 32];
    const WITNESS_PK: [u8; 32] = [0x91; 32];
    const BANK_A_PK: [u8; 32] = [0x92; 32];
    const CONNECTOR_PK: [u8; 32] = [0x93; 32];

    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0xb1; 32],
        DatabaseSecurityNamespaceId([0xb2; 32]),
        [0xb3; 32],
    );
    let mut db = runtime
        .block_on(Database::open_memory(&ctx.commit(), keys))
        .unwrap();
    let units = UnitRegistry::with_defaults();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let symbols = SymbolTable::compiled();
    let spec = BookSpec {
        book_id: Id128([0xb4; 16]),
        name: "Key purpose separation book".into(),
        base_unit: units.lookup("USD").unwrap(),
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    runtime
        .block_on(create_book(&mut db, &ctx, &spec, &units, &symbols))
        .unwrap();
    let book = BookContext {
        book_id: spec.book_id,
        calendar,
        units,
        seal_key: SealKey([0xb5; 32]),
        symbols,
    };

    let policy = EvidencePolicy::embedded().unwrap();
    let bank_kind = policy.kind_by_name("BankStatement").unwrap().tag;
    let invoice_kind = policy.kind_by_name("Invoice").unwrap().tag;
    let signed_tag = policy.grade_by_name("ThirdPartySigned").unwrap().tag;

    let cap_prep = Capability::new(
        PREPARER,
        Profile::Human,
        &[fa_policy::Op::RuleChange],
        PREPARER,
    )
    .unwrap();
    let cap_a = Capability::new(
        APPROVER_A,
        Profile::Human,
        &[fa_policy::Op::Approve],
        APPROVER_A,
    )
    .unwrap();
    let cap_b = Capability::new(
        APPROVER_B,
        Profile::Human,
        &[fa_policy::Op::Approve],
        APPROVER_B,
    )
    .unwrap();
    let agent_cap = Capability::new(AGENT, Profile::Agent, &[fa_policy::Op::Post], AGENT).unwrap();

    let activate = |db: &mut Database<fgdb::MemVfs>, rec: WitnessPolicyRecord, key: &[u8]| {
        let proposal = witness_policy_proposal(
            &book,
            PREPARER,
            &rec,
            DateDay::from_ymd(2026, 3, 1).unwrap(),
            key,
            Erasable::seal(
                &format!("Activate witness policy gen {}", rec.generation),
                None,
                &book.seal_key,
                [5; 32],
                [6; 24],
            ),
        )
        .unwrap();
        let app_a = runtime
            .block_on(crate::signed_approval::approve(
                db,
                &ctx,
                &book,
                crate::policy::ApprovalRequest {
                    capability: cap_a.clone(),
                    approved_proposal_digest: proposal.proposal_digest().unwrap(),
                    role: 1,
                },
                Some(&proposal),
            ))
            .unwrap()
            .unwrap();
        let app_b = runtime
            .block_on(crate::signed_approval::approve(
                db,
                &ctx,
                &book,
                crate::policy::ApprovalRequest {
                    capability: cap_b.clone(),
                    approved_proposal_digest: proposal.proposal_digest().unwrap(),
                    role: 1,
                },
                Some(&proposal),
            ))
            .unwrap()
            .unwrap();
        runtime
            .block_on(activate_witness_policy(
                db,
                &ctx,
                &book,
                WitnessPolicyActivationRequest {
                    record: rec,
                    proposal,
                    capability: cap_prep.clone(),
                    approvals: vec![app_a.approval(), app_b.approval()],
                    publisher_public_key: PUBLISHER_PK,
                },
                |_| Ok(()),
            ))
            .unwrap()
            .unwrap()
    };

    // Gen 0 (v1): enroll WITNESS_PK strictly as a checkpoint_witness.
    let gen0 = activate(
        &mut db,
        WitnessPolicyRecord::new(
            book.book_id,
            0,
            None,
            1,
            vec![WitnessAnchor::new(WITNESS_PK, "audit-cosigner")],
            None,
            "Audit firm checkpoint witness only",
        ),
        b"kp-gen-0",
    );

    let stmt_bytes = b"date,amount\n2026-03-10,500.00\n".to_vec();
    let stmt_commit = doc_commit(bank_kind, &stmt_bytes);
    let doc_msg = document_signature_message(book.book_id, &stmt_commit);

    // 1. Planted negative: checkpoint_witness key signing a bank statement MUST fail closed.
    let before = db.frontier().unwrap();
    let err_witness = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: stmt_bytes.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::ThirdPartySigned(ThirdPartySignatureProof {
                public_key: WITNESS_PK,
                signature: test_sign(&WITNESS_PK, &doc_msg),
                signer_party: Some("audit-cosigner".into()),
            }),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (err_witness.code, err_witness.exit),
        (code::GRADE_UNVERIFIED, exit::REFUSAL)
    );
    assert!(
        err_witness.message.contains("document_signer"),
        "{}",
        err_witness.message
    );
    assert_eq!(db.frontier().unwrap(), before);

    // 2. Gen 1 (v2): dual-control rotation adds BANK_A_PK as document_signer
    //    for (BankStatement, "bank-alpha") and CONNECTOR_PK as connector.
    let gen1 = activate(
        &mut db,
        WitnessPolicyRecord::new(
            book.book_id,
            1,
            Some(Oid(gen0.policy_digest)),
            1,
            vec![
                WitnessAnchor::new(WITNESS_PK, "audit-cosigner"),
                WitnessAnchor::document_signer(
                    BANK_A_PK,
                    "bank-alpha-signer",
                    vec![bank_kind],
                    "bank-alpha",
                ),
                WitnessAnchor::connector(CONNECTOR_PK, "bank-feed-connector"),
            ],
            None,
            "Enroll bank-alpha document signer and connector separately from checkpoint witness",
        ),
        b"kp-gen-1",
    );

    // 3. Planted negative: distinct signed-message domains. A checkpoint-domain
    //    signature by BANK_A_PK over `fa:checkpoint-signature:v1 || stmt_commit`
    //    MUST NOT verify as a document signature.
    let mut checkpoint_domain_msg = b"fa:checkpoint-signature:v1".to_vec();
    checkpoint_domain_msg.extend_from_slice(&stmt_commit);
    assert_ne!(checkpoint_domain_msg, doc_msg);
    let err_cross_domain = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: stmt_bytes.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::ThirdPartySigned(ThirdPartySignatureProof {
                public_key: BANK_A_PK,
                signature: test_sign(&BANK_A_PK, &checkpoint_domain_msg),
                signer_party: Some("bank-alpha".into()),
            }),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err_cross_domain.code, code::GRADE_UNVERIFIED);

    // 4. Planted negatives: connector key, wrong document kind, wrong party, missing party.
    let err_connector = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: stmt_bytes.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::ThirdPartySigned(ThirdPartySignatureProof {
                public_key: CONNECTOR_PK,
                signature: test_sign(&CONNECTOR_PK, &doc_msg),
                signer_party: Some("bank-alpha".into()),
            }),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err_connector.code, code::GRADE_UNVERIFIED);

    let inv_commit = doc_commit(invoice_kind, &stmt_bytes);
    let inv_msg = document_signature_message(book.book_id, &inv_commit);
    let err_wrong_kind = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: invoice_kind,
                mime: "text/csv".into(),
                bytes: stmt_bytes.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::ThirdPartySigned(ThirdPartySignatureProof {
                public_key: BANK_A_PK,
                signature: test_sign(&BANK_A_PK, &inv_msg),
                signer_party: Some("bank-alpha".into()),
            }),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err_wrong_kind.code, code::GRADE_UNVERIFIED);

    let err_wrong_party = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: stmt_bytes.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::ThirdPartySigned(ThirdPartySignatureProof {
                public_key: BANK_A_PK,
                signature: test_sign(&BANK_A_PK, &doc_msg),
                signer_party: Some("bank-beta".into()),
            }),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err_wrong_party.code, code::GRADE_UNVERIFIED);
    assert!(
        err_wrong_party.message.contains("bank-alpha")
            && err_wrong_party.message.contains("bank-beta"),
        "{}",
        err_wrong_party.message
    );

    // 5. Positive: matching BANK_A_PK + BankStatement + bank-alpha grades ThirdPartySigned.
    let graded = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: stmt_bytes,
                asserted_grade: Some(signed_tag),
            },
            &DocumentProvenanceProof::ThirdPartySigned(ThirdPartySignatureProof {
                public_key: BANK_A_PK,
                signature: test_sign(&BANK_A_PK, &doc_msg),
                signer_party: Some("bank-alpha".into()),
            }),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(graded.grade, signed_tag);

    // 6. Rotate BANK_A_PK out in Gen 2: already-graded document keeps its
    //    ThirdPartySigned grade, while a new document signed by BANK_A_PK fails closed.
    activate(
        &mut db,
        WitnessPolicyRecord::new(
            book.book_id,
            2,
            Some(Oid(gen1.policy_digest)),
            1,
            vec![WitnessAnchor::new(WITNESS_PK, "audit-cosigner")],
            None,
            "Retire bank-alpha signing key",
        ),
        b"kp-gen-2",
    );
    let stored = read_document(&db, &graded.oid).unwrap().unwrap().unwrap();
    assert_eq!(
        stored.grade, signed_tag,
        "previously graded document must keep its recorded ThirdPartySigned grade after rotation"
    );

    let after_bytes = b"date,amount\n2026-03-11,900.00\n".to_vec();
    let after_commit = doc_commit(bank_kind, &after_bytes);
    let after_msg = document_signature_message(book.book_id, &after_commit);
    let err_retired = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: after_bytes,
                asserted_grade: None,
            },
            &DocumentProvenanceProof::ThirdPartySigned(ThirdPartySignatureProof {
                public_key: BANK_A_PK,
                signature: test_sign(&BANK_A_PK, &after_msg),
                signer_party: Some("bank-alpha".into()),
            }),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err_retired.code, code::GRADE_UNVERIFIED);
}

/// Acceptance test (`fa-r8zg.25`): an Ed25519-signed connector transcript from
/// an active scoped `connector` anchor in `TrustAnchorSet` grants the
/// `Connector` provenance grade, lets an agent cite the statement without a
/// human `Reviewed` attestation, supports exact idempotent retry without
/// false replay refusal, explains its epistemic boundary honestly, and never
/// launders an earlier `AgentUpload` into `Connector`.
#[cfg(test)]
#[test]
fn signed_connector_transcript_grants_the_connector_grade() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_model::{Erasable, SealKey, SymbolTable};
    use fa_money::UnitRegistry;
    use fa_policy::{Capability, Profile};
    use fa_registry::reason_codes::ReasonCodes;
    use fa_time::{DateDay, FiscalCalendar};
    use fgdb::DatabaseKeys;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    use crate::genesis::{BookSpec, create_book};
    use crate::upload::{UploadRequest, upload_document, upload_verified_document};
    use crate::witness_policy::{
        ConnectorKeyScope, WitnessAnchor, WitnessPolicyActivationRequest, WitnessPolicyRecord,
        activate_witness_policy, witness_policy_proposal,
    };

    const PREPARER: VId = VId(501);
    const APPROVER_A: VId = VId(502);
    const APPROVER_B: VId = VId(503);
    const AGENT: VId = VId(504);
    const PUBLISHER_PK: [u8; 32] = [0x19; 32];
    const WITNESS_PK: [u8; 32] = [0x2a; 32];
    const CONNECTOR_PK: [u8; 32] = [0x3b; 32];

    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0x91; 32],
        DatabaseSecurityNamespaceId([0x92; 32]),
        [0x93; 32],
    );
    let mut db = runtime
        .block_on(Database::open_memory(&ctx.commit(), keys))
        .unwrap();
    let units = UnitRegistry::with_defaults();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let symbols = SymbolTable::compiled();
    let spec = BookSpec {
        book_id: Id128([0x94; 16]),
        name: "Signed Connector Transcript Test".into(),
        base_unit: units.lookup("USD").unwrap(),
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    runtime
        .block_on(create_book(&mut db, &ctx, &spec, &units, &symbols))
        .unwrap();
    let book = BookContext {
        book_id: spec.book_id,
        calendar,
        units,
        seal_key: SealKey([0x95; 32]),
        symbols,
    };

    let policy = EvidencePolicy::embedded().unwrap();
    let reasons = ReasonCodes::embedded().unwrap();
    let bank_kind = policy.kind_by_name("BankStatement").unwrap().tag;
    let connector_tag = policy.grade_by_name("Connector").unwrap().tag;
    let agent_tag = policy.grade_by_name("AgentUpload").unwrap().tag;

    let human_prep = Capability::new(
        PREPARER,
        Profile::Human,
        &[fa_policy::Op::RuleChange],
        PREPARER,
    )
    .unwrap();
    let human_a = Capability::new(
        APPROVER_A,
        Profile::Human,
        &[fa_policy::Op::Approve],
        APPROVER_A,
    )
    .unwrap();
    let human_b = Capability::new(
        APPROVER_B,
        Profile::Human,
        &[fa_policy::Op::Approve],
        APPROVER_B,
    )
    .unwrap();
    let agent_cap = Capability::new(AGENT, Profile::Agent, &[fa_policy::Op::Post], AGENT).unwrap();

    // Enroll a scoped `connector` key in TrustAnchorSet under dual Human control.
    let scope = ConnectorKeyScope::new(
        "fa-import",
        vec![bank_kind],
        vec!["acme-bank".into()],
        vec!["1010".into()],
    );
    let wp = WitnessPolicyRecord::new(
        book.book_id,
        0,
        None,
        1,
        vec![
            WitnessAnchor::new(WITNESS_PK, "audit-witness"),
            WitnessAnchor::scoped_connector(CONNECTOR_PK, "acme-bank-feed", scope),
        ],
        None,
        "Enroll scoped connector key for acme-bank feed",
    );
    assert_eq!(
        wp.wire_version(),
        crate::witness_policy::WITNESS_POLICY_VERSION_V3
    );
    let proposal = witness_policy_proposal(
        &book,
        PREPARER,
        &wp,
        DateDay::from_ymd(2026, 3, 1).unwrap(),
        b"wp-conn-0",
        Erasable::seal(
            &"Enroll acme-bank connector".to_string(),
            None,
            &book.seal_key,
            [7; 32],
            [8; 24],
        ),
    )
    .unwrap();
    let digest = proposal.proposal_digest().unwrap();
    let app_a = runtime
        .block_on(crate::signed_approval::approve(
            &mut db,
            &ctx,
            &book,
            crate::policy::ApprovalRequest {
                capability: human_a,
                approved_proposal_digest: digest,
                role: 1,
            },
            Some(&proposal),
        ))
        .unwrap()
        .unwrap();
    let app_b = runtime
        .block_on(crate::signed_approval::approve(
            &mut db,
            &ctx,
            &book,
            crate::policy::ApprovalRequest {
                capability: human_b,
                approved_proposal_digest: digest,
                role: 1,
            },
            Some(&proposal),
        ))
        .unwrap()
        .unwrap();
    runtime
        .block_on(activate_witness_policy(
            &mut db,
            &ctx,
            &book,
            WitnessPolicyActivationRequest {
                record: wp,
                proposal,
                capability: human_prep,
                approvals: vec![app_a.approval(), app_b.approval()],
                publisher_public_key: PUBLISHER_PK,
            },
            |_| Ok(()),
        ))
        .unwrap()
        .unwrap();

    // Sign a bank statement retrieval transcript with CONNECTOR_PK.
    let stmt_bytes = b"date,desc,amount\n2026-03-15,WIRE ACME,1500.00\n".to_vec();
    let commit = doc_commit(bank_kind, &stmt_bytes);
    let transcript = b"GET /statements/2026-03 -> 200 OK sha256=ok".to_vec();
    let td = connector_transcript_digest(book.book_id, "fa-import", "1", &commit, &transcript);
    let retrieval_ts: i64 = 1_773_576_000;
    let seq: u64 = 1;
    let msg = connector_transcript_signature_message(
        book.book_id,
        "fa-import",
        "1",
        bank_kind,
        "acme-bank",
        "1010",
        &commit,
        &td,
        retrieval_ts,
        seq,
    );
    let proof = DocumentProvenanceProof::SignedConnector(SignedConnectorTranscriptProof {
        connector_name: "fa-import".into(),
        connector_version: "1".into(),
        public_key: CONNECTOR_PK,
        transcript,
        transcript_digest: td,
        retrieval_time_unix_secs: retrieval_ts,
        connector_sequence: seq,
        party: "acme-bank".into(),
        account_code: "1010".into(),
        signature: test_sign(&CONNECTOR_PK, &msg),
    });

    // 1. Agent session uploads with the signed connector proof -> Connector grade!
    let added = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: stmt_bytes.clone(),
                asserted_grade: Some(connector_tag),
            },
            &proof,
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(added.grade, connector_tag);
    assert!(!added.already_recorded);

    // 2. Connector-graded evidence satisfies Original evidence minimum WITHOUT
    //    any human Reviewed attestation.
    let cited = CitedDocument {
        vid: added.vid,
        oid: added.oid,
        kind: added.kind,
        grade: added.grade,
        uploader: AGENT,
        review: None,
    };
    check_minimum(&policy, &reasons, "Original", &[cited], None)
        .expect("Connector-graded bank statement must be citable without human review");

    // 3. Exact idempotent retry of the same upload returns already_recorded = true,
    //    not a replay refusal.
    let retried = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: stmt_bytes,
                asserted_grade: Some(connector_tag),
            },
            &proof,
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap();
    assert!(retried.already_recorded);
    assert_eq!(retried.grade, connector_tag);
    assert_eq!(retried.oid, added.oid);

    // 4. Stored attestation reproduces exact metadata and honest epistemic statement.
    let att = read_connector_attestation(&db, book.book_id, &commit)
        .unwrap()
        .expect("connector attestation must be stored for bundle and explain");
    assert_eq!(att.connector_sequence, 1);
    assert_eq!(att.party, "acme-bank");
    assert_eq!(att.account_code, "1010");
    let explanation = att.explanation();
    assert!(
        explanation.contains("vouched for these bytes")
            && explanation.contains("does not prove that the remote system was honest"),
        "{explanation}"
    );

    // 5. Anti-laundering: bytes already uploaded as AgentUpload retain AgentUpload
    //    even if a valid signed connector proof arrives later.
    let prior_bytes = b"date,desc,amount\n2026-03-16,AGENT FIRST,250.00\n".to_vec();
    let first = runtime
        .block_on(upload_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: prior_bytes.clone(),
                asserted_grade: None,
            },
        ))
        .unwrap()
        .unwrap();
    assert_eq!(first.grade, agent_tag);
    let prior_commit = doc_commit(bank_kind, &prior_bytes);
    let prior_tr = b"GET /statements/2026-03-16 -> 200 OK".to_vec();
    let prior_td =
        connector_transcript_digest(book.book_id, "fa-import", "1", &prior_commit, &prior_tr);
    let prior_msg = connector_transcript_signature_message(
        book.book_id,
        "fa-import",
        "1",
        bank_kind,
        "acme-bank",
        "1010",
        &prior_commit,
        &prior_td,
        retrieval_ts + 60,
        2,
    );
    let launder = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: prior_bytes,
                asserted_grade: None,
            },
            &DocumentProvenanceProof::SignedConnector(SignedConnectorTranscriptProof {
                connector_name: "fa-import".into(),
                connector_version: "1".into(),
                public_key: CONNECTOR_PK,
                transcript: prior_tr,
                transcript_digest: prior_td,
                retrieval_time_unix_secs: retrieval_ts + 60,
                connector_sequence: 2,
                party: "acme-bank".into(),
                account_code: "1010".into(),
                signature: test_sign(&CONNECTOR_PK, &prior_msg),
            }),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap();
    assert!(launder.already_recorded);
    assert_eq!(
        launder.grade, agent_tag,
        "existing AgentUpload must never be upgraded to Connector"
    );
}

/// Acceptance test (`fa-r8zg.25`): every planted negative — wrong key, wrong
/// key purpose (`checkpoint_witness` or `document_signer`), another book's
/// signature, replayed sequence number, 1-byte transcript alteration, and
/// out-of-scope document kind, party, account, or unregistered connector — is
/// refused with `FA-REF-084` and leaves the book frontier unchanged.
#[cfg(test)]
#[test]
fn connector_transcript_replay_and_scope_violations_are_refused() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_model::{Erasable, SealKey, SymbolTable};
    use fa_money::UnitRegistry;
    use fa_policy::{Capability, Profile};
    use fa_time::{DateDay, FiscalCalendar};
    use fgdb::DatabaseKeys;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    use crate::genesis::{BookSpec, create_book};
    use crate::upload::{UploadRequest, upload_verified_document};
    use crate::witness_policy::{
        ConnectorKeyScope, WitnessAnchor, WitnessPolicyActivationRequest, WitnessPolicyRecord,
        activate_witness_policy, witness_policy_proposal,
    };

    const PREPARER: VId = VId(601);
    const APPROVER_A: VId = VId(602);
    const APPROVER_B: VId = VId(603);
    const AGENT: VId = VId(604);
    const PUBLISHER_PK: [u8; 32] = [0x1a; 32];
    const WITNESS_PK: [u8; 32] = [0x2b; 32];
    const DOC_SIGNER_PK: [u8; 32] = [0x3c; 32];
    const CONNECTOR_PK: [u8; 32] = [0x4d; 32];
    const UNKNOWN_PK: [u8; 32] = [0x5e; 32];

    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0xa1; 32],
        DatabaseSecurityNamespaceId([0xa2; 32]),
        [0xa3; 32],
    );
    let mut db = runtime
        .block_on(Database::open_memory(&ctx.commit(), keys))
        .unwrap();
    let units = UnitRegistry::with_defaults();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let symbols = SymbolTable::compiled();
    let spec = BookSpec {
        book_id: Id128([0xa4; 16]),
        name: "Connector Replay and Scope Negatives".into(),
        base_unit: units.lookup("USD").unwrap(),
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    runtime
        .block_on(create_book(&mut db, &ctx, &spec, &units, &symbols))
        .unwrap();
    let book = BookContext {
        book_id: spec.book_id,
        calendar,
        units,
        seal_key: SealKey([0xa5; 32]),
        symbols,
    };

    let policy = EvidencePolicy::embedded().unwrap();
    let bank_kind = policy.kind_by_name("BankStatement").unwrap().tag;
    let invoice_kind = policy.kind_by_name("Invoice").unwrap().tag;

    let human_prep = Capability::new(
        PREPARER,
        Profile::Human,
        &[fa_policy::Op::RuleChange],
        PREPARER,
    )
    .unwrap();
    let human_a = Capability::new(
        APPROVER_A,
        Profile::Human,
        &[fa_policy::Op::Approve],
        APPROVER_A,
    )
    .unwrap();
    let human_b = Capability::new(
        APPROVER_B,
        Profile::Human,
        &[fa_policy::Op::Approve],
        APPROVER_B,
    )
    .unwrap();
    let agent_cap = Capability::new(AGENT, Profile::Agent, &[fa_policy::Op::Post], AGENT).unwrap();

    let scope = ConnectorKeyScope::new(
        "fa-import",
        vec![bank_kind],
        vec!["acme-bank".into()],
        vec!["1010".into()],
    );
    let wp = WitnessPolicyRecord::new(
        book.book_id,
        0,
        None,
        1,
        vec![
            WitnessAnchor::new(WITNESS_PK, "audit-witness"),
            WitnessAnchor::document_signer(
                DOC_SIGNER_PK,
                "bank-signer",
                vec![bank_kind],
                "acme-bank",
            ),
            WitnessAnchor::scoped_connector(CONNECTOR_PK, "acme-connector", scope),
        ],
        None,
        "Enroll separate witness, document_signer, and scoped connector keys",
    );
    let proposal = witness_policy_proposal(
        &book,
        PREPARER,
        &wp,
        DateDay::from_ymd(2026, 3, 1).unwrap(),
        b"wp-neg-0",
        Erasable::seal(
            &"Enroll keys".to_string(),
            None,
            &book.seal_key,
            [9; 32],
            [10; 24],
        ),
    )
    .unwrap();
    let digest = proposal.proposal_digest().unwrap();
    let app_a = runtime
        .block_on(crate::signed_approval::approve(
            &mut db,
            &ctx,
            &book,
            crate::policy::ApprovalRequest {
                capability: human_a,
                approved_proposal_digest: digest,
                role: 1,
            },
            Some(&proposal),
        ))
        .unwrap()
        .unwrap();
    let app_b = runtime
        .block_on(crate::signed_approval::approve(
            &mut db,
            &ctx,
            &book,
            crate::policy::ApprovalRequest {
                capability: human_b,
                approved_proposal_digest: digest,
                role: 1,
            },
            Some(&proposal),
        ))
        .unwrap()
        .unwrap();
    runtime
        .block_on(activate_witness_policy(
            &mut db,
            &ctx,
            &book,
            WitnessPolicyActivationRequest {
                record: wp,
                proposal,
                capability: human_prep,
                approvals: vec![app_a.approval(), app_b.approval()],
                publisher_public_key: PUBLISHER_PK,
            },
            |_| Ok(()),
        ))
        .unwrap()
        .unwrap();

    #[allow(clippy::too_many_arguments)]
    let make_proof = |sign_book: Id128,
                      pk: [u8; 32],
                      name: &str,
                      ver: &str,
                      kind: u8,
                      party: &str,
                      acct: &str,
                      bytes: &[u8],
                      transcript: Vec<u8>,
                      ts: i64,
                      seq: u64| {
        let commit = doc_commit(kind, bytes);
        let td = connector_transcript_digest(sign_book, name, ver, &commit, &transcript);
        let msg = connector_transcript_signature_message(
            sign_book, name, ver, kind, party, acct, &commit, &td, ts, seq,
        );
        SignedConnectorTranscriptProof {
            connector_name: name.into(),
            connector_version: ver.into(),
            public_key: pk,
            transcript,
            transcript_digest: td,
            retrieval_time_unix_secs: ts,
            connector_sequence: seq,
            party: party.into(),
            account_code: acct.into(),
            signature: test_sign(&pk, &msg),
        }
    };

    // Baseline valid upload at seq 1 so we can test replay against it.
    let doc1 = b"date,amount\n2026-03-01,100.00\n".to_vec();
    let p1 = make_proof(
        book.book_id,
        CONNECTOR_PK,
        "fa-import",
        "1",
        bank_kind,
        "acme-bank",
        "1010",
        &doc1,
        b"transcript-seq-1".to_vec(),
        1_773_000_001,
        1,
    );
    runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: doc1,
                asserted_grade: None,
            },
            &DocumentProvenanceProof::SignedConnector(p1),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap();

    let frontier_before = db.frontier().unwrap();
    let doc2 = b"date,amount\n2026-03-02,200.00\n".to_vec();

    // 1. Wrong key (unknown key not in TrustAnchorSet).
    let wrong_key = make_proof(
        book.book_id,
        UNKNOWN_PK,
        "fa-import",
        "1",
        bank_kind,
        "acme-bank",
        "1010",
        &doc2,
        b"tr-wrong-key".to_vec(),
        1_773_000_002,
        2,
    );
    let err = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: doc2.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::SignedConnector(wrong_key),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code, code::GRADE_UNVERIFIED);

    // 2. Wrong purpose: checkpoint_witness and document_signer keys cannot mint Connector.
    for (pk, label) in [(WITNESS_PK, "witness"), (DOC_SIGNER_PK, "doc_signer")] {
        let wrong_purpose = make_proof(
            book.book_id,
            pk,
            "fa-import",
            "1",
            bank_kind,
            "acme-bank",
            "1010",
            &doc2,
            format!("tr-wrong-purpose-{label}").into_bytes(),
            1_773_000_003,
            3,
        );
        let err = runtime
            .block_on(upload_verified_document(
                &mut db,
                &ctx,
                &book,
                &agent_cap,
                UploadRequest {
                    kind: bank_kind,
                    mime: "text/csv".into(),
                    bytes: doc2.clone(),
                    asserted_grade: None,
                },
                &DocumentProvenanceProof::SignedConnector(wrong_purpose),
                &TestEd25519Verifier,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code, code::GRADE_UNVERIFIED);
        assert!(
            err.message.contains("connector purpose"),
            "{label}: {}",
            err.message
        );
    }

    // 3. Another book's signature.
    let other_book = make_proof(
        Id128([0xff; 16]),
        CONNECTOR_PK,
        "fa-import",
        "1",
        bank_kind,
        "acme-bank",
        "1010",
        &doc2,
        b"tr-other-book".to_vec(),
        1_773_000_004,
        4,
    );
    let err = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: doc2.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::SignedConnector(other_book),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code, code::GRADE_UNVERIFIED);

    // 4. Replayed sequence number (seq 1 reused on doc2).
    let replay = make_proof(
        book.book_id,
        CONNECTOR_PK,
        "fa-import",
        "1",
        bank_kind,
        "acme-bank",
        "1010",
        &doc2,
        b"tr-replay-seq-1".to_vec(),
        1_773_000_005,
        1,
    );
    let err = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: doc2.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::SignedConnector(replay),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code, code::GRADE_UNVERIFIED);
    assert!(err.message.contains("replay"), "{}", err.message);

    // 5. Transcript altered by one byte after signing.
    let mut tampered = make_proof(
        book.book_id,
        CONNECTOR_PK,
        "fa-import",
        "1",
        bank_kind,
        "acme-bank",
        "1010",
        &doc2,
        b"tr-original-bytes".to_vec(),
        1_773_000_006,
        6,
    );
    tampered.transcript[0] ^= 0x01;
    let err = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: doc2.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::SignedConnector(tampered),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code, code::GRADE_UNVERIFIED);
    assert!(err.message.contains("transcript digest"), "{}", err.message);

    // 6a. Document kind outside connector scope (Invoice vs [BankStatement]).
    let bad_kind = make_proof(
        book.book_id,
        CONNECTOR_PK,
        "fa-import",
        "1",
        invoice_kind,
        "acme-bank",
        "1010",
        &doc2,
        b"tr-bad-kind".to_vec(),
        1_773_000_007,
        7,
    );
    let err = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: invoice_kind,
                mime: "text/csv".into(),
                bytes: doc2.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::SignedConnector(bad_kind),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code, code::GRADE_UNVERIFIED);
    assert!(err.message.contains("document kind"), "{}", err.message);

    // 6b. Party outside connector scope.
    let bad_party = make_proof(
        book.book_id,
        CONNECTOR_PK,
        "fa-import",
        "1",
        bank_kind,
        "other-bank",
        "1010",
        &doc2,
        b"tr-bad-party".to_vec(),
        1_773_000_008,
        8,
    );
    let err = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: doc2.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::SignedConnector(bad_party),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code, code::GRADE_UNVERIFIED);
    assert!(err.message.contains("party"), "{}", err.message);

    // 6c. Account outside connector scope.
    let bad_acct = make_proof(
        book.book_id,
        CONNECTOR_PK,
        "fa-import",
        "1",
        bank_kind,
        "acme-bank",
        "9999",
        &doc2,
        b"tr-bad-acct".to_vec(),
        1_773_000_009,
        9,
    );
    let err = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: doc2.clone(),
                asserted_grade: None,
            },
            &DocumentProvenanceProof::SignedConnector(bad_acct),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code, code::GRADE_UNVERIFIED);
    assert!(err.message.contains("account"), "{}", err.message);

    // 6d. Unregistered connector name/version.
    let bad_conn = make_proof(
        book.book_id,
        CONNECTOR_PK,
        "shadow-bank-feed",
        "1",
        bank_kind,
        "acme-bank",
        "1010",
        &doc2,
        b"tr-bad-conn".to_vec(),
        1_773_000_010,
        10,
    );
    let err = runtime
        .block_on(upload_verified_document(
            &mut db,
            &ctx,
            &book,
            &agent_cap,
            UploadRequest {
                kind: bank_kind,
                mime: "text/csv".into(),
                bytes: doc2,
                asserted_grade: None,
            },
            &DocumentProvenanceProof::SignedConnector(bad_conn),
            &TestEd25519Verifier,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code, code::GRADE_UNVERIFIED);
    assert!(
        err.message.contains("intake_sources.toml"),
        "{}",
        err.message
    );

    // Every refusal left the book frontier untouched.
    assert_eq!(
        db.frontier().unwrap(),
        frontier_before,
        "refused connector uploads must commit nothing"
    );
}
