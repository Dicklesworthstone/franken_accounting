//! Evidence bundles (`.fab`; plan §13.2, Appendix A `Bundle` and
//! `ProductionReceipt`), on the verifier's side.
//!
//! ```text
//! bundle   = bytes("fa:bundle:v1") ‖ format_major u16 ‖ format_minor u16
//!          ‖ manifest ‖ bytes(TransparencyCheckpoint) ‖ completeness proof
//!          ‖ list(entry) ‖ list(balance)
//!          ‖ [format 1.1/1.2: list(bytes(approval record)) ‖ list(key leaf)]
//!          ‖ [format 1.6: 1.5's sections, then list(withheld document_oid [32]),
//!             strictly ascending ‖ list(recording leaf)]
//!          ‖ bytes(manifest_md)
//! manifest = book_id [16] ‖ branch_id [16] ‖ through_seq u64 ‖ leaf_count u64
//!          ‖ checkpoint_oid [32]
//!          ‖ scope:        1 Prefix
//!                        | 2 Account  account u128 ‖ from i32 ‖ to i32
//!                        | 3 Entries  list(leaf_index u64), strictly ascending
//!          ‖ completeness: 1 SeqRangeComplete  from u64 ‖ to u64
//!                        | 2 ScopeIndexComplete
//!                        | 3 FilterAttested
//! completeness proof = scope 1: bytes(PrefixProof)
//!                    | scope 2: bytes(ScopeProof)
//!                    | scope 3: list(bytes(LeafEnvelope) ‖ list([32] accumulator path)),
//!                               one per listed leaf, in the manifest's order
//! entry    = leaf_index u64 ‖ proposal_len u32 ‖ bytes(record) ‖ list(stub),
//!            strictly ascending by leaf_index
//! stub     = doc_commit [32] ‖ kind u8 ‖ length u64 ‖ chunk_root [32]
//!            ‖ opt(bytes(document)), strictly ascending by doc_commit
//! balance  = bytes(fold_domain) ‖ fold_version u16 ‖ bytes(BalanceProof)
//! recording leaf = leaf_index u64 ‖ bytes(LeafEnvelope) ‖ list([32] accumulator path)
//!            ‖ proposal_len u32 ‖ bytes(record), strictly ascending by
//!            leaf_index, never a leaf that is also an entry of the bundle
//!
//! bundle_digest  = BLAKE3("fa:bundle:v1" ‖ bundle)     computed, never read from the file
//!
//! receipt  = body ‖ signer_key_id [32] ‖ scheme u16 ‖ bytes(signature)
//! body     = bytes("fa:production-receipt:v1") ‖ bundle_digest [32]
//!          ‖ producer_principal u128 ‖ produced_at_seq u64
//!          ‖ capability_commitment [32] ‖ opt([32] time_evidence_oid)
//! receipt_digest = BLAKE3("fa:production-receipt:v1" ‖ body)
//! signed message = "fa:production-receipt-signature:v1" ‖ receipt_digest
//! ```
//!
//! The body is deterministic: the same scope against the same checkpoint
//! is the same bytes, so two productions of the same material compare
//! equal. Who produced it, when, and under which capability live in the
//! detached receipt, which signs the body's digest.
//!
//! `format_major.format_minor` is the fa-verify format the bundle targets;
//! this verifier implements 1.0 to 1.6 and refuses any other version
//! before it reads further ([`BundleError::Version`]). A producer writes
//! 1.2 exactly when an Account or Entries bundle carries a balance: its
//! manifest declares that the balance proofs disclose ALL checkpoint
//! record payloads, including records outside the entry selection. They
//! also carry any required migration bodies and source manifests. A scoped
//! balance encoded as 1.0 or 1.1 is refused: the old text understates that
//! disclosure. Reproduction in 1.2 changes the body digest and needs a new
//! detached receipt. All other bundles retain 1.1 when the in-scope entries
//! cite an approval, or 1.0 otherwise. Both 1.1 and 1.2 carry the selected
//! approvals' records and their signers' key generations, checked as the
//! `approvals` module states; 1.2's lists can be empty. Each balance names the
//! register fold law its claim is defined under, and a law this verifier
//! does not implement is a typed failure of that balance
//! ([`VerifyError::FoldLaw`]), never a recomputation under another law.
//! A partial legacy balance proof is not sufficient for recomputation. The
//! missing selector-derivation premise can be discharged only when this
//! bundle independently checks EVERY entry payload of the same complete
//! prefix; otherwise that balance fails, even when its supplied amounts add
//! up. A non-entry leaf's exclusion rests on its signed envelope kind, and
//! the balance check's subject names that premise.
//!
//! A scope admits exactly one completeness claim: `Prefix` is
//! `SeqRangeComplete(0, leaf_count)`, `Account` is `ScopeIndexComplete`,
//! and `Entries` is `FilterAttested`, reported as `membership_only` and
//! never as complete. An `Account` bundle's completeness rests on the
//! scope index root its checkpoint signs; the report names that premise
//! and the keys it rests on, since the bundle carries no complete prefix
//! to recompute the index from.
//!
//! A stub's `kind`, `length` and `chunk_root` are exactly what `doc_commit`
//! commits (`BLAKE3("fa:doc:v1" ‖ kind ‖ length ‖ chunk_root)`), so every
//! stub is checked against its commitment whether or not the document's
//! bytes are included; included bytes must also produce that chunk root
//! and length.
//!
//! [`verify_bundle`] grades every predicate on its own — the checkpoint's
//! signature, the manifest, the completeness of the in-scope set, the
//! entry set, each record, each entry's document closure, each document
//! stub's public commitment, each balance, in 1.2 the full-prefix payload
//! disclosure, in 1.1/1.2 the cited approvals, each
//! key record, each key chain and each approval's signature, and the
//! receipt — as pass, fail, or unrun when a predicate it rests on failed.
//! There is no bundle-wide success bit.
//!
//! Version 1.0 carries a subset of Appendix A's bundle, by name: closures
//! hold the documents an entry's own evidence list cites (no events,
//! rules, approvals, supplemental evidence or attestations; 1.1 adds the
//! cited approvals, and 1.2 explicitly declares scoped balances' complete
//! prefix payloads and any required migration witnesses); there are no
//! redaction contracts, register cells, statements, certificates or
//! findings. A receipt can bind the checkpoint prefix's retained TimeEvidence;
//! this does not attest the physical UTC time of production. `scope_label` and `bundle_digest` are
//! derived, not stored, so neither can disagree with what it labels.
//!
//! Version 1.6 adds the clock, principal, assertion and custody records an
//! FRE 902(11) certification of the entries states facts from, and names the
//! cited documents withheld in full. The `recording` module says what they
//! prove and what they cannot.

use std::collections::BTreeMap;
use std::fmt;

use crate::blake3::{hash_parts, hex};
use crate::checkpoint::{SCHEME_ED25519, SignedCheckpoint, signer_key_id, verify_checkpoint};
use crate::codec::{DecodeError, Reader, Reason};
use crate::document::{chunk_root, commit_of};
use crate::ed25519::{self, SignatureError};
use crate::envelope::{KIND_ENTRY, LeafEnvelope, check_record, cited_documents};
use crate::production::RecordingFacts;
use crate::proof::{
    MAX_ENVELOPE_BYTES, SCOPE_SEQ_RANGE_COMPLETE, VerifyError, read_path, verify_prefix, within,
};
use crate::scope::{SCOPE_INDEX_COMPLETE, ScopeClaim, verify_scope};
use crate::tree::{Digest, leaf_hash, root_from_inclusion};
use crate::verify_balance;

pub const BUNDLE_FORMAT: &[u8] = b"fa:bundle:v1";
pub const BUNDLE_DIGEST_DOMAIN: &[u8] = b"fa:bundle:v1";
/// The fa-verify formats this verifier implements: 1.0, 1.1 (cited
/// approvals), 1.2 (scoped balances' whole-prefix payload disclosure, with
/// approval/key sections whether or not the selected entries cite any), 1.3
/// (per-entry `fa:closure:v1` provenance closures; bead `fa-ge0y`), 1.4
/// (signed connector transcript proofs on document stubs + WitnessPolicy
/// inclusion leaves; bead `fa-r8zg.25`), 1.5 (1.4 plus the signature a
/// document signer made on a `ThirdPartySigned` document; bead `fa-r8zg.22`),
/// and 1.6 (1.5's sections, any of them possibly empty, plus the documents
/// withheld in full and the recording leaves behind an FRE 902(11)
/// certification; bead `fa-r8zg.46`).
pub const FORMAT_MAJOR: u16 = 1;
pub const FORMAT_MINOR: u16 = 0;
pub const FORMAT_MINOR_APPROVALS: u16 = 1;
pub const FORMAT_MINOR_DISCLOSURE: u16 = 2;
pub const FORMAT_MINOR_PROVENANCE: u16 = 3;
pub const FORMAT_MINOR_CONNECTOR_PROOFS: u16 = 4;
pub const FORMAT_MINOR_SIGNER_PROOFS: u16 = 5;
pub const FORMAT_MINOR_RECORDING_FACTS: u16 = 6;
pub const RECEIPT_FORMAT: &[u8] = b"fa:production-receipt:v1";
pub const RECEIPT_DIGEST_DOMAIN: &[u8] = b"fa:production-receipt:v1";
pub const RECEIPT_SIGNATURE_DOMAIN: &[u8] = b"fa:production-receipt-signature:v1";
/// The register fold law the balance recomputation implements: posted
/// debits and credits of (account, unit), holds excluded, through an
/// inclusive effective-day cutoff — the stock value the book's registers
/// fold under `fa:register-fold:v2`.
pub const FOLD_DOMAIN: &[u8] = b"fa:register-fold:v2";
pub const FOLD_VERSION: u16 = 2;

pub const SCOPE_MEMBERSHIP_ONLY: &str = "membership_only";

pub const SCOPE_PREFIX: u8 = 1;
pub const SCOPE_ACCOUNT: u8 = 2;
pub const SCOPE_ENTRIES: u8 = 3;
pub const COMPLETENESS_SEQ_RANGE: u8 = 1;
pub const COMPLETENESS_SCOPE_INDEX: u8 = 2;
pub const COMPLETENESS_FILTER_ATTESTED: u8 = 3;

/// `max_document_bytes` (`registries/evidence_policy.toml`).
pub const MAX_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 1 << 24;
const MAX_STUBS: usize = 4096;
pub(crate) const MAX_BALANCES: usize = 4096;
const MAX_CHECKPOINT_BYTES: usize = 1 << 20;
const MAX_DOMAIN_BYTES: usize = 64;
const MAX_MANIFEST_MD_BYTES: usize = 1 << 20;
const MAX_SIGNATURE_BYTES: usize = 1024;
/// A proof section is bounded by the input that holds it.
const UNBOUNDED: usize = usize::MAX;

/// What the bundle covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleScope {
    /// Every leaf of the checkpoint's prefix.
    Prefix,
    /// One account's entries with an effective day in an interval.
    Account(ScopeClaim),
    /// Named leaves, ascending.
    Entries(Vec<u64>),
}

/// The completeness the manifest claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completeness {
    SeqRangeComplete { from: u64, to: u64 },
    ScopeIndexComplete,
    FilterAttested,
}

impl Completeness {
    /// The scope label the claim is reported under.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::SeqRangeComplete { .. } => SCOPE_SEQ_RANGE_COMPLETE,
            Self::ScopeIndexComplete => SCOPE_INDEX_COMPLETE,
            Self::FilterAttested => SCOPE_MEMBERSHIP_ONLY,
        }
    }
}

impl BundleScope {
    /// The one completeness claim this scope admits.
    #[must_use]
    pub fn admissible(&self, leaf_count: u64) -> Completeness {
        match self {
            Self::Prefix => Completeness::SeqRangeComplete {
                from: 0,
                to: leaf_count,
            },
            Self::Account(_) => Completeness::ScopeIndexComplete,
            Self::Entries(_) => Completeness::FilterAttested,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub book_id: [u8; 16],
    pub branch_id: [u8; 16],
    pub through_seq: u64,
    pub leaf_count: u64,
    pub checkpoint_oid: Digest,
    pub scope: BundleScope,
    pub completeness: Completeness,
}

/// What `manifest_md` summarizes beside the manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub format: (u16, u16),
    pub entries: u64,
    /// Document stubs over every entry (a document cited by two entries
    /// counts twice).
    pub documents: u64,
    pub inline: u64,
    /// The fold law of each balance, in body order.
    pub balances: Vec<(Vec<u8>, u16)>,
    /// Format 1.1/1.2/1.3's approval section; `None` in 1.0.
    pub approvals: Option<ApprovalSummary>,
    /// Format 1.3/1.4's provenance-closure section (`fa:closure:v1`); `None` in 1.0–1.2.
    pub closures: Option<ClosureSummary>,
    /// Format 1.4's signed connector provenance section (`fa:connector-attestation:v1`);
    /// in 1.5 and 1.6 only when a stub carries one.
    pub connector_proofs: Option<ConnectorProofSummary>,
    /// Format 1.5's document signer section (`fa:document-signature-record:v1`);
    /// in 1.6 only when a stub carries one.
    pub signer_proofs: Option<SignerProofSummary>,
    /// Format 1.6's recording section; `None` in every other format.
    pub recording_records: Option<RecordingSummary>,
}

/// What a 1.6 bundle carries for an FRE 902(11) certification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordingSummary {
    /// The clock, principal, assertion and custody records.
    pub records: u64,
    /// The cited documents it names as withheld in full.
    pub withheld_documents: u64,
}

/// What a 1.1/1.2/1.3/1.4 bundle carries for its cited approvals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalSummary {
    pub records: u64,
    /// Records in the signed (version 2) form.
    pub signed: u64,
    pub key_records: u64,
}

/// What a 1.3/1.4 bundle carries for per-entry `fa:closure:v1` provenance closures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosureSummary {
    pub entries: u64,
    pub members: u64,
    pub supplements: u64,
}

/// What a 1.4 bundle carries for signed connector transcript proofs (`fa-r8zg.25`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectorProofSummary {
    pub stubs: u64,
    pub policy_records: u64,
}

/// What a 1.5 bundle carries for document signers' signatures (`fa-r8zg.22`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignerProofSummary {
    pub stubs: u64,
    pub policy_records: u64,
}

/// The civil date of a day count since 1970-01-01 (proleptic Gregorian).
#[must_use]
pub fn civil(day: i32) -> String {
    let z = i64::from(day) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// The human-readable text a bundle's manifest generates. The verifier
/// regenerates it and compares bytes, so the text cannot say something
/// the manifest does not.
#[must_use]
pub fn manifest_md(m: &Manifest, summary: &Summary) -> String {
    let scope = match &m.scope {
        BundleScope::Prefix => "every leaf of the journal prefix".to_string(),
        BundleScope::Account(c) => format!(
            "account {:032x}, entries effective {} through {}",
            c.account,
            civil(c.from),
            civil(c.to)
        ),
        BundleScope::Entries(leaves) => format!("{} named journal leaves", leaves.len()),
    };
    let meaning = match m.completeness {
        Completeness::SeqRangeComplete { from, to } => format!(
            "leaves {from} to {to}: every leaf is listed and recomputes the checkpoint's root"
        ),
        Completeness::ScopeIndexComplete => "the account's entries in the interval are one gap-free run of the checkpoint's signed scope index".to_string(),
        Completeness::FilterAttested => "each listed entry is in the journal; nothing is said about entries not listed".to_string(),
    };
    let mut laws: Vec<(Vec<u8>, u16)> = summary.balances.clone();
    laws.sort();
    laws.dedup();
    let laws = if laws.is_empty() {
        String::new()
    } else {
        let named: Vec<String> = laws
            .iter()
            .map(|(d, v)| format!("{} version {v}", String::from_utf8_lossy(d)))
            .collect();
        format!(", under register fold {}", named.join("; "))
    };
    let approvals = summary.approvals.map_or_else(String::new, |a| {
        format!(
            "- Approvals: {} cited, {} signed, with {} principal key records\n",
            a.records, a.signed, a.key_records
        )
    });
    let scoped_balances = !matches!(m.scope, BundleScope::Prefix) && !summary.balances.is_empty();
    let disclosure = if summary.format.1 == FORMAT_MINOR_DISCLOSURE
        || (matches!(
            summary.format.1,
            FORMAT_MINOR_PROVENANCE
                | FORMAT_MINOR_CONNECTOR_PROOFS
                | FORMAT_MINOR_SIGNER_PROOFS
                | FORMAT_MINOR_RECORDING_FACTS
        ) && scoped_balances)
    {
        format!(
            "- Payload disclosure: whole_checkpoint_prefix; all {} distinct checkpoint journal record payloads, including records outside the entry selection, evidence and access records. Each balance proof also carries any required migration witnesses.\n",
            m.leaf_count
        )
    } else {
        String::new()
    };
    let provenance = summary.closures.map_or_else(String::new, |c| {
        format!(
            "- Provenance closures: {} entries, {} members, {} supplements (fa:closure:v1)\n",
            c.entries, c.members, c.supplements
        )
    });
    let connector_proofs = summary.connector_proofs.map_or_else(String::new, |c| {
        format!(
            "- Connector proofs: {} stubs authenticated against {} witness policy records (fa:connector-attestation:v1)\n",
            c.stubs, c.policy_records
        )
    });
    let signer_proofs = summary.signer_proofs.map_or_else(String::new, |s| {
        format!(
            "- Document signer proofs: {} stubs authenticated against {} witness policy records (fa:document-signature-record:v1)\n",
            s.stubs, s.policy_records
        )
    });
    let recording_records = summary.recording_records.map_or_else(String::new, |r| {
        format!(
            "- Recording records: {} clock, principal, assertion and custody records behind an FRE 902(11) certification of the entries; {} cited documents named as withheld in full\n",
            r.records, r.withheld_documents
        )
    });
    format!(
        "# FrankenAccounting evidence bundle\n\
         \n\
         - Format: fa:bundle:v1, for fa-verify format {}.{}\n\
         - Book: {}\n\
         - Branch: {}\n\
         - Known at: commit sequence {} ({} journal leaves)\n\
         - Checkpoint: {}\n\
         - Scope: {scope}\n\
         - Completeness: {} ({meaning})\n\
         - Entries: {}, with their payloads\n\
         - Documents: {} cited, {} included\n\
         - Balances: {}{laws}\n\
         {disclosure}\
         {approvals}\
         {provenance}\
         {connector_proofs}\
         {signer_proofs}\
         {recording_records}\
         \n\
         Verify: fa-verify bundle <this file> --key <the book's checkpoint public key> [--receipt <its production receipt>]\n\
         \n\
         This text restates the manifest. It verifies nothing: fa-verify's report is the verification.\n",
        summary.format.0,
        summary.format.1,
        hex(&m.book_id),
        hex(&m.branch_id),
        m.through_seq,
        m.leaf_count,
        hex(&m.checkpoint_oid),
        m.completeness.label(),
        summary.entries,
        summary.documents,
        summary.inline,
        summary.balances.len(),
    )
}

/// `BLAKE3("fa:bundle:v1" ‖ bundle)`.
#[must_use]
pub fn bundle_digest(bundle: &[u8]) -> Digest {
    hash_parts(BUNDLE_DIGEST_DOMAIN, &[bundle])
}

/// Why a bundle could not be read at all. Everything past reading is a
/// graded check, never one of these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleError {
    /// The bytes are not an `fa:bundle:v1` bundle.
    Format,
    /// The bundle targets an fa-verify format this verifier does not
    /// implement.
    Version {
        major: u16,
        minor: u16,
    },
    Decode(DecodeError),
    /// A key the caller named as trusted cannot be a validly generated
    /// Ed25519 key.
    TrustedKey {
        signer_key_id: Digest,
        reason: SignatureError,
    },
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format => write!(f, "not an `fa:bundle:v1` evidence bundle"),
            Self::Version { major, minor } => write!(
                f,
                "the bundle targets fa-verify format {major}.{minor}; this verifier implements {FORMAT_MAJOR}.{FORMAT_MINOR}, {FORMAT_MAJOR}.{FORMAT_MINOR_APPROVALS}, {FORMAT_MAJOR}.{FORMAT_MINOR_DISCLOSURE}, {FORMAT_MAJOR}.{FORMAT_MINOR_PROVENANCE}, {FORMAT_MAJOR}.{FORMAT_MINOR_CONNECTOR_PROOFS}, {FORMAT_MAJOR}.{FORMAT_MINOR_SIGNER_PROOFS} and {FORMAT_MAJOR}.{FORMAT_MINOR_RECORDING_FACTS} only — use a verifier that implements {major}.{minor}"
            ),
            Self::Decode(e) => write!(f, "{e}"),
            Self::TrustedKey {
                signer_key_id,
                reason,
            } => write!(
                f,
                "trusted key {} cannot be trusted: {reason}",
                hex(signer_key_id)
            ),
        }
    }
}

impl core::error::Error for BundleError {}

impl From<DecodeError> for BundleError {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

/// A predicate's grade: three states, and only `Pass` is green.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grade {
    Pass,
    Fail(String),
    /// Not evaluated: a predicate it rests on did not pass.
    Unrun(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleCheck {
    pub check: &'static str,
    pub scope: &'static str,
    pub subject: String,
    pub grade: Grade,
}

/// The facts a verified receipt states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptFacts {
    pub producer_principal: u128,
    pub produced_at_seq: u64,
    pub capability_commitment: Digest,
    pub time_evidence_oid: Option<Digest>,
    pub signed_by: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleReport {
    pub digest: Digest,
    pub manifest: Manifest,
    pub summary: Summary,
    pub checks: Vec<BundleCheck>,
    /// Present when a receipt was supplied and verified.
    pub receipt: Option<ReceiptFacts>,
    /// What a 1.6 bundle's records say about the recording of its entries,
    /// present when they verified. An FRE 902(11) certification is judged
    /// against them ([`crate::production::verify_fre_902_11_certification`]).
    pub recording: Option<RecordingFacts>,
}

impl BundleReport {
    /// Every predicate passed.
    #[must_use]
    pub fn verified(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|c| matches!(c.grade, Grade::Pass))
    }
}

// ---- decoding ------------------------------------------------------------------

struct Stub<'a> {
    doc_commit: Digest,
    kind: u8,
    length: u64,
    chunk_root: Digest,
    inline: Option<&'a [u8]>,
    connector_proof: Option<&'a [u8]>,
    /// Format 1.5: the document signer's signature (`fa-r8zg.22`).
    signer_proof: Option<&'a [u8]>,
}

struct Item<'a> {
    leaf_index: u64,
    proposal_len: usize,
    record: &'a [u8],
    stubs: Vec<Stub<'a>>,
}

struct BalanceItem<'a> {
    domain: &'a [u8],
    version: u16,
    proof: &'a [u8],
}

enum ProofSection<'a> {
    Prefix(&'a [u8]),
    Scope(&'a [u8]),
    Members(Vec<(&'a [u8], Vec<Digest>)>),
}

struct Parsed<'a> {
    format: (u16, u16),
    manifest: Manifest,
    checkpoint: &'a [u8],
    proof: ProofSection<'a>,
    entries: Vec<Item<'a>>,
    balances: Vec<BalanceItem<'a>>,
    /// Format 1.1/1.2/1.3: the cited approvals' stored records, in file order.
    approvals: Vec<&'a [u8]>,
    /// Format 1.1/1.2/1.3: their signers' key generations.
    key_leaves: Vec<approvals::KeyLeaf<'a>>,
    /// Format 1.3/1.4: per-entry provenance closures (`fa:closure:v1`).
    closures: Vec<closures::ClosureItem>,
    /// Format 1.4 and later: checkpoint-included WitnessPolicy leaves (`TrustAnchorSet`).
    witness_policy_leaves: Vec<connector::WitnessPolicyLeaf<'a>>,
    /// Format 1.6: what an FRE 902(11) certification states facts from.
    recording: Option<recording::RecordingSection<'a>>,
    manifest_md: &'a [u8],
}

fn read_manifest(r: &mut Reader<'_>) -> Result<Manifest, DecodeError> {
    let book_id = r.fixed("manifest.book_id")?;
    let branch_id = r.fixed("manifest.branch_id")?;
    let through_seq = r.u64("manifest.through_seq")?;
    let leaf_count = r.u64("manifest.leaf_count")?;
    let checkpoint_oid = r.fixed("manifest.checkpoint_oid")?;
    let scope = match r.u8("manifest.scope")? {
        SCOPE_PREFIX => BundleScope::Prefix,
        SCOPE_ACCOUNT => BundleScope::Account(ScopeClaim {
            account: r.u128("manifest.scope.account")?,
            from: r.i32("manifest.scope.from")?,
            to: r.i32("manifest.scope.to")?,
        }),
        SCOPE_ENTRIES => {
            let n = r.count(MAX_ENTRIES, 8, "manifest.scope.leaves")?;
            let mut leaves = Vec::with_capacity(n);
            for _ in 0..n {
                leaves.push(r.u64("manifest.scope.leaf")?);
            }
            if !leaves.windows(2).all(|w| w[0] < w[1]) {
                return Err(r.error("manifest.scope.leaves", Reason::Unsorted));
            }
            BundleScope::Entries(leaves)
        }
        t => return Err(r.error("manifest.scope", Reason::BadTag(t))),
    };
    let completeness = match r.u8("manifest.completeness")? {
        COMPLETENESS_SEQ_RANGE => Completeness::SeqRangeComplete {
            from: r.u64("manifest.completeness.from")?,
            to: r.u64("manifest.completeness.to")?,
        },
        COMPLETENESS_SCOPE_INDEX => Completeness::ScopeIndexComplete,
        COMPLETENESS_FILTER_ATTESTED => Completeness::FilterAttested,
        t => return Err(r.error("manifest.completeness", Reason::BadTag(t))),
    };
    Ok(Manifest {
        book_id,
        branch_id,
        through_seq,
        leaf_count,
        checkpoint_oid,
        scope,
        completeness,
    })
}

fn read_stubs<'a>(r: &mut Reader<'a>, minor: u16) -> Result<Vec<Stub<'a>>, DecodeError> {
    let proof_fields = match minor {
        FORMAT_MINOR_CONNECTOR_PROOFS => 1,
        FORMAT_MINOR_SIGNER_PROOFS | FORMAT_MINOR_RECORDING_FACTS => 2,
        _ => 0,
    };
    let min_stub = 32 + 1 + 8 + 32 + 1 + proof_fields;
    let n = r.count(MAX_STUBS, min_stub, "entry.stubs")?;
    let mut stubs: Vec<Stub<'a>> = Vec::with_capacity(n);
    for _ in 0..n {
        let doc_commit = r.fixed("stub.doc_commit")?;
        let kind = r.u8("stub.kind")?;
        let length = r.u64("stub.length")?;
        let chunk_root = r.fixed("stub.chunk_root")?;
        let inline = if r.present("stub.document")? {
            Some(r.bytes(MAX_DOCUMENT_BYTES, "stub.document")?)
        } else {
            None
        };
        let connector_proof = if proof_fields >= 1 && r.present("stub.connector_proof")? {
            Some(r.bytes(
                connector::MAX_CONNECTOR_ATTESTATION_BYTES,
                "stub.connector_proof",
            )?)
        } else {
            None
        };
        let signer_proof = if proof_fields >= 2 && r.present("stub.signer_proof")? {
            Some(r.bytes(signer::MAX_SIGNER_PROOF_BYTES, "stub.signer_proof")?)
        } else {
            None
        };
        if stubs.last().is_some_and(|s| s.doc_commit >= doc_commit) {
            return Err(r.error("entry.stubs", Reason::Unsorted));
        }
        stubs.push(Stub {
            doc_commit,
            kind,
            length,
            chunk_root,
            inline,
            connector_proof,
            signer_proof,
        });
    }
    Ok(stubs)
}

fn parse(bundle: &[u8]) -> Result<Parsed<'_>, BundleError> {
    let mut r = Reader::new(bundle);
    if r.bytes(64, "bundle.format").ok() != Some(BUNDLE_FORMAT) {
        return Err(BundleError::Format);
    }
    let major = r.u16("bundle.format_major")?;
    let minor = r.u16("bundle.format_minor")?;
    if major != FORMAT_MAJOR
        || !matches!(
            minor,
            FORMAT_MINOR
                | FORMAT_MINOR_APPROVALS
                | FORMAT_MINOR_DISCLOSURE
                | FORMAT_MINOR_PROVENANCE
                | FORMAT_MINOR_CONNECTOR_PROOFS
                | FORMAT_MINOR_SIGNER_PROOFS
                | FORMAT_MINOR_RECORDING_FACTS
        )
    {
        return Err(BundleError::Version { major, minor });
    }
    let manifest = read_manifest(&mut r)?;
    let checkpoint = r.bytes(MAX_CHECKPOINT_BYTES, "bundle.checkpoint")?;
    let proof = match &manifest.scope {
        BundleScope::Prefix => ProofSection::Prefix(r.bytes(UNBOUNDED, "bundle.prefix_proof")?),
        BundleScope::Account(_) => ProofSection::Scope(r.bytes(UNBOUNDED, "bundle.scope_proof")?),
        BundleScope::Entries(_) => {
            let n = r.count(MAX_ENTRIES, 4 + 4, "bundle.members")?;
            let mut members = Vec::with_capacity(n);
            for _ in 0..n {
                let envelope = r.bytes(MAX_ENVELOPE_BYTES, "member.envelope")?;
                members.push((envelope, read_path(&mut r)?));
            }
            ProofSection::Members(members)
        }
    };
    let n = r.count(MAX_ENTRIES, 8 + 4 + 4 + 4, "bundle.entries")?;
    let mut entries: Vec<Item<'_>> = Vec::with_capacity(n);
    for _ in 0..n {
        let leaf_index = r.u64("entry.leaf_index")?;
        let proposal_len = usize::try_from(r.u32("entry.proposal_len")?).unwrap_or(usize::MAX);
        let record = r.bytes(crate::envelope::MAX_RECORD_BYTES, "entry.record")?;
        let stubs = read_stubs(&mut r, minor)?;
        if entries.last().is_some_and(|e| e.leaf_index >= leaf_index) {
            return Err(r.error("bundle.entries", Reason::Unsorted).into());
        }
        entries.push(Item {
            leaf_index,
            proposal_len,
            record,
            stubs,
        });
    }
    let n = r.count(MAX_BALANCES, 4 + 2 + 4, "bundle.balances")?;
    let mut balances = Vec::with_capacity(n);
    for _ in 0..n {
        balances.push(BalanceItem {
            domain: r.bytes(MAX_DOMAIN_BYTES, "balance.fold_domain")?,
            version: r.u16("balance.fold_version")?,
            proof: r.bytes(UNBOUNDED, "balance.proof")?,
        });
    }
    let (approvals, key_leaves) = if minor != FORMAT_MINOR {
        (
            approvals::read_approvals(&mut r)?,
            approvals::read_key_leaves(&mut r)?,
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let closures = if matches!(
        minor,
        FORMAT_MINOR_PROVENANCE
            | FORMAT_MINOR_CONNECTOR_PROOFS
            | FORMAT_MINOR_SIGNER_PROOFS
            | FORMAT_MINOR_RECORDING_FACTS
    ) {
        closures::read_closures(&mut r)?
    } else {
        Vec::new()
    };
    let witness_policy_leaves = if matches!(
        minor,
        FORMAT_MINOR_CONNECTOR_PROOFS | FORMAT_MINOR_SIGNER_PROOFS | FORMAT_MINOR_RECORDING_FACTS
    ) {
        connector::read_witness_policy_leaves(&mut r)?
    } else {
        Vec::new()
    };
    let recording = if minor == FORMAT_MINOR_RECORDING_FACTS {
        Some(recording::RecordingSection::read(&mut r)?)
    } else {
        None
    };
    let manifest_md = r.bytes(MAX_MANIFEST_MD_BYTES, "bundle.manifest_md")?;
    r.finish("bundle")?;
    Ok(Parsed {
        format: (major, minor),
        manifest,
        checkpoint,
        proof,
        entries,
        balances,
        approvals,
        key_leaves,
        closures,
        witness_policy_leaves,
        recording,
        manifest_md,
    })
}

// ---- grading ---------------------------------------------------------------------

fn check(check: &'static str, scope: &'static str, subject: String, grade: Grade) -> BundleCheck {
    BundleCheck {
        check,
        scope,
        subject,
        grade,
    }
}

fn graded<T, E: fmt::Display>(result: &Result<T, E>) -> Grade {
    match result {
        Ok(_) => Grade::Pass,
        Err(e) => Grade::Fail(e.to_string()),
    }
}

const CHECKPOINT_UNRUN: &str = "the checkpoint's signature did not verify";
const SCOPE_UNRUN: &str = "the in-scope envelopes are not authenticated";

fn manifest_grade(p: &Parsed<'_>, signed: &SignedCheckpoint, summary: &Summary) -> Grade {
    let m = &p.manifest;
    let cp = &signed.checkpoint;
    if (m.book_id, m.branch_id, m.through_seq, m.leaf_count)
        != (cp.book_id, cp.branch_id, cp.through_seq, cp.leaf_count)
    {
        return Grade::Fail(format!(
            "the manifest's coordinate (book {}, branch {}, through seq {}, {} leaves) is not the checkpoint's: {cp}",
            hex(&m.book_id),
            hex(&m.branch_id),
            m.through_seq,
            m.leaf_count
        ));
    }
    if m.checkpoint_oid != signed.oid {
        return Grade::Fail(format!(
            "the manifest names checkpoint {}; the bundle carries {}",
            hex(&m.checkpoint_oid),
            hex(&signed.oid)
        ));
    }
    let admissible = m.scope.admissible(m.leaf_count);
    if m.completeness != admissible {
        return Grade::Fail(format!(
            "the manifest claims {} for this scope; the only admissible claim is {}",
            m.completeness.label(),
            admissible.label()
        ));
    }
    if p.manifest_md != manifest_md(m, summary).as_bytes() {
        return Grade::Fail("manifest_md is not the text the manifest generates".to_string());
    }
    Grade::Pass
}

/// The in-scope leaves and their authenticated envelopes; for a whole prefix
/// also how many assertion and custody records its other leaves are.
type InScope = (
    BTreeMap<u64, LeafEnvelope>,
    Option<recording::PrefixRecords>,
);

fn in_scope(p: &Parsed<'_>, signed: &SignedCheckpoint) -> Result<InScope, VerifyError> {
    let cp = &signed.checkpoint;
    match (&p.proof, &p.manifest.scope) {
        // A bundle's entries are its journal entries (kind 1): evidence
        // records are bound by their envelopes and carry no entry.
        (ProofSection::Prefix(proof), BundleScope::Prefix) => {
            let envelopes = verify_prefix(proof, cp)?.envelopes;
            let records = recording::PrefixRecords::count(&envelopes);
            let entries = envelopes
                .into_iter()
                .zip(0u64..)
                .filter(|(e, _)| e.kind == KIND_ENTRY)
                .map(|(e, i)| (i, e))
                .collect();
            Ok((entries, Some(records)))
        }
        (ProofSection::Scope(proof), BundleScope::Account(claim)) => {
            let leaves = verify_scope(proof, signed, claim, None)?.leaves;
            Ok((leaves.into_iter().collect(), None))
        }
        (ProofSection::Members(members), BundleScope::Entries(leaves)) => {
            if members.len() != leaves.len() {
                return Err(VerifyError::LeafCount {
                    listed: u64::try_from(members.len()).unwrap_or(u64::MAX),
                    expected: u64::try_from(leaves.len()).unwrap_or(u64::MAX),
                });
            }
            let mut out = BTreeMap::new();
            for (index, (bytes, path)) in leaves.iter().zip(members) {
                let envelope = LeafEnvelope::decode(bytes)?;
                within(&envelope, cp)?;
                if root_from_inclusion(*index, cp.leaf_count, &leaf_hash(bytes), path)
                    != Some(cp.root)
                {
                    return Err(VerifyError::Inclusion);
                }
                out.insert(*index, envelope);
            }
            Ok((out, None))
        }
        // The section is read by the scope's tag, so the two always agree.
        _ => Err(VerifyError::ScopeClaim),
    }
}

/// The entries are exactly the in-scope leaves: name the first that is
/// missing or should not be there.
fn entry_set_grade(entries: &[Item<'_>], scope: &BTreeMap<u64, LeafEnvelope>) -> Grade {
    let listed: Vec<u64> = entries.iter().map(|e| e.leaf_index).collect();
    let wanted: Vec<u64> = scope.keys().copied().collect();
    let first_missing = wanted.iter().find(|i| listed.binary_search(i).is_err());
    let first_extra = listed.iter().find(|i| wanted.binary_search(i).is_err());
    match (first_missing, first_extra) {
        (None, None) => Grade::Pass,
        (Some(m), Some(x)) if x < m => Grade::Fail(format!(
            "leaf {x} has an entry but is not in scope (a padded entry)"
        )),
        (Some(m), _) => Grade::Fail(format!("in-scope leaf {m} has no entry (an omitted entry)")),
        (None, Some(x)) => Grade::Fail(format!(
            "leaf {x} has an entry but is not in scope (a padded entry)"
        )),
    }
}

/// Every `doc_commit` the entry's evidence cites has exactly one stub.
fn closure_grade(item: &Item<'_>) -> Grade {
    let Some(proposal) = item.record.get(..item.proposal_len) else {
        return Grade::Fail("the proposal length exceeds the record".to_string());
    };
    let cited = match cited_documents(proposal) {
        Ok(c) => c,
        Err(e) => return Grade::Fail(format!("the evidence list: {e}")),
    };
    let stubs: Vec<Digest> = item.stubs.iter().map(|s| s.doc_commit).collect();
    if let Some(missing) = cited.iter().find(|c| stubs.binary_search(c).is_err()) {
        return Grade::Fail(format!(
            "the entry cites document {} and the bundle has no stub for it",
            hex(missing)
        ));
    }
    if let Some(extra) = stubs.iter().find(|s| cited.binary_search(s).is_err()) {
        return Grade::Fail(format!(
            "the stub for document {} is not cited by the entry",
            hex(extra)
        ));
    }
    Grade::Pass
}

/// The stub's kind, length and chunk root are what its `doc_commit`
/// commits; included bytes are that document.
fn public_commitment_grade(stub: &Stub<'_>) -> Grade {
    let recomputed = commit_of(stub.kind, stub.length, &stub.chunk_root);
    if recomputed != stub.doc_commit {
        return Grade::Fail(format!(
            "kind {}, length {} and chunk root {} commit to {}, not {}",
            stub.kind,
            stub.length,
            hex(&stub.chunk_root),
            hex(&recomputed),
            hex(&stub.doc_commit)
        ));
    }
    let Some(bytes) = stub.inline else {
        return Grade::Pass;
    };
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if length != stub.length {
        return Grade::Fail(format!(
            "the included bytes are {length} long; the stub commits {}",
            stub.length
        ));
    }
    if chunk_root(bytes) != stub.chunk_root {
        return Grade::Fail(
            "the included bytes are not the committed document (their chunk root differs)"
                .to_string(),
        );
    }
    Grade::Pass
}

/// Why a receipt does not verify.
pub(crate) fn receipt_grade(
    receipt: &[u8],
    digest: &Digest,
    trusted_keys: &[[u8; 32]],
) -> Result<ReceiptFacts, String> {
    let mut r = Reader::new(receipt);
    if r.bytes(64, "receipt.format").ok() != Some(RECEIPT_FORMAT) {
        return Err("not an `fa:production-receipt:v1` receipt".to_string());
    }
    let read = |r: &mut Reader<'_>| -> Result<_, DecodeError> {
        let bundle_digest: Digest = r.fixed("receipt.bundle_digest")?;
        let producer_principal = r.u128("receipt.producer_principal")?;
        let produced_at_seq = r.u64("receipt.produced_at_seq")?;
        let capability_commitment: Digest = r.fixed("receipt.capability_commitment")?;
        let time_evidence_oid: Option<Digest> = if r.present("receipt.time_evidence_oid")? {
            Some(r.fixed("receipt.time_evidence_oid")?)
        } else {
            None
        };
        Ok((
            bundle_digest,
            producer_principal,
            produced_at_seq,
            capability_commitment,
            time_evidence_oid,
        ))
    };
    let (
        bundle_digest,
        producer_principal,
        produced_at_seq,
        capability_commitment,
        time_evidence_oid,
    ) = read(&mut r).map_err(|e| e.to_string())?;
    let body_len = receipt.len() - r.remaining();
    let key_id: Digest = r
        .fixed("receipt.signer_key_id")
        .map_err(|e| e.to_string())?;
    let scheme = r.u16("receipt.scheme").map_err(|e| e.to_string())?;
    let signature = r
        .bytes(MAX_SIGNATURE_BYTES, "receipt.signature")
        .map_err(|e| e.to_string())?;
    r.finish("receipt").map_err(|e| e.to_string())?;

    let Some(key) = trusted_keys.iter().find(|k| signer_key_id(k) == key_id) else {
        return Err(format!(
            "the receipt is signed by key {}, which you did not name as trusted",
            hex(&key_id)
        ));
    };
    if scheme != SCHEME_ED25519 {
        return Err(format!(
            "the receipt's signature scheme {scheme} is not Ed25519 (1)"
        ));
    }
    let signature: [u8; 64] = signature.try_into().map_err(|_| {
        format!(
            "the receipt's signature is {} bytes, not 64",
            signature.len()
        )
    })?;
    let mut message = RECEIPT_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(&hash_parts(RECEIPT_DIGEST_DOMAIN, &[&receipt[..body_len]]));
    ed25519::verify(key, &message, &signature)
        .map_err(|e| format!("the receipt's signature does not verify: {e}"))?;
    if bundle_digest != *digest {
        return Err(format!(
            "the receipt is for bundle {}, not this one ({})",
            hex(&bundle_digest),
            hex(digest)
        ));
    }
    Ok(ReceiptFacts {
        producer_principal,
        produced_at_seq,
        capability_commitment,
        time_evidence_oid,
        signed_by: key_id,
    })
}

/// Verify an evidence bundle against the keys the caller trusts and, when
/// given, its production receipt. Every trusted key is admitted first (a
/// key that is not a curve point or is a small-order point is refused);
/// a bundle that cannot be read, or that targets another fa-verify format,
/// is refused whole. Everything else is graded predicate by predicate.
pub fn verify_bundle(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    receipt: Option<&[u8]>,
) -> Result<BundleReport, BundleError> {
    verify_bundle_inspecting_balances(bundle, trusted_keys, receipt, |_, _| {})
}

/// Internal single-pass hook for recipient request binding. A claim is
/// observed only after its fold and full-derivation obligations pass. Other
/// bundle predicates may still fail: callers MUST retain their grades and
/// must not publish observations as a successful bundle before completion.
pub(crate) fn verify_bundle_inspecting_balances(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    receipt: Option<&[u8]>,
    mut observe: impl FnMut(usize, crate::BalanceClaim),
) -> Result<BundleReport, BundleError> {
    verify_bundle_observing(
        bundle,
        trusted_keys,
        receipt,
        |k, balance| observe(k, balance.claim),
        |_, _, _, _| {},
    )
}

/// [`verify_bundle_inspecting_balances`], observing each verified balance
/// whole (its claim and the leaves its fold read) and each record whose
/// inclusion verified: its leaf index, authenticated envelope, the legs the
/// record rebuilds (empty for evidence records) and its proposal bytes (the
/// record up to its proposal length, which the envelope's digest covers). The
/// same rule holds: callers use observations only when the whole report
/// verified.
pub(crate) fn verify_bundle_observing(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    receipt: Option<&[u8]>,
    mut observe: impl FnMut(usize, &crate::balance::Balance),
    mut observe_record: impl FnMut(u64, &LeafEnvelope, &[crate::envelope::Leg], &[u8]),
) -> Result<BundleReport, BundleError> {
    for key in trusted_keys {
        ed25519::check_public_key(key).map_err(|reason| BundleError::TrustedKey {
            signer_key_id: signer_key_id(key),
            reason,
        })?;
    }
    let p = parse(bundle)?;
    let digest = bundle_digest(bundle);
    // 1.4 and later carry stub proofs, the witness policy and a closure section.
    let recording_format = p.recording.is_some();
    let proof_format = recording_format
        || matches!(
            p.format.1,
            FORMAT_MINOR_CONNECTOR_PROOFS | FORMAT_MINOR_SIGNER_PROOFS
        );
    let stubs = || p.entries.iter().flat_map(|e| &e.stubs);
    let connector_stubs = stubs().filter(|s| s.connector_proof.is_some()).count() as u64;
    let signer_stubs = stubs().filter(|s| s.signer_proof.is_some()).count() as u64;
    // 1.4 must carry a connector proof and 1.5 a document signature. A later
    // section of either format is judged only when a stub carries its proof.
    let judge_connectors =
        p.format.1 == FORMAT_MINOR_CONNECTOR_PROOFS || (proof_format && connector_stubs > 0);
    let judge_signers =
        p.format.1 == FORMAT_MINOR_SIGNER_PROOFS || (recording_format && signer_stubs > 0);
    let summary = Summary {
        format: p.format,
        entries: u64::try_from(p.entries.len()).unwrap_or(u64::MAX),
        documents: p
            .entries
            .iter()
            .map(|e| u64::try_from(e.stubs.len()).unwrap_or(u64::MAX))
            .sum(),
        inline: p
            .entries
            .iter()
            .flat_map(|e| &e.stubs)
            .filter(|s| s.inline.is_some())
            .count() as u64,
        balances: p
            .balances
            .iter()
            .map(|b| (b.domain.to_vec(), b.version))
            .collect(),
        approvals: (p.format.1 != FORMAT_MINOR).then(|| ApprovalSummary {
            records: p.approvals.len() as u64,
            signed: p
                .approvals
                .iter()
                .filter(|r| approvals::is_signed(r))
                .count() as u64,
            key_records: p.key_leaves.len() as u64,
        }),
        closures: (p.format.1 == FORMAT_MINOR_PROVENANCE
            || (proof_format && !p.closures.is_empty()))
        .then(|| ClosureSummary {
            entries: p.closures.len() as u64,
            members: p.closures.iter().map(|c| c.members.len() as u64).sum(),
            supplements: p
                .closures
                .iter()
                .flat_map(|c| &c.members)
                .filter(|m| m.kind == closures::KIND_SUPPLEMENT)
                .count() as u64,
        }),
        connector_proofs: judge_connectors.then_some(ConnectorProofSummary {
            stubs: connector_stubs,
            policy_records: p.witness_policy_leaves.len() as u64,
        }),
        signer_proofs: judge_signers.then_some(SignerProofSummary {
            stubs: signer_stubs,
            policy_records: p.witness_policy_leaves.len() as u64,
        }),
        recording_records: p.recording.as_ref().map(|r| RecordingSummary {
            records: r.leaves.len() as u64,
            withheld_documents: r.withheld.len() as u64,
        }),
    };
    let mut checks = Vec::new();

    let signed = verify_checkpoint(p.checkpoint, trusted_keys);
    checks.push(check(
        "checkpoint",
        "signature",
        "the bundle's checkpoint".to_string(),
        graded(&signed),
    ));
    let signed = signed.ok();
    let scope_label = p.manifest.scope.admissible(p.manifest.leaf_count).label();

    let manifest_grade = signed.as_ref().map_or_else(
        || Grade::Unrun(CHECKPOINT_UNRUN.to_string()),
        |s| manifest_grade(&p, s, &summary),
    );
    let manifest_authenticated = matches!(manifest_grade, Grade::Pass);
    checks.push(check(
        "manifest",
        "manifest",
        "the manifest and manifest_md".to_string(),
        manifest_grade,
    ));

    let scoped = signed.as_ref().map(|s| in_scope(&p, s));
    // The scope index root is signed, not recomputed here: an
    // `Account` bundle names that weaker premise (plan §13.2).
    let subject = match (&p.manifest.scope, &signed) {
        (BundleScope::Account(_), Some(s)) => format!(
            "the in-scope leaves; premise: the scope index as signed by {}, not recomputed from the journal",
            s.signed_by
                .iter()
                .map(|k| hex(k))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        _ => "the in-scope leaves".to_string(),
    };
    checks.push(check(
        "completeness",
        scope_label,
        subject,
        match &scoped {
            None => Grade::Unrun(CHECKPOINT_UNRUN.to_string()),
            Some(r) => graded(r),
        },
    ));
    let (scoped, prefix_records) = match scoped {
        Some(Ok((leaves, records))) => (Some(leaves), records),
        _ => (None, None),
    };

    let entry_set = scoped.as_ref().map_or_else(
        || Grade::Unrun(SCOPE_UNRUN.to_string()),
        |s| entry_set_grade(&p.entries, s),
    );
    // A legacy balance proof may omit out-of-scope payloads. Only an exact,
    // authenticated FULL prefix plus every successfully rebuilt record can
    // supply that missing derivation premise. Filter/index assertions cannot.
    // A prefix scope exists only once `complete_prefix` has checked every
    // one of the checkpoint's leaves, in order, against its root; it keeps
    // the entry leaves, since evidence records carry no entry to fold.
    let mut full_prefix_payloads = matches!(&p.manifest.scope, BundleScope::Prefix)
        && matches!(&entry_set, Grade::Pass)
        && signed.is_some()
        && scoped.is_some();
    // The approvals the in-scope entries cite are authenticated only when
    // the entry set and every one of its records are.
    let mut citations_authenticated = matches!(&entry_set, Grade::Pass);
    let mut citing: Vec<approvals::Citing> = Vec::new();
    let mut citing_entries = 0usize;
    let mut record_passed: BTreeMap<u64, bool> = BTreeMap::new();
    checks.push(check(
        "entries",
        scope_label,
        "the entries are exactly the in-scope leaves".to_string(),
        entry_set,
    ));

    for item in &p.entries {
        let subject = format!("leaf {}", item.leaf_index);
        let record = match &scoped {
            None => Grade::Unrun(SCOPE_UNRUN.to_string()),
            Some(s) => match s.get(&item.leaf_index) {
                None => Grade::Unrun(format!(
                    "leaf {} has no authenticated envelope in this scope",
                    item.leaf_index
                )),
                Some(envelope) => {
                    let checked = check_record(envelope, item.record, item.proposal_len)
                        .map_err(VerifyError::Record);
                    if let Ok(legs) = &checked {
                        let proposal = item.record.get(..item.proposal_len).unwrap_or_default();
                        observe_record(item.leaf_index, envelope, legs, proposal);
                    }
                    graded(&checked)
                }
            },
        };
        let passed = matches!(&record, Grade::Pass);
        record_passed.insert(item.leaf_index, passed);
        full_prefix_payloads &= passed;
        // Every entry's citations are read, whatever the bundle's minor: the
        // minor is itself judged against them below.
        let cited = matches!(record, Grade::Pass)
            .then(|| crate::envelope::entry_approvals(item.record, item.proposal_len).ok())
            .flatten();
        match cited {
            Some((proposal_digest, cited)) => {
                citing_entries += usize::from(!cited.is_empty());
                if p.format.1 != FORMAT_MINOR {
                    citing.push(approvals::Citing {
                        leaf_index: item.leaf_index,
                        proposal_digest,
                        approvals: cited,
                    });
                }
            }
            None => citations_authenticated = false,
        }
        let closure = if matches!(record, Grade::Pass) {
            closure_grade(item)
        } else {
            Grade::Unrun("the record did not verify".to_string())
        };
        checks.push(check("record", "inclusion", subject.clone(), record));
        checks.push(check("closure", "provenance", subject, closure));
        for stub in &item.stubs {
            checks.push(check(
                "public_commitment",
                "document",
                format!(
                    "document {} of leaf {} ({})",
                    hex(&stub.doc_commit),
                    item.leaf_index,
                    if stub.inline.is_some() {
                        "included"
                    } else {
                        "not included"
                    }
                ),
                public_commitment_grade(stub),
            ));
        }
    }

    // Only a payload-complete proof authenticates the whole-prefix
    // disclosure count. A legacy proof composed with entry-only prefix
    // closure cannot attest disclosure of non-entry payloads.
    let mut complete_balance_payloads = !p.balances.is_empty();
    for (k, b) in p.balances.iter().enumerate() {
        let subject = format!("balance {k}");
        let mut complete_payloads = false;
        let grade = match &signed {
            None => Grade::Unrun(CHECKPOINT_UNRUN.to_string()),
            Some(_) if (b.domain, b.version) != (FOLD_DOMAIN, FOLD_VERSION) => Grade::Fail(
                VerifyError::FoldLaw {
                    domain: b.domain.to_vec(),
                    version: b.version,
                }
                .to_string(),
            ),
            Some(s) => match verify_balance(b.proof, &s.checkpoint) {
                Ok(balance) if balance.scope == crate::balance::SCOPE_RECOMPUTATION => {
                    complete_payloads = true;
                    observe(k, &balance);
                    Grade::Pass
                }
                Ok(balance)
                    if balance.scope == crate::balance::SCOPE_MEMBERSHIP_ONLY
                        && full_prefix_payloads =>
                {
                    observe(k, &balance);
                    Grade::Pass
                }
                Ok(balance) => Grade::Fail(format!(
                    "balance completeness is not independently verified (scope {}); \
                     supply a payload-complete proof or every verified prefix entry",
                    balance.scope,
                )),
                Err(error) => Grade::Fail(error.to_string()),
            },
        };
        complete_balance_payloads &= complete_payloads;
        let subject = if full_prefix_payloads {
            format!(
                "{subject}; every prefix entry selector independently rebuilt from its payload; \
                 non-entry leaves rest on their signed kind"
            )
        } else {
            subject
        };
        checks.push(check("recomputation", "recomputation", subject, grade));
    }

    let scoped_balances =
        !matches!(p.manifest.scope, BundleScope::Prefix) && !p.balances.is_empty();
    if p.format.1 == FORMAT_MINOR_DISCLOSURE
        || (matches!(
            p.format.1,
            FORMAT_MINOR_PROVENANCE
                | FORMAT_MINOR_CONNECTOR_PROOFS
                | FORMAT_MINOR_SIGNER_PROOFS
                | FORMAT_MINOR_RECORDING_FACTS
        ) && scoped_balances)
    {
        let grade = if !manifest_authenticated {
            Grade::Unrun("the disclosure manifest did not verify".to_string())
        } else if !complete_balance_payloads {
            Grade::Unrun("not every balance verified all checkpoint record payloads".to_string())
        } else {
            Grade::Pass
        };
        checks.push(check(
            "payload_disclosure",
            "whole_checkpoint_prefix",
            format!(
                "all {} distinct checkpoint journal record payloads, including records outside the entry selection, evidence and access records; balance proofs also carry any required migration witnesses",
                p.manifest.leaf_count
            ),
            grade,
        ));
    }

    // The minor is fixed by the selection, stock claims and authenticated
    // citations. In particular, dropping 1.2's disclosure line and approval
    // sections while relabelling a scoped balance 1.0 cannot hide its full
    // prefix payloads; nor can 1.2 pad a bundle that needs no such disclosure.
    // Format 1.3 carries per-entry provenance closures in addition to approvals
    // and (when scoped_balances is true) whole-prefix payload disclosure.
    if citations_authenticated {
        let expected = if proof_format {
            p.format.1
        } else if p.format.1 == FORMAT_MINOR_PROVENANCE {
            FORMAT_MINOR_PROVENANCE
        } else if scoped_balances {
            FORMAT_MINOR_DISCLOSURE
        } else if citing_entries > 0 {
            FORMAT_MINOR_APPROVALS
        } else {
            FORMAT_MINOR
        };
        let why = if p.format.1 != expected {
            Some(format!(
                "the entry selection, {} balances and {citing_entries} approval-citing entries \
                 require canonical bundle format {FORMAT_MAJOR}.{expected}; this bundle is \
                 format {FORMAT_MAJOR}.{}{}",
                p.balances.len(),
                p.format.1,
                if scoped_balances {
                    "; scoped balances must declare whole_checkpoint_prefix payload disclosure"
                } else {
                    ""
                },
            ))
        } else if proof_format
            && !(judge_connectors || judge_signers)
            && !p.witness_policy_leaves.is_empty()
        {
            // Nothing else reads them, so nothing would judge them.
            Some(format!(
                "{} witness policy records are carried, and no document proof they are for",
                p.witness_policy_leaves.len()
            ))
        } else {
            None
        };
        if let Some(why) = why {
            checks.push(check(
                "format",
                "format",
                format!("format {}.{}", p.format.0, p.format.1),
                Grade::Fail(why),
            ));
        }
    }

    if p.format.1 != FORMAT_MINOR {
        checks.extend(approvals::approval_checks(
            &p.manifest.book_id,
            signed.as_ref(),
            citations_authenticated.then_some(citing.as_slice()),
            &p.approvals,
            &p.key_leaves,
        ));
    }

    if p.format.1 == FORMAT_MINOR_PROVENANCE || (proof_format && !p.closures.is_empty()) {
        checks.extend(closures::closure_checks(
            &p.manifest.book_id,
            p.manifest.through_seq,
            scoped.as_ref(),
            &p.entries,
            &record_passed,
            &p.approvals,
            &p.closures,
        ));
    }

    if judge_connectors {
        checks.extend(connector::connector_checks(
            &p.manifest.book_id,
            signed.as_ref(),
            scoped.as_ref(),
            &p.entries,
            &p.witness_policy_leaves,
        ));
    }
    if judge_signers {
        checks.extend(signer::signer_checks(
            &p.manifest.book_id,
            signed.as_ref(),
            scoped.as_ref(),
            &p.entries,
            &p.witness_policy_leaves,
        ));
    }
    let recording = if let Some(section) = &p.recording {
        let (graded, facts) = recording::recording_check(
            signed.as_ref(),
            scoped.as_ref(),
            prefix_records,
            &p.entries,
            &record_passed,
            section,
        );
        checks.push(graded);
        facts
    } else {
        None
    };

    let receipt = receipt.map(|bytes| receipt_grade(bytes, &digest, trusted_keys));
    if let Some(r) = &receipt {
        checks.push(check(
            "production_receipt",
            "production",
            "the detached production receipt".to_string(),
            match r {
                Ok(_) => Grade::Pass,
                Err(why) => Grade::Fail(why.clone()),
            },
        ));
    }

    Ok(BundleReport {
        digest,
        manifest: p.manifest,
        summary,
        checks,
        receipt: receipt.and_then(Result::ok),
        recording,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates_are_the_proleptic_gregorian_calendar() {
        assert_eq!(civil(0), "1970-01-01");
        assert_eq!(civil(-1), "1969-12-31");
        assert_eq!(civil(59), "1970-03-01");
        assert_eq!(civil(11_016), "2000-02-29");
        assert_eq!(civil(20_454), "2026-01-01");
        assert_eq!(civil(-719_468), "0000-03-01");
    }

    #[test]
    fn each_scope_admits_exactly_one_completeness_claim() {
        assert_eq!(
            BundleScope::Prefix.admissible(7),
            Completeness::SeqRangeComplete { from: 0, to: 7 }
        );
        let account = BundleScope::Account(ScopeClaim {
            account: 1,
            from: 0,
            to: 1,
        });
        assert_eq!(account.admissible(7), Completeness::ScopeIndexComplete);
        let named = BundleScope::Entries(vec![2]);
        assert_eq!(named.admissible(7), Completeness::FilterAttested);
        assert_eq!(named.admissible(7).label(), "membership_only");
    }

    #[test]
    fn a_bundle_of_another_format_or_version_is_refused_before_anything_else() {
        assert_eq!(
            verify_bundle(b"", &[], None).unwrap_err(),
            BundleError::Format
        );
        let mut v2 = Vec::new();
        v2.extend_from_slice(&(BUNDLE_FORMAT.len() as u32).to_le_bytes());
        v2.extend_from_slice(BUNDLE_FORMAT);
        v2.extend_from_slice(&2u16.to_le_bytes());
        v2.extend_from_slice(&0u16.to_le_bytes());
        let e = verify_bundle(&v2, &[], None).unwrap_err();
        assert_eq!(e, BundleError::Version { major: 2, minor: 0 });
        assert!(
            e.to_string()
                .contains("implements 1.0, 1.1, 1.2, 1.3, 1.4, 1.5 and 1.6 only"),
            "{e}"
        );
        let mut v1_7 = v2.clone();
        v1_7.truncate(v1_7.len() - 4);
        v1_7.extend_from_slice(&1u16.to_le_bytes());
        v1_7.extend_from_slice(&7u16.to_le_bytes());
        assert_eq!(
            verify_bundle(&v1_7, &[], None).unwrap_err(),
            BundleError::Version { major: 1, minor: 7 }
        );
    }

    #[test]
    fn an_unimplemented_fold_law_names_both_laws() {
        let e = VerifyError::FoldLaw {
            domain: b"fa:register-fold:v3".to_vec(),
            version: 3,
        }
        .to_string();
        assert!(e.contains("`fa:register-fold:v3` version 3"), "{e}");
        assert!(e.contains("`fa:register-fold:v2` version 2 only"), "{e}");
    }
}

/// Acceptance test (`fa-r8zg.25`): `fa-verify` independently checks a format
/// 1.4 bundle's signed `Connector` provenance proof on `DocumentStub` against
/// the checkpoint-included `WitnessPolicy` (`TrustAnchorSet`) offline without
/// the book — accepting a valid scoped connector proof and rejecting wrong key,
/// wrong key purpose, another book's signature, 1-byte transcript alteration,
/// out-of-scope kind/party/account, and replayed sequence numbers.
#[cfg(test)]
#[test]
fn connector_grade_is_checked_offline() {
    use crate::checkpoint::witness::{
        KEY_PURPOSE_CHECKPOINT_WITNESS, KEY_PURPOSE_CONNECTOR, KEY_PURPOSE_DOCUMENT_SIGNER,
        WITNESS_POLICY_DOMAIN, WITNESS_POLICY_VERSION_V3,
    };
    use crate::checkpoint::{
        CHECKPOINT_BODY_DOMAIN, CHECKPOINT_OID_DOMAIN, CHECKPOINT_SIGNATURE_DOMAIN,
    };
    use crate::codec::Writer;
    use crate::ed25519::sign_for_test;
    use crate::envelope::{ENTRY_DIGEST_DOMAIN, KIND_ENTRY, PROPOSAL_DIGEST_DOMAIN};
    use crate::principal_keys::framed;
    use crate::tree::{leaf_hash, node_hash};

    let book_id = [0x44u8; 16];
    let branch_id = [0u8; 16];
    let doc_kind_bank: u8 = 3; // BankStatement
    let doc_kind_invoice: u8 = 1; // Invoice

    let pub_seed = [0x11u8; 32];
    let wit_seed = [0x22u8; 32];
    let doc_seed = [0x33u8; 32];
    let conn_seed = [0x44u8; 32];
    let rogue_seed = [0x55u8; 32];
    let (pub_pk, _) = sign_for_test(&pub_seed, b"init");
    let (wit_pk, _) = sign_for_test(&wit_seed, b"init");
    let (doc_pk, _) = sign_for_test(&doc_seed, b"init");
    let (conn_pk, _) = sign_for_test(&conn_seed, b"init");
    let (_rogue_pk, _) = sign_for_test(&rogue_seed, b"init");

    // 1. Build canonical v3 WitnessPolicy (TrustAnchorSet) with separate
    //    checkpoint_witness, document_signer, and scoped connector anchors.
    let mut anchors = vec![
        (
            signer_key_id(&wit_pk),
            wit_pk,
            "audit-witness",
            KEY_PURPOSE_CHECKPOINT_WITNESS,
            Vec::<u8>::new(),
            None::<&str>,
            None::<(&str, Vec<u8>, Vec<&str>, Vec<&str>)>,
        ),
        (
            signer_key_id(&doc_pk),
            doc_pk,
            "bank-doc-signer",
            KEY_PURPOSE_DOCUMENT_SIGNER,
            vec![doc_kind_bank],
            Some("acme-bank"),
            None,
        ),
        (
            signer_key_id(&conn_pk),
            conn_pk,
            "acme-connector",
            KEY_PURPOSE_CONNECTOR,
            Vec::new(),
            None,
            Some((
                "fa-import",
                vec![doc_kind_bank],
                vec!["acme-bank"],
                vec!["1010"],
            )),
        ),
    ];
    anchors.sort_by_key(|a| a.0);

    let mut wp = Writer::default();
    wp.u16(WITNESS_POLICY_VERSION_V3)
        .fixed(&book_id)
        .fixed(&branch_id)
        .u32(0)
        .u8(0) // previous_policy_oid = None
        .u16(1) // quorum = 1
        .count(anchors.len());
    for (_, pk, label, purposes, dkinds, party, scope) in &anchors {
        wp.fixed(pk)
            .bytes(label.as_bytes())
            .u8(*purposes)
            .count(dkinds.len());
        for &k in dkinds {
            wp.u8(k);
        }
        match party {
            Some(p) => {
                wp.u8(1).bytes(p.as_bytes());
            }
            None => {
                wp.u8(0);
            }
        }
        match scope {
            Some((cname, ckinds, parties, accts)) => {
                wp.u8(1).bytes(cname.as_bytes()).count(ckinds.len());
                for &k in ckinds {
                    wp.u8(k);
                }
                wp.count(parties.len());
                for p in parties {
                    wp.bytes(p.as_bytes());
                }
                wp.count(accts.len());
                for a in accts {
                    wp.bytes(a.as_bytes());
                }
            }
            None => {
                wp.u8(0);
            }
        }
    }
    wp.u8(0) // overlap_through_seq = None
        .bytes(b"Enroll scoped connector key");
    let wp_bytes = wp.buf;
    let wp_oid = framed(WITNESS_POLICY_DOMAIN, &[&wp_bytes]);

    // Helper: wrap proposal bytes into a complete fa:entry:v1 record + LeafEnvelope.
    let make_entry_leaf = |proposal: &[u8],
                           commit_seq: u64,
                           class: u16,
                           eff_day: Option<i32>,
                           accounts: &[u128],
                           units: &[u32]|
     -> (Vec<u8>, usize, Vec<u8>) {
        let proposal_digest = hash_parts(PROPOSAL_DIGEST_DOMAIN, &[proposal]);
        let mut env_w = Writer::default();
        env_w.u8(0).count(0); // envelope: plan_certificate=None, approvals=[]
        let envelope_part = env_w.buf;
        let entry_digest = hash_parts(ENTRY_DIGEST_DOMAIN, &[&proposal_digest, &envelope_part]);
        let mut record = Vec::with_capacity(proposal.len() + envelope_part.len() + 64);
        record.extend_from_slice(proposal);
        record.extend_from_slice(&envelope_part);
        record.extend_from_slice(&proposal_digest);
        record.extend_from_slice(&entry_digest);

        let mut leaf_w = Writer::default();
        leaf_w
            .u8(KIND_ENTRY)
            .fixed(&book_id)
            .fixed(&branch_id)
            .u64(commit_seq)
            .u32(0)
            .fixed(&entry_digest)
            .u16(class);
        match eff_day {
            Some(day) => {
                leaf_w.u8(1).i32(day);
            }
            None => {
                leaf_w.u8(0);
            }
        }
        leaf_w.count(accounts.len());
        for a in accounts {
            leaf_w.u128(*a);
        }
        leaf_w.count(units.len());
        for u in units {
            leaf_w.u32(*u);
        }
        (record, proposal.len(), leaf_w.buf)
    };

    // Helper: write a plain fa:entry:v1 Erasable field (digest + opt subject + nonce + bytes).
    let write_erasable = |w: &mut Writer, text: &[u8]| {
        w.fixed(&[0u8; 32]).u8(0).fixed(&[0u8; 24]).bytes(text);
    };

    // Leaf 0: PolicyControl (class 18) activating WitnessPolicy (SchemaChange kind 31).
    let mut wp_prop = Writer::default();
    wp_prop
        .u16(1) // schema_major
        .u16(1) // schema_minor (EXTENSIONS_MINOR)
        .fixed(&book_id)
        .fixed(&branch_id)
        .u16(18) // EntryClass::POLICY_CONTROL
        .i32(20_513) // effective_date 2026-03-01
        .u8(0); // document_date = None
    write_erasable(&mut wp_prop, b"Activate witness policy");
    wp_prop
        .u8(0) // effective_period = None
        .count(0) // legs = []
        .u8(1) // control = Some
        .u8(1) // ControlPayload::SchemaChange
        .u16(31) // SCHEMA_CHANGE_WITNESS_POLICY
        .bytes(&wp_bytes)
        .count(0) // unit_totals = []
        .u8(0) // base_totals = None
        .bytes(b"wp-0") // idempotency_key
        .u8(3) // EntryOrigin::Control
        .u16(3) // ControlKind::POLICY_ACTIVATION
        .fixed(&wp_oid)
        .u128(101) // principal_ref
        .u8(0) // session_ref = None
        .count(0) // evidence = []
        .count(0) // supersession = []
        .u8(0) // pending = None
        .count(0) // external_ids = []
        .count(0) // tags = []
        .count(0); // extensions = []
    let (wp_record, wp_prop_len, wp_env) = make_entry_leaf(&wp_prop.buf, 1, 18, None, &[], &[]);

    // Helper: build an Original entry leaf citing 1 or 2 bank statements,
    // sign a 2-leaf checkpoint over [wp_leaf, entry_leaf], and assemble a
    // canonical bundle of format 1.4, or of 1.6 with no recording records.
    type DocCite<'a> = ([u8; 32], [u8; 32], u8, &'a [u8], Option<Vec<u8>>);
    type DocSpec<'a> = (&'a [u8], u8, Option<Vec<u8>>);
    let build_bundle = |minor: u16, docs: &[DocSpec<'_>]| -> Vec<u8> {
        let recording = minor == FORMAT_MINOR_RECORDING_FACTS;
        let proven = docs.iter().filter(|(.., proof)| proof.is_some()).count() as u64;
        // Build citations sorted by (oid, commit, role).
        let mut cites: Vec<DocCite<'_>> = docs
            .iter()
            .map(|(bytes, kind, proof_bytes)| {
                let c = commit_of(*kind, bytes.len() as u64, &chunk_root(bytes));
                let oid = framed(b"fa:oid:document:v1", &[&book_id, &c]);
                (oid, c, *kind, *bytes, proof_bytes.clone())
            })
            .collect();
        cites.sort_by_key(|x| (x.0, x.1));

        let mut ep = Writer::default();
        ep.u16(1)
            .u16(1)
            .fixed(&book_id)
            .fixed(&branch_id)
            .u16(1) // EntryClass::ORIGINAL
            .i32(20_527) // 2026-03-15
            .u8(0); // document_date = None
        write_erasable(&mut ep, b"Connector bank statement entry");
        ep.u8(1).bytes(b"cal").bytes(b"2026-03").count(2);
        // Leg 0: Debit 1010 USD 100.00 (side, account, amount, base_amount, dims, memo, settles)
        ep.u8(0)
            .u128(1010)
            .u32(1)
            .i128(10_000)
            .u8(0) // base_amount = None
            .count(0) // dimension_set = []
            .u8(0) // memo = None
            .count(0); // settles = []
        // Leg 1: Credit 4000 USD 100.00
        ep.u8(1)
            .u128(4000)
            .u32(1)
            .i128(10_000)
            .u8(0)
            .count(0)
            .u8(0)
            .count(0);
        ep.u8(0) // control = None
            .count(1) // unit_totals
            .u32(1)
            .i128(10_000)
            .i128(10_000)
            .u8(0) // base_totals = None
            .bytes(b"entry-conn-1")
            .u8(0) // EntryOrigin::Intent
            .fixed(&[0u8; 32])
            .u16(1)
            .u128(202)
            .u8(0)
            .count(cites.len());
        for (oid, commit, _, _, _) in &cites {
            ep.fixed(oid).fixed(commit).u8(1); // role = Source (1)
        }
        ep.count(0).u8(0).count(0).count(0).count(0);

        let (entry_record, entry_prop_len, entry_env) =
            make_entry_leaf(&ep.buf, 2, 1, Some(20_527), &[1010, 4000], &[1]);

        let h0 = leaf_hash(&wp_env);
        let h1 = leaf_hash(&entry_env);
        let root = node_hash(&h0, &h1);

        // Sign TransparencyCheckpoint over the 2-leaf tree.
        let mut cp_body = Writer::default();
        cp_body
            .u16(1) // schema_major
            .u16(0) // schema_minor
            .fixed(&book_id)
            .fixed(&branch_id)
            .u64(2) // through_seq
            .u64(2) // leaf_count
            .fixed(&root)
            .fixed(&[0u8; 32]) // state_oid
            .fixed(&[0u8; 32]) // scope_index_root
            .fixed(&[0u8; 32]) // substrate_chain_commitment
            .u8(1)
            .fixed(&wp_oid) // witness_policy_oid = Some(wp_oid)
            .u8(0); // time_evidence_oid = None
        let body_digest = hash_parts(CHECKPOINT_BODY_DOMAIN, &[&cp_body.buf]);
        let mut sig_msg = CHECKPOINT_SIGNATURE_DOMAIN.to_vec();
        sig_msg.extend_from_slice(&body_digest);
        let (_, cp_sig) = sign_for_test(&pub_seed, &sig_msg);
        let mut cp_bytes = cp_body.buf;
        cp_bytes.extend_from_slice(&1u32.to_le_bytes());
        cp_bytes.extend_from_slice(&signer_key_id(&pub_pk));
        cp_bytes.extend_from_slice(&SCHEME_ED25519.to_le_bytes());
        cp_bytes.extend_from_slice(&64u32.to_le_bytes());
        cp_bytes.extend_from_slice(&cp_sig);
        let cp_oid = hash_parts(CHECKPOINT_OID_DOMAIN, &[&cp_bytes]);

        let mut stubs_sorted = cites;
        stubs_sorted.sort_by_key(|x| x.1);

        let manifest = Manifest {
            book_id,
            branch_id,
            through_seq: 2,
            leaf_count: 2,
            checkpoint_oid: cp_oid,
            scope: BundleScope::Entries(vec![1]),
            completeness: Completeness::FilterAttested,
        };
        let summary = Summary {
            format: (FORMAT_MAJOR, minor),
            entries: 1,
            documents: stubs_sorted.len() as u64,
            inline: stubs_sorted.len() as u64,
            balances: Vec::new(),
            approvals: Some(ApprovalSummary {
                records: 0,
                signed: 0,
                key_records: 0,
            }),
            closures: None,
            connector_proofs: (proven > 0).then_some(ConnectorProofSummary {
                stubs: proven,
                policy_records: 1,
            }),
            signer_proofs: None,
            recording_records: recording.then_some(RecordingSummary {
                records: 0,
                withheld_documents: 0,
            }),
        };

        let mut b = Writer::default();
        b.bytes(BUNDLE_FORMAT)
            .u16(FORMAT_MAJOR)
            .u16(minor)
            .fixed(&book_id)
            .fixed(&branch_id)
            .u64(2)
            .u64(2)
            .fixed(&cp_oid)
            .u8(SCOPE_ENTRIES)
            .count(1)
            .u64(1)
            .u8(COMPLETENESS_FILTER_ATTESTED)
            .bytes(&cp_bytes)
            // ProofSection::Members (1 member: leaf 1, sibling h0)
            .count(1)
            .bytes(&entry_env)
            .count(1)
            .fixed(&h0)
            // Entries (1 entry: leaf 1)
            .count(1)
            .u64(1)
            .u32(u32::try_from(entry_prop_len).unwrap())
            .bytes(&entry_record)
            .count(stubs_sorted.len());
        for (_, commit, kind, raw_doc, proof) in &stubs_sorted {
            let root = chunk_root(raw_doc);
            b.fixed(commit)
                .u8(*kind)
                .u64(raw_doc.len() as u64)
                .fixed(&root)
                .u8(1)
                .bytes(raw_doc);
            match proof {
                Some(proof) => b.u8(1).bytes(proof),
                None => b.u8(0),
            };
            if recording {
                b.u8(0); // signer_proof = None
            }
        }
        b.count(0) // balances = []
            .count(0) // approvals = []
            .count(0) // key_leaves = []
            .count(0) // closures = []
            // witness_policy_leaves (1 leaf: leaf 0, sibling h1)
            .count(1)
            .u64(0)
            .bytes(&wp_env)
            .count(1)
            .fixed(&h1)
            .u32(u32::try_from(wp_prop_len).unwrap())
            .bytes(&wp_record);
        if recording {
            b.count(0) // withheld documents = []
                .count(0); // recording_leaves = []
        }
        b.bytes(manifest_md(&manifest, &summary).as_bytes());
        b.buf
    };
    let build_v14_bundle = |docs: &[(&[u8], u8, Vec<u8>)]| -> Vec<u8> {
        let docs: Vec<DocSpec<'_>> = docs
            .iter()
            .map(|(bytes, kind, proof)| (*bytes, *kind, Some(proof.clone())))
            .collect();
        build_bundle(FORMAT_MINOR_CONNECTOR_PROOFS, &docs)
    };

    #[allow(clippy::too_many_arguments)]
    let make_att = |att_book: [u8; 16],
                    sign_book: [u8; 16],
                    seed: &[u8; 32],
                    cname: &str,
                    cver: &str,
                    kind: u8,
                    party: &str,
                    acct: &str,
                    doc: &[u8],
                    transcript: &[u8],
                    ts: i64,
                    seq: u64|
     -> Vec<u8> {
        let commit = commit_of(kind, doc.len() as u64, &chunk_root(doc));
        let td = framed(
            b"fa:connector-transcript:v1",
            &[cname.as_bytes(), cver.as_bytes(), &commit, transcript],
        );
        let msg = framed(
            connector::CONNECTOR_SIGNATURE_DOMAIN,
            &[
                &sign_book,
                cname.as_bytes(),
                cver.as_bytes(),
                &[kind],
                party.as_bytes(),
                acct.as_bytes(),
                &commit,
                &td,
                &ts.to_le_bytes(),
                &seq.to_le_bytes(),
            ],
        );
        let (pk, sig) = sign_for_test(seed, &msg);
        let mut w = Writer::default();
        w.u16(connector::CONNECTOR_ATTESTATION_VERSION)
            .fixed(&att_book)
            .bytes(cname.as_bytes())
            .bytes(cver.as_bytes())
            .fixed(&pk)
            .u8(kind)
            .bytes(party.as_bytes())
            .bytes(acct.as_bytes())
            .fixed(&commit)
            .fixed(&td)
            .fixed(&ts.to_le_bytes())
            .u64(seq)
            .fixed(&sig);
        w.buf
    };

    let doc_a = b"date,amount\n2026-03-15,100.00\n";
    let doc_b = b"date,amount\n2026-03-16,200.00\n";

    // Positive: valid scoped connector signature verifies completely offline!
    let ok_att = make_att(
        book_id,
        book_id,
        &conn_seed,
        "fa-import",
        "1",
        doc_kind_bank,
        "acme-bank",
        "1010",
        doc_a,
        b"GET /bank/2026-03 -> 200 OK",
        1_773_576_000,
        1,
    );
    let ok_bundle = build_v14_bundle(&[(doc_a, doc_kind_bank, ok_att.clone())]);
    let report = verify_bundle(&ok_bundle, &[pub_pk], None).expect("parse ok 1.4 bundle");
    assert!(
        report.verified(),
        "valid format 1.4 connector bundle must verify offline: {:?}",
        report.checks
    );
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.check == "connector_provenance" && matches!(c.grade, Grade::Pass))
    );

    // Format 1.6 judges the same proof the same way. Without a proof, nothing
    // would judge the policy it carries, so it may carry none.
    let recorded = |proof: Option<Vec<u8>>| {
        let bundle = build_bundle(
            FORMAT_MINOR_RECORDING_FACTS,
            &[(doc_a, doc_kind_bank, proof)],
        );
        verify_bundle(&bundle, &[pub_pk], None).expect("parse 1.6 bundle")
    };
    let report = recorded(Some(ok_att.clone()));
    assert!(report.verified(), "{:?}", report.checks);
    assert!(report.recording.is_some());
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.check == "connector_provenance" && matches!(c.grade, Grade::Pass))
    );
    let failed: Vec<&str> = recorded(None)
        .checks
        .iter()
        .filter(|c| c.grade != Grade::Pass)
        .map(|c| c.check)
        .collect();
    assert_eq!(failed, ["format"]);

    // Negative 1: wrong key (rogue key not in WitnessPolicy).
    let rogue_att = make_att(
        book_id,
        book_id,
        &rogue_seed,
        "fa-import",
        "1",
        doc_kind_bank,
        "acme-bank",
        "1010",
        doc_a,
        b"tr-rogue",
        1_773_576_000,
        2,
    );
    let rogue_report = verify_bundle(
        &build_v14_bundle(&[(doc_a, doc_kind_bank, rogue_att)]),
        &[pub_pk],
        None,
    )
    .unwrap();
    assert!(!rogue_report.verified());

    // Negative 2: wrong purpose (checkpoint_witness and document_signer keys).
    for wrong_seed in [&wit_seed, &doc_seed] {
        let wp_att = make_att(
            book_id,
            book_id,
            wrong_seed,
            "fa-import",
            "1",
            doc_kind_bank,
            "acme-bank",
            "1010",
            doc_a,
            b"tr-wrong-purpose",
            1_773_576_000,
            3,
        );
        let r = verify_bundle(
            &build_v14_bundle(&[(doc_a, doc_kind_bank, wp_att)]),
            &[pub_pk],
            None,
        )
        .unwrap();
        assert!(!r.verified());
        assert!(r.checks.iter().any(|c| {
            c.check == "connector_provenance"
                && matches!(&c.grade, Grade::Fail(m) if m.contains("connector purpose"))
        }));
    }

    // Negative 3: another book's signature.
    let other_book_att = make_att(
        book_id,
        [0x99u8; 16],
        &conn_seed,
        "fa-import",
        "1",
        doc_kind_bank,
        "acme-bank",
        "1010",
        doc_a,
        b"tr-other-book",
        1_773_576_000,
        4,
    );
    assert!(
        !verify_bundle(
            &build_v14_bundle(&[(doc_a, doc_kind_bank, other_book_att)]),
            &[pub_pk],
            None,
        )
        .unwrap()
        .verified()
    );

    // Negative 4: 1-byte tamper in signature / transcript digest.
    let mut tampered_att = ok_att.clone();
    let last = tampered_att.len() - 1;
    tampered_att[last] ^= 0x01;
    assert!(
        !verify_bundle(
            &build_v14_bundle(&[(doc_a, doc_kind_bank, tampered_att)]),
            &[pub_pk],
            None,
        )
        .unwrap()
        .verified()
    );

    // Negative 5: out-of-scope document kind, party, or account.
    let bad_kind = make_att(
        book_id,
        book_id,
        &conn_seed,
        "fa-import",
        "1",
        doc_kind_invoice,
        "acme-bank",
        "1010",
        doc_a,
        b"tr-bad-kind",
        1_773_576_000,
        5,
    );
    assert!(
        !verify_bundle(
            &build_v14_bundle(&[(doc_a, doc_kind_invoice, bad_kind)]),
            &[pub_pk],
            None,
        )
        .unwrap()
        .verified()
    );
    let bad_party = make_att(
        book_id,
        book_id,
        &conn_seed,
        "fa-import",
        "1",
        doc_kind_bank,
        "other-bank",
        "1010",
        doc_a,
        b"tr-bad-party",
        1_773_576_000,
        6,
    );
    assert!(
        !verify_bundle(
            &build_v14_bundle(&[(doc_a, doc_kind_bank, bad_party)]),
            &[pub_pk],
            None,
        )
        .unwrap()
        .verified()
    );
    let bad_acct = make_att(
        book_id,
        book_id,
        &conn_seed,
        "fa-import",
        "1",
        doc_kind_bank,
        "acme-bank",
        "9999",
        doc_a,
        b"tr-bad-acct",
        1_773_576_000,
        7,
    );
    assert!(
        !verify_bundle(
            &build_v14_bundle(&[(doc_a, doc_kind_bank, bad_acct)]),
            &[pub_pk],
            None,
        )
        .unwrap()
        .verified()
    );

    // Negative 6: replayed sequence number across two distinct documents in one bundle.
    let replay_b = make_att(
        book_id,
        book_id,
        &conn_seed,
        "fa-import",
        "1",
        doc_kind_bank,
        "acme-bank",
        "1010",
        doc_b,
        b"GET /bank/2026-03-16 -> 200 OK",
        1_773_576_060,
        1, // reuses sequence 1!
    );
    let replay_report = verify_bundle(
        &build_v14_bundle(&[
            (doc_a, doc_kind_bank, ok_att),
            (doc_b, doc_kind_bank, replay_b),
        ]),
        &[pub_pk],
        None,
    )
    .unwrap();
    assert!(!replay_report.verified());
    assert!(replay_report.checks.iter().any(|c| {
        c.check == "connector_provenance"
            && matches!(&c.grade, Grade::Fail(m) if m.contains("replay"))
    }));
}

pub(crate) mod approvals;
pub(crate) mod closures;
pub(crate) mod connector;
mod recording;
pub(crate) mod signer;

#[cfg(test)]
mod balance_assurance;
