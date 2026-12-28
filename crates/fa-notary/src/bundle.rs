//! Evidence bundles (`.fab`) and production receipts (plan §13.2,
//! Appendix A `Bundle` and `ProductionReceipt`), on the producer's side.
//!
//! ```text
//! bundle   = bytes("fa:bundle:v1") ‖ format_major u16 (1) ‖ format_minor u16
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
//!          ‖ completeness: 1 SeqRangeComplete  from u64 (0) ‖ to u64 (leaf_count)
//!                        | 2 ScopeIndexComplete
//!                        | 3 FilterAttested
//! completeness proof = scope 1: bytes(PrefixProof)
//!                    | scope 2: bytes(ScopeProof)
//!                    | scope 3: list(bytes(LeafEnvelope) ‖ list([32] accumulator path))
//! entry    = leaf_index u64 ‖ proposal_len u32 ‖ bytes(record) ‖ list(stub),
//!            strictly ascending by leaf_index; only journal entries (leaf
//!            kind 1). A scoped bundle's balance proofs disclose every
//!            checkpoint record payload, including evidence and access
//!            records, as format 1.2 states
//! stub     = doc_commit [32] ‖ kind u8 ‖ length u64 ‖ chunk_root [32]
//!            ‖ opt(bytes(document)), strictly ascending by doc_commit
//! balance  = bytes(fold_domain) ‖ fold_version u16 ‖ bytes(BalanceProof)
//! recording leaf = leaf_index u64 ‖ bytes(LeafEnvelope) ‖ list([32] accumulator path)
//!            ‖ proposal_len u32 ‖ bytes(record), strictly ascending by
//!            leaf_index, never a leaf that is also an entry of the bundle
//!
//! bundle_digest  = BLAKE3("fa:bundle:v1" ‖ bundle)
//!
//! receipt  = body ‖ signer_key_id [32] ‖ scheme u16 ‖ bytes(signature)
//! body     = bytes("fa:production-receipt:v1") ‖ bundle_digest [32]
//!          ‖ producer_principal u128 ‖ produced_at_seq u64
//!          ‖ capability_commitment [32] ‖ opt([32] time_evidence_oid)
//! receipt_digest = BLAKE3("fa:production-receipt:v1" ‖ body)
//! signed message = "fa:production-receipt-signature:v1" ‖ receipt_digest
//! ```
//!
//! A bundle is a pure function of its request and the checkpoint it is
//! produced against: the same scope against the same checkpoint is the
//! same bytes, so two productions of the same material compare equal. Who
//! produced it, when, and under which capability live in the detached
//! [`ProductionReceipt`], which the book's key signs over the body's
//! digest. `fa-verify` reads both with its own decoder; the two are
//! independent implementations of this one layout, held together by the
//! differential tests and a golden vector.
//!
//! Each scope admits one completeness claim: the whole prefix is
//! `SeqRangeComplete(0, leaf_count)`, one account's effective-day
//! interval is `ScopeIndexComplete` (any other index scope is refused with
//! FA-REF-126), and named entries are `FilterAttested`, reported as
//! `membership_only`, never complete.
//!
//! A stub carries the document's chunk root beside its kind and length:
//! together they are exactly what `doc_commit` commits, so an outsider
//! checks every stub against its commitment whether or not the bytes are
//! included.
//!
//! Each cited document is read as the producing capability may see it
//! (plan §9.6, doctrine 8; the facade reads through
//! `fa_journal::read_document_for`, decided before any read of the bytes).
//! A document it sees only as a redacted view gets a stub the view proves,
//! without bytes; inlining one is refused (FA-REF-128), since version 1.0
//! inlines a whole document or none of its bytes and carries no view.
//!
//! Each balance is a balance-recomputation proof under the register fold
//! law it names ([`BALANCE_FOLD_DOMAIN`] version [`BALANCE_FOLD_VERSION`]),
//! so a later fold law cannot silently change what an older bundle's
//! balance claim means.
//!
//! Version 1.0 carries a subset of Appendix A's bundle, by name: closures
//! hold the documents each entry's own evidence list cites (no events,
//! rules, approvals, supplemental evidence or attestations); there are no
//! redacted views, register cells, statements, certificates or findings.
//! A scoped bundle with balances is version 1.2, declaring the complete
//! checkpoint payload disclosure those proofs require. Otherwise a bundle
//! whose in-scope entries cite an approval is version 1.1 (bead fa-kae).
//! Both versions carry, after the balances, each cited approval's stored
//! record, ascending by identity, and every key generation in the prefix of
//! each principal with a signed approval among them, each with its
//! inclusion path, ascending by leaf. In 1.2 the approval/key lists are empty
//! when the selected entries cite no approval. Bundles with neither scoped
//! balances nor cited approvals stay 1.0, byte for byte.
//!
//! Version 1.6 adds the records behind an FRE 902(11) certification of the
//! in-scope entries: the corroborated clock records just before and just after
//! each entry, the newest registration of each principal that posted one,
//! every manual assertion on one, and every custody event of the documents
//! they cite whose import receipt is a leaf. An entry of the bundle is not
//! carried twice. The cited documents withheld in full are named, so a
//! certification cannot leave out an entry the bundle does not say cites one,
//! and nothing is carried for an entry that does. A bundle proves that each
//! record it carries is in the journal. That the journal holds no nearer clock
//! record, newer registration, further assertion or further custody event
//! rests on the producer's signed receipt.
//!
//! The facade's detached receipt carries the checkpoint's authenticated
//! TimeEvidence reference, when present. It names the observation within the
//! covered prefix, not a newly asserted physical production timestamp; later
//! ticks never change a production against an older checkpoint.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::evidence::{chunk_root, commitment, document_oid};
use fa_journal::refusal::{Outcome, Refusal, exit};
use fa_journal::{DocumentRead, KernelError};
use fa_model::{DecodeError, EncodeError, Entry, Id128, Oid, Reader, Writer};
use fgdb_crypto::Hasher;
use fgdb_types::{CommitSeq, VId};

use crate::checkpoint::{SignError, signer_key_id};
use crate::journal::Journal;
use crate::production::RecordingFacts;
use crate::scope::{ScopeIndex, ScopeRequest};
use crate::sign::CheckpointSigner;
use crate::sign::ed25519::check_public_key;
use crate::state::StoredCheckpoint;
use crate::tree::Digest;
use crate::{code, scope};

pub const BUNDLE_FORMAT: &[u8] = b"fa:bundle:v1";
pub const BUNDLE_DIGEST_DOMAIN: &[u8] = b"fa:bundle:v1";
/// The fa-verify format a bundle targets: 1.3 when carrying per-entry
/// `ProvenanceClosure` witnesses (`fa:closure:v1`, bead `fa-ge0y`); 1.2 for a
/// scoped bundle with balances; otherwise 1.1 when its in-scope entries cite an
/// approval; and 1.0 otherwise. Format 1.3 carries the approval/key sections
/// (plus scoped-balance disclosure when applicable) followed by one closure per
/// in-scope entry.
pub const FORMAT_MAJOR: u16 = 1;
pub const FORMAT_MINOR: u16 = 0;
pub const FORMAT_MINOR_APPROVALS: u16 = 1;
pub const FORMAT_MINOR_DISCLOSURE: u16 = 2;
pub const FORMAT_MINOR_PROVENANCE: u16 = 3;
pub const FORMAT_MINOR_CONNECTOR_PROOFS: u16 = 4;
/// 1.4 plus, on a stub, the signature a document signer made on a
/// `ThirdPartySigned` document (`fa:document-signature-record:v1`, bead
/// `fa-r8zg.22`). Emitted only when a stub carries one.
pub const FORMAT_MINOR_SIGNER_PROOFS: u16 = 5;
/// 1.5 plus, directly before `manifest_md`, the documents withheld in full
/// and the journal records an FRE 902(11) certification of the in-scope
/// entries states facts from (bead `fa-r8zg.46`). Emitted only when asked for:
/// a principal's registration names its program and model, and a manual
/// assertion carries its reason in words.
pub const FORMAT_MINOR_RECORDING_FACTS: u16 = 6;
pub const RECEIPT_FORMAT: &[u8] = b"fa:production-receipt:v1";
pub const RECEIPT_DIGEST_DOMAIN: &[u8] = b"fa:production-receipt:v1";
pub const RECEIPT_SIGNATURE_DOMAIN: &[u8] = b"fa:production-receipt-signature:v1";
/// The register fold law the balance proofs' claims are defined under:
/// posted debits and credits of (account, unit), holds excluded, through
/// an inclusive effective-day cutoff — the stock value the book's registers
/// fold under this domain (the tests pin it to `fa_registers`' own).
pub const BALANCE_FOLD_DOMAIN: &[u8] = b"fa:register-fold:v2";
pub const BALANCE_FOLD_VERSION: u16 = 2;

const SCOPE_PREFIX: u8 = 1;
const SCOPE_ACCOUNT: u8 = 2;
const SCOPE_ENTRIES: u8 = 3;
const COMPLETENESS_SEQ_RANGE: u8 = 1;
const COMPLETENESS_SCOPE_INDEX: u8 = 2;
const COMPLETENESS_FILTER_ATTESTED: u8 = 3;
const MAX_SIGNATURE_BYTES: usize = 1024;

fn hash(domain: &[u8], parts: &[&[u8]]) -> Digest {
    let mut h = Hasher::new();
    h.update(domain);
    for p in parts {
        h.update(p);
    }
    h.finalize().0
}

/// What a bundle covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleScope {
    /// Every leaf of the checkpoint's prefix (`SeqRangeComplete`).
    Prefix,
    /// A scope the index proves complete (`ScopeIndexComplete`): only an
    /// exact account's effective-day interval; the others are FA-REF-126.
    Index(ScopeRequest),
    /// Named entries, membership only (`FilterAttested`).
    Entries(Vec<VId>),
}

/// A balance to recompute: posted (debits, credits) of (account, unit)
/// through an inclusive effective-day cutoff, or every effective day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalanceRequest {
    pub account: VId,
    pub unit: u32,
    pub effective_through: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleRequest {
    pub scope: BundleScope,
    pub balances: Vec<BalanceRequest>,
    /// Include each cited document's bytes; otherwise its stub carries the
    /// commitment, kind and length only.
    pub inline_documents: bool,
}

/// A produced bundle: its canonical bytes and their digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub bytes: Vec<u8>,
    pub digest: Digest,
}

impl Bundle {
    /// Whether the bundle carries the records an FRE 902(11) certification of
    /// its entries states facts from (format 1.6), read from its own header.
    #[must_use]
    pub fn carries_recording_facts(&self) -> bool {
        let mut r = Reader::new(&self.bytes);
        let header = (|| {
            Ok::<_, DecodeError>((
                r.bytes(BUNDLE_FORMAT.len(), "bundle.format")? == BUNDLE_FORMAT,
                r.u16("bundle.format_major")?,
                r.u16("bundle.format_minor")?,
            ))
        })();
        header.is_ok_and(|header| header == (true, FORMAT_MAJOR, FORMAT_MINOR_RECORDING_FACTS))
    }
}

/// A cited document as a bundle lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentStub {
    pub doc_commit: [u8; 32],
    pub kind: u8,
    pub length: u64,
    /// The root of the document's 4 KiB chunk tree (plan §9.1).
    pub chunk_root: [u8; 32],
    pub inline: Option<Vec<u8>>,
    /// Format 1.4: canonical `fa:connector-attestation:v1` proof bytes when
    /// this document carries an authenticated `Connector` grade (`fa-r8zg.25`).
    pub connector_proof: Option<Vec<u8>>,
    /// Format 1.5: canonical `fa:document-signature-record:v1` bytes when this
    /// document carries a `ThirdPartySigned` grade intake verified (`fa-r8zg.22`).
    pub signer_proof: Option<Vec<u8>>,
}

/// `BLAKE3("fa:bundle:v1" ‖ bundle)`.
#[must_use]
pub fn bundle_digest(bundle: &[u8]) -> Digest {
    hash(BUNDLE_DIGEST_DOMAIN, &[bundle])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The civil date of a day count since 1970-01-01 (proleptic Gregorian).
fn civil(day: i32) -> String {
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

/// What the manifest says, in the form `manifest_md` restates it.
struct Manifest<'a> {
    book_id: [u8; 16],
    branch_id: [u8; 16],
    through_seq: u64,
    leaf_count: u64,
    checkpoint_oid: [u8; 32],
    scope: Scope<'a>,
}

enum Scope<'a> {
    Prefix,
    Account { account: u128, from: i32, to: i32 },
    Entries(&'a [u64]),
}

impl Manifest<'_> {
    fn encode(&self, w: &mut Writer) {
        w.fixed(&self.book_id)
            .fixed(&self.branch_id)
            .u64(self.through_seq)
            .u64(self.leaf_count)
            .fixed(&self.checkpoint_oid);
        match self.scope {
            Scope::Prefix => {
                w.u8(SCOPE_PREFIX)
                    .u8(COMPLETENESS_SEQ_RANGE)
                    .u64(0)
                    .u64(self.leaf_count);
            }
            Scope::Account { account, from, to } => {
                w.u8(SCOPE_ACCOUNT)
                    .u128(account)
                    .i32(from)
                    .i32(to)
                    .u8(COMPLETENESS_SCOPE_INDEX);
            }
            Scope::Entries(leaves) => {
                w.u8(SCOPE_ENTRIES)
                    .list(leaves, |w, i| {
                        w.u64(*i);
                    })
                    .u8(COMPLETENESS_FILTER_ATTESTED);
            }
        }
    }

    /// The text `fa-verify` regenerates and compares byte for byte.
    /// `approvals` is version 1.1/1.2/1.3/1.4's (records, signed records, key records).
    /// `closures` is version 1.3/1.4's (entries, total members, supplements).
    /// `connector_proofs` is version 1.4/1.5's and `signer_proofs` 1.5's (stub
    /// proof count, witness policy leaf count). Version 1.6 states each of the
    /// three only when the bundle carries it, and `recording` always.
    #[allow(clippy::too_many_arguments)]
    fn markdown(
        &self,
        minor: u16,
        entries: usize,
        documents: usize,
        inline: usize,
        balances: usize,
        approvals: Option<(usize, usize, usize)>,
        closures: Option<(usize, usize, usize)>,
        connector_proofs: Option<(usize, usize)>,
        signer_proofs: Option<(usize, usize)>,
        recording: Option<&RecordingSection>,
    ) -> String {
        let (scope, label, meaning) = match self.scope {
            Scope::Prefix => (
                "every leaf of the journal prefix".to_string(),
                "seq_range_complete",
                format!(
                    "leaves 0 to {}: every leaf is listed and recomputes the checkpoint's root",
                    self.leaf_count
                ),
            ),
            Scope::Account { account, from, to } => (
                format!(
                    "account {account:032x}, entries effective {} through {}",
                    civil(from),
                    civil(to)
                ),
                "scope_index_complete",
                "the account's entries in the interval are one gap-free run of the checkpoint's signed scope index".to_string(),
            ),
            Scope::Entries(leaves) => (
                format!("{} named journal leaves", leaves.len()),
                "membership_only",
                "each listed entry is in the journal; nothing is said about entries not listed"
                    .to_string(),
            ),
        };
        let laws = if balances == 0 {
            String::new()
        } else {
            format!(
                ", under register fold {} version {BALANCE_FOLD_VERSION}",
                String::from_utf8_lossy(BALANCE_FOLD_DOMAIN)
            )
        };
        let approvals = match approvals {
            None => String::new(),
            Some((records, signed, keys)) => {
                format!(
                    "- Approvals: {records} cited, {signed} signed, with {keys} principal key records\n"
                )
            }
        };
        let scoped_balances = !matches!(self.scope, Scope::Prefix) && balances > 0;
        let disclosure = if minor == FORMAT_MINOR_DISCLOSURE
            || (matches!(
                minor,
                FORMAT_MINOR_PROVENANCE
                    | FORMAT_MINOR_CONNECTOR_PROOFS
                    | FORMAT_MINOR_SIGNER_PROOFS
                    | FORMAT_MINOR_RECORDING_FACTS
            ) && scoped_balances)
        {
            format!(
                "- Payload disclosure: whole_checkpoint_prefix; all {} distinct checkpoint journal record payloads, including records outside the entry selection, evidence and access records. Each balance proof also carries any required migration witnesses.\n",
                self.leaf_count
            )
        } else {
            String::new()
        };
        let provenance = match closures {
            None => String::new(),
            Some((entry_count, members, supplements)) => {
                format!(
                    "- Provenance closures: {entry_count} entries, {members} members, {supplements} supplements (fa:closure:v1)\n"
                )
            }
        };
        let connector_section = match connector_proofs {
            None => String::new(),
            Some((stubs_count, policy_count)) => {
                format!(
                    "- Connector proofs: {stubs_count} stubs authenticated against {policy_count} witness policy records (fa:connector-attestation:v1)\n"
                )
            }
        };
        let signer_section = match signer_proofs {
            None => String::new(),
            Some((stubs_count, policy_count)) => {
                format!(
                    "- Document signer proofs: {stubs_count} stubs authenticated against {policy_count} witness policy records (fa:document-signature-record:v1)\n"
                )
            }
        };
        let recording_section = recording.map_or_else(String::new, |r| {
            format!(
                "- Recording records: {} clock, principal, assertion and custody records behind an FRE 902(11) certification of the entries; {} cited documents named as withheld in full\n",
                r.leaves.len(),
                r.withheld.len()
            )
        });
        format!(
            "# FrankenAccounting evidence bundle\n\
             \n\
             - Format: fa:bundle:v1, for fa-verify format {FORMAT_MAJOR}.{minor}\n\
             - Book: {}\n\
             - Branch: {}\n\
             - Known at: commit sequence {} ({} journal leaves)\n\
             - Checkpoint: {}\n\
             - Scope: {scope}\n\
             - Completeness: {label} ({meaning})\n\
             - Entries: {entries}, with their payloads\n\
             - Documents: {documents} cited, {inline} included\n\
             - Balances: {balances}{laws}\n\
             {disclosure}\
             {approvals}\
             {provenance}\
             {connector_section}\
             {signer_section}\
             {recording_section}\
             \n\
             Verify: fa-verify bundle <this file> --key <the book's checkpoint public key> [--receipt <its production receipt>]\n\
             \n\
             This text restates the manifest. It verifies nothing: fa-verify's report is the verification.\n",
            hex(&self.book_id),
            hex(&self.branch_id),
            self.through_seq,
            self.leaf_count,
            hex(&self.checkpoint_oid),
        )
    }
}

fn corrupt(what: impl Into<String>) -> KernelError {
    KernelError::Corrupt(what.into())
}

fn encode_failed(e: EncodeError) -> KernelError {
    KernelError::Model(fa_model::EntryError::Encode(e))
}

fn inline_withheld(oid: &Oid, contract: u16) -> Refusal {
    Refusal::new(
        code::INLINE_WITHHELD,
        exit::REFUSAL,
        format!(
            "document {} is governed by redaction contract {contract} and this capability reads only its redacted view: a v1 bundle inlines a whole document or none of its bytes",
            hex(&oid.0)
        ),
        "plan §9.6, §13.2 (a production discloses no more of a document than its capability may read)",
        "produce without inline documents (each stub still carries the commitment, kind, length and chunk root), or with a capability that also holds privileged",
    )
}

/// The standalone verifier's inline-document bound (`16 MiB`, matching
/// `registries/evidence_policy.toml` `max_document_bytes` and
/// `fa_verify::bundle::MAX_DOCUMENT_BYTES`).
pub const MAX_INLINE_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;
/// The standalone verifier's balance-proof list bound (`4096`, matching
/// `fa_verify::bundle::MAX_BALANCES`).
pub const MAX_BUNDLE_BALANCES: usize = 4096;

/// Refusal when a bundle request exceeds [`MAX_BUNDLE_BALANCES`].
#[must_use]
pub fn balance_limit(count: usize) -> Refusal {
    Refusal::new(
        code::BUNDLE_LIMIT,
        exit::REFUSAL,
        format!(
            "bundle requests {count} balances, exceeding the standalone verifier's limit of {MAX_BUNDLE_BALANCES}"
        ),
        "plan §13.2, §13.3 (a bundle never signs an inline document or balance list the standalone verifier's bounds reject)",
        "produce without inline documents (each stub still carries the commitment, kind, length and chunk root) when a cited document exceeds 16 MiB, or split the balance requests across bundles of at most 4096 balances",
    )
}

/// Refusal when an inline document in a bundle exceeds [`MAX_INLINE_DOCUMENT_BYTES`].
#[must_use]
pub fn inline_document_limit(oid: &Oid, length: u64) -> Refusal {
    Refusal::new(
        code::BUNDLE_LIMIT,
        exit::REFUSAL,
        format!(
            "document {} is {length} bytes, exceeding the standalone verifier's inline document limit of {MAX_INLINE_DOCUMENT_BYTES} bytes",
            hex(&oid.0)
        ),
        "plan §13.2, §13.3 (a bundle never signs an inline document or balance list the standalone verifier's bounds reject)",
        "produce without inline documents (each stub still carries the commitment, kind, length and chunk root) when a cited document exceeds 16 MiB, or split the balance requests across bundles of at most 4096 balances",
    )
}

/// What an entry's evidence list cites, ascending by `doc_commit`, one
/// citation per document (one document cited in two roles is one stub).
fn citations(payload: &[u8]) -> Result<Vec<([u8; 32], Oid)>, KernelError> {
    let entry = Entry::decode(payload)?;
    let mut cited: Vec<([u8; 32], Oid)> = entry
        .proposal
        .evidence
        .iter()
        .map(|e| (e.doc_commit, e.document_oid))
        .collect();
    cited.sort();
    cited.dedup_by_key(|(commit, _)| *commit);
    Ok(cited)
}

/// The stubs of the documents an entry cites, from what the producing
/// capability read of each ([`cited_documents`]). A document read only as
/// its redacted view gives the stub the view proves, without bytes, and
/// cannot be inlined (FA-REF-128). An inline document over 16 MiB is refused
/// (FA-REF-129) before hashing or cloning so the producer never signs a
/// bundle the standalone verifier rejects. Each stub must reproduce the
/// journal citation before any inline bytes are copied.
fn stubs(
    book_id: Id128,
    payload: &[u8],
    inline: bool,
    documents: &BTreeMap<Oid, DocumentRead>,
    connector_proofs: &BTreeMap<[u8; 32], Vec<u8>>,
    signer_proofs: &BTreeMap<[u8; 32], Vec<u8>>,
) -> Outcome<Vec<DocumentStub>> {
    let cited = citations(payload)?;
    let mut out = Vec::with_capacity(cited.len());
    for (commit, oid) in cited {
        let Some(read) = documents.get(&oid) else {
            return Err(corrupt(format!(
                "cited document {} was not read for this bundle",
                hex(&oid.0)
            )));
        };
        let mismatch = || {
            corrupt(format!(
                "cited document {} does not match the bundle's book and commitment",
                hex(&oid.0)
            ))
        };
        if document_oid(book_id, &commit) != oid {
            return Err(mismatch());
        }
        let (kind, length, root, inline_bytes) = match read {
            DocumentRead::Full(doc) => {
                if inline && doc.bytes.len() > MAX_INLINE_DOCUMENT_BYTES {
                    return Ok(Err(inline_document_limit(&oid, doc.bytes.len() as u64)));
                }
                if doc.book_id != book_id {
                    return Err(mismatch());
                }
                (
                    doc.kind,
                    doc.bytes.len() as u64,
                    chunk_root(&doc.bytes),
                    inline.then_some(doc.bytes.as_slice()),
                )
            }
            DocumentRead::Redacted(view) if inline => {
                return Ok(Err(inline_withheld(&oid, view.contract)));
            }
            DocumentRead::Redacted(view) => {
                if view.original != oid || view.doc_commit != commit {
                    return Err(mismatch());
                }
                (view.kind, view.size, view.chunk_root(), None)
            }
        };
        if commitment(kind, length, &root) != commit {
            return Err(mismatch());
        }
        out.push(DocumentStub {
            doc_commit: commit,
            kind,
            length,
            chunk_root: root,
            inline: inline_bytes.map(<[u8]>::to_vec),
            connector_proof: connector_proofs.get(&commit).cloned(),
            signer_proof: signer_proofs.get(&commit).cloned(),
        });
    }
    Ok(Ok(out))
}

fn not_in_prefix(vid: VId, through: CommitSeq) -> Refusal {
    Refusal::new(
        code::NOT_IN_PREFIX,
        exit::REFUSAL,
        format!(
            "entry {:032x} is not in the accumulator prefix through {}",
            vid.0, through.0
        ),
        "plan §13.1 (membership is proved only within an authenticated prefix)",
        "produce against a checkpoint published after the entry was recorded",
    )
}

fn not_an_entry(vid: VId) -> Refusal {
    Refusal::new(
        code::NOT_IN_PREFIX,
        exit::REFUSAL,
        format!(
            "vertex {:032x} is an accumulated evidence record, not a journal entry",
            vid.0
        ),
        "plan §13.2 (a bundle's entries are journal entries; evidence records are bound by their envelopes)",
        "name the entries the evidence supports; prove the record itself with `fa proof inclusion --entry <vid> --with-record`",
    )
}

/// The leaves a bundle's scope holds, ascending; the completeness proof of
/// that scope; and, for named entries, the named leaf indices.
struct InScope {
    indices: Vec<usize>,
    proof: Vec<u8>,
    leaves: Vec<u64>,
}

/// Resolve a named selection in one pass over the prefix, retaining only
/// requested identities. Repeating `Journal::leaf_index` for every name
/// costs O(names * journal leaves); this join costs O((names + leaves) *
/// log(names)) and O(names) memory. Refusals still follow request order,
/// and repeated identities keep the first matching leaf, as before.
fn named_indices(
    leaves: impl Iterator<Item = (usize, VId, bool)>,
    vids: &[VId],
    through: CommitSeq,
) -> Result<Vec<usize>, Refusal> {
    let mut wanted: BTreeMap<VId, Option<(usize, bool)>> =
        vids.iter().map(|vid| (*vid, None)).collect();
    let mut remaining = wanted.len();
    if remaining == 0 {
        return Ok(Vec::new());
    }
    for (index, vid, is_entry) in leaves {
        if let Some(found) = wanted.get_mut(&vid)
            && found.is_none()
        {
            *found = Some((index, is_entry));
            remaining -= 1;
            if remaining == 0 {
                break;
            }
        }
    }
    let mut run = Vec::with_capacity(wanted.len());
    for vid in vids {
        match wanted.get(vid).copied().flatten() {
            Some((index, true)) => run.push(index),
            Some((_, false)) => return Err(not_an_entry(*vid)),
            None => return Err(not_in_prefix(*vid, through)),
        }
    }
    run.sort_unstable();
    run.dedup();
    Ok(run)
}

/// The scope `request` names over `journal`, or its refusal (FA-REF-129 when
/// `request.balances` exceeds 4096, FA-REF-126 for an index scope other than
/// one account, FA-REF-120 for a named entry outside the prefix). A caller
/// that reads only the indices passes `prove: false`: scope admission does
/// not need to allocate or hash any Merkle paths.
fn in_scope(journal: &Journal, request: &BundleRequest, prove: bool) -> Outcome<InScope> {
    if request.balances.len() > MAX_BUNDLE_BALANCES {
        return Ok(Err(balance_limit(request.balances.len())));
    }
    let (indices, proof, leaves): (Vec<usize>, Vec<u8>, Vec<u64>) = match &request.scope {
        BundleScope::Prefix => (
            (0..journal.leaves.len())
                .filter(|i| journal.leaves[*i].envelope.is_entry())
                .collect(),
            if prove {
                journal.prefix_proof()?
            } else {
                Vec::new()
            },
            Vec::new(),
        ),
        BundleScope::Index(req) => {
            let (account, from, to) = match scope::account_interval(req) {
                Ok(interval) => interval,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if !prove {
                let indices = journal
                    .leaves
                    .iter()
                    .enumerate()
                    .filter(|(_, leaf)| {
                        leaf.envelope
                            .effective_day
                            .is_some_and(|day| from <= day && day <= to)
                    })
                    .flat_map(|(i, leaf)| {
                        leaf.envelope
                            .account_vids
                            .iter()
                            .filter(move |vid| **vid == account)
                            .map(move |_| i)
                    })
                    .collect();
                return Ok(Ok(InScope {
                    indices,
                    proof: Vec::new(),
                    leaves: Vec::new(),
                }));
            }
            let index = ScopeIndex::of(journal);
            let proof = index.proof(journal, account.0, from, to)?;
            let (lo, hi) = index.range(account.0, from, to);
            let mut run: Vec<usize> = index
                .tuples()
                .get(lo..hi)
                .unwrap_or_default()
                .iter()
                .map(|t| usize::try_from(t.leaf_index).unwrap_or(usize::MAX))
                .collect();
            run.sort_unstable();
            (run, proof, Vec::new())
        }
        BundleScope::Entries(vids) => {
            let run = match named_indices(
                journal
                    .leaves
                    .iter()
                    .enumerate()
                    .map(|(i, leaf)| (i, leaf.vid, leaf.envelope.is_entry())),
                vids,
                journal.through_seq,
            ) {
                Ok(run) => run,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let leaves = run.iter().map(|i| *i as u64).collect();
            if !prove {
                return Ok(Ok(InScope {
                    indices: run,
                    proof: Vec::new(),
                    leaves,
                }));
            }
            let mut members: Vec<(&[u8], Vec<Digest>)> = Vec::with_capacity(run.len());
            for i in &run {
                let leaf = journal
                    .leaves
                    .get(*i)
                    .ok_or_else(|| corrupt("a named leaf outside the prefix"))?;
                let path = journal
                    .leaf_path(*i)
                    .ok_or_else(|| corrupt("inclusion path outside the tree"))?;
                members.push((leaf.envelope_bytes.as_slice(), path));
            }
            let mut w = Writer::with_capacity(256 * run.len());
            w.list(&members, |w, (envelope, path)| {
                w.bytes(envelope).list(path, |w, d| {
                    w.fixed(d);
                });
            });
            (run, w.finish().map_err(encode_failed)?, leaves)
        }
    };
    Ok(Ok(InScope {
        indices,
        proof,
        leaves,
    }))
}

/// The documents the bundle `request` asks for cites, each once, in the
/// order [`assemble`] stubs them: what the producer reads, as its
/// capability may see each one, before assembling (plan §9.6, doctrine 8).
/// The scope is refused here exactly as `assemble` refuses it, so nothing
/// is read for a bundle that cannot be produced.
pub fn cited_documents(journal: &Journal, request: &BundleRequest) -> Outcome<Vec<Oid>> {
    let scope = match in_scope(journal, request, false)? {
        Ok(scope) => scope,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for i in &scope.indices {
        let leaf = journal
            .leaves
            .get(*i)
            .ok_or_else(|| corrupt("an in-scope leaf outside the prefix"))?;
        for (_, oid) in citations(&leaf.payload)? {
            if seen.insert(oid) {
                out.push(oid);
            }
        }
    }
    Ok(Ok(out))
}

/// The approvals the bundle `request`'s in-scope entries cite, ascending
/// and distinct: the records the producer reads before assembling (format
/// 1.1, bead fa-kae). The scope is refused here exactly as `assemble`
/// refuses it.
pub fn cited_approvals(journal: &Journal, request: &BundleRequest) -> Outcome<Vec<VId>> {
    let scope = match in_scope(journal, request, false)? {
        Ok(scope) => scope,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut out = BTreeSet::new();
    for i in &scope.indices {
        let leaf = journal
            .leaves
            .get(*i)
            .ok_or_else(|| corrupt("an in-scope leaf outside the prefix"))?;
        out.extend(approvals_of(&leaf.payload)?);
    }
    Ok(Ok(out.into_iter().collect()))
}

/// The journal entry identities inside `request`'s scope, ascending by leaf
/// order: used to read each entry's provenance closure at the checkpoint's
/// `through_seq` (format 1.3, bead `fa-ge0y`).
pub fn in_scope_entry_vids(journal: &Journal, request: &BundleRequest) -> Outcome<Vec<VId>> {
    let scope = match in_scope(journal, request, false)? {
        Ok(scope) => scope,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut out = Vec::with_capacity(scope.indices.len());
    for i in &scope.indices {
        let leaf = journal
            .leaves
            .get(*i)
            .ok_or_else(|| corrupt("an in-scope leaf outside the prefix"))?;
        out.push(leaf.vid);
    }
    Ok(Ok(out))
}

fn approvals_of(payload: &[u8]) -> Result<Vec<VId>, KernelError> {
    Ok(Entry::decode(payload)?
        .approvals
        .iter()
        .map(|a| a.approval_vid)
        .collect())
}

/// Assemble the bundle `request` asks for over `journal`, against the
/// checkpoint `checkpoint` stands for (the caller has recomputed both from
/// the journal; [`crate::bundle_basis`]). `documents` holds what the
/// producing capability read of each document [`cited_documents`] names.
/// A scope whose entries cite an approval needs [`assemble_with_runs`] and
/// the approval records.
pub fn assemble(
    journal: &Journal,
    checkpoint: &StoredCheckpoint,
    request: &BundleRequest,
    documents: &BTreeMap<Oid, DocumentRead>,
) -> Outcome<Bundle> {
    assemble_with_runs(
        journal,
        checkpoint,
        request,
        documents,
        &BTreeMap::new(),
        &BTreeMap::new(),
    )
}

/// [`assemble`], with the migration run bodies its balances need (read with
/// [`crate::migration_balance::bundle_run_bodies`]); a needed body that is
/// absent is refused. In a prefix bundle a balance whose cell selects
/// migration candidates is proved in the migration-aware v2 format, any
/// other in v1: the bundle itself carries every entry payload those proofs'
/// selection rests on, and a non-entry leaf is excluded on its signed
/// envelope kind. An account or entries bundle cannot, so its balances
/// are payload-complete v3/v4, carrying every prefix record; format 1.2
/// declares that whole-prefix disclosure separately from the entry selection.
/// The facade admits whole-book read before assembling any bundle. `approvals` holds the
/// stored record of each approval [`cited_approvals`] names; a cited one
/// that is absent is refused.
pub fn assemble_with_runs(
    journal: &Journal,
    checkpoint: &StoredCheckpoint,
    request: &BundleRequest,
    documents: &BTreeMap<Oid, DocumentRead>,
    run_bodies: &dyn crate::migration_balance::MigrationSourceInputs,
    approvals: &BTreeMap<VId, Vec<u8>>,
) -> Outcome<Bundle> {
    assemble_with_closures(
        journal, checkpoint, request, documents, run_bodies, approvals, None,
    )
}

/// [`assemble_with_runs`], optionally embedding per-entry `ProvenanceClosure`
/// witnesses (`fa:closure:v1`, format 1.3, plan §9.2 & §13.2, bead `fa-ge0y`).
/// When `closures` is `None`, formats 1.0/1.1/1.2 are emitted byte-for-byte
/// identically; when `Some`, every in-scope entry's closure (as known at
/// `checkpoint.through_seq`) is bound in format 1.3.
pub fn assemble_with_closures(
    journal: &Journal,
    checkpoint: &StoredCheckpoint,
    request: &BundleRequest,
    documents: &BTreeMap<Oid, DocumentRead>,
    run_bodies: &dyn crate::migration_balance::MigrationSourceInputs,
    approvals: &BTreeMap<VId, Vec<u8>>,
    closures: Option<&BTreeMap<VId, fa_journal::evidence::ProvenanceClosure>>,
) -> Outcome<Bundle> {
    assemble_with_connector_proofs(
        journal,
        checkpoint,
        request,
        documents,
        run_bodies,
        approvals,
        closures,
        &BTreeMap::new(),
    )
}

/// [`assemble_with_closures`], optionally embedding signed connector transcript
/// proofs (`fa:connector-attestation:v1`, format 1.4, bead `fa-r8zg.25`) on
/// matching `DocumentStub` rows together with the checkpoint-included
/// `WitnessPolicy` leaves. When no stub matches `connector_proofs`, formats
/// 1.0–1.3 are emitted byte-for-byte identically.
#[allow(clippy::too_many_arguments)]
pub fn assemble_with_connector_proofs(
    journal: &Journal,
    checkpoint: &StoredCheckpoint,
    request: &BundleRequest,
    documents: &BTreeMap<Oid, DocumentRead>,
    run_bodies: &dyn crate::migration_balance::MigrationSourceInputs,
    approvals: &BTreeMap<VId, Vec<u8>>,
    closures: Option<&BTreeMap<VId, fa_journal::evidence::ProvenanceClosure>>,
    connector_proofs: &BTreeMap<[u8; 32], Vec<u8>>,
) -> Outcome<Bundle> {
    assemble_with_provenance_proofs(
        journal,
        checkpoint,
        request,
        documents,
        run_bodies,
        approvals,
        closures,
        connector_proofs,
        &BTreeMap::new(),
        None,
    )
}

/// [`assemble_with_connector_proofs`], also embedding the signature a document
/// signer made on each cited `ThirdPartySigned` document
/// (`fa:document-signature-record:v1`, format 1.5, bead `fa-r8zg.22`), keyed
/// by document commitment like `connector_proofs`. When no stub matches
/// `signer_proofs`, formats 1.0–1.4 are emitted byte-for-byte identically.
///
/// With `recording_facts` the bundle is format 1.6 and also carries the
/// records an FRE 902(11) certification of its accounting entries states
/// facts from (bead `fa-r8zg.46`). The set holds the documents withheld in
/// full; the bundle names those its entries cite. The certification leaves out
/// an entry that cites one, so no record is carried for that entry. With
/// `None`, no byte changes.
#[allow(clippy::too_many_arguments)]
pub fn assemble_with_provenance_proofs(
    journal: &Journal,
    checkpoint: &StoredCheckpoint,
    request: &BundleRequest,
    documents: &BTreeMap<Oid, DocumentRead>,
    run_bodies: &dyn crate::migration_balance::MigrationSourceInputs,
    approvals: &BTreeMap<VId, Vec<u8>>,
    closures: Option<&BTreeMap<VId, fa_journal::evidence::ProvenanceClosure>>,
    connector_proofs: &BTreeMap<[u8; 32], Vec<u8>>,
    signer_proofs: &BTreeMap<[u8; 32], Vec<u8>>,
    recording_facts: Option<&BTreeSet<Oid>>,
) -> Outcome<Bundle> {
    let statement = journal.statement();
    if checkpoint.checkpoint.body.statement != statement {
        return Err(corrupt(
            "the checkpoint is not the journal prefix's statement",
        ));
    }
    let InScope {
        indices,
        proof,
        leaves,
    } = match in_scope(journal, request, true)? {
        Ok(scope) => scope,
        Err(refusal) => return Ok(Err(refusal)),
    };

    let mut entries = Vec::with_capacity(indices.len());
    let mut entry_vids = Vec::with_capacity(indices.len());
    for i in &indices {
        let leaf = journal
            .leaves
            .get(*i)
            .ok_or_else(|| corrupt("an in-scope leaf outside the prefix"))?;
        let proposal_len = u32::try_from(leaf.proposal_len)
            .map_err(|_| corrupt("proposal longer than u32::MAX bytes"))?;
        let stubs = match stubs(
            statement.book_id,
            &leaf.payload,
            request.inline_documents,
            documents,
            connector_proofs,
            signer_proofs,
        )? {
            Ok(stubs) => stubs,
            Err(refusal) => return Ok(Err(refusal)),
        };
        entries.push((*i as u64, proposal_len, &leaf.payload, stubs));
        entry_vids.push((*i as u64, leaf.vid));
    }
    let complete = !matches!(request.scope, BundleScope::Prefix);
    let mut balances = Vec::with_capacity(request.balances.len());
    let mut proofs = crate::migration_balance::BalanceProofs::new(journal);
    for b in &request.balances {
        let proof = proofs.prove(b.account, b.unit, b.effective_through, run_bodies, complete)?;
        match proof {
            Ok(proof) => balances.push(proof),
            Err(refusal) => return Ok(Err(refusal)),
        }
    }

    // Format 1.1/1.2/1.3: the approvals the in-scope entries cite, and every key
    // generation in the prefix of each principal that signed one of them.
    let mut cited = BTreeSet::new();
    for (_, _, payload, _) in &entries {
        cited.extend(approvals_of(payload)?);
    }
    let mut records: Vec<&[u8]> = Vec::with_capacity(cited.len());
    let mut signers = BTreeSet::new();
    let mut signed = 0;
    for vid in &cited {
        let Some(record) = approvals.get(vid) else {
            return Err(corrupt(format!(
                "cited approval {:032x} was not read for this bundle",
                vid.0
            )));
        };
        if let Some(principal) = fa_journal::principal_key::approval_signer(record)? {
            signers.insert(principal);
            signed += 1;
        }
        records.push(record);
    }
    let keys = key_leaves(journal, statement.book_id, &signers)?;

    // Format 1.3: per-entry provenance closures as known at checkpoint.through_seq.
    let mut encoded_closures: Vec<(u64, VId, &fa_journal::evidence::ProvenanceClosure)> =
        Vec::new();
    let closure_counts = if let Some(closure_map) = closures {
        let mut total_members = 0usize;
        let mut total_supplements = 0usize;
        encoded_closures.reserve(entry_vids.len());
        for (leaf_index, vid) in &entry_vids {
            let Some(closure) = closure_map.get(vid) else {
                return Err(corrupt(format!(
                    "provenance closure for entry {:032x} (leaf {leaf_index}) was not read for this bundle",
                    vid.0
                )));
            };
            for m in &closure.members {
                if let Some(seq) = m.recorded_at
                    && seq > statement.through_seq
                {
                    return Err(corrupt(format!(
                        "provenance closure for entry {:032x} includes member recorded at seq {} past checkpoint through_seq {}",
                        vid.0, seq.0, statement.through_seq.0
                    )));
                }
                if m.kind == fa_journal::evidence::ClosureKind::Supplement {
                    total_supplements += 1;
                }
            }
            total_members += closure.members.len();
            encoded_closures.push((*leaf_index, *vid, closure));
        }
        Some((encoded_closures.len(), total_members, total_supplements))
    } else {
        None
    };

    let connector_stub_count: usize = entries
        .iter()
        .flat_map(|e| &e.3)
        .filter(|s| s.connector_proof.is_some())
        .count();
    let signer_stub_count: usize = entries
        .iter()
        .flat_map(|e| &e.3)
        .filter(|s| s.signer_proof.is_some())
        .count();
    let wp_leaves = if connector_stub_count > 0 || signer_stub_count > 0 {
        witness_policy_leaves(journal, statement.book_id)?
    } else {
        Vec::new()
    };
    let connector_counts =
        (connector_stub_count > 0).then_some((connector_stub_count, wp_leaves.len()));
    let signer_counts = (signer_stub_count > 0).then_some((signer_stub_count, wp_leaves.len()));

    let recording = recording_facts
        .map(|withheld| RecordingSection::of(journal, &indices, withheld))
        .transpose()?;

    let minor = if recording.is_some() {
        FORMAT_MINOR_RECORDING_FACTS
    } else if signer_counts.is_some() {
        FORMAT_MINOR_SIGNER_PROOFS
    } else if connector_counts.is_some() {
        FORMAT_MINOR_CONNECTOR_PROOFS
    } else if closure_counts.is_some() {
        FORMAT_MINOR_PROVENANCE
    } else if complete && !balances.is_empty() {
        FORMAT_MINOR_DISCLOSURE
    } else if !cited.is_empty() {
        FORMAT_MINOR_APPROVALS
    } else {
        FORMAT_MINOR
    };
    let approval_counts = (minor != FORMAT_MINOR).then_some((records.len(), signed, keys.len()));

    let scope = match &request.scope {
        BundleScope::Prefix => Scope::Prefix,
        BundleScope::Index(ScopeRequest::Account { account, from, to }) => Scope::Account {
            account: account.0,
            from: *from,
            to: *to,
        },
        BundleScope::Index(_) => {
            return Err(corrupt("an index scope other than one account was proved"));
        }
        BundleScope::Entries(_) => Scope::Entries(&leaves),
    };
    let manifest = Manifest {
        book_id: statement.book_id.0,
        branch_id: statement.branch_id.0,
        through_seq: statement.through_seq.0,
        leaf_count: statement.leaf_count,
        checkpoint_oid: checkpoint.oid.0,
        scope,
    };
    let documents: usize = entries.iter().map(|e| e.3.len()).sum();
    let inline = entries
        .iter()
        .flat_map(|e| &e.3)
        .filter(|s| s.inline.is_some())
        .count();
    let markdown = manifest.markdown(
        minor,
        entries.len(),
        documents,
        inline,
        balances.len(),
        approval_counts,
        // 1.6 always has the section, and states it only when it holds one.
        closure_counts.filter(|(n, ..)| *n > 0 || recording.is_none()),
        connector_counts,
        signer_counts,
        recording.as_ref(),
    );
    let signer_format = matches!(
        minor,
        FORMAT_MINOR_SIGNER_PROOFS | FORMAT_MINOR_RECORDING_FACTS
    );
    let proof_format = signer_format || minor == FORMAT_MINOR_CONNECTOR_PROOFS;

    let mut w = Writer::with_capacity(
        4096 + proof.len()
            + entries.iter().map(|e| e.2.len() + 64).sum::<usize>()
            + balances.iter().map(Vec::len).sum::<usize>(),
    );
    w.bytes(BUNDLE_FORMAT).u16(FORMAT_MAJOR).u16(minor);
    manifest.encode(&mut w);
    w.bytes(&checkpoint.bytes);
    match request.scope {
        BundleScope::Prefix | BundleScope::Index(_) => {
            w.bytes(&proof);
        }
        // The membership list is already in canonical list form.
        BundleScope::Entries(_) => {
            w.fixed(&proof);
        }
    }
    w.list(&entries, |w, (index, proposal_len, payload, stubs)| {
        w.u64(*index)
            .u32(*proposal_len)
            .bytes(payload)
            .list(stubs, |w, s| {
                w.fixed(&s.doc_commit)
                    .u8(s.kind)
                    .u64(s.length)
                    .fixed(&s.chunk_root)
                    .opt(s.inline.as_ref(), |w, bytes| {
                        w.bytes(bytes);
                    });
                if proof_format {
                    w.opt(s.connector_proof.as_ref(), |w, bytes| {
                        w.bytes(bytes);
                    });
                }
                if signer_format {
                    w.opt(s.signer_proof.as_ref(), |w, bytes| {
                        w.bytes(bytes);
                    });
                }
            });
    });
    w.list(&balances, |w, proof| {
        w.bytes(BALANCE_FOLD_DOMAIN)
            .u16(BALANCE_FOLD_VERSION)
            .bytes(proof);
    });
    if approval_counts.is_some() {
        w.list(&records, |w, record| {
            w.bytes(record);
        });
        write_leaves(&mut w, journal, &keys)?;
    }
    if closure_counts.is_some() || proof_format {
        w.list(&encoded_closures, |w, (leaf_index, vid, closure)| {
            w.u64(*leaf_index)
                .u128(vid.0)
                .fixed(&closure.original_digest)
                .fixed(&closure.digest)
                .list(&closure.members, |w, m| {
                    w.u8(m.kind.tag())
                        .opt(m.vid.as_ref(), |w, vid| {
                            w.u128(vid.0);
                        })
                        .opt(m.digest.as_ref(), |w, d| {
                            w.fixed(d);
                        })
                        .opt(m.role.as_ref(), |w, r| {
                            w.u8(*r);
                        })
                        .opt(m.recorded_at.as_ref(), |w, seq| {
                            w.u64(seq.0);
                        });
                });
        });
    }
    if proof_format {
        write_leaves(&mut w, journal, &wp_leaves)?;
    }
    if let Some(recording) = &recording {
        w.list(&recording.withheld, |w, document| {
            w.fixed(&document.0);
        });
        write_leaves(&mut w, journal, &recording.leaves)?;
    }
    w.str(&markdown);
    let bytes = w.finish().map_err(encode_failed)?;
    Ok(Ok(Bundle {
        digest: bundle_digest(&bytes),
        bytes,
    }))
}

/// Write journal leaves the bundle carries beside its entries, each with its
/// envelope, inclusion path and record: `leaf_index u64 ‖ bytes(LeafEnvelope)
/// ‖ list([32] accumulator path) ‖ proposal_len u32 ‖ bytes(record)`.
fn write_leaves(
    w: &mut Writer,
    journal: &Journal,
    leaves: &[(usize, Vec<Digest>)],
) -> Result<(), KernelError> {
    let mut rows = Vec::with_capacity(leaves.len());
    for (i, path) in leaves {
        let leaf = journal
            .leaves
            .get(*i)
            .ok_or_else(|| corrupt("a carried leaf outside the prefix"))?;
        let proposal_len = u32::try_from(leaf.proposal_len)
            .map_err(|_| corrupt("proposal longer than u32::MAX bytes"))?;
        rows.push((*i as u64, leaf, path.as_slice(), proposal_len));
    }
    w.list(&rows, |w, (index, leaf, path, proposal_len)| {
        w.u64(*index)
            .bytes(&leaf.envelope_bytes)
            .list(path, |w, d| {
                w.fixed(d);
            })
            .u32(*proposal_len)
            .bytes(&leaf.payload);
    });
    Ok(())
}

/// What format 1.6 adds to 1.5's sections (bead `fa-r8zg.46`).
struct RecordingSection {
    /// The documents withheld in full that the in-scope accounting entries
    /// cite, ascending.
    withheld: Vec<Oid>,
    /// The leaves an FRE 902(11) certification of those entries rests on,
    /// ascending by leaf index, with their inclusion paths.
    leaves: Vec<(usize, Vec<Digest>)>,
}

impl RecordingSection {
    fn of(
        journal: &Journal,
        in_scope: &[usize],
        withheld: &BTreeSet<Oid>,
    ) -> Result<Self, KernelError> {
        let (withheld, leaves) = RecordingFacts::behind(journal, in_scope, withheld)?;
        Ok(Self {
            withheld: withheld.into_iter().collect(),
            leaves: leaves
                .into_iter()
                .map(|i| {
                    let path = journal
                        .leaf_path(i)
                        .ok_or_else(|| corrupt("inclusion path outside the tree"))?;
                    Ok((i, path))
                })
                .collect::<Result<_, KernelError>>()?,
        })
    }
}

/// Every `WitnessPolicy` (`TrustAnchorSet`) leaf `journal` holds for `book`,
/// ascending by leaf index, with its Merkle inclusion path (`fa-r8zg.25`).
fn witness_policy_leaves(
    journal: &Journal,
    book: fa_model::Id128,
) -> Result<Vec<(usize, Vec<Digest>)>, KernelError> {
    let wanted: BTreeSet<VId> = fa_journal::witness_policy::witness_policy_chain_vids(book)
        .into_iter()
        .collect();
    let mut out = Vec::new();
    for (i, leaf) in journal.leaves.iter().enumerate() {
        if wanted.contains(&leaf.vid) {
            let path = journal
                .leaf_path(i)
                .ok_or_else(|| corrupt("inclusion path outside the tree"))?;
            out.push((i, path));
        }
    }
    Ok(out)
}

/// The leaf of every key generation `journal` holds for each of `signers`,
/// ascending by leaf, with its inclusion path.
fn key_leaves(
    journal: &Journal,
    book: fa_model::Id128,
    signers: &BTreeSet<VId>,
) -> Result<Vec<(usize, Vec<Digest>)>, KernelError> {
    let wanted: BTreeSet<VId> = signers
        .iter()
        .flat_map(|principal| fa_journal::principal_key::chain_vids(book, *principal))
        .collect();
    let mut out = Vec::new();
    if wanted.is_empty() {
        return Ok(out);
    }
    for (i, leaf) in journal.leaves.iter().enumerate() {
        if wanted.contains(&leaf.vid) {
            let path = journal
                .leaf_path(i)
                .ok_or_else(|| corrupt("inclusion path outside the tree"))?;
            out.push((i, path));
        }
    }
    Ok(out)
}

/// The fields a production receipt signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptBody {
    pub bundle_digest: Digest,
    pub producer_principal: VId,
    pub produced_at_seq: CommitSeq,
    pub capability_commitment: [u8; 32],
    /// The checkpoint's retained-prefix TimeEvidence Entry digest, when
    /// available; not an assertion of an exact physical production instant.
    pub time_evidence_oid: Option<Oid>,
}

impl ReceiptBody {
    fn encode(&self, w: &mut Writer) {
        w.bytes(RECEIPT_FORMAT)
            .fixed(&self.bundle_digest)
            .u128(self.producer_principal.0)
            .u64(self.produced_at_seq.0)
            .fixed(&self.capability_commitment)
            .opt(self.time_evidence_oid.as_ref(), |w, o| {
                w.fixed(&o.0);
            });
    }

    fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::with_capacity(160);
        self.encode(&mut w);
        w.finish()
    }

    /// `"fa:production-receipt-signature:v1" ‖ BLAKE3("fa:production-receipt:v1" ‖ body)`.
    pub fn signed_message(&self) -> Result<Vec<u8>, EncodeError> {
        let mut m = RECEIPT_SIGNATURE_DOMAIN.to_vec();
        m.extend_from_slice(&hash(RECEIPT_DIGEST_DOMAIN, &[&self.canonical_bytes()?]));
        Ok(m)
    }
}

/// The detached receipt of one production: who produced which bundle, at
/// which recorded sequence, under which capability, signed by the book's
/// key. It travels beside the bundle, never inside it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProductionReceipt {
    pub body: ReceiptBody,
    pub signer_key_id: [u8; 32],
    pub scheme: u16,
    pub signature: Vec<u8>,
}

impl ProductionReceipt {
    /// `body` signed by `signer`, after admitting its public key: one that
    /// is not a curve point or is a small-order point signs nothing.
    pub fn sign(body: ReceiptBody, signer: &dyn CheckpointSigner) -> Result<Self, SignError> {
        let key = signer.public_key();
        check_public_key(&key).map_err(|reason| SignError::UntrustableKey {
            signer_key_id: signer_key_id(&key),
            reason,
        })?;
        Ok(Self {
            signature: signer.sign(&body.signed_message()?).to_vec(),
            signer_key_id: signer_key_id(&key),
            scheme: signer.scheme(),
            body,
        })
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::with_capacity(256);
        self.body.encode(&mut w);
        w.fixed(&self.signer_key_id)
            .u16(self.scheme)
            .bytes(&self.signature);
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.bytes(64, "receipt.format")? != RECEIPT_FORMAT {
            return Err(r.invalid("receipt.format"));
        }
        let body = ReceiptBody {
            bundle_digest: r.fixed("receipt.bundle_digest")?,
            producer_principal: VId(r.u128("receipt.producer_principal")?),
            produced_at_seq: CommitSeq(r.u64("receipt.produced_at_seq")?),
            capability_commitment: r.fixed("receipt.capability_commitment")?,
            time_evidence_oid: r.opt("receipt.time_evidence_oid", |r| {
                Ok(Oid(r.fixed("receipt.time_evidence_oid")?))
            })?,
        };
        let signer_key_id = r.fixed("receipt.signer_key_id")?;
        let scheme = r.u16("receipt.scheme")?;
        let signature = r.bytes(MAX_SIGNATURE_BYTES, "receipt.signature")?.to_vec();
        r.finish()?;
        Ok(Self {
            body,
            signer_key_id,
            scheme,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::SigningKey;

    #[test]
    fn named_selection_visits_a_hundred_thousand_leaves_once() {
        use std::cell::Cell;

        for count in [1_000usize, 10_000, 100_000] {
            // Reverse request order, duplicate every name and select the
            // last leaf so the lookup must consume the entire prefix.
            let vids: Vec<_> = (0..count)
                .rev()
                .step_by(4)
                .flat_map(|i| [VId(i as u128), VId(i as u128)])
                .collect();
            let visited = Cell::new(0usize);
            let leaves = (0..count).map(|i| (i, VId(i as u128), true)).inspect(|_| {
                visited.set(visited.get() + 1);
            });
            let selected = named_indices(leaves, &vids, CommitSeq(7)).unwrap();
            let expected: Vec<_> = (0..count).filter(|i| i % 4 == 3).collect();
            assert_eq!(selected, expected);
            assert_eq!(visited.get(), count, "prefix size {count}");
        }

        let empty = named_indices(
            std::iter::from_fn(|| panic!("an empty request must not read a leaf")),
            &[],
            CommitSeq(7),
        )
        .unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn named_selection_preserves_request_order_refusals_and_first_matches() {
        let leaves = [(0, VId(3), true), (1, VId(5), false), (2, VId(3), false)];
        assert_eq!(
            named_indices(leaves.into_iter(), &[VId(3), VId(3)], CommitSeq(7)).unwrap(),
            vec![0]
        );
        // The first requested invalid identity determines the refusal,
        // even though the evidence record occurs earlier in the prefix.
        for (vids, expected) in [
            ([VId(9), VId(5)], not_in_prefix(VId(9), CommitSeq(7))),
            ([VId(5), VId(9)], not_an_entry(VId(5))),
        ] {
            assert_eq!(
                named_indices(leaves.into_iter(), &vids, CommitSeq(7)).unwrap_err(),
                expected
            );
        }
        assert_eq!(
            named_indices(leaves.into_iter(), &[VId(5), VId(3)], CommitSeq(7)).unwrap_err(),
            not_an_entry(VId(5))
        );
    }

    #[test]
    fn named_selection_matches_the_literal_lookup_for_every_small_request() {
        let leaves: Vec<_> = (0..11)
            .map(|i| (i, VId((i * 7 % 11) as u128), i != 4))
            .collect();
        for a in 0..13 {
            for b in 0..13 {
                let vids = [VId(a), VId(b), VId(a)];
                let literal = (|| {
                    let mut out = Vec::new();
                    for vid in vids {
                        match leaves.iter().find(|(_, found, _)| *found == vid) {
                            Some((index, _, true)) => out.push(*index),
                            Some(_) => return Err(not_an_entry(vid)),
                            None => return Err(not_in_prefix(vid, CommitSeq(7))),
                        }
                    }
                    out.sort_unstable();
                    out.dedup();
                    Ok(out)
                })();
                assert_eq!(
                    named_indices(leaves.iter().copied(), &vids, CommitSeq(7)),
                    literal,
                    "request {vids:?}"
                );
            }
        }
    }

    #[test]
    fn citation_discovery_selects_the_same_leaves_without_building_proofs() {
        use fa_model::{
            EntryClass, EntryOrigin, EntryPayload, Erasable, Id128, LegPayload, SealKey,
        };
        use fa_money::{Amount, Side, UnitId};
        use fa_time::DateDay;

        let book = Id128([0x5a; 16]);
        let mut records = Vec::new();
        for i in 0..5u8 {
            let legs = vec![
                LegPayload::simple(Side::Debit, VId(10), Amount::new(UnitId(1), 100)),
                LegPayload::simple(Side::Credit, VId(20), Amount::new(UnitId(1), 100)),
            ];
            let entry = EntryPayload {
                schema_minor: 1,
                book_id: book,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: DateDay(20_527 + i32::from(i)),
                document_date: None,
                description: Erasable::seal(
                    &"selection".to_string(),
                    None,
                    &SealKey([0x33; 32]),
                    [1; 32],
                    [2; 24],
                ),
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
                legs,
                control: None,
                base_totals: None,
                idempotency_key: vec![i],
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([4; 32]),
                    intent_kind: 1,
                },
                principal_ref: VId(7),
                session_ref: None,
                evidence: Vec::new(),
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            }
            .seal(Vec::new(), None)
            .unwrap();
            records.push((VId(100 + u128::from(i)), entry, CommitSeq(2 + u64::from(i))));
        }
        let journal = Journal::from_records(book, CommitSeq(7), records).unwrap();
        for (scope, expected) in [
            (BundleScope::Prefix, vec![0, 1, 2, 3, 4]),
            (
                BundleScope::Entries(vec![VId(104), VId(101), VId(104)]),
                vec![1, 4],
            ),
            (
                BundleScope::Index(ScopeRequest::Account {
                    account: VId(10),
                    from: 20_528,
                    to: 20_530,
                }),
                vec![1, 2, 3],
            ),
            (
                BundleScope::Index(ScopeRequest::Account {
                    account: VId(30),
                    from: 20_527,
                    to: 20_531,
                }),
                vec![],
            ),
        ] {
            let request = BundleRequest {
                scope,
                balances: Vec::new(),
                inline_documents: false,
            };
            let discovered = in_scope(&journal, &request, false).unwrap().unwrap();
            let proved = in_scope(&journal, &request, true).unwrap().unwrap();
            assert_eq!(discovered.indices, expected);
            assert_eq!(proved.indices, expected);
            assert_eq!(discovered.leaves, proved.leaves);
            assert!(discovered.proof.is_empty());
            assert!(!proved.proof.is_empty());
            if let BundleScope::Index(scope) = &request.scope {
                assert_eq!(
                    proved.proof,
                    scope::prove(&journal, scope).unwrap().unwrap()
                );
            }
        }
    }

    #[test]
    fn civil_dates_are_the_proleptic_gregorian_calendar() {
        assert_eq!(civil(0), "1970-01-01");
        assert_eq!(civil(-1), "1969-12-31");
        assert_eq!(civil(59), "1970-03-01");
        assert_eq!(civil(11_016), "2000-02-29");
        assert_eq!(civil(20_454), "2026-01-01");
        assert_eq!(civil(-719_468), "0000-03-01");
    }

    fn body() -> ReceiptBody {
        ReceiptBody {
            bundle_digest: [1; 32],
            producer_principal: VId(7),
            produced_at_seq: CommitSeq(41),
            capability_commitment: [2; 32],
            time_evidence_oid: None,
        }
    }

    /// Round trip; the signed message covers every body field and no
    /// signature field; a small-order signer key signs nothing.
    #[test]
    fn receipts_round_trip_bind_every_field_and_refuse_untrustable_keys() {
        let key = SigningKey::from_seed(&[9; 32]);
        let receipt = ProductionReceipt::sign(body(), &key).unwrap();
        let bytes = receipt.canonical_bytes().unwrap();
        assert_eq!(ProductionReceipt::decode(&bytes).unwrap(), receipt);
        let base = body().signed_message().unwrap();
        let mut variants = vec![body(); 5];
        variants[0].bundle_digest[0] ^= 1;
        variants[1].producer_principal = VId(8);
        variants[2].produced_at_seq = CommitSeq(42);
        variants[3].capability_commitment[31] ^= 1;
        variants[4].time_evidence_oid = Some(Oid([3; 32]));
        for v in &variants {
            assert_ne!(v.signed_message().unwrap(), base, "{v:?}");
        }
        let mut long = bytes.clone();
        long.push(0);
        assert!(ProductionReceipt::decode(&long).is_err());

        for t in crate::sign::ed25519::tests::torsion_encodings() {
            assert!(matches!(
                ProductionReceipt::sign(body(), &Fixed(t)),
                Err(SignError::UntrustableKey { .. })
            ));
        }
    }

    /// A signer that claims any public key and signs nothing real.
    struct Fixed([u8; 32]);

    impl CheckpointSigner for Fixed {
        fn scheme(&self) -> u16 {
            crate::sign::scheme::ED25519
        }
        fn public_key(&self) -> [u8; 32] {
            self.0
        }
        fn sign(&self, _: &[u8]) -> [u8; 64] {
            [0; 64]
        }
    }
}
