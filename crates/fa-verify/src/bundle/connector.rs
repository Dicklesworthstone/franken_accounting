//! Offline verification of signed external connector transcript proofs in
//! format 1.4 evidence bundles (`fa:connector-attestation:v1`, plan §9.3,
//! §13.2; bead `fa-r8zg.25`).
//!
//! Each `DocumentStub` in a format 1.4 bundle may carry an optional
//! `fa:connector-attestation:v1` payload binding the book, connector name and
//! version, public key, document kind, party, account code, document
//! commitment, transcript digest, retrieval timestamp, per-connector sequence
//! number, and Ed25519 signature. The bundle also carries the checkpoint-
//! included `PolicyControl` (`SCHEMA_CHANGE_WITNESS_POLICY = 31`) leaves that
//! prove the book's `TrustAnchorSet` under the signed checkpoint root.
//!
//! This module independently checks every signed connector stub offline without
//! the book:
//! 1. Authenticates the `WitnessPolicy` (`TrustAnchorSet`) leaves against the
//!    signed checkpoint Merkle root and verifies generation chain continuity;
//! 2. Checks `book_id`, `doc_commit`, `document_kind`, positive `retrieval_time`,
//!    and positive `connector_sequence` against the stub and manifest;
//! 3. Verifies the Ed25519 public key and confirms it was authorized in the
//!    authenticated `TrustAnchorSet` generation active at the citing entry's
//!    checkpoint-authenticated `commit_seq` (or in the immediately preceding
//!    generation when the active generation declares an `overlap_through_seq`
//!    grace window covering that commit) with `KEY_PURPOSE_CONNECTOR` and
//!    matching `connector_scope` (`connector_name`, `document_kind`, `party`,
//!    `account_code`);
//! 4. Recomputes the domain-separated `fa:connector-transcript-signature:v1`
//!    digest and verifies the RFC 8032 Ed25519 signature;
//! 5. Detects any replayed `(key_id, connector_name, connector_sequence)` used
//!    across distinct `(doc_commit, transcript_digest)` tuples within the bundle.

use std::collections::BTreeMap;

use super::{BundleCheck, CHECKPOINT_UNRUN, Grade, Item, SCOPE_UNRUN, check};
use crate::blake3::hex;
use crate::checkpoint::witness::{DecodedWitnessPolicy, decode_witness_policy_record};
use crate::checkpoint::{SignedCheckpoint, signer_key_id};
use crate::codec::{DecodeError, Reader, Reason};
use crate::ed25519;
use crate::envelope::{
    KIND_ENTRY, LeafEnvelope, MAX_RECORD_BYTES, check_record, witness_policy_control,
};
use crate::principal_keys::framed;
use crate::proof::{MAX_ENVELOPE_BYTES, read_path};
use crate::tree::{Digest, leaf_hash, root_from_inclusion};

pub const CONNECTOR_SIGNATURE_DOMAIN: &[u8] = b"fa:connector-transcript-signature:v1";
pub const CONNECTOR_ATTESTATION_VERSION: u16 = 1;
pub const MAX_CONNECTOR_ATTESTATION_BYTES: usize = 4096;
const MAX_CONNECTOR_FIELD_BYTES: usize = 128;
const MAX_WITNESS_POLICY_LEAVES: usize = 64;

/// Decoded `fa:connector-attestation:v1` payload from a format 1.4 `DocumentStub`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConnectorStubProof {
    pub book_id: [u8; 16],
    pub connector_name: String,
    pub connector_version: String,
    pub public_key: [u8; 32],
    pub document_kind: u8,
    pub party: String,
    pub account_code: String,
    pub doc_commit: Digest,
    pub transcript_digest: Digest,
    pub retrieval_time_unix_secs: i64,
    pub connector_sequence: u64,
    pub signature: [u8; 64],
}

impl ConnectorStubProof {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let version = r.u16("connector_attestation.version")?;
        if version != CONNECTOR_ATTESTATION_VERSION {
            return Err(r.error(
                "connector_attestation.version",
                Reason::BadTag(version.to_le_bytes()[0]),
            ));
        }
        let book_id = r.fixed("connector_attestation.book_id")?;
        let connector_name = read_utf8_field(
            &mut r,
            MAX_CONNECTOR_FIELD_BYTES,
            "connector_attestation.connector_name",
        )?;
        let connector_version = read_utf8_field(
            &mut r,
            MAX_CONNECTOR_FIELD_BYTES,
            "connector_attestation.connector_version",
        )?;
        let public_key = r.fixed("connector_attestation.public_key")?;
        let document_kind = r.u8("connector_attestation.document_kind")?;
        let party = read_utf8_field(
            &mut r,
            MAX_CONNECTOR_FIELD_BYTES,
            "connector_attestation.party",
        )?;
        let account_code = read_utf8_field(
            &mut r,
            MAX_CONNECTOR_FIELD_BYTES,
            "connector_attestation.account_code",
        )?;
        let doc_commit = r.fixed("connector_attestation.doc_commit")?;
        let transcript_digest = r.fixed("connector_attestation.transcript_digest")?;
        let retrieval_time_unix_secs = r.i64("connector_attestation.retrieval_time_unix_secs")?;
        let connector_sequence = r.u64("connector_attestation.connector_sequence")?;
        let signature = r.fixed("connector_attestation.signature")?;
        r.finish("connector_attestation")?;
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

    pub(crate) fn signature_message(&self) -> Digest {
        framed(
            CONNECTOR_SIGNATURE_DOMAIN,
            &[
                &self.book_id,
                self.connector_name.as_bytes(),
                self.connector_version.as_bytes(),
                &[self.document_kind],
                self.party.as_bytes(),
                self.account_code.as_bytes(),
                &self.doc_commit,
                &self.transcript_digest,
                &self.retrieval_time_unix_secs.to_le_bytes(),
                &self.connector_sequence.to_le_bytes(),
            ],
        )
    }
}

pub(super) fn read_utf8_field(
    r: &mut Reader<'_>,
    max_len: usize,
    field: &'static str,
) -> Result<String, DecodeError> {
    let raw = r.bytes(max_len, field)?;
    let text = std::str::from_utf8(raw).map_err(|_| r.error(field, Reason::BadTag(0)))?;
    if text.is_empty() || text.trim() != text || text.chars().any(char::is_control) {
        return Err(r.error(field, Reason::BadTag(0)));
    }
    Ok(text.to_string())
}

/// One checkpoint-included `PolicyControl` (`SCHEMA_CHANGE_WITNESS_POLICY = 31`)
/// leaf carried in a format 1.4 bundle.
pub(crate) struct WitnessPolicyLeaf<'a> {
    pub leaf_index: u64,
    pub envelope: &'a [u8],
    pub path: Vec<Digest>,
    pub proposal_len: usize,
    pub record: &'a [u8],
}

/// Decode the format 1.4 `list(witness_policy_leaf)` section.
pub(super) fn read_witness_policy_leaves<'a>(
    r: &mut Reader<'a>,
) -> Result<Vec<WitnessPolicyLeaf<'a>>, DecodeError> {
    let n = r.count(
        MAX_WITNESS_POLICY_LEAVES,
        8 + 4 + 4 + 4 + 4,
        "bundle.witness_policy_leaves",
    )?;
    let mut out: Vec<WitnessPolicyLeaf<'a>> = Vec::with_capacity(n);
    for _ in 0..n {
        let leaf_index = r.u64("witness_policy_leaf.leaf_index")?;
        if out.last().is_some_and(|prev| prev.leaf_index >= leaf_index) {
            return Err(r.error("bundle.witness_policy_leaves", Reason::Unsorted));
        }
        let envelope = r.bytes(MAX_ENVELOPE_BYTES, "witness_policy_leaf.envelope")?;
        let path = read_path(r)?;
        let proposal_len =
            usize::try_from(r.u32("witness_policy_leaf.proposal_len")?).unwrap_or(usize::MAX);
        let record = r.bytes(MAX_RECORD_BYTES, "witness_policy_leaf.record")?;
        out.push(WitnessPolicyLeaf {
            leaf_index,
            envelope,
            path,
            proposal_len,
            record,
        });
    }
    Ok(out)
}

pub(super) fn verify_policy_leaves(
    book_id: &[u8; 16],
    signed: &SignedCheckpoint,
    leaves: &[WitnessPolicyLeaf<'_>],
) -> Result<Vec<(u64, DecodedWitnessPolicy)>, String> {
    if leaves.is_empty() {
        return Err(
            "bundle carries connector or document signer proofs but includes no authenticated WitnessPolicy (TrustAnchorSet) leaf".into(),
        );
    }
    let cp = &signed.checkpoint;
    let mut policies: Vec<(u64, DecodedWitnessPolicy)> = Vec::with_capacity(leaves.len());
    for leaf in leaves {
        let leaf_digest = leaf_hash(leaf.envelope);
        let root = root_from_inclusion(leaf.leaf_index, cp.leaf_count, &leaf_digest, &leaf.path)
            .ok_or_else(|| {
                format!(
                    "witness policy leaf {} inclusion path is invalid for leaf_count={}",
                    leaf.leaf_index, cp.leaf_count
                )
            })?;
        if root != cp.root {
            return Err(format!(
                "witness policy leaf {} does not recompute the signed checkpoint root",
                leaf.leaf_index
            ));
        }
        let env = LeafEnvelope::decode(leaf.envelope).map_err(|e| {
            format!(
                "witness policy leaf {} envelope decode failed: {e}",
                leaf.leaf_index
            )
        })?;
        if env.kind != KIND_ENTRY
            || env.book_id != *book_id
            || env.branch_id != cp.branch_id
            || env.commit_seq > cp.through_seq
        {
            return Err(format!(
                "witness policy leaf {} envelope is outside this book/checkpoint coordinate",
                leaf.leaf_index
            ));
        }
        check_record(&env, leaf.record, leaf.proposal_len).map_err(|e| {
            format!(
                "witness policy leaf {} record failed digest verification: {e:?}",
                leaf.leaf_index
            )
        })?;
        let proposal = leaf.record.get(..leaf.proposal_len).ok_or_else(|| {
            format!(
                "witness policy leaf {} proposal_len exceeds record length",
                leaf.leaf_index
            )
        })?;
        let ctrl = witness_policy_control(proposal)
            .map_err(|e| {
                format!(
                    "witness policy leaf {} control parse failed: {e}",
                    leaf.leaf_index
                )
            })?
            .ok_or_else(|| {
                format!(
                    "witness policy leaf {} is not a WitnessPolicy (SchemaChange kind 31) control",
                    leaf.leaf_index
                )
            })?;
        let policy = decode_witness_policy_record(ctrl.canonical).map_err(|e| {
            format!(
                "witness policy leaf {} payload invalid: {e}",
                leaf.leaf_index
            )
        })?;
        if !ctrl.binds(book_id, &policy.policy_oid) || policy.book_id != *book_id {
            return Err(format!(
                "witness policy leaf {} origin digest or book_id does not bind its policy record",
                leaf.leaf_index
            ));
        }
        policies.push((env.commit_seq, policy));
    }

    policies.sort_by_key(|(_, p)| p.generation);
    for (idx, (seq, policy)) in policies.iter().enumerate() {
        let expected_gen = u32::try_from(idx).unwrap_or(u32::MAX);
        if policy.generation != expected_gen {
            return Err(format!(
                "witness policy chain gap: expected generation {expected_gen}, found {}",
                policy.generation
            ));
        }
        if idx > 0 {
            let (prev_seq, prev_policy) = &policies[idx - 1];
            if *seq <= *prev_seq {
                return Err(format!(
                    "witness policy generation {} commit_seq {} does not strictly follow generation {} ({})",
                    policy.generation, seq, prev_policy.generation, prev_seq
                ));
            }
            if policy.previous_policy_oid != Some(prev_policy.policy_oid) {
                return Err(format!(
                    "witness policy generation {} previous_policy_oid does not match generation {}",
                    policy.generation, prev_policy.generation
                ));
            }
        }
    }
    let latest = policies
        .last()
        .map(|(_, p)| p)
        .ok_or_else(|| String::from("no witness policy decoded"))?;
    let Some(expected_oid) = signed.witness_policy_oid else {
        return Err(
            "checkpoint does not bind a signed witness_policy_oid; cannot authenticate active WitnessPolicy against omitted generations"
                .into(),
        );
    };
    if latest.policy_oid != expected_oid {
        return Err(format!(
            "bundle WitnessPolicy chain ends at generation {} ({}), which does not match checkpoint's signed witness_policy_oid ({}); a newer generation may have been omitted",
            latest.generation,
            hex(&latest.policy_oid),
            hex(&expected_oid),
        ));
    }
    Ok(policies)
}

/// Check whether `key_id` was authorized for `proof` at `entry_seq` under the
/// authenticated `WitnessPolicy` chain (`fa-r8zg.25` key rotation).
///
/// The governing policy is the latest generation recorded at or before
/// `entry_seq`. If that generation declares an explicit `overlap_through_seq`
/// window covering `entry_seq`, the immediately preceding generation is also
/// admissible during that rotation handoff. Revoked keys fail for post-rotation
/// entries outside any overlap window, and future keys never retroactively
/// authorize earlier entries.
fn authorize_connector_at_seq(
    policies: &[(u64, DecodedWitnessPolicy)],
    entry_seq: u64,
    key_id: &Digest,
    proof: &ConnectorStubProof,
) -> Result<(), String> {
    let Some(idx) = policies.iter().rposition(|(seq, _)| *seq <= entry_seq) else {
        return Err(format!(
            "no authenticated WitnessPolicy generation was recorded at or before citing entry commit_seq {entry_seq}"
        ));
    };
    let (_, active) = &policies[idx];
    match active.allows_connector_transcript(
        key_id,
        &proof.connector_name,
        proof.document_kind,
        &proof.party,
        &proof.account_code,
    ) {
        Ok(()) => Ok(()),
        Err(why) => {
            if idx > 0
                && active
                    .overlap_through_seq
                    .is_some_and(|until| entry_seq <= until)
                && policies[idx - 1]
                    .1
                    .allows_connector_transcript(
                        key_id,
                        &proof.connector_name,
                        proof.document_kind,
                        &proof.party,
                        &proof.account_code,
                    )
                    .is_ok()
            {
                Ok(())
            } else {
                Err(format!(
                    "at citing entry commit_seq {entry_seq} (WitnessPolicy generation {}): {why}",
                    active.generation
                ))
            }
        }
    }
}

/// Independently grade every signed connector provenance proof carried on a
/// format 1.4 bundle's document stubs (`fa-r8zg.25`).
pub(super) fn connector_checks(
    book_id: &[u8; 16],
    signed: Option<&SignedCheckpoint>,
    scoped: Option<&BTreeMap<u64, LeafEnvelope>>,
    entries: &[Item<'_>],
    policy_leaves: &[WitnessPolicyLeaf<'_>],
) -> Vec<BundleCheck> {
    let mut out = Vec::new();
    let Some(signed) = signed else {
        out.push(check(
            "connector_provenance",
            "document",
            "connector provenance proofs".to_string(),
            Grade::Unrun(CHECKPOINT_UNRUN.to_string()),
        ));
        return out;
    };

    let policy_chain = verify_policy_leaves(book_id, signed, policy_leaves);
    out.push(check(
        "connector_policy",
        "trust_anchor_set",
        format!(
            "{} checkpoint-included WitnessPolicy record(s)",
            policy_leaves.len()
        ),
        match &policy_chain {
            Ok(_) => Grade::Pass,
            Err(why) => Grade::Fail(why.clone()),
        },
    ));

    let policy_chain = policy_chain.ok();
    let mut seen_sequences: BTreeMap<(Digest, String, u64), (Digest, Digest)> = BTreeMap::new();
    let mut proof_count = 0usize;

    for item in entries {
        for stub in &item.stubs {
            let Some(raw) = stub.connector_proof else {
                continue;
            };
            proof_count += 1;
            let subject = format!(
                "connector proof for document {} of leaf {}",
                hex(&stub.doc_commit),
                item.leaf_index
            );
            let Some(policies) = &policy_chain else {
                out.push(check(
                    "connector_provenance",
                    "document",
                    subject,
                    Grade::Unrun("the WitnessPolicy (TrustAnchorSet) did not verify".to_string()),
                ));
                continue;
            };
            let Some(scoped) = scoped else {
                out.push(check(
                    "connector_provenance",
                    "document",
                    subject,
                    Grade::Unrun(SCOPE_UNRUN.to_string()),
                ));
                continue;
            };
            let Some(entry_env) = scoped.get(&item.leaf_index) else {
                out.push(check(
                    "connector_provenance",
                    "document",
                    subject,
                    Grade::Unrun(format!(
                        "leaf {} has no authenticated envelope in this scope",
                        item.leaf_index
                    )),
                ));
                continue;
            };
            let grade = match ConnectorStubProof::decode(raw) {
                Err(e) => Grade::Fail(format!("malformed connector attestation: {e}")),
                Ok(proof) => verify_single_proof(
                    book_id,
                    stub.doc_commit,
                    stub.kind,
                    entry_env.commit_seq,
                    &proof,
                    policies,
                    &mut seen_sequences,
                ),
            };
            out.push(check("connector_provenance", "document", subject, grade));
        }
    }

    if proof_count == 0 {
        out.push(check(
            "connector_provenance",
            "document",
            "format 1.4 connector provenance stubs".to_string(),
            Grade::Fail(
                "format 1.4 requires at least one document stub carrying a connector proof".into(),
            ),
        ));
    }
    out
}

fn verify_single_proof(
    book_id: &[u8; 16],
    stub_commit: Digest,
    stub_kind: u8,
    entry_seq: u64,
    proof: &ConnectorStubProof,
    policies: &[(u64, DecodedWitnessPolicy)],
    seen_sequences: &mut BTreeMap<(Digest, String, u64), (Digest, Digest)>,
) -> Grade {
    if proof.book_id != *book_id {
        return Grade::Fail(format!(
            "connector proof names book {}, not bundle book {}",
            hex(&proof.book_id),
            hex(book_id)
        ));
    }
    if proof.doc_commit != stub_commit {
        return Grade::Fail(format!(
            "connector proof commits document {}, not stub {}",
            hex(&proof.doc_commit),
            hex(&stub_commit)
        ));
    }
    if proof.document_kind != stub_kind {
        return Grade::Fail(format!(
            "connector proof names document kind {}, not stub kind {stub_kind}",
            proof.document_kind
        ));
    }
    if proof.retrieval_time_unix_secs <= 0 || proof.connector_sequence == 0 {
        return Grade::Fail(format!(
            "connector proof requires positive retrieval_time ({}) and sequence ({})",
            proof.retrieval_time_unix_secs, proof.connector_sequence
        ));
    }
    if let Err(e) = ed25519::check_public_key(&proof.public_key) {
        return Grade::Fail(format!("connector public key invalid: {e}"));
    }
    let key_id = signer_key_id(&proof.public_key);
    if let Err(why) = authorize_connector_at_seq(policies, entry_seq, &key_id, proof) {
        return Grade::Fail(why);
    }
    let msg = proof.signature_message();
    if let Err(e) = ed25519::verify(&proof.public_key, &msg, &proof.signature) {
        return Grade::Fail(format!(
            "connector Ed25519 signature by key {} failed verification: {e}",
            hex(&key_id)
        ));
    }
    let seq_key = (
        key_id,
        proof.connector_name.clone(),
        proof.connector_sequence,
    );
    let pair = (proof.doc_commit, proof.transcript_digest);
    if let Some(prev) = seen_sequences.get(&seq_key) {
        if *prev != pair {
            return Grade::Fail(format!(
                "connector transcript replay detected: connector `{}` key {} reused sequence {} across distinct documents",
                proof.connector_name,
                hex(&key_id),
                proof.connector_sequence
            ));
        }
    } else {
        seen_sequences.insert(seq_key, pair);
    }
    Grade::Pass
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blake3::hash_parts;
    use crate::checkpoint::witness::{
        KEY_PURPOSE_CONNECTOR, WITNESS_POLICY_DOMAIN, WITNESS_POLICY_VERSION_V3,
    };
    use crate::codec::Writer;
    use crate::envelope::{ENTRY_DIGEST_DOMAIN, PROPOSAL_DIGEST_DOMAIN, envelope_of_entry};
    use crate::proof::Checkpoint;
    use crate::tree::root_of;

    fn encode_v3_policy_with_overlap(
        book_id: [u8; 16],
        generation: u32,
        previous_policy_oid: Option<Digest>,
        connector_pk: [u8; 32],
        label: &str,
        overlap_through_seq: Option<u64>,
    ) -> (Vec<u8>, Digest) {
        let mut w = Writer::default();
        w.u16(WITNESS_POLICY_VERSION_V3)
            .fixed(&book_id)
            .fixed(&[0u8; 16])
            .u32(generation);
        match previous_policy_oid {
            Some(prev) => w.u8(1).fixed(&prev),
            None => w.u8(0),
        };
        w.u16(0) // quorum = 0 (connector-only policy)
            .count(1)
            .fixed(&connector_pk)
            .bytes(label.as_bytes())
            .u8(KEY_PURPOSE_CONNECTOR)
            .count(0) // document_kinds (not document_signer)
            .u8(0) // signer_party = None
            .u8(1) // connector_scope = Some
            .bytes(b"fa-import")
            .count(1)
            .u8(1) // BankStatement
            .count(1)
            .bytes(b"acme-bank")
            .count(1)
            .bytes(b"1010");
        match overlap_through_seq {
            Some(until) => w.u8(1).u64(until),
            None => w.u8(0),
        };
        w.bytes(b"test policy");
        let body = w.buf;
        let len_le = u32::try_from(body.len()).unwrap().to_le_bytes();
        let oid = hash_parts(WITNESS_POLICY_DOMAIN, &[&len_le, &body]);
        (body, oid)
    }

    fn encode_v3_policy(
        book_id: [u8; 16],
        generation: u32,
        previous_policy_oid: Option<Digest>,
        connector_pk: [u8; 32],
        label: &str,
    ) -> (Vec<u8>, Digest) {
        encode_v3_policy_with_overlap(
            book_id,
            generation,
            previous_policy_oid,
            connector_pk,
            label,
            None,
        )
    }

    fn encode_policy_entry(
        book_id: [u8; 16],
        seq: u64,
        policy_bytes: &[u8],
        policy_oid: Digest,
        key: &[u8],
    ) -> (Vec<u8>, usize, Vec<u8>) {
        let mut w = Writer::default();
        w.u16(1) // major
            .u16(0) // minor
            .fixed(&book_id)
            .fixed(&[0u8; 16]) // trunk
            .u16(18) // PolicyControl
            .i32(0)
            .u8(0); // document_date = None
        // Erasable description
        w.fixed(&[0u8; 32]).u8(0).fixed(&[0u8; 24]).bytes(&[]);
        w.u8(0) // effective_period = None
            .count(0) // legs = 0
            .u8(1) // control = Some
            .u8(1) // SchemaChange
            .u16(31) // SCHEMA_CHANGE_WITNESS_POLICY
            .bytes(policy_bytes)
            .count(0) // unit_totals
            .u8(0) // base_totals = None
            .bytes(key)
            .u8(3) // Origin::Control
            .u16(3) // CONTROL_KIND_POLICY_ACTIVATION
            .fixed(&policy_oid)
            .u128(7) // principal_ref
            .u8(0) // session_ref = None
            .count(0) // evidence
            .count(0) // supersession
            .u8(0) // pending = None
            .count(0) // external_ids
            .count(0); // tags
        let proposal_len = w.buf.len();
        let proposal_digest = hash_parts(PROPOSAL_DIGEST_DOMAIN, &[&w.buf]);
        let entry_digest = hash_parts(ENTRY_DIGEST_DOMAIN, &[&proposal_digest, &[]]);
        w.fixed(&proposal_digest).fixed(&entry_digest);
        let record = w.buf;
        let env = envelope_of_entry(&record, proposal_len, seq, 0).unwrap();
        (record, proposal_len, env.encode())
    }

    fn encode_connector_proof(book_id: [u8; 16], seed: &[u8; 32], doc_commit: Digest) -> Vec<u8> {
        let (pk, _) = ed25519::sign_for_test(seed, b"");
        let transcript_digest = [0x44u8; 32];
        let mut stub = ConnectorStubProof {
            book_id,
            connector_name: "fa-import".into(),
            connector_version: "1".into(),
            public_key: pk,
            document_kind: 1,
            party: "acme-bank".into(),
            account_code: "1010".into(),
            doc_commit,
            transcript_digest,
            retrieval_time_unix_secs: 1_773_576_000,
            connector_sequence: 1,
            signature: [0u8; 64],
        };
        let msg = stub.signature_message();
        let (_, sig) = ed25519::sign_for_test(seed, &msg);
        stub.signature = sig;
        let mut w = Writer::default();
        w.u16(CONNECTOR_ATTESTATION_VERSION)
            .fixed(&stub.book_id)
            .bytes(stub.connector_name.as_bytes())
            .bytes(stub.connector_version.as_bytes())
            .fixed(&stub.public_key)
            .u8(stub.document_kind)
            .bytes(stub.party.as_bytes())
            .bytes(stub.account_code.as_bytes())
            .fixed(&stub.doc_commit)
            .fixed(&stub.transcript_digest)
            .fixed(&stub.retrieval_time_unix_secs.to_le_bytes())
            .u64(stub.connector_sequence)
            .fixed(&stub.signature);
        w.buf
    }

    fn make_checkpoint(
        book_id: [u8; 16],
        through_seq: u64,
        envelopes: &[&[u8]],
        witness_policy_oid: Option<Digest>,
    ) -> SignedCheckpoint {
        let leaf_hashes: Vec<Digest> = envelopes.iter().map(|e| leaf_hash(e)).collect();
        let root = root_of(&leaf_hashes);
        SignedCheckpoint {
            checkpoint: Checkpoint {
                book_id,
                branch_id: [0u8; 16],
                through_seq,
                leaf_count: envelopes.len() as u64,
                root,
            },
            state_oid: [0x11; 32],
            scope_index_root: [0x22; 32],
            substrate_chain_commitment: [0x33; 32],
            witness_policy_oid,
            time_evidence_oid: None,
            totals_index_root: None,
            body_digest: [0x44; 32],
            oid: [0x55; 32],
            signed_by: Vec::new(),
            not_judged: Vec::new(),
        }
    }

    #[test]
    fn omitting_a_newer_witness_policy_generation_is_refused() {
        let book_id = [0x9au8; 16];
        let old_seed = [0x11u8; 32];
        let new_seed = [0x22u8; 32];
        let (old_pk, _) = ed25519::sign_for_test(&old_seed, b"");
        let (new_pk, _) = ed25519::sign_for_test(&new_seed, b"");

        let (p0_bytes, p0_oid) = encode_v3_policy(book_id, 0, None, old_pk, "old-connector");
        let (p1_bytes, p1_oid) =
            encode_v3_policy(book_id, 1, Some(p0_oid), new_pk, "new-connector");

        let (rec0, plen0, env0) = encode_policy_entry(book_id, 2, &p0_bytes, p0_oid, b"wp0");
        let (rec1, plen1, env1) = encode_policy_entry(book_id, 5, &p1_bytes, p1_oid, b"wp1");

        let doc_commit = [0x77u8; 32];
        let old_proof = encode_connector_proof(book_id, &old_seed, doc_commit);

        // Positive control: gen-0 checkpoint with gen-0 leaf passes with old_seed at seq >= 2.
        let cp0 = make_checkpoint(book_id, 4, &[&env0], Some(p0_oid));
        let leaf0_only = [WitnessPolicyLeaf {
            leaf_index: 0,
            envelope: &env0,
            path: Vec::new(),
            proposal_len: plen0,
            record: &rec0,
        }];
        let chain0 = verify_policy_leaves(&book_id, &cp0, &leaf0_only).unwrap();
        assert_eq!(chain0.last().unwrap().1.policy_oid, p0_oid);
        let decoded = ConnectorStubProof::decode(&old_proof).unwrap();
        let mut seqs = BTreeMap::new();
        assert_eq!(
            verify_single_proof(&book_id, doc_commit, 1, 3, &decoded, &chain0, &mut seqs),
            Grade::Pass
        );

        // Attack 1 (omitted gen-1): checkpoint binds p1_oid, attacker omits gen-1 leaf.
        let hashes2 = [leaf_hash(&env0), leaf_hash(&env1)];
        let cp1 = make_checkpoint(book_id, 10, &[&env0, &env1], Some(p1_oid));
        let leaf0_under_cp1 = WitnessPolicyLeaf {
            leaf_index: 0,
            envelope: &env0,
            path: vec![hashes2[1]],
            proposal_len: plen0,
            record: &rec0,
        };
        let leaf1_under_cp1 = WitnessPolicyLeaf {
            leaf_index: 1,
            envelope: &env1,
            path: vec![hashes2[0]],
            proposal_len: plen1,
            record: &rec1,
        };
        let err_omitted = verify_policy_leaves(&book_id, &cp1, &[leaf0_under_cp1]).unwrap_err();
        assert!(
            err_omitted.contains("witness_policy_oid"),
            "omitting gen-1 must fail against checkpoint witness_policy_oid: {err_omitted}"
        );

        // Full chain present (p0 at seq 2, p1 at seq 5, checkpoint at seq 10):
        let leaf0_again = WitnessPolicyLeaf {
            leaf_index: 0,
            envelope: &env0,
            path: vec![hashes2[1]],
            proposal_len: plen0,
            record: &rec0,
        };
        let chain1 = verify_policy_leaves(&book_id, &cp1, &[leaf0_again, leaf1_under_cp1]).unwrap();
        assert_eq!(chain1.len(), 2);
        assert_eq!(chain1[0].0, 2);
        assert_eq!(chain1[1].0, 5);
        assert_eq!(chain1[1].1.policy_oid, p1_oid);

        // Ordinary rotation: an older entry at seq 4 (before p1 at seq 5) citing a
        // document signed by old_seed STILL PASSES under the rotated gen-1 checkpoint!
        let mut seqs_hist = BTreeMap::new();
        assert_eq!(
            verify_single_proof(
                &book_id,
                doc_commit,
                1,
                4,
                &decoded,
                &chain1,
                &mut seqs_hist
            ),
            Grade::Pass
        );

        // Attack 2 (post-revocation entry): revoked old_seed is rejected for entries
        // committed at or after gen-1 (seq 6 >= 5) when no overlap window applies.
        let mut seqs2 = BTreeMap::new();
        assert!(matches!(
            verify_single_proof(&book_id, doc_commit, 1, 6, &decoded, &chain1, &mut seqs2),
            Grade::Fail(_)
        ));

        // Attack 3 (future key): new_seed (authorized only at gen-1 seq 5) is rejected
        // on a pre-rotation entry at seq 4.
        let new_proof = encode_connector_proof(book_id, &new_seed, doc_commit);
        let decoded_new = ConnectorStubProof::decode(&new_proof).unwrap();
        let mut seqs_future = BTreeMap::new();
        assert!(matches!(
            verify_single_proof(
                &book_id,
                doc_commit,
                1,
                4,
                &decoded_new,
                &chain1,
                &mut seqs_future
            ),
            Grade::Fail(_)
        ));
        // And new_seed passes at seq 6 (>= 5).
        let mut seqs_new_ok = BTreeMap::new();
        assert_eq!(
            verify_single_proof(
                &book_id,
                doc_commit,
                1,
                6,
                &decoded_new,
                &chain1,
                &mut seqs_new_ok
            ),
            Grade::Pass
        );

        // Attack 4 (entry before any policy): entry at seq 1 (< p0 seq 2) is rejected.
        let mut seqs_early = BTreeMap::new();
        assert!(matches!(
            verify_single_proof(
                &book_id,
                doc_commit,
                1,
                1,
                &decoded,
                &chain1,
                &mut seqs_early
            ),
            Grade::Fail(_)
        ));

        // Overlap grace window: when gen-1 declares overlap_through_seq = Some(8),
        // old_seed passes at seq 7 (<= 8) and fails at seq 9 (> 8).
        let (p1_ov_bytes, p1_ov_oid) = encode_v3_policy_with_overlap(
            book_id,
            1,
            Some(p0_oid),
            new_pk,
            "new-connector",
            Some(8),
        );
        let (rec1_ov, plen1_ov, env1_ov) =
            encode_policy_entry(book_id, 5, &p1_ov_bytes, p1_ov_oid, b"wp1-ov");
        let hashes_ov = [leaf_hash(&env0), leaf_hash(&env1_ov)];
        let cp_ov = make_checkpoint(book_id, 12, &[&env0, &env1_ov], Some(p1_ov_oid));
        let chain_ov = verify_policy_leaves(
            &book_id,
            &cp_ov,
            &[
                WitnessPolicyLeaf {
                    leaf_index: 0,
                    envelope: &env0,
                    path: vec![hashes_ov[1]],
                    proposal_len: plen0,
                    record: &rec0,
                },
                WitnessPolicyLeaf {
                    leaf_index: 1,
                    envelope: &env1_ov,
                    path: vec![hashes_ov[0]],
                    proposal_len: plen1_ov,
                    record: &rec1_ov,
                },
            ],
        )
        .unwrap();
        let mut seqs_ov_ok = BTreeMap::new();
        assert_eq!(
            verify_single_proof(
                &book_id,
                doc_commit,
                1,
                7,
                &decoded,
                &chain_ov,
                &mut seqs_ov_ok
            ),
            Grade::Pass
        );
        let mut seqs_ov_past = BTreeMap::new();
        assert!(matches!(
            verify_single_proof(
                &book_id,
                doc_commit,
                1,
                9,
                &decoded,
                &chain_ov,
                &mut seqs_ov_past
            ),
            Grade::Fail(_)
        ));

        // Attack 5 (unbound checkpoint with witness_policy_oid = None): must fail.
        let cp_unbound = make_checkpoint(book_id, 4, &[&env0], None);
        let err_unbound = verify_policy_leaves(&book_id, &cp_unbound, &leaf0_only).unwrap_err();
        assert!(err_unbound.contains("witness_policy_oid"), "{err_unbound}");
    }
}
