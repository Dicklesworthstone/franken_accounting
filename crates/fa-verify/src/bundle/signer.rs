//! Offline verification of `ThirdPartySigned` document proofs in format 1.5
//! evidence bundles (`fa:document-signature-record:v1`, plan §9.3, §13.2;
//! bead `fa-r8zg.22`).
//!
//! A `DocumentStub` in a format 1.5 bundle may carry the signature intake
//! verified when it graded the document `ThirdPartySigned`: the book, the
//! document kind and commitment, the signer's Ed25519 public key, the party
//! it signs for, and the signature over `fa:document-signature:v1`. The
//! bundle carries the checkpoint-included `WitnessPolicy` (`TrustAnchorSet`)
//! leaves as format 1.4 does for connectors.
//!
//! Each proof is checked without the book:
//! 1. the `WitnessPolicy` chain is authenticated against the signed
//!    checkpoint and ends at the generation the checkpoint binds;
//! 2. the proof names the bundle's book, and the stub's commitment and kind;
//! 3. the key was a `document_signer` for that kind and party in the
//!    generation in force at the citing entry's `commit_seq` (or the one
//!    before it, inside that generation's declared overlap window);
//! 4. the Ed25519 signature verifies over the document signature message.
//!
//! The citing entry's sequence is the one the bundle can authenticate; a
//! document's own intake is not a bundle leaf. The kernel admits a signer
//! only under the generation in force at intake, with no overlap, so the two
//! differ both ways:
//! - a key rotated out between intake and citation fails here unless the
//!   overlap covers it, though the book graded the document at intake;
//! - a key enrolled only after intake passes here when a producer attaches
//!   its genuine signature, though the book graded the document lower.
//!
//! A pass says only that this key signed this document for this book and was
//! a `document_signer` for its kind and party when the citing entry was
//! recorded. It does not say which grade the book gave the document: the
//! bundle carries no grade. Checking at intake needs the document's intake
//! receipt in the bundle (fa-r8zg.22, open).

use std::collections::BTreeMap;

use super::connector::{WitnessPolicyLeaf, read_utf8_field, verify_policy_leaves};
use super::{BundleCheck, CHECKPOINT_UNRUN, Grade, Item, SCOPE_UNRUN, check};
use crate::blake3::hex;
use crate::checkpoint::witness::DecodedWitnessPolicy;
use crate::checkpoint::{SignedCheckpoint, signer_key_id};
use crate::codec::{DecodeError, Reader, Reason};
use crate::ed25519;
use crate::envelope::LeafEnvelope;
use crate::principal_keys::framed;
use crate::tree::Digest;

/// The message domain a document signer signs under (the kernel's
/// `DOCUMENT_SIGNATURE_DOMAIN`).
pub const DOCUMENT_SIGNATURE_DOMAIN: &[u8] = b"fa:document-signature:v1";
pub const DOCUMENT_SIGNATURE_RECORD_VERSION: u16 = 1;
/// 2 + 16 + 1 + 32 + 32 + (4 + 128) + 64 bytes, rounded up.
pub const MAX_SIGNER_PROOF_BYTES: usize = 512;
const MAX_SIGNER_PARTY_BYTES: usize = crate::checkpoint::witness::MAX_SIGNER_PARTY_BYTES;

/// Decoded `fa:document-signature-record:v1` payload from a format 1.5 stub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SignerStubProof {
    pub book_id: [u8; 16],
    pub document_kind: u8,
    pub doc_commit: Digest,
    pub public_key: [u8; 32],
    pub signer_party: String,
    pub signature: [u8; 64],
}

impl SignerStubProof {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let version = r.u16("document_signature.version")?;
        // ubs:ignore[rust.security.constant-time-compare] — a format version, no secret.
        if version != DOCUMENT_SIGNATURE_RECORD_VERSION {
            return Err(r.error(
                "document_signature.version",
                Reason::BadTag(version.to_le_bytes()[0]),
            ));
        }
        let book_id = r.fixed("document_signature.book_id")?;
        let document_kind = r.u8("document_signature.document_kind")?;
        let doc_commit = r.fixed("document_signature.doc_commit")?;
        let public_key = r.fixed("document_signature.public_key")?;
        let signer_party = read_utf8_field(
            &mut r,
            MAX_SIGNER_PARTY_BYTES,
            "document_signature.signer_party",
        )?;
        let signature = r.fixed("document_signature.signature")?;
        r.finish("document_signature")?;
        Ok(Self {
            book_id,
            document_kind,
            doc_commit,
            public_key,
            signer_party,
            signature,
        })
    }

    /// `"fa:document-signature:v1" ‖ BLAKE3("fa:document-signature:v1" ‖
    /// book_id ‖ doc_commit)`, each part length-framed: the kernel's
    /// `document_signature_message`.
    pub(crate) fn signature_message(&self) -> Vec<u8> {
        let mut msg = DOCUMENT_SIGNATURE_DOMAIN.to_vec();
        msg.extend_from_slice(&framed(
            DOCUMENT_SIGNATURE_DOMAIN,
            &[&self.book_id, &self.doc_commit],
        ));
        msg
    }
}

/// Whether `key_id` signed documents of `proof`'s kind for its party at
/// `entry_seq` under the authenticated chain: the latest generation recorded
/// at or before `entry_seq`, or the one before it while that generation's
/// `overlap_through_seq` covers `entry_seq` (the connector rule).
fn authorize_signer_at_seq(
    policies: &[(u64, DecodedWitnessPolicy)],
    entry_seq: u64,
    key_id: &Digest,
    proof: &SignerStubProof,
) -> Result<(), String> {
    let Some(idx) = policies.iter().rposition(|(seq, _)| *seq <= entry_seq) else {
        return Err(format!(
            "no authenticated WitnessPolicy generation was recorded at or before citing entry commit_seq {entry_seq}"
        ));
    };
    let allows = |policy: &DecodedWitnessPolicy| {
        policy.allows_document_signer(key_id, proof.document_kind, Some(&proof.signer_party))
    };
    let (_, active) = &policies[idx];
    if allows(active) {
        return Ok(());
    }
    let in_overlap = idx > 0
        && active
            .overlap_through_seq
            .is_some_and(|until| entry_seq <= until);
    if in_overlap && allows(&policies[idx - 1].1) {
        return Ok(());
    }
    Err(format!(
        "key {} is not a document_signer for kind {} and party `{}` at citing entry commit_seq {entry_seq} (WitnessPolicy generation {})",
        hex(key_id),
        proof.document_kind,
        proof.signer_party,
        active.generation
    ))
}

fn verify_signer_proof(
    book_id: &[u8; 16],
    stub_commit: Digest,
    stub_kind: u8,
    entry_seq: u64,
    proof: &SignerStubProof,
    policies: &[(u64, DecodedWitnessPolicy)],
) -> Grade {
    if proof.book_id != *book_id {
        return Grade::Fail(format!(
            "document signature names book {}, not bundle book {}",
            hex(&proof.book_id),
            hex(book_id)
        ));
    }
    if proof.doc_commit != stub_commit {
        return Grade::Fail(format!(
            "document signature commits document {}, not stub {}",
            hex(&proof.doc_commit),
            hex(&stub_commit)
        ));
    }
    if proof.document_kind != stub_kind {
        return Grade::Fail(format!(
            "document signature names document kind {}, not stub kind {stub_kind}",
            proof.document_kind
        ));
    }
    if let Err(e) = ed25519::check_public_key(&proof.public_key) {
        return Grade::Fail(format!("document signer public key invalid: {e}"));
    }
    let key_id = signer_key_id(&proof.public_key);
    if let Err(why) = authorize_signer_at_seq(policies, entry_seq, &key_id, proof) {
        return Grade::Fail(why);
    }
    if let Err(e) = ed25519::verify(
        &proof.public_key,
        &proof.signature_message(),
        &proof.signature,
    ) {
        return Grade::Fail(format!(
            "document signature by key {} failed verification: {e}",
            hex(&key_id)
        ));
    }
    Grade::Pass
}

/// Grade every `ThirdPartySigned` proof a format 1.5 bundle's document stubs
/// carry (`fa-r8zg.22`).
pub(super) fn signer_checks(
    book_id: &[u8; 16],
    signed: Option<&SignedCheckpoint>,
    scoped: Option<&BTreeMap<u64, LeafEnvelope>>,
    entries: &[Item<'_>],
    policy_leaves: &[WitnessPolicyLeaf<'_>],
) -> Vec<BundleCheck> {
    let mut out = Vec::new();
    let Some(signed) = signed else {
        out.push(check(
            "signer_provenance",
            "document",
            "document signer proofs".to_string(),
            Grade::Unrun(CHECKPOINT_UNRUN.to_string()),
        ));
        return out;
    };
    let policy_chain = verify_policy_leaves(book_id, signed, policy_leaves);
    out.push(check(
        "signer_policy",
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
    let mut proof_count = 0usize;
    for item in entries {
        for stub in &item.stubs {
            let Some(raw) = stub.signer_proof else {
                continue;
            };
            proof_count += 1;
            let subject = format!(
                "document signature for document {} of leaf {}",
                hex(&stub.doc_commit),
                item.leaf_index
            );
            let Some(policies) = &policy_chain else {
                out.push(check(
                    "signer_provenance",
                    "document",
                    subject,
                    Grade::Unrun("the WitnessPolicy (TrustAnchorSet) did not verify".to_string()),
                ));
                continue;
            };
            let Some(scoped) = scoped else {
                out.push(check(
                    "signer_provenance",
                    "document",
                    subject,
                    Grade::Unrun(SCOPE_UNRUN.to_string()),
                ));
                continue;
            };
            let Some(entry_env) = scoped.get(&item.leaf_index) else {
                out.push(check(
                    "signer_provenance",
                    "document",
                    subject,
                    Grade::Unrun(format!(
                        "leaf {} has no authenticated envelope in this scope",
                        item.leaf_index
                    )),
                ));
                continue;
            };
            let grade = match SignerStubProof::decode(raw) {
                Err(e) => Grade::Fail(format!("malformed document signature: {e}")),
                Ok(proof) => verify_signer_proof(
                    book_id,
                    stub.doc_commit,
                    stub.kind,
                    entry_env.commit_seq,
                    &proof,
                    policies,
                ),
            };
            out.push(check("signer_provenance", "document", subject, grade));
        }
    }
    if proof_count == 0 {
        out.push(check(
            "signer_provenance",
            "document",
            "format 1.5 document signer stubs".to_string(),
            Grade::Fail(
                "format 1.5 requires at least one document stub carrying a document signature"
                    .into(),
            ),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blake3::hash_parts;
    use crate::checkpoint::witness::{
        KEY_PURPOSE_CHECKPOINT_WITNESS, KEY_PURPOSE_DOCUMENT_SIGNER, WITNESS_POLICY_DOMAIN,
        WITNESS_POLICY_VERSION_V1, WITNESS_POLICY_VERSION_V2,
    };
    use crate::codec::Writer;

    const BOOK: [u8; 16] = [0x5au8; 16];
    const BANK_STATEMENT: u8 = 1;

    /// A policy with one anchor of `purposes`, signing `kinds` for `party`:
    /// version 1 for a history witness alone, version 2 otherwise. Version 3
    /// is for connector anchors, and a document signer's policy needs none.
    fn policy(
        generation: u32,
        previous: Option<Digest>,
        pk: [u8; 32],
        purposes: u8,
        kinds: &[u8],
        party: Option<&str>,
        overlap_through_seq: Option<u64>,
    ) -> DecodedWitnessPolicy {
        let witness_only =
            purposes == KEY_PURPOSE_CHECKPOINT_WITNESS && kinds.is_empty() && party.is_none();
        let version = if witness_only {
            WITNESS_POLICY_VERSION_V1
        } else {
            WITNESS_POLICY_VERSION_V2
        };
        let mut w = Writer::default();
        w.u16(version)
            .fixed(&BOOK)
            .fixed(&[0u8; 16])
            .u32(generation);
        match previous {
            Some(prev) => w.u8(1).fixed(&prev),
            None => w.u8(0),
        };
        // A policy with a history witness needs a quorum; one without, none.
        let quorum = u16::from(purposes & KEY_PURPOSE_CHECKPOINT_WITNESS != 0);
        w.u16(quorum).count(1).fixed(&pk).bytes(b"anchor");
        // A version 1 anchor carries no purposes; a version 2 one no connector scope.
        if !witness_only {
            w.u8(purposes);
            w.count(kinds.len());
            for kind in kinds {
                w.u8(*kind);
            }
            match party {
                Some(party) => w.u8(1).bytes(party.as_bytes()),
                None => w.u8(0),
            };
        }
        match overlap_through_seq {
            Some(until) => w.u8(1).u64(until),
            None => w.u8(0),
        };
        w.bytes(b"test policy");
        let body = w.buf;
        let len_le = u32::try_from(body.len()).unwrap().to_le_bytes();
        let oid = hash_parts(WITNESS_POLICY_DOMAIN, &[&len_le, &body]);
        let decoded = crate::checkpoint::witness::decode_witness_policy_record(&body).unwrap();
        assert_eq!(decoded.policy_oid, oid);
        decoded
    }

    fn signer(seed: &[u8; 32], doc_commit: Digest, party: &str) -> SignerStubProof {
        let (public_key, _) = ed25519::sign_for_test(seed, b"");
        let mut proof = SignerStubProof {
            book_id: BOOK,
            document_kind: BANK_STATEMENT,
            doc_commit,
            public_key,
            signer_party: party.into(),
            signature: [0u8; 64],
        };
        let (_, signature) = ed25519::sign_for_test(seed, &proof.signature_message());
        proof.signature = signature;
        proof
    }

    /// The bytes the kernel's `SignedDocumentSignature::canonical_bytes`
    /// writes, field for field.
    fn wire(proof: &SignerStubProof) -> Vec<u8> {
        let mut w = Writer::default();
        w.u16(DOCUMENT_SIGNATURE_RECORD_VERSION)
            .fixed(&proof.book_id)
            .u8(proof.document_kind)
            .fixed(&proof.doc_commit)
            .fixed(&proof.public_key)
            .bytes(proof.signer_party.as_bytes())
            .fixed(&proof.signature);
        w.buf
    }

    #[test]
    fn a_document_signer_proof_is_checked_against_the_key_purpose_kind_and_party() {
        let bank = [0x31u8; 32];
        let (bank_pk, _) = ed25519::sign_for_test(&bank, b"");
        let commit = [0x77u8; 32];
        let gen0 = policy(
            0,
            None,
            bank_pk,
            KEY_PURPOSE_DOCUMENT_SIGNER,
            &[BANK_STATEMENT],
            Some("first-bank"),
            None,
        );
        let chain = vec![(2, gen0)];
        let proof = signer(&bank, commit, "first-bank");

        // The wire form round-trips and is what the kernel writes.
        assert_eq!(SignerStubProof::decode(&wire(&proof)).unwrap(), proof);
        let mut bad_version = wire(&proof);
        bad_version[0] ^= 0x01;
        assert!(SignerStubProof::decode(&bad_version).is_err());

        // Positive: the enrolled bank's signature on its statement.
        assert_eq!(
            verify_signer_proof(&BOOK, commit, BANK_STATEMENT, 3, &proof, &chain),
            Grade::Pass
        );

        // Planted negatives, each one failing for its own reason.
        let fails = |grade: Grade, needle: &str| match grade {
            Grade::Fail(why) => assert!(why.contains(needle), "{needle}: {why}"),
            other => panic!("{needle}: expected a failure, got {other:?}"),
        };
        let mut tampered = proof.clone();
        tampered.signature[0] ^= 0x01;
        fails(
            verify_signer_proof(&BOOK, commit, BANK_STATEMENT, 3, &tampered, &chain),
            "failed verification",
        );
        fails(
            verify_signer_proof(&BOOK, [0x78u8; 32], BANK_STATEMENT, 3, &proof, &chain),
            "not stub",
        );
        fails(
            verify_signer_proof(&BOOK, commit, 2, 3, &proof, &chain),
            "not stub kind",
        );
        fails(
            verify_signer_proof(&[0x5bu8; 16], commit, BANK_STATEMENT, 3, &proof, &chain),
            "not bundle book",
        );
        // A bank signing for another bank.
        let other_party = signer(&bank, commit, "second-bank");
        fails(
            verify_signer_proof(&BOOK, commit, BANK_STATEMENT, 3, &other_party, &chain),
            "not a document_signer",
        );
        // A history witness is not a document signer.
        let witness_only = vec![(
            2,
            policy(
                0,
                None,
                bank_pk,
                KEY_PURPOSE_CHECKPOINT_WITNESS,
                &[],
                None,
                None,
            ),
        )];
        fails(
            verify_signer_proof(&BOOK, commit, BANK_STATEMENT, 3, &proof, &witness_only),
            "not a document_signer",
        );
        // An entry before any policy.
        fails(
            verify_signer_proof(&BOOK, commit, BANK_STATEMENT, 1, &proof, &chain),
            "no authenticated WitnessPolicy",
        );
    }

    #[test]
    fn a_rotated_document_signer_holds_only_before_its_rotation_and_inside_the_overlap() {
        let old = [0x41u8; 32];
        let new = [0x42u8; 32];
        let (old_pk, _) = ed25519::sign_for_test(&old, b"");
        let (new_pk, _) = ed25519::sign_for_test(&new, b"");
        let commit = [0x66u8; 32];
        let gen0 = policy(
            0,
            None,
            old_pk,
            KEY_PURPOSE_DOCUMENT_SIGNER,
            &[BANK_STATEMENT],
            Some("first-bank"),
            None,
        );
        let gen0_oid = gen0.policy_oid;
        let gen1 = move |overlap| {
            policy(
                1,
                Some(gen0_oid),
                new_pk,
                KEY_PURPOSE_DOCUMENT_SIGNER,
                &[BANK_STATEMENT],
                Some("first-bank"),
                overlap,
            )
        };
        let old_proof = signer(&old, commit, "first-bank");
        let new_proof = signer(&new, commit, "first-bank");
        let grade = |chain: &[(u64, DecodedWitnessPolicy)], proof: &SignerStubProof, seq| {
            verify_signer_proof(&BOOK, commit, BANK_STATEMENT, seq, proof, chain)
        };

        let rotated = vec![(2, gen0.clone()), (5, gen1(None))];
        // Before the rotation the old key holds; after it, it does not.
        assert_eq!(grade(&rotated, &old_proof, 4), Grade::Pass);
        assert!(matches!(grade(&rotated, &old_proof, 6), Grade::Fail(_)));
        // The new key never reaches back before its own generation.
        assert!(matches!(grade(&rotated, &new_proof, 4), Grade::Fail(_)));
        assert_eq!(grade(&rotated, &new_proof, 6), Grade::Pass);

        // Inside a declared overlap the old key still holds, past it not.
        let overlapping = vec![(2, gen0), (5, gen1(Some(8)))];
        assert_eq!(grade(&overlapping, &old_proof, 7), Grade::Pass);
        assert!(matches!(grade(&overlapping, &old_proof, 9), Grade::Fail(_)));
    }
}
