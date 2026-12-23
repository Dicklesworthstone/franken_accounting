//! The signed `TransparencyCheckpoint` (plan §13.2, Appendix A), on the
//! verifier's side.
//!
//! ```text
//! body = schema_major u16 (1) ‖ schema_minor u16 (0)
//!      ‖ Checkpoint (book_id [16] ‖ branch_id [16] ‖ through_seq u64 ‖ leaf_count u64 ‖ root [32])
//!      ‖ state_oid [32] ‖ scope_index_root [32] ‖ substrate_chain_commitment [32]
//!      ‖ opt([32] witness_policy_oid) ‖ opt([32] time_evidence_oid)
//! body_digest    = BLAKE3("fa:checkpoint:v1" ‖ body)
//! signed message = "fa:checkpoint-signature:v1" ‖ body_digest
//! signature      = signer_key_id [32] ‖ scheme u16 ‖ bytes(signature)
//!                  signer_key_id = BLAKE3("fa:signer-key:v1" ‖ public key); scheme 1 = Ed25519
//! checkpoint     = body ‖ list(signature), strictly ascending by (signer_key_id, scheme)
//! oid            = BLAKE3("fa:transparency-checkpoint:v1" ‖ checkpoint)
//! ```
//!
//! [`verify_checkpoint`] takes the public keys the caller trusts (given out
//! of band; no trust-anchor set exists yet) and checks every signature made
//! by one of them with this crate's own Ed25519. At least one must be
//! present and every one must verify; signatures by keys the caller did
//! not name are reported, not judged. [`witness`] adds a separately configured
//! publisher requirement and distinct-key witness quorum without changing this
//! legacy any-trusted-signer interface.
//!
//! What a verified checkpoint establishes: the holder of a trusted key
//! signed this body, which presumes the key was validly generated. Every
//! trusted key is admitted first: one that is not a curve point, or is a
//! small-order point (no generated key is, and such a key would satisfy
//! the equation for any body), is refused with
//! [`CheckpointError::TrustedKey`] before any signature is read. It does not
//! establish that the scope index was derived correctly or that the ledger
//! is true (plan §13.2): [`crate::scope`] labels the premise.

pub mod witness;

use std::fmt;

use crate::blake3::hash_parts;
use crate::codec::{DecodeError, Reader, Reason};
use crate::ed25519::{self, SignatureError};
use crate::proof::{Checkpoint, VerifyError};
use crate::tree::Digest;

pub const CHECKPOINT_BODY_DOMAIN: &[u8] = b"fa:checkpoint:v1";
pub const CHECKPOINT_SIGNATURE_DOMAIN: &[u8] = b"fa:checkpoint-signature:v1";
pub const SIGNER_KEY_DOMAIN: &[u8] = b"fa:signer-key:v1";
pub const CHECKPOINT_OID_DOMAIN: &[u8] = b"fa:transparency-checkpoint:v1";
pub const CHECKPOINT_SCHEMA_MAJOR: u16 = 1;
pub const CHECKPOINT_SCHEMA_MINOR: u16 = 0;
/// Checkpoint body minor version 1 appends `totals_index_root: [u8; 32]` (`fa-r8zg.55`).
pub const CHECKPOINT_SCHEMA_MINOR_TOTALS: u16 = 1;
/// Ed25519 (RFC 8032), the one registered scheme.
pub const SCHEME_ED25519: u16 = 1;

const MAX_SIGNATURES: usize = 64;
const MAX_SIGNATURE_BYTES: usize = 1024;

#[must_use]
pub fn signer_key_id(public_key: &[u8; 32]) -> Digest {
    hash_parts(SIGNER_KEY_DOMAIN, &[public_key])
}

/// Why a checkpoint's signatures do not verify.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointError {
    /// A key the caller named as trusted cannot be a validly generated
    /// Ed25519 key (not a curve point, or a small-order point).
    TrustedKey {
        signer_key_id: Digest,
        reason: SignatureError,
    },
    /// No signature was made by a key the caller trusts.
    NoTrustedSignature,
    /// A trusted key's signature uses a scheme this verifier does not know.
    Scheme { signer_key_id: Digest, scheme: u16 },
    /// A trusted key's Ed25519 signature is not 64 bytes.
    Length { signer_key_id: Digest, len: usize },
    /// A trusted key's signature does not verify over this body.
    Signature {
        signer_key_id: Digest,
        reason: SignatureError,
    },
}

impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TrustedKey {
                signer_key_id,
                reason,
            } => write!(
                f,
                "the trusted key {} cannot be trusted: {reason}",
                crate::blake3::hex(signer_key_id)
            ),
            Self::NoTrustedSignature => {
                write!(f, "no signature by a key you trust")
            }
            Self::Scheme {
                signer_key_id,
                scheme,
            } => write!(
                f,
                "key {} signed with unregistered scheme {scheme}",
                crate::blake3::hex(signer_key_id)
            ),
            Self::Length { signer_key_id, len } => write!(
                f,
                "the signature by key {} is {len} bytes, not 64",
                crate::blake3::hex(signer_key_id)
            ),
            Self::Signature {
                signer_key_id,
                reason,
            } => write!(
                f,
                "the signature by key {} does not verify: {reason}",
                crate::blake3::hex(signer_key_id)
            ),
        }
    }
}

/// A checkpoint whose trusted signatures verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCheckpoint {
    /// The statement every accumulator proof is checked against.
    pub checkpoint: Checkpoint,
    pub state_oid: Digest,
    pub scope_index_root: Digest,
    pub substrate_chain_commitment: Digest,
    pub witness_policy_oid: Option<Digest>,
    pub time_evidence_oid: Option<Digest>,
    /// Root of the per-account totals index (`fa-r8zg.55`), present iff `schema_minor == 1`.
    pub totals_index_root: Option<Digest>,
    pub body_digest: Digest,
    pub oid: Digest,
    /// Key ids of the trusted keys whose signatures verified.
    pub signed_by: Vec<Digest>,
    /// Key ids of signatures by keys the caller did not trust (not judged).
    pub not_judged: Vec<Digest>,
}

struct Signature<'a> {
    signer_key_id: Digest,
    scheme: u16,
    bytes: &'a [u8],
}

/// Decode `bytes` as a checkpoint and verify every signature by a key in
/// `trusted_keys`; at least one is required.
pub fn verify_checkpoint(
    bytes: &[u8],
    trusted_keys: &[[u8; 32]],
) -> Result<SignedCheckpoint, VerifyError> {
    for key in trusted_keys {
        ed25519::check_public_key(key).map_err(|reason| {
            VerifyError::Checkpoint(CheckpointError::TrustedKey {
                signer_key_id: signer_key_id(key),
                reason,
            })
        })?;
    }
    let mut r = Reader::new(bytes);
    let major = r.u16("checkpoint.schema_major")?;
    if major != CHECKPOINT_SCHEMA_MAJOR {
        return Err(r
            .error(
                "checkpoint.schema_major",
                Reason::BadTag(major.to_le_bytes()[0]),
            )
            .into());
    }
    let minor = r.u16("checkpoint.schema_minor")?;
    if minor != CHECKPOINT_SCHEMA_MINOR && minor != CHECKPOINT_SCHEMA_MINOR_TOTALS {
        return Err(r
            .error(
                "checkpoint.schema_minor",
                Reason::BadTag(minor.to_le_bytes()[0]),
            )
            .into());
    }
    let checkpoint = Checkpoint::read(&mut r)?;
    let state_oid = r.fixed("checkpoint.state_oid")?;
    let scope_index_root = r.fixed("checkpoint.scope_index_root")?;
    let substrate_chain_commitment = r.fixed("checkpoint.substrate_chain_commitment")?;
    let witness_policy_oid = opt_digest(&mut r, "checkpoint.witness_policy_oid")?;
    let time_evidence_oid = opt_digest(&mut r, "checkpoint.time_evidence_oid")?;
    let totals_index_root = if minor >= CHECKPOINT_SCHEMA_MINOR_TOTALS {
        Some(r.fixed("checkpoint.totals_index_root")?)
    } else {
        None
    };
    let body_len = bytes.len() - r.remaining();
    let body_digest = hash_parts(CHECKPOINT_BODY_DOMAIN, &[&bytes[..body_len]]);
    let n = r.count(MAX_SIGNATURES, 32 + 2 + 4, "checkpoint.signatures")?;
    let mut signatures = Vec::with_capacity(n);
    for _ in 0..n {
        signatures.push(Signature {
            signer_key_id: r.fixed("checkpoint.signer_key_id")?,
            scheme: r.u16("checkpoint.scheme")?,
            bytes: r.bytes(MAX_SIGNATURE_BYTES, "checkpoint.signature")?,
        });
    }
    if !signatures
        .windows(2)
        .all(|w| (w[0].signer_key_id, w[0].scheme) < (w[1].signer_key_id, w[1].scheme))
    {
        return Err(r.error("checkpoint.signatures", Reason::Unsorted).into());
    }
    r.finish("checkpoint")?;

    let mut message = CHECKPOINT_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(&body_digest);
    let mut signed_by = Vec::new();
    let mut not_judged = Vec::new();
    for s in &signatures {
        let Some(key) = trusted_keys
            .iter()
            .find(|k| signer_key_id(k) == s.signer_key_id)
        else {
            not_judged.push(s.signer_key_id);
            continue;
        };
        if s.scheme != SCHEME_ED25519 {
            return Err(VerifyError::Checkpoint(CheckpointError::Scheme {
                signer_key_id: s.signer_key_id,
                scheme: s.scheme,
            }));
        }
        let sig: [u8; 64] = s.bytes.try_into().map_err(|_| {
            VerifyError::Checkpoint(CheckpointError::Length {
                signer_key_id: s.signer_key_id,
                len: s.bytes.len(),
            })
        })?;
        ed25519::verify(key, &message, &sig).map_err(|reason| {
            VerifyError::Checkpoint(CheckpointError::Signature {
                signer_key_id: s.signer_key_id,
                reason,
            })
        })?;
        signed_by.push(s.signer_key_id);
    }
    if signed_by.is_empty() {
        return Err(VerifyError::Checkpoint(CheckpointError::NoTrustedSignature));
    }
    Ok(SignedCheckpoint {
        checkpoint,
        state_oid,
        scope_index_root,
        substrate_chain_commitment,
        witness_policy_oid,
        time_evidence_oid,
        totals_index_root,
        body_digest,
        oid: hash_parts(CHECKPOINT_OID_DOMAIN, &[bytes]),
        signed_by,
        not_judged,
    })
}

fn opt_digest(r: &mut Reader<'_>, what: &'static str) -> Result<Option<Digest>, DecodeError> {
    if r.present(what)? {
        Ok(Some(r.fixed(what)?))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHECKPOINT: &str = include_str!("../tests/fixtures/checkpoint_v1.txt");

    fn pinned() -> Vec<u8> {
        let hexed = CHECKPOINT
            .lines()
            .find_map(|l| l.strip_prefix("checkpoint "))
            .expect("pinned checkpoint");
        (0..hexed.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hexed[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// The pinned body (both optional oids absent: 2 + 2 + 80 + 3 × 32 + 2
    /// bytes) under one forged signature entry by `key` with `sig`.
    fn forged(body: &[u8], key: &[u8; 32], sig: &[u8; 64]) -> Vec<u8> {
        let mut out = body.to_vec();
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&signer_key_id(key));
        out.extend_from_slice(&SCHEME_ED25519.to_le_bytes());
        out.extend_from_slice(&64u32.to_le_bytes());
        out.extend_from_slice(sig);
        out
    }

    /// Ruling 3392 (WhiteCreek 3391): the identity key with R = identity,
    /// S = 0 would "sign" any body. As a trusted key it is refused at
    /// admission, typed, for two distinct bodies; so is every torsion
    /// encoding; the pinned checkpoint under its generated key still
    /// verifies.
    #[test]
    fn small_order_trusted_keys_are_refused_at_admission() {
        let checkpoint = pinned();
        let body = &checkpoint[..182];
        let mut other_body = body.to_vec();
        other_body[100] ^= 1;
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut candidate = [0u8; 64];
        candidate[..32].copy_from_slice(&identity);
        for b in [body, &other_body[..]] {
            assert_eq!(
                verify_checkpoint(&forged(b, &identity, &candidate), &[identity]),
                Err(VerifyError::Checkpoint(CheckpointError::TrustedKey {
                    signer_key_id: signer_key_id(&identity),
                    reason: SignatureError::SmallOrderKey,
                }))
            );
        }
        let torsion = crate::ed25519::tests::torsion_encodings();
        assert_eq!(torsion.len(), 8);
        for t in &torsion {
            let mut sig = [0u8; 64];
            sig[..32].copy_from_slice(t);
            assert!(matches!(
                verify_checkpoint(&forged(body, t, &sig), &[*t]),
                Err(VerifyError::Checkpoint(CheckpointError::TrustedKey {
                    reason: SignatureError::SmallOrderKey,
                    ..
                }))
            ));
        }
        // Positive control: the generated key of the pinned checkpoint.
        let key_hex = CHECKPOINT
            .lines()
            .find_map(|l| l.strip_prefix("public_key "))
            .expect("pinned key");
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = u8::from_str_radix(&key_hex[2 * i..2 * i + 2], 16).expect("hex");
        }
        assert!(verify_checkpoint(&checkpoint, &[key]).is_ok());
    }
}

/// Acceptance test for `fa-r8zg.22`: offline verification decodes both v1
/// (legacy checkpoint-witness-only) and v2 (purpose-separated) policies,
/// excludes `document_signer` and `connector` keys from checkpoint quorum,
/// rejects document-signer-only policies for checkpoint verification, and
/// rejects cross-domain document signatures submitted as checkpoint signatures.
#[cfg(test)]
#[test]
fn quorum_ignores_document_signer_keys() {
    use self::witness::{
        KEY_PURPOSE_CHECKPOINT_WITNESS, KEY_PURPOSE_CONNECTOR, KEY_PURPOSE_DOCUMENT_SIGNER,
        RecipientWitnessPolicy, WitnessError, decode_witness_policy_record,
        verify_witnessed_checkpoint,
    };

    fn from_hex(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    let fixture_text = include_str!("../tests/fixtures/checkpoint_witness_v1.txt");
    let key = |name: &str| -> [u8; 32] {
        let hex = fixture_text
            .lines()
            .find_map(|line| {
                line.strip_prefix(name)
                    .and_then(|tail| tail.strip_prefix(' '))
            })
            .expect("named fixture key");
        from_hex(hex).try_into().expect("32-byte key")
    };

    let publisher = key("publisher");
    let witness_a = key("witness_a");
    let witness_b = key("witness_b");
    let witness_c = key("witness_c");
    let witness_a_id = signer_key_id(&witness_a);
    let witness_b_id = signer_key_id(&witness_b);
    let witness_c_id = signer_key_id(&witness_c);

    // 1. Legacy v1 policy decodes with checkpoint_witness ONLY.
    let v1_bytes = from_hex(
        "010011111111111111111111111111111111000000000000000000000000000000000000000000010001000000204040e364c10f2bec9c1fe500a1cd4c247c89d650a01ed7e82caba867877c210c00000061756469742d6669726d2d6100100000004c656761637920763120706f6c696379",
    );
    let v1 = decode_witness_policy_record(&v1_bytes).expect("decode v1 policy");
    assert_eq!(v1.version, 1);
    assert_eq!(v1.checkpoint_witness_count(), 1);
    assert!(v1.allows_checkpoint_witness(&witness_a_id));
    assert!(!v1.allows_document_signer(&witness_a_id, 3, Some("acme-bank")));
    assert!(!v1.allows_connector(&witness_a_id));

    // 2. v2 policy carries witness_a (checkpoint_witness), witness_b (document_signer
    //    for BankStatement=3, acme-bank), and witness_c (connector), with quorum=1.
    let v2_bytes = from_hex(
        "020011111111111111111111111111111111000000000000000000000000000000000000000000010003000000204040e364c10f2bec9c1fe500a1cd4c247c89d650a01ed7e82caba867877c210c00000061756469742d6669726d2d6101000000000020828bf5c5bdcacb684863336c202fb5599da48be5596615742170705beca9f70f000000706c6169642d636f6e6e6563746f7204000000000066cd608b928b88e50e0efeaa33faf1c43cefe07294b0b87e9fe0aba6a3cf76331000000061636d652d62616e6b2d7369676e6572020100000003010900000061636d652d62616e6b0037000000536570617261746520636865636b706f696e74207769746e6573732c2062616e6b207369676e65722c20616e6420636f6e6e6563746f72",
    );
    let expected_oid: [u8; 32] =
        from_hex("8c55e71cc0e826a0f1a5c77855001e057a8f5d70ab0cefc19d79213217862963")
            .try_into()
            .expect("32-byte oid");
    let (recipient_policy, decoded) = RecipientWitnessPolicy::from_policy_record(
        &v2_bytes,
        [0x11; 16],
        [0; 16],
        publisher,
        Some(expected_oid),
    )
    .expect("decode v2 mixed-purpose policy");
    assert_eq!(decoded.version, 2);
    assert_eq!(decoded.anchors.len(), 3);
    assert_eq!(decoded.checkpoint_witness_count(), 1);
    assert_eq!(
        decoded.anchor_by_key_id(&witness_a_id).unwrap().purposes,
        KEY_PURPOSE_CHECKPOINT_WITNESS
    );
    assert_eq!(
        decoded.anchor_by_key_id(&witness_b_id).unwrap().purposes,
        KEY_PURPOSE_DOCUMENT_SIGNER
    );
    assert_eq!(
        decoded.anchor_by_key_id(&witness_c_id).unwrap().purposes,
        KEY_PURPOSE_CONNECTOR
    );
    assert!(decoded.allows_document_signer(&witness_b_id, 3, Some("acme-bank")));
    assert!(!decoded.allows_document_signer(&witness_b_id, 1, Some("acme-bank")));
    assert!(!decoded.allows_document_signer(&witness_b_id, 3, Some("other-bank")));
    assert!(!decoded.allows_checkpoint_witness(&witness_b_id));
    assert!(decoded.allows_connector(&witness_c_id));

    // 3. Planted negative: a checkpoint genuinely signed by publisher + witness_b
    //    (document_signer) + witness_c (connector) MUST fail quorum with verified=0!
    let cp_pub_signer_conn = from_hex(
        "01000000111111111111111111111111111111110000000000000000000000000000000007000000000000000100000000000000a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1222222222222222222222222222222222222222222222222222222222222222233333333333333333333333333333333333333333333333333333333333333334444444444444444444444444444444444444444444444444444444444444444018c55e71cc0e826a0f1a5c77855001e057a8f5d70ab0cefc19d792132178629630003000000873e1c61a52b08d09f38539a92c509bd0bbd86f044c655c9824d6ea777dd95db0100400000009f112ec3bc8b2a11ed60e0e01817fded9a51320f960d5794ce231e90a1ca7cb20f701048194870f646be90c40e6baaa9ec9b4b0fcb4f6578accb2ead945408018e83f2fe718fe49ccf809edd16663a826add03867202b4e46d876af89954781f0100400000004faac092e639c62e267ae1acdcfd56092bd93b70a41d7b7d58987df9c753a888b3a10e3971492cb96fbba7a2241183dbdb4ce9c7956e0f21e9b1fff5dde7b408fc90ec25abf064f5f6101bc8f573afad072051ff772e234da55731554706ee5c01004000000050be25f632da003093e5b34f0db93bb494a1682fe6d056104f606c69f4fd3cef4a0330653a7a1ff63b369e6eba7280663c71a1aba92dd20d641bc81d59e74305",
    );
    assert_eq!(
        verify_witnessed_checkpoint(&cp_pub_signer_conn, &recipient_policy),
        Err(WitnessError::Quorum {
            required: 1,
            verified: 0,
        })
    );

    // 4. Positive: publisher + witness_a (checkpoint_witness) + witness_b
    //    (document_signer) verifies ONLY witness_a; witness_b is `not_judged`.
    let cp_pub_witness_signer = from_hex(
        "01000000111111111111111111111111111111110000000000000000000000000000000007000000000000000100000000000000a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1222222222222222222222222222222222222222222222222222222222222222233333333333333333333333333333333333333333333333333333333333333334444444444444444444444444444444444444444444444444444444444444444018c55e71cc0e826a0f1a5c77855001e057a8f5d70ab0cefc19d792132178629630003000000752d9db186ddd7c7afb8a5e5c1e2b59fd23f80c022dc8ab8791ce7a5511fe08b01004000000060f54c92cfeca8166a65bbf14c1bcc36898aed240093f417884d3b4803b4500043349944774db5ccbbbc1750f308edef58d6a80cbfd4f6986ece3038176cf105873e1c61a52b08d09f38539a92c509bd0bbd86f044c655c9824d6ea777dd95db0100400000009f112ec3bc8b2a11ed60e0e01817fded9a51320f960d5794ce231e90a1ca7cb20f701048194870f646be90c40e6baaa9ec9b4b0fcb4f6578accb2ead94540801fc90ec25abf064f5f6101bc8f573afad072051ff772e234da55731554706ee5c01004000000050be25f632da003093e5b34f0db93bb494a1682fe6d056104f606c69f4fd3cef4a0330653a7a1ff63b369e6eba7280663c71a1aba92dd20d641bc81d59e74305",
    );
    let verified = verify_witnessed_checkpoint(&cp_pub_witness_signer, &recipient_policy)
        .expect("checkpoint_witness satisfies quorum");
    assert_eq!(verified.witnesses(), &[witness_a_id]);
    assert_eq!(verified.signed_checkpoint().not_judged, vec![witness_b_id]);

    // 5. Planted negative: cross-domain signature by witness_a over
    //    `fa:document-signature:v1 || book_id || body_digest` NEVER verifies as
    //    a checkpoint signature.
    let cp_cross_domain = from_hex(
        "01000000111111111111111111111111111111110000000000000000000000000000000007000000000000000100000000000000a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1222222222222222222222222222222222222222222222222222222222222222233333333333333333333333333333333333333333333333333333333333333334444444444444444444444444444444444444444444444444444444444444444018c55e71cc0e826a0f1a5c77855001e057a8f5d70ab0cefc19d792132178629630002000000752d9db186ddd7c7afb8a5e5c1e2b59fd23f80c022dc8ab8791ce7a5511fe08b010040000000891bfb8472fd81d35cc28b441eb5e6b790fa8a02e44b2c4ac2ee52f59271639525557f49f5abb4ecd6d437334110ecb7988d68c3633b3c598bdfda10d8343c04873e1c61a52b08d09f38539a92c509bd0bbd86f044c655c9824d6ea777dd95db0100400000009f112ec3bc8b2a11ed60e0e01817fded9a51320f960d5794ce231e90a1ca7cb20f701048194870f646be90c40e6baaa9ec9b4b0fcb4f6578accb2ead94540801",
    );
    assert!(matches!(
        verify_witnessed_checkpoint(&cp_cross_domain, &recipient_policy),
        Err(WitnessError::Verification(VerifyError::Checkpoint(
            CheckpointError::Signature { signer_key_id, .. }
        ))) if signer_key_id == witness_a_id
    ));

    // 6. Document-signer-only policy (quorum = 0) decodes cleanly for document
    //    verification, but cannot build a checkpoint RecipientWitnessPolicy.
    let ds_only_bytes = from_hex(
        "02001111111111111111111111111111111100000000000000000000000000000000000000000000000100000066cd608b928b88e50e0efeaa33faf1c43cefe07294b0b87e9fe0aba6a3cf76331000000061636d652d62616e6b2d7369676e6572020100000003010900000061636d652d62616e6b001b000000446f63756d656e74207369676e6572206f6e6c7920706f6c696379",
    );
    let ds_only = decode_witness_policy_record(&ds_only_bytes).expect("decode ds-only policy");
    assert_eq!(ds_only.checkpoint_witness_count(), 0);
    assert_eq!(ds_only.quorum, 0);
    assert!(ds_only.allows_document_signer(&witness_b_id, 3, Some("acme-bank")));
    assert!(matches!(
        RecipientWitnessPolicy::from_policy_record(
            &ds_only_bytes,
            [0x11; 16],
            [0; 16],
            publisher,
            None
        ),
        Err(WitnessError::Policy(_))
    ));
}
