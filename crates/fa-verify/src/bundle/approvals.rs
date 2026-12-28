//! Approvals in an evidence bundle (formats 1.1/1.2; plan §14.5 non-repudiation,
//! Appendix A `Approval` and `signature`, FA-INV-10, bead fa-kae).
//!
//! ```text
//! bundle 1.1 = bundle 1.0 through list(balance)
//!            ‖ list(bytes(approval record)), strictly ascending by the identity each derives
//!            ‖ list(key leaf), strictly ascending by leaf_index
//!            ‖ bytes(manifest_md)
//! key leaf   = leaf_index u64 ‖ bytes(LeafEnvelope) ‖ list([32] accumulator path)
//!            ‖ proposal_len u32 ‖ bytes(record)
//!
//! approval record = body                                   (version 1: unsigned)
//!                 | u16 2 ‖ bytes(body) ‖ u16 scheme ‖ u32 generation ‖ [32] key_id ‖ [64] signature
//! body            = u16 1 ‖ [16] book ‖ u128 principal ‖ u8 profile ‖ [32] capability_commitment
//!                 ‖ [32] approved_proposal_digest ‖ u64 epoch ‖ u8 op ‖ u16 role
//! approval digest = BLAKE3("fa:approval:v1" ‖ u32 len ‖ body)
//! approval vid    = the first 16 bytes, little-endian, of
//!                   BLAKE3("fa:vid:approval:v1" ‖ book ‖ principal ‖ approved digest ‖ epoch)
//! signed message  = "fa:approval-signature:v1" ‖ approval digest
//!
//! key record      = u16 1 ‖ [16] book ‖ u128 principal ‖ u32 generation ‖ u16 scheme (1)
//!                 ‖ [32] public_key ‖ [64] possession ‖ opt [64] endorsement
//!                   (the canonical bytes of a PolicyControl SchemaChange of kind 24)
//! registration    = "fa:principal-key-registration:v1" ‖ BLAKE3("fa:principal-key-registration:v1"
//!                   ‖ each of book, principal, generation, scheme, public_key as u32 len ‖ bytes)
//! key_id          = BLAKE3("fa:principal-key-id:v1" ‖ u32 32 ‖ public_key)
//! ```
//!
//! A producer writes format 1.2 for a scoped bundle carrying a balance;
//! otherwise it writes 1.1 when its in-scope entries cite an approval.
//! Both formats carry the stored record of each approval
//! they cite, and, for each principal with a signed approval among them,
//! that principal's key generations in the checkpoint's prefix. Format
//! 1.2's lists are empty exactly when no selected entry needs them; the
//! same exact-set and signature checks still run.
//!
//! What passes:
//! - every approval an in-scope entry cites is present, derives the cited
//!   identity, names the bundle's book, and approves that entry's own
//!   proposal digest (FA-INV-10), and no record is uncited;
//! - each key generation is an included PolicyControl principal-key record
//!   whose principal reference is the key's principal;
//! - each chain runs from generation 0 without a gap, every generation
//!   proves possession, and each later one is endorsed by the one before;
//! - a signed approval's signature is its named generation's Ed25519
//!   signature of the approval's digest.
//!
//! An unsigned approval is history an older kernel admitted: the current one
//! neither records nor accepts one (fa-z46b). Its check is reported as
//! `provenance` with a subject ending `: unsigned`, never as `signature`: the
//! record is the cited one, and nothing here shows who made it.
//!
//! No claim:
//! - A signature proves possession of the key, not that a person pressed it,
//!   and two keys do not prove two people.
//! - The approval's own recorded sequence is not authenticated here. So the
//!   bundle cannot show which generation was current when the kernel
//!   admitted the approval (the kernel checks that at commit), that an
//!   unsigned approval predates its principal's key, or that the bundle
//!   lists every later generation.
//! - The approval's profile, op, role and capability commitment are not
//!   judged; nor is whether the approver's capability allowed it, which the
//!   kernel decided at commit.

use std::collections::{BTreeMap, BTreeSet};

use super::{BundleCheck, CHECKPOINT_UNRUN, Grade, check};
use crate::blake3::{hash_parts, hex};
use crate::checkpoint::SignedCheckpoint;
use crate::codec::{DecodeError, Reader, Reason};
use crate::ed25519;
use crate::envelope::{KIND_ENTRY, LeafEnvelope, MAX_RECORD_BYTES, check_record};
use crate::principal_keys::{KeyGeneration, SCHEME_ED25519, chain_grade, framed, same_digest};
use crate::proof::{MAX_ENVELOPE_BYTES, VerifyError, read_path, within};
use crate::tree::{Digest, leaf_hash, root_from_inclusion};

const APPROVAL_DOMAIN: &[u8] = b"fa:approval:v1";
const APPROVAL_VID_DOMAIN: &[u8] = b"fa:vid:approval:v1";
const APPROVAL_SIGNATURE_DOMAIN: &[u8] = b"fa:approval-signature:v1";
const BODY_VERSION: u16 = 1;
const SIGNED_VERSION: u16 = 2;
/// Additive body format carrying optional `effects_digest` and/or
/// `target_coordinate` (plan Appendix A, bead `fa-0hs4.30`).
const SCOPED_BODY_VERSION: u16 = 3;
/// A version-1 approval body is 110 bytes; version-3 adds up to 50 bytes.
const BODY_BYTES: usize = 2 + 16 + 16 + 1 + 32 + 32 + 8 + 1 + 2;
const MAX_BODY_BYTES: usize = BODY_BYTES + 1 + 32 + 1 + 16;
/// A signed record: version, framed body, scheme, generation, key id,
/// signature.
pub(crate) const SIGNED_BYTES: usize = 2 + 4 + MAX_BODY_BYTES + 2 + 4 + 32 + 64;
const MAX_APPROVALS: usize = 1 << 20;
const MAX_KEY_LEAVES: usize = 1 << 16;

/// A principal-key generation's record, included under the checkpoint.
pub(super) struct KeyLeaf<'a> {
    pub leaf_index: u64,
    pub envelope: &'a [u8],
    pub path: Vec<Digest>,
    pub proposal_len: usize,
    pub record: &'a [u8],
}

/// The approval records of a 1.1 bundle, in file order.
pub(super) fn read_approvals<'a>(r: &mut Reader<'a>) -> Result<Vec<&'a [u8]>, DecodeError> {
    let n = r.count(MAX_APPROVALS, 4 + BODY_BYTES, "bundle.approvals")?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(r.bytes(SIGNED_BYTES, "approval.record")?);
    }
    Ok(out)
}

/// The key leaves of a 1.1 bundle, strictly ascending by leaf index.
pub(super) fn read_key_leaves<'a>(r: &mut Reader<'a>) -> Result<Vec<KeyLeaf<'a>>, DecodeError> {
    let n = r.count(MAX_KEY_LEAVES, 8 + 4 + 4 + 4 + 4, "bundle.key_leaves")?;
    let mut out: Vec<KeyLeaf<'a>> = Vec::with_capacity(n);
    for _ in 0..n {
        let leaf_index = r.u64("key_leaf.leaf_index")?;
        let envelope = r.bytes(MAX_ENVELOPE_BYTES, "key_leaf.envelope")?;
        let path = read_path(r)?;
        let proposal_len = usize::try_from(r.u32("key_leaf.proposal_len")?).unwrap_or(usize::MAX);
        let record = r.bytes(MAX_RECORD_BYTES, "key_leaf.record")?;
        if out.last().is_some_and(|k| k.leaf_index >= leaf_index) {
            return Err(r.error("bundle.key_leaves", Reason::Unsorted));
        }
        out.push(KeyLeaf {
            leaf_index,
            envelope,
            path,
            proposal_len,
            record,
        });
    }
    Ok(out)
}

/// Whether a stored approval record is the signed (version 2) form.
pub(super) fn is_signed(record: &[u8]) -> bool {
    record.get(..2) == Some(&SIGNED_VERSION.to_le_bytes()[..])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApprovalSignature {
    pub scheme: u16,
    pub generation: u32,
    pub key_id: Digest,
    pub bytes: [u8; 64],
}

/// A stored approval record, read independently of the producer. A bundle
/// reads past its profile, op, role and capability commitment; a group
/// certificate states the profile and op as recorded (fa-txeu).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApprovalRecord {
    pub book_id: [u8; 16],
    pub principal: u128,
    /// fa-policy `Profile::tag` as recorded: 0 is Human.
    pub profile: u8,
    /// fa-policy `Op::tag` as recorded: 4 is Approve.
    pub op: u8,
    pub approved_digest: Digest,
    pub epoch: u64,
    pub effects_digest: Option<Digest>,
    pub target_coordinate: Option<[u8; 16]>,
    /// What the identity and the signature are computed over.
    pub digest: Digest,
    pub signature: Option<ApprovalSignature>,
}

impl ApprovalRecord {
    pub(crate) fn decode(record: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(record);
        if r.u16("approval.version")? != SIGNED_VERSION {
            return decode_body(record);
        }
        let mut approval = decode_body(r.bytes(MAX_BODY_BYTES, "approval.body")?)?;
        approval.signature = Some(ApprovalSignature {
            scheme: r.u16("approval.signature.scheme")?,
            generation: r.u32("approval.signature.generation")?,
            key_id: r.fixed("approval.signature.key_id")?,
            bytes: r.fixed("approval.signature.bytes")?,
        });
        r.finish("approval record")?;
        Ok(approval)
    }

    /// The vertex identity the kernel derives from the approval's content.
    pub(crate) fn vid(&self) -> u128 {
        let d = hash_parts(
            APPROVAL_VID_DOMAIN,
            &[
                &self.book_id,
                &self.principal.to_le_bytes(),
                &self.approved_digest,
                &self.epoch.to_le_bytes(),
            ],
        );
        let mut lo = [0u8; 16];
        lo.copy_from_slice(&d[..16]);
        u128::from_le_bytes(lo)
    }
}

fn decode_body(body: &[u8]) -> Result<ApprovalRecord, DecodeError> {
    let mut r = Reader::new(body);
    let version = r.u16("approval.version")?;
    if version != BODY_VERSION && version != SCOPED_BODY_VERSION {
        return Err(r.error("approval.version", Reason::BadTag(version.to_le_bytes()[0])));
    }
    let book_id = r.fixed("approval.book_id")?;
    let principal = r.u128("approval.principal")?;
    let profile = r.u8("approval.profile")?;
    r.fixed::<32>("approval.capability_commitment")?;
    let approved_digest = r.fixed("approval.approved_proposal_digest")?;
    let epoch = r.u64("approval.security_policy_epoch")?;
    let op = r.u8("approval.op")?;
    r.u16("approval.role")?;
    let (effects_digest, target_coordinate) = if version == SCOPED_BODY_VERSION {
        let effects = match r.u8("approval.has_effects_digest")? {
            0 => None,
            1 => Some(r.fixed("approval.effects_digest")?),
            tag => return Err(r.error("approval.has_effects_digest", Reason::BadTag(tag))),
        };
        let target = match r.u8("approval.has_target_coordinate")? {
            0 => None,
            1 => Some(r.fixed("approval.target_coordinate")?),
            tag => return Err(r.error("approval.has_target_coordinate", Reason::BadTag(tag))),
        };
        if effects.is_none() && target.is_none() {
            return Err(r.error("approval.version", Reason::BadTag(version.to_le_bytes()[0])));
        }
        (effects, target)
    } else {
        (None, None)
    };
    r.finish("approval body")?;
    Ok(ApprovalRecord {
        book_id,
        principal,
        profile,
        op,
        approved_digest,
        epoch,
        effects_digest,
        target_coordinate,
        digest: framed(APPROVAL_DOMAIN, &[body]),
        signature: None,
    })
}

/// The approvals one authenticated in-scope entry cites.
pub(super) struct Citing {
    pub leaf_index: u64,
    pub proposal_digest: Digest,
    /// `(approval vid, approved digest)`, in the entry's order.
    pub approvals: Vec<(u128, Digest)>,
}

const CITATIONS_UNRUN: &str =
    "an in-scope entry's record did not verify, so its citations are unauthenticated";
const KEYS_UNRUN: &str = "a key record did not verify";

/// The approval checks of a 1.1 bundle. `citing` is `None` unless every
/// in-scope record verified.
pub(super) fn approval_checks(
    book_id: &[u8; 16],
    signed: Option<&SignedCheckpoint>,
    citing: Option<&[Citing]>,
    records: &[&[u8]],
    key_leaves: &[KeyLeaf<'_>],
) -> Vec<BundleCheck> {
    let mut checks = Vec::new();

    let decoded: Vec<Result<ApprovalRecord, DecodeError>> = records
        .iter()
        .copied()
        .map(ApprovalRecord::decode)
        .collect();
    checks.push(check(
        "approvals",
        "provenance",
        "the approvals the in-scope entries cite".to_string(),
        match citing {
            None => Grade::Unrun(CITATIONS_UNRUN.to_string()),
            Some(citing) => set_grade(book_id, citing, &decoded),
        },
    ));

    let mut chains: BTreeMap<u128, Vec<KeyGeneration>> = BTreeMap::new();
    let mut keys_verified = true;
    for leaf in key_leaves {
        let grade = match signed {
            None => Grade::Unrun(CHECKPOINT_UNRUN.to_string()),
            Some(s) => match key_leaf(book_id, s, leaf) {
                Ok(key) => {
                    chains.entry(key.principal).or_default().push(key);
                    Grade::Pass
                }
                Err(why) => Grade::Fail(why),
            },
        };
        keys_verified &= matches!(grade, Grade::Pass);
        checks.push(check(
            "key_record",
            "inclusion",
            format!("key leaf {}", leaf.leaf_index),
            grade,
        ));
    }

    let needed: Vec<u128> = decoded
        .iter()
        .filter_map(|a| a.as_ref().ok())
        .filter(|a| a.signature.is_some())
        .map(|a| a.principal)
        .collect();
    let mut current: BTreeMap<u128, &[KeyGeneration]> = BTreeMap::new();
    for (principal, chain) in &chains {
        let grade = if !keys_verified {
            Grade::Unrun(KEYS_UNRUN.to_string())
        } else if !needed.contains(principal) {
            Grade::Fail(
                "no signed approval in this bundle names this principal (a padded key chain)"
                    .to_string(),
            )
        } else {
            match chain_grade(chain) {
                Ok(()) => {
                    current.insert(*principal, chain);
                    Grade::Pass
                }
                Err(why) => Grade::Fail(why),
            }
        };
        checks.push(check(
            "key_chain",
            "signature",
            format!(
                "principal {principal:032x}, {} key generation(s)",
                chain.len()
            ),
            grade,
        ));
    }

    for (k, approval) in decoded.iter().enumerate() {
        let Ok(approval) = approval else {
            checks.push(check(
                "approval",
                "signature",
                format!("approval record {k}"),
                Grade::Unrun("the record does not decode".to_string()),
            ));
            continue;
        };
        let subject = format!(
            "approval {:032x} by principal {:032x}",
            approval.vid(),
            approval.principal
        );
        let (scope, subject, grade) = match &approval.signature {
            // An older kernel admitted it. It stays verifiable history, but
            // there is no signature here to have passed.
            None => ("provenance", format!("{subject}: unsigned"), Grade::Pass),
            Some(signature) => {
                let chain = current.get(&approval.principal).copied();
                let grade = signature_grade(approval, signature, chain, keys_verified, &chains);
                (
                    "signature",
                    format!(
                        "{subject}: signed by key generation {}",
                        signature.generation
                    ),
                    grade,
                )
            }
        };
        checks.push(check("approval", scope, subject, grade));
    }
    checks
}

/// Every cited approval present and binding its citing entry's proposal;
/// no record uncited; records strictly ascending by identity.
fn set_grade(
    book_id: &[u8; 16],
    citing: &[Citing],
    decoded: &[Result<ApprovalRecord, DecodeError>],
) -> Grade {
    let mut by_vid: BTreeMap<u128, &ApprovalRecord> = BTreeMap::new();
    let mut previous: Option<u128> = None;
    for (k, approval) in decoded.iter().enumerate() {
        let approval = match approval {
            Ok(a) => a,
            Err(e) => return Grade::Fail(format!("approval record {k}: {e}")),
        };
        if approval.book_id != *book_id {
            return Grade::Fail(format!(
                "approval record {k} names book {}, not the bundle's {}",
                hex(&approval.book_id),
                hex(book_id)
            ));
        }
        let vid = approval.vid();
        if previous.is_some_and(|p| p >= vid) {
            return Grade::Fail(format!(
                "approval record {k} is not in strictly ascending identity order"
            ));
        }
        previous = Some(vid);
        by_vid.insert(vid, approval);
    }
    let mut cited: BTreeSet<u128> = BTreeSet::new();
    for entry in citing {
        for (vid, digest) in &entry.approvals {
            if *digest != entry.proposal_digest {
                return Grade::Fail(format!(
                    "leaf {} cites approval {vid:032x} of proposal {}, not its own proposal {} (FA-INV-10)",
                    entry.leaf_index,
                    hex(digest),
                    hex(&entry.proposal_digest)
                ));
            }
            let Some(approval) = by_vid.get(vid) else {
                return Grade::Fail(format!(
                    "leaf {} cites approval {vid:032x} and the bundle carries no record of it (an omitted approval)",
                    entry.leaf_index
                ));
            };
            if approval.approved_digest != *digest {
                return Grade::Fail(format!(
                    "approval {vid:032x} approves {}, not the proposal leaf {} cites it for",
                    hex(&approval.approved_digest),
                    entry.leaf_index
                ));
            }
            cited.insert(*vid);
        }
    }
    if let Some(extra) = by_vid.keys().find(|v| !cited.contains(v)) {
        return Grade::Fail(format!(
            "approval {extra:032x} is not cited by any in-scope entry (a padded approval)"
        ));
    }
    Grade::Pass
}

/// A key leaf's generation, after its inclusion, its record and its
/// principal-key control are checked.
fn key_leaf(
    book_id: &[u8; 16],
    signed: &SignedCheckpoint,
    leaf: &KeyLeaf<'_>,
) -> Result<KeyGeneration, String> {
    let cp = &signed.checkpoint;
    let envelope = LeafEnvelope::decode(leaf.envelope).map_err(|e| e.to_string())?;
    within(&envelope, cp).map_err(|e| e.to_string())?;
    if root_from_inclusion(
        leaf.leaf_index,
        cp.leaf_count,
        &leaf_hash(leaf.envelope),
        &leaf.path,
    ) != Some(cp.root)
    {
        return Err(VerifyError::Inclusion.to_string());
    }
    if envelope.kind != KIND_ENTRY {
        return Err(format!("leaf {} is not a journal entry", leaf.leaf_index));
    }
    check_record(&envelope, leaf.record, leaf.proposal_len)
        .map_err(|e| VerifyError::Record(e).to_string())?;
    let proposal = leaf.record.get(..leaf.proposal_len).unwrap_or_default();
    let Some(control) =
        crate::envelope::principal_key_control(proposal).map_err(|e| e.to_string())?
    else {
        return Err(format!(
            "leaf {} is not a principal-key control (PolicyControl, SchemaChange kind 24)",
            leaf.leaf_index
        ));
    };
    let key = KeyGeneration::decode(control.canonical).map_err(|e| e.to_string())?;
    if key.book_id != *book_id {
        return Err(format!(
            "the key names book {}, not the bundle's {}",
            hex(&key.book_id),
            hex(book_id)
        ));
    }
    if !control.binds(book_id, key.principal, &key.key_id()) {
        return Err(format!(
            "leaf {}: registration must be a nonmonetary trunk PolicyControl whose book, principal and origin bind the registered key",
            leaf.leaf_index
        ));
    }
    Ok(key)
}

/// A signed approval against its principal's chain: the named generation
/// exists, its key id is the one named, and its Ed25519 signature is of the
/// approval's digest. Bundles and group certificates (fa-txeu) both judge
/// signatures here.
pub(crate) fn signature_grade(
    approval: &ApprovalRecord,
    signature: &ApprovalSignature,
    chain: Option<&[KeyGeneration]>,
    keys_verified: bool,
    supplied: &BTreeMap<u128, Vec<KeyGeneration>>,
) -> Grade {
    if !matches!(signature.scheme, SCHEME_ED25519) {
        return Grade::Fail(format!(
            "signature scheme {} is not Ed25519 (1)",
            signature.scheme
        ));
    }
    let Some(chain) = chain else {
        return if !keys_verified || supplied.contains_key(&approval.principal) {
            Grade::Unrun("the principal's key chain did not verify".to_string())
        } else {
            Grade::Fail("the bundle carries no key chain for the approving principal".to_string())
        };
    };
    let Some(key) = usize::try_from(signature.generation)
        .ok()
        .and_then(|g| chain.get(g))
    else {
        return Grade::Fail(format!(
            "the signature names key generation {}; the principal's chain holds {}",
            signature.generation,
            chain.len()
        ));
    };
    if !same_digest(&key.key_id(), &signature.key_id) {
        return Grade::Fail(format!(
            "the signature names key {}, not generation {}'s key {}",
            hex(&signature.key_id),
            signature.generation,
            hex(&key.key_id())
        ));
    }
    let mut message = APPROVAL_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(&approval.digest);
    match ed25519::verify(&key.public_key, &message, &signature.bytes) {
        Ok(()) => Grade::Pass,
        Err(e) => Grade::Fail(format!(
            "the signature is not generation {}'s signature of this approval's digest: {e}",
            signature.generation
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principal_keys::{KEY_ID_DOMAIN, KEY_VERSION};

    const BOOK: [u8; 16] = [7; 16];

    /// An unsigned (version 1) record approving `digest` by `principal`.
    fn record(book: [u8; 16], principal: u128, digest: Digest) -> Vec<u8> {
        let mut r = Vec::with_capacity(BODY_BYTES);
        r.extend_from_slice(&BODY_VERSION.to_le_bytes());
        r.extend_from_slice(&book);
        r.extend_from_slice(&principal.to_le_bytes());
        r.push(1); // profile
        r.extend_from_slice(&[3; 32]); // capability commitment
        r.extend_from_slice(&digest);
        r.extend_from_slice(&0u64.to_le_bytes()); // epoch
        r.push(2); // op
        r.extend_from_slice(&0u16.to_le_bytes()); // role
        assert_eq!(r.len(), BODY_BYTES);
        r
    }

    fn citing(leaf_index: u64, proposal: Digest, cites: &[&ApprovalRecord]) -> Citing {
        Citing {
            leaf_index,
            proposal_digest: proposal,
            approvals: cites.iter().map(|a| (a.vid(), a.approved_digest)).collect(),
        }
    }

    fn grade(citing: &[Citing], records: &[&[u8]]) -> Grade {
        let decoded: Vec<_> = records
            .iter()
            .copied()
            .map(ApprovalRecord::decode)
            .collect();
        set_grade(&BOOK, citing, &decoded)
    }

    fn failed(g: &Grade, what: &str) {
        assert!(
            matches!(g, Grade::Fail(why) if why.contains(what)),
            "expected a failure naming {what:?}, got {g:?}"
        );
    }

    /// The set check: every citation has its record, binds its entry's own
    /// proposal and names the bundle's book; no record is uncited; records
    /// ascend by identity. Each planted defect is named.
    #[test]
    fn the_approval_set_is_exactly_the_cited_one_and_binds_each_entrys_proposal() {
        let (p1, p2) = ([1u8; 32], [2u8; 32]);
        let (r1, r2) = (record(BOOK, 10, p1), record(BOOK, 11, p2));
        let (a1, a2) = (
            ApprovalRecord::decode(&r1).unwrap(),
            ApprovalRecord::decode(&r2).unwrap(),
        );
        assert!(a1.signature.is_none());
        assert_eq!(
            a1.digest,
            framed(APPROVAL_DOMAIN, &[&r1]),
            "the digest is fa-model's framed digest of the body"
        );
        let mut ordered = [(a1.vid(), &r1[..]), (a2.vid(), &r2[..])];
        ordered.sort();
        let sorted: Vec<&[u8]> = ordered.iter().map(|(_, r)| *r).collect();
        let both = [citing(4, p1, &[&a1]), citing(9, p2, &[&a2])];
        assert_eq!(grade(&both, &sorted), Grade::Pass);

        // Omitted, padded and unsorted records.
        failed(&grade(&both, &sorted[..1]), "an omitted approval");
        let only_first = [citing(4, p1, &[&a1])];
        failed(&grade(&only_first, &sorted), "a padded approval");
        let reversed: Vec<&[u8]> = sorted.iter().rev().copied().collect();
        failed(&grade(&both, &reversed), "strictly ascending");
        // An entry citing an approval of another proposal (FA-INV-10).
        failed(
            &grade(&[citing(4, p2, &[&a1])], &[&r1[..]]),
            "not its own proposal",
        );
        // A record of another book.
        let foreign = record([8; 16], 10, p1);
        failed(&grade(&both, &[&foreign[..]]), "names book");
        // A record that does not decode is named by position.
        failed(&grade(&both, &[&r1[..r1.len() - 1]]), "approval record 0");
    }

    /// A key record decodes only under the Ed25519 scheme, its key id is the
    /// framed digest of its public key, and a possession proof that is not
    /// the key's signature fails the chain by name.
    #[test]
    fn key_records_name_the_scheme_and_key_ids_are_framed() {
        let mut k = Vec::new();
        k.extend_from_slice(&KEY_VERSION.to_le_bytes());
        k.extend_from_slice(&BOOK);
        k.extend_from_slice(&5u128.to_le_bytes());
        k.extend_from_slice(&0u32.to_le_bytes());
        k.extend_from_slice(&SCHEME_ED25519.to_le_bytes());
        k.extend_from_slice(&[9; 32]);
        k.extend_from_slice(&[0; 64]);
        k.push(0);
        let key = KeyGeneration::decode(&k).unwrap();
        assert_eq!(key.generation, 0);
        assert_eq!(key.endorsement, None);
        assert_eq!(key.key_id(), framed(KEY_ID_DOMAIN, &[&[9u8; 32]]));
        let mut other_scheme = k.clone();
        other_scheme[2 + 16 + 16 + 4] = 2;
        assert!(KeyGeneration::decode(&other_scheme).is_err());
        assert!(KeyGeneration::decode(&k[..k.len() - 1]).is_err());
        let why = chain_grade(&[key]).unwrap_err();
        assert!(why.contains("possession proof"), "{why}");
    }

    #[test]
    fn scoped_v3_approval_decodes_independently_and_rejects_noncanonical() {
        let mut v3 = record(BOOK, 10, [1u8; 32]);
        v3[0..2].copy_from_slice(&SCOPED_BODY_VERSION.to_le_bytes());
        v3.push(1);
        v3.extend_from_slice(&[0xab; 32]);
        v3.push(1);
        v3.extend_from_slice(&[0xcd; 16]);
        let decoded = ApprovalRecord::decode(&v3).expect("valid v3 approval decodes");
        assert_eq!(decoded.effects_digest, Some([0xab; 32]));
        assert_eq!(decoded.target_coordinate, Some([0xcd; 16]));
        assert_eq!(decoded.digest, framed(APPROVAL_DOMAIN, &[&v3]));

        // Signed v2 envelope wrapping a scoped v3 body decodes cleanly.
        let mut signed_v3 = Vec::new();
        signed_v3.extend_from_slice(&SIGNED_VERSION.to_le_bytes());
        signed_v3.extend_from_slice(&(v3.len() as u32).to_le_bytes());
        signed_v3.extend_from_slice(&v3);
        signed_v3.extend_from_slice(&1u16.to_le_bytes()); // scheme
        signed_v3.extend_from_slice(&2u32.to_le_bytes()); // generation
        signed_v3.extend_from_slice(&[0x55; 32]); // key_id
        signed_v3.extend_from_slice(&[0x66; 64]); // signature
        let decoded_signed = ApprovalRecord::decode(&signed_v3).expect("signed v3 decodes");
        assert_eq!(decoded_signed.effects_digest, Some([0xab; 32]));
        assert_eq!(decoded_signed.target_coordinate, Some([0xcd; 16]));
        assert_eq!(decoded_signed.digest, decoded.digest);
        let sig = decoded_signed.signature.expect("signature present");
        assert_eq!((sig.scheme, sig.generation, sig.key_id), (1, 2, [0x55; 32]));

        let mut noncanonical = record(BOOK, 10, [1u8; 32]);
        noncanonical[0..2].copy_from_slice(&SCOPED_BODY_VERSION.to_le_bytes());
        noncanonical.push(0);
        noncanonical.push(0);
        assert!(ApprovalRecord::decode(&noncanonical).is_err());
    }
}
