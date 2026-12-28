//! Per-entry provenance closures in format 1.3 evidence bundles (plan §9.2,
//! §13.2; bead `fa-ge0y`).
//!
//! ```text
//! bundle 1.3     = bundle 1.1/1.2 through list(key leaf)
//!                ‖ list(closure_item), strictly ascending by leaf_index
//!                ‖ bytes(manifest_md)
//! closure_item   = leaf_index u64
//!                ‖ entry_vid u128
//!                ‖ original_digest [32]
//!                ‖ digest [32]
//!                ‖ list(closure_member), strictly sorted & deduplicated
//! closure_member = kind u8 (1..=13)
//!                ‖ opt(vid u128)
//!                ‖ opt(digest [32])
//!                ‖ opt(role u8)
//!                ‖ opt(recorded_at u64)
//!
//! closure digest = BLAKE3("fa:closure:v1" ‖ u32 len(body) ‖ body)
//!   where body   = u128(entry_vid) ‖ [32](entry_digest) ‖ u64(recorded_at)
//!                ‖ list(closure_member)
//! ```
//!
//! `original_digest` hashes only non-supplementary members (`kind != 12` and
//! `kind != 13`) with `recorded_at.is_none_or(|seq| seq <= entry_recorded_at)`.
//! `digest` hashes all members in canonical order. Both digests are recomputed
//! offline against the checkpoint-authenticated `LeafEnvelope`'s `(vid,
//! record_digest, recorded_at)` and cross-checked against the entry record's
//! authenticated citations (`principal_ref`, `session_ref`, `plan_certificate`,
//! `evidence`, `base_totals.rate_doc_oids`, and `approvals`) and the bundle's
//! decoded approval records.

use std::collections::{BTreeMap, BTreeSet};

use super::{BundleCheck, Grade, Item, MAX_ENTRIES, SCOPE_UNRUN, check};
use crate::blake3::hex;
use crate::bundle::approvals::ApprovalRecord;
use crate::codec::{DecodeError, Reader, Reason};
use crate::envelope::{LeafEnvelope, entry_closure_facts};
use crate::principal_keys::framed;
use crate::tree::Digest;

/// Exact domain matching `fa_journal::evidence::CLOSURE_DOMAIN`.
pub const CLOSURE_DOMAIN: &[u8] = b"fa:closure:v1";

pub(crate) const KIND_DOCUMENT: u8 = 1;
pub(crate) const KIND_APPROVAL: u8 = 5;
pub(crate) const KIND_PRINCIPAL: u8 = 8;
pub(crate) const KIND_SESSION: u8 = 9;
pub(crate) const KIND_PLAN_CERTIFICATE: u8 = 11;
pub(crate) const KIND_SUPPLEMENT: u8 = 12;
pub(crate) const KIND_SUPPLEMENT_DOCUMENT: u8 = 13;

const MAX_CLOSURE_MEMBERS: usize = 16_384;

/// One member of an entry's provenance closure, matching the canonical field
/// ordering of `fa_journal::evidence::ClosureMember`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ClosureMember {
    pub kind: u8,
    pub vid: Option<u128>,
    pub digest: Option<Digest>,
    pub role: Option<u8>,
    pub recorded_at: Option<u64>,
}

impl ClosureMember {
    fn is_supplementary(self) -> bool {
        matches!(self.kind, KIND_SUPPLEMENT | KIND_SUPPLEMENT_DOCUMENT)
    }
}

/// One in-scope entry's provenance closure as carried in a format 1.3 bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClosureItem {
    pub leaf_index: u64,
    pub entry_vid: u128,
    pub original_digest: Digest,
    pub digest: Digest,
    pub members: Vec<ClosureMember>,
}

/// Decode the format 1.3 `list(closure_item)` section.
pub(super) fn read_closures(r: &mut Reader<'_>) -> Result<Vec<ClosureItem>, DecodeError> {
    let n = r.count(MAX_ENTRIES, 8 + 16 + 32 + 32 + 4, "bundle.closures")?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let leaf_index = r.u64("closure.leaf_index")?;
        if out
            .last()
            .is_some_and(|prev: &ClosureItem| prev.leaf_index >= leaf_index)
        {
            return Err(r.error("bundle.closures", Reason::Unsorted));
        }
        let entry_vid = r.u128("closure.entry_vid")?;
        let original_digest = r.fixed("closure.original_digest")?;
        let digest = r.fixed("closure.digest")?;
        let m_count = r.count(MAX_CLOSURE_MEMBERS, 1 + 1 + 1 + 1 + 1, "closure.members")?;
        let mut members = Vec::with_capacity(m_count);
        for _ in 0..m_count {
            let kind = r.u8("closure.member.kind")?;
            if !(1..=13).contains(&kind) {
                return Err(r.error("closure.member.kind", Reason::BadTag(kind)));
            }
            let vid = if r.present("closure.member.vid")? {
                Some(r.u128("closure.member.vid")?)
            } else {
                None
            };
            let mem_digest = if r.present("closure.member.digest")? {
                Some(r.fixed("closure.member.digest")?)
            } else {
                None
            };
            let role = if r.present("closure.member.role")? {
                Some(r.u8("closure.member.role")?)
            } else {
                None
            };
            let recorded_at = if r.present("closure.member.recorded_at")? {
                Some(r.u64("closure.member.recorded_at")?)
            } else {
                None
            };
            let member = ClosureMember {
                kind,
                vid,
                digest: mem_digest,
                role,
                recorded_at,
            };
            if members.last().is_some_and(|prev| *prev >= member) {
                return Err(r.error("closure.members", Reason::Unsorted));
            }
            members.push(member);
        }
        out.push(ClosureItem {
            leaf_index,
            entry_vid,
            original_digest,
            digest,
            members,
        });
    }
    Ok(out)
}

fn encode_member(buf: &mut Vec<u8>, m: &ClosureMember) {
    buf.push(m.kind);
    match m.vid {
        Some(v) => {
            buf.push(1);
            buf.extend_from_slice(&v.to_le_bytes());
        }
        None => buf.push(0),
    }
    match m.digest {
        Some(d) => {
            buf.push(1);
            buf.extend_from_slice(&d);
        }
        None => buf.push(0),
    }
    match m.role {
        Some(role) => {
            buf.push(1);
            buf.push(role);
        }
        None => buf.push(0),
    }
    match m.recorded_at {
        Some(seq) => {
            buf.push(1);
            buf.extend_from_slice(&seq.to_le_bytes());
        }
        None => buf.push(0),
    }
}

fn digest_list(
    entry_vid: u128,
    entry_digest: &Digest,
    recorded_at: u64,
    members: &[&ClosureMember],
) -> Digest {
    let mut buf = Vec::with_capacity(16 + 32 + 8 + 4 + members.len() * 64);
    buf.extend_from_slice(&entry_vid.to_le_bytes());
    buf.extend_from_slice(entry_digest);
    buf.extend_from_slice(&recorded_at.to_le_bytes());
    let len = u32::try_from(members.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    for m in members {
        encode_member(&mut buf, m);
    }
    framed(CLOSURE_DOMAIN, &[&buf])
}

/// Independently recompute `(original_digest, digest)` under `fa:closure:v1`.
pub(crate) fn recompute_digests(
    entry_vid: u128,
    entry_digest: &Digest,
    recorded_at: u64,
    members: &[ClosureMember],
) -> (Digest, Digest) {
    let all: Vec<&ClosureMember> = members.iter().collect();
    let original: Vec<&ClosureMember> = members
        .iter()
        .filter(|m| !m.is_supplementary() && m.recorded_at.is_none_or(|seq| seq <= recorded_at))
        .collect();
    (
        digest_list(entry_vid, entry_digest, recorded_at, &original),
        digest_list(entry_vid, entry_digest, recorded_at, &all),
    )
}

/// Independently verify every format 1.3 provenance closure against the
/// checkpoint-authenticated envelopes, entry records, and approval records.
pub(super) fn closure_checks(
    book_id: &[u8; 16],
    through_seq: u64,
    scoped: Option<&BTreeMap<u64, LeafEnvelope>>,
    entries: &[Item<'_>],
    record_passed: &BTreeMap<u64, bool>,
    approval_bytes: &[&[u8]],
    closures: &[ClosureItem],
) -> Vec<BundleCheck> {
    let Some(scoped) = scoped else {
        return vec![check(
            "provenance_closure",
            "provenance_closure",
            "per-entry provenance closures".to_string(),
            Grade::Unrun(SCOPE_UNRUN.to_string()),
        )];
    };

    let mut out = Vec::new();
    let entry_leaves: Vec<u64> = entries.iter().map(|e| e.leaf_index).collect();
    let closure_leaves: Vec<u64> = closures.iter().map(|c| c.leaf_index).collect();
    if entry_leaves != closure_leaves {
        out.push(check(
            "provenance_closure",
            "provenance_closure",
            "closure set matches in-scope entries".to_string(),
            Grade::Fail(format!(
                "the provenance closure section covers {} leaf/leaves, which does not match the {} in-scope entries",
                closure_leaves.len(),
                entry_leaves.len()
            )),
        ));
        return out;
    }

    // Decode approval records present in the bundle (keyed by derived vid).
    let mut bundle_approvals: BTreeMap<u128, ApprovalRecord> = BTreeMap::new();
    for raw in approval_bytes {
        if let Ok(rec) = ApprovalRecord::decode(raw) {
            bundle_approvals.insert(rec.vid(), rec);
        }
    }

    for (item, closure) in entries.iter().zip(closures.iter()) {
        let subject_leaf = format!("leaf {}", item.leaf_index);
        if !record_passed
            .get(&item.leaf_index)
            .copied()
            .unwrap_or(false)
        {
            out.push(check(
                "provenance_closure",
                "provenance_closure",
                subject_leaf,
                Grade::Unrun("the entry record did not verify".to_string()),
            ));
            continue;
        }
        let Some(envelope) = scoped.get(&item.leaf_index) else {
            out.push(check(
                "provenance_closure",
                "provenance_closure",
                subject_leaf,
                Grade::Unrun(format!(
                    "leaf {} has no authenticated envelope in this scope",
                    item.leaf_index
                )),
            ));
            continue;
        };

        let grade = verify_one_closure(
            book_id,
            through_seq,
            envelope,
            item,
            closure,
            &bundle_approvals,
        );
        let approvals_n = closure
            .members
            .iter()
            .filter(|m| m.kind == KIND_APPROVAL)
            .count();
        let docs_n = closure
            .members
            .iter()
            .filter(|m| m.kind == KIND_DOCUMENT)
            .count();
        let sups_n = closure
            .members
            .iter()
            .filter(|m| m.kind == KIND_SUPPLEMENT)
            .count();
        let subject = format!(
            "leaf {} ({} members, {} documents, {} approvals, {} supplements; original_digest={}, digest={})",
            item.leaf_index,
            closure.members.len(),
            docs_n,
            approvals_n,
            sups_n,
            hex(&closure.original_digest),
            hex(&closure.digest),
        );
        out.push(check(
            "provenance_closure",
            "provenance_closure",
            subject,
            grade,
        ));
    }

    out
}

fn verify_one_closure(
    book_id: &[u8; 16],
    through_seq: u64,
    envelope: &LeafEnvelope,
    item: &Item<'_>,
    closure: &ClosureItem,
    bundle_approvals: &BTreeMap<u128, ApprovalRecord>,
) -> Grade {
    // 1. Recompute original_digest and full digest under fa:closure:v1 from
    //    the entry identity and checkpoint-authenticated envelope digest/seq.
    let (expected_original, expected_full) = recompute_digests(
        closure.entry_vid,
        &envelope.record_digest,
        envelope.commit_seq,
        &closure.members,
    );
    if closure.original_digest != expected_original {
        return Grade::Fail(format!(
            "closure original_digest {} does not match recomputed fa:closure:v1 digest {}",
            hex(&closure.original_digest),
            hex(&expected_original),
        ));
    }
    if closure.digest != expected_full {
        return Grade::Fail(format!(
            "closure digest {} does not match recomputed fa:closure:v1 digest {}",
            hex(&closure.digest),
            hex(&expected_full),
        ));
    }

    // 2. Every member with a recorded sequence must lie within checkpoint through_seq;
    //    supplements must carry an explicit recorded_at sequence.
    for m in &closure.members {
        if let Some(seq) = m.recorded_at
            && seq > through_seq
        {
            return Grade::Fail(format!(
                "closure member kind {} recorded at seq {seq} exceeds checkpoint through_seq {through_seq}",
                m.kind
            ));
        }
        if m.kind == KIND_SUPPLEMENT && m.recorded_at.is_none() {
            return Grade::Fail("supplement closure member lacks recorded_at".to_string());
        }
    }

    // 3. Cross-check closure members against the authenticated entry record.
    let facts = match entry_closure_facts(item.record, item.proposal_len) {
        Ok(facts) => facts,
        Err(err) => {
            return Grade::Fail(format!("entry provenance facts could not be read: {err:?}"));
        }
    };

    if !closure
        .members
        .iter()
        .any(|m| m.kind == KIND_PRINCIPAL && m.vid == Some(facts.principal_ref))
    {
        return Grade::Fail(format!(
            "closure omits the entry's principal {:032x}",
            facts.principal_ref
        ));
    }
    if let Some(session) = facts.session_ref
        && !closure
            .members
            .iter()
            .any(|m| m.kind == KIND_SESSION && m.vid == Some(session))
    {
        return Grade::Fail(format!("closure omits the entry's session {session:032x}"));
    }
    if let Some(plan) = facts.plan_certificate
        && !closure
            .members
            .iter()
            .any(|m| m.kind == KIND_PLAN_CERTIFICATE && m.digest == Some(plan))
    {
        return Grade::Fail(format!(
            "closure omits the entry's plan certificate {}",
            hex(&plan)
        ));
    }

    // Documents cited in entry.proposal.evidence (including rate documents).
    for (doc_oid, _doc_commit, role) in &facts.evidence {
        let present = closure.members.iter().any(|m| {
            m.kind == KIND_DOCUMENT && m.digest == Some(*doc_oid) && m.role == Some(*role)
        });
        if !present {
            return Grade::Fail(format!(
                "closure omits cited document {} (role {role})",
                hex(doc_oid)
            ));
        }
    }
    for rate_oid in &facts.rate_doc_oids {
        let present = closure
            .members
            .iter()
            .any(|m| m.kind == KIND_DOCUMENT && m.digest == Some(*rate_oid));
        if !present {
            return Grade::Fail(format!(
                "closure omits cited FX rate document {}",
                hex(rate_oid)
            ));
        }
    }

    // Approvals: every approval cited by the entry MUST appear in BOTH the
    // closure (with matching digest) AND the bundle's approval section; no
    // closure approval may be missing from the bundle or uncited by the entry.
    let mut cited_approval_vids = BTreeSet::new();
    for (app_vid, approved_proposal_digest) in &facts.approvals {
        cited_approval_vids.insert(*app_vid);
        let Some(record) = bundle_approvals.get(app_vid) else {
            return Grade::Fail(format!(
                "closure cites approval {app_vid:032x}, which is missing from the bundle's approvals section"
            ));
        };
        if record.book_id != *book_id {
            return Grade::Fail(format!(
                "approval {app_vid:032x} names another book {}",
                hex(&record.book_id)
            ));
        }
        if record.approved_digest != *approved_proposal_digest {
            return Grade::Fail(format!(
                "approval {app_vid:032x} approves proposal {}, not {}",
                hex(&record.approved_digest),
                hex(approved_proposal_digest)
            ));
        }
        let matching_member = closure.members.iter().any(|m| {
            m.kind == KIND_APPROVAL && m.vid == Some(*app_vid) && m.digest == Some(record.digest)
        });
        if !matching_member {
            return Grade::Fail(format!(
                "closure omits or mismatches cited approval {app_vid:032x} (digest {})",
                hex(&record.digest)
            ));
        }
    }
    for m in closure.members.iter().filter(|m| m.kind == KIND_APPROVAL) {
        let Some(vid) = m.vid else {
            return Grade::Fail("approval closure member lacks vid".to_string());
        };
        if !cited_approval_vids.contains(&vid) {
            return Grade::Fail(format!(
                "closure includes approval {vid:032x} not cited by this entry"
            ));
        }
        let Some(record) = bundle_approvals.get(&vid) else {
            return Grade::Fail(format!(
                "closure includes approval {vid:032x}, which is missing from the bundle's approvals section"
            ));
        };
        if m.digest != Some(record.digest) {
            return Grade::Fail(format!(
                "closure approval {vid:032x} digest disagrees with the bundle's approval record"
            ));
        }
    }

    Grade::Pass
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::bundle::{
        ApprovalSummary, BUNDLE_FORMAT, ClosureSummary, FORMAT_MAJOR, FORMAT_MINOR_PROVENANCE,
        manifest_md, parse, verify_bundle,
    };
    use crate::checkpoint::verify_checkpoint;

    pub(crate) struct V13Options {
        pub include_supplement_at: Option<u64>,
        pub drop_bundle_approval: bool,
        pub drop_closure_approval: bool,
        pub corrupt_original_digest: bool,
        pub corrupt_full_digest: bool,
    }

    fn write_u32(buf: &mut Vec<u8>, v: usize) {
        buf.extend_from_slice(&u32::try_from(v).unwrap().to_le_bytes());
    }

    fn write_bytes(buf: &mut Vec<u8>, b: &[u8]) {
        write_u32(buf, b.len());
        buf.extend_from_slice(b);
    }

    /// Upgrade a genuinely Ed25519-signed v1.1 bundle fixture to canonical
    /// format 1.3 with `fa:closure:v1` provenance closures, returning
    /// `(bundle_bytes, first_citing_original_digest, first_citing_full_digest)`.
    pub(crate) fn upgrade_v1_1_to_v1_3(
        original: &[u8],
        key: [u8; 32],
        opts: V13Options,
    ) -> (Vec<u8>, Digest, Digest) {
        let orig_report = verify_bundle(original, &[key], None).unwrap();
        assert!(orig_report.verified(), "base v1.1 fixture must verify");
        let p = parse(original).unwrap();
        let signed = verify_checkpoint(p.checkpoint, &[key]).unwrap();
        let (scoped, _) = super::super::in_scope(&p, &signed).unwrap();

        let mut approval_map: BTreeMap<u128, ApprovalRecord> = BTreeMap::new();
        for raw in &p.approvals {
            let rec = ApprovalRecord::decode(raw).unwrap();
            approval_map.insert(rec.vid(), rec);
        }

        let mut closure_items = Vec::with_capacity(p.entries.len());
        let mut first_citing_digests: Option<(Digest, Digest)> = None;
        for item in &p.entries {
            let env = scoped.get(&item.leaf_index).unwrap();
            let facts = entry_closure_facts(item.record, item.proposal_len).unwrap();
            let mut members = Vec::new();
            for (doc_oid, _commit, role) in &facts.evidence {
                members.push(ClosureMember {
                    kind: KIND_DOCUMENT,
                    vid: None,
                    digest: Some(*doc_oid),
                    role: Some(*role),
                    recorded_at: Some(env.commit_seq),
                });
            }
            for (app_vid, _) in &facts.approvals {
                if opts.drop_closure_approval {
                    continue;
                }
                let rec = approval_map.get(app_vid).unwrap();
                members.push(ClosureMember {
                    kind: KIND_APPROVAL,
                    vid: Some(*app_vid),
                    digest: Some(rec.digest),
                    role: None,
                    recorded_at: Some(env.commit_seq),
                });
            }
            members.push(ClosureMember {
                kind: KIND_PRINCIPAL,
                vid: Some(facts.principal_ref),
                digest: None,
                role: None,
                recorded_at: None,
            });
            if let Some(session) = facts.session_ref {
                members.push(ClosureMember {
                    kind: KIND_SESSION,
                    vid: Some(session),
                    digest: None,
                    role: None,
                    recorded_at: None,
                });
            }
            if let Some(plan) = facts.plan_certificate {
                members.push(ClosureMember {
                    kind: KIND_PLAN_CERTIFICATE,
                    vid: None,
                    digest: Some(plan),
                    role: None,
                    recorded_at: None,
                });
            }
            if !facts.approvals.is_empty()
                && let Some(sup_seq) = opts.include_supplement_at
            {
                members.push(ClosureMember {
                    kind: KIND_SUPPLEMENT,
                    vid: Some(0xfeed_face_0001u128),
                    digest: Some([0x5a; 32]),
                    role: None,
                    recorded_at: Some(sup_seq),
                });
                members.push(ClosureMember {
                    kind: KIND_SUPPLEMENT_DOCUMENT,
                    vid: Some(0xfeed_face_0002u128),
                    digest: Some([0x6b; 32]),
                    role: Some(2),
                    recorded_at: Some(sup_seq),
                });
            }
            members.sort();
            members.dedup();
            let entry_vid = 0x1000_0000_0000_0000u128 + u128::from(item.leaf_index);
            let (mut orig_d, mut full_d) =
                recompute_digests(entry_vid, &env.record_digest, env.commit_seq, &members);
            if !facts.approvals.is_empty() {
                if opts.corrupt_original_digest {
                    orig_d[0] ^= 0x01;
                }
                if opts.corrupt_full_digest {
                    full_d[0] ^= 0x01;
                }
                first_citing_digests = Some((orig_d, full_d));
            }
            closure_items.push(ClosureItem {
                leaf_index: item.leaf_index,
                entry_vid,
                original_digest: orig_d,
                digest: full_d,
                members,
            });
        }

        let first = original
            .windows(p.approvals[0].len())
            .position(|part| part == p.approvals[0])
            .unwrap();
        let body_end = first - 12;
        let mut out = original[..body_end].to_vec();
        let minor_at = 4 + BUNDLE_FORMAT.len() + 2;
        out[minor_at..minor_at + 2].copy_from_slice(&FORMAT_MINOR_PROVENANCE.to_le_bytes());
        // balances (0)
        write_u32(&mut out, 0);
        // approvals (optionally drop the first approval record)
        let kept_approvals: Vec<&[u8]> = if opts.drop_bundle_approval {
            p.approvals[1..].to_vec()
        } else {
            p.approvals.clone()
        };
        write_u32(&mut out, kept_approvals.len());
        for raw in &kept_approvals {
            write_bytes(&mut out, raw);
        }
        // key leaves
        write_u32(&mut out, p.key_leaves.len());
        for leaf in &p.key_leaves {
            out.extend_from_slice(&leaf.leaf_index.to_le_bytes());
            write_bytes(&mut out, leaf.envelope);
            write_u32(&mut out, leaf.path.len());
            for node in &leaf.path {
                out.extend_from_slice(node);
            }
            out.extend_from_slice(&u32::try_from(leaf.proposal_len).unwrap().to_le_bytes());
            write_bytes(&mut out, leaf.record);
        }
        // format 1.3 provenance closures
        write_u32(&mut out, closure_items.len());
        for c in &closure_items {
            out.extend_from_slice(&c.leaf_index.to_le_bytes());
            out.extend_from_slice(&c.entry_vid.to_le_bytes());
            out.extend_from_slice(&c.original_digest);
            out.extend_from_slice(&c.digest);
            write_u32(&mut out, c.members.len());
            for m in &c.members {
                encode_member(&mut out, m);
            }
        }
        let mut summary = orig_report.summary;
        summary.format = (FORMAT_MAJOR, FORMAT_MINOR_PROVENANCE);
        summary.approvals = Some(ApprovalSummary {
            records: kept_approvals.len() as u64,
            signed: kept_approvals
                .iter()
                .filter(|r| crate::bundle::approvals::is_signed(r))
                .count() as u64,
            key_records: p.key_leaves.len() as u64,
        });
        summary.closures = Some(ClosureSummary {
            entries: closure_items.len() as u64,
            members: closure_items.iter().map(|c| c.members.len() as u64).sum(),
            supplements: closure_items
                .iter()
                .flat_map(|c| &c.members)
                .filter(|m| m.kind == KIND_SUPPLEMENT)
                .count() as u64,
        });
        write_bytes(&mut out, manifest_md(&p.manifest, &summary).as_bytes());
        let (orig_d, full_d) = first_citing_digests.expect("at least one approval-citing entry");
        (out, orig_d, full_d)
    }
}
