//! The pinned accumulator vectors, verified with nothing but this crate.
//!
//! `fixtures/accumulator_v1.txt` holds two journaled states (a 2-leaf
//! prefix through seq 4, and the 4-leaf prefix through seq 6 that names it
//! as its predecessor), an inclusion proof with its entry payload, a
//! consistency proof between the two states, and the complete prefix. The
//! producer (`fa-notary`) must reproduce these bytes exactly; here the
//! verifier must accept them — and refuse every one of them once altered.
//! `fixtures/checkpoint_v1.txt` and `fixtures/bundle_v1.txt` pin the signed
//! checkpoint with its scope proofs, and the evidence bundles with a
//! production receipt, the same way.

use fa_verify::{
    Checkpoint, RecordCheck, VerifyError, verify_balance, verify_consistency, verify_inclusion,
    verify_prefix, verify_state,
};

const FIXTURE: &str = include_str!("fixtures/accumulator_v1.txt");

/// Whether a verifier accepts a vector as the one pinned.
type Accepts<'a> = &'a dyn Fn(&[u8]) -> bool;

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn vector(name: &str) -> Vec<u8> {
    let line = FIXTURE
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or("");
    assert!(!line.is_empty(), "fixture has no `{name}` vector");
    unhex(line)
}

#[test]
fn the_pinned_states_chain_and_commit_their_checkpoints() {
    let old = verify_state(&vector("old_state")).expect("old state verifies");
    let new = verify_state(&vector("state")).expect("state verifies");
    assert_eq!(old.prev_state_oid, None);
    assert_eq!(
        new.prev_state_oid,
        Some(old.oid),
        "the state chains to its predecessor"
    );
    assert_eq!(
        (old.checkpoint.through_seq, old.checkpoint.leaf_count),
        (4, 2)
    );
    assert_eq!(
        (new.checkpoint.through_seq, new.checkpoint.leaf_count),
        (6, 4)
    );
    assert_eq!(new.checkpoint.book_id, [0x5a; 16]);
    assert_eq!(new.checkpoint.branch_id, [0; 16]);
    assert_eq!(new.peaks.len(), 1);
    assert_eq!(old.peaks.len(), 1);
}

#[test]
fn the_pinned_inclusion_proof_verifies_with_its_record() {
    let state = verify_state(&vector("state")).unwrap();
    let report = verify_inclusion(&vector("inclusion"), &state.checkpoint).expect("verifies");
    assert_eq!(report.scope, "inclusion");
    assert_eq!(report.leaf_index, 3);
    assert_eq!(report.record, RecordCheck::Recomputed);
    let e = &report.envelope;
    assert_eq!((e.commit_seq, e.within_commit_ordinal), (5, 1));
    assert_eq!(e.class, 1);
    assert_eq!(e.effective_day, Some(20_527));
    assert_eq!(e.account_vids, vec![0x10, 0x20, 0x30]);
    assert_eq!(e.unit_ids, vec![1, 2]);

    // Against the earlier state it is a different checkpoint; against a
    // checkpoint with one altered field it is not trusted.
    let old = verify_state(&vector("old_state")).unwrap();
    assert!(matches!(
        verify_inclusion(&vector("inclusion"), &old.checkpoint),
        Err(VerifyError::NotTrusted { .. })
    ));
    let mut moved = state.checkpoint;
    moved.through_seq += 1;
    assert!(matches!(
        verify_inclusion(&vector("inclusion"), &moved),
        Err(VerifyError::NotTrusted { .. })
    ));
}

#[test]
fn the_pinned_consistency_and_prefix_proofs_verify() {
    let old = verify_state(&vector("old_state")).unwrap();
    let new = verify_state(&vector("state")).unwrap();
    let report = verify_consistency(&vector("consistency"), &old.checkpoint, &new.checkpoint)
        .expect("extends");
    assert_eq!(report.extended, new.checkpoint);

    let prefix = verify_prefix(&vector("prefix"), &new.checkpoint).expect("complete");
    assert_eq!(prefix.envelopes.len(), 4);
    let positions: Vec<(u64, u32)> = prefix
        .envelopes
        .iter()
        .map(|e| (e.commit_seq, e.within_commit_ordinal))
        .collect();
    assert_eq!(positions, vec![(2, 0), (4, 0), (5, 0), (5, 1)]);
    // The schema control is undated; everything else carries its day.
    assert_eq!(prefix.envelopes[0].effective_day, None);
    assert!(
        prefix.envelopes[1..]
            .iter()
            .all(|e| e.effective_day.is_some())
    );
}

/// Every single-bit change to any pinned vector is refused.
#[test]
fn every_pinned_vector_refuses_every_flipped_bit() {
    // A state is trusted by its oid: any altered byte is another object.
    let old_state = verify_state(&vector("old_state")).unwrap();
    let new_state = verify_state(&vector("state")).unwrap();
    let (old, new) = (old_state.checkpoint, new_state.checkpoint);
    let s3 = verify_state(&vector("state_3")).unwrap();
    let s5 = verify_state(&vector("state_5")).unwrap();
    let checks: [(&str, Accepts<'_>); 9] = [
        ("old_state", &|b| {
            verify_state(b).is_ok_and(|s| s.oid == old_state.oid)
        }),
        ("state", &|b| {
            verify_state(b).is_ok_and(|s| s.oid == new_state.oid)
        }),
        ("inclusion", &|b| verify_inclusion(b, &new).is_ok()),
        ("consistency", &|b| {
            verify_consistency(b, &old, &new).is_ok()
        }),
        ("prefix", &|b| verify_prefix(b, &new).is_ok()),
        ("balance", &|b| verify_balance(b, &new).is_ok()),
        ("state_3", &|b| {
            verify_state(b).is_ok_and(|s| s.oid == s3.oid)
        }),
        ("state_5", &|b| {
            verify_state(b).is_ok_and(|s| s.oid == s5.oid)
        }),
        ("consistency_3_5", &|b| {
            verify_consistency(b, &s3.checkpoint, &s5.checkpoint).is_ok()
        }),
    ];
    for (name, accepts) in checks {
        let bytes = vector(name);
        assert!(accepts(&bytes), "{name} must verify unaltered");
        for i in 0..bytes.len() {
            for bit in [0x01u8, 0x10, 0x80] {
                let mut t = bytes.clone();
                t[i] ^= bit;
                assert!(
                    !accepts(&t),
                    "{name}: byte {i} bit {bit:#x} flipped and still accepted"
                );
            }
        }
    }
}

#[test]
fn a_checkpoint_encodes_to_its_80_bytes() {
    let state = verify_state(&vector("state")).unwrap();
    let cp: Checkpoint = state.checkpoint;
    let bytes = cp.encode();
    assert_eq!(bytes.len(), Checkpoint::ENCODED_LEN);
    // Every proof embeds the checkpoint right after its format string.
    let inclusion = vector("inclusion");
    let at = 4 + b"fa:acc-inclusion-proof:v1".len();
    assert_eq!(&inclusion[at..at + Checkpoint::ENCODED_LEN], &bytes[..]);
    assert_eq!(Checkpoint::decode(&bytes).unwrap(), cp);
    assert_eq!(
        Checkpoint::decode(&inclusion[at..at + Checkpoint::ENCODED_LEN]).unwrap(),
        cp
    );
    for end in 0..Checkpoint::ENCODED_LEN {
        assert!(Checkpoint::decode(&bytes[..end]).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(Checkpoint::decode(&trailing).is_err());
}

/// The 3 → 5 vector takes the non-power-of-two branch of RFC 9162
/// consistency verification; it must hold there too, and only there.
#[test]
fn the_pinned_odd_sized_consistency_proof_verifies() {
    let s3 = verify_state(&vector("state_3")).expect("3-leaf state");
    let s5 = verify_state(&vector("state_5")).expect("5-leaf state");
    assert_eq!(s5.prev_state_oid, Some(s3.oid));
    assert_eq!(
        (
            s3.checkpoint.through_seq,
            s3.checkpoint.leaf_count,
            s3.peaks.len()
        ),
        (3, 3, 2)
    );
    assert_eq!(
        (
            s5.checkpoint.through_seq,
            s5.checkpoint.leaf_count,
            s5.peaks.len()
        ),
        (5, 5, 2)
    );
    let proof = vector("consistency_3_5");
    let report = verify_consistency(&proof, &s3.checkpoint, &s5.checkpoint).expect("extends");
    assert_eq!(report.extended, s5.checkpoint);
    // The same path against the 2→4 pair names other checkpoints.
    let old = verify_state(&vector("old_state")).unwrap();
    assert!(matches!(
        verify_consistency(&proof, &old.checkpoint, &s5.checkpoint),
        Err(VerifyError::NotTrusted { .. })
    ));
}

/// Cash (0x30) in unit 1 through every day: the rent posting credits
/// 120000 and the two-unit posting credits 550 (its EUR legs and the fx
/// account's USD debit are other cells), refolded from exactly leaves 2, 3.
#[test]
fn the_pinned_balance_proof_refolds_cash() {
    let state = verify_state(&vector("state")).unwrap();
    let report = verify_balance(&vector("balance"), &state.checkpoint).expect("refolds");
    // The original v1 wire bytes remain pinned. Two control payloads are
    // absent, so independent derivation of the full balance scope is unproven.
    assert_eq!(report.scope, "membership_only");
    assert_eq!(report.claim.account, 0x30);
    assert_eq!(report.claim.unit, 1);
    assert_eq!(report.claim.effective_through, None);
    assert_eq!((report.claim.debits, report.claim.credits), (0, 120_550));
    assert_eq!(report.contributing, vec![2, 3]);
}

const CHECKPOINT_FIXTURE: &str = include_str!("fixtures/checkpoint_v1.txt");

fn checkpoint_vector(name: &str) -> Vec<u8> {
    let line = CHECKPOINT_FIXTURE
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or("");
    assert!(!line.is_empty(), "fixture has no `{name}` vector");
    unhex(line)
}

/// The pinned scope proofs, the scope each answers, and its in-scope
/// leaves (the fixture header describes them).
fn pinned_scopes() -> [(&'static str, fa_verify::ScopeClaim, Vec<u64>); 3] {
    let claim = |account, from, to| fa_verify::ScopeClaim { account, from, to };
    [
        ("scope", claim(0x10, 20_527, 20_527), vec![2, 3]),
        ("scope_empty", claim(0x20, 20_528, 20_600), vec![]),
        ("scope_last", claim(0x30, i32::MIN, i32::MAX), vec![2, 3]),
    ]
}

fn pinned_key() -> [u8; 32] {
    checkpoint_vector("public_key")
        .try_into()
        .expect("a 32-byte key")
}

/// The pinned checkpoint is signed by the pinned key, names the pinned
/// state of `accumulator_v1.txt`, and every pinned scope proof verifies
/// against it: the run at the start of the index, an empty run between two
/// neighbours, and the run at the end, each with the index recomputed from
/// the pinned complete prefix.
#[test]
fn the_pinned_checkpoint_is_signed_and_its_scopes_verify() {
    use fa_verify::{IndexDerivation, verify_checkpoint, verify_scope};

    let signed = verify_checkpoint(&checkpoint_vector("checkpoint"), &[pinned_key()])
        .expect("the pinned key signed the pinned checkpoint");
    let state = verify_state(&vector("state")).unwrap();
    assert_eq!(signed.checkpoint, state.checkpoint);
    assert_eq!(signed.state_oid, state.oid);
    assert_eq!(signed.substrate_chain_commitment, [0xc0; 32]);
    assert_eq!(signed.witness_policy_oid, None);
    assert_eq!(signed.time_evidence_oid, None);
    let prefix = vector("prefix");
    for (name, claim, leaves) in pinned_scopes() {
        let proof = checkpoint_vector(name);
        let signed_only = verify_scope(&proof, &signed, &claim, None).expect(name);
        assert_eq!(signed_only.account, claim.account, "{name}");
        assert_eq!(
            signed_only
                .leaves
                .iter()
                .map(|(i, _)| *i)
                .collect::<Vec<_>>(),
            leaves,
            "{name}"
        );
        assert_eq!(
            signed_only.index_derivation,
            IndexDerivation::Signed {
                by: signed.signed_by.clone()
            }
        );
        let recomputed = verify_scope(&proof, &signed, &claim, Some(&prefix)).expect(name);
        assert_eq!(recomputed.index_derivation, IndexDerivation::Recomputed);
    }
}

/// Every flipped bit of every pinned scope proof is refused, and so is a
/// flipped bit at every seventh position of the checkpoint (each such check
/// is a full signature verification) and at every bit of its last byte.
#[test]
fn every_pinned_checkpoint_vector_refuses_flipped_bits() {
    use fa_verify::{verify_checkpoint, verify_scope};

    let checkpoint = checkpoint_vector("checkpoint");
    let key = pinned_key();
    let signed = verify_checkpoint(&checkpoint, &[key]).unwrap();
    let last = checkpoint.len() * 8 - 8;
    for bit in (0..checkpoint.len() * 8).filter(|b| b % 7 == 0 || *b >= last) {
        let mut forged = checkpoint.clone();
        forged[bit / 8] ^= 1 << (bit % 8);
        assert!(
            verify_checkpoint(&forged, &[key]).is_err(),
            "checkpoint bit {bit} accepted"
        );
    }
    for (name, claim, _) in pinned_scopes() {
        let proof = checkpoint_vector(name);
        for bit in 0..proof.len() * 8 {
            let mut forged = proof.clone();
            forged[bit / 8] ^= 1 << (bit % 8);
            assert!(
                verify_scope(&forged, &signed, &claim, None).is_err(),
                "{name} bit {bit} accepted"
            );
        }
    }
}

const BUNDLE_FIXTURE: &str = include_str!("fixtures/bundle_v1.txt");

fn bundle_vector(name: &str) -> Vec<u8> {
    let line = BUNDLE_FIXTURE
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or("");
    assert!(!line.is_empty(), "fixture has no `{name}` vector");
    unhex(line)
}

fn bundle_key() -> [u8; 32] {
    bundle_vector("public_key")
        .try_into()
        .expect("a 32-byte key")
}

/// The pinned bundles verify predicate by predicate with the pinned key
/// alone, each under its own completeness claim and with the counts the
/// fixture header describes; the pinned digest is the prefix bundle's; its
/// receipt verifies with it and fails, alone, against another bundle.
#[test]
fn the_pinned_bundles_verify_with_the_pinned_key() {
    use fa_verify::{BundleScope, Completeness, ScopeClaim, verify_bundle};

    let key = bundle_key();
    let prefix = bundle_vector("bundle_prefix");
    let digest: [u8; 32] = bundle_vector("digest_prefix").try_into().unwrap();
    assert_eq!(fa_verify::bundle::bundle_digest(&prefix), digest);
    let receipt = bundle_vector("receipt");

    let report = verify_bundle(&prefix, &[key], Some(&receipt)).unwrap();
    assert!(report.verified(), "{:#?}", report.checks);
    assert_eq!(report.digest, digest);
    assert_eq!(report.manifest.scope, BundleScope::Prefix);
    assert_eq!(
        report.manifest.completeness,
        Completeness::SeqRangeComplete { from: 0, to: 5 }
    );
    assert_eq!(
        (
            report.summary.entries,
            report.summary.documents,
            report.summary.inline
        ),
        (5, 2, 2)
    );
    assert_eq!(
        report.summary.balances,
        vec![(b"fa:register-fold:v2".to_vec(), 2)]
    );
    let facts = report.receipt.expect("the receipt verified");
    assert_eq!((facts.producer_principal, facts.produced_at_seq), (7, 9));
    assert_eq!(facts.capability_commitment, [0xcc; 32]);
    assert_eq!(facts.time_evidence_oid, None);

    let account = bundle_vector("bundle_account");
    let report = verify_bundle(&account, &[key], None).unwrap();
    assert!(report.verified(), "{:#?}", report.checks);
    assert_eq!(
        report.manifest.scope,
        BundleScope::Account(ScopeClaim {
            account: 0x10,
            from: i32::MIN,
            to: i32::MAX
        })
    );
    assert_eq!(
        report.manifest.completeness,
        Completeness::ScopeIndexComplete
    );
    assert_eq!(
        (
            report.summary.entries,
            report.summary.documents,
            report.summary.inline
        ),
        (3, 2, 0)
    );
    let elsewhere = verify_bundle(&account, &[key], Some(&receipt)).unwrap();
    let failed: Vec<&str> = elsewhere
        .checks
        .iter()
        .filter(|c| !matches!(c.grade, fa_verify::Grade::Pass))
        .map(|c| c.check)
        .collect();
    assert_eq!(failed, ["production_receipt"]);

    let entries = bundle_vector("bundle_entries");
    let report = verify_bundle(&entries, &[key], None).unwrap();
    assert!(report.verified(), "{:#?}", report.checks);
    assert_eq!(report.manifest.scope, BundleScope::Entries(vec![3, 4]));
    assert_eq!(report.manifest.completeness, Completeness::FilterAttested);
    assert_eq!(report.manifest.completeness.label(), "membership_only");
    assert_eq!(
        (
            report.summary.entries,
            report.summary.documents,
            report.summary.inline
        ),
        (2, 2, 2)
    );
}

/// Sampled bits of every pinned bundle and of the receipt are bound: with
/// one flipped, the bundle is refused whole or at least one predicate does
/// not pass.
#[test]
fn every_pinned_bundle_refuses_sampled_flipped_bits() {
    use fa_verify::verify_bundle;

    let key = bundle_key();
    for name in ["bundle_prefix", "bundle_account", "bundle_entries"] {
        let v = bundle_vector(name);
        let step = (v.len() / 256).max(1);
        for i in (0..v.len()).step_by(step) {
            let mut b = v.clone();
            b[i] ^= 1 << (i % 8);
            if let Ok(report) = verify_bundle(&b, &[key], None) {
                assert!(!report.verified(), "{name}: byte {i} is not bound");
            }
        }
    }
    let prefix = bundle_vector("bundle_prefix");
    let receipt = bundle_vector("receipt");
    for i in 0..receipt.len() {
        let mut r = receipt.clone();
        r[i] ^= 1 << (i % 8);
        let report = verify_bundle(&prefix, &[key], Some(&r)).unwrap();
        assert!(!report.verified(), "receipt byte {i} is not bound");
    }
}

const APPROVALS_FIXTURE: &str = include_str!("fixtures/bundle_approvals_v1_1.txt");

fn approvals_vector(name: &str) -> Vec<u8> {
    let line = APPROVALS_FIXTURE
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or("");
    assert!(!line.is_empty(), "fixture has no `{name}` vector");
    unhex(line)
}

/// The checks every pinned 1.1 bundle passes, by name, in report order.
fn passed(report: &fa_verify::BundleReport) -> Vec<&'static str> {
    report
        .checks
        .iter()
        .filter(|c| matches!(c.grade, fa_verify::Grade::Pass))
        .map(|c| c.check)
        .collect()
}

/// The pinned format-1.1 bundles (fa-kae) verify with the checkpoint key
/// alone: the approver's generation-0 key leaf is included under the
/// checkpoint and admits its chain, and the cited approval carries that
/// key's Ed25519 signature of its digest. The prefix bundle holds the key
/// leaf in scope; the entries bundle names only the approved posting and
/// carries the key leaf beside it.
#[test]
fn the_pinned_approval_bundles_verify_their_signed_approval() {
    use fa_verify::{BundleScope, verify_bundle};

    let key: [u8; 32] = approvals_vector("public_key").try_into().unwrap();
    for (name, scope, entries) in [
        ("bundle_prefix", BundleScope::Prefix, 7),
        ("bundle_entries", BundleScope::Entries(vec![6]), 1),
    ] {
        let report = verify_bundle(&approvals_vector(name), &[key], None).unwrap();
        assert!(report.verified(), "{name}: {:#?}", report.checks);
        assert_eq!(report.manifest.scope, scope, "{name}");
        assert_eq!(report.summary.entries, entries, "{name}");
        let approvals = report.summary.approvals.as_ref().expect("a 1.1 bundle");
        assert_eq!(
            (approvals.records, approvals.signed, approvals.key_records),
            (1, 1, 1),
            "{name}"
        );
        let passed = passed(&report);
        for check in ["approvals", "key_record", "key_chain", "approval"] {
            assert!(passed.contains(&check), "{name}: {check} did not pass");
        }
    }
}

/// The signed approval is bound where the checkpoint cannot bind it: one
/// changed signature byte leaves every other check passing and fails the
/// approval's, and a 1.1 bundle relabelled 1.0 is refused. Sampled flipped
/// bits anywhere in either bundle are refused too.
#[test]
fn a_pinned_approval_bundle_refuses_a_changed_signature_or_minor() {
    use fa_verify::verify_bundle;

    let key: [u8; 32] = approvals_vector("public_key").try_into().unwrap();
    let record = approvals_vector("approval_record");
    for name in ["bundle_prefix", "bundle_entries"] {
        let v = approvals_vector(name);
        let at: Vec<usize> = v
            .windows(record.len())
            .enumerate()
            .filter(|(_, w)| *w == record.as_slice())
            .map(|(i, _)| i)
            .collect();
        assert_eq!(at.len(), 1, "{name} carries the record once");
        let mut forged = v.clone();
        forged[at[0] + record.len() - 1] ^= 0x01;
        let report = verify_bundle(&forged, &[key], None).unwrap();
        let failed: Vec<&str> = report
            .checks
            .iter()
            .filter(|c| !matches!(c.grade, fa_verify::Grade::Pass))
            .map(|c| c.check)
            .collect();
        assert_eq!(failed, ["approval"], "{name}: {:#?}", report.checks);

        assert_eq!(v[18..20], 1u16.to_le_bytes(), "{name}: format minor 1");
        let mut relabelled = v.clone();
        relabelled[18] = 0;
        if let Ok(report) = verify_bundle(&relabelled, &[key], None) {
            assert!(!report.verified(), "{name}: read as 1.0");
        }

        let step = (v.len() / 256).max(1);
        for i in (0..v.len()).step_by(step) {
            let mut b = v.clone();
            b[i] ^= 1 << (i % 8);
            if let Ok(report) = verify_bundle(&b, &[key], None) {
                assert!(!report.verified(), "{name}: byte {i} is not bound");
            }
        }
    }
}

/// fa-472t item 2: a producer writes format 1.1 exactly when an in-scope
/// entry cites an approval, so the minor follows from the authenticated
/// entries. The pinned 1.1 entries bundle re-encoded consistently as 1.0
/// (its approval and key lists dropped, its manifest text regenerated)
/// carries none of the approval records its entry cites, and it verified.
/// A pinned 1.0 bundle re-encoded as 1.1 with empty lists is not the
/// canonical bytes either. Each fails the format check, and only that.
#[test]
fn a_bundle_minor_must_match_its_approval_citations() {
    use fa_verify::bundle::{ApprovalSummary, manifest_md};
    use fa_verify::verify_bundle;

    // `v` with format minor `minor`, its bytes through `body_end`, `lists`
    // after them, and the manifest text the generator writes for that.
    let reencode = |v: &[u8],
                    key: [u8; 32],
                    body_end: usize,
                    minor: u16,
                    lists: &[u8],
                    approvals: Option<ApprovalSummary>|
     -> Vec<u8> {
        let report = verify_bundle(v, &[key], None).unwrap();
        assert!(report.verified(), "{:#?}", report.checks);
        let mut summary = report.summary.clone();
        summary.format.1 = minor;
        summary.approvals = approvals;
        let md = manifest_md(&report.manifest, &summary);
        let mut out = v[..body_end].to_vec();
        out[18..20].copy_from_slice(&minor.to_le_bytes());
        out.extend_from_slice(lists);
        out.extend_from_slice(&u32::try_from(md.len()).unwrap().to_le_bytes());
        out.extend_from_slice(md.as_bytes());
        out
    };
    let failed = |bytes: &[u8], key: [u8; 32]| -> Vec<&'static str> {
        verify_bundle(bytes, &[key], None)
            .unwrap()
            .checks
            .iter()
            .filter(|c| !matches!(c.grade, fa_verify::Grade::Pass))
            .map(|c| c.check)
            .collect()
    };

    // 1.1 as 1.0: the lists begin with a u32 count of one and the record's
    // u32 length, just before the one approval record.
    let key: [u8; 32] = approvals_vector("public_key").try_into().unwrap();
    let record = approvals_vector("approval_record");
    let v = approvals_vector("bundle_entries");
    assert_eq!(v[18..20], 1u16.to_le_bytes(), "format minor 1");
    let at = v
        .windows(record.len())
        .position(|w| w == record.as_slice())
        .expect("the bundle carries the record");
    let lists = at - 8;
    assert_eq!(
        v[lists..lists + 4],
        1u32.to_le_bytes(),
        "one approval record"
    );
    let stripped = reencode(&v, key, lists, 0, &[], None);
    assert_eq!(failed(&stripped, key), ["format"]);

    // 1.0 as 1.1: an empty approval list and an empty key-leaf list before
    // the manifest text, which is the bundle's last field.
    let key = bundle_key();
    let v = bundle_vector("bundle_entries");
    assert_eq!(v[18..20], 0u16.to_le_bytes(), "format minor 0");
    let report = verify_bundle(&v, &[key], None).unwrap();
    let md = manifest_md(&report.manifest, &report.summary);
    assert!(
        v.ends_with(md.as_bytes()),
        "the manifest text ends the bundle"
    );
    let body_end = v.len() - md.len() - 4;
    let empty = ApprovalSummary {
        records: 0,
        signed: 0,
        key_records: 0,
    };
    let relabelled = reencode(&v, key, body_end, 1, &[0; 8], Some(empty));
    assert_eq!(failed(&relabelled, key), ["format"]);
}

/// Helper building an RFC 9162 inclusion path in `fa-verify` tests for a sorted
/// leaf slice under `totals_node_hash` without linking `fa-notary`.
fn totals_inclusion_path(leaves: &[[u8; 32]], mut index: usize) -> Vec<[u8; 32]> {
    use fa_verify::totals::totals_node_hash;
    use fa_verify::tree::root_of_with;

    fn build(leaves: &[[u8; 32]], index: usize, out: &mut Vec<[u8; 32]>) {
        if leaves.len() <= 1 {
            return;
        }
        let mut k = 1usize;
        while k << 1 < leaves.len() {
            k <<= 1;
        }
        if index < k {
            build(&leaves[..k], index, out);
            out.push(root_of_with(totals_node_hash, &leaves[k..]));
        } else {
            build(&leaves[k..], index - k, out);
            out.push(root_of_with(totals_node_hash, &leaves[..k]));
        }
    }
    let mut path = Vec::new();
    let _ = &mut index;
    build(leaves, index, &mut path);
    path
}

type MiniTotalsLeaf = (
    String,
    String,
    u8,
    i32,
    i32,
    i128,
    i128,
    i128,
    [u8; 32],
    [u8; 32],
    [u8; 32],
    [u8; 32],
    [u8; 32],
);

struct MiniTotalsIndex {
    units_digest: [u8; 32],
    root: [u8; 32],
    sorted_hashes: Vec<[u8; 32]>,
    leaves: Vec<MiniTotalsLeaf>,
}

fn build_mini_totals_index(
    k_c: &[u8; 32],
    book_id: [u8; 16],
    unit_scales: &std::collections::BTreeMap<String, u8>,
    entries: &[(&str, &str, i32, i32, i128, i128)],
) -> MiniTotalsIndex {
    use fa_verify::ads::account_vid;
    use fa_verify::totals::{
        SALT_KIND_DATES, SALT_KIND_GROSS, SALT_KIND_NET, SALT_KIND_TAG, TOTALS_FOLD_VERSION,
        dates_part_hash, derive_salt, gross_part_hash, leaf_hash, net_part_hash, tag_part_hash,
        totals_node_hash, totals_root, unit_table_digest,
    };
    use fa_verify::tree::root_of_with;

    let mut raw = Vec::new();
    for &(acct, unit, from, until, debits, credits) in entries {
        let scale = unit_scales[unit];
        let vid = account_vid(&book_id, acct);
        let net = debits - credits;
        let ts = derive_salt(k_c, SALT_KIND_TAG, vid, unit, 0);
        let ds = derive_salt(k_c, SALT_KIND_DATES, vid, unit, from);
        let ns = derive_salt(k_c, SALT_KIND_NET, vid, unit, from);
        let gs = derive_salt(k_c, SALT_KIND_GROSS, vid, unit, from);
        let lh = leaf_hash(
            &tag_part_hash(&ts, vid, acct, unit, scale),
            &dates_part_hash(&ds, from, until),
            &net_part_hash(&ns, net),
            &gross_part_hash(&gs, debits, credits),
        );
        raw.push((
            lh,
            (
                acct.to_string(),
                unit.to_string(),
                scale,
                from,
                until,
                net,
                debits,
                credits,
                ts,
                ds,
                ns,
                gs,
                gross_part_hash(&gs, debits, credits),
            ),
        ));
    }
    raw.sort_by_key(|(h, _)| *h);
    let sorted_hashes: Vec<[u8; 32]> = raw.iter().map(|(h, _)| *h).collect();
    let leaves: Vec<_> = raw.into_iter().map(|(_, v)| v).collect();
    let tree_root = root_of_with(totals_node_hash, &sorted_hashes);
    let units_digest = unit_table_digest(unit_scales);
    let root = totals_root(
        TOTALS_FOLD_VERSION,
        sorted_hashes.len() as u64,
        &units_digest,
        &tree_root,
    );
    MiniTotalsIndex {
        units_digest,
        root,
        sorted_hashes,
        leaves,
    }
}

impl MiniTotalsIndex {
    fn proof_for(
        &self,
        acct: &str,
        unit: &str,
        day: i32,
        with_movements: bool,
    ) -> fa_verify::totals::TotalsBalanceProof {
        use fa_verify::totals::{GrossOpening, TOTALS_FOLD_VERSION, TotalsBalanceProof};
        let (pos, leaf) = self
            .leaves
            .iter()
            .enumerate()
            .find(|(_, l)| l.0 == acct && l.1 == unit && l.3 <= day && day < l.4)
            .expect("matching leaf");
        let path = totals_inclusion_path(&self.sorted_hashes, pos);
        TotalsBalanceProof {
            fold_version: TOTALS_FOLD_VERSION,
            leaf_count: self.sorted_hashes.len() as u64,
            unit_table_digest: self.units_digest,
            leaf_index: pos as u64,
            account_code: leaf.0.clone(),
            unit_code: leaf.1.clone(),
            scale: leaf.2,
            tag_salt: leaf.8,
            from: leaf.3,
            until: leaf.4,
            dates_salt: leaf.9,
            net: leaf.5,
            net_salt: leaf.10,
            gross: if with_movements {
                GrossOpening::Opened {
                    debits: leaf.6,
                    credits: leaf.7,
                    salt: leaf.11,
                }
            } else {
                GrossOpening::Hidden(leaf.12)
            },
            path,
        }
    }
}

/// Acceptance test for `fa-r8zg.55`: refuses every listed cheat by name:
/// older interval, older total in new interval, longer interval, changed total,
/// changed scale, changed count, changed position, another account, another
/// unit, idle account, and parts from another leaf.
#[test]
fn a_totals_proof_refuses_every_listed_cheat() {
    use fa_verify::totals::{
        TotalsIndexDerivation, TotalsProofExpectation, day_over_cutoff_ns, derive_checkpoint_key,
        verify_totals_proof,
    };
    use std::collections::BTreeMap;

    let book_id = [0x11u8; 16];
    let branch_id = [0u8; 16];
    let k_book = [0x22u8; 32];
    let k_c = derive_checkpoint_key(&k_book, &book_id, &branch_id, 50, &[0x33u8; 32], 1);

    let mut units = BTreeMap::new();
    units.insert("USD".to_string(), 2u8);
    units.insert("EUR".to_string(), 2u8);

    // Cash ("1000") USD moves on day 20_500 (+100_00) and day 20_510 (+50_00 -> 150_00).
    // Revenue ("4000") USD moves on day 20_500 (-100_00) and day 20_510 (-50_00).
    // Idle ("1010") USD never moves ([i32::MIN, i32::MAX), 0).
    // Cash ("1000") EUR moves on day 20_500 (+75_00).
    let idx = build_mini_totals_index(
        &k_c,
        book_id,
        &units,
        &[
            ("1000", "USD", i32::MIN, 20_500, 0, 0),
            ("1000", "USD", 20_500, 20_510, 10_000, 0),
            ("1000", "USD", 20_510, i32::MAX, 15_000, 0),
            ("4000", "USD", i32::MIN, 20_500, 0, 0),
            ("4000", "USD", 20_500, 20_510, 0, 10_000),
            ("4000", "USD", 20_510, i32::MAX, 0, 15_000),
            ("1010", "USD", i32::MIN, i32::MAX, 0, 0),
            ("1000", "EUR", i32::MIN, 20_500, 0, 0),
            ("1000", "EUR", 20_500, i32::MAX, 7_500, 0),
        ],
    );

    let query_day = 20_515;
    let tick_ok = u64::try_from(day_over_cutoff_ns(query_day, None)).unwrap() + 1_000;
    let expect = TotalsProofExpectation {
        book_id,
        account_code: "1000".into(),
        unit_code: "USD".into(),
        day: query_day,
        expected_totals_root: idx.root,
        expected_through_seq: 50,
        signed_by: vec![[0xAAu8; 32]],
        utc_offset_seconds: None,
        tick_instant_ns: Some(tick_ok),
    };

    // Baseline honest proof passes as Signed (never Recomputed).
    let honest = idx.proof_for("1000", "USD", query_day, false);
    let verified = verify_totals_proof(&honest.encode(), &expect).expect("honest proof passes");
    assert_eq!(verified.net, 15_000);
    assert_eq!(verified.debits, None);
    assert_eq!(
        verified.index_derivation,
        TotalsIndexDerivation::Signed {
            by: vec![[0xAAu8; 32]]
        }
    );

    // Cheat 1: older interval [20_500..20_510) submitted for day 20_515.
    let older = idx.proof_for("1000", "USD", 20_505, false);
    let err = verify_totals_proof(&older.encode(), &expect).expect_err("older interval");
    assert_eq!(err.predicate, "interval_mismatch");

    // Cheat 2: older total spliced into new interval.
    let mut older_total_in_new = honest.clone();
    older_total_in_new.net = older.net;
    older_total_in_new.net_salt = older.net_salt;
    let err = verify_totals_proof(&older_total_in_new.encode(), &expect)
        .expect_err("older total in new interval");
    assert_eq!(err.predicate, "root_mismatch");

    // Cheat 3: longer interval (stretching older's `until` to cover query_day).
    let mut longer = older.clone();
    longer.until = i32::MAX;
    let err = verify_totals_proof(&longer.encode(), &expect).expect_err("longer interval");
    assert_eq!(err.predicate, "root_mismatch");

    // Cheat 4: changed total.
    let mut changed_total = honest.clone();
    changed_total.net += 1;
    let err = verify_totals_proof(&changed_total.encode(), &expect).expect_err("changed total");
    assert_eq!(err.predicate, "root_mismatch");

    // Cheat 5: changed scale.
    let mut changed_scale = honest.clone();
    changed_scale.scale = 4;
    let err = verify_totals_proof(&changed_scale.encode(), &expect).expect_err("changed scale");
    assert_eq!(err.predicate, "root_mismatch");

    // Cheat 6: changed leaf count.
    let mut changed_count = honest.clone();
    changed_count.leaf_count += 1;
    let err = verify_totals_proof(&changed_count.encode(), &expect).expect_err("changed count");
    assert!(matches!(err.predicate, "merkle_path" | "root_mismatch"));

    // Cheat 7: changed leaf position.
    let mut changed_pos = honest.clone();
    changed_pos.leaf_index = (honest.leaf_index + 1) % honest.leaf_count;
    let err = verify_totals_proof(&changed_pos.encode(), &expect).expect_err("changed position");
    assert!(matches!(err.predicate, "merkle_path" | "root_mismatch"));

    // Cheat 8: another account ("4000" submitted for "1000").
    let other_acct = idx.proof_for("4000", "USD", query_day, false);
    let err = verify_totals_proof(&other_acct.encode(), &expect).expect_err("another account");
    assert_eq!(err.predicate, "account_mismatch");

    // Cheat 9: another unit ("EUR" submitted for "USD").
    let other_unit = idx.proof_for("1000", "EUR", query_day, false);
    let err = verify_totals_proof(&other_unit.encode(), &expect).expect_err("another unit");
    assert_eq!(err.predicate, "unit_mismatch");

    // Cheat 10: idle account ("1010" submitted for "1000").
    let idle_acct = idx.proof_for("1010", "USD", query_day, false);
    let err = verify_totals_proof(&idle_acct.encode(), &expect).expect_err("idle account");
    assert_eq!(err.predicate, "account_mismatch");

    // Cheat 11: parts from another leaf (gross hash & net from "4000" grafted onto "1000").
    let mut spliced = honest;
    spliced.gross = other_acct.gross;
    let err = verify_totals_proof(&spliced.encode(), &expect).expect_err("parts of another leaf");
    assert_eq!(err.predicate, "root_mismatch");
}

/// Acceptance test for `fa-r8zg.55`: a dishonest signer can (1) drop an entry
/// or (2) insert a second leaf for one account under one root. Each single
/// proof verifies ONLY as `Signed { by }` (never `Recomputed`), and full
/// recomputation fails for both attacks.
#[test]
fn a_dishonest_index_passes_only_as_signed_and_fails_recomputation() {
    use fa_verify::totals::{
        RecomputeSeries, TotalsIndexDerivation, TotalsProofExpectation, day_over_cutoff_ns,
        derive_checkpoint_key, recompute_totals_root, verify_totals_proof,
    };
    use std::collections::BTreeMap;

    let book_id = [0x44u8; 16];
    let branch_id = [0u8; 16];
    let k_book = [0x55u8; 32];
    let k_c = derive_checkpoint_key(&k_book, &book_id, &branch_id, 20, &[0x66u8; 32], 1);
    let mut units = BTreeMap::new();
    units.insert("USD".to_string(), 2u8);

    // Honest book: "1000" USD received 100.00 on day 20_500 and 50.00 on day 20_510 (= 150.00).
    let mut honest_days = BTreeMap::new();
    honest_days.insert(20_500, (10_000, 0));
    honest_days.insert(20_510, (5_000, 0));
    let honest_series = vec![RecomputeSeries {
        account_code: "1000".into(),
        unit_code: "USD".into(),
        daily_activity: honest_days,
    }];
    let (honest_root, _) =
        recompute_totals_root(&k_c, &book_id, 1, &units, &honest_series).unwrap();

    let query_day = 20_515;
    let tick_ok = u64::try_from(day_over_cutoff_ns(query_day, None)).unwrap() + 1;

    // Attack 1: dishonest signer drops the day 20_510 entry and signs the resulting root.
    let dropped_idx = build_mini_totals_index(
        &k_c,
        book_id,
        &units,
        &[
            ("1000", "USD", i32::MIN, 20_500, 0, 0),
            ("1000", "USD", 20_500, i32::MAX, 10_000, 0),
        ],
    );
    let dropped_proof = dropped_idx.proof_for("1000", "USD", query_day, false);
    let expect_dropped = TotalsProofExpectation {
        book_id,
        account_code: "1000".into(),
        unit_code: "USD".into(),
        day: query_day,
        expected_totals_root: dropped_idx.root,
        expected_through_seq: 20,
        signed_by: vec![[0xBBu8; 32]],
        utc_offset_seconds: None,
        tick_instant_ns: Some(tick_ok),
    };
    let v1 = verify_totals_proof(&dropped_proof.encode(), &expect_dropped)
        .expect("single proof under dishonest signed root verifies only as Signed");
    assert_eq!(v1.net, 10_000);
    assert_eq!(
        v1.index_derivation,
        TotalsIndexDerivation::Signed {
            by: vec![[0xBBu8; 32]]
        }
    );
    assert_ne!(
        dropped_idx.root, honest_root,
        "full recomputation rejects the dropped-entry root"
    );

    // Attack 2: dishonest signer puts TWO conflicting leaves for "1000" USD under ONE root.
    let equiv_idx = build_mini_totals_index(
        &k_c,
        book_id,
        &units,
        &[
            ("1000", "USD", 20_500, i32::MAX, 10_000, 0),
            ("1000", "USD", 20_510, i32::MAX, 99_900, 0),
        ],
    );
    // Both conflicting proofs verify individually as `Signed`, showing different leaf_index values
    // under the exact same root — evidence of signer equivocation — while recomputation rejects it!
    for (idx_pos, expected_net) in [(0usize, 10_000i128), (1usize, 99_900i128)] {
        let leaf = &equiv_idx.leaves[idx_pos];
        let pos = idx_pos;
        let proof = fa_verify::totals::TotalsBalanceProof {
            fold_version: 1,
            leaf_count: equiv_idx.sorted_hashes.len() as u64,
            unit_table_digest: equiv_idx.units_digest,
            leaf_index: pos as u64,
            account_code: leaf.0.clone(),
            unit_code: leaf.1.clone(),
            scale: leaf.2,
            tag_salt: leaf.8,
            from: leaf.3,
            until: leaf.4,
            dates_salt: leaf.9,
            net: leaf.5,
            net_salt: leaf.10,
            gross: fa_verify::totals::GrossOpening::Hidden(leaf.12),
            path: totals_inclusion_path(&equiv_idx.sorted_hashes, pos),
        };
        let expect_eq = TotalsProofExpectation {
            book_id,
            account_code: "1000".into(),
            unit_code: "USD".into(),
            day: query_day,
            expected_totals_root: equiv_idx.root,
            expected_through_seq: 20,
            signed_by: vec![[0xBBu8; 32]],
            utc_offset_seconds: None,
            tick_instant_ns: Some(tick_ok),
        };
        let verified = verify_totals_proof(&proof.encode(), &expect_eq)
            .expect("equivocating leaf passes only as Signed");
        assert!(matches!(
            verified.index_derivation,
            TotalsIndexDerivation::Signed { .. }
        ));
        assert!(verified.net == 10_000 || verified.net == 99_900);
        let _ = expected_net;
    }
    assert_ne!(
        equiv_idx.root, honest_root,
        "full recomputation rejects the duplicate-leaf root"
    );
    // Direct duplicate-series recomputation also refuses explicitly.
    let dup_series = vec![honest_series[0].clone(), honest_series[0].clone()];
    let err = recompute_totals_root(&k_c, &book_id, 1, &units, &dup_series)
        .expect_err("duplicate series must fail recomputation");
    assert_eq!(err.predicate, "duplicate_account_leaf");
}

/// Acceptance test for `fa-r8zg.55`: a tick before the end of day D, or no tick,
/// prints "not shown" and never exits with success; a tick at or after 12:00 UTC
/// on D+1 (or local midnight under `--utc-offset`) succeeds and prints "over".
#[test]
fn a_day_that_is_not_shown_to_be_over_never_exits_with_success() {
    use fa_verify::totals::{
        DayOverStatus, TotalsProofExpectation, check_day_over, day_over_cutoff_ns,
        derive_checkpoint_key, verify_totals_proof,
    };
    use std::collections::BTreeMap;

    let book_id = [0x77u8; 16];
    let branch_id = [0u8; 16];
    let k_book = [0x88u8; 32];
    let k_c = derive_checkpoint_key(&k_book, &book_id, &branch_id, 10, &[0x99u8; 32], 1);
    let mut units = BTreeMap::new();
    units.insert("USD".to_string(), 2u8);

    let idx = build_mini_totals_index(
        &k_c,
        book_id,
        &units,
        &[("1000", "USD", i32::MIN, i32::MAX, 0, 0)],
    );
    let day = 20_453; // 2025-12-31
    let proof_bytes = idx.proof_for("1000", "USD", day, false).encode();
    let cutoff = u64::try_from(day_over_cutoff_ns(day, None)).unwrap();

    // 1. No tick -> NotShown, verification fails.
    assert!(matches!(
        check_day_over(day, None, None),
        DayOverStatus::NotShown { ref message, .. } if message.contains("not shown")
    ));
    let expect_none = TotalsProofExpectation {
        book_id,
        account_code: "1000".into(),
        unit_code: "USD".into(),
        day,
        expected_totals_root: idx.root,
        expected_through_seq: 10,
        signed_by: vec![[0xCCu8; 32]],
        utc_offset_seconds: None,
        tick_instant_ns: None,
    };
    let err = verify_totals_proof(&proof_bytes, &expect_none).expect_err("no tick must fail");
    assert_eq!(err.predicate, "day_not_over");
    assert!(err.reason.contains("not shown"));

    // 2. Tick 1 ns before 12:00 UTC on D+1 -> NotShown, verification fails.
    let mut expect_early = expect_none.clone();
    expect_early.tick_instant_ns = Some(cutoff - 1);
    let err = verify_totals_proof(&proof_bytes, &expect_early).expect_err("early tick must fail");
    assert_eq!(err.predicate, "day_not_over");
    assert!(err.reason.contains("not shown"));

    // 3. Tick at exact 12:00 UTC on D+1 -> Over, verification succeeds.
    let mut expect_ok = expect_none;
    expect_ok.tick_instant_ns = Some(cutoff);
    let verified = verify_totals_proof(&proof_bytes, &expect_ok).expect("tick after cutoff passes");
    assert!(matches!(
        verified.day_over,
        DayOverStatus::Over { ref message, .. } if message.contains("was over")
    ));
    assert!(verified.after_seq_notice.contains("after sequence 10"));

    // 4. With explicit --utc-offset (+02:00 = +7200s), day ends 2h before UTC midnight,
    //    so UTC midnight (which is < default 12:00 UTC cutoff) is already Over!
    let utc_midnight = u64::try_from((i128::from(day) + 1) * 86_400 * 1_000_000_000).unwrap();
    assert!(matches!(
        check_day_over(day, None, Some(utc_midnight)),
        DayOverStatus::NotShown { .. }
    ));
    assert!(matches!(
        check_day_over(day, Some(7_200), Some(utc_midnight)),
        DayOverStatus::Over { .. }
    ));
}
