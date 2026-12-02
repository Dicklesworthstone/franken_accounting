//! Regression tests for independent scope derivation (fa-n6fh).
#[path = "support/production.rs"]
mod fixture;

use fa_verify::blake3::hash_parts;
use fa_verify::envelope::{
    ATTESTATION_DIGEST_DOMAIN, ENTRY_DIGEST_DOMAIN, KIND_ATTESTATION, PROPOSAL_DIGEST_DOMAIN,
    RecordError, envelope_of_entry, envelope_of_record,
};
use fa_verify::proof::production::derivation::verify_prefix_with_records;
use fa_verify::proof::production::{ProductionError, ProductionScope, verify_production_for};
use fa_verify::proof::{PREFIX_FORMAT, VerifyError, verify_prefix};
use fa_verify::verify_attestation_signatures;
use fixture::{BOOK, Fixture, Record, Wire, borrowed, record};

fn legacy(f: &Fixture) -> Vec<u8> {
    let mut w = Wire::default();
    w.bytes(PREFIX_FORMAT)
        .fixed(&f.checkpoint.encode())
        .u32(f.records.len() as u32);
    for r in &f.records {
        w.bytes(&r.envelope.encode());
    }
    w.0
}

fn all(f: &Fixture) -> ProductionScope {
    ProductionScope {
        first_seq: 0,
        known_at: f.checkpoint.through_seq,
        account: None,
        effective_days: None,
    }
}

#[test]
fn inconsistent_selectors_cannot_establish_an_empty_extract() {
    for day in 100..108 {
        let valid = Fixture::new(vec![record(1, 0, 1, day, Some(10))], 1);
        let scope = ProductionScope {
            account: Some(10),
            effective_days: Some((day, day)),
            ..all(&valid)
        };
        let selected = valid.inclusions(&[0]);
        assert_eq!(
            verify_production_for(
                &valid.prefix(),
                &borrowed(&selected),
                &valid.checkpoint,
                &scope
            )
            .unwrap()
            .entries
            .len(),
            1
        );
        for field in 0..4 {
            let mut r = record(1, 0, 1, day, Some(10));
            match field {
                0 => r.envelope.account_vids = vec![11],
                1 => r.envelope.effective_day = Some(day + 1),
                2 => {
                    r.envelope.class = 19;
                    r.envelope.effective_day = None;
                }
                _ => r.envelope.effective_day = None,
            }
            // The root commits the inconsistent envelope, so rejecting only
            // stale roots would not detect this regression. No real book is used.
            let invalid = Fixture::new(vec![r], 1);
            let old = legacy(&invalid);
            assert!(verify_prefix(&old, &invalid.checkpoint).is_ok());
            assert_eq!(
                verify_production_for(&old, &[], &invalid.checkpoint, &scope),
                Err(ProductionError::ScopeDerivationRequired { index: 0 })
            );
            assert_eq!(
                verify_production_for(&invalid.prefix(), &[], &invalid.checkpoint, &scope),
                Err(ProductionError::Prefix(VerifyError::Record(
                    RecordError::Envelope
                )))
            );
        }
    }
}

#[test]
fn legacy_complete_sets_remain_valid_without_claiming_unproven_exclusions() {
    for f in [Fixture::new(Vec::new(), 0), Fixture::mixed()] {
        let indexes: Vec<_> = (0..f.records.len()).collect();
        let records = f.inclusions(&indexes);
        let old = legacy(&f);
        assert_eq!(
            verify_production_for(&old, &borrowed(&records), &f.checkpoint, &all(&f))
                .unwrap()
                .entries
                .len(),
            f.records.len()
        );
        assert!(verify_prefix_with_records(&old, &f.checkpoint).is_err());
        let empty = ProductionScope {
            account: Some(999),
            ..all(&f)
        };
        assert!(
            verify_production_for(&f.prefix(), &[], &f.checkpoint, &empty)
                .unwrap()
                .entries
                .is_empty()
        );
        if !f.records.is_empty() {
            assert!(matches!(
                verify_production_for(&old, &[], &f.checkpoint, &empty),
                Err(ProductionError::ScopeDerivationRequired { .. })
            ));
        }
    }
}

fn key_control(seq: u64, kind: u16, origin_key_id: &[u8], body: &[u8]) -> Record {
    let mut w = Wire::default();
    w.u16(1)
        .u16(1)
        .fixed(&BOOK)
        .fixed(&[0; 16])
        .u16(18) // PolicyControl
        .u32(0)
        .u8(0)
        .fixed(&[0; 32])
        .u8(0)
        .fixed(&[0; 24])
        .bytes(&[])
        .u8(0)
        .u32(0)
        .u8(1)
        .u8(1) // SchemaChange
        .u16(kind)
        .bytes(body)
        .u32(0)
        .u8(0)
        .bytes(&seq.to_le_bytes())
        .u8(3) // Control origin
        .u16(20)
        .fixed(origin_key_id)
        .fixed(&7u128.to_le_bytes())
        .u8(0)
        .u32(0)
        .u32(0)
        .u8(0)
        .u32(0)
        .u32(0)
        .u32(0);
    let split = w.0.len();
    let proposal_digest = hash_parts(PROPOSAL_DIGEST_DOMAIN, &[&w.0]);
    let entry_digest = hash_parts(ENTRY_DIGEST_DOMAIN, &[&proposal_digest, &[0; 5]]);
    w.fixed(&[0; 5])
        .fixed(&proposal_digest)
        .fixed(&entry_digest);
    Record {
        envelope: envelope_of_entry(&w.0, split, seq, 0).unwrap(),
        payload: w.0,
        split,
    }
}

fn reviewed(seq: u64, key_id: &[u8], signature: Option<&[u8]>) -> Record {
    let mut w = Wire::default();
    w.u16(1)
        .fixed(&BOOK)
        .u8(2) // Reviewed
        .u32(1)
        .fixed(&[8; 32])
        .u32(1)
        .u8(1)
        .fixed(&[9; 32])
        .fixed(&7u128.to_le_bytes())
        .u32(0);
    let split = w.0.len();
    let digest = hash_parts(
        ATTESTATION_DIGEST_DOMAIN,
        &[&u32::try_from(split).unwrap().to_le_bytes(), &w.0],
    );
    w.fixed(&digest)
        .u8(u8::from(signature.is_some()))
        .u8(0)
        .fixed(&[3; 32]);
    if let Some(signature) = signature {
        w.u32(0).fixed(key_id).fixed(signature);
    }
    Record {
        envelope: envelope_of_record(KIND_ATTESTATION, &w.0, split, seq, 0).unwrap(),
        payload: w.0,
        split,
    }
}

#[test]
fn complete_prefix_preserves_old_signatures_and_refuses_attestations_after_retirement() {
    fn hex(encoded: &str) -> Vec<u8> {
        (0..encoded.len())
            .step_by(2)
            .map(|n| u8::from_str_radix(&encoded[n..n + 2], 16).unwrap())
            .collect()
    }

    // Independent BLAKE3 and Ed25519 fixture over the canonical messages.
    let public_key = hex("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8");
    let key_id = hex("3ce0edaf00edbd3803ec2befd532088d79068d38a0c0f096aaa32f7971d74356");
    let possession = hex(concat!(
        "17288a4c2a36d44b6232a132a1a08b725eb96eb5a513523069b6c35d856902c3",
        "aa6cb329d63d613016800ead6589ea142cbab1ed05b1735717059e99584ec10b",
    ));
    let retirement_signature = hex(concat!(
        "9f592d82c98279b676f7d5df18e18d71286f046197b647868d4455b6035317368",
        "22b82dc5fb98a99731967e2c684055dbc02c9270be6bc4fb91a2d4d89726808",
    ));
    let attestation_signature = hex(concat!(
        "73d795b3f1de4fe466246d8c4c864afe3618689b072f7be3366bf4032c7b16476",
        "cf7f6ec788773f8fbf2f3004e28cad6d4441f0486b94c0d25a1464e2f45bb00",
    ));
    let prefix = || {
        let mut w = Wire::default();
        w.u16(1)
            .fixed(&BOOK)
            .fixed(&7u128.to_le_bytes())
            .u32(0)
            .u16(1);
        w
    };
    let mut registration = prefix();
    registration.fixed(&public_key).fixed(&possession).u8(0);
    let mut retirement = prefix();
    retirement.fixed(&key_id).fixed(&retirement_signature);
    let earlier_records = || {
        vec![
            key_control(1, 24, &key_id, &registration.0),
            reviewed(2, &key_id, Some(&attestation_signature)),
            key_control(3, 27, &key_id, &retirement.0),
        ]
    };
    let valid = Fixture::new(earlier_records(), 3);
    let report = verify_attestation_signatures(&valid.prefix(), &valid.checkpoint)
        .unwrap()
        .expect("valid retirement preserves the historical signature");
    assert_eq!((report.signed, report.key_generations), (1, 1));

    // Leave the genuine signatures intact and rebuild the proof under the
    // checkpoint for the changed entries. Inclusion alone does not bind the
    // origin to the signed registration or retirement body.
    let unrelated_key_id = [0x92; 32];
    for (index, malformed) in [
        (0, key_control(1, 24, &unrelated_key_id, &registration.0)),
        (2, key_control(3, 27, &unrelated_key_id, &retirement.0)),
    ] {
        let mut records = earlier_records();
        records[index] = malformed;
        let invalid = Fixture::new(records, 3);
        let why = verify_attestation_signatures(&invalid.prefix(), &invalid.checkpoint)
            .unwrap()
            .expect_err("a key control must bind its own key in the entry origin");
        assert!(why.contains(&format!("leaf {index}:")), "{why}");
        assert!(why.contains("origin bind"), "{why}");
    }

    for signature in [None, Some(attestation_signature.as_slice())] {
        let mut records = earlier_records();
        records.push(reviewed(4, &key_id, signature));
        let invalid = Fixture::new(records, 4);
        let why = verify_attestation_signatures(&invalid.prefix(), &invalid.checkpoint)
            .unwrap()
            .expect_err("a retired principal cannot attest");
        assert!(why.contains("after retiring its signing key"), "{why}");
    }

    let mut forged = retirement.0.clone();
    forged[72] ^= 1; // First signature byte. Rebuild every enclosing digest.
    let invalid = Fixture::new(
        vec![
            key_control(1, 24, &key_id, &registration.0),
            key_control(2, 27, &key_id, &forged),
        ],
        2,
    );
    let why = verify_attestation_signatures(&invalid.prefix(), &invalid.checkpoint)
        .unwrap()
        .expect_err("a forged retirement cannot terminate a key");
    assert!(why.contains("not signed by the current key"), "{why}");
}
