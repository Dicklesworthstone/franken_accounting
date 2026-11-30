//! Native recorded-history fixtures shared by rotation library and CLI tests.
//! Payload encodings reproduce the pre-existing recorded-history fixtures;
//! the separately frozen rotation vectors supply independent signatures.

#[path = "recorded_vectors.rs"]
pub mod vectors;

use fa_verify::blake3::hash_parts;
use fa_verify::checkpoint::verify_checkpoint;
use fa_verify::envelope::{ENTRY_DIGEST_DOMAIN, PROPOSAL_DIGEST_DOMAIN, envelope_of_entry};
use fa_verify::proof::production::derivation::PREFIX_FORMAT_V2;
use fa_verify::proof::{CONSISTENCY_FORMAT, PREFIX_FORMAT};
use fa_verify::tree::{leaf_hash, root_of};
use fa_verify::{Checkpoint, SignedCheckpoint};

pub const SECRET: &[u8] = b"RECORDED_PAYLOAD_NOT_FOR_STDOUT";

pub fn decode(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[derive(Default)]
struct Wire(Vec<u8>);

impl Wire {
    fn fixed(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.extend_from_slice(bytes);
        self
    }
    fn u8(&mut self, n: u8) -> &mut Self {
        self.fixed(&[n])
    }
    fn u16(&mut self, n: u16) -> &mut Self {
        self.fixed(&n.to_le_bytes())
    }
    fn u32(&mut self, n: u32) -> &mut Self {
        self.fixed(&n.to_le_bytes())
    }
    fn u64(&mut self, n: u64) -> &mut Self {
        self.fixed(&n.to_le_bytes())
    }
    fn u128(&mut self, n: u128) -> &mut Self {
        self.fixed(&n.to_le_bytes())
    }
    fn i128(&mut self, n: i128) -> &mut Self {
        self.fixed(&n.to_le_bytes())
    }
    fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.u32(u32::try_from(b.len()).unwrap()).fixed(b)
    }
}

fn record(index: usize, sequence: u64, day: i32) -> (Vec<u8>, Vec<u8>, usize) {
    let mut p = Wire::default();
    p.u16(1)
        .u16(1)
        .fixed(&[0x42; 16])
        .fixed(&[0; 16])
        .u16(1)
        .fixed(&day.to_le_bytes())
        .u8(0)
        .fixed(&[0; 32])
        .u8(0)
        .fixed(&[0; 24])
        .bytes(SECRET)
        .u8(0)
        .u32(2);
    for (side, account) in [(0, 10), (1, 20)] {
        p.u8(side)
            .u128(account)
            .u32(1)
            .i128(123)
            .u8(0)
            .u32(0)
            .u8(0)
            .u32(0);
    }
    p.u8(0)
        .u32(1)
        .u32(1)
        .i128(123)
        .i128(123)
        .u8(0)
        .bytes(format!("record-{index}").as_bytes())
        .u8(0)
        .fixed(&[9; 32])
        .u16(1)
        .u128(7)
        .u8(0)
        .u32(0)
        .u32(0)
        .u8(0)
        .u32(0)
        .u32(0)
        .u32(0);
    let split = p.0.len();
    let proposal_digest = hash_parts(PROPOSAL_DIGEST_DOMAIN, &[&p.0]);
    let entry_digest = hash_parts(ENTRY_DIGEST_DOMAIN, &[&proposal_digest, &[0; 5]]);
    p.fixed(&[0; 5])
        .fixed(&proposal_digest)
        .fixed(&entry_digest);
    let envelope = envelope_of_entry(&p.0, split, sequence, 0)
        .unwrap()
        .encode();
    (envelope, p.0, split)
}

pub struct Artifact {
    pub bytes: Vec<u8>,
    pub signed: SignedCheckpoint,
    pub envelopes: Vec<Vec<u8>>,
    pub prefix: Vec<u8>,
}

pub fn artifact(bytes: Vec<u8>, rows: &[(u64, i32)]) -> Artifact {
    let keys = [vectors::PUBLISHER, vectors::WITNESS_A, vectors::WITNESS_B]
        .map(|key| decode(key).try_into().unwrap());
    let signed = verify_checkpoint(&bytes, &keys).unwrap();
    let records: Vec<_> = rows
        .iter()
        .enumerate()
        .map(|(index, (sequence, day))| record(index, *sequence, *day))
        .collect();
    let envelopes: Vec<_> = records.iter().map(|(env, _, _)| env.clone()).collect();
    assert_eq!(signed.checkpoint.leaf_count, rows.len() as u64);
    assert_eq!(
        signed.checkpoint.root,
        root_of(&envelopes.iter().map(|e| leaf_hash(e)).collect::<Vec<_>>())
    );
    let mut prefix = prefix(&signed.checkpoint, &envelopes, PREFIX_FORMAT_V2);
    prefix.u32(u32::try_from(records.len()).unwrap());
    for (index, (_, payload, split)) in records.iter().enumerate() {
        prefix
            .u64(index as u64)
            .u32(u32::try_from(*split).unwrap())
            .bytes(payload);
    }
    Artifact {
        bytes,
        signed,
        envelopes,
        prefix: prefix.0,
    }
}

fn prefix(cp: &Checkpoint, envelopes: &[Vec<u8>], format: &[u8]) -> Wire {
    let mut out = Wire::default();
    out.bytes(format)
        .fixed(&cp.encode())
        .u32(u32::try_from(envelopes.len()).unwrap());
    for envelope in envelopes {
        out.bytes(envelope);
    }
    out
}

pub fn consistency(old: &Artifact, new: &Artifact) -> Vec<u8> {
    let mut w = Wire::default();
    w.bytes(CONSISTENCY_FORMAT)
        .fixed(&old.signed.checkpoint.encode())
        .fixed(&new.signed.checkpoint.encode());
    if old.envelopes.len() == 1 && new.envelopes.len() == 2 {
        assert_eq!(old.envelopes[0], new.envelopes[0]);
        w.u32(1).fixed(&leaf_hash(&new.envelopes[1]));
    } else {
        assert_eq!(old.envelopes, new.envelopes);
        w.u32(0);
    }
    w.0
}

pub fn rotation_fixture(name: &str) -> Vec<u8> {
    include_str!("../fixtures/checkpoint_witness_recorded_rotation_v1.txt")
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find_map(|(key, value)| (key == name).then(|| decode(value.trim())))
        .expect("frozen recorded-policy rotation vector")
}

pub fn legacy_prefix(artifact: &Artifact) -> Vec<u8> {
    prefix(
        &artifact.signed.checkpoint,
        &artifact.envelopes,
        PREFIX_FORMAT,
    )
    .0
}
