//! Stored identities of control entries. Every expected value was computed
//! once with the standalone `b3sum` program from the formula in the plan, so
//! neither the kernel nor this verifier supplied it.

use super::*;
use crate::codec::Writer;
use crate::principal_keys::framed;

const BOOK: [u8; 16] = [0x11; 16];
const COMMITMENT: [u8; 32] = [0x22; 32];
const PRINCIPAL: u128 = 0x33;
const HOLD: u128 = 0x44;
const SCHEDULE: u128 = 0x55;
const TICK: u128 = 0x66;
const LAST: u128 = 0x77;
const SEQUENCE: u64 = 9;

/// One control entry's proposal and envelope.
struct Control {
    class: u16,
    payload: Vec<u8>,
    origin: Vec<u8>,
    extension: Option<(u16, Vec<u8>)>,
}

fn origin(kind: u16, digest: [u8; 32]) -> Vec<u8> {
    let mut w = Writer::default();
    w.u8(3).u16(kind).fixed(&digest);
    w.buf
}

impl Control {
    fn new(class: u16, payload: Writer, origin: Vec<u8>) -> Self {
        Self {
            class,
            payload: payload.buf,
            origin,
            extension: None,
        }
    }

    fn proposal(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.u16(1).u16(11).fixed(&BOOK).fixed(&[0; 16]);
        w.u16(self.class).i32(0).u8(0);
        w.fixed(&[0; 32]).u8(0).fixed(&[0; 24]).bytes(b"");
        w.u8(0).count(0).u8(1).fixed(&self.payload);
        w.count(0).u8(0).bytes(b"control-key").fixed(&self.origin);
        w.u128(PRINCIPAL)
            .u8(0)
            .count(0)
            .count(0)
            .u8(0)
            .count(0)
            .count(0);
        w.count(usize::from(self.extension.is_some()));
        if let Some((tag, body)) = &self.extension {
            w.u16(*tag).bytes(body);
        }
        w.buf
    }

    fn envelope(&self) -> LeafEnvelope {
        LeafEnvelope {
            kind: 1,
            book_id: BOOK,
            branch_id: [0; 16],
            commit_seq: SEQUENCE,
            within_commit_ordinal: 0,
            record_digest: [0; 32],
            class: self.class,
            effective_day: None,
            account_vids: vec![],
            unit_ids: vec![],
        }
    }

    fn identity(&self) -> Result<u128, ReportError> {
        entry_info(&self.proposal(), &self.envelope()).map(|info| info.identity)
    }
}

fn key_identity() -> u128 {
    framed_identity(
        b"fa:vid:entry:v1",
        &[&BOOK, &PRINCIPAL.to_le_bytes(), b"control-key"],
    )
}

fn capability_event(kind: u8) -> Control {
    let mut w = Writer::default();
    w.u8(7).fixed(&COMMITMENT).u8(kind).fixed(&[0x23; 32]);
    Control::new(18, w, origin(if kind == 0 { 10 } else { 8 }, COMMITMENT))
}

fn schema_change(kind: u16, body: &[u8], origin: Vec<u8>) -> Control {
    let mut w = Writer::default();
    w.u8(1).u16(kind).bytes(body);
    Control::new(18, w, origin)
}

fn principal_metadata(generation: u32) -> Control {
    let mut body = Writer::default();
    body.u16(1).fixed(&BOOK).u128(PRINCIPAL).u8(3);
    body.bytes(b"close-agent").u8(0).u8(1).bytes(b"model").u8(0);
    body.u32(generation);
    let digest = framed(b"fa:principal:v1", &[&body.buf]);
    schema_change(29, &body.buf, origin(3, digest))
}

fn external_evidence_policy(generation: u32) -> Control {
    let mut body = Writer::default();
    body.u16(1).fixed(&BOOK).u8(1).u128(PRINCIPAL);
    body.fixed(&[0x24; 32]).bytes(b"reviewed");
    body.u32(generation);
    let digest = framed(b"fa:external-evidence-policy:v1", &[&body.buf]);
    schema_change(30, &body.buf, origin(3, digest))
}

fn bank_self_confirmation(generation: u32, reason: &[u8]) -> Control {
    let mut body = Writer::default();
    body.fixed(b"fa:bank-self-confirmation:v1").u32(generation);
    body.u8(1).bytes(reason);
    Control {
        class: 17,
        ..schema_change(35, &body.buf, origin(1, [0x2e; 32]))
    }
}

fn sweep_cursor(kind: u8) -> Control {
    let mut w = Writer::default();
    w.u8(5).u8(kind).u128(LAST).u128(TICK);
    // EntryOrigin::Sweep: the sweep kind and the tick evidence it ran under.
    let mut from = Writer::default();
    from.u8(4).u8(kind).fixed(&[0x25; 32]);
    Control::new(20, w, from.buf)
}

fn cancellation(control_kind: u16) -> Control {
    let mut w = Writer::default();
    w.u8(6).u128(SCHEDULE).u128(0x88);
    Control::new(21, w, origin(control_kind, [0x26; 32]))
}

fn hold_event(kind: u8, scope: &Writer) -> Control {
    let digest = framed(b"fa:legal-hold-scope:v1", &[&scope.buf]);
    let mut w = Writer::default();
    w.u8(8).fixed(&digest).fixed(&[0x27; 32]).u8(kind);
    let mut control = Control::new(24, w, origin(7, digest));
    control.extension = Some((4, scope.buf.clone()));
    control
}

fn hold_release() -> Control {
    let mut scope = Writer::default();
    scope.u8(1).u128(HOLD);
    hold_event(1, &scope)
}

#[test]
fn capability_issue_and_revoke_have_their_stored_identity() {
    assert_eq!(
        capability_event(0).identity().unwrap(),
        0xb0c1_5595_1847_3c0e_12dd_e5d5_a752_7acc
    );
    assert_eq!(
        capability_event(1).identity().unwrap(),
        0xc558_d509_557b_fb0a_fe80_9f28_6036_56de
    );
    // Another commitment is another entry.
    let mut altered = capability_event(0);
    altered.payload[1] ^= 1;
    assert_ne!(
        altered.identity().unwrap(),
        capability_event(0).identity().unwrap()
    );
}

#[test]
fn policy_controls_have_their_stored_identity() {
    assert_eq!(
        principal_metadata(1).identity().unwrap(),
        0xa6f8_b6ab_7e43_d366_5cf7_3da1_3656_35cb
    );
    assert_eq!(
        external_evidence_policy(2).identity().unwrap(),
        0x84ef_019e_ce76_e604_c44a_802d_1e32_e9e2
    );
    assert_eq!(
        stored_identity::witness_policy(&BOOK, 2),
        0xdb5a_3de3_4512_411d_9d48_12d2_4780_c641
    );
    // Retention, rules and definitions keep their idempotency key's identity.
    for tag in [2_u8, 3] {
        let mut w = Writer::default();
        if tag == 2 {
            w.u8(2).fixed(&[1; 32]).i32(0).i32(1);
        } else {
            w.u8(3).u128(1).u8(0).u8(1).count(0).u16(0);
        }
        let control = Control::new(18, w, origin(3, [0x28; 32]));
        assert_eq!(control.identity().unwrap(), key_identity(), "tag {tag}");
    }
}

#[test]
fn a_bank_self_confirmation_setting_has_its_stored_identity() {
    assert_eq!(
        bank_self_confirmation(2, b"one person").identity().unwrap(),
        0xb383_5252_4ff1_61e5_49eb_d877_fe66_158c
    );
    for (generation, reason) in [(64, b"one person".as_slice()), (2, b" ")] {
        assert!(
            bank_self_confirmation(generation, reason)
                .identity()
                .is_err()
        );
    }
}

#[test]
fn principal_key_controls_have_their_stored_identity() {
    use crate::principal_keys::{KeyGeneration, KeyRetirement};
    let mut key = Writer::default();
    key.u16(1).fixed(&BOOK).u128(PRINCIPAL).u32(1).u16(1);
    key.fixed(&[0x29; 32])
        .fixed(&[0x2a; 64])
        .u8(1)
        .fixed(&[0x2b; 64]);
    assert_eq!(
        KeyGeneration::decode(&key.buf).unwrap().entry_vid(),
        0xc651_991b_6c08_a987_71e6_c431_977c_87e0
    );
    let mut retired = Writer::default();
    retired.u16(1).fixed(&BOOK).u128(PRINCIPAL).u32(1).u16(1);
    retired.fixed(&[0x2c; 32]).fixed(&[0x2d; 64]);
    let retired = KeyRetirement::decode(&retired.buf).unwrap();
    assert_eq!(
        retired.entry_vid(),
        0x061d_0289_8b43_e510_77c5_1fab_641b_d19d
    );
}

#[test]
fn sweeps_cancellations_and_hold_releases_have_their_stored_identity() {
    for (name, control, expected) in [
        (
            "expiry sweep",
            sweep_cursor(1),
            0x09d2_4f8c_0439_0eff_e6ad_3c95_9efd_51d2,
        ),
        (
            "reversal sweep",
            sweep_cursor(2),
            0x390a_9dea_264d_d52d_c816_0210_e9b0_4f93,
        ),
        (
            "scheduled reversal cancelled",
            cancellation(5),
            0x931a_f420_dd37_3b00_5c1d_0a6d_d6fa_30bc,
        ),
        (
            "recurring schedule cancelled",
            cancellation(18),
            0xc7cf_2547_ce52_67a1_40a8_cf6e_be50_97a6,
        ),
        (
            "legal hold released",
            hold_release(),
            0xddc7_559e_54ad_f1e4_7809_0fc1_b296_ca6a,
        ),
    ] {
        assert_eq!(control.identity().unwrap(), expected, "{name}");
    }
    // Placing a hold and opening a recurring schedule keep the key's identity.
    let mut scope = Writer::default();
    scope.u8(0).count(1).u128(1);
    assert_eq!(hold_event(0, &scope).identity().unwrap(), key_identity());
    let mut opened = Writer::default();
    opened.u8(3).u128(SCHEDULE).u8(0).u8(1).count(0).u16(0);
    let opened = Control::new(21, opened, origin(18, [0x26; 32]));
    assert_eq!(opened.identity().unwrap(), key_identity());
}

#[test]
fn unknown_authority_control_is_named_and_never_verified() {
    let mut wrong_payload = Writer::default();
    wrong_payload.u8(5).u8(1).u128(LAST).u128(TICK);
    for (name, control, says) in [
        (
            "capability event",
            capability_event(2),
            "CapabilityEvent kind 2",
        ),
        ("sweep", sweep_cursor(3), "SweepCursor kind 3"),
        (
            "cancellation",
            cancellation(9),
            "ScheduleCancelled with control kind 9",
        ),
        (
            "hold event",
            hold_event(2, &Writer::default()),
            "HoldEvent kind 2",
        ),
        (
            "payload of another class",
            Control::new(18, wrong_payload, origin(3, [0; 32])),
            "control payload 5",
        ),
    ] {
        let refused = control.identity().unwrap_err();
        assert_eq!(refused.predicate, "supported_report", "{name}");
        assert!(refused.detail.contains(says), "{name}: {}", refused.detail);
        assert!(
            refused
                .detail
                .contains(&format!("recorded at sequence {SEQUENCE}")),
            "{name}: {}",
            refused.detail
        );
    }

    // A release whose scope is absent or names another hold is a bad entry,
    // not an unsupported one.
    let mut no_scope = hold_release();
    no_scope.extension = None;
    let mut other_hold = hold_release();
    other_hold.extension.as_mut().unwrap().1[1] ^= 1;
    for control in [no_scope, other_hold] {
        assert_eq!(control.identity().unwrap_err().predicate, "entry_identity");
    }
    // Metadata for another book, or not the body its origin commits.
    let mut wrong_origin = principal_metadata(1);
    wrong_origin.origin[3] ^= 1;
    let mut wrong_book = principal_metadata(1);
    // tag u8, kind u16, length u32, version u16, then the book.
    wrong_book.payload[9] ^= 1;
    for control in [wrong_origin, wrong_book] {
        assert_eq!(control.identity().unwrap_err().predicate, "schema_history");
    }
}

/// Every report kind reads an entry's identity from `entry_info`. A second
/// derivation elsewhere could drift from this one, so none may name a control
/// entry's domain.
#[test]
fn every_report_kind_shares_one_entry_identity_rule() {
    fn sources(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                found.push(path);
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root, &mut files);
    assert!(files.len() > 50, "scanned only {} files", files.len());
    for (domain, home) in [
        (
            "fa:vid:capability-issuance:v1",
            "report/metadata/stored_identity.rs",
        ),
        (
            "fa:vid:capability-revocation:v1",
            "report/metadata/stored_identity.rs",
        ),
        (
            "fa:vid:principal-gen:v1",
            "report/metadata/stored_identity.rs",
        ),
        (
            "fa:vid:external-evidence-policy:v1",
            "report/metadata/stored_identity.rs",
        ),
        (
            "fa:vid:witness-policy:v1",
            "report/metadata/stored_identity.rs",
        ),
        (
            "fa:vid:sweep-cursor:v1",
            "report/metadata/stored_identity.rs",
        ),
        (
            "fa:vid:schedule-cursor:v1",
            "report/metadata/stored_identity.rs",
        ),
        (
            "fa:vid:schedule-cancel:v1",
            "report/metadata/stored_identity.rs",
        ),
        (
            "fa:vid:recurring-cancel:v1",
            "report/metadata/stored_identity.rs",
        ),
        (
            "fa:vid:legal-hold-release:v1",
            "report/metadata/stored_identity.rs",
        ),
        ("fa:vid:principal-key:v1", "principal_keys.rs"),
        ("fa:vid:principal-key-retirement:v1", "principal_keys.rs"),
    ] {
        let literal = format!("b\"{domain}\"");
        let homes: Vec<_> = files
            .iter()
            .filter(|path| std::fs::read_to_string(path).unwrap().contains(&literal))
            .map(|path| {
                path.strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(homes, [home], "{domain}");
    }
}
