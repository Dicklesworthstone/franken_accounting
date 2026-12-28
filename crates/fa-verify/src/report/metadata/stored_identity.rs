//! Which vertex stores a control entry.
//!
//! Most entries are stored at an identity derived from the book, the
//! principal and the idempotency key. Some controls are stored at an identity
//! derived from what they record instead, so the kernel finds them with one
//! point read and a second one conflicts: a capability's issue and revocation,
//! a principal's metadata and key generations, the two policy chains, the bank
//! self-confirmation setting, a sweep cursor, a cancellation and a legal
//! hold's release. A lineage rebuilt with the wrong rule names a vertex that
//! does not exist, and honest evidence then reads as altered.
//!
//! The formulas are written here from the plan, not shared with the kernel.
//! `registries/object_schemas/entry.toml` lists them as `[[stored_identity]]`
//! rows, and `registry-check` compares those rows with the kernel's writers
//! and with this file.
//!
//! A control with no rule here is refused by name as `supported_report`.
//! It is never given the default identity, and never reported as verified.

use super::super::{ReportError, failed, text};
use super::framed_identity;
use crate::codec::Reader;
use crate::envelope::LeafEnvelope;
use crate::principal_keys::framed;

const POLICY_CONTROL: u16 = 18;
const SWEEP_CONTROL: u16 = 20;
const SCHEDULE_CONTROL: u16 = 21;
const HOLD_CONTROL: u16 = 24;

/// `EntryOrigin::Control` and the two kinds whose cancellations differ.
const ORIGIN_CONTROL: u8 = 3;
const SCHEDULE_CANCEL: u16 = 5;
const RECURRING_SCHEDULE: u16 = 18;

/// The authenticated parts of a control entry its identity can depend on.
pub(super) struct ControlSource<'a> {
    /// The proposal from its `ControlPayload` tag, or none without a control.
    pub payload: Option<&'a [u8]>,
    /// The proposal from its `EntryOrigin` tag.
    pub origin: &'a [u8],
    /// Extension 4: a legal hold's scope.
    pub hold_scope: Option<&'a [u8]>,
    /// The slot of a principal or policy generation, already decoded and
    /// bound to this book by the caller.
    pub generation_slot: Option<u128>,
}

/// `BLAKE3(domain ‖ part ‖ …)`, low 16 bytes. The parts have fixed widths, so
/// they carry no lengths; [`framed_identity`] is the length-framed form.
fn slot(domain: &[u8], parts: &[&[u8]]) -> u128 {
    let digest = crate::blake3::hash_parts(domain, parts);
    let mut low = [0; 16];
    low.copy_from_slice(&digest[..16]);
    u128::from_le_bytes(low)
}

pub(super) fn external_evidence_policy(book: &[u8; 16], generation: u32) -> u128 {
    slot(
        b"fa:vid:external-evidence-policy:v1",
        &[book, &generation.to_le_bytes()],
    )
}

pub(super) fn witness_policy(book: &[u8; 16], generation: u32) -> u128 {
    slot(
        b"fa:vid:witness-policy:v1",
        &[book, &generation.to_le_bytes()],
    )
}

/// The slot of a book's bank self-confirmation setting (`SchemaChange` kind
/// 35), from its canonical `fa:bank-self-confirmation:v1` body.
pub(super) fn bank_self_confirmation(book: &[u8; 16], body: &[u8]) -> Result<u128, ReportError> {
    let mut r = Reader::new(body);
    if &r.fixed::<28>("bank_self_confirmation.format")? != b"fa:bank-self-confirmation:v1" {
        return Err(failed(
            "schema_history",
            "unknown bank self-confirmation setting",
        ));
    }
    let generation = r.u32("bank_self_confirmation.generation")?;
    r.present("bank_self_confirmation.allowed")?;
    let reason = text(&mut r, 1024, "bank_self_confirmation.reason")?;
    r.finish("bank self-confirmation setting")?;
    if generation >= 64 || reason.trim().is_empty() {
        return Err(failed(
            "schema_history",
            "a bank self-confirmation setting has no reason or exceeds its bound",
        ));
    }
    Ok(slot(
        b"fa:vid:bank-self-confirmation:v1",
        &[book, &generation.to_le_bytes()],
    ))
}

/// One journaled generation of a principal's metadata.
pub(crate) struct PrincipalGeneration {
    pub principal: u128,
    /// 1 human, 2 service, 3 agent.
    pub kind: u8,
    pub generation: u32,
    /// The vertex that stores the control entry.
    pub(super) slot: u128,
}

/// A principal-metadata generation (`SchemaChange` kind 29), from its
/// canonical `fa:principal:v1` body.
pub(crate) fn principal_metadata(
    envelope: &LeafEnvelope,
    body: &[u8],
    origin: &[u8],
) -> Result<PrincipalGeneration, ReportError> {
    let malformed = |why: &str| {
        failed(
            "schema_history",
            format!(
                "principal metadata recorded at sequence {}: {why}",
                envelope.commit_seq
            ),
        )
    };
    let mut r = Reader::new(body);
    if r.u16("principal.version")? != 1 {
        return Err(malformed("unsupported record version"));
    }
    let book = r.fixed::<16>("principal.book_id")?;
    let principal = r.u128("principal.vid")?;
    let kind = r.u8("principal.kind")?;
    if !(1..=3).contains(&kind) {
        return Err(malformed("unknown principal kind"));
    }
    text(&mut r, 256, "principal.display_name")?;
    for (field, max) in [
        ("principal.program", 256),
        ("principal.model_family", 128),
        ("principal.parent_session", 256),
    ] {
        if r.present(field)? {
            text(&mut r, max, field)?;
        }
    }
    let generation = r.u32("principal.generation")?;
    r.finish("principal metadata")?;
    if generation >= 64 {
        return Err(malformed("generation exceeds 63"));
    }
    let mut origin = Reader::new(origin);
    if book != envelope.book_id
        || origin.u8("origin.tag")? != ORIGIN_CONTROL
        || origin.u16("origin.control_kind")? != 3
        || origin.fixed::<32>("origin.spec_body_digest")? != framed(b"fa:principal:v1", &[body])
    {
        return Err(malformed("unrelated book or control origin"));
    }
    Ok(PrincipalGeneration {
        principal,
        kind,
        generation,
        slot: slot(
            b"fa:vid:principal-gen:v1",
            &[&book, &principal.to_le_bytes(), &generation.to_le_bytes()],
        ),
    })
}

/// The derived identity of a control entry, or `None` for one stored at its
/// idempotency key's identity.
pub(super) fn control_identity(
    envelope: &LeafEnvelope,
    source: &ControlSource<'_>,
) -> Result<Option<u128>, ReportError> {
    let class = match envelope.class {
        POLICY_CONTROL => "PolicyControl",
        SWEEP_CONTROL => "SweepControl",
        SCHEDULE_CONTROL => "ScheduleControl",
        HOLD_CONTROL => "HoldControl",
        // Every other class stores its controls at the key's identity, or
        // the caller has its rule.
        _ => return Ok(None),
    };
    let unsupported = |what: String| {
        failed(
            "supported_report",
            format!(
                "this verifier has no identity rule for the {class} entry recorded at sequence {} ({what}), so it cannot check this entry. That does not show that the entry was altered",
                envelope.commit_seq
            ),
        )
    };
    let Some(payload) = source.payload else {
        return Err(unsupported("no control payload".into()));
    };
    let mut r = Reader::new(payload);
    let tag = r.u8("control.tag")?;
    match (envelope.class, tag) {
        // PolicyActivation and LifecycleTransition: rules, retention,
        // statement definitions, cash policies and recurring schedules.
        (POLICY_CONTROL, 2 | 3) | (SCHEDULE_CONTROL, 3) => Ok(None),
        (POLICY_CONTROL, 1) => {
            let kind = r.u16("control.kind")?;
            source
                .generation_slot
                .map(Some)
                .ok_or_else(|| unsupported(format!("SchemaChange kind {kind}")))
        }
        (POLICY_CONTROL, 7) => {
            let commitment = r.fixed::<32>("control.commitment")?;
            let domain: &[u8] = match r.u8("control.kind")? {
                0 => b"fa:vid:capability-issuance:v1",
                1 => b"fa:vid:capability-revocation:v1",
                kind => return Err(unsupported(format!("CapabilityEvent kind {kind}"))),
            };
            Ok(Some(slot(domain, &[&envelope.book_id, &commitment])))
        }
        (SWEEP_CONTROL, 5) => {
            let kind = r.u8("control.sweep_kind")?;
            let last = r.u128("control.last_pending_vid")?;
            let tick = r.u128("control.tick_ref")?;
            let domain: &[u8] = match kind {
                1 => b"fa:vid:sweep-cursor:v1",
                2 => b"fa:vid:schedule-cursor:v1",
                kind => return Err(unsupported(format!("SweepCursor kind {kind}"))),
            };
            Ok(Some(slot(
                domain,
                &[&tick.to_le_bytes(), &last.to_le_bytes()],
            )))
        }
        (SCHEDULE_CONTROL, 6) => {
            let schedule = r.u128("control.schedule_ref")?.to_le_bytes();
            let mut origin = Reader::new(source.origin);
            let kind = if origin.u8("origin.tag")? == ORIGIN_CONTROL {
                origin.u16("origin.control_kind")?
            } else {
                0
            };
            match kind {
                SCHEDULE_CANCEL => Ok(Some(slot(b"fa:vid:schedule-cancel:v1", &[&schedule]))),
                RECURRING_SCHEDULE => Ok(Some(framed_identity(
                    b"fa:vid:recurring-cancel:v1",
                    &[&schedule],
                ))),
                kind => Err(unsupported(format!(
                    "ScheduleCancelled with control kind {kind}"
                ))),
            }
        }
        (HOLD_CONTROL, 8) => {
            let scope_digest = r.fixed::<32>("control.scope_digest")?;
            r.fixed::<32>("control.authority_oid")?;
            match r.u8("control.kind")? {
                0 => Ok(None),
                1 => {
                    let scope = source.hold_scope.ok_or_else(|| {
                        failed(
                            "entry_identity",
                            format!(
                                "the legal-hold release recorded at sequence {} names no hold",
                                envelope.commit_seq
                            ),
                        )
                    })?;
                    let mut s = Reader::new(scope);
                    let kind = s.u8("legal_hold.kind")?;
                    let hold = s.u128("legal_hold.hold")?;
                    s.finish("legal hold release scope")?;
                    if kind != 1 || framed(b"fa:legal-hold-scope:v1", &[scope]) != scope_digest {
                        return Err(failed(
                            "entry_identity",
                            format!(
                                "the legal-hold release recorded at sequence {} does not match its scope",
                                envelope.commit_seq
                            ),
                        ));
                    }
                    Ok(Some(framed_identity(
                        b"fa:vid:legal-hold-release:v1",
                        &[&envelope.book_id, &hold.to_le_bytes()],
                    )))
                }
                kind => Err(unsupported(format!("HoldEvent kind {kind}"))),
            }
        }
        (_, tag) => Err(unsupported(format!("control payload {tag}"))),
    }
}
