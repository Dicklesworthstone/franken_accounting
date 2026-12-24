//! Control-record payloads and document intake sources for
//! [`super::EntryPayload`] (`fa-r8zg.5`).

use fa_time::DateDay;
use fgdb_types::VId;

use crate::canon::{DecodeError, Reader, Writer, strictly_ascending};
use crate::ids::{Oid, PeriodRef, TypedRef};
use crate::limits::*;

use super::wire::{EntryError, decode_day, decode_oid, encode_day, encode_oid, invalid};

/// Where a document entered the book (plan §9.3 `ImportReceipt.source`).
/// The kinds and connectors a book accepts are `registries/intake_sources.toml`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IntakeSource {
    /// A principal uploaded the bytes.
    Upload { principal: VId },
    /// A registered connector fetched them.
    Connector { name: String, version: String },
    /// They arrived by e-mail.
    Email { message_id: String },
    /// A registered scanning device captured them.
    Scan { device: String },
}

impl IntakeSource {
    /// The registered kind name (`intake_sources.toml [[kind]]`).
    #[must_use]
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Upload { .. } => "Upload",
            Self::Connector { .. } => "Connector",
            Self::Email { .. } => "Email",
            Self::Scan { .. } => "Scan",
        }
    }

    /// Every text field is 1..=`max_intake_text_bytes` bytes.
    #[must_use]
    pub fn within_bounds(&self) -> bool {
        let ok = |s: &str| !s.is_empty() && s.len() <= MAX_INTAKE_TEXT_BYTES;
        match self {
            Self::Upload { .. } => true,
            Self::Connector { name, version } => ok(name) && ok(version),
            Self::Email { message_id } => ok(message_id),
            Self::Scan { device } => ok(device),
        }
    }

    pub fn encode(&self, w: &mut Writer) {
        match self {
            Self::Upload { principal } => {
                w.u8(1).u128(principal.0);
            }
            Self::Connector { name, version } => {
                w.u8(2).str(name).str(version);
            }
            Self::Email { message_id } => {
                w.u8(3).str(message_id);
            }
            Self::Scan { device } => {
                w.u8(4).str(device);
            }
        }
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let text = |r: &mut Reader<'_>, what| -> Result<String, DecodeError> {
            Ok(r.str(MAX_INTAKE_TEXT_BYTES, what)?.to_string())
        };
        Ok(match r.u8("intake.tag")? {
            1 => Self::Upload {
                principal: VId(r.u128("intake.principal")?),
            },
            2 => Self::Connector {
                name: text(r, "intake.name")?,
                version: text(r, "intake.version")?,
            },
            3 => Self::Email {
                message_id: text(r, "intake.message_id")?,
            },
            4 => Self::Scan {
                device: text(r, "intake.device")?,
            },
            t => return Err(r.bad_tag("intake.tag", t)),
        })
    }
}

/// Control records carry no legs; the payload says what changed (Appendix A).
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlPayload {
    PeriodTransition {
        period_ref: PeriodRef,
        from: u8,
        to: u8,
        reason_code: u16,
        case_ref: Option<VId>,
    },
    SchemaChange {
        kind: u16,
        canonical_bytes: Vec<u8>,
    },
    PolicyActivation {
        policy_oid: Oid,
        effective_from: DateDay,
        effective_to: DateDay,
    },
    LifecycleTransition {
        object_ref: VId,
        from: u8,
        to: u8,
        proof_refs: Vec<TypedRef>,
        reason_code: u16,
    },
    TimeTick {
        observed_utc_ns: u64,
        /// 0 DaemonClock, 1 AuthorityDocument, 2 SubstrateMarker, 3
        /// CommandClock, 4 ConfirmedClock (plan §7.1a). A book's kernel
        /// admits 0, 3 and 4.
        source: u8,
        monotonic_ok: bool,
    },
    SweepCursor {
        sweep_kind: u8,
        last_pending_vid: VId,
        tick_ref: VId,
    },
    ScheduleCancelled {
        schedule_ref: VId,
        cause_ref: VId,
    },
    CapabilityEvent {
        commitment: [u8; 32],
        kind: u8,
        caveats_digest: [u8; 32],
    },
    HoldEvent {
        scope_digest: [u8; 32],
        authority_oid: Oid,
        kind: u8,
    },
    ErasureCut {
        subject_ref: VId,
        field_digests: Vec<[u8; 32]>,
    },
    MigrationControl {
        run_ref: VId,
        kind: u8,
        tie_out_digest: [u8; 32],
    },
    /// The control payload of a `Resolution(Voids | Expires)`: the release of
    /// a Pending's reservations. Target and disposition ride in `pending`
    /// (plan §5.4). Tag 11; never valid on a control class.
    ReservationRelease,
    /// An import run's receipt (plan §9.3; class `ImportControl`, tag 13):
    /// what came in, from where, how much, and the Merkle root over the
    /// run's distinct document oids. `receipt_hash` is what the external
    /// party keeps.
    ImportRun {
        source: IntakeSource,
        document_count: u32,
        byte_count: u64,
        oids_root: [u8; 32],
        receipt_hash: [u8; 32],
    },
}

impl ControlPayload {
    /// Every registered wire discriminant: `(wire_tag, variant_name)`.
    /// Cross-checked against `registries/entry_classes.toml` `[[control_payload]]`
    /// by `code_control_kinds_match_registry` (`fa-0hs4.18`).
    pub const ALL_VARIANTS: &'static [(u8, &'static str)] = &[
        (0, "PeriodTransition"),
        (1, "SchemaChange"),
        (2, "PolicyActivation"),
        (3, "LifecycleTransition"),
        (4, "TimeTick"),
        (5, "SweepCursor"),
        (6, "ScheduleCancelled"),
        (7, "CapabilityEvent"),
        (8, "HoldEvent"),
        (9, "ErasureCut"),
        (10, "MigrationControl"),
        (11, "ReservationRelease"),
        (13, "ImportRun"),
    ];

    /// Canonical wire discriminant tag of this control payload.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::PeriodTransition { .. } => 0,
            Self::SchemaChange { .. } => 1,
            Self::PolicyActivation { .. } => 2,
            Self::LifecycleTransition { .. } => 3,
            Self::TimeTick { .. } => 4,
            Self::SweepCursor { .. } => 5,
            Self::ScheduleCancelled { .. } => 6,
            Self::CapabilityEvent { .. } => 7,
            Self::HoldEvent { .. } => 8,
            Self::ErasureCut { .. } => 9,
            Self::MigrationControl { .. } => 10,
            Self::ReservationRelease => 11,
            Self::ImportRun { .. } => 13,
        }
    }

    /// Canonical variant name matching `registries/entry_classes.toml` `[[control_payload]]`.
    #[must_use]
    pub const fn variant_name(&self) -> &'static str {
        match self {
            Self::PeriodTransition { .. } => "PeriodTransition",
            Self::SchemaChange { .. } => "SchemaChange",
            Self::PolicyActivation { .. } => "PolicyActivation",
            Self::LifecycleTransition { .. } => "LifecycleTransition",
            Self::TimeTick { .. } => "TimeTick",
            Self::SweepCursor { .. } => "SweepCursor",
            Self::ScheduleCancelled { .. } => "ScheduleCancelled",
            Self::CapabilityEvent { .. } => "CapabilityEvent",
            Self::HoldEvent { .. } => "HoldEvent",
            Self::ErasureCut { .. } => "ErasureCut",
            Self::MigrationControl { .. } => "MigrationControl",
            Self::ReservationRelease => "ReservationRelease",
            Self::ImportRun { .. } => "ImportRun",
        }
    }

    /// Registered scope of this control payload (plan §7.1, `registries/entry_classes.toml`).
    #[must_use]
    pub const fn scope(&self) -> fa_registry::ControlScope {
        match self {
            Self::PeriodTransition { .. } => fa_registry::ControlScope::Period,
            Self::ReservationRelease => fa_registry::ControlScope::DispositionDependent,
            Self::SchemaChange { .. }
            | Self::PolicyActivation { .. }
            | Self::LifecycleTransition { .. }
            | Self::TimeTick { .. }
            | Self::SweepCursor { .. }
            | Self::ScheduleCancelled { .. }
            | Self::CapabilityEvent { .. }
            | Self::HoldEvent { .. }
            | Self::ErasureCut { .. }
            | Self::MigrationControl { .. }
            | Self::ImportRun { .. } => fa_registry::ControlScope::Book,
        }
    }

    /// Whether this control payload discriminant is supported for publication by
    /// the current kernel (`ErasureCut` is a registered absence under R-ERASE).
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        !matches!(self, Self::ErasureCut { .. })
    }

    pub(super) fn encode(&self, w: &mut Writer) {
        match self {
            Self::PeriodTransition {
                period_ref,
                from,
                to,
                reason_code,
                case_ref,
            } => {
                w.u8(0);
                period_ref.encode(w);
                w.u8(*from)
                    .u8(*to)
                    .u16(*reason_code)
                    .opt(case_ref.as_ref(), |w, v| {
                        w.u128(v.0);
                    });
            }
            Self::SchemaChange {
                kind,
                canonical_bytes,
            } => {
                w.u8(1).u16(*kind).bytes(canonical_bytes);
            }
            Self::PolicyActivation {
                policy_oid,
                effective_from,
                effective_to,
            } => {
                w.u8(2);
                encode_oid(w, policy_oid);
                encode_day(w, effective_from);
                encode_day(w, effective_to);
            }
            Self::LifecycleTransition {
                object_ref,
                from,
                to,
                proof_refs,
                reason_code,
            } => {
                w.u8(3)
                    .u128(object_ref.0)
                    .u8(*from)
                    .u8(*to)
                    .list(proof_refs, |w, p| p.encode(w))
                    .u16(*reason_code);
            }
            Self::TimeTick {
                observed_utc_ns,
                source,
                monotonic_ok,
            } => {
                w.u8(4)
                    .u64(*observed_utc_ns)
                    .u8(*source)
                    .bool(*monotonic_ok);
            }
            Self::SweepCursor {
                sweep_kind,
                last_pending_vid,
                tick_ref,
            } => {
                w.u8(5)
                    .u8(*sweep_kind)
                    .u128(last_pending_vid.0)
                    .u128(tick_ref.0);
            }
            Self::ScheduleCancelled {
                schedule_ref,
                cause_ref,
            } => {
                w.u8(6).u128(schedule_ref.0).u128(cause_ref.0);
            }
            Self::CapabilityEvent {
                commitment,
                kind,
                caveats_digest,
            } => {
                w.u8(7).fixed(commitment).u8(*kind).fixed(caveats_digest);
            }
            Self::HoldEvent {
                scope_digest,
                authority_oid,
                kind,
            } => {
                w.u8(8).fixed(scope_digest);
                encode_oid(w, authority_oid);
                w.u8(*kind);
            }
            Self::ErasureCut {
                subject_ref,
                field_digests,
            } => {
                w.u8(9).u128(subject_ref.0).list(field_digests, |w, d| {
                    w.fixed(d);
                });
            }
            Self::MigrationControl {
                run_ref,
                kind,
                tie_out_digest,
            } => {
                w.u8(10).u128(run_ref.0).u8(*kind).fixed(tie_out_digest);
            }
            Self::ReservationRelease => {
                w.u8(11);
            }
            Self::ImportRun {
                source,
                document_count,
                byte_count,
                oids_root,
                receipt_hash,
            } => {
                w.u8(13);
                source.encode(w);
                w.u32(*document_count)
                    .u64(*byte_count)
                    .fixed(oids_root)
                    .fixed(receipt_hash);
            }
        }
    }

    pub(super) fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match r.u8("control.tag")? {
            0 => Self::PeriodTransition {
                period_ref: PeriodRef::decode(r)?,
                from: r.u8("control.from")?,
                to: r.u8("control.to")?,
                reason_code: r.u16("control.reason_code")?,
                case_ref: r.opt("control.case_ref", |r| r.u128("control.case_ref").map(VId))?,
            },
            1 => Self::SchemaChange {
                kind: r.u16("control.kind")?,
                canonical_bytes: r
                    .bytes(MAX_SCHEMA_CHANGE_BYTES, "control.canonical_bytes")?
                    .to_vec(),
            },
            2 => Self::PolicyActivation {
                policy_oid: decode_oid(r, "control.policy_oid")?,
                effective_from: decode_day(r, "control.effective_from")?,
                effective_to: decode_day(r, "control.effective_to")?,
            },
            3 => Self::LifecycleTransition {
                object_ref: VId(r.u128("control.object_ref")?),
                from: r.u8("control.from")?,
                to: r.u8("control.to")?,
                proof_refs: r.list(MAX_PROOF_REFS, "control.proof_refs", TypedRef::decode)?,
                reason_code: r.u16("control.reason_code")?,
            },
            4 => Self::TimeTick {
                observed_utc_ns: r.u64("control.observed_utc_ns")?,
                source: r.u8("control.source")?,
                monotonic_ok: r.bool("control.monotonic_ok")?,
            },
            5 => Self::SweepCursor {
                sweep_kind: r.u8("control.sweep_kind")?,
                last_pending_vid: VId(r.u128("control.last_pending_vid")?),
                tick_ref: VId(r.u128("control.tick_ref")?),
            },
            6 => Self::ScheduleCancelled {
                schedule_ref: VId(r.u128("control.schedule_ref")?),
                cause_ref: VId(r.u128("control.cause_ref")?),
            },
            7 => Self::CapabilityEvent {
                commitment: r.fixed("control.commitment")?,
                kind: r.u8("control.kind")?,
                caveats_digest: r.fixed("control.caveats_digest")?,
            },
            8 => Self::HoldEvent {
                scope_digest: r.fixed("control.scope_digest")?,
                authority_oid: decode_oid(r, "control.authority_oid")?,
                kind: r.u8("control.kind")?,
            },
            9 => {
                let subject_ref = VId(r.u128("control.subject_ref")?);
                let field_digests = r.list(MAX_FIELD_DIGESTS, "control.field_digests", |r| {
                    r.fixed("control.field_digest")
                })?;
                if !strictly_ascending(&field_digests, |d| *d) {
                    return Err(r.unsorted("control.field_digests"));
                }
                Self::ErasureCut {
                    subject_ref,
                    field_digests,
                }
            }
            10 => Self::MigrationControl {
                run_ref: VId(r.u128("control.run_ref")?),
                kind: r.u8("control.kind")?,
                tie_out_digest: r.fixed("control.tie_out_digest")?,
            },
            11 => Self::ReservationRelease,
            13 => Self::ImportRun {
                source: IntakeSource::decode(r)?,
                document_count: r.u32("control.document_count")?,
                byte_count: r.u64("control.byte_count")?,
                oids_root: r.fixed("control.oids_root")?,
                receipt_hash: r.fixed("control.receipt_hash")?,
            },
            t => return Err(r.bad_tag("control.tag", t)),
        })
    }

    pub(super) fn validate(&self) -> Result<(), EntryError> {
        match self {
            Self::PeriodTransition { period_ref, .. } if !period_ref.within_bounds() => Err(
                invalid("control.period_ref", "exceeds max_period_ref_bytes"),
            ),
            Self::SchemaChange {
                canonical_bytes, ..
            } if canonical_bytes.len() > MAX_SCHEMA_CHANGE_BYTES => Err(invalid(
                "control.canonical_bytes",
                "exceeds max_schema_change_bytes",
            )),
            Self::LifecycleTransition { proof_refs, .. } if proof_refs.len() > MAX_PROOF_REFS => {
                Err(invalid("control.proof_refs", "exceeds max_proof_refs"))
            }
            Self::TimeTick {
                observed_utc_ns,
                source,
                monotonic_ok,
            } if *source > 4
                || (*source == 4 && !*monotonic_ok)
                || *observed_utc_ns > MAX_TICK_UTC_NS =>
            {
                Err(invalid(
                    "control.time_tick",
                    "source must be 0..=4 (4 only with monotonic_ok) and observed_utc_ns within max_tick_utc_ns",
                ))
            }
            Self::ImportRun {
                source,
                document_count,
                ..
            } if !source.within_bounds() || *document_count == 0 => Err(invalid(
                "control.import_run",
                "an import run names a bounded source and at least one document",
            )),
            Self::ErasureCut { field_digests, .. }
                if field_digests.len() > MAX_FIELD_DIGESTS
                    || !strictly_ascending(field_digests, |d| *d) =>
            {
                Err(invalid(
                    "control.field_digests",
                    "must be strictly ascending and within max_field_digests",
                ))
            }
            _ => Ok(()),
        }
    }
}
