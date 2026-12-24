use super::*;
use crate::erasable::{EraseError, SealKey};
use crate::ids::TypedRef;
use fa_money::{Amount, UnitId};

const KEY: SealKey = SealKey([7; 32]);
const USD: UnitId = UnitId(1);

fn desc(s: &str) -> Erasable<String> {
    Erasable::seal(&s.to_string(), None, &KEY, [1; 32], [2; 24])
}

fn proposal(legs: Vec<LegPayload>) -> EntryPayload {
    let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
    EntryPayload {
        schema_minor: SCHEMA_MINOR,
        book_id: Id128([9; 16]),
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: DateDay(20_000),
        document_date: Some(DateDay(19_999)),
        description: desc("Office rent, March"),
        effective_period: None,
        legs,
        control: None,
        unit_totals,
        base_totals: None,
        idempotency_key: b"inv-1001".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        principal_ref: VId(77),
        session_ref: Some(VId(78)),
        evidence: vec![EvidenceRef {
            document_oid: Oid([3; 32]),
            doc_commit: [4; 32],
            role: 1,
        }],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: vec![Tag {
            key: "cost_center".into(),
            value: Erasable::seal(&TagValue::Text("HQ".into()), None, &KEY, [5; 32], [6; 24]),
        }],
    }
}

fn two_legs() -> Vec<LegPayload> {
    vec![
        LegPayload::simple(Side::Debit, VId(1), Amount::new(USD, 120_000)),
        LegPayload::simple(Side::Credit, VId(2), Amount::new(USD, 120_000)),
    ]
}

fn application_proposal() -> EntryPayload {
    let mut value = proposal(vec![
        LegPayload::simple(Side::Debit, VId(1), Amount::new(USD, 9_900)),
        LegPayload::simple(Side::Credit, VId(2), Amount::new(USD, 10_000)),
        LegPayload::simple(Side::Debit, VId(3), Amount::new(USD, 100)),
    ]);
    value.schema_minor = 0;
    value
        .set_application_terms(&crate::ApplicationTerms {
            direction: crate::ApplicationDirection::Receipt,
            cash_ordinal: 0,
            applying_ordinal: 1,
            differences: vec![crate::ApplicationDifference {
                leg_ordinal: 2,
                kind: crate::ApplicationDifferenceKind::Discount,
            }],
        })
        .unwrap();
    value
}

#[test]
fn application_terms_activate_minor_nine_and_bind_approvals_and_retry_semantics() {
    let original = application_proposal();
    assert_eq!(original.schema_minor, APPLICATION_TERMS_SCHEMA_MINOR);
    let entry = original.clone().seal(vec![], None).unwrap();
    assert_eq!(Entry::decode(&entry.encode().unwrap()).unwrap(), entry);
    let proposal_digest = original.proposal_digest().unwrap();
    let semantic_digest = original.semantic_digest(&KEY).unwrap();
    let terms = original.application_terms().unwrap().unwrap();
    let mut reason = terms.clone();
    reason.differences[0].kind = crate::ApplicationDifferenceKind::Writeoff;
    let mut direction = terms.clone();
    direction.direction = crate::ApplicationDirection::Payment;
    let mut role = terms;
    role.cash_ordinal = 2;
    role.differences[0].leg_ordinal = 0;
    for changed_terms in [reason, direction, role] {
        let mut changed = original.clone();
        changed.set_application_terms(&changed_terms).unwrap();
        assert_ne!(changed.proposal_digest().unwrap(), proposal_digest);
        assert_ne!(changed.semantic_digest(&KEY).unwrap(), semantic_digest);
    }
    let mut legacy = proposal(two_legs());
    legacy.schema_minor = 0;
    assert_eq!(legacy.application_terms().unwrap(), None);
    let legacy_entry = legacy.seal(vec![], None).unwrap();
    assert_eq!(
        Entry::decode(&legacy_entry.encode().unwrap()).unwrap(),
        legacy_entry
    );
}

#[test]
fn application_terms_refuse_old_minor_unsupported_origin_class_and_unbound_legs() {
    let original = application_proposal();
    let mut old_minor = original.clone();
    old_minor.schema_minor = APPLICATION_TERMS_SCHEMA_MINOR - 1;
    let mut other_class = original.clone();
    other_class.class = EntryClass::REPLACEMENT;
    let mut other_origin = original.clone();
    other_origin.origin = EntryOrigin::Rule {
        rule_version_oid: Oid([1; 32]),
        event_ref: VId(2),
        inputs_digest: [3; 32],
    };
    let mut unbound = original.clone();
    unbound.legs.extend(two_legs());
    unbound.unit_totals = EntryPayload::fold_unit_totals(&unbound.legs).unwrap();
    for bad in [old_minor, other_class, other_origin, unbound] {
        assert!(matches!(
            bad.validate_for_write(),
            Err(EntryError::Invalid {
                what: "extensions.application_terms",
                ..
            })
        ));
    }
    // Structural decoding permits exact inherited reversals. The kernel
    // compares every leg and this marker with the witnessed target.
    let mut reversal = original.clone();
    reversal.class = EntryClass::REVERSAL;
    for leg in &mut reversal.legs {
        leg.side = leg.side.flipped();
    }
    reversal.unit_totals = EntryPayload::fold_unit_totals(&reversal.legs).unwrap();
    assert!(reversal.validate_for_write().is_ok());
    let mut adjusting = original;
    adjusting.class = EntryClass::ADJUSTING;
    assert!(adjusting.validate_for_write().is_ok());
}

/// fa-g23 & fa-0hs4.18: the code's control kinds and control payloads match
/// the registry row for row (ids/tags, names, classes, scopes, support flags);
/// reserved ids/tags have no active constant until they land.
#[test]
fn code_control_kinds_match_registry() {
    let classes = fa_registry::EntryClasses::embedded().unwrap();
    let reg = fa_registry::ControlKinds::embedded(&classes).unwrap();
    assert_eq!(reg.rows.len(), ControlKind::ALL.len());
    for row in &reg.rows {
        let k = ControlKind::from_id(row.id).expect("kind in code");
        assert_eq!(k.name(), row.name, "{}", row.id);
        assert_eq!(
            k.class().and_then(EntryClass::name),
            Some(row.class.as_str()),
            "{}",
            row.name
        );
        assert_eq!(k.scope(), row.scope, "{}", row.name);
    }
    for r in &reg.reserved {
        assert_eq!(ControlKind::from_id(r.id), None, "{} is reserved", r.name);
    }

    let payloads = fa_registry::ControlPayloads::embedded(&classes).unwrap();
    let registry_variants: Vec<(u8, &str)> = payloads
        .rows
        .iter()
        .map(|r| (r.tag, r.name.as_str()))
        .collect();
    assert_eq!(registry_variants.as_slice(), ControlPayload::ALL_VARIANTS);

    let samples: Vec<ControlPayload> = vec![
        ControlPayload::PeriodTransition {
            period_ref: PeriodRef {
                calendar: "FY".into(),
                code: "2026-01".into(),
            },
            from: 0,
            to: 1,
            reason_code: 0,
            case_ref: None,
        },
        ControlPayload::SchemaChange {
            kind: 1,
            canonical_bytes: Vec::new(),
        },
        ControlPayload::PolicyActivation {
            policy_oid: Oid([1; 32]),
            effective_from: DateDay(1),
            effective_to: DateDay(2),
        },
        ControlPayload::LifecycleTransition {
            object_ref: VId(1),
            from: 0,
            to: 1,
            proof_refs: Vec::new(),
            reason_code: 0,
        },
        ControlPayload::TimeTick {
            observed_utc_ns: 1,
            source: 0,
            monotonic_ok: true,
        },
        ControlPayload::SweepCursor {
            sweep_kind: 1,
            last_pending_vid: VId(1),
            tick_ref: VId(2),
        },
        ControlPayload::ScheduleCancelled {
            schedule_ref: VId(1),
            cause_ref: VId(2),
        },
        ControlPayload::CapabilityEvent {
            commitment: [1; 32],
            kind: 0,
            caveats_digest: [2; 32],
        },
        ControlPayload::HoldEvent {
            scope_digest: [1; 32],
            authority_oid: Oid([2; 32]),
            kind: 0,
        },
        ControlPayload::ErasureCut {
            subject_ref: VId(1),
            field_digests: Vec::new(),
        },
        ControlPayload::MigrationControl {
            run_ref: VId(1),
            kind: 0,
            tie_out_digest: [0; 32],
        },
        ControlPayload::ReservationRelease,
        ControlPayload::ImportRun {
            source: IntakeSource::Upload { principal: VId(1) },
            document_count: 1,
            byte_count: 1,
            oids_root: [0; 32],
            receipt_hash: [0; 32],
        },
    ];
    assert_eq!(samples.len(), payloads.rows.len());
    for (sample, row) in samples.iter().zip(&payloads.rows) {
        assert_eq!(sample.tag(), row.tag, "{}", row.name);
        assert_eq!(sample.variant_name(), row.name, "{}", row.name);
        assert_eq!(sample.scope(), row.scope, "{}", row.name);
        assert_eq!(sample.is_supported(), row.supported, "{}", row.name);
    }
    for reserved in &payloads.reserved {
        assert!(
            ControlPayload::ALL_VARIANTS
                .iter()
                .all(|(tag, _)| *tag != reserved.tag),
            "reserved tag {} must not be an active variant",
            reserved.tag
        );
    }
}

/// fa-g23: an origin naming an unregistered kind does not decode; a
/// registered one round-trips as its id.
#[test]
fn an_unregistered_control_kind_is_unencodable() {
    let origin = |id: u16| {
        let mut w = Writer::new();
        w.u8(3).u16(id).fixed(&[5; 32]);
        w.finish().unwrap()
    };
    for (kind, name, _) in ControlKind::ALL {
        let bytes = origin(kind.id());
        let back = EntryOrigin::decode(&mut Reader::new(&bytes)).expect(name);
        assert_eq!(
            back,
            EntryOrigin::Control {
                control_kind: *kind,
                spec_body_digest: [5; 32]
            }
        );
    }
    // The negative probes stay beyond every registered control kind, so
    // registering the next kind does not turn one into a valid id.
    let beyond = ControlKind::ALL
        .iter()
        .map(|(kind, _, _)| kind.id())
        .max()
        .unwrap()
        + 1;
    for id in [0, beyond, beyond + 1, u16::MAX] {
        assert!(
            EntryOrigin::decode(&mut Reader::new(&origin(id))).is_err(),
            "control_kind {id}"
        );
    }
}

/// fa-g23, the kernel's staging cross-check: every registered kind stages
/// a record of its own class and is refused on every other control class
/// and on a posting class.
#[test]
fn a_control_record_stages_only_under_its_registered_kind() {
    let record = |class: EntryClass, kind: ControlKind, legs: Vec<LegPayload>| {
        let mut p = proposal(legs);
        p.class = class;
        if class.is_control() {
            p.control = Some(ControlPayload::TimeTick {
                observed_utc_ns: 1,
                source: 0,
                monotonic_ok: true,
            });
            p.evidence = Vec::new();
        }
        p.origin = EntryOrigin::Control {
            control_kind: kind,
            spec_body_digest: [5; 32],
        };
        p.seal(vec![], None).unwrap()
    };
    let classes: Vec<EntryClass> = EntryClass::ALL
        .iter()
        .filter(|(_, _, control)| *control)
        .map(|(t, _, _)| EntryClass(*t))
        .collect();
    for (kind, name, own) in ControlKind::ALL {
        assert!(
            crate::mirrors::entry_mirrors(&record(*own, *kind, Vec::new())).is_ok(),
            "{name} stages on its own class"
        );
        for class in classes.iter().filter(|c| *c != own) {
            assert_eq!(
                crate::mirrors::entry_mirrors(&record(*class, *kind, Vec::new())).unwrap_err(),
                crate::mirrors::MirrorError::ControlKind {
                    class: class.0,
                    kind: kind.id()
                },
                "{name} on {:?}",
                class.name()
            );
        }
        assert!(
            crate::mirrors::entry_mirrors(&record(EntryClass::ORIGINAL, *kind, two_legs()))
                .is_err(),
            "{name} on a posting class"
        );
    }
}

/// The source gate (fa-g23): outside this file no code names a control
/// kind by number. The scanner flags a planted line, then the workspace.
#[test]
fn no_control_kind_is_named_by_number_outside_the_registry_symbols() {
    fn offending(source: &str) -> Vec<String> {
        source
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("//"))
            .filter(|l| {
                ["control_kind:", "ControlKind(", "ControlKind::from_id("]
                    .iter()
                    .any(|pat| {
                        l.match_indices(pat).any(|(i, _)| {
                            l[i + pat.len()..]
                                .trim_start()
                                .starts_with(|c: char| c.is_ascii_digit())
                        })
                    })
            })
            .map(str::to_string)
            .collect()
    }
    assert_eq!(
        offending("let o = EntryOrigin::Control { control_kind: 4, spec_body_digest };"),
        ["let o = EntryOrigin::Control { control_kind: 4, spec_body_digest };"]
    );
    assert_eq!(offending("x = ControlKind::from_id( 7);").len(), 1);
    assert!(offending("control_kind: ControlKind::TIME_TICK,").is_empty());
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut stack = vec![crates];
    let mut found = Vec::new();
    let mut scanned = 0usize;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read crates") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name != "target" && !name.starts_with('.') {
                    stack.push(path);
                }
            } else if path.extension().is_some_and(|e| e == "rs")
                && !path.ends_with("fa-model/src/entry/wire.rs")
                && !path.ends_with("fa-model/src/entry/tests.rs")
            {
                scanned += 1;
                let text = std::fs::read_to_string(&path).expect("read source");
                for line in offending(&text) {
                    found.push(format!("{}: {line}", path.display()));
                }
            }
        }
    }
    assert!(
        scanned > 50,
        "the scan reached the workspace ({scanned} files)"
    );
    assert!(
        found.is_empty(),
        "control kinds named by number: {found:#?}"
    );
}

#[test]
fn code_classes_match_registry() {
    let reg = fa_registry::EntryClasses::embedded().unwrap();
    assert_eq!(reg.rows.len(), EntryClass::ALL.len());
    for row in &reg.rows {
        let c = EntryClass::from_name(&row.name).expect("class in code");
        assert_eq!(c.0, row.tag, "{}", row.name);
        assert_eq!(
            c.is_control(),
            row.kind == fa_registry::ClassKind::Control,
            "{}",
            row.name
        );
        assert_eq!(
            c.carries_open_items(),
            row.carries_open_items,
            "{}",
            row.name
        );
    }
}

#[test]
fn envelope_round_trips_and_verifies() {
    let entry = proposal(two_legs())
        .seal(vec![], Some(Oid([2; 32])))
        .unwrap();
    let bytes = entry.encode().unwrap();
    let back = Entry::decode(&bytes).unwrap();
    assert_eq!(back, entry);
    assert_eq!(back.encode().unwrap(), bytes);
    assert_eq!(back.plan_certificate, Some(Oid([2; 32])));
    assert_eq!(
        back.proposal.description.open(&KEY, 1024).unwrap(),
        "Office rent, March"
    );
    assert_eq!(
        back.proposal.tags[0].value.open(&KEY, 1024).unwrap(),
        TagValue::Text("HQ".into())
    );
    assert_eq!(
        back.proposal.unit_totals,
        vec![UnitTotal {
            unit_id: 1,
            debits: 120_000,
            credits: 120_000
        }]
    );
}

#[test]
fn disclosure_comparison_binding_requires_its_registered_minor_and_control_class() {
    let mut record = proposal(Vec::new());
    record.class = EntryClass::CASE_CONTROL;
    record.origin = EntryOrigin::Control {
        control_kind: ControlKind::CASE_TRANSITION,
        spec_body_digest: [5; 32],
    };
    record.control = Some(ControlPayload::LifecycleTransition {
        object_ref: VId(1),
        from: 5,
        to: 6,
        proof_refs: Vec::new(),
        reason_code: 0,
    });
    let mut writer = Writer::new();
    writer
        .u16(2)
        .fixed(&[3; 32])
        .u128(77)
        .u128(99)
        .u64(50)
        .list(&[[4; 32]], |writer, digest| {
            writer.fixed(digest);
        });
    record.extensions = vec![(CASE_DISCLOSURE_EXTENSION, writer.finish().unwrap())];
    record.schema_minor = CASE_DISCLOSURE_SCHEMA_MINOR;
    assert!(record.validate().is_ok());
    let bytes = record
        .clone()
        .seal(Vec::new(), None)
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(Entry::decode(&bytes).unwrap().proposal, record);
    record.schema_minor -= 1;
    assert!(
        record.validate().is_err(),
        "v2 cannot impersonate an older minor"
    );
    record.schema_minor = CASE_DISCLOSURE_SCHEMA_MINOR;
    record.class = EntryClass::POLICY_CONTROL;
    assert!(record.validate().is_err(), "v2 is bound to CaseControl");
}

#[test]
fn asset_charge_marker_is_versioned_class_bound_and_part_of_the_proposal() {
    let basis = crate::AssetChargeBasis {
        schedule: EntryRef {
            vid: VId(41),
            entry_digest: [6; 32],
        },
        through_period: PeriodRef {
            calendar: "monthly".into(),
            code: "FY2026-P03".into(),
        },
        known_at: fgdb_types::CommitSeq(47),
    };
    let mut charge = proposal(two_legs());
    charge.schema_minor = 5;
    charge.class = EntryClass::ADJUSTING;
    charge.set_asset_charge_basis(&basis).unwrap();
    assert_eq!(charge.schema_minor, ASSET_CHARGE_SCHEMA_MINOR);
    assert_eq!(charge.asset_charge_basis().unwrap(), Some(basis.clone()));
    let original_digest = charge.proposal_digest().unwrap();
    let bytes = charge.clone().seal(vec![], None).unwrap().encode().unwrap();
    assert_eq!(Entry::decode(&bytes).unwrap().proposal, charge);

    let mut changed_basis = basis;
    changed_basis.known_at = fgdb_types::CommitSeq(48);
    charge.set_asset_charge_basis(&changed_basis).unwrap();
    assert_eq!(charge.extensions.len(), 1);
    assert_ne!(charge.proposal_digest().unwrap(), original_digest);

    charge.schema_minor = 5;
    assert!(charge.validate().is_err());
    charge.schema_minor = ASSET_CHARGE_SCHEMA_MINOR;
    charge.class = EntryClass::ORIGINAL;
    assert!(charge.validate().is_err());
    charge.class = EntryClass::ADJUSTING;
    charge.extensions[0].1.push(0);
    assert!(charge.validate().is_err());
}

/// fa-syy's negative: one changed leg changes `proposal_digest`, so any
/// approval over the old digest no longer binds.
#[test]
fn changing_one_leg_changes_the_proposal_digest() {
    let a = proposal(two_legs()).proposal_digest().unwrap();
    let mut legs = two_legs();
    legs[0].amount.mantissa += 1;
    legs[1].amount.mantissa += 1;
    let mut p = proposal(legs);
    p.unit_totals = EntryPayload::fold_unit_totals(&p.legs).unwrap();
    assert_ne!(a, p.proposal_digest().unwrap());
}

/// The acyclic construction order: the plan certificate and the approvals
/// change the envelope digest, never the proposal digest they are built
/// from.
#[test]
fn envelope_fields_change_the_entry_digest_but_not_the_proposal_digest() {
    let p = proposal(two_legs());
    let e0 = p.clone().seal(vec![], None).unwrap();
    let e_cert = p.clone().seal(vec![], Some(Oid([2; 32]))).unwrap();
    let e_appr = p
        .seal(
            vec![ApprovalRef {
                approval_vid: VId(500),
                approved_digest: e0.proposal_digest,
            }],
            None,
        )
        .unwrap();
    assert_eq!(e0.proposal_digest, e_cert.proposal_digest);
    assert_eq!(e0.proposal_digest, e_appr.proposal_digest);
    assert_ne!(e0.entry_digest, e_cert.entry_digest);
    assert_ne!(e0.entry_digest, e_appr.entry_digest);
    assert_ne!(e_cert.entry_digest, e_appr.entry_digest);
    assert_eq!(
        Entry::decode(&e_appr.encode().unwrap())
            .unwrap()
            .approvals
            .len(),
        1
    );
}

/// Retry equivalence is plaintext-level: the same description sealed with
/// a different salt changes the proposal digest but not the semantic
/// digest; a different description changes both; a foreign key cannot
/// claim equivalence at all.
#[test]
fn semantic_digest_sees_through_fresh_salts_and_refuses_foreign_keys() {
    let a = proposal(two_legs());
    let mut b = a.clone();
    b.description = Erasable::seal(
        &"Office rent, March".to_string(),
        None,
        &KEY,
        [9; 32],
        [8; 24],
    );
    let mut c = a.clone();
    c.description = Erasable::seal(
        &"Office rent, April".to_string(),
        None,
        &KEY,
        [1; 32],
        [2; 24],
    );
    assert_ne!(a.proposal_digest().unwrap(), b.proposal_digest().unwrap());
    assert_eq!(
        a.semantic_digest(&KEY).unwrap(),
        b.semantic_digest(&KEY).unwrap()
    );
    assert_ne!(
        a.semantic_digest(&KEY).unwrap(),
        c.semantic_digest(&KEY).unwrap()
    );
    assert!(matches!(
        a.semantic_digest(&SealKey([0; 32])).unwrap_err(),
        EntryError::Sealed(EraseError::Sealed)
    ));
    // The transcript is not the wire form: it never equals the proposal digest.
    assert_ne!(
        a.semantic_digest(&KEY).unwrap(),
        a.proposal_digest().unwrap()
    );
}

/// Why a document has no number and why a possible duplicate was allowed are
/// free text: the entry never holds the words in the clear, and a repeated
/// command, which seals them afresh, is still the same request.
#[test]
fn the_reasons_of_a_document_claim_are_sealed_and_compared_by_their_words() {
    let seal = |text: &str, salt: u8| {
        Erasable::seal(&text.to_string(), None, &KEY, [salt; 32], [salt; 24])
    };
    let named = |no_number: &str, allowed: &str, salt: u8| {
        let mut entry = proposal(two_legs());
        entry
            .set_document_claim(&crate::DocumentClaimExtension {
                identity: crate::DocumentIdentity::Unnumbered {
                    kind: crate::DocumentKind::Receipt,
                    legal_entity: None,
                    party: None,
                    reason: seal(no_number, salt),
                },
                action: crate::DocumentPlaceAction::Plain,
                duplicate_reason: Some(seal(allowed, salt + 1)),
            })
            .unwrap();
        entry
    };
    let (lost, second) = ("lost by Ms Keller", "her second taxi that day");
    let entry = named(lost, second, 3);
    let bytes = entry.canonical_bytes().unwrap();
    for words in [lost, second] {
        assert!(
            !bytes.windows(words.len()).any(|at| at == words.as_bytes()),
            "{words}"
        );
    }

    let digest = |entry: &EntryPayload| entry.semantic_digest(&KEY).unwrap();
    let again = named(lost, second, 5);
    assert_ne!(
        entry.proposal_digest().unwrap(),
        again.proposal_digest().unwrap()
    );
    assert_eq!(digest(&entry), digest(&again));
    assert_ne!(digest(&entry), digest(&named("lost", second, 3)));
    assert_ne!(digest(&entry), digest(&named(lost, "a taxi", 3)));
    assert_ne!(digest(&entry), digest(&proposal(two_legs())));
    // The description opens under this key; the claim's reasons must too.
    let mut foreign = entry.clone();
    let mut claim = foreign.document_claim().unwrap().unwrap();
    claim.duplicate_reason = Some(Erasable::seal(
        &second.to_string(),
        None,
        &SealKey([0; 32]),
        [4; 32],
        [4; 24],
    ));
    foreign.set_document_claim(&claim).unwrap();
    assert!(matches!(
        foreign.semantic_digest(&KEY).unwrap_err(),
        EntryError::Sealed(EraseError::Sealed)
    ));
}

#[test]
fn semantic_digest_sees_through_salt_reordered_external_ids_in_same_system() {
    // Find two pairs of salts for ("erp", "INV-1") and ("erp", "INV-2")
    // whose `field_digest` ordering reverses, proving wire-order swaps
    // across retries still produce the same semantic digest.
    let seal = |val: &str, salt_byte: u8| {
        Erasable::seal(
            &val.to_string(),
            None,
            &KEY,
            [salt_byte; 32],
            [salt_byte; 24],
        )
    };
    let mut forward = None;
    let mut reversed = None;
    for s1 in 0u8..=255 {
        let e1 = seal("INV-1", s1);
        let e2 = seal("INV-2", s1.wrapping_add(1));
        if e1.field_digest() < e2.field_digest() && forward.is_none() {
            forward = Some((e1, e2));
        } else if e2.field_digest() < e1.field_digest() && reversed.is_none() {
            reversed = Some((e1, e2));
        }
        if forward.is_some() && reversed.is_some() {
            break;
        }
    }
    let (f1, f2) = forward.expect("found forward digest order");
    let (r1, r2) = reversed.expect("found reversed digest order");
    assert!(f1.field_digest() < f2.field_digest());
    assert!(r2.field_digest() < r1.field_digest());

    let mut p1 = proposal(two_legs());
    p1.external_ids = vec![
        ExternalId {
            system: "erp".into(),
            id: f1,
        },
        ExternalId {
            system: "erp".into(),
            id: f2,
        },
    ];
    let mut p2 = proposal(two_legs());
    p2.external_ids = vec![
        ExternalId {
            system: "erp".into(),
            id: r2,
        },
        ExternalId {
            system: "erp".into(),
            id: r1,
        },
    ];
    p1.validate().unwrap();
    p2.validate().unwrap();
    assert_ne!(p1.proposal_digest().unwrap(), p2.proposal_digest().unwrap());
    assert_eq!(
        p1.semantic_digest(&KEY).unwrap(),
        p2.semantic_digest(&KEY).unwrap()
    );

    // Changing either external id value or subject breaks equivalence.
    let mut p3 = p2.clone();
    p3.external_ids[0].id = seal("INV-3", 7);
    p3.external_ids
        .sort_by(|a, b| (&a.system, a.id.field_digest()).cmp(&(&b.system, b.id.field_digest())));
    assert_ne!(
        p1.semantic_digest(&KEY).unwrap(),
        p3.semantic_digest(&KEY).unwrap()
    );
}

#[test]
fn tampered_bytes_are_refused() {
    let entry = proposal(two_legs())
        .seal(vec![], Some(Oid([2; 32])))
        .unwrap();
    let bytes = entry.encode().unwrap();
    for i in 0..bytes.len() - 64 {
        let mut t = bytes.clone();
        t[i] ^= 0x01;
        assert!(
            Entry::decode(&t).is_err(),
            "byte {i} flipped and still decoded"
        );
    }
    let mut t = bytes.clone();
    let n = t.len();
    t[n - 1] ^= 1;
    assert_eq!(
        Entry::decode(&t).unwrap_err(),
        EntryError::DigestMismatch {
            which: "entry_digest"
        }
    );
    let mut t = bytes;
    t.push(0);
    assert!(matches!(
        Entry::decode(&t).unwrap_err(),
        EntryError::Decode(_)
    ));
}

#[test]
fn structural_rules_are_enforced() {
    let one_leg = proposal(vec![LegPayload::simple(
        Side::Debit,
        VId(1),
        Amount::new(USD, 5),
    )]);
    assert_eq!(
        one_leg.validate().unwrap_err(),
        EntryError::Invalid {
            what: "legs",
            why: "a posting class has at least two legs"
        }
    );

    let mut neg = proposal(two_legs());
    neg.legs[0].amount.mantissa = -1;
    neg.unit_totals = vec![];
    assert!(matches!(
        neg.validate().unwrap_err(),
        EntryError::Invalid {
            what: "leg.amount",
            ..
        }
    ));

    // fa-cvg: `Dr 0 / Cr 0` balances but moves nothing; it is refused.
    let mut zero = proposal(two_legs());
    zero.legs[0].amount.mantissa = 0;
    zero.legs[1].amount.mantissa = 0;
    zero.unit_totals = vec![];
    assert!(matches!(
        zero.validate().unwrap_err(),
        EntryError::Invalid {
            what: "leg.amount",
            ..
        }
    ));

    let mut totals = proposal(two_legs());
    totals.unit_totals[0].debits += 1;
    assert_eq!(totals.validate().unwrap_err(), EntryError::TotalsMismatch);

    let mut key = proposal(two_legs());
    key.idempotency_key.clear();
    assert!(matches!(
        key.validate().unwrap_err(),
        EntryError::Invalid {
            what: "idempotency_key",
            ..
        }
    ));

    let mut unregistered = proposal(two_legs());
    unregistered.class = EntryClass(999);
    assert!(matches!(
        unregistered.validate().unwrap_err(),
        EntryError::Invalid { what: "class", .. }
    ));

    let mut control_with_legs = proposal(two_legs());
    control_with_legs.class = EntryClass::PERIOD_CONTROL;
    assert!(matches!(
        control_with_legs.validate().unwrap_err(),
        EntryError::Invalid { what: "legs", .. }
    ));

    let mut unsorted_tags = proposal(two_legs());
    unsorted_tags.tags.push(Tag {
        key: "aaa".into(),
        value: Erasable::seal(&TagValue::Null, None, &KEY, [0; 32], [0; 24]),
    });
    assert!(matches!(
        unsorted_tags.validate().unwrap_err(),
        EntryError::Invalid { what: "tags", .. }
    ));

    let big: Vec<LegPayload> = (0..MAX_LEGS_PER_ENTRY + 1)
        .map(|i| LegPayload::simple(Side::Debit, VId(i as u128), Amount::new(USD, 1)))
        .collect();
    assert!(matches!(
        proposal(big).validate().unwrap_err(),
        EntryError::Invalid { what: "legs", .. }
    ));
    // A tick past max_tick_utc_ns, or from an unregistered source, is
    // refused by its structural rule (fa-psz), not only by the kernel.
    for tick in [
        ControlPayload::TimeTick {
            observed_utc_ns: MAX_TICK_UTC_NS + 1,
            source: 0,
            monotonic_ok: true,
        },
        ControlPayload::TimeTick {
            observed_utc_ns: 1_700_000_000_000_000_000,
            source: 5,
            monotonic_ok: true,
        },
        // A person confirms a corroborated reading or nothing (fa-r8zg.56).
        ControlPayload::TimeTick {
            observed_utc_ns: 1_700_000_000_000_000_000,
            source: 4,
            monotonic_ok: false,
        },
    ] {
        let mut p = proposal(vec![]);
        p.class = EntryClass::PERIOD_CONTROL;
        p.control = Some(tick);
        p.unit_totals = vec![];
        assert_eq!(
            p.validate().unwrap_err(),
            EntryError::Invalid {
                what: "control.time_tick",
                why: "source must be 0..=4 (4 only with monotonic_ok) and observed_utc_ns within max_tick_utc_ns",
            }
        );
    }
}

/// A sealed field longer than its decode bound is refused before
/// encoding: a 1,200-byte description once committed and then read back
/// as Corrupt. The bound itself (1,024 bytes) still validates and
/// round-trips.
#[test]
fn sealed_fields_beyond_their_decode_bound_are_refused() {
    let mut at_bound = proposal(two_legs());
    at_bound.description = desc(&"d".repeat(MAX_DESCRIPTION_BYTES));
    let bytes = at_bound.canonical_bytes().unwrap();
    let mut r = Reader::new(&bytes);
    assert_eq!(EntryPayload::decode_from(&mut r).unwrap(), at_bound);
    r.finish().unwrap();

    let mut long = proposal(two_legs());
    long.description = desc(&"d".repeat(MAX_DESCRIPTION_BYTES + 1));
    assert!(matches!(
        long.validate().unwrap_err(),
        EntryError::Invalid {
            what: "description",
            ..
        }
    ));
    assert!(long.canonical_bytes().is_err());

    let mut memo = proposal(two_legs());
    memo.legs[0].memo = Some(desc(&"m".repeat(MAX_MEMO_BYTES + 1)));
    assert!(matches!(
        memo.validate().unwrap_err(),
        EntryError::Invalid {
            what: "leg.memo",
            ..
        }
    ));

    let mut external = proposal(two_legs());
    external.external_ids.push(ExternalId {
        system: "erp".into(),
        id: desc(&"x".repeat(MAX_EXTERNAL_ID_BYTES + 1)),
    });
    assert!(matches!(
        external.validate().unwrap_err(),
        EntryError::Invalid {
            what: "external_ids.id",
            ..
        }
    ));

    let mut tag = proposal(two_legs());
    tag.tags[0].value = Erasable::seal(
        &TagValue::Text("t".repeat(MAX_TAG_BYTES_VALUE + 1)),
        None,
        &KEY,
        [5; 32],
        [6; 24],
    );
    assert!(matches!(
        tag.validate().unwrap_err(),
        EntryError::Invalid {
            what: "tags.value",
            ..
        }
    ));

    let mut bad_source_system = proposal(two_legs());
    bad_source_system.origin = EntryOrigin::Migration {
        run_ref: VId(1),
        source_system: "s".repeat(MAX_SYSTEM_BYTES + 1),
        source_id: desc("JE-1"),
        source_recorded_at_ns: None,
        source_entered_by: None,
        source_approved_by: None,
        batch_oid: Oid([9; 32]),
    };
    assert!(matches!(
        bad_source_system.validate().unwrap_err(),
        EntryError::Invalid {
            what: "origin.migration",
            ..
        }
    ));
    if let EntryOrigin::Migration { source_system, .. } = &mut bad_source_system.origin {
        *source_system = "s".repeat(MAX_SYSTEM_BYTES);
    }
    let sealed = bad_source_system.seal(vec![], None).unwrap();
    assert_eq!(Entry::decode(&sealed.encode().unwrap()).unwrap(), sealed);
}

#[test]
fn overflowing_leg_sums_are_refused_not_wrapped() {
    let legs = vec![
        LegPayload::simple(Side::Debit, VId(1), Amount::new(USD, i128::MAX)),
        LegPayload::simple(Side::Debit, VId(2), Amount::new(USD, 1)),
    ];
    assert_eq!(
        EntryPayload::fold_unit_totals(&legs).unwrap_err(),
        EntryError::Overflow
    );
}

/// fa-bvx: a control record has `legs = []` and a `ControlPayload`, and
/// every control variant round-trips.
#[test]
fn control_records_round_trip() {
    let variants = vec![
        ControlPayload::PeriodTransition {
            period_ref: PeriodRef {
                calendar: "cal".into(),
                code: "FY2026-P03".into(),
            },
            from: 1,
            to: 2,
            reason_code: 7,
            case_ref: Some(VId(3)),
        },
        ControlPayload::SchemaChange {
            kind: 2,
            canonical_bytes: vec![1, 2, 3],
        },
        ControlPayload::PolicyActivation {
            policy_oid: Oid([1; 32]),
            effective_from: DateDay(1),
            effective_to: DateDay(400),
        },
        ControlPayload::LifecycleTransition {
            object_ref: VId(4),
            from: 0,
            to: 1,
            proof_refs: vec![TypedRef::Vertex(VId(5)), TypedRef::Object(Oid([6; 32]))],
            reason_code: 1,
        },
        ControlPayload::TimeTick {
            observed_utc_ns: 1_700_000_000_000_000_000,
            source: 0,
            monotonic_ok: true,
        },
        ControlPayload::SweepCursor {
            sweep_kind: 1,
            last_pending_vid: VId(8),
            tick_ref: VId(9),
        },
        ControlPayload::ScheduleCancelled {
            schedule_ref: VId(10),
            cause_ref: VId(11),
        },
        ControlPayload::CapabilityEvent {
            commitment: [12; 32],
            kind: 1,
            caveats_digest: [13; 32],
        },
        ControlPayload::HoldEvent {
            scope_digest: [14; 32],
            authority_oid: Oid([15; 32]),
            kind: 0,
        },
        ControlPayload::ErasureCut {
            subject_ref: VId(16),
            field_digests: vec![[1; 32], [2; 32]],
        },
        ControlPayload::MigrationControl {
            run_ref: VId(17),
            kind: 2,
            tie_out_digest: [18; 32],
        },
    ];
    for control in variants {
        let mut p = proposal(vec![]);
        p.class = EntryClass::PERIOD_CONTROL;
        p.control = Some(control.clone());
        p.unit_totals = vec![];
        let e = p.seal(vec![], None).unwrap();
        let back = Entry::decode(&e.encode().unwrap()).unwrap();
        assert_eq!(back.proposal.control, Some(control));
        assert!(back.proposal.legs.is_empty());
    }
    let mut p = proposal(vec![]);
    p.class = EntryClass::POLICY_CONTROL;
    p.unit_totals = vec![];
    assert!(matches!(
        p.validate().unwrap_err(),
        EntryError::Invalid {
            what: "control",
            ..
        }
    ));
}

#[test]
fn origins_pending_and_supersession_round_trip() {
    let mut p = proposal(two_legs());
    p.class = EntryClass::RESOLUTION;
    p.origin = EntryOrigin::Migration {
        run_ref: VId(1),
        source_system: "QuickBooks".into(),
        source_id: Erasable::seal(&"JE-77".to_string(), None, &KEY, [1; 32], [1; 24]),
        source_recorded_at_ns: Some(42),
        source_entered_by: Some(Erasable::seal(
            &"clerk".to_string(),
            Some(VId(2)),
            &KEY,
            [2; 32],
            [2; 24],
        )),
        source_approved_by: None,
        batch_oid: Oid([9; 32]),
    };
    p.legs[0].memo = Some(Erasable::seal(
        &"memo".to_string(),
        None,
        &KEY,
        [3; 32],
        [3; 24],
    ));
    p.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: Some(EntryRef {
            vid: VId(3),
            entry_digest: [3; 32],
        }),
        disposition: Some(Disposition::Posts {
            source_ordinals: vec![0, 1],
        }),
    });
    p.supersession = vec![Supersession {
        target: EntryRef {
            vid: VId(4),
            entry_digest: [4; 32],
        },
        kind: SupersessionKind::Resolves,
        reason_code: 2,
    }];
    p.base_totals = Some(BaseTotals {
        unit_id: 1,
        debits: 120_000,
        credits: 120_000,
        fx_law_oid: Oid([5; 32]),
        rate_doc_oids: vec![Oid([1; 32]), Oid([2; 32])],
        residual: Some(Residual {
            leg_ordinal: 1,
            amount: Amount::new(USD, 1),
        }),
    });
    p.external_ids = vec![ExternalId {
        system: "bank".into(),
        id: Erasable::seal(&"TXN-9".to_string(), None, &KEY, [8; 32], [8; 24]),
    }];
    p.effective_period = Some(PeriodRef {
        calendar: "cal".into(),
        code: "FY2026-A1".into(),
    });
    let e = p.clone().seal(vec![], None).unwrap();
    let back = Entry::decode(&e.encode().unwrap()).unwrap();
    assert_eq!(back, e);
    // Every erasable field participates in the semantic transcript.
    assert!(p.semantic_digest(&KEY).is_ok());
    for v in [
        EntryOrigin::Rule {
            rule_version_oid: Oid([1; 32]),
            event_ref: VId(2),
            inputs_digest: [3; 32],
        },
        EntryOrigin::Control {
            control_kind: ControlKind::TIME_TICK,
            spec_body_digest: [5; 32],
        },
        EntryOrigin::Sweep {
            sweep_kind: 1,
            tick_evidence_oid: Oid([6; 32]),
        },
        EntryOrigin::Schedule {
            schedule_ref: VId(7),
            trigger: ScheduleTrigger::Sweep { tick_ref: VId(8) },
        },
        EntryOrigin::Schedule {
            schedule_ref: VId(7),
            trigger: ScheduleTrigger::OpenPeriod {
                transition_ref: VId(9),
            },
        },
    ] {
        let mut p = proposal(two_legs());
        p.origin = v.clone();
        let e = p.seal(vec![], None).unwrap();
        assert_eq!(
            Entry::decode(&e.encode().unwrap()).unwrap().proposal.origin,
            v
        );
    }
}

/// fa-5dpd: extension 33 is registered, and validate judges its terms
/// against the legs before anything posts. Terms on the credit leg whose
/// installments total its 1,200.00 pass. Terms on the debit leg, on a leg
/// the entry does not have, totalling 1.00 short, or bytes that do not
/// decode are each refused.
#[test]
fn obligation_maturity_terms_are_validated_against_the_legs() {
    use crate::obligation::{InlineObligationTerms, ObligationInstallment, ObligationStatus};
    assert!(KNOWN_EXTENSION_TAGS.contains(&OBLIGATION_MATURITY_EXTENSION));
    let terms = |ordinal: u16, amount: i128| {
        InlineObligationTerms::to_extension(&[InlineObligationTerms {
            ordinal,
            status: ObligationStatus::Contractual,
            installments: vec![
                ObligationInstallment {
                    due_date: DateDay(20_100),
                    amount: 20_000,
                },
                ObligationInstallment {
                    due_date: DateDay(20_400),
                    amount,
                },
            ],
        }])
        .unwrap()
    };
    let with = |extension: (u16, Vec<u8>)| {
        let mut p = proposal(two_legs());
        p.extensions = vec![extension];
        p
    };
    let why = |p: EntryPayload| match p.validate() {
        Err(EntryError::Invalid {
            what: "extensions.obligation_maturity",
            why,
        }) => Some(why),
        _ => None,
    };
    with(terms(1, 100_000)).validate().unwrap();
    assert!(why(with(terms(0, 100_000))).is_some_and(|w| w.contains("debit leg")));
    assert!(why(with(terms(2, 100_000))).is_some_and(|w| w.contains("does not have")));
    assert!(why(with(terms(1, 99_900))).is_some_and(|w| w.contains("total exactly")));
    assert!(
        why(with((OBLIGATION_MATURITY_EXTENSION, vec![1, 2, 3])))
            .is_some_and(|w| w.contains("decode"))
    );
}

#[test]
fn receivable_maturity_is_admitted_and_covered_by_the_proposal_digest() {
    use crate::obligation::{InlineObligationTerms, ObligationInstallment, ObligationStatus};
    let mut p = proposal(two_legs());
    let mut terms = vec![InlineObligationTerms {
        ordinal: 0,
        status: ObligationStatus::Contractual,
        installments: vec![ObligationInstallment {
            due_date: DateDay(20_100),
            amount: 120_000,
        }],
    }];
    p.extensions = vec![InlineObligationTerms::to_extension_for_legs(&terms, &p.legs).unwrap()];
    p.validate().unwrap();
    let digest = p.proposal_digest().unwrap();
    let sealed = p.clone().seal(Vec::new(), None).unwrap();
    assert_eq!(Entry::decode(&sealed.encode().unwrap()).unwrap(), sealed);

    terms[0].installments[0].due_date = DateDay(20_101);
    let mut changed = p.clone();
    changed.extensions =
        vec![InlineObligationTerms::to_extension_for_legs(&terms, &changed.legs).unwrap()];
    assert_ne!(changed.proposal_digest().unwrap(), digest);

    // The same debit declaration cannot be laundered into an older
    // credit-only entry by changing only the extension's version.
    p.extensions[0].1[..2].copy_from_slice(&1u16.to_le_bytes());
    assert!(matches!(
        p.validate(),
        Err(EntryError::Invalid {
            what: "extensions.obligation_maturity",
            why: "names a debit leg; an obligation is booked on a credit leg",
        })
    ));
}

#[test]
fn receivable_maturity_preserves_prior_bytes_and_requires_its_wire_version() {
    use crate::obligation::{InlineObligationTerms, ObligationInstallment, ObligationStatus};

    let term = |ordinal, amount| InlineObligationTerms {
        ordinal,
        status: ObligationStatus::Contractual,
        installments: vec![ObligationInstallment {
            due_date: DateDay(20_100),
            amount,
        }],
    };
    let mut legacy = proposal(two_legs());
    legacy.schema_minor = EXTENSIONS_MINOR;
    legacy.extensions = vec![InlineObligationTerms::to_extension(&[term(1, 120_000)]).unwrap()];
    let prior = legacy.clone().seal(Vec::new(), None).unwrap();
    let prior_bytes = prior.encode().unwrap();
    assert_eq!(Entry::decode(&prior_bytes).unwrap(), prior);

    let mut current = legacy;
    current.extensions = vec![
        InlineObligationTerms::to_extension_for_legs(
            &[term(0, 120_000), term(1, 120_000)],
            &current.legs,
        )
        .unwrap(),
    ];
    current.validate().unwrap();
    assert_eq!(&current.extensions[0].1[..2], &2_u16.to_le_bytes());
    let complete = current.clone().seal(Vec::new(), None).unwrap();
    assert_eq!(
        Entry::decode(&complete.encode().unwrap()).unwrap(),
        complete
    );
    assert_ne!(complete.proposal_digest, prior.proposal_digest);
    assert_eq!(prior.encode().unwrap(), prior_bytes);

    let mut downgraded = current.clone();
    downgraded.extensions[0].1[..2].copy_from_slice(&1_u16.to_le_bytes());
    assert!(matches!(
        downgraded.validate(),
        Err(EntryError::Invalid {
            what: "extensions.obligation_maturity",
            why: "names a debit leg; an obligation is booked on a credit leg",
        })
    ));
    for (ordinal, amount, expected) in
        [(2, 120_000, "does not have"), (0, 119_999, "total exactly")]
    {
        let mut invalid = current.clone();
        invalid.extensions = vec![
            InlineObligationTerms::to_extension_for_legs(&[term(ordinal, amount)], &invalid.legs)
                .unwrap(),
        ];
        assert!(matches!(
            invalid.validate(),
            Err(EntryError::Invalid {
                what: "extensions.obligation_maturity",
                why,
            }) if why.contains(expected)
        ));
    }
    let mut malformed = current;
    malformed.extensions[0].1 = vec![1, 2, 3];
    assert!(matches!(
        malformed.validate(),
        Err(EntryError::Invalid {
            what: "extensions.obligation_maturity",
            why: "does not decode",
        })
    ));
}

/// A disposal basis is a versioned posting contract, not an opaque tag.
#[test]
fn lot_disposal_basis_requires_its_minor_and_posting_class() {
    let basis = crate::LotDisposalBasis {
        scenario: None,
        account: VId(10),
        dimensions: Vec::new(),
        quantity: fa_money::Amount::new(fa_money::UnitId(2), 3),
        quantity_offset_account: VId(11),
        cost_offset_account: VId(12),
        specific_ids: Vec::new(),
        known_at: fgdb_types::CommitSeq(7),
        policy: EntryRef {
            vid: VId(20),
            entry_digest: [9; 32],
        },
        law: fa_money::LotLaw::Fifo,
        regime: fa_money::AccountingRegime::UsGaap,
        rounding_law: fa_money::RoundingLaw::HalfEven,
    };
    let mut p = proposal(two_legs());
    // Exercise the additive upgrade from an older frame. The general
    // fixture tracks the current minor, which can already exceed the
    // disposal format's minimum after another extension is introduced.
    p.schema_minor = LOT_DISPOSAL_SCHEMA_MINOR - 1;
    let before = p.proposal_digest().unwrap();
    p.set_lot_disposal_basis(&basis).unwrap();
    assert_eq!(p.schema_minor, LOT_DISPOSAL_SCHEMA_MINOR);
    assert_eq!(p.lot_disposal_basis().unwrap(), Some(basis.clone()));
    assert_ne!(p.proposal_digest().unwrap(), before);
    let sealed = p.clone().seal(Vec::new(), None).unwrap();
    assert_eq!(Entry::decode(&sealed.encode().unwrap()).unwrap(), sealed);
    p.schema_minor -= 1;
    assert!(matches!(
        p.validate(),
        Err(EntryError::Invalid {
            what: "extensions.lot_disposal",
            ..
        })
    ));
    let mut current = proposal(two_legs());
    let minor = current.schema_minor;
    current.set_lot_disposal_basis(&basis).unwrap();
    assert_eq!(current.schema_minor, minor.max(LOT_DISPOSAL_SCHEMA_MINOR));
    assert_eq!(current.lot_disposal_basis().unwrap(), Some(basis));
    p.schema_minor = LOT_DISPOSAL_SCHEMA_MINOR;
    p.class = EntryClass::REVALUATION;
    assert!(matches!(
        p.validate(),
        Err(EntryError::Invalid {
            what: "extensions.lot_disposal",
            ..
        })
    ));
}

/// Additive-minor law: an unknown extension tag is refused at this
/// reader's minor, preserved byte-for-byte at a higher one, and covered
/// by the digests either way.
#[test]
fn extensions_follow_the_additive_minor_law() {
    // An unregistered tag (7–9 are registered since fa-v62/fa-s7x).
    let mut p = proposal(two_legs());
    p.extensions = vec![(999, vec![1, 2, 3])];
    assert!(matches!(
        p.validate().unwrap_err(),
        EntryError::Invalid {
            what: "extensions",
            ..
        }
    ));
    p.schema_minor = SCHEMA_MINOR + 1;
    // This build reads a newer writer's entry (it validates, preserving
    // the unknown tag), but never writes one (fa-hoi5): validate_for_write
    // and seal refuse the minor it does not know.
    assert!(p.validate().is_ok());
    for refused in [
        p.validate_for_write().unwrap_err(),
        p.clone().seal(vec![], None).unwrap_err(),
    ] {
        assert!(
            matches!(
                refused,
                EntryError::Invalid {
                    what: "schema_minor",
                    ..
                }
            ),
            "{refused:?}"
        );
    }
    let e = p.clone().seal_unchecked(vec![], None).unwrap();
    let back = Entry::decode(&e.encode().unwrap()).unwrap();
    assert_eq!(back.proposal.extensions, vec![(999, vec![1, 2, 3])]);
    let mut q = p.clone();
    q.extensions = vec![(999, vec![1, 2, 4])];
    assert_ne!(q.proposal_digest().unwrap(), p.proposal_digest().unwrap());
    let mut unsorted = p.clone();
    unsorted.extensions = vec![(1000, vec![]), (999, vec![])];
    assert!(unsorted.validate().is_err());
    // A registered tag validates at this reader's minor.
    let mut known = proposal(two_legs());
    known.extensions = vec![(BALANCING_EXTENSION, vec![0; 18])];
    assert!(known.validate().is_ok());
    known.extensions = vec![
        (AUTO_REVERSE_EXTENSION, vec![0; 5]),
        (DATE_BASIS_EXTENSION, vec![0; 17]),
        (LEGAL_HOLD_SCOPE_EXTENSION, vec![1; 17]),
    ];
    assert!(known.validate().is_ok());
}

#[test]
fn prior_period_adjustment_retains_its_source_and_binds_the_approved_digest() {
    let earlier = PeriodRef {
        calendar: "cal".into(),
        code: "FY2025-P12".into(),
    };
    for class in [
        EntryClass::ORIGINAL,
        EntryClass::ADJUSTING,
        EntryClass::PRIOR_PERIOD_ADJUSTMENT,
    ] {
        let mut p = proposal(two_legs());
        p.schema_minor = 0;
        p.class = class;
        p.with_prior_period_adjustment(&earlier).unwrap();
        assert_eq!(p.schema_minor, PRIOR_PERIOD_ADJUSTMENT_SCHEMA_MINOR);
        p.validate_for_write().unwrap();
        let entry = p.clone().seal(vec![], None).unwrap();
        let bytes = entry.encode().unwrap();
        let decoded = Entry::decode(&bytes).unwrap();
        assert_eq!(decoded.encode().unwrap(), bytes);
        assert_eq!(
            decoded.proposal.prior_period_adjustment().unwrap(),
            Some(PriorPeriodAdjustment {
                relates_to: earlier.clone(),
            })
        );
        let digest = p.proposal_digest().unwrap();
        p.with_prior_period_adjustment(&PeriodRef {
            code: "FY2025-P11".into(),
            ..earlier.clone()
        })
        .unwrap();
        assert_eq!(
            p.extensions.len(),
            1,
            "replaces, never duplicates the claim"
        );
        assert_ne!(p.proposal_digest().unwrap(), digest);
    }
}

#[test]
fn prior_period_adjustment_codec_rejects_malformed_or_misplaced_claims() {
    let prior = PriorPeriodAdjustment {
        relates_to: PeriodRef {
            calendar: "cal".into(),
            code: "FY2025-P12".into(),
        },
    };
    let canonical = prior.encode().unwrap();
    for length in 0..canonical.len() {
        assert!(PriorPeriodAdjustment::decode(&canonical[..length]).is_err());
    }
    let mut future_version = canonical.clone();
    future_version[0] = 2;
    let mut trailing = canonical;
    trailing.push(0);
    for invalid in [future_version, trailing] {
        assert!(PriorPeriodAdjustment::decode(&invalid).is_err());
    }
    for (calendar, code) in [
        (String::new(), "FY2025-P12".into()),
        ("cal".into(), String::new()),
        ("c".repeat(MAX_PERIOD_REF_BYTES + 1), "FY2025-P12".into()),
        ("cal".into(), "p".repeat(MAX_PERIOD_REF_BYTES + 1)),
    ] {
        let bytes = PriorPeriodAdjustment {
            relates_to: PeriodRef { calendar, code },
        }
        .encode()
        .unwrap();
        assert!(PriorPeriodAdjustment::decode(&bytes).is_err());
    }
    let mut p = proposal(two_legs());
    p.with_prior_period_adjustment(&prior.relates_to).unwrap();
    p.schema_minor = PRIOR_PERIOD_ADJUSTMENT_SCHEMA_MINOR - 1;
    assert!(matches!(
        p.validate_for_write(),
        Err(EntryError::Invalid {
            what: "extensions.prior_period_adjustment",
            ..
        })
    ));
    p.schema_minor = PRIOR_PERIOD_ADJUSTMENT_SCHEMA_MINOR;
    p.class = EntryClass::CLOSING;
    assert!(matches!(
        p.validate_for_write(),
        Err(EntryError::Invalid {
            what: "extensions.prior_period_adjustment",
            ..
        })
    ));
}

#[test]
fn legacy_prior_period_adjustment_round_trips_without_an_invented_source() {
    let mut p = proposal(two_legs());
    p.class = EntryClass::PRIOR_PERIOD_ADJUSTMENT;
    p.schema_minor = 0;
    let historical = p.seal(vec![], None).unwrap();
    let bytes = historical.encode().unwrap();
    let decoded = Entry::decode(&bytes).unwrap();
    assert_eq!(decoded.encode().unwrap(), bytes);
    assert_eq!(decoded.proposal.prior_period_adjustment().unwrap(), None);
    assert_eq!(decoded.entry_digest, historical.entry_digest);
}

/// Disposition-sensitive arity (plan §5.4): a Pending carries a bare
/// pending block; Resolution(Posts) posts a sub-vector with parallel
/// ordinals; Resolution(Voids) carries no legs and the ReservationRelease
/// control, which no control class may carry.
#[test]
fn pending_and_resolution_shapes_are_enforced() {
    let target = EntryRef {
        vid: VId(3),
        entry_digest: [3; 32],
    };
    let bare = Pending {
        timeout_ns: None,
        resolution_of: None,
        disposition: None,
    };
    let mut pending = proposal(two_legs());
    pending.class = EntryClass::PENDING;
    assert!(matches!(
        pending.validate().unwrap_err(),
        EntryError::Invalid {
            what: "pending",
            ..
        }
    ));
    pending.pending = Some(bare.clone());
    pending.validate().unwrap();

    let mut posts = proposal(two_legs());
    posts.class = EntryClass::RESOLUTION;
    posts.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: Some(target),
        disposition: Some(Disposition::Posts {
            source_ordinals: vec![0, 1],
        }),
    });
    posts.validate().unwrap();
    let mut timed = posts.clone();
    timed.pending = Some(Pending {
        timeout_ns: Some(5),
        resolution_of: Some(target),
        disposition: Some(Disposition::Posts {
            source_ordinals: vec![0, 1],
        }),
    });
    assert!(matches!(
        timed.validate().unwrap_err(),
        EntryError::Invalid {
            what: "pending",
            ..
        }
    ));
    let mut bad = posts.clone();
    bad.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: Some(target),
        disposition: Some(Disposition::Posts {
            source_ordinals: vec![1],
        }),
    });
    assert!(matches!(
        bad.validate().unwrap_err(),
        EntryError::Invalid {
            what: "pending.disposition",
            ..
        }
    ));
    let mut out_of_range = posts.clone();
    out_of_range.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: Some(target),
        disposition: Some(Disposition::Posts {
            source_ordinals: vec![0, MAX_LEGS_PER_ENTRY as u16],
        }),
    });
    assert!(matches!(
        out_of_range.validate().unwrap_err(),
        EntryError::Invalid {
            what: "pending.disposition",
            ..
        }
    ));

    let mut voids = proposal(vec![]);
    voids.class = EntryClass::RESOLUTION;
    voids.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: Some(target),
        disposition: Some(Disposition::Voids),
    });
    assert!(matches!(
        voids.validate().unwrap_err(),
        EntryError::Invalid {
            what: "control",
            ..
        }
    ));
    voids.control = Some(ControlPayload::ReservationRelease);
    voids.validate().unwrap();
    let e = voids.clone().seal(vec![], None).unwrap();
    assert_eq!(Entry::decode(&e.encode().unwrap()).unwrap(), e);

    let mut on_control = voids;
    on_control.class = EntryClass::PERIOD_CONTROL;
    on_control.pending = None;
    assert!(matches!(
        on_control.validate().unwrap_err(),
        EntryError::Invalid {
            what: "control",
            ..
        }
    ));

    let mut stray = proposal(two_legs());
    stray.pending = Some(bare);
    assert!(matches!(
        stray.validate().unwrap_err(),
        EntryError::Invalid {
            what: "pending",
            ..
        }
    ));
}

/// Golden vectors: the digests of a fixed proposal are pinned so a codec
/// change that moves bytes fails here before it reaches a book. The
/// minor-0 vector is the original layout and is never re-pinned; the
/// minor-1 vector adds the (empty) extension block of fa-rqe.
#[test]
fn digest_golden_vectors_per_minor() {
    let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut p = proposal(two_legs());
    p.schema_minor = 0;
    let e = p.clone().seal(vec![], None).unwrap();
    assert_eq!(
        (hex(e.proposal_digest), hex(e.entry_digest)),
        (
            "94b3431c8ebc79f6a786216e67942a12aed0b1fee090fa43f69fc3673caa2b24".to_string(),
            "3be6122714342ee45b11fda3e107965bbb25778ec942654a4347ca5a31e18b8a".to_string()
        )
    );
    let minor0 = e.encode().unwrap();
    p.schema_minor = 1;
    let e1 = p.seal(vec![], None).unwrap();
    assert_eq!(
        (hex(e1.proposal_digest), hex(e1.entry_digest)),
        (
            "507387780770c1f354bef0cd009cce6e8142bbd22de4793770dcdbb8abcc0ad3".to_string(),
            "b61584c562d45095a4bf212cb0ec1fa5752cb1bb67b9f8c52398dfb3ff6da64e".to_string()
        )
    );
    // Minor 1 is minor 0 plus exactly the empty extension block; both
    // decode, and the minor-0 bytes decode without any extension field.
    assert_eq!(Entry::decode(&minor0).unwrap(), e);
    assert!(
        Entry::decode(&minor0)
            .unwrap()
            .proposal
            .extensions
            .is_empty()
    );
    assert_eq!(Entry::decode(&e1.encode().unwrap()).unwrap(), e1);
}

/// Exact acceptance test for `fa-0hs4.18` Slice 2:
/// - Historical major-1 entries (both Period-scoped monetary entries and
///   Book-scoped controls carrying legacy v1 container dates) decode and
///   re-encode byte-for-byte identically with unchanged digests, while
///   `Entry::posting_date()` never reinterprets a v1 Book-scoped control's
///   legacy date as a proven posting or applicability date.
/// - Durable major-2 (`SCHEMA_MAJOR_SCOPE_AWARE`) entries encode posting date
///   as positional `opt(DateDay)`:
///   - Period-scoped entries (`Original`, `Adjusting`, `PeriodTransition`,
///     `Resolution(Posts)`, `Resolution(Voids)`) require `Some(posting_date)`
///     and refuse `None` (both on seal and on tampered wire bytes).
///   - Book-scoped controls (every Book-scoped control class including
///     `SchemaControl`, `PolicyControl`, `TimeControl`, `MigrationControl`,
///     `CloseControl`) require `None` posting date and `None` `effective_period`,
///     write zero fabricated date bytes, emit no `_fa_effective_day` mirror,
///     and refuse `Some(posting_date)` or `Some(effective_period)`.
///   - Unsupported `ErasureCut` is refused in major 2.
///   - Unknown schema majors (`0`, `3`, `99`, `u16::MAX`) are refused on decode.
#[test]
fn entry_scope_versions_preserve_historical_bytes_and_require_posting_dates() {
    use crate::mirrors::entry_mirrors;
    use crate::symbols::property;

    let day = DateDay(20_527);
    let period = PeriodRef {
        calendar: "cal".into(),
        code: "FY2026-P03".into(),
    };

    // 1. Historical v1 Period-scoped posting preserves exact bytes & digests.
    let v1_post = proposal(two_legs()).seal(vec![], None).unwrap();
    let v1_post_bytes = v1_post.encode().unwrap();
    let v1_post_decoded = Entry::decode(&v1_post_bytes).unwrap();
    assert_eq!(v1_post_decoded.schema_major(), SCHEMA_MAJOR);
    assert_eq!(v1_post_decoded.scope().unwrap(), EntryScope::Period);
    assert_eq!(v1_post_decoded.posting_date(), Some(DateDay(20_000)));
    assert!(!v1_post_decoded.has_legacy_v1_control_date());
    assert_eq!(v1_post_decoded.encode().unwrap(), v1_post_bytes);
    assert_eq!(v1_post_decoded.proposal_digest, v1_post.proposal_digest);
    assert_eq!(v1_post_decoded.entry_digest, v1_post.entry_digest);

    // 2. Historical v1 Book-scoped control preserves exact bytes & digests,
    //    WITHOUT reinterpreting its legacy v1 container date as a proven posting date.
    let mut v1_ctrl_payload = proposal(vec![]);
    v1_ctrl_payload.class = EntryClass::SCHEMA_CONTROL;
    v1_ctrl_payload.effective_date = DateDay(19_999);
    v1_ctrl_payload.effective_period = None;
    v1_ctrl_payload.origin = EntryOrigin::Control {
        control_kind: ControlKind::CHART_INSTALL,
        spec_body_digest: [0x11; 32],
    };
    v1_ctrl_payload.control = Some(ControlPayload::SchemaChange {
        kind: 1,
        canonical_bytes: vec![1, 2, 3],
    });
    let v1_ctrl = v1_ctrl_payload.clone().seal(vec![], None).unwrap();
    let v1_ctrl_bytes = v1_ctrl.encode().unwrap();
    let v1_ctrl_decoded = Entry::decode(&v1_ctrl_bytes).unwrap();
    assert_eq!(v1_ctrl_decoded.schema_major(), SCHEMA_MAJOR);
    assert_eq!(v1_ctrl_decoded.scope().unwrap(), EntryScope::Book);
    assert_eq!(
        v1_ctrl_decoded.posting_date(),
        None,
        "legacy v1 Book-control date must never be reinterpreted as a proven posting date"
    );
    assert!(v1_ctrl_decoded.has_legacy_v1_control_date());
    assert_eq!(v1_ctrl_decoded.proposal.effective_date, DateDay(19_999));
    assert_eq!(v1_ctrl_decoded.encode().unwrap(), v1_ctrl_bytes);
    assert_eq!(v1_ctrl_decoded.proposal_digest, v1_ctrl.proposal_digest);
    assert_eq!(v1_ctrl_decoded.entry_digest, v1_ctrl.entry_digest);

    // 3. Durable v2 Period-scoped entries REQUIRE a posting date and refuse None.
    let v2_post_proposal = proposal(two_legs());
    let missing_post_err = v2_post_proposal
        .clone()
        .seal_v2(None, vec![], None)
        .unwrap_err();
    assert!(matches!(
        missing_post_err,
        EntryError::Invalid {
            what: "effective_date",
            ..
        }
    ));
    let v2_post = v2_post_proposal
        .clone()
        .seal_v2(Some(day), vec![], None)
        .unwrap();
    assert_eq!(v2_post.schema_major(), SCHEMA_MAJOR_SCOPE_AWARE);
    assert_eq!(v2_post.posting_date(), Some(day));
    assert!(!v2_post.has_legacy_v1_control_date());
    assert_ne!(
        v2_post.proposal_digest, v1_post.proposal_digest,
        "major 2 bytes are domain-separated from major 1"
    );
    let v2_post_bytes = v2_post.encode().unwrap();
    let v2_post_decoded = Entry::decode(&v2_post_bytes).unwrap();
    assert_eq!(v2_post_decoded, v2_post);
    assert_eq!(v2_post_decoded.encode().unwrap(), v2_post_bytes);
    let v2_post_mirrors = entry_mirrors(&v2_post).unwrap();
    assert!(
        v2_post_mirrors
            .iter()
            .any(|(k, _)| *k == property::FA_EFFECTIVE_DAY),
        "v2 Period-scoped posting emits _fa_effective_day mirror"
    );

    // PeriodControl (PeriodTransition) is Period-scoped and requires a posting date.
    let mut period_ctrl = proposal(vec![]);
    period_ctrl.class = EntryClass::PERIOD_CONTROL;
    period_ctrl.effective_period = Some(period.clone());
    period_ctrl.origin = EntryOrigin::Control {
        control_kind: ControlKind::PERIOD_TRANSITION,
        spec_body_digest: [0x22; 32],
    };
    period_ctrl.control = Some(ControlPayload::PeriodTransition {
        period_ref: period.clone(),
        from: 0,
        to: 1,
        reason_code: 0,
        case_ref: None,
    });
    assert!(matches!(
        period_ctrl.clone().seal_v2(None, vec![], None).unwrap_err(),
        EntryError::Invalid {
            what: "effective_date",
            ..
        }
    ));
    let v2_period_ctrl = period_ctrl.seal_v2(Some(day), vec![], None).unwrap();
    assert_eq!(v2_period_ctrl.scope().unwrap(), EntryScope::Period);
    assert_eq!(v2_period_ctrl.posting_date(), Some(day));
    assert_eq!(
        Entry::decode(&v2_period_ctrl.encode().unwrap()).unwrap(),
        v2_period_ctrl
    );

    // Resolution(Voids) with ReservationRelease stays Period-scoped (pending target period law).
    let target = EntryRef {
        vid: VId(77),
        entry_digest: [0x33; 32],
    };
    let mut voids = proposal(vec![]);
    voids.class = EntryClass::RESOLUTION;
    voids.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: Some(target),
        disposition: Some(Disposition::Voids),
    });
    voids.control = Some(ControlPayload::ReservationRelease);
    assert!(matches!(
        voids.clone().seal_v2(None, vec![], None).unwrap_err(),
        EntryError::Invalid {
            what: "effective_date",
            ..
        }
    ));
    let v2_voids = voids.seal_v2(Some(day), vec![], None).unwrap();
    assert_eq!(v2_voids.posting_date(), Some(day));
    assert_eq!(
        Entry::decode(&v2_voids.encode().unwrap()).unwrap(),
        v2_voids
    );

    // 4. Durable v2 Book-scoped controls REQUIRE None posting date and None effective_period,
    //    write 0u8 (no date bytes) on the wire, and omit _fa_effective_day in mirrors.
    let book_cases: Vec<(EntryClass, ControlKind, ControlPayload)> = vec![
        (
            EntryClass::SCHEMA_CONTROL,
            ControlKind::CHART_INSTALL,
            ControlPayload::SchemaChange {
                kind: 1,
                canonical_bytes: vec![1, 2, 3],
            },
        ),
        (
            EntryClass::POLICY_CONTROL,
            ControlKind::POLICY_ACTIVATION,
            ControlPayload::PolicyActivation {
                policy_oid: Oid([0x44; 32]),
                effective_from: DateDay(20_000),
                effective_to: DateDay(21_000),
            },
        ),
        (
            EntryClass::TIME_CONTROL,
            ControlKind::TIME_TICK,
            ControlPayload::TimeTick {
                observed_utc_ns: 1_700_000_000_000_000_000,
                source: 0,
                monotonic_ok: true,
            },
        ),
        (
            EntryClass::MIGRATION_CONTROL,
            ControlKind::MIGRATION_RUN,
            ControlPayload::MigrationControl {
                run_ref: VId(55),
                kind: 0,
                tie_out_digest: [0x55; 32],
            },
        ),
        (
            EntryClass::CLOSE_CONTROL,
            ControlKind::CLOSE_TRANSITION,
            ControlPayload::LifecycleTransition {
                object_ref: VId(66),
                from: 0,
                to: 1,
                proof_refs: vec![],
                reason_code: 0,
            },
        ),
    ];
    for (class, kind, payload) in book_cases {
        let mut p = proposal(vec![]);
        p.class = class;
        p.effective_period = None;
        p.origin = EntryOrigin::Control {
            control_kind: kind,
            spec_body_digest: [0x66; 32],
        };
        p.control = Some(payload);

        // Must refuse any posting date on a v2 Book-scoped control.
        assert!(
            matches!(
                p.clone().seal_v2(Some(day), vec![], None).unwrap_err(),
                EntryError::Invalid {
                    what: "effective_date",
                    ..
                }
            ),
            "v2 Book-scoped {class:?} must refuse posting_date=Some"
        );
        // Must refuse effective_period on a v2 Book-scoped control.
        let mut with_period = p.clone();
        with_period.effective_period = Some(period.clone());
        assert!(
            matches!(
                with_period.seal_v2(None, vec![], None).unwrap_err(),
                EntryError::Invalid {
                    what: "effective_period",
                    ..
                }
            ),
            "v2 Book-scoped {class:?} must refuse effective_period=Some"
        );

        let sealed = p.seal_v2(None, vec![], None).unwrap();
        assert_eq!(sealed.schema_major(), SCHEMA_MAJOR_SCOPE_AWARE);
        assert_eq!(sealed.scope().unwrap(), EntryScope::Book);
        assert_eq!(sealed.posting_date(), None);
        assert!(!sealed.has_legacy_v1_control_date());

        let wire = sealed.encode().unwrap();
        // Header layout: major(2) + minor(2) + book_id(16) + branch_id(16) + class(2) = offset 38.
        // At offset 38, positional `opt(effective_date)` MUST be 0u8 (no 4-byte date scalar).
        assert_eq!(
            wire[38], 0,
            "v2 Book-scoped {class:?} must encode opt(effective_date) as absent (0u8)"
        );
        let roundtrip = Entry::decode(&wire).unwrap();
        assert_eq!(roundtrip, sealed);
        assert_eq!(roundtrip.encode().unwrap(), wire);

        let mirrors = entry_mirrors(&sealed).unwrap();
        assert!(
            !mirrors
                .iter()
                .any(|(k, _)| *k == property::FA_EFFECTIVE_DAY),
            "v2 Book-scoped {class:?} must omit _fa_effective_day mirror"
        );
    }

    // 5. Unsupported ErasureCut is refused in v2.
    let mut erasure = proposal(vec![]);
    erasure.class = EntryClass::POLICY_CONTROL;
    erasure.effective_period = None;
    erasure.origin = EntryOrigin::Control {
        control_kind: ControlKind::POLICY_ACTIVATION,
        spec_body_digest: [0x77; 32],
    };
    erasure.control = Some(ControlPayload::ErasureCut {
        subject_ref: VId(99),
        field_digests: vec![[0x88; 32]],
    });
    assert!(matches!(
        erasure.seal_v2(None, vec![], None).unwrap_err(),
        EntryError::Invalid {
            what: "control",
            ..
        }
    ));

    // 6. Unknown schema majors (0, 3, 99, u16::MAX) are refused on decode.
    for bad_major in [0u16, 3, 99, u16::MAX] {
        let mut mutated = v2_post_bytes.clone();
        mutated[0..2].copy_from_slice(&bad_major.to_le_bytes());
        assert!(
            matches!(Entry::decode(&mutated), Err(EntryError::Decode(_))),
            "unknown schema_major={bad_major} must be refused"
        );
    }

    // 7. Re-signed tampered wire bytes that violate v2 scope rules (e.g., Period-scoped
    //    entry with posting_date = None, or Book-scoped control with posting_date = Some)
    //    must be rejected on decode even when their trailing digests are recomputed.
    let resign = |proposal_bytes: Vec<u8>| -> Vec<u8> {
        let pd = proposal_digest_of(&proposal_bytes);
        let env = encode_envelope(None, &[]).unwrap();
        let ed = entry_digest_of(&pd, &env);
        let mut full = proposal_bytes;
        full.extend_from_slice(&env);
        full.extend_from_slice(&pd);
        full.extend_from_slice(&ed);
        full
    };
    // Period-scoped v2 wire bytes with absent posting date (None).
    let mut w_missing_date = Writer::with_capacity(256);
    v2_post_proposal.encode_into(
        &mut w_missing_date,
        &mut Sink::Wire,
        SCHEMA_MAJOR_SCOPE_AWARE,
        None,
    );
    let tampered_missing_date = resign(w_missing_date.finish().unwrap());
    assert!(matches!(
        Entry::decode(&tampered_missing_date),
        Err(EntryError::Invalid {
            what: "effective_date",
            ..
        })
    ));
    // Book-scoped v2 wire bytes with fabricated posting date (Some).
    let mut w_dated_book = Writer::with_capacity(256);
    v1_ctrl_payload.encode_into(
        &mut w_dated_book,
        &mut Sink::Wire,
        SCHEMA_MAJOR_SCOPE_AWARE,
        Some(day),
    );
    let tampered_dated_book = resign(w_dated_book.finish().unwrap());
    assert!(matches!(
        Entry::decode(&tampered_dated_book),
        Err(EntryError::Invalid {
            what: "effective_date",
            ..
        })
    ));
}

/// The entry schema registry is the durable record of the format: it lists
/// every extension a proposal may carry, and no other.
#[test]
fn the_schema_registry_lists_every_known_extension() {
    let schema = include_str!("../../../../registries/object_schemas/entry.toml");
    let list = schema
        .lines()
        .find_map(|line| line.strip_prefix("extension_tags = ["))
        .expect("the registry lists its extension tags");
    let mut registered: Vec<u16> = list
        .trim_end_matches(']')
        .split(", ")
        .map(|row| {
            let (tag, name) = row
                .trim_matches('"')
                .split_once(':')
                .expect("a row is tag:name:version");
            assert!(name.starts_with("fa:") && name.contains(":v"), "{row}");
            tag.parse().expect("a row starts with its tag")
        })
        .collect();
    assert!(registered.is_sorted(), "{registered:?}");
    let mut known = KNOWN_EXTENSION_TAGS.to_vec();
    known.sort_unstable();
    registered.dedup();
    assert_eq!(registered, known);
}
