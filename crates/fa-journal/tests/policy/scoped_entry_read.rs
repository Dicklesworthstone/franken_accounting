//! Whole-entry visibility at HEAD: scalar admission precedes canonical
//! validation, damaged or excluded targets stay absent, and current authority
//! is rechecked without changing the journal or leaking transaction obligations.

use super::*;
use fa_journal::policy::read_entry_scoped_at_head;
use fa_journal::refusal::Outcome;
use fa_journal::rows::scalar_props;

const ABSENT: VId = VId(0x5eed_2001);

fn read_scoped(
    h: &mut Harness,
    capability: &Capability,
    vid: VId,
) -> Outcome<Option<(fa_model::Entry, CommitSeq)>> {
    let ctx = h.ctx();
    let outcome = read_entry_scoped_at_head(
        &mut h.db,
        &ctx,
        &h.book,
        capability.holder(),
        capability,
        vid,
    );
    assert_eq!(ctx.outstanding_obligations(), 0, "read transaction leaked");
    outcome
}

fn write(h: &mut Harness, batch: WriteBatch) {
    let ctx = h.ctx();
    h.runtime
        .block_on(h.db.write(&ctx.commit(), batch))
        .unwrap();
}

fn poison_payload(h: &mut Harness, vid: VId) {
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.set_vertex_property(
        vid,
        property::FA_PAYLOAD,
        Some(fa_journal::rows::scalar_bytes("payload trap", vec![0xff; 8]).unwrap()),
    );
    write(h, batch);
    assert!(read_entry(&h.db, vid).is_err(), "payload trap is armed");
}

fn both_accounts() -> Capability {
    human(PREPARER, &["read"])
        .for_accounts(&["1000", "6000"])
        .unwrap()
}

fn original(h: &mut Harness, key: &[u8]) -> EntryRef {
    h.commit(
        h.proposal(PREPARER, 1_000, key, EntryClass::ORIGINAL),
        controller(),
    )
}

fn assert_invisible(h: &mut Harness, capability: &Capability, vid: VId) {
    let head = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    assert_eq!(read_scoped(h, capability, vid).unwrap().unwrap(), None);
    assert_eq!(read_scoped(h, capability, ABSENT).unwrap().unwrap(), None);
    assert_eq!(h.db.frontier().unwrap(), head);
    assert_eq!(h.db.vertices().unwrap(), rows);
}

#[test]
fn key_recovery_refuses_a_redirected_or_rewritten_single_entry_claim() {
    let mut h = harness();
    let key = b"recovery-original";
    let entry = original(&mut h, key);
    let other = original(&mut h, b"recovery-unrelated");
    let read = |h: &mut Harness| {
        let ctx = h.ctx();
        let head = h.db.frontier().unwrap();
        let answer = fa_journal::policy::lookup_posted_entry_at_head(
            &mut h.db,
            &ctx,
            &h.book,
            PREPARER,
            &both_accounts(),
            PREPARER,
            key,
        )
        .unwrap()
        .unwrap();
        assert_eq!(ctx.outstanding_obligations(), 0);
        assert_eq!(h.db.frontier().unwrap(), head);
        answer.map(|(vid, value, _)| value.entry_ref(vid))
    };
    assert_eq!(read(&mut h), Some(entry));
    let claim = fa_model::intent_outcome_vid(h.book.book_id, &PREPARER.0.to_le_bytes(), key);
    // Restoring the original pointer still leaves a rewritten outcome. Neither
    // version can establish the original atomic publication.
    for target in [other.vid, entry.vid] {
        let mut forged = WriteBatch::new(relation::IN_BOOK);
        forged.set_vertex_property(
            claim,
            property::TARGET_REF,
            Some(
                fa_journal::rows::scalar_bytes(
                    "redirected outcome",
                    target.0.to_le_bytes().to_vec(),
                )
                .unwrap(),
            ),
        );
        write(&mut h, forged);
        assert_eq!(read(&mut h), None);
    }
}

#[test]
fn scoped_head_read_returns_the_complete_entry_only_when_every_leg_is_visible() {
    let mut h = harness();
    let (travel, meals) = h.install_subtree();
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let inside = h.commit(
        h.between(travel, meals, 100, b"scoped-inside", day),
        controller(),
    );
    let crossing = h.commit(
        h.between(travel, h.cash, 100, b"scoped-crossing", day),
        controller(),
    );
    let capability = human(PREPARER, &["read"])
        .for_accounts(&["6100"])
        .unwrap()
        .for_periods(&[h.march.as_str()])
        .unwrap()
        .for_classes(&[EntryClass::ORIGINAL])
        .unwrap()
        .effective_through(day)
        .on_branch(Id128::TRUNK)
        .unwrap();
    let expected = read_entry(&h.db, inside.vid).unwrap();
    let head = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    assert_eq!(
        read_scoped(&mut h, &capability, inside.vid)
            .unwrap()
            .unwrap(),
        expected
    );
    assert_eq!(h.db.frontier().unwrap(), head);
    assert_eq!(h.db.vertices().unwrap(), rows);
    assert_invisible(&mut h, &capability, crossing.vid);
    let unknown = human(PREPARER, &["read"]).for_accounts(&["9999"]).unwrap();
    assert_invisible(&mut h, &unknown, inside.vid);
    assert!(
        admit_reads(&h.db, &h.book, PREPARER, &capability)
            .unwrap()
            .is_err(),
        "one bounded entry read does not grant whole-book authority"
    );
}

#[test]
fn scoped_payload_corruption_is_absent_and_transactions_are_discharged() {
    let mut h = harness();
    let target = original(&mut h, b"scoped-poisoned");
    poison_payload(&mut h, target.vid);
    let excluded = [
        human(PREPARER, &["read"]).for_accounts(&["6000"]).unwrap(),
        human(PREPARER, &["read"])
            .for_periods(&["FY2026-P04"])
            .unwrap(),
        human(PREPARER, &["read"])
            .for_classes(&[EntryClass::ADJUSTING])
            .unwrap(),
        human(PREPARER, &["read"]).effective_through(DateDay::from_ymd(2026, 3, 14).unwrap()),
    ];
    for capability in excluded {
        assert_invisible(&mut h, &capability, target.vid);
    }
    let head = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    // Once an admitted decoder's failures are masked, the result alone
    // cannot prove whether bytes were decoded. It does prove that malformed
    // bytes cannot distinguish an admitted footprint from absence.
    assert_invisible(&mut h, &both_accounts(), target.vid);
    assert!(
        read_entry(&h.db, target.vid).is_err(),
        "the unrestricted read retains corruption diagnostics"
    );
    assert_eq!(h.db.frontier().unwrap(), head);
    assert_eq!(h.db.vertices().unwrap(), rows);

    // Missing canonical bytes take the integrity-error path rather than
    // the malformed codec path, with the same scoped answer.
    let mut missing = WriteBatch::new(relation::IN_BOOK);
    missing.set_vertex_property(target.vid, property::FA_PAYLOAD, None);
    write(&mut h, missing);
    assert_invisible(&mut h, &both_accounts(), target.vid);
    assert!(read_entry(&h.db, target.vid).is_err());
}

#[test]
fn malformed_selection_metadata_is_invisible_even_with_a_poisoned_payload() {
    let mut h = harness();
    let target = original(&mut h, b"scoped-malformed");
    poison_payload(&mut h, target.vid);
    let last = fa_journal::rows::leg_vid(target.vid, 1);
    let corruptions = [
        (target.vid, property::CLASS, None),
        (
            target.vid,
            property::BOOK_ID,
            Some(fa_journal::rows::scalar_bytes("foreign book", vec![0x71; 16]).unwrap()),
        ),
        (
            target.vid,
            property::FA_EFFECTIVE_DAY,
            Some(CanonicalScalar::Int(i64::MAX)),
        ),
        (last, property::ACCOUNT_REF, None),
        (last, property::ORDINAL, Some(CanonicalScalar::Int(0))),
    ];
    for (vid, key, value) in corruptions {
        let row = h.db.vertex(vid).unwrap().unwrap();
        let original = scalar_props(&row.props)
            .unwrap()
            .into_iter()
            .find(|(property, _)| *property == key)
            .map(|(_, value)| value);
        let mut damage = WriteBatch::new(relation::IN_BOOK);
        damage.set_vertex_property(vid, key, value);
        write(&mut h, damage);
        assert_invisible(&mut h, &both_accounts(), target.vid);
        let mut restore = WriteBatch::new(relation::IN_BOOK);
        restore.set_vertex_property(vid, key, original);
        write(&mut h, restore);
    }
    assert_invisible(&mut h, &both_accounts(), target.vid);
    assert!(
        read_entry(&h.db, target.vid).is_err(),
        "restoring metadata does not repair the poisoned payload"
    );
}

#[test]
fn forged_account_mirrors_and_missing_trailing_links_cannot_release_a_partial_entry() {
    let mut h = harness();
    let target = original(&mut h, b"scoped-forged-footprint");
    let rent_only = human(PREPARER, &["read"]).for_accounts(&["6000"]).unwrap();
    assert_invisible(&mut h, &rent_only, target.vid);
    let last = fa_journal::rows::leg_vid(target.vid, 1);
    let mut forge = WriteBatch::new(relation::IN_BOOK);
    forge.set_vertex_property(
        last,
        property::ACCOUNT_REF,
        Some(
            fa_journal::rows::scalar_bytes("forged account", h.rent.0.to_le_bytes().to_vec())
                .unwrap(),
        ),
    );
    write(&mut h, forge);
    assert_invisible(&mut h, &rent_only, target.vid);

    // The forged scalar footprint admits decoding. Poisoning the canonical
    // payload must still look absent, not reveal an excluded target through
    // a codec error. Keep all HAS_LEG edges intact for this regression.
    let original_payload = scalar_props(&h.db.vertex(target.vid).unwrap().unwrap().props)
        .unwrap()
        .into_iter()
        .find(|(key, _)| *key == property::FA_PAYLOAD)
        .unwrap()
        .1;
    poison_payload(&mut h, target.vid);
    assert_invisible(&mut h, &rent_only, target.vid);
    let mut restore = WriteBatch::new(relation::IN_BOOK);
    restore.set_vertex_property(target.vid, property::FA_PAYLOAD, Some(original_payload));
    write(&mut h, restore);

    let mut truncate = WriteBatch::new(relation::IN_BOOK);
    truncate.delete_edge(fa_journal::rows::edge_id(
        relation::HAS_LEG,
        target.vid,
        last,
    ));
    write(&mut h, truncate);
    assert_invisible(&mut h, &rent_only, target.vid);
    assert!(
        read_entry(&h.db, target.vid).unwrap().is_some(),
        "canonical entry remains complete"
    );
    poison_payload(&mut h, target.vid);
    assert_invisible(&mut h, &rent_only, target.vid);
}

#[test]
fn scoped_reads_support_correction_and_resolution_identities() {
    let mut h = harness();
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let posted = original(&mut h, b"scoped-correction-source");
    let reversal = h.commit(
        h.reverses(
            posted,
            vec![
                h.leg(Side::Credit, h.rent, 1_000),
                h.leg(Side::Debit, h.cash, 1_000),
            ],
            b"scoped-reversal",
            day,
        ),
        controller(),
    );
    let legs = vec![
        h.leg(Side::Debit, h.rent, 100),
        h.leg(Side::Credit, h.cash, 100),
    ];
    let pending = h.commit(h.hold(legs.clone(), b"scoped-hold", day), controller());
    let resolution = h.commit(
        h.posts(pending, legs, vec![0, 1], b"scoped-resolution", day),
        controller(),
    );
    let capability = both_accounts()
        .for_classes(&[EntryClass::REVERSAL, EntryClass::RESOLUTION])
        .unwrap();
    for target in [reversal, resolution] {
        let expected = read_entry(&h.db, target.vid).unwrap();
        assert_eq!(
            read_scoped(&mut h, &capability, target.vid)
                .unwrap()
                .unwrap(),
            expected
        );
    }
    assert_invisible(&mut h, &capability, pending.vid);
}

#[test]
fn undated_book_controls_require_book_scope_but_can_be_read_by_class() {
    let mut h = harness();
    let control =
        h.db.vertices()
            .unwrap()
            .into_iter()
            .find(|row| {
                row.labels.contains(&label::ENTRY)
                    && !row
                        .props
                        .iter()
                        .any(|(key, _)| *key == property::FA_EFFECTIVE_DAY)
            })
            .expect("period creation is an undated book control")
            .vid;
    let expected = read_entry(&h.db, control).unwrap();
    let capability = human(PREPARER, &["read"])
        .on_branch(Id128::TRUNK)
        .unwrap()
        .for_classes(&[EntryClass::SCHEMA_CONTROL])
        .unwrap();
    assert_eq!(
        read_scoped(&mut h, &capability, control).unwrap().unwrap(),
        expected
    );
    assert_invisible(&mut h, &both_accounts(), control);
    let bounded = capability
        .clone()
        .effective_through(DateDay::from_ymd(2026, 12, 31).unwrap());
    assert_invisible(&mut h, &bounded, control);
    let periodic = capability.for_periods(&[h.march.as_str()]).unwrap();
    assert_invisible(&mut h, &periodic, control);

    // Inject an apparently nonempty account footprint into an undated book
    // control. Even that footprint must not admit its poisoned payload.
    let leg = fa_journal::rows::leg_vid(control, 0);
    let mut damage = WriteBatch::new(relation::HAS_LEG);
    damage.create_vertex(
        leg,
        vec![label::LEG],
        vec![
            (
                property::ACCOUNT_REF,
                fa_journal::rows::scalar_bytes(
                    "injected control account",
                    h.rent.0.to_le_bytes().to_vec(),
                )
                .unwrap(),
            ),
            (property::ORDINAL, CanonicalScalar::Int(0)),
        ],
    );
    damage.add_edge(
        fa_journal::rows::edge_id(relation::HAS_LEG, control, leg),
        control,
        leg,
        vec![(property::ORDINAL, CanonicalScalar::Int(0))],
    );
    write(&mut h, damage);
    poison_payload(&mut h, control);
    assert_invisible(&mut h, &both_accounts(), control);
}

#[test]
fn canonical_calendar_prevents_context_forgery_and_ambiguous_period_dates_stay_hidden() {
    let mut h = harness();
    let target = original(&mut h, b"scoped-calendar");
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let mut forged_book = h.book.clone();
    forged_book.calendar = FiscalCalendar::monthly("forged", 3, 0).unwrap();
    let fy = forged_book.calendar.fiscal_year_of(day).unwrap();
    let wrong_period = forged_book
        .calendar
        .periods_for_year(fy)
        .unwrap()
        .into_iter()
        .find(|period| period.kind == PeriodKind::Normal && period.contains(day))
        .unwrap()
        .code;
    assert_ne!(wrong_period, h.march);
    let wrong_scope = human(PREPARER, &["read"])
        .for_periods(&[wrong_period.as_str()])
        .unwrap();
    let ctx = h.ctx();
    assert_eq!(
        read_entry_scoped_at_head(
            &mut h.db,
            &ctx,
            &forged_book,
            PREPARER,
            &wrong_scope,
            target.vid,
        )
        .unwrap()
        .unwrap(),
        None
    );
    assert_eq!(ctx.outstanding_obligations(), 0);
    let real_scope = human(PREPARER, &["read"])
        .for_periods(&[h.march.as_str()])
        .unwrap();
    assert!(
        read_entry_scoped_at_head(
            &mut h.db,
            &ctx,
            &forged_book,
            PREPARER,
            &real_scope,
            target.vid,
        )
        .unwrap()
        .unwrap()
        .is_some(),
        "retained calendar, not caller calendar, defines membership"
    );
    let dec15 = DateDay::from_ymd(2026, 12, 15).unwrap();
    let dec31 = DateDay::from_ymd(2026, 12, 31).unwrap();
    h.open(dec15, b"scoped-open-december");
    let year_end = h.commit(
        h.between(h.rent, h.cash, 100, b"scoped-year-end", dec31),
        controller(),
    );
    let december = human(PREPARER, &["read"])
        .for_periods(&["FY2026-P12"])
        .unwrap();
    assert_invisible(&mut h, &december, year_end.vid);
    assert!(
        read_scoped(&mut h, &both_accounts(), year_end.vid)
            .unwrap()
            .unwrap()
            .is_some()
    );
}

fn assert_authority_refusal(h: &mut Harness, capability: &Capability, targets: &[VId], code: &str) {
    let head = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    let expected = read_scoped(h, capability, ABSENT).unwrap().unwrap_err();
    assert_eq!((expected.code, expected.exit), (code, exit::SAFETY));
    for &target in targets {
        assert_eq!(
            read_scoped(h, capability, target).unwrap().unwrap_err(),
            expected
        );
    }
    assert_eq!(h.db.frontier().unwrap(), head);
    assert_eq!(h.db.vertices().unwrap(), rows);
}

#[test]
fn revocation_and_expiry_are_rechecked_before_any_target_payload() {
    for expired in [false, true] {
        let mut h = harness();
        let valid = original(&mut h, b"scoped-authority-valid");
        let corrupt = original(&mut h, b"scoped-authority-corrupt");
        poison_payload(&mut h, corrupt.vid);
        let capability = if expired {
            both_accounts().expiring_at(CommitSeq(h.db.frontier().unwrap().0 + 1))
        } else {
            both_accounts()
        };
        assert!(
            read_scoped(&mut h, &capability, valid.vid)
                .unwrap()
                .unwrap()
                .is_some()
        );
        let revoked = if expired {
            human(CAROL, &["read"])
        } else {
            capability.clone()
        };
        h.revoke(
            &human(ALICE, &["issue_capability"]),
            &revoked,
            b"scoped-authority-loss",
        )
        .unwrap();
        assert_authority_refusal(
            &mut h,
            &capability,
            &[valid.vid, corrupt.vid],
            if expired { "FA-REF-014" } else { "FA-REF-023" },
        );
    }
}

#[test]
fn issued_scoped_reader_loses_access_when_its_issuer_is_revoked() {
    let mut h = harness();
    let valid = original(&mut h, b"scoped-lineage-valid");
    let corrupt = original(&mut h, b"scoped-lineage-corrupt");
    poison_payload(&mut h, corrupt.vid);
    let issuer = human(PREPARER, &["read", "issue_capability"]);
    let capability = Capability::new(ALICE, Profile::Human, &[Op::Read], PREPARER)
        .unwrap()
        .for_accounts(&["1000", "6000"])
        .unwrap()
        .holder_bound(possession_digest(&[0x75; 32]));
    h.issue(&issuer, &capability, b"scoped-issue-reader")
        .unwrap();
    assert!(
        read_scoped(&mut h, &capability, valid.vid)
            .unwrap()
            .unwrap()
            .is_some()
    );
    h.revoke(
        &human(BOB, &["issue_capability"]),
        &issuer,
        b"scoped-revoke-issuer",
    )
    .unwrap();
    assert_authority_refusal(&mut h, &capability, &[valid.vid, corrupt.vid], "FA-REF-023");
}

#[test]
fn head_reader_rejects_pins_foreign_branches_and_misidentified_books_before_payloads() {
    let mut h = harness();
    let target = original(&mut h, b"scoped-coordinate-trap");
    poison_payload(&mut h, target.vid);
    let head = h.db.frontier().unwrap();
    let pinned = both_accounts().known_at_most(head);
    let branched = both_accounts().on_branch(Id128([0x77; 16])).unwrap();
    let foreign = both_accounts().for_books(&[Id128([0x78; 16])]).unwrap();
    for capability in [pinned, branched, foreign] {
        assert_authority_refusal(&mut h, &capability, &[target.vid], "FA-REF-011");
    }
    let mut forged = h.book.clone();
    forged.book_id = Id128([0x79; 16]);
    let ctx = h.ctx();
    let capability = both_accounts();
    let absent = read_entry_scoped_at_head(&mut h.db, &ctx, &forged, PREPARER, &capability, ABSENT)
        .unwrap()
        .unwrap_err();
    let planted =
        read_entry_scoped_at_head(&mut h.db, &ctx, &forged, PREPARER, &capability, target.vid)
            .unwrap()
            .unwrap_err();
    assert_eq!((absent.code, absent.exit), ("FA-REF-011", exit::SAFETY));
    assert_eq!(planted, absent);
    assert_eq!(ctx.outstanding_obligations(), 0);
}

#[test]
fn entities_and_dimensions_caveats_enforce_post_approval_metadata_read_and_forged_edges() {
    use fa_journal::dimension::{DimensionValueSpec, create_dimension_value};
    use fa_journal::policy::{
        ApprovalRequest, admit_account_scoped_reads, record_approval, record_approval_for,
    };
    use fa_model::{LEGAL_ENTITY_DIMENSION, dimension_value_vid, entity_value_vid};

    // 1. Create a multi-entity book (US, EU declared at genesis) and cost_center values (ENG, OPS).
    let mut h = harness_with_entities(vec![("US", "US Operating Co"), ("EU", "EU Operating GmbH")]);
    let schema_cap = human(ALICE, &["schema_change"]);
    for (code, name) in [("ENG", "Engineering"), ("OPS", "Operations")] {
        let spec = DimensionValueSpec {
            dimension: "cost_center".into(),
            code: code.into(),
            name: name.into(),
            parent: None,
            valid_from: None,
            valid_to: None,
        };
        let desc = h.period_description();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let key = format!("cc-{code}");
        h.runtime
            .block_on(async {
                create_dimension_value(
                    db,
                    &ctx,
                    book,
                    &spec,
                    ALICE,
                    key.as_bytes(),
                    desc,
                    &schema_cap,
                )
                .await
            })
            .unwrap()
            .unwrap();
    }

    let us_vid = entity_value_vid(h.book.book_id, "US");
    let eu_vid = entity_value_vid(h.book.book_id, "EU");
    let cc_id = fa_policy::capability::resolve_dimension_id("cost_center").unwrap();
    let eng_vid = dimension_value_vid(h.book.book_id, "cost_center", "ENG");
    let ops_vid = dimension_value_vid(h.book.book_id, "cost_center", "OPS");

    let make_tagged = |h: &Harness, key: &[u8], dims: Vec<(u32, VId)>| {
        let mut prop = h.proposal(PREPARER, 1_000, key, EntryClass::ORIGINAL);
        let mut sorted = dims;
        sorted.sort();
        prop.legs[0].dimension_set = sorted.clone();
        prop.legs[1].dimension_set = sorted;
        prop
    };

    let mut us_eng_dims = vec![(LEGAL_ENTITY_DIMENSION, us_vid), (cc_id, eng_vid)];
    us_eng_dims.sort();
    let mut eu_eng_dims = vec![(LEGAL_ENTITY_DIMENSION, eu_vid), (cc_id, eng_vid)];
    eu_eng_dims.sort();
    let mut us_ops_dims = vec![(LEGAL_ENTITY_DIMENSION, us_vid), (cc_id, ops_vid)];
    us_ops_dims.sort();
    let us_only_dims = vec![(LEGAL_ENTITY_DIMENSION, us_vid)];

    let prop_us_eng = make_tagged(&h, b"dim-us-eng", us_eng_dims.clone());
    let prop_eu_eng = make_tagged(&h, b"dim-eu-eng", eu_eng_dims.clone());
    let prop_us_ops = make_tagged(&h, b"dim-us-ops", us_ops_dims);
    let prop_missing_cc = make_tagged(&h, b"dim-missing-cc", us_only_dims);
    let prop_untagged = h.proposal(PREPARER, 1_000, b"dim-untagged", EntryClass::ORIGINAL);

    // Balanced 4-leg multi-entity entry (2 balanced US legs + 2 balanced EU legs):
    // legal under FA-INV-01.per-entity, but crosses `entities = ["US"]` scope.
    let mut prop_mixed = h.proposal(PREPARER, 1_000, b"dim-mixed", EntryClass::ORIGINAL);
    let mut leg_us_d = LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 1_000));
    leg_us_d.dimension_set = us_eng_dims.clone();
    let mut leg_us_c = LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 1_000));
    leg_us_c.dimension_set = us_eng_dims.clone();
    let mut leg_eu_d = LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 1_000));
    leg_eu_d.dimension_set = eu_eng_dims.clone();
    let mut leg_eu_c = LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 1_000));
    leg_eu_c.dimension_set = eu_eng_dims;
    prop_mixed.legs = vec![leg_us_d, leg_us_c, leg_eu_d, leg_eu_c];
    prop_mixed.unit_totals = EntryPayload::fold_unit_totals(&prop_mixed.legs).unwrap();

    // 2. Posting under entity + dimension scope: admits (US, ENG), refuses all others with zero writes.
    let cap_us_eng = human(PREPARER, &["post", "read"])
        .for_entities(&["US"])
        .unwrap()
        .for_dimensions(&[("cost_center", &["ENG"][..])])
        .unwrap();

    let Posted::Committed {
        entry_ref: posted_us_eng,
        ..
    } = h
        .post(prop_us_eng, cap_us_eng.clone(), Vec::new())
        .expect("(US, ENG) post must be admitted")
    else {
        panic!("expected fresh Committed outcome");
    };

    for (label_name, proposal, expected_caveat) in [
        ("wrong entity", prop_eu_eng.clone(), "`entities`"),
        ("wrong dimension", prop_us_ops.clone(), "`dimensions`"),
        (
            "mixed entities across legs",
            prop_mixed.clone(),
            "`entities`",
        ),
        (
            "missing required dimension",
            prop_missing_cc.clone(),
            "`dimensions`",
        ),
        (
            "untagged pre-accounting refusal",
            prop_untagged,
            "`entities`",
        ),
    ] {
        let before = h.db.frontier().unwrap();
        let refusal = h
            .post(proposal, cap_us_eng.clone(), Vec::new())
            .expect_err(&format!("{label_name} must be refused"));
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", exit::SAFETY));
        assert!(
            refusal.message.contains(expected_caveat),
            "{label_name}: {}",
            refusal.message
        );
        assert_eq!(
            h.db.frontier().unwrap(),
            before,
            "{label_name} wrote to journal"
        );
    }

    // Commit the out-of-scope entries under unrestricted controller authority for read-scope checks.
    let eu_eng_ref = h.commit(prop_eu_eng.clone(), controller());
    let us_ops_ref = h.commit(prop_us_ops, controller());
    let mixed_ref = h.commit(prop_mixed, controller());
    let missing_cc_ref = h.commit(prop_missing_cc, controller());

    // 3. Whole-book read & account-subtree read refuse entity/dimension-scoped tokens before observation.
    let acc_and_ent = human(PREPARER, &["read"])
        .for_accounts(&["1000", "6000"])
        .unwrap()
        .for_entities(&["US"])
        .unwrap();
    let acc_and_dim = human(PREPARER, &["read"])
        .for_accounts(&["1000", "6000"])
        .unwrap()
        .for_dimensions(&[("cost_center", &["ENG"][..])])
        .unwrap();
    for cap in [&cap_us_eng, &acc_and_ent, &acc_and_dim] {
        let r1 = admit_reads(&h.db, &h.book, PREPARER, cap)
            .unwrap()
            .expect_err("admit_reads must refuse entity/dimension-scoped capability");
        assert_eq!((r1.code, r1.exit), ("FA-REF-011", exit::SAFETY));
        let r2 = admit_account_scoped_reads(&h.db, &h.book, PREPARER, cap)
            .unwrap()
            .expect_err(
                "admit_account_scoped_reads must refuse entity/dimension-scoped capability",
            );
        assert_eq!((r2.code, r2.exit), ("FA-REF-011", exit::SAFETY));
    }

    // 4. Scoped head read admits (US, ENG) intact and hides EU, OPS, mixed, and missing-cc entries.
    let expected = read_entry(&h.db, posted_us_eng.vid).unwrap();
    assert_eq!(
        read_scoped(&mut h, &cap_us_eng, posted_us_eng.vid)
            .unwrap()
            .unwrap(),
        expected
    );
    for hidden in [
        eu_eng_ref.vid,
        us_ops_ref.vid,
        mixed_ref.vid,
        missing_cc_ref.vid,
    ] {
        assert_invisible(&mut h, &cap_us_eng, hidden);
    }

    // Poisoning EU entry's payload must stay invisible (metadata-only FOR rejection precedes decode).
    poison_payload(&mut h, eu_eng_ref.vid);
    assert_invisible(&mut h, &cap_us_eng, eu_eng_ref.vid);

    // 5. Planted negative: forging relation::FOR edges on (US, OPS) to point at ENG instead of OPS
    //    must STILL be caught post-decode by canonical reach_for_legs and return None.
    let mut forge = WriteBatch::new(relation::FOR);
    for ordinal in 0..2u16 {
        let leg = fa_journal::rows::leg_vid(us_ops_ref.vid, ordinal);
        forge.delete_edge(fa_journal::rows::edge_id(relation::FOR, leg, ops_vid));
        forge.add_edge(
            fa_journal::rows::edge_id(relation::FOR, leg, eng_vid),
            leg,
            eng_vid,
            vec![(
                property::DIMENSION_ID,
                CanonicalScalar::Int(i64::from(cc_id)),
            )],
        );
    }
    write(&mut h, forge);
    assert_invisible(&mut h, &cap_us_eng, us_ops_ref.vid);

    // 6. Approvals under entity/dimension scope:
    //    - an unissued scoped approver is refused for lacking a retained issuance body;
    //    - an issued holder-bound scoped approver refuses opaque digests and out-of-scope
    //      proposals, and succeeds on an in-scope (US, ENG) proposal.
    let unissued_approver = human(ALICE, &["approve"])
        .for_entities(&["US"])
        .unwrap()
        .for_dimensions(&[("cost_center", &["ENG"][..])])
        .unwrap();
    let prop_approve_ok = make_tagged(&h, b"dim-approve-ok", us_eng_dims);
    let unissued_refusal = {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async {
                record_approval_for(db, &ctx, book, unissued_approver, &prop_approve_ok, 0).await
            })
            .unwrap()
            .expect_err("unissued entity/dimension-scoped approver must be refused")
    };
    assert_eq!(
        (unissued_refusal.code, unissued_refusal.exit),
        ("FA-REF-011", exit::SAFETY)
    );
    assert!(
        unissued_refusal
            .message
            .contains("no retained issuance body")
    );

    let approver_issuer = human(BOB, &["approve", "issue_capability"]);
    let approver_cap = Capability::new(ALICE, Profile::Human, &[Op::Approve], BOB)
        .unwrap()
        .for_entities(&["US"])
        .unwrap()
        .for_dimensions(&[("cost_center", &["ENG"][..])])
        .unwrap()
        .holder_bound(possession_digest(&[0x77; 32]));
    h.issue(&approver_issuer, &approver_cap, b"issue-dim-approver")
        .unwrap();
    let opaque_refusal = {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = ApprovalRequest {
            capability: approver_cap.clone(),
            approved_proposal_digest: prop_approve_ok.proposal_digest().unwrap(),
            role: 0,
        };
        h.runtime
            .block_on(async { record_approval(db, &ctx, book, req).await })
            .unwrap()
            .expect_err(
                "opaque digest approval must be refused for entity/dimension-scoped approver",
            )
    };
    assert_eq!(
        (opaque_refusal.code, opaque_refusal.exit),
        ("FA-REF-011", exit::SAFETY)
    );
    let wrong_approval = {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async {
                record_approval_for(db, &ctx, book, approver_cap.clone(), &prop_eu_eng, 0).await
            })
            .unwrap()
            .expect_err("out-of-scope entity proposal approval must be refused")
    };
    assert_eq!(
        (wrong_approval.code, wrong_approval.exit),
        ("FA-REF-011", exit::SAFETY)
    );
    let ok_approval = {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(signed_approval::approve(
                db,
                &ctx,
                book,
                ApprovalRequest {
                    approved_proposal_digest: prop_approve_ok.proposal_digest().unwrap(),
                    capability: approver_cap,
                    role: 0,
                },
                Some(&prop_approve_ok),
            ))
            .unwrap()
            .expect("in-scope entity/dimension proposal approval must succeed")
    };
    assert!(matches!(ok_approval, Approved::Recorded { .. }));
}

/// Differential + zero-decode / zero-read probe for whole-entry visibility
/// across all seven read-scope caveats (`accounts`, `entities`, `dimensions`,
/// `periods`, `effective_through`, `classes`, `known_at_most`) against the
/// independent `fa_reference::read_scope` oracle (`fa-0x0`, plan §14.2,
/// `FA-INV-10.whole-entry`).
#[test]
fn differential_whole_entry_visibility_agrees_with_reference_oracle_across_generated_scopes() {
    use fa_journal::dimension::{DimensionValueSpec, create_dimension_value};
    use fa_journal::op_witness;
    use fa_model::{LEGAL_ENTITY_DIMENSION, dimension_value_vid, entity_value_vid};
    use fa_money::{Amount, Side};
    use fa_reference::read_scope::{
        EntryFootprint, EntryFootprintLeg, EntryScope, admit_whole_book_read, entry_visible_at_head,
    };
    use std::collections::{BTreeMap, BTreeSet};

    const SEED: u64 = 0xFA00_0014_0015_2026;
    const GENERATED_SCOPES: usize = 128;

    let mut state = SEED;
    let mut next_u64 = || -> u64 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    let mut h = harness_with_entities(vec![("US", "US Entity"), ("EU", "EU Entity")]);
    let (a6110, a6120) = h.install_subtree();
    // Open FY2026-P04 as well so entries span two distinct periods and dates.
    {
        let saved = std::mem::replace(&mut h.march, "FY2026-P04".into());
        h.transition(PeriodTransition::Open, b"diff-open-april");
        h.march = saved;
    }

    // Register cost_center (ENG, OPS) and project (ALPHA, BETA) dimension values.
    let schema_cap = Capability::embedded(ALICE, &["schema_change"]).unwrap();
    let mut control_vid = None;
    for (dim, code, name) in [
        ("cost_center", "ENG", "Engineering"),
        ("cost_center", "OPS", "Operations"),
        ("project", "ALPHA", "Alpha"),
        ("project", "BETA", "Beta"),
    ] {
        let spec = DimensionValueSpec {
            dimension: dim.into(),
            code: code.into(),
            name: name.into(),
            parent: None,
            valid_from: None,
            valid_to: None,
        };
        let desc = h.period_description();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let key = format!("diff-dim-{dim}-{code}");
        let recorded = h
            .runtime
            .block_on(async {
                create_dimension_value(
                    db,
                    &ctx,
                    book,
                    &spec,
                    ALICE,
                    key.as_bytes(),
                    desc,
                    &schema_cap,
                )
                .await
            })
            .unwrap()
            .unwrap();
        if control_vid.is_none() {
            control_vid = Some(recorded.control_entry);
        }
    }
    let schema_control_vid = control_vid.expect("schema control entry vid");

    let us_vid = entity_value_vid(h.book.book_id, "US");
    let eu_vid = entity_value_vid(h.book.book_id, "EU");
    let cc_id = fa_policy::capability::resolve_dimension_id("cost_center").unwrap();
    let proj_id = fa_policy::capability::resolve_dimension_id("project").unwrap();
    let eng_vid = dimension_value_vid(h.book.book_id, "cost_center", "ENG");
    let ops_vid = dimension_value_vid(h.book.book_id, "cost_center", "OPS");
    let alpha_vid = dimension_value_vid(h.book.book_id, "project", "ALPHA");
    let beta_vid = dimension_value_vid(h.book.book_id, "project", "BETA");

    let cash_vid = h.cash;
    let rent_vid = h.rent;
    let account_vid_for = |code: &str| match code {
        "1000" => cash_vid,
        "6000" => rent_vid,
        "6110" => a6110,
        "6120" => a6120,
        other => panic!("unexpected test account {other}"),
    };
    let entity_vid_for = |code: &str| match code {
        "US" => us_vid,
        "EU" => eu_vid,
        other => panic!("unexpected test entity {other}"),
    };
    let dim_pair = |dim: &str, val: &str| match (dim, val) {
        ("cost_center", "ENG") => (cc_id, eng_vid),
        ("cost_center", "OPS") => (cc_id, ops_vid),
        ("project", "ALPHA") => (proj_id, alpha_vid),
        ("project", "BETA") => (proj_id, beta_vid),
        other => panic!("unexpected dimension pair {other:?}"),
    };

    struct CorpusEntry {
        label: &'static str,
        vid: VId,
        footprint: EntryFootprint,
    }
    let mut corpus: Vec<CorpusEntry> = Vec::new();

    // One leg: account code, side, cents, optional entity code, and
    // (dimension, value) tags.
    type LegSpec = (
        &'static str,
        Side,
        i128,
        Option<&'static str>,
        Vec<(&'static str, &'static str)>,
    );

    // Helper to build, commit, and record both kernel entry and plain-data oracle footprint.
    let mut add_monetary = |label: &'static str,
                            class: EntryClass,
                            class_name: &str,
                            day_ymd: (i32, u8, u8),
                            period: &str,
                            legs_spec: Vec<LegSpec>| {
        let day = DateDay::from_ymd(day_ymd.0, day_ymd.1, day_ymd.2).unwrap();
        let mut prop = h.between(h.rent, h.cash, 1_000, label.as_bytes(), day);
        prop.class = class;
        let mut kernel_legs = Vec::with_capacity(legs_spec.len());
        let mut oracle_legs = Vec::with_capacity(legs_spec.len());
        for (acc, side, cents, ent, dims) in legs_spec {
            let mut leg = LegPayload::simple(side, account_vid_for(acc), Amount::new(h.usd, cents));
            let mut dim_set = Vec::new();
            let mut oracle_dims = BTreeMap::new();
            if let Some(e) = ent {
                dim_set.push((LEGAL_ENTITY_DIMENSION, entity_vid_for(e)));
            }
            for (d, v) in dims {
                dim_set.push(dim_pair(d, v));
                oracle_dims.insert(d.to_string(), v.to_string());
            }
            dim_set.sort();
            leg.dimension_set = dim_set;
            kernel_legs.push(leg);
            oracle_legs.push(EntryFootprintLeg {
                account: acc.to_string(),
                entity: ent.map(str::to_string),
                dimensions: oracle_dims,
            });
        }
        prop.legs = kernel_legs;
        prop.unit_totals = EntryPayload::fold_unit_totals(&prop.legs).unwrap();
        let entry_ref = h.commit(prop, controller());
        corpus.push(CorpusEntry {
            label,
            vid: entry_ref.vid,
            footprint: EntryFootprint {
                class: class_name.to_string(),
                period: Some(period.to_string()),
                effective_date: Some(day),
                legs: oracle_legs,
            },
        });
    };

    // 1. Pure (US, ENG, ALPHA) inside summary subtree 6100 in P03.
    add_monetary(
        "diff-us-eng-alpha-sub",
        EntryClass::ORIGINAL,
        "Original",
        (2026, 3, 10),
        "FY2026-P03",
        vec![
            (
                "6110",
                Side::Debit,
                500,
                Some("US"),
                vec![("cost_center", "ENG"), ("project", "ALPHA")],
            ),
            (
                "6120",
                Side::Credit,
                500,
                Some("US"),
                vec![("cost_center", "ENG"), ("project", "ALPHA")],
            ),
        ],
    );
    // 2. Pure (EU, OPS, BETA) in 1000/6000 in P03.
    add_monetary(
        "diff-eu-ops-beta-root",
        EntryClass::ORIGINAL,
        "Original",
        (2026, 3, 20),
        "FY2026-P03",
        vec![
            (
                "6000",
                Side::Debit,
                700,
                Some("EU"),
                vec![("cost_center", "OPS"), ("project", "BETA")],
            ),
            (
                "1000",
                Side::Credit,
                700,
                Some("EU"),
                vec![("cost_center", "OPS"), ("project", "BETA")],
            ),
        ],
    );
    // 3. Pure (US, ENG, BETA) crossing 6110/1000 in P04.
    add_monetary(
        "diff-us-eng-beta-p04",
        EntryClass::ORIGINAL,
        "Original",
        (2026, 4, 12),
        "FY2026-P04",
        vec![
            (
                "6110",
                Side::Debit,
                900,
                Some("US"),
                vec![("cost_center", "ENG"), ("project", "BETA")],
            ),
            (
                "1000",
                Side::Credit,
                900,
                Some("US"),
                vec![("cost_center", "ENG"), ("project", "BETA")],
            ),
        ],
    );
    // 4. Pure (EU, ENG, ALPHA) inside subtree 6100 in P04.
    add_monetary(
        "diff-eu-eng-alpha-p04",
        EntryClass::ORIGINAL,
        "Original",
        (2026, 4, 18),
        "FY2026-P04",
        vec![
            (
                "6110",
                Side::Debit,
                400,
                Some("EU"),
                vec![("cost_center", "ENG"), ("project", "ALPHA")],
            ),
            (
                "6120",
                Side::Credit,
                400,
                Some("EU"),
                vec![("cost_center", "ENG"), ("project", "ALPHA")],
            ),
        ],
    );
    // 5. Balanced 4-leg mixed-entity (US + EU) entry inside subtree 6100 in P03.
    add_monetary(
        "diff-mixed-entity",
        EntryClass::ORIGINAL,
        "Original",
        (2026, 3, 15),
        "FY2026-P03",
        vec![
            (
                "6110",
                Side::Debit,
                300,
                Some("US"),
                vec![("cost_center", "ENG"), ("project", "ALPHA")],
            ),
            (
                "6120",
                Side::Credit,
                300,
                Some("US"),
                vec![("cost_center", "ENG"), ("project", "ALPHA")],
            ),
            (
                "6110",
                Side::Debit,
                300,
                Some("EU"),
                vec![("cost_center", "ENG"), ("project", "ALPHA")],
            ),
            (
                "6120",
                Side::Credit,
                300,
                Some("EU"),
                vec![("cost_center", "ENG"), ("project", "ALPHA")],
            ),
        ],
    );
    // 6. Mixed-dimension (ENG on debit, OPS on credit) entry in US in P03.
    add_monetary(
        "diff-mixed-dim",
        EntryClass::ORIGINAL,
        "Original",
        (2026, 3, 16),
        "FY2026-P03",
        vec![
            (
                "6110",
                Side::Debit,
                250,
                Some("US"),
                vec![("cost_center", "ENG"), ("project", "ALPHA")],
            ),
            (
                "6120",
                Side::Credit,
                250,
                Some("US"),
                vec![("cost_center", "OPS"), ("project", "ALPHA")],
            ),
        ],
    );
    // 7. Partial-dimension (cost_center=ENG, no project tag) in US in P03.
    add_monetary(
        "diff-partial-dim",
        EntryClass::ORIGINAL,
        "Original",
        (2026, 3, 18),
        "FY2026-P03",
        vec![
            (
                "6000",
                Side::Debit,
                600,
                Some("US"),
                vec![("cost_center", "ENG")],
            ),
            (
                "1000",
                Side::Credit,
                600,
                Some("US"),
                vec![("cost_center", "ENG")],
            ),
        ],
    );
    // 8. Entity-only (US, no non-entity dimensions) in P04.
    add_monetary(
        "diff-entity-only",
        EntryClass::ORIGINAL,
        "Original",
        (2026, 4, 5),
        "FY2026-P04",
        vec![
            ("6000", Side::Debit, 450, Some("US"), vec![]),
            ("1000", Side::Credit, 450, Some("US"), vec![]),
        ],
    );
    // 9. Adjusting entry (distinct EntryClass) in US/ENG/ALPHA in P03.
    add_monetary(
        "diff-adjusting",
        EntryClass::ADJUSTING,
        "Adjusting",
        (2026, 3, 25),
        "FY2026-P03",
        vec![
            (
                "6110",
                Side::Debit,
                150,
                Some("US"),
                vec![("cost_center", "ENG"), ("project", "ALPHA")],
            ),
            (
                "6120",
                Side::Credit,
                150,
                Some("US"),
                vec![("cost_center", "ENG"), ("project", "ALPHA")],
            ),
        ],
    );
    // 10. Undated book-scoped SchemaControl entry (zero legs).
    corpus.push(CorpusEntry {
        label: "diff-schema-control",
        vid: schema_control_vid,
        footprint: EntryFootprint {
            class: "SchemaControl".to_string(),
            period: None,
            effective_date: None,
            legs: Vec::new(),
        },
    });

    let head = h.db.frontier().unwrap();
    let mut admitted_pairs = 0usize;
    let mut hidden_pairs = 0usize;
    let mut known_at_refusals = 0usize;
    let mut whole_book_refusals = 0usize;
    let mut whole_book_admits = 0usize;

    for idx in 0..GENERATED_SCOPES {
        let mut cap = human(PREPARER, &["read"]);
        let mut scope = EntryScope::default();

        // 1. Accounts caveat (~50% present; summary root `6100` expands to {6100, 6110, 6120}).
        if next_u64() & 1 == 1 {
            match next_u64() % 5 {
                0 => {
                    cap = cap.for_accounts(&["6100"]).unwrap();
                    scope.accounts = Some(
                        ["6100", "6110", "6120"]
                            .into_iter()
                            .map(Into::into)
                            .collect(),
                    );
                }
                1 => {
                    cap = cap.for_accounts(&["1000", "6000"]).unwrap();
                    scope.accounts = Some(["1000", "6000"].into_iter().map(Into::into).collect());
                }
                2 => {
                    cap = cap.for_accounts(&["6100", "1000"]).unwrap();
                    scope.accounts = Some(
                        ["6100", "6110", "6120", "1000"]
                            .into_iter()
                            .map(Into::into)
                            .collect(),
                    );
                }
                3 => {
                    cap = cap.for_accounts(&["6110"]).unwrap();
                    scope.accounts = Some(["6110"].into_iter().map(Into::into).collect());
                }
                _ => {
                    cap = cap.for_accounts(&["1000", "6000", "6100"]).unwrap();
                    scope.accounts = Some(
                        ["1000", "6000", "6100", "6110", "6120"]
                            .into_iter()
                            .map(Into::into)
                            .collect(),
                    );
                }
            }
        }

        // 2. Entities caveat (tag 14, ~50% present).
        if next_u64() & 1 == 1 {
            match next_u64() % 3 {
                0 => {
                    cap = cap.for_entities(&["US"]).unwrap();
                    scope.entities = Some(["US".into()].into_iter().collect());
                }
                1 => {
                    cap = cap.for_entities(&["EU"]).unwrap();
                    scope.entities = Some(["EU".into()].into_iter().collect());
                }
                _ => {
                    cap = cap.for_entities(&["US", "EU"]).unwrap();
                    scope.entities = Some(["US".into(), "EU".into()].into_iter().collect());
                }
            }
        }

        // 3. Dimensions caveat (tag 15, ~50% present overall, selecting cost_center and/or project).
        if next_u64() & 1 == 1 {
            let mut dim_entries: Vec<(&str, &[&str])> = Vec::new();
            let mut dim_oracle: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            let which = next_u64() % 3;
            if which == 0 || which == 2 {
                match next_u64() % 3 {
                    0 => {
                        dim_entries.push(("cost_center", &["ENG"][..]));
                        dim_oracle
                            .insert("cost_center".into(), ["ENG".into()].into_iter().collect());
                    }
                    1 => {
                        dim_entries.push(("cost_center", &["OPS"][..]));
                        dim_oracle
                            .insert("cost_center".into(), ["OPS".into()].into_iter().collect());
                    }
                    _ => {
                        dim_entries.push(("cost_center", &["ENG", "OPS"][..]));
                        dim_oracle.insert(
                            "cost_center".into(),
                            ["ENG".into(), "OPS".into()].into_iter().collect(),
                        );
                    }
                }
            }
            if which == 1 || which == 2 {
                match next_u64() % 3 {
                    0 => {
                        dim_entries.push(("project", &["ALPHA"][..]));
                        dim_oracle.insert("project".into(), ["ALPHA".into()].into_iter().collect());
                    }
                    1 => {
                        dim_entries.push(("project", &["BETA"][..]));
                        dim_oracle.insert("project".into(), ["BETA".into()].into_iter().collect());
                    }
                    _ => {
                        dim_entries.push(("project", &["ALPHA", "BETA"][..]));
                        dim_oracle.insert(
                            "project".into(),
                            ["ALPHA".into(), "BETA".into()].into_iter().collect(),
                        );
                    }
                }
            }
            cap = cap.for_dimensions(&dim_entries).unwrap();
            scope.dimensions = Some(dim_oracle);
        }

        // 4. Periods caveat (tag 4, ~50% present).
        if next_u64() & 1 == 1 {
            match next_u64() % 3 {
                0 => {
                    cap = cap.for_periods(&["FY2026-P03"]).unwrap();
                    scope.periods = Some(["FY2026-P03".into()].into_iter().collect());
                }
                1 => {
                    cap = cap.for_periods(&["FY2026-P04"]).unwrap();
                    scope.periods = Some(["FY2026-P04".into()].into_iter().collect());
                }
                _ => {
                    cap = cap.for_periods(&["FY2026-P03", "FY2026-P04"]).unwrap();
                    scope.periods = Some(
                        ["FY2026-P03".into(), "FY2026-P04".into()]
                            .into_iter()
                            .collect(),
                    );
                }
            }
        }

        // 5. Effective-through bound (tag 5, ~50% present).
        if next_u64() & 1 == 1 {
            let d = match next_u64() % 3 {
                0 => DateDay::from_ymd(2026, 3, 17).unwrap(),
                1 => DateDay::from_ymd(2026, 3, 31).unwrap(),
                _ => DateDay::from_ymd(2026, 4, 15).unwrap(),
            };
            cap = cap.effective_through(d);
            scope.effective_through = Some(d);
        }

        // 6. EntryClass caveat (tag 11, ~50% present).
        if next_u64() & 1 == 1 {
            match next_u64() % 4 {
                0 => {
                    cap = cap.for_classes(&[EntryClass::ORIGINAL]).unwrap();
                    scope.classes = Some(["Original".into()].into_iter().collect());
                }
                1 => {
                    cap = cap.for_classes(&[EntryClass::ADJUSTING]).unwrap();
                    scope.classes = Some(["Adjusting".into()].into_iter().collect());
                }
                2 => {
                    cap = cap.for_classes(&[EntryClass::SCHEMA_CONTROL]).unwrap();
                    scope.classes = Some(["SchemaControl".into()].into_iter().collect());
                }
                _ => {
                    cap = cap
                        .for_classes(&[EntryClass::ORIGINAL, EntryClass::ADJUSTING])
                        .unwrap();
                    scope.classes = Some(
                        ["Original".into(), "Adjusting".into()]
                            .into_iter()
                            .collect(),
                    );
                }
            }
        }

        // 7. Occasional known_at pin (tag 6, ~1/8 of generated scopes).
        if next_u64() % 8 == 0 {
            cap = cap.known_at_most(head);
            scope.known_at_most = Some(head.0);
        }

        // Differential A: whole-book `admit_reads` vs `admit_whole_book_read`, with zero-read check on refusal.
        let guard = op_witness::begin();
        let whole_book = admit_reads(&h.db, &h.book, PREPARER, &cap).unwrap();
        let census = guard.finish();
        match admit_whole_book_read(&scope) {
            Ok(()) => {
                assert!(
                    whole_book.is_ok(),
                    "seed={SEED:#x} scope={idx}: expected whole-book admit for {scope:?}, got {whole_book:?}"
                );
                whole_book_admits += 1;
            }
            Err(expected_caveat) => {
                let refusal = whole_book.expect_err(&format!(
                    "seed={SEED:#x} scope={idx}: expected whole-book refusal naming `{expected_caveat}` for {scope:?}"
                ));
                assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", exit::SAFETY));
                assert!(
                    refusal.message.contains(&format!("`{expected_caveat}`")),
                    "seed={SEED:#x} scope={idx}: expected `{expected_caveat}` in `{}`",
                    refusal.message
                );
                assert_eq!(
                    census.rows_read(),
                    0,
                    "seed={SEED:#x} scope={idx}: whole-book refusal performed substrate reads: {census:?}"
                );
                assert_eq!(
                    census.rows_hashed, 0,
                    "seed={SEED:#x} scope={idx}: whole-book refusal decoded payloads: {census:?}"
                );
                whole_book_refusals += 1;
            }
        }

        // Differential B: whole-entry HEAD visibility across every corpus entry, with live-counter
        // proof that admitted entries decode payloads (`rows_hashed >= 1`) and excluded/refused
        // entries decode ZERO payloads (`rows_hashed == 0`).
        for item in &corpus {
            let guard = op_witness::begin();
            let actual = read_scoped(&mut h, &cap, item.vid).unwrap();
            let census = guard.finish();
            match entry_visible_at_head(&scope, &item.footprint) {
                Err(expected_caveat) => {
                    let refusal = actual.expect_err(&format!(
                        "seed={SEED:#x} scope={idx} entry={}: expected HEAD refusal naming `{expected_caveat}`",
                        item.label
                    ));
                    assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", exit::SAFETY));
                    assert!(
                        refusal.message.contains(&format!("`{expected_caveat}`")),
                        "seed={SEED:#x} scope={idx} entry={}: `{}`",
                        item.label,
                        refusal.message
                    );
                    assert_eq!(
                        census.rows_read(),
                        0,
                        "seed={SEED:#x} scope={idx} entry={}: pre-observation HEAD refusal read substrate: {census:?}",
                        item.label
                    );
                    assert_eq!(
                        census.rows_hashed, 0,
                        "seed={SEED:#x} scope={idx} entry={}: pre-observation HEAD refusal decoded payload: {census:?}",
                        item.label
                    );
                    known_at_refusals += 1;
                }
                Ok(true) => {
                    let (entry, _) = actual
                        .unwrap_or_else(|r| {
                            panic!(
                                "seed={SEED:#x} scope={idx} entry={}: unexpected refusal {r:?} for {scope:?}",
                                item.label
                            )
                        })
                        .unwrap_or_else(|| {
                            panic!(
                                "seed={SEED:#x} scope={idx} entry={}: expected visible entry for {scope:?}",
                                item.label
                            )
                        });
                    assert_eq!(entry.proposal.book_id, h.book.book_id);
                    assert!(
                        census.rows_hashed >= 1,
                        "seed={SEED:#x} scope={idx} entry={}: op_witness must record payload decode on admitted read (non-vacuity check)",
                        item.label
                    );
                    admitted_pairs += 1;
                }
                Ok(false) => {
                    let got = actual.unwrap_or_else(|r| {
                        panic!(
                            "seed={SEED:#x} scope={idx} entry={}: expected Ok(None), got refusal {r:?} for {scope:?}",
                            item.label
                        )
                    });
                    assert!(
                        got.is_none(),
                        "seed={SEED:#x} scope={idx} entry={}: out-of-scope entry leaked under {scope:?}",
                        item.label
                    );
                    assert_eq!(
                        census.rows_hashed, 0,
                        "seed={SEED:#x} scope={idx} entry={}: hidden entry decoded payload bytes under {scope:?}: {census:?}",
                        item.label
                    );
                    hidden_pairs += 1;
                }
            }
        }
    }

    // Non-vacuity floor: every outcome branch must fire substantially across the 128 generated scopes.
    assert!(
        admitted_pairs >= 50,
        "seed={SEED:#x}: too few admitted pairs ({admitted_pairs})"
    );
    assert!(
        hidden_pairs >= 400,
        "seed={SEED:#x}: too few hidden pairs ({hidden_pairs})"
    );
    assert!(
        known_at_refusals >= 10,
        "seed={SEED:#x}: too few known_at refusals ({known_at_refusals})"
    );
    assert!(
        whole_book_refusals >= 50 && whole_book_admits >= 4,
        "seed={SEED:#x}: whole-book admit={whole_book_admits} refuse={whole_book_refusals}"
    );

    // Planted negative: poisoning the undated SchemaControl payload stays invisible with zero
    // payload decodes under an Original-only class scope (proving pre-decode class enforcement).
    poison_payload(&mut h, schema_control_vid);
    let original_only = human(PREPARER, &["read"])
        .for_classes(&[EntryClass::ORIGINAL])
        .unwrap();
    let guard = op_witness::begin();
    assert_invisible(&mut h, &original_only, schema_control_vid);
    let census = guard.finish();
    assert_eq!(
        census.rows_hashed, 0,
        "class-excluded undated control must never decode poisoned payload bytes"
    );
}
