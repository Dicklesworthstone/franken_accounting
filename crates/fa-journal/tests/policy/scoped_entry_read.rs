//! Whole-entry visibility at HEAD: scalar admission precedes canonical
//! validation, damaged or excluded targets stay absent, and current authority
//! is rechecked without changing the journal or leaking transaction obligations.

use super::*;
use fa_journal::policy::read_entry_scoped_at_head;
use fa_journal::refusal::Outcome;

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
        let original = row
            .props
            .iter()
            .find(|(property, _)| *property == key)
            .map(|(_, value)| value.clone());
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
    let original_payload =
        h.db.vertex(target.vid)
            .unwrap()
            .unwrap()
            .props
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
