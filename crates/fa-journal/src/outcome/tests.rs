//! Native tamper regressions for coverage's authenticated point proofs.

use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::{Budget, Cx};
use fa_model::symbols::relation;
use fa_model::{SealKey, SymbolTable};
use fa_money::UnitRegistry;
use fa_time::FiscalCalendar;
use fgdb::{DatabaseKeys, MemVfs};
use fgdb_types::context::PurposeContexts;
use fgdb_types::ids::DatabaseSecurityNamespaceId;

use super::*;
use crate::rows::scalar_props;

#[test]
fn account_lifecycle_claims_do_not_admit_other_schema_controls_or_target_identities() {
    let mut h = Harness::source("schema control key identity");
    for kind in [1_u16, 2, 3, 4, 12, 13, 14, 15, 16, 17, 18, 19] {
        let key = kind.to_le_bytes();
        let proposal = crate::chart::schema_control_proposal(
            &h.book,
            kind,
            Vec::new(),
            VId(116),
            fa_time::DateDay(0),
            &key,
            fa_model::Erasable::seal(
                &"schema control".to_string(),
                None,
                &h.book.seal_key,
                [117; 32],
                [118; 24],
            ),
        );
        let entry = proposal.seal(Vec::new(), None).unwrap();
        let normal = fa_model::entry_vid(h.book.book_id, &116_u128.to_le_bytes(), &key);
        let mut claimed = WriteBatch::new(relation::IN_BOOK);
        assert_eq!(
            stage_control(&mut claimed, &entry, normal).is_ok(),
            matches!(kind, 2..=4 | 12 | 14..=19),
        );
        let target = crate::policy::revocation_vid(h.book.book_id, &[kind as u8; 32]);
        assert!(stage_control(&mut WriteBatch::new(relation::IN_BOOK), &entry, target).is_err());
        // Original pre-protocol births exercise the same restriction on retry,
        // so an unrelated schema writer cannot inherit the legacy exception.
        let mut legacy = WriteBatch::new(relation::IN_BOOK);
        for vid in [normal, target] {
            legacy.create_vertex(
                vid,
                vec![label::ENTRY],
                fa_model::entry_mirrors(&entry).unwrap(),
            );
        }
        h.write(legacy);
        assert_eq!(
            verify_control_recorded(&h.db, &h.db.vertex(normal).unwrap().unwrap(), &entry).unwrap(),
            matches!(kind, 2..=4 | 12 | 14..=19),
        );
        assert!(
            !verify_control_recorded(&h.db, &h.db.vertex(target).unwrap().unwrap(), &entry)
                .unwrap()
        );
    }
}

#[test]
fn a_target_derived_control_cannot_use_the_normal_key_legacy_exception() {
    let mut h = Harness::source("control key identity");
    let proposal = crate::policy::activation_proposal(
        &h.book,
        VId(116),
        crate::policy::steward().unwrap().policy_oid,
        fa_time::DateDay::from_ymd(2026, 3, 15).unwrap(),
        b"policy-key",
        fa_model::Erasable::seal(
            &"activate policy".to_string(),
            None,
            &h.book.seal_key,
            [117; 32],
            [118; 24],
        ),
    );
    let entry = proposal.seal(Vec::new(), None).unwrap();
    let target = crate::policy::revocation_vid(h.book.book_id, &[119; 32]);
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    assert!(stage_control(&mut batch, &entry, target).is_err());
    batch.create_vertex(
        target,
        vec![label::ENTRY],
        fa_model::entry_mirrors(&entry).unwrap(),
    );
    h.write(batch);
    let row = h.db.vertex(target).unwrap().unwrap();
    assert!(!verify_control_recorded(&h.db, &row, &entry).unwrap());

    let mut capability = entry.proposal;
    capability.idempotency_key = b"capability-key".to_vec();
    capability.control = Some(fa_model::ControlPayload::CapabilityEvent {
        commitment: [119; 32],
        kind: crate::policy::CAPABILITY_EVENT_REVOKE,
        caveats_digest: [0; 32],
    });
    capability.origin = fa_model::EntryOrigin::Control {
        control_kind: fa_model::ControlKind::CAPABILITY_REVOCATION,
        spec_body_digest: [119; 32],
    };
    let entry = capability.seal(Vec::new(), None).unwrap();
    let normal = fa_model::entry_vid(h.book.book_id, &116_u128.to_le_bytes(), b"capability-key");
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    assert!(stage_control(&mut batch, &entry, normal).is_err());
    batch.create_vertex(
        normal,
        vec![label::ENTRY],
        fa_model::entry_mirrors(&entry).unwrap(),
    );
    h.write(batch);
    let row = h.db.vertex(normal).unwrap().unwrap();
    assert!(!verify_control_recorded(&h.db, &row, &entry).unwrap());
}

#[test]
fn period_creation_claims_require_their_registered_target_and_original_envelope() {
    let mut h = Harness::source("period creation claim shape");
    let spec = crate::genesis::BookSpec {
        book_id: h.book.book_id,
        name: "Period claim fixture".into(),
        base_unit: h.book.units.lookup("USD").unwrap(),
        calendar: h.book.calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    let creation = crate::period_creation::PeriodCreation::from_spec(&spec, 2027).unwrap();
    let body = creation.canonical_bytes().unwrap();
    let mut proposal = crate::chart::schema_control_proposal(
        &h.book,
        crate::period_creation::SCHEMA_CHANGE_CREATE_PERIODS,
        body.clone(),
        VId(116),
        fa_time::DateDay(0),
        &2027_i32.to_le_bytes(),
        fa_model::Erasable::seal(
            &"period creation".to_string(),
            None,
            &h.book.seal_key,
            [117; 32],
            [118; 24],
        ),
    );
    proposal.origin = fa_model::EntryOrigin::Control {
        control_kind: fa_model::ControlKind::PERIOD_CREATION,
        spec_body_digest: domain_digest(crate::period_creation::DOMAIN, &[&body]),
    };
    let entry = proposal.clone().seal(Vec::new(), None).unwrap();
    let target = crate::period_creation::creation_vid(&h.book, 2027);
    let normal = fa_model::entry_vid(
        h.book.book_id,
        &116_u128.to_le_bytes(),
        &2027_i32.to_le_bytes(),
    );
    assert_ne!(target, normal);
    for wrong in [normal, crate::period_creation::creation_vid(&h.book, 2028)] {
        assert!(
            stage_period_creation_control(
                &mut WriteBatch::new(relation::IN_BOOK),
                &h.book,
                &entry,
                wrong
            )
            .is_err()
        );
    }
    assert!(stage_control(&mut WriteBatch::new(relation::IN_BOOK), &entry, normal).is_err());
    for variant in ["kind", "key", "calendar", "origin", "approvals", "plan"] {
        let mut changed = proposal.clone();
        let mut approvals = Vec::new();
        let mut plan = None;
        match variant {
            "kind" => {
                changed.control = Some(fa_model::ControlPayload::SchemaChange {
                    kind: 14,
                    canonical_bytes: body.clone(),
                })
            }
            "key" => changed.idempotency_key = 2028_i32.to_le_bytes().to_vec(),
            "calendar" => {
                let mut changed_creation = creation.clone();
                changed_creation.calendar = "another-calendar".into();
                let canonical_bytes = changed_creation.canonical_bytes().unwrap();
                changed.origin = fa_model::EntryOrigin::Control {
                    control_kind: fa_model::ControlKind::PERIOD_CREATION,
                    spec_body_digest: domain_digest(
                        crate::period_creation::DOMAIN,
                        &[&canonical_bytes],
                    ),
                };
                changed.control = Some(fa_model::ControlPayload::SchemaChange {
                    kind: 13,
                    canonical_bytes,
                });
            }
            "origin" => {
                changed.origin = fa_model::EntryOrigin::Control {
                    control_kind: fa_model::ControlKind::PERIOD_CREATION,
                    spec_body_digest: [119; 32],
                }
            }
            "approvals" => approvals.push(ApprovalRef {
                approval_vid: VId(120),
                approved_digest: entry.proposal_digest,
            }),
            "plan" => plan = Some(fa_model::Oid([121; 32])),
            _ => unreachable!(),
        }
        let altered = changed.seal(approvals, plan).unwrap();
        assert!(
            stage_period_creation_control(
                &mut WriteBatch::new(relation::IN_BOOK),
                &h.book,
                &altered,
                target
            )
            .is_err(),
            "{variant}"
        );
    }
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(
        target,
        vec![label::ENTRY],
        fa_model::entry_mirrors(&entry).unwrap(),
    );
    stage_period_creation_control(&mut batch, &h.book, &entry, target).unwrap();
    let sequence = h.write(batch);
    let row = h.db.vertex(target).unwrap().unwrap();
    let claim =
        h.db.vertex(entry_outcome_vid(&entry.proposal))
            .unwrap()
            .unwrap();
    assert_eq!((row.created_at, claim.created_at), (sequence, sequence));
    assert!(verify_period_creation_recorded(&h.db, &h.book, &row, &entry).unwrap());
    assert!(!verify_control_recorded(&h.db, &row, &entry).unwrap());
    let mut legacy = Harness::source("original period creation without a claim");
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(
        target,
        vec![label::ENTRY],
        fa_model::entry_mirrors(&entry).unwrap(),
    );
    legacy.write(batch);
    let row = legacy.db.vertex(target).unwrap().unwrap();
    assert!(verify_period_creation_recorded(&legacy.db, &legacy.book, &row, &entry).unwrap());
    assert!(
        legacy
            .db
            .vertex(entry_outcome_vid(&entry.proposal))
            .unwrap()
            .is_none()
    );
}

struct Harness {
    runtime: Runtime,
    root: Cx,
    db: Database<MemVfs>,
    book: BookContext,
}

impl Harness {
    fn empty() -> Self {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let db = runtime
            .block_on(Database::open_memory(
                &cx.commit(),
                DatabaseKeys::new([111; 32], DatabaseSecurityNamespaceId([112; 32]), [113; 32]),
            ))
            .unwrap();
        Self {
            runtime,
            root,
            db,
            book: BookContext {
                book_id: Id128([114; 16]),
                calendar: FiscalCalendar::monthly("coverage-test", 1, 1).unwrap(),
                units: UnitRegistry::with_defaults(),
                seal_key: SealKey([115; 32]),
                symbols: SymbolTable::compiled(),
            },
        }
    }

    fn cx(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }

    fn write(&mut self, batch: WriteBatch) -> CommitSeq {
        let cx = self.cx();
        self.runtime
            .block_on(self.db.write(&cx.commit(), batch))
            .unwrap()
    }

    // The private coverage-proof tests need a real, distinct native prefix;
    // populated legacy rebuilds exercise the public producer separately.
    fn source(name: &str) -> Self {
        let mut h = Self::empty();
        let mut batch = WriteBatch::new(relation::IN_BOOK);
        batch.create_vertex(
            book_root(),
            vec![label::BOOK],
            vec![
                (
                    property::BOOK_ID,
                    scalar_bytes("book", h.book.book_id.0.to_vec()).unwrap(),
                ),
                (
                    property::NAME,
                    crate::rows::scalar_text("name", name).unwrap(),
                ),
            ],
        );
        h.write(batch);
        h
    }

    fn coverage(&self, keys_digest: [u8; 32], count: u64) -> Coverage {
        let basis = self.db.frontier().unwrap();
        let mut coverage = Coverage {
            book: self.book.book_id,
            basis,
            source_marker: marker_at(&self.db, basis).unwrap(),
            operator: VId(116),
            epoch: 0,
            entries: count,
            claims_digest: domain_digest(b"fa:test:omitted-outcome-claims:v1", &[]),
            keys_digest,
            authentication: [0; 32],
        };
        coverage.authentication = coverage.authenticate(&self.book).unwrap();
        coverage
    }
}

#[test]
fn authenticated_legacy_keys_remain_reserved_when_claim_roots_were_omitted() {
    let mut h = Harness::source("complete source prefix");
    let occupied = [VId(10_001), VId(10_003), VId(10_005)];
    let mut publication = WriteBatch::new(relation::IN_BOOK);
    let root = keys::stage(&mut publication, h.book.book_id, &occupied).unwrap();
    let coverage = h.coverage(root, occupied.len() as u64);
    stage_coverage(&mut publication, &coverage).unwrap();
    h.write(publication);
    let before = h.db.vertices().unwrap();
    let head = h.db.frontier().unwrap();

    for key in occupied {
        assert!(h.db.vertex(key).unwrap().is_none(), "the claim was omitted");
        let txn = h.db.begin(&h.cx().txn()).unwrap();
        let refusal = require_unused_legacy_key(&txn, &h.db, &h.book, key)
            .unwrap()
            .unwrap_err();
        assert_eq!(
            (refusal.code, refusal.exit),
            (code::IDEMPOTENCY_CONFLICT, exit::CONFLICT)
        );
        txn.abort();
    }
    let txn = h.db.begin(&h.cx().txn()).unwrap();
    require_unused_legacy_key(&txn, &h.db, &h.book, VId(10_002))
        .unwrap()
        .unwrap();
    txn.abort();
    assert_eq!(h.db.frontier().unwrap(), head);
    assert_eq!(h.db.vertices().unwrap(), before);
}

#[test]
fn missing_authenticated_key_nodes_refuse_without_publication() {
    let mut h = Harness::source("source with a reserved key");
    let mut omitted_nodes = WriteBatch::new(relation::IN_BOOK);
    let root = keys::stage(&mut omitted_nodes, h.book.book_id, &[VId(20_001)]).unwrap();
    let coverage = h.coverage(root, 1);
    // The authentic commitment survives, but its point-proof rows do not.
    // Neither membership nor nonmembership may be inferred from absence.
    let mut publication = WriteBatch::new(relation::IN_BOOK);
    stage_coverage(&mut publication, &coverage).unwrap();
    h.write(publication);
    let before = h.db.vertices().unwrap();
    let head = h.db.frontier().unwrap();
    for key in [VId(20_001), VId(20_002)] {
        let txn = h.db.begin(&h.cx().txn()).unwrap();
        let error = require_unused_legacy_key(&txn, &h.db, &h.book, key).unwrap_err();
        assert!(
            matches!(error, KernelError::Corrupt(ref why) if why.contains("missing a node")),
            "{error}"
        );
        txn.abort();
    }
    assert_eq!(h.db.frontier().unwrap(), head);
    assert_eq!(h.db.vertices().unwrap(), before);
}

#[test]
fn authentic_coverage_cannot_move_to_a_divergent_native_prefix() {
    let mut source = Harness::source("source A");
    let mut target = Harness::source("divergent source B");
    let basis = source.db.frontier().unwrap();
    assert_eq!(target.db.frontier().unwrap(), basis);
    assert_eq!(source.book.book_id, target.book.book_id);
    assert_ne!(
        marker_at(&source.db, basis).unwrap(),
        marker_at(&target.db, basis).unwrap()
    );

    let coverage = source.coverage(keys::empty_digest(), 0);
    for h in [&mut source, &mut target] {
        let mut publication = WriteBatch::new(relation::IN_BOOK);
        stage_coverage(&mut publication, &coverage).unwrap();
        h.write(publication);
    }
    let vid = coverage_vid(source.book.book_id);
    let original_row = source.db.vertex(vid).unwrap().unwrap();
    let transplanted = target.db.vertex(vid).unwrap().unwrap();
    assert_eq!(
        original_row.props, transplanted.props,
        "the signature is authentic"
    );
    assert_eq!(
        coverage_of(&source.db, &source.book, &original_row).unwrap(),
        coverage
    );
    assert!(
        original(&target.db, &transplanted).unwrap(),
        "native birth alone is insufficient"
    );
    let head = target.db.frontier().unwrap();
    let before = target.db.vertices().unwrap();
    let txn = target.db.begin(&target.cx().txn()).unwrap();
    let error = require_unused_legacy_key(&txn, &target.db, &target.book, VId(30_001)).unwrap_err();
    assert!(
        matches!(error, KernelError::Corrupt(ref why) if why.contains("source prefix")),
        "{error}"
    );
    txn.abort();
    assert_eq!(target.db.frontier().unwrap(), head);
    assert_eq!(target.db.vertices().unwrap(), before);
}

#[test]
fn genesis_coverage_cannot_share_its_birth_with_a_journal_entry() {
    let mut source = Harness::empty();
    let spec = crate::genesis::BookSpec {
        book_id: source.book.book_id,
        name: "Real genesis".into(),
        base_unit: source.book.units.lookup("USD").unwrap(),
        calendar: source.book.calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    let cx = source.cx();
    source
        .runtime
        .block_on(crate::genesis::create_book(
            &mut source.db,
            &cx,
            &spec,
            &source.book.units,
            &source.book.symbols,
        ))
        .unwrap();
    let vid = coverage_vid(source.book.book_id);
    let row = source.db.vertex(vid).unwrap().unwrap();
    assert!(coverage_of(&source.db, &source.book, &row).is_ok());

    let mut target = Harness::empty();
    let mut planted = WriteBatch::new(relation::IN_BOOK);
    let mut rows = source.db.vertices().unwrap();
    rows.sort_by_key(|row| row.birth_ordinal);
    for row in rows {
        planted.create_vertex(row.vid, row.labels, scalar_props(&row.props).unwrap());
    }
    for edge in source.db.edges_at(source.db.frontier().unwrap()).unwrap() {
        assert_eq!(edge.entry.relation, relation::IN_BOOK);
        planted.add_edge(
            edge.entry.eid,
            edge.entry.src,
            edge.entry.dst,
            scalar_props(&edge.props).unwrap(),
        );
    }
    planted.create_vertex(VId(40_001), vec![label::ENTRY], Vec::new());
    target.write(planted);
    let transplanted = target.db.vertex(vid).unwrap().unwrap();
    assert!(original(&target.db, &transplanted).unwrap());
    // A faithful transplant: its root is the first birth, as the genuine
    // root is, so only the planted Entry can make it refuse.
    let first_birth =
        |db: &fgdb::Database<MemVfs>| db.vertex(book_root()).unwrap().unwrap().birth_ordinal;
    assert_eq!(first_birth(&target.db), first_birth(&source.db));
    let head = target.db.frontier().unwrap();
    let before = target.db.vertices().unwrap();
    let error = coverage_of(&target.db, &target.book, &transplanted).unwrap_err();
    assert!(matches!(error, KernelError::Corrupt(_)), "{error}");
    assert_eq!(target.db.frontier().unwrap(), head);
    assert_eq!(target.db.vertices().unwrap(), before);
}

/// A reopened on-disk book retains no delta batch before its frontier, so
/// its genesis frame is unloaded: coverage is then authenticated from the
/// genesis snapshot. A genuine genesis still verifies; a frame that also
/// births an Entry still refuses.
#[test]
fn genesis_coverage_verifies_after_reopen_when_its_frame_is_unloaded() {
    let h = Harness::empty();
    let cx = h.cx();
    let keys = DatabaseKeys::new([116; 32], DatabaseSecurityNamespaceId([117; 32]), [118; 32]);
    let spec = crate::genesis::BookSpec {
        book_id: h.book.book_id,
        name: "Reopened genesis".into(),
        base_unit: h.book.units.lookup("USD").unwrap(),
        calendar: h.book.calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    let reopened = |plant: bool| {
        let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        let path = vfs.database_dir();
        let mut db = h
            .runtime
            .block_on(Database::create_with_vfs(
                &cx.commit(),
                vfs.clone(),
                &path,
                keys.clone(),
            ))
            .unwrap();
        if plant {
            // The genuine genesis rows, transplanted with an extra Entry.
            let mut source = Harness::empty();
            let source_cx = source.cx();
            source
                .runtime
                .block_on(crate::genesis::create_book(
                    &mut source.db,
                    &source_cx,
                    &spec,
                    &source.book.units,
                    &source.book.symbols,
                ))
                .unwrap();
            let mut planted = WriteBatch::new(relation::IN_BOOK);
            let mut rows = source.db.vertices().unwrap();
            rows.sort_by_key(|row| row.birth_ordinal);
            for row in rows {
                planted.create_vertex(row.vid, row.labels, scalar_props(&row.props).unwrap());
            }
            for edge in source.db.edges_at(source.db.frontier().unwrap()).unwrap() {
                planted.add_edge(
                    edge.entry.eid,
                    edge.entry.src,
                    edge.entry.dst,
                    scalar_props(&edge.props).unwrap(),
                );
            }
            planted.create_vertex(VId(40_002), vec![label::ENTRY], Vec::new());
            h.runtime.block_on(db.write(&cx.commit(), planted)).unwrap();
        } else {
            h.runtime
                .block_on(crate::genesis::create_book(
                    &mut db,
                    &cx,
                    &spec,
                    &h.book.units,
                    &h.book.symbols,
                ))
                .unwrap();
        }
        drop(db);
        let db = h
            .runtime
            .block_on(Database::open_with_vfs(
                &cx.commit(),
                vfs,
                &path,
                keys.clone(),
            ))
            .unwrap();
        assert!(
            db.delta_index().unwrap().get(CommitSeq(1)).is_none(),
            "the reopened database must not retain the genesis frame"
        );
        db
    };

    let genuine = reopened(false);
    let row = genuine
        .vertex(coverage_vid(h.book.book_id))
        .unwrap()
        .unwrap();
    assert!(coverage_of(&genuine, &h.book, &row).is_ok());

    let planted = reopened(true);
    let row = planted
        .vertex(coverage_vid(h.book.book_id))
        .unwrap()
        .unwrap();
    let error = coverage_of(&planted, &h.book, &row).unwrap_err();
    assert!(matches!(error, KernelError::Corrupt(_)), "{error}");
}
