use asupersync::Budget;
use asupersync::runtime::RuntimeBuilder;
use fa_model::entry::SCHEMA_MINOR;
use fa_model::{
    EntryClass, EntryOrigin, EntryPayload, EntryRef, Erasable, EvidenceRef, Id128, LegPayload, Oid,
    Pending, PeriodRef, SealKey, Supersession, SupersessionKind, SymbolTable,
};
use fa_money::{Amount, Side, UnitRegistry};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_time::{DateDay, FiscalCalendar, PeriodKind, PeriodTransition};
use fgdb::{Database, DatabaseKeys};
use fgdb_types::context::PurposeContexts;
use fgdb_types::ids::DatabaseSecurityNamespaceId;
use fgdb_types::{CommitSeq, VId};

use super::lineage::{reclassification_admissible, revision_admissible};
use super::{Capability, DerivationBasis, PostRequest, post};
use crate::genesis::{AccountSpec, BookContext, BookSpec, UnitPolicy};
use crate::migration::{RunBody, RunControlRequest, RunMode, TrialBalanceLine, open_proposal};
use crate::refusal::{Refusal, code, exit};

/// fa-nkew: a recorded key turns a request that no longer derives into a key
/// conflict, which still says why. It never hides a refusal of authority.
#[test]
fn a_recorded_key_explains_a_refused_request_and_keeps_a_refused_caller() {
    let basis = |recorded| DerivationBasis {
        at: CommitSeq(7),
        recorded,
    };
    let empty = Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        "the source balance is zero",
        "law",
        "fix",
    );
    let revoked = Refusal::new(
        code::CAPABILITY,
        exit::SAFETY,
        "the capability was revoked",
        "law",
        "fix",
    );

    let conflict = basis(Some(VId(0x5a))).refused(empty.clone());
    assert_eq!(
        (conflict.code, conflict.exit),
        (code::IDEMPOTENCY_CONFLICT, exit::CONFLICT)
    );
    let entry = format!("{:032x}", 0x5a);
    for part in [entry.as_str(), "the source balance is zero"] {
        assert!(conflict.message.contains(part), "{conflict}");
    }
    assert_eq!(basis(Some(VId(0x5a))).refused(revoked.clone()), revoked);
    assert_eq!(basis(None).refused(empty.clone()), empty);
}

#[test]
fn reclassification_and_revision_refuse_non_entry_pending_and_unfinalized_migration_targets() {
    const PREPARER: VId = VId(91);
    const REVIEWER: VId = VId(92);

    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0x31; 32],
        DatabaseSecurityNamespaceId([0x32; 32]),
        [0x33; 32],
    );
    let mut db = runtime
        .block_on(Database::open_memory(&ctx.commit(), keys))
        .unwrap();
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let symbols = SymbolTable::compiled();
    let opening_date = DateDay::from_ymd(2026, 1, 1).unwrap();
    let go_live_date = DateDay::from_ymd(2026, 3, 1).unwrap();
    let spec = BookSpec {
        book_id: Id128([0x34; 16]),
        name: "post-target-admissibility".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: Some(go_live_date),
    };
    runtime
        .block_on(crate::genesis::create_book(
            &mut db, &ctx, &spec, &units, &symbols,
        ))
        .unwrap();
    let book = BookContext {
        book_id: spec.book_id,
        calendar,
        units,
        seal_key: SealKey([0x35; 32]),
        symbols,
    };
    let cap =
        Capability::embedded(PREPARER, &["post", "schema_change", "close", "migrate"]).unwrap();
    let cap_rev = Capability::embedded(REVIEWER, &["approve"]).unwrap();
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let seal = |text: &str, nonce: u8| {
        Erasable::seal(
            &text.to_string(),
            None,
            &book.seal_key,
            [nonce; 32],
            [nonce; 24],
        )
    };
    let open_leaf =
        |db: &mut Database<_>, code_str: &str, account_type: u8, key: &[u8], nonce: u8| {
            let acc_spec = AccountSpec {
                code: code_str.into(),
                name: code_str.into(),
                account_type,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            };
            runtime
                .block_on(crate::chart::open_account(
                    db,
                    &ctx,
                    &book,
                    &acc_spec,
                    opening_date,
                    None,
                    PREPARER,
                    day,
                    key,
                    seal(code_str, nonce),
                    &cap,
                ))
                .unwrap()
                .unwrap()
                .account_vid
        };
    let cash = open_leaf(&mut db, "1000", 1, b"cash", 1);
    let rent = open_leaf(&mut db, "6100", 5, b"rent", 2);
    let misc = open_leaf(&mut db, "6200", 5, b"misc", 3);

    runtime
        .block_on(crate::period_creation::create_periods(
            &mut db,
            &ctx,
            &book,
            2026,
            PREPARER,
            seal("create 2026", 4),
            &cap,
        ))
        .unwrap()
        .unwrap();
    runtime
        .block_on(crate::period::transition_period(
            &mut db,
            &ctx,
            &book,
            "FY2026-P03",
            PeriodTransition::Open,
            PREPARER,
            1,
            b"open-p03",
            seal("open p03", 5),
            &cap,
            &[],
        ))
        .unwrap()
        .unwrap();

    let policy = EvidencePolicy::embedded().unwrap();
    let invoice_kind = policy.kind_by_name("Invoice").unwrap().tag;
    let inv = runtime
        .block_on(crate::upload::upload_document(
            &mut db,
            &ctx,
            &book,
            &cap,
            crate::upload::UploadRequest {
                kind: invoice_kind,
                mime: "text/plain".into(),
                bytes: b"invoice-doc".to_vec(),
                asserted_grade: None,
            },
        ))
        .unwrap()
        .unwrap();
    runtime
        .block_on(crate::attestation::record_review(
            &mut db,
            &ctx,
            &book,
            &cap_rev,
            None,
            REVIEWER,
            inv.oid,
            vec![],
        ))
        .unwrap()
        .unwrap();
    let inv_ref = EvidenceRef {
        document_oid: inv.oid,
        doc_commit: inv.doc_commit,
        role: 1,
    };

    let std_legs = vec![
        LegPayload::simple(Side::Debit, rent, Amount::new(usd, 1_000)),
        LegPayload::simple(Side::Credit, cash, Amount::new(usd, 1_000)),
    ];
    let mk_entry = |class: EntryClass,
                    legs: Vec<LegPayload>,
                    pending: Option<Pending>,
                    supersession: Vec<Supersession>,
                    key: &[u8],
                    nonce: u8| {
        let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
        EntryPayload {
            schema_minor: SCHEMA_MINOR,
            book_id: book.book_id,
            branch_id: Id128::TRUNK,
            class,
            effective_date: day,
            document_date: None,
            description: seal("post target test", nonce),
            effective_period: None,
            legs,
            control: None,
            unit_totals,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([nonce; 32]),
                intent_kind: 1,
            },
            principal_ref: PREPARER,
            session_ref: None,
            evidence: vec![inv_ref],
            supersession,
            pending,
            external_ids: vec![],
            tags: vec![],
            extensions: vec![],
        }
    };

    // 1. Standing Original entry (positive control).
    let orig = runtime
        .block_on(post(
            &mut db,
            &ctx,
            &book,
            PostRequest {
                proposal: mk_entry(
                    EntryClass::ORIGINAL,
                    std_legs.clone(),
                    None,
                    vec![],
                    b"orig",
                    10,
                ),
                approvals: vec![],
                capability: cap.clone(),
                plan_certificate: None,
            },
        ))
        .unwrap()
        .unwrap()
        .entry_ref();

    // 2. Pending hold entry (never posts; must be refused by revision_admissible).
    let pending_ref = runtime
        .block_on(post(
            &mut db,
            &ctx,
            &book,
            PostRequest {
                proposal: mk_entry(
                    EntryClass::PENDING,
                    std_legs.clone(),
                    Some(Pending {
                        timeout_ns: None,
                        resolution_of: None,
                        disposition: None,
                    }),
                    vec![],
                    b"pend",
                    11,
                ),
                approvals: vec![],
                capability: cap.clone(),
                plan_certificate: None,
            },
        ))
        .unwrap()
        .unwrap()
        .entry_ref();

    // 3. Unfinalized Migration chunk (not visible; must be refused by revision_admissible).
    let body = RunBody {
        book_id: book.book_id,
        run_key: "mig-1".into(),
        source_system: "legacy".into(),
        mode: RunMode::OpeningOnly,
        trial_balance: inv.oid,
        opening_date,
        lines: vec![
            TrialBalanceLine {
                account_code: "1000".into(),
                unit: usd,
                mantissa: -1_000,
            },
            TrialBalanceLine {
                account_code: "6100".into(),
                unit: usd,
                mantissa: 1_000,
            },
        ],
        periods: Vec::new(),
        detail_base: Vec::new(),
        sole_opening_source: false,
    };
    let open_prop = open_proposal(
        &book,
        PREPARER,
        &body,
        vec![inv_ref],
        b"open-mig-1",
        seal("open mig", 12),
    )
    .unwrap();
    let run = runtime
        .block_on(crate::migration::open_run(
            &mut db,
            &ctx,
            &book,
            &body,
            RunControlRequest {
                proposal: open_prop,
                capability: cap.clone(),
                approvals: vec![],
            },
        ))
        .unwrap()
        .unwrap()
        .run;
    let opening_code = book
        .calendar
        .periods_for_year(2026)
        .unwrap()
        .into_iter()
        .find(|p| p.kind == PeriodKind::Opening)
        .unwrap()
        .code;
    let mut mig_prop = mk_entry(EntryClass::MIGRATION, std_legs, None, vec![], b"mig-c1", 13);
    mig_prop.effective_date = opening_date;
    mig_prop.effective_period = Some(PeriodRef {
        calendar: book.calendar.id.clone(),
        code: opening_code,
    });
    mig_prop.origin = EntryOrigin::Migration {
        run_ref: run,
        source_system: "legacy".into(),
        source_id: seal("src-1", 14),
        source_recorded_at_ns: None,
        source_entered_by: None,
        source_approved_by: None,
        batch_oid: inv.oid,
    };
    let mig_digest = mig_prop.proposal_digest().unwrap();
    let mig_approvals: Vec<_> = [REVIEWER, VId(3)]
        .into_iter()
        .map(|approver| {
            runtime
                .block_on(crate::signed_approval::approve(
                    &mut db,
                    &ctx,
                    &book,
                    crate::policy::ApprovalRequest {
                        capability: Capability::embedded(approver, &["approve"]).unwrap(),
                        approved_proposal_digest: mig_digest,
                        role: 0,
                    },
                    None,
                ))
                .unwrap()
                .unwrap()
                .approval()
        })
        .collect();
    let mig_ref = runtime
        .block_on(post(
            &mut db,
            &ctx,
            &book,
            PostRequest {
                proposal: mig_prop,
                approvals: mig_approvals,
                capability: cap,
                plan_certificate: None,
            },
        ))
        .unwrap()
        .unwrap()
        .entry_ref();

    let reclass_prop = |target: EntryRef| {
        mk_entry(
            EntryClass::RECLASSIFICATION,
            vec![
                LegPayload::simple(Side::Debit, misc, Amount::new(usd, 500)),
                LegPayload::simple(Side::Credit, rent, Amount::new(usd, 500)),
            ],
            None,
            vec![Supersession {
                target,
                kind: SupersessionKind::Reclassifies,
                reason_code: 1,
            }],
            b"reclass",
            20,
        )
    };
    let rev_prop = |target: EntryRef| {
        mk_entry(
            EntryClass::REVISION,
            vec![
                LegPayload::simple(Side::Debit, misc, Amount::new(usd, 100)),
                LegPayload::simple(Side::Credit, cash, Amount::new(usd, 100)),
            ],
            None,
            vec![Supersession {
                target,
                kind: SupersessionKind::Revises,
                reason_code: 1,
            }],
            b"rev",
            21,
        )
    };

    let non_entry = EntryRef {
        vid: cash,
        entry_digest: [0xaa; 32],
    };
    let txn_cx = ctx.txn();
    let txn = db.begin(&txn_cx).unwrap();

    // Non-Entry VId (account vertex) must return a lawful Refusal, never KernelError::Corrupt.
    let r_reclass = reclassification_admissible(
        &txn,
        &db,
        &ctx,
        &book,
        usd,
        non_entry,
        &reclass_prop(non_entry),
    )
    .expect("non-Entry target must refuse, not error as Corrupt")
    .expect_err("account VId is not a committed entry");
    assert_eq!(r_reclass.code, code::RECLASSIFICATION_SHAPE);
    assert_eq!(r_reclass.exit, exit::REFUSAL);

    let r_rev_non_entry = revision_admissible(&txn, &db, &book, non_entry, &rev_prop(non_entry))
        .expect("non-Entry target must refuse, not error as Corrupt")
        .expect_err("account VId is not a committed entry");
    assert_eq!(r_rev_non_entry.code, code::REVISION_SHAPE);
    assert_eq!(r_rev_non_entry.exit, exit::REFUSAL);

    // Pending hold must be refused by revision_admissible.
    let r_rev_pending = revision_admissible(&txn, &db, &book, pending_ref, &rev_prop(pending_ref))
        .expect("Pending target must refuse")
        .expect_err("Pending reservation cannot be revised");
    assert_eq!(r_rev_pending.code, code::REVISION_SHAPE);
    assert_eq!(r_rev_pending.exit, exit::REFUSAL);
    assert!(r_rev_pending.message.contains("Pending"));

    // Unfinalized Migration chunk must be refused by revision_admissible.
    let r_rev_mig = revision_admissible(&txn, &db, &book, mig_ref, &rev_prop(mig_ref))
        .expect("unfinalized Migration target must refuse")
        .expect_err("unfinalized migration chunk cannot be revised");
    assert_eq!(r_rev_mig.code, code::REVISION_SHAPE);
    assert_eq!(r_rev_mig.exit, exit::REFUSAL);
    assert!(r_rev_mig.message.contains("migration"));

    // Positive control: standing Original entry is admitted by both.
    reclassification_admissible(&txn, &db, &ctx, &book, usd, orig, &reclass_prop(orig))
        .unwrap()
        .expect("standing Original entry must be reclassifiable");
    revision_admissible(&txn, &db, &book, orig, &rev_prop(orig))
        .unwrap()
        .expect("standing Original entry must be revisable");
    txn.abort();
}
