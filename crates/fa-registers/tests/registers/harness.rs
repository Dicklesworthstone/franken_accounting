//! Shared in-memory substrate harness for the split `fa-registers` integration
//! test binaries (`fa-r8zg.5`).
#![allow(dead_code, unused_imports)]

pub(crate) use asupersync::runtime::{Runtime, RuntimeBuilder};
pub(crate) use asupersync::{Budget, Cx};
pub(crate) use fa_journal::evidence::{Document, add_document};
pub(crate) use fa_journal::fx::FxRateTerms;
pub(crate) use fa_journal::rows::edge_id;
pub(crate) use fa_journal::*;
pub(crate) use fa_model::obligation::{
    InlineObligationTerms, ObligationInstallment, ObligationStatus,
};
pub(crate) use fa_model::symbols::{label, property, relation};
pub(crate) use fa_model::{
    AccountType, ControlPayload, Disposition, EntryClass, EntryOrigin, EntryPayload, Erasable,
    EvidenceRef, Id128, LegPayload, Oid, Pending, SealKey, Supersession, SupersessionKind,
    SymbolTable, account_vid, period_vid,
};
pub(crate) use fa_money::{Amount, Side, UnitId, UnitRegistry};
pub(crate) use fa_registers::open_items::aging::{
    AgingBuckets, DueDateAging, Unscheduled, due_date_aging, effective_date_aging,
};
pub(crate) use fa_registers::{
    Advance, CacheStatus, Cell, CellKey, Fold, RegisterError, Verification, balance_as_of,
    fold_period, fold_period_at, fold_periods_at, materialize, materialize_periods,
    period_activity, period_activity_excluding_classes, rebuild, rebuild_periods,
    rebuild_reads_are_shared, register_vid, trial_balance, trial_balance_at, verify_period,
    verify_period_with_context, verify_periods_with_context, verify_periods_with_context_counted,
};
pub(crate) use fa_time::{DateDay, FiscalCalendar, PeriodKind, PeriodTransition};
pub(crate) use fgdb::{Database, DatabaseKeys, MemVfs, WriteBatch};
pub(crate) use fgdb_types::context::PurposeContexts;
pub(crate) use fgdb_types::ids::DatabaseSecurityNamespaceId;
pub(crate) use fgdb_types::{CanonicalScalar, CommitSeq, VId};

pub(crate) const PRINCIPAL: VId = VId(7);

pub(crate) struct Harness {
    pub(crate) runtime: Runtime,
    pub(crate) root: Cx,
    pub(crate) db: Database<MemVfs>,
    pub(crate) book: BookContext,
    pub(crate) usd: UnitId,
    pub(crate) cash: VId,
    pub(crate) rent: VId,
    pub(crate) march: String,
    pub(crate) evidence: Vec<EvidenceRef>,
}

impl Harness {
    pub(crate) fn ctx(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }

    pub(crate) fn materialize_march(&mut self) -> Fold {
        self.materialize_period(&self.march.clone())
    }

    pub(crate) fn materialize_period(&mut self, period: &str) -> Fold {
        let fold = fold_period(&self.db, &self.book, period).expect("journal fold");
        let ctx = self.ctx();
        self.runtime
            .block_on(async { materialize(&mut self.db, &ctx, &self.book, &fold).await })
            .expect("materialize current journal fold");
        let verified = verify_period(&self.db, &self.book, period).expect("verify repaired cells");
        assert!(verified.is_green(), "{verified:?}");
        assert_eq!(verified.refold_digest, fold.fold_digest);
        assert_eq!(fold_period(&self.db, &self.book, period).unwrap(), fold);
        fold
    }

    pub(crate) fn write_derived(&mut self, batch: WriteBatch) {
        let ctx = self.ctx();
        self.runtime
            .block_on(async { self.db.write(&ctx.commit(), batch).await })
            .expect("plant derived-register corruption in the real substrate");
    }

    pub(crate) fn assert_not_green(&self, fault: &str) {
        match verify_period(&self.db, &self.book, &self.march) {
            Ok(v) => assert!(!v.is_green(), "{fault} was accepted: {v:?}"),
            Err(RegisterError::Kernel(KernelError::Corrupt(_))) => {}
            Err(e) => panic!("{fault}: unexpected failure rather than detected corruption: {e}"),
        }
    }

    pub(crate) fn plant_zero_phantom(&mut self, fold: &Fold, linked: bool) -> VId {
        // This account exists in the chart but has no journal contribution.
        let key = CellKey {
            account: account_vid(self.book.book_id, "7000"),
            unit_id: self.usd.0,
            period: self.march.clone(),
        };
        let rvid = register_vid(self.book.book_id, &key);
        let mut batch = WriteBatch::new(relation::IN_PERIOD);
        batch.create_vertex(
            rvid,
            vec![label::REGISTER],
            vec![
                (
                    property::BOOK_ID,
                    scalar_bytes(self.book.book_id.0.to_vec()),
                ),
                (
                    property::ACCOUNT_REF,
                    scalar_bytes(key.account.0.to_le_bytes().to_vec()),
                ),
                (
                    property::UNIT_ID,
                    CanonicalScalar::Int(i64::from(key.unit_id)),
                ),
                (
                    property::EFFECTIVE_PERIOD,
                    CanonicalScalar::ucs_basic_text(&self.march).unwrap(),
                ),
                (
                    property::DEBITS_POSTED,
                    scalar_bytes(0i128.to_le_bytes().to_vec()),
                ),
                (
                    property::CREDITS_POSTED,
                    scalar_bytes(0i128.to_le_bytes().to_vec()),
                ),
                (property::ENTRY_COUNT, CanonicalScalar::Int(0)),
                (
                    property::DEBITS_PENDING,
                    scalar_bytes(0i128.to_le_bytes().to_vec()),
                ),
                (
                    property::CREDITS_PENDING,
                    scalar_bytes(0i128.to_le_bytes().to_vec()),
                ),
                (property::PENDING_COUNT, CanonicalScalar::Int(0)),
                (
                    property::WATERMARK,
                    CanonicalScalar::Int(i64::try_from(fold.watermark.map_or(0, |w| w.0)).unwrap()),
                ),
                // Copy the true digest: comparing only this claim is insufficient.
                (
                    property::FA_FOLD_DIGEST,
                    scalar_bytes(fold.fold_digest.to_vec()),
                ),
            ],
        );
        if linked {
            let pvid = period_vid(&self.book.calendar.id, &self.march);
            batch.add_edge(edge_id(relation::IN_PERIOD, rvid, pvid), rvid, pvid, vec![]);
        }
        self.write_derived(batch);
        rvid
    }

    pub(crate) fn post_rent(&mut self, cents: i128, key: &[u8]) -> Posted {
        self.post_expense(self.rent, cents, key)
    }

    pub(crate) fn post_expense(&mut self, expense: VId, cents: i128, key: &[u8]) -> Posted {
        let legs = vec![
            LegPayload::simple(Side::Debit, expense, Amount::new(self.usd, cents)),
            LegPayload::simple(Side::Credit, self.cash, Amount::new(self.usd, cents)),
        ];
        self.commit(self.proposal(legs, key, EntryClass::ORIGINAL))
    }

    pub(crate) fn proposal(
        &self,
        legs: Vec<LegPayload>,
        key: &[u8],
        class: EntryClass,
    ) -> EntryPayload {
        EntryPayload {
            schema_minor: 0,
            book_id: self.book.book_id,
            branch_id: Id128::TRUNK,
            class,
            effective_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
            document_date: None,
            description: Erasable::seal(
                &"rent".to_string(),
                None,
                &self.book.seal_key,
                [1; 32],
                [2; 24],
            ),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([1; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: self.evidence.clone(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
    }

    pub(crate) fn commit(&mut self, proposal: EntryPayload) -> Posted {
        let req = PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).expect("post"),
        };
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .expect("kernel")
            .expect("admitted")
    }

    pub(crate) fn hold(&mut self, legs: Vec<LegPayload>, key: &[u8]) -> Posted {
        let mut proposal = self.proposal(legs, key, EntryClass::PENDING);
        proposal.pending = Some(Pending {
            timeout_ns: None,
            resolution_of: None,
            disposition: None,
        });
        self.commit(proposal)
    }

    pub(crate) fn expense_legs(&self, cents: i128) -> Vec<LegPayload> {
        vec![
            LegPayload::simple(Side::Debit, self.rent, Amount::new(self.usd, cents)),
            LegPayload::simple(Side::Credit, self.cash, Amount::new(self.usd, cents)),
        ]
    }

    pub(crate) fn open_april(&mut self) -> String {
        let date = DateDay::from_ymd(2026, 4, 15).unwrap();
        let april = self
            .book
            .calendar
            .periods_for_year(2026)
            .unwrap()
            .into_iter()
            .find(|p| p.contains(date) && p.kind == PeriodKind::Normal)
            .unwrap()
            .code;
        let ctx = self.ctx();
        self.runtime
            .block_on(async {
                transition_period(
                    &mut self.db,
                    &ctx,
                    &self.book,
                    &april,
                    PeriodTransition::Open,
                    PRINCIPAL,
                    1,
                    b"open-april",
                    Erasable::seal(
                        &"April".to_string(),
                        None,
                        &self.book.seal_key,
                        [7; 32],
                        [8; 24],
                    ),
                    &Capability::embedded(PRINCIPAL, &["close"]).expect("close"),
                    &[],
                )
                .await
            })
            .expect("kernel")
            .expect("opens April");
        april
    }
}

pub(crate) fn scalar_bytes(bytes: Vec<u8>) -> CanonicalScalar {
    CanonicalScalar::bytes(bytes).unwrap()
}

pub(crate) fn assert_cell(cells: &[Cell], account: VId, expected: (i128, i128, u64)) {
    let cell = cells.iter().find(|c| c.key.account == account).unwrap();
    assert_eq!((cell.debits, cell.credits, cell.entry_count), expected);
}

pub(crate) fn harness() -> Harness {
    let runtime = RuntimeBuilder::new().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0x6a; 32],
        DatabaseSecurityNamespaceId([0x6b; 32]),
        [0x6c; 32],
    );
    let mut db = runtime
        .block_on(async { Database::open_memory(&ctx.commit(), keys).await })
        .expect("open");
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let book_id = Id128([8; 16]);
    let spec = BookSpec {
        book_id,
        name: "Reg Co".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    let symbols = SymbolTable::compiled();
    runtime
        .block_on(async { create_book(&mut db, &ctx, &spec, &units, &symbols).await })
        .expect("create_book");
    let book = BookContext {
        book_id,
        calendar,
        units,
        seal_key: SealKey([0x11; 32]),
        symbols,
    };
    let chart = vec![
        AccountSpec {
            code: "1000".into(),
            name: "Cash".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "6000".into(),
            name: "Rent".into(),
            account_type: 5,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "7000".into(),
            name: "Utilities".into(),
            account_type: 5,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ];
    let day = DateDay::from_ymd(2026, 1, 1).unwrap();
    runtime
        .block_on(async {
            install_chart(
                &mut db,
                &ctx,
                &book,
                &chart,
                PRINCIPAL,
                day,
                b"chart",
                Erasable::seal(&"chart".to_string(), None, &book.seal_key, [5; 32], [6; 24]),
                &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("kernel")
        .expect("installs");
    let (_, periods) = runtime
        .block_on(async {
            create_periods(
                &mut db,
                &ctx,
                &book,
                2026,
                fgdb_types::VId(1),
                fa_model::Erasable::seal(
                    &"periods".to_string(),
                    None,
                    &book.seal_key,
                    [1; 32],
                    [2; 24],
                ),
                &fa_journal::Capability::embedded(fgdb_types::VId(1), &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("periods")
        .expect("admitted");
    let march = periods
        .iter()
        .find(|p| {
            p.contains(DateDay::from_ymd(2026, 3, 15).unwrap()) && p.kind == PeriodKind::Normal
        })
        .unwrap()
        .code
        .clone();
    runtime
        .block_on(async {
            transition_period(
                &mut db,
                &ctx,
                &book,
                &march,
                PeriodTransition::Open,
                PRINCIPAL,
                1,
                b"open",
                Erasable::seal(
                    &"period".to_string(),
                    None,
                    &book.seal_key,
                    [3; 32],
                    [4; 24],
                ),
                &Capability::embedded(PRINCIPAL, &["close"]).expect("close"),
                &[],
            )
            .await
        })
        .expect("kernel")
        .expect("opens");
    let source = Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"INVOICE (registers fixture source document)".to_vec(),
    };
    runtime
        .block_on(async { add_document(&mut db, &ctx, &book, &source).await })
        .expect("kernel")
        .expect("the fixture document is admitted");
    Harness {
        runtime,
        root,
        db,
        cash: account_vid(book_id, "1000"),
        rent: account_vid(book_id, "6000"),
        book,
        usd,
        march,
        evidence: vec![source.evidence_ref(1)],
    }
}
