//! Network tracing through real admitted journal entries, not synthetic flows.

use std::cell::Cell;

use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::{Budget, Cx};
use fa_journal::*;
use fa_lantern::{Cite, LanternError, Params, ProcedureRun, catalog};
use fa_model::{
    AccountType, EntryClass, EntryOrigin, EntryPayload, Erasable, EvidenceRef, Id128,
    LEGAL_ENTITY_DIMENSION, LegPayload, Oid, SealKey, SymbolTable, account_vid, entity_value_vid,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fgdb::{Database, DatabaseKeys, MemVfs};
use fgdb_types::context::PurposeContexts;
use fgdb_types::ids::DatabaseSecurityNamespaceId;
use fgdb_types::{CommitSeq, VId};

#[path = "../../fa-journal/tests/support/foreign_money.rs"]
mod foreign_money;

const PRINCIPAL: VId = VId(7);
const IDS: [&str; 4] = [
    "trace.network_libr",
    "trace.network_fifo",
    "trace.network_lifo",
    "trace.network_pro_rata",
];

fn day(n: u8) -> DateDay {
    DateDay::from_ymd(2026, 1, n).unwrap()
}

struct Fixture {
    runtime: Runtime,
    root: Cx,
    db: Database<MemVfs>,
    book: BookContext,
    usd: UnitId,
    jpy: UnitId,
    evidence: Vec<EvidenceRef>,
    nonce: u8,
}

impl Fixture {
    fn new(seed: u8) -> Self {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let ctx = PurposeContexts::narrow_runtime_root(&root);
        let keys = DatabaseKeys::new(
            [seed; 32],
            DatabaseSecurityNamespaceId([seed; 32]),
            [seed; 32],
        );
        let mut db = runtime
            .block_on(async { Database::open_memory(&ctx.commit(), keys).await })
            .unwrap();
        let units = UnitRegistry::with_defaults();
        let usd = units.lookup("USD").unwrap();
        let jpy = units.lookup("JPY").unwrap();
        let book_id = Id128([seed; 16]);
        let calendar = FiscalCalendar::monthly("network", 1, 1).unwrap();
        let spec = BookSpec {
            book_id,
            name: "Network tracing fixture".into(),
            base_unit: usd,
            calendar: calendar.clone(),
            time_zone_policy: None,
            opening_date: None,
            entities: vec![
                genesis::LegalEntitySpec {
                    code: "A".into(),
                    name: "Entity A".into(),
                    functional_unit: usd,
                },
                genesis::LegalEntitySpec {
                    code: "B".into(),
                    name: "Entity B".into(),
                    functional_unit: usd,
                },
            ],
        };
        let symbols = SymbolTable::compiled();
        runtime
            .block_on(async { create_book(&mut db, &ctx, &spec, &units, &symbols).await })
            .unwrap();
        let book = BookContext {
            book_id,
            calendar,
            units,
            seal_key: SealKey([seed; 32]),
            symbols,
        };
        let chart: Vec<AccountSpec> = [
            ("1000", AccountType::ASSET),
            ("1010", AccountType::ASSET),
            ("1020", AccountType::ASSET),
            ("3000", AccountType::EQUITY),
            ("4000", AccountType::REVENUE),
            ("6000", AccountType::EXPENSE),
        ]
        .into_iter()
        .map(|(code, kind)| AccountSpec {
            code: code.into(),
            name: code.into(),
            account_type: kind.0,
            normal_balance: u8::from(matches!(kind, AccountType::EQUITY | AccountType::REVENUE)),
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        })
        .collect();
        let seal =
            |text: &str| Erasable::seal(&text.to_string(), None, &book.seal_key, [1; 32], [1; 24]);
        runtime
            .block_on(async {
                install_chart(
                    &mut db,
                    &ctx,
                    &book,
                    &chart,
                    PRINCIPAL,
                    day(1),
                    b"chart",
                    seal("chart"),
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .unwrap()
            .unwrap();
        runtime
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
                    &fa_journal::Capability::embedded(fgdb_types::VId(1), &["schema_change"])
                        .unwrap(),
                )
                .await
            })
            .unwrap()
            .unwrap();
        runtime
            .block_on(async {
                transition_period(
                    &mut db,
                    &ctx,
                    &book,
                    "FY2026-P01",
                    PeriodTransition::Open,
                    PRINCIPAL,
                    1,
                    b"open",
                    seal("open"),
                    &Capability::embedded(PRINCIPAL, &["close"]).unwrap(),
                    &[],
                )
                .await
            })
            .unwrap()
            .unwrap();
        let source = Document {
            book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: b"Admitted transfer evidence, network integration fixture".to_vec(),
        };
        runtime
            .block_on(async { evidence::add_document(&mut db, &ctx, &book, &source).await })
            .unwrap()
            .unwrap();
        Self {
            runtime,
            root,
            db,
            book,
            usd,
            jpy,
            evidence: vec![source.evidence_ref(1)],
            nonce: 1,
        }
    }

    fn account(&self, code: &str) -> VId {
        account_vid(self.book.book_id, code)
    }

    fn leg(
        &self,
        entity: &str,
        unit: UnitId,
        account: &str,
        side: Side,
        amount: i128,
    ) -> LegPayload {
        let mut leg = LegPayload::simple(side, self.account(account), Amount::new(unit, amount));
        leg.dimension_set = vec![(
            LEGAL_ENTITY_DIMENSION,
            entity_value_vid(self.book.book_id, entity),
        )];
        leg
    }

    fn transfer(
        &mut self,
        entity: &str,
        unit: UnitId,
        date: u8,
        from: &str,
        to: &str,
        amount: i128,
    ) -> VId {
        self.post(
            date,
            vec![
                self.leg(entity, unit, to, Side::Debit, amount),
                self.leg(entity, unit, from, Side::Credit, amount),
            ],
        )
    }

    fn post(&mut self, date: u8, legs: Vec<LegPayload>) -> VId {
        self.nonce += 1;
        let proposal = EntryPayload {
            schema_minor: 0,
            book_id: self.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day(date),
            document_date: None,
            description: Erasable::seal(
                &"Network fixture transfer".to_string(),
                None,
                &self.book.seal_key,
                [self.nonce; 32],
                [self.nonce; 24],
            ),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: vec![self.nonce],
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
        };
        let ctx = PurposeContexts::narrow_runtime_root(&self.root);
        let valued = foreign_money::at_par(&mut self.db, &ctx, &self.book, proposal);
        let request = PostRequest {
            proposal: self.runtime.block_on(valued),
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        };
        let posted = self
            .runtime
            .block_on(async { post(&mut self.db, &ctx, &self.book, request).await })
            .unwrap()
            .unwrap();
        match posted {
            Posted::Committed { entry_ref, .. } => entry_ref.vid,
            _ => panic!("fresh posting did not commit"),
        }
    }

    fn run(
        &self,
        id: &str,
        source: VId,
        cutoff: u8,
        known_at: Option<CommitSeq>,
        bounds: &[(&str, i128)],
    ) -> Result<ProcedureRun, LanternError> {
        let mut params = Params::defaults(id)?;
        for (name, value) in bounds {
            params = params.set(name, *value)?;
        }
        let p = catalog::build(
            id,
            params,
            catalog::Inputs {
                account: Some(self.account("1000")),
                source: Some(source),
            },
        )?;
        fa_lantern::run(
            &self.db,
            &PurposeContexts::narrow_runtime_root(&self.root).query(),
            &self.book,
            known_at,
            Some(day(cutoff)),
            p.as_ref(),
        )
    }

    fn amount(&self, run: &ProcedureRun, account: &str, name: &str) -> i128 {
        run.findings
            .iter()
            .filter(|f| {
                f.cites.first() == Some(&Cite::Account(self.account(account)))
                    && f.statistic.name == name
            })
            .map(|f| f.statistic.value)
            .sum()
    }
}

#[test]
fn network_runtime_budget_interrupts_projection_before_building_the_full_matrix() {
    let mut f = Fixture::new(0x79);
    let source = f.transfer("A", f.usd, 1, "3000", "1000", 100);
    f.transfer("A", f.usd, 2, "1000", "1010", 80);
    let before = f.db.frontier().unwrap();
    let cx = PurposeContexts::narrow_runtime_root(&f.root).query();
    let snapshot = fa_lantern::Snapshot::read(&f.db, &cx, &f.book, None, Some(day(31))).unwrap();
    for id in IDS {
        let procedure = catalog::build(
            id,
            Params::defaults(id).unwrap(),
            catalog::Inputs {
                account: Some(f.account("1000")),
                source: Some(source),
            },
        )
        .unwrap();
        // The first entry and its two legs cost three units. Its single
        // transport cell costs 257, before allocating the matrix. Waiting
        // for both entries instead reports 520 and fails this assertion.
        let error =
            fa_lantern::run_over_metered(&snapshot, &f.book, procedure.as_ref(), Some(6), None)
                .expect_err("the runtime budget stops projection before the second entry");
        assert!(
            matches!(
                error,
                LanternError::BudgetExhausted {
                    used: 260,
                    budget: 6,
                    ..
                }
            ),
            "{id}: {error:?}"
        );
        assert_eq!(f.db.frontier().unwrap(), before);
    }
}

#[test]
fn network_runtime_budget_interrupts_the_engine_and_exact_budget_preserves_the_schedule() {
    // Deterministic cancellation injection on the third poll: after the
    // runner's entry checkpoint and the projection's first work charge.
    // FIFO/LIFO must observe it inside the engine, before the full schedule.
    struct CancelOnThirdPoll(Cell<u64>);
    impl fa_lantern::Cancellation for CancelOnThirdPoll {
        fn cancelled(&self) -> bool {
            let polls = self.0.get().checked_add(1).unwrap();
            self.0.set(polls);
            polls >= 3
        }
    }
    let mut f = Fixture::new(0x7a);
    let source = f.transfer("A", f.usd, 1, "3000", "1000", 100);
    f.transfer("A", f.usd, 2, "1000", "1010", 80);
    let before = f.db.frontier().unwrap();
    let cx = PurposeContexts::narrow_runtime_root(&f.root).query();
    let snapshot = fa_lantern::Snapshot::read(&f.db, &cx, &f.book, None, Some(day(31))).unwrap();
    for id in IDS {
        let procedure = catalog::build(
            id,
            Params::defaults(id).unwrap(),
            catalog::Inputs {
                account: Some(f.account("1000")),
                source: Some(source),
            },
        )
        .unwrap();
        let complete =
            fa_lantern::run_over_metered(&snapshot, &f.book, procedure.as_ref(), None, None)
                .unwrap();
        assert_eq!(f.amount(&complete, "1000", "held_mantissa"), 20, "{id}");
        assert_eq!(f.amount(&complete, "1010", "held_mantissa"), 80, "{id}");
        assert!(complete.work.total() > 524, "{id}");
        // Two entries, four legs and two 257-unit projection cells cost
        // 520. The engine's four-unit ordering charge must refuse before
        // tracing, rather than charging all of the finished engine's work.
        let error =
            fa_lantern::run_over_metered(&snapshot, &f.book, procedure.as_ref(), Some(520), None)
                .expect_err("the caller's budget stops the engine before it finishes");
        assert!(
            matches!(
                error,
                LanternError::BudgetExhausted {
                    used: 524,
                    budget: 520,
                    ..
                }
            ),
            "{id}: {error:?}"
        );
        let bounded = fa_lantern::run_over_metered(
            &snapshot,
            &f.book,
            procedure.as_ref(),
            Some(complete.work.total()),
            None,
        )
        .unwrap();
        assert_eq!(bounded.work, complete.work, "{id}");
        assert_eq!(bounded.findings_digest, complete.findings_digest, "{id}");
        let cancellation = CancelOnThirdPoll(Cell::new(0));
        let error = fa_lantern::run_over_metered(
            &snapshot,
            &f.book,
            procedure.as_ref(),
            None,
            Some(&cancellation),
        )
        .expect_err("caller cancellation withholds every law's findings");
        let LanternError::Cancelled { used, .. } = error else {
            panic!("{id}: {error:?}");
        };
        assert_eq!(cancellation.0.get(), 3, "{id}");
        assert!(used > 520 && used <= complete.work.total(), "{id}: {used}");
        if matches!(id, "trace.network_fifo" | "trace.network_lifo") {
            assert!(used < complete.work.total(), "stopped inside engine: {id}");
        }
        assert_eq!(f.db.frontier().unwrap(), before);
    }
}

#[test]
fn actual_postings_follow_full_paths_and_historical_cutoffs() {
    let mut f = Fixture::new(0x71);
    let source = f.transfer("A", f.usd, 1, "3000", "1000", 10000);
    let prefix = f.db.frontier().expect("read journal frontier");
    let hop2 = f.transfer("A", f.usd, 2, "1000", "1010", 8000);
    let hop3 = f.transfer("A", f.usd, 3, "1010", "1020", 6000);
    let spend = f.transfer("A", f.usd, 4, "1020", "6000", 1000);
    for id in IDS {
        let r = f.run(id, source, 31, None, &[]).unwrap();
        assert_eq!(f.amount(&r, "1000", "held_mantissa"), 2000);
        assert_eq!(f.amount(&r, "1010", "held_mantissa"), 2000);
        assert_eq!(f.amount(&r, "1020", "held_mantissa"), 5000);
        assert_eq!(f.amount(&r, "6000", "spent_mantissa"), 1000);
        assert_eq!(
            r.findings
                .iter()
                .map(|finding| finding.statistic.value)
                .sum::<i128>(),
            10000
        );
        let spent = r
            .findings
            .iter()
            .find(|finding| finding.statistic.name == "spent_mantissa")
            .unwrap();
        assert_eq!(
            spent.cites[2..]
                .as_chunks::<3>()
                .0
                .iter()
                .map(|hop| hop[0].clone())
                .collect::<Vec<_>>(),
            [
                Cite::Entry(source),
                Cite::Entry(hop2),
                Cite::Entry(hop3),
                Cite::Entry(spend)
            ]
        );
        for finding in &r.findings {
            for cite in &finding.cites {
                assert!(
                    cite.resolves(&f.db, &f.book, r.coordinate.known_at)
                        .unwrap()
                );
            }
            assert!(finding.narrative.len() <= fa_lantern::MAX_NARRATIVE_BYTES);
        }
        let old = f.run(id, source, 31, Some(prefix), &[]).unwrap();
        assert_eq!(f.amount(&old, "1000", "held_mantissa"), 10000);
        assert_eq!(old.findings.len(), 1);
        let earlier = f.run(id, source, 2, None, &[]).unwrap();
        assert_eq!(f.amount(&earlier, "1010", "held_mantissa"), 8000);
        assert_eq!(f.amount(&earlier, "1020", "held_mantissa"), 0);
        let again = f.run(id, source, 31, None, &[]).unwrap();
        assert_eq!(r.findings_digest, again.findings_digest);
        let p = catalog::build(
            id,
            Params::defaults(id).unwrap(),
            catalog::Inputs {
                account: Some(f.account("1000")),
                source: Some(source),
            },
        )
        .unwrap();
        let snapshot = fa_lantern::Snapshot::read(
            &f.db,
            &PurposeContexts::narrow_runtime_root(&f.root).query(),
            &f.book,
            None,
            Some(day(31)),
        )
        .unwrap();
        assert_eq!(
            r.findings_digest,
            fa_lantern::run_over(&snapshot.with_entries_reversed(), &f.book, p.as_ref())
                .unwrap()
                .findings_digest
        );
    }
}

#[test]
fn another_entity_or_currency_cannot_supply_clean_funding() {
    let mut f = Fixture::new(0x72);
    let foreign_entity = f.transfer("B", f.usd, 1, "3000", "1000", 900000);
    let foreign_unit = f.transfer("A", f.jpy, 1, "3000", "1000", 900000);
    let source = f.transfer("A", f.usd, 2, "3000", "1000", 10000);
    f.transfer("A", f.usd, 3, "1000", "1010", 10000);
    for id in IDS {
        let r = f.run(id, source, 31, None, &[]).unwrap();
        assert_eq!(f.amount(&r, "1000", "held_mantissa"), 0);
        assert_eq!(f.amount(&r, "1010", "held_mantissa"), 10000);
        assert!(
            r.findings
                .iter()
                .flat_map(|f| &f.cites)
                .all(|c| *c != Cite::Entry(foreign_entity) && *c != Cite::Entry(foreign_unit))
        );
    }
    let ambiguous = f.post(
        4,
        vec![
            f.leg("A", f.usd, "1000", Side::Debit, 100),
            f.leg("A", f.usd, "3000", Side::Credit, 100),
            f.leg("B", f.usd, "1000", Side::Debit, 100),
            f.leg("B", f.usd, "3000", Side::Credit, 100),
        ],
    );
    for id in IDS {
        assert!(
            matches!(f.run(id, ambiguous, 31, None, &[]), Err(LanternError::Parameter { name, .. }) if name == "source")
        );
    }
}

#[test]
fn mixed_cash_entries_are_netted_and_bounds_never_publish_partial_schedules() {
    let mut f = Fixture::new(0x73);
    let source = f.post(
        1,
        vec![
            f.leg("A", f.usd, "1000", Side::Debit, 10000),
            f.leg("A", f.usd, "1000", Side::Credit, 8000),
            f.leg("A", f.usd, "4000", Side::Credit, 2000),
        ],
    );
    f.transfer("A", f.usd, 2, "1000", "1010", 1000);
    let head = f.db.frontier().expect("read journal frontier");
    for id in IDS {
        let r = f.run(id, source, 31, None, &[]).unwrap();
        assert_eq!(f.amount(&r, "1000", "held_mantissa"), 1000);
        assert_eq!(f.amount(&r, "1010", "held_mantissa"), 1000);
        for name in [
            "max_hops",
            "max_steps",
            "max_input_legs",
            "max_transfers",
            "max_fragments",
        ] {
            assert!(
                matches!(f.run(id, source, 31, None, &[(name, 1)]), Err(LanternError::Parameter { name: failed, .. }) if failed == name),
                "{id}: {name}"
            );
        }
        assert_eq!(f.db.frontier().expect("read journal frontier"), head);
    }
}

#[test]
fn restitution_order_dispatches_single_account_and_multi_hop_and_agrees_with_reference_oracle() {
    let mut f = Fixture::new(0x74);
    // Row 0: clean 10_000 into 1000
    f.transfer("A", f.usd, 1, "3000", "1000", 10_000);
    // Row 1: tainted source 10_000 into 1000 (pool = 20_000)
    let source = f.transfer("A", f.usd, 2, "4000", "1000", 10_000);
    // Row 2: transfer 10_000 from 1000 -> 1010
    f.transfer("A", f.usd, 3, "1000", "1010", 10_000);
    // Row 3: spend 5_000 from 1000 -> 6000
    f.transfer("A", f.usd, 4, "1000", "6000", 5_000);

    let ref_row = |index: usize, date: u8, debit: &str, credit: &str, mantissa: i128| {
        fa_reference::lantern::Row {
            index,
            date: day(date),
            document_date: None,
            period: "FY2026-P01".into(),
            period_start: Some(day(1)),
            period_end: DateDay::from_ymd(2026, 2, 1).unwrap(),
            legs: vec![
                fa_reference::lantern::Leg {
                    account: debit.into(),
                    debit: true,
                    unit: f.usd.0,
                    scale: 2,
                    mantissa,
                },
                fa_reference::lantern::Leg {
                    account: credit.into(),
                    debit: false,
                    unit: f.usd.0,
                    scale: 2,
                    mantissa,
                },
            ],
            preparer: "P1".into(),
            approvers: Vec::new(),
            description_chars: Some(12),
            external_ids: Vec::new(),
            recorded_after_close: false,
            reverses: None,
            replaces: None,
        }
    };
    let rows = vec![
        ref_row(0, 1, "1000", "3000", 10_000),
        ref_row(1, 2, "1000", "4000", 10_000),
        ref_row(2, 3, "1010", "1000", 10_000),
        ref_row(3, 4, "6000", "1000", 5_000),
    ];
    let assets = ["1000", "1010", "1020"];

    // Multi-hop LIBR (`law = 0, scope = 1`) agrees with `fa_reference::lantern::network_libr_min_cut`.
    let libr_run = f
        .run(
            "trace.restitution_order",
            source,
            31,
            None,
            &[("law", 0), ("scope", 1)],
        )
        .unwrap();
    let libr_held = f.amount(&libr_run, "1000", "held_mantissa")
        + f.amount(&libr_run, "1010", "held_mantissa")
        + f.amount(&libr_run, "1020", "held_mantissa");
    assert_eq!(
        libr_held,
        fa_reference::lantern::network_libr_min_cut(&rows, &assets, "1000", 1, day(31))
    );

    // Multi-hop Pro-Rata (`law = 3, scope = 1`) agrees account-by-account with `fa_reference::lantern::network_pro_rata_held`.
    let pr_run = f
        .run(
            "trace.restitution_order",
            source,
            31,
            None,
            &[("law", 3), ("scope", 1)],
        )
        .unwrap();
    let pr_oracle =
        fa_reference::lantern::network_pro_rata_held(&rows, &assets, "1000", 1, day(31));
    for code in assets {
        assert_eq!(
            f.amount(&pr_run, code, "held_mantissa"),
            pr_oracle.get(code).copied().unwrap_or(0),
            "account {code}"
        );
    }

    // Single-account (`scope = 0`) across all 4 laws (`law = 0..=3`) agrees with `fa_reference::lantern::trace`.
    for (law_code, ref_law) in [
        (0, fa_reference::lantern::TraceLaw::Libr),
        (1, fa_reference::lantern::TraceLaw::Fifo),
        (2, fa_reference::lantern::TraceLaw::Lifo),
        (3, fa_reference::lantern::TraceLaw::ProRata),
    ] {
        let single_run = f
            .run(
                "trace.restitution_order",
                source,
                31,
                None,
                &[("law", law_code), ("scope", 0)],
            )
            .unwrap();
        let (expected_traced, _) = fa_reference::lantern::trace(&rows, "1000", 1, day(31), ref_law);
        assert_eq!(
            single_run.findings[0].statistic.value, expected_traced,
            "single-account law {law_code}"
        );
    }

    // Planted negative parameter combinations are refused cleanly.
    for (bad_params, expected_param) in [
        (&[("law", 4), ("scope", 1)][..], "law"),
        (&[("law", 0), ("scope", 2)][..], "scope"),
        (
            &[("law", 0), ("scope", 1), ("intraday_order", 1)][..],
            "intraday_order",
        ),
        (
            &[("law", 1), ("scope", 1), ("replenishment", 1)][..],
            "replenishment",
        ),
        (
            &[("law", 2), ("scope", 0), ("replenishment", 1)][..],
            "replenishment",
        ),
    ] {
        assert!(
            matches!(
                f.run("trace.restitution_order", source, 31, None, bad_params),
                Err(LanternError::Parameter { name, .. }) if name == expected_param
            ),
            "expected refusal on {expected_param} for {bad_params:?}"
        );
    }
}

#[test]
fn commingled_journal_network_distinguishes_all_four_laws_exactly() {
    let mut f = Fixture::new(0x74);
    f.transfer("A", f.usd, 1, "3000", "1010", 100);
    f.transfer("A", f.usd, 1, "3000", "1000", 100);
    let source = f.transfer("A", f.usd, 2, "3000", "1000", 100);
    f.transfer("A", f.usd, 3, "1000", "1010", 150);
    f.transfer("A", f.usd, 4, "1010", "6000", 225);
    for (id, at_source, at_destination, spent) in [
        ("trace.network_fifo", 50, 25, 25),
        ("trace.network_lifo", 0, 0, 100),
        ("trace.network_libr", 50, 25, 25),
        ("trace.network_pro_rata", 25, 7, 68),
    ] {
        let r = f.run(id, source, 31, None, &[]).unwrap();
        assert_eq!(f.amount(&r, "1000", "held_mantissa"), at_source, "{id}");
        assert_eq!(
            f.amount(&r, "1010", "held_mantissa"),
            at_destination,
            "{id}"
        );
        assert_eq!(f.amount(&r, "6000", "spent_mantissa"), spent, "{id}");
        assert_eq!(
            r.findings
                .iter()
                .map(|finding| finding.statistic.value)
                .sum::<i128>(),
            100,
            "{id}"
        );
    }
}

/// Multi-seed differential verification of multi-hop network tracing against
/// `fa_reference::lantern::network_libr_min_cut` (exact layered `s-t` min-cut
/// subset DP) and `fa_reference::lantern::network_pro_rata_held` (exact
/// reduced-rational path propagation with single final Hamilton largest-remainder
/// rounding), plus conservation across all four network laws over 24 seeded
/// 3-asset commingled networks with branches, merges, cycles, and overdrafts.
#[test]
fn seeded_multi_hop_network_tracing_agrees_with_min_cut_and_rational_oracles() {
    use std::collections::BTreeSet;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn range(&mut self, lo: i128, hi_inclusive: i128) -> i128 {
            let span = u64::try_from(hi_inclusive - lo + 1).unwrap();
            lo + i128::from(self.next() % span)
        }
        fn pick(&mut self, len: usize) -> usize {
            usize::try_from(self.next() % u64::try_from(len).unwrap()).unwrap()
        }
    }

    const SEEDS: u64 = 24;
    let assets = ["1000", "1010", "1020"];

    let mut libr_multi_hop_hits = 0usize;
    let mut pr_reached_1020 = 0usize;
    let mut overdraft_repaid_hits = 0usize;
    let mut law_divergence_seeds = 0usize;

    for seed in 1..=SEEDS {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut f = Fixture::new(u8::try_from(0x80 + seed).unwrap());
        let mut rows: Vec<fa_reference::lantern::Row> = Vec::new();

        let mut push_transfer =
            |day_num: u8, from: &str, to: &str, mantissa: i128| -> (usize, VId) {
                let vid = f.transfer("A", f.usd, day_num, from, to, mantissa);
                let index = rows.len();
                rows.push(fa_reference::lantern::Row {
                    index,
                    date: day(day_num),
                    document_date: None,
                    period: "FY2026-P01".into(),
                    period_start: Some(day(1)),
                    period_end: DateDay::from_ymd(2026, 2, 1).unwrap(),
                    legs: vec![
                        fa_reference::lantern::Leg {
                            account: to.into(),
                            debit: true,
                            unit: f.usd.0,
                            scale: 2,
                            mantissa,
                        },
                        fa_reference::lantern::Leg {
                            account: from.into(),
                            debit: false,
                            unit: f.usd.0,
                            scale: 2,
                            mantissa,
                        },
                    ],
                    preparer: "P1".into(),
                    approvers: Vec::new(),
                    description_chars: Some(12),
                    external_ids: Vec::new(),
                    recorded_after_close: false,
                    reverses: None,
                    replaces: None,
                });
                (index, vid)
            };

        // Pre-source activity on day 1: seed clean balances or an initial overdraft.
        if seed % 4 == 0 {
            // Put 1000 into a partial overdraft so the source deposit repays part of it.
            let od = rng.range(17, 97);
            push_transfer(1, "1000", "6000", od);
            let clean_1010 = rng.range(41, 211);
            push_transfer(1, "3000", "1010", clean_1010);
        } else {
            let clean_1000 = rng.range(53, 277);
            push_transfer(1, "3000", "1000", clean_1000);
            let clean_1010 = rng.range(41, 211);
            push_transfer(1, "3000", "1010", clean_1010);
            if seed % 3 == 0 {
                // Put 1020 into overdraft so a multi-hop transfer repays destination overdraft.
                let od_1020 = rng.range(19, 89);
                push_transfer(1, "1020", "6000", od_1020);
            } else {
                let clean_1020 = rng.range(37, 173);
                push_transfer(1, "3000", "1020", clean_1020);
            }
        }

        // Source deposit on day 2 into 1000.
        let source_amt = rng.range(199, 499);
        let (source_idx, source) = push_transfer(2, "4000", "1000", source_amt);

        // Post-source multi-hop transfers on strictly increasing days 3..=11 so
        // `network_libr_min_cut` and `network_pro_rata_held` stay well inside
        // reduced-i128 rational headroom while exercising multi-hop splits,
        // merges, cycles (1000->1010->1020->1000), external spends, and clean inflows.
        for step in 0..9u8 {
            let day_num = 3 + step;
            let (from, to, amt) = match step {
                0 => ("1000", "1010", rng.range(71, 311)),
                1 => ("1010", "1020", rng.range(61, 281)),
                2 => ("1000", "6000", rng.range(53, 251)),
                _ => match rng.pick(6) {
                    0 => ("1000", "1010", rng.range(37, 223)),
                    1 => ("1010", "1020", rng.range(37, 223)),
                    2 => ("1020", "1000", rng.range(29, 191)),
                    3 => ("1000", "1020", rng.range(31, 197)),
                    4 => (assets[rng.pick(assets.len())], "6000", rng.range(41, 239)),
                    _ => ("3000", assets[rng.pick(assets.len())], rng.range(43, 229)),
                },
            };
            push_transfer(day_num, from, to, amt);
        }

        // 1. Multi-hop LIBR (`max_flow`) must equal `network_libr_min_cut` (`min_cut`).
        let libr_run = f.run("trace.network_libr", source, 31, None, &[]).unwrap();
        let libr_held_by_acct: [i128; 3] = [
            f.amount(&libr_run, "1000", "held_mantissa"),
            f.amount(&libr_run, "1010", "held_mantissa"),
            f.amount(&libr_run, "1020", "held_mantissa"),
        ];
        let libr_held_total: i128 = libr_held_by_acct.iter().sum();
        let expected_min_cut = fa_reference::lantern::network_libr_min_cut(
            &rows,
            &assets,
            "1000",
            source_idx,
            day(31),
        );
        assert_eq!(
            libr_held_total, expected_min_cut,
            "seed={seed}: network_libr max-flow {libr_held_total} != min-cut {expected_min_cut}"
        );
        if libr_held_by_acct[1] > 0 || libr_held_by_acct[2] > 0 {
            libr_multi_hop_hits += 1;
        }

        // 2. Multi-hop Pro-Rata must match `network_pro_rata_held` account-by-account.
        let pr_run = f
            .run("trace.network_pro_rata", source, 31, None, &[])
            .unwrap();
        let pr_oracle = fa_reference::lantern::network_pro_rata_held(
            &rows,
            &assets,
            "1000",
            source_idx,
            day(31),
        );
        for code in assets {
            let actual = f.amount(&pr_run, code, "held_mantissa");
            let expected = pr_oracle.get(code).copied().unwrap_or(0);
            assert_eq!(
                actual, expected,
                "seed={seed}: network_pro_rata account {code} got {actual}, oracle {expected}"
            );
        }
        if f.amount(&pr_run, "1020", "held_mantissa") > 0 {
            pr_reached_1020 += 1;
        }

        // 3. Exact source conservation across all four network laws + law-divergence check.
        let mut held_totals: BTreeSet<i128> = BTreeSet::new();
        for id in IDS {
            let run = f.run(id, source, 31, None, &[]).unwrap();
            let total: i128 = run.findings.iter().map(|row| row.statistic.value).sum();
            assert_eq!(
                total, source_amt,
                "seed={seed}/{id}: findings sum {total} != source deposit {source_amt}"
            );
            let held: i128 = assets
                .iter()
                .map(|code| f.amount(&run, code, "held_mantissa"))
                .sum();
            held_totals.insert(held);
            if run.findings.iter().any(|row| {
                row.statistic.name == "overdraft_repaid_mantissa" && row.statistic.value > 0
            }) {
                overdraft_repaid_hits += 1;
            }
        }
        if held_totals.len() >= 3 {
            law_divergence_seeds += 1;
        }
    }

    assert!(
        libr_multi_hop_hits > 0,
        "non-vacuity guard: LIBR never held tainted funds beyond the source account"
    );
    assert!(
        pr_reached_1020 > 0,
        "non-vacuity guard: Pro-Rata never traced 2-hop tainted funds into 1020"
    );
    assert!(
        overdraft_repaid_hits > 0,
        "non-vacuity guard: multi-hop tracing never exercised overdraft repayment"
    );
    assert!(
        law_divergence_seeds > 0,
        "non-vacuity guard: network laws never diverged into >= 3 distinct held totals"
    );
}
