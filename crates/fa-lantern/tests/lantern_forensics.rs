#![forbid(unsafe_code)]
//! JET, work-meter, role-population, duplicate-detection, and number-analysis
//! integration tests split from `lantern.rs` (`fa-r8zg.5` Wave 5).

#[path = "lantern/harness.rs"]
mod harness;
use harness::*;

#[path = "lantern/meter.rs"]
mod meter_tests;

#[path = "lantern/roles.rs"]
mod roles;

#[path = "lantern/jet.rs"]
mod jet;

#[path = "lantern/duplicates.rs"]
mod duplicates;

#[path = "lantern/numbers.rs"]
mod numbers;

mod payroll_ghost_fixture {
    use std::collections::BTreeMap;

    use fa_journal::AccountRoleSpec;
    use fa_journal::genesis::{BookContext, UnitPolicy};
    use fa_journal::rea::{PartyRow, ReaSnapshot};
    use fa_journal::rows::{AccountRow, PeriodRow};
    use fa_lantern::cutoff::{PayrollGhost, PayrollGhostDetail};
    use fa_lantern::{
        Cite, Coordinate, Procedure, ProcedureDetail, ProcedureRun, Severity, Snapshot,
        SnapshotEntry, run_over, run_over_detailed, witness,
    };
    use fa_model::{
        ControlPayload, EntryClass, EntryOrigin, EntryPayload, Erasable, Id128, LegPayload, Oid,
        PARTY_DIMENSION, PartyKind, SealKey, SymbolTable, account_vid, period_vid,
    };
    use fa_money::{Amount, Side, UnitId, UnitRegistry};
    use fa_time::{DateDay, FiscalCalendar, PeriodKind, PeriodState};
    use fgdb_types::{CommitSeq, VId};

    pub(super) struct PayrollFixture {
        pub book: BookContext,
        pub snapshot: Snapshot,
        pub usd: UnitId,
        pub cash: VId,
        pub payroll_exp: VId,
        pub payroll_liab: VId,
        next_vid: u128,
        next_seq: u64,
    }

    impl PayrollFixture {
        pub fn new() -> Self {
            let book_id = Id128([0x41; 16]);
            let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
            let units = UnitRegistry::with_defaults();
            let usd = units.lookup("USD").unwrap();
            let book = BookContext {
                book_id,
                calendar: calendar.clone(),
                units,
                seal_key: SealKey([0x5a; 32]),
                symbols: SymbolTable::compiled(),
            };
            let cash = account_vid(book_id, "1000");
            let payroll_liab = account_vid(book_id, "2400");
            let payroll_exp = account_vid(book_id, "6100");
            let mut accounts = BTreeMap::new();
            for (vid, code, name, account_type, normal_balance) in [
                (cash, "1000", "Operating cash", 1u8, 0u8),
                (payroll_liab, "2400", "Payroll liabilities", 2u8, 1u8),
                (payroll_exp, "6100", "Salaries and wages", 5u8, 0u8),
            ] {
                accounts.insert(
                    vid,
                    AccountRow {
                        vid,
                        code: code.into(),
                        name: name.into(),
                        account_type,
                        normal_balance,
                        is_leaf: true,
                        unit_policy: UnitPolicy::AnyUnit,
                        created_at: CommitSeq(1),
                        limit: None,
                    },
                );
            }
            let mut periods = BTreeMap::new();
            for p in calendar.periods_for_year(2026).unwrap() {
                periods.insert(
                    p.code.clone(),
                    PeriodRow {
                        vid: period_vid(&calendar.id, &p.code),
                        calendar_id: calendar.id.clone(),
                        code: p.code.clone(),
                        fiscal_year: p.fiscal_year,
                        ordinal: p.ordinal,
                        kind: PeriodKind::Normal,
                        start: p.start,
                        end: p.end,
                        state: PeriodState::Open,
                        created_at: CommitSeq(1),
                    },
                );
            }
            let snapshot = Snapshot {
                coordinate: Coordinate {
                    book_id,
                    known_at: CommitSeq(1),
                    effective_through: None,
                },
                entries: Vec::new(),
                accounts,
                roles: fa_journal::AccountRoles::default(),
                periods,
                transitions: BTreeMap::new(),
                open_items_as_of: None,
                rea: ReaSnapshot {
                    known_at: CommitSeq(1),
                    parties: BTreeMap::new(),
                    instruments: BTreeMap::new(),
                    legal_entities: BTreeMap::new(),
                    external_ids: BTreeMap::new(),
                    relationships: Vec::new(),
                    events: BTreeMap::new(),
                    deposit_profiles: Vec::new(),
                },
                declared_entities: BTreeMap::new(),
                attestations: BTreeMap::new(),
                documents: BTreeMap::new(),
                supplements: BTreeMap::new(),
                bank_reconciliations: None,
                bank_transfers: None,
                time_zone_policy: None,
                inputs_digest: [0u8; 32],
            };
            let mut f = Self {
                book,
                snapshot,
                usd,
                cash,
                payroll_exp,
                payroll_liab,
                next_vid: 10,
                next_seq: 2,
            };
            f.assign_role(cash, "cash");
            f.assign_role(payroll_exp, "payroll");
            f.assign_role(payroll_liab, "payroll");
            f
        }

        fn seal(&self, text: &str, tag: u8) -> Erasable<String> {
            Erasable::seal(
                &text.to_string(),
                None,
                &self.book.seal_key,
                [tag; 32],
                [tag; 24],
            )
        }

        pub fn assign_role(&mut self, account: VId, role: &str) {
            let vid = VId(self.next_vid);
            self.next_vid += 1;
            let seq = CommitSeq(self.next_seq);
            self.next_seq += 1;
            let entry = EntryPayload {
                schema_minor: 0,
                book_id: self.book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::SCHEMA_CONTROL,
                effective_date: DateDay::from_ymd(2026, 1, 1).unwrap(),
                document_date: None,
                description: self.seal(role, 1),
                effective_period: None,
                unit_totals: Vec::new(),
                legs: Vec::new(),
                control: Some(ControlPayload::SchemaChange {
                    kind: fa_journal::account_role::SCHEMA_CHANGE_ACCOUNT_ROLE,
                    canonical_bytes: AccountRoleSpec {
                        account,
                        role: role.into(),
                        assigned: true,
                    }
                    .encode()
                    .unwrap(),
                }),
                base_totals: None,
                idempotency_key: format!("role-{}-{role}", vid.0).into_bytes(),
                origin: EntryOrigin::Control {
                    control_kind: fa_model::ControlKind::CHART_INSTALL,
                    spec_body_digest: [2; 32],
                },
                principal_ref: VId(7),
                session_ref: None,
                evidence: Vec::new(),
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            }
            .seal(Vec::new(), None)
            .unwrap();
            self.snapshot.entries.push(SnapshotEntry {
                vid,
                entry,
                recorded_at: seq,
                period: String::new(),
                approvals: Vec::new(),
            });
            self.snapshot.coordinate.known_at = seq;
            self.snapshot.fold_roles().unwrap();
        }

        pub fn add_party(
            &mut self,
            code: &str,
            name: &str,
            kind: PartyKind,
            identifiers: &[(&str, &str)],
        ) -> VId {
            let vid = VId(self.next_vid);
            self.next_vid += 1;
            let tag = u8::try_from(vid.0 % 251).unwrap_or(1);
            let sealed_ids = identifiers
                .iter()
                .enumerate()
                .map(|(i, (k, v))| {
                    (
                        (*k).to_string(),
                        self.seal(v, tag.wrapping_add(u8::try_from(i + 1).unwrap_or(1))),
                    )
                })
                .collect();
            self.snapshot.rea.parties.insert(
                vid,
                PartyRow {
                    vid,
                    dimension_value_vid: vid,
                    code: code.into(),
                    kind,
                    name: self.seal(name, tag),
                    identifiers: sealed_ids,
                    external_ids: Vec::new(),
                    created_at: CommitSeq(1),
                },
            );
            vid
        }

        pub fn post(
            &mut self,
            date: DateDay,
            legs: Vec<(Side, VId, i128, Option<VId>)>,
            principal: VId,
            approvals: Vec<(VId, VId)>,
        ) -> VId {
            let vid = VId(self.next_vid);
            self.next_vid += 1;
            let seq = CommitSeq(self.next_seq);
            self.next_seq += 1;
            let period = self
                .snapshot
                .periods
                .values()
                .find(|p| p.start <= date && date <= p.end)
                .expect("period for date")
                .code
                .clone();
            let leg_payloads: Vec<LegPayload> = legs
                .into_iter()
                .map(|(side, acct, cents, party)| {
                    let mut leg = LegPayload::simple(side, acct, Amount::new(self.usd, cents));
                    if let Some(p) = party {
                        leg.dimension_set.push((PARTY_DIMENSION, p));
                    }
                    leg
                })
                .collect();
            let unit_totals = EntryPayload::fold_unit_totals(&leg_payloads).unwrap();
            let entry = EntryPayload {
                schema_minor: fa_model::entry::SCHEMA_MINOR,
                book_id: self.book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: date,
                document_date: Some(date),
                description: self.seal("payroll posting", 9),
                effective_period: None,
                unit_totals,
                legs: leg_payloads,
                control: None,
                base_totals: None,
                idempotency_key: format!("pay-{}", vid.0).into_bytes(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([4; 32]),
                    intent_kind: 1,
                },
                principal_ref: principal,
                session_ref: None,
                evidence: Vec::new(),
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            }
            .seal(Vec::new(), None)
            .unwrap();
            self.snapshot.entries.push(SnapshotEntry {
                vid,
                entry,
                recorded_at: seq,
                period,
                approvals,
            });
            self.snapshot.coordinate.known_at = seq;
            vid
        }

        pub fn post_direct_pay(&mut self, date: DateDay, party: VId, cents: i128) -> VId {
            self.post(
                date,
                vec![
                    (Side::Debit, self.payroll_exp, cents, Some(party)),
                    (Side::Credit, self.cash, cents, None),
                ],
                VId(7),
                Vec::new(),
            )
        }

        pub fn run_v3(&self) -> (ProcedureRun, PayrollGhostDetail) {
            let proc = PayrollGhost::new().unwrap();
            assert_eq!(proc.version(), 3);
            let (run, detail) =
                run_over_detailed(&self.snapshot, &self.book, &proc, None, None).unwrap();
            let det = match detail {
                ProcedureDetail::PayrollGhost(d) => d,
                other => panic!("expected PayrollGhostDetail, got {other:?}"),
            };
            let det_witness = witness::determinism(&self.snapshot, &self.book, &proc).unwrap();
            assert!(det_witness.deterministic(), "{det_witness:?}");
            let rev = run_over(&self.snapshot.with_legs_reversed(), &self.book, &proc).unwrap();
            assert_eq!(run.findings_digest, rev.findings_digest);
            (run, det)
        }
    }

    pub(super) fn ymd(y: i32, m: u8, d: u8) -> DateDay {
        DateDay::from_ymd(y, m, d).unwrap()
    }

    pub(super) fn has_cite_entry(run: &ProcedureRun, stat: &str, vid: VId) -> bool {
        run.findings
            .iter()
            .any(|f| f.statistic.name == stat && f.cites.contains(&Cite::Entry(vid)))
    }

    pub(super) fn has_cite_principal(run: &ProcedureRun, stat: &str, vid: VId) -> bool {
        run.findings
            .iter()
            .any(|f| f.statistic.name == stat && f.cites.contains(&Cite::Principal(vid)))
    }

    pub(super) fn has_high(run: &ProcedureRun) -> bool {
        run.findings.iter().any(|f| f.severity >= Severity::High)
    }
}

#[test]
fn equal_salaries_of_different_employees_are_not_a_finding() {
    use fa_model::PartyKind;
    use payroll_ghost_fixture::*;

    let mut f = PayrollFixture::new();
    let e1 = f.add_party(
        "EMP-01",
        "Alice Rivera",
        PartyKind::Employee,
        &[("bank_account", "ACCT-01")],
    );
    let e2 = f.add_party(
        "EMP-02",
        "Brian Cho",
        PartyKind::Employee,
        &[("bank_account", "ACCT-02")],
    );
    let e3 = f.add_party(
        "EMP-03",
        "Carla Diaz",
        PartyKind::Employee,
        &[("bank_account", "ACCT-03")],
    );
    let e4 = f.add_party(
        "EMP-04",
        "David Kim",
        PartyKind::Employee,
        &[("bank_account", "ACCT-04")],
    );
    let e5 = f.add_party(
        "EMP-05",
        "Elena Patel",
        PartyKind::Employee,
        &[("bank_account", "ACCT-05")],
    );

    let payday = ymd(2026, 3, 13); // Friday
    // Two employees share exact net pay 3,125.40 USD.
    for (emp, cents) in [
        (e1, 312_540),
        (e2, 312_540),
        (e3, 285_000),
        (e4, 410_000),
        (e5, 360_000),
    ] {
        f.post_direct_pay(payday, emp, cents);
    }

    let (run, detail) = f.run_v3();
    assert!(
        run.findings.is_empty(),
        "equal salaries across different employees must not emit findings: {:?}",
        run.findings
    );
    assert_eq!(detail.payments_extracted, 5);
    assert_eq!(
        detail
            .suppressed_near_misses
            .get("equal_salary_distinct_employees"),
        Some(&1)
    );

    // Metamorphic 1: giving ALL five employees the exact same salary adds zero findings.
    let mut all_equal = PayrollFixture::new();
    for i in 1..=5u8 {
        let emp = all_equal.add_party(
            &format!("EMP-{i:02}"),
            &format!("Renamed Staff {i}"),
            PartyKind::Employee,
            &[("bank_account", &format!("ACCT-{i:02}"))],
        );
        all_equal.post_direct_pay(payday, emp, 312_540);
    }
    let (all_equal_run, _) = all_equal.run_v3();
    assert!(
        all_equal_run.findings.is_empty(),
        "equalizing every employee salary must never add a finding: {:?}",
        all_equal_run.findings
    );
}

#[test]
fn a_double_payment_to_one_employee_is_found() {
    use fa_model::PartyKind;
    use payroll_ghost_fixture::*;

    let mut f = PayrollFixture::new();
    let e1 = f.add_party(
        "EMP-01",
        "Alice Rivera",
        PartyKind::Employee,
        &[("bank_account", "ACCT-01")],
    );
    let e2 = f.add_party(
        "EMP-02",
        "Brian Cho",
        PartyKind::Employee,
        &[("bank_account", "ACCT-02")],
    );

    let payday = ymd(2026, 3, 13); // Friday
    let pay_a1 = f.post_direct_pay(payday, e1, 312_540);
    let pay_a2 = f.post_direct_pay(payday, e1, 312_540);
    let pay_b = f.post_direct_pay(payday, e2, 312_540);

    let (run, detail) = f.run_v3();
    assert_eq!(run.findings.len(), 1, "{:?}", run.findings);
    let hit = &run.findings[0];
    assert_eq!(hit.severity, fa_lantern::Severity::High);
    assert_eq!(hit.statistic.name, "duplicate_same_day_payroll_payment");
    assert_eq!(hit.statistic.value, 312_540);
    assert_eq!(hit.statistic.scale, 2);
    assert!(hit.narrative.contains("3,125.40 USD"), "{}", hit.narrative);
    assert!(hit.narrative.contains("EMP-01"), "{}", hit.narrative);
    assert!(has_cite_entry(
        &run,
        "duplicate_same_day_payroll_payment",
        pay_a1
    ));
    assert!(has_cite_entry(
        &run,
        "duplicate_same_day_payroll_payment",
        pay_a2
    ));
    assert!(!has_cite_entry(
        &run,
        "duplicate_same_day_payroll_payment",
        pay_b
    ));
    assert!(has_cite_principal(
        &run,
        "duplicate_same_day_payroll_payment",
        e1
    ));
    assert!(!has_cite_principal(
        &run,
        "duplicate_same_day_payroll_payment",
        e2
    ));
    assert_eq!(
        detail
            .findings_by_signal
            .get("duplicate_same_day_payroll_payment"),
        Some(&1)
    );
}

#[test]
fn ghost_signals_are_separate_statistics_with_their_own_severity() {
    use fa_model::PartyKind;
    use fa_money::Side;
    use fgdb_types::VId;
    use payroll_ghost_fixture::*;

    // 1. A book with no bank_account/tax_id/end_date facts reports those
    //    signals as not tested rather than clean.
    let mut bare = PayrollFixture::new();
    let clean_emp = bare.add_party("EMP-CLEAN", "Clean Staff", PartyKind::Employee, &[]);
    bare.post_direct_pay(ymd(2026, 3, 13), clean_emp, 250_000);
    let (bare_run, bare_detail) = bare.run_v3();
    assert!(bare_run.findings.is_empty());
    let untested: std::collections::BTreeSet<&str> = bare_detail
        .untested_signals
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert!(
        untested.contains("shared_payroll_identifier"),
        "{untested:?}"
    );
    assert!(untested.contains("payment_after_end_date"), "{untested:?}");

    // 2. Full book with every real ghost signal, a rehire near miss, a
    //    weekend payment, and a self-approved payment: each emits its own
    //    statistic with its own severity.
    let mut f = PayrollFixture::new();
    let dup_emp = f.add_party(
        "EMP-DUP",
        "Double Paid",
        PartyKind::Employee,
        &[("bank_account", "BANK-DUP")],
    );
    let shared_a = f.add_party(
        "EMP-SH1",
        "Real Worker",
        PartyKind::Employee,
        &[("bank_account", "BANK-SHARED-99")],
    );
    let shared_b = f.add_party(
        "EMP-SH2",
        "Ghost Twin",
        PartyKind::Employee,
        &[("bank_account", "BANK-SHARED-99")],
    );
    let vendor_payee = f.add_party(
        "VEND-NOEMP",
        "Unregistered Contractor",
        PartyKind::Vendor,
        &[("bank_account", "BANK-VEND")],
    );
    let termed = f.add_party(
        "EMP-TERM",
        "Former Employee",
        PartyKind::Employee,
        &[("bank_account", "BANK-TERM"), ("end_date", "2026-02-28")],
    );
    let rehired = f.add_party(
        "EMP-REHIRE",
        "Returning Employee",
        PartyKind::Employee,
        &[
            ("bank_account", "BANK-REHIRE"),
            ("end_date", "2026-01-31"),
            ("rehire_date", "2026-03-01"),
        ],
    );
    let weekend_emp = f.add_party(
        "EMP-WKND",
        "Weekend Staff",
        PartyKind::Employee,
        &[("bank_account", "BANK-WKND")],
    );

    let fri = ymd(2026, 3, 13);
    let sat = ymd(2026, 3, 14);
    f.post_direct_pay(fri, dup_emp, 300_000);
    f.post_direct_pay(fri, dup_emp, 300_000);
    f.post_direct_pay(fri, shared_a, 275_000);
    f.post_direct_pay(fri, shared_b, 265_000);
    f.post_direct_pay(fri, vendor_payee, 190_000);
    f.post_direct_pay(fri, termed, 210_000);
    // Rehired employee paid on 2026-03-13 after rehire_date 2026-03-01 -> NOT High!
    let rehire_entry = f.post_direct_pay(fri, rehired, 240_000);
    // Weekend + self-approved payroll entry -> two separate Low signals.
    let self_app_entry = f.post(
        sat,
        vec![
            (Side::Debit, f.payroll_exp, 220_000, Some(weekend_emp)),
            (Side::Credit, f.cash, 220_000, None),
        ],
        VId(77),
        vec![(VId(9900), VId(77))],
    );

    let (run, detail) = f.run_v3();
    let by_stat = |name: &str| {
        run.findings
            .iter()
            .filter(|hit| hit.statistic.name == name)
            .collect::<Vec<_>>()
    };

    assert_eq!(by_stat("duplicate_same_day_payroll_payment").len(), 1);
    assert_eq!(
        by_stat("duplicate_same_day_payroll_payment")[0].severity,
        fa_lantern::Severity::High
    );
    assert_eq!(by_stat("shared_payroll_identifier").len(), 2);
    assert!(
        by_stat("shared_payroll_identifier")
            .iter()
            .all(|h| h.severity == fa_lantern::Severity::High)
    );
    assert_eq!(by_stat("payee_without_employee_record").len(), 1);
    assert_eq!(
        by_stat("payee_without_employee_record")[0].severity,
        fa_lantern::Severity::High
    );
    assert_eq!(by_stat("payment_after_end_date").len(), 1);
    assert_eq!(
        by_stat("payment_after_end_date")[0].severity,
        fa_lantern::Severity::High
    );
    assert!(has_cite_principal(&run, "payment_after_end_date", termed));
    assert!(!has_cite_principal(&run, "payment_after_end_date", rehired));
    assert!(!has_cite_entry(
        &run,
        "payment_after_end_date",
        rehire_entry
    ));
    assert_eq!(
        detail
            .suppressed_near_misses
            .get("rehired_employee_payment"),
        Some(&1)
    );

    let weekend_hits = by_stat("weekend_payroll_count");
    assert_eq!(weekend_hits.len(), 1);
    assert_eq!(weekend_hits[0].severity, fa_lantern::Severity::Low);
    assert_eq!(weekend_hits[0].statistic.value, 1);
    assert!(has_cite_entry(
        &run,
        "weekend_payroll_count",
        self_app_entry
    ));

    let self_app_hits = by_stat("self_approved_payroll_count");
    assert_eq!(self_app_hits.len(), 1);
    assert_eq!(self_app_hits[0].severity, fa_lantern::Severity::Low);
    assert_eq!(self_app_hits[0].statistic.value, 1);
    assert!(self_app_hits[0].narrative.contains("jet.self_approved"));
    assert!(has_cite_entry(
        &run,
        "self_approved_payroll_count",
        self_app_entry
    ));
    assert!(
        detail.untested_signals.is_empty(),
        "{:?}",
        detail.untested_signals
    );
}

#[test]
fn a_clean_year_of_payroll_paid_twice_a_month_and_on_weekends_has_no_high_finding() {
    use fa_model::PartyKind;
    use payroll_ghost_fixture::*;

    let mut f = PayrollFixture::new();
    let staff = [
        (
            f.add_party(
                "EMP-01",
                "Alice Rivera",
                PartyKind::Employee,
                &[("bank_account", "B-01")],
            ),
            312_540i128,
        ),
        (
            f.add_party(
                "EMP-02",
                "Brian Cho",
                PartyKind::Employee,
                &[("bank_account", "B-02")],
            ),
            312_540i128,
        ),
        (
            f.add_party(
                "EMP-03",
                "Carla Diaz",
                PartyKind::Employee,
                &[("bank_account", "B-03")],
            ),
            280_000i128,
        ),
        (
            f.add_party(
                "EMP-04",
                "David Kim",
                PartyKind::Employee,
                &[("bank_account", "B-04")],
            ),
            400_000i128,
        ),
        (
            f.add_party(
                "EMP-05",
                "Elena Patel",
                PartyKind::Employee,
                &[("bank_account", "B-05")],
            ),
            350_000i128,
        ),
    ];

    // 2026 semi-monthly payroll on the 15th and last day of every month.
    // Month-ends Jan 31 (Sat), Feb 28 (Sat), May 31 (Sun), Oct 31 (Sat), plus
    // mid-months Feb 15 (Sun), Mar 15 (Sun), Aug 15 (Sat), Nov 15 (Sun) fall on weekends.
    let month_last_days: [(u8, u8); 12] = [
        (1, 31),
        (2, 28),
        (3, 31),
        (4, 30),
        (5, 31),
        (6, 30),
        (7, 31),
        (8, 31),
        (9, 30),
        (10, 31),
        (11, 30),
        (12, 31),
    ];
    for (month, last_day) in month_last_days {
        for day_num in [15u8, last_day] {
            let pay_date = ymd(2026, month, day_num);
            for &(emp, cents) in &staff {
                f.post_direct_pay(pay_date, emp, cents);
            }
        }
    }

    let (run, detail) = f.run_v3();
    assert!(
        !has_high(&run),
        "a clean semi-monthly payroll with weekend month-ends must produce zero High/Critical findings: {:?}",
        run.findings
    );
    assert_eq!(detail.payments_extracted, 120);
    assert!(
        run.findings
            .iter()
            .all(|hit| hit.severity == fa_lantern::Severity::Low),
        "{:?}",
        run.findings
    );
    assert!(
        run.findings
            .iter()
            .any(|hit| hit.statistic.name == "repeat_period_payroll_payment")
    );
    assert!(
        run.findings
            .iter()
            .any(|hit| hit.statistic.name == "weekend_payroll_count")
    );
}

#[test]
fn a_payroll_in_one_entry_is_judged_person_by_person() {
    use fa_model::PartyKind;
    use fa_money::Side;
    use fgdb_types::VId;
    use payroll_ghost_fixture::*;

    let mut f = PayrollFixture::new();
    let e1 = f.add_party(
        "EMP-01",
        "Alice Rivera",
        PartyKind::Employee,
        &[("bank_account", "B-01")],
    );
    let e2 = f.add_party(
        "EMP-02",
        "Brian Cho",
        PartyKind::Employee,
        &[("bank_account", "B-02")],
    );
    let e3 = f.add_party(
        "EMP-03",
        "Carla Diaz",
        PartyKind::Employee,
        &[("bank_account", "B-03")],
    );
    let ghost = f.add_party(
        "VEND-GHOST",
        "Not An Employee",
        PartyKind::Vendor,
        &[("bank_account", "B-99")],
    );

    let payday = ymd(2026, 3, 13);
    // Single combined payroll journal entry for all staff, with one lump cash credit.
    let batch_entry = f.post(
        payday,
        vec![
            (Side::Debit, f.payroll_exp, 312_540, Some(e1)),
            (Side::Debit, f.payroll_exp, 312_540, Some(e2)),
            (Side::Debit, f.payroll_exp, 400_000, Some(e3)),
            (Side::Debit, f.payroll_exp, 250_000, Some(ghost)),
            (Side::Credit, f.cash, 1_275_080, None),
        ],
        VId(7),
        Vec::new(),
    );

    let (run, detail) = f.run_v3();
    assert_eq!(detail.payments_extracted, 4);
    assert_eq!(run.findings.len(), 1, "{:?}", run.findings);
    assert_eq!(
        run.findings[0].statistic.name,
        "payee_without_employee_record"
    );
    assert!(has_cite_principal(
        &run,
        "payee_without_employee_record",
        ghost
    ));
    assert!(!has_cite_principal(
        &run,
        "payee_without_employee_record",
        e1
    ));
    assert!(!has_cite_principal(
        &run,
        "payee_without_employee_record",
        e2
    ));
    assert!(!has_cite_principal(
        &run,
        "payee_without_employee_record",
        e3
    ));

    // Now pay EMP-01 a second time on the same day: ONLY EMP-01 is flagged as duplicate.
    let extra_e1 = f.post_direct_pay(payday, e1, 312_540);
    let (run2, _) = f.run_v3();
    assert!(has_cite_entry(
        &run2,
        "duplicate_same_day_payroll_payment",
        batch_entry
    ));
    assert!(has_cite_entry(
        &run2,
        "duplicate_same_day_payroll_payment",
        extra_e1
    ));
    assert!(has_cite_principal(
        &run2,
        "duplicate_same_day_payroll_payment",
        e1
    ));
    assert!(!has_cite_principal(
        &run2,
        "duplicate_same_day_payroll_payment",
        e2
    ));
    assert!(!has_cite_principal(
        &run2,
        "duplicate_same_day_payroll_payment",
        e3
    ));
}

/// A salary can be paid from a bank overdraft, which is a Liability. Only the
/// `cash` role tells such a payment from an accrual.
#[test]
fn a_salary_paid_from_an_overdraft_counts_once_the_account_holds_the_cash_role() {
    use fa_model::PartyKind;
    use fa_money::Side;
    use fgdb_types::VId;
    use payroll_ghost_fixture::*;

    let mut f = PayrollFixture::new();
    let overdraft = fa_model::account_vid(f.book.book_id, "2100");
    let mut row = f.snapshot.accounts[&f.payroll_liab].clone();
    row.vid = overdraft;
    row.code = "2100".into();
    row.name = "Bank overdraft".into();
    f.snapshot.accounts.insert(overdraft, row);
    let e1 = f.add_party(
        "EMP-01",
        "Alice Rivera",
        PartyKind::Employee,
        &[("bank_account", "B-01")],
    );
    f.post(
        ymd(2026, 3, 31),
        vec![
            (Side::Debit, f.payroll_exp, 312_540, Some(e1)),
            (Side::Credit, overdraft, 312_540, None),
        ],
        VId(7),
        Vec::new(),
    );

    let (_, unmarked) = f.run_v3();
    assert_eq!(unmarked.payments_extracted, 0);
    assert_eq!(unmarked.accrual_entries_excluded, 1);

    f.assign_role(overdraft, "cash");
    let (_, marked) = f.run_v3();
    assert_eq!(marked.payments_extracted, 1);
    assert_eq!(marked.accrual_entries_excluded, 0);
}

#[test]
fn an_accrual_and_its_payment_on_one_day_are_one_payment() {
    use fa_model::PartyKind;
    use fa_money::Side;
    use fgdb_types::VId;
    use payroll_ghost_fixture::*;

    let mut f = PayrollFixture::new();
    let e1 = f.add_party(
        "EMP-01",
        "Alice Rivera",
        PartyKind::Employee,
        &[("bank_account", "B-01")],
    );
    let payday = ymd(2026, 3, 31); // Tuesday

    // 1. Accrual entry on payday: Dr 6100 Salaries (payroll) / Cr 2400 Payroll liabilities (payroll).
    let accrual_entry = f.post(
        payday,
        vec![
            (Side::Debit, f.payroll_exp, 312_540, Some(e1)),
            (Side::Credit, f.payroll_liab, 312_540, Some(e1)),
        ],
        VId(7),
        Vec::new(),
    );
    // 2. Payment entry settling the liability on the exact same day:
    //    Dr 2400 Payroll liabilities (payroll) / Cr 1000 Cash.
    let payment_entry = f.post(
        payday,
        vec![
            (Side::Debit, f.payroll_liab, 312_540, Some(e1)),
            (Side::Credit, f.cash, 312_540, None),
        ],
        VId(7),
        Vec::new(),
    );

    let (run, detail) = f.run_v3();
    assert!(
        run.findings.is_empty(),
        "an accrual and its payment on one day must count as one payment: {:?}",
        run.findings
    );
    assert_eq!(detail.payments_extracted, 1);
    assert_eq!(detail.accrual_entries_excluded, 1);

    // 3. A true second payment on the same day IS caught, citing the two
    //    payments and never the accrual entry.
    let duplicate_payment = f.post(
        payday,
        vec![
            (Side::Debit, f.payroll_liab, 312_540, Some(e1)),
            (Side::Credit, f.cash, 312_540, Some(e1)),
        ],
        VId(7),
        Vec::new(),
    );
    let (run2, detail2) = f.run_v3();
    assert_eq!(detail2.payments_extracted, 2);
    assert_eq!(detail2.accrual_entries_excluded, 1);
    assert_eq!(run2.findings.len(), 1, "{:?}", run2.findings);
    assert_eq!(run2.findings[0].severity, fa_lantern::Severity::High);
    assert_eq!(
        run2.findings[0].statistic.name,
        "duplicate_same_day_payroll_payment"
    );
    assert!(has_cite_entry(
        &run2,
        "duplicate_same_day_payroll_payment",
        payment_entry
    ));
    assert!(has_cite_entry(
        &run2,
        "duplicate_same_day_payroll_payment",
        duplicate_payment
    ));
    assert!(!has_cite_entry(
        &run2,
        "duplicate_same_day_payroll_payment",
        accrual_entry
    ));
}
