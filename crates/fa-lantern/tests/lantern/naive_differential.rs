//! Differential campaigns comparing `fa-lantern` production procedures against
//! independent naive reference oracles in `fa_reference::lantern` (`fa-r8zg.45`).
//!
//! Covers:
//! 1. Accusing detectors (`payroll.ghost`, `graph.structuring`, `graph.shell_signature`,
//!    `graph.ponzi_motif`, `graph.related_party_exposure`, `graph.layering`) across
//!    200 deterministic seeded books + near-miss cases.
//! 2. Court-used solvency, preference, Ponzi, and distribution procedures
//!    (`solvency.balance_sheet_test`, `solvency.cash_flow_test`,
//!    `ponzi.net_investment`, `distribution.pro_rata`, `distribution.rising_tide`,
//!    `lookback.preferences`) across 200 deterministic seeded books.
//! 3. Discrimination: switching `payroll.ghost` back to its retained v2 grouping
//!    (ignoring payee) is caught immediately against `naive_payroll_ghost` and
//!    delta-shrunk to a <= 4-entry minimal book.

use crate::harness::*;
use fa_lantern::cutoff::{
    DistributionProRata, DistributionRisingTide, LookbackPreferences, PayrollGhost, PonziMotif,
    PonziNetInvestment, SolvencyBalanceSheetTest, SolvencyCashFlowTest,
};
use fa_lantern::graph::{Layering, RelatedPartyExposure, ShellSignature};
use fa_model::{PARTY_DIMENSION, PartyKind, RelationshipKind, RelationshipSpec};

/// Tiny deterministic SplitMix64 PRNG so every seeded campaign is reproducible.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, lo: i64, hi: i64) -> i64 {
        let span = (hi - lo + 1) as u64;
        lo + (self.next_u64() % span) as i64
    }

    fn chance(&mut self, num: u64, den: u64) -> bool {
        (self.next_u64() % den) < num
    }
}

fn add_account(
    snapshot: &mut Snapshot,
    book_id: Id128,
    code: &str,
    name: &str,
    kind: AccountType,
    normal_balance: u8,
    unit: UnitId,
) -> VId {
    let vid = account_vid(book_id, code);
    snapshot.accounts.insert(
        vid,
        fa_journal::rows::AccountRow {
            vid,
            code: code.into(),
            name: name.into(),
            account_type: kind.0,
            normal_balance,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(unit),
            limit: None,
            created_at: CommitSeq(1),
        },
    );
    vid
}

fn attach_roles(h: &Harness, snapshot: &mut Snapshot, pairs: &[(VId, &str)]) {
    let entries: Vec<_> = pairs
        .iter()
        .enumerate()
        .map(|(i, &(vid, role))| role_entry(h, vid, role, CommitSeq(1 + i as u64)))
        .collect();
    snapshot.roles = AccountRoles::fold(entries.iter().map(|e| (e.vid, &e.entry, e.recorded_at)))
        .expect("fold roles");
}

fn seal_str(book: &BookContext, text: &str, salt: u8) -> Erasable<String> {
    Erasable::seal(
        &text.to_string(),
        None,
        &book.seal_key,
        [salt; 32],
        [salt.wrapping_add(3); 24],
    )
}

fn add_party(
    snapshot: &mut Snapshot,
    book: &BookContext,
    code: &str,
    kind: PartyKind,
    identifiers: &[(&str, &str)],
    salt: u8,
) -> (VId, VId) {
    let pvid = fa_model::party_vid(book.book_id, code);
    let pval = fa_model::party_value_vid(book.book_id, code);
    let idents = identifiers
        .iter()
        .enumerate()
        .map(|(i, (k, v))| {
            (
                (*k).into(),
                seal_str(book, v, salt.wrapping_add(i as u8 + 1)),
            )
        })
        .collect();
    snapshot.rea.parties.insert(
        pvid,
        fa_journal::rea::PartyRow {
            vid: pvid,
            dimension_value_vid: pval,
            code: code.into(),
            kind,
            name: seal_str(book, code, salt),
            identifiers: idents,
            external_ids: Vec::new(),
            created_at: CommitSeq(1),
        },
    );
    (pvid, pval)
}

#[allow(clippy::too_many_arguments)]
fn push_entry(
    h: &mut Harness,
    snapshot: &mut Snapshot,
    vid: VId,
    seq: CommitSeq,
    date: DateDay,
    legs: Vec<(VId, Side, UnitId, i128, Option<VId>)>,
    doc_date: Option<DateDay>,
    has_evidence: bool,
) {
    let period = h.period_code(date);
    let built_legs: Vec<LegPayload> = legs
        .into_iter()
        .map(|(acct, side, unit, amt, party_dim)| {
            let mut l = LegPayload::simple(side, acct, Amount::new(unit, amt));
            if let Some(pval) = party_dim {
                l.dimension_set.push((PARTY_DIMENSION, pval));
            }
            l
        })
        .collect();
    let unit_totals = EntryPayload::fold_unit_totals(&built_legs).unwrap();
    let evidence = if has_evidence {
        vec![EvidenceRef {
            document_oid: Oid([0x55; 32]),
            doc_commit: [0x66; 32],
            role: 1,
        }]
    } else {
        Vec::new()
    };
    let proposal = EntryPayload {
        schema_minor: 0,
        book_id: h.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: date,
        document_date: doc_date,
        description: seal_str(&h.book, &format!("gen-{}", vid.0), (vid.0 & 0xff) as u8),
        effective_period: None,
        unit_totals,
        legs: built_legs,
        control: None,
        base_totals: None,
        idempotency_key: format!("gen-key-{}", vid.0).into_bytes(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0x11; 32]),
            intent_kind: 1,
        },
        principal_ref: PREPARER,
        session_ref: None,
        evidence,
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let entry = proposal.seal(Vec::new(), None).expect("seal");
    snapshot.entries.push(fa_lantern::SnapshotEntry {
        vid,
        entry,
        recorded_at: seq,
        period,
        approvals: Vec::new(),
    });
}

/// Shared payroll book spec used for both the 200-book differential campaign
/// and the v2 grouping-error discrimination + delta-shrink test.
#[derive(Clone)]
struct PayrollSpecEntry {
    vid: VId,
    day_offset: i32,
    payee_idx: usize,
    amount: i128,
    is_payment: bool,
}

fn evaluate_payroll_pair(
    h: &mut Harness,
    specs: &[PayrollSpecEntry],
    shared_bank_between_0_and_1: bool,
    payee2_is_vendor: bool,
    version: u16,
) -> (ProcedureRun, naive::NaivePayrollGhostReport) {
    let usd = h.usd;
    let book_id = h.book.book_id;
    let mut snapshot = h.snapshot();
    snapshot.entries.clear();
    let cash_vid = account_vid(book_id, "1000");
    let payroll_vid = add_account(
        &mut snapshot,
        book_id,
        "6100",
        "Payroll Expense",
        AccountType::EXPENSE,
        0,
        usd,
    );
    let accrued_vid = add_account(
        &mut snapshot,
        book_id,
        "2400",
        "Accrued Payroll",
        AccountType::LIABILITY,
        1,
        usd,
    );
    attach_roles(
        h,
        &mut snapshot,
        &[(cash_vid, "cash"), (payroll_vid, "payroll")],
    );

    let bank_0 = "BANK-ALPHA";
    let bank_1 = if shared_bank_between_0_and_1 {
        "BANK-ALPHA"
    } else {
        "BANK-BETA"
    };
    let (p0, d0) = add_party(
        &mut snapshot,
        &h.book,
        "EMP-0",
        PartyKind::Employee,
        &[("bank_account", bank_0)],
        10,
    );
    let (p1, d1) = add_party(
        &mut snapshot,
        &h.book,
        "EMP-1",
        PartyKind::Employee,
        &[("bank_account", bank_1)],
        20,
    );
    let (p2, d2) = add_party(
        &mut snapshot,
        &h.book,
        if payee2_is_vendor { "VEND-2" } else { "EMP-2" },
        if payee2_is_vendor {
            PartyKind::Vendor
        } else {
            PartyKind::Employee
        },
        &[("bank_account", "BANK-GAMMA")],
        30,
    );
    let payees = [(p0, d0), (p1, d1), (p2, d2)];

    let mut naive_parties = BTreeMap::new();
    naive_parties.insert(
        p0.0,
        naive::PayrollPartyMeta {
            is_employee: true,
            bank_account: Some(bank_0.into()),
            tax_id: None,
            end_date: None,
            rehire_date: None,
        },
    );
    naive_parties.insert(
        p1.0,
        naive::PayrollPartyMeta {
            is_employee: true,
            bank_account: Some(bank_1.into()),
            tax_id: None,
            end_date: None,
            rehire_date: None,
        },
    );
    naive_parties.insert(
        p2.0,
        naive::PayrollPartyMeta {
            is_employee: !payee2_is_vendor,
            bank_account: Some("BANK-GAMMA".into()),
            tax_id: None,
            end_date: None,
            rehire_date: None,
        },
    );

    let base = day(2026, 3, 2); // Monday
    let mut naive_rows = Vec::new();
    for (idx, sp) in specs.iter().enumerate() {
        let d = DateDay(base.0 + sp.day_offset);
        let (pvid, pdim) = payees[sp.payee_idx];
        let credit_acct = if sp.is_payment { cash_vid } else { accrued_vid };
        push_entry(
            h,
            &mut snapshot,
            sp.vid,
            CommitSeq(10 + idx as u64),
            d,
            vec![
                (payroll_vid, Side::Debit, usd, sp.amount, Some(pdim)),
                (credit_acct, Side::Credit, usd, sp.amount, None),
            ],
            None,
            true,
        );
        naive_rows.push(naive::PayrollPaymentRow {
            entry_id: sp.vid.0,
            date: d,
            period: h.period_code(d),
            payee_id: pvid.0,
            unit: usd.0,
            amount: sp.amount,
            is_payment: sp.is_payment,
            preparer: PREPARER.0,
            approvers: Vec::new(),
        });
    }

    let proc_box = if version == 3 {
        Box::new(PayrollGhost::new().unwrap()) as Box<dyn Procedure>
    } else {
        fa_lantern::catalog::build_version(
            PayrollGhost::ID,
            version,
            Params::for_version(PayrollGhost::ID, Some(version)).unwrap(),
            fa_lantern::catalog::Inputs::default(),
        )
        .unwrap()
    };
    let prod_run = run_over(&snapshot, &h.book, proc_box.as_ref()).expect("payroll.ghost run");
    let naive_report = naive::naive_payroll_ghost(&naive_rows, &naive_parties);
    (prod_run, naive_report)
}

pub(crate) fn run_accusing_detectors_differential() {
    let mut h = harness();
    let usd = h.usd;
    let book_id = h.book.book_id;

    // 200 deterministic seeded books across all 6 accusing detectors.
    for seed in 1u64..=200 {
        let mut rng = Rng::new(seed);

        // --- 1. payroll.ghost v3 vs naive_payroll_ghost ---
        let n_pay = rng.range(2, 7) as usize;
        let mut specs = Vec::with_capacity(n_pay);
        for i in 0..n_pay {
            let day_offset = rng.range(0, 6) as i32; // Mon..Sun
            let payee_idx = rng.range(0, 2) as usize;
            let amount = [250_000i128, 300_000, 350_000][rng.range(0, 2) as usize];
            let is_payment = !rng.chance(1, 4);
            specs.push(PayrollSpecEntry {
                vid: VId(10_000 + seed as u128 * 100 + i as u128),
                day_offset,
                payee_idx,
                amount,
                is_payment,
            });
        }
        let shared_bank = rng.chance(1, 5);
        let non_emp = rng.chance(1, 5);
        let (pg_run, pg_naive) = evaluate_payroll_pair(&mut h, &specs, shared_bank, non_emp, 3);

        let prod_same_day_dups: BTreeSet<u128> = pg_run
            .findings
            .iter()
            .filter(|f| f.statistic.name == "duplicate_same_day_payroll_payment")
            .flat_map(|f| {
                f.cites.iter().filter_map(|c| match c {
                    Cite::Entry(v) => Some(v.0),
                    _ => None,
                })
            })
            .collect();
        let naive_same_day_dups: BTreeSet<u128> = pg_naive
            .same_day_duplicates
            .iter()
            .flat_map(|(_, _, _, _, es)| es.iter().copied())
            .collect();
        assert_eq!(
            prod_same_day_dups, naive_same_day_dups,
            "payroll.ghost same-day duplicate mismatch on seed={seed}"
        );

        let prod_shared_id = pg_run
            .findings
            .iter()
            .any(|f| f.statistic.name == "shared_payroll_identifier");
        assert_eq!(
            prod_shared_id,
            !pg_naive.shared_identifiers.is_empty(),
            "payroll.ghost shared-identifier mismatch on seed={seed}"
        );

        let prod_non_emp = pg_run
            .findings
            .iter()
            .any(|f| f.statistic.name == "payee_without_employee_record");
        assert_eq!(
            prod_non_emp,
            !pg_naive.non_employee_payees.is_empty(),
            "payroll.ghost non-employee mismatch on seed={seed}"
        );

        let prod_weekend_entries: BTreeSet<u128> = pg_run
            .findings
            .iter()
            .filter(|f| f.statistic.name == "weekend_payroll_count")
            .flat_map(|f| {
                f.cites.iter().filter_map(|c| match c {
                    Cite::Entry(v) => Some(v.0),
                    _ => None,
                })
            })
            .collect();
        let naive_weekend_entries: BTreeSet<u128> =
            pg_naive.weekend_entries.iter().copied().collect();
        assert_eq!(
            prod_weekend_entries, naive_weekend_entries,
            "payroll.ghost weekend mismatch on seed={seed}"
        );

        // --- 2. graph.shell_signature vs naive_shell_signature ---
        {
            let mut snap = h.snapshot();
            snap.entries.clear();
            let cash = account_vid(book_id, "1000");
            let conduit = add_account(
                &mut snap,
                book_id,
                "1020",
                "Conduit",
                AccountType::ASSET,
                0,
                usd,
            );
            let sink = add_account(
                &mut snap,
                book_id,
                "1030",
                "Sink",
                AccountType::ASSET,
                0,
                usd,
            );
            let inflow = rng.range(10_000, 90_000) as i128;
            let pct = [50i128, 88, 90, 95, 100][rng.range(0, 4) as usize];
            let outflow = (inflow * pct) / 100;
            let cited = rng.chance(1, 3);
            let d = day(2026, 3, 10);
            push_entry(
                &mut h,
                &mut snap,
                VId(20_001),
                CommitSeq(20),
                d,
                vec![
                    (conduit, Side::Debit, usd, inflow, None),
                    (cash, Side::Credit, usd, inflow, None),
                ],
                None,
                cited,
            );
            push_entry(
                &mut h,
                &mut snap,
                VId(20_002),
                CommitSeq(21),
                DateDay(d.0 + 1),
                vec![
                    (sink, Side::Debit, usd, outflow, None),
                    (conduit, Side::Credit, usd, outflow, None),
                ],
                None,
                cited,
            );
            let naive_legs = vec![
                naive::ShellLegRow {
                    entry_id: 20_001,
                    account: conduit.0,
                    is_asset: true,
                    unit: usd.0,
                    entity: String::new(),
                    is_debit: true,
                    amount: inflow,
                    has_document_citation: cited,
                },
                naive::ShellLegRow {
                    entry_id: 20_001,
                    account: cash.0,
                    is_asset: true,
                    unit: usd.0,
                    entity: String::new(),
                    is_debit: false,
                    amount: inflow,
                    has_document_citation: cited,
                },
                naive::ShellLegRow {
                    entry_id: 20_002,
                    account: sink.0,
                    is_asset: true,
                    unit: usd.0,
                    entity: String::new(),
                    is_debit: true,
                    amount: outflow,
                    has_document_citation: cited,
                },
                naive::ShellLegRow {
                    entry_id: 20_002,
                    account: conduit.0,
                    is_asset: true,
                    unit: usd.0,
                    entity: String::new(),
                    is_debit: false,
                    amount: outflow,
                    has_document_citation: cited,
                },
            ];
            let ss_run = run_over(&snap, &h.book, &ShellSignature::new().unwrap()).unwrap();
            let ss_naive = naive::naive_shell_signature(&naive_legs, 9000);
            let prod_accts: BTreeSet<u128> = ss_run
                .findings
                .iter()
                .flat_map(|f| {
                    f.cites.iter().filter_map(|c| match c {
                        Cite::Account(v) => Some(v.0),
                        _ => None,
                    })
                })
                .collect();
            let naive_accts: BTreeSet<u128> = ss_naive.iter().map(|&(a, _, _, _)| a).collect();
            assert_eq!(
                prod_accts, naive_accts,
                "graph.shell_signature mismatch on seed={seed} inflow={inflow} outflow={outflow} cited={cited}"
            );
        }

        // --- 3. graph.ponzi_motif vs naive_ponzi_motif ---
        {
            let mut snap = h.snapshot();
            snap.entries.clear();
            let cash = account_vid(book_id, "1000");
            let cap = add_account(
                &mut snap,
                book_id,
                "2200",
                "Investor Capital",
                AccountType::LIABILITY,
                1,
                usd,
            );
            let rev = account_vid(book_id, "4000");
            attach_roles(&h, &mut snap, &[(cash, "cash"), (cap, "investor_capital")]);
            let (inv1_vid, inv1_dim) = add_party(
                &mut snap,
                &h.book,
                "INV-1",
                PartyKind::Counterparty,
                &[],
                40,
            );
            let (inv2_vid, inv2_dim) = add_party(
                &mut snap,
                &h.book,
                "INV-2",
                PartyKind::Counterparty,
                &[],
                50,
            );

            let sub1 = rng.range(20_000, 100_000) as i128;
            let red1 = rng.range(10_000, 80_000) as i128;
            let sub2 = rng.range(5_000, 120_000) as i128;
            let op_in = if rng.chance(1, 2) {
                rng.range(0, 100_000) as i128
            } else {
                0
            };
            let d0 = day(2026, 1, 5);
            let d1 = DateDay(d0.0 + 95); // window 1 (90-day windows)
            push_entry(
                &mut h,
                &mut snap,
                VId(30_001),
                CommitSeq(30),
                d0,
                vec![
                    (cash, Side::Debit, usd, sub1, Some(inv1_dim)),
                    (cap, Side::Credit, usd, sub1, Some(inv1_dim)),
                ],
                None,
                true,
            );
            push_entry(
                &mut h,
                &mut snap,
                VId(30_002),
                CommitSeq(31),
                d1,
                vec![
                    (cash, Side::Debit, usd, sub2, Some(inv2_dim)),
                    (cap, Side::Credit, usd, sub2, Some(inv2_dim)),
                ],
                None,
                true,
            );
            push_entry(
                &mut h,
                &mut snap,
                VId(30_003),
                CommitSeq(32),
                DateDay(d1.0 + 1),
                vec![
                    (cap, Side::Debit, usd, red1, Some(inv1_dim)),
                    (cash, Side::Credit, usd, red1, Some(inv1_dim)),
                ],
                None,
                true,
            );
            let mut movs = vec![
                naive::PonziMovement {
                    entry_id: 30_001,
                    effective_day: d0,
                    unit: usd.0,
                    party: Some(inv1_vid.0),
                    amount: sub1,
                    kind: naive::PonziMovementKind::Subscription,
                },
                naive::PonziMovement {
                    entry_id: 30_002,
                    effective_day: d1,
                    unit: usd.0,
                    party: Some(inv2_vid.0),
                    amount: sub2,
                    kind: naive::PonziMovementKind::Subscription,
                },
                naive::PonziMovement {
                    entry_id: 30_003,
                    effective_day: DateDay(d1.0 + 1),
                    unit: usd.0,
                    party: Some(inv1_vid.0),
                    amount: red1,
                    kind: naive::PonziMovementKind::Redemption,
                },
            ];
            if op_in > 0 {
                push_entry(
                    &mut h,
                    &mut snap,
                    VId(30_004),
                    CommitSeq(33),
                    DateDay(d1.0 + 2),
                    vec![
                        (cash, Side::Debit, usd, op_in, None),
                        (rev, Side::Credit, usd, op_in, None),
                    ],
                    None,
                    true,
                );
                movs.push(naive::PonziMovement {
                    entry_id: 30_004,
                    effective_day: DateDay(d1.0 + 2),
                    unit: usd.0,
                    party: None,
                    amount: op_in,
                    kind: naive::PonziMovementKind::OperatingInflow,
                });
            }
            let pm_v1 = fa_lantern::catalog::build_version(
                PonziMotif::ID,
                1,
                Params::for_version(PonziMotif::ID, Some(1)).unwrap(),
                fa_lantern::catalog::Inputs::default(),
            )
            .unwrap();
            let pm_run = run_over(&snap, &h.book, pm_v1.as_ref()).unwrap();
            let pm_naive = naive::naive_ponzi_motif(&movs, 90, 10_000);
            assert_eq!(
                pm_run.findings.len(),
                pm_naive.len(),
                "graph.ponzi_motif@1 finding count mismatch on seed={seed}"
            );
            if let (Some(pf), Some(nf)) = (pm_run.findings.first(), pm_naive.first()) {
                assert_eq!(
                    pf.statistic.value, nf.coverage_bps,
                    "seed={seed} coverage_bps"
                );
                let prod_high = pf.severity == Severity::High;
                assert_eq!(prod_high, nf.high_severity, "seed={seed} severity");
            }
            // v2 sliding scan must also flag every planted cross-cohort scheme that v1 flags.
            let pm_v2_run = run_over(&snap, &h.book, &PonziMotif::new().unwrap()).unwrap();
            if !pm_naive.is_empty() {
                assert!(
                    !pm_v2_run.findings.is_empty(),
                    "graph.ponzi_motif@2 missed planted scheme on seed={seed}"
                );
            }
        }

        // --- 4. graph.layering vs naive_layering ---
        {
            let mut snap = h.snapshot();
            snap.entries.clear();
            let a0 = account_vid(book_id, "1000");
            let a1 = add_account(
                &mut snap,
                book_id,
                "1011",
                "Hop 1",
                AccountType::ASSET,
                0,
                usd,
            );
            let a2 = add_account(
                &mut snap,
                book_id,
                "1012",
                "Hop 2",
                AccountType::ASSET,
                0,
                usd,
            );
            let a3 = add_account(
                &mut snap,
                book_id,
                "1013",
                "Hop 3",
                AccountType::ASSET,
                0,
                usd,
            );

            let amt0 = rng.range(10_000, 100_000) as i128;
            let pct1 = [75i128, 85, 92, 100][rng.range(0, 3) as usize];
            let pct2 = [75i128, 85, 92, 100][rng.range(0, 3) as usize];
            let amt1 = (amt0 * pct1) / 100;
            let amt2 = (amt1 * pct2) / 100;
            let span_last = rng.range(2, 14) as i32;
            let closes_loop = rng.chance(1, 5);
            let dest3 = if closes_loop { a0 } else { a3 };

            let d0 = day(2026, 3, 1);
            let d1 = DateDay(d0.0 + 1);
            let d2 = DateDay(d0.0 + span_last);
            push_entry(
                &mut h,
                &mut snap,
                VId(40_001),
                CommitSeq(40),
                d0,
                vec![
                    (a1, Side::Debit, usd, amt0, None),
                    (a0, Side::Credit, usd, amt0, None),
                ],
                None,
                true,
            );
            push_entry(
                &mut h,
                &mut snap,
                VId(40_002),
                CommitSeq(41),
                d1,
                vec![
                    (a2, Side::Debit, usd, amt1, None),
                    (a1, Side::Credit, usd, amt1, None),
                ],
                None,
                true,
            );
            push_entry(
                &mut h,
                &mut snap,
                VId(40_003),
                CommitSeq(42),
                d2,
                vec![
                    (dest3, Side::Debit, usd, amt2, None),
                    (a2, Side::Credit, usd, amt2, None),
                ],
                None,
                true,
            );

            let transfers = vec![
                naive::LayeringTransfer {
                    entry_id: 40_001,
                    recorded_seq: 40,
                    effective_day: d0,
                    from: a0.0,
                    to: a1.0,
                    unit: usd.0,
                    entity: String::new(),
                    amount: amt0,
                },
                naive::LayeringTransfer {
                    entry_id: 40_002,
                    recorded_seq: 41,
                    effective_day: d1,
                    from: a1.0,
                    to: a2.0,
                    unit: usd.0,
                    entity: String::new(),
                    amount: amt1,
                },
                naive::LayeringTransfer {
                    entry_id: 40_003,
                    recorded_seq: 42,
                    effective_day: d2,
                    from: a2.0,
                    to: dest3.0,
                    unit: usd.0,
                    entity: String::new(),
                    amount: amt2,
                },
            ];
            let l_run = run_over(&snap, &h.book, &Layering::new().unwrap()).unwrap();
            let l_naive = naive::naive_layering(&transfers, 3, 10, 8500);
            assert_eq!(
                !l_run.findings.is_empty(),
                !l_naive.is_empty(),
                "graph.layering detection mismatch on seed={seed} amt0={amt0} amt1={amt1} amt2={amt2} span={span_last} loop={closes_loop}"
            );
        }

        // --- 5. graph.related_party_exposure vs naive_related_party_exposure ---
        {
            let mut snap = h.snapshot();
            snap.entries.clear();
            let cash = account_vid(book_id, "1000");
            let exp = account_vid(book_id, "6000");
            let (root_p, _root_dim) = add_party(
                &mut snap,
                &h.book,
                "HOLDCO",
                PartyKind::RelatedEntity,
                &[],
                60,
            );
            let (aff_p, aff_dim) =
                add_party(&mut snap, &h.book, "AFF-1", PartyKind::Vendor, &[], 70);
            let (_stranger_p, stranger_dim) =
                add_party(&mut snap, &h.book, "EXT-9", PartyKind::Vendor, &[], 80);

            let rel_end = if rng.chance(1, 3) {
                Some(day(2026, 3, 10))
            } else {
                None
            };
            snap.rea
                .relationships
                .push(fa_journal::rea::RelationshipRow {
                    eid: fgdb_types::EId(88_001),
                    spec: RelationshipSpec {
                        from: root_p,
                        to: aff_p,
                        kind: RelationshipKind::Controls,
                        basis: "voting_control".into(),
                        valid_from: day(2026, 1, 1),
                        valid_to: rel_end,
                    },
                    recorded_at: CommitSeq(2),
                    control_entry: VId(88_000),
                });
            let post_day = DateDay(day(2026, 3, 5).0 + rng.range(0, 10) as i32);
            let use_aff = rng.chance(2, 3);
            let amt = rng.range(5_000, 50_000) as i128;
            let target_dim = if use_aff { aff_dim } else { stranger_dim };
            let target_node = if use_aff { aff_p.0 } else { _stranger_p.0 };
            push_entry(
                &mut h,
                &mut snap,
                VId(50_001),
                CommitSeq(50),
                post_day,
                vec![
                    (exp, Side::Debit, usd, amt, Some(target_dim)),
                    (cash, Side::Credit, usd, amt, None),
                ],
                None,
                true,
            );

            let rp_run = run_over(&snap, &h.book, &RelatedPartyExposure::new().unwrap()).unwrap();
            let rp_naive = naive::naive_related_party_exposure(
                &[root_p.0],
                &[naive::RelatedEdge {
                    from: root_p.0,
                    to: aff_p.0,
                    valid_from: day(2026, 1, 1),
                    valid_until: rel_end,
                }],
                &[naive::RelatedPostingRow {
                    entry_id: 50_001,
                    effective_day: post_day,
                    unit: usd.0,
                    entity: String::new(),
                    referenced_nodes: vec![target_node],
                    debit_exposure: amt,
                }],
                4,
            );
            assert_eq!(
                !rp_run.findings.is_empty(),
                !rp_naive.is_empty(),
                "graph.related_party_exposure mismatch on seed={seed} post_day={post_day} rel_end={rel_end:?} use_aff={use_aff}"
            );
        }

        // --- 6. graph.structuring vs naive::structuring_for_unit ---
        {
            let mut snap = h.snapshot();
            snap.entries.clear();
            let cash = account_vid(book_id, "1000");
            let exp = account_vid(book_id, "6000");
            let n_tx = rng.range(2, 5) as usize;
            let mut naive_rows = Vec::with_capacity(n_tx);
            let base = day(2026, 3, 5);
            for i in 0..n_tx {
                let d = DateDay(base.0 + rng.range(0, 5) as i32);
                let amt = rng.range(400_000, 999_000) as i128; // $4k..$9.99k vs $10k threshold
                let vid = VId(60_000 + i as u128);
                push_entry(
                    &mut h,
                    &mut snap,
                    vid,
                    CommitSeq(60 + i as u64),
                    d,
                    vec![
                        (exp, Side::Debit, usd, amt, None),
                        (cash, Side::Credit, usd, amt, None),
                    ],
                    None,
                    true,
                );
                naive_rows.push(naive::Row {
                    index: i,
                    date: d,
                    document_date: None,
                    period: h.period_code(d),
                    period_start: Some(day(2026, 3, 1)),
                    period_end: day(2026, 4, 1),
                    legs: vec![
                        naive::Leg {
                            account: "6000".into(),
                            debit: true,
                            unit: usd.0,
                            scale: 2,
                            mantissa: amt,
                        },
                        naive::Leg {
                            account: "1000".into(),
                            debit: false,
                            unit: usd.0,
                            scale: 2,
                            mantissa: amt,
                        },
                    ],
                    preparer: "P1".into(),
                    approvers: Vec::new(),
                    description_chars: Some(10),
                    external_ids: Vec::new(),
                    recorded_after_close: false,
                    reverses: None,
                    replaces: None,
                });
            }
            let st_run = run_over(&snap, &h.book, &Structuring::new().unwrap()).unwrap();
            let st_naive =
                naive::structuring_for_unit(&naive_rows, Some(usd.0), 1_000_000, 800_000, 7, 3);
            assert_eq!(
                !st_run.findings.is_empty(),
                !st_naive.is_empty(),
                "graph.structuring mismatch on seed={seed}"
            );
        }
    }
}

pub(crate) fn run_solvency_and_preference_differential() {
    let mut h = harness();
    let usd = h.usd;
    let book_id = h.book.book_id;

    // 200 deterministic seeded books across solvency, preferences, Ponzi, and distributions.
    for seed in 1u64..=200 {
        let mut rng = Rng::new(seed + 10_000);

        // --- 1. solvency.balance_sheet_test v3 vs naive_solvency_balance_sheet ---
        {
            let mut snap = h.snapshot();
            snap.entries.clear();
            let cutoff = day(2026, 3, 31);
            snap.coordinate.effective_through = Some(cutoff);
            let cash = account_vid(book_id, "1000");
            let contra_asset = add_account(
                &mut snap,
                book_id,
                "1590",
                "Accumulated Depreciation",
                AccountType::ASSET,
                1,
                usd,
            );
            let liab = add_account(
                &mut snap,
                book_id,
                "2000",
                "Accounts Payable",
                AccountType::LIABILITY,
                1,
                usd,
            );
            let eq = add_account(
                &mut snap,
                book_id,
                "3000",
                "Equity",
                AccountType::EQUITY,
                1,
                usd,
            );

            let gross_assets = rng.range(20_000, 200_000) as i128;
            let accum_dep = rng.range(0, 60_000) as i128;
            let total_liab = rng.range(10_000, 200_000) as i128;
            let post_cutoff_asset = rng.range(0, 50_000) as i128;

            let mut naive_legs = Vec::new();
            let d1 = day(2026, 3, 10);
            push_entry(
                &mut h,
                &mut snap,
                VId(70_001),
                CommitSeq(70),
                d1,
                vec![
                    (cash, Side::Debit, usd, gross_assets, None),
                    (eq, Side::Credit, usd, gross_assets, None),
                ],
                None,
                true,
            );
            naive_legs.push(naive::BalanceSheetLeg {
                unit: usd.0,
                effective_day: d1,
                is_asset: true,
                is_liability: false,
                is_debit: true,
                mantissa: gross_assets,
            });
            if accum_dep > 0 {
                push_entry(
                    &mut h,
                    &mut snap,
                    VId(70_002),
                    CommitSeq(71),
                    d1,
                    vec![
                        (eq, Side::Debit, usd, accum_dep, None),
                        (contra_asset, Side::Credit, usd, accum_dep, None),
                    ],
                    None,
                    true,
                );
                naive_legs.push(naive::BalanceSheetLeg {
                    unit: usd.0,
                    effective_day: d1,
                    is_asset: true,
                    is_liability: false,
                    is_debit: false,
                    mantissa: accum_dep,
                });
            }
            push_entry(
                &mut h,
                &mut snap,
                VId(70_003),
                CommitSeq(72),
                d1,
                vec![
                    (eq, Side::Debit, usd, total_liab, None),
                    (liab, Side::Credit, usd, total_liab, None),
                ],
                None,
                true,
            );
            naive_legs.push(naive::BalanceSheetLeg {
                unit: usd.0,
                effective_day: d1,
                is_asset: false,
                is_liability: true,
                is_debit: false,
                mantissa: total_liab,
            });
            if post_cutoff_asset > 0 {
                let d_after = day(2026, 4, 5);
                push_entry(
                    &mut h,
                    &mut snap,
                    VId(70_004),
                    CommitSeq(73),
                    d_after,
                    vec![
                        (cash, Side::Debit, usd, post_cutoff_asset, None),
                        (eq, Side::Credit, usd, post_cutoff_asset, None),
                    ],
                    None,
                    true,
                );
                naive_legs.push(naive::BalanceSheetLeg {
                    unit: usd.0,
                    effective_day: d_after,
                    is_asset: true,
                    is_liability: false,
                    is_debit: true,
                    mantissa: post_cutoff_asset,
                });
            }

            let haircut_bps = [0u32, 1500, 5000][rng.range(0, 2) as usize];
            let bs_proc = SolvencyBalanceSheetTest::with(
                Params::defaults(SolvencyBalanceSheetTest::ID)
                    .unwrap()
                    .set("fair_value_haircut_bps", i128::from(haircut_bps))
                    .unwrap(),
            );
            let prod_bs = run_over(&snap, &h.book, &bs_proc).unwrap();
            let naive_bs =
                naive::naive_solvency_balance_sheet(&naive_legs, Some(cutoff), haircut_bps);
            assert_eq!(naive_bs.len(), 1);
            let n = naive_bs[0];
            assert_eq!(
                !prod_bs.findings.is_empty(),
                n.insolvent,
                "solvency.balance_sheet_test insolvent mismatch on seed={seed} haircut={haircut_bps}"
            );
            if n.insolvent {
                assert_eq!(
                    prod_bs.findings[0].statistic.value, n.deficit,
                    "solvency.balance_sheet_test deficit mismatch on seed={seed}"
                );
            }

            // Also cross-check unscheduled solvency.cash_flow_test v7 at cutoff.
            attach_roles(&h, &mut snap, &[(cash, "cash")]);
            let prod_cf = run_over(&snap, &h.book, &SolvencyCashFlowTest::new().unwrap()).unwrap();
            let naive_cf = naive::naive_solvency_cash_flow(
                &[(usd.0, String::new(), gross_assets)],
                &[naive::CashFlowEvent {
                    unit: usd.0,
                    entity: String::new(),
                    day: cutoff,
                    is_inflow: false,
                    amount: total_liab,
                }],
                cutoff,
                30,
                1,
            );
            assert_eq!(
                !prod_cf.findings.is_empty(),
                naive_cf[0].shortfall,
                "solvency.cash_flow_test shortfall mismatch on seed={seed}"
            );
            if naive_cf[0].shortfall {
                assert_eq!(
                    prod_cf.findings[0].statistic.value, naive_cf[0].peak_funding_gap,
                    "solvency.cash_flow_test gap mismatch on seed={seed}"
                );
            }
        }

        // --- 2. ponzi.net_investment + distribution.pro_rata + distribution.rising_tide ---
        {
            let mut snap = h.snapshot();
            snap.entries.clear();
            let cash = account_vid(book_id, "1000");
            let cap = add_account(
                &mut snap,
                book_id,
                "2100",
                "Investor Capital",
                AccountType::LIABILITY,
                1,
                usd,
            );
            attach_roles(&h, &mut snap, &[(cash, "cash"), (cap, "investor_capital")]);

            let (ia_vid, ia_dim) = add_party(
                &mut snap,
                &h.book,
                "INV-A",
                PartyKind::Counterparty,
                &[],
                91,
            );
            let (ib_vid, ib_dim) = add_party(
                &mut snap,
                &h.book,
                "INV-B",
                PartyKind::Counterparty,
                &[],
                92,
            );
            let (ic_vid, ic_dim) = add_party(
                &mut snap,
                &h.book,
                "INV-C",
                PartyKind::Counterparty,
                &[],
                93,
            );

            let ci_a = rng.range(50_000, 150_000) as i128;
            let co_a = rng.range(0, (ci_a - 5_000) as i64) as i128;
            let ci_b = rng.range(50_000, 150_000) as i128;
            let co_b = rng.range(0, (ci_b - 5_000) as i64) as i128;
            let ci_c = rng.range(50_000, 150_000) as i128;
            let co_c = rng.range(0, (ci_c - 5_000) as i64) as i128;

            let investors = [
                ("INV-A", ia_vid, ia_dim, ci_a, co_a),
                ("INV-B", ib_vid, ib_dim, ci_b, co_b),
                ("INV-C", ic_vid, ic_dim, ci_c, co_c),
            ];
            let mut flows = Vec::new();
            let mut seq = 80u64;
            for (idx, &(_, pvid, pdim, ci, co)) in investors.iter().enumerate() {
                let d_in = day(2026, 1, 5 + idx as u8);
                push_entry(
                    &mut h,
                    &mut snap,
                    VId(80_000 + seq as u128),
                    CommitSeq(seq),
                    d_in,
                    vec![
                        (cash, Side::Debit, usd, ci, Some(pdim)),
                        (cap, Side::Credit, usd, ci, Some(pdim)),
                    ],
                    None,
                    true,
                );
                seq += 1;
                flows.push(naive::InvestorFlow {
                    investor: pvid.0,
                    unit: usd.0,
                    day: d_in,
                    cash_in: ci,
                    cash_out: 0,
                    transfer_in: 0,
                    transfer_out: 0,
                });
                if co > 0 {
                    let d_out = day(2026, 2, 10 + idx as u8);
                    push_entry(
                        &mut h,
                        &mut snap,
                        VId(80_000 + seq as u128),
                        CommitSeq(seq),
                        d_out,
                        vec![
                            (cap, Side::Debit, usd, co, Some(pdim)),
                            (cash, Side::Credit, usd, co, Some(pdim)),
                        ],
                        None,
                        true,
                    );
                    seq += 1;
                    flows.push(naive::InvestorFlow {
                        investor: pvid.0,
                        unit: usd.0,
                        day: d_out,
                        cash_in: 0,
                        cash_out: co,
                        transfer_in: 0,
                        transfer_out: 0,
                    });
                }
            }

            let ponzi_run = run_over(&snap, &h.book, &PonziNetInvestment::new().unwrap()).unwrap();
            let ponzi_naive = naive::naive_ponzi_net_investment(&flows, 90);
            for (code, pvid, _, _, _) in investors {
                let pf = ponzi_run
                    .findings
                    .iter()
                    .find(|f| f.narrative.contains(code));
                assert!(
                    pf.is_some(),
                    "missing ponzi finding for {code} on seed={seed}"
                );
                let Some(pf) = pf else {
                    return;
                };
                let nf = ponzi_naive
                    .iter()
                    .find(|r| r.investor == pvid.0)
                    .expect("naive investor row");
                assert_eq!(
                    pf.statistic.value, nf.net_equity,
                    "ponzi.net_investment mismatch for {code} on seed={seed}"
                );
            }

            let total_loss = (ci_a - co_a) + (ci_b - co_b) + (ci_c - co_c);
            let pool = rng.range(10_000, total_loss as i64) as i128;

            let pr_proc = DistributionProRata::with(
                Params::defaults(DistributionProRata::ID)
                    .unwrap()
                    .set("distributable_pool", pool)
                    .unwrap(),
            );
            let pr_run = run_over(&snap, &h.book, &pr_proc).unwrap();
            let pr_naive = naive::naive_distribution_pro_rata(
                &[
                    (ia_vid.0, ci_a - co_a),
                    (ib_vid.0, ci_b - co_b),
                    (ic_vid.0, ci_c - co_c),
                ],
                pool,
            );
            let mut pr_sum = 0i128;
            for (code, pvid, _, _, _) in investors {
                let prod_val = pr_run
                    .findings
                    .iter()
                    .find(|f| f.narrative.contains(code))
                    .map_or(0, |f| f.statistic.value);
                let naive_val = pr_naive
                    .iter()
                    .find(|&&(id, _)| id == pvid.0)
                    .map_or(0, |&(_, v)| v);
                assert_eq!(
                    prod_val, naive_val,
                    "distribution.pro_rata mismatch for {code} on seed={seed} pool={pool}"
                );
                pr_sum += prod_val;
            }
            assert_eq!(pr_sum, pool.min(total_loss));

            let rt_proc = DistributionRisingTide::with(
                Params::defaults(DistributionRisingTide::ID)
                    .unwrap()
                    .set("distributable_pool", pool)
                    .unwrap(),
            );
            let rt_run = run_over(&snap, &h.book, &rt_proc).unwrap();
            let rt_naive = naive::naive_distribution_rising_tide(
                &[
                    (ia_vid.0, ci_a, co_a),
                    (ib_vid.0, ci_b, co_b),
                    (ic_vid.0, ci_c, co_c),
                ],
                pool,
            );
            let mut rt_sum = 0i128;
            for (code, pvid, _, _, _) in investors {
                let prod_val = rt_run
                    .findings
                    .iter()
                    .find(|f| f.narrative.contains(code))
                    .map_or(0, |f| f.statistic.value);
                let naive_val = rt_naive
                    .iter()
                    .find(|&&(id, _)| id == pvid.0)
                    .map_or(0, |&(_, v)| v);
                assert_eq!(
                    prod_val, naive_val,
                    "distribution.rising_tide mismatch for {code} on seed={seed} pool={pool}"
                );
                rt_sum += prod_val;
            }
            assert_eq!(rt_sum, pool.min(total_loss));
        }

        // --- 3. lookback.preferences v4 vs naive_lookback_preferences ---
        {
            let mut snap = h.snapshot();
            snap.entries.clear();
            let petition = day(2026, 4, 30);
            snap.coordinate.effective_through = Some(petition);
            let cash = account_vid(book_id, "1000");
            let ap = add_account(
                &mut snap,
                book_id,
                "2000",
                "Accounts Payable",
                AccountType::LIABILITY,
                1,
                usd,
            );
            attach_roles(&h, &mut snap, &[(cash, "cash")]);
            let (v_vid, v_dim) =
                add_party(&mut snap, &h.book, "VEND-1", PartyKind::Vendor, &[], 97);

            // Contemporaneous payment (3 days <= 5) + unprotected payment (70 days)
            let c1_amt = rng.range(5_000, 30_000) as i128;
            let unprot_amt = rng.range(10_000, 90_000) as i128;
            push_entry(
                &mut h,
                &mut snap,
                VId(90_001),
                CommitSeq(90),
                day(2026, 3, 5),
                vec![
                    (ap, Side::Debit, usd, c1_amt, Some(v_dim)),
                    (cash, Side::Credit, usd, c1_amt, Some(v_dim)),
                ],
                Some(day(2026, 3, 2)),
                true,
            );
            push_entry(
                &mut h,
                &mut snap,
                VId(90_002),
                CommitSeq(91),
                day(2026, 4, 10),
                vec![
                    (ap, Side::Debit, usd, unprot_amt, Some(v_dim)),
                    (cash, Side::Credit, usd, unprot_amt, Some(v_dim)),
                ],
                Some(day(2026, 1, 25)),
                true,
            );
            let pref_run = run_over(&snap, &h.book, &LookbackPreferences::new().unwrap()).unwrap();
            let pref_naive = naive::naive_lookback_preferences(
                &[
                    naive::PreferenceTransfer {
                        entry_id: 90_001,
                        creditor: v_vid.0,
                        unit: usd.0,
                        entity: String::new(),
                        transfer_day: day(2026, 3, 5),
                        invoice_day: Some(day(2026, 3, 2)),
                        amount: c1_amt,
                    },
                    naive::PreferenceTransfer {
                        entry_id: 90_002,
                        creditor: v_vid.0,
                        unit: usd.0,
                        entity: String::new(),
                        transfer_day: day(2026, 4, 10),
                        invoice_day: Some(day(2026, 1, 25)),
                        amount: unprot_amt,
                    },
                ],
                &[],
                &BTreeMap::new(),
                &BTreeSet::new(),
                petition,
                90,
                365,
                15,
                5,
            );
            let pf = pref_run
                .findings
                .iter()
                .find(|f| f.narrative.contains("VEND-1"))
                .expect("VEND-1 preference finding");
            assert_eq!(
                pf.statistic.value, pref_naive[0].4,
                "lookback.preferences net exposure mismatch on seed={seed}"
            );
        }
    }
}

/// Acceptance test 4 (`fa-r8zg.45` discrimination):
/// Putting back `payroll.ghost` v2 grouping (via the retained v2 algorithm
/// version) disagrees with `naive_payroll_ghost` on a 10-entry book, and
/// delta-shrinking isolates the exact <= 4-entry counterexample (2 distinct
/// employees paid the same salary on the same day).
pub(crate) fn run_planted_grouping_error_discrimination() {
    let mut h = harness();

    // 10-entry payroll book: 8 varied normal payroll payments + 2 distinct
    // employees (EMP-0 and EMP-1) paid the exact same $2,500.00 salary on the
    // same Wednesday.
    let full_book = vec![
        PayrollSpecEntry {
            vid: VId(99_001),
            day_offset: 0,
            payee_idx: 0,
            amount: 210_000,
            is_payment: true,
        },
        PayrollSpecEntry {
            vid: VId(99_002),
            day_offset: 0,
            payee_idx: 1,
            amount: 220_000,
            is_payment: true,
        },
        PayrollSpecEntry {
            vid: VId(99_003),
            day_offset: 1,
            payee_idx: 2,
            amount: 230_000,
            is_payment: true,
        },
        // Culprit pair: two DIFFERENT employees paid identical 250_000 on day_offset=2.
        PayrollSpecEntry {
            vid: VId(99_004),
            day_offset: 2,
            payee_idx: 0,
            amount: 250_000,
            is_payment: true,
        },
        PayrollSpecEntry {
            vid: VId(99_005),
            day_offset: 2,
            payee_idx: 1,
            amount: 250_000,
            is_payment: true,
        },
        PayrollSpecEntry {
            vid: VId(99_006),
            day_offset: 3,
            payee_idx: 2,
            amount: 260_000,
            is_payment: true,
        },
        PayrollSpecEntry {
            vid: VId(99_007),
            day_offset: 4,
            payee_idx: 0,
            amount: 270_000,
            is_payment: true,
        },
        PayrollSpecEntry {
            vid: VId(99_008),
            day_offset: 4,
            payee_idx: 1,
            amount: 280_000,
            is_payment: true,
        },
        PayrollSpecEntry {
            vid: VId(99_009),
            day_offset: 4,
            payee_idx: 2,
            amount: 290_000,
            is_payment: true,
        },
        PayrollSpecEntry {
            vid: VId(99_010),
            day_offset: 1,
            payee_idx: 0,
            amount: 310_000,
            is_payment: true,
        },
    ];

    let disagrees = |h: &mut Harness, subset: &[PayrollSpecEntry], version: u16| -> bool {
        let (run, naive_rep) = evaluate_payroll_pair(h, subset, false, false, version);
        let prod_has_high_dup = run.findings.iter().any(|f| f.severity >= Severity::High);
        let naive_has_high_dup = !naive_rep.same_day_duplicates.is_empty();
        prod_has_high_dup != naive_has_high_dup
    };

    // 1. Positive control: current payroll.ghost v3 agrees with naive_payroll_ghost.
    assert!(
        !disagrees(&mut h, &full_book, 3),
        "payroll.ghost v3 must agree with naive_payroll_ghost on the 10-entry book"
    );

    // 2. Planted mutant (retained v2 grouping): caught immediately on the 10-entry book.
    assert!(
        disagrees(&mut h, &full_book, 2),
        "payroll.ghost v2 grouping bug must disagree with naive_payroll_ghost"
    );

    // 3. Delta-shrink to minimal reproducing book (must reach <= 4 entries).
    let mut current = full_book;
    let mut shrink_steps = 0usize;
    let mut improved = true;
    while improved && current.len() > 1 {
        improved = false;
        for i in 0..current.len() {
            let mut candidate = current.clone();
            candidate.remove(i);
            shrink_steps += 1;
            if disagrees(&mut h, &candidate, 2) {
                current = candidate;
                improved = true;
                break;
            }
        }
    }
    assert!(
        current.len() <= 4,
        "expected shrunk counterexample <= 4 entries, got {} after {shrink_steps} steps",
        current.len()
    );
    assert_eq!(
        current.len(),
        2,
        "expected exact 2-entry equal-salary counterexample after {shrink_steps} shrink steps"
    );
    assert_ne!(current[0].payee_idx, current[1].payee_idx);
    assert_eq!(current[0].amount, current[1].amount);
}
