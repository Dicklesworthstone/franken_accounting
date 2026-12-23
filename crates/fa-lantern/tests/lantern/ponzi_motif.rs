//! fa-m35p: `graph.ponzi_motif` (plan §11.4) flags the windows in which new
//! investors' money funds payouts to earlier investors, by cohort of first
//! subscription, and leaves alone windows the new money does not cover.

use super::*;
use fa_lantern::cutoff::PonziMotif;
use fa_model::{EntryClass, PARTY_DIMENSION};

fn with(name: &str, value: i128) -> PonziMotif {
    PonziMotif::with(
        Params::defaults(PonziMotif::ID)
            .unwrap()
            .set(name, value)
            .unwrap(),
    )
}

fn build_v1(params: Params) -> Box<dyn Procedure> {
    fa_lantern::catalog::build_version(
        PonziMotif::ID,
        1,
        params,
        fa_lantern::catalog::Inputs::default(),
    )
    .unwrap()
}

fn with_v1(name: &str, value: i128) -> Box<dyn Procedure> {
    build_v1(
        Params::for_version(PonziMotif::ID, Some(1))
            .unwrap()
            .set(name, value)
            .unwrap(),
    )
}

/// Registers an investor party in the snapshot; its dimension value.
fn investor(h: &Harness, snapshot: &mut Snapshot, code: &str) -> VId {
    let party = fa_model::party_vid(h.book.book_id, code);
    let value = fa_model::party_value_vid(h.book.book_id, code);
    snapshot.rea.parties.insert(
        party,
        fa_journal::rea::PartyRow {
            vid: party,
            dimension_value_vid: value,
            code: code.into(),
            kind: fa_model::PartyKind::Counterparty,
            name: Erasable::seal(
                &code.to_string(),
                None,
                &h.book.seal_key,
                [0x41; 32],
                [0x42; 24],
            ),
            identifiers: Vec::new(),
            external_ids: Vec::new(),
            created_at: CommitSeq(1),
        },
    );
    value
}

/// A two-leg entry on `date`, every leg tagged with `parties`.
fn movement(
    h: &mut Harness,
    vid: u128,
    date: DateDay,
    debit: &str,
    credit: &str,
    cents: i128,
    parties: &[VId],
) -> fa_lantern::SnapshotEntry {
    let period = h.period_code(date);
    let usd = h.usd;
    let mut e = make_snapshot_entry(
        h,
        VId(vid),
        CommitSeq(u64::try_from(vid).unwrap()),
        date,
        &period,
        EntryClass::ORIGINAL,
        vec![
            (debit, Side::Debit, usd, cents),
            (credit, Side::Credit, usd, cents),
        ],
        Vec::new(),
        None,
        Some(date),
        None,
        Vec::new(),
    );
    for leg in &mut e.entry.proposal.legs {
        for &party in parties {
            leg.dimension_set.push((PARTY_DIMENSION, party));
        }
        leg.dimension_set.sort();
    }
    e
}

#[test]
fn ponzi_motif_flags_new_money_funding_earlier_investors() {
    let mut h = harness();
    let mut snapshot = h.snapshot();
    snapshot.coordinate.effective_through = None;
    let a = investor(&h, &mut snapshot, "INV-A");
    let b = investor(&h, &mut snapshot, "INV-B");
    let c = investor(&h, &mut snapshot, "INV-C");
    // Cash is 1000; investor capital is the 2000 liability; revenue is 4000.
    // With 30-day windows from Jan 5: W0 Jan 5..Feb 3, W1 Feb 4..Mar 5,
    // W2 Mar 6..Apr 4.
    let a_in = movement(&mut h, 801, day(2026, 1, 5), "1000", "2000", 100_000, &[a]);
    let sales_w0 = movement(&mut h, 802, day(2026, 1, 20), "1000", "4000", 5_000, &[]);
    // W1: B is new (60_000); A, an earlier investor, is paid 50_000 booked
    // as an expense. No operating cash comes in: the payout can only be B's
    // money.
    let b_in = movement(&mut h, 803, day(2026, 2, 10), "1000", "2000", 60_000, &[b]);
    let a_paid = movement(&mut h, 804, day(2026, 2, 15), "6000", "1000", 50_000, &[a]);
    // W2: C is new (20_000); B redeems 30_000; 40_000 of sales come in. A
    // payment naming two parties is attributed to neither.
    let c_in = movement(&mut h, 805, day(2026, 3, 10), "1000", "2000", 20_000, &[c]);
    let b_out = movement(&mut h, 806, day(2026, 3, 20), "2000", "1000", 30_000, &[b]);
    let sales_w2 = movement(&mut h, 807, day(2026, 3, 25), "1000", "4000", 40_000, &[]);
    let shared = movement(
        &mut h,
        808,
        day(2026, 3, 26),
        "6000",
        "1000",
        7_000,
        &[a, c],
    );
    let (a_paid_vid, b_in_vid, b_out_vid, c_in_vid) = (a_paid.vid, b_in.vid, b_out.vid, c_in.vid);
    snapshot.entries = vec![a_in, sales_w0, b_in, a_paid, c_in, b_out, sales_w2, shared];

    // Without the cash role the procedure is refused, never run over
    // nothing.
    let refused = run_over(&snapshot, &h.book, with_v1("window_days", 30).as_ref());
    assert!(
        matches!(&refused, Err(LanternError::RoleUnassigned { role, .. }) if role == "cash"),
        "{refused:?}"
    );
    snapshot.entries.extend([
        role_entry(&h, h.account("1000"), "cash", CommitSeq(900)),
        role_entry(&h, h.account("2000"), "investor_capital", CommitSeq(901)),
    ]);
    snapshot.fold_roles().unwrap();

    let procedure = with_v1("window_days", 30);
    let r = run_over(&snapshot, &h.book, procedure.as_ref()).unwrap();
    // The entries are built into the snapshot, not journaled, so a cited
    // entry is one the snapshot holds.
    for f in &r.findings {
        for c in &f.cites {
            assert!(
                matches!(c, Cite::Entry(v) if snapshot.entries.iter().any(|e| e.vid == *v)),
                "{c:?} is not a snapshot entry"
            );
        }
    }
    println!("ponzi motif findings={:?}", r.findings);
    // W1 only: 60_000 of new money is 12_000 bps of the 50_000 paid to A,
    // with no operating cash in. W0 has no redemption; in W2 new money is
    // 20_000 of 30_000 (6_666 bps), under the default 10_000.
    assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
    let f = &r.findings[0];
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.statistic.name, "new_money_to_redemptions_bps");
    assert_eq!(f.statistic.value, 12_000);
    // Five single-party movements; sales and the shared payment are not.
    assert_eq!(f.statistic.population, 5);
    assert_eq!(
        f.cites,
        vec![Cite::Entry(a_paid_vid), Cite::Entry(b_in_vid)]
    );
    assert!(
        f.narrative.contains("new investors [INV-B] paid in 60000")
            && f.narrative
                .contains("earlier investors [INV-A] received 50000"),
        "{}",
        f.narrative
    );
    let row = fa_lantern::bind_version(PonziMotif::ID, 1).unwrap();
    assert!(
        r.work.within_registered_bound(&row.complexity, &snapshot),
        "{:?}",
        r.work
    );
    assert!(
        determinism(&snapshot, &h.book, procedure.as_ref())
            .unwrap()
            .deterministic()
    );

    // At 6_000 bps W2 is flagged too, Medium: its 40_000 of sales could
    // have paid B's 30_000. Had the shared 7_000 been counted, W2 would be
    // 20_000 of 37_000 (5_405 bps) and stay unflagged.
    let low = build_v1(
        Params::for_version(PonziMotif::ID, Some(1))
            .unwrap()
            .set("window_days", 30)
            .unwrap()
            .set("min_coverage_bps", 6_000)
            .unwrap(),
    );
    let r = run_over(&snapshot, &h.book, low.as_ref()).unwrap();
    assert_eq!(r.findings.len(), 2, "{:?}", r.findings);
    let w2 = r
        .findings
        .iter()
        .find(|f| f.statistic.value == 6_666)
        .expect("W2 at 6_666 bps");
    assert_eq!(w2.severity, Severity::Medium);
    assert_eq!(
        w2.cites,
        vec![Cite::Entry(b_out_vid), Cite::Entry(c_in_vid)]
    );

    // One 90-day window (v1 default) holds every subscription: nobody is
    // an earlier investor, so v1 flags nothing.
    let v1_default = build_v1(Params::for_version(PonziMotif::ID, Some(1)).unwrap());
    let r = run_over(&snapshot, &h.book, v1_default.as_ref()).unwrap();
    assert!(r.findings.is_empty(), "{:?}", r.findings);

    // Wider windows also hold every subscription in the first cohort. The
    // complete registered u32 domain is a duration, not a signed civil day.
    for window in [
        i128::from(i32::MAX),
        i128::from(i32::MAX) + 1,
        i128::from(u32::MAX),
    ] {
        let wide = run_over(&snapshot, &h.book, with_v1("window_days", window).as_ref()).unwrap();
        assert!(
            wide.findings.is_empty(),
            "window {window}: {:?}",
            wide.findings
        );
        assert_eq!(wide.work, r.work);
    }

    // Out-of-range parameters are refused, never clamped.
    for name in ["window_days", "min_coverage_bps"] {
        for invalid in [-1, 0, i128::from(u32::MAX) + 1] {
            let refused = run_over(&snapshot, &h.book, &with(name, invalid));
            assert!(
                matches!(&refused, Err(LanternError::Parameter { name: n, .. }) if n == name),
                "{name}={invalid}: {refused:?}"
            );
        }
    }
    for invalid in [-1, 0, 10_000] {
        let refused = run_over(&snapshot, &h.book, &with("scan_shuffles", invalid));
        assert!(
            matches!(&refused, Err(LanternError::Parameter { name, .. }) if name == "scan_shuffles"),
            "scan_shuffles={invalid}: {refused:?}"
        );
    }
}

/// These constructed snapshots isolate arithmetic over the entire DateDay
/// domain. They do not establish kernel or calendar admission at extreme dates.
#[test]
fn constructed_ponzi_motif_windows_widen_spans_and_clip_only_the_final_day() {
    let mut h = harness();
    let mut snapshot = h.snapshot();
    snapshot.coordinate.effective_through = None;
    let a = investor(&h, &mut snapshot, "BOUNDARY-OLD");
    let b = investor(&h, &mut snapshot, "BOUNDARY-NEW");
    let ordinary = day(2026, 1, 5);
    let mut old = movement(&mut h, 811, ordinary, "1000", "2000", 100_000, &[a]);
    let mut new = movement(&mut h, 812, ordinary, "1000", "2000", 100_000, &[b]);
    let mut paid = movement(&mut h, 813, ordinary, "2000", "1000", 100_000, &[a]);
    old.entry.proposal.effective_date = DateDay(i32::MIN);
    new.entry.proposal.effective_date = DateDay(i32::MAX);
    paid.entry.proposal.effective_date = DateDay(i32::MAX);
    snapshot.entries = vec![old, new, paid];
    snapshot.entries.extend([
        role_entry(&h, h.account("1000"), "cash", CommitSeq(900)),
        role_entry(&h, h.account("2000"), "investor_capital", CommitSeq(901)),
    ]);
    snapshot.fold_roles().unwrap();

    for (window, index, first_day) in [
        (1_u32, 4_294_967_295_i64, i32::MAX),
        (2_147_483_647, 2, i32::MAX - 1),
        (2_147_483_648, 1, 0),
        (4_294_967_295, 1, i32::MAX),
    ] {
        let procedure = with_v1("window_days", i128::from(window));
        let result = run_over(&snapshot, &h.book, procedure.as_ref()).unwrap();
        assert_eq!(result.findings.len(), 1, "window {window}");
        let finding = &result.findings[0];
        assert_eq!(finding.version, 1);
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(
            finding.statistic,
            Statistic {
                name: "new_money_to_redemptions_bps".into(),
                value: 10_000,
                scale: 0,
                population: 3,
            }
        );
        assert_eq!(
            finding.cites,
            vec![Cite::Entry(VId(813)), Cite::Entry(VId(812))]
        );
        assert!(
            finding.narrative.starts_with(&format!(
                "window {index} ({}..={}, unit ",
                DateDay(first_day),
                DateDay(i32::MAX)
            )),
            "{}",
            finding.narrative
        );
        assert!(
            determinism(&snapshot, &h.book, procedure.as_ref())
                .unwrap()
                .deterministic()
        );
    }
}

/// `fa-m35p` acceptance test: detects planted investor cohorts where later-cohort
/// inflows fund payouts to earlier-cohort investors, while a clean operating
/// retailer with no cross-cohort funding yields zero findings.
#[test]
fn detects_planted_cohorts() {
    let mut h = harness();
    let mut ponzi = h.snapshot();
    ponzi.coordinate.effective_through = None;
    let early = investor(&h, &mut ponzi, "COHORT-EARLY");
    let mid = investor(&h, &mut ponzi, "COHORT-MID");
    let late = investor(&h, &mut ponzi, "COHORT-LATE");
    let e_in = movement(
        &mut h,
        901,
        day(2026, 1, 5),
        "1000",
        "2000",
        100_000,
        &[early],
    );
    let m_in = movement(
        &mut h,
        902,
        day(2026, 2, 10),
        "1000",
        "2000",
        80_000,
        &[mid],
    );
    let e_payout = movement(
        &mut h,
        903,
        day(2026, 2, 14),
        "6000",
        "1000",
        60_000,
        &[early],
    );
    let l_in = movement(
        &mut h,
        904,
        day(2026, 3, 12),
        "1000",
        "2000",
        90_000,
        &[late],
    );
    let m_payout = movement(
        &mut h,
        905,
        day(2026, 3, 18),
        "2000",
        "1000",
        70_000,
        &[mid],
    );
    let (m_in_vid, e_payout_vid, l_in_vid, m_payout_vid) =
        (m_in.vid, e_payout.vid, l_in.vid, m_payout.vid);
    ponzi.entries = vec![
        e_in,
        m_in,
        e_payout,
        l_in,
        m_payout,
        role_entry(&h, h.account("1000"), "cash", CommitSeq(950)),
        role_entry(&h, h.account("2000"), "investor_capital", CommitSeq(951)),
    ];
    ponzi.fold_roles().unwrap();

    // v2 default scan finds the strongest cohort-funded window at default settings.
    let v2_proc = PonziMotif::new().unwrap();
    let v2_result = run_over(&ponzi, &h.book, &v2_proc).unwrap();
    assert_eq!(v2_result.findings.len(), 1, "{:?}", v2_result.findings);
    assert_eq!(v2_result.findings[0].severity, Severity::High);
    assert!(
        v2_result.findings[0]
            .cites
            .contains(&Cite::Entry(m_payout_vid))
            && v2_result.findings[0].cites.contains(&Cite::Entry(l_in_vid))
    );
    assert!(
        determinism(&ponzi, &h.book, &v2_proc)
            .unwrap()
            .deterministic()
    );

    // Retained v1 with 30-day grid also still flags both windows.
    let v1_proc = with_v1("window_days", 30);
    let result = run_over(&ponzi, &h.book, v1_proc.as_ref()).unwrap();
    assert_eq!(
        result.findings.len(),
        2,
        "expected both cohort-funded payout windows to be flagged: {:?}",
        result.findings
    );
    assert!(result.findings.iter().all(|f| f.severity == Severity::High));
    assert!(result.findings.iter().any(|f| {
        f.cites.contains(&Cite::Entry(e_payout_vid)) && f.cites.contains(&Cite::Entry(m_in_vid))
    }));
    assert!(result.findings.iter().any(|f| {
        f.cites.contains(&Cite::Entry(m_payout_vid)) && f.cites.contains(&Cite::Entry(l_in_vid))
    }));

    // Planted negative control: clean operating retailer (operating revenue funds
    // expenses; no investor cohort redemptions funded by later investor inflows).
    let mut retailer = h.snapshot();
    retailer.coordinate.effective_through = None;
    let sale1 = movement(&mut h, 921, day(2026, 1, 10), "1000", "4000", 50_000, &[]);
    let rent1 = movement(&mut h, 922, day(2026, 1, 15), "6000", "1000", 20_000, &[]);
    let sale2 = movement(&mut h, 923, day(2026, 2, 10), "1000", "4000", 60_000, &[]);
    let rent2 = movement(&mut h, 924, day(2026, 2, 15), "6000", "1000", 25_000, &[]);
    retailer.entries = vec![
        sale1,
        rent1,
        sale2,
        rent2,
        role_entry(&h, h.account("1000"), "cash", CommitSeq(960)),
        role_entry(&h, h.account("2000"), "investor_capital", CommitSeq(961)),
    ];
    retailer.fold_roles().unwrap();
    let clean = run_over(&retailer, &h.book, &v2_proc).unwrap();
    assert!(
        clean.findings.is_empty(),
        "clean retailer must produce zero ponzi_motif findings: {:?}",
        clean.findings
    );
}

/// `fa-m35p` acceptance test: the default v2 scan run finds the demo Ponzi
/// scheme (INV-A +100k at day D, INV-B +60k at D+18, INV-A -50k at D+22)
/// regardless of which calendar day D the scheme starts, reporting window
/// start, length, new money, payouts, and ratio within the registered work bound.
#[test]
fn the_default_run_finds_the_planted_scheme_whatever_day_it_starts() {
    let default_v2 = PonziMotif::new().expect("default v2 PonziMotif");
    let default_v1 = build_v1(Params::for_version(PonziMotif::ID, Some(1)).unwrap());
    let row_v2 = fa_lantern::bind(PonziMotif::ID).expect("registered v2 row");
    assert_eq!(row_v2.version, 2);

    for start_day in [
        day(2026, 1, 2),
        day(2026, 1, 19),
        day(2026, 2, 7),
        day(2026, 2, 25),
        day(2026, 3, 2), // exact demo Ponzi book start date
    ] {
        let mut h = harness();
        let mut snap = h.snapshot();
        snap.coordinate.effective_through = None;
        let inv_a = investor(&h, &mut snap, "INV-A");
        let inv_b = investor(&h, &mut snap, "INV-B");
        let d_b = DateDay(start_day.0 + 18);
        let d_pay = DateDay(start_day.0 + 22);
        let sub_a = movement(
            &mut h,
            1001,
            start_day,
            "1000",
            "2000",
            10_000_000,
            &[inv_a],
        );
        let sub_b = movement(&mut h, 1002, d_b, "1000", "2000", 6_000_000, &[inv_b]);
        let ret_a = movement(&mut h, 1003, d_pay, "6000", "1000", 5_000_000, &[inv_a]);
        let (sub_b_vid, ret_a_vid) = (sub_b.vid, ret_a.vid);
        snap.entries = vec![
            sub_a,
            sub_b,
            ret_a,
            role_entry(&h, h.account("1000"), "cash", CommitSeq(980)),
            role_entry(&h, h.account("2000"), "investor_capital", CommitSeq(981)),
        ];
        snap.fold_roles().unwrap();

        // Confirm the historical v1 bug: v1 at default 90-day grid misses every one of them.
        let v1_run = run_over(&snap, &h.book, default_v1.as_ref()).expect("v1 run");
        assert!(
            v1_run.findings.is_empty(),
            "start={start_day}: v1 default 90d grid misses the 22-day scheme"
        );

        // v2 at default settings finds the scheme on EVERY start date.
        let v2_run = run_over(&snap, &h.book, &default_v2).expect("v2 default run");
        assert_eq!(v2_run.version, 2);
        assert_eq!(v2_run.claim, fa_registry::procedures::Claim::Statistical);
        assert_eq!(
            v2_run.findings.len(),
            1,
            "start={start_day}: default v2 scan must find the planted Ponzi scheme"
        );
        let f = &v2_run.findings[0];
        assert_eq!(f.version, 2);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.statistic.name, "new_money_to_redemptions_bps");
        assert_eq!(f.statistic.value, 12_000);
        assert_eq!(
            f.cites,
            vec![Cite::Entry(ret_a_vid), Cite::Entry(sub_b_vid)]
        );
        assert!(
            f.narrative.contains(&format!("scan window ({d_b}..="))
                && f.narrative.contains("length 7d")
                && f.narrative.contains("paid in 6000000")
                && f.narrative.contains("received 5000000")
                && f.narrative.contains("ratio 12000 bps"),
            "start={start_day}: narrative must report start, length, new money, payouts, ratio: {}",
            f.narrative
        );
        assert!(
            v2_run
                .work
                .within_registered_bound(&row_v2.complexity, &snap),
            "start={start_day}: work {:?} exceeded registered bound",
            v2_run.work
        );
    }
}

/// `fa-m35p` acceptance test: multiple-window permutation scan correction is
/// deterministic and replayable from its recorded seed (including under permuted
/// entry streams), and clean books (operating retailer and single-cohort fund)
/// produce zero findings.
#[test]
fn scan_correction_is_replayable_and_a_clean_book_is_not_flagged() {
    let mut h = harness();
    let mut snap = h.snapshot();
    snap.coordinate.effective_through = None;
    let inv_a = investor(&h, &mut snap, "INV-A");
    let inv_b = investor(&h, &mut snap, "INV-B");
    let inv_c = investor(&h, &mut snap, "INV-C");
    // 90-day calendar with two tight cohort-funded payouts.
    snap.entries = vec![
        movement(
            &mut h,
            1101,
            day(2026, 1, 2),
            "1000",
            "2000",
            100_000,
            &[inv_a],
        ),
        movement(&mut h, 1102, day(2026, 1, 20), "1000", "4000", 5_000, &[]),
        movement(
            &mut h,
            1103,
            day(2026, 2, 10),
            "1000",
            "2000",
            90_000,
            &[inv_b],
        ),
        movement(
            &mut h,
            1104,
            day(2026, 2, 11),
            "6000",
            "1000",
            40_000,
            &[inv_a],
        ),
        movement(
            &mut h,
            1105,
            day(2026, 2, 12),
            "6000",
            "1000",
            40_000,
            &[inv_a],
        ),
        movement(
            &mut h,
            1106,
            day(2026, 3, 28),
            "1000",
            "2000",
            10_000,
            &[inv_c],
        ),
        movement(&mut h, 1107, day(2026, 3, 30), "1000", "4000", 5_000, &[]),
        role_entry(&h, h.account("1000"), "cash", CommitSeq(1200)),
        role_entry(&h, h.account("2000"), "investor_capital", CommitSeq(1201)),
    ];
    snap.fold_roles().unwrap();

    let p_seed7 = PonziMotif::with(
        Params::defaults(PonziMotif::ID)
            .unwrap()
            .set("scan_seed", 7)
            .unwrap(),
    );
    let run1 = run_over(&snap, &h.book, &p_seed7).expect("run 1");
    let run2 = run_over(&snap, &h.book, &p_seed7).expect("run 2");
    assert_eq!(run1.findings, run2.findings);
    assert_eq!(run1.findings_digest, run2.findings_digest);
    assert_eq!(run1.claim, fa_registry::procedures::Claim::Statistical);
    assert_eq!(run1.findings.len(), 1);
    let nar = &run1.findings[0].narrative;
    assert!(
        nar.contains("scan correction ")
            && nar.contains("/199 shuffles >= observed (p=")
            && nar.contains("seed=7)"),
        "narrative must disclose scan correction and seed: {nar}"
    );
    assert!(
        determinism(&snap, &h.book, &p_seed7)
            .expect("determinism witness")
            .deterministic(),
        "scan correction must replay bit-for-bit across permuted entry streams"
    );

    // Clean book 1: ordinary operating retailer with zero investor capital movements.
    let mut clean_retail = h.snapshot();
    clean_retail.coordinate.effective_through = None;
    clean_retail.entries = vec![
        movement(&mut h, 1201, day(2026, 1, 5), "1000", "4000", 50_000, &[]),
        movement(&mut h, 1202, day(2026, 1, 15), "6000", "1000", 20_000, &[]),
        movement(&mut h, 1203, day(2026, 2, 10), "1000", "4000", 60_000, &[]),
        movement(&mut h, 1204, day(2026, 3, 15), "6000", "1000", 25_000, &[]),
        role_entry(&h, h.account("1000"), "cash", CommitSeq(1250)),
        role_entry(&h, h.account("2000"), "investor_capital", CommitSeq(1251)),
    ];
    clean_retail.fold_roles().unwrap();
    assert!(
        run_over(&clean_retail, &h.book, &p_seed7)
            .expect("clean retail")
            .findings
            .is_empty()
    );

    // Clean book 2: legitimate single-cohort fund where founders subscribe together on
    // day 1 and later take distributions from operating revenue (no later investor cohort).
    let mut clean_fund = h.snapshot();
    clean_fund.coordinate.effective_through = None;
    let f1 = investor(&h, &mut clean_fund, "FOUNDER-1");
    let f2 = investor(&h, &mut clean_fund, "FOUNDER-2");
    clean_fund.entries = vec![
        movement(
            &mut h,
            1301,
            day(2026, 1, 2),
            "1000",
            "2000",
            100_000,
            &[f1],
        ),
        movement(
            &mut h,
            1302,
            day(2026, 1, 2),
            "1000",
            "2000",
            100_000,
            &[f2],
        ),
        movement(&mut h, 1303, day(2026, 2, 15), "1000", "4000", 80_000, &[]),
        movement(&mut h, 1304, day(2026, 3, 1), "6000", "1000", 20_000, &[f1]),
        role_entry(&h, h.account("1000"), "cash", CommitSeq(1350)),
        role_entry(&h, h.account("2000"), "investor_capital", CommitSeq(1351)),
    ];
    clean_fund.fold_roles().unwrap();
    assert!(
        run_over(&clean_fund, &h.book, &p_seed7)
            .expect("clean fund")
            .findings
            .is_empty()
    );
}

/// `fa-m35p` acceptance test: retained version-1 (`graph.ponzi_motif@1`)
/// certificates replay byte-identically under v1's fixed-grid semantics and v1's
/// two-parameter registry contract without being reinterpreted by v2.
#[test]
fn certificates_of_the_previous_version_still_replay() {
    let mut h = harness();
    let mut snap = h.snapshot();
    snap.coordinate.effective_through = None;
    let inv_a = investor(&h, &mut snap, "INV-A");
    let inv_b = investor(&h, &mut snap, "INV-B");
    snap.entries = vec![
        movement(
            &mut h,
            1401,
            day(2026, 1, 5),
            "1000",
            "2000",
            100_000,
            &[inv_a],
        ),
        movement(
            &mut h,
            1402,
            day(2026, 2, 10),
            "1000",
            "2000",
            60_000,
            &[inv_b],
        ),
        movement(
            &mut h,
            1403,
            day(2026, 2, 15),
            "6000",
            "1000",
            50_000,
            &[inv_a],
        ),
        role_entry(&h, h.account("1000"), "cash", CommitSeq(1450)),
        role_entry(&h, h.account("2000"), "investor_capital", CommitSeq(1451)),
    ];
    snap.fold_roles().unwrap();

    // 1. v1 parameter set has ONLY window_days and min_coverage_bps (no v2 scan params).
    let v1_params = Params::for_version(PonziMotif::ID, Some(1)).expect("v1 params");
    assert_eq!(v1_params.get("window_days").unwrap(), 90);
    assert_eq!(v1_params.get("min_coverage_bps").unwrap(), 10_000);
    assert!(v1_params.get("scan_shuffles").is_err());
    assert!(v1_params.get("scan_seed").is_err());

    // 2. Historical v1 run at window_days=30 replays its exact fixed-grid narrative and digest.
    let v1_30 = build_v1(v1_params.clone().set("window_days", 30).unwrap());
    let run_v1_a = run_over(&snap, &h.book, v1_30.as_ref()).expect("v1 replay A");
    let run_v1_b = run_over(&snap, &h.book, v1_30.as_ref()).expect("v1 replay B");
    assert_eq!(run_v1_a.version, 1);
    assert_eq!(run_v1_a.findings_digest, run_v1_b.findings_digest);
    assert_eq!(run_v1_a.findings.len(), 1);
    assert_eq!(run_v1_a.findings[0].version, 1);
    assert!(
        run_v1_a.findings[0]
            .narrative
            .starts_with("window 1 (2026-02-04..=2026-03-05, unit "),
        "{}",
        run_v1_a.findings[0].narrative
    );

    // 3. Historical v1 default (90d) stays 0 findings while v2 default (90d) finds the scheme.
    let v1_90 = build_v1(v1_params);
    assert!(
        run_over(&snap, &h.book, v1_90.as_ref())
            .expect("v1 90d")
            .findings
            .is_empty()
    );
    let v2_90 = run_over(&snap, &h.book, &PonziMotif::new().unwrap()).expect("v2 90d");
    assert_eq!(v2_90.version, 2);
    assert_eq!(v2_90.findings.len(), 1);
    assert_ne!(v2_90.findings_digest, run_v1_a.findings_digest);

    // 4. Unsupported future version is refused cleanly.
    assert!(matches!(
        fa_lantern::catalog::build_version(
            PonziMotif::ID,
            3,
            Params::defaults(PonziMotif::ID).unwrap(),
            fa_lantern::catalog::Inputs::default(),
        ),
        Err(LanternError::Version { .. })
    ));
}

#[test]
fn ponzi_scan_shuffle_draws_only_post_subscription_dates_and_avoids_downward_p_bias() {
    let mut h = harness();
    let mut snap = h.snapshot();
    snap.coordinate.effective_through = None;
    let early = investor(&h, &mut snap, "INV-EARLY");
    let late = investor(&h, &mut snap, "INV-LATE");

    // Calendar spans 2026-01-01 .. 2026-06-30 (181 days).
    // `early` subscribes on 2026-06-01 (day 152 of the 181-day span) and gets a
    // payout on 2026-06-20 while `late` subscribes on 2026-06-15.
    // An unrelated early subscription on 2026-01-01 stretches `cal_min` far before
    // `early`'s first subscription: if shuffles drew from [cal_min, cal_max],
    // ~84% of shuffled payouts for `early` would land BEFORE `early` subscribed
    // (impossible!), crashing the null p-value. Conditioning on [first_sub + 1, cal_max]
    // keeps every shuffled payout feasible and produces a realistic (non-tiny) p-value.
    let anchor = investor(&h, &mut snap, "INV-ANCHOR");
    snap.entries = vec![
        movement(
            &mut h,
            1501,
            day(2026, 1, 1),
            "1000",
            "2000",
            10_000,
            &[anchor],
        ),
        movement(
            &mut h,
            1502,
            day(2026, 6, 1),
            "1000",
            "2000",
            50_000,
            &[early],
        ),
        movement(
            &mut h,
            1503,
            day(2026, 6, 15),
            "1000",
            "2000",
            50_000,
            &[late],
        ),
        movement(
            &mut h,
            1504,
            day(2026, 6, 20),
            "6000",
            "1000",
            50_000,
            &[early],
        ),
        movement(
            &mut h,
            1505,
            day(2026, 6, 30),
            "1000",
            "2000",
            10_000,
            &[anchor],
        ),
        role_entry(&h, h.account("1000"), "cash", CommitSeq(1550)),
        role_entry(&h, h.account("2000"), "investor_capital", CommitSeq(1551)),
    ];
    snap.fold_roles().unwrap();

    let proc = PonziMotif::with(
        Params::defaults(PonziMotif::ID)
            .unwrap()
            .set("scan_shuffles", 100)
            .unwrap()
            .set("scan_seed", 42)
            .unwrap(),
    );
    let run = run_over(&snap, &h.book, &proc).expect("ponzi v2 scan");
    assert_eq!(run.findings.len(), 1);
    let narrative = &run.findings[0].narrative;
    // Extract `p=X.XX%` from the narrative; with only 29 feasible days in June
    // (Jun 2..Jun 30) and a 30-day/60-day/90-day scan covering Jun 15..Jun 30,
    // nearly every feasible post-subscription draw hits the window, so p must be
    // high (>= 20%), never biased down to ~3-10% by impossible Jan..May draws.
    let p_str = narrative
        .split("p=")
        .nth(1)
        .and_then(|s| s.split('%').next())
        .expect("p=...% in ponzi scan narrative");
    let parts: Vec<&str> = p_str.split('.').collect();
    assert_eq!(parts.len(), 2, "expected X.XX% in {narrative}");
    let p_bps: u64 = parts[0].parse::<u64>().unwrap() * 100 + parts[1].parse::<u64>().unwrap();
    assert!(
        p_bps >= 2_000,
        "conditional post-subscription shuffle p must be >= 20.00% here, got {p_str}% in: {narrative}"
    );
}
