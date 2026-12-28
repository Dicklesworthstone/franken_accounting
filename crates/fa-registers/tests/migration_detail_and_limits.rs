//! Full-detail migration capacity, sole-source, prior-year closing, open-item
//! settlement, migration balance limits, and resident report-history rebuild
//! tests (split from `tests/migration.rs`).

#[path = "migration/harness.rs"]
mod harness;
#[allow(unused_imports)]
use harness::*;

#[path = "migration/limits.rs"]
mod migration_limits;
#[path = "migration/report_history.rs"]
mod report_history;

#[test]
fn carried_capacity_excludes_full_detail_already_summarized_by_the_opening() {
    let ops = vec!["post".to_string(), "migrate".to_string()];
    let (dr, cr) = (fa_reference::Side::Debit, fa_reference::Side::Credit);
    let (mut k, mut oracle) = setup_with(Some((opening_date(), P01)));
    create_year(&mut k, &mut oracle, 2025);
    let balances = usd_lines(&[("1000", 400), ("3000", -400)]);
    let spec = full_detail(
        "capacity-prior-years",
        balances.clone(),
        (1..=12)
            .map(|month| (format!("FY2025-P{month:02}"), balances.clone()))
            .collect(),
        Vec::new(),
        false,
    );
    let run = kernel_open(&mut k, &spec, "capacity-open-prior", &["post", "migrate"])
        .unwrap()
        .run;
    let reference_run = oracle
        .open_run(&spec, b"capacity-open-prior", &ops)
        .unwrap();
    let chunks = [
        period_chunk(
            "capacity-prior-open",
            Some(OPENING),
            opening_date(),
            vec![leg(dr, "1000", 400), leg(cr, "3000", 400)],
        ),
        period_chunk(
            "capacity-prior-detail",
            Some("FY2025-P01"),
            DateDay::from_ymd(2025, 1, 15).unwrap(),
            vec![leg(dr, "1000", 400), leg(cr, "3000", 400)],
        ),
    ];
    stage_all(
        &mut k,
        &mut oracle,
        (run, reference_run),
        &chunks,
        "capacity history",
    );
    finalize_both(
        &mut k,
        &mut oracle,
        (run, reference_run),
        2,
        "capacity-finalize-prior",
    );

    // Only the Opening chunk consumes capacity. Counting retained historical
    // detail a second time would force a literal fallback (or falsely refuse)
    // this exactly representable post at i128::MAX.
    let at_cap = trunk_intent(
        "capacity-full-detail-boundary",
        vec![
            leg(dr, "1000", i128::MAX - 400),
            leg(cr, "2000", i128::MAX - 400),
        ],
    );
    let request = PostRequest {
        proposal: chunk_payload(&k, run, &at_cap, Shape::NoRun, None),
        approvals: Vec::new(),
        capability: capability(&["post"]),
        plan_certificate: None,
    };
    let mut history = CarriedHistory::default();
    let ctx = k.ctx();
    k.runtime
        .block_on(post_carrying(
            &mut k.db,
            &ctx,
            &k.book,
            request,
            &mut history,
        ))
        .unwrap()
        .unwrap();
    assert!(matches!(oracle.post(&at_cap), Verdict::Posted { .. }));
    let capacity = history.capacity().unwrap();
    assert!(capacity.admitted_from_summary());
    assert_eq!(capacity.migration_runs_read(), 1);
    assert!(
        fold_period_at(&k.db, &k.book, "FY2025-P01", None)
            .unwrap()
            .cells
            .is_empty()
    );
    assert_fold(
        &k,
        &oracle,
        OPENING,
        k.db.frontier().unwrap(),
        oracle.known(),
        0,
    );
    assert_fold(
        &k,
        &oracle,
        P01,
        k.db.frontier().unwrap(),
        oracle.known(),
        1,
    );

    let over = trunk_intent(
        "capacity-full-detail-over",
        vec![leg(dr, "1000", 1), leg(cr, "2000", 1)],
    );
    let payload = chunk_payload(&k, run, &over, Shape::NoRun, None);
    let frontier = k.db.frontier().unwrap();
    let literal = kernel_post(&mut k, payload.clone(), &["post"], false).unwrap_err();
    let request = PostRequest {
        proposal: payload,
        approvals: Vec::new(),
        capability: capability(&["post"]),
        plan_certificate: None,
    };
    let carried = k
        .runtime
        .block_on(post_carrying(
            &mut k.db,
            &ctx,
            &k.book,
            request,
            &mut history,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (carried.code, &carried.message),
        (literal.code, &literal.message)
    );
    assert_eq!(verdict_code(&oracle.post(&over)), Err("FA-REF-198"));
    assert_eq!(k.db.frontier().unwrap(), frontier);
}

/// Plan §8.6 FullDetail sole source (ruling 3675), kernel against oracle: a
/// book going live April 1 imports its whole history from inception
/// (January 1); there is no Opening chunk, no opening lines and no
/// `detail_base`, and every detail chunk counts once the run is finalized.
/// Planted: a sole-source body with opening lines (100), one with a
/// non-empty `detail_base` (100), and an Opening chunk staged into the
/// sole-source run (132).
#[test]
fn a_sole_source_full_detail_run_is_its_own_opening() {
    let ops = vec!["post".to_string(), "migrate".to_string()];
    let (dr, cr) = (fa_reference::Side::Debit, fa_reference::Side::Credit);
    let day = |m: u8, d: u8| DateDay::from_ymd(2026, m, d).unwrap();
    let (mut k, mut oracle) = setup_with(Some((go_live(), GO_LIVE_PERIOD)));
    let funded = usd_lines(&[("1000", 2_000), ("3000", -2_000)]);
    let spent = usd_lines(&[("1000", 1_800), ("3000", -2_000), ("6000", 200)]);
    let periods = vec![
        (P01.to_string(), funded.clone()),
        ("FY2026-P02".to_string(), funded.clone()),
        ("FY2026-P03".to_string(), spent),
    ];

    for (key, bad) in [
        (
            "with-lines",
            full_detail(
                "sole-lines",
                funded.clone(),
                periods.clone(),
                Vec::new(),
                true,
            ),
        ),
        (
            "with-base",
            full_detail(
                "sole-base",
                Vec::new(),
                periods.clone(),
                funded.clone(),
                true,
            ),
        ),
    ] {
        let r = kernel_open(&mut k, &bad, key, &["post", "migrate"])
            .expect_err("a sole source declares no opening");
        assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE), "{key}: {r}");
        assert!(r.message.contains("sole-source"), "{key}: {r}");
        assert_eq!(
            oracle.open_run(&bad, key.as_bytes(), &ops),
            Err("FA-REF-100"),
            "{key}"
        );
    }

    let sole = full_detail("inception", Vec::new(), periods, Vec::new(), true);
    let run = kernel_open(&mut k, &sole, "open-sole", &["post", "migrate"])
        .expect("opens")
        .run;
    let o = oracle
        .open_run(&sole, b"open-sole", &ops)
        .expect("oracle opens");
    let opening_chunk = period_chunk(
        "sole-open",
        Some(OPENING),
        opening_date(),
        vec![leg(dr, "1000", 2_000), leg(cr, "3000", 2_000)],
    );
    assert_eq!(
        stage_both(
            &mut k,
            &mut oracle,
            (run, o),
            &opening_chunk,
            0,
            "an Opening chunk"
        ),
        Err("FA-REF-132")
    );
    let chunks = [
        period_chunk(
            "sole-jan",
            Some(P01),
            day(1, 2),
            vec![leg(dr, "1000", 2_000), leg(cr, "3000", 2_000)],
        ),
        period_chunk(
            "sole-mar",
            Some("FY2026-P03"),
            day(3, 9),
            vec![leg(dr, "6000", 200), leg(cr, "1000", 200)],
        ),
    ];
    stage_all(&mut k, &mut oracle, (run, o), &chunks, "sole-source chunk");
    finalize_both(&mut k, &mut oracle, (run, o), 2, "finalize-sole");
    for p in [OPENING, P01, "FY2026-P02", "FY2026-P03"] {
        assert_fold(&k, &oracle, p, k.db.frontier().unwrap(), oracle.known(), 3);
    }
    assert!(
        !fold_period_at(&k.db, &k.book, P01, None)
            .unwrap()
            .cells
            .is_empty(),
        "every detail chunk counts"
    );
    assert!(
        fold_period_at(&k.db, &k.book, OPENING, None)
            .unwrap()
            .cells
            .is_empty()
    );
}

/// Ruling 3685, kernel against oracle: the legacy year-end close lands in
/// its own Closing period, never re-dated. A book going live 2026-01-01
/// imports FY2025 P&L detail. FY2025's special periods precede the opening
/// date, so they are born Locked, keep their kind and admit only Migration:
/// an Original there is refused 010 by the pre_opening rule (its cite, not
/// the Locked matrix cell), and a transition is refused 040. Declared
/// periods carry pre-closing trial balances; the chain walks the calendar
/// (Opening, P01…P12, Adjustment, Closing). With the Closing chunk omitted,
/// the chain at the opening date still carries the revenue, so the run is
/// refused 131 with every mismatch naming the Opening period. With it
/// present, the chain is post-closing and ties, and the detail and the close,
/// dated before the opening date, stay out of every fold.
#[test]
fn a_prior_year_close_lands_in_its_closing_period_and_ties_the_opening() {
    let ops = vec!["post".to_string(), "migrate".to_string()];
    let (dr, cr) = (fa_reference::Side::Debit, fa_reference::Side::Credit);
    let day = |y: i32, m: u8, d: u8| DateDay::from_ymd(y, m, d).unwrap();
    let (mut k, mut oracle) = setup_with(Some((opening_date(), P01)));
    create_year(&mut k, &mut oracle, 2025);
    let close = "FY2025-CLOSE";

    // An Original into the pre-opening Closing period: the rule's 010.
    let original = Intent {
        date: day(2025, 12, 31),
        discriminator: Some(close.into()),
        ..trunk_intent(
            "into-the-close",
            vec![leg(dr, "6000", 10), leg(cr, "1000", 10)],
        )
    };
    let payload = chunk_payload(&k, VId(0), &original, Shape::NoRun, None);
    let r = kernel_post(&mut k, payload, &["post"], false)
        .expect_err("a pre-opening period admits only Migration");
    assert_eq!((r.code, r.exit), ("FA-REF-010", exit::SAFETY), "{r}");
    assert!(
        r.cite.contains("periods before the book's opening date"),
        "{r}"
    );
    assert_eq!(verdict_code(&oracle.post(&original)), Err("FA-REF-010"));

    // Its transition: the rule's 040.
    let opened = {
        let ctx = k.ctx();
        let (db, book) = (&mut k.db, &k.book);
        let desc = sealed(book, "period");
        k.runtime
            .block_on(async move {
                transition_period(
                    db,
                    &ctx,
                    book,
                    close,
                    PeriodTransition::Open,
                    PRINCIPAL,
                    1,
                    b"open-the-close",
                    desc,
                    &capability(&["close"]),
                    &[],
                )
                .await
            })
            .expect("kernel")
    };
    let r = opened.expect_err("a pre-opening period never transitions");
    assert_eq!(r.code, "FA-REF-040", "{r}");
    assert!(r.message.contains("before the book's opening date"), "{r}");
    assert_eq!(
        oracle.transition(close, PeriodTransition::Open),
        Err("FA-REF-040")
    );

    // FY2025 earned 800 of revenue in March; the legacy close moved it to
    // equity on 2025-12-31. Period balances are pre-closing; the opening
    // balance is post-closing.
    let earned = usd_lines(&[("1000", 800), ("4000", -800)]);
    let periods: Vec<(String, TrialBalance)> = (1..=12)
        .map(|m| {
            let cum = if m < 3 { Vec::new() } else { earned.clone() };
            (format!("FY2025-P{m:02}"), cum)
        })
        .collect();
    let opening_lines = usd_lines(&[("1000", 800), ("3000", -800)]);
    let opening_chunk = |key: &str| {
        period_chunk(
            key,
            Some(OPENING),
            opening_date(),
            vec![leg(dr, "1000", 800), leg(cr, "3000", 800)],
        )
    };
    let revenue = |key: &str| {
        period_chunk(
            key,
            Some("FY2025-P03"),
            day(2025, 3, 15),
            vec![leg(dr, "1000", 800), leg(cr, "4000", 800)],
        )
    };
    let the_close = |key: &str| {
        period_chunk(
            key,
            Some(close),
            day(2025, 12, 31),
            vec![leg(dr, "4000", 800), leg(cr, "3000", 800)],
        )
    };

    // Planted: the close omitted.
    let omitted = full_detail(
        "close-omitted",
        opening_lines.clone(),
        periods.clone(),
        Vec::new(),
        false,
    );
    let run = kernel_open(&mut k, &omitted, "open-omitted", &["post", "migrate"])
        .expect("opens")
        .run;
    let o = oracle
        .open_run(&omitted, b"open-omitted", &ops)
        .expect("oracle opens");
    stage_all(
        &mut k,
        &mut oracle,
        (run, o),
        &[opening_chunk("om-open"), revenue("om-rev")],
        "close-omitted chunk",
    );
    let tie = tie_out(
        &k.db,
        &k.book,
        &read_run(&k.db, run, None).unwrap().unwrap(),
        k.db.frontier().unwrap(),
    )
    .expect("tie-out");
    assert!(!tie.mismatches.is_empty());
    assert!(
        tie.mismatches
            .iter()
            .all(|l| l.period.as_deref() == Some(OPENING)),
        "only the Opening/chain check fails: {:?}",
        tie.mismatches
    );
    let r = kernel_plan(&k, run, kind::FINALIZE, "finalize-omitted").expect_err("unclosed");
    assert_eq!((r.code, r.exit), ("FA-REF-131", exit::REFUSAL), "{r}");
    assert_eq!(
        oracle.finalize_run(o, 2, b"finalize-omitted", &ops, 2),
        Err("FA-REF-131")
    );
    let abandon = kernel_plan(&k, run, kind::ABANDON, "abandon-omitted").expect("plans");
    kernel_transition(&mut k, abandon, false).expect("abandons");
    oracle
        .abandon_run(o, 2, b"abandon-omitted", &ops)
        .expect("oracle abandons");

    // The close present, in its own Closing period: the run ties out.
    let present = full_detail("close-present", opening_lines, periods, Vec::new(), false);
    let run = kernel_open(&mut k, &present, "open-present", &["post", "migrate"])
        .expect("opens")
        .run;
    let o = oracle
        .open_run(&present, b"open-present", &ops)
        .expect("oracle opens");
    stage_all(
        &mut k,
        &mut oracle,
        (run, o),
        &[
            opening_chunk("pr-open"),
            revenue("pr-rev"),
            the_close("pr-close"),
        ],
        "close-present chunk",
    );
    finalize_both(&mut k, &mut oracle, (run, o), 3, "finalize-present");
    for p in [OPENING, "FY2025-P03", close] {
        assert_fold(&k, &oracle, p, k.db.frontier().unwrap(), oracle.known(), 4);
    }
    for p in ["FY2025-P03", close] {
        assert!(
            fold_period_at(&k.db, &k.book, p, None)
                .unwrap()
                .cells
                .is_empty(),
            "{p}: summarized by the opening entry, not counted"
        );
    }
}

/// Stage `intent` into `run` on both sides: the chunk's entry reference and
/// its index in the oracle's journal.
fn stage_ref(
    k: &mut Kernel,
    oracle: &mut Oracle,
    run: (VId, usize),
    intent: &Intent,
) -> (EntryRef, usize) {
    let proposal = chunk_payload(k, run.0, intent, Shape::Chunk, None);
    let posted = kernel_post(k, proposal, &["post", "migrate"], true).expect("the kernel stages");
    let index = posted_index(&oracle.post_migration(run.1, intent)).expect("the oracle stages");
    (posted.entry_ref(), index)
}

fn posted_index(v: &Verdict) -> Option<usize> {
    match v {
        Verdict::Posted { index, .. } => Some(*index),
        Verdict::Recorded { .. } | Verdict::Refused { .. } => None,
    }
}

/// The kernel proposal for `intent`, its `settles` (oracle journal indices)
/// as settlements against the kernel entries `refs` names.
fn settling_payload(
    k: &Kernel,
    run: VId,
    intent: &Intent,
    shape: Shape,
    refs: &BTreeMap<usize, EntryRef>,
) -> EntryPayload {
    let mut proposal = chunk_payload(k, run, intent, shape, None);
    for s in &intent.settles {
        proposal.legs[s.leg].settles.push(Settlement {
            target: *refs.get(&s.target).expect("a posted target"),
            ordinal: u16::try_from(s.ordinal).expect("small ordinal"),
            amount: Amount::new(usd(), s.mantissa),
        });
    }
    proposal
}

/// A trunk receipt (cash 1000 against receivables 1200) applying `amount`
/// to journal entry `target`'s leg `ordinal`.
fn receipt(key: &str, target: usize, ordinal: usize, amount: i128) -> Intent {
    Intent {
        settles: vec![fa_reference::Settle {
            leg: 1,
            target,
            ordinal,
            mantissa: amount,
        }],
        ..trunk_intent(
            key,
            vec![
                leg(fa_reference::Side::Debit, "1000", amount),
                leg(fa_reference::Side::Credit, "1200", amount),
            ],
        )
    }
}

/// Post the trunk `intent` on both sides; a posted entry joins `refs`.
fn post_receipt(
    k: &mut Kernel,
    oracle: &mut Oracle,
    intent: &Intent,
    refs: &mut BTreeMap<usize, EntryRef>,
) -> (Result<Posted, Refusal>, Verdict) {
    let proposal = settling_payload(k, VId(0), intent, Shape::NoRun, refs);
    let kernel = kernel_post(k, proposal, &["post"], false);
    let model = oracle.post(intent);
    if let (Ok(p), Some(i)) = (&kernel, posted_index(&model)) {
        refs.insert(i, p.entry_ref());
    }
    (kernel, model)
}

/// The kernel's open items of the entries in `refs`: the oracle's leg for
/// leg, with every applied mirror verified.
fn agreed_open_items(
    k: &Kernel,
    oracle: &Oracle,
    refs: &BTreeMap<usize, EntryRef>,
) -> Vec<fa_registers::OpenItem> {
    let by_vid: BTreeMap<VId, usize> = refs.iter().map(|(i, r)| (r.vid, *i)).collect();
    let items = fa_registers::open_items(&k.db, &k.book, None, None).expect("open items");
    let kernel_items: BTreeMap<(usize, usize), (i128, i128, i128)> = items
        .iter()
        .map(|it| {
            let index = *by_vid.get(&it.entry).expect("a posted entry");
            (
                (index, usize::from(it.ordinal)),
                (it.original, it.applied, it.applied_out),
            )
        })
        .collect();
    assert_eq!(kernel_items, oracle.open_items());
    assert!(
        fa_registers::verify_open_items(&k.db, &k.book, None)
            .expect("verify")
            .is_green()
    );
    items
}

/// Ruling 3733, kernel against oracle: open-item migration. A migrated leg
/// is an open item iff its run is Finalized and its chunk counts (the
/// migration predicate, the run state a point witness), and a chunk carries
/// no settles (C2, the interim posture). A book going live 2026-01-01
/// imports FY2025 receivables detail in a FullDetail run whose Opening
/// chunk carries one leg per open invoice (the importer's shape, plan
/// §8.6). Planted, each reaching one check: a detail chunk carrying a legacy
/// application (071); a receipt against the Opening chunk while its run is
/// staged (070, Open); against an abandoned run's chunk (070, Abandoned);
/// against FY2025 detail the opening balances summarize (070); and an
/// over-application of a migrated invoice (072). Once the run is Finalized,
/// receipts settle the Opening legs, and the kernel's open items equal the
/// oracle's leg for leg, with every applied mirror verified.
#[test]
fn migrated_legs_are_open_items_once_their_run_finalizes_and_their_chunk_counts() {
    let ops = vec!["post".to_string(), "migrate".to_string()];
    let (dr, cr) = (fa_reference::Side::Debit, fa_reference::Side::Credit);
    let day = |y: i32, m: u8, d: u8| DateDay::from_ymd(y, m, d).unwrap();
    let (mut k, mut oracle) = setup_with(Some((opening_date(), P01)));
    create_year(&mut k, &mut oracle, 2025);
    let mut refs: BTreeMap<usize, EntryRef> = BTreeMap::new();

    // An abandoned OpeningOnly run's chunk: receivables 50.
    let abandoned = RunSpec {
        key: "c-abandoned".into(),
        opening_date: opening_date(),
        lines: usd_lines(&[("1200", 50), ("3000", -50)]),
        periods: Vec::new(),
        full_detail: None,
    };
    let run = kernel_open(&mut k, &abandoned, "open-abandoned", &["post", "migrate"])
        .expect("opens")
        .run;
    let o = oracle
        .open_run(&abandoned, b"open-abandoned", &ops)
        .expect("oracle opens");
    let (r, abandoned_chunk) = stage_ref(
        &mut k,
        &mut oracle,
        (run, o),
        &chunk_intent("ab-open", vec![leg(dr, "1200", 50), leg(cr, "3000", 50)]),
    );
    refs.insert(abandoned_chunk, r);
    let plan = kernel_plan(&k, run, kind::ABANDON, "abandon-c").expect("plans");
    kernel_transition(&mut k, plan, false).expect("abandons");
    oracle
        .abandon_run(o, 1, b"abandon-c", &ops)
        .expect("oracle abandons");

    // The FullDetail run: a legacy invoice of 300 in June 2025, the legacy
    // close, and the opening receivables as two open invoices (100, 200).
    let periods: Vec<(String, TrialBalance)> = (1..=12)
        .map(|m| {
            let cum = if m < 6 {
                Vec::new()
            } else {
                usd_lines(&[("1200", 300), ("4000", -300)])
            };
            (format!("FY2025-P{m:02}"), cum)
        })
        .collect();
    let spec = full_detail(
        "c-run",
        usd_lines(&[("1200", 300), ("3000", -300)]),
        periods,
        Vec::new(),
        false,
    );
    let run = kernel_open(&mut k, &spec, "open-c", &["post", "migrate"])
        .expect("opens")
        .run;
    let o = oracle
        .open_run(&spec, b"open-c", &ops)
        .expect("oracle opens");
    let invoice = period_chunk(
        "c-inv",
        Some("FY2025-P06"),
        day(2025, 6, 10),
        vec![leg(dr, "1200", 300), leg(cr, "4000", 300)],
    );
    let (r, legacy_invoice) = stage_ref(&mut k, &mut oracle, (run, o), &invoice);
    refs.insert(legacy_invoice, r);

    // Planted (C2): a legacy payment applying to the legacy invoice.
    let payment = Intent {
        settles: vec![fa_reference::Settle {
            leg: 1,
            target: legacy_invoice,
            ordinal: 0,
            mantissa: 100,
        }],
        ..period_chunk(
            "c-pay",
            Some("FY2025-P07"),
            day(2025, 7, 1),
            vec![leg(dr, "1000", 100), leg(cr, "1200", 100)],
        )
    };
    let proposal = settling_payload(&k, run, &payment, Shape::Chunk, &refs);
    let r = kernel_post(&mut k, proposal, &["post", "migrate"], true)
        .expect_err("a chunk carries no settles");
    assert_eq!((r.code, r.exit), ("FA-REF-071", exit::REFUSAL), "{r}");
    assert!(r.fix.contains("net of its legacy applications"), "{r}");
    assert_eq!(
        verdict_code(&oracle.post_migration(o, &payment)),
        Err("FA-REF-071")
    );

    let close = period_chunk(
        "c-close",
        Some("FY2025-CLOSE"),
        day(2025, 12, 31),
        vec![leg(dr, "4000", 300), leg(cr, "3000", 300)],
    );
    let (r, i) = stage_ref(&mut k, &mut oracle, (run, o), &close);
    refs.insert(i, r);
    let (r, opening) = stage_ref(
        &mut k,
        &mut oracle,
        (run, o),
        &chunk_intent(
            "c-open",
            vec![
                leg(dr, "1200", 100),
                leg(dr, "1200", 200),
                leg(cr, "3000", 300),
            ],
        ),
    );
    refs.insert(opening, r);

    // Staged: nothing of the run is open yet.
    let (kernel, model) = post_receipt(
        &mut k,
        &mut oracle,
        &receipt("rc-staged", opening, 0, 100),
        &mut refs,
    );
    let r = kernel.expect_err("a staged run's leg is not open");
    assert_eq!((r.code, r.exit), ("FA-REF-070", exit::REFUSAL), "{r}");
    assert!(r.message.contains("which is Open"), "{r}");
    assert_eq!(verdict_code(&model), Err("FA-REF-070"));
    // Abandoned: never open.
    let (kernel, model) = post_receipt(
        &mut k,
        &mut oracle,
        &receipt("rc-abandoned", abandoned_chunk, 0, 50),
        &mut refs,
    );
    let r = kernel.expect_err("an abandoned run's leg is never open");
    assert_eq!(r.code, "FA-REF-070", "{r}");
    assert!(r.message.contains("which is Abandoned"), "{r}");
    assert_eq!(verdict_code(&model), Err("FA-REF-070"));

    finalize_both(&mut k, &mut oracle, (run, o), 3, "finalize-c");

    // Not counting: the June invoice is summarized by the opening balances.
    let (kernel, model) = post_receipt(
        &mut k,
        &mut oracle,
        &receipt("rc-detail", legacy_invoice, 0, 100),
        &mut refs,
    );
    let r = kernel.expect_err("summarized detail is not open");
    assert_eq!(r.code, "FA-REF-070", "{r}");
    assert!(
        r.message
            .contains("summarized by the run's opening balances"),
        "{r}"
    );
    assert!(r.fix.contains("settle the Opening leg"), "{r}");
    assert_eq!(verdict_code(&model), Err("FA-REF-070"));

    // Counting: the Opening legs are open items.
    let (kernel, model) = post_receipt(
        &mut k,
        &mut oracle,
        &receipt("rc-a", opening, 0, 100),
        &mut refs,
    );
    kernel.expect("invoice A clears");
    assert!(matches!(model, Verdict::Posted { .. }));
    let (kernel, model) = post_receipt(
        &mut k,
        &mut oracle,
        &receipt("rc-b-over", opening, 1, 250),
        &mut refs,
    );
    let r = kernel.expect_err("over-applied");
    assert_eq!(r.code, "FA-REF-072", "{r}");
    assert_eq!(verdict_code(&model), Err("FA-REF-072"));
    let (kernel, model) = post_receipt(
        &mut k,
        &mut oracle,
        &receipt("rc-b", opening, 1, 150),
        &mut refs,
    );
    kernel.expect("invoice B part-pays");
    assert!(matches!(model, Verdict::Posted { .. }));

    // The open items, leg for leg: the Opening legs (A cleared, 50 of B
    // open) and the receipts; neither the summarized detail nor the
    // abandoned chunk.
    let items = agreed_open_items(&k, &oracle, &refs);
    let vid_of = |i: usize| refs.get(&i).expect("posted").vid;
    let b = items
        .iter()
        .find(|it| it.entry == vid_of(opening) && it.ordinal == 1)
        .expect("invoice B is an open item");
    assert_eq!((b.original, b.applied, b.open), (200, 150, 50));
    assert!(
        items
            .iter()
            .all(|it| it.entry != vid_of(legacy_invoice) && it.entry != vid_of(abandoned_chunk)),
        "summarized detail and abandoned chunks carry no open item"
    );
}

/// The exact Reversal of an entry with `legs`, dated `date`.
fn undo(key: &str, date: DateDay, legs: &[Leg]) -> Intent {
    let swapped = legs.iter().map(|l| Leg {
        side: l.side.flipped(),
        ..l.clone()
    });
    Intent {
        class: "Reversal".into(),
        date,
        ..trunk_intent(key, swapped.collect())
    }
}

/// Correct journal entry `target` with the Reversal or Reclassification
/// `intent` on both sides, which must give the same verdict. A posted
/// correction joins `refs`; its index is the answer.
fn correct(
    k: &mut Kernel,
    oracle: &mut Oracle,
    refs: &mut BTreeMap<usize, EntryRef>,
    intent: &Intent,
    target: usize,
) -> Result<usize, Refusal> {
    let mut proposal = chunk_payload(k, VId(0), intent, Shape::NoRun, None);
    let (kind, model) = if intent.class == "Reversal" {
        let model = oracle.post(&Intent {
            reverses: Some(target),
            ..intent.clone()
        });
        (fa_model::SupersessionKind::Reverses, model)
    } else {
        let model = oracle.reclassify(intent, target);
        (fa_model::SupersessionKind::Reclassifies, model)
    };
    proposal.supersession = vec![fa_model::Supersession {
        target: *refs.get(&target).expect("a posted target"),
        kind,
        reason_code: intent.supersession_reason,
    }];
    let kernel = kernel_post(k, proposal, &["post"], false);
    assert_eq!(code_of(&kernel), verdict_code(&model), "{intent:?}");
    let posted = kernel?;
    let index = posted_index(&model).expect("the model posts it for the first time");
    refs.insert(index, posted.entry_ref());
    Ok(index)
}

/// fa-ir9f, kernel against oracle: an imported entry is corrected like any
/// other entry once it counts (plan §8.2, §8.6). Its own period is locked, so
/// the refusal there names the first day that takes the correction. An entry
/// of an unfinished or abandoned import, and detail the opening balances
/// summarize, count nowhere: nothing can be corrected on any day.
#[test]
fn an_imported_entry_is_corrected_where_it_counts_and_nowhere_else() {
    let ops = vec!["post".to_string(), "migrate".to_string()];
    let (dr, cr) = (fa_reference::Side::Debit, fa_reference::Side::Credit);
    let day = |y: i32, m: u8, d: u8| DateDay::from_ymd(y, m, d).unwrap();
    let january = day(2026, 1, 15);
    let (mut k, mut oracle) = setup_with(Some((opening_date(), P01)));
    create_year(&mut k, &mut oracle, 2025);
    let mut refs: BTreeMap<usize, EntryRef> = BTreeMap::new();
    let refused = |r: &Refusal, code: &str, message: &str, fix: &str| {
        assert_eq!((r.code, r.exit), (code, exit::REFUSAL), "{r}");
        assert!(r.message.contains(message) && r.fix.contains(fix), "{r}");
    };
    let own_day = |intent: Intent| Intent {
        date: opening_date(),
        discriminator: Some(OPENING.into()),
        ..intent
    };

    // An import that is given up.
    let given_up = RunSpec {
        key: "given-up".into(),
        opening_date: opening_date(),
        lines: usd_lines(&[("1200", 50), ("3000", -50)]),
        periods: Vec::new(),
        full_detail: None,
    };
    let run = kernel_open(&mut k, &given_up, "open-given-up", &["post", "migrate"])
        .expect("opens")
        .run;
    let o = oracle
        .open_run(&given_up, b"open-given-up", &ops)
        .expect("oracle opens");
    let fifty = vec![leg(dr, "1200", 50), leg(cr, "3000", 50)];
    let (r, staged) = stage_ref(
        &mut k,
        &mut oracle,
        (run, o),
        &chunk_intent("fifty", fifty.clone()),
    );
    refs.insert(staged, r);
    let early = undo("undo-staged", january, &fifty);
    let r = correct(&mut k, &mut oracle, &mut refs, &early, staged)
        .expect_err("an unfinished import counts nowhere");
    refused(
        &r,
        "FA-REF-050",
        "which is not finalized",
        "`fa migrate abandon given-up`",
    );
    let plan = kernel_plan(&k, run, kind::ABANDON, "give-up").expect("plans");
    kernel_transition(&mut k, plan, false).expect("abandons");
    oracle
        .abandon_run(o, 1, b"give-up", &ops)
        .expect("oracle abandons");
    let r = correct(&mut k, &mut oracle, &mut refs, &early, staged)
        .expect_err("an abandoned import counts nowhere");
    refused(
        &r,
        "FA-REF-050",
        "which was abandoned",
        "`fa migrate show given-up`",
    );
    let r = correct(&mut k, &mut oracle, &mut refs, &own_day(early), staged)
        .expect_err("the opening period is locked");
    assert_eq!((r.code, r.exit), ("FA-REF-010", exit::SAFETY), "{r}");
    assert!(
        r.fix.starts_with("no other day helps: ") && r.fix.contains("which was abandoned"),
        "{r}"
    );

    // A year in full detail: an invoice of 300 and a loan of 40 in June, the
    // close, and one opening entry for each.
    let periods: Vec<(String, TrialBalance)> = (1..=12)
        .map(|m| {
            let cumulative: &[(&str, i128)] = if m < 6 {
                &[]
            } else {
                &[("1000", 40), ("1200", 300), ("2000", -40), ("4000", -300)]
            };
            (format!("FY2025-P{m:02}"), usd_lines(cumulative))
        })
        .collect();
    let spec = full_detail(
        "old-books",
        usd_lines(&[("1000", 40), ("1200", 300), ("2000", -40), ("3000", -300)]),
        periods,
        Vec::new(),
        false,
    );
    let run = kernel_open(&mut k, &spec, "open-old-books", &["post", "migrate"])
        .expect("opens")
        .run;
    let o = oracle
        .open_run(&spec, b"open-old-books", &ops)
        .expect("oracle opens");
    let detail_legs = vec![
        leg(dr, "1000", 40),
        leg(dr, "1200", 300),
        leg(cr, "2000", 40),
        leg(cr, "4000", 300),
    ];
    let invoice_legs = vec![leg(dr, "1200", 300), leg(cr, "3000", 300)];
    let mut chunks = Vec::new();
    for chunk in [
        period_chunk(
            "june",
            Some("FY2025-P06"),
            day(2025, 6, 10),
            detail_legs.clone(),
        ),
        period_chunk(
            "close",
            Some("FY2025-CLOSE"),
            day(2025, 12, 31),
            vec![leg(dr, "4000", 300), leg(cr, "3000", 300)],
        ),
        chunk_intent("open-invoice", invoice_legs.clone()),
        chunk_intent("open-loan", vec![leg(dr, "1000", 40), leg(cr, "2000", 40)]),
    ] {
        let (r, index) = stage_ref(&mut k, &mut oracle, (run, o), &chunk);
        refs.insert(index, r);
        chunks.push(index);
    }
    let [june, _, invoice, loan] = chunks[..] else {
        unreachable!("four chunks were staged")
    };
    // The loan of 40 was a gift of the owner: a credit moves to 3000.
    let moved = Intent {
        class: "Reclassification".into(),
        ..trunk_intent(
            "loan-to-equity",
            vec![leg(dr, "2000", 40), leg(cr, "3000", 40)],
        )
    };
    let r = correct(&mut k, &mut oracle, &mut refs, &moved, loan)
        .expect_err("an unfinished import counts nowhere");
    refused(
        &r,
        "FA-REF-185",
        "which is not finalized",
        "`fa migrate abandon old-books`",
    );
    finalize_both(&mut k, &mut oracle, (run, o), 4, "finalize-old-books");

    // June is summarized: correcting it would change a second amount.
    let r = correct(
        &mut k,
        &mut oracle,
        &mut refs,
        &undo("undo-june", january, &detail_legs),
        june,
    )
    .expect_err("summarized detail counts nowhere");
    refused(
        &r,
        "FA-REF-050",
        "the opening entries of that import already contain it",
        "it is dated 2026-01-01",
    );

    // The opening invoice: not on its own day, but on the first open one.
    let r = correct(
        &mut k,
        &mut oracle,
        &mut refs,
        &own_day(undo("undo-invoice", january, &invoice_legs)),
        invoice,
    )
    .expect_err("the opening period is locked");
    assert_eq!((r.code, r.exit), ("FA-REF-010", exit::SAFETY), "{r}");
    assert!(
        r.fix
            .contains("the first open day is 2026-01-01 in `FY2026-P01`: `--effective 2026-01-01`"),
        "{r}"
    );
    let first_open_day = undo("undo-invoice", opening_date(), &invoice_legs);

    // A payment of it goes first, as for any other open item.
    let paid = receipt("paid", invoice, 0, 100);
    let (kernel, model) = post_receipt(&mut k, &mut oracle, &paid, &mut refs);
    kernel.expect("the imported invoice is an open item");
    let payment = posted_index(&model).expect("the oracle agrees");
    let r = correct(&mut k, &mut oracle, &mut refs, &first_open_day, invoice)
        .expect_err("a payment rests on it");
    refused(
        &r,
        "FA-REF-073",
        "applied against it",
        "reverse the applying entries first",
    );
    correct(
        &mut k,
        &mut oracle,
        &mut refs,
        &undo("undo-paid", january, &paid.legs),
        payment,
    )
    .expect("the payment is taken back");
    correct(&mut k, &mut oracle, &mut refs, &first_open_day, invoice)
        .expect("the imported invoice is reversed");
    let r = correct(
        &mut k,
        &mut oracle,
        &mut refs,
        &undo("undo-again", january, &invoice_legs),
        invoice,
    )
    .expect_err("it is reversed once");
    assert_eq!(r.code, "FA-REF-052", "{r}");
    correct(&mut k, &mut oracle, &mut refs, &moved, loan).expect("the loan becomes equity");

    let head = k.db.frontier().unwrap();
    for period in [OPENING, P01, "FY2025-P06"] {
        assert_fold(&k, &oracle, period, head, oracle.known(), 5);
    }
    let left: Vec<(usize, i128)> = agreed_open_items(&k, &oracle, &refs)
        .iter()
        .filter(|it| it.account == account_vid(k.book.book_id, "1200"))
        .map(|it| (usize::from(it.ordinal), it.open))
        .collect();
    assert!(left.is_empty(), "nothing is receivable: {left:?}");
}

/// fa-ir9f, kernel against oracle: where an import is the only source of the
/// opening balances, the whole past year counts. A sale of that year is
/// reversed in the first open month, and the income statement of that month
/// shows it. An entry of the year's Closing period is reversed on no day: its
/// reversal would leave the month without an income statement.
#[test]
fn an_imported_sale_is_reversed_and_an_imported_close_is_not() {
    let ops = vec!["post".to_string(), "migrate".to_string()];
    let (dr, cr) = (fa_reference::Side::Debit, fa_reference::Side::Credit);
    let day = |y: i32, m: u8, d: u8| DateDay::from_ymd(y, m, d).unwrap();
    let january = day(2026, 1, 15);
    let closing = "FY2025-CLOSE";
    let (mut k, mut oracle) = setup_with(Some((opening_date(), P01)));
    create_year(&mut k, &mut oracle, 2025);
    let periods: Vec<(String, TrialBalance)> = (1..=12)
        .map(|m| {
            let cumulative: &[(&str, i128)] = if m < 6 {
                &[]
            } else {
                &[("1200", 300), ("4000", -300)]
            };
            (format!("FY2025-P{m:02}"), usd_lines(cumulative))
        })
        .collect();
    let spec = full_detail("inception", Vec::new(), periods, Vec::new(), true);
    let run = kernel_open(&mut k, &spec, "open-inception", &["post", "migrate"])
        .expect("opens")
        .run;
    let o = oracle
        .open_run(&spec, b"open-inception", &ops)
        .expect("oracle opens");
    let sale_legs = vec![leg(dr, "1200", 300), leg(cr, "4000", 300)];
    let close_legs = vec![leg(dr, "4000", 300), leg(cr, "3000", 300)];
    let mut refs: BTreeMap<usize, EntryRef> = BTreeMap::new();
    let [sale, close] = [
        ("sale", "FY2025-P06", day(2025, 6, 10), &sale_legs),
        ("close", closing, day(2025, 12, 31), &close_legs),
    ]
    .map(|(key, period, date, legs)| {
        let chunk = period_chunk(key, Some(period), date, legs.clone());
        let (r, index) = stage_ref(&mut k, &mut oracle, (run, o), &chunk);
        refs.insert(index, r);
        index
    });
    finalize_both(&mut k, &mut oracle, (run, o), 2, "finalize-inception");

    let undo_close = undo("undo-close", january, &close_legs);
    let r = correct(&mut k, &mut oracle, &mut refs, &undo_close, close)
        .expect_err("a close of the old books stays");
    assert_eq!((r.code, r.exit), ("FA-REF-050", exit::REFUSAL), "{r}");
    let why = "no income statement could place its reversal";
    assert!(
        r.message.contains(why)
            && r.fix.contains("`fa post --intent <difference.json>`")
            && r.fix.contains("import the old books again into a new book"),
        "{r}"
    );
    // Its own day is locked for good, December 2026 not open yet and 2027 not
    // created: opening or creating one would lead to the refusal above.
    for (date, period, code) in [
        (day(2025, 12, 31), Some(closing), "FA-REF-010"),
        (day(2026, 12, 15), None, "FA-REF-010"),
        (day(2027, 1, 15), None, "FA-REF-021"),
    ] {
        let elsewhere = Intent {
            date,
            discriminator: period.map(Into::into),
            ..undo_close.clone()
        };
        let r = correct(&mut k, &mut oracle, &mut refs, &elsewhere, close)
            .expect_err("no day takes it back");
        assert_eq!((r.code, r.exit), (code, exit::SAFETY), "{r}");
        assert!(
            r.fix.starts_with("no other day helps: ")
                && r.fix.contains(why)
                && !r.fix.contains("fa period "),
            "{r}"
        );
    }

    let on_its_day = undo("undo-sale", day(2025, 6, 10), &sale_legs);
    let r = correct(&mut k, &mut oracle, &mut refs, &on_its_day, sale)
        .expect_err("a month before the opening date takes imports alone");
    assert_eq!((r.code, r.exit), ("FA-REF-010", exit::SAFETY), "{r}");
    assert!(
        r.fix
            .contains("the first open day is 2026-01-01 in `FY2026-P01`: `--effective 2026-01-01`"),
        "{r}"
    );
    let undo_sale = undo("undo-sale", january, &sale_legs);
    correct(&mut k, &mut oracle, &mut refs, &undo_sale, sale).expect("the sale is reversed");

    let income = fa_registers::period_activity_excluding_classes(
        &k.db,
        &k.book,
        &[P01.to_string()],
        None,
        &[fa_model::EntryClass::CLOSING],
    )
    .expect("January has an income statement");
    let sales: Vec<(i128, i128)> = income
        .rows
        .iter()
        .filter(|row| row.code == "4000")
        .map(|row| (row.debits, row.credits))
        .collect();
    assert_eq!(sales, [(300, 0)]);
    let head = k.db.frontier().unwrap();
    for period in [P01, "FY2025-P06", closing] {
        assert_fold(&k, &oracle, period, head, oracle.known(), 5);
    }
}
