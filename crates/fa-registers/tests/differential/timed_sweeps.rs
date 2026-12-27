//! TimeEvidence ticks, timed holds, expiry sweeps, and scheduled reversal differential tests.

use super::*;

// ---------------------------------------------------------------------------
// TimeEvidence ticks, timed holds, and the expiry sweep (plan §5.4, §7.1a;
// bead fa-ctf)
// ---------------------------------------------------------------------------

/// The book's intrinsic actor: its System principal, the sweep's principal
/// and the preparer of everything the book mints itself.
fn system(k: &Kernel) -> VId {
    rows::system_principal(k.book.book_id)
}

pub(super) fn tick_request(k: &Kernel, observed_utc_ns: u64, key: &str) -> TickRequest {
    TickRequest {
        observed_utc_ns,
        source: fa_journal::sweep::SOURCE_DAEMON_CLOCK,
        monotonic_ok: true,
        principal_ref: PRINCIPAL,
        capability: Capability::embedded(PRINCIPAL, &["witness"]).expect("registered ops"),
        idempotency_key: key.as_bytes().to_vec(),
        description: fresh_seal(&k.book.seal_key, "tick"),
    }
}

pub(super) fn kernel_tick_raw(k: &mut Kernel, req: TickRequest) -> Result<Ticked, Refusal> {
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { record_tick(db, &ctx, book, req).await })
        .expect("kernel")
}

pub(super) fn kernel_tick(
    k: &mut Kernel,
    observed_utc_ns: u64,
    key: &str,
) -> Result<Ticked, Refusal> {
    let req = tick_request(k, observed_utc_ns, key);
    kernel_tick_raw(k, req)
}

/// A timed hold: the oracle intent's kernel request with `timeout_ns`.
pub(super) fn kernel_post_timed(
    k: &mut Kernel,
    intent: &Intent,
    usd: UnitId,
    refs: &[EntryRef],
    timeout_ns: u64,
) -> Result<Posted, Refusal> {
    let mut req = kernel_request(k, intent, usd, refs);
    if let Some(p) = req.proposal.pending.as_mut() {
        p.timeout_ns = Some(timeout_ns);
    }
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { post(db, &ctx, book, req).await })
        .expect("kernel")
}

fn sweeper(k: &Kernel, max_batch: usize) -> SweepRequest {
    let system = system(k);
    SweepRequest {
        principal_ref: system,
        capability: Capability::new(system, Profile::System, &[Op::Post], system)
            .expect("a System capability"),
        max_batch,
    }
}

fn kernel_sweep_raw(k: &mut Kernel, req: &SweepRequest) -> Result<Option<SweepBatch>, Refusal> {
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move {
            let mut describe = |text: &str| Ok::<_, KernelError>(fresh_seal(&book.seal_key, text));
            sweep_batch(db, &ctx, book, req, &mut describe).await
        })
        .expect("kernel")
}

pub(super) fn kernel_sweep(
    k: &mut Kernel,
    max_batch: usize,
) -> Result<Option<SweepBatch>, Refusal> {
    let req = sweeper(k, max_batch);
    kernel_sweep_raw(k, &req)
}

/// The kernel's due backlog as oracle journal indices.
fn kernel_due(k: &Kernel, refs: &[EntryRef]) -> Vec<usize> {
    due_holds(&k.db, None)
        .expect("due scan")
        .iter()
        .map(|d| {
            refs.iter()
                .position(|r| *r == d.hold)
                .expect("a due hold the differential posted")
        })
        .collect()
}

/// One sweep batch on both engines; the verdicts, the expired holds, their
/// derived identities, and the backlog must agree. The resolutions join
/// `refs` at the oracle's journal indices. `Some(batch)` when one committed.
pub(super) fn sweep_both(
    k: &mut Kernel,
    oracle: &mut Oracle,
    refs: &mut Vec<EntryRef>,
    max_batch: usize,
    step: u64,
) -> Option<fa_reference::SweepBatch> {
    let kernel = kernel_sweep(k, max_batch);
    let model = oracle.sweep_batch(max_batch);
    match (&kernel, &model) {
        (Ok(None), Ok(None)) => None,
        (Ok(Some(b)), Ok(Some(m))) => {
            assert_eq!(b.tick.observed_utc_ns, m.tick, "step {step}: sweep tick");
            assert_eq!(b.remaining_due, m.remaining_due, "step {step}: backlog");
            assert_eq!(b.expired.len(), m.expired.len(), "step {step}: batch size");
            assert!(b.expired.len() <= max_batch, "step {step}: batch bound");
            for ((hold, expires), (h, index)) in b.expired.iter().zip(&m.expired) {
                assert_eq!(*hold, refs[*h], "step {step}: expired hold");
                assert_eq!(*index, refs.len(), "step {step}: journal index");
                assert_eq!(expires.vid, rows::resolution_vid(hold.vid));
                refs.push(*expires);
            }
            let last = b.expired.last().expect("a committed batch expires").0;
            assert_eq!(
                b.cursor_entry.vid,
                rows::sweep_cursor_vid(b.tick.entry, last.vid),
                "step {step}: cursor identity"
            );
            Some(m.clone())
        }
        (Err(r), Err(code)) => {
            assert_eq!(r.code, *code, "step {step}: sweep refusal {r}");
            None
        }
        _ => {
            assert_eq!(
                format!("kernel {kernel:?}"),
                format!("oracle {model:?}"),
                "step {step}: sweep disagreement"
            );
            None
        }
    }
}

/// The pending registers of `periods` agree with the oracle's literal fold:
/// a due-but-unswept hold is still pending; an expired one released its own
/// period's reservation exactly once.
fn assert_pending_registers(k: &Kernel, oracle: &Oracle, periods: &[String], step: u64) {
    for code in periods {
        let kernel_fold = fold_period(&k.db, &k.book, code).unwrap();
        let model = oracle.pending_fold(code);
        assert_eq!(
            kernel_fold.pending.len(),
            model.len(),
            "step {step}: {code} pending cell count"
        );
        for cell in &kernel_fold.pending {
            let account = BUDGETED
                .iter()
                .map(|(c, ..)| *c)
                .find(|c| account_vid(k.book.book_id, c) == cell.key.account)
                .expect("known account");
            let m = model
                .get(&(account.to_string(), cell.key.unit_id))
                .expect("the oracle has the pending cell");
            assert_eq!(
                (m.debits.to_i128(), m.credits.to_i128()),
                (Some(cell.debits), Some(cell.credits)),
                "step {step}: {code}/{account} pending"
            );
        }
    }
}

/// A timed hold on both engines: the verdicts and the derived deadline
/// agree. `Some(index)` when it posted.
#[allow(clippy::too_many_arguments)]
fn post_timed_both(
    k: &mut Kernel,
    oracle: &mut Oracle,
    refs: &mut Vec<EntryRef>,
    refused: &mut BTreeMap<&'static str, u32>,
    intent: &Intent,
    usd: UnitId,
    timeout: u64,
    step: u64,
) -> Option<usize> {
    let kernel = kernel_post_timed(k, intent, usd, refs, timeout);
    let model = oracle.post_timed(intent, timeout);
    match (&kernel, &model) {
        (Ok(Posted::Committed { entry_ref, .. }), Verdict::Posted { index, .. }) => {
            assert_eq!(*index, refs.len(), "step {step}: journal index");
            refs.push(*entry_ref);
            let seq =
                k.db.vertex(entry_ref.vid)
                    .unwrap()
                    .expect("hold row")
                    .created_at;
            assert_eq!(
                oracle.deadline(*index),
                fa_journal::sweep::deadline(&k.db, seq, timeout).ok(),
                "step {step}: the deadline derived from the hold's journal position"
            );
            Some(*index)
        }
        (Err(r), Verdict::Refused { code }) => {
            assert_eq!(r.code, *code, "step {step}: {r}");
            *refused.entry(code).or_insert(0) += 1;
            None
        }
        _ => {
            assert_eq!(
                format!("kernel {kernel:?}"),
                format!("oracle {model:?}"),
                "step {step}: timed hold disagreement on {intent:?}"
            );
            None
        }
    }
}

fn close_and_maybe_lock(k: &mut Kernel, oracle: &mut Oracle, code: &str, lock: bool, step: u64) {
    let mut moves = vec![PeriodTransition::SoftClose, PeriodTransition::Close];
    if lock {
        moves.push(PeriodTransition::Lock);
    }
    for (i, t) in moves.into_iter().enumerate() {
        let kernel = kernel_transition(k, code, t, step * 10 + i as u64).expect("transition");
        let model = oracle.transition(code, t).expect("oracle transition");
        assert_eq!((kernel.from, kernel.to), model, "{code} {t:?}");
        assert_eq!(
            Some(journaled_date(k, kernel.control_entry)),
            oracle.transition_date(code, t),
            "{code} {t:?} control date"
        );
    }
}

pub(super) fn kernel_and_oracle_agree_on_ticks_timed_holds_and_the_expiry_sweep() {
    let (mut k, mut oracle, periods) = setup_with(BUDGETED);
    let usd = k.book.units.lookup("USD").unwrap();
    for (i, p) in periods.iter().take(4).enumerate() {
        open_period(&mut k, &mut oracle, p, 9_000 + i as u64);
    }
    let watched: Vec<String> = periods.iter().take(4).cloned().collect();
    let dated = [
        DateDay::from_ymd(2026, 1, 20).unwrap(),
        DateDay::from_ymd(2026, 2, 10).unwrap(),
        DateDay::from_ymd(2026, 3, 15).unwrap(),
        DateDay::from_ymd(2026, 4, 20).unwrap(),
    ];
    let leg = |side: fa_reference::Side, account: &str, mantissa: i128| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: None,
        mantissa,
    };
    let dr = fa_reference::Side::Debit;
    let cr = fa_reference::Side::Credit;
    let plain = |class: &str, legs: Vec<Leg>, key: Vec<u8>, date: DateDay| Intent {
        class: class.into(),
        date,
        discriminator: None,
        legs,
        key,
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    };
    let mut rng = Rng(0x7135_EED5_0FA0_C7F1);
    let mut refs: Vec<EntryRef> = Vec::new();
    let mut holds: Vec<usize> = Vec::new();
    let mut resolved: BTreeSet<usize> = BTreeSet::new();
    let mut expired: BTreeSet<usize> = BTreeSet::new();
    let mut refused: BTreeMap<&'static str, u32> = BTreeMap::new();
    let mut now: u64 = 0;
    let mut tick_seq = 0u64;
    // Coverage floors (asserted at the end).
    let mut timed_posted = 0u32;
    let mut posts_before_due = 0u32;
    let mut voids_on_due = 0u32;
    let mut batches = 0u32;
    let mut backlog_batches = 0u32;
    let mut expired_in: BTreeMap<PeriodState, u32> = BTreeMap::new();
    let mut due_seen = 0u32;
    let mut equal_deadline = 0u32;

    // Planted: a timed hold before any tick has nothing to anchor on.
    let first = plain(
        "Pending",
        vec![leg(dr, "6100", 10), leg(cr, "1000", 10)],
        b"timed-before-tick".to_vec(),
        dated[2],
    );
    let kernel = kernel_post_timed(&mut k, &first, usd, &refs, 5);
    assert_eq!(
        oracle.post_timed(&first, 5),
        Verdict::Refused { code: "FA-REF-095" }
    );
    let r = kernel.expect_err("no tick yet");
    assert_eq!((r.code, r.exit), ("FA-REF-095", exit::REFUSAL), "{r}");
    *refused.entry("FA-REF-095").or_insert(0) += 1;
    // Fund cash so outflow holds have room.
    let fund = plain(
        "Original",
        vec![leg(dr, "1000", 400_000), leg(cr, "3000", 400_000)],
        b"fund".to_vec(),
        dated[0],
    );
    let funded = kernel_post(&mut k, &fund, usd, &refs).expect("funds");
    assert!(matches!(funded, Posted::Committed { .. }));
    assert!(matches!(
        oracle.post(&fund),
        Verdict::Posted { index: 0, .. }
    ));
    refs.push(funded.entry_ref());

    for step in 0..600u64 {
        // Origin periods close and lock under live holds (plan §5.4: a hold
        // never becomes unreleasable because its period closed). Just before
        // each, timed holds dated in that period, due after it closes.
        if step == 199 || step == 379 {
            let date = if step == 199 { dated[0] } else { dated[1] };
            for n in 0..6 {
                let i = plain(
                    "Pending",
                    vec![leg(dr, "6100", 1), leg(cr, "1000", 1)],
                    format!("pre-close-{step}-{n}").into_bytes(),
                    date,
                );
                let posted = post_timed_both(
                    &mut k,
                    &mut oracle,
                    &mut refs,
                    &mut refused,
                    &i,
                    usd,
                    60,
                    step,
                );
                let h = posted.expect("a pre-close hold posts");
                holds.push(h);
                timed_posted += 1;
            }
        }
        if step == 200 {
            close_and_maybe_lock(&mut k, &mut oracle, &periods[0], true, step);
        }
        if step == 380 {
            close_and_maybe_lock(&mut k, &mut oracle, &periods[1], false, step);
        }
        let key = format!("x{step}").into_bytes();
        let date = dated[rng.below(4) as usize];
        let open: Vec<usize> = holds
            .iter()
            .copied()
            .filter(|h| !resolved.contains(h))
            .collect();
        match rng.below(20) {
            0..=2 => {
                // A tick: usually forward; sometimes planted at or behind the
                // latest (FA-REF-094).
                let planted = now > 0 && rng.chance(12);
                let ns = if planted {
                    now - rng.below(2)
                } else {
                    now + 1 + rng.below(25)
                };
                tick_seq += 1;
                let kernel = kernel_tick(&mut k, ns, &format!("tick-{tick_seq}"));
                let model = oracle.record_tick(ns);
                match (&kernel, &model) {
                    (Ok(t), Ok(_)) => {
                        assert!(!t.already_recorded);
                        assert_eq!(t.tick.observed_utc_ns, ns);
                        now = ns;
                    }
                    (Err(r), Err(code)) => {
                        assert_eq!(r.code, *code, "step {step}: {r}");
                        assert!(r.message.contains(&now.to_string()), "{r}");
                        *refused.entry(code).or_insert(0) += 1;
                    }
                    _ => assert_eq!(
                        format!("kernel {kernel:?}"),
                        format!("oracle {model:?}"),
                        "step {step}: tick disagreement"
                    ),
                }
            }
            3..=7 => {
                // A timed hold: an outflow from cash into a budget-capped
                // expense, in a random period, timing out soon. Rarely the
                // timeout overflows the deadline (FA-REF-096).
                let a = 1 + rng.below(9_000) as i128;
                let timeout = if now > 0 && rng.chance(5) {
                    u64::MAX - now + 1
                } else {
                    rng.below(40)
                };
                let i = plain(
                    "Pending",
                    vec![leg(dr, "6100", a), leg(cr, "1000", a)],
                    key,
                    date,
                );
                if let Some(h) = post_timed_both(
                    &mut k,
                    &mut oracle,
                    &mut refs,
                    &mut refused,
                    &i,
                    usd,
                    timeout,
                    step,
                ) {
                    holds.push(h);
                    timed_posted += 1;
                }
            }
            8 => {
                // An untimed hold: never due, never swept.
                let a = 1 + rng.below(9_000) as i128;
                let i = plain(
                    "Pending",
                    vec![leg(dr, "6100", a), leg(cr, "1000", a)],
                    key,
                    date,
                );
                let kernel = kernel_post(&mut k, &i, usd, &refs);
                let model = oracle.post(&i);
                if let (Ok(Posted::Committed { entry_ref, .. }), Verdict::Posted { index, .. }) =
                    (&kernel, &model)
                {
                    refs.push(*entry_ref);
                    holds.push(*index);
                } else {
                    assert_eq!(
                        kernel.as_ref().err().map(|r| r.code),
                        match model {
                            Verdict::Refused { code } => Some(code),
                            _ => None,
                        },
                        "step {step}: untimed hold"
                    );
                }
            }
            9..=11 if !open.is_empty() || !expired.is_empty() => {
                // A manual resolution: Posts part of an open hold, Voids it,
                // or (planted) void a hold the sweep already expired.
                let planted = !expired.is_empty() && (open.is_empty() || rng.chance(15));
                let target = if planted {
                    let e: Vec<usize> = expired.iter().copied().collect();
                    e[rng.below(e.len() as u64) as usize]
                } else {
                    open[rng.below(open.len() as u64) as usize]
                };
                let hold = oracle.entry(target).expect("hold").clone();
                let was_due = oracle.due().contains(&target);
                let posts = !planted && rng.chance(55);
                let (legs, ordinals) = if posts {
                    let t = 1 + rng.below(hold.legs[0].mantissa as u64) as i128;
                    (
                        hold.legs
                            .iter()
                            .map(|l| leg(l.side, &l.account, t))
                            .collect(),
                        Some(vec![0u16, 1]),
                    )
                } else {
                    (Vec::new(), None)
                };
                let mut i = plain("Resolution", legs, key, dated[2 + rng.below(2) as usize]);
                i.resolves = Some(Resolve {
                    target,
                    posts: ordinals,
                });
                let kernel = kernel_post(&mut k, &i, usd, &refs);
                let model = oracle.post(&i);
                match (&kernel, &model) {
                    (Ok(Posted::Committed { entry_ref, .. }), Verdict::Posted { index, .. }) => {
                        assert_eq!(*index, refs.len(), "step {step}");
                        refs.push(*entry_ref);
                        resolved.insert(target);
                        if posts && oracle.deadline(target).is_some() {
                            posts_before_due += 1;
                        }
                        if !posts && was_due {
                            voids_on_due += 1;
                        }
                    }
                    (Err(r), Verdict::Refused { code }) => {
                        assert_eq!(r.code, *code, "step {step}: {r}");
                        *refused.entry(code).or_insert(0) += 1;
                        if *code == "FA-REF-097" {
                            assert!(was_due, "step {step}: 097 on a hold not due");
                            assert!(r.fix.contains("Resolution(Voids)"), "{r}");
                        }
                        if planted {
                            assert_eq!(*code, "FA-REF-062", "step {step}: void after expiry");
                        }
                    }
                    _ => assert_eq!(
                        format!("kernel {kernel:?}"),
                        format!("oracle {model:?}"),
                        "step {step}: resolution disagreement on {i:?}"
                    ),
                }
            }
            12..=15 => {
                // The sweep, under the latest tick, with a small batch bound
                // so a backlog takes several batches.
                let max = 1 + rng.below(3) as usize;
                let states: BTreeMap<usize, PeriodState> = oracle
                    .due()
                    .iter()
                    .map(|h| {
                        let p = oracle.entry(*h).expect("hold").period.clone();
                        (*h, oracle.period_state(&p).expect("created"))
                    })
                    .collect();
                if let Some(m) = sweep_both(&mut k, &mut oracle, &mut refs, max, step) {
                    batches += 1;
                    if m.remaining_due > 0 {
                        backlog_batches += 1;
                    }
                    for (h, _) in &m.expired {
                        expired.insert(*h);
                        resolved.insert(*h);
                        *expired_in.entry(states[h]).or_insert(0) += 1;
                        if oracle.deadline(*h) == Some(m.tick) {
                            equal_deadline += 1;
                        }
                    }
                }
            }
            16 => {
                // More cash, so holds keep finding room.
                let a = 1 + rng.below(50_000) as i128;
                let i = plain(
                    "Original",
                    vec![leg(dr, "1000", a), leg(cr, "3000", a)],
                    key,
                    dated[2 + rng.below(2) as usize],
                );
                let kernel = kernel_post(&mut k, &i, usd, &refs);
                let model = oracle.post(&i);
                match (&kernel, &model) {
                    (Ok(Posted::Committed { entry_ref, .. }), Verdict::Posted { .. }) => {
                        refs.push(*entry_ref);
                    }
                    (Err(r), Verdict::Refused { code }) => assert_eq!(r.code, *code),
                    _ => assert_eq!(format!("{kernel:?}"), format!("{model:?}")),
                }
            }
            _ => {
                // Spend: an unlimited move that never touches a cell.
                let a = 1 + rng.below(900) as i128;
                let i = plain(
                    "Original",
                    vec![leg(dr, "6000", a), leg(cr, "4000", a)],
                    key,
                    dated[2 + rng.below(2) as usize],
                );
                let kernel = kernel_post(&mut k, &i, usd, &refs);
                let model = oracle.post(&i);
                if let (Ok(Posted::Committed { entry_ref, .. }), Verdict::Posted { .. }) =
                    (&kernel, &model)
                {
                    refs.push(*entry_ref);
                } else {
                    assert_eq!(format!("{kernel:?}"), format!("{model:?}"));
                }
            }
        }
        // After every step: the due backlog and every reservation cell agree.
        let due = oracle.due();
        assert_eq!(kernel_due(&k, &refs), due, "step {step}: due backlog");
        if !due.is_empty() {
            due_seen += 1;
        }
        assert_cell_in(&k, &oracle, "1000", None, step);
        for p in &watched {
            assert_cell_in(&k, &oracle, "6100", Some(p.as_str()), step);
        }
        if step % 50 == 0 {
            assert_pending_registers(&k, &oracle, &watched, step);
        }
    }
    // Drain: one more tick past every deadline, then sweep to the end.
    now += 1_000;
    assert!(kernel_tick(&mut k, now, "tick-final").is_ok());
    assert!(oracle.record_tick(now).is_ok());
    while let Some(m) = sweep_both(&mut k, &mut oracle, &mut refs, 2, 10_000) {
        for (h, _) in &m.expired {
            expired.insert(*h);
        }
    }
    assert!(oracle.due().is_empty() && kernel_due(&k, &refs).is_empty());
    assert_pending_registers(&k, &oracle, &watched, 10_001);
    assert_cell_in(&k, &oracle, "1000", None, 10_001);
    for p in &watched {
        assert_cell_in(&k, &oracle, "6100", Some(p.as_str()), 10_001);
    }
    let verified = verify_availability(&k.db, &k.book, None).unwrap();
    assert!(verified.is_green(), "{verified:?}");

    // Agreement is not vacuous: every law fired, a backlog took several
    // batches, and holds expired out of Closed and Locked origin periods.
    assert!(timed_posted >= 60, "timed holds {timed_posted}");
    assert!(expired.len() >= 30, "expired {}", expired.len());
    assert!(
        batches >= 15 && backlog_batches >= 5,
        "batches {batches}/{backlog_batches}"
    );
    assert!(due_seen >= 20, "due-but-unswept observed {due_seen}");
    assert!(posts_before_due >= 3, "posts before due {posts_before_due}");
    assert!(voids_on_due >= 1, "voids of due holds {voids_on_due}");
    assert!(
        equal_deadline >= 1,
        "expiry at deadline equality {equal_deadline}"
    );
    for state in [PeriodState::Closed, PeriodState::Locked] {
        assert!(
            expired_in.get(&state).is_some_and(|n| *n >= 2),
            "expired out of {state:?}: {expired_in:?}"
        );
    }
    for (must, floor) in [
        ("FA-REF-094", 3),
        ("FA-REF-095", 1),
        ("FA-REF-096", 1),
        ("FA-REF-097", 3),
        ("FA-REF-062", 2),
    ] {
        assert!(
            refused.get(must).is_some_and(|n| *n >= floor),
            "refusal {must} under-exercised: {refused:?}"
        );
    }
}

/// Plan §5.4 on the real substrate: one resolution per hold, by identity.
/// A manual void before the sweep leaves the sweep nothing to do for that
/// hold; a manual void after it is the one-resolution conflict; a void and a
/// sweep in flight together race on the resolution identity and the second
/// loses first-committer-wins, never a double release. The sweep refuses a
/// non-System capability and a batch bound outside `1..=max_batch_entries`.
pub(super) fn the_sweep_and_manual_resolution_race_by_identity_never_double_release() {
    let (mut k, mut oracle, periods) = setup_with(BUDGETED);
    let usd = k.book.units.lookup("USD").unwrap();
    open_period(&mut k, &mut oracle, &periods[2], 1);
    let march = DateDay::from_ymd(2026, 3, 15).unwrap();
    let leg = |side: fa_reference::Side, account: &str, mantissa: i128| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: None,
        mantissa,
    };
    let dr = fa_reference::Side::Debit;
    let cr = fa_reference::Side::Credit;
    let intent = |class: &str, legs: Vec<Leg>, key: &str, resolves: Option<Resolve>| Intent {
        class: class.into(),
        date: march,
        discriminator: None,
        legs,
        key: key.as_bytes().to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves,
        settles: Vec::new(),
    };
    let void = |target: usize, key: &str| {
        intent(
            "Resolution",
            Vec::new(),
            key,
            Some(Resolve {
                target,
                posts: None,
            }),
        )
    };
    let mut refs: Vec<EntryRef> = Vec::new();
    let fund = intent(
        "Original",
        vec![leg(dr, "1000", 5_000), leg(cr, "3000", 5_000)],
        "fund",
        None,
    );
    refs.push(
        kernel_post(&mut k, &fund, usd, &refs)
            .expect("funds")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&fund), Verdict::Posted { .. }));
    kernel_tick(&mut k, 100, "t0").expect("tick");
    oracle.record_tick(100).unwrap();
    let mut holds = Vec::new();
    for key in ["H0", "H1", "H2", "H3", "H4"] {
        let i = intent(
            "Pending",
            vec![leg(dr, "6100", 100), leg(cr, "1000", 100)],
            key,
            None,
        );
        refs.push(
            kernel_post_timed(&mut k, &i, usd, &refs, 10)
                .expect("hold")
                .entry_ref(),
        );
        assert!(matches!(oracle.post_timed(&i, 10), Verdict::Posted { .. }));
        holds.push(refs.len() - 1);
    }
    // Before any due tick the sweep has nothing to do and writes nothing.
    let frontier = k.db.frontier().unwrap();
    assert_eq!(kernel_sweep(&mut k, 5), Ok(None));
    assert_eq!(k.db.frontier().unwrap(), frontier);

    // The sweep's authority: System only, `post`, a batch bound in range.
    let mut human = sweeper(&k, 2);
    human.capability = Capability::embedded(system(&k), &["post"]).expect("ops");
    let r = kernel_sweep_raw(&mut k, &human).expect_err("not System");
    assert_eq!((r.code, r.exit), ("FA-REF-011", exit::SAFETY), "{r}");
    // A System capability held by any other principal is not the book's
    // System principal.
    let mut stranger = sweeper(&k, 2);
    stranger.principal_ref = VId(99);
    stranger.capability =
        Capability::new(VId(99), Profile::System, &[Op::Post], VId(99)).expect("cap");
    let r = kernel_sweep_raw(&mut k, &stranger).expect_err("not the book's System");
    assert_eq!((r.code, r.exit), ("FA-REF-011", exit::SAFETY), "{r}");
    for bad in [0, fa_model::limits::MAX_BATCH_ENTRIES + 1] {
        let r = kernel_sweep(&mut k, bad).expect_err("batch bound");
        assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE), "{r}");
    }

    kernel_tick(&mut k, 110, "t1").expect("the due tick");
    oracle.record_tick(110).unwrap();
    assert_eq!(kernel_due(&k, &refs), holds);

    // Manual void, then the sweep: H0 is resolved and no longer due.
    refs.push(
        kernel_post(&mut k, &void(holds[0], "void-H0"), usd, &refs)
            .expect("void")
            .entry_ref(),
    );
    assert!(matches!(
        oracle.post(&void(holds[0], "void-H0")),
        Verdict::Posted { .. }
    ));
    assert_eq!(kernel_due(&k, &refs), holds[1..].to_vec());

    // In flight together: a manual void of H1 that witnessed H1's
    // resolution identity as absent (its step 4) loses to the sweep that
    // expires H1 first.
    let ctx = k.ctx();
    let txn_cx = ctx.txn();
    let mut manual = k.db.begin(&txn_cx).expect("begin");
    let h1 = refs[holds[1]].vid;
    assert!(
        manual
            .vertex(&k.db, rows::resolution_vid(h1))
            .expect("read")
            .is_none()
    );
    let batch = sweep_both(&mut k, &mut oracle, &mut refs, 2, 1).expect("expires H1, H2");
    assert_eq!(
        batch.expired.iter().map(|(h, _)| *h).collect::<Vec<_>>(),
        holds[1..3].to_vec()
    );
    assert_eq!(batch.remaining_due, 2);
    let mut write = WriteBatch::new(fa_model::symbols::relation::IN_PERIOD);
    write.create_vertex(
        rows::resolution_vid(h1),
        vec![fa_model::symbols::label::ENTRY],
        Vec::new(),
    );
    let staged = manual.write_ordered(&mut k.db, vec![write]);
    assert!(
        matches!(staged, Err(fgdb::WriteTxnError::SnapshotAdvanced { .. })),
        "{staged:?}"
    );
    let refreshed = manual.refresh_snapshot(&k.db, &txn_cx);
    assert!(
        matches!(
            refreshed,
            Err(fgdb::WriteTxnError::Write(
                fgdb::WriteError::FirstCommitterWins { .. }
            ))
        ),
        "the manual void must lose the identity race: {refreshed:?}"
    );
    manual.abort();

    // The converse: a sweep transaction that witnessed H3's identity as
    // absent loses to a manual void that commits first.
    let mut swept = k.db.begin(&txn_cx).expect("begin");
    let h3 = refs[holds[3]].vid;
    assert!(
        swept
            .vertex(&k.db, rows::resolution_vid(h3))
            .expect("read")
            .is_none()
    );
    refs.push(
        kernel_post(&mut k, &void(holds[3], "void-H3"), usd, &refs)
            .expect("void")
            .entry_ref(),
    );
    assert!(matches!(
        oracle.post(&void(holds[3], "void-H3")),
        Verdict::Posted { .. }
    ));
    let refreshed = swept.refresh_snapshot(&k.db, &txn_cx);
    assert!(
        matches!(
            refreshed,
            Err(fgdb::WriteTxnError::Write(
                fgdb::WriteError::FirstCommitterWins { .. }
            ))
        ),
        "the stale sweep must lose the identity race: {refreshed:?}"
    );
    swept.abort();

    // The next batch continues after the cursor: only H4 is left (H3 was
    // voided by hand); then nothing.
    let rest = sweep_both(&mut k, &mut oracle, &mut refs, 2, 2).expect("expires H4");
    assert_eq!(
        rest.expired.iter().map(|(h, _)| *h).collect::<Vec<_>>(),
        vec![holds[4]]
    );
    assert_eq!(rest.remaining_due, 0);
    assert!(sweep_both(&mut k, &mut oracle, &mut refs, 2, 3).is_none());

    // After the sweep, a manual void of an expired hold is the
    // one-resolution conflict, citing the sweep's resolution.
    let late = void(holds[2], "void-H2-late");
    let r = kernel_post(&mut k, &late, usd, &refs).expect_err("already expired");
    assert_eq!(oracle.post(&late), Verdict::Refused { code: "FA-REF-062" });
    assert_eq!((r.code, r.exit), ("FA-REF-062", exit::CONFLICT), "{r}");
    assert!(
        r.message.contains(&format!(
            "{:032x}",
            rows::resolution_vid(refs[holds[2]].vid).0
        )),
        "{r}"
    );
    // Every hold released exactly once: the cells and registers agree.
    assert_cell_in(&k, &oracle, "1000", None, 4);
    assert_cell_in(&k, &oracle, "6100", Some(periods[2].as_str()), 4);
    assert_pending_registers(&k, &oracle, &periods[2..3], 4);
    assert!(
        verify_availability(&k.db, &k.book, None)
            .unwrap()
            .is_green()
    );
}

/// A crash between batches: the committed batch and its cursor survive a
/// restart, an uncommitted batch leaves nothing, and the rerun continues
/// after the cursor with the same derived identities.
pub(super) fn a_crashed_sweep_leaves_nothing_partial_and_the_cursor_survives_restart() {
    let (mut k, mut oracle, periods, vfs) = setup_store(BUDGETED);
    let usd = k.book.units.lookup("USD").unwrap();
    open_period(&mut k, &mut oracle, &periods[2], 1);
    let march = DateDay::from_ymd(2026, 3, 15).unwrap();
    let leg = |side: fa_reference::Side, account: &str, mantissa: i128| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: None,
        mantissa,
    };
    let dr = fa_reference::Side::Debit;
    let cr = fa_reference::Side::Credit;
    let intent = |class: &str, legs: Vec<Leg>, key: &str| Intent {
        class: class.into(),
        date: march,
        discriminator: None,
        legs,
        key: key.as_bytes().to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    };
    let mut refs: Vec<EntryRef> = Vec::new();
    let fund = intent(
        "Original",
        vec![leg(dr, "1000", 5_000), leg(cr, "3000", 5_000)],
        "fund",
    );
    refs.push(
        kernel_post(&mut k, &fund, usd, &refs)
            .expect("funds")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&fund), Verdict::Posted { .. }));
    kernel_tick(&mut k, 50, "t0").expect("tick");
    oracle.record_tick(50).unwrap();
    for n in 0..5 {
        let i = intent(
            "Pending",
            vec![leg(dr, "6100", 10 + n), leg(cr, "1000", 10 + n)],
            &format!("H{n}"),
        );
        refs.push(
            kernel_post_timed(&mut k, &i, usd, &refs, 5)
                .expect("hold")
                .entry_ref(),
        );
        assert!(matches!(oracle.post_timed(&i, 5), Verdict::Posted { .. }));
    }
    let tick = kernel_tick(&mut k, 60, "t1").expect("due tick").tick;
    oracle.record_tick(60).unwrap();
    let first = sweep_both(&mut k, &mut oracle, &mut refs, 2, 1).expect("first batch");
    assert_eq!(first.remaining_due, 3);

    // A crash mid-batch: a transaction stages the next batch's resolutions
    // and the process dies before commit.
    let ctx = k.ctx();
    let txn_cx = ctx.txn();
    let mut doomed = k.db.begin(&txn_cx).expect("begin");
    let mut write = WriteBatch::new(fa_model::symbols::relation::IN_PERIOD);
    for h in [3usize, 4] {
        write.create_vertex(
            rows::resolution_vid(refs[h].vid),
            vec![fa_model::symbols::label::ENTRY],
            Vec::new(),
        );
    }
    doomed
        .write_ordered(&mut k.db, vec![write])
        .expect("staged, never committed");
    let committed = k.db.frontier().unwrap();
    drop(doomed);
    let Kernel {
        runtime,
        root,
        db,
        book,
        evidence,
        agent_evidence,
    } = k;
    drop(db);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let dir = vfs.database_dir();
    let db = runtime
        .block_on(async {
            Database::open_with_vfs(&ctx.commit(), vfs.clone(), dir, db_keys()).await
        })
        .expect("reopen after the crash");
    let mut k = Kernel {
        runtime,
        root,
        db,
        book,
        evidence,
        agent_evidence,
    };
    // Exactly what committed survived: the first batch and its cursor; the
    // staged resolutions did not.
    assert_eq!(k.db.frontier().unwrap(), committed);
    assert_eq!(latest_tick(&k.db).unwrap(), Some(tick));
    for h in [3usize, 4] {
        assert!(
            k.db.vertex(rows::resolution_vid(refs[h].vid))
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(kernel_due(&k, &refs), oracle.due());
    assert_cell_in(&k, &oracle, "1000", None, 2);
    assert_cell_in(&k, &oracle, "6100", Some(periods[2].as_str()), 2);
    // The rerun continues after the persisted cursor, batch by batch, with
    // the same derived identities, and stops when nothing is due.
    let second = sweep_both(&mut k, &mut oracle, &mut refs, 2, 3).expect("second batch");
    assert_eq!(
        second.expired.iter().map(|(h, _)| *h).collect::<Vec<_>>(),
        vec![3, 4]
    );
    let third = sweep_both(&mut k, &mut oracle, &mut refs, 2, 4).expect("third batch");
    assert_eq!(
        third.expired.iter().map(|(h, _)| *h).collect::<Vec<_>>(),
        vec![5]
    );
    assert_eq!(third.remaining_due, 0);
    assert!(sweep_both(&mut k, &mut oracle, &mut refs, 2, 5).is_none());
    assert_cell_in(&k, &oracle, "1000", None, 6);
    assert_cell_in(&k, &oracle, "6100", Some(periods[2].as_str()), 6);
    assert_pending_registers(&k, &oracle, &periods[2..3], 6);
    assert!(
        verify_availability(&k.db, &k.book, None)
            .unwrap()
            .is_green()
    );
}

/// A sweep `describe` whose `fail_at`-th call (0-based) reports the
/// caller's entropy source unavailable; every other call seals as usual.
fn failing_describe(
    seal_key: &SealKey,
    fail_at: usize,
) -> impl FnMut(&str) -> Result<Erasable<String>, KernelError> + '_ {
    let mut calls = 0usize;
    move |text: &str| {
        let n = calls;
        calls += 1;
        if n == fail_at {
            Err(KernelError::Entropy(
                fgdb_crypto::EntropyError::Unavailable {
                    source_id: "differential",
                    detail: "the entropy device failed".into(),
                },
            ))
        } else {
            Ok(fresh_seal(seal_key, text))
        }
    }
}

fn kernel_sweep_failing(
    k: &mut Kernel,
    max_batch: usize,
    fail_at: usize,
) -> Result<Result<Option<SweepBatch>, Refusal>, KernelError> {
    let req = sweeper(k, max_batch);
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime.block_on(async move {
        let mut describe = failing_describe(&book.seal_key, fail_at);
        sweep_batch(db, &ctx, book, &req, &mut describe).await
    })
}

fn kernel_sweep_reversals_failing(
    k: &mut Kernel,
    max_batch: usize,
    fail_at: usize,
) -> Result<Result<Option<ReversalBatch>, Refusal>, KernelError> {
    let req = sweeper(k, max_batch);
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime.block_on(async move {
        let mut describe = failing_describe(&book.seal_key, fail_at);
        sweep_reversals_batch(db, &ctx, book, &req, &mut describe).await
    })
}

/// The sweep's seals come from the caller's entropy, which can fail
/// (WhiteCreek 3300, GrayPike 3303/3304). A failure sealing the first
/// expiry, and one sealing the cursor after the batch's expiries were
/// prepared, both abort the open transaction: nothing commits, the cursor
/// does not move, the backlog is unchanged, and the retry sweeps exactly
/// the batch the oracle sweeps — also from a persisted cursor.
pub(super) fn an_entropy_failure_in_the_sweep_commits_nothing_and_the_retry_sweeps_the_same_holds()
{
    let (mut k, mut oracle, periods) = setup_with(BUDGETED);
    let usd = k.book.units.lookup("USD").unwrap();
    open_period(&mut k, &mut oracle, &periods[2], 1);
    let march = DateDay::from_ymd(2026, 3, 15).unwrap();
    let leg = |side: fa_reference::Side, account: &str, mantissa: i128| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: None,
        mantissa,
    };
    let dr = fa_reference::Side::Debit;
    let cr = fa_reference::Side::Credit;
    let intent = |class: &str, legs: Vec<Leg>, key: &str| Intent {
        class: class.into(),
        date: march,
        discriminator: None,
        legs,
        key: key.as_bytes().to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    };
    let mut refs: Vec<EntryRef> = Vec::new();
    let fund = intent(
        "Original",
        vec![leg(dr, "1000", 5_000), leg(cr, "3000", 5_000)],
        "fund",
    );
    refs.push(
        kernel_post(&mut k, &fund, usd, &refs)
            .expect("funds")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&fund), Verdict::Posted { .. }));
    kernel_tick(&mut k, 50, "t0").expect("tick");
    oracle.record_tick(50).unwrap();
    for n in 0..5 {
        let i = intent(
            "Pending",
            vec![leg(dr, "6100", 10 + n), leg(cr, "1000", 10 + n)],
            &format!("H{n}"),
        );
        refs.push(
            kernel_post_timed(&mut k, &i, usd, &refs, 5)
                .expect("hold")
                .entry_ref(),
        );
        assert!(matches!(oracle.post_timed(&i, 5), Verdict::Posted { .. }));
    }
    kernel_tick(&mut k, 60, "t1").expect("due tick");
    oracle.record_tick(60).unwrap();
    let due = kernel_due(&k, &refs);
    assert_eq!(due, oracle.due());
    let frontier = k.db.frontier().unwrap();
    // Call 0 seals the first expiry's description; call 2 the cursor's,
    // after both of the batch's expiries were prepared.
    for fail_at in [0, 2] {
        let r = kernel_sweep_failing(&mut k, 2, fail_at);
        assert!(
            matches!(r, Err(KernelError::Entropy(_))),
            "fail_at {fail_at}: {r:?}"
        );
        assert_eq!(k.db.frontier().unwrap(), frontier, "fail_at {fail_at}");
        assert_eq!(kernel_due(&k, &refs), due, "fail_at {fail_at}");
        for hold in &refs[1..] {
            assert!(
                k.db.vertex(rows::resolution_vid(hold.vid))
                    .unwrap()
                    .is_none()
            );
        }
    }
    let first = sweep_both(&mut k, &mut oracle, &mut refs, 2, 1).expect("the retried batch");
    assert_eq!(
        first.expired.iter().map(|(h, _)| *h).collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(first.remaining_due, 3);
    // From the persisted cursor: a failure at the next cursor's seal.
    let frontier = k.db.frontier().unwrap();
    let due = kernel_due(&k, &refs);
    let r = kernel_sweep_failing(&mut k, 2, 2);
    assert!(matches!(r, Err(KernelError::Entropy(_))), "{r:?}");
    assert_eq!(k.db.frontier().unwrap(), frontier);
    assert_eq!(kernel_due(&k, &refs), due);
    let second = sweep_both(&mut k, &mut oracle, &mut refs, 2, 2).expect("second batch");
    assert_eq!(
        second.expired.iter().map(|(h, _)| *h).collect::<Vec<_>>(),
        vec![3, 4]
    );
    assert_cell_in(&k, &oracle, "1000", None, 3);
    assert_cell_in(&k, &oracle, "6100", Some(periods[2].as_str()), 3);
}

/// The reversal sweep seals one description, its cursor's, after the
/// batch's reversals were minted into the open transaction: a failure
/// there commits nothing, and the retry mints what the oracle mints.
pub(super) fn an_entropy_failure_in_the_reversal_sweep_commits_nothing_and_the_retry_mints_the_same()
 {
    let (mut k, mut oracle, periods) = setup_with(BUDGETED);
    oracle.declare_time_zone();
    let usd = k.book.units.lookup("USD").unwrap();
    open_period(&mut k, &mut oracle, &periods[2], 1);
    let leg = |side: fa_reference::Side, account: &str, mantissa: i128| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: None,
        mantissa,
    };
    let march = |d: u8| DateDay::from_ymd(2026, 3, d).unwrap();
    let accrual = |key: &str| Intent {
        class: "Adjusting".into(),
        date: march(2),
        discriminator: None,
        legs: vec![
            leg(fa_reference::Side::Debit, "6000", 50),
            leg(fa_reference::Side::Credit, "3000", 50),
        ],
        key: key.as_bytes().to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    };
    let mut refs: Vec<EntryRef> = Vec::new();
    kernel_tick(&mut k, noon(march(1)), "t0").expect("tick");
    oracle.record_tick(noon(march(1))).unwrap();
    for key in ["A", "B"] {
        let i = accrual(key);
        refs.push(
            kernel_post_scheduled(&mut k, &i, usd, &refs, march(10))
                .expect("scheduled")
                .entry_ref(),
        );
        assert!(matches!(
            oracle.post_scheduled(&i, march(10)),
            Verdict::Posted { .. }
        ));
    }
    kernel_tick(&mut k, noon(march(10)), "t1").expect("the date's tick");
    oracle.record_tick(noon(march(10))).unwrap();
    let reached = kernel_reached(&k, &refs);
    let frontier = k.db.frontier().unwrap();
    let r = kernel_sweep_reversals_failing(&mut k, 5, 0);
    assert!(matches!(r, Err(KernelError::Entropy(_))), "{r:?}");
    assert_eq!(k.db.frontier().unwrap(), frontier);
    assert_eq!(kernel_reached(&k, &refs), reached);
    for target in &refs {
        assert!(
            k.db.vertex(rows::reversal_vid(target.vid))
                .unwrap()
                .is_none()
        );
    }
    let batch =
        reversal_sweep_both(&mut k, &mut oracle, &mut refs, 5, 1).expect("the retried batch");
    assert_eq!(batch.minted.len(), 2);
    assert_eq!(batch.remaining, 0);
}

/// Plan §5.4 per-leg sub-vectors across units: a USD+BTC hold posts a
/// partial sub-vector balanced per unit, an unbalanced one is refused per
/// unit, and a timed multi-unit hold the sweep expires releases both units'
/// cells. Kernel and oracle agree on every verdict and cell. The second unit
/// is a quantity: part of a hold in foreign money posts with a rate of its own
/// day, which this oracle does not model.
pub(super) fn multi_unit_holds_post_partially_per_unit_and_expire_in_every_unit() {
    let (mut k, mut oracle, periods) = setup_with(BUDGETED);
    let usd = k.book.units.lookup("USD").unwrap();
    let btc = k.book.units.lookup("BTC").unwrap();
    open_period(&mut k, &mut oracle, &periods[2], 1);
    // A BTC holding (with a floor) and BTC spent, in a second chart effect.
    let btc_chart = [
        AccountSpec {
            code: "1010".into(),
            name: "Held BTC".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(btc),
            parent_code: None,
            limit: Some(BalanceLimit {
                lower: Some(0),
                upper: None,
                scope: LimitScope::Lifetime,
            }),
        },
        AccountSpec {
            code: "6010".into(),
            name: "Expense BTC".into(),
            account_type: 5,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(btc),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "3010".into(),
            name: "Equity BTC".into(),
            account_type: 3,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(btc),
            parent_code: None,
            limit: None,
        },
    ];
    {
        let ctx = k.ctx();
        let db = &mut k.db;
        let book = &k.book;
        let day = DateDay::from_ymd(2026, 1, 1).unwrap();
        let description = fresh_seal(&book.seal_key, "btc chart");
        k.runtime
            .block_on(async move {
                install_chart(
                    db,
                    &ctx,
                    book,
                    &btc_chart,
                    PRINCIPAL,
                    day,
                    b"btc",
                    description,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .expect("kernel")
            .expect("installs");
    }
    for code in ["1010", "6010", "3010"] {
        oracle.add_account(Account {
            code: code.into(),
            is_leaf: true,
            unit: Some(btc.0),
        });
    }
    oracle.set_limit(
        "1010",
        Limit {
            normal: fa_reference::Side::Debit,
            lower: Some(0),
            upper: None,
            per_period: false,
        },
    );
    let march = DateDay::from_ymd(2026, 3, 15).unwrap();
    let leg = |side: fa_reference::Side, account: &str, unit: UnitId, mantissa: i128| Leg {
        side,
        account: account.into(),
        unit: unit.0,
        entity: None,
        mantissa,
    };
    let dr = fa_reference::Side::Debit;
    let cr = fa_reference::Side::Credit;
    let intent = |class: &str, legs: Vec<Leg>, key: &str, resolves: Option<Resolve>| Intent {
        class: class.into(),
        date: march,
        discriminator: None,
        legs,
        key: key.as_bytes().to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves,
        settles: Vec::new(),
    };
    // The kernel request with each leg in its own unit (the shared helper
    // writes USD).
    let in_units = |k: &Kernel, i: &Intent, refs: &[EntryRef], timeout: Option<u64>| {
        let mut req = kernel_request(k, i, usd, refs);
        for (l, m) in req.proposal.legs.iter_mut().zip(&i.legs) {
            l.amount = Amount::new(UnitId(m.unit), l.amount.mantissa);
        }
        req.proposal.unit_totals =
            EntryPayload::fold_unit_totals(&req.proposal.legs).expect("totals");
        if let (Some(t), Some(p)) = (timeout, req.proposal.pending.as_mut()) {
            p.timeout_ns = Some(t);
        }
        req
    };
    let run = |k: &mut Kernel, i: &Intent, refs: &[EntryRef], timeout: Option<u64>| {
        let req = in_units(k, i, refs, timeout);
        let ctx = k.ctx();
        let db = &mut k.db;
        let book = &k.book;
        k.runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .expect("kernel")
    };
    let mut refs: Vec<EntryRef> = Vec::new();
    for (key, legs) in [
        (
            "fund-usd",
            vec![leg(dr, "1000", usd, 1_000), leg(cr, "3000", usd, 1_000)],
        ),
        (
            "fund-btc",
            vec![leg(dr, "1010", btc, 800), leg(cr, "3010", btc, 800)],
        ),
    ] {
        let i = intent("Original", legs, key, None);
        refs.push(run(&mut k, &i, &refs, None).expect("funds").entry_ref());
        assert!(matches!(oracle.post(&i), Verdict::Posted { .. }));
    }
    // Hold: Dr 6000 USD 100, Dr 6010 BTC 50 / Cr 1000 USD 100, Cr 1010 BTC 50.
    let hold_legs = vec![
        leg(dr, "6000", usd, 100),
        leg(dr, "6010", btc, 50),
        leg(cr, "1000", usd, 100),
        leg(cr, "1010", btc, 50),
    ];
    let hold = intent("Pending", hold_legs.clone(), "hold", None);
    refs.push(run(&mut k, &hold, &refs, None).expect("hold").entry_ref());
    assert!(matches!(
        oracle.post(&hold),
        Verdict::Posted { index: 2, .. }
    ));
    let posts = |legs: Vec<Leg>, key: &str| {
        intent(
            "Resolution",
            legs,
            key,
            Some(Resolve {
                target: 2,
                posts: Some(vec![0, 1, 2, 3]),
            }),
        )
    };
    // Unbalanced in BTC (20 vs 30): refused per unit, by both.
    let bad = posts(
        vec![
            leg(dr, "6000", usd, 60),
            leg(dr, "6010", btc, 20),
            leg(cr, "1000", usd, 60),
            leg(cr, "1010", btc, 30),
        ],
        "bad",
    );
    let r = run(&mut k, &bad, &refs, None).expect_err("BTC unbalanced");
    assert_eq!(oracle.post(&bad), Verdict::Refused { code: "FA-REF-001" });
    assert_eq!(r.code, "FA-REF-001", "{r}");
    assert!(r.message.contains("BTC"), "{r}");
    // A BTC leg drawn from a USD pending leg: refused, by both.
    let crossed = intent(
        "Resolution",
        vec![leg(dr, "6010", btc, 20), leg(cr, "1010", btc, 20)],
        "crossed",
        Some(Resolve {
            target: 2,
            posts: Some(vec![0, 3]),
        }),
    );
    let r = run(&mut k, &crossed, &refs, None).expect_err("wrong source");
    assert_eq!(
        oracle.post(&crossed),
        Verdict::Refused { code: "FA-REF-061" }
    );
    assert_eq!(r.code, "FA-REF-061", "{r}");
    // Partial in both units, balanced per unit: posted; the full hold is
    // released in both units and only the sub-vector posts.
    let good = posts(
        vec![
            leg(dr, "6000", usd, 60),
            leg(dr, "6010", btc, 20),
            leg(cr, "1000", usd, 60),
            leg(cr, "1010", btc, 20),
        ],
        "good",
    );
    refs.push(
        run(&mut k, &good, &refs, None)
            .expect("partial")
            .entry_ref(),
    );
    assert!(matches!(
        oracle.post(&good),
        Verdict::Posted { index: 3, .. }
    ));
    assert_cell_in(&k, &oracle, "1000", None, 1);
    assert_cell_in(&k, &oracle, "1010", None, 1);
    let held = oracle.availability("1010");
    assert_eq!(
        (
            held.credits_posted.to_i128(),
            held.credits_pending.to_i128()
        ),
        (Some(20), Some(0))
    );

    // A timed multi-unit hold the sweep expires releases both units.
    kernel_tick(&mut k, 7, "t0").expect("tick");
    oracle.record_tick(7).unwrap();
    let timed = intent("Pending", hold_legs, "timed", None);
    refs.push(
        run(&mut k, &timed, &refs, Some(3))
            .expect("timed")
            .entry_ref(),
    );
    assert!(matches!(
        oracle.post_timed(&timed, 3),
        Verdict::Posted { index: 4, .. }
    ));
    assert_eq!(
        oracle.availability("1010").credits_pending.to_i128(),
        Some(50)
    );
    kernel_tick(&mut k, 10, "t1").expect("due tick");
    oracle.record_tick(10).unwrap();
    let swept = sweep_both(&mut k, &mut oracle, &mut refs, 4, 2).expect("expires");
    assert_eq!(
        swept.expired.iter().map(|(h, _)| *h).collect::<Vec<_>>(),
        vec![4]
    );
    assert_cell_in(&k, &oracle, "1000", None, 3);
    assert_cell_in(&k, &oracle, "1010", None, 3);
    assert_eq!(
        oracle.availability("1010").credits_pending.to_i128(),
        Some(0)
    );
    assert_eq!(
        oracle.availability("1000").credits_pending.to_i128(),
        Some(0)
    );
    assert!(
        verify_availability(&k.db, &k.book, None)
            .unwrap()
            .is_green()
    );
}

// ---------------------------------------------------------------------------
// Scheduled reversals (plan §7.6; bead fa-ctf slice 2)
// ---------------------------------------------------------------------------

const NS_PER_DAY: u64 = 86_400_000_000_000;

/// A tick at noon UTC of `day`.
fn noon(day: DateDay) -> u64 {
    u64::try_from(day.0).expect("after 1970") * NS_PER_DAY + NS_PER_DAY / 2
}

/// The kernel request of an Adjusting accrual that schedules its reversal.
fn kernel_post_scheduled(
    k: &mut Kernel,
    intent: &Intent,
    usd: UnitId,
    refs: &[EntryRef],
    reverse_on: DateDay,
) -> Result<Posted, Refusal> {
    let mut req = kernel_request(k, intent, usd, refs);
    req.proposal = with_auto_reverse(req.proposal, reverse_on);
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { post(db, &ctx, book, req).await })
        .expect("kernel")
}

fn kernel_sweep_reversals(
    k: &mut Kernel,
    max_batch: usize,
) -> Result<Option<ReversalBatch>, Refusal> {
    let req = sweeper(k, max_batch);
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move {
            let mut describe = |text: &str| Ok::<_, KernelError>(fresh_seal(&book.seal_key, text));
            sweep_reversals_batch(db, &ctx, book, &req, &mut describe).await
        })
        .expect("kernel")
}

fn index_of(refs: &[EntryRef], r: &EntryRef) -> usize {
    refs.iter()
        .position(|x| x == r)
        .expect("an entry the differential posted")
}

/// The kernel's reached schedules as `(target index, status)`.
fn kernel_reached(k: &Kernel, refs: &[EntryRef]) -> Vec<(usize, fa_reference::Reached)> {
    due_reversals(&k.db, &k.book)
        .expect("due scan")
        .iter()
        .map(|d| {
            (
                index_of(refs, &d.schedule.target),
                match d.status {
                    ReversalStatus::Due => fa_reference::Reached::Due,
                    ReversalStatus::Waiting { .. } | ReversalStatus::WaitingForClock { .. } => {
                        fa_reference::Reached::Waiting
                    }
                    ReversalStatus::Blocked { .. } | ReversalStatus::Undone { .. } => {
                        fa_reference::Reached::Blocked
                    }
                },
            )
        })
        .collect()
}

/// One reversal-sweep batch on both engines: minted (with their derived
/// identities), blocked, and the backlog agree; the minted reversals join
/// `refs` at the oracle's indices.
fn reversal_sweep_both(
    k: &mut Kernel,
    oracle: &mut Oracle,
    refs: &mut Vec<EntryRef>,
    max_batch: usize,
    step: u64,
) -> Option<fa_reference::ReversalSweep> {
    let kernel = kernel_sweep_reversals(k, max_batch);
    let model = oracle.sweep_reversals_batch(max_batch);
    match (&kernel, &model) {
        (Ok(None), Ok(None)) => None,
        (Ok(Some(b)), Ok(Some(m))) => {
            assert_eq!(b.tick.observed_utc_ns, m.tick, "step {step}: tick");
            assert_eq!(b.remaining, m.remaining, "step {step}: reversal backlog");
            assert_eq!(
                b.blocked
                    .iter()
                    .map(|(t, _)| index_of(refs, t))
                    .collect::<Vec<_>>(),
                m.blocked,
                "step {step}: blocked"
            );
            assert_eq!(b.minted.len(), m.minted.len(), "step {step}: minted");
            assert!(
                b.minted.len() <= max_batch,
                "step {step}: minted batch bound"
            );
            assert_eq!(
                b.cursor_entry.is_some(),
                !b.minted.is_empty(),
                "step {step}: cursor written only when a reversal minted"
            );
            assert_eq!(
                b.recorded_at.is_some(),
                !b.minted.is_empty(),
                "step {step}: recorded_at present only when a reversal minted"
            );
            for ((target, reversal), (t, index)) in b.minted.iter().zip(&m.minted) {
                assert_eq!(*target, refs[*t], "step {step}: minted target");
                assert_eq!(*index, refs.len(), "step {step}: journal index");
                assert_eq!(reversal.vid, rows::reversal_vid(target.vid));
                refs.push(*reversal);
            }
            Some(m.clone())
        }
        (Err(r), Err(code)) => {
            assert_eq!(r.code, *code, "step {step}: {r}");
            None
        }
        _ => {
            assert_eq!(
                format!("kernel {kernel:?}"),
                format!("oracle {model:?}"),
                "step {step}: reversal sweep disagreement"
            );
            None
        }
    }
}

/// Open `code` on both engines; the reversals minted inside the transition
/// agree. Returns how many were minted.
fn open_both(
    k: &mut Kernel,
    oracle: &mut Oracle,
    refs: &mut Vec<EntryRef>,
    code: &str,
    step: u64,
) -> usize {
    let kernel = kernel_transition(k, code, PeriodTransition::Open, step).expect("opens");
    let (from, to, minted, blocked) = oracle
        .transition_minting(code, PeriodTransition::Open)
        .expect("oracle opens");
    assert_eq!((kernel.from, kernel.to), (from, to));
    assert_eq!(
        kernel
            .blocked
            .iter()
            .map(|(t, _)| index_of(refs, t))
            .collect::<Vec<_>>(),
        blocked,
        "{code}: blocked at Open"
    );
    assert_eq!(kernel.minted.len(), minted.len(), "{code}: minted at Open");
    for ((target, reversal), (t, index)) in kernel.minted.iter().zip(&minted) {
        assert_eq!(*target, refs[*t]);
        assert_eq!(*index, refs.len());
        assert_eq!(reversal.vid, rows::reversal_vid(target.vid));
        refs.push(*reversal);
        // The book's own entry, triggered by this transition (rule (b)).
        let (e, _) = fa_journal::post::read_entry(&k.db, reversal.vid)
            .unwrap()
            .expect("minted");
        assert_eq!(e.proposal.principal_ref, system(k));
        assert!(matches!(
            e.proposal.origin,
            EntryOrigin::Schedule {
                trigger: fa_model::ScheduleTrigger::OpenPeriod { transition_ref },
                ..
            } if transition_ref == kernel.control_entry
        ));
    }
    minted.len()
}

/// fa-r8zg.56: random readings whose steps fall on both sides of the skew
/// limit, half of them confirmed by a person. After each one both engines
/// name the same verdict, the same corroborated tick and the same clock gap,
/// and a sweep gets the same answer from both.
pub(super) fn ticks_with_long_gaps_agree_with_the_reference() {
    const LIMIT: u64 = fa_model::limits::MAX_CLOCK_SKEW_NS;
    const DAY: u64 = 86_400_000_000_000;
    let mut outcomes: BTreeMap<&'static str, u32> = BTreeMap::new();
    for seed in 1..=4_u64 {
        let (mut k, mut oracle, _) = setup_with(BUDGETED);
        let mut rng = Rng(0xC10C_6A90_0000_0000 | seed);
        for step in 0..40 {
            let jump = match rng.below(8) {
                0 => 0,
                1..=3 => 1 + rng.below(40 * DAY),
                4 => LIMIT,
                5 => LIMIT + 1,
                _ => LIMIT + rng.below(LIMIT),
            };
            // A clock that was put right again reads from the last good tick.
            let from = if rng.chance(40) {
                oracle.latest_corroborated_tick()
            } else {
                oracle.latest_tick()
            };
            let ns = from.unwrap_or(1_773_532_800_000_000_000) + jump;
            let mut request = tick_request(&k, ns, &format!("gap-{seed}-{step}"));
            let confirmed = rng.chance(50);
            let model = if confirmed {
                request.source = fa_journal::sweep::SOURCE_CONFIRMED_CLOCK;
                oracle.confirm_clock(ns)
            } else {
                oracle.record_tick(ns)
            };
            let kernel = kernel_tick_raw(&mut k, request);
            let context =
                format!("seed {seed} step {step}: {ns} ns, jump {jump}, confirmed {confirmed}");
            let verdict = match (&kernel, model) {
                (Ok(_), Ok(_)) if confirmed => "confirmed",
                (Ok(_), Ok(_)) if oracle.clock_stopped() => "stopped",
                (Ok(_), Ok(_)) => "recorded",
                (Err(refusal), Err(code)) => {
                    assert_eq!(refusal.code, code, "{context}: {refusal}");
                    code
                }
                _ => panic!("{context}: kernel {kernel:?}, reference {model:?}"),
            };
            *outcomes.entry(verdict).or_default() += 1;
            assert_eq!(
                fa_journal::sweep::latest_corroborated_tick(&k.db, None)
                    .unwrap()
                    .map(|tick| tick.observed_utc_ns),
                oracle.latest_corroborated_tick(),
                "{context}"
            );
            assert_eq!(
                fa_journal::sweep::clock_gap(&k.db, None).unwrap().is_some(),
                oracle.clock_stopped(),
                "{context}"
            );
            assert_eq!(
                kernel_sweep(&mut k, 1)
                    .map(|batch| batch.is_some())
                    .map_err(|refusal| refusal.code),
                oracle.sweep_batch(1).map(|batch| batch.is_some()),
                "{context}"
            );
        }
    }
    eprintln!("tick outcomes: {outcomes:?}");
    for expected in [
        "recorded",
        "stopped",
        "confirmed",
        "FA-REF-094",
        "FA-REF-218",
    ] {
        assert!(
            outcomes.get(expected).is_some_and(|count| *count > 0),
            "{expected} never happened: {outcomes:?}"
        );
    }
}

pub(super) fn kernel_and_oracle_agree_on_scheduled_reversals() {
    let (mut k, mut oracle, periods) = setup_with(BUDGETED);
    oracle.declare_time_zone();
    let usd = k.book.units.lookup("USD").unwrap();
    for (i, p) in periods.iter().take(3).enumerate() {
        open_period(&mut k, &mut oracle, p, 9_100 + i as u64);
    }
    let leg = |side: fa_reference::Side, account: &str, mantissa: i128| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: None,
        mantissa,
    };
    let dr = fa_reference::Side::Debit;
    let cr = fa_reference::Side::Credit;
    let plain = |class: &str, legs: Vec<Leg>, key: Vec<u8>, date: DateDay| Intent {
        class: class.into(),
        date,
        discriminator: None,
        legs,
        key,
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    };
    let day0 = DateDay::from_ymd(2026, 1, 5).unwrap();
    let mut today = day0;
    let mut rng = Rng(0x5C4E_D01E_D0AF_7E57);
    let mut refs: Vec<EntryRef> = Vec::new();
    let mut scheduled: Vec<usize> = Vec::new();
    let mut refused: BTreeMap<&'static str, u32> = BTreeMap::new();
    let (mut swept_minted, mut open_minted, mut blocked_seen) = (0usize, 0usize, 0usize);
    let (mut cancelled, mut by_hand_after_block, mut backlog_batches) = (0u32, 0u32, 0u32);
    let mut blocked_closed: BTreeSet<usize> = BTreeSet::new();

    let fund = plain(
        "Original",
        vec![leg(dr, "1000", 200_000), leg(cr, "3000", 200_000)],
        b"fund".to_vec(),
        day0,
    );
    refs.push(
        kernel_post(&mut k, &fund, usd, &refs)
            .expect("funds")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&fund), Verdict::Posted { .. }));
    kernel_tick(&mut k, noon(today), "s-tick-0").expect("tick");
    oracle.record_tick(noon(today)).unwrap();
    let mut tick_seq = 0u64;

    for step in 0..420u64 {
        // Origin periods of live schedules close (P02) and lock (P01): just
        // before each, two accruals scheduled to reverse inside it, already
        // reached, so the sweep meets them Closed / Locked (R4).
        if step == 230 || step == 330 {
            let month = if step == 230 { 1 } else { 2 };
            for n in 0..2 {
                let i = plain(
                    "Adjusting",
                    vec![leg(dr, "6000", 10 + n), leg(cr, "3000", 10 + n)],
                    format!("pre-close-{step}-{n}").into_bytes(),
                    DateDay::from_ymd(2026, month, 10).unwrap(),
                );
                let reverse_on = DateDay::from_ymd(2026, month, 20).unwrap();
                let posted = kernel_post_scheduled(&mut k, &i, usd, &refs, reverse_on)
                    .expect("a pre-close accrual posts");
                assert!(matches!(
                    oracle.post_scheduled(&i, reverse_on),
                    Verdict::Posted { .. }
                ));
                refs.push(posted.entry_ref());
                scheduled.push(refs.len() - 1);
            }
            let code = periods[usize::from(month) - 1].clone();
            close_and_maybe_lock(&mut k, &mut oracle, &code, step == 230, step);
        }
        match step {
            150 => open_minted += open_both(&mut k, &mut oracle, &mut refs, &periods[3], step),
            300 => open_minted += open_both(&mut k, &mut oracle, &mut refs, &periods[4], step),
            _ => {}
        }
        let mut months: Vec<u8> = Vec::new();
        if step < 230 {
            months.push(1);
        }
        if step < 330 {
            months.push(2);
        }
        months.push(3);
        if step >= 150 {
            months.push(4);
        }
        if step >= 300 {
            months.push(5);
        }
        let pick_open = |rng: &mut Rng| {
            let month = months[rng.below(months.len() as u64) as usize];
            DateDay::from_ymd(2026, month, 1 + rng.below(27) as u8).unwrap()
        };
        let key = format!("r{step}").into_bytes();
        match rng.below(20) {
            0..=3 => {
                // Time passes: one to six days.
                today = DateDay(today.0 + 1 + rng.below(6) as i32);
                tick_seq += 1;
                kernel_tick(&mut k, noon(today), &format!("s-tick-{tick_seq}")).expect("tick");
                oracle.record_tick(noon(today)).unwrap();
            }
            4..=8 => {
                // An accrual that schedules its reversal 1..45 days later:
                // a cash accrual (its reversal is an outflow the floor may
                // block) or a budget-capped expense accrual.
                let a = 1 + rng.below(30_000) as i128;
                let date = pick_open(&mut rng);
                let legs = if rng.chance(50) {
                    vec![leg(dr, "1000", a), leg(cr, "3000", a)]
                } else {
                    vec![leg(dr, "6100", a.min(9_000)), leg(cr, "3000", a.min(9_000))]
                };
                // Planted: a reversal date not after the entry, or a class
                // that cannot schedule.
                let planted = rng.chance(6);
                let reverse_on = if planted && rng.chance(50) {
                    date
                } else {
                    DateDay(date.0 + 1 + rng.below(45) as i32)
                };
                let mut i = plain("Adjusting", legs, key, date);
                if planted && reverse_on != date {
                    i.class = "Original".into();
                }
                let kernel = kernel_post_scheduled(&mut k, &i, usd, &refs, reverse_on);
                let model = oracle.post_scheduled(&i, reverse_on);
                match (&kernel, &model) {
                    (Ok(Posted::Committed { entry_ref, .. }), Verdict::Posted { index, .. }) => {
                        assert_eq!(*index, refs.len(), "step {step}");
                        refs.push(*entry_ref);
                        scheduled.push(*index);
                        let svid = rows::schedule_vid(entry_ref.vid);
                        let row = k.db.vertex(svid).unwrap().expect("schedule vertex");
                        let s = fa_journal::schedule::decode_schedule(&row).unwrap();
                        assert_eq!(s.reverse_on, reverse_on);
                        assert_eq!(
                            Some(s.period.as_str()),
                            oracle.schedule(*index).map(|x| x.period.as_str())
                        );
                    }
                    (Err(r), Verdict::Refused { code }) => {
                        assert_eq!(r.code, *code, "step {step}: {r}");
                        *refused.entry(code).or_insert(0) += 1;
                    }
                    _ => assert_eq!(
                        format!("kernel {kernel:?}"),
                        format!("oracle {model:?}"),
                        "step {step}: scheduled accrual disagreement"
                    ),
                }
            }
            9..=10 => {
                // Spend cash: a later cash reversal may meet the floor.
                let a = 1 + rng.below(40_000) as i128;
                let i = plain(
                    "Original",
                    vec![leg(dr, "6000", a), leg(cr, "1000", a)],
                    key,
                    pick_open(&mut rng),
                );
                let kernel = kernel_post(&mut k, &i, usd, &refs);
                let model = oracle.post(&i);
                match (&kernel, &model) {
                    (Ok(Posted::Committed { entry_ref, .. }), Verdict::Posted { .. }) => {
                        refs.push(*entry_ref);
                    }
                    (Err(r), Verdict::Refused { code }) => assert_eq!(r.code, *code),
                    _ => assert_eq!(format!("{kernel:?}"), format!("{model:?}")),
                }
            }
            11..=12 if !scheduled.is_empty() => {
                // Reverse a scheduled target by hand: before execution it
                // cancels the schedule by lineage; after, it is the
                // one-reversal conflict (exit 6).
                let target = scheduled[rng.below(scheduled.len() as u64) as usize];
                let original = oracle.entry(target).expect("target").clone();
                let mut i = plain(
                    "Reversal",
                    original
                        .legs
                        .iter()
                        .map(|l| leg(l.side.flipped(), &l.account, l.mantissa))
                        .collect(),
                    key,
                    pick_open(&mut rng),
                );
                i.reverses = Some(target);
                let was_blocked = blocked_closed.contains(&target);
                let kernel = kernel_post(&mut k, &i, usd, &refs);
                let model = oracle.post(&i);
                match (&kernel, &model) {
                    (Ok(Posted::Committed { entry_ref, .. }), Verdict::Posted { index, .. }) => {
                        assert_eq!(*index, refs.len(), "step {step}");
                        refs.push(*entry_ref);
                        assert!(oracle.schedule(target).is_some_and(|s| s.cancelled));
                        let svid = rows::schedule_vid(refs[target].vid);
                        assert!(
                            k.db.vertex(rows::schedule_cancel_vid(svid))
                                .unwrap()
                                .is_some(),
                            "step {step}: the cancellation is journaled with the reversal"
                        );
                        cancelled += 1;
                        if was_blocked {
                            by_hand_after_block += 1;
                        }
                    }
                    (Err(r), Verdict::Refused { code }) => {
                        assert_eq!(r.code, *code, "step {step}: {r}");
                        if *code == "FA-REF-052" {
                            assert_eq!(r.exit, exit::CONFLICT);
                        }
                        *refused.entry(code).or_insert(0) += 1;
                    }
                    _ => assert_eq!(
                        format!("kernel {kernel:?}"),
                        format!("oracle {model:?}"),
                        "step {step}: manual reversal disagreement"
                    ),
                }
            }
            _ => {
                let max = 1 + rng.below(3) as usize;
                if let Some(m) = reversal_sweep_both(&mut k, &mut oracle, &mut refs, max, step) {
                    swept_minted += m.minted.len();
                    blocked_seen += m.blocked.len();
                    if m.remaining > 0 {
                        backlog_batches += 1;
                    }
                }
            }
        }
        let projections = verify_projections(&k.db, &k.book, None).unwrap();
        assert!(
            projections.is_green(),
            "step {step}: scheduled leg projections: {projections:?}"
        );
        // Every step: the reached schedules and every limit cell agree.
        let reached = oracle.reached_reversals();
        assert_eq!(kernel_reached(&k, &refs), reached, "step {step}: reached");
        for (t, s) in &reached {
            if *s == fa_reference::Reached::Blocked
                && oracle.schedule(*t).is_some_and(|x| {
                    matches!(
                        oracle.period_state(&x.period),
                        Some(PeriodState::Closed | PeriodState::Locked)
                    )
                })
            {
                blocked_closed.insert(*t);
            }
        }
        assert_cell_in(&k, &oracle, "1000", None, step);
        for p in periods.iter().take(6) {
            assert_cell_in(&k, &oracle, "6100", Some(p.as_str()), step);
        }
    }
    // Every schedule still blocked in the locked period is reversed by hand
    // in an open one, which cancels it.
    for t in blocked_closed.clone() {
        if !oracle.schedule(t).is_some_and(|s| !s.cancelled)
            || oracle.entry(t).is_none()
            || k.db
                .vertex(rows::reversal_vid(refs[t].vid))
                .unwrap()
                .is_some()
        {
            continue;
        }
        let original = oracle.entry(t).expect("target").clone();
        let mut i = plain(
            "Reversal",
            original
                .legs
                .iter()
                .map(|l| leg(l.side.flipped(), &l.account, l.mantissa))
                .collect(),
            format!("by-hand-{t}").into_bytes(),
            DateDay::from_ymd(2026, 3, 20).unwrap(),
        );
        i.reverses = Some(t);
        let kernel = kernel_post(&mut k, &i, usd, &refs);
        let model = oracle.post(&i);
        match (&kernel, &model) {
            (Ok(Posted::Committed { entry_ref, .. }), Verdict::Posted { .. }) => {
                refs.push(*entry_ref);
                by_hand_after_block += 1;
                cancelled += 1;
            }
            (Err(r), Verdict::Refused { code }) => assert_eq!(r.code, *code),
            _ => assert_eq!(format!("{kernel:?}"), format!("{model:?}")),
        }
    }
    let verified = verify_schedules(&k.db, &k.book).unwrap();
    assert!(verified.is_green(), "{verified:?}");
    assert_eq!(verified.schedules_checked, scheduled.len());
    assert_eq!(verified.cancelled as u32, cancelled);
    assert_eq!(verified.executed, swept_minted + open_minted);
    assert!(
        verify_availability(&k.db, &k.book, None)
            .unwrap()
            .is_green()
    );

    // Not vacuous: both execution paths minted, schedules were cancelled by
    // hand, a locked period blocked some that were then reversed by hand,
    // availability blocked some, a backlog took several batches, and the
    // planted refusals fired.
    assert!(scheduled.len() >= 60, "scheduled {}", scheduled.len());
    assert!(swept_minted >= 15, "minted by the sweep {swept_minted}");
    assert!(open_minted >= 2, "minted at Open {open_minted}");
    assert!(cancelled >= 5, "cancelled {cancelled}");
    assert!(blocked_seen >= 3, "blocked at execution {blocked_seen}");
    assert!(
        blocked_closed.len() >= 4 && by_hand_after_block >= 2,
        "closed/locked-period blocks {blocked_closed:?}, reversed by hand {by_hand_after_block}"
    );
    assert!(backlog_batches >= 3, "backlog batches {backlog_batches}");
    for (must, floor) in [("FA-REF-100", 2), ("FA-REF-052", 2)] {
        assert!(
            refused.get(must).is_some_and(|n| *n >= floor),
            "refusal {must} under-exercised: {refused:?}"
        );
    }
}

/// Plan §7.6 on the real substrate: a manual Reversal and the reversal
/// sweep race on the target's reversal identity — the one that witnessed
/// the identity absent loses first-committer-wins — and after execution a
/// manual reversal is the one-reversal conflict (exit 6). A ScheduleControl
/// is never posted (099).
pub(super) fn a_manual_reversal_and_the_reversal_sweep_race_by_identity() {
    let (mut k, mut oracle, periods) = setup_with(BUDGETED);
    oracle.declare_time_zone();
    let usd = k.book.units.lookup("USD").unwrap();
    open_period(&mut k, &mut oracle, &periods[2], 1);
    let leg = |side: fa_reference::Side, account: &str, mantissa: i128| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: None,
        mantissa,
    };
    let march = |d: u8| DateDay::from_ymd(2026, 3, d).unwrap();
    let accrual = |key: &str| Intent {
        class: "Adjusting".into(),
        date: march(2),
        discriminator: None,
        legs: vec![
            leg(fa_reference::Side::Debit, "6000", 50),
            leg(fa_reference::Side::Credit, "3000", 50),
        ],
        key: key.as_bytes().to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    };
    let mut refs: Vec<EntryRef> = Vec::new();
    kernel_tick(&mut k, noon(march(1)), "t0").expect("tick");
    oracle.record_tick(noon(march(1))).unwrap();
    for key in ["A", "B"] {
        let i = accrual(key);
        refs.push(
            kernel_post_scheduled(&mut k, &i, usd, &refs, march(10))
                .expect("scheduled")
                .entry_ref(),
        );
        assert!(matches!(
            oracle.post_scheduled(&i, march(10)),
            Verdict::Posted { .. }
        ));
    }
    // Before the date nothing is reached; the sweep writes nothing.
    let frontier = k.db.frontier().unwrap();
    assert_eq!(kernel_sweep_reversals(&mut k, 5), Ok(None));
    assert_eq!(k.db.frontier().unwrap(), frontier);
    kernel_tick(&mut k, noon(march(10)), "t1").expect("the date's tick");
    oracle.record_tick(noon(march(10))).unwrap();
    assert_eq!(
        kernel_reached(&k, &refs),
        vec![
            (0, fa_reference::Reached::Due),
            (1, fa_reference::Reached::Due)
        ]
    );

    // A manual reversal of A that witnessed A's reversal identity as absent
    // loses to the sweep that mints it first.
    let ctx = k.ctx();
    let txn_cx = ctx.txn();
    let mut manual = k.db.begin(&txn_cx).expect("begin");
    let a = refs[0].vid;
    assert!(
        manual
            .vertex(&k.db, rows::reversal_vid(a))
            .expect("read")
            .is_none()
    );
    let batch = reversal_sweep_both(&mut k, &mut oracle, &mut refs, 1, 1).expect("mints A");
    assert_eq!(batch.minted.len(), 1);
    assert_eq!(batch.remaining, 1);
    let mut write = WriteBatch::new(fa_model::symbols::relation::IN_PERIOD);
    write.create_vertex(
        rows::reversal_vid(a),
        vec![fa_model::symbols::label::ENTRY],
        Vec::new(),
    );
    let staged = manual.write_ordered(&mut k.db, vec![write]);
    assert!(
        matches!(staged, Err(fgdb::WriteTxnError::SnapshotAdvanced { .. })),
        "{staged:?}"
    );
    let refreshed = manual.refresh_snapshot(&k.db, &txn_cx);
    assert!(
        matches!(
            refreshed,
            Err(fgdb::WriteTxnError::Write(
                fgdb::WriteError::FirstCommitterWins { .. }
            ))
        ),
        "the manual reversal must lose the identity race: {refreshed:?}"
    );
    manual.abort();
    // Through `post`, after execution: the one-reversal conflict, exit 6.
    let mut by_hand = accrual("by-hand-A");
    by_hand.class = "Reversal".into();
    by_hand.date = march(12);
    by_hand.legs = by_hand
        .legs
        .iter()
        .map(|l| Leg {
            side: l.side.flipped(),
            ..l.clone()
        })
        .collect();
    by_hand.reverses = Some(0);
    let r = kernel_post(&mut k, &by_hand, usd, &refs).expect_err("already reversed");
    assert_eq!(
        oracle.post(&by_hand),
        Verdict::Refused { code: "FA-REF-052" }
    );
    assert_eq!((r.code, r.exit), ("FA-REF-052", exit::CONFLICT), "{r}");
    // The minted reversal is the bound effect: the exact swap, dated
    // reverse_on, the original preparer, the date basis recorded.
    let (minted, _) = fa_journal::post::read_entry(&k.db, rows::reversal_vid(a))
        .unwrap()
        .expect("minted");
    assert_eq!(minted.proposal.class, EntryClass::REVERSAL);
    assert_eq!(minted.proposal.effective_date, march(10));
    assert_eq!(minted.proposal.principal_ref, system(&k));
    assert_eq!(
        minted.proposal.origin,
        EntryOrigin::Schedule {
            schedule_ref: rows::schedule_vid(a),
            trigger: fa_model::ScheduleTrigger::Sweep {
                tick_ref: latest_tick(&k.db).unwrap().expect("tick").entry,
            },
        }
    );
    assert!(matches!(
        fa_journal::schedule::date_basis(&minted.proposal),
        Ok(Some((TimeZonePolicy::Utc, _)))
    ));
    // A ScheduleControl is never posted.
    let mut req = kernel_request(&k, &accrual("ctl"), usd, &refs);
    req.proposal.class = EntryClass::SCHEDULE_CONTROL;
    req.proposal.legs = Vec::new();
    req.proposal.unit_totals = Vec::new();
    req.proposal.control = Some(ControlPayload::ScheduleCancelled {
        schedule_ref: rows::schedule_vid(refs[1].vid),
        cause_ref: VId(1),
    });
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    let r = k
        .runtime
        .block_on(async move { post(db, &ctx, book, req).await })
        .expect("kernel")
        .expect_err("never posted");
    assert_eq!((r.code, r.exit), ("FA-REF-099", exit::USAGE), "{r}");
    // B still fires, and verify agrees.
    let rest = reversal_sweep_both(&mut k, &mut oracle, &mut refs, 5, 2).expect("mints B");
    assert_eq!(rest.minted.len(), 1);
    let v = verify_schedules(&k.db, &k.book).unwrap();
    assert!(v.is_green() && v.executed == 2 && v.cancelled == 0, "{v:?}");

    // fa-r8zg.33 item 4: blocked reversals never write cursor entries on
    // repeated ticks and more blocked reversals than max_batch never hold up a
    // later runnable reversal.
    open_period(&mut k, &mut oracle, &periods[0], 9901);
    let jan = |d: u8| DateDay::from_ymd(2026, 1, d).unwrap();
    for i in 0..4u8 {
        let intent = Intent {
            class: "Adjusting".into(),
            date: jan(5),
            discriminator: None,
            legs: vec![
                leg(fa_reference::Side::Debit, "6000", 10 + i128::from(i)),
                leg(fa_reference::Side::Credit, "3000", 10 + i128::from(i)),
            ],
            key: format!("blocked-{i}").into_bytes(),
            ops: vec!["post".into()],
            approvals: 0,
            reverses: None,
            supersession_reason: 1,
            resolves: None,
            settles: Vec::new(),
        };
        refs.push(
            kernel_post_scheduled(&mut k, &intent, usd, &refs, jan(15))
                .expect("scheduled in P01")
                .entry_ref(),
        );
        assert!(matches!(
            oracle.post_scheduled(&intent, jan(15)),
            Verdict::Posted { .. }
        ));
    }
    // Close P01 so all 4 reversals become Blocked (Closed period).
    kernel_transition(&mut k, &periods[0], PeriodTransition::SoftClose, 9902).unwrap();
    oracle
        .transition(&periods[0], PeriodTransition::SoftClose)
        .unwrap();
    kernel_transition(&mut k, &periods[0], PeriodTransition::Close, 9903).unwrap();
    oracle
        .transition(&periods[0], PeriodTransition::Close)
        .unwrap();

    // Sweeping across multiple new ticks with ONLY blocked reversals must write
    // zero cursor entries (frontier changes only from the ticks themselves).
    for extra in 1..=3u64 {
        kernel_tick(
            &mut k,
            noon(march(10)) + extra * 1_000_000_000,
            &format!("noop-tick-{extra}"),
        )
        .unwrap();
        oracle
            .record_tick(noon(march(10)) + extra * 1_000_000_000)
            .unwrap();
        let before = k.db.frontier().unwrap();
        let b = reversal_sweep_both(&mut k, &mut oracle, &mut refs, 2, 100 + extra)
            .expect("reports blocked");
        assert!(b.minted.is_empty());
        assert_eq!(b.blocked.len(), 4);
        assert_eq!(b.remaining, 0);
        assert_eq!(
            k.db.frontier().unwrap(),
            before,
            "blocked sweep writes nothing"
        );
    }

    // Add 1 runnable reversal in Open P03 AFTER the 4 blocked ones, and sweep
    // with max_batch = 2 (< 4 blocked): the runnable reversal STILL mints!
    let runnable = accrual("runnable-after-blocked");
    refs.push(
        kernel_post_scheduled(&mut k, &runnable, usd, &refs, march(10))
            .expect("runnable")
            .entry_ref(),
    );
    assert!(matches!(
        oracle.post_scheduled(&runnable, march(10)),
        Verdict::Posted { .. }
    ));
    let minted_after_blocked =
        reversal_sweep_both(&mut k, &mut oracle, &mut refs, 2, 200).expect("mints runnable");
    assert_eq!(minted_after_blocked.minted.len(), 1);
    assert_eq!(minted_after_blocked.blocked.len(), 4);
    assert_eq!(minted_after_blocked.remaining, 0);
}
