//! Reserved availability limits and budget-cap differential tests.

use super::*;

// ---------------------------------------------------------------------------
// Reserved availability (plan §5.4, §5.5; bead fa-rqe)
// ---------------------------------------------------------------------------

/// Cash is debit-normal with a floor of 0 and a cap; the credit facility is
/// credit-normal with a cap on drawn principal; the rest are unlimited.
const LIMITED: &[ChartRow] = &[
    (
        "1000",
        1,
        true,
        0,
        Some(BalanceLimit {
            lower: Some(0),
            upper: Some(400_000),
            scope: LimitScope::Lifetime,
        }),
    ),
    (
        "2100",
        2,
        true,
        1,
        Some(BalanceLimit {
            lower: None,
            upper: Some(150_000),
            scope: LimitScope::Lifetime,
        }),
    ),
    ("3000", 3, true, 1, None),
    ("4000", 4, true, 1, None),
    ("6000", 5, true, 0, None),
];

/// `(L, U) = (net − pending_out, net + pending_in)` of a limited account on
/// the oracle's literal fold, in its normal-balance sign.
fn oracle_lu(oracle: &Oracle, code: &str, debit_normal: bool) -> (i128, i128) {
    let a = oracle.availability(code);
    let v = |x: &Int| x.to_i128().expect("generated sums fit i128");
    let (dp, cp, dr, cr) = (
        v(&a.debits_posted),
        v(&a.credits_posted),
        v(&a.debits_pending),
        v(&a.credits_pending),
    );
    if debit_normal {
        (dp - cp - cr, dp - cp + dr)
    } else {
        (cp - dp - dr, cp - dp + cr)
    }
}

/// The kernel's stored cell equals the oracle's literal fold, generation
/// included, after every step.
fn assert_cell(k: &Kernel, oracle: &Oracle, code: &str, step: u64) {
    let vid = limit_cell_vid(account_vid(k.book.book_id, code));
    let row = k.db.vertex(vid).expect("read").expect("limit cell exists");
    let cell = LimitCell::decode(&row).expect("decodes");
    let a = oracle.availability(code);
    assert_eq!(
        (
            Some(cell.debits_posted),
            Some(cell.credits_posted),
            Some(cell.debits_pending),
            Some(cell.credits_pending),
            u64::try_from(cell.generation).expect("non-negative"),
        ),
        (
            a.debits_posted.to_i128(),
            a.credits_posted.to_i128(),
            a.debits_pending.to_i128(),
            a.credits_pending.to_i128(),
            a.generation,
        ),
        "step {step}: limit cell of {code}"
    );
}

/// An amount near a boundary: exactly it, one over, strictly inside, or a
/// random size that may land anywhere.
fn near(rng: &mut Rng, edge: i128) -> i128 {
    match rng.below(5) {
        0 if edge > 0 => edge,
        1 => edge.max(0) + 1,
        2 if edge > 1 => 1 + rng.below(edge as u64 - 1) as i128,
        _ => 1 + rng.below(60_000) as i128,
    }
}

pub(super) fn kernel_and_oracle_agree_on_limited_accounts() {
    let (mut k, mut oracle, periods) = setup_with(LIMITED);
    let usd = k.book.units.lookup("USD").unwrap();
    open_period(&mut k, &mut oracle, &periods[2], 1);
    let dates = [
        DateDay::from_ymd(2026, 3, 2).unwrap(),
        DateDay::from_ymd(2026, 3, 10).unwrap(),
        DateDay::from_ymd(2026, 3, 20).unwrap(),
    ];
    let mut rng = Rng(0xA5A5_5A5A_0F0F_F0F0);
    let leg = |side: fa_reference::Side, account: &str, mantissa: i128| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: None,
        mantissa,
    };
    let dr = fa_reference::Side::Debit;
    let cr = fa_reference::Side::Credit;
    let mut refs: Vec<EntryRef> = Vec::new();
    let mut posted_intents: Vec<Intent> = Vec::new();
    let mut holds: Vec<usize> = Vec::new();
    let mut resolved: BTreeSet<usize> = BTreeSet::new();
    let mut reversed: BTreeSet<usize> = BTreeSet::new();
    let mut refused: BTreeMap<&'static str, u32> = BTreeMap::new();
    let (mut posted, mut recorded) = (0u32, 0u32);
    // Boundary evidence: an outflow of exactly the available amount posts,
    // one more is refused; likewise for inflows against a cap.
    let (mut exact_out, mut over_out, mut exact_in, mut over_in) = (0u32, 0u32, 0u32, 0u32);
    let mut posts_resolutions = 0u32;
    let mut voids = 0u32;
    let mut outflow_holds = 0u32;

    for step in 0..700u64 {
        let (cash_l, cash_u) = oracle_lu(&oracle, "1000", true);
        let (_, loan_u) = oracle_lu(&oracle, "2100", false);
        let cash_avail = cash_l; // lower bound 0
        let cash_room = 400_000 - cash_u;
        let loan_room = 150_000 - loan_u;
        let key = format!("l{step}").into_bytes();
        let plain = |legs: Vec<Leg>, key: Vec<u8>, date: DateDay| Intent {
            class: "Original".into(),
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
        let date = dates[rng.below(3) as usize];
        // (intent, boundary: Some((edge, amount, is_outflow)))
        let (intent, boundary) = match rng.below(20) {
            0..=2 => {
                // Fund cash from equity: an inflow against the cash cap.
                let a = near(&mut rng, cash_room);
                (
                    plain(vec![leg(dr, "1000", a), leg(cr, "3000", a)], key, date),
                    Some((cash_room, a, false)),
                )
            }
            3..=5 => {
                // Spend cash: an outflow against the floor.
                let a = near(&mut rng, cash_avail);
                (
                    plain(vec![leg(dr, "6000", a), leg(cr, "1000", a)], key, date),
                    Some((cash_avail, a, true)),
                )
            }
            6..=7 => {
                // Hold an outflow: it reserves against the floor.
                let a = near(&mut rng, cash_avail);
                let mut i = plain(vec![leg(dr, "6000", a), leg(cr, "1000", a)], key, date);
                i.class = "Pending".into();
                (i, Some((cash_avail, a, true)))
            }
            8 => {
                // Hold an inflow: it never finances, but counts against the cap.
                let a = near(&mut rng, cash_room);
                let mut i = plain(vec![leg(dr, "1000", a), leg(cr, "4000", a)], key, date);
                i.class = "Pending".into();
                (i, Some((cash_room, a, false)))
            }
            9..=10 => {
                // Draw on the facility: an inflow on both limited accounts.
                let a = near(&mut rng, loan_room.min(cash_room));
                (
                    plain(vec![leg(dr, "1000", a), leg(cr, "2100", a)], key, date),
                    None,
                )
            }
            11 => {
                // Repay: an outflow of cash, an improvement on the facility.
                let a = near(&mut rng, cash_avail);
                (
                    plain(vec![leg(dr, "2100", a), leg(cr, "1000", a)], key, date),
                    None,
                )
            }
            12..=14 if holds.iter().any(|h| !resolved.contains(h)) => {
                // Resolve an open hold: post part of it, or void it.
                let open: Vec<usize> = holds
                    .iter()
                    .copied()
                    .filter(|h| !resolved.contains(h))
                    .collect();
                let target = open[rng.below(open.len() as u64) as usize];
                let hold = oracle.entry(target).expect("hold").clone();
                let (legs, posts) = if rng.chance(55) {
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
                let mut i = plain(legs, key, date);
                i.class = "Resolution".into();
                i.resolves = Some(Resolve { target, posts });
                (i, None)
            }
            15 if !refs.is_empty() => {
                // Reverse a posted entry: reversing a funding is an outflow.
                let candidates: Vec<usize> = (0..refs.len())
                    .filter(|i| !reversed.contains(i))
                    .filter(|i| {
                        oracle.entry(*i).is_some_and(|e| {
                            matches!(e.class.as_str(), "Original" | "Reversal")
                                || (e.class == "Resolution" && !e.legs.is_empty())
                        })
                    })
                    .collect();
                if candidates.is_empty() {
                    continue;
                }
                let target = candidates[rng.below(candidates.len() as u64) as usize];
                let original = oracle.entry(target).expect("posted").clone();
                let mut i = plain(
                    original
                        .legs
                        .iter()
                        .map(|l| leg(l.side.flipped(), &l.account, l.mantissa))
                        .collect(),
                    key,
                    date,
                );
                i.class = "Reversal".into();
                i.reverses = Some(target);
                (i, None)
            }
            16 => {
                // Two legs on cash in one entry: judged on the net movement.
                let a = 1 + rng.below(40_000) as i128;
                let b = near(&mut rng, cash_avail + a);
                let (big, small) = if b >= a { (b, a) } else { (a, b) };
                let mut legs = vec![leg(dr, "1000", a), leg(cr, "1000", b)];
                legs.push(if b >= a {
                    leg(dr, "6000", big - small)
                } else {
                    leg(cr, "4000", big - small)
                });
                if big == small {
                    legs.pop();
                    legs.push(leg(dr, "6000", 1));
                    legs.push(leg(cr, "4000", 1));
                }
                (plain(legs, key, date), None)
            }
            17 if !posted_intents.is_empty() => {
                // An exact resubmission: the recorded outcome, never re-judged.
                let again = posted_intents[rng.below(posted_intents.len() as u64) as usize].clone();
                (again, None)
            }
            _ => {
                // Unlimited accounts only: never touches a cell.
                let a = 1 + rng.below(9_000) as i128;
                (
                    plain(vec![leg(dr, "6000", a), leg(cr, "4000", a)], key, date),
                    None,
                )
            }
        };

        let kernel = kernel_post(&mut k, &intent, usd, &refs);
        let model = oracle.post(&intent);
        match (&kernel, &model) {
            (Ok(Posted::Committed { entry_ref, .. }), Verdict::Posted { index, .. }) => {
                assert_eq!(*index, refs.len(), "step {step}: journal index");
                refs.push(*entry_ref);
                posted += 1;
                posted_intents.push(intent.clone());
                match intent.class.as_str() {
                    "Pending" => {
                        holds.push(*index);
                        if intent.legs[1].account == "1000" {
                            outflow_holds += 1;
                        }
                    }
                    "Resolution" => {
                        let r = intent.resolves.as_ref().expect("resolution");
                        resolved.insert(r.target);
                        if r.posts.is_some() {
                            posts_resolutions += 1;
                        } else {
                            voids += 1;
                        }
                    }
                    "Reversal" => {
                        reversed.insert(intent.reverses.expect("target"));
                    }
                    _ => {}
                }
                if let Some((edge, amount, out)) = boundary
                    && amount == edge
                {
                    if out {
                        exact_out += 1;
                    } else {
                        exact_in += 1;
                    }
                }
            }
            (Ok(Posted::AlreadyRecorded { entry_ref, .. }), Verdict::Recorded { index }) => {
                assert_eq!(*entry_ref, refs[*index], "step {step}: recorded handle");
                recorded += 1;
            }
            (Err(r), Verdict::Refused { code }) => {
                assert_eq!(r.code, *code, "step {step}: refusal for {intent:?}: {r}");
                *refused.entry(code).or_insert(0) += 1;
                if matches!(*code, "FA-REF-090" | "FA-REF-091") {
                    // A breach names the bound, the net, the reservations,
                    // and the fix.
                    assert!(
                        r.message.contains("bound") && r.message.contains("net"),
                        "{r}"
                    );
                    assert!(r.cite.contains("§5.4"), "{r}");
                    assert!(r.fix.contains("Resolution(Voids)"), "{r}");
                    assert_eq!(r.exit, exit::REFUSAL);
                }
                if let Some((edge, amount, out)) = boundary
                    && amount == edge.max(0) + 1
                {
                    if out && *code == "FA-REF-090" {
                        over_out += 1;
                    }
                    if !out && *code == "FA-REF-091" {
                        over_in += 1;
                    }
                }
            }
            _ => assert_eq!(
                format!("kernel {kernel:?}"),
                format!("oracle {model:?}"),
                "step {step}: disagreement on {intent:?}"
            ),
        }
        assert_cell(&k, &oracle, "1000", step);
        assert_cell(&k, &oracle, "2100", step);
        // The law is an invariant of every committed prefix here: both
        // accounts were born inside their bounds.
        let (l, u) = oracle_lu(&oracle, "1000", true);
        assert!(l >= 0 && u <= 400_000, "step {step}: cash L {l} U {u}");
        assert!(oracle_lu(&oracle, "2100", false).1 <= 150_000);
    }

    // Agreement is not vacuous: every outcome kind happened, and the
    // boundary was hit from both sides on both bounds.
    assert!(posted >= 120, "posted {posted}");
    assert!(recorded >= 3, "recorded {recorded}");
    assert!(outflow_holds >= 5, "outflow holds {outflow_holds}");
    assert!(
        posts_resolutions >= 5 && voids >= 5,
        "resolutions {posts_resolutions}/{voids}"
    );
    assert!(reversed.len() >= 5, "reversals {}", reversed.len());
    assert!(
        exact_out >= 3 && over_out >= 3,
        "outflow boundary {exact_out}/{over_out}"
    );
    assert!(
        exact_in >= 2 && over_in >= 2,
        "inflow boundary {exact_in}/{over_in}"
    );
    for must in ["FA-REF-090", "FA-REF-091"] {
        assert!(
            refused.get(must).is_some_and(|n| *n >= 5),
            "refusal {must} under-exercised: {refused:?}"
        );
    }

    // `fa verify availability` refolds both cells from the payloads.
    let verified = verify_availability(&k.db, &k.book, None).unwrap();
    assert!(verified.is_green(), "{verified:?}");
    assert_eq!(verified.accounts_checked, 2);
    for a in &verified.accounts {
        let model = oracle.availability_in(&a.code, a.period.as_deref());
        assert_eq!(a.cell.generation as u64, model.generation, "{}", a.code);
        assert_eq!(
            Some(a.cell.credits_pending),
            model.credits_pending.to_i128()
        );
    }

    // Race: a transaction that witnessed the cash cell loses to a post that
    // moved the cell first — first committer wins, never an overdraft by
    // interleaving. The racer is whichever move is admissible now: fund if
    // there is room under the cap, spend if anything is available, else
    // void an open hold (some hold must be open when U = cap and L = 0).
    let cash = account_vid(k.book.book_id, "1000");
    let cash_cell = limit_cell_vid(cash);
    let (l, u) = oracle_lu(&oracle, "1000", true);
    let base = Intent {
        class: "Original".into(),
        date: dates[0],
        discriminator: None,
        legs: vec![leg(dr, "1000", 1), leg(cr, "3000", 1)],
        key: b"race".to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    };
    let racer = if u < 400_000 {
        base.clone()
    } else if l >= 1 {
        Intent {
            legs: vec![leg(dr, "6000", 1), leg(cr, "1000", 1)],
            ..base.clone()
        }
    } else {
        let target = holds
            .iter()
            .copied()
            .find(|h| !resolved.contains(h))
            .expect("an open hold when cash is pinned at both bounds");
        Intent {
            class: "Resolution".into(),
            legs: Vec::new(),
            resolves: Some(Resolve {
                target,
                posts: None,
            }),
            ..base.clone()
        }
    };
    let ctx = k.ctx();
    let txn_cx = ctx.txn();
    // The slow transaction witnesses the cash cell; a control transaction
    // witnesses only the facility's cell, which the racer never moves.
    let mut slow = k.db.begin(&txn_cx).expect("begin the slow transaction");
    let witnessed = LimitCell::decode(
        &slow
            .vertex(&k.db, cash_cell)
            .expect("read")
            .expect("cash cell"),
    )
    .expect("decode");
    let mut control = k.db.begin(&txn_cx).expect("begin the control transaction");
    let loan_cell = limit_cell_vid(account_vid(k.book.book_id, "2100"));
    assert!(control.vertex(&k.db, loan_cell).expect("read").is_some());
    let won = kernel_post(&mut k, &racer, usd, &refs);
    assert!(matches!(won, Ok(Posted::Committed { .. })), "{won:?}");
    assert!(matches!(oracle.post(&racer), Verdict::Posted { .. }));
    refs.push(won.expect("committed").entry_ref());
    // Staging a move computed from the stale witness is refused outright:
    // the workspace's snapshot is behind the commit stream.
    let stale = LimitCell {
        credits_posted: witnessed.credits_posted + 1,
        generation: witnessed.generation + 1,
        ..witnessed
    };
    let mut batch = WriteBatch::new(fa_model::symbols::relation::HAS_LEG);
    witnessed
        .stage(&stale, cash_cell, &mut batch)
        .expect("stage the stale move");
    let staged = slow.write_ordered(&mut k.db, vec![batch.clone()]);
    assert!(
        matches!(staged, Err(fgdb::WriteTxnError::SnapshotAdvanced { .. })),
        "{staged:?}"
    );
    // Advancing the snapshot validates every observation: the witnessed
    // cash cell moved, so the slow transaction loses (first committer
    // wins), never re-reads its way into an overdraft.
    let refreshed = slow.refresh_snapshot(&k.db, &txn_cx);
    assert!(
        matches!(
            refreshed,
            Err(fgdb::WriteTxnError::Write(
                fgdb::WriteError::FirstCommitterWins { .. }
            ))
        ),
        "a stale availability witness must lose: {refreshed:?}"
    );
    slow.abort();
    // Positive control: the same refresh succeeds for a transaction whose
    // witness the racer did not touch, so the loss above is the cell's.
    let advanced = control.refresh_snapshot(&k.db, &txn_cx);
    assert!(advanced.is_ok(), "{advanced:?}");
    control.abort();
    assert_cell(&k, &oracle, "1000", 10_000);
    assert!(
        verify_availability(&k.db, &k.book, None)
            .unwrap()
            .is_green()
    );
    let fund = base;

    // Corruption negatives: a cell whose sums are wrong is drift to the
    // verifier; a cell without its generation is drift to the verifier and
    // corruption to the kernel, which then admits nothing on that account
    // (fail closed) while unlimited accounts still post.
    let ctx = k.ctx();
    let stored = LimitCell::decode(&k.db.vertex(cash_cell).unwrap().unwrap()).unwrap();
    let mut batch = WriteBatch::new(fa_model::symbols::relation::HAS_LEG);
    batch.set_vertex_property(
        cash_cell,
        fa_model::symbols::property::CREDITS_PENDING,
        Some(
            fa_journal::rows::mantissa_scalar("credits_pending", stored.credits_pending + 7)
                .unwrap(),
        ),
    );
    k.runtime
        .block_on(async { k.db.write(&ctx.commit(), batch).await })
        .expect("plant a drifted cell");
    let drifted = verify_availability(&k.db, &k.book, None).unwrap();
    assert!(!drifted.is_green());
    assert!(
        drifted.drift.iter().any(|d| d.code == "1000"
            && d.stored
                .is_some_and(|c| c.credits_pending == stored.credits_pending + 7)),
        "{drifted:?}"
    );
    let mut batch = WriteBatch::new(fa_model::symbols::relation::HAS_LEG);
    batch.set_vertex_property(cash_cell, fa_model::symbols::property::GENERATION, None);
    k.runtime
        .block_on(async { k.db.write(&ctx.commit(), batch).await })
        .expect("plant a cell without generation");
    let broken = verify_availability(&k.db, &k.book, None).unwrap();
    assert!(
        broken
            .drift
            .iter()
            .any(|d| d.code == "1000" && d.stored.is_none()),
        "{broken:?}"
    );
    let probe = Intent {
        key: b"after-corruption".to_vec(),
        ..fund.clone()
    };
    assert!(
        matches!(
            kernel_post_raw(&mut k, &probe, usd, &refs),
            Err(KernelError::Corrupt(_))
        ),
        "a post on a corrupt limited account fails closed"
    );
    let elsewhere = Intent {
        key: b"unlimited-after-corruption".to_vec(),
        legs: vec![leg(dr, "6000", 5), leg(cr, "4000", 5)],
        ..fund
    };
    assert!(matches!(
        kernel_post(&mut k, &elsewhere, usd, &refs),
        Ok(Posted::Committed { .. })
    ));
}

// ---------------------------------------------------------------------------
// Budget caps and balancing legs (plan §5.5; bead fa-rqe 2c)
// ---------------------------------------------------------------------------

/// Cash has a floor, the facility a cap on drawn principal, and expense 6100
/// a budget cap per period (6200 is budget-capped after its periods exist,
/// so its cells come from chart install rather than period creation).
pub(super) const BUDGETED: &[ChartRow] = &[
    (
        "1000",
        1,
        true,
        0,
        Some(BalanceLimit {
            lower: Some(0),
            upper: None,
            scope: LimitScope::Lifetime,
        }),
    ),
    (
        "2100",
        2,
        true,
        1,
        Some(BalanceLimit {
            lower: None,
            upper: Some(150_000),
            scope: LimitScope::Lifetime,
        }),
    ),
    (
        "6100",
        5,
        true,
        0,
        Some(BalanceLimit {
            lower: None,
            upper: Some(50_000),
            scope: LimitScope::Period,
        }),
    ),
    ("3000", 3, true, 1, None),
    ("4000", 4, true, 1, None),
    ("6000", 5, true, 0, None),
];

/// `(L, U)` of one cell on the oracle's literal fold (`period: None` is the
/// lifetime cell), in the account's normal-balance sign.
fn oracle_lu_in(
    oracle: &Oracle,
    code: &str,
    period: Option<&str>,
    debit_normal: bool,
) -> (i128, i128) {
    let a = oracle.availability_in(code, period);
    let v = |x: &Int| x.to_i128().expect("generated sums fit i128");
    let (dp, cp, dr, cr) = (
        v(&a.debits_posted),
        v(&a.credits_posted),
        v(&a.debits_pending),
        v(&a.credits_pending),
    );
    if debit_normal {
        (dp - cp - cr, dp - cp + dr)
    } else {
        (cp - dp - dr, cp - dp + cr)
    }
}

/// The kernel's stored cell (bound to its account and period) equals the
/// oracle's literal fold, generation included.
pub(super) fn assert_cell_in(
    k: &Kernel,
    oracle: &Oracle,
    code: &str,
    period: Option<&str>,
    step: u64,
) {
    let account = account_vid(k.book.book_id, code);
    let row =
        k.db.vertex(fa_journal::limit::cell_vid(account, period))
            .expect("read")
            .expect("limit cell exists");
    let cell = LimitCell::decode_bound(&row, account, period).expect("bound cell");
    let a = oracle.availability_in(code, period);
    assert_eq!(
        (
            Some(cell.debits_posted),
            Some(cell.credits_posted),
            Some(cell.debits_pending),
            Some(cell.credits_pending),
            u64::try_from(cell.generation).expect("non-negative"),
        ),
        (
            a.debits_posted.to_i128(),
            a.credits_posted.to_i128(),
            a.debits_pending.to_i128(),
            a.credits_pending.to_i128(),
            a.generation,
        ),
        "step {step}: cell of {code} in {period:?}"
    );
}

pub(super) fn kernel_and_oracle_agree_on_budget_caps_and_balancing() {
    let (mut k, mut oracle, periods) = setup_with(BUDGETED);
    let usd = k.book.units.lookup("USD").unwrap();
    for (n, p) in periods[1..4].iter().enumerate() {
        open_period(&mut k, &mut oracle, p, 1 + n as u64);
    }
    // 6200: budget-capped after its periods exist (chart-install cells).
    {
        let spec = AccountSpec {
            code: "6200".into(),
            name: "6200".into(),
            account_type: 5,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: Some(BalanceLimit {
                lower: None,
                upper: Some(20_000),
                scope: LimitScope::Period,
            }),
        };
        let ctx = k.ctx();
        let db = &mut k.db;
        let book = &k.book;
        let day = DateDay::from_ymd(2026, 1, 1).unwrap();
        let description =
            Erasable::seal(&"chart".to_string(), None, &book.seal_key, [5; 32], [6; 24]);
        k.runtime
            .block_on(async move {
                install_chart(
                    db,
                    &ctx,
                    book,
                    &[spec],
                    PRINCIPAL,
                    day,
                    b"6200",
                    description,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .expect("kernel")
            .expect("installs");
        oracle.add_account(Account {
            code: "6200".into(),
            is_leaf: true,
            unit: Some(usd.0),
        });
        oracle.set_limit(
            "6200",
            Limit {
                normal: fa_reference::Side::Debit,
                lower: None,
                upper: Some(20_000),
                per_period: true,
            },
        );
    }
    let dated = [
        (DateDay::from_ymd(2026, 2, 10).unwrap(), periods[1].clone()),
        (DateDay::from_ymd(2026, 3, 15).unwrap(), periods[2].clone()),
        (DateDay::from_ymd(2026, 4, 20).unwrap(), periods[3].clone()),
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
    let mut rng = Rng(0x0BAD_C0DE_5EED_1234);
    let mut refs: Vec<EntryRef> = Vec::new();
    let mut plain_posted: Vec<Intent> = Vec::new();
    // (request, balancing leg, journal index, moved)
    let mut balanced: Vec<(Intent, u16, usize, i128)> = Vec::new();
    let mut holds: Vec<usize> = Vec::new();
    let mut resolved: BTreeSet<usize> = BTreeSet::new();
    let mut reversed: BTreeSet<usize> = BTreeSet::new();
    let mut refused: BTreeMap<&'static str, u32> = BTreeMap::new();
    let (mut posted, mut recorded) = (0u32, 0u32);
    let (mut reduced, mut full) = (0u32, 0u32);
    let mut budget_exact = 0u32;
    let mut cross_period_posts = 0u32;
    // Planted negatives and identity probes: each fires once, at the first
    // step where its precondition holds.
    let mut needed: BTreeSet<&'static str> = [
        "shape-legs",
        "shape-unequal",
        "shape-account",
        "shape-leg",
        "shape-class",
        "retry-same",
        "retry-other-amount",
        "retry-other-leg",
        "retry-same-later",
        "cross-period",
    ]
    .into_iter()
    .collect();
    let (mut identity_recorded, mut identity_conflicts) = (0u32, 0u32);
    // The first reduced balancing post: the identity probes' subject.
    let mut probe: Option<(Intent, u16, usize, i128)> = None;

    for step in 0..640u64 {
        let key = format!("b{step}").into_bytes();
        let (date, period) = dated[rng.below(3) as usize].clone();
        let budget_room = |o: &Oracle, code: &str, cap: i128, p: &str| {
            cap - oracle_lu_in(o, code, Some(p), true).1
        };
        let (cash_avail, _) = oracle_lu_in(&oracle, "1000", None, true);
        let (_, loan_u) = oracle_lu_in(&oracle, "2100", None, false);
        let mut planted: Option<(Intent, Option<u16>)> = None;
        // Which identity probe this step is, if any (only planted probes count).
        let mut probe_tag: Option<&'static str> = None;
        if let Some(tag) = needed.iter().copied().find(|t| t.starts_with("shape-")) {
            let two = vec![leg(dr, "6000", 10), leg(cr, "1000", 10)];
            let (intent, l) = match tag {
                "shape-legs" => (
                    plain(
                        "Original",
                        vec![leg(dr, "6000", 10), leg(cr, "1000", 6), leg(cr, "3000", 4)],
                        key.clone(),
                        date,
                    ),
                    0,
                ),
                "shape-unequal" => (
                    plain(
                        "Original",
                        vec![leg(dr, "6000", 10), leg(cr, "1000", 9)],
                        key.clone(),
                        date,
                    ),
                    0,
                ),
                "shape-account" => (
                    plain(
                        "Original",
                        vec![leg(dr, "1000", 10), leg(cr, "1000", 10)],
                        key.clone(),
                        date,
                    ),
                    1,
                ),
                "shape-leg" => (plain("Original", two, key.clone(), date), 2),
                _ => (plain("Reversal", two, key.clone(), date), 0),
            };
            needed.remove(tag);
            planted = Some((intent, Some(l)));
        } else if let Some((request, l, _, _)) = probe.clone() {
            if needed.contains("retry-same") {
                needed.remove("retry-same");
                probe_tag = Some("retry-same");
                planted = Some((request, Some(l)));
            } else if needed.contains("retry-other-amount") {
                needed.remove("retry-other-amount");
                probe_tag = Some("retry-other-amount");
                let mut other = request.clone();
                for x in &mut other.legs {
                    x.mantissa -= 1;
                }
                planted = Some((other, Some(l)));
            } else if needed.contains("retry-other-leg") {
                needed.remove("retry-other-leg");
                probe_tag = Some("retry-other-leg");
                planted = Some((request, Some(1 - l)));
            } else if needed.contains("retry-same-later") && step > 300 {
                // Availability has moved on since; the recorded outcome holds.
                needed.remove("retry-same-later");
                probe_tag = Some("retry-same-later");
                planted = Some((request, Some(l)));
            }
        }
        if planted.is_none()
            && needed.contains("cross-period")
            && step % 7 == 0
            && let Some(h) = holds.iter().copied().find(|h| {
                !resolved.contains(h) && oracle.entry(*h).is_some_and(|e| e.period == periods[1])
            })
        {
            // A February encumbrance posted in April: releases February's
            // budget cell, charges April's (retried until April has room).
            let hold = oracle.entry(h).expect("hold").clone();
            let t = 1;
            let mut i = plain(
                "Resolution",
                hold.legs
                    .iter()
                    .map(|x| leg(x.side, &x.account, t))
                    .collect(),
                key.clone(),
                dated[2].0,
            );
            i.resolves = Some(Resolve {
                target: h,
                posts: Some(vec![0, 1]),
            });
            planted = Some((i, None));
        }
        let (intent, balancing) = if let Some(p) = planted {
            p
        } else {
            match rng.below(24) {
                0..=2 => {
                    let a = 1 + rng.below(80_000) as i128;
                    (
                        plain(
                            "Original",
                            vec![leg(dr, "1000", a), leg(cr, "3000", a)],
                            key,
                            date,
                        ),
                        None,
                    )
                }
                3..=5 => {
                    let edge = budget_room(&oracle, "6100", 50_000, &period);
                    let a = near(&mut rng, edge.min(cash_avail.max(1)));
                    (
                        plain(
                            "Original",
                            vec![leg(dr, "6100", a), leg(cr, "1000", a)],
                            key,
                            date,
                        ),
                        None,
                    )
                }
                6..=7 => {
                    let edge = budget_room(&oracle, "6100", 50_000, &period);
                    let a = near(&mut rng, edge);
                    (
                        plain(
                            "Pending",
                            vec![leg(dr, "6100", a), leg(cr, "3000", a)],
                            key,
                            date,
                        ),
                        None,
                    )
                }
                8..=10 if holds.iter().any(|h| !resolved.contains(h)) => {
                    let open: Vec<usize> = holds
                        .iter()
                        .copied()
                        .filter(|h| !resolved.contains(h))
                        .collect();
                    let target = open[rng.below(open.len() as u64) as usize];
                    let hold = oracle.entry(target).expect("hold").clone();
                    let (legs, posts) = if rng.chance(60) {
                        let t = 1 + rng.below(hold.legs[0].mantissa as u64) as i128;
                        (
                            hold.legs
                                .iter()
                                .map(|x| leg(x.side, &x.account, t))
                                .collect(),
                            Some(vec![0u16, 1]),
                        )
                    } else {
                        (Vec::new(), None)
                    };
                    let mut i = plain("Resolution", legs, key, date);
                    i.resolves = Some(Resolve { target, posts });
                    (i, None)
                }
                11..=14 => {
                    // Balancing budget spend: the budget leg balances. Mostly
                    // over the room (moves the room), sometimes within it
                    // (moves the whole request).
                    let edge = budget_room(&oracle, "6100", 50_000, &period);
                    let r = if rng.chance(30) && edge > 1 {
                        1 + rng.below(edge as u64) as i128
                    } else {
                        edge.max(0) + 1 + rng.below(30_000) as i128
                    };
                    (
                        plain(
                            "Original",
                            vec![leg(dr, "6100", r), leg(cr, "1000", r)],
                            key,
                            date,
                        ),
                        Some(0),
                    )
                }
                15..=16 => {
                    // Balancing cash spend: the cash leg balances.
                    let r = if rng.chance(30) && cash_avail > 1 {
                        1 + rng.below(cash_avail as u64) as i128
                    } else {
                        cash_avail.max(0) + 1 + rng.below(20_000) as i128
                    };
                    (
                        plain(
                            "Original",
                            vec![leg(dr, "6000", r), leg(cr, "1000", r)],
                            key,
                            date,
                        ),
                        Some(1),
                    )
                }
                17 => {
                    // Balancing draw on the facility (credit-normal, capped).
                    let r = (150_000 - loan_u).max(0) + rng.below(20_000) as i128 + 1;
                    (
                        plain(
                            "Original",
                            vec![leg(dr, "1000", r), leg(cr, "2100", r)],
                            key,
                            date,
                        ),
                        Some(1),
                    )
                }
                18 => {
                    // Balancing encumbrance on 6200: reserve up to its room.
                    let edge = budget_room(&oracle, "6200", 20_000, &period);
                    let r = edge.max(0) + 1 + rng.below(10_000) as i128;
                    (
                        plain(
                            "Pending",
                            vec![leg(dr, "6200", r), leg(cr, "3000", r)],
                            key,
                            date,
                        ),
                        Some(0),
                    )
                }
                19 if !refs.is_empty() => {
                    let candidates: Vec<usize> = (0..refs.len())
                        .filter(|i| !reversed.contains(i))
                        .filter(|i| {
                            oracle.entry(*i).is_some_and(|e| {
                                matches!(e.class.as_str(), "Original" | "Reversal")
                                    || (e.class == "Resolution" && !e.legs.is_empty())
                            })
                        })
                        .collect();
                    if candidates.is_empty() {
                        continue;
                    }
                    let target = candidates[rng.below(candidates.len() as u64) as usize];
                    let original = oracle.entry(target).expect("posted").clone();
                    let mut i = plain(
                        "Reversal",
                        original
                            .legs
                            .iter()
                            .map(|x| leg(x.side.flipped(), &x.account, x.mantissa))
                            .collect(),
                        key,
                        date,
                    );
                    i.reverses = Some(target);
                    (i, None)
                }
                20 if !plain_posted.is_empty() || !balanced.is_empty() => {
                    if !balanced.is_empty() && rng.chance(50) {
                        let (r, l, _, _) =
                            balanced[rng.below(balanced.len() as u64) as usize].clone();
                        (r, Some(l))
                    } else if !plain_posted.is_empty() {
                        (
                            plain_posted[rng.below(plain_posted.len() as u64) as usize].clone(),
                            None,
                        )
                    } else {
                        continue;
                    }
                }
                21 => {
                    // Two legs on the budgeted account in one entry.
                    let a = 1 + rng.below(20_000) as i128;
                    let b = 1 + rng.below(20_000) as i128;
                    let mut legs = vec![leg(dr, "6100", a), leg(cr, "6100", b)];
                    if a > b {
                        legs.push(leg(cr, "3000", a - b));
                    } else if b > a {
                        legs.push(leg(dr, "6000", b - a));
                    } else {
                        legs.push(leg(dr, "6000", 1));
                        legs.push(leg(cr, "3000", 1));
                    }
                    (plain("Original", legs, key, date), None)
                }
                _ => {
                    let a = 1 + rng.below(9_000) as i128;
                    (
                        plain(
                            "Original",
                            vec![leg(dr, "6000", a), leg(cr, "4000", a)],
                            key,
                            date,
                        ),
                        None,
                    )
                }
            }
        };
        let budget_edge = (intent.legs.len() == 2
            && intent.legs[0].account == "6100"
            && intent.resolves.is_none()
            && balancing.is_none())
        .then(|| budget_room(&oracle, "6100", 50_000, &period));
        let is_cross_period = intent.resolves.as_ref().is_some_and(|r| {
            r.posts.is_some()
                && oracle
                    .entry(r.target)
                    .is_some_and(|h| h.period == periods[1] && intent.date == dated[2].0)
        });

        match balancing {
            None => {
                let kernel = kernel_post(&mut k, &intent, usd, &refs);
                let model = oracle.post(&intent);
                match (&kernel, &model) {
                    (Ok(Posted::Committed { entry_ref, .. }), Verdict::Posted { index, .. }) => {
                        assert_eq!(*index, refs.len(), "step {step}: journal index");
                        refs.push(*entry_ref);
                        posted += 1;
                        plain_posted.push(intent.clone());
                        match intent.class.as_str() {
                            "Pending" => holds.push(*index),
                            "Resolution" => {
                                resolved.insert(intent.resolves.as_ref().expect("r").target);
                                if is_cross_period {
                                    cross_period_posts += 1;
                                    needed.remove("cross-period");
                                }
                            }
                            "Reversal" => {
                                reversed.insert(intent.reverses.expect("target"));
                            }
                            _ => {}
                        }
                        if budget_edge
                            .is_some_and(|e| intent.legs.first().is_some_and(|l| l.mantissa == e))
                        {
                            budget_exact += 1;
                        }
                    }
                    (
                        Ok(Posted::AlreadyRecorded { entry_ref, .. }),
                        Verdict::Recorded { index },
                    ) => {
                        assert_eq!(*entry_ref, refs[*index], "step {step}: recorded handle");
                        recorded += 1;
                    }
                    (Err(r), Verdict::Refused { code }) => {
                        assert_eq!(r.code, *code, "step {step}: refusal for {intent:?}: {r}");
                        *refused.entry(code).or_insert(0) += 1;
                    }
                    _ => assert_eq!(
                        format!("kernel {kernel:?}"),
                        format!("oracle {model:?}"),
                        "step {step}: disagreement on {intent:?}"
                    ),
                }
            }
            Some(l) => {
                let kernel = kernel_post_balancing(&mut k, &intent, usd, &refs, l);
                let model = oracle.post_balancing(&intent, l);
                let requested = intent.legs[0].mantissa;
                match (&kernel, &model) {
                    (
                        Ok(Balanced {
                            posted: Posted::Committed { entry_ref, .. },
                            requested: kr,
                            moved,
                        }),
                        Verdict::Posted { index, .. },
                    ) => {
                        assert_eq!(*index, refs.len(), "step {step}: journal index");
                        let model_moved =
                            oracle.entry(*index).expect("entry").legs[usize::from(l)].mantissa;
                        assert_eq!(
                            (*kr, *moved),
                            (requested, model_moved),
                            "step {step}: moved"
                        );
                        assert!(*moved > 0 && *moved <= requested);
                        refs.push(*entry_ref);
                        posted += 1;
                        if *moved < requested {
                            reduced += 1;
                            if probe.is_none() {
                                probe = Some((intent.clone(), l, *index, *moved));
                            }
                        } else {
                            full += 1;
                        }
                        if intent.class == "Pending" {
                            holds.push(*index);
                        }
                        balanced.push((intent.clone(), l, *index, *moved));
                    }
                    (
                        Ok(Balanced {
                            posted: Posted::AlreadyRecorded { entry_ref, .. },
                            moved,
                            ..
                        }),
                        Verdict::Recorded { index },
                    ) => {
                        assert_eq!(*entry_ref, refs[*index], "step {step}: recorded handle");
                        let model_moved =
                            oracle.entry(*index).expect("entry").legs[usize::from(l)].mantissa;
                        assert_eq!(*moved, model_moved, "step {step}: recorded moved");
                        recorded += 1;
                        if matches!(probe_tag, Some("retry-same" | "retry-same-later")) {
                            assert!(
                                probe.as_ref().is_some_and(|(r, pl, pi, pm)| {
                                    r == &intent && *pl == l && *pi == *index && *pm == *moved
                                }),
                                "step {step}: the probe replays its recorded outcome"
                            );
                            identity_recorded += 1;
                        }
                    }
                    (Err(r), Verdict::Refused { code }) => {
                        assert_eq!(
                            r.code, *code,
                            "step {step}: balancing refusal for {intent:?}: {r}"
                        );
                        *refused.entry(code).or_insert(0) += 1;
                        if matches!(probe_tag, Some("retry-other-amount" | "retry-other-leg")) {
                            assert_eq!(
                                *code, "FA-REF-032",
                                "step {step}: a changed request conflicts"
                            );
                            identity_conflicts += 1;
                        }
                    }
                    _ => assert_eq!(
                        format!("kernel {kernel:?}"),
                        format!("oracle {model:?}"),
                        "step {step}: balancing disagreement on {intent:?} leg {l}"
                    ),
                }
            }
        }
        assert_cell_in(&k, &oracle, "1000", None, step);
        assert_cell_in(&k, &oracle, "2100", None, step);
        for p in &periods {
            assert_cell_in(&k, &oracle, "6100", Some(p), step);
            assert_cell_in(&k, &oracle, "6200", Some(p), step);
            // Budget caps hold in every period cell at every prefix.
            assert!(oracle_lu_in(&oracle, "6100", Some(p), true).1 <= 50_000);
            assert!(oracle_lu_in(&oracle, "6200", Some(p), true).1 <= 20_000);
        }
    }

    // Agreement is not vacuous.
    assert!(posted >= 150, "posted {posted}");
    assert!(recorded >= 3, "recorded {recorded}");
    assert!(
        reduced >= 8 && full >= 3,
        "balancing reduced/full {reduced}/{full}"
    );
    assert!(budget_exact >= 2, "budget boundary posts {budget_exact}");
    assert!(
        cross_period_posts >= 1,
        "cross-period encumbrance posts {cross_period_posts}"
    );
    assert!(needed.is_empty(), "planted probes never fired: {needed:?}");
    assert_eq!(
        (identity_recorded, identity_conflicts),
        (2, 2),
        "identity: same request recorded (now and later), other amount/leg conflict"
    );
    assert!(
        refused.get("FA-REF-093").is_some_and(|n| *n >= 5),
        "{refused:?}"
    );
    assert!(
        refused.get("FA-REF-091").is_some_and(|n| *n >= 5),
        "{refused:?}"
    );
    assert!(
        refused.get("FA-REF-090").is_some_and(|n| *n >= 2),
        "{refused:?}"
    );

    // `fa verify availability` refolds every expected cell.
    let all_periods = k.book.calendar.periods_for_year(2026).unwrap().len();
    let verified = verify_availability(&k.db, &k.book, None).unwrap();
    assert!(verified.is_green(), "{verified:?}");
    assert_eq!(verified.accounts_checked, 4);
    assert_eq!(verified.cells_checked, 2 + 2 * all_periods);
    for a in &verified.accounts {
        let model = oracle.availability_in(&a.code, a.period.as_deref());
        assert_eq!(
            a.cell.generation as u64, model.generation,
            "{} {:?}",
            a.code, a.period
        );
        assert_eq!(Some(a.cell.debits_posted), model.debits_posted.to_i128());
        assert_eq!(Some(a.cell.debits_pending), model.debits_pending.to_i128());
    }

    // Corruption negative: rebind March's 6100 cell to February. Verify
    // names the period binding; the kernel refuses every post on 6100 dated
    // in March (fail closed) while April still posts.
    let budget = account_vid(k.book.book_id, "6100");
    let march_cell = fa_journal::limit::period_cell_vid(budget, &periods[2]);
    {
        let ctx = k.ctx();
        let mut batch = WriteBatch::new(fa_model::symbols::relation::HAS_LEG);
        batch.set_vertex_property(
            march_cell,
            fa_model::symbols::property::EFFECTIVE_PERIOD,
            Some(fgdb_types::CanonicalScalar::ucs_basic_text(&periods[1]).unwrap()),
        );
        k.runtime
            .block_on(async { k.db.write(&ctx.commit(), batch).await })
            .expect("plant a rebound period cell");
    }
    let rebound = verify_availability(&k.db, &k.book, None).unwrap();
    assert!(
        rebound.drift.iter().any(|d| d.code == "6100"
            && d.period.as_deref() == Some(periods[2].as_str())
            && d.stored_period.as_deref() == Some(periods[1].as_str())),
        "{rebound:?}"
    );
    let credit_back = |key: &[u8], date: DateDay| Intent {
        class: "Original".into(),
        date,
        discriminator: None,
        legs: vec![
            Leg {
                side: fa_reference::Side::Debit,
                account: "1000".into(),
                unit: usd.0,
                entity: None,
                mantissa: 1,
            },
            Leg {
                side: fa_reference::Side::Credit,
                account: "6100".into(),
                unit: usd.0,
                entity: None,
                mantissa: 1,
            },
        ],
        key: key.to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    };
    assert!(matches!(
        kernel_post_raw(
            &mut k,
            &credit_back(b"march-after-rebind", dated[1].0),
            usd,
            &refs
        ),
        Err(KernelError::Corrupt(_))
    ));
    assert!(matches!(
        kernel_post(
            &mut k,
            &credit_back(b"april-after-rebind", dated[2].0),
            usd,
            &refs
        ),
        Ok(Posted::Committed { .. })
    ));
}

/// fa-r8zg.26 (#55514): verify_availability stays 100% green across:
/// 1. Closed P03 behind Open P02 (reopen P03 and post under its preserved bound);
/// 2. Clear a limit, post entries while unlimited, then set it again;
/// 3. Tampering a pinned bound property on a LimitCell is caught as drift!
#[test]
fn verify_availability_zero_drift_across_closed_later_period_and_clear_post_set() {
    use fa_journal::limit::{
        AccountLimitChangeRequest, AccountLimitChangeSpec, BalanceLimit, CellLimitState,
        LimitScope, limit_change_digest, limit_change_proposal, record_account_limit_change,
    };
    use fa_model::{
        AccountType, EntryClass, EntryOrigin, EntryPayload, Erasable, Id128, LegPayload, Oid,
        SealKey, SymbolTable, account_vid,
    };
    use fa_money::{Amount, Side, UnitRegistry};
    use fa_policy::Capability;
    use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
    use fgdb::DatabaseKeys;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    let runtime = asupersync::runtime::RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    let ctx = fgdb_types::context::PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new([81; 32], DatabaseSecurityNamespaceId([82; 32]), [83; 32]);
    let mut db = runtime
        .block_on(fgdb::Database::open_memory(&ctx.commit(), keys))
        .unwrap();
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let book_id = Id128([84; 16]);
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let spec = fa_journal::genesis::BookSpec {
        book_id,
        name: "Account Limit Availability Verification".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    let symbols = SymbolTable::compiled();
    runtime
        .block_on(fa_journal::genesis::create_book(
            &mut db, &ctx, &spec, &units, &symbols,
        ))
        .unwrap();
    let book = fa_journal::genesis::BookContext {
        book_id,
        calendar,
        units,
        seal_key: SealKey([85; 32]),
        symbols,
    };
    let author = VId(701);
    let approver = VId(702);
    let cap_author = Capability::embedded(
        author,
        &[
            "read",
            "post",
            "post_closed",
            "schema_change",
            "close",
            "reopen",
        ],
    )
    .unwrap();
    let cap_approver = Capability::embedded(approver, &["approve"]).unwrap();
    let seal =
        |s: &str, n: u8| Erasable::seal(&s.to_string(), None, &book.seal_key, [n; 32], [n; 24]);
    let day0 = DateDay::from_ymd(2026, 1, 1).unwrap();

    let life_cap = BalanceLimit {
        lower: Some(0),
        upper: Some(100_000),
        scope: LimitScope::Lifetime,
    };
    let chart = vec![
        fa_journal::genesis::AccountSpec {
            code: "1000".into(),
            name: "Cash".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: fa_journal::genesis::UnitPolicy::Single(usd),
            parent_code: None,
            limit: Some(life_cap),
        },
        fa_journal::genesis::AccountSpec {
            code: "4000".into(),
            name: "Revenue".into(),
            account_type: AccountType::REVENUE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: fa_journal::genesis::UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        fa_journal::genesis::AccountSpec {
            code: "5100".into(),
            name: "Travel".into(),
            account_type: AccountType::EXPENSE.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: fa_journal::genesis::UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ];
    runtime
        .block_on(fa_journal::genesis::install_chart(
            &mut db,
            &ctx,
            &book,
            &chart,
            author,
            day0,
            b"av-chart",
            seal("chart", 1),
            &cap_author,
        ))
        .unwrap()
        .unwrap();
    runtime
        .block_on(fa_journal::period_creation::create_periods(
            &mut db,
            &ctx,
            &book,
            2026,
            author,
            seal("periods", 2),
            &cap_author,
        ))
        .unwrap()
        .unwrap();
    for p in ["FY2026-P01", "FY2026-P02", "FY2026-P03"] {
        runtime
            .block_on(fa_journal::period::transition_period(
                &mut db,
                &ctx,
                &book,
                p,
                PeriodTransition::Open,
                author,
                1,
                format!("open:{p}").as_bytes(),
                seal("open", 3),
                &cap_author,
                &[],
            ))
            .unwrap()
            .unwrap();
    }
    let doc = fa_journal::evidence::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: author,
        bytes: b"av-limit-doc".to_vec(),
    };
    runtime
        .block_on(fa_journal::evidence::add_document(
            &mut db, &ctx, &book, &doc,
        ))
        .unwrap()
        .unwrap();
    let doc_ref = doc.evidence_ref(1);

    let cash = account_vid(book_id, "1000");
    let rev = account_vid(book_id, "4000");
    let travel = account_vid(book_id, "5100");

    let post_pair = |db: &mut fgdb::Database<_>,
                     debit: VId,
                     credit: VId,
                     amt: i128,
                     d: DateDay,
                     key: &[u8],
                     n: u8| {
        let legs = vec![
            LegPayload::simple(Side::Debit, debit, Amount::new(usd, amt)),
            LegPayload::simple(Side::Credit, credit, Amount::new(usd, amt)),
        ];
        let prop = EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: d,
            document_date: Some(d),
            description: seal("post", n),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([n; 32]),
                intent_kind: 1,
            },
            principal_ref: author,
            session_ref: None,
            evidence: vec![doc_ref],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        runtime
            .block_on(fa_journal::post::post(
                db,
                &ctx,
                &book,
                fa_journal::post::PostRequest {
                    proposal: prop,
                    approvals: Vec::new(),
                    capability: cap_author.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap();
    };

    let apply_limit =
        |db: &mut fgdb::Database<_>, spec: AccountLimitChangeSpec, key: &[u8], n: u8| {
            let prop =
                limit_change_proposal(&book, &spec, author, key, vec![doc_ref], seal("lim", n))
                    .unwrap();
            let digest = limit_change_digest(&prop).unwrap();
            let appr = runtime
                .block_on(crate::harness::signed_approval::approve(
                    db,
                    &ctx,
                    &book,
                    fa_journal::policy::ApprovalRequest {
                        capability: cap_approver.clone(),
                        approved_proposal_digest: digest,
                        role: 1,
                    },
                    None,
                ))
                .unwrap()
                .unwrap()
                .approval();
            runtime
                .block_on(record_account_limit_change(
                    db,
                    &ctx,
                    &book,
                    AccountLimitChangeRequest {
                        spec,
                        principal: author,
                        key,
                        description: seal("lim", n),
                        evidence: vec![doc_ref],
                        approvals: vec![appr],
                        capability: cap_author.clone(),
                    },
                ))
                .unwrap()
                .unwrap()
        };

    // Scenario A (ProudPond #55514 item 2): g=2 posts -> clear -> n=3 posts -> set again!
    let jan10 = DateDay::from_ymd(2026, 1, 10).unwrap();
    post_pair(&mut db, cash, rev, 10_000, jan10, b"cps:1", 10);
    post_pair(&mut db, cash, rev, 10_000, jan10, b"cps:2", 11);
    apply_limit(
        &mut db,
        AccountLimitChangeSpec {
            account: cash,
            old_limit: Some(life_cap),
            new_limit: None,
            effective_from_period: None,
            allow_existing_breach: false,
            reason: "temporarily clear cash limit".into(),
        },
        b"cps:clear",
        12,
    );
    post_pair(&mut db, cash, rev, 5_000, jan10, b"cps:3", 13);
    post_pair(&mut db, cash, rev, 5_000, jan10, b"cps:4", 14);
    post_pair(&mut db, cash, rev, 5_000, jan10, b"cps:5", 15);
    apply_limit(
        &mut db,
        AccountLimitChangeSpec {
            account: cash,
            old_limit: None,
            new_limit: Some(life_cap),
            effective_from_period: None,
            allow_existing_breach: false,
            reason: "re-attach cash limit after unlimited posts".into(),
        },
        b"cps:reattach",
        16,
    );
    let v_after_cps = verify_availability(&db, &book, None).unwrap();
    assert!(
        v_after_cps.is_green(),
        "clear -> post -> set again must have ZERO availability drift: {:?}",
        v_after_cps.drift
    );

    // Scenario B (ProudPond #55514 item 1 + 7): Close P03 behind open P02, attach Period cap
    // from P02, then raise cap from P04, reopen P03 and post -> ZERO drift & accurate limits!
    for tr in [PeriodTransition::SoftClose, PeriodTransition::Close] {
        runtime
            .block_on(fa_journal::period::transition_period(
                &mut db,
                &ctx,
                &book,
                "FY2026-P03",
                tr,
                author,
                1,
                format!("close-p03:{tr:?}").as_bytes(),
                seal("close p03", 20),
                &cap_author,
                &[],
            ))
            .unwrap()
            .unwrap();
    }
    let lim_p = BalanceLimit {
        lower: None,
        upper: Some(20_000),
        scope: LimitScope::Period,
    };
    apply_limit(
        &mut db,
        AccountLimitChangeSpec {
            account: travel,
            old_limit: None,
            new_limit: Some(lim_p),
            effective_from_period: Some("FY2026-P02".into()),
            allow_existing_breach: false,
            reason: "cap travel from P02 while P03 closed".into(),
        },
        b"p03:set-from-p02",
        21,
    );
    // Post an approved Adjusting entry of $350 (> P02's $200 cap) directly into
    // Closed P03: P03 stayed Unbounded when the P02 cap was attached, so the
    // entry commits cleanly and availability verification stays green.
    let mar15 = DateDay::from_ymd(2026, 3, 15).unwrap();
    let p03_legs = vec![
        LegPayload::simple(Side::Debit, travel, Amount::new(usd, 35_000)),
        LegPayload::simple(Side::Credit, rev, Amount::new(usd, 35_000)),
    ];
    let p03_prop = EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ADJUSTING,
        effective_date: mar15,
        document_date: Some(mar15),
        description: seal("closed p03 adjusting post", 23),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&p03_legs).unwrap(),
        legs: p03_legs,
        control: None,
        base_totals: None,
        idempotency_key: b"p03:post-350".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([23; 32]),
            intent_kind: 1,
        },
        principal_ref: author,
        session_ref: None,
        evidence: vec![doc_ref],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let p03_digest = p03_prop.proposal_digest().unwrap();
    let p03_appr = runtime
        .block_on(crate::harness::signed_approval::approve(
            &mut db,
            &ctx,
            &book,
            fa_journal::policy::ApprovalRequest {
                capability: cap_approver.clone(),
                approved_proposal_digest: p03_digest,
                role: 1,
            },
            None,
        ))
        .unwrap()
        .unwrap()
        .approval();
    runtime
        .block_on(fa_journal::post::post(
            &mut db,
            &ctx,
            &book,
            fa_journal::post::PostRequest {
                proposal: p03_prop,
                approvals: vec![p03_appr],
                capability: cap_author.clone(),
                plan_certificate: None,
            },
        ))
        .unwrap()
        .unwrap();

    let v_after_reopen = verify_availability(&db, &book, None).unwrap();
    assert!(
        v_after_reopen.is_green(),
        "closed P03 behind open P02 with approved adjusting post must have ZERO drift: {:?}",
        v_after_reopen.drift
    );
    let p03_row = v_after_reopen
        .accounts
        .iter()
        .find(|a| a.code == "5100" && a.period.as_deref() == Some("FY2026-P03"))
        .expect("P03 row");
    assert_eq!(p03_row.limit_state, CellLimitState::Unbounded);
    assert_eq!(
        p03_row.limit.upper, None,
        "unbounded P03 must not report P02's cap"
    );

    // Now raise travel cap from P02 -> P02 gets new cap, while P03 stays Unbounded and P01 stays Unbounded!
    // Also pin P02 by raising again from P04, then tamper P02's pinned UPPER_BOUND and prove drift is caught!
    let lim_p2 = BalanceLimit {
        lower: None,
        upper: Some(40_000),
        scope: LimitScope::Period,
    };
    apply_limit(
        &mut db,
        AccountLimitChangeSpec {
            account: travel,
            old_limit: Some(lim_p),
            new_limit: Some(lim_p2),
            effective_from_period: Some("FY2026-P04".into()),
            allow_existing_breach: false,
            reason: "raise travel cap to 400 USD from P04".into(),
        },
        b"p04:raise",
        24,
    );
    let v_pinned = verify_availability(&db, &book, None).unwrap();
    assert!(v_pinned.is_green(), "{:?}", v_pinned.drift);
    let p02_row = v_pinned
        .accounts
        .iter()
        .find(|a| a.code == "5100" && a.period.as_deref() == Some("FY2026-P02"))
        .expect("P02 row");
    assert_eq!(p02_row.limit_state, CellLimitState::Pinned(lim_p));
    assert_eq!(p02_row.limit, lim_p);

    // Closing P02 now, declaring a new year and changing the cap once more
    // date every one of those rows after an earlier change. The periods keep
    // the cap each change found: P02 the first one, the new year's P01 the
    // one in force when the year was declared.
    for tr in [PeriodTransition::SoftClose, PeriodTransition::Close] {
        runtime
            .block_on(fa_journal::period::transition_period(
                &mut db,
                &ctx,
                &book,
                "FY2026-P02",
                tr,
                author,
                1,
                format!("close-p02:{tr:?}").as_bytes(),
                seal("close p02", 25),
                &cap_author,
                &[],
            ))
            .unwrap()
            .unwrap();
    }
    let v_closed = verify_availability(&db, &book, None).unwrap();
    assert!(v_closed.is_green(), "{:?}", v_closed.drift);
    runtime
        .block_on(fa_journal::period_creation::create_periods(
            &mut db,
            &ctx,
            &book,
            2027,
            author,
            seal("periods 2027", 26),
            &cap_author,
        ))
        .unwrap()
        .unwrap();
    apply_limit(
        &mut db,
        AccountLimitChangeSpec {
            account: travel,
            old_limit: Some(lim_p2),
            new_limit: Some(BalanceLimit {
                lower: None,
                upper: Some(60_000),
                scope: LimitScope::Period,
            }),
            effective_from_period: Some("FY2027-P02".into()),
            allow_existing_breach: false,
            reason: "raise travel cap to 600 USD from February 2027".into(),
        },
        b"2027:raise",
        27,
    );
    let v_later = verify_availability(&db, &book, None).unwrap();
    assert!(v_later.is_green(), "{:?}", v_later.drift);
    for (period, pinned) in [
        ("FY2026-P02", lim_p),
        ("FY2026-P04", lim_p2),
        ("FY2027-P01", lim_p2),
    ] {
        let row = v_later
            .accounts
            .iter()
            .find(|a| a.code == "5100" && a.period.as_deref() == Some(period))
            .expect("one row per period");
        assert_eq!(row.limit_state, CellLimitState::Pinned(pinned), "{period}");
    }

    // Tamper P02's pinned UPPER_BOUND from 20_000 to 99_999 -> verify_availability MUST catch drift!
    let p02_cell = fa_journal::limit::period_cell_vid(travel, "FY2026-P02");
    let mut tamper = WriteBatch::new(fa_model::symbols::relation::HAS_LEG);
    tamper.set_vertex_property(
        p02_cell,
        fa_model::symbols::property::UPPER_BOUND,
        Some(fgdb_types::CanonicalScalar::bytes(99_999i128.to_le_bytes().to_vec()).unwrap()),
    );
    runtime
        .block_on(db.write(&ctx.commit(), tamper))
        .expect("plant tampered pinned bound");
    let v_tampered = verify_availability(&db, &book, None).unwrap();
    assert!(
        v_tampered
            .drift
            .iter()
            .any(|d| d.code == "5100" && d.period.as_deref() == Some("FY2026-P02")),
        "verify_availability must catch tampered pinned bound on P02: {:?}",
        v_tampered.drift
    );
}
