//! Serial-equivalence race oracle and temporal stock/activity differential tests.

use super::*;

// ---- fa-2ihd: the serial-equivalence oracle ---------------------------------

/// One committed operation, decoded from the engine's journal.
#[derive(Debug)]
enum Decoded {
    /// A posting entry as the reference intent it records, and the period
    /// the engine journaled it in.
    Post(Box<Intent>, String),
    /// A period transition and the states it moved between.
    Transition(String, PeriodTransition, (PeriodState, PeriodState)),
}

/// The transition that moves a period from `from` to `to` (exactly one does).
fn transition_between(from: PeriodState, to: PeriodState) -> PeriodTransition {
    let moving: Vec<PeriodTransition> = [
        PeriodTransition::Open,
        PeriodTransition::SoftClose,
        PeriodTransition::Close,
        PeriodTransition::Lock,
        PeriodTransition::Reopen {
            to: PeriodState::Open,
        },
        PeriodTransition::Reopen {
            to: PeriodState::SoftClosed,
        },
    ]
    .into_iter()
    .filter(|t| fa_time::period::transition(from, *t) == Ok(to))
    .collect();
    assert_eq!(moving.len(), 1, "{from:?} -> {to:?}: {moving:?}");
    moving[0]
}

/// The engine's journal after `since`, decoded from the committed payloads
/// alone, in commit order. Only the capability a writer presented is not
/// journaled: `authority` holds the ops each committed key was posted under,
/// so the replay's period law sees the authority the admission saw.
fn decode_journal(
    k: &Kernel,
    since: CommitSeq,
    authority: &BTreeMap<Vec<u8>, Vec<String>>,
) -> Vec<(CommitSeq, Decoded)> {
    let head = k.db.frontier().unwrap();
    // Entry vertex -> its index in the replayed reference journal.
    let mut index: BTreeMap<VId, usize> = BTreeMap::new();
    let mut decoded = Vec::new();
    for (vid, entry, seq) in fa_registers::entries_at(&k.db, &k.book, head).unwrap() {
        if seq <= since {
            continue;
        }
        let p = &entry.proposal;
        match &p.control {
            Some(ControlPayload::PeriodTransition {
                period_ref,
                from,
                to,
                ..
            }) => {
                let moved = (
                    PeriodState::from_tag(*from).expect("state tag"),
                    PeriodState::from_tag(*to).expect("state tag"),
                );
                let t = transition_between(moved.0, moved.1);
                decoded.push((seq, Decoded::Transition(period_ref.code.clone(), t, moved)));
                continue;
            }
            // An approver registering its signing key moves no register, item
            // or period, and the reference models no principals.
            Some(ControlPayload::SchemaChange { kind, .. })
                if *kind == fa_journal::principal_key::SCHEMA_CHANGE_PRINCIPAL_KEY =>
            {
                assert!(p.legs.is_empty(), "serial replay: a key entry with legs");
                continue;
            }
            None | Some(ControlPayload::ReservationRelease) => {}
            Some(other) => panic!(
                "serial replay: no reference form for control {other:?} at {}",
                seq.0
            ),
        }
        let target = |r: &EntryRef| {
            *index.get(&r.vid).unwrap_or_else(|| {
                panic!(
                    "serial replay: entry {} cites {} ahead of its commit",
                    vid.0, r.vid.0
                )
            })
        };
        let mut legs = Vec::with_capacity(p.legs.len());
        let mut settles = Vec::new();
        for (ordinal, l) in p.legs.iter().enumerate() {
            assert!(
                l.dimension_set.is_empty(),
                "serial replay: a dimensioned leg"
            );
            legs.push(Leg {
                side: match l.side {
                    Side::Debit => fa_reference::Side::Debit,
                    Side::Credit => fa_reference::Side::Credit,
                },
                account: account_code(k, l.account_ref),
                unit: l.amount.unit.0,
                entity: None,
                mantissa: l.amount.mantissa,
            });
            settles.extend(l.settles.iter().map(|s| Settle {
                leg: ordinal,
                target: target(&s.target),
                ordinal: usize::from(s.ordinal),
                mantissa: s.amount.mantissa,
            }));
        }
        let reverses = match p.supersession.as_slice() {
            [] => None,
            [s] if s.kind == SupersessionKind::Reverses => Some((target(&s.target), s.reason_code)),
            other => panic!("serial replay: no reference form for supersession {other:?}"),
        };
        let resolves = p.pending.as_ref().and_then(|hold| {
            assert!(hold.timeout_ns.is_none(), "serial replay: a timed hold");
            hold.resolution_of.as_ref().map(|of| Resolve {
                target: target(of),
                posts: match &hold.disposition {
                    Some(Disposition::Posts { source_ordinals }) => Some(source_ordinals.clone()),
                    Some(Disposition::Voids) => None,
                    other => panic!("serial replay: no reference form for disposition {other:?}"),
                },
            })
        });
        let ops = authority
            .get(&p.idempotency_key)
            .cloned()
            .unwrap_or_else(|| {
                panic!(
                    "serial replay: no recorded authority for key {}",
                    String::from_utf8_lossy(&p.idempotency_key)
                )
            });
        let intent = Intent {
            class: p.class.name().expect("registered class").to_string(),
            date: p.effective_date,
            discriminator: p.effective_period.as_ref().map(|r| r.code.clone()),
            legs,
            key: p.idempotency_key.clone(),
            ops,
            approvals: entry.approvals.len(),
            reverses: reverses.map(|(t, _)| t),
            supersession_reason: reverses.map_or(1, |(_, reason)| reason),
            resolves,
            settles,
        };
        let period = fa_registers::entry_period(&k.book, &entry).unwrap();
        index.insert(vid, index.len());
        decoded.push((seq, Decoded::Post(Box::new(intent), period)));
    }
    decoded
}

/// The serial-equivalence oracle: the engine's committed journal, decoded
/// and replayed in CommitSeq order through a fresh reference (`genesis`, the
/// reference as the book was set up), re-admits every entry into the period
/// the engine journaled it in and every transition between the same states,
/// and reaches the lockstep reference's registers, open items and period
/// states. A history the engine admitted only through a stale witness has no
/// serial order the reference accepts. Returns the operations replayed.
pub(super) fn assert_serial_replay(
    k: &Kernel,
    genesis: &Oracle,
    since: CommitSeq,
    authority: &BTreeMap<Vec<u8>, Vec<String>>,
    lockstep: &Oracle,
    periods: &[String],
) -> usize {
    let decoded = decode_journal(k, since, authority);
    let mut replay = genesis.clone();
    for (seq, op) in &decoded {
        match op {
            Decoded::Post(intent, period) => match replay.post(intent) {
                Verdict::Posted { period: p, .. } => {
                    assert_eq!(&p, period, "serial replay at {}: period", seq.0)
                }
                other => panic!(
                    "serial replay at {}: the reference gives {other:?} for the committed {intent:?}",
                    seq.0
                ),
            },
            Decoded::Transition(code, t, moved) => assert_eq!(
                replay.transition(code, *t),
                Ok(*moved),
                "serial replay at {}: {code} {t:?}",
                seq.0
            ),
        }
    }
    assert_eq!(
        replay.journal_len(),
        lockstep.journal_len(),
        "serial replay: journal length"
    );
    for code in periods {
        assert_eq!(
            replay.fold(code),
            lockstep.fold(code),
            "serial replay: {code}"
        );
        assert_eq!(
            replay.pending_fold(code),
            lockstep.pending_fold(code),
            "serial replay: {code} pending"
        );
        assert_eq!(
            replay.period_state(code),
            lockstep.period_state(code),
            "serial replay: {code} state"
        );
    }
    assert_eq!(
        replay.open_items(),
        lockstep.open_items(),
        "serial replay: open items"
    );
    decoded.len()
}

/// One writer's operation in a race.
#[derive(Clone, Debug)]
enum RaceOp {
    Post(Intent),
    Transition(String, PeriodTransition),
}

/// A race operation staged at the race's prefix, not yet published.
enum Ready {
    Post(Box<PreparedPost>),
    Transition(Box<PreparedTransition>),
}

/// [`kernel_post`]'s preparation without its publication: the staged entry
/// and its read witnesses at the current prefix.
fn kernel_prepare_post(
    k: &mut Kernel,
    intent: &Intent,
    usd: UnitId,
    refs: &[EntryRef],
) -> Result<PostPreparation, Refusal> {
    let req = kernel_request(k, intent, usd, refs);
    let ctx = k.ctx();
    let db = &mut k.db;
    k.runtime
        .block_on(async { fa_journal::scratch::ensure_history(db, &ctx).await })
        .expect("kernel")
        .expect("retained history");
    prepare_post(&mut k.db, &ctx, &k.book, req).expect("kernel")
}

/// [`kernel_transition`]'s preparation without its publication.
fn kernel_prepare_transition(
    k: &mut Kernel,
    code: &str,
    t: PeriodTransition,
    step: u64,
    approvals: &[fa_model::ApprovalRef],
) -> Result<PreparedTransition, Refusal> {
    let key = format!("t-{step}");
    let description = period_description(k);
    let ctx = k.ctx();
    let db = &mut k.db;
    k.runtime
        .block_on(async { fa_journal::scratch::ensure_history(db, &ctx).await })
        .expect("kernel")
        .expect("retained history");
    prepare_transition(
        &mut k.db,
        &ctx,
        &k.book,
        code,
        t,
        PRINCIPAL,
        1,
        key.as_bytes(),
        description,
        &Capability::embedded(PRINCIPAL, &["close", "reopen", "post"]).expect("ops"),
        approvals,
    )
    .expect("kernel")
}

/// Reference-side bookkeeping for a race campaign: the kernel handle of each
/// posted entry (indexed like the reference journal), the ops each committed
/// key was posted under, and the targets writers contend for.
#[derive(Default)]
struct Ledger {
    refs: Vec<EntryRef>,
    authority: BTreeMap<Vec<u8>, Vec<String>>,
    invoices: Vec<usize>,
    holds: Vec<usize>,
    reversed: BTreeSet<usize>,
    resolved: BTreeSet<usize>,
    keys: u64,
}

impl Ledger {
    fn key(&mut self) -> Vec<u8> {
        self.keys += 1;
        format!("race-{}", self.keys).into_bytes()
    }

    /// Compare one post's verdicts in the two engines; true when it posted.
    fn agree(
        &mut self,
        what: &str,
        intent: &Intent,
        kernel: Result<Posted, Refusal>,
        model: Verdict,
    ) -> bool {
        match (kernel, model) {
            (
                Ok(Posted::Committed {
                    period, entry_ref, ..
                }),
                Verdict::Posted { period: p, index },
            ) => {
                assert_eq!(period, p, "{what}: period of {intent:?}");
                assert_eq!(index, self.refs.len(), "{what}: journal index");
                self.refs.push(entry_ref);
                self.authority
                    .insert(intent.key.clone(), intent.ops.clone());
                if intent.class == "Pending" {
                    self.holds.push(index);
                }
                if intent.settles.is_empty()
                    && intent.reverses.is_none()
                    && intent.legs.first().is_some_and(|l| l.account == "1200")
                {
                    self.invoices.push(index);
                }
                if let Some(t) = intent.reverses {
                    self.reversed.insert(t);
                }
                if let Some(r) = &intent.resolves {
                    self.resolved.insert(r.target);
                }
                true
            }
            (Ok(Posted::AlreadyRecorded { entry_ref, .. }), Verdict::Recorded { index }) => {
                assert_eq!(entry_ref, self.refs[index], "{what}: recorded handle");
                false
            }
            (Err(r), Verdict::Refused { code }) => {
                assert_eq!(r.code, code, "{what}: refusal of {intent:?}");
                false
            }
            (kernel, model) => {
                panic!("{what}: kernel {kernel:?}, reference {model:?} for {intent:?}")
            }
        }
    }
}

/// A receipt applying `amount` to invoice `target`'s receivable leg.
fn receipt_of(usd: UnitId, target: usize, amount: i128, date: DateDay, key: Vec<u8>) -> Intent {
    Intent {
        settles: vec![Settle {
            leg: 1,
            target,
            ordinal: 0,
            mantissa: amount,
        }],
        ..race_intent(
            "Original",
            date,
            two_legs(usd, "1000", "1200", amount),
            key,
            &["post"],
        )
    }
}

/// The races a campaign draws: two writers contending for one thing; two
/// that share only a cited document; and a control pair that shares nothing
/// but the book's unit (see `RaceCoverage::assert_minimums`).
const RACES: [&str; 8] = [
    "post-vs-transition",
    "double-reversal",
    "double-resolution",
    "receipt-pair",
    "same-key",
    "reversal-vs-receipt",
    "same-document",
    "disjoint",
];

/// Draw a race over the current book. A race whose target does not exist yet
/// becomes the disjoint pair.
fn draw_race(
    rng: &mut Rng,
    book: &mut Ledger,
    oracle: &Oracle,
    racing: &[String],
    days: &[DateDay; 3],
    usd: UnitId,
) -> (&'static str, [RaceOp; 2]) {
    let open = oracle.open_items();
    let live_invoices: Vec<(usize, i128)> = book
        .invoices
        .iter()
        .filter(|i| !book.reversed.contains(i))
        .filter_map(|i| {
            open.get(&(*i, 0))
                .map(|(original, applied, out)| (*i, original - out - applied))
        })
        .filter(|(_, left)| *left > 1)
        .collect();
    let unreversed: Vec<usize> = (0..book.refs.len())
        .filter(|i| !book.reversed.contains(i))
        .filter(|i| {
            oracle.entry(*i).is_some_and(|e| {
                matches!(e.class.as_str(), "Original" | "Adjusting")
                    && e.reverses.is_none()
                    && e.settles.is_empty()
            })
        })
        .collect();
    let unresolved: Vec<usize> = book
        .holds
        .iter()
        .copied()
        .filter(|h| !book.resolved.contains(h))
        .collect();
    // March or April: the periods that stay mostly Open.
    let day = |rng: &mut Rng| days[1 + rng.below(2) as usize];
    let amount = |rng: &mut Rng| 100 + rng.below(5_000) as i128;
    let race = RACES[rng.below(RACES.len() as u64) as usize];
    let ops = match race {
        "post-vs-transition" => {
            // February closes and locks; March and April soft-close and
            // reopen (Closed and Locked are absorbing without a case).
            let p = [0usize, 1, 1, 2, 2][rng.below(5) as usize];
            let code = &racing[p];
            let t = match (p, oracle.period_state(code)) {
                (_, Some(PeriodState::Open)) => PeriodTransition::SoftClose,
                (0, Some(PeriodState::SoftClosed)) if rng.chance(50) => PeriodTransition::Close,
                (_, Some(PeriodState::SoftClosed)) => PeriodTransition::Reopen {
                    to: PeriodState::Open,
                },
                (_, Some(PeriodState::Closed)) => PeriodTransition::Lock,
                // Locked: refused at preparation, in both engines.
                _ => PeriodTransition::SoftClose,
            };
            let granted: &[&str] = if rng.chance(50) {
                &["post"]
            } else {
                &["post", "post_closed"]
            };
            let class = if rng.chance(70) {
                "Original"
            } else {
                "Adjusting"
            };
            let legs = two_legs(usd, "6000", "1000", amount(rng));
            let post = race_intent(class, days[p], legs, book.key(), granted);
            Some([RaceOp::Post(post), RaceOp::Transition(code.clone(), t)])
        }
        "double-reversal" if !unreversed.is_empty() => {
            let target = unreversed[rng.below(unreversed.len() as u64) as usize];
            let a = reversal_of(oracle, target, day(rng), book.key());
            let b = reversal_of(oracle, target, day(rng), book.key());
            Some([RaceOp::Post(a), RaceOp::Post(b)])
        }
        "double-resolution" if !unresolved.is_empty() => {
            let target = unresolved[rng.below(unresolved.len() as u64) as usize];
            let a = resolution_of(oracle, target, false, day(rng), book.key());
            let b = resolution_of(oracle, target, rng.chance(50), day(rng), book.key());
            Some([RaceOp::Post(a), RaceOp::Post(b)])
        }
        "receipt-pair" if !live_invoices.is_empty() => {
            let (target, left) = live_invoices[rng.below(live_invoices.len() as u64) as usize];
            // Each fits; together they mostly over-apply.
            let a = 1 + rng.below(left as u64) as i128;
            let b = if rng.chance(70) {
                left - a + 1 + rng.below(a as u64) as i128
            } else {
                1 + rng.below((left - a).max(1) as u64) as i128
            };
            Some([
                RaceOp::Post(receipt_of(usd, target, a, day(rng), book.key())),
                RaceOp::Post(receipt_of(usd, target, b, day(rng), book.key())),
            ])
        }
        "same-key" => {
            // One key, two contents (dates): one writer's entry, the other's
            // idempotency conflict.
            let key = book.key();
            let legs = two_legs(usd, "6000", "1000", amount(rng));
            Some([
                RaceOp::Post(race_intent(
                    "Original",
                    days[1],
                    legs.clone(),
                    key.clone(),
                    &["post"],
                )),
                RaceOp::Post(race_intent("Original", days[2], legs, key, &["post"])),
            ])
        }
        "reversal-vs-receipt" if !live_invoices.is_empty() => {
            let (target, left) = live_invoices[rng.below(live_invoices.len() as u64) as usize];
            let paid = 1 + rng.below(left as u64) as i128;
            Some([
                RaceOp::Post(reversal_of(oracle, target, day(rng), book.key())),
                RaceOp::Post(receipt_of(usd, target, paid, day(rng), book.key())),
            ])
        }
        "same-document" => {
            // Disjoint accounts and periods, one cited document (the race
            // campaign gives this pair no second source).
            let plain = two_legs(usd, "6000", "1000", amount(rng));
            let invoice = two_legs(usd, "1200", "4000", amount(rng));
            Some([
                RaceOp::Post(race_intent(
                    "Original",
                    days[1],
                    plain,
                    book.key(),
                    &["post"],
                )),
                RaceOp::Post(race_intent(
                    "Original",
                    days[2],
                    invoice,
                    book.key(),
                    &["post"],
                )),
            ])
        }
        _ => None,
    };
    match ops {
        Some(ops) => (race, ops),
        None => {
            let plain = two_legs(usd, "6000", "1000", amount(rng));
            let invoice = two_legs(usd, "1200", "4000", amount(rng));
            (
                "disjoint",
                [
                    RaceOp::Post(race_intent(
                        "Original",
                        days[1],
                        plain,
                        book.key(),
                        &["post"],
                    )),
                    RaceOp::Post(race_intent(
                        "Original",
                        days[2],
                        invoice,
                        book.key(),
                        &["post"],
                    )),
                ],
            )
        }
    }
}

/// How one race came out.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RaceCount {
    pub(super) ran: u32,
    /// Both operations prepared at one prefix: two live writers to order.
    pub(super) contended: u32,
    pub(super) both_committed: u32,
    /// A prepared operation lost at commit with a conflict (exit 6).
    pub(super) conflicted: u32,
    /// A conflict's loser, retried on the current book, was admitted.
    pub(super) retried_in: u32,
}

/// Race two operations: both are prepared at one prefix, as two writers
/// would, then published in a seeded order. First committer wins: whatever
/// commits, the reference admits in commit order; a loser loses with a
/// conflict (exit 6) and, retried on the current book, gets the reference's
/// verdict. A preparation refused at the prefix is refused by the reference
/// at that prefix.
#[allow(clippy::too_many_arguments)]
fn run_race(
    k: &mut Kernel,
    oracle: &mut Oracle,
    book: &mut Ledger,
    usd: UnitId,
    rng: &mut Rng,
    what: &str,
    step: u64,
    ops: &[RaceOp; 2],
    second: Option<EvidenceRef>,
) -> RaceCount {
    // The second writer's post cites `second`, when given, instead of the
    // fixture source.
    let cite = |i: usize| if i == 1 { second } else { None };
    let keys = [300_000 + 2 * step, 300_001 + 2 * step];
    // Dual control first: an approval is a commit, so both operations are
    // prepared after it, at one prefix.
    let approvals: Vec<Vec<fa_model::ApprovalRef>> = ops
        .iter()
        .zip(keys)
        .map(|(op, key)| match op {
            RaceOp::Transition(code, t) => transition_approvals(k, code, *t, key),
            RaceOp::Post(_) => Vec::new(),
        })
        .collect();
    let basis = k.db.frontier().unwrap();
    let at_basis = oracle.clone();
    let mut ready: Vec<(usize, Ready)> = Vec::new();
    for (i, op) in ops.iter().enumerate() {
        match op {
            RaceOp::Post(intent) => match citing(k, cite(i), |k| {
                kernel_prepare_post(k, intent, usd, &book.refs)
            }) {
                Ok(PostPreparation::Ready(prepared)) => {
                    assert_eq!(prepared.basis(), basis, "{what}: basis");
                    ready.push((i, Ready::Post(prepared)));
                }
                Ok(PostPreparation::AlreadyRecorded(posted)) => {
                    let model = at_basis.clone().post(intent);
                    book.agree(
                        &format!("{what}: preparation {i}"),
                        intent,
                        Ok(posted),
                        model,
                    );
                }
                Err(refused) => {
                    let model = at_basis.clone().post(intent);
                    book.agree(
                        &format!("{what}: preparation {i}"),
                        intent,
                        Err(refused),
                        model,
                    );
                }
            },
            RaceOp::Transition(code, t) => {
                match kernel_prepare_transition(k, code, *t, keys[i], &approvals[i]) {
                    Ok(prepared) => {
                        assert_eq!(prepared.basis(), basis, "{what}: basis");
                        ready.push((i, Ready::Transition(Box::new(prepared))));
                    }
                    Err(r) => assert_eq!(
                        at_basis.clone().transition(code, *t).err(),
                        Some(r.code),
                        "{what}: preparation {i} of {code} {t:?}"
                    ),
                }
            }
        }
    }
    let mut count = RaceCount {
        ran: 1,
        contended: u32::from(ready.len() == 2),
        ..RaceCount::default()
    };
    if rng.chance(50) {
        ready.reverse();
    }
    let mut committed = 0u32;
    let mut losers = Vec::new();
    for (i, prepared) in ready {
        let ctx = k.ctx();
        let db = &mut k.db;
        match (prepared, &ops[i]) {
            (Ready::Post(prepared), RaceOp::Post(intent)) => {
                match k
                    .runtime
                    .block_on(async { prepared.commit(db, &ctx).await })
                    .expect("kernel")
                {
                    Err(r) if r.exit == 6 => {
                        eprintln!("{what}: writer {i} lost: {} {}", r.code, r.message);
                        losers.push(i);
                    }
                    out => {
                        let model = oracle.post(intent);
                        if book.agree(
                            &format!("{what}: commit {i}, in commit order"),
                            intent,
                            out,
                            model,
                        ) {
                            committed += 1;
                        }
                    }
                }
            }
            (Ready::Transition(prepared), RaceOp::Transition(code, t)) => {
                match k
                    .runtime
                    .block_on(async { prepared.commit(db, &ctx).await })
                    .expect("kernel")
                {
                    Ok(moved) => {
                        assert_eq!(
                            oracle.transition(code, *t),
                            Ok((moved.from, moved.to)),
                            "{what}: commit {i} of {code} {t:?}, in commit order"
                        );
                        committed += 1;
                    }
                    Err(r) if r.exit == 6 => {
                        eprintln!("{what}: writer {i} lost: {} {}", r.code, r.message);
                        losers.push(i);
                    }
                    Err(r) => assert_eq!(
                        oracle.transition(code, *t).err(),
                        Some(r.code),
                        "{what}: commit {i} of {code} {t:?}"
                    ),
                }
            }
            _ => unreachable!("each preparation is of its own operation"),
        }
    }
    count.both_committed = u32::from(committed == 2);
    count.conflicted = u32::try_from(losers.len()).expect("two writers");
    for i in losers {
        match &ops[i] {
            RaceOp::Post(intent) => {
                let kernel = citing(k, cite(i), |k| kernel_post(k, intent, usd, &book.refs));
                let model = oracle.post(intent);
                if book.agree(&format!("{what}: retry of {i}"), intent, kernel, model) {
                    count.retried_in += 1;
                }
            }
            RaceOp::Transition(code, t) => {
                let kernel = kernel_transition(k, code, *t, keys[i] + 100_000);
                match (kernel, oracle.transition(code, *t)) {
                    (Ok(moved), Ok(model)) => {
                        assert_eq!(
                            (moved.from, moved.to),
                            model,
                            "{what}: retry of {code} {t:?}"
                        );
                        count.retried_in += 1;
                    }
                    (Err(r), Err(c)) => assert_eq!(r.code, c, "{what}: retry of {code} {t:?}"),
                    (kernel, model) => {
                        panic!(
                            "{what}: retry of {code} {t:?}: kernel {kernel:?}, reference {model:?}"
                        )
                    }
                }
            }
        }
    }
    count
}

/// What the race campaigns exercised.
#[derive(Debug, Default)]
pub(super) struct RaceCoverage {
    pub(super) races: BTreeMap<&'static str, RaceCount>,
    /// Committed operations the serial replay re-admitted.
    pub(super) replayed: usize,
}

impl RaceCoverage {
    pub(super) fn add(&mut self, other: &RaceCoverage) {
        for (race, c) in &other.races {
            let total = self.races.entry(*race).or_default();
            total.ran += c.ran;
            total.contended += c.contended;
            total.both_committed += c.both_committed;
            total.conflicted += c.conflicted;
            total.retried_in += c.retried_in;
        }
        self.replayed += other.replayed;
    }

    pub(super) fn assert_minimums(&self, what: &str) {
        for race in RACES {
            let c = self.races.get(race).copied().unwrap_or_default();
            assert!(c.ran >= 5 && c.contended >= 1, "{what}: {race} {c:?}");
        }
        // Where two prepared writers want one thing, one of them lost.
        for race in [
            "post-vs-transition",
            "double-reversal",
            "double-resolution",
            "same-key",
        ] {
            let c = self.races[race];
            assert!(c.conflicted >= 1, "{what}: {race} never conflicted: {c:?}");
        }
        // Pure-create posts commit through fgdb's append-only rebase
        // (`commit_append_only_rebased`), so disjoint writers in one unit do
        // not conflict on the shared unit vertex (`IN_UNIT` endpoint) and
        // both commit (`both_committed == contended`, `conflicted == 0`).
        let disjoint = self.races["disjoint"];
        assert!(
            disjoint.both_committed >= 1
                && disjoint.both_committed == disjoint.contended
                && disjoint.conflicted == 0,
            "{what}: disjoint writers must both commit without conflict: {disjoint:?}"
        );
        assert!(self.replayed > 0, "{what}: nothing replayed");
    }
}

/// One race campaign: February, March and April open, then 40 races over a
/// book the campaign keeps stocked with invoices, holds and plain entries
/// (posted serially, in lockstep), then the registers and the serial replay.
fn race_campaign(seed: u64) -> RaceCoverage {
    let (mut k, mut oracle, periods) = setup();
    let usd = k.book.units.lookup("USD").unwrap();
    // A second source document. Two posts citing one document both add an
    // EVIDENCED_BY edge into it, and an ordinary commit conflicts on an
    // edge's endpoints (fgdb write_txn finish) whatever else they contend
    // for. So the second writer of each two-post race cites this one, and
    // only the same-document race shares a document. (Posts in one unit
    // still share the unit vertex the same way; see RaceCoverage.)
    let second_source = {
        let doc = Document {
            book_id: k.book.book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: b"INVOICE (race fixture, a second source document)".to_vec(),
        };
        let ctx = k.ctx();
        let db = &mut k.db;
        let book = &k.book;
        k.runtime
            .block_on(async { add_document(db, &ctx, book, &doc).await })
            .expect("kernel")
            .expect("the second source is admitted");
        doc.evidence_ref(1)
    };
    let genesis = oracle.clone();
    let since = k.db.frontier().unwrap();
    let mut rng = Rng(seed);
    let mut book = Ledger::default();
    let mut coverage = RaceCoverage::default();
    let racing = &periods[1..4];
    let days = [
        DateDay::from_ymd(2026, 2, 10).unwrap(),
        DateDay::from_ymd(2026, 3, 15).unwrap(),
        DateDay::from_ymd(2026, 4, 2).unwrap(),
    ];
    for (n, code) in racing.iter().enumerate() {
        let kernel = kernel_transition(&mut k, code, PeriodTransition::Open, 200_000 + n as u64);
        let model = oracle.transition(code, PeriodTransition::Open);
        assert!(
            kernel.is_ok() && model.is_ok(),
            "open {code}: kernel {kernel:?}, reference {model:?}"
        );
    }
    for step in 0..40u64 {
        let what = format!("seed {seed:#x} race {step}");
        if book.refs.len() < 6 || rng.chance(40) {
            let day = days[1 + rng.below(2) as usize];
            let amount = 1_000 + rng.below(9_000) as i128;
            let (class, debit, credit) = match rng.below(3) {
                0 => ("Original", "1200", "4000"),
                1 => ("Pending", "6000", "1000"),
                _ => ("Original", "6000", "1000"),
            };
            let target = race_intent(
                class,
                day,
                two_legs(usd, debit, credit, amount),
                book.key(),
                &["post"],
            );
            let kernel = kernel_post(&mut k, &target, usd, &book.refs);
            let model = oracle.post(&target);
            book.agree(&format!("{what}: target"), &target, kernel, model);
        }
        let (race, ops) = draw_race(&mut rng, &mut book, &oracle, racing, &days, usd);
        let c = run_race(
            &mut k,
            &mut oracle,
            &mut book,
            usd,
            &mut rng,
            &format!("{what} ({race})"),
            step,
            &ops,
            (race != "same-document").then_some(second_source),
        );
        let mut one = RaceCoverage::default();
        one.races.insert(race, c);
        coverage.add(&one);
    }
    let what = format!("seed {seed:#x}");
    assert_registers_agree(&k, &oracle, &periods, &book.refs, &what);
    coverage.replayed =
        assert_serial_replay(&k, &genesis, since, &book.authority, &oracle, &periods);
    let tb = trial_balance(&k.db, &k.book, &periods).unwrap();
    assert!(tb.is_balanced(), "{what}: {:?}", tb.unit_totals);
    coverage
}

pub(super) fn run_serial_equivalence_seeds(seeds: std::ops::Range<u64>) -> RaceCoverage {
    assert!(seeds.start < seeds.end, "empty serial-equivalence campaign");
    let mut total = RaceCoverage::default();
    for i in seeds.clone() {
        // Distinct from the generated-history campaign's seeds.
        let seed = splitmix(i.wrapping_add(0x5E71_A1E0));
        match std::panic::catch_unwind(|| race_campaign(seed)) {
            Ok(coverage) => total.add(&coverage),
            Err(failure) => {
                panic!(
                    "the race campaign diverged at seed {seed:#018x} (index {i} of {seeds:?}): {}",
                    panic_text(failure)
                )
            }
        }
    }
    eprintln!(
        "fa-2ihd races over seed indices {seeds:?}: {:?}",
        total.races
    );
    total.assert_minimums(&format!("seed indices {seeds:?}"));
    total
}

/// The message a caught panic carried.
pub(super) fn panic_text(payload: Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .unwrap_or_default()
}

pub(super) fn temporal_intent(
    date: (i32, u8, u8),
    adjustment: Option<&str>,
    debit: &str,
    credit: &str,
    amount: i128,
    key: &[u8],
    unit: UnitId,
) -> Intent {
    Intent {
        class: if adjustment.is_some() {
            "Adjusting"
        } else {
            "Original"
        }
        .into(),
        date: DateDay::from_ymd(date.0, date.1, date.2).unwrap(),
        discriminator: adjustment.map(str::to_owned),
        legs: vec![
            Leg {
                side: fa_reference::Side::Debit,
                account: debit.into(),
                unit: unit.0,
                entity: None,
                mantissa: amount,
            },
            Leg {
                side: fa_reference::Side::Credit,
                account: credit.into(),
                unit: unit.0,
                entity: None,
                mantissa: amount,
            },
        ],
        key: key.to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    }
}

/// Record the correspondence without teaching the oracle about CommitSeq.
/// Period creation and control commits advance only the substrate sequence.
pub(super) fn post_temporal(
    k: &mut Kernel,
    oracle: &mut Oracle,
    intent: &Intent,
) -> (CommitSeq, usize) {
    let usd = k.book.units.lookup("USD").unwrap();
    let posted = kernel_post(k, intent, usd, &[]).expect("real monetary commit");
    let Posted::Committed {
        recorded_at,
        period,
        ..
    } = posted
    else {
        panic!("fixture must append a new entry: {posted:?}");
    };
    let expected_index = oracle.journal_len();
    assert_eq!(
        oracle.post(intent),
        Verdict::Posted {
            index: expected_index,
            period
        }
    );
    (recorded_at, oracle.journal_len())
}

pub(super) fn assert_temporal_report(
    report: &TrialBalance,
    expected: BTreeMap<(String, u32), Cell>,
    known_at: CommitSeq,
    cutoff: Option<DateDay>,
) {
    assert_eq!(report.known_at, known_at);
    assert_eq!(report.effective_through, cutoff);
    assert_eq!(report.activity, cutoff.is_none());
    let actual: BTreeMap<_, _> = report
        .rows
        .iter()
        .map(|row| ((row.code.clone(), row.unit_id), (row.debits, row.credits)))
        .collect();
    assert_eq!(actual.len(), report.rows.len(), "duplicate report row");
    let expected_rows: BTreeMap<_, _> = expected
        .iter()
        .map(|(key, cell)| {
            (
                key.clone(),
                (
                    cell.debits.to_i128().unwrap(),
                    cell.credits.to_i128().unwrap(),
                ),
            )
        })
        .collect();
    assert_eq!(actual, expected_rows);

    // Totals use the oracle's limb arithmetic as well, independently of the
    // report's money path and independently of its is_balanced convenience.
    let mut totals: BTreeMap<u32, (Int, Int)> = BTreeMap::new();
    for ((_, unit), cell) in expected {
        let total = totals.entry(unit).or_insert((Int::zero(), Int::zero()));
        total.0 = total.0.add(&cell.debits);
        total.1 = total.1.add(&cell.credits);
    }
    let totals: BTreeMap<_, _> = totals
        .into_iter()
        .map(|(unit, (d, c))| (unit, (d.to_i128().unwrap(), c.to_i128().unwrap())))
        .collect();
    assert_eq!(report.unit_totals, totals);
}

pub(super) fn assert_amounts(report: &TrialBalance, code: &str, debits: i128, credits: i128) {
    let row = report
        .rows
        .iter()
        .find(|row| row.code == code)
        .expect("account row");
    assert_eq!((row.debits, row.credits), (debits, credits), "{code}");
}

pub(super) fn temporal_stock_and_activity_agree_with_literal_journal_prefixes() {
    let (mut k, mut oracle, _) = setup();
    let usd = k.book.units.lookup("USD").unwrap();
    create_year(&mut k, &mut oracle, 2025);
    create_year(&mut k, &mut oracle, 2027);
    for (step, code) in ["FY2025-P12", "FY2026-P12", "FY2026-A1", "FY2027-P01"]
        .iter()
        .enumerate()
    {
        open_period(&mut k, &mut oracle, code, step as u64);
    }
    // §7.5: no opening entry. Prior-year cash 100 carries through a normal
    // Dec31 receipt 40 and a distinct same-date audit adjustment 7.
    let posts = [
        temporal_intent((2025, 12, 20), None, "1000", "4000", 100, b"prior", usd),
        temporal_intent((2026, 12, 31), None, "1000", "4000", 40, b"dec", usd),
        temporal_intent(
            (2026, 12, 31),
            Some("FY2026-A1"),
            "1000",
            "4000",
            7,
            b"adj",
            usd,
        ),
        temporal_intent((2027, 1, 10), None, "1000", "4000", 20, b"jan", usd),
        temporal_intent((2027, 1, 25), None, "6000", "1000", 9, b"later-day", usd),
    ];
    let checkpoints: Vec<_> = posts
        .iter()
        .map(|intent| post_temporal(&mut k, &mut oracle, intent))
        .collect();
    let (old_seq, old_prefix) = checkpoints[4];
    assert_eq!(old_prefix, 5);
    let dec31 = DateDay::from_ymd(2026, 12, 31).unwrap();
    let jan15 = DateDay::from_ymd(2027, 1, 15).unwrap();
    let jan31 = DateDay::from_ymd(2027, 1, 31).unwrap();
    let december = vec!["FY2026-P12".to_string()];
    let january = vec!["FY2027-P01".to_string()];
    let adjustment = vec!["FY2026-A1".to_string()];

    let dec_stock = trial_balance_at(&k.db, &k.book, &december, Some(old_seq)).unwrap();
    assert_temporal_report(
        &dec_stock,
        oracle.stock_at(dec31, old_prefix),
        old_seq,
        Some(dec31),
    );
    assert_amounts(&dec_stock, "1000", 147, 0);
    assert_amounts(&dec_stock, "4000", 0, 147);
    // Selecting the adjustment period has the same stock cutoff as Dec31,
    // but activity has a separate identity and includes only the 7 entry.
    let adj_stock = trial_balance_at(&k.db, &k.book, &adjustment, Some(old_seq)).unwrap();
    assert_temporal_report(
        &adj_stock,
        oracle.stock_at(dec31, old_prefix),
        old_seq,
        Some(dec31),
    );
    let dec_flow = period_activity(&k.db, &k.book, &december, Some(old_seq)).unwrap();
    assert_temporal_report(
        &dec_flow,
        oracle.activity_at(&["FY2026-P12"], old_prefix),
        old_seq,
        None,
    );
    assert_amounts(&dec_flow, "1000", 40, 0);
    let adj_flow = period_activity(&k.db, &k.book, &adjustment, Some(old_seq)).unwrap();
    assert_temporal_report(
        &adj_flow,
        oracle.activity_at(&["FY2026-A1"], old_prefix),
        old_seq,
        None,
    );
    assert_amounts(&adj_flow, "1000", 7, 0);

    let jan_stock = trial_balance_at(&k.db, &k.book, &january, Some(old_seq)).unwrap();
    assert_temporal_report(
        &jan_stock,
        oracle.stock_at(jan31, old_prefix),
        old_seq,
        Some(jan31),
    );
    assert_amounts(&jan_stock, "1000", 167, 9);
    assert_amounts(&jan_stock, "6000", 9, 0);
    let jan_flow = period_activity(&k.db, &k.book, &january, Some(old_seq)).unwrap();
    assert_temporal_report(
        &jan_flow,
        oracle.activity_at(&["FY2027-P01"], old_prefix),
        old_seq,
        None,
    );
    assert_amounts(&jan_flow, "1000", 20, 9);
    let midmonth = balance_as_of(&k.db, &k.book, jan15, Some(old_seq)).unwrap();
    assert_temporal_report(
        &midmonth,
        oracle.stock_at(jan15, old_prefix),
        old_seq,
        Some(jan15),
    );
    assert_amounts(&midmonth, "1000", 167, 0);
    assert!(
        midmonth.rows.iter().all(|row| row.code != "6000"),
        "Jan25 expense leaked into Jan15"
    );

    // This late-recorded backdate changes HEAD stock and December flow, but
    // cannot change either report at the saved recorded-time coordinate.
    let late = temporal_intent((2026, 12, 5), None, "1000", "4000", 3, b"backdate", usd);
    let (new_seq, new_prefix) = post_temporal(&mut k, &mut oracle, &late);
    assert_eq!(new_prefix, 6);
    assert!(new_seq > old_seq);
    assert_eq!(
        trial_balance_at(&k.db, &k.book, &december, Some(old_seq)).unwrap(),
        dec_stock
    );
    assert_eq!(
        period_activity(&k.db, &k.book, &december, Some(old_seq)).unwrap(),
        dec_flow
    );
    assert_eq!(
        balance_as_of(&k.db, &k.book, jan15, Some(old_seq)).unwrap(),
        midmonth
    );
    let new_dec = trial_balance_at(&k.db, &k.book, &december, None).unwrap();
    assert_temporal_report(
        &new_dec,
        oracle.stock_at(dec31, new_prefix),
        new_seq,
        Some(dec31),
    );
    assert_amounts(&new_dec, "1000", 150, 0);
    let new_jan = trial_balance_at(&k.db, &k.book, &january, None).unwrap();
    assert_temporal_report(
        &new_jan,
        oracle.stock_at(jan31, new_prefix),
        new_seq,
        Some(jan31),
    );
    assert_amounts(&new_jan, "1000", 170, 9);
    let new_flow = period_activity(&k.db, &k.book, &december, None).unwrap();
    assert_temporal_report(
        &new_flow,
        oracle.activity_at(&["FY2026-P12"], new_prefix),
        new_seq,
        None,
    );
    assert_amounts(&new_flow, "1000", 43, 0);
    let repeated = vec!["FY2026-P12".into(), "FY2026-A1".into(), "FY2026-P12".into()];
    let combined = period_activity(&k.db, &k.book, &repeated, None).unwrap();
    assert_temporal_report(
        &combined,
        oracle.activity_at(&["FY2026-P12", "FY2026-A1", "FY2026-P12"], new_prefix),
        new_seq,
        None,
    );
    assert_amounts(&combined, "1000", 50, 0);
    let unique = vec!["FY2026-A1".into(), "FY2026-P12".into()];
    assert_eq!(
        combined,
        period_activity(&k.db, &k.book, &unique, None).unwrap()
    );
}
