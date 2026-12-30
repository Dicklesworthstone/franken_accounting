//! Per-entity balance law, period authority, reversal chains, and admissibility differential tests.

use super::*;

// ---------------------------------------------------------------------------
// The per-entity balance law (plan §4.1, §5.2, FA-INV-01 `per-entity`;
// bead fa-bvx slice 3)
// ---------------------------------------------------------------------------

/// Cash with a floor, intercompany due-from (1500) and due-to (2500), equity,
/// revenue, expense.
pub(super) const ENTITY_CHART: &[ChartRow] = &[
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
    ("1500", 1, true, 0, None),
    ("2500", 2, true, 1, None),
    ("3000", 3, true, 1, None),
    ("4000", 4, true, 1, None),
    ("6000", 5, true, 0, None),
];

const ENTITIES: &[&str] = &["US", "UK", "DE"];

/// `(account code, unit, entity) → (debits, credits, entry_count)`.
type EntityTable = BTreeMap<(String, u32, Option<String>), (i128, i128, u64)>;

/// The kernel's per-entity fold of `period` as the oracle's map.
pub(super) fn kernel_entity_fold(
    k: &Kernel,
    period: &str,
    known_at: Option<CommitSeq>,
) -> (EntityTable, [u8; 32]) {
    let fold = fold_period_by_entity(&k.db, &k.book, period, known_at).unwrap();
    let code_of = |vid: VId| {
        ENTITY_CHART
            .iter()
            .map(|(c, ..)| *c)
            .find(|c| account_vid(k.book.book_id, c) == vid)
            .expect("a chart account")
            .to_string()
    };
    (
        fold.cells
            .iter()
            .map(|c| {
                (
                    (code_of(c.key.account), c.key.unit_id, c.key.entity.clone()),
                    (c.debits, c.credits, c.entry_count),
                )
            })
            .collect(),
        fold.fold_digest,
    )
}

pub(super) fn oracle_entity_fold(oracle: &Oracle, period: &str) -> EntityTable {
    oracle
        .fold_by_entity(period)
        .into_iter()
        .map(|(k, c)| {
            (
                k,
                (
                    c.debits.to_i128().expect("fits"),
                    c.credits.to_i128().expect("fits"),
                    c.entry_count,
                ),
            )
        })
        .collect()
}

pub(super) fn kernel_and_oracle_agree_on_the_per_entity_balance_law() {
    let (mut k, mut oracle, periods, _) = setup_entities(ENTITY_CHART, ENTITIES);
    let usd = k.book.units.lookup("USD").unwrap();
    let march = periods[2].clone();
    open_period(&mut k, &mut oracle, &march, 1);
    let day = |d: u64| DateDay::from_ymd(2026, 3, 1 + (d % 28) as u8).unwrap();
    let leg = |side: fa_reference::Side, account: &str, entity: Option<&str>, m: i128| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: entity.map(str::to_string),
        mantissa: m,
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
    let mut rng = Rng(0x00E7_1717_B41A_7CE5);
    let mut refs: Vec<EntryRef> = Vec::new();
    let mut holds: Vec<usize> = Vec::new();
    let mut resolved: BTreeSet<usize> = BTreeSet::new();
    let mut reversed: BTreeSet<usize> = BTreeSet::new();
    let mut posted_entries: Vec<usize> = Vec::new();
    let mut refused: BTreeMap<&'static str, u32> = BTreeMap::new();
    let (mut posted, mut intercompany, mut balancing_ok) = (0u32, 0u32, 0u32);
    let (mut cross_entity, mut cross_balancing) = (0u32, 0u32);
    let mut claims: Vec<(RegisterEquals, i128)> = Vec::new();
    let (mut claims_checked, mut drifted) = (0u32, 0u32);

    // Fund every entity's cash.
    for (n, e) in ENTITIES.iter().enumerate() {
        let i = plain(
            "Original",
            vec![
                leg(dr, "1000", Some(e), 500_000),
                leg(cr, "3000", Some(e), 500_000),
            ],
            format!("fund-{e}").into_bytes(),
            day(n as u64),
        );
        refs.push(
            kernel_post(&mut k, &i, usd, &refs)
                .expect("funds")
                .entry_ref(),
        );
        assert!(matches!(oracle.post(&i), Verdict::Posted { .. }));
        posted_entries.push(refs.len() - 1);
    }

    for step in 0..440u64 {
        let key = format!("e{step}").into_bytes();
        let date = day(rng.below(28));
        let pick = |rng: &mut Rng| ENTITIES[rng.below(ENTITIES.len() as u64) as usize];
        let e1 = pick(&mut rng);
        let mut e2 = pick(&mut rng);
        if e2 == e1 {
            e2 = ENTITIES[(ENTITIES.iter().position(|x| *x == e1).unwrap() + 1) % ENTITIES.len()];
        }
        let a = 1 + rng.below(20_000) as i128;
        // (intent, planted code, balancing leg)
        let (intent, planted, balancing): (Intent, Option<&'static str>, Option<u16>) =
            match rng.below(22) {
                0..=4 => (
                    // Within one entity: revenue or spend.
                    if rng.chance(50) {
                        plain(
                            "Original",
                            vec![leg(dr, "1000", Some(e1), a), leg(cr, "4000", Some(e1), a)],
                            key,
                            date,
                        )
                    } else {
                        plain(
                            "Original",
                            vec![leg(dr, "6000", Some(e1), a), leg(cr, "1000", Some(e1), a)],
                            key,
                            date,
                        )
                    },
                    None,
                    None,
                ),
                5..=7 => (
                    // Intercompany: e1 pays e2's expense; each entity
                    // balances through its due-from / due-to account.
                    plain(
                        "Original",
                        vec![
                            leg(dr, "6000", Some(e2), a),
                            leg(cr, "2500", Some(e2), a),
                            leg(dr, "1500", Some(e1), a),
                            leg(cr, "1000", Some(e1), a),
                        ],
                        key,
                        date,
                    ),
                    None,
                    None,
                ),
                8 => (
                    // Planted: balanced per unit, not per entity.
                    plain(
                        "Original",
                        vec![leg(dr, "6000", Some(e2), a), leg(cr, "1000", Some(e1), a)],
                        key,
                        date,
                    ),
                    Some("FA-REF-001"),
                    None,
                ),
                9 => (
                    // Planted: an entity the book never declared.
                    plain(
                        "Original",
                        vec![
                            leg(dr, "6000", Some("ZZ"), a),
                            leg(cr, "1000", Some("ZZ"), a),
                        ],
                        key,
                        date,
                    ),
                    Some("FA-REF-104"),
                    None,
                ),
                10 => (
                    // Planted: a leg naming no entity in a multi-entity book.
                    plain(
                        "Original",
                        vec![leg(dr, "6000", Some(e1), a), leg(cr, "1000", None, a)],
                        key,
                        date,
                    ),
                    Some("FA-REF-005"),
                    None,
                ),
                11..=12 => (
                    // A balancing request: within one entity, or (planted)
                    // across two.
                    {
                        let across = rng.chance(40);
                        plain(
                            "Original",
                            vec![
                                leg(dr, "6000", Some(if across { e2 } else { e1 }), a),
                                leg(cr, "1000", Some(e1), a),
                            ],
                            key,
                            date,
                        )
                    },
                    None,
                    Some(1),
                ),
                13..=14 => {
                    // A hold within one entity.
                    let mut i = plain(
                        "Pending",
                        vec![leg(dr, "6000", Some(e1), a), leg(cr, "1000", Some(e1), a)],
                        key,
                        date,
                    );
                    i.class = "Pending".into();
                    (i, None, None)
                }
                15..=16 if holds.iter().any(|h| !resolved.contains(h)) => {
                    // Resolve a hold: Posts part of it (same entities) or Voids.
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
                                .map(|l| Leg {
                                    mantissa: t,
                                    ..l.clone()
                                })
                                .collect(),
                            Some(vec![0u16, 1]),
                        )
                    } else {
                        (Vec::new(), None)
                    };
                    let mut i = plain("Resolution", legs, key, date);
                    i.resolves = Some(Resolve { target, posts });
                    (i, None, None)
                }
                17 if posted_entries.iter().any(|p| !reversed.contains(p)) => {
                    // Reverse a posted entry: the swap keeps every entity.
                    let live: Vec<usize> = posted_entries
                        .iter()
                        .copied()
                        .filter(|p| !reversed.contains(p))
                        .collect();
                    let target = live[rng.below(live.len() as u64) as usize];
                    let original = oracle.entry(target).expect("posted").clone();
                    let mut i = plain(
                        "Reversal",
                        original
                            .legs
                            .iter()
                            .map(|l| Leg {
                                side: l.side.flipped(),
                                ..l.clone()
                            })
                            .collect(),
                        key,
                        date,
                    );
                    i.reverses = Some(target);
                    (i, None, None)
                }
                _ => (
                    plain(
                        "Original",
                        vec![leg(dr, "6000", Some(e1), a), leg(cr, "4000", Some(e1), a)],
                        key,
                        date,
                    ),
                    None,
                    None,
                ),
            };
        let crosses = intent
            .legs
            .iter()
            .filter_map(|l| l.entity.clone())
            .collect::<BTreeSet<_>>()
            .len()
            > 1;
        let (kernel, model) = match balancing {
            Some(l) => (
                kernel_post_balancing_raw(&mut k, &intent, usd, &refs, l),
                oracle.post_balancing(&intent, l),
            ),
            None => (
                kernel_post(&mut k, &intent, usd, &refs).map(|p| (p, None)),
                oracle.post(&intent),
            ),
        };
        match (&kernel, &model) {
            (Ok((Posted::Committed { entry_ref, .. }, _)), Verdict::Posted { index, .. }) => {
                assert!(planted.is_none(), "step {step}: a planted negative posted");
                assert_eq!(*index, refs.len(), "step {step}: journal index");
                refs.push(*entry_ref);
                posted += 1;
                match intent.class.as_str() {
                    "Pending" => holds.push(*index),
                    "Resolution" => {
                        resolved.insert(intent.resolves.as_ref().expect("target").target);
                    }
                    "Reversal" => {
                        reversed.insert(intent.reverses.expect("target"));
                    }
                    _ => {
                        posted_entries.push(*index);
                        if intent.legs.len() == 4 {
                            intercompany += 1;
                        }
                        if balancing.is_some() {
                            balancing_ok += 1;
                        }
                    }
                }
            }
            (Err(r), Verdict::Refused { code }) => {
                assert_eq!(r.code, *code, "step {step}: {r}");
                *refused.entry(code).or_insert(0) += 1;
                if let Some(p) = planted {
                    assert_eq!(*code, p, "step {step}: planted refusal");
                }
                if *code == "FA-REF-001" && crosses {
                    // Balanced per unit, unbalanced per entity: the refusal
                    // names the entities, never a leg to invent.
                    assert!(r.message.contains("per legal entity"), "{r}");
                    for l in &intent.legs {
                        let e = l.entity.as_deref().expect("named");
                        assert!(r.message.contains(&format!("`{e}`")), "{r}");
                    }
                    assert!(r.fix.contains("never invents"), "{r}");
                    if balancing.is_some() {
                        cross_balancing += 1;
                    } else {
                        cross_entity += 1;
                    }
                }
                if *code == "FA-REF-005" {
                    assert!(r.message.contains("US, UK, DE"), "{r}");
                }
            }
            _ => assert_eq!(
                format!("kernel {kernel:?}"),
                format!("oracle {model:?}"),
                "step {step}: disagreement on {intent:?}"
            ),
        }
        let projections = verify_projections(&k.db, &k.book, None).unwrap();
        assert!(
            projections.is_green(),
            "step {step}: dimension projections: {projections:?}"
        );
        // The per-entity register agrees with the literal fold.
        if step % 40 == 0 {
            let (kernel_fold, digest) = kernel_entity_fold(&k, &march, None);
            assert_eq!(
                kernel_fold,
                oracle_entity_fold(&oracle, &march),
                "step {step}"
            );
            // Refolding is byte-identical.
            assert_eq!(kernel_entity_fold(&k, &march, None).1, digest);
            // A balance assertion on one entity's cash binds this fold.
            let cell = EntityCellKey {
                account: account_vid(k.book.book_id, "1000"),
                unit_id: usd.0,
                period: march.clone(),
                entity: Some(e1.to_string()),
            };
            let claim = register_equals(&k.db, &k.book, &cell, None).unwrap();
            assert_eq!(claim.fold_digest, digest);
            claims.push((claim.clone(), claim.amount.mantissa));
        }
    }
    // Every claim still holds at its own sequence; the head moved under
    // most of them (drift is a head-following comparison, never a change to
    // the claim).
    for (claim, amount) in &claims {
        assert!(check_register_equals(&k.db, &k.book, claim).unwrap());
        claims_checked += 1;
        let now = register_equals(&k.db, &k.book, &claim.cell_key, None).unwrap();
        if now.amount.mantissa != *amount || now.fold_digest != claim.fold_digest {
            drifted += 1;
        }
        // A tampered claim does not check.
        let mut forged = claim.clone();
        forged.amount = Amount::new(usd, amount + 1);
        assert!(!check_register_equals(&k.db, &k.book, &forged).unwrap());
    }
    let verified = verify_entities(&k.db, &k.book, &march, None).unwrap();
    assert!(verified.is_green(), "{verified:?}");
    assert!(verified.entries_checked >= 150);
    assert!(
        verify_availability(&k.db, &k.book, None)
            .unwrap()
            .is_green()
    );

    // Not vacuous.
    assert!(posted >= 150, "posted {posted}");
    assert!(intercompany >= 20, "intercompany {intercompany}");
    assert!(balancing_ok >= 3, "within-entity balancing {balancing_ok}");
    assert!(cross_entity >= 3, "cross-entity imbalances {cross_entity}");
    assert!(
        cross_balancing >= 3,
        "cross-entity balancing {cross_balancing}"
    );
    assert!(
        claims_checked >= 10 && drifted >= 3,
        "claims {claims_checked}/{drifted}"
    );
    for must in ["FA-REF-104", "FA-REF-005"] {
        assert!(
            refused.get(must).is_some_and(|n| *n >= 3),
            "refusal {must} under-exercised: {refused:?}"
        );
    }
}

/// Plan §5.4 with §5.2: a two-phase sub-vector satisfies each native
/// `(unit, legal_entity)` equality. From an intercompany hold, posting the
/// expense of one entity against the cash of the other balances per unit but
/// not per entity and is refused by both engines; the per-entity sub-vector
/// posts, and the hold's full original legs release in every entity.
pub(super) fn two_phase_sub_vectors_balance_per_entity() {
    let (mut k, mut oracle, periods, _) = setup_entities(ENTITY_CHART, ENTITIES);
    let usd = k.book.units.lookup("USD").unwrap();
    open_period(&mut k, &mut oracle, &periods[2], 1);
    let date = DateDay::from_ymd(2026, 3, 12).unwrap();
    let leg = |side, account: &str, entity: &str, m| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: Some(entity.to_string()),
        mantissa: m,
    };
    let dr = fa_reference::Side::Debit;
    let cr = fa_reference::Side::Credit;
    let intent = |class: &str, legs, key: &str, resolves| Intent {
        class: class.into(),
        date,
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
    let mut refs = Vec::new();
    let fund = intent(
        "Original",
        vec![leg(dr, "1000", "US", 1_000), leg(cr, "3000", "US", 1_000)],
        "fund",
        None,
    );
    refs.push(
        kernel_post(&mut k, &fund, usd, &refs)
            .expect("funds")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&fund), Verdict::Posted { .. }));
    // US holds cash to pay UK's expense: each entity balanced on its own.
    let hold = intent(
        "Pending",
        vec![
            leg(dr, "6000", "UK", 300),
            leg(cr, "2500", "UK", 300),
            leg(dr, "1500", "US", 300),
            leg(cr, "1000", "US", 300),
        ],
        "hold",
        None,
    );
    refs.push(
        kernel_post(&mut k, &hold, usd, &refs)
            .expect("hold")
            .entry_ref(),
    );
    assert!(matches!(
        oracle.post(&hold),
        Verdict::Posted { index: 1, .. }
    ));
    let posts = |legs, ordinals: Vec<u16>, key: &str| {
        intent(
            "Resolution",
            legs,
            key,
            Some(Resolve {
                target: 1,
                posts: Some(ordinals),
            }),
        )
    };
    // UK's expense against US's cash: balanced per unit, not per entity.
    let crossed = posts(
        vec![leg(dr, "6000", "UK", 100), leg(cr, "1000", "US", 100)],
        vec![0, 3],
        "crossed",
    );
    let r = kernel_post(&mut k, &crossed, usd, &refs).expect_err("cross-entity");
    assert_eq!(
        oracle.post(&crossed),
        Verdict::Refused { code: "FA-REF-001" }
    );
    assert_eq!(r.code, "FA-REF-001", "{r}");
    assert!(
        r.message.contains("`UK`") && r.message.contains("`US`"),
        "{r}"
    );
    // The per-entity sub-vector posts 100 of 300 in every entity.
    let good = posts(
        vec![
            leg(dr, "6000", "UK", 100),
            leg(cr, "2500", "UK", 100),
            leg(dr, "1500", "US", 100),
            leg(cr, "1000", "US", 100),
        ],
        vec![0, 1, 2, 3],
        "good",
    );
    refs.push(
        kernel_post(&mut k, &good, usd, &refs)
            .expect("per-entity")
            .entry_ref(),
    );
    assert!(matches!(
        oracle.post(&good),
        Verdict::Posted { index: 2, .. }
    ));
    let (fold, _) = kernel_entity_fold(&k, &periods[2], None);
    assert_eq!(fold, oracle_entity_fold(&oracle, &periods[2]));
    assert_eq!(
        fold.get(&("1000".to_string(), usd.0, Some("US".to_string()))),
        Some(&(1_000, 100, 2))
    );
    let pending = fold_period_by_entity(&k.db, &k.book, &periods[2], None).unwrap();
    assert!(pending.pending.is_empty(), "the hold released in full");
    assert!(
        verify_entities(&k.db, &k.book, &periods[2], None)
            .unwrap()
            .is_green()
    );
}

/// The authority a step of the period-authority walk acts under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Variant {
    /// `close` and `reopen`, no caveats.
    Sound,
    /// Sound, with caveats that admit: this book (and another) and an
    /// expiry bound after the admission point.
    Scoped,
    /// Holds only the op the transition does not need.
    WithoutOp,
    /// A `books` caveat naming only another book.
    WrongBook,
    /// Expires at the admission point.
    Expired,
    /// A fresh token, journaled as revoked before it is used.
    Revoked,
    /// Another principal's token.
    NotHolder,
}

/// The approvals a step cites (only for a transition legal from the
/// period's state, so there is a proposal to approve).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Unapproved,
    /// A second Human under the current epoch.
    Fresh,
    /// The preparer approves its own proposal.
    SelfApproved,
    /// A second Human, then a policy activation supersedes the epoch.
    Stale,
}

struct Seen {
    variant: Variant,
    mode: Mode,
    t: PeriodTransition,
    from: PeriodState,
    outcome: String,
}

/// Period authority (fa-llx; plan §14.2, Appendix C PeriodControl): a seeded
/// walk of transitions under varied capabilities and approvals, applied to
/// the kernel and to the oracle's literal authority model. Every step must
/// agree on the outcome and the refusal code. The capability defects are
/// planted three times each at the start (admission precedes any read, so
/// they do not depend on state); a script then takes January..March through
/// every approval defect and every positive; then the walk is random over
/// April..December. Every negative and every positive is floored: coverage
/// by construction, not by seed luck.
pub(super) fn kernel_and_oracle_agree_on_period_authority() {
    let (mut k, mut oracle, periods) = setup();
    let book = u128::from_le_bytes(k.book.book_id.0);
    let elsewhere = Id128([0xee; 16]);
    let other_book = u128::from_le_bytes(elsewhere.0);
    let reopen = PeriodTransition::Reopen {
        to: PeriodState::Open,
    };
    let any = [
        PeriodTransition::Open,
        PeriodTransition::SoftClose,
        PeriodTransition::Close,
        PeriodTransition::Lock,
        reopen,
    ];
    let planted = [
        (Variant::WithoutOp, PeriodTransition::Close),
        (Variant::WithoutOp, reopen),
        (Variant::WrongBook, PeriodTransition::Open),
        (Variant::Expired, PeriodTransition::SoftClose),
        (Variant::Revoked, PeriodTransition::Close),
        (Variant::NotHolder, PeriodTransition::Lock),
    ];
    // Scripted on January..March, three times over: every approval defect
    // and every positive, in the order the period law reaches them.
    let script: Vec<(usize, PeriodTransition, Variant, Mode)> = (0..3)
        .flat_map(|p| {
            [
                (p, PeriodTransition::Open, Variant::Sound, Mode::Unapproved),
                (
                    p,
                    PeriodTransition::SoftClose,
                    Variant::Sound,
                    Mode::Unapproved,
                ),
                (p, reopen, Variant::Sound, Mode::Unapproved),
                (p, reopen, Variant::Sound, Mode::SelfApproved),
                (p, reopen, Variant::Sound, Mode::Stale),
                (p, reopen, Variant::Sound, Mode::Fresh),
                (
                    p,
                    PeriodTransition::Close,
                    Variant::Scoped,
                    Mode::Unapproved,
                ),
                (p, reopen, Variant::Sound, Mode::Fresh),
                (p, PeriodTransition::Lock, Variant::Sound, Mode::Unapproved),
                (p, PeriodTransition::Lock, Variant::Sound, Mode::Fresh),
                (p, PeriodTransition::Close, Variant::Sound, Mode::Unapproved),
                (p, reopen, Variant::Sound, Mode::Fresh),
            ]
        })
        .collect();
    let mut rng = Rng(0xC105_ED0F_FA11_5EED);
    let mut seen: Vec<Seen> = Vec::new();
    for step in 0..480u64 {
        let i = step as usize;
        let phase1 = 3 * planted.len();
        let (code, variant, t, scripted) = if i < phase1 {
            let (variant, t) = planted[i % planted.len()];
            let code = periods[rng.below(periods.len() as u64) as usize].clone();
            (code, variant, t, None)
        } else if i < phase1 + script.len() {
            let (p, t, variant, mode) = script[i - phase1];
            (periods[p].clone(), variant, t, Some(mode))
        } else {
            // Random on April..December, biased toward the period's next
            // natural transition.
            let code = periods[3 + rng.below(periods.len() as u64 - 3) as usize].clone();
            let natural = match oracle.period_state(&code).expect("created period") {
                PeriodState::Future => PeriodTransition::Open,
                PeriodState::Open if rng.chance(50) => PeriodTransition::SoftClose,
                PeriodState::Open => PeriodTransition::Close,
                PeriodState::SoftClosed if rng.chance(40) => reopen,
                PeriodState::SoftClosed => PeriodTransition::Close,
                PeriodState::Closed if rng.chance(70) => PeriodTransition::Lock,
                PeriodState::Closed | PeriodState::Locked => reopen,
            };
            let t = if rng.chance(75) {
                natural
            } else {
                any[rng.below(any.len() as u64) as usize]
            };
            let variant = match rng.below(20) {
                0 => Variant::WithoutOp,
                1 => Variant::WrongBook,
                2 => Variant::Expired,
                3 => Variant::Revoked,
                4 => Variant::NotHolder,
                5..=7 => Variant::Scoped,
                _ => Variant::Sound,
            };
            (code, variant, t, None)
        };
        let from = oracle.period_state(&code).expect("created period");
        let dual = matches!(t, PeriodTransition::Lock | PeriodTransition::Reopen { .. });
        let legal = fa_time::period::transition(from, t).ok();
        let mode = match (scripted, legal) {
            (Some(mode), _) => mode,
            (None, None) => Mode::Unapproved,
            (None, Some(_)) if !dual => {
                if rng.chance(5) {
                    Mode::Stale
                } else if rng.chance(10) {
                    Mode::Fresh
                } else {
                    Mode::Unapproved
                }
            }
            (None, Some(_)) => match rng.below(10) {
                0 => Mode::Unapproved,
                1 => Mode::SelfApproved,
                2 => Mode::Stale,
                _ => Mode::Fresh,
            },
        };

        // Approvals first (they commit), so the admission point is read last.
        let mut approvals = Vec::new();
        let mut recorded = Vec::new();
        if let Some(to) = legal {
            let digest = period_digest(&k, &code, from, to, step);
            let approver = |p: u128| fa_reference::sod::Approval {
                principal: p,
                profile: "Human".into(),
                op: "approve".into(),
            };
            match mode {
                Mode::Unapproved => {}
                Mode::Fresh | Mode::Stale => {
                    approvals.push(kernel_approve(&mut k, digest));
                    recorded.push(fa_reference::Recorded {
                        approval: approver(70),
                        epoch: oracle.epoch(),
                    });
                    if mode == Mode::Stale {
                        kernel_activate(&mut k, step);
                        oracle.activate_policy();
                    }
                }
                Mode::SelfApproved => {
                    approvals.push(kernel_approve_as(
                        &mut k,
                        Capability::embedded(PRINCIPAL, &["approve"]).expect("approve"),
                        digest,
                    ));
                    recorded.push(fa_reference::Recorded {
                        approval: approver(PRINCIPAL.0),
                        epoch: oracle.epoch(),
                    });
                }
            }
        }
        let both = Capability::embedded(PRINCIPAL, &["close", "reopen"]).expect("ops");
        let mut authority = fa_reference::Authority {
            token: 0,
            holder: PRINCIPAL.0,
            profile: "Human".into(),
            ops: vec!["close".into(), "reopen".into()],
            books: None,
            expires_at: None,
        };
        let revoked_bound = u64::MAX - step;
        let capability = match variant {
            Variant::Revoked => {
                let doomed = both.expiring_at(CommitSeq(revoked_bound));
                kernel_revoke(&mut k, &doomed, step);
                oracle.revoke(step + 1);
                authority.token = step + 1;
                authority.expires_at = Some(revoked_bound);
                doomed
            }
            _ => both,
        };
        let at = k.db.frontier().expect("frontier");
        let capability = match variant {
            Variant::Sound | Variant::Revoked => capability,
            Variant::Scoped => {
                authority.books = Some(vec![book, other_book]);
                authority.expires_at = Some(at.0 + 1);
                capability
                    .for_books(&[k.book.book_id, elsewhere])
                    .expect("books")
                    .expiring_at(CommitSeq(at.0 + 1))
            }
            Variant::WithoutOp => {
                let other = if matches!(t, PeriodTransition::Reopen { .. }) {
                    "close"
                } else {
                    "reopen"
                };
                authority.ops = vec![other.into()];
                Capability::embedded(PRINCIPAL, &[other]).expect("op")
            }
            Variant::WrongBook => {
                authority.books = Some(vec![other_book]);
                capability.for_books(&[elsewhere]).expect("books")
            }
            Variant::Expired => {
                authority.expires_at = Some(at.0);
                capability.expiring_at(at)
            }
            Variant::NotHolder => {
                authority.holder = 8;
                Capability::embedded(VId(8), &["close", "reopen"]).expect("ops")
            }
        };

        let kernel = kernel_transition_under(&mut k, &code, t, step, 1, &capability, &approvals);
        let model =
            oracle.transition_under(&code, t, PRINCIPAL.0, &authority, book, at.0, &recorded);
        assert_eq!(
            kernel.is_ok(),
            model.is_ok(),
            "step {step}: {code} {t:?} from {from:?} {variant:?} {mode:?}: kernel {kernel:?} oracle {model:?}"
        );
        let outcome = match (&kernel, &model) {
            (Ok(tr), Ok(m)) => {
                assert_eq!((tr.from, tr.to), *m, "step {step}: {code} {t:?}");
                "ok".to_string()
            }
            (Err(r), Err(c)) => {
                assert_eq!(
                    r.code, *c,
                    "step {step}: {code} {t:?} from {from:?} {variant:?} {mode:?}: {}",
                    r.message
                );
                r.code.to_string()
            }
            _ => String::new(),
        };
        seen.push(Seen {
            variant,
            mode,
            t,
            from,
            outcome,
        });
    }

    let n = |f: &dyn Fn(&Seen) -> bool| seen.iter().filter(|s| f(s)).count();
    let is_reopen = |t: PeriodTransition| matches!(t, PeriodTransition::Reopen { .. });
    let floors = [
        (
            "open",
            n(&|s| s.outcome == "ok" && s.t == PeriodTransition::Open),
        ),
        (
            "soft-close",
            n(&|s| s.outcome == "ok" && s.t == PeriodTransition::SoftClose),
        ),
        (
            "close",
            n(&|s| s.outcome == "ok" && s.t == PeriodTransition::Close),
        ),
        (
            "lock (approved)",
            n(&|s| s.outcome == "ok" && s.t == PeriodTransition::Lock),
        ),
        (
            "reopen soft-closed (approved)",
            n(&|s| s.outcome == "ok" && is_reopen(s.t)),
        ),
        (
            "admitting caveats",
            n(&|s| s.outcome == "ok" && s.variant == Variant::Scoped),
        ),
        (
            "close without close",
            n(
                &|s| {
                    s.outcome == "FA-REF-011" && s.variant == Variant::WithoutOp && !is_reopen(s.t)
                },
            ),
        ),
        (
            "reopen without reopen",
            n(&|s| s.outcome == "FA-REF-011" && s.variant == Variant::WithoutOp && is_reopen(s.t)),
        ),
        (
            "wrong book",
            n(&|s| s.outcome == "FA-REF-011" && s.variant == Variant::WrongBook),
        ),
        (
            "not the holder",
            n(&|s| s.outcome == "FA-REF-011" && s.variant == Variant::NotHolder),
        ),
        (
            "expired",
            n(&|s| s.outcome == "FA-REF-014" && s.variant == Variant::Expired),
        ),
        (
            "revoked",
            n(&|s| s.outcome == "FA-REF-023" && s.variant == Variant::Revoked),
        ),
        (
            "stale approval",
            n(&|s| s.outcome == "FA-REF-022" && s.mode == Mode::Stale),
        ),
        (
            "dual control without an approver",
            n(&|s| s.outcome == "FA-REF-012" && s.mode == Mode::Unapproved),
        ),
        (
            "self-approval",
            n(&|s| {
                s.outcome == "FA-REF-008"
                    && s.mode == Mode::SelfApproved
                    && !case_bound(s.t, s.from)
            }),
        ),
        (
            "case-bound reopen",
            n(&|s| s.outcome == "FA-REF-008" && case_bound(s.t, s.from)),
        ),
        ("illegal transition", n(&|s| s.outcome == "FA-REF-040")),
    ];
    for (name, count) in floors {
        assert!(
            count >= 3,
            "floor `{name}`: {count} of {} steps",
            seen.len()
        );
    }
    assert_eq!(
        security_policy_epoch(&k.db).expect("epoch"),
        oracle.epoch(),
        "both engines saw the same activations"
    );
}

/// Closed/Locked -> Reopen: `W(reopen, 2, case)`, refused here because no
/// step names a restatement case.
fn case_bound(t: PeriodTransition, from: PeriodState) -> bool {
    matches!(t, PeriodTransition::Reopen { .. })
        && matches!(from, PeriodState::Closed | PeriodState::Locked)
}

pub(super) fn a_reversal_chain_cannot_strand_payments_on_a_revived_invoice() {
    let (mut k, mut oracle, periods) = setup();
    open_period(&mut k, &mut oracle, &periods[0], 1);
    let usd = k.book.units.lookup("USD").unwrap();
    let jan = DateDay::from_ymd(2026, 1, 15).unwrap();
    let leg = |side, account: &str, mantissa| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: None,
        mantissa,
    };
    let mut refs: Vec<EntryRef> = Vec::new();
    let mut post_both = |intent: &Intent| {
        let kernel = kernel_post(&mut k, intent, usd, &refs);
        if let Ok(Posted::Committed { entry_ref, .. }) = &kernel {
            refs.push(*entry_ref);
        }
        let model = oracle.post(intent);
        let check = verify_open_items(&k.db, &k.book, None).unwrap();
        assert!(
            check.is_green(),
            "open items drifted after {intent:?}: {check:?}"
        );
        (kernel, model)
    };

    // 0: Invoice I (1200 Dr 100 / 4000 Cr 100)
    let inv = Intent {
        class: "Original".into(),
        date: jan,
        discriminator: None,
        legs: vec![
            leg(fa_reference::Side::Debit, "1200", 100),
            leg(fa_reference::Side::Credit, "4000", 100),
        ],
        key: b"inv-chain-0".to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    };
    let (Ok(Posted::Committed { .. }), Verdict::Posted { index: 0, .. }) = post_both(&inv) else {
        panic!("invoice must post");
    };

    // 1: R1 reverses I
    let r1 = Intent {
        class: "Reversal".into(),
        date: jan,
        discriminator: None,
        legs: vec![
            leg(fa_reference::Side::Credit, "1200", 100),
            leg(fa_reference::Side::Debit, "4000", 100),
        ],
        key: b"rev-1".to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: Some(0),
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    };
    let (Ok(Posted::Committed { .. }), Verdict::Posted { index: 1, .. }) = post_both(&r1) else {
        panic!("R1 must post");
    };

    // 2: R2 reverses R1 (revives I)
    let r2 = Intent {
        class: "Reversal".into(),
        date: jan,
        discriminator: None,
        legs: vec![
            leg(fa_reference::Side::Debit, "1200", 100),
            leg(fa_reference::Side::Credit, "4000", 100),
        ],
        key: b"rev-2".to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: Some(1),
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    };
    let (Ok(Posted::Committed { .. }), Verdict::Posted { index: 2, .. }) = post_both(&r2) else {
        panic!("R2 must post");
    };

    // 3: Receipt S settles 40 against revived I (index 0, leg 0)
    let rcpt = Intent {
        class: "Original".into(),
        date: jan,
        discriminator: None,
        legs: vec![
            leg(fa_reference::Side::Debit, "1000", 40),
            leg(fa_reference::Side::Credit, "1200", 40),
        ],
        key: b"rcpt-s".to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: vec![Settle {
            leg: 1,
            target: 0,
            ordinal: 0,
            mantissa: 40,
        }],
    };
    let (Ok(Posted::Committed { .. }), Verdict::Posted { index: 3, .. }) = post_both(&rcpt) else {
        panic!("receipt S must post against revived invoice");
    };

    // R3 reversing R2 while S is live on I must be refused with FA-REF-073 by both!
    let r3 = Intent {
        class: "Reversal".into(),
        date: jan,
        discriminator: None,
        legs: vec![
            leg(fa_reference::Side::Credit, "1200", 100),
            leg(fa_reference::Side::Debit, "4000", 100),
        ],
        key: b"rev-3".to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: Some(2),
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    };
    let (Err(refusal), Verdict::Refused { code }) = post_both(&r3) else {
        panic!("R3 must be refused while S is applied to I");
    };
    assert_eq!(refusal.code, "FA-REF-073");
    assert_eq!(code, "FA-REF-073");

    // 4: Reverse S first, undoing the application on I
    let rev_s = Intent {
        class: "Reversal".into(),
        date: jan,
        discriminator: None,
        legs: vec![
            leg(fa_reference::Side::Credit, "1000", 40),
            leg(fa_reference::Side::Debit, "1200", 40),
        ],
        key: b"rev-s".to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: Some(3),
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    };
    let (Ok(Posted::Committed { .. }), Verdict::Posted { index: 4, .. }) = post_both(&rev_s) else {
        panic!("reversal of receipt S must post");
    };

    // 5: Now R3 reversing R2 succeeds and leaves open items green!
    let (Ok(Posted::Committed { .. }), Verdict::Posted { index: 5, .. }) = post_both(&r3) else {
        panic!("R3 must post once S is reversed");
    };
    assert!(
        open_items(&k.db, &k.book, None, None).unwrap().is_empty(),
        "reversed invoice has no open item"
    );
    assert!(oracle.open_items().is_empty());
}

/// Four-way exhaustive Appendix C admissibility cross-check (`fa-nfq`):
/// 1. `PlanAdmissibility::parse(PLAN_MARKDOWN)` (plan Appendix C Markdown table + prose)
/// 2. `Admissibility::load()` (`registries/admissibility.toml`)
/// 3. `fa_reference::admissibility::decide_cell` (hand-transcribed independent oracle)
/// 4. `fa_journal::decide_admissibility_cell` (kernel four-stage period-law gate)
///
/// Sweeps all `15 posting classes × 5 period states × 3 disposition families × 5 period kinds × 2 pre_opening = 1,125`
/// cells plus all `(class, state)` cell qualifiers, and proves that a single-cell mutation in either
/// `admissibility.toml` or the plan Appendix C Markdown is caught with a cell-naming discrepancy.
pub(super) fn admissibility_four_way_plan_toml_oracle_and_kernel_agree_on_every_cell_and_catch_flips()
 {
    use fa_journal::decide_admissibility_cell;
    use fa_registry::{
        ALL_KINDS, ALL_STATES, Admissibility, DispositionFamily, EntryClasses, PlanAdmissibility,
    };

    const PLAN_MD: &str =
        include_str!("../../../../COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENACCOUNTING.md");
    const ADMISSIBILITY_RAW: &str = include_str!("../../../../registries/admissibility.toml");

    let classes = EntryClasses::embedded().expect("entry_classes.toml");
    let toml_matrix = Admissibility::embedded(&classes).expect("admissibility.toml");
    let plan_matrix = PlanAdmissibility::parse(PLAN_MD).expect("plan Appendix C markdown");

    let posting_classes: Vec<&str> = classes.posting().map(|c| c.name.as_str()).collect();
    assert_eq!(posting_classes.len(), 15, "15 posting classes");

    let mut checked_cells = 0usize;
    for &class in &posting_classes {
        for state in ALL_STATES {
            // Check qualifiers across plan, toml, and oracle
            let plan_qual = plan_matrix
                .qualifiers
                .get(&(class.to_string(), state))
                .map(String::as_str);
            let toml_qual = toml_matrix.qualifier_tag(class, state);
            let oracle_qual = fa_reference::admissibility::qualifier_tag(class, state);
            assert_eq!(
                plan_qual, toml_qual,
                "qualifier mismatch between plan and toml at ({class}, {state:?})"
            );
            assert_eq!(
                toml_qual, oracle_qual,
                "qualifier mismatch between toml and oracle at ({class}, {state:?})"
            );

            for family in DispositionFamily::ALL {
                for kind in ALL_KINDS {
                    for pre_opening in [false, true] {
                        let d_plan = plan_matrix
                            .decide_cell(class, state, family, kind, pre_opening)
                            .expect("plan decision");
                        let d_toml = toml_matrix
                            .decide_cell(class, state, family, kind, pre_opening)
                            .expect("toml decision");
                        let d_oracle = fa_reference::admissibility::decide_cell(
                            class,
                            state,
                            family,
                            kind,
                            pre_opening,
                        )
                        .expect("oracle decision");
                        let d_kernel = decide_admissibility_cell(
                            &toml_matrix,
                            class,
                            state,
                            family,
                            kind,
                            pre_opening,
                        )
                        .expect("kernel decision");

                        assert_eq!(
                            d_plan, d_toml,
                            "plan vs toml mismatch at ({class}, {state:?}, {family:?}, {kind:?}, pre_opening={pre_opening})"
                        );
                        assert_eq!(
                            d_toml, d_oracle,
                            "toml vs oracle mismatch at ({class}, {state:?}, {family:?}, {kind:?}, pre_opening={pre_opening})"
                        );
                        assert_eq!(
                            d_oracle, d_kernel,
                            "oracle vs kernel mismatch at ({class}, {state:?}, {family:?}, {kind:?}, pre_opening={pre_opening})"
                        );
                        checked_cells += 1;
                    }
                }
            }
        }
    }
    assert_eq!(checked_cells, 15 * 5 * 3 * 5 * 2);

    // Planted negative 1: flip a single cell in admissibility.toml (`Reversal` in `Closed` from `with:post_closed` to `admit`)
    // and verify the four-way comparison catches the exact `(Reversal, Closed)` cell discrepancy against both plan and oracle.
    let mutated_toml_str = ADMISSIBILITY_RAW.replacen(
        "class = \"Reversal\"\nstate = \"Closed\"\ndecision = \"with:post_closed\"",
        "class = \"Reversal\"\nstate = \"Closed\"\ndecision = \"admit\"",
        1,
    );
    assert_ne!(
        mutated_toml_str, ADMISSIBILITY_RAW,
        "planted toml flip applied"
    );
    let mutated_toml = Admissibility::parse(&classes, &mutated_toml_str)
        .expect("mutated admissibility.toml still satisfies structural rules");
    let mut caught_toml_vs_oracle = Vec::new();
    for &class in &posting_classes {
        for state in ALL_STATES {
            let d_mut = decide_admissibility_cell(
                &mutated_toml,
                class,
                state,
                DispositionFamily::Standard,
                fa_time::PeriodKind::Normal,
                false,
            )
            .unwrap();
            let d_ora = fa_reference::admissibility::decide_cell(
                class,
                state,
                DispositionFamily::Standard,
                fa_time::PeriodKind::Normal,
                false,
            )
            .unwrap();
            if d_mut != d_ora {
                caught_toml_vs_oracle.push((class, state));
            }
        }
    }
    assert_eq!(
        caught_toml_vs_oracle,
        vec![("Reversal", fa_time::PeriodState::Closed)],
        "oracle catches single-cell flip in admissibility.toml because oracle does not read admissibility.toml"
    );

    // Planted negative 2: flip a single cell in the plan Appendix C Markdown table and verify
    // the four-way check catches the exact cell discrepancy.
    let mutated_plan_str = PLAN_MD.replacen(
        "| `Reversal` | Refuse | Admit | Admit | W(`post_closed`) |",
        "| `Reversal` | Refuse | Admit | Admit | Refuse |",
        1,
    );
    assert_ne!(
        mutated_plan_str, PLAN_MD,
        "planted plan markdown flip applied"
    );
    let mutated_plan = PlanAdmissibility::parse(&mutated_plan_str).expect("mutated plan parses");
    let mut caught_plan_vs_toml = Vec::new();
    for &class in &posting_classes {
        for state in ALL_STATES {
            let d_p = mutated_plan
                .decide_cell(
                    class,
                    state,
                    DispositionFamily::Standard,
                    fa_time::PeriodKind::Normal,
                    false,
                )
                .unwrap();
            let d_t = toml_matrix
                .decide_cell(
                    class,
                    state,
                    DispositionFamily::Standard,
                    fa_time::PeriodKind::Normal,
                    false,
                )
                .unwrap();
            if d_p != d_t {
                caught_plan_vs_toml.push((class, state));
            }
        }
    }
    assert_eq!(
        caught_plan_vs_toml,
        vec![("Reversal", fa_time::PeriodState::Closed)],
        "plan parser catches single-cell flip in Appendix C markdown"
    );
}

pub(super) fn settlement_requires_matching_legal_entity_dimension() {
    let (mut k, mut oracle, periods, _) = setup_entities(ENTITY_CHART, ENTITIES);
    let usd = k.book.units.lookup("USD").unwrap();
    let march = periods[2].clone();
    open_period(&mut k, &mut oracle, &march, 1);
    let date = DateDay::from_ymd(2026, 3, 10).unwrap();
    let dr = fa_reference::Side::Debit;
    let cr = fa_reference::Side::Credit;
    let leg = |side: fa_reference::Side, account: &str, entity: Option<&str>, m: i128| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: entity.map(str::to_string),
        mantissa: m,
    };
    let plain = |legs: Vec<Leg>, key: &str, settles: Vec<Settle>| Intent {
        class: "Original".into(),
        date,
        discriminator: None,
        legs,
        key: key.as_bytes().to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles,
    };

    let mut refs = Vec::new();
    // 1. Invoice for US on receivable 1500: Dr 1500 (US) 1_000 / Cr 4000 (US) 1_000.
    let inv_us = plain(
        vec![
            leg(dr, "1500", Some("US"), 1_000),
            leg(cr, "4000", Some("US"), 1_000),
        ],
        "inv-us",
        Vec::new(),
    );
    refs.push(
        kernel_post(&mut k, &inv_us, usd, &refs)
            .expect("invoice US")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&inv_us), Verdict::Posted { .. }));

    // 2. Invoice for UK on receivable 1500: Dr 1500 (UK) 800 / Cr 4000 (UK) 800.
    let inv_uk = plain(
        vec![
            leg(dr, "1500", Some("UK"), 800),
            leg(cr, "4000", Some("UK"), 800),
        ],
        "inv-uk",
        Vec::new(),
    );
    refs.push(
        kernel_post(&mut k, &inv_uk, usd, &refs)
            .expect("invoice UK")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&inv_uk), Verdict::Posted { .. }));

    // 3. Cross-entity settlement: UK receipt attempting to settle US's open item on 1500.
    //    Balanced within UK, opposite side on 1500, same unit, but entity UK != US.
    let cross_settle = plain(
        vec![
            leg(dr, "1000", Some("UK"), 400),
            leg(cr, "1500", Some("UK"), 400),
        ],
        "cross-settle-uk-on-us",
        vec![Settle {
            leg: 1,
            target: 0,
            ordinal: 0,
            mantissa: 400,
        }],
    );
    let r = kernel_post(&mut k, &cross_settle, usd, &refs)
        .expect_err("cross-entity settlement must be refused");
    assert_eq!(
        oracle.post(&cross_settle),
        Verdict::Refused { code: "FA-REF-071" }
    );
    assert_eq!((r.code, r.exit), ("FA-REF-071", exit::REFUSAL), "{r}");
    assert!(
        r.message.contains("`UK`") && r.message.contains("`US`"),
        "refusal must name both legal entities: {r}"
    );

    // 4. Same-entity settlement: US receipt settling 400 of US's invoice, and UK receipt settling 300 of UK's.
    let same_us = plain(
        vec![
            leg(dr, "1000", Some("US"), 400),
            leg(cr, "1500", Some("US"), 400),
        ],
        "settle-us",
        vec![Settle {
            leg: 1,
            target: 0,
            ordinal: 0,
            mantissa: 400,
        }],
    );
    refs.push(
        kernel_post(&mut k, &same_us, usd, &refs)
            .expect("same-entity US settlement")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&same_us), Verdict::Posted { .. }));

    let same_uk = plain(
        vec![
            leg(dr, "1000", Some("UK"), 300),
            leg(cr, "1500", Some("UK"), 300),
        ],
        "settle-uk",
        vec![Settle {
            leg: 1,
            target: 1,
            ordinal: 0,
            mantissa: 300,
        }],
    );
    refs.push(
        kernel_post(&mut k, &same_uk, usd, &refs)
            .expect("same-entity UK settlement")
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&same_uk), Verdict::Posted { .. }));

    // 5. Open items and per-entity fold agree between kernel and oracle.
    let kernel_items = open_items(&k.db, &k.book, None, None).unwrap();
    let model_items = oracle.open_items();
    assert_eq!(kernel_items.len(), model_items.len());
    for item in &kernel_items {
        let index = refs.iter().position(|r| r.vid == item.entry).unwrap();
        let (orig, app, app_out) = model_items[&(index, usize::from(item.ordinal))];
        assert_eq!(
            (item.original, item.applied, item.applied_out, item.open),
            (orig, app, app_out, orig - app_out - app)
        );
    }
    assert!(verify_open_items(&k.db, &k.book, None).unwrap().is_green());
    assert_eq!(
        kernel_entity_fold(&k, &march, None).0,
        oracle_entity_fold(&oracle, &march)
    );
}
